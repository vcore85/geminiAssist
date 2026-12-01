#pragma once

#include <algorithm>
#include <cstdint>
#include <memory>
#include <new>
#include <utility>
#include <vector>

namespace pcli {
namespace hy2m {

/// HY2 UDP 包号（16 位）重排窗口。PCLI PATCH（mpquic-opt 第 4 项）。
///
/// - 只为乱序到达的包占内存：64 槽环形窗口首次乱序时才分配；在顺序时零拷贝直接交付。
///   每流最多持有 kSlots 个包；按 65535 字节 UDP 正文计约 4MiB，常见 MTU 小包约 96KiB。
/// - 去重：最近 4096 个已交付包号用 512 字节环形位图记录；数据仍只占 64 槽。
/// - 16 位回绕按有符号差值处理；越过窗口前沿时先按序吐出已持有的包再前移；
///   落后超过历史范围的包先丢弃，连续递增 kResyncAfter 次才视为对端重启/跳号。
/// - 缺口最多等待 hold_us（从持有包中最早到达的时刻算起），Deadline() 供 WaitMs 唤醒。
class UdpReorder {
 public:
  static const unsigned kSlots = 64;
  static const unsigned kSeenSlots = 4096;
  static const unsigned kSeenWords = kSeenSlots / 64;
  static const unsigned kResyncAfter = 3;
  /// 前跳超过此值视为重启/跳号而非乱序（远大于窗口，避免逐个跳过数万包号）。
  static const unsigned kJumpAhead = 1024;
  /// 两包间隔超过此值视为新一段流：hub 的 HUdp 空闲 30s 后被回收、重建时包号从 0 重来，
  /// 若沿用旧窗口，新包会落入去重位图被当作重复丢弃。重复/重注入包只会在数个 RTT 内到达，
  /// 3s 远大于此，不影响去重。
  static const std::uint64_t kIdleRestartUs = 3000000;

  struct Stats {
    std::uint64_t dups = 0;     ///< 丢弃的重复包
    std::uint64_t late = 0;     ///< 缺口已跳过后才到、仍交付的包
    std::uint64_t skipped = 0;  ///< 超时或窗口前移跳过的包号数
    std::uint64_t resyncs = 0;  ///< 跳号重同步次数
    std::uint64_t held = 0;     ///< 曾进入重排窗口的包数
    std::uint64_t old_drops = 0; ///< 窗口外旧包，未形成重启证据而丢弃
    std::uint64_t allocation_drops = 0; ///< 有界窗口分配失败时丢弃的包
  };

  explicit UdpReorder(std::uint64_t hold_us = 30000) : hold_us_(hold_us) {}

  /// 收到一个包；按序可交付的包（含因此解开的后续包）依次交给 deliver(std::vector&&)。
  template <class F>
  void Push(std::uint16_t pid, std::vector<std::uint8_t>&& data, std::uint64_t now, F deliver) {
    if (init_ && now > last_rx_ + kIdleRestartUs) {
      last_rx_ = now;
      ++stats_.resyncs;
      Restart(pid, std::move(data), now, deliver);
      return;
    }
    last_rx_ = now;
    if (!init_) {
      seen_.reset(new (std::nothrow) std::uint64_t[kSeenWords]());
      if (!seen_) {
        ++stats_.allocation_drops;
        return;
      }
      init_ = true;
      next_ = pid;
    }
    const std::int16_t d = static_cast<std::int16_t>(static_cast<std::uint16_t>(pid - next_));
    if (d < 0) {
      PushBehind(pid, -static_cast<int>(d), std::move(data), now, deliver);
      return;
    }
    far_behind_ = 0;
    if (d == 0) {
      deliver(std::move(data));
      Advance(true);
      Drain(now, false, deliver);
      return;
    }
    if (static_cast<unsigned>(d) >= kJumpAhead) {
      // 前跳很远：对端重启或长时间丢包。吐出旧窗口，以此包重新起步。
      ++stats_.resyncs;
      Restart(pid, std::move(data), now, deliver);
      return;
    }
    if (static_cast<unsigned>(d) >= kSlots) {
      // 越过窗口前沿：按序吐出已持有的包，前移到能容纳 pid 的位置（至多 kJumpAhead 步）。
      const std::uint16_t base = static_cast<std::uint16_t>(pid - (kSlots - 1));
      while (next_ != base) {
        DeliverOrSkip(deliver);
      }
      oldest_dirty_ = true;
    }
    Hold(pid, std::move(data), now);
    Drain(now, false, deliver);
  }

  /// 缺口等待到期（或 force）时跳过缺口、吐出持有的包。
  template <class F>
  void Flush(std::uint64_t now, bool force, F deliver) {
    Drain(now, force, deliver);
  }

  /// 最早需要处理的时刻；没有持有包返回 0。
  std::uint64_t Deadline() const {
    if (held_ == 0) {
      return 0;
    }
    return oldest_arrival_ + hold_us_;
  }

  unsigned Held() const { return held_; }
  const Stats& stats() const { return stats_; }

 private:
  struct Slot {
    bool used = false;
    std::uint16_t pid = 0;
    std::uint64_t arrival = 0;
    std::vector<std::uint8_t> data;
  };

  template <class F>
  void PushBehind(std::uint16_t pid, int back, std::vector<std::uint8_t>&& data, std::uint64_t now,
                  F deliver) {
    if (static_cast<unsigned>(back) <= kSeenSlots) {
      far_behind_ = 0;
      const unsigned word = (pid % kSeenSlots) / 64;
      const std::uint64_t bit = 1ull << (pid % 64);
      if ((seen_[word] & bit) != 0) {
        ++stats_.dups;
        return;
      }
      seen_[word] |= bit;
      ++stats_.late;
      deliver(std::move(data));
      return;
    }
    far_behind_ = far_behind_ != 0 && pid == static_cast<std::uint16_t>(behind_pid_ + 1)
                      ? far_behind_ + 1 : 1;
    behind_pid_ = pid;
    if (far_behind_ < kResyncAfter) {
      // 窗口外无法证明未曾交付；只把连续递增包号作为重启证据，重复旧包不能重置窗口。
      ++stats_.old_drops;
      return;
    }
    // 连续落后很远：对端重启或跳号。
    far_behind_ = 0;
    ++stats_.resyncs;
    Restart(pid, std::move(data), now, deliver);
  }

  /// 按序吐出旧窗口里持有的包（不再计跳过），以 pid 重新起步并交付它。
  template <class F>
  void Restart(std::uint16_t pid, std::vector<std::uint8_t>&& data, std::uint64_t now, F deliver) {
    far_behind_ = 0;
    for (unsigned i = 0; i < kSlots && held_ > 0; ++i) {
      Slot& s = ring_[static_cast<std::uint16_t>(next_ + i) % kSlots];
      if (s.used) {
        Take(&s, deliver);
      }
    }
    next_ = pid;
    std::fill(seen_.get(), seen_.get() + kSeenWords, 0ull);
    deliver(std::move(data));
    Advance(true);
    Drain(now, false, deliver);
  }

  void Hold(std::uint16_t pid, std::vector<std::uint8_t>&& data, std::uint64_t now) {
    if (!ring_) {
      ring_.reset(new (std::nothrow) Slot[kSlots]);
      if (!ring_) {
        ++stats_.allocation_drops;
        return;
      }
    }
    Slot& s = ring_[pid % kSlots];
    if (s.used) {
      ++stats_.dups;  // 窗口内包号唯一映射到槽：同槽已占即重复
      return;
    }
    s.used = true;
    s.pid = pid;
    s.arrival = now;
    s.data = std::move(data);
    if (held_ == 0 || now < oldest_arrival_) {
      oldest_arrival_ = now;
      oldest_dirty_ = false;
    }
    ++held_;
    ++stats_.held;
  }

  void Advance(bool delivered) {
    const unsigned word = (next_ % kSeenSlots) / 64;
    const std::uint64_t bit = 1ull << (next_ % 64);
    // 新前沿覆盖历史最老槽；不移位、不逐包扫描整张位图。
    seen_[word] = delivered ? seen_[word] | bit : seen_[word] & ~bit;
    next_ = static_cast<std::uint16_t>(next_ + 1);
  }

  /// 交付 next_ 槽（若有），否则记一次跳过；前移一位。
  template <class F>
  void DeliverOrSkip(F deliver) {
    Slot* s = ring_ ? &ring_[next_ % kSlots] : nullptr;
    if (s != nullptr && s->used && s->pid == next_) {
      Take(s, deliver);
      Advance(true);
    } else {
      ++stats_.skipped;
      Advance(false);
    }
  }

  template <class F>
  void Take(Slot* s, F deliver) {
    s->used = false;
    deliver(std::move(s->data));
    s->data = std::vector<std::uint8_t>();
    --held_;
    oldest_dirty_ = true;
  }

  template <class F>
  void Drain(std::uint64_t now, bool force, F deliver) {
    while (held_ > 0) {
      Slot& s = ring_[next_ % kSlots];
      if (s.used && s.pid == next_) {
        Take(&s, deliver);
        Advance(true);
        continue;
      }
      if (oldest_dirty_) {
        RecomputeOldest();
      }
      if (!force && now < oldest_arrival_ + hold_us_) {
        break;
      }
      DeliverOrSkip(deliver);
    }
    if (held_ > 0 && oldest_dirty_) {
      RecomputeOldest();
    }
  }

  void RecomputeOldest() {
    std::uint64_t t = UINT64_MAX;
    for (unsigned i = 0; i < kSlots; ++i) {
      if (ring_[i].used && ring_[i].arrival < t) {
        t = ring_[i].arrival;
      }
    }
    oldest_arrival_ = t;
    oldest_dirty_ = false;
  }

  std::unique_ptr<Slot[]> ring_;
  std::uint64_t hold_us_;
  std::uint64_t oldest_arrival_ = 0;
  std::uint64_t last_rx_ = 0;
  std::unique_ptr<std::uint64_t[]> seen_;
  unsigned held_ = 0;
  unsigned far_behind_ = 0;
  std::uint16_t behind_pid_ = 0;
  bool oldest_dirty_ = false;
  std::uint16_t next_ = 0;
  bool init_ = false;
  Stats stats_;
};

/// 累加计数（会话汇总已释放与存活流）。
inline void AddReorderStats(const UdpReorder::Stats& a, UdpReorder::Stats* sum) {
  sum->dups += a.dups;
  sum->late += a.late;
  sum->skipped += a.skipped;
  sum->resyncs += a.resyncs;
  sum->held += a.held;
  sum->old_drops += a.old_drops;
  sum->allocation_drops += a.allocation_drops;
}

}  // namespace hy2m
}  // namespace pcli
