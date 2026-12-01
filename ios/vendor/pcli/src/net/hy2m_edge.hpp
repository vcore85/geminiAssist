#pragma once

#include <algorithm>
#include <array>
#include <cstdint>

#include "hy2m_alloc.hpp"

namespace pcli {
namespace hy2m {

/** owner 采样（一个连接、一个中继组）；只有该组确有可发送正文且已实测 RTT 时才允许判拥塞。 */
struct EdgeSample {
  std::uint64_t at = 0, delivered = 0, sent = 0, lost = 0;
  std::uint64_t nominal = 0, rtt = 0, rtt_min = 0;
  /// 按组判定：有能发在本组路径上的流（亲和含本组或未钉）且其可发送正文 ≥64KiB。
  bool backlogged = false;
  /// 组内下行路径集合签名；变化（加口/删口）时重建采样基线，容量证据保留。
  std::uint64_t ports = 0;
};

/// EdgeLimit::Observe 的观测参数。
struct EdgeObs {
  std::uint64_t at = 0;
  std::uint64_t ceiling = 0;
  std::uint64_t rate = 0;
  bool bad = false;
  bool severe = false;
  bool healthy = false;
  std::uint64_t cooldown = 0;
};

/**
 * PCLI PATCH（relay_adapt 自锁修复）：一个“上限证据”。
 *
 * - cap = 0 表示没有证据（不限，取 ceiling）。降低只在连续 2 个坏窗口且过了冷却期后发生：
 *   常规拥塞每步最多降 25%；severe=true 时允许一步降到 max(floor, rate×0.95)。
 * - 证据有时效：连续 kIdleExpireUs 没有可发送数据即变 stale；恢复业务后几何放大临时探测额度
 *   （probe，不改正式 cap），探测额度到 ceiling 仍健康则整条证据作废；任何坏窗口立即撤销探测。
 * - 非 stale 时，健康且有积压每 kProbeEveryUs 给一个窗口的临时额度；只有实际交付率上升才把
 *   正式 cap 抬到实测值（“交付真的涨了才涨”），否则撤回。低份额的健康组同样有探测机会。
 */
class EdgeLimit {
 public:
  static const std::uint64_t kIdleExpireUs = 30000000;
  static const std::uint64_t kProbeEveryUs = 5000000;
  static const std::uint64_t kFloor = 64 * 1024;

  std::uint64_t Cur(std::uint64_t ceiling) const {
    return cap_ != 0 && cap_ < ceiling ? cap_ : ceiling;
  }
  std::uint64_t Allow(std::uint64_t ceiling) const {
    const std::uint64_t cur = Cur(ceiling);
    return cur + std::min(probe_, ceiling - cur);
  }
  bool Stale() const { return stale_; }
  std::uint64_t Cap() const { return cap_; }

  /// 每轮调用：backlogged 时刷新活跃时刻，长时间无积压使证据变 stale。
  void Touch(std::uint64_t now, bool backlogged) {
    if (cap_ != 0 && !stale_ && now >= active_ + kIdleExpireUs) {
      stale_ = true;
      probe_ = 0;
    }
    if (backlogged || active_ == 0) active_ = now;
  }

  /// 一个完整采样窗口的结论。rate = 实测交付率；bad = 本层确认的拥塞；severe = 大幅失配；healthy = 有积压且不坏。
  void Observe(const EdgeObs& obs) {
    if (cap_ >= obs.ceiling) cap_ = 0;
    const std::uint64_t cur = Cur(obs.ceiling);
    strikes_ = obs.bad ? strikes_ + 1 : 0;
    if (obs.bad) {
      probe_ = 0;
      stale_ = false;
    }
    if (strikes_ >= 2 && obs.at >= changed_ + obs.cooldown) {
      const std::uint64_t floor = std::min(obs.ceiling, static_cast<std::uint64_t>(kFloor));
      const std::uint64_t target =
          static_cast<std::uint64_t>(static_cast<__uint128_t>(obs.rate) * 95 / 100);
      const std::uint64_t cut = obs.severe ? target : std::max(target, cur - cur / 4);
      cap_ = std::max(floor, std::min(cur, cut));
      changed_ = obs.at;
      strikes_ = 0;
      return;
    }
    if (!obs.healthy || cap_ == 0) return;
    const std::uint64_t step = std::max<std::uint64_t>(cur / 20, 128 * 1024);
    if (probe_ != 0) {
      // 探测窗口结束：交付确实上升才把正式上限抬到实测值。
      // 门限取 min(探测额度一半, max(2%, 16KiB))：额度很小（贴近 ceiling）时也能判定上升。
      const std::uint64_t gain = std::min(probe_ / 2, std::max<std::uint64_t>(cur / 50, 16 * 1024));
      if (obs.rate > cur + gain) {
        cap_ = std::min(obs.rate, cur + probe_);
        changed_ = obs.at;
      }
      if (stale_) {
        if (Cur(obs.ceiling) + probe_ >= obs.ceiling) {
          cap_ = 0;  // 放到 ceiling 仍健康：旧证据作废
          stale_ = false;
          probe_ = 0;
        } else {
          probe_ = std::min(obs.ceiling - Cur(obs.ceiling), std::max(probe_ * 2, step));
        }
      } else {
        probe_ = 0;
      }
      if (cap_ != 0 && cap_ + cap_ / 100 >= obs.ceiling) cap_ = 0;  // 距 ceiling 1% 内：证据作废
      return;
    }
    if (stale_ || obs.at >= probe_at_ + kProbeEveryUs) {
      probe_ = std::min(step, obs.ceiling - cur);
      probe_at_ = obs.at;
    }
  }

 private:
  std::uint64_t cap_ = 0, probe_ = 0, changed_ = 0, probe_at_ = 0, active_ = 0;
  unsigned strikes_ = 0;
  bool stale_ = false;
};

/**
 * 单连接全部中继组的保守估计，不改共享节点上限。
 *
 * 区分两种拥塞：同一轮里 ≥2 个组、且不少于有积压组的一半同时出现 RTT 膨胀，视为客户端
 * 接入侧（共享瓶颈）拥塞，只降本连接总预算 access，不切任何组的边；只有某组独立、持续
 * 劣化（其余组健康，或是丢包而非排队）才降该组的边。闲置/受限/低样本既不降边也不降总量。
 */
class EdgeSet {
 public:
  using Row = alloc::Row;
  static const int kGroups = alloc::kGroups;

  /// s/live/ceiling 按组；demand = 本连接总需求。输出每组边上限与总预算。
  void Update(std::uint64_t now, const std::array<EdgeSample, kGroups>& s,
              const std::array<bool, kGroups>& live, const Row& ceiling, std::uint64_t demand,
              Row* edge, std::uint64_t* access) {
    struct Verdict {
      bool fresh = false, bad = false, severe = false, delay = false, loss = false, healthy = false;
      std::uint64_t rate = 0, rtt = 0;
    };
    std::array<Verdict, kGroups> v{};
    int delay_bad = 0, backlogged = 0;
    std::uint64_t total_rate = 0;
    bool any_fresh = false, any_healthy = false, shared_severe = false;
    // 等所有存活组都覆盖各自的最短窗口，再一起消费；速率和共享判定必须包含同一批组。
    bool ready = true, rebase = false;
    for (int g = 0; g < kGroups; ++g) {
      Group& G = groups_[g];
      if (!live[g]) {
        G.limit.Touch(now, false);
        G.init = false;
        continue;
      }
      const EdgeSample& x = s[g];
      G.limit.Touch(now, x.backlogged);
      backlogged += x.backlogged ? 1 : 0;
      if (!G.init || x.at <= G.last.at || x.sent < G.last.sent || x.delivered < G.last.delivered ||
          x.lost < G.last.lost || x.ports != G.last.ports) {
        G.last = x;  // 重建采样基线；容量证据（limit）独立保留
        G.min_rtt = x.rtt;
        G.init = true;
        ready = false;
        rebase = true;
        continue;
      }
      const std::uint64_t window = std::max<std::uint64_t>(500000, 3 * x.rtt);
      const std::uint64_t elapsed = x.at - G.last.at;
      if (elapsed < window) ready = false;
    }
    if (rebase) {
      for (int g = 0; g < kGroups; ++g) {
        if (live[g]) groups_[g].last = s[g];
      }
    }
    for (int g = 0; ready && g < kGroups; ++g) {
      if (!live[g]) continue;
      Group& G = groups_[g];
      const EdgeSample& x = s[g];
      const std::uint64_t elapsed = x.at - G.last.at;
      if (x.rtt > 0 && (G.min_rtt == 0 || x.rtt < G.min_rtt)) G.min_rtt = x.rtt;
      const std::uint64_t sent = x.sent - G.last.sent;
      const std::uint64_t lost = x.lost - G.last.lost;
      const std::uint64_t rate = Rate(x.delivered - G.last.delivered, elapsed);
      const std::uint64_t send_rate = Rate(sent, elapsed);
      const std::uint64_t nominal = std::min(G.last.nominal, x.nominal);
      const bool supplied = G.last.backlogged && x.backlogged && nominal > 0 && sent >= 128 * 1024 &&
                            send_rate >= nominal * 8 / 10;
      // 不信任同一 hub 虚地址上其它中继继承来的 rtt_min，只用本边实测样本基线。
      const bool delay = G.min_rtt > 0 && x.rtt > G.min_rtt &&
                         x.rtt - G.min_rtt > std::max<std::uint64_t>(20000, G.min_rtt / 5);
      const bool loss = sent > 0 && lost > sent / 50;
      Verdict& r = v[g];
      r.fresh = true;
      r.rate = rate;
      r.rtt = x.rtt;
      r.bad = supplied && (loss || delay) && rate < nominal * 85 / 100;
      r.severe = r.bad && rate < nominal / 2 &&
                 (lost > sent / 10 || (G.min_rtt > 0 && x.rtt > 2 * G.min_rtt));
      r.delay = r.bad && delay;
      r.loss = r.bad && loss;
      r.healthy = x.backlogged && !r.bad;
      delay_bad += r.delay ? 1 : 0;
      if (r.delay && r.severe) shared_severe = true;
      total_rate += rate;
      any_fresh = true;
      any_healthy = any_healthy || r.healthy;
      G.last = x;
    }
    const bool shared = delay_bad >= 2 && delay_bad * 2 >= backlogged;
    for (int g = 0; g < kGroups; ++g) {
      if (!live[g]) {
        (*edge)[g] = 0;
        continue;
      }
      Group& G = groups_[g];
      const Verdict& r = v[g];
      if (r.fresh) {
        // 共享瓶颈下的排队膨胀不记到单组头上；丢包型劣化仍算该组自身问题。
        const bool edge_bad = r.bad && !(shared && r.delay && !r.loss);
        EdgeObs obs;
        obs.at = s[g].at;
        obs.ceiling = ceiling[g];
        obs.rate = r.rate;
        obs.bad = edge_bad;
        obs.severe = edge_bad && r.severe;
        obs.healthy = r.healthy && !shared;
        obs.cooldown = std::max<std::uint64_t>(2000000, 4 * r.rtt);
        G.limit.Observe(obs);
      }
      (*edge)[g] = G.limit.Allow(ceiling[g]);
    }
    access_.Touch(now, backlogged > 0);
    if (any_fresh) {
      EdgeObs obs;
      obs.at = now;
      obs.ceiling = demand;
      obs.rate = total_rate;
      obs.bad = shared;
      obs.severe = shared && shared_severe;
      obs.healthy = any_healthy && !shared;
      obs.cooldown = 2000000;
      access_.Observe(obs);
    }
    *access = access_.Allow(demand);
    shared_ = shared;
  }

  bool Shared() const { return shared_; }
  const EdgeLimit& GroupLimit(int g) const { return groups_[g].limit; }
  const EdgeLimit& Access() const { return access_; }

 private:
  static std::uint64_t Rate(std::uint64_t bytes, std::uint64_t us) {
    return static_cast<std::uint64_t>(static_cast<__uint128_t>(bytes) * 1000000 / us);
  }
  struct Group {
    EdgeSample last;
    EdgeLimit limit;
    std::uint64_t min_rtt = 0;
    bool init = false;
  };
  std::array<Group, kGroups> groups_{};
  EdgeLimit access_;
  bool shared_ = false;
};

}  // namespace hy2m
}  // namespace pcli
