#include "net/tcpmesh_engine.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <list>
#include <set>

namespace pcli {
namespace tcpmesh {

namespace {

constexpr std::size_t kKiB = 1024u;
constexpr std::size_t kMiB = 1024u * 1024u;

constexpr std::uint64_t kMinInflightCap = 256u * kKiB;
constexpr std::uint64_t kMaxInflightCap = 8u * kMiB;
constexpr std::uint64_t kSubflowAckByteThresh = 128u * kKiB;
constexpr std::uint64_t kSubflowAckTimeUs = 25000ULL;
constexpr std::uint64_t kSubflowPingInitRetryUs = 1000000ULL;
constexpr std::uint64_t kSubflowPingActiveUs = 5000000ULL;
constexpr std::uint64_t kSubflowPingIdleUs = 10000000ULL;
constexpr std::uint64_t kSubflowPingTrafficSuppressUs = 2000000ULL;
constexpr std::uint64_t kRxRateSubWindowUs = 50000ULL;
constexpr std::uint64_t kRxRateMinSampleUs = 5000ULL;
constexpr std::uint64_t kMinCtrlTimeoutUs = 300000ULL;
constexpr std::uint64_t kMaxProbeBackoffUs = 2000000ULL;
constexpr std::uint64_t kMaxRetxBackoffUs = 10000000ULL;
constexpr std::uint64_t kDrainTimeoutUs = 10000000ULL;
constexpr std::uint64_t kDrainGraceMinUs = 50000ULL;
constexpr std::size_t kChunkHeaderLen = 8u;
constexpr std::uint64_t kSlowHeadMinUs = 250000ULL;
constexpr std::uint64_t kNoUpPathTimeoutUs = 5000000ULL;
constexpr std::uint64_t kStripeThreshBytes = 256u * kKiB;
constexpr std::size_t kMinWinUpdateBytes = 32u * kKiB;
constexpr std::uint64_t kMinRateForEatBps = 256u * kKiB;
constexpr std::uint64_t kCooldownUs = 4000000ULL;
constexpr std::uint64_t kReinjectWinUs = 10000000ULL;
constexpr std::uint32_t kMaxClientStreamId = 0x7FFFFC00u;

inline bool IsValidRole(std::uint8_t role) {
  return role == kRoleUp || role == kRoleDown || role == kRoleBidir;
}

inline bool IsEvenStreamId(std::uint32_t id) {
  return id >= 2u && (id & 1u) == 0u;
}

inline std::uint64_t ClampU64(std::uint64_t v, std::uint64_t lo, std::uint64_t hi) {
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

struct RetxChunk {
  std::uint64_t offset;
  std::vector<std::uint8_t> data;
  std::uint32_t sent_subflow_id;
  std::uint32_t reinject_subflow_id;
  std::uint64_t sent_us;
  bool fast_reinjected;
  bool needs_reinject;

  RetxChunk()
      : offset(0),
        sent_subflow_id(0),
        reinject_subflow_id(0),
        sent_us(0),
        fast_reinjected(false),
        needs_reinject(false) {}
};

struct StreamRec {
  std::uint32_t stream_id;
  StreamLifecycle state;
  bool failed;
  bool peer_fin;
  bool peer_fin_known;
  std::uint64_t peer_final_offset;

  bool local_fin_requested;
  bool local_fin_acked;
  bool fin_sent;
  bool fin_needs_resend;
  std::uint64_t local_final_offset;
  std::uint32_t fin_sent_subflow_id;
  std::uint64_t fin_sent_us;
  std::uint64_t fin_backoff_us;

  // OPEN 元数据与重发状态（客户端用）
  std::uint8_t open_flags_mode;
  AddrPort target;
  std::uint32_t init_win_sent;
  bool open_needs_resend;
  std::uint32_t open_sent_subflow_id;
  std::uint64_t open_sent_us;
  std::uint64_t open_backoff_us;

  // RST_SENT_WAIT_ACK 状态
  std::uint8_t rst_code;
  bool rst_needs_resend;
  std::uint32_t rst_sent_subflow_id;
  std::uint64_t rst_sent_us;
  std::uint64_t rst_backoff_us;

  // 接收侧账本（I1 RX_Pool）
  std::uint64_t app_read_offset;
  std::uint64_t rcv_next_offset;
  std::uint64_t advertised_max_offset;
  std::size_t rx_committed;
  std::uint64_t last_sent_adv_max;
  std::uint64_t last_sent_rcv_next;
  std::deque<std::vector<std::uint8_t> > rx_ordered;
  std::size_t rx_front_off;
  std::size_t rx_ordered_bytes;
  std::map<std::uint64_t, std::vector<std::uint8_t> > ooo_buf;

  // 发送侧账本（I1 TX_Pool）
  std::uint64_t peer_max_offset;
  std::uint64_t peer_rcv_next;
  std::uint64_t tx_sent_offset;
  std::uint64_t tx_read_offset;
  std::size_t tx_retained;
  std::deque<std::vector<std::uint8_t> > tx_queued;
  std::size_t tx_front_off;
  std::size_t tx_queued_bytes;
  std::deque<RetxChunk> retx_buf;
  std::uint32_t tx_chunk_count;

  // 调度与零窗 / 本地 TX 池耗尽探测计时器
  std::uint32_t pinned_subflow_id;
  bool striped;
  std::uint64_t tx_blocked_since_us;
  std::uint64_t zwp_since_us;
  std::uint64_t zwp_last_probe_us;
  std::uint64_t zwp_backoff_us;
  std::uint64_t tx_pool_stall_since_us;
  std::uint64_t tx_pool_stall_last_probe_us;
  std::uint64_t tx_pool_stall_backoff_us;

  StreamRec()
      : stream_id(0),
        state(kStreamOpening),
        failed(false),
        peer_fin(false),
        peer_fin_known(false),
        peer_final_offset(0),
        local_fin_requested(false),
        local_fin_acked(false),
        fin_sent(false),
        fin_needs_resend(false),
        local_final_offset(0),
        fin_sent_subflow_id(0),
        fin_sent_us(0),
        fin_backoff_us(0),
        open_flags_mode(0),
        init_win_sent(0),
        open_needs_resend(false),
        open_sent_subflow_id(0),
        open_sent_us(0),
        open_backoff_us(0),
        rst_code(0),
        rst_needs_resend(false),
        rst_sent_subflow_id(0),
        rst_sent_us(0),
        rst_backoff_us(0),
        app_read_offset(0),
        rcv_next_offset(0),
        advertised_max_offset(0),
        rx_committed(0),
        last_sent_adv_max(0),
        last_sent_rcv_next(0),
        rx_front_off(0),
        rx_ordered_bytes(0),
        peer_max_offset(0),
        peer_rcv_next(0),
        tx_sent_offset(0),
        tx_read_offset(0),
        tx_retained(0),
        tx_front_off(0),
        tx_queued_bytes(0),
        tx_chunk_count(0),
        pinned_subflow_id(0),
        striped(false),
        tx_blocked_since_us(0),
        zwp_since_us(0),
        zwp_last_probe_us(0),
        zwp_backoff_us(0),
        tx_pool_stall_since_us(0),
        tx_pool_stall_last_probe_us(0),
        tx_pool_stall_backoff_us(0) {}
};

struct ClosedStreamRecord {
  std::uint32_t stream_id;
  std::uint64_t closed_us;
  bool peer_fin_done;
  std::uint64_t peer_final_offset;
  bool reset_closed;
  std::list<std::uint32_t>::iterator order_it;

  ClosedStreamRecord()
      : stream_id(0),
        closed_us(0),
        peer_fin_done(false),
        peer_final_offset(0),
        reset_closed(false) {}
};

}  // namespace

// ======================== 配置与结构体构造 ========================

MemoryBudget::MemoryBudget()
    : l1_rx_max(16u * kMiB),
      l1_rx_init(512u * kKiB),
      l1_rx_floor(64u * kKiB),
      l1_tx_max(4u * kMiB),
      l2_rx_cap(36u * kMiB),
      l2_tx_cap(12u * kMiB),
      l3_rx_cap(48u * kMiB),
      l3_tx_cap(16u * kMiB),
      max_streams(1024u) {}

MemoryBudget MemoryBudget::RouterDefault() {
  return MemoryBudget();
}

MemoryBudget MemoryBudget::CpeDefault() {
  MemoryBudget b;
  b.l1_rx_max = 2u * kMiB;
  b.l1_rx_init = 256u * kKiB;
  b.l1_rx_floor = 64u * kKiB;
  b.l1_tx_max = 512u * kKiB;
  b.l2_rx_cap = 9u * kMiB;
  b.l2_tx_cap = 3u * kMiB;
  b.l3_rx_cap = 12u * kMiB;
  b.l3_tx_cap = 4u * kMiB;
  b.max_streams = 128u;
  return b;
}

EngineConfig::EngineConfig()
    : is_hub(false),
      session_id(0),
      max_chunk(kMaxChunkSize),
      stripe_auto(true),
      stripe_force(false),
      failover_up(true),
      enable_stream_padding(true),
      grace_timeout_us(5000000ULL),
      gap_expire_us(60000000ULL),
      fin_ack_guard_us(5000000ULL),
      tombstone_ttl_us(60000000ULL),
      max_stream_records(kMaxStreamRecords),
      budget(MemoryBudget::RouterDefault()) {}

SubflowState::SubflowState()
    : subflow_id(0),
      role(kRoleBidir),
      relay_group(0),
      lifecycle(kSubflowActive),
      local_writable(true),
      tx_bytes_sent(0),
      acked_rx_bytes(0),
      rx_bytes_total(0),
      last_ack_sent_bytes(0),
      last_ack_sent_us(0),
      rx_rate_win_start_us(0),
      rx_rate_win_bytes(0),
      prev_rate_win_bytes(0),
      prev_rate_win_us(0),
      last_rx_us(0),
      last_ack_rx_us(0),
      rx_rate_bps(0),
      e2e_srtt_us(0),
      e2e_min_rtt_us(0),
      e2e_rate_bps(0),
      e2e_inflight_cap(kMinInflightCap),
      capped_since_us(0),
      last_probe_us(0),
      probe_backoff_us(0),
      last_ping_us(0),
      next_ping_us(0),
      last_data_tx_us(0),
      last_data_rx_us(0),
      drain_started_us(0),
      reinject_win_start_us(0),
      reinject_count(0),
      cooldown_until_us(0) {}

// ======================== SessionEngine::Impl ========================

struct SessionEngine::Impl {
  EngineConfig cfg_;

  std::map<std::uint32_t, SubflowState> subflows_;
  bool in_grace_;
  std::uint64_t grace_started_us_;
  bool session_failed_;
  std::uint64_t no_up_path_since_us_;

  // 流表与有界墓碑（I2）
  std::unordered_map<std::uint32_t, StreamRec> active_streams_;
  std::unordered_map<std::uint32_t, ClosedStreamRecord> closed_tombstones_;
  std::list<std::uint32_t> tombstone_order_;

  // 客户端 ID 窗口
  std::uint32_t next_client_id_;
  std::set<std::uint32_t> unacked_open_ids_;

  // Hub 安全水位与固定 128B 环形位图
  std::uint32_t open_watermark_;
  std::uint8_t rejected_ahead_[128];
  std::map<std::uint32_t, std::uint64_t> ahead_obs_us_;

  // 双向总内存硬预算账本（I1）
  std::size_t rx_pool_used_;
  std::size_t tx_pool_used_;

  // 优先级输出队列（控制帧优先）与事件队列
  std::deque<OutFrame> ctrl_out_frames_;
  std::deque<OutFrame> data_out_frames_;
  std::deque<InboundOpenEvent> inbound_opens_;
  std::deque<InboundUdpEvent> inbound_udps_;
  std::vector<std::uint32_t> subflows_to_close_;

  // 轻量级每引擎 xorshift64 伪随机状态（数据热路径零系统调用开销）
  std::uint64_t rng_state_;

  explicit Impl(const EngineConfig& cfg)
      : cfg_(cfg),
        in_grace_(false),
        grace_started_us_(0),
        session_failed_(false),
        no_up_path_since_us_(0),
        next_client_id_(2u),
        open_watermark_(0),
        rx_pool_used_(0),
        tx_pool_used_(0),
        rng_state_(cfg.session_id ^ 0x9e3779b97f4a7c15ULL ^
                   (cfg.is_hub ? 0xbf58476d1ce4e5b9ULL : 0ULL)) {
    std::memset(rejected_ahead_, 0, sizeof(rejected_ahead_));
    if (rng_state_ == 0) rng_state_ = 0x9e3779b97f4a7c15ULL;
    if (cfg_.max_chunk < kMinMaxChunk) cfg_.max_chunk = kMinMaxChunk;
    if (cfg_.max_chunk > kMaxChunkSize) cfg_.max_chunk = kMaxChunkSize;
    if (cfg_.max_stream_records == 0) cfg_.max_stream_records = kMaxStreamRecords;
  }

  std::uint64_t NextRand() {
    std::uint64_t x = rng_state_;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state_ = x;
    return x;
  }

  std::uint16_t ComputeStreamHeadPadLen(const StreamRec& s,
                                        std::uint64_t offset,
                                        const std::vector<std::uint8_t>& data) {
    if (!cfg_.enable_stream_padding) return 0;
    if (s.tx_chunk_count >= 4u && offset >= 4096u) return 0;
    const bool is_inner_tls =
        (data.size() >= 2u && data[0] == 0x16u && data[1] == 0x03u);
    const std::size_t target_sz =
        512u + static_cast<std::size_t>(NextRand() % 3585ULL);
    std::size_t pad = 0;
    if (data.size() < target_sz) {
      pad = target_sz - data.size();
    } else if (is_inner_tls && data.size() < 4096u) {
      const std::size_t span =
          std::min<std::size_t>(256u, 4096u - data.size());
      pad = 16u + static_cast<std::size_t>(NextRand() % span);
    }
    if (pad == 0) return 0;
    if (pad > kMaxPadChunk) pad = kMaxPadChunk;
    const std::size_t base_len = kChunkHeaderLen + data.size() + 2u;
    if (base_len >= kMaxPayloadChunkPadded) return 0;
    const std::size_t max_avail = kMaxPayloadChunkPadded - base_len;
    if (pad > max_avail) pad = max_avail;
    return static_cast<std::uint16_t>(pad);
  }

  std::uint64_t ScheduleNextPingUs(const SubflowState& sf,
                                   std::uint64_t now_us) {
    std::uint64_t base = kSubflowPingIdleUs;
    if (sf.e2e_srtt_us == 0) {
      base = kSubflowPingInitRetryUs;
    } else {
      const bool recent_rx =
          (sf.last_data_rx_us > 0 &&
           now_us <= sf.last_data_rx_us + kSubflowPingTrafficSuppressUs);
      const bool recent_tx =
          (sf.last_data_tx_us > 0 &&
           now_us <= sf.last_data_tx_us + kSubflowPingTrafficSuppressUs);
      if (recent_rx || recent_tx) {
        base = kSubflowPingActiveUs;
      }
    }
    const std::uint64_t factor_pct = 70ULL + (NextRand() % 61ULL);
    return now_us + (base * factor_pct) / 100ULL;
  }

  bool SubflowHasUnackedData(std::uint32_t sf_id) const {
    for (std::unordered_map<std::uint32_t, StreamRec>::const_iterator it =
             active_streams_.begin();
         it != active_streams_.end(); ++it) {
      const std::deque<RetxChunk>& buf = it->second.retx_buf;
      for (std::size_t i = 0; i < buf.size(); ++i) {
        if (buf[i].sent_subflow_id == sf_id ||
            buf[i].reinject_subflow_id == sf_id) {
          return true;
        }
      }
    }
    return false;
  }

  std::uint64_t DrainGraceUs() const {
    return std::max<std::uint64_t>(2ULL * MinCtrlRttUs(), kDrainGraceMinUs);
  }

  // ---------- 基础查询与预算辅助 ----------

  std::size_t EffectiveRxCap() const {
    return std::min(cfg_.budget.l2_rx_cap, cfg_.budget.l3_rx_cap);
  }

  std::size_t EffectiveTxCap() const {
    return std::min(cfg_.budget.l2_tx_cap, cfg_.budget.l3_tx_cap);
  }

  std::size_t WinUpdateThresh() const {
    std::size_t quarter = cfg_.budget.l1_rx_init / 4u;
    return (quarter > kMinWinUpdateBytes) ? quarter : kMinWinUpdateBytes;
  }

  std::uint32_t OldestUnackedOpenId() const {
    if (unacked_open_ids_.empty()) return next_client_id_;
    return *unacked_open_ids_.begin();
  }

  void MarkOpenObserved(std::uint32_t id) {
    unacked_open_ids_.erase(id);
  }

  std::size_t ActiveSubflowCount() const {
    std::size_t cnt = 0;
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      if (it->second.lifecycle == kSubflowActive) ++cnt;
    }
    return cnt;
  }

  bool HasActiveUpSubflow() const {
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      if (it->second.lifecycle == kSubflowActive &&
          (it->second.role == kRoleUp || it->second.role == kRoleBidir)) {
        return true;
      }
    }
    return false;
  }

  void RefreshNoUpPathTimer(std::uint64_t now_us) {
    if (HasActiveUpSubflow() || ActiveSubflowCount() == 0) {
      no_up_path_since_us_ = 0;
    } else if (no_up_path_since_us_ == 0) {
      no_up_path_since_us_ = now_us;
    }
  }

  std::uint64_t MinCtrlRttUs() const {
    std::uint64_t best = 0;
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      if (it->second.lifecycle != kSubflowActive) continue;
      if (it->second.e2e_srtt_us == 0) continue;
      if (best == 0 || it->second.e2e_srtt_us < best) {
        best = it->second.e2e_srtt_us;
      }
    }
    return best;
  }

  std::uint64_t CtrlTimeoutUs() const {
    std::uint64_t rtt = MinCtrlRttUs();
    std::uint64_t two_rtt = rtt * 2ULL;
    return (two_rtt > kMinCtrlTimeoutUs) ? two_rtt : kMinCtrlTimeoutUs;
  }

  void UpdateSubflowCap(SubflowState* sf) {
    if (sf->e2e_rate_bps == 0 || sf->e2e_srtt_us == 0) {
      sf->e2e_inflight_cap = kMinInflightCap;
      return;
    }
    double bdp = 1.5 * static_cast<double>(sf->e2e_rate_bps) *
                 (static_cast<double>(sf->e2e_srtt_us) / 1000000.0);
    std::uint64_t raw = (bdp > static_cast<double>(kMaxInflightCap))
                            ? kMaxInflightCap
                            : static_cast<std::uint64_t>(bdp);
    sf->e2e_inflight_cap = ClampU64(raw, kMinInflightCap, kMaxInflightCap);
  }

  void QueueSubflowClose(std::uint32_t sf_id) {
    for (std::size_t i = 0; i < subflows_to_close_.size(); ++i) {
      if (subflows_to_close_[i] == sf_id) return;
    }
    subflows_to_close_.push_back(sf_id);
  }

  // ---------- 环形位图 rejected_ahead_ 与安全水位（I2） ----------

  bool IsInAheadWindow(std::uint32_t id) const {
    return IsEvenStreamId(id) && id > open_watermark_ &&
           (id - open_watermark_) <= kMaxOpenWindowSpan;
  }

  bool IsRejectedAhead(std::uint32_t id) const {
    if (!IsInAheadWindow(id)) return false;
    std::uint32_t bit = (id >> 1) & 1023u;
    return (rejected_ahead_[bit >> 3] & (1u << (bit & 7u))) != 0;
  }

  void SetRejectedAhead(std::uint32_t id, std::uint64_t now_us) {
    if (!IsInAheadWindow(id)) return;
    std::uint32_t bit = (id >> 1) & 1023u;
    rejected_ahead_[bit >> 3] |= static_cast<std::uint8_t>(1u << (bit & 7u));
    if (ahead_obs_us_.find(id) == ahead_obs_us_.end()) {
      ahead_obs_us_[id] = now_us;
    }
  }

  void ClearRejectedBit(std::uint32_t id) {
    std::uint32_t bit = (id >> 1) & 1023u;
    rejected_ahead_[bit >> 3] &= static_cast<std::uint8_t>(~(1u << (bit & 7u)));
  }

  bool FindGapFirstAheadUs(std::uint32_t gap_id, std::uint64_t* earliest_out) const {
    std::map<std::uint32_t, std::uint64_t>::const_iterator it =
        ahead_obs_us_.upper_bound(gap_id);
    if (it == ahead_obs_us_.end()) return false;
    std::uint64_t best = it->second;
    for (++it; it != ahead_obs_us_.end(); ++it) {
      if (it->second < best) best = it->second;
    }
    *earliest_out = best;
    return true;
  }

  void AdvanceWatermark(std::uint64_t now_us) {
    if (!cfg_.is_hub) return;
    for (;;) {
      if (open_watermark_ >= 0xFFFFFFFEu) break;
      std::uint32_t next_id = open_watermark_ + 2u;
      bool seen = (active_streams_.find(next_id) != active_streams_.end()) ||
                  (closed_tombstones_.find(next_id) != closed_tombstones_.end()) ||
                  IsRejectedAhead(next_id);
      if (seen) {
        ClearRejectedBit(next_id);
        open_watermark_ = next_id;
        ahead_obs_us_.erase(next_id);
        continue;
      }
      // 真正未见首次 OPEN 缺口：检查是否存在更大 ID 观测已超 t_gap_expire
      std::uint64_t earliest_ahead = 0;
      if (FindGapFirstAheadUs(next_id, &earliest_ahead) &&
          now_us >= earliest_ahead &&
          (now_us - earliest_ahead) >= cfg_.gap_expire_us) {
        ClearRejectedBit(next_id);
        open_watermark_ = next_id;
        continue;
      }
      break;
    }
  }

  // ---------- 墓碑插入与有界回收（I2） ----------

  void EvictTombstones(std::uint64_t now_us, bool under_pressure) {
    if (cfg_.is_hub) AdvanceWatermark(now_us);
    std::list<std::uint32_t>::iterator it = tombstone_order_.begin();
    while (it != tombstone_order_.end()) {
      std::unordered_map<std::uint32_t, ClosedStreamRecord>::iterator rec_it =
          closed_tombstones_.find(*it);
      if (rec_it == closed_tombstones_.end()) {
        it = tombstone_order_.erase(it);
        continue;
      }
      const ClosedStreamRecord& rec = rec_it->second;
      std::uint64_t age = (now_us >= rec.closed_us) ? (now_us - rec.closed_us) : 0;
      bool full = (active_streams_.size() + closed_tombstones_.size()) >=
                  cfg_.max_stream_records;
      if (cfg_.is_hub && rec.stream_id > open_watermark_) {
        if (age < cfg_.fin_ack_guard_us) break;
        ++it;
        continue;
      }
      bool expire_normal = (age >= cfg_.tombstone_ttl_us);
      bool expire_press = under_pressure && full && (age >= cfg_.fin_ack_guard_us);
      if (expire_normal || expire_press) {
        it = tombstone_order_.erase(it);
        closed_tombstones_.erase(rec_it);
        continue;
      }
      if (!under_pressure && age < cfg_.tombstone_ttl_us) break;
      if (age < cfg_.fin_ack_guard_us) break;
      ++it;
    }
  }

  void ReleaseStreamCredits(StreamRec* s) {
    if (s->rx_committed > 0) {
      if (rx_pool_used_ >= s->rx_committed) {
        rx_pool_used_ -= s->rx_committed;
      } else {
        rx_pool_used_ = 0;
      }
      s->rx_committed = 0;
    }
    if (s->tx_retained > 0) {
      if (tx_pool_used_ >= s->tx_retained) {
        tx_pool_used_ -= s->tx_retained;
      } else {
        tx_pool_used_ = 0;
      }
      s->tx_retained = 0;
    }
    s->rx_ordered.clear();
    s->rx_front_off = 0;
    s->rx_ordered_bytes = 0;
    s->ooo_buf.clear();
    s->tx_queued.clear();
    s->tx_front_off = 0;
    s->tx_queued_bytes = 0;
    s->retx_buf.clear();
  }

  void MoveActiveToTombstone(std::uint32_t id, std::uint64_t now_us,
                             bool peer_fin_done, std::uint64_t peer_final_off,
                             bool reset_closed) {
    std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
        active_streams_.find(id);
    if (ait != active_streams_.end()) {
      ReleaseStreamCredits(&ait->second);
      active_streams_.erase(ait);
    }
    // 客户端极端短流保护：绝不突破 max_stream_records
    if (!cfg_.is_hub &&
        (active_streams_.size() + closed_tombstones_.size()) >=
            cfg_.max_stream_records) {
      EvictTombstones(now_us, true);
      if (!tombstone_order_.empty() &&
          (active_streams_.size() + closed_tombstones_.size()) >=
              cfg_.max_stream_records) {
        std::uint32_t old_id = tombstone_order_.front();
        tombstone_order_.pop_front();
        closed_tombstones_.erase(old_id);
      }
    }
    std::unordered_map<std::uint32_t, ClosedStreamRecord>::iterator cit =
        closed_tombstones_.find(id);
    if (cit != closed_tombstones_.end()) {
      tombstone_order_.erase(cit->second.order_it);
      closed_tombstones_.erase(cit);
    }
    ClosedStreamRecord rec;
    rec.stream_id = id;
    rec.closed_us = now_us;
    rec.peer_fin_done = peer_fin_done;
    rec.peer_final_offset = peer_final_off;
    rec.reset_closed = reset_closed;
    tombstone_order_.push_back(id);
    rec.order_it = tombstone_order_.end();
    --rec.order_it;
    closed_tombstones_[id] = rec;
  }

  // ---------- 帧发送与子流选择（I3） ----------

  std::uint32_t PickControlSubflow(std::uint32_t prefer_id) const {
    if (prefer_id != 0) {
      std::map<std::uint32_t, SubflowState>::const_iterator it =
          subflows_.find(prefer_id);
      if (it != subflows_.end() && it->second.lifecycle == kSubflowActive &&
          it->second.local_writable) {
        return prefer_id;
      }
    }
    std::uint32_t best_active = 0;
    std::uint64_t best_rtt = std::numeric_limits<std::uint64_t>::max();
    std::uint32_t fallback_active = 0;
    std::uint32_t fallback_drain = 0;
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      const SubflowState& sf = it->second;
      if (sf.lifecycle == kSubflowActive) {
        if (fallback_active == 0) fallback_active = sf.subflow_id;
        if (sf.local_writable) {
          std::uint64_t r = (sf.e2e_srtt_us > 0) ? sf.e2e_srtt_us : 50000ULL;
          if (best_active == 0 || r < best_rtt) {
            best_active = sf.subflow_id;
            best_rtt = r;
          }
        }
      } else if (sf.lifecycle == kSubflowDraining && fallback_drain == 0) {
        fallback_drain = sf.subflow_id;
      }
    }
    if (best_active != 0) return best_active;
    if (fallback_active != 0) return fallback_active;
    return fallback_drain;
  }

  bool IsSubflowFailedOrMissing(std::uint32_t sf_id) const {
    if (sf_id == 0) return true;
    std::map<std::uint32_t, SubflowState>::const_iterator it =
        subflows_.find(sf_id);
    return it == subflows_.end() || it->second.lifecycle == kSubflowFailed;
  }

  std::uint64_t ComputeEffectiveRxRateBps(const SubflowState& sf,
                                          std::uint64_t now_us) const {
    std::uint64_t cur_us =
        (sf.rx_rate_win_start_us != 0 && now_us > sf.rx_rate_win_start_us)
            ? (now_us - sf.rx_rate_win_start_us)
            : 0;
    std::uint64_t total_us = sf.prev_rate_win_us + cur_us;
    std::uint64_t total_bytes = sf.prev_rate_win_bytes + sf.rx_rate_win_bytes;
    if (total_us == 0 || total_bytes < 1024u) return sf.rx_rate_bps;
    if (total_us >= kRxRateMinSampleUs || total_bytes >= kSubflowAckByteThresh) {
      if (total_bytes <=
          (std::numeric_limits<std::uint64_t>::max() / 1000000ULL)) {
        return (total_bytes * 1000000ULL) / total_us;
      }
      return static_cast<std::uint64_t>(
          (static_cast<double>(total_bytes) * 1000000.0) /
          static_cast<double>(total_us));
    }
    return sf.rx_rate_bps;
  }

  bool IsSubflowRoleCompatibleForData(const SubflowState& sf) const {
    if (sf.lifecycle != kSubflowActive) return false;
    if (cfg_.is_hub) {
      return sf.role == kRoleDown || sf.role == kRoleBidir;
    }
    if (sf.role == kRoleUp || sf.role == kRoleBidir) return true;
    return cfg_.failover_up && !HasActiveUpSubflow();
  }

  bool IsSubflowEligibleForData(const SubflowState& sf) const {
    if (!sf.local_writable || !IsSubflowRoleCompatibleForData(sf)) return false;
    if (cfg_.is_hub) {
      std::uint64_t inflight =
          (sf.tx_bytes_sent > sf.acked_rx_bytes)
              ? (sf.tx_bytes_sent - sf.acked_rx_bytes)
              : 0;
      return inflight < sf.e2e_inflight_cap;
    }
    return true;
  }

  std::size_t HealthyDataRelayGroupCount() const {
    std::set<std::uint8_t> groups;
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      if (IsSubflowRoleCompatibleForData(it->second)) {
        groups.insert(it->second.relay_group);
      }
    }
    return groups.size();
  }

  std::uint64_t ClientSubflowInflight(const StreamRec& s,
                                      std::uint32_t sf_id) const {
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < s.retx_buf.size(); ++i) {
      const RetxChunk& rc = s.retx_buf[i];
      if (!rc.needs_reinject &&
          (rc.sent_subflow_id == sf_id || rc.reinject_subflow_id == sf_id)) {
        sum += static_cast<std::uint64_t>(rc.data.size());
      }
    }
    return sum;
  }

  std::uint32_t PickDataSubflow(const StreamRec& s, std::size_t chunk_len,
                                std::uint64_t now_us,
                                std::uint32_t exclude_sf) const {
    if (exclude_sf == 0 && !s.striped && s.pinned_subflow_id != 0) {
      std::map<std::uint32_t, SubflowState>::const_iterator pit =
          subflows_.find(s.pinned_subflow_id);
      if (pit != subflows_.end() && IsSubflowEligibleForData(pit->second)) {
        if (now_us >= pit->second.cooldown_until_us) {
          return pit->first;
        }
        bool has_other = false;
        for (std::map<std::uint32_t, SubflowState>::const_iterator it =
                 subflows_.begin();
             it != subflows_.end(); ++it) {
          if (it->first != pit->first && IsSubflowEligibleForData(it->second)) {
            has_other = true;
            break;
          }
        }
        if (!has_other) return pit->first;
      }
    }

    bool has_exclude_group = false;
    std::uint8_t exclude_group = 0;
    if (exclude_sf != 0) {
      std::map<std::uint32_t, SubflowState>::const_iterator eit =
          subflows_.find(exclude_sf);
      if (eit != subflows_.end()) {
        has_exclude_group = true;
        exclude_group = eit->second.relay_group;
      }
    }

    std::uint64_t cold_start_rate = kMinRateForEatBps;
    std::uint64_t min_capped_eat = std::numeric_limits<std::uint64_t>::max();
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      const SubflowState& sf = it->second;
      if (!IsSubflowRoleCompatibleForData(sf)) continue;
      if (sf.e2e_rate_bps > cold_start_rate) {
        cold_start_rate = sf.e2e_rate_bps;
      }
      if (cfg_.is_hub && exclude_sf == 0 && sf.local_writable &&
          sf.e2e_rate_bps > 0 && now_us >= sf.cooldown_until_us) {
        std::uint64_t inflight =
            (sf.tx_bytes_sent > sf.acked_rx_bytes)
                ? (sf.tx_bytes_sent - sf.acked_rx_bytes)
                : 0;
        if (inflight >= sf.e2e_inflight_cap) {
          std::uint64_t r = (sf.e2e_rate_bps > kMinRateForEatBps)
                                ? sf.e2e_rate_bps
                                : kMinRateForEatBps;
          std::size_t sf_chunk = std::min(chunk_len, AdaptiveChunkLimit(sf.subflow_id));
          std::uint64_t eat =
              (sf.e2e_srtt_us / 2ULL) +
              ((inflight + static_cast<std::uint64_t>(sf_chunk)) * 1000000ULL) / r;
          if (eat < min_capped_eat) min_capped_eat = eat;
        }
      }
    }

    std::uint32_t best_diff_grp = 0;
    std::uint64_t best_diff_eat = std::numeric_limits<std::uint64_t>::max();
    std::uint32_t best_any = 0;
    std::uint64_t best_any_eat = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t best_any_inflight = 0;
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      const SubflowState& sf = it->second;
      if (sf.subflow_id == exclude_sf) continue;
      if (!IsSubflowEligibleForData(sf)) continue;
      std::uint64_t rate =
          (sf.e2e_rate_bps == 0)
              ? cold_start_rate
              : ((sf.e2e_rate_bps > kMinRateForEatBps) ? sf.e2e_rate_bps
                                                       : kMinRateForEatBps);
      std::uint64_t inflight = 0;
      if (cfg_.is_hub) {
        inflight = (sf.tx_bytes_sent > sf.acked_rx_bytes)
                       ? (sf.tx_bytes_sent - sf.acked_rx_bytes)
                       : 0;
      } else {
        inflight = ClientSubflowInflight(s, sf.subflow_id);
      }
      std::size_t sf_chunk =
          cfg_.is_hub ? std::min(chunk_len, AdaptiveChunkLimit(sf.subflow_id))
                      : chunk_len;
      std::uint64_t eat =
          (sf.e2e_srtt_us / 2ULL) +
          ((inflight + static_cast<std::uint64_t>(sf_chunk)) * 1000000ULL) / rate;
      if (now_us < sf.cooldown_until_us) eat += 1000000ULL;
      if (has_exclude_group && sf.relay_group != exclude_group) {
        if (best_diff_grp == 0 || eat < best_diff_eat) {
          best_diff_grp = sf.subflow_id;
          best_diff_eat = eat;
        }
      }
      if (best_any == 0 || eat < best_any_eat) {
        best_any = sf.subflow_id;
        best_any_eat = eat;
        best_any_inflight = inflight;
      }
    }
    if (has_exclude_group && best_diff_grp != 0) return best_diff_grp;
    if (cfg_.is_hub && exclude_sf == 0 && best_any != 0 &&
        best_any_inflight > 0 && min_capped_eat != std::numeric_limits<std::uint64_t>::max() &&
        best_any_eat > min_capped_eat) {
      return 0;
    }
    return best_any;
  }

  std::uint32_t PickHubUdpSubflow() const {
    std::uint32_t best_w = 0;
    std::uint64_t best_rtt = std::numeric_limits<std::uint64_t>::max();
    std::uint32_t fallback = 0;
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      const SubflowState& sf = it->second;
      if (sf.lifecycle != kSubflowActive) continue;
      if (sf.role != kRoleDown && sf.role != kRoleBidir) continue;
      if (fallback == 0) fallback = sf.subflow_id;
      if (sf.local_writable) {
        std::uint64_t r = (sf.e2e_srtt_us > 0) ? sf.e2e_srtt_us : 50000ULL;
        if (best_w == 0 || r < best_rtt) {
          best_w = sf.subflow_id;
          best_rtt = r;
        }
      }
    }
    if (best_w != 0) return best_w;
    if (fallback != 0) return fallback;
    return PickControlSubflow(0);
  }

  std::uint32_t PickOpenSubflow() const {
    std::uint32_t best = 0;
    for (std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      const SubflowState& sf = it->second;
      if (sf.lifecycle != kSubflowActive) continue;
      if (sf.role == kRoleUp || sf.role == kRoleBidir) {
        if (sf.local_writable) return sf.subflow_id;
        if (best == 0) best = sf.subflow_id;
      }
    }
    if (best != 0) return best;
    if (cfg_.failover_up) return PickControlSubflow(0);
    return 0;
  }

  bool EmitEncodedFrame(std::uint32_t sf_id, std::uint8_t frame_type,
                        std::uint32_t stream_id, bool is_control,
                        const std::vector<std::uint8_t>& bytes) {
    if (sf_id == 0 || bytes.empty()) return false;
    std::map<std::uint32_t, SubflowState>::iterator it = subflows_.find(sf_id);
    if (it == subflows_.end() || it->second.lifecycle == kSubflowFailed) {
      return false;
    }
    it->second.tx_bytes_sent += static_cast<std::uint64_t>(bytes.size());
    OutFrame out;
    out.subflow_id = sf_id;
    out.frame_type = frame_type;
    out.stream_id = stream_id;
    out.is_control = is_control;
    out.bytes = bytes;
    if (is_control) {
      ctrl_out_frames_.push_back(out);
    } else {
      data_out_frames_.push_back(out);
    }
    return true;
  }

  bool EmitDataFrame(std::uint32_t sf_id, std::uint8_t frame_type,
                     std::uint32_t stream_id,
                     const std::vector<std::uint8_t>& bytes,
                     std::uint64_t now_us) {
    if (!EmitEncodedFrame(sf_id, frame_type, stream_id, false, bytes)) {
      return false;
    }
    std::map<std::uint32_t, SubflowState>::iterator it = subflows_.find(sf_id);
    if (it != subflows_.end()) {
      it->second.last_data_tx_us = now_us;
    }
    return true;
  }

  void EmitStreamWin(StreamRec* s, std::uint32_t prefer_sf) {
    std::uint32_t sf_id = PickControlSubflow(prefer_sf);
    if (sf_id == 0) return;
    StreamWinFrame f;
    f.stream_id = s->stream_id;
    f.max_offset = s->advertised_max_offset;
    f.rcv_next_offset = s->rcv_next_offset;
    std::vector<std::uint8_t> raw;
    if (EncodeStreamWin(f, &raw)) {
      if (EmitEncodedFrame(sf_id, kFrameStreamWin, s->stream_id, true, raw)) {
        s->last_sent_adv_max = s->advertised_max_offset;
        s->last_sent_rcv_next = s->rcv_next_offset;
      }
    }
  }

  void EmitSubflowAck(SubflowState* acked_sf, std::uint32_t prefer_sf,
                      std::uint64_t now_us) {
    std::uint32_t sf_id = PickControlSubflow(prefer_sf);
    if (sf_id == 0) return;
    std::uint64_t eff_rate = ComputeEffectiveRxRateBps(*acked_sf, now_us);
    acked_sf->rx_rate_bps = eff_rate;
    SubflowAckFrame f;
    f.acked_subflow_id = acked_sf->subflow_id;
    f.rx_bytes = acked_sf->rx_bytes_total;
    f.rx_rate_bps = eff_rate;
    std::vector<std::uint8_t> raw;
    if (EncodeSubflowAck(f, &raw)) {
      if (EmitEncodedFrame(sf_id, kFrameSubflowAck, 0, true, raw)) {
        acked_sf->last_ack_sent_bytes = acked_sf->rx_bytes_total;
        acked_sf->last_ack_sent_us = now_us;
      }
    }
  }

  void EmitStatelessRst(std::uint32_t stream_id, std::uint8_t code,
                        std::uint32_t prefer_sf) {
    std::uint32_t sf_id = PickControlSubflow(prefer_sf);
    if (sf_id == 0) return;
    StreamRstFrame f;
    f.stream_id = stream_id;
    f.code = code;
    std::vector<std::uint8_t> raw;
    if (EncodeStreamRst(f, &raw)) {
      EmitEncodedFrame(sf_id, kFrameStreamRst, stream_id, true, raw);
    }
  }

  void EmitRstAck(std::uint32_t stream_id, std::uint8_t code,
                  std::uint32_t prefer_sf) {
    std::uint32_t sf_id = PickControlSubflow(prefer_sf);
    if (sf_id == 0) return;
    StreamRstFrame f;
    f.stream_id = stream_id;
    f.code = code;
    std::vector<std::uint8_t> raw;
    if (EncodeStreamRstAck(f, &raw)) {
      EmitEncodedFrame(sf_id, kFrameStreamRstAck, stream_id, true, raw);
    }
  }

  void EmitFinAck(std::uint32_t stream_id, std::uint64_t final_offset,
                  std::uint32_t prefer_sf) {
    std::uint32_t sf_id = PickControlSubflow(prefer_sf);
    if (sf_id == 0) return;
    StreamFinFrame f;
    f.stream_id = stream_id;
    f.final_offset = final_offset;
    std::vector<std::uint8_t> raw;
    if (EncodeStreamFinAck(f, &raw)) {
      EmitEncodedFrame(sf_id, kFrameStreamFinAck, stream_id, true, raw);
    }
  }

  void EmitControlSnapshots(std::uint64_t now_us, std::uint32_t prefer_sf) {
    if (ActiveSubflowCount() == 0) return;
    for (std::unordered_map<std::uint32_t, StreamRec>::iterator it =
             active_streams_.begin();
         it != active_streams_.end(); ++it) {
      StreamRec& s = it->second;
      if (s.state == kStreamOpening || s.state == kStreamRstSentWaitAck ||
          s.state == kStreamClosed) {
        continue;
      }
      EmitStreamWin(&s, prefer_sf);
    }
    if (!cfg_.is_hub) {
      for (std::map<std::uint32_t, SubflowState>::iterator it = subflows_.begin();
           it != subflows_.end(); ++it) {
        if (it->second.lifecycle == kSubflowFailed) continue;
        if (it->second.rx_bytes_total > 0) {
          EmitSubflowAck(&it->second, prefer_sf, now_us);
        }
      }
    }
  }

  void SendStreamOpenFrame(StreamRec* s, std::uint64_t now_us) {
    std::uint32_t sf_id = PickOpenSubflow();
    if (sf_id == 0) {
      s->open_needs_resend = true;
      return;
    }
    StreamOpenFrame f;
    f.stream_id = s->stream_id;
    f.flags_mode = s->open_flags_mode;
    f.target = s->target;
    f.init_win = s->init_win_sent;
    std::vector<std::uint8_t> raw;
    if (EncodeStreamOpen(f, &raw) &&
        EmitEncodedFrame(sf_id, kFrameStreamOpen, s->stream_id, true, raw)) {
      s->open_needs_resend = false;
      s->open_sent_subflow_id = sf_id;
      s->open_sent_us = now_us;
      std::uint64_t base = CtrlTimeoutUs();
      if (s->open_backoff_us == 0) {
        s->open_backoff_us = base;
      } else {
        s->open_backoff_us = std::min<std::uint64_t>(
            std::max<std::uint64_t>(s->open_backoff_us * 2u, base),
            kMaxRetxBackoffUs);
      }
    }
  }

  void SendStreamFinFrame(StreamRec* s, std::uint64_t now_us) {
    std::uint32_t sf_id = PickControlSubflow(0);
    if (sf_id == 0) {
      s->fin_needs_resend = true;
      return;
    }
    StreamFinFrame f;
    f.stream_id = s->stream_id;
    f.final_offset = s->local_final_offset;
    std::vector<std::uint8_t> raw;
    if (EncodeStreamFin(f, &raw) &&
        EmitEncodedFrame(sf_id, kFrameStreamFin, s->stream_id, true, raw)) {
      s->fin_sent = true;
      s->fin_needs_resend = false;
      s->fin_sent_subflow_id = sf_id;
      s->fin_sent_us = now_us;
      std::uint64_t base = CtrlTimeoutUs();
      if (s->fin_backoff_us == 0) {
        s->fin_backoff_us = base;
      } else {
        s->fin_backoff_us = std::min<std::uint64_t>(
            std::max<std::uint64_t>(s->fin_backoff_us * 2u, base),
            kMaxRetxBackoffUs);
      }
    }
  }

  void SendStreamRstFrame(StreamRec* s, std::uint64_t now_us) {
    std::uint32_t sf_id = PickControlSubflow(0);
    if (sf_id == 0) {
      s->rst_needs_resend = true;
      return;
    }
    StreamRstFrame f;
    f.stream_id = s->stream_id;
    f.code = s->rst_code;
    std::vector<std::uint8_t> raw;
    if (EncodeStreamRst(f, &raw) &&
        EmitEncodedFrame(sf_id, kFrameStreamRst, s->stream_id, true, raw)) {
      s->rst_needs_resend = false;
      s->rst_sent_subflow_id = sf_id;
      s->rst_sent_us = now_us;
      std::uint64_t base = CtrlTimeoutUs();
      if (s->rst_backoff_us == 0) {
        s->rst_backoff_us = base;
      } else {
        s->rst_backoff_us = std::min<std::uint64_t>(
            std::max<std::uint64_t>(s->rst_backoff_us * 2u, base),
            kMaxRetxBackoffUs);
      }
    }
  }

  void ResetStreamInternal(StreamRec* s, std::uint8_t code,
                           std::uint64_t now_us) {
    if (s->state == kStreamRstSentWaitAck || s->state == kStreamClosed) return;
    ReleaseStreamCredits(s);
    s->state = kStreamRstSentWaitAck;
    s->failed = true;
    s->rst_code = code;
    s->rst_backoff_us = 0;
    s->rst_needs_resend = true;
    SendStreamRstFrame(s, now_us);
  }

  void FailSessionFatal(std::uint64_t now_us) {
    session_failed_ = true;
    in_grace_ = false;
    for (std::map<std::uint32_t, SubflowState>::iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      if (it->second.lifecycle != kSubflowFailed) {
        it->second.lifecycle = kSubflowFailed;
        it->second.local_writable = false;
        QueueSubflowClose(it->first);
      }
    }
    std::vector<std::uint32_t> ids;
    ids.reserve(active_streams_.size());
    for (std::unordered_map<std::uint32_t, StreamRec>::iterator it =
             active_streams_.begin();
         it != active_streams_.end(); ++it) {
      ids.push_back(it->first);
    }
    for (std::size_t i = 0; i < ids.size(); ++i) {
      MoveActiveToTombstone(ids[i], now_us, false, 0, true);
    }
  }

  // ---------- 接收数据有序/乱序合并与窗口增长（I1） ----------

  void AppendOrderedBytes(StreamRec* s, const std::uint8_t* data, std::size_t len) {
    if (len == 0) return;
    s->rx_ordered.push_back(std::vector<std::uint8_t>(data, data + len));
    s->rx_ordered_bytes += len;
  }

  void MergeContiguousOoo(StreamRec* s) {
    while (!s->ooo_buf.empty()) {
      std::map<std::uint64_t, std::vector<std::uint8_t> >::iterator it =
          s->ooo_buf.begin();
      if (it->first > s->rcv_next_offset) break;
      std::uint64_t blk_end =
          it->first + static_cast<std::uint64_t>(it->second.size());
      if (blk_end > s->rcv_next_offset) {
        std::size_t skip =
            static_cast<std::size_t>(s->rcv_next_offset - it->first);
        std::size_t take = it->second.size() - skip;
        AppendOrderedBytes(s, &it->second[skip], take);
        s->rcv_next_offset = blk_end;
      }
      s->ooo_buf.erase(it);
    }
  }

  void InsertOooBlock(StreamRec* s, std::uint64_t off,
                      const std::uint8_t* data, std::size_t len) {
    if (len == 0) return;
    std::uint64_t new_end = off + static_cast<std::uint64_t>(len);
    std::map<std::uint64_t, std::vector<std::uint8_t> >::iterator it =
        s->ooo_buf.upper_bound(off);
    std::map<std::uint64_t, std::vector<std::uint8_t> >::iterator cur =
        s->ooo_buf.end();

    if (it != s->ooo_buf.begin()) {
      std::map<std::uint64_t, std::vector<std::uint8_t> >::iterator prev = it;
      --prev;
      std::uint64_t prev_end =
          prev->first + static_cast<std::uint64_t>(prev->second.size());
      if (prev_end >= off) {
        if (new_end > prev_end) {
          std::size_t skip = static_cast<std::size_t>(prev_end - off);
          prev->second.insert(prev->second.end(), data + skip, data + len);
        }
        cur = prev;
      }
    }
    if (cur == s->ooo_buf.end()) {
      std::vector<std::uint8_t> blk(data, data + len);
      cur = s->ooo_buf.insert(std::make_pair(off, blk)).first;
    }

    // 合并后续重叠或相邻块
    std::map<std::uint64_t, std::vector<std::uint8_t> >::iterator nxt = cur;
    ++nxt;
    while (nxt != s->ooo_buf.end()) {
      std::uint64_t cur_end =
          cur->first + static_cast<std::uint64_t>(cur->second.size());
      if (nxt->first > cur_end) break;
      std::uint64_t nxt_end =
          nxt->first + static_cast<std::uint64_t>(nxt->second.size());
      if (nxt_end > cur_end) {
        std::size_t skip = static_cast<std::size_t>(cur_end - nxt->first);
        cur->second.insert(cur->second.end(),
                           nxt->second.begin() + static_cast<std::ptrdiff_t>(skip),
                           nxt->second.end());
      }
      s->ooo_buf.erase(nxt++);
    }
  }

  void TryFinishClosedStream(StreamRec* s, std::uint64_t now_us) {
    if (s->local_fin_acked && s->peer_fin && s->rx_ordered_bytes == 0) {
      std::uint32_t id = s->stream_id;
      std::uint64_t pfin = s->peer_final_offset;
      MoveActiveToTombstone(id, now_us, true, pfin, false);
    }
  }

  std::uint64_t OooMaxEnd(const StreamRec& s) const {
    if (s.ooo_buf.empty()) return 0;
    std::map<std::uint64_t, std::vector<std::uint8_t> >::const_reverse_iterator
        rit = s.ooo_buf.rbegin();
    return rit->first + static_cast<std::uint64_t>(rit->second.size());
  }

  void TryDeliverPeerFin(StreamRec* s, std::uint32_t prefer_sf,
                         std::uint64_t now_us) {
    if (!s->peer_fin_known || s->peer_fin) return;
    if (s->state == kStreamOpening) return;
    if (s->rcv_next_offset != s->peer_final_offset) return;
    s->peer_fin = true;
    if (!s->local_fin_requested && s->state != kStreamRstSentWaitAck) {
      s->state = kStreamPeerFinRecv;
    }
    EmitFinAck(s->stream_id, s->peer_final_offset, prefer_sf);
    TryFinishClosedStream(s, now_us);
  }

  void TryGrowRxWindow(StreamRec* s, bool force_on_zero_win,
                       std::uint32_t prefer_sf) {
    if (s->state == kStreamOpening || s->state == kStreamRstSentWaitAck ||
        s->state == kStreamClosed || s->peer_fin) {
      return;
    }
    std::size_t rx_cap = EffectiveRxCap();
    std::size_t pool_avail =
        (rx_cap > rx_pool_used_) ? (rx_cap - rx_pool_used_) : 0;
    std::size_t n_act = std::max<std::size_t>(1u, active_streams_.size());
    std::size_t fair_cap =
        std::max<std::size_t>(cfg_.budget.l1_rx_init, rx_cap / n_act);
    std::size_t target_max =
        std::min<std::size_t>(cfg_.budget.l1_rx_max, fair_cap);
    std::uint64_t flow_cap64 =
        static_cast<std::uint64_t>(cfg_.budget.l1_rx_init) + s->app_read_offset;
    std::size_t flow_cap =
        (flow_cap64 > static_cast<std::uint64_t>(target_max))
            ? target_max
            : static_cast<std::size_t>(flow_cap64);

    std::size_t can_grow = 0;
    if (s->rx_committed < flow_cap && pool_avail > 0) {
      std::size_t need = flow_cap - s->rx_committed;
      can_grow = std::min(pool_avail, need);
      if (s->rx_committed >= cfg_.budget.l1_rx_init) {
        std::size_t step_cap =
            std::max<std::size_t>(cfg_.budget.l1_rx_init, s->rx_committed);
        if (can_grow > step_cap) can_grow = step_cap;
      }
    }
    std::size_t thresh = WinUpdateThresh();
    bool at_edge = (s->app_read_offset == s->advertised_max_offset);
    if (can_grow > 0 && (can_grow >= thresh || (at_edge && force_on_zero_win))) {
      s->advertised_max_offset += static_cast<std::uint64_t>(can_grow);
      s->rx_committed += can_grow;
      rx_pool_used_ += can_grow;
      EmitStreamWin(s, prefer_sf);
      return;
    }
    if (s->rcv_next_offset > s->last_sent_rcv_next &&
        ((s->rcv_next_offset - s->last_sent_rcv_next) >= thresh ||
         s->rcv_next_offset == s->advertised_max_offset)) {
      EmitStreamWin(s, prefer_sf);
    }
  }

  // ---------- 各帧处理器 ----------

  bool HandleSubflowAck(std::uint32_t subflow_id, const FrameHeader& hdr,
                        const std::uint8_t* payload, std::size_t payload_len,
                        std::uint64_t now_us) {
    SubflowAckFrame f;
    if (!DecodeSubflowAck(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    std::map<std::uint32_t, SubflowState>::iterator it =
        subflows_.find(f.acked_subflow_id);
    if (it == subflows_.end()) return true;
    SubflowState& target = it->second;
    if (f.rx_bytes > target.tx_bytes_sent) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    if (f.rx_bytes > target.acked_rx_bytes) {
      std::uint64_t delta_bytes = f.rx_bytes - target.acked_rx_bytes;
      std::uint64_t obs_rate = 0;
      if (target.last_ack_rx_us != 0 && now_us > target.last_ack_rx_us) {
        std::uint64_t dt = now_us - target.last_ack_rx_us;
        if (dt >= kRxRateMinSampleUs) {
          if (delta_bytes <=
              (std::numeric_limits<std::uint64_t>::max() / 1000000ULL)) {
            obs_rate = (delta_bytes * 1000000ULL) / dt;
          } else {
            obs_rate = static_cast<std::uint64_t>(
                (static_cast<double>(delta_bytes) * 1000000.0) /
                static_cast<double>(dt));
          }
        }
      }
      target.acked_rx_bytes = f.rx_bytes;
      if (delta_bytes >= 1024u) target.last_ack_rx_us = now_us;
      target.capped_since_us = 0;
      target.probe_backoff_us = 0;

      std::uint64_t sample_rate = 0;
      if (delta_bytes >= 1024u) {
        if (f.rx_rate_bps > 0) {
          sample_rate = f.rx_rate_bps;
        } else if (delta_bytes >= kSubflowAckByteThresh) {
          sample_rate = obs_rate;
        }
      }

      if (sample_rate > 0) {
        if (target.e2e_rate_bps == 0) {
          target.e2e_rate_bps = sample_rate;
        } else if (sample_rate < target.e2e_rate_bps) {
          if (sample_rate < (target.e2e_rate_bps / 2ULL)) {
            target.e2e_rate_bps = sample_rate;
          } else {
            target.e2e_rate_bps =
                (target.e2e_rate_bps + 3ULL * sample_rate) / 4ULL;
          }
        } else {
          target.e2e_rate_bps = (target.e2e_rate_bps + sample_rate) / 2ULL;
        }
      }
      UpdateSubflowCap(&target);
    } else if (f.rx_bytes == target.acked_rx_bytes &&
               target.e2e_rate_bps > 0 &&
               f.rx_rate_bps < target.e2e_rate_bps) {
      if (f.rx_rate_bps < (target.e2e_rate_bps / 2ULL)) {
        target.e2e_rate_bps = f.rx_rate_bps;
      } else {
        target.e2e_rate_bps =
            (target.e2e_rate_bps + 3ULL * f.rx_rate_bps) / 4ULL;
      }
      UpdateSubflowCap(&target);
    }
    return true;
  }

  bool HandleSubflowPing(std::uint32_t subflow_id, const FrameHeader& hdr,
                         const std::uint8_t* payload, std::size_t payload_len,
                         std::uint64_t now_us) {
    SubflowPingFrame f;
    if (!DecodeSubflowPing(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    std::vector<std::uint8_t> raw;
    if (EncodeSubflowPong(f.tx_us, &raw)) {
      std::uint32_t out_sf = 0;
      std::map<std::uint32_t, SubflowState>::const_iterator it =
          subflows_.find(subflow_id);
      if (it != subflows_.end() && it->second.lifecycle != kSubflowFailed) {
        out_sf = subflow_id;
      } else {
        out_sf = PickControlSubflow(subflow_id);
      }
      EmitEncodedFrame(out_sf, kFrameSubflowPong, 0, true, raw);
    }
    if (f.req_ack_snapshot) {
      EmitControlSnapshots(now_us, subflow_id);
    }
    return true;
  }

  bool HandleSubflowPong(std::uint32_t subflow_id, const FrameHeader& hdr,
                         const std::uint8_t* payload, std::size_t payload_len,
                         std::uint64_t now_us) {
    std::uint64_t tx_us = 0;
    if (!DecodeSubflowPong(hdr, payload, payload_len, &tx_us)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    std::map<std::uint32_t, SubflowState>::iterator it = subflows_.find(subflow_id);
    if (it != subflows_.end() && now_us >= tx_us) {
      std::uint64_t sample = now_us - tx_us;
      SubflowState& sf = it->second;
      const bool was_unmeasured = (sf.e2e_srtt_us == 0);
      if (was_unmeasured) {
        sf.e2e_srtt_us = sample;
        sf.e2e_min_rtt_us = sample;
      } else {
        sf.e2e_srtt_us = (7ULL * sf.e2e_srtt_us + sample) / 8ULL;
        if (sample < sf.e2e_min_rtt_us) sf.e2e_min_rtt_us = sample;
      }
      UpdateSubflowCap(&sf);
      if (was_unmeasured) {
        sf.next_ping_us = ScheduleNextPingUs(sf, now_us);
      }
    }
    return true;
  }

  bool HandleStreamOpen(std::uint32_t subflow_id, const FrameHeader& hdr,
                        const std::uint8_t* payload, std::size_t payload_len,
                        std::uint64_t now_us) {
    if (!cfg_.is_hub) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    StreamOpenFrame f;
    if (!DecodeStreamOpen(hdr, payload, payload_len, &f) ||
        !IsEvenStreamId(f.stream_id)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    AdvanceWatermark(now_us);
    const std::uint32_t id = f.stream_id;

    // 1) 命中 active_streams：绝不二次拨号
    std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
        active_streams_.find(id);
    if (ait != active_streams_.end()) {
      StreamRec& s = ait->second;
      if (s.state == kStreamRstSentWaitAck) {
        EmitStatelessRst(id, s.rst_code, subflow_id);
      } else if (s.state != kStreamOpening) {
        StreamOpenOkFrame ok;
        ok.stream_id = id;
        ok.status = 0;
        ok.init_win = s.init_win_sent;
        std::vector<std::uint8_t> raw;
        if (EncodeStreamOpenOk(ok, &raw)) {
          EmitEncodedFrame(PickControlSubflow(subflow_id), kFrameStreamOpenOk,
                           id, true, raw);
        }
      }
      return true;
    }

    // 2) 命中 closed_tombstones / <= open_watermark / rejected_ahead
    if (closed_tombstones_.find(id) != closed_tombstones_.end() ||
        id <= open_watermark_ || IsRejectedAhead(id)) {
      EmitStatelessRst(id, kRstStreamClosed, subflow_id);
      return true;
    }

    // 3) 越窗：会话级协议违规
    if ((id - open_watermark_) > kMaxOpenWindowSpan) {
      FailSessionFatal(now_us);
      return false;
    }

    // 4) 尝试回收后仍满：终态无状态拒绝
    EvictTombstones(now_us, true);
    if ((active_streams_.size() + closed_tombstones_.size()) >=
            cfg_.max_stream_records ||
        active_streams_.size() >= cfg_.budget.max_streams) {
      SetRejectedAhead(id, now_us);
      AdvanceWatermark(now_us);
      EmitStatelessRst(id, kRstTombstoneFull, subflow_id);
      return true;
    }

    // 5) 合法新偶数 ID：预留槽位并抛出唯一一次拨号事件
    StreamRec s;
    s.stream_id = id;
    s.state = kStreamOpening;
    s.open_flags_mode = f.flags_mode;
    s.target = f.target;
    s.peer_max_offset = static_cast<std::uint64_t>(f.init_win);
    s.pinned_subflow_id = subflow_id;
    active_streams_[id] = s;
    if (id > open_watermark_ && ahead_obs_us_.find(id) == ahead_obs_us_.end()) {
      ahead_obs_us_[id] = now_us;
    }
    AdvanceWatermark(now_us);

    InboundOpenEvent ev;
    ev.stream_id = id;
    ev.flags_mode = f.flags_mode;
    ev.target = f.target;
    ev.init_win = f.init_win;
    inbound_opens_.push_back(ev);
    return true;
  }

  bool HandleStreamOpenOk(std::uint32_t subflow_id, const FrameHeader& hdr,
                          const std::uint8_t* payload, std::size_t payload_len,
                          std::uint64_t now_us) {
    if (cfg_.is_hub) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    StreamOpenOkFrame f;
    if (!DecodeStreamOpenOk(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    MarkOpenObserved(f.stream_id);
    std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
        active_streams_.find(f.stream_id);
    if (ait == active_streams_.end()) return true;
    StreamRec& s = ait->second;
    // F15(d)：本地已取消进入 RST_SENT_WAIT_ACK 的流绝不复活
    if (s.state == kStreamRstSentWaitAck) return true;
    if (s.state == kStreamOpening) {
      if (f.status == 0) {
        s.state = kStreamOpenPinned;
        s.open_needs_resend = false;
        s.open_sent_subflow_id = 0;
        if (static_cast<std::uint64_t>(f.init_win) > s.peer_max_offset) {
          s.peer_max_offset = static_cast<std::uint64_t>(f.init_win);
        }
        if (s.local_fin_requested) {
          s.state = kStreamFinSentWaitAck;
          if (!s.fin_sent && s.tx_sent_offset == s.local_final_offset) {
            SendStreamFinFrame(&s, now_us);
          }
        }
        if (s.peer_fin_known) {
          TryDeliverPeerFin(&s, subflow_id, now_us);
        }
      } else {
        MoveActiveToTombstone(f.stream_id, now_us, false, 0, true);
      }
      return true;
    }
    if (f.status == 0 &&
        static_cast<std::uint64_t>(f.init_win) > s.peer_max_offset) {
      s.peer_max_offset = static_cast<std::uint64_t>(f.init_win);
    }
    return true;
  }

  bool HandleStreamChunk(std::uint32_t subflow_id, const FrameHeader& hdr,
                         const std::uint8_t* payload, std::size_t payload_len,
                         std::uint64_t now_us) {
    StreamChunkFrame f;
    if (!DecodeStreamChunk(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
        active_streams_.find(f.stream_id);
    if (ait == active_streams_.end()) return true;
    StreamRec& s = ait->second;
    if (s.state == kStreamRstSentWaitAck || s.state == kStreamClosed) return true;

    // 越窗校验（防 uint64 溢出）
    if (f.offset > s.advertised_max_offset ||
        static_cast<std::uint64_t>(f.data_len) >
            (s.advertised_max_offset - f.offset)) {
      ResetStreamInternal(&s, kRstFlowControl, now_us);
      return true;
    }
    std::uint64_t chunk_end = f.offset + static_cast<std::uint64_t>(f.data_len);
    if (s.peer_fin_known && chunk_end > s.peer_final_offset) {
      ResetStreamInternal(&s, kRstFlowControl, now_us);
      return true;
    }

    bool rcv_advanced = false;
    if (f.data_len > 0 && chunk_end > s.rcv_next_offset) {
      if (f.offset <= s.rcv_next_offset) {
        std::size_t skip =
            static_cast<std::size_t>(s.rcv_next_offset - f.offset);
        std::size_t take = f.data_len - skip;
        AppendOrderedBytes(&s, f.data + skip, take);
        s.rcv_next_offset = chunk_end;
        MergeContiguousOoo(&s);
        rcv_advanced = true;
      } else {
        InsertOooBlock(&s, f.offset, f.data, f.data_len);
      }
    }

    if (f.fin) {
      if (s.peer_fin_known && s.peer_final_offset != chunk_end) {
        ResetStreamInternal(&s, kRstFlowControl, now_us);
        return true;
      }
      if (chunk_end < s.rcv_next_offset ||
          (!s.ooo_buf.empty() && OooMaxEnd(s) > chunk_end)) {
        ResetStreamInternal(&s, kRstFlowControl, now_us);
        return true;
      }
      s.peer_fin_known = true;
      s.peer_final_offset = chunk_end;
    }

    if (s.peer_fin_known) {
      TryDeliverPeerFin(&s, subflow_id, now_us);
      if (active_streams_.find(f.stream_id) == active_streams_.end()) {
        return true;
      }
    }
    if (rcv_advanced) {
      std::size_t thresh = WinUpdateThresh();
      if ((s.rcv_next_offset - s.last_sent_rcv_next) >= thresh ||
          s.rcv_next_offset == s.advertised_max_offset) {
        EmitStreamWin(&s, subflow_id);
      }
    }
    return true;
  }

  void AdvancePeerRcvNext(StreamRec* s, std::uint64_t new_rcv) {
    if (new_rcv <= s->peer_rcv_next) return;
    std::uint64_t acked = new_rcv - s->peer_rcv_next;
    s->peer_rcv_next = new_rcv;
    s->tx_pool_stall_since_us = 0;
    s->tx_pool_stall_last_probe_us = 0;
    s->tx_pool_stall_backoff_us = 0;

    std::size_t refund = static_cast<std::size_t>(acked);
    if (s->tx_retained >= refund) {
      s->tx_retained -= refund;
    } else {
      refund = s->tx_retained;
      s->tx_retained = 0;
    }
    if (tx_pool_used_ >= refund) {
      tx_pool_used_ -= refund;
    } else {
      tx_pool_used_ = 0;
    }

    while (!s->retx_buf.empty()) {
      RetxChunk& front = s->retx_buf.front();
      std::uint64_t end =
          front.offset + static_cast<std::uint64_t>(front.data.size());
      if (end <= new_rcv) {
        s->retx_buf.pop_front();
      } else if (front.offset < new_rcv) {
        std::size_t trim = static_cast<std::size_t>(new_rcv - front.offset);
        front.data.erase(front.data.begin(),
                         front.data.begin() + static_cast<std::ptrdiff_t>(trim));
        front.offset = new_rcv;
        break;
      } else {
        break;
      }
    }
  }

  bool HandleStreamWin(std::uint32_t subflow_id, const FrameHeader& hdr,
                       const std::uint8_t* payload, std::size_t payload_len) {
    StreamWinFrame f;
    if (!DecodeStreamWin(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
        active_streams_.find(f.stream_id);
    if (ait == active_streams_.end()) return true;
    StreamRec& s = ait->second;
    if (s.state == kStreamRstSentWaitAck || s.state == kStreamClosed) return true;

    if (!ValidateStreamWin(f, s.tx_sent_offset)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    if (f.max_offset > s.peer_max_offset) {
      s.peer_max_offset = f.max_offset;
      s.tx_blocked_since_us = 0;
      s.zwp_since_us = 0;
      s.zwp_last_probe_us = 0;
      s.zwp_backoff_us = 0;
    }
    if (f.rcv_next_offset > s.peer_rcv_next) {
      AdvancePeerRcvNext(&s, f.rcv_next_offset);
    }
    return true;
  }

  bool HandleStreamFin(std::uint32_t subflow_id, const FrameHeader& hdr,
                       const std::uint8_t* payload, std::size_t payload_len,
                       std::uint64_t now_us) {
    StreamFinFrame f;
    if (!DecodeStreamFin(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
        active_streams_.find(f.stream_id);
    if (ait != active_streams_.end()) {
      StreamRec& s = ait->second;
      if (s.state == kStreamRstSentWaitAck) {
        EmitStatelessRst(s.stream_id, s.rst_code, subflow_id);
        return true;
      }
      if (s.peer_fin) {
        if (f.final_offset == s.peer_final_offset) {
          EmitFinAck(s.stream_id, s.peer_final_offset, subflow_id);
        } else {
          ResetStreamInternal(&s, kRstFlowControl, now_us);
        }
        return true;
      }
      if (f.final_offset < s.rcv_next_offset ||
          f.final_offset > s.advertised_max_offset) {
        ResetStreamInternal(&s, kRstFlowControl, now_us);
        return true;
      }
      if (!s.ooo_buf.empty() && OooMaxEnd(s) > f.final_offset) {
        ResetStreamInternal(&s, kRstFlowControl, now_us);
        return true;
      }
      if (s.peer_fin_known && s.peer_final_offset != f.final_offset) {
        ResetStreamInternal(&s, kRstFlowControl, now_us);
        return true;
      }
      s.peer_fin_known = true;
      s.peer_final_offset = f.final_offset;
      TryDeliverPeerFin(&s, subflow_id, now_us);
      return true;
    }

    std::unordered_map<std::uint32_t, ClosedStreamRecord>::iterator cit =
        closed_tombstones_.find(f.stream_id);
    if (cit != closed_tombstones_.end() && cit->second.peer_fin_done &&
        !cit->second.reset_closed &&
        f.final_offset == cit->second.peer_final_offset) {
      EmitFinAck(f.stream_id, cit->second.peer_final_offset, subflow_id);
      return true;
    }
    EmitStatelessRst(f.stream_id, kRstStreamClosed, subflow_id);
    return true;
  }

  bool HandleStreamFinAck(std::uint32_t subflow_id, const FrameHeader& hdr,
                          const std::uint8_t* payload, std::size_t payload_len,
                          std::uint64_t now_us) {
    StreamFinFrame f;
    if (!DecodeStreamFinAck(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
        active_streams_.find(f.stream_id);
    if (ait == active_streams_.end()) return true;
    StreamRec& s = ait->second;
    if (!s.local_fin_requested || !s.fin_sent ||
        s.local_final_offset > s.tx_sent_offset ||
        f.final_offset != s.local_final_offset) {
      return true;
    }
    s.local_fin_acked = true;
    s.fin_needs_resend = false;
    if (s.local_final_offset > s.peer_rcv_next) {
      AdvancePeerRcvNext(&s, s.local_final_offset);
    }
    TryFinishClosedStream(&s, now_us);
    return true;
  }

  bool HandleStreamRst(std::uint32_t subflow_id, const FrameHeader& hdr,
                       const std::uint8_t* payload, std::size_t payload_len,
                       std::uint64_t now_us) {
    StreamRstFrame f;
    if (!DecodeStreamRst(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    const std::uint32_t id = f.stream_id;

    if (cfg_.is_hub) {
      if (!IsEvenStreamId(id)) {
        QueueSubflowClose(subflow_id);
        return false;
      }
      AdvanceWatermark(now_us);
      // 1) 已建流
      if (active_streams_.find(id) != active_streams_.end()) {
        MoveActiveToTombstone(id, now_us, false, 0, true);
        EmitRstAck(id, f.code, subflow_id);
        return true;
      }
      // 2) 已拒绝 / 已关闭 / 已退休
      if (closed_tombstones_.find(id) != closed_tombstones_.end() ||
          id <= open_watermark_ || IsRejectedAhead(id)) {
        EmitRstAck(id, f.code, subflow_id);
        return true;
      }
      // 4) 越窗：会话级协议违规
      if ((id - open_watermark_) > kMaxOpenWindowSpan) {
        FailSessionFatal(now_us);
        return false;
      }
      // 3) 窗口内未见：记入 rejected_ahead，0 槽位
      SetRejectedAhead(id, now_us);
      AdvanceWatermark(now_us);
      EmitRstAck(id, f.code, subflow_id);
      return true;
    }

    // Client 侧：收到拒绝型或重置型 STREAM_RST 均视为 Hub 观测回执
    MarkOpenObserved(id);
    if (active_streams_.find(id) != active_streams_.end()) {
      MoveActiveToTombstone(id, now_us, false, 0, true);
    }
    EmitRstAck(id, f.code, subflow_id);
    return true;
  }

  bool HandleStreamRstAck(std::uint32_t subflow_id, const FrameHeader& hdr,
                          const std::uint8_t* payload, std::size_t payload_len,
                          std::uint64_t now_us) {
    StreamRstFrame f;
    if (!DecodeStreamRstAck(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    if (!cfg_.is_hub) MarkOpenObserved(f.stream_id);
    std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
        active_streams_.find(f.stream_id);
    if (ait != active_streams_.end() &&
        ait->second.state == kStreamRstSentWaitAck) {
      MoveActiveToTombstone(f.stream_id, now_us, false, 0, true);
    }
    return true;
  }

  bool HandleUdpDg(std::uint32_t subflow_id, const FrameHeader& hdr,
                   const std::uint8_t* payload, std::size_t payload_len) {
    UdpDgFrame f;
    if (!DecodeUdpDg(hdr, payload, payload_len, &f)) {
      QueueSubflowClose(subflow_id);
      return false;
    }
    InboundUdpEvent ev;
    ev.sid = f.sid;
    ev.target = f.target;
    if (f.payload_len > 0 && f.payload != NULL) {
      ev.payload.assign(f.payload, f.payload + f.payload_len);
    }
    inbound_udps_.push_back(ev);
    return true;
  }

  // ---------- Pump 分步子逻辑 ----------

  void PumpSubflowPings(std::uint64_t now_us) {
    for (std::map<std::uint32_t, SubflowState>::iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      SubflowState& sf = it->second;
      if (sf.lifecycle != kSubflowActive) continue;
      if (sf.next_ping_us == 0 || now_us >= sf.next_ping_us) {
        std::vector<std::uint8_t> raw;
        if (EncodeSubflowPing(now_us, false, &raw) &&
            EmitEncodedFrame(sf.subflow_id, kFrameSubflowPing, 0, true, raw)) {
          sf.last_ping_us = now_us;
          sf.next_ping_us = ScheduleNextPingUs(sf, now_us);
        }
      }
    }
  }

  void PumpSubflowAcksAndDrains(std::uint64_t now_us) {
    const std::uint64_t drain_grace = DrainGraceUs();
    std::vector<std::uint32_t> expired_drains;
    for (std::map<std::uint32_t, SubflowState>::iterator it = subflows_.begin();
         it != subflows_.end(); ++it) {
      SubflowState& sf = it->second;
      if (sf.lifecycle == kSubflowFailed) continue;
      if (!cfg_.is_hub && sf.rx_bytes_total > sf.last_ack_sent_bytes &&
          now_us >= sf.last_ack_sent_us + kSubflowAckTimeUs) {
        EmitSubflowAck(&sf, sf.subflow_id, now_us);
      }
      if (sf.lifecycle == kSubflowDraining) {
        const bool hard_expired =
            (now_us >= sf.drain_started_us + kDrainTimeoutUs);
        const bool clean_drained =
            (!SubflowHasUnackedData(sf.subflow_id) &&
             now_us >= sf.drain_started_us + drain_grace);
        if (hard_expired || clean_drained) {
          expired_drains.push_back(sf.subflow_id);
        }
      }
    }
    for (std::size_t i = 0; i < expired_drains.size(); ++i) {
      QueueSubflowClose(expired_drains[i]);
      FailSubflowImpl(expired_drains[i], now_us);
    }
    PumpSubflowPings(now_us);
  }

  void PumpControlRetransmits(std::uint64_t now_us) {
    bool no_up_timeout =
        (!cfg_.is_hub && !cfg_.failover_up && no_up_path_since_us_ != 0 &&
         now_us >= no_up_path_since_us_ + kNoUpPathTimeoutUs);
    std::vector<std::uint32_t> no_up_fail_ids;

    for (std::unordered_map<std::uint32_t, StreamRec>::iterator it =
             active_streams_.begin();
         it != active_streams_.end(); ++it) {
      StreamRec& s = it->second;
      if (no_up_timeout && s.state != kStreamRstSentWaitAck &&
          s.state != kStreamClosed &&
          (s.state == kStreamOpening || s.tx_queued_bytes > 0 ||
           !s.retx_buf.empty() ||
           (s.local_fin_requested && !s.local_fin_acked))) {
        no_up_fail_ids.push_back(s.stream_id);
        continue;
      }
      if (!cfg_.is_hub && s.state == kStreamOpening) {
        std::uint64_t bo =
            (s.open_backoff_us > 0) ? s.open_backoff_us : CtrlTimeoutUs();
        if (s.open_needs_resend || now_us >= s.open_sent_us + bo) {
          SendStreamOpenFrame(&s, now_us);
        }
      } else if (s.state == kStreamRstSentWaitAck) {
        std::uint64_t bo =
            (s.rst_backoff_us > 0) ? s.rst_backoff_us : CtrlTimeoutUs();
        if (s.rst_needs_resend || now_us >= s.rst_sent_us + bo) {
          SendStreamRstFrame(&s, now_us);
        }
      } else if (s.local_fin_requested && !s.local_fin_acked && s.fin_sent) {
        std::uint64_t bo =
            (s.fin_backoff_us > 0) ? s.fin_backoff_us : CtrlTimeoutUs();
        if (s.fin_needs_resend || now_us >= s.fin_sent_us + bo) {
          SendStreamFinFrame(&s, now_us);
        }
      }
    }
    for (std::size_t i = 0; i < no_up_fail_ids.size(); ++i) {
      std::unordered_map<std::uint32_t, StreamRec>::iterator it =
          active_streams_.find(no_up_fail_ids[i]);
      if (it != active_streams_.end()) {
        ResetStreamInternal(&it->second, kRstNoUpPath, now_us);
      }
    }
  }

  void RecordSlowReinjectOnSubflow(std::uint32_t slow_sf_id,
                                   std::uint64_t now_us) {
    std::map<std::uint32_t, SubflowState>::iterator it = subflows_.find(slow_sf_id);
    if (it == subflows_.end()) return;
    SubflowState& sf = it->second;
    if (sf.reinject_win_start_us == 0 ||
        now_us >= sf.reinject_win_start_us + kReinjectWinUs) {
      sf.reinject_win_start_us = now_us;
      sf.reinject_count = 1u;
    } else {
      ++sf.reinject_count;
      if (sf.reinject_count >= 3u) {
        sf.cooldown_until_us = now_us + kCooldownUs;
      }
    }
  }

  std::size_t AdaptiveChunkLimit(std::uint32_t sf_id) const {
    std::map<std::uint32_t, SubflowState>::const_iterator it = subflows_.find(sf_id);
    if (it == subflows_.end() || it->second.e2e_rate_bps == 0) {
      return cfg_.max_chunk;
    }
    std::uint64_t target = (it->second.e2e_rate_bps * 4ULL) / 1000ULL;
    target = ClampU64(target, kMinMaxChunk, cfg_.max_chunk);
    return static_cast<std::size_t>(target);
  }

  void PeekTxQueuedBytes(const StreamRec& s, std::size_t count,
                         std::vector<std::uint8_t>* out) const {
    out->clear();
    out->reserve(count);
    std::size_t rem = count;
    std::size_t front_off = s.tx_front_off;
    for (std::size_t i = 0; rem > 0 && i < s.tx_queued.size(); ++i) {
      const std::vector<std::uint8_t>& blk = s.tx_queued[i];
      std::size_t avail = blk.size() - front_off;
      std::size_t take = (rem < avail) ? rem : avail;
      out->insert(out->end(),
                  blk.begin() + static_cast<std::ptrdiff_t>(front_off),
                  blk.begin() + static_cast<std::ptrdiff_t>(front_off + take));
      rem -= take;
      front_off = 0;
    }
  }

  void ConsumeTxQueuedBytes(StreamRec* s, std::size_t count) {
    std::size_t rem = count;
    while (rem > 0 && !s->tx_queued.empty()) {
      std::vector<std::uint8_t>& blk = s->tx_queued.front();
      std::size_t avail = blk.size() - s->tx_front_off;
      std::size_t take = (rem < avail) ? rem : avail;
      s->tx_front_off += take;
      s->tx_queued_bytes -= take;
      rem -= take;
      if (s->tx_front_off >= blk.size()) {
        s->tx_queued.pop_front();
        s->tx_front_off = 0;
      }
    }
  }

  bool EmitStreamChunk(StreamRec* s, std::uint32_t sf_id, const RetxChunk& rc,
                       bool reinject, std::uint64_t now_us) {
    StreamChunkFrame cf;
    cf.stream_id = s->stream_id;
    cf.offset = rc.offset;
    cf.data = rc.data.empty() ? NULL : &rc.data[0];
    cf.data_len = rc.data.size();
    cf.fin = false;
    cf.reinject = reinject;
    const std::uint16_t pad_len =
        reinject ? 0u : ComputeStreamHeadPadLen(*s, rc.offset, rc.data);
    std::vector<std::uint8_t> raw;
    if (!EncodeStreamChunk(cf, pad_len > 0, pad_len, &raw) ||
        !EmitDataFrame(sf_id, kFrameStreamChunk, s->stream_id, raw, now_us)) {
      return false;
    }
    if (!reinject) ++s->tx_chunk_count;
    return true;
  }

  void PumpStreamData(StreamRec* s, std::uint64_t now_us) {
    if (s->state != kStreamOpenPinned && s->state != kStreamOpenStriped &&
        s->state != kStreamFinSentWaitAck && s->state != kStreamPeerFinRecv) {
      return;
    }
    // 1) 断路重发未确认块
    for (std::size_t i = 0; i < s->retx_buf.size(); ++i) {
      RetxChunk& rc = s->retx_buf[i];
      if (!rc.needs_reinject) continue;
      std::uint32_t sf_id = PickDataSubflow(*s, rc.data.size(), now_us, 0);
      if (sf_id == 0) break;
      if (EmitStreamChunk(s, sf_id, rc, true, now_us)) {
        rc.needs_reinject = false;
        rc.sent_subflow_id = sf_id;
        rc.reinject_subflow_id = 0;
        rc.fast_reinjected = false;
        rc.sent_us = now_us;
      }
    }

    // 2) 检查自动升档 OPEN_PINNED -> OPEN_STRIPED
    if (s->state == kStreamOpenPinned) {
      std::size_t rx_cap = EffectiveRxCap();
      bool rx_headroom =
          (rx_cap == 0) ||
          (static_cast<std::uint64_t>(rx_pool_used_) * 100ULL <
           static_cast<std::uint64_t>(rx_cap) * 85ULL);
      if (cfg_.stripe_force ||
          (cfg_.stripe_auto && s->tx_sent_offset >= kStripeThreshBytes &&
           HealthyDataRelayGroupCount() >= 2u && rx_headroom)) {
        s->state = kStreamOpenStriped;
        s->striped = true;
      }
    }

    // 3) 派发新块
    while (s->tx_queued_bytes > 0 && s->tx_sent_offset < s->peer_max_offset) {
      std::uint64_t win_rem = s->peer_max_offset - s->tx_sent_offset;
      std::size_t max_send = std::min(
          s->tx_queued_bytes,
          static_cast<std::size_t>(
              std::min<std::uint64_t>(win_rem, cfg_.max_chunk)));
      std::uint32_t sf_id = PickDataSubflow(*s, max_send, now_us, 0);
      if (sf_id == 0) break;
      std::size_t limit = AdaptiveChunkLimit(sf_id);
      std::size_t chunk_len = std::min(max_send, limit);
      if (chunk_len == 0) break;

      RetxChunk rc;
      rc.offset = s->tx_sent_offset;
      PeekTxQueuedBytes(*s, chunk_len, &rc.data);
      if (rc.data.empty()) break;
      rc.sent_subflow_id = sf_id;
      rc.sent_us = now_us;

      if (!EmitStreamChunk(s, sf_id, rc, false, now_us)) break;
      ConsumeTxQueuedBytes(s, rc.data.size());
      if (s->pinned_subflow_id == 0) s->pinned_subflow_id = sf_id;
      s->tx_sent_offset += static_cast<std::uint64_t>(rc.data.size());
      s->retx_buf.push_back(rc);
    }

    // 4) 待发 FIN 在所有数据发完后立即发出
    if (s->local_fin_requested && !s->fin_sent &&
        s->tx_sent_offset == s->local_final_offset) {
      SendStreamFinFrame(s, now_us);
    }

    // 5) 前沿块 / 尾块慢路快补发
    if (!s->retx_buf.empty()) {
      RetxChunk& head = s->retx_buf.front();
      std::uint64_t slow_thresh =
          std::max<std::uint64_t>(2u * MinCtrlRttUs(), kSlowHeadMinUs);
      bool is_tail_or_head = (head.offset == s->peer_rcv_next);
      if (is_tail_or_head && !head.fast_reinjected && !head.needs_reinject &&
          now_us >= head.sent_us + slow_thresh) {
        std::uint32_t alt_sf =
            PickDataSubflow(*s, head.data.size(), now_us, head.sent_subflow_id);
        if (alt_sf != 0 && EmitStreamChunk(s, alt_sf, head, true, now_us)) {
          head.fast_reinjected = true;
          head.reinject_subflow_id = alt_sf;
          RecordSlowReinjectOnSubflow(head.sent_subflow_id, now_us);
        }
      }
    }
  }

  void PumpSnapshotProbes(std::uint64_t now_us) {
    if (ActiveSubflowCount() == 0) return;
    bool need_probe = false;
    std::uint32_t prefer_sf = 0;

    // 触发器 ①：Hub 下行子流触帽且无 SUBFLOW_ACK 推进超 T_probe
    if (cfg_.is_hub) {
      for (std::map<std::uint32_t, SubflowState>::iterator it = subflows_.begin();
           it != subflows_.end(); ++it) {
        SubflowState& sf = it->second;
        if (sf.lifecycle != kSubflowActive) continue;
        std::uint64_t inflight =
            (sf.tx_bytes_sent > sf.acked_rx_bytes)
                ? (sf.tx_bytes_sent - sf.acked_rx_bytes)
                : 0;
        if (inflight >= sf.e2e_inflight_cap) {
          std::uint64_t base =
              std::max<std::uint64_t>(2u * sf.e2e_srtt_us, kMinCtrlTimeoutUs);
          if (sf.capped_since_us == 0) {
            sf.capped_since_us = now_us;
            sf.probe_backoff_us = base;
          } else {
            std::uint64_t ref = (sf.last_probe_us >= sf.capped_since_us)
                                    ? sf.last_probe_us
                                    : sf.capped_since_us;
            std::uint64_t bo = (sf.probe_backoff_us > 0) ? sf.probe_backoff_us : base;
            if (now_us >= ref + bo) {
              need_probe = true;
              sf.last_probe_us = now_us;
              sf.probe_backoff_us =
                  std::min<std::uint64_t>(bo * 2u, kMaxProbeBackoffUs);
            }
          }
        } else {
          sf.capped_since_us = 0;
          sf.probe_backoff_us = 0;
        }
      }
    }

    // 触发器 ②（远端零窗停顿）与 ③（本地 TX 池耗尽且有未确认字节）
    const std::uint64_t t_zwp = CtrlTimeoutUs();
    const std::size_t tx_cap = EffectiveTxCap();
    for (std::unordered_map<std::uint32_t, StreamRec>::iterator it =
             active_streams_.begin();
         it != active_streams_.end(); ++it) {
      StreamRec& s = it->second;
      if (s.state == kStreamOpening || s.state == kStreamRstSentWaitAck ||
          s.state == kStreamClosed) {
        continue;
      }

      // ② 远端零窗停顿
      bool remote_zwp = !s.local_fin_requested &&
                        (s.tx_sent_offset >= s.peer_max_offset) &&
                        (s.peer_max_offset == 0 || s.tx_sent_offset > 0);
      if (remote_zwp) {
        if (s.zwp_since_us == 0) {
          s.zwp_since_us = now_us;
          s.zwp_backoff_us = t_zwp;
        } else {
          std::uint64_t ref = (s.zwp_last_probe_us >= s.zwp_since_us)
                                  ? s.zwp_last_probe_us
                                  : s.zwp_since_us;
          std::uint64_t bo = (s.zwp_backoff_us > 0) ? s.zwp_backoff_us : t_zwp;
          if (now_us >= ref + bo) {
            need_probe = true;
            s.zwp_last_probe_us = now_us;
            s.zwp_backoff_us =
                std::min<std::uint64_t>(bo * 2u, kMaxProbeBackoffUs);
          }
        }
      } else {
        s.zwp_since_us = 0;
        s.zwp_backoff_us = 0;
      }

      // ③ 本地 TX 池耗尽且有未确认字节（即使远端窗口仍很大）
      bool local_tx_full =
          (s.tx_sent_offset > s.peer_rcv_next) &&
          (s.tx_retained >= cfg_.budget.l1_tx_max || tx_pool_used_ >= tx_cap);
      if (local_tx_full) {
        if (s.tx_pool_stall_since_us == 0) {
          s.tx_pool_stall_since_us = now_us;
          s.tx_pool_stall_backoff_us = t_zwp;
        } else {
          std::uint64_t ref =
              (s.tx_pool_stall_last_probe_us >= s.tx_pool_stall_since_us)
                  ? s.tx_pool_stall_last_probe_us
                  : s.tx_pool_stall_since_us;
          std::uint64_t bo = (s.tx_pool_stall_backoff_us > 0)
                                 ? s.tx_pool_stall_backoff_us
                                 : t_zwp;
          if (now_us >= ref + bo) {
            need_probe = true;
            s.tx_pool_stall_last_probe_us = now_us;
            s.tx_pool_stall_backoff_us =
                std::min<std::uint64_t>(bo * 2u, kMaxProbeBackoffUs);
          }
        }
      } else {
        s.tx_pool_stall_since_us = 0;
        s.tx_pool_stall_backoff_us = 0;
      }
    }

    if (need_probe) {
      std::uint32_t sf_id = PickControlSubflow(prefer_sf);
      std::vector<std::uint8_t> raw;
      if (sf_id != 0 && EncodeSubflowPing(now_us, true, &raw)) {
        EmitEncodedFrame(sf_id, kFrameSubflowPing, 0, true, raw);
      }
    }
  }

  void FailSubflowImpl(std::uint32_t subflow_id, std::uint64_t now_us) {
    std::map<std::uint32_t, SubflowState>::iterator it = subflows_.find(subflow_id);
    if (it == subflows_.end() || it->second.lifecycle == kSubflowFailed) return;
    it->second.lifecycle = kSubflowFailed;
    it->second.local_writable = false;

    for (std::unordered_map<std::uint32_t, StreamRec>::iterator sit =
             active_streams_.begin();
         sit != active_streams_.end(); ++sit) {
      StreamRec& s = sit->second;
      for (std::size_t i = 0; i < s.retx_buf.size(); ++i) {
        RetxChunk& rc = s.retx_buf[i];
        bool orig_failed = (rc.sent_subflow_id == subflow_id &&
                            IsSubflowFailedOrMissing(rc.reinject_subflow_id));
        bool reinj_failed = (rc.reinject_subflow_id == subflow_id);
        if (orig_failed || reinj_failed) {
          rc.needs_reinject = true;
        }
      }
      if (s.pinned_subflow_id == subflow_id) s.pinned_subflow_id = 0;
      if (!cfg_.is_hub && s.state == kStreamOpening &&
          s.open_sent_subflow_id == subflow_id) {
        s.open_needs_resend = true;
      }
      if (s.local_fin_requested && !s.local_fin_acked && s.fin_sent &&
          s.fin_sent_subflow_id == subflow_id) {
        s.fin_needs_resend = true;
      }
      if (s.state == kStreamRstSentWaitAck &&
          s.rst_sent_subflow_id == subflow_id) {
        s.rst_needs_resend = true;
      }
    }

    RefreshNoUpPathTimer(now_us);
    if (ActiveSubflowCount() == 0) {
      if (!session_failed_ && !in_grace_) {
        in_grace_ = true;
        grace_started_us_ = now_us;
      }
      return;
    }

    // I3：仍有健康子流时立即对称重报快照并立即重发受影响的控制帧
    EmitControlSnapshots(now_us, 0);
    PumpControlRetransmits(now_us);
  }
};

// ======================== SessionEngine 公共方法 ========================

SessionEngine::SessionEngine(const EngineConfig& cfg) : impl_(new Impl(cfg)) {}

SessionEngine::~SessionEngine() {
  delete impl_;
}

bool SessionEngine::AddSubflow(std::uint32_t subflow_id, std::uint8_t role,
                               std::uint8_t relay_group, std::uint64_t now_us) {
  if (impl_->in_grace_ &&
      now_us >= impl_->grace_started_us_ + impl_->cfg_.grace_timeout_us) {
    impl_->FailSessionFatal(now_us);
    return false;
  }
  if (impl_->session_failed_ || subflow_id == 0 || !IsValidRole(role)) {
    return false;
  }
  if (impl_->subflows_.find(subflow_id) != impl_->subflows_.end()) {
    return false;
  }
  SubflowState sf;
  sf.subflow_id = subflow_id;
  sf.role = role;
  sf.relay_group = relay_group;
  sf.lifecycle = kSubflowActive;
  sf.local_writable = true;
  sf.last_ack_sent_us = now_us;
  sf.rx_rate_win_start_us = now_us;
  sf.last_ping_us = now_us;
  sf.next_ping_us = impl_->ScheduleNextPingUs(sf, now_us);
  impl_->subflows_[subflow_id] = sf;

  if (impl_->in_grace_) {
    impl_->in_grace_ = false;
    impl_->grace_started_us_ = 0;
  }
  impl_->RefreshNoUpPathTimer(now_us);
  std::vector<std::uint8_t> ping_raw;
  if (EncodeSubflowPing(now_us, false, &ping_raw)) {
    impl_->EmitEncodedFrame(subflow_id, kFrameSubflowPing, 0, true, ping_raw);
  }
  impl_->EmitControlSnapshots(now_us, subflow_id);
  impl_->PumpControlRetransmits(now_us);
  return true;
}

void SessionEngine::SetSubflowWritable(std::uint32_t subflow_id, bool writable) {
  std::map<std::uint32_t, SubflowState>::iterator it =
      impl_->subflows_.find(subflow_id);
  if (it != impl_->subflows_.end() &&
      it->second.lifecycle != kSubflowFailed) {
    it->second.local_writable = writable;
  }
}

void SessionEngine::DrainSubflow(std::uint32_t subflow_id, std::uint8_t reason,
                                 std::uint64_t now_us) {
  std::map<std::uint32_t, SubflowState>::iterator it =
      impl_->subflows_.find(subflow_id);
  if (it == impl_->subflows_.end() || it->second.lifecycle != kSubflowActive) {
    return;
  }
  std::vector<std::uint8_t> raw;
  if (EncodeSubflowDrain(reason, &raw)) {
    impl_->EmitEncodedFrame(subflow_id, kFrameSubflowDrain, 0, true, raw);
  }
  it->second.lifecycle = kSubflowDraining;
  it->second.drain_started_us = now_us;
  impl_->RefreshNoUpPathTimer(now_us);
}

void SessionEngine::FailSubflow(std::uint32_t subflow_id, std::uint64_t now_us) {
  impl_->FailSubflowImpl(subflow_id, now_us);
}

const SubflowState* SessionEngine::FindSubflow(std::uint32_t subflow_id) const {
  std::map<std::uint32_t, SubflowState>::const_iterator it =
      impl_->subflows_.find(subflow_id);
  return (it == impl_->subflows_.end()) ? NULL : &it->second;
}

std::size_t SessionEngine::ActiveSubflowCount() const {
  return impl_->ActiveSubflowCount();
}

bool SessionEngine::InGrace() const {
  return impl_->in_grace_;
}

bool SessionEngine::SessionFailed() const {
  return impl_->session_failed_;
}

bool SessionEngine::OnFrame(std::uint32_t subflow_id, const FrameHeader& hdr,
                            const std::uint8_t* payload, std::size_t payload_len,
                            std::uint64_t now_us) {
  if (impl_->session_failed_) return false;
  std::map<std::uint32_t, SubflowState>::iterator sfit =
      impl_->subflows_.find(subflow_id);
  if (sfit == impl_->subflows_.end() ||
      sfit->second.lifecycle == kSubflowFailed) {
    return false;
  }
  if (!ValidateFrameHeader(hdr) || payload_len != hdr.payload_len) {
    impl_->QueueSubflowClose(subflow_id);
    return false;
  }

  // 统计该子流接收的明文帧总字节数（10B 头 + payload）与 50ms 滑动速率
  SubflowState& sf = sfit->second;
  const std::uint64_t frame_bytes =
      static_cast<std::uint64_t>(kFrameHeaderLen + payload_len);
  sf.rx_bytes_total += frame_bytes;
  if (sf.rx_rate_win_start_us == 0) {
    sf.rx_rate_win_start_us = now_us;
  } else if (now_us >= sf.rx_rate_win_start_us + kRxRateSubWindowUs) {
    std::uint64_t elapsed = now_us - sf.rx_rate_win_start_us;
    if (elapsed >= 2ULL * kRxRateSubWindowUs || sf.rx_rate_win_bytes < 1024u) {
      sf.prev_rate_win_bytes = 0;
      sf.prev_rate_win_us = 0;
    } else {
      sf.prev_rate_win_bytes = sf.rx_rate_win_bytes;
      sf.prev_rate_win_us = elapsed;
    }
    sf.rx_rate_win_start_us = now_us;
    sf.rx_rate_win_bytes = 0;
  }
  sf.rx_rate_win_bytes += frame_bytes;
  sf.rx_rate_bps = impl_->ComputeEffectiveRxRateBps(sf, now_us);

  bool ok = true;
  switch (hdr.type) {
    case kFrameSubflowDrain: {
      SubflowDrainFrame df;
      if (!DecodeSubflowDrain(hdr, payload, payload_len, &df)) {
        impl_->QueueSubflowClose(subflow_id);
        ok = false;
      } else {
        sf.lifecycle = kSubflowDraining;
        sf.drain_started_us = now_us;
        impl_->RefreshNoUpPathTimer(now_us);
      }
      break;
    }
    case kFrameSubflowPing:
      ok = impl_->HandleSubflowPing(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameSubflowPong:
      ok = impl_->HandleSubflowPong(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameSubflowAck:
      ok = impl_->HandleSubflowAck(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameStreamOpen:
      ok = impl_->HandleStreamOpen(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameStreamOpenOk:
      ok = impl_->HandleStreamOpenOk(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameStreamChunk:
      ok = impl_->HandleStreamChunk(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameStreamFin:
      ok = impl_->HandleStreamFin(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameStreamFinAck:
      ok = impl_->HandleStreamFinAck(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameStreamRst:
      ok = impl_->HandleStreamRst(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameStreamRstAck:
      ok = impl_->HandleStreamRstAck(subflow_id, hdr, payload, payload_len, now_us);
      break;
    case kFrameStreamWin:
      ok = impl_->HandleStreamWin(subflow_id, hdr, payload, payload_len);
      break;
    case kFrameUdpDg:
      ok = impl_->HandleUdpDg(subflow_id, hdr, payload, payload_len);
      break;
    default:
      impl_->QueueSubflowClose(subflow_id);
      ok = false;
      break;
  }
  if (ok) {
    sf.last_rx_us = now_us;
    if (hdr.type == kFrameStreamChunk || hdr.type == kFrameUdpDg) {
      sf.last_data_rx_us = now_us;
    }
  }

  // 客户端每收满 128 KiB 立即回报 SUBFLOW_ACK
  if (ok && !impl_->cfg_.is_hub && !impl_->session_failed_) {
    std::map<std::uint32_t, SubflowState>::iterator cur_sf =
        impl_->subflows_.find(subflow_id);
    if (cur_sf != impl_->subflows_.end() &&
        cur_sf->second.lifecycle != kSubflowFailed &&
        (cur_sf->second.rx_bytes_total - cur_sf->second.last_ack_sent_bytes) >=
            kSubflowAckByteThresh) {
      impl_->EmitSubflowAck(&cur_sf->second, subflow_id, now_us);
    }
  }
  return ok;
}

void SessionEngine::Pump(std::uint64_t now_us) {
  if (impl_->session_failed_) return;

  // 1) SESSION_GRACE 超时判定（绝不伪造 EOF）
  if (impl_->in_grace_ &&
      now_us >= impl_->grace_started_us_ + impl_->cfg_.grace_timeout_us) {
    impl_->FailSessionFatal(now_us);
    return;
  }

  // 2) 安全水位缺口作废与墓碑常规清理
  impl_->EvictTombstones(now_us, false);

  // 3) 定时 SUBFLOW_ACK 与排空超时
  impl_->PumpSubflowAcksAndDrains(now_us);

  // 4) OPEN / FIN / RST 超时或断路重发
  impl_->PumpControlRetransmits(now_us);

  // 5) 业务流数据块派发与慢块补发 + 低窗 RX 扩窗
  for (std::unordered_map<std::uint32_t, StreamRec>::iterator it =
           impl_->active_streams_.begin();
       it != impl_->active_streams_.end(); ++it) {
    StreamRec& s = it->second;
    if (s.rx_committed < impl_->cfg_.budget.l1_rx_init) {
      impl_->TryGrowRxWindow(&s, true, 0);
    }
    impl_->PumpStreamData(&s, now_us);
  }

  // 6) 三类主动快照探测触发器（T_probe / T_zwp / 本地 TX 池耗尽）
  impl_->PumpSnapshotProbes(now_us);
}

int SessionEngine::NextWaitMs(std::uint64_t now_us) const {
  if (impl_->session_failed_) return 1000;
  if (!impl_->ctrl_out_frames_.empty() || !impl_->data_out_frames_.empty()) {
    return 0;
  }
  std::uint64_t best_us = 1000000ULL;
  auto consider = [&](std::uint64_t deadline) {
    if (deadline <= now_us) {
      best_us = 0;
    } else if (deadline - now_us < best_us) {
      best_us = deadline - now_us;
    }
  };

  if (impl_->in_grace_) {
    consider(impl_->grace_started_us_ + impl_->cfg_.grace_timeout_us);
  }
  if (!impl_->cfg_.is_hub && !impl_->cfg_.failover_up &&
      impl_->no_up_path_since_us_ != 0) {
    consider(impl_->no_up_path_since_us_ + kNoUpPathTimeoutUs);
  }
  for (std::map<std::uint32_t, SubflowState>::const_iterator it =
           impl_->subflows_.begin();
       it != impl_->subflows_.end(); ++it) {
    const SubflowState& sf = it->second;
    if (sf.lifecycle == kSubflowFailed) continue;
    if (sf.lifecycle == kSubflowActive) {
      consider((sf.next_ping_us == 0) ? now_us : sf.next_ping_us);
    }
    if (!impl_->cfg_.is_hub && sf.rx_bytes_total > sf.last_ack_sent_bytes) {
      consider(sf.last_ack_sent_us + kSubflowAckTimeUs);
    }
    if (sf.lifecycle == kSubflowDraining) {
      consider(sf.drain_started_us + kDrainTimeoutUs);
      if (!impl_->SubflowHasUnackedData(sf.subflow_id)) {
        consider(sf.drain_started_us + impl_->DrainGraceUs());
      }
    }
    if (impl_->cfg_.is_hub && sf.capped_since_us != 0) {
      std::uint64_t ref = (sf.last_probe_us >= sf.capped_since_us)
                              ? sf.last_probe_us
                              : sf.capped_since_us;
      std::uint64_t bo = (sf.probe_backoff_us > 0) ? sf.probe_backoff_us
                                                   : kMinCtrlTimeoutUs;
      consider(ref + bo);
    }
  }
  const std::uint64_t t_ctrl = impl_->CtrlTimeoutUs();
  const std::uint64_t slow_thresh =
      std::max<std::uint64_t>(2ULL * impl_->MinCtrlRttUs(), kSlowHeadMinUs);
  for (std::unordered_map<std::uint32_t, StreamRec>::const_iterator it =
           impl_->active_streams_.begin();
       it != impl_->active_streams_.end(); ++it) {
    const StreamRec& s = it->second;
    if (!impl_->cfg_.is_hub && s.state == kStreamOpening) {
      consider(s.open_sent_us +
               ((s.open_backoff_us > 0) ? s.open_backoff_us : t_ctrl));
    } else if (s.state == kStreamRstSentWaitAck) {
      consider(s.rst_sent_us +
               ((s.rst_backoff_us > 0) ? s.rst_backoff_us : t_ctrl));
    } else if (s.local_fin_requested && !s.local_fin_acked && s.fin_sent) {
      consider(s.fin_sent_us +
               ((s.fin_backoff_us > 0) ? s.fin_backoff_us : t_ctrl));
    }
    if (s.state == kStreamOpenPinned || s.state == kStreamOpenStriped ||
        s.state == kStreamFinSentWaitAck || s.state == kStreamPeerFinRecv) {
      for (std::size_t i = 0; i < s.retx_buf.size(); ++i) {
        if (s.retx_buf[i].needs_reinject &&
            impl_->PickDataSubflow(s, s.retx_buf[i].data.size(), now_us, 0) != 0) {
          return 0;
        }
      }
      if (!s.retx_buf.empty()) {
        const RetxChunk& head = s.retx_buf.front();
        if (head.offset == s.peer_rcv_next && !head.fast_reinjected &&
            !head.needs_reinject &&
            impl_->PickDataSubflow(s, head.data.size(), now_us,
                                   head.sent_subflow_id) != 0) {
          consider(head.sent_us + slow_thresh);
        }
      }
    }
    if (s.zwp_since_us != 0) {
      std::uint64_t ref = (s.zwp_last_probe_us >= s.zwp_since_us)
                              ? s.zwp_last_probe_us
                              : s.zwp_since_us;
      consider(ref + ((s.zwp_backoff_us > 0) ? s.zwp_backoff_us : t_ctrl));
    }
    if (s.tx_pool_stall_since_us != 0) {
      std::uint64_t ref =
          (s.tx_pool_stall_last_probe_us >= s.tx_pool_stall_since_us)
              ? s.tx_pool_stall_last_probe_us
              : s.tx_pool_stall_since_us;
      consider(ref + ((s.tx_pool_stall_backoff_us > 0)
                          ? s.tx_pool_stall_backoff_us
                          : t_ctrl));
    }
  }
  if (impl_->cfg_.is_hub && impl_->open_watermark_ < 0xFFFFFFFEu) {
    std::uint64_t earliest = 0;
    if (impl_->FindGapFirstAheadUs(impl_->open_watermark_ + 2u, &earliest)) {
      consider(earliest + impl_->cfg_.gap_expire_us);
    }
  }
  return static_cast<int>((best_us + 999ULL) / 1000ULL);
}

bool SessionEngine::CanOpenStream() const {
  if (impl_->cfg_.is_hub || impl_->session_failed_) return false;
  if (impl_->next_client_id_ > kMaxClientStreamId) return false;
  std::uint32_t oldest = impl_->OldestUnackedOpenId();
  if (((impl_->next_client_id_ - oldest) / 2u) + 1u > kMaxOpenWindowIds) {
    return false;
  }
  if (impl_->active_streams_.size() >= impl_->cfg_.budget.max_streams) {
    return false;
  }
  std::size_t rx_cap = impl_->EffectiveRxCap();
  std::size_t rx_avail =
      (rx_cap > impl_->rx_pool_used_) ? (rx_cap - impl_->rx_pool_used_) : 0;
  std::size_t min_init =
      std::min(impl_->cfg_.budget.l1_rx_floor, impl_->cfg_.budget.l1_rx_init);
  if (rx_avail < min_init) return false;
  return true;
}

std::uint32_t SessionEngine::OpenStream(const AddrPort& target,
                                        std::uint64_t now_us) {
  if (!CanOpenStream()) return 0;
  const std::uint32_t id = impl_->next_client_id_;
  impl_->next_client_id_ += 2u;
  impl_->unacked_open_ids_.insert(id);

  std::size_t rx_cap = impl_->EffectiveRxCap();
  std::size_t rx_avail =
      (rx_cap > impl_->rx_pool_used_) ? (rx_cap - impl_->rx_pool_used_) : 0;
  std::size_t want =
      std::min(impl_->cfg_.budget.l1_rx_init, impl_->cfg_.budget.l1_rx_max);
  std::size_t grant = std::min(rx_avail, want);

  StreamRec s;
  s.stream_id = id;
  s.state = kStreamOpening;
  s.open_flags_mode = 0;
  s.target = target;
  s.init_win_sent = static_cast<std::uint32_t>(grant);
  s.advertised_max_offset = static_cast<std::uint64_t>(grant);
  s.rx_committed = grant;
  s.last_sent_adv_max = s.advertised_max_offset;
  impl_->rx_pool_used_ += grant;

  impl_->active_streams_[id] = s;
  if (!impl_->cfg_.failover_up && impl_->no_up_path_since_us_ != 0 &&
      now_us >= impl_->no_up_path_since_us_ + kNoUpPathTimeoutUs) {
    impl_->ResetStreamInternal(&impl_->active_streams_[id], kRstNoUpPath, now_us);
    return id;
  }
  impl_->SendStreamOpenFrame(&impl_->active_streams_[id], now_us);
  return id;
}

std::uint32_t SessionEngine::NextClientStreamId() const {
  return impl_->next_client_id_;
}

void SessionEngine::CompleteOpen(std::uint32_t stream_id, std::uint8_t status,
                                 std::uint64_t now_us) {
  if (!impl_->cfg_.is_hub || impl_->session_failed_) return;
  std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end() ||
      ait->second.state != kStreamOpening) {
    return;
  }
  StreamRec& s = ait->second;
  if (status != 0) {
    StreamOpenOkFrame ok;
    ok.stream_id = stream_id;
    ok.status = status;
    ok.init_win = 0;
    std::vector<std::uint8_t> raw;
    if (EncodeStreamOpenOk(ok, &raw)) {
      impl_->EmitEncodedFrame(impl_->PickControlSubflow(0), kFrameStreamOpenOk,
                              stream_id, true, raw);
    }
    impl_->MoveActiveToTombstone(stream_id, now_us, false, 0, true);
    return;
  }

  std::size_t rx_cap = impl_->EffectiveRxCap();
  std::size_t rx_avail =
      (rx_cap > impl_->rx_pool_used_) ? (rx_cap - impl_->rx_pool_used_) : 0;
  std::size_t want =
      std::min(impl_->cfg_.budget.l1_rx_init, impl_->cfg_.budget.l1_rx_max);
  std::size_t grant = std::min(rx_avail, want);

  s.init_win_sent = static_cast<std::uint32_t>(grant);
  s.advertised_max_offset = static_cast<std::uint64_t>(grant);
  s.rx_committed = grant;
  s.last_sent_adv_max = s.advertised_max_offset;
  impl_->rx_pool_used_ += grant;
  s.state = kStreamOpenPinned;

  StreamOpenOkFrame ok;
  ok.stream_id = stream_id;
  ok.status = 0;
  ok.init_win = s.init_win_sent;
  std::vector<std::uint8_t> raw;
  if (EncodeStreamOpenOk(ok, &raw)) {
    impl_->EmitEncodedFrame(impl_->PickControlSubflow(0), kFrameStreamOpenOk,
                            stream_id, true, raw);
  }
  if (s.local_fin_requested) {
    s.state = kStreamFinSentWaitAck;
    if (!s.fin_sent && s.tx_sent_offset == s.local_final_offset) {
      impl_->SendStreamFinFrame(&s, now_us);
    }
  }
  if (s.peer_fin_known) {
    impl_->TryDeliverPeerFin(&s, 0, now_us);
  }
}

bool SessionEngine::StreamExists(std::uint32_t stream_id) const {
  return impl_->active_streams_.find(stream_id) != impl_->active_streams_.end();
}

bool SessionEngine::StreamReady(std::uint32_t stream_id) const {
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator it =
      impl_->active_streams_.find(stream_id);
  if (it == impl_->active_streams_.end()) return false;
  const StreamRec& s = it->second;
  return !s.failed && (s.state == kStreamOpenPinned ||
                       s.state == kStreamOpenStriped ||
                       s.state == kStreamFinSentWaitAck ||
                       s.state == kStreamPeerFinRecv);
}

bool SessionEngine::StreamFailed(std::uint32_t stream_id) const {
  if (impl_->session_failed_) return true;
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait != impl_->active_streams_.end()) {
    return ait->second.failed || ait->second.state == kStreamRstSentWaitAck;
  }
  std::unordered_map<std::uint32_t, ClosedStreamRecord>::const_iterator cit =
      impl_->closed_tombstones_.find(stream_id);
  if (cit != impl_->closed_tombstones_.end()) {
    return cit->second.reset_closed;
  }
  return false;
}

bool SessionEngine::StreamPeerFin(std::uint32_t stream_id) const {
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait != impl_->active_streams_.end()) {
    return ait->second.peer_fin;
  }
  std::unordered_map<std::uint32_t, ClosedStreamRecord>::const_iterator cit =
      impl_->closed_tombstones_.find(stream_id);
  if (cit != impl_->closed_tombstones_.end()) {
    return cit->second.peer_fin_done && !cit->second.reset_closed;
  }
  return false;
}

StreamLifecycle SessionEngine::GetStreamState(std::uint32_t stream_id) const {
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait != impl_->active_streams_.end()) return ait->second.state;
  return kStreamClosed;
}

std::size_t SessionEngine::StreamRxAvail(std::uint32_t stream_id) const {
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) return 0;
  return ait->second.rx_ordered_bytes;
}

std::size_t SessionEngine::StreamTxPending(std::uint32_t stream_id) const {
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) return 0;
  return ait->second.tx_retained;
}

std::size_t SessionEngine::StreamTxBudgetAvail(std::uint32_t stream_id) const {
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) return 0;
  const StreamRec& s = ait->second;
  if (s.failed || s.local_fin_requested || s.state == kStreamOpening ||
      s.state == kStreamFinSentWaitAck || s.state == kStreamRstSentWaitAck ||
      s.state == kStreamClosed) {
    return 0;
  }
  std::size_t l1_avail = (impl_->cfg_.budget.l1_tx_max > s.tx_retained)
                             ? (impl_->cfg_.budget.l1_tx_max - s.tx_retained)
                             : 0;
  std::size_t tx_cap = impl_->EffectiveTxCap();
  std::size_t pool_avail =
      (tx_cap > impl_->tx_pool_used_) ? (tx_cap - impl_->tx_pool_used_) : 0;
  std::size_t peer_avail = 0;
  if (s.peer_max_offset > s.tx_read_offset) {
    std::uint64_t diff = s.peer_max_offset - s.tx_read_offset;
    peer_avail = static_cast<std::size_t>(
        std::min<std::uint64_t>(diff, std::numeric_limits<std::size_t>::max()));
  }
  return std::min(l1_avail, std::min(pool_avail, peer_avail));
}

int SessionEngine::ReadStream(std::uint32_t stream_id, std::uint8_t* buf,
                              std::size_t cap, std::uint64_t now_us) {
  std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) {
    std::unordered_map<std::uint32_t, ClosedStreamRecord>::const_iterator cit =
        impl_->closed_tombstones_.find(stream_id);
    if (cit != impl_->closed_tombstones_.end() && cit->second.peer_fin_done &&
        !cit->second.reset_closed) {
      return 0;
    }
    return -1;
  }
  StreamRec& s = ait->second;
  if (s.failed || s.state == kStreamRstSentWaitAck || s.state == kStreamClosed) {
    return -1;
  }
  if (cap == 0 || s.rx_ordered_bytes == 0 || buf == NULL) return 0;

  std::size_t copied = 0;
  while (copied < cap && !s.rx_ordered.empty()) {
    std::vector<std::uint8_t>& blk = s.rx_ordered.front();
    std::size_t avail = blk.size() - s.rx_front_off;
    std::size_t take = std::min(cap - copied, avail);
    std::memcpy(buf + copied, &blk[s.rx_front_off], take);
    copied += take;
    s.rx_front_off += take;
    s.rx_ordered_bytes -= take;
    if (s.rx_front_off >= blk.size()) {
      s.rx_ordered.pop_front();
      s.rx_front_off = 0;
    }
  }

  s.app_read_offset += static_cast<std::uint64_t>(copied);
  if (s.rx_committed >= copied) {
    s.rx_committed -= copied;
    if (impl_->rx_pool_used_ >= copied) {
      impl_->rx_pool_used_ -= copied;
    } else {
      impl_->rx_pool_used_ = 0;
    }
  }

  impl_->TryGrowRxWindow(&s, true, 0);
  impl_->TryFinishClosedStream(&s, now_us);
  return static_cast<int>(copied);
}

int SessionEngine::WriteStream(std::uint32_t stream_id,
                               const std::uint8_t* data, std::size_t n,
                               std::uint64_t now_us) {
  std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) return -1;
  StreamRec& s = ait->second;
  if (s.failed || s.local_fin_requested || s.state == kStreamFinSentWaitAck ||
      s.state == kStreamRstSentWaitAck || s.state == kStreamClosed) {
    return -1;
  }
  if (s.state == kStreamOpening || n == 0) return 0;
  if (data == NULL) return -1;

  std::size_t avail = StreamTxBudgetAvail(stream_id);
  if (avail == 0) {
    if (s.tx_blocked_since_us == 0) s.tx_blocked_since_us = now_us;
    return 0;
  }
  std::size_t take = std::min(n, avail);
  s.tx_queued.push_back(std::vector<std::uint8_t>(data, data + take));
  s.tx_queued_bytes += take;
  s.tx_read_offset += static_cast<std::uint64_t>(take);
  s.tx_retained += take;
  impl_->tx_pool_used_ += take;
  s.tx_blocked_since_us = 0;
  return static_cast<int>(take);
}

void SessionEngine::HalfCloseStream(std::uint32_t stream_id,
                                    std::uint64_t now_us) {
  std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) return;
  StreamRec& s = ait->second;
  if (s.local_fin_requested || s.failed ||
      s.state == kStreamRstSentWaitAck || s.state == kStreamClosed) {
    return;
  }
  s.local_fin_requested = true;
  s.local_final_offset = s.tx_read_offset;
  if (s.state == kStreamOpening) {
    return;
  }
  s.state = kStreamFinSentWaitAck;
  if (s.tx_sent_offset == s.local_final_offset) {
    impl_->SendStreamFinFrame(&s, now_us);
  }
}

void SessionEngine::ResetStream(std::uint32_t stream_id, std::uint8_t code,
                                std::uint64_t now_us) {
  std::unordered_map<std::uint32_t, StreamRec>::iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) return;
  impl_->ResetStreamInternal(&ait->second, code, now_us);
}

bool SessionEngine::SendUdp(std::uint16_t sid, const AddrPort& target,
                            const std::uint8_t* data, std::size_t len,
                            std::uint64_t now_us) {
  if (impl_->session_failed_) return false;
  std::uint32_t sf_id = impl_->cfg_.is_hub ? impl_->PickHubUdpSubflow()
                                           : impl_->PickOpenSubflow();
  if (sf_id == 0) return false;
  UdpDgFrame f;
  f.sid = sid;
  f.target = target;
  f.payload = data;
  f.payload_len = len;
  std::vector<std::uint8_t> raw;
  if (!EncodeUdpDg(f, &raw)) return false;
  return impl_->EmitDataFrame(sf_id, kFrameUdpDg, 0, raw, now_us);
}

bool SessionEngine::PopOutFrame(OutFrame* out) {
  if (out == NULL) return false;
  if (!impl_->ctrl_out_frames_.empty()) {
    *out = impl_->ctrl_out_frames_.front();
    impl_->ctrl_out_frames_.pop_front();
    return true;
  }
  if (!impl_->data_out_frames_.empty()) {
    *out = impl_->data_out_frames_.front();
    impl_->data_out_frames_.pop_front();
    return true;
  }
  return false;
}

bool SessionEngine::PopInboundOpen(InboundOpenEvent* out) {
  if (out == NULL || impl_->inbound_opens_.empty()) return false;
  *out = impl_->inbound_opens_.front();
  impl_->inbound_opens_.pop_front();
  return true;
}

bool SessionEngine::PopInboundUdp(InboundUdpEvent* out) {
  if (out == NULL || impl_->inbound_udps_.empty()) return false;
  *out = impl_->inbound_udps_.front();
  impl_->inbound_udps_.pop_front();
  return true;
}

std::vector<std::uint32_t> SessionEngine::PopSubflowsToClose() {
  std::vector<std::uint32_t> res;
  res.swap(impl_->subflows_to_close_);
  return res;
}

std::size_t SessionEngine::RxPoolUsed() const {
  return impl_->rx_pool_used_;
}

std::size_t SessionEngine::TxPoolUsed() const {
  return impl_->tx_pool_used_;
}

std::size_t SessionEngine::ActiveStreamCount() const {
  return impl_->active_streams_.size();
}

std::size_t SessionEngine::ClosedTombstoneCount() const {
  return impl_->closed_tombstones_.size();
}

std::uint32_t SessionEngine::OpenWatermark() const {
  return impl_->open_watermark_;
}

std::uint32_t SessionEngine::OldestUnackedOpenId() const {
  return impl_->OldestUnackedOpenId();
}

std::uint64_t SessionEngine::SessionId() const {
  return impl_->cfg_.session_id;
}

bool SessionEngine::StreamPeerWindow(std::uint32_t stream_id,
                                     std::uint64_t* max_off,
                                     std::uint64_t* rcv_next) const {
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) return false;
  if (max_off != NULL) *max_off = ait->second.peer_max_offset;
  if (rcv_next != NULL) *rcv_next = ait->second.peer_rcv_next;
  return true;
}

bool SessionEngine::StreamLocalOffsets(std::uint32_t stream_id,
                                       std::uint64_t* read_off,
                                       std::uint64_t* sent_off,
                                       std::uint64_t* peer_rcv) const {
  std::unordered_map<std::uint32_t, StreamRec>::const_iterator ait =
      impl_->active_streams_.find(stream_id);
  if (ait == impl_->active_streams_.end()) return false;
  if (read_off != NULL) *read_off = ait->second.tx_read_offset;
  if (sent_off != NULL) *sent_off = ait->second.tx_sent_offset;
  if (peer_rcv != NULL) *peer_rcv = ait->second.peer_rcv_next;
  return true;
}

}  // namespace tcpmesh
}  // namespace pcli
