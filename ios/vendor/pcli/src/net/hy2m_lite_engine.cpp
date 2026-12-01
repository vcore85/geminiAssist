#include "net/hy2m_lite_engine.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <limits>

namespace pcli {
namespace hy2ml {

namespace {

const std::uint64_t kDefaultRttUs = 180000ull;
const std::uint64_t kMinPtoUs = 250000ull;
const std::uint64_t kDelayedAckUs = 8000ull;
/// srtt 超过 2*min_rtt 再加此余量才判定为排队膨胀。
const std::uint64_t kQueueBloatSlackUs = 40000ull;
/// 按路径实测最小 RTT 自适应的 Pacing 突发额度（WAN >=10ms 给 2.5ms 突发，配合 floor_us=now_us 消除双倍突发溢包）。
inline std::uint64_t PathPaceBurstUs(const PathState& p) {
  if (p.min_rtt_us < 10000ull) return 0ull;
  return 2500ull;
}
const std::size_t kMaxUdpQueue = 256;
const std::size_t kMaxOooSegments = 2u * kSendRingSize;
const std::uint32_t kMaxStreamOffset = std::numeric_limits<std::uint32_t>::max();
const std::uint8_t kStreamBoundsError = 1;

std::size_t StreamWriteRoom(const StreamState& st) {
  return std::min<std::size_t>(kMaxTxQueueBytes,
                              kMaxStreamOffset - st.tx_offset) -
         st.tx_queue.size();
}

inline bool SeqLt(std::uint32_t a, std::uint32_t b) {
  return static_cast<std::int32_t>(a - b) < 0;
}

std::uint16_t ReadBe16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                    static_cast<std::uint16_t>(p[1]));
}

std::uint32_t ReadBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

std::uint64_t ReadBe64(const std::uint8_t* p) {
  std::uint64_t hi = ReadBe32(p);
  std::uint64_t lo = ReadBe32(p + 4);
  return (hi << 32) | lo;
}

/// 解析 atype + addr + port(2B)，返回消耗字节数（0=格式错误）。
std::size_t ReadAddrPort(const std::uint8_t* buf, std::size_t len,
                         std::string* host, std::uint16_t* port) {
  if (buf == NULL || len < 1 || host == NULL || port == NULL) return 0;
  std::uint8_t atype = buf[0];
  if (atype == kAddrIpv4) {
    if (len < 7) return 0;
    char ip_str[INET_ADDRSTRLEN];
    struct in_addr in4;
    std::memcpy(&in4.s_addr, buf + 1, 4);
    if (inet_ntop(AF_INET, &in4, ip_str, sizeof(ip_str)) == NULL) return 0;
    host->assign(ip_str);
    *port = ReadBe16(buf + 5);
    return 7;
  }
  if (atype == kAddrDomain) {
    if (len < 2) return 0;
    std::size_t dlen = buf[1];
    if (dlen == 0 || len < 2 + dlen + 2) return 0;
    host->assign(reinterpret_cast<const char*>(buf + 2), dlen);
    *port = ReadBe16(buf + 2 + dlen);
    return 2 + dlen + 2;
  }
  return 0;
}

inline std::uint64_t ComputeInvRateQ24(std::uint64_t rate_bps) {
  if (rate_bps == 0) return 0ull;
  return ((1000000ull << 24) + (rate_bps >> 1)) / rate_bps;
}

}  // namespace

// ======================== Struct Constructors ========================

PathState::PathState()
    : path_id(0),
      role(kRoleBoth),
      relay_group(0),
      active(false),
      verified(false),
      demoted(false),
      min_rtt_us(0),
      srtt_us(kDefaultRttUs),
      bw_est_bps(0),
      cwnd_bytes(kInitCwndBytes),
      bytes_in_flight(0),
      pacing_rate_bps(0),
      inv_bw_q24(ComputeInvRateQ24(kMinBwFloorBps)),
      inv_pace_q24(0),
      next_send_us(0),
      last_rx_us(0),
      last_ack_us(0),
      pending_ping_us(0),
      sent_pkts(0),
      lost_pkts(0),
      delivered_bytes(0),
      filled_pipe(false),
      bw_round(0),
      round_start_us(0),
      round_delivered(0),
      full_bw_bps(0),
      full_bw_cnt(0),
      next_path_seq(0),
      largest_acked_path_seq(0),
      has_acked_path_seq(false),
      head_pkt_seq(0),
      tail_pkt_seq(0),
      has_inflight_head(false),
      pto_count(0),
      round_acked_pkts(0),
      round_lost_pkts(0),
      loss_pml(0),
      reorder_thresh(3),
      path_inflight_cap(0) {
  std::memset(bw_samples, 0, sizeof(bw_samples));
}

SentSlot::SentSlot()
    : pkt_seq(0),
      orig_seq(0),
      path_seq(0),
      next_path_pkt_seq(0),
      path_id(0),
      flags(0),
      send_us(0),
      delivered_at_send(0),
      delivered_time_at_send(0),
      first_sent_at_send(0),
      len(0),
      stream_id(0),
      offset(0),
      is_fin(false),
      is_open(false),
      in_flight(false),
      retransmitted(false),
      retransmitted_once(false),
      reliable(true),
      acked(false),
      occupied(false) {}

StreamState::StreamState()
    : stream_id(0),
      port(0),
      open_sent(false),
      open_acked(false),
      peer_fin(false),
      peer_fin_frame(false),
      local_fin_queued(false),
      local_fin_sent(false),
      reset(false),
      in_tx_ready(false),
      in_rx_dirty(false),
      reset_code(0),
      tx_offset(0),
      peer_max_offset(kInitStreamWin),
      rx_next_offset(0),
      rx_max_offset(kInitStreamWin),
      rx_highest_offset(0),
      rx_final_offset(0),
      rx_ooo_bytes(0) {}

SessionEngine::RetxItem::RetxItem()
    : orig_seq(0),
      avoid_path(0xFF),
      flags(0),
      len(0),
      stream_id(0),
      offset(0),
      is_fin(false),
      is_open(false) {
  std::memset(buf, 0, sizeof(buf));
}

SessionEngine::PendingFecTx::PendingFecTx()
    : valid(false),
      group_id(0),
      base_seq(0),
      group_n(0),
      avoid_path(0xFF),
      xor_len(0) {
  std::memset(xor_data, 0, sizeof(xor_data));
}

SessionEngine::FecRxGroup::FecRxGroup()
    : active(false),
      recovered(false),
      has_parity(false),
      group_id(0),
      base_seq(0),
      group_n(0),
      seen_mask(0),
      seen_count(0),
      xor_len(0) {
  std::memset(xor_acc, 0, sizeof(xor_acc));
}

// ======================== SessionEngine Lifecycle ========================

SessionEngine::SessionEngine(bool is_client, std::uint16_t session_id,
                             std::uint32_t tx_seq_limit)
    : is_client_(is_client),
      session_id_(session_id),
      failed_(false),
      tx_seq_limit_(std::min(tx_seq_limit, kPacketSeqLimit)),
      active_path_count_(0),
      cached_max_peer_bw_(10ull * 1024ull * 1024ull),
      cached_max_peer_inv_bw_q24_(ComputeInvRateQ24(10ull * 1024ull * 1024ull)),
      cached_min_peer_srtt_(0),
      burst_path_id_(0xFF),
      burst_path_left_(0),
      ack_path_rr_(0),
      agg_has_sample_(false),
      agg_filled_pipe_(false),
      agg_phase_(kAggStartup),
      agg_full_bw_cnt_(0),
      agg_cruise_rounds_(0),
      agg_drain_rounds_(0),
      agg_probe_up_rounds_(0),
      relay_group_count_(0),
      agg_bytes_in_flight_(0),
      agg_delivered_bytes_(0),
      agg_delivered_time_us_(0),
      agg_first_sent_us_(0),
      agg_last_ack_us_(0),
      agg_min_rtt_us_(0),
      agg_srtt_us_(kDefaultRttUs),
      agg_bw_round_(0),
      agg_bw_est_bps_(0),
      agg_full_bw_bps_(0),
      agg_probe_base_bw_(0),
      agg_cwnd_bytes_(kInitCwndBytes * 4ull),
      agg_inflight_hi_(0),
      agg_pacing_rate_bps_(0),
      agg_inv_pace_q24_(0),
      agg_next_send_us_(0),
      agg_round_start_us_(0),
      agg_round_end_seq_(0),
      agg_round_acked_bytes_(0),
      agg_round_acked_pkts_(0),
      agg_round_lost_pkts_(0),
      agg_round_max_bw_(0),
      ring_cap_(kInitSendRingSize),
      ring_mask_(kInitSendRingSize - 1u),
      send_ring_(kInitSendRingSize),
      send_buf_(kInitSendRingSize * kMaxWirePacket),
      next_tx_seq_(1),
      oldest_unacked_seq_(1),
      last_pto_check_us_(0),
      retx_head_(0),
      retx_tail_(0),
      retx_count_(0),
      cached_stream_id_(0),
      cached_stream_ptr_(NULL),
      next_stream_id_(is_client ? 2u : 1u),
      rr_stream_cursor_(0),
      total_stream_tx_bytes_(0),
      last_auto_rst_sid_(0),
      rx_seq_init_(false),
      rx_largest_seq_(0),
      rx_largest_time_us_(0),
      rx_last_path_id_(0),
      ack_eliciting_rx_(0),
      first_unacked_rx_us_(0),
      force_ack_(false),
      fec_auto_(true),
      force_fec_(false),
      recent_acked_pkts_(0),
      recent_lost_pkts_(0),
      fec_tx_group_id_(0),
      fec_tx_base_seq_(0),
      fec_tx_count_(0),
      fec_tx_last_path_(0xFF),
      fec_tx_max_len_(0),
      fec_recovered_(0),
      fec_sent_(0),
      retransmit_count_(0),
      cross_path_retx_(0) {
  std::memset(active_path_ids_, 0, sizeof(active_path_ids_));
  std::memset(agg_bw_samples_, 0, sizeof(agg_bw_samples_));
  std::memset(fec_tx_xor_, 0, sizeof(fec_tx_xor_));
  std::memset(rx_bitmap_, 0, sizeof(rx_bitmap_));
  std::memset(rx_block_dirty_, 0, sizeof(rx_block_dirty_));
}

SessionEngine::~SessionEngine() {}

// ======================== Path Management & BBR ========================

void SessionEngine::RebuildActivePaths() {
  active_path_count_ = 0;
  for (int i = 0; i < kMaxPaths; ++i) {
    if (paths_[i].active) {
      active_path_ids_[active_path_count_++] = static_cast<std::uint8_t>(i);
    }
  }
  burst_path_id_ = 0xFF;
  burst_path_left_ = 0;
  RefreshPeerStatsCache();
}

void SessionEngine::RefreshPeerStatsCache() {
  std::uint64_t max_bw = 10ull * 1024ull * 1024ull;
  std::uint64_t min_srtt = 0;
  std::uint8_t want_role = WantRole();
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const PathState& q = paths_[active_path_ids_[ai]];
    if (!q.verified || q.demoted || (q.role & want_role) == 0) continue;
    if (q.bw_est_bps > max_bw) max_bw = q.bw_est_bps;
    if (q.min_rtt_us > 0 && (min_srtt == 0 || q.srtt_us < min_srtt)) {
      min_srtt = q.srtt_us;
    }
  }
  if (max_bw != cached_max_peer_bw_) {
    cached_max_peer_bw_ = max_bw;
    cached_max_peer_inv_bw_q24_ = ComputeInvRateQ24(max_bw);
  }
  cached_min_peer_srtt_ = min_srtt;
}

StreamState* SessionEngine::FindStream(std::uint16_t stream_id) {
  if (stream_id == 0) return NULL;
  if (cached_stream_id_ == stream_id && cached_stream_ptr_ != NULL) {
    return cached_stream_ptr_;
  }
  std::map<std::uint16_t, StreamState>::iterator it = streams_.find(stream_id);
  if (it == streams_.end()) return NULL;
  cached_stream_id_ = stream_id;
  cached_stream_ptr_ = &it->second;
  return cached_stream_ptr_;
}

const StreamState* SessionEngine::FindStream(std::uint16_t stream_id) const {
  if (stream_id == 0) return NULL;
  if (cached_stream_id_ == stream_id && cached_stream_ptr_ != NULL) {
    return cached_stream_ptr_;
  }
  std::map<std::uint16_t, StreamState>::const_iterator it =
      streams_.find(stream_id);
  if (it == streams_.end()) return NULL;
  cached_stream_id_ = stream_id;
  cached_stream_ptr_ = const_cast<StreamState*>(&it->second);
  return cached_stream_ptr_;
}

void SessionEngine::CheckStreamTxReady(StreamState* st) {
  if (st == NULL || st->in_tx_ready) return;
  if (!st->reset && st->open_acked && !st->tx_queue.empty() &&
      st->peer_max_offset > st->tx_offset) {
    st->in_tx_ready = true;
    tx_ready_streams_.push_back(st->stream_id);
  }
}

void SessionEngine::MarkStreamRxDirty(StreamState* st) {
  if (st == NULL || st->in_rx_dirty) return;
  st->in_rx_dirty = true;
  rx_dirty_streams_.push_back(st->stream_id);
}

void SessionEngine::MarkStreamReset(StreamState* st, std::uint8_t code) {
  st->reset = true;
  st->reset_code = code;
  total_stream_tx_bytes_ -= st->tx_queue.size();
  st->tx_queue.clear();
  st->rx_ready.clear();
  st->rx_ooo.clear();
  st->rx_ooo_bytes = 0;
  st->peer_fin = false;
  MarkStreamRxDirty(st);
}

void SessionEngine::AdvancePathInflightHead(PathState* p) {
  if (p == NULL || !p->has_inflight_head) return;
  std::uint32_t cur = p->head_pkt_seq;
  int guard = 0;
  const int max_guard = static_cast<int>(ring_cap_);
  while (cur != 0 && SeqLt(cur, next_tx_seq_) && guard < max_guard) {
    const SentSlot& slot = send_ring_[cur & ring_mask_];
    if (slot.pkt_seq != cur || slot.path_id != p->path_id) {
      p->has_inflight_head = false;
      p->head_pkt_seq = 0;
      p->tail_pkt_seq = 0;
      return;
    }
    if (slot.occupied && !slot.acked && !slot.retransmitted) {
      p->head_pkt_seq = cur;
      return;
    }
    cur = slot.next_path_pkt_seq;
    ++guard;
  }
  if (cur == 0 || !SeqLt(cur, next_tx_seq_)) {
    p->has_inflight_head = false;
    p->head_pkt_seq = 0;
    p->tail_pkt_seq = 0;
  } else {
    p->head_pkt_seq = cur;
  }
}

void SessionEngine::RequeuePathInflight(std::uint8_t path_id) {
  if (path_id >= kMaxPaths) return;
  PathState& p = paths_[path_id];
  if (p.has_inflight_head) {
    std::uint32_t cur = p.head_pkt_seq;
    int guard = 0;
    const int max_guard = static_cast<int>(ring_cap_);
    while (cur != 0 && SeqLt(cur, next_tx_seq_) && guard < max_guard) {
      ++guard;
      SentSlot& slot = send_ring_[cur & ring_mask_];
      if (slot.pkt_seq != cur || slot.path_id != path_id) break;
      std::uint32_t next_cur = slot.next_path_pkt_seq;
      if (slot.occupied && !slot.acked && !slot.retransmitted) {
        if (!MarkSlotLost(&slot, true)) return;
      }
      cur = next_cur;
    }
    p.has_inflight_head = false;
    p.head_pkt_seq = 0;
    p.tail_pkt_seq = 0;
    agg_bytes_in_flight_ = (agg_bytes_in_flight_ > p.bytes_in_flight)
                               ? (agg_bytes_in_flight_ - p.bytes_in_flight)
                               : 0ull;
    p.bytes_in_flight = 0;
  }
  AdvanceOldestUnacked();
}

bool SessionEngine::AddPath(std::uint8_t path_id, std::uint8_t role,
                            std::uint8_t relay_group, bool verified) {
  if (failed_ || path_id >= kMaxPaths) return false;
  if (paths_[path_id].active) RequeuePathInflight(path_id);
  if (failed_) return false;
  PathState& p = paths_[path_id];
  p = PathState();
  p.path_id = path_id;
  p.role = (role == 0) ? kRoleBoth : role;
  p.relay_group = relay_group;
  p.active = true;
  p.verified = verified;
  RebuildActivePaths();
  return true;
}

void SessionEngine::RemovePath(std::uint8_t path_id) {
  if (path_id >= kMaxPaths) return;
  RequeuePathInflight(path_id);
  paths_[path_id].active = false;
  paths_[path_id].verified = false;
  RebuildActivePaths();
}

void SessionEngine::SetPathVerified(std::uint8_t path_id, bool verified) {
  if (path_id >= kMaxPaths || !paths_[path_id].active) return;
  paths_[path_id].verified = verified;
  RefreshPeerStatsCache();
}

void SessionEngine::SetPathDemoted(std::uint8_t path_id, bool demoted) {
  if (path_id >= kMaxPaths || !paths_[path_id].active) return;
  paths_[path_id].demoted = demoted;
  if (demoted && burst_path_id_ == path_id) {
    burst_path_id_ = 0xFF;
    burst_path_left_ = 0;
  }
  RefreshPeerStatsCache();
}

const PathState* SessionEngine::GetPath(std::uint8_t path_id) const {
  if (path_id >= kMaxPaths || !paths_[path_id].active) return NULL;
  return &paths_[path_id];
}

PathState* SessionEngine::MutablePath(std::uint8_t path_id) {
  if (path_id >= kMaxPaths || !paths_[path_id].active) return NULL;
  return &paths_[path_id];
}

bool SessionEngine::InheritPathBbr(std::uint8_t new_path_id) {
  if (new_path_id >= kMaxPaths || !paths_[new_path_id].active) return false;
  PathState& dst = paths_[new_path_id];
  const PathState* best_same_grp = NULL;
  const PathState* best_any = NULL;
  std::uint64_t best_same_min_rtt = 0;
  std::uint64_t best_any_min_rtt = 0;

  for (int i = 0; i < kMaxPaths; ++i) {
    if (i == static_cast<int>(new_path_id)) continue;
    const PathState& p = paths_[i];
    if (!p.active || p.demoted) continue;
    bool same_grp = (p.relay_group == dst.relay_group);
    if (p.min_rtt_us > 0) {
      if (best_any_min_rtt == 0 || p.min_rtt_us < best_any_min_rtt) {
        best_any_min_rtt = p.min_rtt_us;
      }
      if (same_grp &&
          (best_same_min_rtt == 0 || p.min_rtt_us < best_same_min_rtt)) {
        best_same_min_rtt = p.min_rtt_us;
      }
    }
    if (p.filled_pipe && p.bw_est_bps >= kInheritBwFloorBps) {
      if (best_any == NULL || p.bw_est_bps > best_any->bw_est_bps) {
        best_any = &p;
      }
      if (same_grp &&
          (best_same_grp == NULL || p.bw_est_bps > best_same_grp->bw_est_bps)) {
        best_same_grp = &p;
      }
    }
  }

  const PathState* best = (best_same_grp != NULL) ? best_same_grp : best_any;
  std::uint64_t best_min_rtt =
      (best_same_min_rtt > 0) ? best_same_min_rtt : best_any_min_rtt;

  if (best != NULL) {
    dst.bw_est_bps = best->bw_est_bps;
    dst.filled_pipe = true;
    dst.full_bw_bps = best->bw_est_bps;
    dst.min_rtt_us = best->min_rtt_us;
    dst.srtt_us = best->srtt_us;
    std::uint64_t rtt = (dst.min_rtt_us > 0) ? dst.min_rtt_us : dst.srtt_us;
    std::uint64_t bdp = (dst.bw_est_bps * rtt) / 1000000ull;
    dst.cwnd_bytes = std::min<std::uint64_t>(
        kMaxPathCwndBytes, std::max<std::uint64_t>(kInitCwndBytes, 2ull * bdp));
    dst.pacing_rate_bps = (dst.bw_est_bps * 5ull) / 4ull;
    dst.inv_bw_q24 =
        ComputeInvRateQ24(std::max<std::uint64_t>(dst.bw_est_bps, kMinBwFloorBps));
    dst.inv_pace_q24 = ComputeInvRateQ24(dst.pacing_rate_bps);
    dst.bw_samples[0] = best->bw_est_bps;
    dst.bw_round = 1;
    RefreshPeerStatsCache();
    return true;
  }

  // 冷态保持 Startup，仅继承最小 RTT 种子。
  dst.filled_pipe = false;
  dst.bw_est_bps = 0;
  dst.inv_bw_q24 = ComputeInvRateQ24(kMinBwFloorBps);
  dst.cwnd_bytes = kInitCwndBytes;
  if (best_min_rtt > 0) {
    dst.min_rtt_us = best_min_rtt;
    dst.srtt_us = best_min_rtt;
  }
  RefreshPeerStatsCache();
  return false;
}

std::string SessionEngine::DebugLine() const {
  static const char* const kPhase[] = {"startup", "drain", "cruise", "probe_up",
                                       "probe_drain"};
  char buf[256];
  std::string out;
  std::snprintf(buf, sizeof(buf),
                "phase=%s bw=%.2fMB/s cwnd=%.2fMB infl=%.2fMB hi=%.2fMB "
                "pace=%.2fMB/s min_rtt=%llums srtt=%llums retx=%llu xretx=%llu "
                "fec=%llu/%llu rq=%u",
                kPhase[agg_phase_ < 5 ? agg_phase_ : 2],
                agg_bw_est_bps_ / 1048576.0, agg_cwnd_bytes_ / 1048576.0,
                agg_bytes_in_flight_ / 1048576.0, agg_inflight_hi_ / 1048576.0,
                agg_pacing_rate_bps_ / 1048576.0,
                static_cast<unsigned long long>(agg_min_rtt_us_ / 1000ull),
                static_cast<unsigned long long>(agg_srtt_us_ / 1000ull),
                static_cast<unsigned long long>(retransmit_count_),
                static_cast<unsigned long long>(cross_path_retx_),
                static_cast<unsigned long long>(fec_sent_),
                static_cast<unsigned long long>(fec_recovered_),
                static_cast<unsigned>(retx_count_));
  out += buf;
  const std::uint8_t want_role = WantRole();
  for (int gi = 0; gi < relay_group_count_; ++gi) {
    const RelayGroupStat& g = relay_groups_[gi];
    int n = 0;
    int capped = 0;
    std::uint64_t infl = 0, srtt_sum = 0, sent = 0, lost = 0, dlv = 0;
    std::uint64_t min_rtt = 0;
    for (int ai = 0; ai < active_path_count_; ++ai) {
      const PathState& p = paths_[active_path_ids_[ai]];
      if (p.relay_group != g.group_id || (p.role & want_role) == 0) continue;
      if (!p.verified || p.demoted) continue;
      ++n;
      infl += p.bytes_in_flight;
      srtt_sum += p.srtt_us;
      sent += p.sent_pkts;
      lost += p.lost_pkts;
      dlv += p.delivered_bytes;
      if (p.path_inflight_cap > 0) ++capped;
      if (p.min_rtt_us > 0 && (min_rtt == 0 || p.min_rtt_us < min_rtt)) {
        min_rtt = p.min_rtt_us;
      }
    }
    if (n == 0) continue;
    std::snprintf(buf, sizeof(buf),
                  " | g%u n=%d bw=%.2f infl=%.2fMB cap=%.2fMB cong=%d "
                  "min_rtt=%llu srtt=%llu sent=%llu lost=%llu dlv=%.1fMB pcap=%d",
                  static_cast<unsigned>(g.group_id), n, g.bw_est_bps / 1048576.0,
                  infl / 1048576.0, g.inflight_cap / 1048576.0,
                  g.congested ? 1 : 0,
                  static_cast<unsigned long long>(min_rtt / 1000ull),
                  static_cast<unsigned long long>(srtt_sum / 1000ull /
                                                  static_cast<std::uint64_t>(n)),
                  static_cast<unsigned long long>(sent),
                  static_cast<unsigned long long>(lost), dlv / 1048576.0,
                  capped);
    out += buf;
  }
  return out;
}

std::uint64_t SessionEngine::AggPaceBurstUs() const {
  if (agg_min_rtt_us_ < 10000ull) return 0ull;
  return 2000ull;
}

SessionEngine::RelayGroupStat* SessionEngine::FindOrCreateGroup(
    std::uint8_t group_id) {
  for (int i = 0; i < relay_group_count_; ++i) {
    if (relay_groups_[i].group_id == group_id) {
      relay_groups_[i].active = true;
      return &relay_groups_[i];
    }
  }
  if (relay_group_count_ >= kMaxRelayGroups) return NULL;
  RelayGroupStat& g = relay_groups_[relay_group_count_++];
  g = RelayGroupStat();
  g.group_id = group_id;
  g.active = true;
  return &g;
}

const SessionEngine::RelayGroupStat* SessionEngine::FindGroup(
    std::uint8_t group_id) const {
  for (int i = 0; i < relay_group_count_; ++i) {
    if (relay_groups_[i].group_id == group_id) return &relay_groups_[i];
  }
  return NULL;
}

std::uint64_t SessionEngine::ComputeGroupInflight(std::uint8_t group_id,
                                                  std::uint8_t want_role) const {
  std::uint64_t total = 0;
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const PathState& p = paths_[active_path_ids_[ai]];
    if (p.verified && !p.demoted && (p.role & want_role) != 0 &&
        p.relay_group == group_id) {
      total += p.bytes_in_flight;
    }
  }
  return total;
}

bool SessionEngine::HasHealthyOtherGroup(std::uint8_t congested_group,
                                         std::uint8_t want_role) const {
  std::uint8_t seen[kMaxRelayGroups];
  int seen_n = 0;
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const PathState& p = paths_[active_path_ids_[ai]];
    if (!p.verified || p.demoted || (p.role & want_role) == 0) continue;
    if (p.relay_group == congested_group) continue;
    bool dup = false;
    for (int k = 0; k < seen_n; ++k) {
      if (seen[k] == p.relay_group) {
        dup = true;
        break;
      }
    }
    if (dup || seen_n >= kMaxRelayGroups) continue;
    seen[seen_n++] = p.relay_group;
    const RelayGroupStat* g = FindGroup(p.relay_group);
    if (g == NULL) return true;
    const std::uint64_t gtot = g->round_acked_pkts + g->round_lost_pkts;
    if (!g->congested &&
        (gtot < 16ull || g->round_lost_pkts * 100ull < gtot * 6ull)) {
      return true;
    }
  }
  return false;
}

bool SessionEngine::HasHealthyOtherPath(std::uint8_t skip_path,
                                        std::uint8_t want_role) const {
  int healthy = 0;
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const std::uint8_t pid = active_path_ids_[ai];
    if (pid == skip_path) continue;
    const PathState& p = paths_[pid];
    if (!p.verified || p.demoted || (p.role & want_role) == 0) continue;
    const std::uint32_t tot = p.round_acked_pkts + p.round_lost_pkts;
    const bool ok_round =
        (tot < 8u) || (static_cast<std::uint64_t>(p.round_lost_pkts) * 100ull <
                       static_cast<std::uint64_t>(tot) * 8ull);
    if (ok_round && p.loss_pml < 80u) {
      ++healthy;
      if (healthy >= 2) return true;
    }
  }
  return false;
}

void SessionEngine::EvaluatePathHealth(std::uint64_t rtt,
                                       bool* healthy_high_loss,
                                       int* healthy_paths) {
  const std::uint8_t want_role = WantRole();
  const int n_send = std::max(1, CountActiveSendPaths(want_role));
  const std::uint64_t soft_cap = std::max<std::uint64_t>(
      kInitCwndBytes,
      (agg_cwnd_bytes_ * 3ull) /
          (2ull * static_cast<std::uint64_t>(std::max(1, n_send))));

  std::uint8_t seen_grps[kMaxRelayGroups];
  int seen_n = 0;
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const PathState& p = paths_[active_path_ids_[ai]];
    if (!p.verified || p.demoted || (p.role & want_role) == 0) continue;
    bool dup = false;
    for (int k = 0; k < seen_n; ++k) {
      if (seen_grps[k] == p.relay_group) {
        dup = true;
        break;
      }
    }
    if (!dup && seen_n < kMaxRelayGroups) seen_grps[seen_n++] = p.relay_group;
  }

  int total_healthy = 0;
  std::uint64_t h_acked = 0;
  std::uint64_t h_lost = 0;

  // 按中继组独立评估单五元组健康度，防止快中继低丢包把正常运行的慢/高基线丢包中继整组误标为坏路。
  for (int gi = 0; gi < seen_n; ++gi) {
    const std::uint8_t gid = seen_grps[gi];
    std::uint16_t min_loss = 1000u;
    int active_n = 0;
    int healthy_n = 0;

    for (int ai = 0; ai < active_path_count_; ++ai) {
      PathState& p = paths_[active_path_ids_[ai]];
      if (!p.verified || p.demoted || (p.role & want_role) == 0 ||
          p.relay_group != gid) {
        continue;
      }
      ++active_n;
      const std::uint32_t tot = p.round_acked_pkts + p.round_lost_pkts;
      if (tot >= 8u) {
        const std::uint16_t cur_pml = static_cast<std::uint16_t>(
            (static_cast<std::uint64_t>(p.round_lost_pkts) * 1000ull) / tot);
        p.loss_pml = static_cast<std::uint16_t>(
            (cur_pml > p.loss_pml) ? ((p.loss_pml + cur_pml) / 2u)
                                   : ((p.loss_pml * 3u + cur_pml) / 4u));
        if (p.loss_pml < min_loss) min_loss = p.loss_pml;
      } else if (p.loss_pml > 0 && p.round_lost_pkts == 0) {
        p.loss_pml = static_cast<std::uint16_t>((p.loss_pml * 3u) / 4u);
      }
    }
    if (min_loss == 1000u) min_loss = 0;

    for (int ai = 0; ai < active_path_count_; ++ai) {
      const PathState& p = paths_[active_path_ids_[ai]];
      if (!p.verified || p.demoted || (p.role & want_role) == 0 ||
          p.relay_group != gid) {
        continue;
      }
      const std::uint32_t tot = p.round_acked_pkts + p.round_lost_pkts;
      const bool is_bad =
          (active_n >= 3 &&
           ((min_loss < 40u && p.loss_pml >= 100u) ||
            (p.loss_pml >= 120u &&
             p.loss_pml >= static_cast<std::uint16_t>(min_loss + 60u))));
      if (!is_bad && (p.loss_pml < 80u || tot < 8u)) {
        ++healthy_n;
        h_acked += p.round_acked_pkts;
        h_lost += p.round_lost_pkts;
      }
    }
    total_healthy += healthy_n;

    const bool majority_healthy =
        (healthy_n >= 2 && healthy_n * 2 >= active_n);
    for (int ai = 0; ai < active_path_count_; ++ai) {
      PathState& p = paths_[active_path_ids_[ai]];
      if (!p.verified || p.demoted || (p.role & want_role) == 0 ||
          p.relay_group != gid) {
        continue;
      }
      const bool is_bad =
          (majority_healthy &&
           ((min_loss < 40u && p.loss_pml >= 100u) ||
            (p.loss_pml >= 120u &&
             p.loss_pml >= static_cast<std::uint16_t>(min_loss + 60u))));
      if (is_bad) {
        const std::uint64_t prtt = (p.min_rtt_us > 0) ? p.min_rtt_us : rtt;
        const std::uint64_t prtt_eff =
            (p.srtt_us > prtt) ? std::min<std::uint64_t>(p.srtt_us, prtt * 2ull)
                               : prtt;
        const std::uint64_t pbdp = (p.bw_est_bps * prtt_eff) / 1000000ull;
        const std::uint64_t floor_cap = kInitCwndBytes;
        std::uint64_t target = std::max<std::uint64_t>(floor_cap, pbdp);
        if (p.path_inflight_cap > 0) {
          target = std::max<std::uint64_t>(
              floor_cap, std::min<std::uint64_t>(
                             target, (p.path_inflight_cap * 80ull) / 100ull));
        } else if (pbdp == 0) {
          target = kInitCwndBytes * 2ull;
        }
        p.path_inflight_cap = target;
        if (p.bw_est_bps > kMinBwFloorBps) {
          p.bw_est_bps = std::max<std::uint64_t>(
              kMinBwFloorBps, (p.bw_est_bps * 80ull) / 100ull);
          p.inv_bw_q24 = ComputeInvRateQ24(p.bw_est_bps);
        }
      } else if (!majority_healthy) {
        p.path_inflight_cap = 0;
      } else if (p.path_inflight_cap > 0 && p.loss_pml < 80u) {
        p.path_inflight_cap = (p.path_inflight_cap * 125ull) / 100ull;
        if (p.path_inflight_cap >= soft_cap) p.path_inflight_cap = 0;
      }
      p.round_acked_pkts = 0;
      p.round_lost_pkts = 0;
    }
  }

  if (healthy_paths != NULL) *healthy_paths = total_healthy;
  if (healthy_high_loss != NULL) {
    const std::uint64_t h_tot = h_acked + h_lost;
    *healthy_high_loss =
        (h_lost >= 12ull && h_lost * 100ull >= h_tot * 12ull);
  }
}

int SessionEngine::CountActiveSendPaths(std::uint8_t want_role) const {
  int cnt = 0;
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const PathState& p = paths_[active_path_ids_[ai]];
    if (p.verified && !p.demoted && (p.role & want_role) != 0) ++cnt;
  }
  return cnt;
}

bool SessionEngine::HasAvailableSendPath(std::uint8_t want_role) const {
  int total_active = 0;
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const PathState& p = paths_[active_path_ids_[ai]];
    if (!p.verified || p.demoted || (p.role & want_role) == 0) continue;
    ++total_active;
    const RelayGroupStat* g = FindGroup(p.relay_group);
    if (g != NULL && g->inflight_cap > 0 &&
        ComputeGroupInflight(p.relay_group, want_role) >= g->inflight_cap) {
      continue;
    }
    return true;
  }
  return total_active > 0;
}

int SessionEngine::SelectPathPass(std::uint8_t want_role, std::uint64_t now_us,
                                  std::uint8_t avoid_path, int pass,
                                  bool relax_cc) const {
  int best_id = -1;
  std::uint64_t best_eat = ~0ull;
  std::uint8_t avoid_grp =
      (avoid_path < kMaxPaths) ? paths_[avoid_path].relay_group : 0xFF;
  const int n_send = CountActiveSendPaths(want_role);
  std::uint64_t grp_inflight[kMaxRelayGroups];
  bool grp_capped[kMaxRelayGroups];
  bool grp_paced[kMaxRelayGroups];
  const std::uint64_t grp_burst_us = AggPaceBurstUs();
  int uncapped_send = 0;
  for (int gi = 0; gi < relay_group_count_; ++gi) {
    grp_inflight[gi] =
        ComputeGroupInflight(relay_groups_[gi].group_id, want_role);
    grp_capped[gi] = (relay_groups_[gi].inflight_cap > 0 &&
                      grp_inflight[gi] >= relay_groups_[gi].inflight_cap);
    grp_paced[gi] = (relay_groups_[gi].inv_pace_q24 > 0 &&
                     relay_groups_[gi].next_send_us > now_us + grp_burst_us);
  }
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const PathState& p = paths_[active_path_ids_[ai]];
    if (!p.verified || p.demoted || (p.role & want_role) == 0) continue;
    bool capped = (p.path_inflight_cap > 0 &&
                   p.bytes_in_flight >= p.path_inflight_cap);
    if (!capped) {
      for (int gi = 0; gi < relay_group_count_; ++gi) {
        if (relay_groups_[gi].group_id == p.relay_group) {
          capped = grp_capped[gi];
          break;
        }
      }
    }
    if (!capped) ++uncapped_send;
  }
  const int denom = (uncapped_send > 0) ? uncapped_send : std::max(1, n_send);
  const std::uint64_t soft_path_cap =
      (agg_has_sample_ && n_send > 1)
          ? std::max<std::uint64_t>(
                kInitCwndBytes,
                (n_send >= 4)
                    ? ((agg_cwnd_bytes_ * 3ull) /
                       (2ull * static_cast<std::uint64_t>(denom)))
                    : ((agg_cwnd_bytes_ * 2ull) /
                       static_cast<std::uint64_t>(denom)))
          : kMaxPathCwndBytes;

  for (int ai = 0; ai < active_path_count_; ++ai) {
    int i = static_cast<int>(active_path_ids_[ai]);
    const PathState& p = paths_[i];
    if (!p.verified || p.demoted) continue;
    if ((p.role & want_role) == 0) continue;
    if (!relax_cc) {
      if (agg_has_sample_ && n_send > 1) {
        bool g_cap = false;
        bool g_pace = false;
        for (int gi = 0; gi < relay_group_count_; ++gi) {
          if (relay_groups_[gi].group_id == p.relay_group) {
            g_cap = grp_capped[gi];
            g_pace = grp_paced[gi];
            break;
          }
        }
        if (g_pace) continue;
        if (uncapped_send > 0) {
          if (p.path_inflight_cap > 0 &&
              p.bytes_in_flight >= p.path_inflight_cap) {
            continue;
          }
          if (g_cap) continue;
        }
        std::uint64_t path_cap = std::max(p.cwnd_bytes, soft_path_cap);
        if (p.bytes_in_flight >= path_cap) continue;
      } else {
        if (p.bytes_in_flight >= p.cwnd_bytes ||
            p.next_send_us > now_us + PathPaceBurstUs(p)) {
          continue;
        }
      }
    }

    if (avoid_path < kMaxPaths) {
      if (pass == 0 && (i == static_cast<int>(avoid_path) ||
                        p.relay_group == avoid_grp)) {
        continue;
      }
      if (pass == 1 && i == static_cast<int>(avoid_path)) continue;
    }

    std::uint64_t inv_bw =
        p.filled_pipe
            ? p.inv_bw_q24
            : ((p.bw_est_bps > cached_max_peer_bw_)
                   ? p.inv_bw_q24
                   : cached_max_peer_inv_bw_q24_);
    // 未拥塞健康路径禁止因历史低带宽样本导致 inv_bw 过大而在 EAT 中被永久饿死。
    if (p.filled_pipe && p.path_inflight_cap == 0 && p.loss_pml < 100u &&
        cached_max_peer_inv_bw_q24_ > 0) {
      const RelayGroupStat* g = FindGroup(p.relay_group);
      if (g == NULL || !g->congested) {
        const std::uint64_t floor_inv = cached_max_peer_inv_bw_q24_ * 4ull;
        if (inv_bw > floor_inv) inv_bw = floor_inv;
      }
    }
    std::uint64_t srtt = p.srtt_us;
    if (p.min_rtt_us == 0) {
      srtt = (cached_min_peer_srtt_ > 0) ? (cached_min_peer_srtt_ + 5000ull)
                                         : 30000ull;
    } else if (p.bytes_in_flight == 0 && p.last_ack_us > 0 &&
               now_us > p.last_ack_us + 2000000ull &&
               srtt > p.min_rtt_us + 50000ull) {
      // 闲置超过 2s 的路径不再沿用历史排队 srtt，避免排队排空后永久饿死。
      srtt = p.min_rtt_us + 50000ull;
    }
    std::uint64_t eat =
        (srtt >> 1) + ((p.bytes_in_flight * inv_bw) >> 24);
    if (p.loss_pml >= 50u) {
      eat += static_cast<std::uint64_t>(p.loss_pml) * 250ull;
    }
    if (p.pto_count > 0) {
      eat += static_cast<std::uint64_t>(p.pto_count) * 20000ull;
    }
    if (best_id < 0 || eat < best_eat ||
        (eat == best_eat &&
         p.bytes_in_flight < paths_[best_id].bytes_in_flight)) {
      best_id = i;
      best_eat = eat;
    }
  }
  return best_id;
}

int SessionEngine::SelectSendPathEx(std::uint8_t want_role,
                                    std::uint64_t now_us,
                                    std::uint8_t avoid_path,
                                    bool allow_cwnd_margin,
                                    bool bypass_cc) const {
  if (!bypass_cc && !agg_has_sample_) {
    // 冷启动未收到首包 ACK 前，若多路径均为默认初始窗口，限制首 RTT 突发 <= 128KB，
    // 防止 16 路瞬间无平滑注入 700KB+ 撑爆浅队列并提前打断 Startup。
    const int n_send = CountActiveSendPaths(want_role);
    if (n_send > 2) {
      bool manual_boost = false;
      for (int ai = 0; ai < active_path_count_; ++ai) {
        const PathState& p = paths_[active_path_ids_[ai]];
        if (p.verified && !p.demoted && (p.role & want_role) != 0 &&
            p.cwnd_bytes > kInitCwndBytes) {
          manual_boost = true;
          break;
        }
      }
      if (!manual_boost) {
        const std::uint64_t cold_cap =
            allow_cwnd_margin ? (192ull * 1024ull) : (128ull * 1024ull);
        if (agg_bytes_in_flight_ >= cold_cap) return -1;
      }
    }
  }
  if (!bypass_cc && agg_has_sample_) {
    std::uint64_t cwnd_lim =
        allow_cwnd_margin ? (agg_cwnd_bytes_ + 64ull * 1024ull)
                          : agg_cwnd_bytes_;
    if (agg_bytes_in_flight_ >= cwnd_lim) return -1;
    if (agg_inv_pace_q24_ > 0 &&
        agg_next_send_us_ > now_us + AggPaceBurstUs()) {
      return -1;
    }
  }
  if (avoid_path < kMaxPaths) {
    burst_path_left_ = 0;
    int p0 = SelectPathPass(want_role, now_us, avoid_path, 0, bypass_cc);
    if (p0 >= 0) return p0;
    int p1 = SelectPathPass(want_role, now_us, avoid_path, 1, bypass_cc);
    if (p1 >= 0) return p1;
    return SelectPathPass(want_role, now_us, avoid_path, 2, bypass_cc);
  }
  if (!bypass_cc && !FecEnabled() && burst_path_left_ > 0 &&
      burst_path_id_ < kMaxPaths) {
    const PathState& bp = paths_[burst_path_id_];
    const int n_send = CountActiveSendPaths(want_role);
    const RelayGroupStat* bg = FindGroup(bp.relay_group);
    const bool group_capped =
        (agg_has_sample_ && n_send > 1 && bg != NULL &&
         ((bg->inflight_cap > 0 &&
           ComputeGroupInflight(bp.relay_group, want_role) >= bg->inflight_cap) ||
          (bg->inv_pace_q24 > 0 &&
           bg->next_send_us > now_us + AggPaceBurstUs())));
    const bool single_path_capped =
        (agg_has_sample_ && n_send > 1 && bp.path_inflight_cap > 0 &&
         bp.bytes_in_flight >= bp.path_inflight_cap);
    const bool path_ok =
        !group_capped && !single_path_capped && bp.loss_pml < 100u &&
        ((agg_has_sample_ && n_send > 1)
             ? (bp.bytes_in_flight <
                std::max<std::uint64_t>(
                    bp.cwnd_bytes,
                    std::max<std::uint64_t>(
                        kInitCwndBytes,
                        (agg_cwnd_bytes_ * 2ull) /
                            static_cast<std::uint64_t>(n_send))))
             : (bp.bytes_in_flight < bp.cwnd_bytes &&
                bp.next_send_us <= now_us + PathPaceBurstUs(bp)));
    if (bp.active && bp.verified && !bp.demoted &&
        (bp.role & want_role) != 0 && path_ok) {
      burst_path_left_--;
      return static_cast<int>(burst_path_id_);
    }
    burst_path_left_ = 0;
  }
  int pid = SelectPathPass(want_role, now_us, 0xFF, 2, bypass_cc);
  if (pid >= 0 && !bypass_cc && !FecEnabled()) {
    const PathState& sp = paths_[pid];
    if (PathPaceBurstUs(sp) > 0) {
      burst_path_id_ = static_cast<std::uint8_t>(pid);
      burst_path_left_ = 3;
    }
  }
  return pid;
}

int SessionEngine::SelectSendPath(std::uint8_t want_role, std::uint64_t now_us,
                                  std::uint8_t avoid_path) const {
  return SelectSendPathEx(want_role, now_us, avoid_path, false, false);
}

int SessionEngine::SelectAckPath(std::uint8_t want_role) const {
  for (int pass = 0; pass < 2; ++pass) {
    std::uint8_t role_mask = (pass == 0) ? want_role : kRoleBoth;
    std::uint64_t best_rtt = ~0ull;
    int cand[kMaxPaths];
    int cand_n = 0;
    for (int ai = 0; ai < active_path_count_; ++ai) {
      int i = static_cast<int>(active_path_ids_[ai]);
      const PathState& p = paths_[i];
      if (!p.verified || p.demoted) continue;
      if ((p.role & role_mask) == 0) continue;
      if (p.srtt_us < best_rtt) best_rtt = p.srtt_us;
      cand[cand_n++] = i;
    }
    if (cand_n == 0) continue;
    int good[kMaxPaths];
    int good_n = 0;
    std::uint64_t rtt_lim = best_rtt + 30000ull;
    for (int k = 0; k < cand_n; ++k) {
      if (paths_[cand[k]].srtt_us <= rtt_lim) good[good_n++] = cand[k];
    }
    if (good_n == 0) return cand[ack_path_rr_++ % static_cast<std::uint32_t>(cand_n)];
    return good[ack_path_rr_++ % static_cast<std::uint32_t>(good_n)];
  }
  return -1;
}

void SessionEngine::UpdatePathBbrOnAck(std::uint8_t path_id,
                                       std::uint64_t now_us,
                                       std::uint64_t send_us,
                                       std::size_t bytes,
                                       std::uint64_t rtt_us) {
  (void)send_us;
  if (path_id >= kMaxPaths || !paths_[path_id].active) return;
  PathState& p = paths_[path_id];
  const std::uint64_t old_min_rtt = p.min_rtt_us;
  const std::uint64_t old_bw = p.bw_est_bps;
  const bool old_filled = p.filled_pipe;

  std::uint64_t clamped_rtt = std::max<std::uint64_t>(rtt_us, 500ull);
  if (p.min_rtt_us == 0) {
    p.min_rtt_us = clamped_rtt;
    p.srtt_us = clamped_rtt;
  } else {
    if (clamped_rtt < p.min_rtt_us) p.min_rtt_us = clamped_rtt;
    p.srtt_us = (p.srtt_us * 7ull + clamped_rtt) / 8ull;
  }

  p.delivered_bytes += bytes;
  p.round_delivered += bytes;
  if (p.round_start_us == 0) {
    p.round_start_us = now_us;
  }

  std::uint64_t dt = (now_us > p.round_start_us) ? (now_us - p.round_start_us) : 0;
  std::uint64_t round_min_us = std::max<std::uint64_t>(p.min_rtt_us, 10000ull);
  if (dt > round_min_us * 4ull) {
    // 路径刚从空闲/应用受限间隙恢复：重置采样轮次，禁止用空闲间隔拉低带宽估计。
    p.round_start_us = now_us;
    p.round_delivered = bytes;
    if (p.filled_pipe && p.bw_est_bps < kInheritBwFloorBps) {
      p.filled_pipe = false;
      p.full_bw_cnt = 0;
      p.full_bw_bps = p.bw_est_bps;
    }
  } else if (dt >= round_min_us && p.round_delivered > 0) {
    std::uint64_t sample_bps = (p.round_delivered * 1000000ull) / dt;
    bool pipe_busy = (p.bytes_in_flight >= (p.cwnd_bytes / 2ull)) ||
                     (p.round_delivered >= p.cwnd_bytes);
    if (pipe_busy || sample_bps >= p.bw_est_bps) {
      p.bw_samples[p.bw_round % 10u] = sample_bps;
      p.bw_round++;
      std::uint64_t max_bw = 0;
      for (int i = 0; i < 10; ++i) {
        if (p.bw_samples[i] > max_bw) max_bw = p.bw_samples[i];
      }
      p.bw_est_bps = max_bw;
    }
    if (p.bw_est_bps < (p.full_bw_bps / 2ull)) {
      p.full_bw_bps = p.bw_est_bps;
      p.full_bw_cnt = 0;
      p.filled_pipe = false;
    } else if (p.bw_est_bps >= p.full_bw_bps + (p.full_bw_bps / 4ull)) {
      p.full_bw_bps = p.bw_est_bps;
      p.full_bw_cnt = 0;
      p.filled_pipe = false;
    } else if (!p.filled_pipe &&
               (pipe_busy || agg_filled_pipe_) &&
               p.full_bw_bps >= kInheritBwFloorBps) {
      p.full_bw_cnt++;
      if (p.full_bw_cnt >= 3) p.filled_pipe = true;
    }
    p.round_start_us = now_us;
    p.round_delivered = 0;
  }

  if (!p.filled_pipe || p.bw_est_bps != old_bw ||
      p.min_rtt_us != old_min_rtt || p.filled_pipe != old_filled) {
    std::uint64_t rtt = (p.min_rtt_us > 0) ? p.min_rtt_us : p.srtt_us;
    std::uint64_t bdp = (p.bw_est_bps * rtt) / 1000000ull;
    std::uint64_t new_pace = 0;
    if (!p.filled_pipe) {
      std::uint64_t grow =
          p.cwnd_bytes + (static_cast<std::uint64_t>(bytes) * 3ull) / 2ull;
      std::uint64_t target = std::max<std::uint64_t>(kInitCwndBytes, grow);
      p.cwnd_bytes = std::min<std::uint64_t>(kMaxPathCwndBytes, target);
      std::uint64_t est = (p.bw_est_bps > 0)
                              ? p.bw_est_bps
                              : (p.cwnd_bytes * 1000000ull) /
                                    std::max<std::uint64_t>(rtt, 1000ull);
      new_pace =
          std::max<std::uint64_t>((est * 5ull) / 2ull, kMinBwFloorBps * 2ull);
    } else {
      std::uint64_t steady =
          std::max<std::uint64_t>(kInitCwndBytes, 2ull * bdp);
      p.cwnd_bytes = std::min<std::uint64_t>(kMaxPathCwndBytes, steady);
      new_pace = std::max<std::uint64_t>((p.bw_est_bps * 5ull) / 4ull,
                                         kMinBwFloorBps * 2ull);
    }
    if (p.bw_est_bps != old_bw || p.inv_bw_q24 == 0) {
      p.inv_bw_q24 = ComputeInvRateQ24(
          std::max<std::uint64_t>(p.bw_est_bps, kMinBwFloorBps));
    }
    if (new_pace != p.pacing_rate_bps || p.inv_pace_q24 == 0) {
      p.pacing_rate_bps = new_pace;
      p.inv_pace_q24 = ComputeInvRateQ24(p.pacing_rate_bps);
    }
    if (p.bw_est_bps != old_bw || p.min_rtt_us != old_min_rtt) {
      RefreshPeerStatsCache();
    }
  } else if (cached_min_peer_srtt_ == 0 || p.srtt_us < cached_min_peer_srtt_) {
    cached_min_peer_srtt_ = p.srtt_us;
  }
}

void SessionEngine::RefreshGroupPacing() {
  const std::uint8_t want_role = WantRole();
  int active_groups = 0;
  bool grp_active[kMaxRelayGroups];
  for (int gi = 0; gi < relay_group_count_; ++gi) {
    grp_active[gi] = false;
    for (int ai = 0; ai < active_path_count_; ++ai) {
      const PathState& p = paths_[active_path_ids_[ai]];
      if (p.verified && !p.demoted && (p.role & want_role) != 0 &&
          p.relay_group == relay_groups_[gi].group_id) {
        grp_active[gi] = true;
        ++active_groups;
        break;
      }
    }
  }
  if (active_groups <= 1) {
    for (int gi = 0; gi < relay_group_count_; ++gi) {
      relay_groups_[gi].inv_pace_q24 = 0;
    }
    return;
  }
  for (int gi = 0; gi < relay_group_count_; ++gi) {
    RelayGroupStat& g = relay_groups_[gi];
    // 仅对当前轮次仍处于拥塞的中继组施加组级平滑限速；
    // 拥塞解除后立即撤除组级 pacing，防止组带宽被锁死在低估样本上无法回升。
    if (!grp_active[gi] || g.bw_est_bps < kInheritBwFloorBps || !g.congested) {
      g.inv_pace_q24 = 0;
      continue;
    }
    const std::uint64_t g_pace = (g.bw_est_bps * 115ull) / 100ull;
    g.inv_pace_q24 = ComputeInvRateQ24(
        std::max<std::uint64_t>(g_pace, kMinBwFloorBps * 2ull));
  }
}

void SessionEngine::RefreshAggBbrTargets() {
  const std::uint64_t rtt =
      (agg_min_rtt_us_ > 0) ? agg_min_rtt_us_ : agg_srtt_us_;
  // 跨洋链路常存在外部背景流量导致的稳态排队延迟（srtt > min_rtt）。
  // 将有效 RTT 上限收紧到 1.5*min_rtt，兼顾 +90ms 外部排队与自发缓冲膨胀防护。
  const std::uint64_t rtt_eff =
      (agg_srtt_us_ > rtt)
          ? std::min<std::uint64_t>(agg_srtt_us_, (rtt * 3ull) / 2ull)
          : rtt;
  const std::uint64_t bdp = (agg_bw_est_bps_ * rtt) / 1000000ull;
  const std::uint64_t bdp_eff = (agg_bw_est_bps_ * rtt_eff) / 1000000ull;
  const int n_send = std::max(1, CountActiveSendPaths(WantRole()));
  const std::uint64_t min_cwnd = std::max<std::uint64_t>(
      kInitCwndBytes * static_cast<std::uint64_t>(std::min(n_send, 4)),
      128ull * 1024ull);
  const std::uint64_t max_agg_cwnd =
      static_cast<std::uint64_t>(kSendRingSize - 256u) * kMaxWirePacket;
  const std::uint64_t est =
      (agg_bw_est_bps_ > 0)
          ? agg_bw_est_bps_
          : (agg_cwnd_bytes_ * 1000000ull) / std::max<std::uint64_t>(rtt, 1000ull);
  std::uint64_t target_cwnd = agg_cwnd_bytes_;
  std::uint64_t new_pace = 0;

  if (agg_phase_ == kAggStartup) {
    target_cwnd = std::max<std::uint64_t>(min_cwnd, agg_cwnd_bytes_);
    if (bdp > 0) {
      const std::uint64_t start_cap = std::max<std::uint64_t>(
          2ull * bdp, (bdp_eff * 3ull) / 2ull);
      target_cwnd = std::min<std::uint64_t>(
          target_cwnd, std::max<std::uint64_t>(min_cwnd, start_cap));
    }
    new_pace = std::max<std::uint64_t>(est * 2ull, kMinBwFloorBps * 2ull);
  } else if (agg_phase_ == kAggDrain) {
    const std::uint64_t drain_cwnd = (bdp * 5ull) / 4ull;
    target_cwnd = std::max<std::uint64_t>(min_cwnd, drain_cwnd);
    new_pace = std::max<std::uint64_t>((est * 3ull) / 4ull, kMinBwFloorBps * 2ull);
  } else if (agg_phase_ == kAggProbeUp) {
    // 仅低速温会话爬坡阶段（<10MB/s）允许 1.5x/1.75x 指数上探；高速稳态固定 1.25x 温和试探，
    // 避免单轮超发 1.75x 触发大面积丢包与带宽断崖。
    const bool fast_ramp = (agg_bw_est_bps_ < 10ull * 1024ull * 1024ull);
    const std::uint64_t pace_num =
        (!fast_ramp || agg_probe_up_rounds_ == 0) ? 5ull
        : (agg_probe_up_rounds_ == 1 ? 3ull : 7ull);
    const std::uint64_t pace_den =
        (!fast_ramp || agg_probe_up_rounds_ == 0) ? 4ull
        : (agg_probe_up_rounds_ == 1 ? 2ull : 4ull);
    const std::uint64_t cwnd_mul =
        (!fast_ramp || agg_probe_up_rounds_ == 0)
            ? (fast_ramp ? 18ull : 15ull)
            : (agg_probe_up_rounds_ == 1 ? 20ull : 22ull);
    const std::uint64_t probe_cap_mul = fast_ramp ? 22ull : 17ull;
    const std::uint64_t probe_eff = std::min<std::uint64_t>(
        (bdp_eff * pace_num) / pace_den + (bdp / 5ull),
        (bdp * probe_cap_mul) / 10ull);
    const std::uint64_t probe_base =
        (bdp > 6ull * 1024ull * 1024ull && agg_probe_up_rounds_ == 0)
            ? (bdp + std::max<std::uint64_t>(bdp / 3ull, 3ull * 1024ull * 1024ull))
            : ((bdp * cwnd_mul) / 10ull);
    target_cwnd = std::max<std::uint64_t>(
        min_cwnd, std::max<std::uint64_t>(probe_base, probe_eff));
    new_pace = std::max<std::uint64_t>((est * pace_num) / pace_den,
                                       kMinBwFloorBps * 2ull);
  } else if (agg_phase_ == kAggProbeDrain) {
    const std::uint64_t pd_cwnd =
        std::max<std::uint64_t>((bdp * 5ull) / 4ull, (bdp_eff * 105ull) / 100ull);
    target_cwnd = std::max<std::uint64_t>(min_cwnd, pd_cwnd);
    const std::uint64_t pd_pct =
        (rtt > 0 && agg_srtt_us_ > rtt + 30000ull) ? 75ull : 88ull;
    new_pace =
        std::max<std::uint64_t>((est * pd_pct) / 100ull, kMinBwFloorBps * 2ull);
  } else {
    const std::uint64_t cruise_base =
        (bdp > 2ull * 1024ull * 1024ull)
            ? std::min<std::uint64_t>(
                  (bdp * 175ull) / 100ull,
                  bdp + std::max<std::uint64_t>(bdp / 3ull,
                                                1024ull * 1024ull))
            : ((bdp * 175ull) / 100ull);
    const std::uint64_t cruise_cwnd =
        std::max<std::uint64_t>(cruise_base, (bdp_eff * 120ull) / 100ull);
    target_cwnd = std::max<std::uint64_t>(min_cwnd, cruise_cwnd);
    new_pace = std::max<std::uint64_t>(est, kMinBwFloorBps * 2ull);
  }

  // 排队膨胀（srtt 远超 2*min_rtt + 40ms）：收紧 cwnd 至 1.25*BDP 并略降 pacing，加速排空自建队列。
  if (rtt > 0 && agg_srtt_us_ > rtt * 2ull + kQueueBloatSlackUs) {
    const std::uint64_t bloat_cap =
        std::max<std::uint64_t>(min_cwnd, (bdp * 5ull) / 4ull);
    if (target_cwnd > bloat_cap) target_cwnd = bloat_cap;
    const std::uint64_t drain_pace =
        std::max<std::uint64_t>((est * 90ull) / 100ull, kMinBwFloorBps * 2ull);
    if (new_pace > drain_pace) new_pace = drain_pace;
  }

  if (agg_inflight_hi_ > 0 && agg_phase_ != kAggProbeUp) {
    std::uint64_t hi_cap = std::max<std::uint64_t>(
        min_cwnd,
        std::max<std::uint64_t>((agg_inflight_hi_ * 85ull) / 100ull,
                                (bdp * 5ull) / 4ull));
    if (target_cwnd > hi_cap) target_cwnd = hi_cap;
  } else if (agg_inflight_hi_ > 0 && agg_phase_ == kAggProbeUp &&
             agg_probe_up_rounds_ == 0) {
    // ProbeUp 首轮从 inflight_hi 上浮 25% 试探，防止瞬间跳窗 2x 打爆浅队列限速器。
    const std::uint64_t probe_hi = std::max<std::uint64_t>(
        min_cwnd,
        std::max<std::uint64_t>((agg_inflight_hi_ * 125ull) / 100ull,
                                (bdp * 7ull) / 4ull));
    if (target_cwnd > probe_hi) target_cwnd = probe_hi;
  }
  agg_cwnd_bytes_ = std::min(max_agg_cwnd, std::max(min_cwnd, target_cwnd));
  if (new_pace != agg_pacing_rate_bps_ || agg_inv_pace_q24_ == 0) {
    agg_pacing_rate_bps_ = new_pace;
    agg_inv_pace_q24_ = ComputeInvRateQ24(agg_pacing_rate_bps_);
  }
  RefreshGroupPacing();
}

void SessionEngine::UpdateAggBbrOnAck(std::uint64_t now_us,
                                      const SentSlot& slot, std::size_t bytes,
                                      std::uint64_t rtt_us) {
  std::uint64_t clamped_rtt = std::max<std::uint64_t>(rtt_us, 500ull);
  if (!agg_has_sample_) {
    agg_has_sample_ = true;
    agg_min_rtt_us_ = clamped_rtt;
    agg_srtt_us_ = clamped_rtt;
    const int n_send = std::max(1, CountActiveSendPaths(WantRole()));
    const std::uint64_t init_cwnd = std::max<std::uint64_t>(
        kInitCwndBytes * static_cast<std::uint64_t>(std::min(n_send, 4)),
        128ull * 1024ull);
    const std::uint64_t max_agg_cwnd =
        static_cast<std::uint64_t>(kSendRingSize - 256u) * kMaxWirePacket;
    agg_cwnd_bytes_ = std::min<std::uint64_t>(
        max_agg_cwnd,
        std::max<std::uint64_t>(init_cwnd, agg_bytes_in_flight_ + kInitCwndBytes));
    agg_round_start_us_ = now_us;
    agg_round_end_seq_ = next_tx_seq_;
  } else {
    if (clamped_rtt < agg_min_rtt_us_) agg_min_rtt_us_ = clamped_rtt;
    agg_srtt_us_ = (agg_srtt_us_ * 7ull + clamped_rtt) / 8ull;
  }

  const std::uint64_t idle_gap =
      std::max<std::uint64_t>(agg_min_rtt_us_ * 4ull, 200000ull);
  if (agg_last_ack_us_ > 0 && now_us > agg_last_ack_us_ + idle_gap) {
    agg_round_start_us_ = now_us;
    agg_round_end_seq_ = next_tx_seq_;
    agg_round_acked_bytes_ = 0;
    agg_round_acked_pkts_ = 0;
    agg_round_lost_pkts_ = 0;
    agg_round_max_bw_ = 0;
    agg_next_send_us_ = now_us;
    if (now_us > agg_last_ack_us_ + 1500000ull) {
      agg_inflight_hi_ = 0;
      agg_probe_base_bw_ = 0;
      if (agg_bw_est_bps_ < kInheritBwFloorBps) {
        agg_filled_pipe_ = false;
        agg_phase_ = kAggStartup;
        agg_full_bw_cnt_ = 0;
        agg_full_bw_bps_ = agg_bw_est_bps_;
      } else if (agg_phase_ == kAggCruise) {
        agg_cruise_rounds_ = 3u;
      }
    }
  }
  agg_last_ack_us_ = now_us;

  agg_delivered_bytes_ += bytes;
  agg_delivered_time_us_ = now_us;
  if (slot.send_us > agg_first_sent_us_) agg_first_sent_us_ = slot.send_us;
  agg_round_acked_bytes_ += bytes;
  agg_round_acked_pkts_++;

  const std::uint64_t delivered =
      (agg_delivered_bytes_ > slot.delivered_at_send)
          ? (agg_delivered_bytes_ - slot.delivered_at_send)
          : 0ull;
  const std::uint64_t send_elapsed =
      (slot.send_us > slot.first_sent_at_send)
          ? (slot.send_us - slot.first_sent_at_send)
          : 0ull;
  const std::uint64_t ack_elapsed =
      (now_us > slot.delivered_time_at_send)
          ? (now_us - slot.delivered_time_at_send)
          : 0ull;
  const std::uint64_t interval = std::max(send_elapsed, ack_elapsed);
  const std::uint64_t min_interval =
      std::max<std::uint64_t>((agg_min_rtt_us_ * 3ull) / 4ull, 5000ull);
  if (delivered > 0 && interval >= min_interval) {
    std::uint64_t sample_bps = (delivered * 1000000ull) / interval;
    if (sample_bps > agg_round_max_bw_) agg_round_max_bw_ = sample_bps;
    if (sample_bps > agg_bw_est_bps_) {
      agg_bw_est_bps_ = sample_bps;
      agg_bw_samples_[agg_bw_round_ % 8u] = sample_bps;
      if (agg_phase_ != kAggStartup) RefreshAggBbrTargets();
    }
  }

  if (agg_phase_ == kAggStartup) {
    const std::uint64_t max_agg_cwnd =
        static_cast<std::uint64_t>(kSendRingSize - 256u) * kMaxWirePacket;
    agg_cwnd_bytes_ = std::min(max_agg_cwnd, agg_cwnd_bytes_ + bytes);
    RefreshAggBbrTargets();
  }
}

void SessionEngine::MaybeAdvanceAggRound(std::uint64_t now_us,
                                         std::uint32_t acked_seq) {
  if (!agg_has_sample_ || agg_round_start_us_ == 0) return;
  const std::uint64_t round_min_us =
      std::max<std::uint64_t>(agg_min_rtt_us_, 10000ull);
  const std::uint64_t dt =
      (now_us > agg_round_start_us_) ? (now_us - agg_round_start_us_) : 0ull;
  if (dt < round_min_us) return;
  if (agg_round_end_seq_ != 0 && SeqLt(acked_seq, agg_round_end_seq_) &&
      dt < round_min_us * 2ull) {
    return;
  }

  const std::uint64_t rtt =
      (agg_min_rtt_us_ > 0) ? agg_min_rtt_us_ : agg_srtt_us_;
  const std::uint64_t bdp = (agg_bw_est_bps_ * rtt) / 1000000ull;
  const std::uint64_t total_pkts = agg_round_acked_pkts_ + agg_round_lost_pkts_;
  // 跨洋 UDP 基线随机丢包常在 1%~5%，仅在 >=12% 拥塞级丢包时主动压低带宽/inflight，
  // 避免将基线随机丢包误判为拥塞而锁死在 3~5MB/s；真实交付率本身已剔除丢包。
  const bool high_loss =
      (agg_round_lost_pkts_ >= 12ull &&
       agg_round_lost_pkts_ * 100ull >= total_pkts * 12ull);
  const std::uint64_t avg_bps =
      (agg_round_acked_bytes_ > 0) ? (agg_round_acked_bytes_ * 1000000ull) / dt
                                   : 0ull;
  const std::uint64_t sample_bps =
      (agg_round_max_bw_ > 0) ? agg_round_max_bw_ : avg_bps;
  const bool pipe_busy =
      (agg_bytes_in_flight_ >= std::max<std::uint64_t>(kInitCwndBytes, bdp / 2ull)) ||
      (agg_round_acked_bytes_ >= std::max<std::uint64_t>(kInitCwndBytes, bdp / 2ull)) ||
      (total_stream_tx_bytes_ > 0) || (retx_count_ > 0);

  // 逐中继组评估：区分"单中继瓶颈"与"共享瓶颈"，前者仅限流慢中继让快中继跑满，后者走全会话收敛。
  int active_send_groups = 0;
  int healthy_groups = 0;
  for (int gi = 0; gi < relay_group_count_; ++gi) {
    RelayGroupStat& g = relay_groups_[gi];
    bool has_path = false;
    for (int ai = 0; ai < active_path_count_; ++ai) {
      const PathState& p = paths_[active_path_ids_[ai]];
      if (p.verified && !p.demoted && (p.role & WantRole()) != 0 &&
          p.relay_group == g.group_id) {
        has_path = true;
        break;
      }
    }
    if (!has_path) continue;
    ++active_send_groups;
    const std::uint64_t gtot = g.round_acked_pkts + g.round_lost_pkts;
    const std::uint64_t g_bps =
        (g.round_acked_bytes > 0) ? (g.round_acked_bytes * 1000000ull) / dt : 0ull;
    const bool g_high_loss =
        (g.round_lost_pkts >= 12ull && g.round_lost_pkts * 100ull >= gtot * 12ull);
    const std::uint64_t g_rtt = (g.min_rtt_us > 0) ? g.min_rtt_us : rtt;
    if (g_high_loss) {
      g.congested = true;
      const std::uint64_t g_floor = (g.bw_est_bps * 75ull) / 100ull;
      const std::uint64_t g_cap_bw =
          (g_bps > 0) ? std::max<std::uint64_t>(g_bps, g_floor)
                      : std::max<std::uint64_t>(
                            kMinBwFloorBps, (g.bw_est_bps * 85ull) / 100ull);
      for (int i = 0; i < 6; ++i) {
        if (g.bw_samples[i] > g_cap_bw) g.bw_samples[i] = g_cap_bw;
      }
      g.bw_samples[g.bw_round++ % 6u] = std::max(g_cap_bw, kMinBwFloorBps);
      g.bw_est_bps = *std::max_element(g.bw_samples, g.bw_samples + 6);
    } else {
      g.congested = false;
      if (g_bps > 0) {
        g.bw_samples[g.bw_round++ % 6u] = g_bps;
        g.bw_est_bps = *std::max_element(g.bw_samples, g.bw_samples + 6);
      }
      if ((gtot >= 16ull && g.round_lost_pkts * 100ull < gtot * 6ull) ||
          (gtot < 16ull && ComputeGroupInflight(g.group_id, WantRole()) < 256ull * 1024ull)) {
        ++healthy_groups;
      }
    }
    if (g_high_loss && active_send_groups > 0) {
      const std::uint64_t g_bdp = (g.bw_est_bps * g_rtt) / 1000000ull;
      const std::uint64_t target_cap =
          std::max<std::uint64_t>(256ull * 1024ull, (g_bdp * 120ull) / 100ull);
      g.inflight_cap = (g.inflight_cap == 0)
                           ? target_cap
                           : std::min(g.inflight_cap, target_cap);
    } else if (!g_high_loss && g.inflight_cap > 0) {
      if (g.round_acked_bytes >= g.inflight_cap / 2ull || g_bps >= g.bw_est_bps ||
          g.round_lost_pkts * 100ull < gtot * 5ull) {
        g.inflight_cap = (g.inflight_cap * 150ull) / 100ull;
        if (g.inflight_cap >= agg_cwnd_bytes_) g.inflight_cap = 0;
      }
    }
    g.round_acked_bytes = 0;
    g.round_acked_pkts = 0;
    g.round_lost_pkts = 0;
  }
  // 仅单一中继组活跃或全组共同遇瓶颈（无健康备用组）时，清除各组限流改由全会话拥塞控制主导。
  if (active_send_groups <= 1 || healthy_groups == 0) {
    for (int gi = 0; gi < relay_group_count_; ++gi) {
      relay_groups_[gi].inflight_cap = 0;
    }
  }
  bool healthy_path_high_loss = false;
  int healthy_paths = 0;
  EvaluatePathHealth(rtt, &healthy_path_high_loss, &healthy_paths);
  // 仅当至少半数活跃五元组健康（且 >=2 条）时才视为孤立坏路，
  // 防止大面积共享瓶颈丢包时少数偶然低丢包路径掩盖全会话拥塞信号。
  const int active_send_n = std::max(1, CountActiveSendPaths(WantRole()));
  const bool path_isolated_loss =
      (healthy_paths >= 2 && healthy_paths * 2 >= active_send_n &&
       !healthy_path_high_loss);
  const bool queue_bloated =
      (rtt > 0 && agg_srtt_us_ > rtt * 2ull + kQueueBloatSlackUs);
  // 延迟型过载：深缓冲队列严重膨胀且实测交付率已明显低于陈旧带宽估计。
  const bool delay_overpacing =
      queue_bloated && agg_bytes_in_flight_ > bdp && sample_bps > 0 &&
      sample_bps < (agg_bw_est_bps_ * 85ull) / 100ull;
  const bool session_high_loss =
      high_loss && !path_isolated_loss &&
      (active_send_groups <= 1 || healthy_groups == 0);

  if (session_high_loss) {
    // 发生全会话共享瓶颈拥塞丢包：按实测交付率平滑收敛带宽（单轮最多降 30%）与 inflight 上限。
    const std::uint64_t bw_floor = (agg_bw_est_bps_ * 70ull) / 100ull;
    const std::uint64_t damped = std::max<std::uint64_t>(
        sample_bps, (agg_bw_est_bps_ * 85ull) / 100ull);
    const std::uint64_t cap_bw =
        (sample_bps > 0 && agg_round_lost_pkts_ * 100ull >= total_pkts * 18ull)
            ? std::min<std::uint64_t>(
                  damped,
                  std::max<std::uint64_t>((sample_bps * 105ull) / 100ull,
                                          bw_floor))
            : damped;
    for (int i = 0; i < 8; ++i) {
      if (agg_bw_samples_[i] > cap_bw) agg_bw_samples_[i] = cap_bw;
    }
    agg_bw_samples_[agg_bw_round_++ % 8u] = std::max(sample_bps, kMinBwFloorBps);
    agg_bw_est_bps_ = *std::max_element(agg_bw_samples_, agg_bw_samples_ + 8);
    const std::uint64_t cur_bdp = (agg_bw_est_bps_ * rtt) / 1000000ull;
    const std::uint64_t ref_infl = std::min<std::uint64_t>(
        agg_cwnd_bytes_,
        std::max<std::uint64_t>(cur_bdp, agg_bytes_in_flight_));
    const std::uint64_t target_hi = std::max<std::uint64_t>(
        (cur_bdp * 3ull) / 2ull, (ref_infl * 90ull) / 100ull);
    agg_inflight_hi_ = (agg_inflight_hi_ == 0)
                           ? target_hi
                           : std::min(agg_inflight_hi_, target_hi);
  } else if (delay_overpacing) {
    // 深缓冲无丢包过速：仅温和收敛带宽峰值并转入排空，不锁死 inflight_hi。
    const std::uint64_t cap_bw = std::max<std::uint64_t>(
        (sample_bps * 110ull) / 100ull, (agg_bw_est_bps_ * 75ull) / 100ull);
    for (int i = 0; i < 8; ++i) {
      if (agg_bw_samples_[i] > cap_bw) agg_bw_samples_[i] = cap_bw;
    }
    agg_bw_samples_[agg_bw_round_++ % 8u] = std::max(sample_bps, kMinBwFloorBps);
    agg_bw_est_bps_ = *std::max_element(agg_bw_samples_, agg_bw_samples_ + 8);
  } else if (sample_bps > 0 && (pipe_busy || sample_bps >= agg_bw_est_bps_)) {
    agg_bw_samples_[agg_bw_round_++ % 8u] = sample_bps;
    agg_bw_est_bps_ = *std::max_element(agg_bw_samples_, agg_bw_samples_ + 8);
    if (agg_inflight_hi_ > 0 && agg_phase_ == kAggProbeDrain && !queue_bloated) {
      agg_inflight_hi_ = (agg_inflight_hi_ * 115ull) / 100ull;
    }
  }

  if (agg_phase_ == kAggStartup) {
    if (session_high_loss || delay_overpacing ||
        (queue_bloated && agg_full_bw_cnt_ >= 1u)) {
      agg_filled_pipe_ = true;
      agg_phase_ = kAggDrain;
      agg_drain_rounds_ = 0;
    } else if (agg_bw_est_bps_ >=
               agg_full_bw_bps_ + (agg_full_bw_bps_ / 4ull)) {
      agg_full_bw_bps_ = agg_bw_est_bps_;
      agg_full_bw_cnt_ = 0;
    } else if (pipe_busy && agg_full_bw_bps_ >= kInheritBwFloorBps) {
      agg_full_bw_cnt_++;
      if (agg_full_bw_cnt_ >= 3u) {
        agg_filled_pipe_ = true;
        agg_phase_ = kAggDrain;
        agg_drain_rounds_ = 0;
      }
    }
  } else if (agg_phase_ == kAggDrain) {
    agg_drain_rounds_++;
    if (agg_bytes_in_flight_ <=
            std::max<std::uint64_t>(kInitCwndBytes, (bdp * 115ull) / 100ull) ||
        agg_drain_rounds_ >= 3u) {
      agg_phase_ = kAggCruise;
      agg_cruise_rounds_ = 0;
    }
  } else if (agg_phase_ == kAggCruise) {
    if (session_high_loss || delay_overpacing) {
      agg_probe_base_bw_ = 0;
      agg_probe_up_rounds_ = 0;
      agg_phase_ = kAggProbeDrain;
    } else if (pipe_busy && !queue_bloated) {
      agg_cruise_rounds_++;
      const std::uint8_t cruise_lim =
          (agg_bw_est_bps_ < 15ull * 1024ull * 1024ull) ? 2u
          : (agg_bw_est_bps_ < 40ull * 1024ull * 1024ull ? 4u : 6u);
      if (agg_cruise_rounds_ >= cruise_lim) {
        agg_probe_base_bw_ = agg_bw_est_bps_;
        agg_probe_up_rounds_ = 0;
        agg_phase_ = kAggProbeUp;
        agg_cruise_rounds_ = 0;
      }
    }
  } else if (agg_phase_ == kAggProbeUp) {
    if (session_high_loss || queue_bloated) {
      agg_probe_base_bw_ = 0;
      agg_probe_up_rounds_ = 0;
      agg_phase_ = kAggProbeDrain;
    } else if (agg_probe_up_rounds_ >= 1u && agg_probe_base_bw_ > 0 &&
               agg_bw_est_bps_ >=
                   agg_probe_base_bw_ + (agg_probe_base_bw_ / 20ull)) {
      agg_inflight_hi_ = 0;
      agg_probe_base_bw_ = agg_bw_est_bps_;
      if (agg_probe_up_rounds_ < 2u) agg_probe_up_rounds_++;
    } else {
      agg_phase_ = kAggProbeDrain;
    }
  } else {
    // ProbeUp 阶段发出的数据包会在 ProbeDrain 这一轮被 ACK；若发现带宽抬升且无拥塞，直接指数上探。
    const std::uint64_t growth_div =
        (agg_probe_base_bw_ < 15ull * 1024ull * 1024ull) ? 20ull : 12ull;
    if (!session_high_loss && !queue_bloated && agg_probe_base_bw_ > 0 &&
        agg_bw_est_bps_ >=
            agg_probe_base_bw_ + (agg_probe_base_bw_ / growth_div)) {
      agg_inflight_hi_ = 0;
      agg_probe_base_bw_ = agg_bw_est_bps_;
      agg_probe_up_rounds_ = 1u;
      agg_phase_ = kAggProbeUp;
    } else {
      agg_probe_base_bw_ = 0;
      agg_probe_up_rounds_ = 0;
      agg_phase_ = kAggCruise;
      agg_cruise_rounds_ = 0;
    }
  }

  agg_round_start_us_ = now_us;
  agg_round_end_seq_ = next_tx_seq_;
  agg_round_acked_bytes_ = 0;
  agg_round_acked_pkts_ = 0;
  agg_round_lost_pkts_ = 0;
  agg_round_max_bw_ = 0;
  RefreshAggBbrTargets();
}

void SessionEngine::AdvancePathPace(std::uint8_t path_id, std::uint64_t now_us,
                                    std::size_t wire_len, bool pace_agg) {
  if (path_id >= kMaxPaths) return;
  PathState& p = paths_[path_id];
  p.sent_pkts++;
  if (p.inv_pace_q24 > 0) {
    std::uint64_t pace_us =
        (static_cast<std::uint64_t>(wire_len) * p.inv_pace_q24) >> 24;
    std::uint64_t base = (p.next_send_us > now_us) ? p.next_send_us : now_us;
    p.next_send_us = base + pace_us;
  }
  if (pace_agg && agg_inv_pace_q24_ > 0) {
    std::uint64_t pace_us =
        (static_cast<std::uint64_t>(wire_len) * agg_inv_pace_q24_) >> 24;
    std::uint64_t base =
        (agg_next_send_us_ > now_us) ? agg_next_send_us_ : now_us;
    agg_next_send_us_ = base + pace_us;
  }
  if (pace_agg) {
    RelayGroupStat* grp = FindOrCreateGroup(p.relay_group);
    if (grp != NULL && grp->inv_pace_q24 > 0) {
      std::uint64_t g_pace_us =
          (static_cast<std::uint64_t>(wire_len) * grp->inv_pace_q24) >> 24;
      std::uint64_t g_base =
          (grp->next_send_us > now_us) ? grp->next_send_us : now_us;
      grp->next_send_us = g_base + g_pace_us;
    }
  }
}

void SessionEngine::QueuePathPing(std::uint8_t path_id, std::uint64_t now_us) {
  if (path_id >= kMaxPaths || !paths_[path_id].active) return;
  PingItem item;
  item.type = kFramePathPing;
  item.path_id = path_id;
  item.tx_us = now_us;
  ping_tx_queue_.push_back(item);
}

void SessionEngine::QueuePathClose(std::uint8_t path_id) {
  std::uint8_t tmp[4];
  std::size_t n = PutPathClose(tmp, sizeof(tmp), path_id);
  if (n == 0) return;
  CtlFrameItem item;
  item.stream_id = 0;
  item.data.assign(tmp, tmp + n);
  ctl_tx_queue_.push_back(item);
}

void SessionEngine::QueuePathTable(const std::vector<PathTableEntry>& entries) {
  std::uint8_t tmp[kMaxDataPtLen];
  std::size_t n = PutPathTable(tmp, sizeof(tmp), entries);
  if (n == 0) return;
  CtlFrameItem item;
  item.data.assign(tmp, tmp + n);
  ctl_tx_queue_.push_back(item);
}

bool SessionEngine::PopPathTable(std::vector<PathTableEntry>* out) {
  if (out == NULL || rx_path_tables_.empty()) return false;
  *out = rx_path_tables_.front();
  rx_path_tables_.pop_front();
  return true;
}

// ======================== Stream & UDP API ========================

std::uint16_t SessionEngine::OpenStream(const std::string& host,
                                        std::uint16_t port) {
  if (failed_ || streams_.size() >= static_cast<std::size_t>(kMaxStreams)) return 0;
  std::uint16_t sid = 0;
  for (int tries = 0; tries < 32768; ++tries) {
    std::uint16_t cand = next_stream_id_;
    next_stream_id_ = static_cast<std::uint16_t>(next_stream_id_ + 2u);
    if (next_stream_id_ == 0) next_stream_id_ = is_client_ ? 2u : 1u;
    if (cand == 0) continue;
    if (streams_.find(cand) == streams_.end()) {
      sid = cand;
      break;
    }
  }
  if (sid == 0) return 0;

  std::uint8_t tmp[512];
  std::size_t n = PutStreamOpen(tmp, sizeof(tmp), sid, host, port);
  if (n == 0) return 0;

  StreamState st;
  st.stream_id = sid;
  st.host = host;
  st.port = port;
  st.open_sent = true;
  streams_[sid] = st;

  CtlFrameItem item;
  item.stream_id = sid;
  item.is_open = true;
  item.data.assign(tmp, tmp + n);
  ctl_tx_queue_.push_back(item);
  return sid;
}

bool SessionEngine::PopPendingOpen(PendingStreamOpen* out) {
  if (failed_ || out == NULL) return false;
  while (!pending_opens_.empty()) {
    *out = std::move(pending_opens_.front());
    pending_opens_.pop_front();
    if (!StreamFailed(out->stream_id)) return true;
  }
  return false;
}

bool SessionEngine::PopRxDirtyStream(std::uint16_t* stream_id_out) {
  if (stream_id_out == NULL) return false;
  while (!rx_dirty_streams_.empty()) {
    std::uint16_t sid = rx_dirty_streams_.front();
    rx_dirty_streams_.pop_front();
    StreamState* st = FindStream(sid);
    if (st != NULL) {
      st->in_rx_dirty = false;
      *stream_id_out = sid;
      return true;
    }
  }
  return false;
}

bool SessionEngine::AcceptStream(std::uint16_t stream_id,
                                 std::uint8_t status) {
  StreamState* st = FindStream(stream_id);
  if (failed_ || st == NULL || st->reset) return false;
  std::uint8_t tmp[8];
  std::size_t n = PutStreamOpenOk(tmp, sizeof(tmp), stream_id, status);
  if (n == 0) return false;
  CtlFrameItem item;
  item.stream_id = stream_id;
  item.data.assign(tmp, tmp + n);
  ctl_tx_queue_.push_back(item);
  if (status == 0) {
    st->open_acked = true;
    CheckStreamTxReady(st);
  } else {
    MarkStreamReset(st, status);
  }
  return true;
}

int SessionEngine::WriteStream(std::uint16_t stream_id,
                               const std::uint8_t* data, std::size_t len) {
  StreamState* st = FindStream(stream_id);
  if (failed_ || st == NULL || st->reset || st->local_fin_queued) return -1;
  if (len == 0) return 0;
  if (data == NULL) return -1;
  if (st->tx_offset == kMaxStreamOffset) {
    ResetStream(stream_id, kStreamBoundsError);
    return -1;
  }
  const std::size_t take = std::min(len, StreamWriteRoom(*st));
  if (take == 0) return 0;
  if (st->tx_queue.data.empty() && !tx_buf_pool_.empty()) {
    st->tx_queue.data.swap(tx_buf_pool_.back());
    tx_buf_pool_.pop_back();
  }
  st->tx_queue.Push(data, take);
  total_stream_tx_bytes_ += take;
  CheckStreamTxReady(st);
  return static_cast<int>(take);
}

std::uint8_t* SessionEngine::PrepareStreamWrite(std::uint16_t stream_id,
                                                std::size_t max_len,
                                                std::size_t* cap_out) {
  if (cap_out != NULL) *cap_out = 0;
  StreamState* st = FindStream(stream_id);
  if (failed_ || st == NULL || st->reset || st->local_fin_queued || max_len == 0) {
    return NULL;
  }
  if (st->tx_offset == kMaxStreamOffset) {
    ResetStream(stream_id, kStreamBoundsError);
    return NULL;
  }
  const std::size_t take = std::min(max_len, StreamWriteRoom(*st));
  if (take == 0) return NULL;
  if (st->tx_queue.data.empty() && !tx_buf_pool_.empty()) {
    st->tx_queue.data.swap(tx_buf_pool_.back());
    tx_buf_pool_.pop_back();
  }
  std::size_t contig = 0;
  std::uint8_t* ptr = st->tx_queue.PrepareWrite(take, &contig);
  if (ptr != NULL && cap_out != NULL) *cap_out = contig;
  return ptr;
}

void SessionEngine::CommitStreamWrite(std::uint16_t stream_id,
                                      std::size_t reserved_len,
                                      std::size_t actual_len) {
  StreamState* st = FindStream(stream_id);
  if (failed_ || st == NULL || st->reset || st->local_fin_queued) return;
  if (actual_len > reserved_len || actual_len > StreamWriteRoom(*st)) {
    ResetStream(stream_id, kStreamBoundsError);
    return;
  }
  st->tx_queue.CommitWrite(reserved_len, actual_len);
  total_stream_tx_bytes_ += actual_len;
  if (actual_len > 0) CheckStreamTxReady(st);
}

int SessionEngine::ReadStream(std::uint16_t stream_id, std::uint8_t* buf,
                              std::size_t cap) {
  StreamState* st = FindStream(stream_id);
  if (failed_ || st == NULL || st->reset) return -1;
  if (st->rx_ready.empty()) return 0;
  if (buf == NULL || cap == 0) return 0;
  std::size_t take = st->rx_ready.Pop(buf, cap);
  // 流控窗口自动补充（每消费 2 MiB 即刻推进，防止高 BDP 单流在丢包 HoL 期间撞窗停发）。
  std::uint32_t consumed =
      st->rx_next_offset - static_cast<std::uint32_t>(st->rx_ready.size());
  const std::uint32_t desired = consumed +
      std::min(kInitStreamWin, kMaxStreamOffset - consumed);
  const std::uint32_t win_step =
      std::min<std::uint32_t>(kInitStreamWin / 4u, 2u * 1024u * 1024u);
  if (!st->peer_fin_frame && desired > st->rx_max_offset &&
      (desired - st->rx_max_offset >= win_step ||
       desired == kMaxStreamOffset)) {
    st->rx_max_offset = desired;
    std::uint8_t tmp[8];
    std::size_t n = PutStreamWin(tmp, sizeof(tmp), stream_id, desired);
    if (n > 0) {
      CtlFrameItem item;
      item.stream_id = stream_id;
      item.data.assign(tmp, tmp + n);
      ctl_tx_queue_.push_back(item);
    }
  }
  return static_cast<int>(take);
}

void SessionEngine::HalfCloseStream(std::uint16_t stream_id) {
  StreamState* st = FindStream(stream_id);
  if (failed_ || st == NULL || st->reset) return;
  st->local_fin_queued = true;
  if (st->tx_queue.empty() && !st->local_fin_sent) {
    std::uint8_t tmp[8];
    std::size_t n = PutStreamFin(tmp, sizeof(tmp), stream_id, st->tx_offset);
    if (n > 0) {
      CtlFrameItem item;
      item.stream_id = stream_id;
      item.is_fin = true;
      item.data.assign(tmp, tmp + n);
      ctl_tx_queue_.push_back(item);
      st->local_fin_sent = true;
    }
  }
}

void SessionEngine::ResetStream(std::uint16_t stream_id, std::uint8_t code) {
  StreamState* st = FindStream(stream_id);
  if (failed_ || st == NULL) return;
  if (!st->reset) {
    MarkStreamReset(st, code);
    std::uint8_t tmp[8];
    std::size_t n = PutStreamRst(tmp, sizeof(tmp), stream_id, code);
    if (n > 0) {
      CtlFrameItem item;
      item.stream_id = stream_id;
      item.data.assign(tmp, tmp + n);
      ctl_tx_queue_.push_back(item);
    }
  }
}

void SessionEngine::CloseStream(std::uint16_t stream_id) {
  std::map<std::uint16_t, StreamState>::iterator it = streams_.find(stream_id);
  if (it == streams_.end()) return;
  if (!it->second.reset &&
      !(it->second.local_fin_sent && it->second.peer_fin)) {
    ResetStream(stream_id, 0);
  }
  std::size_t qsz = it->second.tx_queue.size();
  total_stream_tx_bytes_ =
      (total_stream_tx_bytes_ > qsz) ? (total_stream_tx_bytes_ - qsz) : 0;
  if (it->second.tx_queue.data.size() >= 65536u &&
      tx_buf_pool_.size() < 32u) {
    tx_buf_pool_.push_back(std::vector<std::uint8_t>());
    tx_buf_pool_.back().swap(it->second.tx_queue.data);
  }
  if (it->second.rx_ready.data.size() >= 65536u &&
      tx_buf_pool_.size() < 32u) {
    tx_buf_pool_.push_back(std::vector<std::uint8_t>());
    tx_buf_pool_.back().swap(it->second.rx_ready.data);
  }
  if (cached_stream_id_ == stream_id) {
    cached_stream_id_ = 0;
    cached_stream_ptr_ = NULL;
  }
  streams_.erase(it);
}

StreamIoStatus SessionEngine::GetStreamIoStatus(std::uint16_t stream_id) const {
  StreamIoStatus st;
  const StreamState* s = FindStream(stream_id);
  if (s == NULL) return st;
  st.exists = true;
  if (failed_) return st;
  st.ready = s->open_acked && !s->reset;
  st.failed = s->reset;
  st.peer_fin = s->peer_fin;
  st.rx_avail = s->rx_ready.size();
  st.tx_pending = s->tx_queue.size();
  return st;
}

bool SessionEngine::StreamReady(std::uint16_t stream_id) const {
  const StreamState* s = FindStream(stream_id);
  return !failed_ && s != NULL && s->open_acked && !s->reset;
}

bool SessionEngine::StreamFailed(std::uint16_t stream_id) const {
  const StreamState* s = FindStream(stream_id);
  return failed_ || s == NULL || s->reset;
}

bool SessionEngine::StreamPeerFin(std::uint16_t stream_id) const {
  const StreamState* s = FindStream(stream_id);
  return !failed_ && s != NULL && s->peer_fin;
}

std::size_t SessionEngine::StreamRxAvail(std::uint16_t stream_id) const {
  const StreamState* s = FindStream(stream_id);
  return (failed_ || s == NULL) ? 0 : s->rx_ready.size();
}

std::size_t SessionEngine::StreamTxPending(std::uint16_t stream_id) const {
  const StreamState* s = FindStream(stream_id);
  return (failed_ || s == NULL) ? 0 : s->tx_queue.size();
}

bool SessionEngine::HasUrgentOut(std::uint64_t now_us) const {
  return !failed_ && (pending_fec_tx_.valid || !ping_tx_queue_.empty() ||
         retx_count_ > 0 || !ctl_tx_queue_.empty() || NeedSackNow(now_us));
}

bool SessionEngine::QueueUdpDg(std::uint16_t sid, const std::string& host,
                               std::uint16_t port, const std::uint8_t* data,
                               std::size_t len) {
  if (failed_ || udp_tx_queue_.size() >= kMaxUdpQueue || host.empty() ||
      host.size() > 255u || port == 0 || (len > 0 && data == NULL)) return false;
  struct in_addr addr;
  const std::size_t overhead = inet_pton(AF_INET, host.c_str(), &addr) == 1
                                   ? 10u : host.size() + 7u;
  if (len > kMaxDataPtLen - overhead) return false;
  UdpDatagram dg;
  dg.sid = sid;
  dg.host = host;
  dg.port = port;
  if (len > 0) dg.payload.assign(data, data + len);
  udp_tx_queue_.push_back(dg);
  return true;
}

bool SessionEngine::PopUdpDg(UdpDatagram* out) {
  if (failed_ || out == NULL || udp_rx_queue_.empty()) return false;
  *out = udp_rx_queue_.front();
  udp_rx_queue_.pop_front();
  return true;
}

// ======================== SACK, Loss & Retransmit ========================

bool SessionEngine::FecEnabled() const {
  if (force_fec_) return true;
  if (!fec_auto_) return false;
  std::uint64_t total = recent_acked_pkts_ + recent_lost_pkts_;
  if (total == 0 || recent_lost_pkts_ == 0) return false;
  return (recent_lost_pkts_ * 1000ull) >= (total * 3ull);
}

void SessionEngine::RecordLossWindowDecay() {
  if (recent_acked_pkts_ + recent_lost_pkts_ >= 256ull) {
    recent_acked_pkts_ >>= 1;
    recent_lost_pkts_ >>= 1;
  }
}

void SessionEngine::AckOneSeq(std::uint64_t now_us, std::uint32_t seq,
                              std::uint64_t ack_delay_us, bool is_largest) {
  SentSlot& slot = send_ring_[seq & ring_mask_];
  if (!slot.occupied || slot.pkt_seq != seq || slot.acked) return;
  const bool was_spurious_loss = slot.retransmitted;
  slot.acked = true;
  const std::uint64_t wlen = static_cast<std::uint64_t>(slot.len) + kWireOverhead;
  if (slot.in_flight) {
    slot.in_flight = false;
    agg_bytes_in_flight_ =
        (agg_bytes_in_flight_ > wlen) ? (agg_bytes_in_flight_ - wlen) : 0ull;
    if (slot.path_id < kMaxPaths) {
      PathState& p = paths_[slot.path_id];
      p.bytes_in_flight =
          (p.bytes_in_flight > wlen) ? (p.bytes_in_flight - wlen) : 0;
    }
  }
  if (was_spurious_loss) {
    // 原包因路径乱序晚到或 FEC 0-RTT 恢复成功：撤销虚假判丢计数并自适应抬高乱序容忍阈值。
    if (agg_round_lost_pkts_ > 0) agg_round_lost_pkts_--;
    if (recent_lost_pkts_ > 0) recent_lost_pkts_--;
    if (slot.path_id < kMaxPaths) {
      PathState& p = paths_[slot.path_id];
      if (p.lost_pkts > 0) p.lost_pkts--;
      if (p.round_lost_pkts > 0) p.round_lost_pkts--;
      if (p.has_acked_path_seq && SeqLt(slot.path_seq, p.largest_acked_path_seq)) {
        const std::uint32_t gap = p.largest_acked_path_seq - slot.path_seq;
        if (gap + 1u > p.reorder_thresh) {
          p.reorder_thresh = static_cast<std::uint8_t>(
              std::min<std::uint32_t>(32u, gap + 1u));
        }
      }
      RelayGroupStat* grp = FindOrCreateGroup(p.relay_group);
      if (grp != NULL && grp->round_lost_pkts > 0) grp->round_lost_pkts--;
    }
  }
  recent_acked_pkts_++;
  RecordLossWindowDecay();

  std::uint64_t raw_rtt =
      (now_us > slot.send_us) ? (now_us - slot.send_us) : 500ull;
  if (is_largest && raw_rtt > ack_delay_us + 500ull) {
    raw_rtt -= ack_delay_us;
  }
  UpdateAggBbrOnAck(now_us, slot, static_cast<std::size_t>(wlen), raw_rtt);

  if (slot.path_id < kMaxPaths) {
    PathState& p = paths_[slot.path_id];
    p.last_ack_us = now_us;
    p.round_acked_pkts++;
    RelayGroupStat* grp = FindOrCreateGroup(p.relay_group);
    if (grp != NULL) {
      grp->round_acked_bytes += wlen;
      grp->round_acked_pkts++;
      if (grp->min_rtt_us == 0 || raw_rtt < grp->min_rtt_us) {
        grp->min_rtt_us = std::max<std::uint64_t>(raw_rtt, 500ull);
      }
    }
    p.pto_count = 0;
    if (!p.has_acked_path_seq ||
        SeqLt(p.largest_acked_path_seq, slot.path_seq)) {
      p.largest_acked_path_seq = slot.path_seq;
      p.has_acked_path_seq = true;
    }
    UpdatePathBbrOnAck(slot.path_id, now_us, slot.send_us,
                       static_cast<std::size_t>(wlen), raw_rtt);
  }
}

void SessionEngine::AdvanceOldestUnacked() {
  while (SeqLt(oldest_unacked_seq_, next_tx_seq_)) {
    SentSlot& slot = send_ring_[oldest_unacked_seq_ & ring_mask_];
    if (!slot.occupied || slot.pkt_seq != oldest_unacked_seq_ || slot.acked ||
        slot.retransmitted) {
      if (slot.occupied && slot.pkt_seq == oldest_unacked_seq_) {
        slot.occupied = false;
      }
      oldest_unacked_seq_++;
      continue;
    }
    // 环已被未确认数据占满时停下，等待 SACK。不得把尚未超时的包赛进重传队列：
    // 多路径测速会在一个 RTT 内填满环，旧逻辑接着把重传队列打满并 Fail() 整条会话。
    break;
  }
}

bool SessionEngine::MarkSlotLost(SentSlot* slot, bool force_evict,
                                 bool high_prio) {
  if (failed_) return false;
  if (slot == NULL || slot->acked || slot->retransmitted) return true;
  if (slot->reliable && retx_count_ >= kRetxQueueCap) {
    // 普通判丢可保留原槽；路径拆除或即将覆盖时不能丢弃可靠字节。
    if (force_evict) Fail();
    return false;
  }
  const std::uint64_t wlen = static_cast<std::uint64_t>(slot->len) + kWireOverhead;
  if (slot->in_flight) {
    slot->in_flight = false;
    agg_bytes_in_flight_ =
        (agg_bytes_in_flight_ > wlen) ? (agg_bytes_in_flight_ - wlen) : 0ull;
    if (slot->path_id < kMaxPaths) {
      PathState& p = paths_[slot->path_id];
      p.bytes_in_flight =
          (p.bytes_in_flight > wlen) ? (p.bytes_in_flight - wlen) : 0;
    }
  }
  slot->retransmitted = true;
  RelayGroupStat* grp = NULL;
  if (slot->path_id < kMaxPaths) {
    paths_[slot->path_id].lost_pkts++;
    paths_[slot->path_id].round_lost_pkts++;
    grp = FindOrCreateGroup(paths_[slot->path_id].relay_group);
    if (grp != NULL) grp->round_lost_pkts++;
  }
  recent_lost_pkts_++;
  agg_round_lost_pkts_++;
  RecordLossWindowDecay();
  // Startup 阶段若单中继或个别五元组先过载而其它路径/中继仍健康，仅限流过载目标；全部过载才退出 Startup。
  if (agg_has_sample_ && grp != NULL && grp->round_lost_pkts >= 12ull) {
    const std::uint64_t gtot = grp->round_acked_pkts + grp->round_lost_pkts;
    if (grp->round_lost_pkts * 100ull >= gtot * 10ull &&
        HasHealthyOtherGroup(grp->group_id, WantRole())) {
      grp->congested = true;
      const std::uint64_t g_inf = ComputeGroupInflight(grp->group_id, WantRole());
      const std::uint64_t g_rtt =
          (grp->min_rtt_us > 0) ? grp->min_rtt_us : agg_min_rtt_us_;
      const std::uint64_t g_bdp = (grp->bw_est_bps * g_rtt) / 1000000ull;
      const std::uint64_t target_cap = std::max<std::uint64_t>(
          256ull * 1024ull,
          (g_bdp > 0) ? ((g_bdp * 120ull) / 100ull) : ((g_inf * 80ull) / 100ull));
      grp->inflight_cap = (grp->inflight_cap == 0)
                              ? target_cap
                              : std::min(grp->inflight_cap, target_cap);
    }
  }
  if (agg_has_sample_ && agg_phase_ == kAggStartup &&
      agg_round_lost_pkts_ >= 16ull &&
      (grp == NULL || !HasHealthyOtherGroup(grp->group_id, WantRole())) &&
      !HasHealthyOtherPath(slot->path_id, WantRole())) {
    const std::uint64_t tot = agg_round_acked_pkts_ + agg_round_lost_pkts_;
    if (agg_round_lost_pkts_ * 100ull >= tot * 12ull) {
      agg_filled_pipe_ = true;
      agg_phase_ = kAggDrain;
      agg_drain_rounds_ = 0;
      const std::uint64_t rtt =
          (agg_min_rtt_us_ > 0) ? agg_min_rtt_us_ : agg_srtt_us_;
      const std::uint64_t bdp = (agg_bw_est_bps_ * rtt) / 1000000ull;
      const std::uint64_t hi = std::max<std::uint64_t>(
          bdp * 2ull, (agg_bytes_in_flight_ * 80ull) / 100ull);
      if (hi > 0) {
        agg_inflight_hi_ = (agg_inflight_hi_ == 0)
                               ? hi
                               : std::min(agg_inflight_hi_, hi);
      }
      RefreshAggBbrTargets();
    }
  }
  if (!slot->reliable) return true;
  retransmit_count_++;
  if (retx_queue_.empty()) retx_queue_.resize(kRetxQueueCap);

  const bool push_front = high_prio || slot->retransmitted_once ||
                          slot->pkt_seq == oldest_unacked_seq_ ||
                          (slot->flags & kFlagIsCtl) != 0;
  std::size_t idx = 0;
  if (push_front) {
    retx_head_ = (retx_head_ + kRetxQueueCap - 1u) % kRetxQueueCap;
    idx = retx_head_;
  } else {
    idx = retx_tail_;
    retx_tail_ = (retx_tail_ + 1u) % kRetxQueueCap;
  }
  RetxItem& dst = retx_queue_[idx];
  dst.orig_seq = (slot->orig_seq != 0) ? slot->orig_seq : slot->pkt_seq;
  dst.avoid_path = slot->path_id;
  dst.flags = slot->flags;
  dst.len = slot->len;
  dst.stream_id = slot->stream_id;
  dst.offset = slot->offset;
  dst.is_fin = slot->is_fin;
  dst.is_open = slot->is_open;
  if (slot->len > 0) {
    std::memcpy(dst.buf, SendBufPtr(slot->pkt_seq), slot->len);
  }
  retx_count_++;
  return true;
}

void SessionEngine::ApplySack(std::uint64_t now_us, const SackFrame& sack) {
  if (sack.largest_seq >= next_tx_seq_ || sack.largest_seq < oldest_unacked_seq_) return;
  const std::uint32_t ack_span = sack.largest_seq - oldest_unacked_seq_;
  std::uint64_t delay_us = static_cast<std::uint64_t>(sack.delay_16us) * 16ull;
  AckOneSeq(now_us, sack.largest_seq, delay_us, true);
  for (std::uint32_t w = 0; w < 4u; ++w) {
    const std::uint32_t word_start = 1u + w * 64u;
    if (word_start > ack_span) break;
    std::uint64_t bm = sack.bitmap[w];
    while (bm != 0ull) {
#if defined(__GNUC__) || defined(__clang__)
      std::uint32_t i = static_cast<std::uint32_t>(__builtin_ctzll(bm));
#else
      std::uint32_t i = 0;
      while (((bm >> i) & 1ull) == 0ull) ++i;
#endif
      bm &= (bm - 1ull);
      const std::uint32_t back = word_start + i;
      if (back > ack_span) break;
      AckOneSeq(now_us, sack.largest_seq - back, 0, false);
    }
  }
  MaybeAdvanceAggRound(now_us, sack.largest_seq);
  AdvanceOldestUnacked();
}

void SessionEngine::DetectSackLosses(std::uint64_t now_us,
                                     std::uint32_t largest_seq,
                                     std::uint8_t sack_path_id) {
  (void)sack_path_id;
  std::uint32_t limit =
      SeqLt(largest_seq, next_tx_seq_) ? largest_seq : next_tx_seq_;
  for (int ai = 0; ai < active_path_count_; ++ai) {
    std::uint8_t pid = active_path_ids_[ai];
    PathState& p = paths_[pid];
    AdvancePathInflightHead(&p);
    if (!p.has_inflight_head) continue;
    std::uint32_t cur = p.head_pkt_seq;
    std::uint32_t prev = 0;
    int unacked_steps = 0;
    int guard = 0;
    const int max_guard = static_cast<int>(ring_cap_);
    while (cur != 0 && SeqLt(cur, limit) && unacked_steps < 64 &&
           guard < max_guard) {
      ++guard;
      SentSlot& slot = send_ring_[cur & ring_mask_];
      if (slot.pkt_seq != cur || slot.path_id != pid) {
        if (prev == 0) p.has_inflight_head = false;
        break;
      }
      std::uint32_t next_cur = slot.next_path_pkt_seq;
      if (!slot.occupied || slot.acked || slot.retransmitted) {
        if (prev == 0) {
          if (next_cur == 0) {
            p.has_inflight_head = false;
            break;
          }
          p.head_pkt_seq = next_cur;
        } else {
          send_ring_[prev & ring_mask_].next_path_pkt_seq = next_cur;
          if (cur == p.tail_pkt_seq) p.tail_pkt_seq = prev;
        }
        cur = next_cur;
        continue;
      }
      ++unacked_steps;
      if (!p.has_acked_path_seq ||
          !SeqLt(slot.path_seq, p.largest_acked_path_seq)) {
        // 该路径尚无后续包被确认：遵循 RFC 9002 按路径独立序号空间，不因其它更快路径的 ACK 误判本路径在途包丢失。
        break;
      }
      bool lost = false;
      const std::uint32_t path_gap = p.largest_acked_path_seq - slot.path_seq;
      const std::uint32_t pkt_thresh =
          std::max<std::uint32_t>(3u, p.reorder_thresh);
      const bool fec_wait =
          FecEnabled() && !slot.retransmitted_once &&
          (slot.flags & kFlagIsCtl) == 0 && p.min_rtt_us >= 20000ull;
      if (fec_wait) {
        // 开启 FEC 时给跨中继异或校验包短暂宽限窗，避免校验包尚未到达即触发虚假快重传与虚假丢包计数。
        const std::uint64_t fec_grace = std::min<std::uint64_t>(
            45000ull, std::max<std::uint64_t>(25000ull, p.srtt_us / 6ull));
        if (path_gap >= std::max<std::uint32_t>(48u, pkt_thresh * 4u) ||
            (path_gap >= pkt_thresh &&
             now_us > slot.send_us + p.srtt_us + fec_grace)) {
          lost = true;
        }
      } else if (path_gap >= pkt_thresh) {
        lost = true;
      }
      if (!lost) {
        std::uint64_t time_thresh =
            std::max<std::uint64_t>((p.srtt_us * 5ull) / 4ull, 20000ull);
        if (now_us > slot.send_us + time_thresh) lost = true;
      }
      if (lost) {
        if (!MarkSlotLost(&slot, false)) break;
        if (prev == 0) {
          if (next_cur == 0) {
            p.has_inflight_head = false;
            break;
          }
          p.head_pkt_seq = next_cur;
        } else {
          send_ring_[prev & ring_mask_].next_path_pkt_seq = next_cur;
          if (cur == p.tail_pkt_seq) p.tail_pkt_seq = prev;
        }
      } else {
        prev = cur;
      }
      cur = next_cur;
    }
  }
  AdvanceOldestUnacked();
}

void SessionEngine::CheckPto(std::uint64_t now_us) {
  if (now_us < last_pto_check_us_ + 20000ull) return;
  last_pto_check_us_ = now_us;
  // 先推进环头 oldest_unacked_seq_，确保重传队列优先接收最老阻塞包，防止高序号先占满队列造成死锁。
  int head_guard = 0;
  while (SeqLt(oldest_unacked_seq_, next_tx_seq_) && head_guard < 256) {
    ++head_guard;
    SentSlot& slot = send_ring_[oldest_unacked_seq_ & ring_mask_];
    if (!slot.occupied || slot.pkt_seq != oldest_unacked_seq_ || slot.acked ||
        slot.retransmitted) {
      if (slot.occupied && slot.pkt_seq == oldest_unacked_seq_) {
        slot.occupied = false;
      }
      oldest_unacked_seq_++;
      continue;
    }
    const std::uint32_t ring_used = next_tx_seq_ - oldest_unacked_seq_;
    std::uint64_t pto = kMinPtoUs;
    if (slot.path_id < kMaxPaths && paths_[slot.path_id].active) {
      const PathState& hp = paths_[slot.path_id];
      const bool head_pressure =
          (ring_used >= 4096u) || (hp.path_inflight_cap > 0) ||
          (hp.loss_pml >= 80u);
      if (head_pressure) {
        // 慢/高丢包路径尾包或发送环承压时，按 1.25*srtt（至少 srtt+60ms）提前跨路径重传环头，
        // 避免单个尾包把 32K 环卡死 2*srtt 引发全局停发与 TCP HoL 抖动。
        pto = std::max<std::uint64_t>(
            (hp.srtt_us * 5ull) / 4ull,
            hp.srtt_us + 60000ull);
        if (pto < 100000ull) pto = 100000ull;
      } else {
        pto = std::max<std::uint64_t>(2ull * hp.srtt_us, kMinPtoUs);
      }
    }
    if (now_us > slot.send_us + pto) {
      if (!MarkSlotLost(&slot, false, true)) break;
      slot.occupied = false;
      oldest_unacked_seq_++;
      continue;
    }
    break;
  }
  for (int ai = 0; ai < active_path_count_; ++ai) {
    std::uint8_t pid = active_path_ids_[ai];
    PathState& p = paths_[pid];
    AdvancePathInflightHead(&p);
    if (!p.has_inflight_head) continue;
    std::uint64_t pto = std::max<std::uint64_t>(2ull * p.srtt_us, kMinPtoUs);
    std::uint32_t cur = p.head_pkt_seq;
    int guard = 0;
    const int max_guard = static_cast<int>(ring_cap_);
    bool had_pto = false;
    while (cur != 0 && SeqLt(cur, next_tx_seq_) && guard < max_guard) {
      ++guard;
      SentSlot& slot = send_ring_[cur & ring_mask_];
      if (slot.pkt_seq != cur || slot.path_id != pid) {
        p.has_inflight_head = false;
        break;
      }
      std::uint32_t next_cur = slot.next_path_pkt_seq;
      if (!slot.occupied || slot.acked || slot.retransmitted) {
        if (next_cur == 0) {
          p.has_inflight_head = false;
          break;
        }
        p.head_pkt_seq = next_cur;
        cur = next_cur;
        continue;
      }
      if (now_us > slot.send_us + pto) {
        if (!MarkSlotLost(&slot, false, false)) break;
        had_pto = true;
        if (next_cur == 0) {
          p.has_inflight_head = false;
          break;
        }
        p.head_pkt_seq = next_cur;
        cur = next_cur;
      } else {
        break;
      }
    }
    if (had_pto) {
      if (p.pto_count < 255u) p.pto_count++;
      if (p.pto_count >= 2u) {
        p.cwnd_bytes =
            std::max<std::uint64_t>(kInitCwndBytes, p.cwnd_bytes >> 1);
      }
      const bool send_only =
          (!is_client_ && p.role == kRoleDown) ||
          (is_client_ && p.role == kRoleUp);
      const std::uint64_t rx_idle_lim = send_only ? 18000000ull : 6000000ull;
      const bool ack_fresh =
          (p.last_ack_us > 0 && now_us <= p.last_ack_us + 6000000ull);
      if (p.pto_count >= 4u && !ack_fresh &&
          now_us > p.last_rx_us + rx_idle_lim &&
          active_path_count_ > 1) {
        p.demoted = true;
        if (burst_path_id_ == pid) {
          burst_path_id_ = 0xFF;
          burst_path_left_ = 0;
        }
        RefreshPeerStatsCache();
      }
    }
  }
  AdvanceOldestUnacked();
}

// ======================== Lightweight XOR FEC ========================

void SessionEngine::FoldTxFec(std::uint32_t seq, std::uint8_t path_id,
                              const std::uint8_t* pt, std::size_t pt_len) {
  if (!FecEnabled() || pt == NULL || pt_len == 0 || pt_len > kMaxDataPtLen) {
    return;
  }
  std::uint16_t total = static_cast<std::uint16_t>(pt_len + 2u);
  if (fec_tx_count_ == 0 || seq != fec_tx_base_seq_ + fec_tx_count_) {
    fec_tx_base_seq_ = seq;
    fec_tx_count_ = 1;
    fec_tx_max_len_ = total;
    fec_tx_last_path_ = path_id;
    fec_tx_xor_[0] = static_cast<std::uint8_t>((pt_len >> 8) & 0xFFu);
    fec_tx_xor_[1] = static_cast<std::uint8_t>(pt_len & 0xFFu);
    std::memcpy(fec_tx_xor_ + 2, pt, pt_len);
    return;
  }
  if (total > fec_tx_max_len_) {
    std::memset(fec_tx_xor_ + fec_tx_max_len_, 0, total - fec_tx_max_len_);
    fec_tx_max_len_ = total;
  }
  fec_tx_xor_[0] ^= static_cast<std::uint8_t>((pt_len >> 8) & 0xFFu);
  fec_tx_xor_[1] ^= static_cast<std::uint8_t>(pt_len & 0xFFu);
  XorAccumulate(fec_tx_xor_ + 2, pt, pt_len);
  fec_tx_last_path_ = path_id;
  fec_tx_count_++;

  if (fec_tx_count_ >= kFecDefaultGroupN) {
    pending_fec_tx_.valid = true;
    pending_fec_tx_.group_id = fec_tx_group_id_++;
    pending_fec_tx_.base_seq = fec_tx_base_seq_;
    pending_fec_tx_.group_n = fec_tx_count_;
    pending_fec_tx_.avoid_path = fec_tx_last_path_;
    pending_fec_tx_.xor_len = fec_tx_max_len_;
    std::memcpy(pending_fec_tx_.xor_data, fec_tx_xor_, fec_tx_max_len_);
    fec_tx_count_ = 0;
    fec_tx_max_len_ = 0;
  }
}

void SessionEngine::RecordRxForFec(std::uint64_t now_us, std::uint8_t path_id,
                                   std::uint32_t seq, const std::uint8_t* pt,
                                   std::size_t pt_len) {
  if (!fec_auto_ && !force_fec_ && rx_recent_.empty()) return;
  if (rx_recent_.empty()) rx_recent_.resize(kRxRecentSize);
  RxRecentSlot& r = rx_recent_[seq & kRxRecentMask];
  r.valid = true;
  r.pkt_seq = seq;
  r.pt_len = static_cast<std::uint16_t>(pt_len);
  if (pt_len <= kMaxDataPtLen) std::memcpy(r.pt, pt, pt_len);

  for (int i = 0; i < kFecRxGroups; ++i) {
    FecRxGroup& g = fec_rx_[i];
    if (!g.active || g.recovered || !g.has_parity) continue;
    const std::uint32_t idx = seq - g.base_seq;
    if (idx < g.group_n && AccumulateFecMember(&g, idx, pt, pt_len)) {
      TryRecoverFecGroup(now_us, path_id, &g);
    }
  }
}

bool SessionEngine::AccumulateFecMember(FecRxGroup* g, std::uint32_t idx,
                                       const std::uint8_t* pt, std::size_t pt_len) {
  const std::uint32_t bit = 1u << idx;
  if ((g->seen_mask & bit) != 0u) return true;
  if (pt_len == 0 || pt_len > g->xor_len - kFecLengthPrefix) {
    g->active = false;
    return false;
  }
  g->xor_acc[0] ^= static_cast<std::uint8_t>(pt_len >> 8);
  g->xor_acc[1] ^= static_cast<std::uint8_t>(pt_len);
  XorAccumulate(g->xor_acc + kFecLengthPrefix, pt, pt_len);
  g->seen_mask |= bit;
  ++g->seen_count;
  return true;
}

void SessionEngine::OnFecParity(std::uint64_t now_us, std::uint8_t path_id,
                                const FecParityFrame& f) {
  if (rx_recent_.empty()) rx_recent_.resize(kRxRecentSize);
  FecRxGroup& g = fec_rx_[f.group_id & (kFecRxGroups - 1)];
  g = FecRxGroup();
  g.active = true;
  g.has_parity = true;
  g.group_id = f.group_id;
  g.base_seq = f.base_seq;
  g.group_n = f.group_n;
  g.xor_len = f.xor_len;
  std::memcpy(g.xor_acc, f.xor_data, f.xor_len);

  for (std::uint8_t i = 0; i < g.group_n; ++i) {
    std::uint32_t s = g.base_seq + i;
    const RxRecentSlot& r = rx_recent_[s & kRxRecentMask];
    if (r.valid && r.pkt_seq == s && !AccumulateFecMember(&g, i, r.pt, r.pt_len)) {
      return;
    }
  }
  TryRecoverFecGroup(now_us, path_id, &g);
}

void SessionEngine::TryRecoverFecGroup(std::uint64_t now_us,
                                       std::uint8_t path_id, FecRxGroup* g) {
  if (g == NULL || !g->active || g->recovered || !g->has_parity) return;
  if (g->seen_count >= g->group_n) {
    g->recovered = true;
    return;
  }
  if (g->seen_count + 1u != g->group_n) return;

  std::uint8_t miss_i = 0;
  for (std::uint8_t i = 0; i < g->group_n; ++i) {
    if ((g->seen_mask & (1u << i)) == 0u) {
      miss_i = i;
      break;
    }
  }
  std::uint16_t rec_len = ReadBe16(g->xor_acc);
  g->recovered = true;
  if (rec_len == 0 || rec_len > g->xor_len - kFecLengthPrefix) {
    return;
  }
  std::uint32_t rec_seq = g->base_seq + miss_i;
  if (!replay_.CheckAndAccept(rec_seq)) return;

  std::uint8_t rec_pt[kMaxPtLen];
  std::memcpy(rec_pt, g->xor_acc + kFecLengthPrefix, rec_len);
  fec_recovered_++;

  if (rx_recent_.empty()) rx_recent_.resize(kRxRecentSize);
  RxRecentSlot& r = rx_recent_[rec_seq & kRxRecentMask];
  r.valid = true;
  r.pkt_seq = rec_seq;
  r.pt_len = rec_len;
  std::memcpy(r.pt, rec_pt, rec_len);

  bool ack_eliciting = DecodeFrames(now_us, path_id, rec_pt, rec_len);
  RecordRxSeq(now_us, path_id, rec_seq, ack_eliciting);
  if (ack_eliciting) {
    if (ack_eliciting_rx_ == 0) first_unacked_rx_us_ = now_us;
    ack_eliciting_rx_++;
  }
}

// ======================== Outbound Packet Emission ========================

bool SessionEngine::HasDirtyRxBlock() const {
  for (int b = 0; b < kRxBitmapBlocks; ++b) {
    if (rx_block_dirty_[b] > 0) return true;
  }
  return false;
}

bool SessionEngine::BuildBlockSackFrame(int block_idx, SackFrame* out) const {
  if (out == NULL || !rx_seq_init_ || block_idx <= 0 ||
      block_idx >= kRxBitmapBlocks) {
    return false;
  }
  const int base_bit = block_idx * 256;
  int hi_pos = -1;
  for (int w = block_idx * 4; w < block_idx * 4 + 4; ++w) {
    if (rx_bitmap_[w] != 0ull) {
#if defined(__GNUC__) || defined(__clang__)
      int bit = static_cast<int>(__builtin_ctzll(rx_bitmap_[w]));
#else
      int bit = 0;
      while (((rx_bitmap_[w] >> bit) & 1ull) == 0ull) ++bit;
#endif
      hi_pos = w * 64 + bit;
      break;
    }
  }
  if (hi_pos < 0 || hi_pos < base_bit) return false;
  const std::uint32_t dist = static_cast<std::uint32_t>(hi_pos + 1);
  if (rx_largest_seq_ <= dist) return false;
  out->largest_seq = rx_largest_seq_ - dist;
  out->delay_16us = 0;
  out->path_id = rx_last_path_id_;
  std::memset(out->bitmap, 0, sizeof(out->bitmap));
  const int start_bit = hi_pos + 1;
  const int max_bits = static_cast<int>(kRxBitmapWords * 64u);
  for (int i = 0; i < 256; ++i) {
    int src_bit = start_bit + i;
    if (src_bit >= max_bits) break;
    if ((rx_bitmap_[src_bit / 64] & (1ull << (src_bit % 64))) != 0ull) {
      out->bitmap[i / 64] |= (1ull << (i % 64));
    }
  }
  return true;
}

bool SessionEngine::NeedSackNow(std::uint64_t now_us) const {
  if (pending_sacks_.size() >= 4u) return true;
  if (!rx_seq_init_) return false;
  if (force_ack_ || ack_eliciting_rx_ >= 16u) return true;
  return (ack_eliciting_rx_ > 0 || !pending_sacks_.empty() ||
          HasDirtyRxBlock()) &&
         now_us >= first_unacked_rx_us_ + kDelayedAckUs;
}

std::size_t SessionEngine::AppendPiggybackSack(std::uint64_t now_us,
                                               std::uint8_t* buf,
                                               std::size_t cap,
                                               std::uint8_t* flags,
                                               std::size_t max_bytes) {
  std::size_t total = 0;
  std::size_t limit = (cap > max_bytes) ? max_bytes : cap;
  while (!pending_sacks_.empty() && total + 40u <= limit) {
    std::size_t n = PutSack(buf + total, cap - total, pending_sacks_.front());
    if (n == 0) break;
    pending_sacks_.pop_front();
    total += n;
    *flags |= kFlagHasAck;
  }
  if (rx_seq_init_ &&
      (force_ack_ || ack_eliciting_rx_ > 0 || rx_block_dirty_[0] > 0) &&
      total + 40u <= limit) {
    SackFrame sf;
    sf.largest_seq = rx_largest_seq_;
    std::uint64_t d = (now_us > rx_largest_time_us_)
                          ? (now_us - rx_largest_time_us_) / 16ull
                          : 0;
    sf.delay_16us = static_cast<std::uint16_t>((d > 65535ull) ? 65535ull : d);
    for (int w = 0; w < 4; ++w) sf.bitmap[w] = rx_bitmap_[w];
    sf.path_id = rx_last_path_id_;
    std::size_t n = PutSack(buf + total, cap - total, sf);
    if (n > 0) {
      total += n;
      *flags |= kFlagHasAck;
      ack_eliciting_rx_ = 0;
      force_ack_ = false;
      if (rx_block_dirty_[0] > 0) rx_block_dirty_[0]--;
    }
  }
  if (rx_seq_init_) {
    for (int b = 1; b < kRxBitmapBlocks && total + 40u <= limit; ++b) {
      if (rx_block_dirty_[b] == 0) continue;
      SackFrame sf;
      if (BuildBlockSackFrame(b, &sf)) {
        std::size_t n = PutSack(buf + total, cap - total, sf);
        if (n > 0) {
          total += n;
          *flags |= kFlagHasAck;
        }
      }
      rx_block_dirty_[b]--;
    }
  }
  if (total > 0 && HasDirtyRxBlock()) {
    first_unacked_rx_us_ = now_us;
  }
  return total;
}

void SessionEngine::RecordSentSlot(std::uint32_t seq, std::uint8_t path_id,
                                   std::uint64_t now_us,
                                   const OutPktOut& pkt, bool reliable) {
  SentSlot& slot = send_ring_[seq & ring_mask_];
  if (slot.occupied && slot.in_flight) {
    slot.in_flight = false;
    std::uint64_t prev_wlen =
        static_cast<std::uint64_t>(slot.len) + kWireOverhead;
    agg_bytes_in_flight_ =
        (agg_bytes_in_flight_ > prev_wlen) ? (agg_bytes_in_flight_ - prev_wlen) : 0ull;
    if (slot.path_id < kMaxPaths) {
      PathState& prev = paths_[slot.path_id];
      prev.bytes_in_flight =
          (prev.bytes_in_flight > prev_wlen) ? (prev.bytes_in_flight - prev_wlen) : 0;
    }
  }
  if (agg_bytes_in_flight_ == 0) {
    agg_delivered_time_us_ = now_us;
    agg_first_sent_us_ = now_us;
  }
  slot.pkt_seq = seq;
  slot.orig_seq = seq;
  slot.path_seq = (path_id < kMaxPaths) ? paths_[path_id].next_path_seq++ : 0;
  slot.next_path_pkt_seq = 0;
  slot.path_id = path_id;
  slot.flags = pkt.hdr->flags;
  slot.send_us = now_us;
  slot.delivered_at_send = agg_delivered_bytes_;
  slot.delivered_time_at_send = agg_delivered_time_us_;
  slot.first_sent_at_send = agg_first_sent_us_;
  slot.len = static_cast<std::uint16_t>(*pkt.len);
  slot.stream_id = 0;
  slot.offset = 0;
  slot.is_fin = false;
  slot.is_open = false;
  slot.in_flight = true;
  slot.retransmitted = false;
  slot.retransmitted_once = false;
  slot.reliable = reliable;
  slot.acked = false;
  slot.occupied = true;
  std::uint8_t* dst_buf = SendBufPtr(seq);
  if (reliable && *pkt.len > 0 && pkt.pt != dst_buf) {
    std::memcpy(dst_buf, pkt.pt, *pkt.len);
  }
  const std::uint64_t wlen =
      static_cast<std::uint64_t>(*pkt.len) + kWireOverhead;
  agg_bytes_in_flight_ += wlen;
  if (path_id < kMaxPaths) {
    PathState& p = paths_[path_id];
    p.bytes_in_flight += wlen;
    if (p.has_inflight_head) {
      SentSlot& tail = send_ring_[p.tail_pkt_seq & ring_mask_];
      if (tail.pkt_seq == p.tail_pkt_seq && tail.path_id == path_id) {
        tail.next_path_pkt_seq = seq;
      } else {
        p.head_pkt_seq = seq;
      }
      p.tail_pkt_seq = seq;
    } else {
      p.head_pkt_seq = seq;
      p.tail_pkt_seq = seq;
      p.has_inflight_head = true;
    }
  }
}

bool SessionEngine::EmitOldestPto(std::uint64_t now_us, OutPktOut* out) {
  if ((HasSendRingRoom(32u) && retx_count_ < kRetxQueueCap) ||
      !HasSendRingRoom(4u)) {
    return false;
  }
  if (!SeqLt(oldest_unacked_seq_, next_tx_seq_)) return false;
  SentSlot& head = send_ring_[oldest_unacked_seq_ & ring_mask_];
  if (!head.occupied || head.pkt_seq != oldest_unacked_seq_ || head.acked ||
      head.retransmitted) {
    AdvanceOldestUnacked();
    return false;
  }
  std::uint64_t pto = kMinPtoUs;
  if (head.path_id < kMaxPaths && paths_[head.path_id].active) {
    pto = std::max<std::uint64_t>(2ull * paths_[head.path_id].srtt_us, kMinPtoUs);
  }
  if (now_us <= head.send_us + pto) return false;

  const std::uint64_t hwlen =
      static_cast<std::uint64_t>(head.len) + kWireOverhead;
  if (head.in_flight) {
    head.in_flight = false;
    agg_bytes_in_flight_ =
        (agg_bytes_in_flight_ > hwlen) ? (agg_bytes_in_flight_ - hwlen) : 0ull;
    if (head.path_id < kMaxPaths) {
      PathState& hp = paths_[head.path_id];
      hp.bytes_in_flight =
          (hp.bytes_in_flight > hwlen) ? (hp.bytes_in_flight - hwlen) : 0ull;
    }
  }
  if (head.path_id < kMaxPaths) {
    paths_[head.path_id].lost_pkts++;
    RelayGroupStat* grp = FindOrCreateGroup(paths_[head.path_id].relay_group);
    if (grp != NULL) grp->round_lost_pkts++;
  }
  recent_lost_pkts_++;
  agg_round_lost_pkts_++;
  RecordLossWindowDecay();

  if (!head.reliable || head.len == 0 || head.len > out->cap) {
    head.retransmitted = true;
    head.occupied = false;
    AdvanceOldestUnacked();
    return false;
  }

  int pid = SelectSendPathEx(WantRole(), now_us, head.path_id, true, false);
  if (pid < 0) pid = SelectAckPath(WantRole());
  if (pid < 0) return false;

  const std::uint32_t orig_seq =
      (head.orig_seq != 0) ? head.orig_seq : head.pkt_seq;
  const std::uint8_t old_pid = head.path_id;
  const std::uint8_t flags = head.flags;
  const std::uint16_t len = head.len;
  const std::uint16_t sid = head.stream_id;
  const std::uint32_t offset = head.offset;
  const bool is_fin = head.is_fin;
  const bool is_open = head.is_open;
  std::memcpy(out->pt, SendBufPtr(head.pkt_seq), len);

  head.retransmitted = true;
  head.occupied = false;
  AdvanceOldestUnacked();

  const std::uint32_t seq = next_tx_seq_;
  *out->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->session_id = session_id_;
  out->hdr->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->flags = flags;
  out->hdr->pkt_seq = seq;
  *out->len = len;

  retransmit_count_++;
  if (static_cast<std::uint8_t>(pid) != old_pid) cross_path_retx_++;
  RecordSentSlot(seq, static_cast<std::uint8_t>(pid), now_us, *out);
  SentSlot& slot = send_ring_[seq & ring_mask_];
  slot.orig_seq = orig_seq;
  slot.stream_id = sid;
  slot.offset = offset;
  slot.is_fin = is_fin;
  slot.is_open = is_open;
  slot.retransmitted_once = true;
  AdvancePathPace(static_cast<std::uint8_t>(pid), now_us, len + kWireOverhead);
  return true;
}

bool SessionEngine::EmitPendingFec(std::uint64_t now_us, OutPktOut* out) {
  if (!pending_fec_tx_.valid || !HasSendRingRoom(256u)) return false;
  int pid = SelectSendPathEx(WantRole(), now_us, pending_fec_tx_.avoid_path,
                             true, false);
  if (pid < 0) pid = SelectAckPath(WantRole());
  if (pid < 0) return false;

  FecParityFrame ff;
  ff.group_id = pending_fec_tx_.group_id;
  ff.base_seq = pending_fec_tx_.base_seq;
  ff.group_n = pending_fec_tx_.group_n;
  ff.xor_len = pending_fec_tx_.xor_len;
  ff.xor_data = pending_fec_tx_.xor_data;
  ff.xor_data_len = pending_fec_tx_.xor_len;
  std::size_t n = PutFecParity(out->pt, out->cap, ff);
  pending_fec_tx_.valid = false;
  if (n == 0) return false;

  const std::uint32_t seq = next_tx_seq_;
  *out->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->session_id = session_id_;
  out->hdr->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->flags = kFlagIsFec;
  out->hdr->pkt_seq = seq;
  *out->len = n;
  fec_sent_++;
  AdvancePathPace(static_cast<std::uint8_t>(pid), now_us, n + kWireOverhead);
  return true;
}

bool SessionEngine::EmitPing(OutPktOut* out) {
  if (ping_tx_queue_.empty() || !HasSendRingRoom(4u)) return false;
  PingItem item = ping_tx_queue_.front();
  ping_tx_queue_.pop_front();
  if (item.path_id >= kMaxPaths || !paths_[item.path_id].active) return false;
  std::size_t n =
      PutPathPing(out->pt, out->cap, item.type, item.path_id, item.tx_us);
  if (n == 0) return false;
  if (item.type == kFramePathPing) paths_[item.path_id].pending_ping_us = item.tx_us;
  const std::uint32_t seq = next_tx_seq_;
  *out->path_id = item.path_id;
  out->hdr->session_id = session_id_;
  out->hdr->path_id = item.path_id;
  out->hdr->flags = kFlagIsCtl;
  out->hdr->pkt_seq = seq;
  *out->len = n;
  return true;
}

bool SessionEngine::EmitStandaloneSack(std::uint64_t now_us, OutPktOut* out) {
  if (!HasSendRingRoom(4u)) return false;
  int pid = SelectAckPath(WantRole());
  if (pid < 0) return false;
  std::size_t max_pt = std::min(out->cap, kMaxDataPtLen);
  std::uint8_t flags = 0;
  std::size_t n = AppendPiggybackSack(now_us, out->pt, max_pt, &flags, 1200u);
  if (n == 0) return false;
  const std::uint32_t seq = next_tx_seq_;
  *out->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->session_id = session_id_;
  out->hdr->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->flags = flags;
  out->hdr->pkt_seq = seq;
  *out->len = n;
  return true;
}

bool SessionEngine::EmitRetx(std::uint64_t now_us, OutPktOut* out) {
  if (retx_count_ == 0 || !HasSendRingRoom(32u)) return false;
  while (retx_count_ > 0) {
    const RetxItem& item = retx_queue_[retx_head_];
    if (item.orig_seq != 0) {
      const SentSlot& orig = send_ring_[item.orig_seq & ring_mask_];
      if (orig.pkt_seq == item.orig_seq && orig.acked) {
        retx_head_ = (retx_head_ + 1u) % kRetxQueueCap;
        retx_count_--;
        continue;
      }
    }
    if (item.stream_id != 0 && !item.is_fin && !item.is_open &&
        (item.flags & kFlagIsCtl) == 0) {
      const StreamState* st = FindStream(item.stream_id);
      if (st == NULL || st->reset) {
        retx_head_ = (retx_head_ + 1u) % kRetxQueueCap;
        retx_count_--;
        continue;
      }
    }
    const bool is_ctl = (item.flags & kFlagIsCtl) != 0 || item.is_open || item.is_fin;
    int pid = SelectSendPathEx(WantRole(), now_us, item.avoid_path, true, is_ctl);
    if (pid < 0 && retx_count_ >= kRetxQueueCap / 2u &&
        (!agg_has_sample_ || agg_inv_pace_q24_ == 0 ||
         agg_next_send_us_ <= now_us + AggPaceBurstUs())) {
      pid = SelectSendPathEx(WantRole(), now_us, item.avoid_path, true, true);
    }
    if (pid < 0) return false;
    if (item.len > out->cap) return false;

    std::memcpy(out->pt, item.buf, item.len);
    const std::uint32_t seq = next_tx_seq_;
    *out->path_id = static_cast<std::uint8_t>(pid);
    out->hdr->session_id = session_id_;
    out->hdr->path_id = static_cast<std::uint8_t>(pid);
    out->hdr->flags = item.flags;
    out->hdr->pkt_seq = seq;
    *out->len = item.len;

    if (static_cast<std::uint8_t>(pid) != item.avoid_path) {
      cross_path_retx_++;
    }
    RecordSentSlot(seq, static_cast<std::uint8_t>(pid), now_us, *out);
    SentSlot& slot = send_ring_[seq & ring_mask_];
    slot.orig_seq = item.orig_seq;
    slot.stream_id = item.stream_id;
    slot.offset = item.offset;
    slot.is_fin = item.is_fin;
    slot.is_open = item.is_open;
    slot.retransmitted_once = true;

    retx_head_ = (retx_head_ + 1u) % kRetxQueueCap;
    retx_count_--;

    AdvancePathPace(static_cast<std::uint8_t>(pid), now_us,
                    *out->len + kWireOverhead, !is_ctl);
    FoldTxFec(seq, static_cast<std::uint8_t>(pid), out->pt, *out->len);
    return true;
  }
  return false;
}

bool SessionEngine::EmitCtlFrames(std::uint64_t now_us, OutPktOut* out) {
  if (ctl_tx_queue_.empty() || !HasSendRingRoom(16u)) return false;
  int pid = SelectSendPathEx(WantRole(), now_us, 0xFF, true, true);
  if (pid < 0) pid = SelectAckPath(WantRole());
  if (pid < 0) return false;

  std::size_t max_pt = std::min(out->cap, kMaxDataPtLen);
  if (ctl_tx_queue_.front().data.size() > max_pt) return false;
  std::uint8_t flags = kFlagIsCtl;
  std::size_t off = AppendPiggybackSack(
      now_us, out->pt, max_pt - ctl_tx_queue_.front().data.size(), &flags);

  std::uint16_t sid = 0;
  bool is_fin = false;
  bool is_open = false;
  while (!ctl_tx_queue_.empty()) {
    const CtlFrameItem& item = ctl_tx_queue_.front();
    if (off + item.data.size() > max_pt) break;
    std::memcpy(out->pt + off, &item.data[0], item.data.size());
    off += item.data.size();
    sid = item.stream_id;
    is_fin = is_fin || item.is_fin;
    is_open = is_open || item.is_open;
    ctl_tx_queue_.pop_front();
  }
  if (off == 0) return false;

  const std::uint32_t seq = next_tx_seq_;
  *out->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->session_id = session_id_;
  out->hdr->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->flags = flags;
  out->hdr->pkt_seq = seq;
  *out->len = off;

  RecordSentSlot(seq, static_cast<std::uint8_t>(pid), now_us, *out);
  SentSlot& slot = send_ring_[seq & ring_mask_];
  slot.stream_id = sid;
  slot.is_fin = is_fin;
  slot.is_open = is_open;

  AdvancePathPace(static_cast<std::uint8_t>(pid), now_us, off + kWireOverhead,
                  false);
  FoldTxFec(seq, static_cast<std::uint8_t>(pid), out->pt, off);
  return true;
}

bool SessionEngine::EmitUdp(std::uint64_t now_us, OutPktOut* out) {
  if (udp_tx_queue_.empty() || !HasSendRingRoom(512u)) return false;
  int pid = SelectSendPath(WantRole(), now_us, 0xFF);
  if (pid < 0) return false;

  std::size_t max_pt = std::min(out->cap, kMaxDataPtLen);
  const UdpDatagram& dg = udp_tx_queue_.front();
  const std::uint8_t* pdata = dg.payload.empty() ? NULL : &dg.payload[0];
  std::size_t n =
      PutUdpDg(out->pt, max_pt, dg.sid, dg.host, dg.port, pdata, dg.payload.size());
  udp_tx_queue_.pop_front();
  if (n == 0) return false;

  const std::uint32_t seq = next_tx_seq_;
  *out->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->session_id = session_id_;
  out->hdr->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->flags = 0;
  out->hdr->pkt_seq = seq;
  *out->len = n;

  RecordSentSlot(seq, static_cast<std::uint8_t>(pid), now_us, *out, false);
  AdvancePathPace(static_cast<std::uint8_t>(pid), now_us, n + kWireOverhead);
  FoldTxFec(seq, static_cast<std::uint8_t>(pid), out->pt, n);
  return true;
}

bool SessionEngine::EmitStreamData(std::uint64_t now_us, OutPktOut* out) {
  if (total_stream_tx_bytes_ == 0 || tx_ready_streams_.empty() ||
      !HasSendRingRoom(512u)) {
    return false;
  }
  StreamState* chosen = NULL;
  while (!tx_ready_streams_.empty()) {
    std::uint16_t sid = tx_ready_streams_.front();
    tx_ready_streams_.pop_front();
    StreamState* st = FindStream(sid);
    if (st == NULL) continue;
    st->in_tx_ready = false;
    if (!st->reset && st->open_acked && !st->tx_queue.empty() &&
        st->peer_max_offset > st->tx_offset) {
      chosen = st;
      break;
    }
  }
  if (chosen == NULL) return false;

  int pid = SelectSendPath(WantRole(), now_us, 0xFF);
  if (pid < 0) {
    chosen->in_tx_ready = true;
    tx_ready_streams_.push_front(chosen->stream_id);
    return false;
  }

  std::size_t max_pt = std::min(out->cap, kMaxDataPtLen);
  std::size_t off = 0;
  std::uint8_t flags = 0;
  if (max_pt > 7u && NeedSackNow(now_us)) {
    off = AppendPiggybackSack(now_us, out->pt, max_pt - 8u, &flags);
  }
  if (max_pt <= off + 7u) {
    chosen->in_tx_ready = true;
    tx_ready_streams_.push_front(chosen->stream_id);
    return false;
  }

  const std::uint32_t win = chosen->peer_max_offset - chosen->tx_offset;
  std::size_t avail = std::min<std::size_t>(
      chosen->tx_queue.size(),
      std::min<std::size_t>(static_cast<std::size_t>(win), max_pt - off - 7u));
  std::uint32_t send_off = chosen->tx_offset;
  std::uint8_t* dst = out->pt + off;
  dst[0] = kFrameStreamDataLast;
  dst[1] = static_cast<std::uint8_t>((chosen->stream_id >> 8) & 0xFFu);
  dst[2] = static_cast<std::uint8_t>(chosen->stream_id & 0xFFu);
  dst[3] = static_cast<std::uint8_t>((send_off >> 24) & 0xFFu);
  dst[4] = static_cast<std::uint8_t>((send_off >> 16) & 0xFFu);
  dst[5] = static_cast<std::uint8_t>((send_off >> 8) & 0xFFu);
  dst[6] = static_cast<std::uint8_t>(send_off & 0xFFu);
  avail = chosen->tx_queue.Pop(dst + 7, avail);
  total_stream_tx_bytes_ =
      (total_stream_tx_bytes_ > avail) ? (total_stream_tx_bytes_ - avail) : 0;
  off += 7u + avail;
  chosen->tx_offset += static_cast<std::uint32_t>(avail);
  CheckStreamTxReady(chosen);

  if (chosen->tx_queue.empty() && chosen->local_fin_queued &&
      !chosen->local_fin_sent) {
    std::uint8_t tmp[8];
    std::size_t fn =
        PutStreamFin(tmp, sizeof(tmp), chosen->stream_id, chosen->tx_offset);
    if (fn > 0) {
      CtlFrameItem item;
      item.stream_id = chosen->stream_id;
      item.is_fin = true;
      item.data.assign(tmp, tmp + fn);
      ctl_tx_queue_.push_back(item);
      chosen->local_fin_sent = true;
    }
  }

  const std::uint32_t seq = next_tx_seq_;
  *out->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->session_id = session_id_;
  out->hdr->path_id = static_cast<std::uint8_t>(pid);
  out->hdr->flags = flags;
  out->hdr->pkt_seq = seq;
  *out->len = off;

  RecordSentSlot(seq, static_cast<std::uint8_t>(pid), now_us, *out);
  SentSlot& slot = send_ring_[seq & ring_mask_];
  slot.stream_id = chosen->stream_id;
  slot.offset = send_off;

  AdvancePathPace(static_cast<std::uint8_t>(pid), now_us, off + kWireOverhead);
  FoldTxFec(seq, static_cast<std::uint8_t>(pid), out->pt, off);
  return true;
}

bool SessionEngine::HasSendRingRoom(std::size_t reserve) const {
  std::uint32_t used = next_tx_seq_ - oldest_unacked_seq_;
  return used < (kSendRingSize - reserve);
}

void SessionEngine::MaybeGrowSendRing(std::size_t reserve) {
  if (ring_cap_ >= kSendRingSize) return;
  const std::uint32_t used = next_tx_seq_ - oldest_unacked_seq_;
  if (used + reserve < (ring_cap_ * 3u) / 4u) return;
  std::size_t new_cap = ring_cap_;
  while (new_cap < kSendRingSize && used + reserve >= (new_cap * 3u) / 4u) {
    new_cap *= 2u;
  }
  if (new_cap == ring_cap_) return;
  const std::size_t new_mask = new_cap - 1u;
  std::vector<SentSlot> new_ring(new_cap);
  std::vector<std::uint8_t> new_buf(new_cap * kMaxWirePacket);
  for (std::uint32_t seq = oldest_unacked_seq_; SeqLt(seq, next_tx_seq_);
       ++seq) {
    const SentSlot& old_slot = send_ring_[seq & ring_mask_];
    if (!old_slot.occupied || old_slot.pkt_seq != seq) continue;
    new_ring[seq & new_mask] = old_slot;
    if (old_slot.reliable && old_slot.len > 0) {
      std::memcpy(&new_buf[static_cast<std::size_t>(seq & new_mask) *
                           kMaxWirePacket],
                  SendBufPtr(seq), old_slot.len);
    }
  }
  send_ring_.swap(new_ring);
  send_buf_.swap(new_buf);
  ring_cap_ = new_cap;
  ring_mask_ = new_mask;
}

bool SessionEngine::HasPendingData() const {
  if ((HasSendRingRoom(256u) && pending_fec_tx_.valid) ||
      (HasSendRingRoom(4u) && !ping_tx_queue_.empty()) ||
      (HasSendRingRoom(512u) && !udp_tx_queue_.empty())) {
    return true;
  }
  if (HasSendRingRoom(16u) && !ctl_tx_queue_.empty()) return true;
  if (HasSendRingRoom(32u) && retx_count_ > 0) return true;
  if (!HasSendRingRoom(512u)) return false;
  return total_stream_tx_bytes_ > 0 && !tx_ready_streams_.empty();
}

bool SessionEngine::PollOutPacketView(std::uint64_t now_us,
                                      std::uint8_t* path_id_out,
                                      PktHeader* hdr_out,
                                      const std::uint8_t** pt_view_out,
                                      std::size_t* pt_len_out) {
  if (path_id_out == NULL || hdr_out == NULL || pt_view_out == NULL ||
      pt_len_out == NULL) {
    return false;
  }
  MaybeGrowSendRing(512u);
  std::uint8_t* target_buf = HasSendRingRoom(4u)
                                 ? SendBufPtr(next_tx_seq_)
                                 : scratch_pt_;
  OutPktOut out = {path_id_out, hdr_out, target_buf, kMaxPtLen, pt_len_out};
  if (!PollOut(now_us, &out)) return false;
  *pt_view_out = target_buf;
  return true;
}

bool SessionEngine::PollOutPacket(std::uint64_t now_us,
                                  std::uint8_t* path_id_out, PktHeader* hdr_out,
                                  std::uint8_t* pt_out, std::size_t pt_cap,
                                  std::size_t* pt_len_out) {
  if (path_id_out == NULL || hdr_out == NULL || pt_out == NULL ||
      pt_len_out == NULL || pt_cap < 32) {
    return false;
  }
  MaybeGrowSendRing(512u);
  OutPktOut out = {path_id_out, hdr_out, pt_out,
                   std::min(pt_cap, kMaxPtLen), pt_len_out};
  return PollOut(now_us, &out);
}

bool SessionEngine::PollOut(std::uint64_t now_us, OutPktOut* out) {
  if (next_tx_seq_ >= tx_seq_limit_) Fail();
  if (failed_) return false;
  CheckPto(now_us);
  if (!HasSendRingRoom(4u)) AdvanceOldestUnacked();
  if (failed_) return false;
  if (!(EmitOldestPto(now_us, out) || EmitPendingFec(now_us, out) ||
        EmitPing(out) || EmitCtlFrames(now_us, out) ||
        EmitRetx(now_us, out) || EmitUdp(now_us, out) ||
        EmitStreamData(now_us, out) ||
        (NeedSackNow(now_us) && EmitStandaloneSack(now_us, out)))) return false;
  const std::uint32_t seq = next_tx_seq_++;
  const SentSlot& slot = send_ring_[seq & ring_mask_];
  if (oldest_unacked_seq_ == seq && (!slot.occupied || slot.pkt_seq != seq)) {
    oldest_unacked_seq_ = next_tx_seq_;
  }
  return true;
}

std::uint64_t SessionEngine::NextWakeUs(std::uint64_t now_us) const {
  std::uint64_t wake = now_us + 1000000ull;
  if (failed_) return wake;
  if (next_tx_seq_ >= tx_seq_limit_) return now_us;
  if (NeedSackNow(now_us)) return now_us;
  if (rx_seq_init_ &&
      (ack_eliciting_rx_ > 0 || !pending_sacks_.empty() || HasDirtyRxBlock())) {
    std::uint64_t ack_at = first_unacked_rx_us_ + kDelayedAckUs;
    if (ack_at < wake) wake = ack_at;
  }
  if (!ctl_tx_queue_.empty() && HasSendRingRoom(16u)) return now_us;
  if (HasPendingData()) {
    if (agg_has_sample_) {
      std::uint64_t cwnd_lim =
          (retx_count_ > 0) ? (agg_cwnd_bytes_ + 64ull * 1024ull)
                            : agg_cwnd_bytes_;
      if (agg_bytes_in_flight_ < cwnd_lim) {
        std::uint64_t burst_us = AggPaceBurstUs();
        if (agg_inv_pace_q24_ == 0 || agg_next_send_us_ <= now_us + burst_us) {
          bool any_unpaced = false;
          std::uint64_t earliest_grp = ~0ull;
          const std::uint8_t want_role = WantRole();
          for (int ai = 0; ai < active_path_count_; ++ai) {
            const PathState& p = paths_[active_path_ids_[ai]];
            if (!p.verified || p.demoted || (p.role & want_role) == 0) continue;
            const RelayGroupStat* g = FindGroup(p.relay_group);
            if (g != NULL && g->inflight_cap > 0 &&
                ComputeGroupInflight(p.relay_group, want_role) >=
                    g->inflight_cap) {
              continue;
            }
            if (g != NULL && g->inv_pace_q24 > 0 &&
                g->next_send_us > now_us + burst_us) {
              std::uint64_t g_ready = g->next_send_us - burst_us;
              if (g_ready < earliest_grp) earliest_grp = g_ready;
              continue;
            }
            any_unpaced = true;
            break;
          }
          if (any_unpaced) {
            return now_us;
          } else if (earliest_grp != ~0ull) {
            if (earliest_grp < wake) wake = earliest_grp;
          } else if (HasAvailableSendPath(want_role)) {
            return now_us;
          }
        } else {
          std::uint64_t ready_at = agg_next_send_us_ - burst_us;
          if (ready_at < wake) wake = ready_at;
        }
      }
    } else {
      for (int ai = 0; ai < active_path_count_; ++ai) {
        const PathState& p = paths_[active_path_ids_[ai]];
        if (!p.verified || p.demoted) continue;
        if ((p.role & WantRole()) == 0) continue;
        if (p.bytes_in_flight >= p.cwnd_bytes) continue;
        std::uint64_t burst_us = PathPaceBurstUs(p);
        if (p.next_send_us <= now_us + burst_us) return now_us;
        std::uint64_t ready_at = p.next_send_us - burst_us;
        if (ready_at < wake) wake = ready_at;
      }
    }
  }
  // 检查发送环头部 oldest_unacked_seq_ 的 PTO，防止孤儿头包导致 1s 休眠或环满卡死。
  if (SeqLt(oldest_unacked_seq_, next_tx_seq_)) {
    const SentSlot& head = send_ring_[oldest_unacked_seq_ & ring_mask_];
    if (head.occupied && head.pkt_seq == oldest_unacked_seq_ &&
        !head.acked && !head.retransmitted) {
      std::uint64_t pto = kMinPtoUs;
      if (head.path_id < kMaxPaths && paths_[head.path_id].active) {
        pto = std::max<std::uint64_t>(2ull * paths_[head.path_id].srtt_us,
                                      kMinPtoUs);
      }
      std::uint64_t at = head.send_us + pto;
      if (at <= now_us) return now_us;
      if (at < wake) wake = at;
    }
  }
  for (int ai = 0; ai < active_path_count_; ++ai) {
    const PathState& p = paths_[active_path_ids_[ai]];
    if (!p.has_inflight_head) continue;
    std::uint32_t cur = p.head_pkt_seq;
    int guard = 0;
    while (cur != 0 && SeqLt(cur, next_tx_seq_) && guard < 64) {
      const SentSlot& slot = send_ring_[cur & ring_mask_];
      if (slot.pkt_seq != cur || slot.path_id != p.path_id) {
        break;
      }
      if (slot.occupied && !slot.acked && !slot.retransmitted) {
        std::uint64_t pto = std::max<std::uint64_t>(2ull * p.srtt_us, kMinPtoUs);
        std::uint64_t at = slot.send_us + pto;
        if (at <= now_us) return now_us;
        if (at < wake) wake = at;
        break;
      }
      cur = slot.next_path_pkt_seq;
      ++guard;
    }
  }
  return (wake < now_us) ? now_us : wake;
}

// ======================== Inbound Packet Decoding ========================

void SessionEngine::PushBlockSack(int block_idx) {
  SackFrame sf;
  if (block_idx == 0) {
    if (!rx_seq_init_) return;
    sf.largest_seq = rx_largest_seq_;
    sf.delay_16us = 0;
    for (int w = 0; w < 4; ++w) sf.bitmap[w] = rx_bitmap_[w];
    sf.path_id = rx_last_path_id_;
  } else if (!BuildBlockSackFrame(block_idx, &sf)) {
    return;
  }
  if (pending_sacks_.size() >= 256u) pending_sacks_.pop_front();
  pending_sacks_.push_back(sf);
}

void SessionEngine::PushSingleSack(std::uint32_t seq, std::uint8_t path_id) {
  for (std::deque<SackFrame>::reverse_iterator it = pending_sacks_.rbegin();
       it != pending_sacks_.rend(); ++it) {
    std::int32_t d = static_cast<std::int32_t>(seq - it->largest_seq);
    if (d == 0) return;
    if (d < 0) {
      std::uint32_t dist = static_cast<std::uint32_t>(-d);
      if (dist >= 1u && dist <= 256u) {
        std::uint32_t pos = dist - 1u;
        it->bitmap[pos / 64u] |= (1ull << (pos % 64u));
        return;
      }
    } else if (static_cast<std::uint32_t>(d) <= 256u) {
      std::uint32_t shift = static_cast<std::uint32_t>(d);
      bool drop = false;
      for (std::uint32_t b = 256u - shift; b < 256u; ++b) {
        if ((it->bitmap[b / 64u] & (1ull << (b % 64u))) != 0ull) {
          drop = true;
          break;
        }
      }
      if (!drop) {
        if (shift >= 256u) {
          std::memset(it->bitmap, 0, sizeof(it->bitmap));
        } else {
          std::uint32_t word_shift = shift / 64u;
          std::uint32_t bit_shift = shift % 64u;
          for (int w = 3; w >= 0; --w) {
            std::uint64_t val = 0;
            int src = w - static_cast<int>(word_shift);
            if (src >= 0) {
              val = it->bitmap[src] << bit_shift;
              if (bit_shift > 0 && src - 1 >= 0) {
                val |= it->bitmap[src - 1] >> (64u - bit_shift);
              }
            }
            it->bitmap[w] = val;
          }
        }
        std::uint32_t old_pos = shift - 1u;
        it->bitmap[old_pos / 64u] |= (1ull << (old_pos % 64u));
        it->largest_seq = seq;
        it->path_id = path_id;
        return;
      }
    }
  }
  if (pending_sacks_.size() >= 256u) pending_sacks_.pop_front();
  SackFrame sf;
  sf.largest_seq = seq;
  sf.delay_16us = 0;
  sf.path_id = path_id;
  pending_sacks_.push_back(sf);
}

bool SessionEngine::RecordRxSeq(std::uint64_t now_us, std::uint8_t path_id,
                                std::uint32_t seq, bool ack_eliciting) {
  const std::uint32_t kMaxBits =
      static_cast<std::uint32_t>(kRxBitmapWords * 64u);
  rx_last_path_id_ = path_id;
  if (!rx_seq_init_) {
    rx_seq_init_ = true;
    rx_largest_seq_ = seq;
    rx_largest_time_us_ = now_us;
    std::memset(rx_bitmap_, 0, sizeof(rx_bitmap_));
    std::memset(rx_block_dirty_, 0, sizeof(rx_block_dirty_));
    if (ack_eliciting) rx_block_dirty_[0] = 2;
    return false;
  }
  std::int32_t delta = static_cast<std::int32_t>(seq - rx_largest_seq_);
  if (delta > 0) {
    std::uint32_t shift = static_cast<std::uint32_t>(delta);
    // 将即将移出 2048 位窗口的脏块先转存到 pending_sacks_，避免跨路径超宽乱序丢 ACK。
    const int block_shift = static_cast<int>((shift + 255u) / 256u);
    for (int b = std::max(0, kRxBitmapBlocks - block_shift);
         b < kRxBitmapBlocks; ++b) {
      if (rx_block_dirty_[b] > 0) {
        PushBlockSack(b);
        rx_block_dirty_[b] = 0;
      }
    }
    if (shift >= kMaxBits) {
      std::memset(rx_bitmap_, 0, sizeof(rx_bitmap_));
      std::memset(rx_block_dirty_, 0, sizeof(rx_block_dirty_));
    } else {
      const int whole_blocks = static_cast<int>(shift / 256u);
      if (whole_blocks > 0) {
        for (int b = kRxBitmapBlocks - 1; b >= 0; --b) {
          rx_block_dirty_[b] =
              (b >= whole_blocks) ? rx_block_dirty_[b - whole_blocks] : 0;
        }
      }
      if ((shift % 256u) != 0) {
        for (int b = kRxBitmapBlocks - 1; b >= 1; --b) {
          if (rx_block_dirty_[b - 1] > rx_block_dirty_[b]) {
            rx_block_dirty_[b] = rx_block_dirty_[b - 1];
          }
        }
      }
      const std::uint32_t word_shift = shift / 64u;
      const std::uint32_t bit_shift = shift % 64u;
      for (int w = static_cast<int>(kRxBitmapWords) - 1; w >= 0; --w) {
        std::uint64_t val = 0;
        int src = w - static_cast<int>(word_shift);
        if (src >= 0) {
          val = rx_bitmap_[src] << bit_shift;
          if (bit_shift > 0 && src - 1 >= 0) {
            val |= rx_bitmap_[src - 1] >> (64u - bit_shift);
          }
        }
        rx_bitmap_[w] = val;
      }
      std::uint32_t old_pos = shift - 1u;
      rx_bitmap_[old_pos / 64u] |= (1ull << (old_pos % 64u));
    }
    rx_largest_seq_ = seq;
    rx_largest_time_us_ = now_us;
    if (ack_eliciting) rx_block_dirty_[0] = 2;
    return false;
  }
  if (delta < 0) {
    std::uint32_t dist = static_cast<std::uint32_t>(-delta);
    if (dist >= 1u && dist <= kMaxBits) {
      std::uint32_t pos = dist - 1u;
      rx_bitmap_[pos / 64u] |= (1ull << (pos % 64u));
      if (ack_eliciting) {
        int b = static_cast<int>(pos / 256u);
        if (rx_block_dirty_[b] < 2) rx_block_dirty_[b] = 2;
      }
      return false;
    }
    if (dist > kMaxBits && ack_eliciting) {
      PushSingleSack(seq, path_id);
      return false;
    }
  }
  return false;
}

void SessionEngine::DrainRxOoo(StreamState* st) {
  while (!st->rx_ooo.empty()) {
    std::map<std::uint32_t, std::vector<std::uint8_t> >::iterator it =
        st->rx_ooo.begin();
    const std::uint32_t start = it->first;
    if (start > st->rx_next_offset) break;
    std::vector<std::uint8_t>& seg = it->second;
    const std::uint32_t end_off = start + static_cast<std::uint32_t>(seg.size());
    if (st->rx_next_offset < end_off) {
      std::size_t skip = static_cast<std::size_t>(st->rx_next_offset - start);
      st->rx_ready.Push(&seg[skip], seg.size() - skip);
      st->rx_next_offset = end_off;
    }
    st->rx_ooo_bytes -= seg.size();
    if (ooo_buf_pool_.size() < 256u && seg.capacity() >= 1024u) {
      seg.clear();
      ooo_buf_pool_.push_back(std::vector<std::uint8_t>());
      ooo_buf_pool_.back().swap(seg);
    }
    st->rx_ooo.erase(it);
  }
  if (st->peer_fin_frame && st->rx_next_offset == st->rx_final_offset) {
    st->peer_fin = true;
  }
}

void SessionEngine::QueueAutoRst(std::uint16_t stream_id) {
  if (stream_id == 0 || stream_id == last_auto_rst_sid_ ||
      ctl_tx_queue_.size() >= 256u) {
    return;
  }
  last_auto_rst_sid_ = stream_id;
  std::uint8_t tmp[8];
  std::size_t n = PutStreamRst(tmp, sizeof(tmp), stream_id, 0);
  if (n > 0) {
    CtlFrameItem item;
    item.stream_id = stream_id;
    item.data.assign(tmp, tmp + n);
    ctl_tx_queue_.push_back(item);
  }
}

void SessionEngine::OnStreamData(std::uint16_t stream_id, std::uint32_t offset,
                                 const std::uint8_t* data, std::size_t len) {
  if (len == 0 || data == NULL) return;
  StreamState* st = FindStream(stream_id);
  if (st == NULL) {
    QueueAutoRst(stream_id);
    return;
  }
  if (st->reset) return;

  const std::uint32_t limit = st->peer_fin_frame ? st->rx_final_offset : st->rx_max_offset;
  if (offset > limit || len > limit - offset) {
    ResetStream(stream_id, kStreamBoundsError);
    return;
  }
  const std::uint32_t end_off = offset + static_cast<std::uint32_t>(len);
  if (end_off <= st->rx_next_offset) return;
  if (offset < st->rx_next_offset) {
    std::size_t trim = static_cast<std::size_t>(st->rx_next_offset - offset);
    data += trim;
    len -= trim;
    offset = st->rx_next_offset;
  }
  st->rx_highest_offset = std::max(st->rx_highest_offset, end_off);
  if (offset == st->rx_next_offset) {
    if (st->rx_ready.data.empty() && !tx_buf_pool_.empty()) {
      st->rx_ready.data.swap(tx_buf_pool_.back());
      tx_buf_pool_.pop_back();
    }
    st->rx_ready.Push(data, len);
    st->rx_next_offset += static_cast<std::uint32_t>(len);
    DrainRxOoo(st);
    MarkStreamRxDirty(st);
    return;
  }
  const auto oit = st->rx_ooo.find(offset);
  const bool is_new = oit == st->rx_ooo.end();
  const std::size_t old_len = is_new ? 0u : oit->second.size();
  if (len <= old_len) return;
  if (st->rx_ready.size() + st->rx_ooo_bytes + (len - old_len) > kInitStreamWin ||
      (is_new && st->rx_ooo.size() >= kMaxOooSegments)) {
    // 包可能已确认，不能静默丢弃可靠数据。
    ResetStream(stream_id, kStreamBoundsError);
    return;
  }
  std::vector<std::uint8_t>& seg = is_new ? st->rx_ooo[offset] : oit->second;
  if (is_new && !ooo_buf_pool_.empty()) {
    seg.swap(ooo_buf_pool_.back());
    ooo_buf_pool_.pop_back();
  }
  seg.assign(data, data + len);
  st->rx_ooo_bytes += len - old_len;
}

void SessionEngine::OnStreamOpen(std::uint16_t stream_id,
                                 const std::string& host, std::uint16_t port) {
  if (stream_id == 0 || (stream_id & 1u) != (is_client_ ? 1u : 0u) ||
      FindStream(stream_id) != NULL) return;
  if (streams_.size() >= static_cast<std::size_t>(kMaxStreams)) {
    QueueAutoRst(stream_id);
    return;
  }
  StreamState st;
  st.stream_id = stream_id;
  st.host = host;
  st.port = port;
  streams_[stream_id] = st;

  PendingStreamOpen req;
  req.stream_id = stream_id;
  req.host = host;
  req.port = port;
  pending_opens_.push_back(req);
}

void SessionEngine::OnStreamOpenOk(std::uint16_t stream_id,
                                   std::uint8_t status) {
  StreamState* st = FindStream(stream_id);
  if (st == NULL || st->reset || !st->open_sent) return;
  if (status == 0) {
    st->open_acked = true;
    CheckStreamTxReady(st);
  } else {
    MarkStreamReset(st, status);
  }
}

void SessionEngine::OnStreamFin(std::uint16_t stream_id,
                                std::uint32_t final_offset) {
  StreamState* st = FindStream(stream_id);
  if (st == NULL || st->reset) return;
  if (final_offset < st->rx_highest_offset || final_offset > st->rx_max_offset ||
      (st->peer_fin_frame && final_offset != st->rx_final_offset)) {
    ResetStream(stream_id, kStreamBoundsError);
    return;
  }
  st->peer_fin_frame = true;
  st->rx_final_offset = final_offset;
  if (st->rx_next_offset == st->rx_final_offset) {
    st->peer_fin = true;
    MarkStreamRxDirty(st);
  }
}

void SessionEngine::OnStreamRst(std::uint16_t stream_id, std::uint8_t code) {
  StreamState* st = FindStream(stream_id);
  if (st == NULL || st->reset) return;
  MarkStreamReset(st, code);
}

void SessionEngine::OnStreamWin(std::uint16_t stream_id,
                                std::uint32_t max_offset) {
  StreamState* st = FindStream(stream_id);
  if (st == NULL) {
    QueueAutoRst(stream_id);
    return;
  }
  if (!st->reset && max_offset > st->peer_max_offset) {
    st->peer_max_offset = max_offset;
    CheckStreamTxReady(st);
  }
}

bool SessionEngine::DecodeAuxFrame(std::uint64_t now_us, std::uint8_t path_id,
                                   const std::uint8_t* pt, std::size_t pt_len,
                                   std::size_t* off) {
  std::uint8_t type = pt[(*off) - 1u];
  if (type == kFrameUdpDg) {
    if (*off + 2 > pt_len) {
      *off = pt_len;
      return false;
    }
    std::uint16_t sid = ReadBe16(pt + *off);
    *off += 2;
    std::string host;
    std::uint16_t port = 0;
    std::size_t alen = ReadAddrPort(pt + *off, pt_len - *off, &host, &port);
    if (alen > 0 && udp_rx_queue_.size() < kMaxUdpQueue) {
      *off += alen;
      UdpDatagram dg;
      dg.sid = sid;
      dg.host = host;
      dg.port = port;
      if (*off < pt_len) dg.payload.assign(pt + *off, pt + pt_len);
      udp_rx_queue_.push_back(dg);
    }
    *off = pt_len;
    return alen != 0;
  }
  if (type == kFramePathPing) {
    if (*off + 9 > pt_len) {
      *off = pt_len;
      return false;
    }
    PingItem pong;
    pong.type = kFramePathPong;
    pong.path_id = pt[*off];
    pong.tx_us = ReadBe64(pt + *off + 1);
    *off += 9;
    if (pong.path_id == path_id && ping_tx_queue_.size() < kMaxPaths * 2u) {
      ping_tx_queue_.push_back(pong);
    }
    return false;
  }
  if (type == kFramePathPong) {
    if (*off + 9 > pt_len) {
      *off = pt_len;
      return false;
    }
    std::uint8_t pid = pt[*off];
    std::uint64_t tx_us = ReadBe64(pt + *off + 1);
    *off += 9;
    if (pid == path_id && paths_[pid].active && tx_us != 0 && now_us >= tx_us &&
        (now_us - tx_us) <= 10000000ull &&
        paths_[pid].pending_ping_us != 0 &&
        tx_us <= paths_[pid].pending_ping_us) {
      paths_[pid].pending_ping_us = 0;
      std::uint64_t rtt = std::max<std::uint64_t>(now_us - tx_us, 500ull);
      if (paths_[pid].min_rtt_us == 0) {
        paths_[pid].min_rtt_us = rtt;
        paths_[pid].srtt_us = rtt;
      } else {
        if (rtt < paths_[pid].min_rtt_us) paths_[pid].min_rtt_us = rtt;
        paths_[pid].srtt_us = (paths_[pid].srtt_us * 7ull + rtt) / 8ull;
      }
      paths_[pid].verified = true;
      paths_[pid].pto_count = 0;
      RefreshPeerStatsCache();
    }
    return false;
  }
  if (type == kFramePathClose) {
    if (*off + 1 <= pt_len) {
      std::uint8_t pid = pt[(*off)++];
      RemovePath(pid);
    } else {
      *off = pt_len;
    }
    return true;
  }
  if (type == kFramePathTable) {
    if (*off + 1 > pt_len) {
      *off = pt_len;
      return false;
    }
    std::uint8_t cnt = pt[(*off)++];
    if (*off + static_cast<std::size_t>(cnt) * 8u > pt_len) {
      *off = pt_len;
      return false;
    }
    std::vector<PathTableEntry> tbl;
    tbl.reserve(cnt);
    for (std::uint8_t i = 0; i < cnt; ++i) {
      PathTableEntry e;
      e.role = pt[*off];
      std::memcpy(&e.ip_be, pt + *off + 1, 4);
      e.port = ReadBe16(pt + *off + 5);
      e.nport = pt[*off + 7];
      tbl.push_back(e);
      *off += 8;
    }
    rx_path_tables_.push_back(tbl);
    return true;
  }
  *off = pt_len;
  return false;
}

bool SessionEngine::DecodeFrames(std::uint64_t now_us, std::uint8_t path_id,
                                 const std::uint8_t* pt, std::size_t pt_len) {
  bool ack_eliciting = false;
  bool saw_sack = false;
  std::uint32_t max_sack_seq = 0;
  std::uint8_t last_sack_pid = 0;
  std::size_t off = 0;
  while (off < pt_len && !failed_) {
    std::uint8_t type = pt[off++];
    if (type == kFrameStreamDataLast) {
      if (off + 6 > pt_len) break;
      std::uint16_t sid = ReadBe16(pt + off);
      std::uint32_t so = ReadBe32(pt + off + 2);
      off += 6;
      OnStreamData(sid, so, pt + off, pt_len - off);
      ack_eliciting = true;
      break;
    } else if (type == kFrameStreamData) {
      if (off + 8 > pt_len) break;
      std::uint16_t sid = ReadBe16(pt + off);
      std::uint32_t so = ReadBe32(pt + off + 2);
      std::uint16_t dlen = ReadBe16(pt + off + 6);
      off += 8;
      if (off + dlen > pt_len) break;
      OnStreamData(sid, so, pt + off, dlen);
      off += dlen;
      ack_eliciting = true;
    } else if (type == kFrameSack) {
      if (off + 39 > pt_len) break;
      SackFrame sf;
      sf.largest_seq = ReadBe32(pt + off);
      sf.delay_16us = ReadBe16(pt + off + 4);
      sf.bitmap[0] = ReadBe64(pt + off + 6);
      sf.bitmap[1] = ReadBe64(pt + off + 14);
      sf.bitmap[2] = ReadBe64(pt + off + 22);
      sf.bitmap[3] = ReadBe64(pt + off + 30);
      sf.path_id = pt[off + 38];
      off += 39;
      if (sf.largest_seq == 0 || sf.largest_seq >= next_tx_seq_) continue;
      ApplySack(now_us, sf);
      if (!saw_sack || SeqLt(max_sack_seq, sf.largest_seq)) {
        max_sack_seq = sf.largest_seq;
        last_sack_pid = sf.path_id;
      }
      saw_sack = true;
    } else if (type == kFrameStreamOpen) {
      if (off + 2 > pt_len) break;
      std::uint16_t sid = ReadBe16(pt + off);
      off += 2;
      std::string host;
      std::uint16_t port = 0;
      std::size_t alen = ReadAddrPort(pt + off, pt_len - off, &host, &port);
      if (alen == 0) break;
      off += alen;
      OnStreamOpen(sid, host, port);
      ack_eliciting = true;
    } else if (type == kFrameStreamOpenOk) {
      if (off + 3 > pt_len) break;
      OnStreamOpenOk(ReadBe16(pt + off), pt[off + 2]);
      off += 3;
      ack_eliciting = true;
    } else if (type == kFrameStreamFin) {
      if (off + 6 > pt_len) break;
      OnStreamFin(ReadBe16(pt + off), ReadBe32(pt + off + 2));
      off += 6;
      ack_eliciting = true;
    } else if (type == kFrameStreamRst) {
      if (off + 3 > pt_len) break;
      OnStreamRst(ReadBe16(pt + off), pt[off + 2]);
      off += 3;
      ack_eliciting = true;
    } else if (type == kFrameStreamWin) {
      if (off + 6 > pt_len) break;
      OnStreamWin(ReadBe16(pt + off), ReadBe32(pt + off + 2));
      off += 6;
      ack_eliciting = true;
    } else {
      if (DecodeAuxFrame(now_us, path_id, pt, pt_len, &off)) {
        ack_eliciting = true;
      }
    }
  }
  if (saw_sack) {
    DetectSackLosses(now_us, max_sack_seq, last_sack_pid);
  }
  return ack_eliciting;
}

bool SessionEngine::OnInPacket(std::uint64_t now_us, std::uint8_t path_id,
                               const PktHeader& hdr, const std::uint8_t* pt,
                               std::size_t pt_len) {
  return path_id == hdr.path_id &&
         OnInPacket(now_us, hdr, pt, pt_len, []() {});
}

bool SessionEngine::AcceptInbound(const PktHeader& hdr, const std::uint8_t* pt,
                                  std::size_t pt_len) {
  if (failed_ || hdr.session_id != session_id_ || hdr.path_id >= kMaxPaths ||
      pt == NULL || pt_len == 0 || pt_len > kMaxPtLen) return false;
  if ((hdr.flags & kFlagIsFec) != 0) {
    FecParityFrame f;
    if (hdr.flags != kFlagIsFec || !ParseFecParity(pt, pt_len, &f) ||
        f.base_seq + f.group_n > hdr.pkt_seq ||
        hdr.pkt_seq - f.base_seq >= ReplayFilter::kWindowBits) return false;
  }
  return replay_.CheckAndAccept(hdr.pkt_seq);
}

void SessionEngine::ProcessInbound(std::uint64_t now_us, const PktHeader& hdr,
                                   const std::uint8_t* pt, std::size_t pt_len) {
  const std::uint8_t path_id = hdr.path_id;
  if (paths_[path_id].active) {
    paths_[path_id].last_rx_us = now_us;
    paths_[path_id].pto_count = 0;
    if (!is_client_ && paths_[path_id].demoted) {
      paths_[path_id].demoted = false;
      RefreshPeerStatsCache();
    }
  }

  bool ack_eliciting = false;
  if ((hdr.flags & kFlagIsFec) != 0) {
    FecParityFrame f;
    if (ParseFecParity(pt, pt_len, &f)) OnFecParity(now_us, path_id, f);
  } else {
    const bool is_pure_ack_or_ping = hdr.flags == kFlagHasAck ||
        (hdr.flags == kFlagIsCtl &&
         (pt[0] == kFramePathPing || pt[0] == kFramePathPong));
    if (!is_pure_ack_or_ping) RecordRxForFec(now_us, path_id, hdr.pkt_seq, pt, pt_len);
    ack_eliciting = DecodeFrames(now_us, path_id, pt, pt_len);
  }
  bool ooo = RecordRxSeq(now_us, path_id, hdr.pkt_seq, ack_eliciting);
  if (ack_eliciting) {
    if (ack_eliciting_rx_ == 0) first_unacked_rx_us_ = now_us;
    ack_eliciting_rx_++;
    if (ooo) force_ack_ = true;
  }
}

}  // namespace hy2ml
}  // namespace pcli
