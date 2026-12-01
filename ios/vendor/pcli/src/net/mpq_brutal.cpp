#include "mpq_quic.hpp"

#include <cstdlib>
#include <cstring>

extern "C" {
#include "picoquic_internal.h"
#include "pcli_patch.h"
}

namespace pcli {
namespace mpq {
namespace {

const int kSlots = 5;
/// 约 50 个 1200B 包的字节样本；不随 ACK 合并数量或路径 MTU 改变门槛。
const std::uint64_t kMinSampleBytes = 50ull * 1200ull;
const std::uint64_t kMinAckPm = 800;
const std::uint64_t kDefaultBps = 1024ull * 1024ull;

struct Slot {
  std::uint64_t sec;
  std::uint64_t acked;
  std::uint64_t lost;
};

struct State {
  std::uint64_t bps;
  std::uint64_t ack_pm;
  Slot slots[kSlots];
  bool managed;
};

void Note(State* st, std::uint64_t now, std::uint64_t acked, std::uint64_t lost) {
  const std::uint64_t sec = now / 1000000ull;
  Slot* s = &st->slots[sec % kSlots];
  if (s->sec != sec) {
    s->sec = sec;
    s->acked = 0;
    s->lost = 0;
  }
  s->acked += acked;
  s->lost += lost;
}

void UpdateRate(State* st, std::uint64_t now) {
  const std::uint64_t sec = now / 1000000ull;
  std::uint64_t acked = 0;
  std::uint64_t lost = 0;
  for (int i = 0; i < kSlots; ++i) {
    if (st->slots[i].sec + static_cast<std::uint64_t>(kSlots) > sec) {
      acked += st->slots[i].acked;
      lost += st->slots[i].lost;
    }
  }
  if (acked + lost < kMinSampleBytes) {
    st->ack_pm = 1000;
    return;
  }
  const std::uint64_t pm = acked * 1000ull / (acked + lost);
  st->ack_pm = pm < kMinAckPm ? kMinAckPm : pm;
}

bool ParseBps(const char* opt, std::uint64_t* out) {
  if (opt == 0 || opt[0] == '\0') {
    return false;
  }
  std::uint64_t v = 0;
  for (const char* p = opt; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') {
      return false;
    }
    const std::uint64_t d = static_cast<std::uint64_t>(*p - '0');
    if (v > (PCLI_BW_SANE_MAX - d) / 10ull) {
      v = PCLI_BW_SANE_MAX;
    } else {
      v = v * 10ull + d;
    }
  }
  *out = v;
  return true;
}

void Apply(State* st, picoquic_path_t* path) {
  const std::uint64_t raw_bps = st->bps != 0 || st->managed ? st->bps : kDefaultBps;
  const std::uint64_t bps = raw_bps > PCLI_BW_SANE_MAX ? PCLI_BW_SANE_MAX : raw_bps;
  std::uint64_t rtt = path->smoothed_rtt;
  if ((rtt == 0 || rtt == PICOQUIC_INITIAL_RTT) && path->rtt_min == 0 && path->cnx != 0) {
    uint8_t* target_ip = 0;
    uint8_t target_ip_len = 0;
    if (path->first_tuple != 0) {
      picoquic_get_ip_addr(reinterpret_cast<sockaddr*>(&path->first_tuple->peer_addr), &target_ip, &target_ip_len);
    }
    uint64_t inh = 0;
    for (int p_idx = 0; p_idx < path->cnx->nb_paths; ++p_idx) {
      picoquic_path_t* p = path->cnx->path[p_idx];
      if (p != 0 && p != path && (p->rtt_min > 0 || (p->smoothed_rtt > 0 && p->smoothed_rtt != PICOQUIC_INITIAL_RTT))) {
        const uint64_t r = p->rtt_min > 0 ? p->rtt_min : p->smoothed_rtt;
        if (target_ip != 0 && p->first_tuple != 0) {
          uint8_t* p_ip = 0;
          uint8_t p_ip_len = 0;
          picoquic_get_ip_addr(reinterpret_cast<sockaddr*>(&p->first_tuple->peer_addr), &p_ip, &p_ip_len);
          if (p_ip != 0 && p_ip_len == target_ip_len && std::memcmp(p_ip, target_ip, target_ip_len) == 0) {
            inh = r;
            break;
          }
        }
        if (inh == 0) {
          inh = r;
        }
      }
    }
    if (inh > 0) {
      rtt = inh;
      if (path->smoothed_rtt == 0 || path->smoothed_rtt == PICOQUIC_INITIAL_RTT) {
        path->smoothed_rtt = inh;
      }
    }
  }
  if (rtt == 0) {
    rtt = 10000;
  }
  const std::uint64_t mtu = path->send_mtu != 0 ? path->send_mtu : 1200;
  const std::uint64_t rtt_s = rtt / 1000000ull;
  const std::uint64_t rtt_rem = rtt % 1000000ull;
  const std::uint64_t max_bdp = ~0ull / 2000ull;
  std::uint64_t bdp = 0;
  if (bps != 0 && rtt_s > max_bdp / bps) {
    bdp = max_bdp;
  } else {
    const std::uint64_t hi = bps * rtt_s;
    const std::uint64_t lo =
        (bps / 1000000ull) * rtt_rem + ((bps % 1000000ull) * rtt_rem) / 1000000ull;
    bdp = hi > max_bdp - lo ? max_bdp : hi + lo;
  }
  std::uint64_t cwnd = bdp * 2000ull / st->ack_pm;
  const std::uint64_t min_cwnd = 10ull * mtu;
  if (bps != 0 && cwnd < min_cwnd) {
    cwnd = min_cwnd;
  }
  path->cwin = cwnd;
  // 零份额用 cwin=0 阻止新正文；pacer 保持正值，ACK/PTO 仍交由 QUIC 核心处理。
  const double rate =
      static_cast<double>(bps != 0 ? bps : 1) * 1000.0 / static_cast<double>(st->ack_pm);
  std::uint64_t quantum = 64ull * 1024ull;
  if (st->managed && bps / 1000ull < quantum) quantum = bps / 1000ull;
  if (quantum < 2ull * mtu) {
    quantum = 2ull * mtu;
  }
  picoquic_update_pacing_rate(path, rate, quantum);
  if (st->managed) {
    // 不把低速包间隔截到 RTT，同时沿用核心已钳制的 pacing 安全上限。
    const std::uint64_t packet_ns = mtu * 1000000000ull / path->pacing.rate;
    path->pacing.packet_time_nanosec = packet_ns != 0 ? packet_ns : 1;
    path->pacing.packet_time_microsec = (path->pacing.packet_time_nanosec + 999ull) / 1000ull;
  }
}

void Init(picoquic_path_t* path, const char* opt, std::uint64_t now) {
  State* st = static_cast<State*>(std::malloc(sizeof(State)));
  path->congestion_alg_state = st;
  if (st == 0) {
    return;
  }
  std::memset(st, 0, sizeof(State));
  st->ack_pm = 1000;
  std::uint64_t parsed = 0;
  if (ParseBps(opt, &parsed)) {
    st->bps = parsed;
    st->managed = parsed == 0;
  }
  Apply(st, path);
  (void)now;
}

void Notify(picoquic_cnx_t* cnx, picoquic_path_t* path, picoquic_congestion_notification_t n,
            picoquic_per_ack_state_t* ack, std::uint64_t now) {
  State* st = static_cast<State*>(path->congestion_alg_state);
  path->is_cc_data_updated = 1;
  if (st == 0) {
    return;
  }
  (void)cnx;
  switch (n) {
    case picoquic_congestion_notification_acknowledgement:
      if (ack != 0) {
        // frames.c 先逐包 repeat/timeout，再汇总 ACK；此处不能再次计 lost。
        Note(st, now, ack->nb_bytes_acknowledged, 0);
      }
      UpdateRate(st, now);
      Apply(st, path);
      break;
    case picoquic_congestion_notification_repeat:
    case picoquic_congestion_notification_timeout:
      if (ack != 0) {
        // loss_recovery.c 唯一逐包判丢入口，长度与 ACK 同为 packet->length。
        // 计发送尝试的判丢字节（含重传），不是去重后的应用数据丢失量。
        Note(st, now, 0, ack->nb_bytes_newly_lost);
      }
      UpdateRate(st, now);
      Apply(st, path);
      break;
    case picoquic_congestion_notification_ecn_ec:
      // CE 是拥塞标记，不代表字节丢失；仅刷新窗口，沿用原补偿公式。
      UpdateRate(st, now);
      Apply(st, path);
      break;
    case picoquic_congestion_notification_spurious_repeat:
      // 核心只给 packet number，不给长度/原窗口；不能可靠回撤历史判丢。
      // 随后的 ACK 仍按核心汇总量计确认，判丢记录在五秒窗口内自然过期。
      break;
    case picoquic_congestion_notification_reset:
      std::memset(st->slots, 0, sizeof(st->slots));
      st->ack_pm = 1000;
      Apply(st, path);
      break;
    default:
      break;
  }
}

void Delete(picoquic_path_t* path) {
  std::free(path->congestion_alg_state);
  path->congestion_alg_state = 0;
}

void Observe(picoquic_path_t* path, std::uint64_t* state, std::uint64_t* param) {
  State* st = static_cast<State*>(path->congestion_alg_state);
  if (state != 0) {
    *state = st != 0 ? st->ack_pm : 0;
  }
  if (param != 0) {
    *param = st != 0 ? st->bps : 0;
  }
}

picoquic_congestion_algorithm_t kAlgo = {"brutal", PCLI_BRUTAL_ALGO_NUMBER, 0, Init, Notify, Delete, Observe};

}  // namespace

picoquic_congestion_algorithm_t* BrutalAlgo() { return &kAlgo; }

bool SetBrutalRate(picoquic_cnx_t* cnx, picoquic_path_t* path, std::uint64_t bps) {
  if (cnx == 0 || path == 0 || cnx->congestion_alg != BrutalAlgo()) {
    return false;
  }
  State* st = static_cast<State*>(path->congestion_alg_state);
  if (st == 0) {
    return false;
  }
  if (bps > PCLI_BW_SANE_MAX) {
    bps = PCLI_BW_SANE_MAX;
  }
  if (!st->managed || st->bps != bps) {
    st->managed = true;
    st->bps = bps;
    Apply(st, path);
    path->is_cc_data_updated = 1;
    picoquic_reinsert_by_wake_time(cnx->quic, cnx, picoquic_get_quic_time(cnx->quic));
  }
  return true;
}

}  // namespace mpq
}  // namespace pcli
