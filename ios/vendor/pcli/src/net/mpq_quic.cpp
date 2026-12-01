#include "mpq_quic.hpp"

#include "pcli/net/mpq.hpp"

#include <openssl/rand.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>

extern "C" {
#include <picotls/openssl.h>
#include "picoquic_internal.h"
#include "picoquic_bbr.h"
#include "picoquic_bbr1.h"
#include "picoquic_cubic.h"
#include "picoquic_newreno.h"
}

namespace pcli {
namespace mpq {

namespace {

/// TLS 组 X25519。静态 OpenSSL 是 no-ml-kem，但 3.5 的头让 picotls 注册了
/// X25519MLKEM768，选它会握手失败。
const int kGroupX25519 = 29;
const std::uint64_t kIdleMs = 30000;
const std::uint32_t kMtuMax = 1500;

void FreeVerify(ptls_verify_certificate_t* v) {
  ptls_openssl_verify_certificate_t* ov = reinterpret_cast<ptls_openssl_verify_certificate_t*>(v);
  ptls_openssl_dispose_verify_certificate(ov);
  std::free(ov);
}

/// 与 hy2 的 LoadVerify 相同：系统默认库，再加 ca_file。picotls 按 SNI 校验主机名。
bool InstallVerify(picoquic_quic_t* q, const std::string& ca_file) {
  X509_STORE* store = ptls_openssl_create_default_certificate_store();
  if (store == 0) {
    return false;
  }
  if (!ca_file.empty()) {
    X509_LOOKUP* lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
    if (lookup == 0 || X509_LOOKUP_load_file(lookup, ca_file.c_str(), X509_FILETYPE_PEM) != 1) {
      X509_STORE_free(store);
      return false;
    }
  }
  ptls_openssl_verify_certificate_t* v = static_cast<ptls_openssl_verify_certificate_t*>(
      std::malloc(sizeof(ptls_openssl_verify_certificate_t)));
  if (v == 0 || ptls_openssl_init_verify_certificate(v, store) != 0) {
    std::free(v);
    X509_STORE_free(store);
    return false;
  }
  X509_STORE_free(store);
  picoquic_set_verify_certificate_callback(q, &v->super, FreeVerify);
  return true;
}

}  // namespace

QuicOpt::QuicOpt()
    : server(false), insecure(false), paths(1), clock(0), cb(0), cb_ctx(0), wire_extra(0), alpn(0) {}

namespace {

const std::uint64_t kGateTickUs = 200000;
const std::uint64_t kGateMinUs = 1000000;
const std::uint64_t kGateMaxUs = 8000000;
const std::uint64_t kProbeUs = 1500000;
const std::uint64_t kHealthyResetUs = 5000000;
const std::uint64_t kRateDiv = 8;
/// 一个周期（200ms）整条连接被确认这么多字节才算这个方向在送数据，才判慢 / RTT 高
/// （只回 ACK 的方向 pacing 不准）。按整条连接算：坏路径自己可能一周期都送不到这么多。
const std::uint64_t kBusyBytes = 32 * 1024;

bool PathUsable(const picoquic_path_t* p) {
  return p->first_tuple != 0 && p->first_tuple->challenge_verified && !p->path_is_demoted;
}

}  // namespace

PathGate::PathGate() : next_us_(0), gates_(0), off_(false) {
  // 诊断用：PCLI_MPQ_GATE=0 关闭闸门，对比 picoquic 原调度。
  const char* e = std::getenv("PCLI_MPQ_GATE");
  off_ = e != 0 && e[0] == '0';
}

PathGate::Slot* PathGate::Find(std::uint64_t id, bool make) {
  Slot* free_slot = 0;
  for (int i = 0; i < kSlots; ++i) {
    if (slots_[i].used && slots_[i].id == id) {
      return &slots_[i];
    }
    if (!slots_[i].used && free_slot == 0) {
      free_slot = &slots_[i];
    }
  }
  if (!make || free_slot == 0) {
    return 0;
  }
  *free_slot = Slot();
  free_slot->used = true;
  free_slot->id = id;
  free_slot->backoff_us = kGateMinUs;
  free_slot->acked_us = next_us_;
  return free_slot;
}

bool PathGate::Chronic(std::uint64_t unique_id) const {
  for (int i = 0; i < kSlots; ++i) {
    if (slots_[i].used && slots_[i].id == unique_id) {
      return slots_[i].strikes >= kChronic;
    }
  }
  return false;
}

int PathGate::Why(std::uint64_t unique_id) const {
  for (int i = 0; i < kSlots; ++i) {
    if (slots_[i].used && slots_[i].id == unique_id) {
      return slots_[i].why;
    }
  }
  return 0;
}

void PathGate::Forgive(std::uint64_t unique_id) {
  Slot* s = Find(unique_id, false);
  if (s != 0) {
    s->strikes = 0;
  }
}

bool PathGate::Gated(std::uint64_t unique_id) const {
  for (int i = 0; i < kSlots; ++i) {
    if (slots_[i].used && slots_[i].id == unique_id) {
      return slots_[i].gated;
    }
  }
  return false;
}

void PathGate::Run(picoquic_cnx_t* cnx, std::uint64_t now_us) {
  if (off_ || cnx == 0 || now_us < next_us_) {
    return;
  }
  next_us_ = now_us + kGateTickUs;
  // 换端口后旧路径的槽位腾出来。
  for (int k = 0; k < kSlots; ++k) {
    bool live = false;
    for (int i = 0; i < cnx->nb_paths && slots_[k].used && !live; ++i) {
      live = cnx->path[i]->unique_path_id == slots_[k].id;
    }
    slots_[k].used = live;
  }
  // 放回到期的；统计没闸住的路径里最好的 pacing 和最小 RTT。
  std::uint64_t best_rate = 0;
  std::uint64_t rtts[kSlots];
  std::uint64_t moved = 0;
  int open = 0;
  for (int i = 0; i < cnx->nb_paths; ++i) {
    picoquic_path_t* p = cnx->path[i];
    Slot* s = Find(p->unique_path_id, false);
    if (s == 0) {
      s = Find(p->unique_path_id, true);
      if (s != 0) {
        s->delivered = p->delivered;
        s->acked_us = now_us;
      }
    }
    if (s == 0 || !PathUsable(p)) {
      continue;
    }
    moved += p->delivered - s->delivered;
    if (s->gated && now_us >= s->until_us) {
      s->gated = false;
      p->path_is_backup = 0;
      s->probe_us = now_us + kProbeUs;
      s->acked_us = now_us;
      if (cnx->congestion_alg != 0) {
        cnx->congestion_alg->alg_notify(cnx, p, picoquic_congestion_notification_reset, 0, now_us);
      }
    }
    if (s->gated || p->path_is_backup) {
      continue;
    }
    if (open < kSlots) {
      rtts[open] = p->smoothed_rtt;
    }
    ++open;
    if (p->pacing.rate > best_rate) {
      best_rate = p->pacing.rate;
    }
  }
  if (cnx->nb_paths < 2 || open == 0) {
    for (int i = 0; i < cnx->nb_paths; ++i) {
      picoquic_path_t* p = cnx->path[i];
      Slot* s = Find(p->unique_path_id, false);
      if (s != 0 && s->gated && PathUsable(p)) {
        s->gated = false;
        p->path_is_backup = 0;
        s->probe_us = now_us + kProbeUs;
        s->acked_us = now_us;
        if (cnx->congestion_alg != 0) {
          cnx->congestion_alg->alg_notify(cnx, p, picoquic_congestion_notification_reset, 0,
                                          now_us);
        }
      }
    }
    return;
  }
  // 中位数：和最快那条比时，空闲路径的 RTT 不含排队，忙路径一排队就被判慢。
  const int n_rtt = open < kSlots ? open : kSlots;
  std::sort(rtts, rtts + n_rtt);
  const std::uint64_t mid_rtt = n_rtt > 0 ? rtts[(n_rtt - 1) / 2] : 0;
  for (int i = 0; i < cnx->nb_paths && open > 1; ++i) {
    picoquic_path_t* p = cnx->path[i];
    Slot* s = Find(p->unique_path_id, false);
    if (s == 0) {
      continue;
    }
    const bool fresh = p->delivered != s->delivered;
    const bool busy = fresh && moved >= kBusyBytes;
    s->delivered = p->delivered;
    if (fresh) {
      s->acked_us = now_us;
    }
    if (s->gated || p->path_is_backup || !PathUsable(p) || now_us < s->probe_us) {
      continue;
    }
    // 卡死：别的路径正在送，这条有 ≥2 个包在途，却已经 max(2s, 4×RTT) 没有任何确认
    // （死端口不会有新确认，下面两条判不到）。
    const std::uint64_t stall_us =
        p->smoothed_rtt * 4 > 2 * kGateMinUs ? p->smoothed_rtt * 4 : 2 * kGateMinUs;
    const bool stalled = !fresh && moved >= kBusyBytes && p->bytes_in_transit >= 2 * p->send_mtu &&
                         now_us > s->acked_us + stall_us;
    if (!fresh && !stalled) {
      continue;
    }
    const bool slow = busy && p->pacing.rate * kRateDiv < best_rate;
    const bool laggy = busy && p->smoothed_rtt > mid_rtt * 2 + 50000;
    if (!slow && !laggy && !stalled) {
      if (s->healthy_us == 0) {
        s->healthy_us = now_us;
      } else if (now_us > s->healthy_us + kHealthyResetUs) {
        s->backoff_us = kGateMinUs;
        s->strikes = 0;
      }
      continue;
    }
    s->gated = true;
    s->why = (slow ? 1 : 0) | (laggy ? 2 : 0) | (stalled ? 4 : 0);
    ++s->strikes;
    s->healthy_us = 0;
    s->until_us = now_us + s->backoff_us;
    s->backoff_us = s->backoff_us * 2 > kGateMaxUs ? kGateMaxUs : s->backoff_us * 2;
    p->path_is_backup = 1;
    ++gates_;
    --open;
  }
}

void DgQueue::Prepare(void* ctx, std::size_t room, std::uint64_t now_us) {
  if (q_.Empty()) {
    picoquic_provide_datagram_buffer_ex(ctx, 0, picoquic_datagram_not_active);
    return;
  }
  int pick = -1;
  const int n = q_.Size() < static_cast<std::size_t>(kScan) ? static_cast<int>(q_.Size()) : kScan;
  for (int i = 0; i < n && pick < 0; ++i) {
    if (q_.LenAt(i) <= room) {
      pick = i;
    }
  }
  if (pick != 0) {
    // 队头装不下：计时，满 kStuckUs 丢（CPE 8 路径曾因此停发 35s）。
    if (miss_us_ == 0) {
      miss_us_ = now_us;
    } else if (now_us > miss_us_ + kStuckUs) {
      q_.Erase(0);
      miss_us_ = 0;
      ++dropped_;
      pick = pick > 0 ? pick - 1 : pick;
    }
  } else {
    miss_us_ = 0;
  }
  if (pick < 0) {
    picoquic_provide_datagram_buffer_ex(ctx, 0, picoquic_datagram_active_any_path);
    return;
  }
  const std::size_t len = q_.LenAt(pick);
  std::uint8_t* out = picoquic_provide_datagram_buffer_ex(
      ctx, len, q_.Size() > 1 ? picoquic_datagram_active_any_path : picoquic_datagram_not_active);
  if (out != 0) {
    std::memcpy(out, q_.At(pick), len);
    ++sent_;
  }
  q_.Erase(pick);
}

namespace {

std::uint32_t ReadBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}

bool PathReadyOk(picoquic_cnx_t* cnx, std::uint64_t uid) {
  if (cnx == 0) {
    return false;
  }
  const int idx = picoquic_get_path_id_from_unique(cnx, uid);
  if (idx < 0 || idx >= cnx->nb_paths) {
    return false;
  }
  const picoquic_path_t* p = cnx->path[idx];
  return p != 0 && !p->path_is_demoted && p->first_tuple != 0 &&
         p->first_tuple->challenge_verified;
}

/// 可疑闸门（picoquic pcli_mp.c）：uid 已被闸且亲和集合内另有就绪、非可疑路径时，数据报改走它们。
/// 集合内没有替代时照常发，不越出集合；未启用闸门的连接 pcli_gated 恒为 0。
bool DgGated(picoquic_cnx_t* cnx, const std::uint64_t* ids, int n, std::uint64_t uid) {
  const int idx = picoquic_get_path_id_from_unique(cnx, uid);
  if (idx < 0 || idx >= cnx->nb_paths || !cnx->path[idx]->pcli_gated) {
    return false;
  }
  for (int i = 0; i < n; ++i) {
    if (ids[i] == uid || !PathReadyOk(cnx, ids[i])) {
      continue;
    }
    const int j = picoquic_get_path_id_from_unique(cnx, ids[i]);
    if (j >= 0 && j < cnx->nb_paths && !cnx->path[j]->pcli_suspect) {
      return true;
    }
  }
  return false;
}

bool AffPathOk(const DgAffCtx& aff, const std::uint8_t* p, std::size_t len, bool* has_live) {
  if (has_live != 0) {
    *has_live = true;
  }
  if (p == 0 || len < 4 || aff.fn == 0) {
    return true;
  }
  const std::uint64_t* ids = 0;
  const int n = aff.fn(aff.arg, ReadBe32(p), &ids);
  if (n <= 0 || ids == 0) {
    if (has_live != 0) {
      *has_live = false;
    }
    return false;
  }
  bool live = false;
  bool match = false;
  for (int i = 0; i < n; ++i) {
    if (PathReadyOk(aff.cnx, ids[i])) {
      live = true;
    }
    if (ids[i] == aff.path_id) {
      match = true;
    }
  }
  if (match && DgGated(aff.cnx, ids, n, aff.path_id)) {
    match = false;
  }
  if (has_live != 0) {
    *has_live = live;
  }
  return match;
}

}  // namespace

void DgQueue::MarkAff(picoquic_cnx_t* cnx, DgAffFn fn, const void* arg) const {
  if (cnx == 0) {
    return;
  }
  picoquic_mark_datagram_ready(cnx, 0);
  for (int i = 0; i < cnx->nb_paths; ++i) {
    cnx->path[i]->is_datagram_ready = 0;
  }
  if (q_.Empty()) {
    return;
  }
  const int scan = q_.Size() < static_cast<std::size_t>(kScan) ? static_cast<int>(q_.Size()) : kScan;
  int any_marked = 0;
  for (int i = 0; i < scan; ++i) {
    const std::uint8_t* p = q_.At(i);
    const std::size_t n = q_.LenAt(i);
    if (p == 0 || n < 4 || fn == 0) {
      continue;
    }
    const std::uint64_t* ids = 0;
    const int an = fn(arg, ReadBe32(p), &ids);
    if (an > 0 && ids != 0) {
      for (int j = 0; j < an; ++j) {
        if (PathReadyOk(cnx, ids[j]) && !DgGated(cnx, ids, an, ids[j]) &&
            picoquic_mark_datagram_ready_path(cnx, ids[j], 1) == 0) {
          any_marked = 1;
        }
      }
    }
  }
  if (!any_marked) {
    picoquic_mark_datagram_ready(cnx, 1);
  }
}

void DgQueue::PrepareAff(void* ctx, std::size_t room, const DgAffCtx& aff) {
  while (!q_.Empty() && q_.LenAt(0) >= 4 && aff.fn != 0) {
    const std::uint64_t* ids = 0;
    if (aff.fn(aff.arg, ReadBe32(q_.At(0)), &ids) >= 0) {
      break;
    }
    q_.Erase(0);
    miss_us_ = 0;
    ++dropped_;
  }
  if (q_.Empty()) {
    picoquic_provide_datagram_buffer_ex(ctx, 0, picoquic_datagram_not_active);
    MarkAff(aff.cnx, aff.fn, aff.arg);
    return;
  }
  int pick = -1;
  bool head_live = true;
  bool head_match = false;
  const int scan = q_.Size() < static_cast<std::size_t>(kScan) ? static_cast<int>(q_.Size()) : kScan;
  for (int i = 0; i < scan && pick < 0; ++i) {
    bool live = true;
    const bool ok = AffPathOk(aff, q_.At(i), q_.LenAt(i), &live);
    if (i == 0) {
      head_live = live;
      head_match = ok;
    }
    if (ok && q_.LenAt(i) <= room) {
      pick = i;
    }
  }
  if (pick == 0) {
    miss_us_ = 0;
  } else if (!head_live || head_match) {
    if (miss_us_ == 0) {
      miss_us_ = aff.now_us;
    } else if (aff.now_us > miss_us_ + kStuckUs) {
      q_.Erase(0);
      miss_us_ = 0;
      ++dropped_;
      pick = pick > 0 ? pick - 1 : pick;
    }
  }
  if (pick < 0) {
    picoquic_provide_datagram_buffer_ex(ctx, 0, picoquic_datagram_not_active);
    MarkAff(aff.cnx, aff.fn, aff.arg);
    return;
  }
  const std::size_t len = q_.LenAt(pick);
  std::uint8_t* out = picoquic_provide_datagram_buffer_ex(ctx, len, picoquic_datagram_not_active);
  if (out != 0) {
    std::memcpy(out, q_.At(pick), len);
    ++sent_;
  }
  q_.Erase(pick);
  MarkAff(aff.cnx, aff.fn, aff.arg);
}

picoquic_congestion_algorithm_t* CcAlgo(const std::string& name) {
  if (name.empty() || name == "bbr") {
    return picoquic_bbr_algorithm;
  }
  if (name == "bbr1") {
    return picoquic_bbr1_algorithm;
  }
  if (name == "cubic") {
    return picoquic_cubic_algorithm;
  }
  if (name == "newreno" || name == "reno") {
    return picoquic_newreno_algorithm;
  }
  if (name == "brutal") {
    return BrutalAlgo();
  }
  return 0;
}

picoquic_quic_t* NewQuic(const QuicOpt& opt) {
  if (opt.clock == 0 || opt.paths < 1 || opt.paths > PICOQUIC_NB_PATH_TARGET ||
      opt.wire_extra < 0 || opt.wire_extra > 200) {
    return 0;
  }
  std::uint8_t seed[PICOQUIC_RESET_SECRET_SIZE];
  if (RAND_bytes(seed, sizeof(seed)) != 1) {
    return 0;
  }
  picoquic_congestion_algorithm_t* cc = CcAlgo(opt.cc);
  if (cc == 0) {
    return 0;
  }
  const bool server = opt.server;
  const bool files = server && !opt.cert_file.empty();
  const char* alpn = AlpnOrDefault(opt.alpn);
  picoquic_quic_t* q = picoquic_create(server ? 64 : 1, files ? opt.cert_file.c_str() : 0,
                                       files ? opt.key_file.c_str() : 0, 0, alpn, opt.cb,
                                       opt.cb_ctx, 0, 0, seed, *opt.clock, opt.clock, 0, 0, 0);
  if (q == 0) {
    return 0;
  }
  if (picoquic_set_key_exchange(q, kGroupX25519) != 0) {
    picoquic_free(q);
    return 0;
  }
  if (!server) {
    if (opt.insecure) {
      picoquic_set_null_verifier(q);
    } else if (!InstallVerify(q, opt.ca_file)) {
      picoquic_free(q);
      return 0;
    }
  }
  picoquic_set_default_multipath_option(q, 1);
  picoquic_set_default_tp_value(q, picoquic_tp_initial_max_path_id,
                                static_cast<std::uint64_t>(opt.paths > 1 ? opt.paths - 1 : 1));
  picoquic_set_default_tp_value(q, picoquic_tp_initial_max_streams_bidi, 16384);
  picoquic_set_default_tp_value(q, picoquic_tp_initial_max_stream_data_bidi_remote, 0x200000);
  picoquic_set_default_tp_value(q, picoquic_tp_max_datagram_frame_size, 1500);
  picoquic_enable_path_callbacks_default(q, 1);
  picoquic_set_cookie_mode(q, 0);
  picoquic_set_default_idle_timeout(q, kIdleMs);
  picoquic_set_mtu_max(q, kMtuMax - static_cast<std::uint32_t>(opt.wire_extra));
  if (opt.cc_opt.empty()) {
    picoquic_set_default_congestion_algorithm(q, cc);
  } else {
    picoquic_set_default_congestion_algorithm_ex(q, cc, opt.cc_opt.c_str());
  }
  return q;
}

}  // namespace mpq
}  // namespace pcli
