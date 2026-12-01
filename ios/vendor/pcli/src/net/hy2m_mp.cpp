#include "hy2m_mp.hpp"

#include <cstdio>

#include "mpq_quic.hpp"

namespace pcli {
namespace hy2m {

bool PathRateLimited(const picoquic_cnx_t* cnx, const picoquic_path_t* path) {
  return cnx != 0 && path != 0 &&
         (cnx->congestion_alg == mpq::BrutalAlgo() || path->pacing.pcli_rate_cap != 0);
}

void ApplyMp(picoquic_cnx_t* cnx, const MpCfg& cfg) {
  if (cnx == 0) {
    return;
  }
  pcli_mp_cfg_t c;
  pcli_mp_cfg_default(&c);
  c.suspect = cfg.suspect ? 1 : 0;
  c.reinject = cfg.reinject ? 1 : 0;
  c.dup = cfg.dup ? 1 : 0;
  c.suspect_rtt_pct = cfg.suspect_rtt_pct;
  c.suspect_min_us = cfg.suspect_min_us;
  c.recover_acks = cfg.recover_acks;
  c.recover_hold_us = cfg.recover_hold_us;
  c.dup_srtt_pct = cfg.dup_srtt_pct;
  c.dup_min_us = cfg.dup_min_us;
  c.dup_max_us = cfg.dup_max_us;
  c.dup_budget_pct = cfg.dup_budget_pct;
  c.dup_burst_bytes = cfg.dup_burst_bytes;
  c.recv_live = cfg.path_recv_live ? 1 : 0;
  c.keepalive_us = static_cast<std::uint64_t>(cfg.path_keepalive_ms) * 1000ull;
  c.keepalive_fails = cfg.path_keepalive_fails;
  picoquic_pcli_mp_set(cnx, &c);
}

std::string PathGoneLine(const picoquic_cnx_t* cnx, std::uint64_t unique_id, std::uint64_t now) {
  const int k = cnx == 0 ? -1 : picoquic_get_path_id_from_unique(
                                     const_cast<picoquic_cnx_t*>(cnx), unique_id);
  if (k < 0) {
    return " cause=unknown";
  }
  const picoquic_path_t* p = cnx->path[k];
  const auto idle_ms = [now](std::uint64_t t) -> long long {
    return t == 0 || t > now ? -1 : static_cast<long long>((now - t) / 1000);
  };
  char buf[256];
  std::snprintf(buf, sizeof(buf),
                " cause=%s send_idle_ms=%lld recv_idle_ms=%lld inflight_B=%llu ka_fails=%u"
                " demoted=%d abandon_rx=%d",
                picoquic_pcli_gone_name(p->pcli_gone_cause), idle_ms(p->latest_sent_time),
                idle_ms(p->pcli_last_valid_recv),
                static_cast<unsigned long long>(p->bytes_in_transit),
                static_cast<unsigned>(p->pcli_ka_fails), p->path_is_demoted ? 1 : 0,
                p->path_abandon_received ? 1 : 0);
  return buf;
}

void AppendMpJson(const picoquic_cnx_t* cnx, std::string* out) {
  if (cnx == 0) {
    return;
  }
  const pcli_mp_t& mp = cnx->pcli_mp;
  const pcli_mp_stats_t& s = mp.stats;
  char buf[800];
  std::snprintf(buf, sizeof(buf),
                ",\"mp\":{\"suspect\":%s,\"dup\":%s,\"suspect_events\":%llu,"
                "\"recover_events\":%llu,\"probes\":%llu,\"reinject_pkts\":%llu,"
                "\"reinject_bytes\":%llu,\"reinject_sent_bytes\":%llu,\"dup_pkts\":%llu,"
                "\"dup_bytes\":%llu,\"dup_sent_bytes\":%llu,\"dup_budget_drops\":%llu,"
                "\"copy_cap_drops\":%llu,\"copy_expired\":%llu,\"copies_outstanding\":%u,"
                "\"ka_probes\":%llu,\"ka_fails\":%llu,\"ka_dead\":%llu}",
                mp.cfg.suspect ? "true" : "false", mp.cfg.dup ? "true" : "false",
                static_cast<unsigned long long>(s.suspect_events),
                static_cast<unsigned long long>(s.recover_events),
                static_cast<unsigned long long>(s.probes),
                static_cast<unsigned long long>(s.reinject_pkts),
                static_cast<unsigned long long>(s.reinject_bytes),
                static_cast<unsigned long long>(s.reinject_sent_bytes),
                static_cast<unsigned long long>(s.dup_pkts),
                static_cast<unsigned long long>(s.dup_bytes),
                static_cast<unsigned long long>(s.dup_sent_bytes),
                static_cast<unsigned long long>(s.dup_budget_drops),
                static_cast<unsigned long long>(s.copy_cap_drops),
                static_cast<unsigned long long>(s.copy_expired),
                static_cast<unsigned>(mp.copies_outstanding),
                static_cast<unsigned long long>(s.ka_probes),
                static_cast<unsigned long long>(s.ka_fails),
                static_cast<unsigned long long>(s.ka_dead));
  out->append(buf);
}

std::string MpLine(const picoquic_cnx_t* cnx) {
  if (cnx == 0 || !cnx->pcli_mp.active) {
    return std::string();
  }
  const pcli_mp_stats_t& s = cnx->pcli_mp.stats;
  char buf[512];
  std::snprintf(buf, sizeof(buf),
                " mp_suspect=%llu mp_recover=%llu mp_probes=%llu reinject_pkts=%llu"
                " reinject_sent_B=%llu dup_pkts=%llu dup_sent_B=%llu dup_budget_drops=%llu"
                " copy_cap_drops=%llu copy_expired=%llu ka_probes=%llu ka_fails=%llu ka_dead=%llu",
                static_cast<unsigned long long>(s.suspect_events),
                static_cast<unsigned long long>(s.recover_events),
                static_cast<unsigned long long>(s.probes),
                static_cast<unsigned long long>(s.reinject_pkts),
                static_cast<unsigned long long>(s.reinject_sent_bytes),
                static_cast<unsigned long long>(s.dup_pkts),
                static_cast<unsigned long long>(s.dup_sent_bytes),
                static_cast<unsigned long long>(s.dup_budget_drops),
                static_cast<unsigned long long>(s.copy_cap_drops),
                static_cast<unsigned long long>(s.copy_expired),
                static_cast<unsigned long long>(s.ka_probes),
                static_cast<unsigned long long>(s.ka_fails),
                static_cast<unsigned long long>(s.ka_dead));
  return buf;
}

}  // namespace hy2m
}  // namespace pcli
