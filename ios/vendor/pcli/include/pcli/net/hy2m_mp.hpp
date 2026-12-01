#pragma once

#include <cstdint>
#include <cstdlib>
#include <string>

namespace pcli {
namespace hy2m {

/// 多路径可疑路径闸门 / STREAM 重注入 / 预算冗余（picoquic `pcli_mp.c`）。
/// 客户端配置 `mp` 对象（上行），hub `--mp-*` 选项（下行）。全部默认关闭，数值都是实验参数，
/// 需按 docs/hy2-mesh.md 的 WAN A/B 再定，不要当作已验证的缺省。
struct MpCfg {
  /// 1a：ACK 停止前进的路径判可疑，新数据与重传改走同一亲和集合内的健康路径。
  bool suspect = false;
  /// 1a：判可疑时复制该路径在途的 STREAM 帧到集合内其它路径（每包最多一次）。
  bool reinject = true;
  /// 1b：在途超时的 STREAM 包在字节预算内冗余一份到集合内其它路径。
  bool dup = false;
  /// 可疑阈值 = max(suspect_min_us, srtt×pct/100 + 4×rttvar + max_ack_delay)。
  std::uint32_t suspect_rtt_pct = 300;
  std::uint64_t suspect_min_us = 300000;
  /// 恢复：至少 recover_acks 次 ACK 前进，并在 max(hold, 2×srtt) 内不再停滞。
  std::uint32_t recover_acks = 2;
  std::uint64_t recover_hold_us = 200000;
  /// 1b 期限 = clamp(min_srtt×pct/100, min, max)。
  std::uint32_t dup_srtt_pct = 110;
  std::uint64_t dup_min_us = 20000;
  std::uint64_t dup_max_us = 500000;
  /// 1b 预算：冗余字节 ≤ 新确认字节 × pct/100，令牌上限 burst。
  std::uint32_t dup_budget_pct = 5;
  std::uint64_t dup_burst_bytes = 65536;
  /// 第 2 项端口质量软降权（hy2m 选路层，不进 picoquic）。语义见 src/net/hy2m_quality.hpp。
  bool quality = false;
  std::uint32_t q_window_ms = 3000;
  std::uint32_t q_min_samples = 64;
  std::uint32_t q_loss_pml = 50;
  std::uint32_t q_rtt_pct = 250;
  std::uint32_t q_bw_pct = 0;
  std::uint32_t q_isolate_ms = 5000;
  std::uint32_t q_recover_ms = 3000;
  std::uint32_t q_probe_pct = 5;
  /// 路径存活（缺陷修复，默认开，可关做 A/B）：空闲淘汰计入已验证路径上的有效接收。
  bool path_recv_live = true;
  /// 路径保活 PING：双向空闲此时长后探测；0 = 关。连续 path_keepalive_fails 次无应答则淘汰。
  std::uint32_t path_keepalive_ms = 10000;
  std::uint32_t path_keepalive_fails = 3;
};

inline bool operator==(const MpCfg& a, const MpCfg& b) {
  return a.suspect == b.suspect && a.reinject == b.reinject && a.dup == b.dup &&
         a.suspect_rtt_pct == b.suspect_rtt_pct && a.suspect_min_us == b.suspect_min_us &&
         a.recover_acks == b.recover_acks && a.recover_hold_us == b.recover_hold_us &&
         a.dup_srtt_pct == b.dup_srtt_pct && a.dup_min_us == b.dup_min_us &&
         a.dup_max_us == b.dup_max_us && a.dup_budget_pct == b.dup_budget_pct &&
         a.dup_burst_bytes == b.dup_burst_bytes && a.quality == b.quality &&
         a.q_window_ms == b.q_window_ms && a.q_min_samples == b.q_min_samples &&
         a.q_loss_pml == b.q_loss_pml && a.q_rtt_pct == b.q_rtt_pct && a.q_bw_pct == b.q_bw_pct &&
         a.q_isolate_ms == b.q_isolate_ms && a.q_recover_ms == b.q_recover_ms &&
         a.q_probe_pct == b.q_probe_pct && a.path_recv_live == b.path_recv_live &&
         a.path_keepalive_ms == b.path_keepalive_ms &&
         a.path_keepalive_fails == b.path_keepalive_fails;
}
inline bool operator!=(const MpCfg& a, const MpCfg& b) { return !(a == b); }

/// 非负十进制整数；拒绝空串、符号与尾随字符。
inline bool MpParseU64(const std::string& v, std::uint64_t* out) {
  if (v.empty() || v.size() > 12 || v[0] < '0' || v[0] > '9') {
    return false;
  }
  char* end = 0;
  const unsigned long long n = std::strtoull(v.c_str(), &end, 10);
  if (end == 0 || *end != '\0') {
    return false;
  }
  *out = static_cast<std::uint64_t>(n);
  return true;
}

inline bool MpParseBool(const std::string& v, bool* out) {
  if (v == "1" || v == "true") {
    *out = true;
  } else if (v == "0" || v == "false") {
    *out = false;
  } else {
    return false;
  }
  return true;
}

/// 按键名设置一项（客户端 JSON `mp` 的键；hub `--mp-x-y` 去前缀并把 `-` 换成 `_`）。
/// 时间键以 `_ms` 结尾、字节键以 `_kb` 结尾（`q_*_ms`、`path_*_ms` 原样存毫秒，其余 `_ms` 存微秒）。1 成功，0 未知键，-1 值非法。范围由 MpCfgCheck 统一检查。
inline int MpSet(MpCfg* c, const std::string& key, const std::string& v) {
  bool* flag = key == "suspect" ? &c->suspect : key == "reinject" ? &c->reinject :
               key == "dup" ? &c->dup : key == "quality" ? &c->quality :
               key == "path_recv_live" ? &c->path_recv_live : 0;
  if (flag != 0) {
    return MpParseBool(v, flag) ? 1 : -1;
  }
  std::uint64_t n = 0;
  std::uint32_t* pct = key == "suspect_rtt_pct" ? &c->suspect_rtt_pct :
                       key == "recover_acks" ? &c->recover_acks :
                       key == "dup_srtt_pct" ? &c->dup_srtt_pct :
                       key == "dup_budget_pct" ? &c->dup_budget_pct :
                       key == "q_window_ms" ? &c->q_window_ms :
                       key == "q_min_samples" ? &c->q_min_samples :
                       key == "q_loss_pml" ? &c->q_loss_pml :
                       key == "q_rtt_pct" ? &c->q_rtt_pct :
                       key == "q_bw_pct" ? &c->q_bw_pct :
                       key == "q_isolate_ms" ? &c->q_isolate_ms :
                       key == "q_recover_ms" ? &c->q_recover_ms :
                       key == "q_probe_pct" ? &c->q_probe_pct :
                       key == "path_keepalive_ms" ? &c->path_keepalive_ms :
                       key == "path_keepalive_fails" ? &c->path_keepalive_fails : 0;
  std::uint64_t* us = key == "suspect_min_ms" ? &c->suspect_min_us :
                      key == "recover_hold_ms" ? &c->recover_hold_us :
                      key == "dup_min_ms" ? &c->dup_min_us :
                      key == "dup_max_ms" ? &c->dup_max_us : 0;
  if (pct == 0 && us == 0 && key != "dup_burst_kb") {
    return 0;
  }
  if (!MpParseU64(v, &n) || n > 100000000ull) {
    return -1;
  }
  if (pct != 0) {
    *pct = static_cast<std::uint32_t>(n);
  } else if (us != 0) {
    *us = n * 1000ull;
  } else {
    c->dup_burst_bytes = n * 1024ull;
  }
  return 1;
}

/// 范围检查；失败时 why 写出字段名。范围只防止明显错误，不代表推荐值。
inline bool MpCfgCheck(const MpCfg& c, std::string* why) {
  const char* bad = 0;
  if (c.suspect_rtt_pct < 100 || c.suspect_rtt_pct > 2000) {
    bad = "suspect_rtt_pct must be 100..2000";
  } else if (c.suspect_min_us < 10000 || c.suspect_min_us > 10000000) {
    bad = "suspect_min_ms must be 10..10000";
  } else if (c.recover_acks < 1 || c.recover_acks > 100) {
    bad = "recover_acks must be 1..100";
  } else if (c.recover_hold_us > 10000000) {
    bad = "recover_hold_ms must be 0..10000";
  } else if (c.dup_srtt_pct < 50 || c.dup_srtt_pct > 1000) {
    bad = "dup_srtt_pct must be 50..1000";
  } else if (c.dup_min_us < 1000 || c.dup_max_us > 10000000 || c.dup_min_us > c.dup_max_us) {
    bad = "dup_min_ms/dup_max_ms must be 1..10000 and min<=max";
  } else if (c.dup_budget_pct > 100) {
    bad = "dup_budget_pct must be 0..100";
  } else if (c.dup_burst_bytes < 1500 || c.dup_burst_bytes > (16ull << 20)) {
    bad = "dup_burst_kb must be 2..16384";
  } else if (c.q_window_ms < 500 || c.q_window_ms > 60000) {
    bad = "q_window_ms must be 500..60000";
  } else if (c.q_min_samples < 8 || c.q_min_samples > 100000) {
    bad = "q_min_samples must be 8..100000";
  } else if (c.q_loss_pml < 1 || c.q_loss_pml > 1000) {
    bad = "q_loss_pml must be 1..1000";
  } else if (c.q_rtt_pct < 110 || c.q_rtt_pct > 10000) {
    bad = "q_rtt_pct must be 110..10000";
  } else if (c.q_bw_pct > 100) {
    bad = "q_bw_pct must be 0..100";
  } else if (c.q_isolate_ms > 600000 || c.q_recover_ms < 100 || c.q_recover_ms > 600000) {
    bad = "q_isolate_ms must be 0..600000, q_recover_ms 100..600000";
  } else if (c.q_probe_pct > 100) {
    bad = "q_probe_pct must be 0..100";
  } else if (c.path_keepalive_ms != 0 &&
             (c.path_keepalive_ms < 1000 || c.path_keepalive_ms > 600000)) {
    bad = "path_keepalive_ms must be 0 or 1000..600000";
  } else if (c.path_keepalive_fails < 1 || c.path_keepalive_fails > 20) {
    bad = "path_keepalive_fails must be 1..20";
  }
  if (bad != 0 && why != 0) {
    *why = bad;
  }
  return bad == 0;
}

}  // namespace hy2m
}  // namespace pcli
