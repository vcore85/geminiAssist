// Shared three-tier reload classification. Windows stages candidates for its owner.
#include "pcli/route/table.hpp"
#include "pcli/log.hpp"

#include "pcli/net/socket.hpp"
#ifndef _WIN32
#include <pthread.h>
#include <signal.h>
#endif
#include <time.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <sstream>
#include <thread>
#include <utility>

namespace pcli {
namespace route {

int Table::kGraceSec = 30;

namespace {

#ifndef _WIN32
void (*g_restart_hook)() = 0;
#endif

std::int64_t NowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
}

#ifndef _WIN32
std::string StatusPath() {
  const char* p = std::getenv("PCLI_RELOAD_STATUS");
  return p != 0 && *p != 0 ? std::string(p) : std::string("/tmp/pcli_reload.json");
}

std::string JsonEsc(const std::string& s) {
  std::string o;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    if (c == '"' || c == '\\') {
      o.push_back('\\');
      o.push_back(c);
    } else if (static_cast<unsigned char>(c) < 0x20) {
      o.push_back(' ');
    } else {
      o.push_back(c);
    }
  }
  return o;
}

void WriteStatus(const Table::ReloadResult& r) {
  const std::string path = StatusPath();
  const std::string tmp = path + ".tmp";
  FILE* f = std::fopen(tmp.c_str(), "w");
  if (f == 0) {
    return;
  }
  std::fprintf(f, "{\"reload\":\"%s\",\"reason\":\"%s\",\"ticket\":%llu,\"time\":%lld}\n",
               r.mode.c_str(), JsonEsc(r.reason).c_str(),
               static_cast<unsigned long long>(r.ticket), static_cast<long long>(::time(0)));
  std::fclose(f);
  std::rename(tmp.c_str(), path.c_str());
}
#endif

const std::uint64_t* SigOf(const std::vector<std::pair<std::string, std::uint64_t> >& v,
                           const std::string& name) {
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i].first == name) {
      return &v[i].second;
    }
  }
  return 0;
}

}  // namespace

struct Table::Reloader {
  std::thread th;
  std::mutex mu;
  std::condition_variable cv;
  std::uint64_t asked = 0;
  std::uint64_t done = 0;
  ReloadResult last;
  bool quit = false;
  bool config_wins = false;  // 待做的请求里有 LuCI 触发的
  std::mutex run_mu;  // HotReload 同一时间只跑一个
#ifdef _WIN32
  bool force_restart = false;
  bool in_flight = false;
  bool candidate_ready = false;
  std::uint64_t active_ticket = 0;
  std::string target;
  std::shared_ptr<const RuleSetStore> reuse_sets;
  ReloadCandidate candidate;
  std::vector<ReloadResult> completed;
#endif
};

void Table::InitReloader() { reloader_ = std::make_shared<Reloader>(); }

#ifndef _WIN32
void Table::SetRestartHook(void (*fn)()) { g_restart_hook = fn; }
#endif

Table::~Table() {
  {
    {
      std::lock_guard<std::mutex> lk(reloader_->mu);
      reloader_->quit = true;
    }
    reloader_->cv.notify_all();
    if (reloader_->th.joinable()) {
      reloader_->th.join();
    }
  }
  // MixedInbound borrows chain listeners; Table retains ownership even if Open fails.
  for (std::size_t i = 0; i < chains_.size(); ++i) {
    net::CloseSocket(chains_[i].tcp_fd);
    net::CloseSocket(chains_[i].udp_fd);
  }

}

std::shared_ptr<const void> Table::Pin() const {
  std::lock_guard<std::mutex> lk(snap_mu_);
  return own_;
}

std::shared_ptr<const void> Table::PinUrltest(std::size_t index, const UrltestGroup** out) const {
  std::lock_guard<std::mutex> lk(snap_mu_);
  *out = index < own_->urltests_.size() ? &own_->urltests_[index] : 0;
  return own_;
}

bool Table::SetUrltestWinnerMember(const std::string& name, const std::string& member) {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.urltests_.size(); ++i) {
    if (R_.urltests_[i].name != name) {
      continue;
    }
    for (std::size_t m = 0; m < R_.urltests_[i].members.size(); ++m) {
      if (R_.urltests_[i].members[m] == member) {
        R_.urltests_[i].winner = m;
        generation_.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
    }
    return false;
  }
  return false;
}

std::size_t Table::RetiredCount() const {
  std::lock_guard<std::mutex> lk(snap_mu_);
  return retired_.size();
}

void Table::RetireCurrentSnapshot() {
  for (std::size_t i = 0; i < retired_.size(); ++i) {
    if (retired_[i].snap == own_) {
      retired_[i].at_ms = NowMs();
      return;
    }
  }
  Retired retired;
  retired.at_ms = NowMs();
  retired.snap = own_;
  retired_.push_back(std::move(retired));
}

void Table::PurgeRetired(bool force) {
  std::vector<std::shared_ptr<Route> > drop;
  {
    std::lock_guard<std::mutex> lk(snap_mu_);
    const std::int64_t now = NowMs();
    for (std::size_t i = 0; i < retired_.size();) {
      if (force || (now - retired_[i].at_ms >= static_cast<std::int64_t>(kGraceSec) * 1000 &&
                    retired_[i].snap.use_count() == 1)) {
        drop.push_back(retired_[i].snap);
        retired_.erase(retired_.begin() + static_cast<std::ptrdiff_t>(i));
        continue;
      }
      ++i;
    }
  }
  // 锁外析构
  drop.clear();
}

void Table::QuicEndpoints(std::vector<std::pair<std::uint32_t, std::uint16_t> >* out) const {
  Route& R_ = Cur();
  out->clear();
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    const Outbound& ob = R_.outbounds_[i];
    if (ob.type != "hysteria2" && ob.type != "tuic" && ob.type != "hysteria2mesh" &&
        ob.type != "hy2meshlite" && ob.type != "tcpmesh") {
      continue;
    }
    if (ob.server_be != 0) {
      out->push_back(std::make_pair(ob.server_be, ob.port));
    }
    for (std::size_t k = 0; k < ob.ports.size(); ++k) {
      out->push_back(std::make_pair(ob.server_be, ob.ports[k]));
    }
    for (std::size_t k = 0; k < ob.mesh_up.size(); ++k) {
      out->push_back(std::make_pair(ob.mesh_up[k].ip_be, ob.mesh_up[k].port));
    }
#if defined(PCLI_HAS_TCPMESH)
    if (ob.type == "tcpmesh") {
      for (std::size_t k = 0; k < ob.tcpmesh_cfg.relays.size(); ++k) {
        in_addr ra;
        if (inet_pton(AF_INET, ob.tcpmesh_cfg.relays[k].host.c_str(), &ra) == 1 &&
            ra.s_addr != 0) {
          out->push_back(std::make_pair(ra.s_addr, ob.tcpmesh_cfg.relays[k].port));
        }
      }
    }
#endif
  }
}

void Table::ComputeSpecialSig() {
  // 链式（detour）、v6 服务端（V6Relay）、wireguard、hysteria2mesh：
  // 本机中转口 / 隧道 / 变体 QUIC 是启动时建的，这些节点有任何变化都只能重启。
  Route& R_ = Cur();
  std::vector<std::string> parts;
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    const Outbound& ob = R_.outbounds_[i];
    bool v6 = false;
    for (std::size_t k = 0; k < v6servers_.size(); ++k) {
      if (v6servers_[k].first == ob.server_be && ob.server_be != 0) {
        v6 = true;
        break;
      }
    }
    if (ob.detour.empty() && !v6 && ob.type != "wireguard" && ob.type != "hysteria2mesh" &&
        ob.type != "hy2meshlite" && ob.type != "tcpmesh") {
      continue;
    }
    const std::uint64_t* h = SigOf(R_.ob_sig_, ob.name);
    std::ostringstream os;
    os << ob.name << "=" << (h != 0 ? *h : 0) << (v6 ? "/v6" : "") << "/" << ob.detour;
    parts.push_back(os.str());
  }
  for (std::size_t i = 0; i < R_.wgs_.size(); ++i) {
    const std::uint64_t* h = SigOf(R_.ob_sig_, R_.wgs_[i].name);
    std::ostringstream os;
    os << "wg:" << R_.wgs_[i].name << "=" << (h != 0 ? *h : 0);
    parts.push_back(os.str());
  }
  std::sort(parts.begin(), parts.end());
  special_sig_.clear();
  for (std::size_t i = 0; i < parts.size(); ++i) {
    special_sig_ += parts[i] + ";";
  }
}

std::string Table::RestartReason(const Table& n) const {
#define PCLI_CMP(f, label) \
  if (!(f == n.f)) return label;
  PCLI_CMP(mode_, "dns.mode")
  PCLI_CMP(dns_listen_port_, "dns.listen")
  PCLI_CMP(dns_listen_host_, "dns.listen")
  PCLI_CMP(dns_ipv6_, "dns.ipv6")
  PCLI_CMP(fake6_text_, "dns.fake_ip_range6")
  PCLI_CMP(server_strategy_, "dns.server_strategy")
  PCLI_CMP(china_dns_, "dns.china")
  PCLI_CMP(remote_dns_, "dns.remote")
  PCLI_CMP(dns_ca_file_, "dns.ca_file")
  PCLI_CMP(inbound_stack_, "inbound.stack")
  PCLI_CMP(inet6_address_, "inbound.inet6_address")
  PCLI_CMP(max_conn_, "inbound.max_conn")
  PCLI_CMP(max_udp_, "inbound.max_udp")
  PCLI_CMP(inbound_mtu_, "inbound.mtu")
  PCLI_CMP(tcp_congestion_, "inbound.tcp_congestion")
  PCLI_CMP(multi_queue_, "inbound.multi_queue")
  PCLI_CMP(udp_timeout_sec_, "inbound.udp_timeout")
  PCLI_CMP(udp_mapping_, "inbound.udp_mapping")
  PCLI_CMP(udp_filtering_, "inbound.udp_filtering")
  PCLI_CMP(udp_nat_max_, "inbound.udp_nat_max")
  PCLI_CMP(netstack_pool_, "inbound.netstack_pool")
  PCLI_CMP(netstack_conn_, "inbound.netstack_conn")
  PCLI_CMP(netstack_busy_rwnd_, "inbound.netstack_busy_rwnd")
  PCLI_CMP(workers_, "inbound.workers")
  PCLI_CMP(debug_listen_, "inbound.debug_listen")
  PCLI_CMP(mixed_listen_host_, "inbound.mixed_listen")
  PCLI_CMP(mixed_listen_port_, "inbound.mixed_listen")
  PCLI_CMP(mixed_max_conn_, "inbound.mixed_max_conn")
  PCLI_CMP(mixed_select_outbound_, "inbound.mixed_select_outbound")
  PCLI_CMP(sniff_, "route.sniff")
  PCLI_CMP(sniff_override_, "route.sniff")
  PCLI_CMP(block_quic_, "route.block_quic")
  PCLI_CMP(special_sig_, "chain / IPv6-server / wireguard / hysteria2mesh / tcpmesh outbound changed")
#undef PCLI_CMP
  if (fake_ip_.Enabled() != n.fake_ip_.Enabled() ||
      fake_ip_.RangeText() != n.fake_ip_.RangeText() || fake_ip_.Ttl() != n.fake_ip_.Ttl()) {
    return "dns.fake_ip";
  }
  if (mixed_extra_.size() != n.mixed_extra_.size()) {
    return "inbound.mixed_extra";
  }
  for (std::size_t i = 0; i < mixed_extra_.size(); ++i) {
    if (mixed_extra_[i].host != n.mixed_extra_[i].host ||
        mixed_extra_[i].port != n.mixed_extra_[i].port ||
        mixed_extra_[i].outbound != n.mixed_extra_[i].outbound ||
        mixed_extra_[i].max_conn != n.mixed_extra_[i].max_conn) {
      return "inbound.mixed_extra";
    }
  }
  const ApiConfig& a = api_;
  const ApiConfig& b = n.api_;
  if (a.clash_listen != b.clash_listen || a.secret != b.secret || a.external_ui != b.external_ui ||
      a.v2ray_listen != b.v2ray_listen || a.stats != b.stats ||
      a.stats_inbounds != b.stats_inbounds || a.stats_outbounds != b.stats_outbounds ||
      a.allow_origin != b.allow_origin || a.allow_private_network != b.allow_private_network ||
      a.geo_update_command != b.geo_update_command ||
      a.route_explain_command != b.route_explain_command ||
      a.unified_delay != b.unified_delay || a.default_mode != b.default_mode) {
    return "experimental (clash_api / v2ray_api)";
  }
  const ObservatoryConfig& o = observatory_;
  const ObservatoryConfig& p = n.observatory_;
  if (o.subject_selector != p.subject_selector || o.probe_url != p.probe_url ||
      o.interval_sec != p.interval_sec || o.sampling != p.sampling ||
      o.timeout_ms != p.timeout_ms || o.enable_concurrency != p.enable_concurrency ||
      o.burst != p.burst) {
    return "observatory";
  }
  return std::string();
}

namespace {

/// 从路由能走到的出站名：规则、final、mixed_extra、DNS 上游 detour、GLOBAL 选中项，
/// 再沿组成员 / balancer fallback / 节点 detour 闭包。
template <class R, class Ob>
std::set<std::string> Reachable(const R& r, const std::vector<std::string>& extra,
                                const std::vector<UrltestGroup>& groups,
                                const std::vector<Ob>& obs) {
  std::vector<std::string> todo(extra);
  todo.push_back(r.final_);
  for (std::size_t i = 0; i < r.rules_.size(); ++i) {
    todo.push_back(r.rules_[i].outbound);
  }
  for (std::size_t i = 0; i < r.dns_servers_.size(); ++i) {
    todo.push_back(r.dns_servers_[i].detour);
  }
  std::set<std::string> seen;
  while (!todo.empty()) {
    const std::string name = todo.back();
    todo.pop_back();
    if (name.empty() || !seen.insert(name).second) {
      continue;
    }
    for (std::size_t i = 0; i < groups.size(); ++i) {
      if (groups[i].name == name) {
        const std::size_t w = groups[i].winner;
        if (groups[i].selector && w < groups[i].members.size()) {
          // selector 只走当前选中项：没选中的成员不影响路由（增删它们算 incremental）。
          todo.push_back(groups[i].members[w]);
        } else {
          todo.insert(todo.end(), groups[i].members.begin(), groups[i].members.end());
        }
        todo.push_back(groups[i].fallback);
      }
    }
    for (std::size_t i = 0; i < obs.size(); ++i) {
      if (obs[i].name == name) {
        todo.push_back(obs[i].detour);
      }
    }
  }
  return seen;
}

/// selector 只改了成员列表，其他字段和（迁移后的）选中项都没变 -> 路由不变。
template <class R>
bool SelectorMembersOnly(const R& o, const R& n, const std::string& name) {
  const std::uint64_t* a = SigOf(o.sel_sig_, name);
  const std::uint64_t* b = SigOf(n.sel_sig_, name);
  if (a == 0 || b == 0 || *a != *b) {
    return false;
  }
  std::string so;
  std::string sn;
  for (std::size_t i = 0; i < o.urltests_.size(); ++i) {
    if (o.urltests_[i].name == name && o.urltests_[i].selector) {
      const std::size_t w = o.urltests_[i].winner;
      if (w < o.urltests_[i].members.size()) so = o.urltests_[i].members[w];
    }
  }
  for (std::size_t i = 0; i < n.urltests_.size(); ++i) {
    if (n.urltests_[i].name == name && n.urltests_[i].selector) {
      const std::size_t w = n.urltests_[i].winner;
      if (w < n.urltests_[i].members.size()) sn = n.urltests_[i].members[w];
    }
  }
  return !so.empty() && so == sn;
}

}  // namespace

std::string Table::MigrateReloadPicks(Table* nt, bool config_wins) const {
  const Route& o = Cur();
  Route& n = nt->Cur();
  std::string sel_reset;
  for (std::size_t i = 0; i < n.urltests_.size(); ++i) {
    UrltestGroup& g = n.urltests_[i];
    for (std::size_t k = 0; k < o.urltests_.size(); ++k) {
      const UrltestGroup& og = o.urltests_[k];
      if (og.name != g.name) {
        continue;
      }
      const std::size_t w = og.winner;
      if (config_wins && g.selector) {
        const std::string was = w < og.members.size() ? og.members[w] : std::string();
        const std::string now = g.winner < g.members.size() ? g.members[g.winner] : std::string();
        if (was != now && sel_reset.empty()) {
          sel_reset = g.name + " " + was + " -> " + now;
        }
      } else if (w < og.members.size()) {
        for (std::size_t m = 0; m < g.members.size(); ++m) {
          if (g.members[m] == og.members[w]) {
            g.winner = m;
            break;
          }
        }
      }
      g.rr = static_cast<std::size_t>(og.rr);
      break;
    }
  }
  {
    const std::size_t gi = o.global_;
    if (gi < o.outbounds_.size()) {
      for (std::size_t i = 0; i < n.outbounds_.size(); ++i) {
        if (n.outbounds_[i].name == o.outbounds_[gi].name) {
          n.global_ = i;
          break;
        }
      }
    }
  }
  return sel_reset;
}

Table::ReloadDelta Table::ClassifySwap(const Table& nt,
                                      const std::string& selector_reset) const {
  const Route& o = Cur();
  const Route& n = nt.Cur();
  ReloadDelta delta;
  std::string& why_hot = delta.hot_reason;
  std::vector<std::string> extra_o;
  for (std::size_t i = 0; i < mixed_extra_.size(); ++i) {
    extra_o.push_back(mixed_extra_[i].outbound);
  }
  const std::size_t gi = o.global_;
  if (gi < o.outbounds_.size()) {
    extra_o.push_back(o.outbounds_[gi].name);
  }
  const std::vector<std::string> extra_n = extra_o;
  if (o.rest_sig_ != n.rest_sig_) {
    why_hot = "rules / dns / route / rule_set changed";
  }
  if (why_hot.empty() && !selector_reset.empty()) {
    why_hot = "selector pick reset to config: " + selector_reset;
  }
  std::set<std::string> reach = Reachable(o, extra_o, o.urltests_, o.outbounds_);
  const std::set<std::string> reach_n = Reachable(n, extra_n, n.urltests_, n.outbounds_);
  reach.insert(reach_n.begin(), reach_n.end());
  std::vector<std::string>& added = delta.added;
  std::vector<std::string>& removed = delta.removed;
  std::vector<std::string>& changed = delta.changed;
  for (std::size_t i = 0; i < n.ob_sig_.size(); ++i) {
    const std::uint64_t* h = SigOf(o.ob_sig_, n.ob_sig_[i].first);
    if (h == 0) {
      added.push_back(n.ob_sig_[i].first);
    } else if (*h != n.ob_sig_[i].second) {
      changed.push_back(n.ob_sig_[i].first);
    }
  }
  for (std::size_t i = 0; i < o.ob_sig_.size(); ++i) {
    if (SigOf(n.ob_sig_, o.ob_sig_[i].first) == 0) {
      removed.push_back(o.ob_sig_[i].first);
    }
  }
  if (why_hot.empty()) {
    const std::vector<std::string>* lists[3] = {&added, &removed, &changed};
    for (int l = 0; l < 3 && why_hot.empty(); ++l) {
      for (std::size_t i = 0; i < lists[l]->size(); ++i) {
        if (reach.count((*lists[l])[i]) != 0) {
          if (l == 2 && SelectorMembersOnly(o, n, (*lists[l])[i])) {
            continue;
          }
          why_hot = "referenced outbound " + (*lists[l])[i] + " changed";
          break;
        }
      }
    }
  }
  if (why_hot.empty()) {
    // 规则引用的 rule_set 内容变了（文件更新）也要算 hot。
    std::shared_ptr<const RuleSetStore> a = std::atomic_load(&rule_sets_);
    std::shared_ptr<const RuleSetStore> b = std::atomic_load(&nt.rule_sets_);
    std::vector<std::string> tags;
    for (std::size_t i = 0; i < n.rules_.size(); ++i) {
      tags.insert(tags.end(), n.rules_[i].rule_sets.begin(), n.rules_[i].rule_sets.end());
    }
    for (std::size_t i = 0; i < n.dns_rules_.size(); ++i) {
      tags.insert(tags.end(), n.dns_rules_[i].rule_sets.begin(), n.dns_rules_[i].rule_sets.end());
      tags.insert(tags.end(), n.dns_rules_[i].check_sets.begin(), n.dns_rules_[i].check_sets.end());
    }
    for (std::size_t i = 0; i < tags.size(); ++i) {
      if (a->GetShared(tags[i]) != b->GetShared(tags[i])) {
        why_hot = "rule_set " + tags[i] + " content changed";
        break;
      }
    }
  }
  return delta;
}

Table::ReloadResult Table::Swap(Table* nt, bool config_wins) {
  ReloadResult res;
  Route& o = Cur();
  Route& n = nt->Cur();
  const ReloadDelta delta = ClassifySwap(*nt, MigrateReloadPicks(nt, config_wins));
  const bool incremental = delta.hot_reason.empty();
  // Preserve already-prepared detour / IPv6 relay endpoint rewrites.
  for (std::size_t i = 0; i < n.outbounds_.size(); ++i) {
    Outbound& nb = n.outbounds_[i];
    for (std::size_t k = 0; k < o.outbounds_.size(); ++k) {
      const Outbound& ob = o.outbounds_[k];
      if (ob.name != nb.name) {
        continue;
      }
      if (!nb.detour.empty() || IsV6Placeholder(nb.server_be)) {
        nb.server_be = ob.server_be;
        nb.port = ob.port;
        nb.chain_real_be = ob.chain_real_be;
        nb.chain_real_port = ob.chain_real_port;
        nb.hop_relay = ob.hop_relay;
        nb.ports = ob.ports;
        nb.hop_ports = ob.hop_ports;
      }
      break;
    }
  }
  // ---- 换快照 ----
  std::shared_ptr<const RuleSetStore> new_sets = std::atomic_load(&nt->rule_sets_);
  {
    std::lock_guard<std::mutex> lk(snap_mu_);
    RetireCurrentSnapshot();
    own_ = nt->own_;
    if (!incremental) {
      generation_.fetch_add(1, std::memory_order_seq_cst);
    }
    std::atomic_store(&rule_sets_, new_sets);
    cur_.store(own_.get(), std::memory_order_release);
    last_incr_.store(incremental, std::memory_order_release);
    config_epoch_.fetch_add(1, std::memory_order_acq_rel);
  }
  PruneProbeHistory(n);
  std::ostringstream os;
  os << "+" << delta.added.size() << " -" << delta.removed.size()
     << " ~" << delta.changed.size();
  res.mode = incremental ? "incremental" : "hot";
  res.reason = incremental ? os.str() + " (unreferenced outbounds only)"
                           : delta.hot_reason + "; " + os.str();
  return res;
}

void Table::PruneProbeHistory(const Route& n) {
  {
    std::lock_guard<std::mutex> lk(delay_mu_);
    for (std::size_t i = 0; i < delays_.size();) {
      if (SigOf(n.ob_sig_, delays_[i].first) == 0) {
        delays_.erase(delays_.begin() + static_cast<std::ptrdiff_t>(i));
        continue;
      }
      ++i;
    }
  }
  {
    std::lock_guard<std::mutex> lk(obs_mu_);
    for (std::size_t i = 0; i < obs_status_.size();) {
      if (SigOf(n.ob_sig_, obs_status_[i].tag) == 0) {
        obs_status_.erase(obs_status_.begin() + static_cast<std::ptrdiff_t>(i));
        continue;
      }
      ++i;
    }
    for (std::size_t i = 0; i < burst_rings_.size();) {
      if (SigOf(n.ob_sig_, burst_rings_[i].tag) == 0) {
        burst_rings_.erase(burst_rings_.begin() + static_cast<std::ptrdiff_t>(i));
        continue;
      }
      ++i;
    }
  }
}

#ifndef _WIN32
Table::ReloadResult Table::HotReload(const std::string& path, bool config_wins) {
  std::lock_guard<std::mutex> run(reloader_->run_mu);
  ReloadResult res;
  const std::string target = path.empty() ? Cur().config_path_ : path;
  const std::int64_t t0 = NowMs();
  std::unique_ptr<Table> nt(new Table);
  nt->reuse_sets_ = std::atomic_load(&rule_sets_);
  if (target.empty() || !nt->LoadFile(target, true)) {
    res.mode = "failed";
    res.reason = "config invalid (old config kept, see log)";
  } else {
    nt->reuse_sets_.reset();
    const std::string why = RestartReason(*nt);
    if (!why.empty()) {
      res.mode = "restart";
      res.reason = why;
    } else {
      res = Swap(nt.get(), config_wins);
      log::Level level;
      if (log::ParseLevel(Cur().log_level_, &level)) {
        log::SetConfigLevel(level);
      }
    }
  }
  nt.reset();
  PurgeRetired(false);
  PCLI_LOG_INFO << "config reload: " << res.mode << " (" << res.reason << ") in "
                << (NowMs() - t0) << "ms";
  return res;
}

void Table::ReloaderMain(Table* self) {
  sigset_t block;
  sigfillset(&block);
  pthread_sigmask(SIG_BLOCK, &block, 0);
  Reloader* r = self->reloader_.get();
  std::unique_lock<std::mutex> lk(r->mu);
  for (;;) {
    if (r->quit) {
      return;
    }
    if (r->asked > r->done) {
      const std::uint64_t upto = r->asked;
      const bool cw = r->config_wins;
      r->config_wins = false;
      lk.unlock();
      ReloadResult res = self->HotReload(std::string(), cw);
      res.ticket = upto;
      WriteStatus(res);
      lk.lock();
      r->done = upto;
      r->last = res;
      if (res.mode == "restart" && g_restart_hook != 0) {
        // 给 clash_api 留时间把结果回给请求方。
        lk.unlock();
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        PCLI_LOG_INFO << "config reload: falling back to full restart";
        g_restart_hook();
        lk.lock();
      }
      continue;
    }
    // 空闲时按宽限期收旧快照。
    const bool pending = self->RetiredCount() > 0;
    if (pending) {
      r->cv.wait_for(lk, std::chrono::seconds(5));
      lk.unlock();
      self->PurgeRetired(false);
      lk.lock();
    } else {
      r->cv.wait(lk);
    }
  }
}

std::uint64_t Table::StartHotReload(bool config_wins) {
  std::uint64_t t;
  {
    std::lock_guard<std::mutex> lk(reloader_->mu);
    t = ++reloader_->asked;
    if (config_wins) {
      reloader_->config_wins = true;
    }
    if (!reloader_->th.joinable()) {
      reloader_->th = std::thread(&Table::ReloaderMain, this);
    }
  }
  reloader_->cv.notify_all();
  return t;
}

bool Table::ReloadDone(std::uint64_t ticket, ReloadResult* out) const {
  std::lock_guard<std::mutex> lk(reloader_->mu);
  if (reloader_->done < ticket) {
    return false;
  }
  if (out != 0) {
    *out = reloader_->last;
  }
  return true;
}

#else

void Table::ReloaderMain(Table* self) {
  Reloader* r = self->reloader_.get();
  std::unique_lock<std::mutex> lk(r->mu);
  while (!r->quit) {
    if (r->asked > r->done && !r->in_flight) {
      ReloadCandidate candidate;
      candidate.result.ticket = r->asked;
      candidate.config_wins = r->config_wins;
      candidate.force_restart = r->force_restart;
      const std::string target = r->target;
      const std::shared_ptr<const RuleSetStore> reuse = r->reuse_sets;
      r->config_wins = false;
      r->force_restart = false;
      r->in_flight = true;
      r->active_ticket = candidate.result.ticket;
      lk.unlock();
      candidate.table = std::make_shared<Table>();
      candidate.table->reuse_sets_ = reuse;
      if (target.empty() || !candidate.table->LoadFile(target, true)) {
        candidate.table.reset();
        candidate.result.mode = "failed";
        candidate.result.reason = "config invalid (old config kept, see log)";
      } else {
        candidate.table->reuse_sets_.reset();
      }
      lk.lock();
      if (r->quit) {
        return;
      }
      r->candidate = std::move(candidate);
      r->candidate_ready = true;
      continue;
    }
    if (self->RetiredCount() > 0) {
      r->cv.wait_for(lk, std::chrono::seconds(5));
      lk.unlock();
      self->PurgeRetired(false);
      lk.lock();
    } else {
      r->cv.wait(lk);
    }
  }
}

std::uint64_t Table::StartHotReload(bool config_wins, bool force_restart) {
  std::uint64_t ticket;
  {
    std::lock_guard<std::mutex> lk(reloader_->mu);
    ticket = ++reloader_->asked;
    reloader_->config_wins = reloader_->config_wins || config_wins;
    reloader_->force_restart = reloader_->force_restart || force_restart;
    // Capture on the owner, never inspect the live configuration on the worker.
    reloader_->target = Cur().config_path_;
    reloader_->reuse_sets = std::atomic_load(&rule_sets_);
    if (!reloader_->th.joinable()) {
      reloader_->th = std::thread(&Table::ReloaderMain, this);
    }
  }
  reloader_->cv.notify_all();
  return ticket;
}

bool Table::TakeReloadCandidate(ReloadCandidate* out) {
  if (out == 0) {
    return false;
  }
  PurgeRetired(false);
  std::lock_guard<std::mutex> lk(reloader_->mu);
  if (!reloader_->candidate_ready) {
    return false;
  }
  *out = std::move(reloader_->candidate);
  reloader_->candidate_ready = false;
  return true;
}

std::string Table::ReloadRestartReason(const Table& next) const {
  return RestartReason(next);
}

Table::ReloadResult Table::CommitReloadCandidate(ReloadCandidate* candidate) {
  ReloadResult res;
  if (candidate == 0) {
    res.mode = "failed";
    res.reason = "missing reload candidate";
    return res;
  }
  res = candidate->result;
  Table* next = candidate->table.get();
  if (next == 0 || res.mode == "failed") {
    res.mode = "failed";
    if (res.reason.empty()) {
      res.reason = "config invalid (old config kept)";
    }
    return res;
  }
  const std::string why = RestartReason(*next);
  if (candidate->force_restart || !why.empty()) {
    MigrateReloadPicks(next, candidate->config_wins);
    res.mode = "restart";
    res.reason = why.empty() ? "forced restart" : why;
  } else {
    res = Swap(next, candidate->config_wins);
    res.ticket = candidate->result.ticket;
    std::swap(windows_tun_, next->windows_tun_);
    log::Level level;
    if (log::ParseLevel(Cur().log_level_, &level)) {
      log::SetConfigLevel(level);
    }
  }
  candidate->result = res;
  return res;
}

void Table::CompleteReload(const ReloadResult& result) {
  {
    std::lock_guard<std::mutex> lk(reloader_->mu);
    if (!reloader_->in_flight || result.ticket != reloader_->active_ticket) {
      return;
    }
    if (reloader_->completed.size() >= 64) {
      reloader_->completed.erase(reloader_->completed.begin());
    }
    reloader_->completed.push_back(result);
    reloader_->done = result.ticket;
    reloader_->in_flight = false;
    reloader_->target = Cur().config_path_;
    reloader_->reuse_sets = std::atomic_load(&rule_sets_);
  }
  PCLI_LOG_INFO << "config reload: " << result.mode << " (" << result.reason << ")";
  reloader_->cv.notify_all();
}

bool Table::ReloadDone(std::uint64_t ticket, ReloadResult* out) const {
  std::lock_guard<std::mutex> lk(reloader_->mu);
  if (ticket == 0 || ticket > reloader_->done) {
    return false;
  }
  const std::vector<ReloadResult>& history = reloader_->completed;
  const auto found = std::lower_bound(history.begin(), history.end(), ticket,
      [](const ReloadResult& result, std::uint64_t wanted) { return result.ticket < wanted; });
  if (found == history.end()) {
    return false;
  }
  if (out != 0) {
    *out = *found;
  }
  return true;
}

void Table::ExchangeDnsConfiguration(Table* next) {
  using std::swap;
  swap(mode_, next->mode_);
  swap(dns_listen_port_, next->dns_listen_port_);
  swap(dns_ipv6_, next->dns_ipv6_);
  swap(fake6_ok_, next->fake6_ok_);
  swap(fake6_net_, next->fake6_net_);
  swap(fake6_text_, next->fake6_text_);
  swap(server_strategy_, next->server_strategy_);
  swap(v6servers_, next->v6servers_);
  swap(v6relay_, next->v6relay_);
  swap(dns_listen_host_, next->dns_listen_host_);
  swap(china_dns_, next->china_dns_);
  swap(remote_dns_, next->remote_dns_);
  swap(dns_ca_file_, next->dns_ca_file_);
  fake_ip_.Swap(&next->fake_ip_);
  std::lock(v6hint_mu_, next->v6hint_mu_);
  std::lock_guard<std::mutex> old_hints(v6hint_mu_, std::adopt_lock);
  std::lock_guard<std::mutex> new_hints(next->v6hint_mu_, std::adopt_lock);
  swap(v6hints_, next->v6hints_);
  swap(v6hint_next_, next->v6hint_next_);
}

void Table::ExchangeInboundConfiguration(Table* next) {
  using std::swap;
  swap(inbound_stack_, next->inbound_stack_);
  swap(inet6_address_, next->inet6_address_);
  swap(max_conn_, next->max_conn_);
  swap(max_udp_, next->max_udp_);
  swap(inbound_mtu_, next->inbound_mtu_);
  swap(tcp_congestion_, next->tcp_congestion_);
  swap(multi_queue_, next->multi_queue_);
  swap(udp_timeout_sec_, next->udp_timeout_sec_);
  swap(udp_mapping_, next->udp_mapping_);
  swap(udp_filtering_, next->udp_filtering_);
  swap(udp_nat_max_, next->udp_nat_max_);
  swap(netstack_pool_, next->netstack_pool_);
  swap(netstack_conn_, next->netstack_conn_);
  swap(netstack_busy_rwnd_, next->netstack_busy_rwnd_);
  swap(workers_, next->workers_);
  swap(debug_listen_, next->debug_listen_);
  swap(mixed_listen_host_, next->mixed_listen_host_);
  swap(mixed_listen_port_, next->mixed_listen_port_);
  swap(mixed_max_conn_, next->mixed_max_conn_);
  swap(mixed_select_outbound_, next->mixed_select_outbound_);
  swap(mixed_extra_, next->mixed_extra_);
  swap(chains_, next->chains_);
  swap(windows_tun_, next->windows_tun_);
}

void Table::ExchangeConfiguration(Table* next) {
  if (next == 0 || next == this) {
    return;
  }
  using std::swap;
  ExchangeDnsConfiguration(next);
  ExchangeInboundConfiguration(next);
  swap(loaded_, next->loaded_);
  swap(config_dir_, next->config_dir_);
  swap(sniff_, next->sniff_);
  swap(sniff_override_, next->sniff_override_);
  swap(block_quic_, next->block_quic_);
  swap(observatory_, next->observatory_);
  swap(special_sig_, next->special_sig_);
  swap(learned_, next->learned_);
  swap(api_, next->api_);
  const int mode = clash_mode_.load(std::memory_order_relaxed);
  clash_mode_.store(next->clash_mode_.load(std::memory_order_relaxed), std::memory_order_relaxed);
  next->clash_mode_.store(mode, std::memory_order_relaxed);
  {
    std::lock(obs_mu_, next->obs_mu_);
    std::lock_guard<std::mutex> old_obs(obs_mu_, std::adopt_lock);
    std::lock_guard<std::mutex> new_obs(next->obs_mu_, std::adopt_lock);
    swap(obs_status_, next->obs_status_);
    swap(burst_rings_, next->burst_rings_);
    swap(obs_ready_, next->obs_ready_);
  }
  {
    std::lock(snap_mu_, next->snap_mu_);
    std::lock_guard<std::mutex> old_snapshot(snap_mu_, std::adopt_lock);
    std::lock_guard<std::mutex> new_snapshot(next->snap_mu_, std::adopt_lock);
    // Keep grace ownership on the stable live Table, including across rollback.
    RetireCurrentSnapshot();
    swap(own_, next->own_);
    const auto sets = std::atomic_load(&rule_sets_);
    std::atomic_store(&rule_sets_, std::atomic_load(&next->rule_sets_));
    std::atomic_store(&next->rule_sets_, sets);
    cur_.store(own_.get(), std::memory_order_release);
    next->cur_.store(next->own_.get(), std::memory_order_release);
    last_incr_.store(false, std::memory_order_release);
    generation_.fetch_add(1, std::memory_order_seq_cst);
    config_epoch_.fetch_add(1, std::memory_order_acq_rel);
  }
}

#endif
}  // namespace route
}  // namespace pcli
