#include "pcli/config_diagnostics.hpp"
#include "pcli/route/table.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/net/route6.hpp"
#if defined(PCLI_HAS_XHTTP)
#include "pcli/net/xhttp_opts.hpp"
#endif

#include "pcli/net/socket.hpp"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <iostream>
#include <mutex>

namespace pcli {
namespace route {
namespace {

std::string Lower(const std::string& in) {
  std::string out = in;
  for (std::size_t i = 0; i < out.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(out[i]);
    if (ch >= 'A' && ch <= 'Z') {
      out[i] = static_cast<char>(ch - 'A' + 'a');
    }
  }
  while (!out.empty() && out[out.size() - 1] == '.') {
    out.erase(out.size() - 1);
  }
  return out;
}

std::uint32_t MaskOf(int prefix) {
  if (prefix <= 0) {
    return 0;
  }
  if (prefix >= 32) {
    return 0xffffffffu;
  }
  return 0xffffffffu << (32 - prefix);
}

bool SuffixMatch(const std::string& host, const std::string& suffix) {
  if (host == suffix) {
    return true;
  }
  if (host.size() <= suffix.size() || suffix.empty()) {
    return false;
  }
  const std::size_t off = host.size() - suffix.size();
  if (host[off - 1] != '.') {
    return false;
  }
  return host.compare(off, suffix.size(), suffix) == 0;
}

bool HostSuffix(const std::string& host, const char* suf) {
  const std::size_t n = std::strlen(suf);
  if (host.size() == n) {
    return host == suf;
  }
  return host.size() > n && host[host.size() - n - 1] == '.' &&
         host.compare(host.size() - n, n, suf) == 0;
}

/// geosite-cn 收了这些名字，国内 DNS 会给出不可用的地址。
bool NeedsRemote(const std::string& host) {
  static const char* kSuf[] = {
      "gstatic.com",         "google.com",      "googleapis.com",
      "googleusercontent.com", "ggpht.com",     "googlevideo.com",
      "gmail.com",           "googlemail.com",  "youtube.com",
      "youtu.be",            "ytimg.com",       "gvt1.com",
      "gvt2.com",            0};
  if (host.empty()) {
    return false;
  }
  for (int i = 0; kSuf[i] != 0; ++i) {
    if (HostSuffix(host, kSuf[i])) {
      return true;
    }
  }
  return false;
}

bool InCidr(std::uint32_t be_addr, std::uint32_t network, int prefix) {
  const std::uint32_t host = ntohl(be_addr);
  const std::uint32_t mask = MaskOf(prefix);
  return (host & mask) == (network & mask);
}

}  // namespace

bool ParseUnknownDomain(const std::string& text, int* out) {
  if (out == 0) {
    return false;
  }
  if (text == "proxy") {
    *out = kUnknownProxy;
  } else if (text == "resolve_china") {
    *out = kUnknownResolveChina;
  } else if (text == "resolve_remote") {
    *out = kUnknownResolveRemote;
  } else if (text == "resolve_both_prefer_china") {
    *out = kUnknownBothPreferChina;
  } else if (text == "resolve_both_prefer_remote") {
    *out = kUnknownBothPreferRemote;
  } else {
    return false;
  }
  return true;
}

const char* UnknownDomainName(int mode) {
  switch (mode) {
    case kUnknownResolveChina:
      return "resolve_china";
    case kUnknownResolveRemote:
      return "resolve_remote";
    case kUnknownBothPreferChina:
      return "resolve_both_prefer_china";
    case kUnknownBothPreferRemote:
      return "resolve_both_prefer_remote";
    default:
      return "proxy";
  }
}

bool ParseFakeIpFilterMode(const std::string& text, int* out) {
  if (out == 0) {
    return false;
  }
  if (text == "blacklist") {
    *out = kFakeIpFilterBlacklist;
  } else if (text == "whitelist") {
    *out = kFakeIpFilterWhitelist;
  } else {
    return false;
  }
  return true;
}

const char* FakeIpFilterModeName(int mode) {
  if (mode == kFakeIpFilterWhitelist) {
    return "whitelist";
  }
  return "blacklist";
}

bool ParseFakeIpFilterItem(const std::string& text, FakeIpFilterEntry* out) {
  if (out == 0 || text.empty()) {
    return false;
  }
  std::string s = Lower(text);
  if (s.empty()) {
    return false;
  }
  if (s.compare(0, 9, "rule-set:") == 0) {
    const std::string tag = s.substr(9);
    if (tag.empty()) {
      return false;
    }
    out->kind = FakeIpFilterEntry::kRuleSet;
    out->value = tag;
    return true;
  }
  if (s.compare(0, 8, "keyword:") == 0) {
    const std::string kw = s.substr(8);
    if (kw.empty()) {
      return false;
    }
    out->kind = FakeIpFilterEntry::kKeyword;
    out->value = kw;
    return true;
  }
  // *keyword*（两端 *，中间不再含 *）
  if (s.size() >= 3 && s[0] == '*' && s[s.size() - 1] == '*') {
    const std::string kw = s.substr(1, s.size() - 2);
    if (kw.empty() || kw.find('*') != std::string::npos) {
      return false;
    }
    out->kind = FakeIpFilterEntry::kKeyword;
    out->value = kw;
    return true;
  }
  bool suffix = false;
  if (s.compare(0, 2, "+.") == 0 || s.compare(0, 2, "*.") == 0) {
    s.erase(0, 2);
    suffix = true;
  } else if (s[0] == '.') {
    s.erase(0, 1);
    suffix = true;
  }
  if (s.empty() || s.find('*') != std::string::npos) {
    return false;
  }
  out->kind = suffix ? FakeIpFilterEntry::kSuffix : FakeIpFilterEntry::kExact;
  out->value = s;
  return true;
}



Decision::Decision() : allow(false), rule_hit(false), rule(-1) {}

ApiConfig::ApiConfig()
    : default_mode("rule"), allow_private_network(false), unified_delay(false), stats(false) {}

DnsChoice::DnsChoice() : reject(false), hit(false) {}

Table::DnsRule::DnsRule() : kind(kRuleSet), invert(false) {}

OutboundDraft::OutboundDraft()
    : has_reality(false),
      mesh_fec(true),
#if defined(PCLI_HAS_TCPMESH)
      tcpmesh_failover_up(true),
      tcpmesh_lazy_scale(true),
#endif
      has_mpq(false),
      mpq_insecure(false),
      mpq_insecure_set(false),
      load_expected(0),
      load_max_rtt_ms(0),
      route_allowed_ips(true),
      tls(false),
      insecure(false) {}

WgOutbound::WgOutbound()
    : server_be(0), port(0), local_be(0), keepalive_sec(0), mtu(1420), route_allowed_ips(true) {}

Proxy::Proxy()
    : server_be(0),
      port(0),
      rx_bps(0),
      tx_bps(0),
      conns(1),
      hop_relay(false),
      paths(0),
      paths_up(0),
      paths_down(0),
      flow_paths(0),
      transport_mode("flow-path"),
      relay_ports(1),
      hy2m_sessions(1),
      hop_s(0),
      mesh_fec(true),
      tls(false),
      insecure(false) {}

UrltestGroup::UrltestGroup()
    : interval_sec(300),
      tolerance_ms(50),
      url_port(80),
      probe_tls(false),
      selector(false),
      strategy(kBalNone),
      load_expected(0),
      load_max_rtt_ms(0),
      load_tolerance(0),
      winner(0),
      rr(0) {}

ObservatoryConfig::ObservatoryConfig()
    : url_port(80),
      interval_sec(600),
      sampling(0),
      timeout_ms(5000),
      enable_concurrency(false),
      probe_tls(false),
      burst(false) {}

Table::Outbound::Outbound()
    : server_be(0),
      port(0),
      rx_bps(0),
      tx_bps(0),
      conns(1),
      hop_relay(false),
      paths(0),
      paths_up(0),
      paths_down(0),
      flow_paths(0),
      transport_mode("flow-path"),
      relay_ports(1),
      hy2m_sessions(1),
      hop_s(0),
      mesh_fec(true),
      chain_real_be(0),
      chain_real_port(0),
      tls(false),
      insecure(false) {}

Table::Rule::Rule() : kind(kMatch), network(0), prefix(0), net6() {}

namespace {
bool Cidr6Hit(const std::string& host, const std::uint8_t* net, int prefix) {
  std::uint8_t a[16];
  if (!net::ParseV6Literal(host, a)) {
    return false;
  }
  int bits = prefix;
  for (int i = 0; i < 16 && bits > 0; ++i, bits -= 8) {
    const std::uint8_t m = bits >= 8 ? 0xff : static_cast<std::uint8_t>(0xff << (8 - bits));
    if ((a[i] & m) != (net[i] & m)) {
      return false;
    }
  }
  return true;
}

/// fc00::/7、fe80::/10、ff00::/8、::/128、::1、::ffff:0:0/96 当私网。
bool PrivateV6(const std::uint8_t* a) {
  if ((a[0] & 0xfe) == 0xfc || a[0] == 0xff || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)) {
    return true;
  }
  bool zero10 = true;
  for (int i = 0; i < 10; ++i) {
    zero10 = zero10 && a[i] == 0;
  }
  if (zero10 && a[10] == 0xff && a[11] == 0xff) {
    return true;
  }
  bool zero15 = zero10 && a[10] == 0 && a[11] == 0 && a[12] == 0 && a[13] == 0 && a[14] == 0;
  return zero15 && (a[15] == 0 || a[15] == 1);
}
}  // namespace

void Table::RememberDirectV6(const std::uint8_t addr[16], const std::string& domain) {
  const std::size_t kMax = 4096;
  std::lock_guard<std::mutex> lock(v6hint_mu_);
  for (std::size_t i = 0; i < v6hints_.size(); ++i) {
    if (std::memcmp(v6hints_[i].addr, addr, 16) == 0) {
      v6hints_[i].domain = domain;
      return;
    }
  }
  if (v6hints_.size() < kMax) {
    V6Hint h;
    std::memcpy(h.addr, addr, 16);
    h.domain = domain;
    v6hints_.push_back(h);
    return;
  }
  V6Hint& slot = v6hints_[v6hint_next_ % kMax];
  v6hint_next_ = (v6hint_next_ + 1) % kMax;
  std::memcpy(slot.addr, addr, 16);
  slot.domain = domain;
}

std::string Table::DirectV6Domain(const std::uint8_t addr[16]) const {
  std::lock_guard<std::mutex> lock(v6hint_mu_);
  for (std::size_t i = 0; i < v6hints_.size(); ++i) {
    if (std::memcmp(v6hints_[i].addr, addr, 16) == 0) {
      return v6hints_[i].domain;
    }
  }
  return std::string();
}

bool Table::RealAaaaAllowed(const std::string& qname) const {
  if (!Ipv6Path() || ShouldFakeIp(qname)) {
    return false;
  }
  const Decision d = DecideDomain(qname);
  return d.allow && d.type == "direct" && net::V6EgressUp();
}

bool Table::Ipv6Path() const {
  return dns_ipv6_ && fake6_ok_ && fake_ip_.Enabled() && inbound_stack_ != "system";
}

void Table::FakeIp6Of(std::uint32_t fake_be, std::uint8_t out[16]) const {
  std::memcpy(out, fake6_net_, 12);
  std::memcpy(out + 12, &fake_be, 4);
}

Decision Table::DecideV6Literal(const std::string& host, const FlowInfo& flow,
                                RouteTrace* trace) const {
  std::uint8_t a[16];
  Decision d;
  const bool ok = net::ParseV6Literal(host, a);
  const bool priv = !ok || PrivateV6(a);
  std::string hint;
  if (!priv) {
    // 三期：直连域名回过真实 AAAA 的地址，按当初的域名走规则（domain 规则才命中）。
    hint = DirectV6Domain(a);
    if (trace != 0 && !hint.empty()) {
      trace->host = hint;
      trace->notes.push_back("v6 地址是直连域名 " + hint + " 的真实 AAAA，按域名匹配");
    }
    d = MatchRules(0, hint.empty() ? host : hint, false, flow, trace);
  } else if (trace != 0) {
    trace->notes.push_back("私网/保留 IPv6 地址：pcli 直接拒绝（RST），客户端回落 IPv4");
  }
  if (!priv && d.type == "direct" && net::V6EgressUp()) {
    // 三期 v6 直连：pcli 用 AF_INET6 套接字连真实 v6 地址（栈里是 Fake-IP 槽位，见 V6Edge::RealV6）。
    d.domain = hint.empty() ? host : hint;
    return d;
  }
  if (priv || d.type == "direct") {
    // 私网 v6，或判直连但本机没有 v6 默认路由：拒绝（RST），客户端回落 IPv4。
    if (trace == 0) {
      v6_reject_.fetch_add(1, std::memory_order_relaxed);
    } else if (!priv) {
      trace->notes.push_back("判直连但本机没有 IPv6 默认路由：拒绝，客户端回落 IPv4");
    }
    Decision r;
    r.outbound = "reject";
    r.type = "reject";
    r.domain = host;
    r.allow = false;
    r.rule = d.rule;
    return r;
  }
  return d;
}

Table::Table()
    : loaded_(false),
      mode_(kDnsForward),
      dns_listen_port_(-1),
      dns_listen_host_("0.0.0.0"),
      china_dns_("223.5.5.5"),
      remote_dns_("8.8.8.8"),
      sniff_(false),
      sniff_override_(true),
      block_quic_(false),
      inbound_stack_("mini_userspace"),
      max_conn_(512),
      max_udp_(512),
      inbound_mtu_(0),
      tcp_congestion_("cubic"),
      multi_queue_(false),
      udp_timeout_sec_(300),
      udp_mapping_("endpoint_independent"),
      udp_filtering_("endpoint_independent"),
      udp_nat_max_(4096),
      netstack_pool_(0),
      netstack_conn_(0),
      netstack_busy_rwnd_(false),
      workers_(1), debug_listen_(), mixed_listen_host_("127.0.0.1"),
      mixed_listen_port_(-1), mixed_max_conn_(kDefaultMixedMaxConn),
      mixed_select_outbound_(false), obs_ready_(false), rng_(0x9e3779b9u),
      rule_sets_(std::make_shared<RuleSetStore>()),
      own_(std::make_shared<Route>()),
      generation_(0), clash_mode_(kModeRule) {
  cur_.store(own_.get(), std::memory_order_release);
  InitReloader();
}

bool Table::Loaded() const { return loaded_; }

std::size_t Table::RuleSetCount() const {
  std::shared_ptr<const RuleSetStore> rs = std::atomic_load(&rule_sets_);
  return rs ? rs->Size() : 0;
}

DnsMode Table::Mode() const { return mode_; }

int Table::DnsListenPort() const { return dns_listen_port_; }

const std::string& Table::DnsListenHost() const { return dns_listen_host_; }

const std::string& Table::ChinaDns() const { return china_dns_; }

const std::string& Table::RemoteDns() const { return remote_dns_; }

const std::string& Table::DnsFinal() const { return Cur().dns_final_; }

bool Table::HasDnsRules() const { return !Cur().dns_rules_.empty(); }

bool Table::FakeIpEnabled() const { return fake_ip_.Enabled(); }

bool Table::IsFakeIp(std::uint32_t be_addr) const { return fake_ip_.Contains(be_addr); }

std::uint32_t Table::AllocFakeIp(const std::string& domain) { return fake_ip_.Alloc(domain); }

void Table::FlushFakeIp() {
  if (!fake_ip_.Enabled()) {
    return;
  }
  std::vector<LearnItem> keep;
  for (std::size_t i = 0; i < learned_.size(); ++i) {
    if (!fake_ip_.Contains(learned_[i].addr)) {
      keep.push_back(learned_[i]);
    }
  }
  learned_.swap(keep);
  fake_ip_.Flush();
  generation_.fetch_add(1, std::memory_order_relaxed);
}

bool Table::FindFakeDomain(std::uint32_t be_addr, std::string* out) const {
  return fake_ip_.Find(be_addr, out);
}

void Table::RememberHostIp(const std::string& domain, std::uint32_t be_addr) {
  fake_ip_.RememberHostIp(domain, be_addr);
}

std::uint32_t Table::LookupHostIp(const std::string& domain) const {
  return fake_ip_.LookupHostIp(domain);
}

const std::string& Table::FakeIpRangeText() const { return fake_ip_.RangeText(); }

unsigned Table::FakeIpTtl() const { return fake_ip_.Ttl(); }

void Table::NoteOutboundHost(const std::string& server) {
  Route& R_ = Cur();
  if (server.empty()) {
    return;
  }
  in_addr addr;
  if (inet_pton(AF_INET, server.c_str(), &addr) == 1) {
    return;
  }
  const std::string host = Lower(server);
  for (std::size_t i = 0; i < R_.outbound_hosts_.size(); ++i) {
    if (R_.outbound_hosts_[i] == host) {
      return;
    }
  }
  R_.outbound_hosts_.push_back(host);
}

bool Table::IsOutboundHost(const std::string& domain) const {
  Route& R_ = Cur();
  const std::string host = Lower(domain);
  if (host.empty()) {
    return false;
  }
  for (std::size_t i = 0; i < R_.outbound_hosts_.size(); ++i) {
    if (R_.outbound_hosts_[i] == host) {
      return true;
    }
  }
  return false;
}

bool Table::ShouldFakeIp(const std::string& domain) const {
  if (!fake_ip_.Enabled() || IsDnsCanary(domain) || IsOutboundHost(domain)) {
    return false;
  }
  if (ForceRealIp(domain)) {
    return false;
  }
  const Decision d = DecideDomain(domain);
  if (!d.allow || d.type == "direct" || d.type == "reject" || d.type == "missing") {
    return false;
  }
  // 未知域名且配置了先查真实 DNS：不要本地合成 Fake-IP，让 DnsInbound 问上游后再按 IP 改写。
  if (!d.rule_hit && UnknownDomainMode() != kUnknownProxy &&
      clash_mode_.load(std::memory_order_relaxed) == kModeRule) {
    return false;
  }
  return true;
}

bool Table::FakeIpFilterHit(const std::string& domain) const {
  Route& R_ = Cur();
  const std::string host = Lower(domain);
  if (host.empty() || R_.fake_ip_filter_.empty()) {
    return false;
  }
  for (std::size_t i = 0; i < R_.fake_ip_filter_.size(); ++i) {
    const FakeIpFilterEntry& e = R_.fake_ip_filter_[i];
    if (e.kind == FakeIpFilterEntry::kExact) {
      if (host == e.value) {
        return true;
      }
    } else if (e.kind == FakeIpFilterEntry::kSuffix) {
      if (SuffixMatch(host, e.value)) {
        return true;
      }
    } else if (e.kind == FakeIpFilterEntry::kKeyword) {
      if (host.find(e.value) != std::string::npos) {
        return true;
      }
    } else if (e.kind == FakeIpFilterEntry::kRuleSet) {
      if (MatchDomain(e.value, host)) {
        return true;
      }
    }
  }
  return false;
}

bool Table::ForceRealIp(const std::string& domain) const {
  if (!fake_ip_.Enabled()) {
    return false;
  }
  Route& R_ = Cur();
  const bool hit = FakeIpFilterHit(domain);
  if (R_.fake_ip_filter_mode_ == kFakeIpFilterWhitelist) {
    return !hit;
  }
  return hit;
}

int Table::FakeIpFilterModeValue() const { return Cur().fake_ip_filter_mode_; }

std::size_t Table::FakeIpFilterCount() const { return Cur().fake_ip_filter_.size(); }


int Table::UnknownDomainMode() const { return Cur().unknown_domain_; }

bool Table::IsUnknownDomain(const std::string& domain) const {
  if (!loaded_ || clash_mode_.load(std::memory_order_relaxed) != kModeRule) {
    return false;
  }
  if (IsDnsCanary(domain) || IsOutboundHost(domain)) {
    return false;
  }
  const Decision d = DecideDomain(domain);
  return !d.rule_hit;
}

bool Table::MatchDomain(const std::string& tag, const std::string& host) const {
  std::shared_ptr<const RuleSetStore> rs = std::atomic_load(&rule_sets_);
  return rs ? rs->MatchDomain(tag, host) : false;
}

bool Table::MatchIp(const std::string& tag, std::uint32_t be_addr) const {
  std::shared_ptr<const RuleSetStore> rs = std::atomic_load(&rule_sets_);
  return rs ? rs->MatchIp(tag, be_addr) : false;
}

const DnsServer* Table::FindDnsServer(const std::string& tag) const {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.dns_servers_.size(); ++i) {
    if (R_.dns_servers_[i].tag == tag) {
      return &R_.dns_servers_[i];
    }
  }
  return 0;
}

const std::vector<DnsServer>& Table::DnsServers() const { return Cur().dns_servers_; }

const std::string& Table::DnsCaFile() const { return dns_ca_file_; }

std::string Table::MapDnsServer(const std::string& tag) const {
  if (!tag.empty() && FindDnsServer(tag) != 0) {
    return tag;
  }
  if (tag.empty() || tag == "china" || tag == "china-dns") {
    return "china";
  }
  if (tag == "node-dns" || tag == "system-dns") {
    return "china";
  }
  // remote / default-dns / main / main-dns 和不认识的标签 → remote（同 final）。
  return "remote";
}

bool Table::MatchDnsName(const DnsRule& r, const std::string& host) const {
  bool hit = false;
  if (r.kind == DnsRule::kDomain) {
    for (std::size_t d = 0; d < r.domains.size(); ++d) {
      if (host == r.domains[d]) {
        hit = true;
        break;
      }
    }
  } else if (r.kind == DnsRule::kRuleSet) {
    std::shared_ptr<const RuleSetStore> rs = std::atomic_load(&rule_sets_);
    hit = rs ? rs->MatchDomainAny(r.rule_sets, host) : false;
  } else if (r.kind == DnsRule::kAnswerCheck) {
    hit = true;
    for (std::size_t p = 0; p < r.pre.size() && hit; ++p) {
      hit = MatchDnsName(r.pre[p], host);
    }
  }
  return r.invert ? !hit : hit;
}

std::string Table::DecideDnsFrom(const std::string& host, std::size_t start, bool* hit) const {
  Route& R_ = Cur();
  const std::string final_server =
      R_.dns_final_.empty() ? std::string("remote") : MapDnsServer(R_.dns_final_);
  for (std::size_t i = start; i < R_.dns_rules_.size(); ++i) {
    const DnsRule& r = R_.dns_rules_[i];
    // 回退判断里不再嵌套 answer_ip；查询类型拒绝在 UDP 转发里不生效。
    if (r.kind == DnsRule::kRejectQt || r.kind == DnsRule::kLogicalSkip ||
        r.kind == DnsRule::kAnswerCheck) {
      continue;
    }
    if (!MatchDnsName(r, host)) {
      continue;
    }
    if (hit != 0) {
      *hit = true;
    }
    return r.server.empty() ? final_server : MapDnsServer(r.server);
  }
  return final_server;
}

DnsChoice Table::DecideDns(const std::string& domain) const {
  Route& R_ = Cur();
  DnsChoice out;
  const std::string host = Lower(domain);
  if (NeedsRemote(host)) {
    out.server = "remote";
    out.hit = true;
    return out;
  }
  for (std::size_t i = 0; i < R_.dns_rules_.size(); ++i) {
    const DnsRule& r = R_.dns_rules_[i];
    if (r.kind == DnsRule::kRejectQt || r.kind == DnsRule::kLogicalSkip) {
      continue;
    }
    if (!MatchDnsName(r, host)) {
      continue;
    }
    out.hit = true;
    out.server = r.server.empty() ? DecideDnsFrom(host, R_.dns_rules_.size(), 0)
                                  : MapDnsServer(r.server);
    if (r.kind == DnsRule::kAnswerCheck) {
      out.fallback = DecideDnsFrom(host, i + 1, 0);
      if (out.fallback != out.server) {
        out.check_sets = r.check_sets;
      } else {
        out.fallback.clear();
      }
    }
    return out;
  }
  out.server = DecideDnsFrom(host, R_.dns_rules_.size(), 0);
  return out;
}

const Table::Outbound* Table::FindOutbound(const std::string& name) const {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    if (R_.outbounds_[i].name == name) {
      return &R_.outbounds_[i];
    }
  }
  return 0;
}

Decision Table::FromOutbound(const std::string& name, const std::string& domain,
                             std::uint32_t dest_be) const {
  Decision d;
  d.domain = domain;
  const std::string concrete = ResolveName(name, dest_be);
  d.outbound = concrete;
  if (concrete != name) {
    d.via = name;
  }
  const Outbound* ob = FindOutbound(concrete);
  if (ob == 0) {
    d.type = "missing";
    d.allow = false;
    return d;
  }
  d.type = ob->type;
  d.allow = ob->type == "direct" || ob->type == "trojan" || ob->type == "vless" ||
            ob->type == "vmess" || ob->type == "ss2022" || ob->type == "socks5" ||
            ob->type == "http" || ob->type == "hysteria2" || ob->type == "hysteria2mesh" ||
            ob->type == "hy2meshlite" || ob->type == "tcpmesh" ||
            ob->type == "tuic" || ob->type == "anytls" || ob->type == "trusttunnel" ||
            ob->type == "wireguard";
#if defined(PCLI_HAS_TCPMESH)
  if (ob->type == "tcpmesh") {
    d.tcpmesh_cfg = ob->tcpmesh_cfg;
  }
#endif
  return d;
}

bool Table::FindProxy(const std::string& name, Proxy* out) const {
  return FindOutboundProxy(ResolveName(name), out);
}

bool Table::FindOutboundProxy(const std::string& name, Proxy* out) const {
  if (out == 0) {
    return false;
  }
  const Outbound* ob = FindOutbound(name);
  if (ob == 0 || ob->port == 0 || (ob->server_be == 0 && ob->type != "tcpmesh")) {
    return false;
  }
  const bool open = ob->type == "socks5" || ob->type == "http";
  if (!open && ob->password.empty()) {
    return false;
  }
  if (ob->type == "tuic" && ob->uuid.empty()) {
    return false;
  }
  if (ob->type != "trojan" && ob->type != "vless" && ob->type != "vmess" &&
      ob->type != "ss2022" && ob->type != "hysteria2" && ob->type != "hysteria2mesh" &&
      ob->type != "hy2meshlite" && ob->type != "tcpmesh" &&
      ob->type != "tuic" &&
      ob->type != "anytls" && ob->type != "trusttunnel" && !open) {
    return false;
  }
  out->type = ob->type;
  out->server_be = ob->server_be;
  out->port = ob->port;
  out->password = ob->password;
  out->method = ob->method;
  out->username = ob->username;
  out->uuid = ob->uuid;
  out->alpn = ob->alpn;
  out->network = ob->network;
  out->path = ob->path;
  out->host = ob->host;
  out->xhttp_mode = ob->xhttp_mode;
  out->xhttp_opts = ob->xhttp_opts;
  out->flow = ob->flow;
  out->packet_encoding = ob->packet_encoding;
  out->sni = ob->sni;
  out->ca_file = ob->ca_file;
  out->reality_pbk = ob->reality_pbk;
  out->reality_sid = ob->reality_sid;
  out->reality_fp = ob->reality_fp;
  out->obfs_type = ob->obfs_type;
  out->obfs_password = ob->obfs_password;
  out->rx_bps = ob->rx_bps;
  out->tx_bps = ob->tx_bps;
  out->cc = ob->cc;
  out->conns = ob->conns < 1 ? 1 : ob->conns;
  out->ports = ob->ports;
  out->hop_ports = ob->hop_ports;
  out->hop_relay = ob->hop_relay;
  out->paths = ob->paths;
  out->paths_up = ob->paths_up;
  out->paths_down = ob->paths_down;
  out->flow_paths = ob->flow_paths;
  out->transport_mode = ob->transport_mode;
  out->relay_ports = ob->relay_ports;
  out->hy2m_sessions = ob->hy2m_sessions;
  out->hop_s = ob->hop_s;
  out->mesh_up = ob->mesh_up;
  out->mesh_down = ob->mesh_down;
  out->mesh_fec = ob->mesh_fec;
  out->mesh_mp = ob->mesh_mp;
#if defined(PCLI_HAS_TCPMESH)
  out->tcpmesh_cfg = ob->tcpmesh_cfg;
#endif
  out->mpq = ob->mpq;
  out->mpq_upstream = ob->mpq_upstream;
  out->tls = ob->tls;
  out->insecure = ob->insecure;
  return true;
}

std::string Table::Learned(std::uint32_t be_addr) const {
  for (std::size_t i = 0; i < learned_.size(); ++i) {
    if (learned_[i].addr == be_addr) {
      return learned_[i].domain;
    }
  }
  return std::string();
}

void Table::Learn(std::uint32_t be_addr, const std::string& domain) {
  const std::string lower = Lower(domain);
  if (lower.empty() || be_addr == 0) {
    return;
  }
  generation_.fetch_add(1, std::memory_order_relaxed);
  for (std::size_t i = 0; i < learned_.size(); ++i) {
    if (learned_[i].addr == be_addr) {
      learned_[i].domain = lower;
      return;
    }
  }
  if (learned_.size() >= 512) {
    learned_.erase(learned_.begin());
  }
  LearnItem item;
  item.addr = be_addr;
  item.domain = lower;
  learned_.push_back(item);
}

bool Table::CondHit(const RuleCond& cond, const FlowInfo& flow) {
  if (cond.network != kFlowNetAny && cond.network != flow.network) {
    return false;
  }
  if (cond.protocols != kFlowProtoNone && (cond.protocols & flow.protocol) == 0) {
    return false;
  }
  if (!cond.ports.empty()) {
    bool any = false;
    for (std::size_t i = 0; i < cond.ports.size() && !any; ++i) {
      any = flow.dst_port != 0 && flow.dst_port >= cond.ports[i].lo &&
            flow.dst_port <= cond.ports[i].hi;
    }
    if (!any) {
      return false;
    }
  }
  if (!cond.src_ports.empty()) {
    bool any = false;
    for (std::size_t i = 0; i < cond.src_ports.size() && !any; ++i) {
      any = flow.src_port != 0 && flow.src_port >= cond.src_ports[i].lo &&
            flow.src_port <= cond.src_ports[i].hi;
    }
    if (!any) {
      return false;
    }
  }
  if (!cond.src_cidrs.empty() || !cond.src_cidrs6.empty()) {
    bool any = false;
    for (std::size_t i = 0; i < cond.src_cidrs.size() && !any; ++i) {
      any = flow.src_be != 0 && InCidr(flow.src_be, cond.src_cidrs[i].network,
                                       cond.src_cidrs[i].prefix);
    }
    std::uint8_t s6[16];
    if (!any && !cond.src_cidrs6.empty() && flow.src_be != 0 && V6SourceOf(flow.src_be, s6)) {
      for (std::size_t i = 0; i < cond.src_cidrs6.size() && !any; ++i) {
        any = std::memcmp(s6, cond.src_cidrs6[i].start, 16) >= 0 &&
              std::memcmp(s6, cond.src_cidrs6[i].end, 16) <= 0;
      }
    }
    if (!any) {
      return false;
    }
  }
  return true;
}

namespace {
std::atomic<V6SourceFn> g_v6_source(0);
}  // namespace

void SetV6SourceFn(V6SourceFn fn) { g_v6_source.store(fn, std::memory_order_release); }

bool V6SourceOf(std::uint32_t be_addr, std::uint8_t out[16]) {
  const V6SourceFn fn = g_v6_source.load(std::memory_order_acquire);
  return fn != 0 && fn(be_addr, out);
}

std::string Table::CondText(const RuleCond& cond) {
  std::string out;
  char buf[64];
  for (std::size_t i = 0; i < cond.ports.size(); ++i) {
    std::snprintf(buf, sizeof(buf), "%sport=%u-%u", out.empty() ? "" : " ",
                  static_cast<unsigned>(cond.ports[i].lo), static_cast<unsigned>(cond.ports[i].hi));
    out += buf;
  }
  for (std::size_t i = 0; i < cond.src_cidrs.size(); ++i) {
    in_addr a;
    a.s_addr = htonl(cond.src_cidrs[i].network);
    char ip[INET_ADDRSTRLEN] = "?";
    ::inet_ntop(AF_INET, &a, ip, sizeof(ip));
    std::snprintf(buf, sizeof(buf), "%ssrc=%s/%d", out.empty() ? "" : " ", ip,
                  cond.src_cidrs[i].prefix);
    out += buf;
  }
  for (std::size_t i = 0; i < cond.src_cidrs6.size(); ++i) {
    out += out.empty() ? "src6=" : " src6=";
    out += net::V6Text(cond.src_cidrs6[i].start);
    out += "-";
    out += net::V6Text(cond.src_cidrs6[i].end);
  }
  for (std::size_t i = 0; i < cond.src_ports.size(); ++i) {
    std::snprintf(buf, sizeof(buf), "%ssport=%u-%u", out.empty() ? "" : " ",
                  static_cast<unsigned>(cond.src_ports[i].lo),
                  static_cast<unsigned>(cond.src_ports[i].hi));
    out += buf;
  }
  if (cond.network != kFlowNetAny) {
    out += out.empty() ? "" : " ";
    out += cond.network == kFlowNetTcp ? "network=tcp" : "network=udp";
  }
  static const char* const kNames[] = {"tls", "http", "quic", "dns"};
  for (int b = 0; b < 4; ++b) {
    if ((cond.protocols & (1 << b)) != 0) {
      out += out.empty() ? "" : " ";
      out += "protocol=";
      out += kNames[b];
    }
  }
  return out;
}

Decision Table::MatchRules(std::uint32_t be_addr, const std::string& domain, bool have_ip,
                           const FlowInfo& flow, RouteTrace* trace) const {
  Route& R_ = Cur();
  const std::string host = Lower(domain);
  const int mode = clash_mode_.load(std::memory_order_relaxed);
  if (trace != 0) {
    trace->mode = mode == kModeDirect ? "direct" : (mode == kModeGlobal ? "global" : "rule");
  }
  if (mode == kModeDirect) {
    Decision d;
    for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
      if (R_.outbounds_[i].type == "direct") {
        d = FromOutbound(R_.outbounds_[i].name, host, be_addr);
        break;
      }
    }
    if (d.type.empty()) {
      d.outbound = "direct";
      d.type = "direct";
      d.domain = host;
      d.allow = true;
    }
    d.rule = kRuleDirect;
    return d;
  }
  if (mode == kModeGlobal) {
    Decision d = FromOutbound(GlobalName(), host, be_addr);
    d.rule = kRuleGlobal;
    return d;
  }
  for (std::size_t i = 0; i < R_.rules_.size(); ++i) {
    const Rule& rule = R_.rules_[i];
    std::string* why = 0;
    RouteTraceStep* st = 0;
    if (trace != 0) {
      trace->steps.push_back(RouteTraceStep());
      st = &trace->steps.back();
      st->index = static_cast<int>(i);
      RuleInfo ri;
      if (RuleAt(i, &ri)) {
        st->type = ri.type;
        st->payload = ri.payload;
      }
      st->outbound = rule.outbound;
      st->cond = CondText(rule.cond);
      why = &st->matched;
    }
    if (!CondHit(rule.cond, flow)) {
      if (st != 0) {
        st->cond_ok = false;
      }
      continue;
    }
    bool hit = false;
    if (rule.kind == kCidr) {
      hit = have_ip && InCidr(be_addr, rule.network, rule.prefix);
    } else if (rule.kind == kCidr6) {
      hit = !have_ip && Cidr6Hit(host, rule.net6, rule.prefix);
    } else if (rule.kind == kDomain) {
      hit = !host.empty() && host == rule.value;
    } else if (rule.kind == kSuffix) {
      hit = !host.empty() && SuffixMatch(host, rule.value);
    } else if (rule.kind == kRuleSet) {
      std::shared_ptr<const RuleSetStore> rs = std::atomic_load(&rule_sets_);
      if (rs != 0) {
        if (!host.empty() && rs->MatchDomainAny(rule.rule_sets, host, why)) {
          hit = true;
        } else if (have_ip && rs->MatchIpAny(rule.rule_sets, be_addr, why)) {
          hit = true;
        } else if (!have_ip && host.find(':') != std::string::npos) {
          // IPv6 三期：v6 字面量目的按规则集里的 v6 区间（geoip-cn 等）匹配。
          std::uint8_t a6[16];
          hit = net::ParseV6Literal(host, a6) && rs->MatchIp6Any(rule.rule_sets, a6, why);
        }
      }
    } else {
      hit = true;
    }
    if (st != 0) {
      st->hit = hit;
      if (hit && st->matched.empty()) {
        st->matched = rule.kind == kRuleSet ? std::string() : st->payload;
      }
    }
    if (hit) {
      Decision d = FromOutbound(rule.outbound, host, be_addr);
      d.rule_hit = true;
      d.rule = static_cast<int>(i);
      const Decision out = Steer(d, host);
      if (trace != 0 && out.outbound != d.outbound) {
        trace->steered = true;
        trace->pre_steer = d.outbound;
      }
      return out;
    }
  }
  if (trace != 0) {
    trace->final_used = true;
  }
  return Steer(FromOutbound(R_.final_, host, be_addr), host);
}

Decision Table::Explain(const std::string& target, const FlowInfo& flow,
                        RouteTrace* trace) const {
  RouteTrace scratch;
  RouteTrace* tr = trace != 0 ? trace : &scratch;
  std::string t = Lower(target);
  if (t.size() > 2 && t[0] == '[' && t[t.size() - 1] == ']') {
    t = t.substr(1, t.size() - 2);
  }
  while (!t.empty() && t[t.size() - 1] == '.') {
    t.erase(t.size() - 1);
  }
  if (!loaded_) {
    tr->notes.push_back("配置未加载：全部直连");
    return Decide(0);
  }
  in_addr a4;
  std::uint8_t a6[16];
  std::uint32_t fake_be = 0;
  if (::inet_pton(AF_INET, t.c_str(), &a4) == 1) {
    if (fake_ip_.Enabled() && fake_ip_.Contains(a4.s_addr)) {
      tr->kind = "fake-ip";
      fake_be = a4.s_addr;
    } else {
      tr->kind = "ipv4";
      tr->host = Learned(a4.s_addr);
      if (!tr->host.empty()) {
        tr->notes.push_back("这个 IP 之前由 DNS 解析过 " + tr->host + "，域名规则也参与匹配");
      }
      return MatchRules(a4.s_addr, tr->host, true, flow, tr);
    }
  } else if (net::ParseV6Literal(t, a6)) {
    if (fake6_ok_ && std::memcmp(a6, fake6_net_, 12) == 0 && fake_ip_.Enabled()) {
      tr->kind = "fake-ip6";
      std::memcpy(&fake_be, a6 + 12, 4);
    } else {
      tr->kind = "ipv6";
      tr->host = net::V6Text(a6);
      return DecideV6Literal(tr->host, flow, tr);
    }
  } else {
    tr->kind = "domain";
    tr->host = t;
    return MatchRules(0, t, false, flow, tr);
  }
  // Fake-IP：同 DecideDest，反查域名；没映射（池子刷过 / 重启过）就拒绝。
  std::string host;
  if (!fake_ip_.Find(fake_be, &host)) {
    tr->notes.push_back("Fake-IP 没有对应域名（池已刷新或 pcli 重启过）：连接被拒绝");
    Decision d;
    d.outbound = "reject";
    d.type = "missing";
    d.allow = false;
    return d;
  }
  tr->host = host;
  if (host.find(':') != std::string::npos) {
    return DecideV6Literal(host, flow, tr);
  }
  return MatchRules(0, host, false, flow, tr);
}

Decision Table::Steer(const Decision& in, const std::string& host) const {
  Route& R_ = Cur();
  if (!NeedsRemote(host) || in.type != "direct") {
    return in;
  }
  Decision out = FromOutbound(R_.final_, host);
  if (out.type == "direct" || out.type == "reject" || out.type == "missing" || !out.allow) {
    return in;
  }
  out.rule_hit = true;
  return out;
}

Decision Table::Decide(std::uint32_t be_addr) const {
  if (!loaded_) {
    Decision d;
    d.outbound = "direct";
    d.type = "direct";
    d.allow = true;
    return d;
  }
  return MatchRules(be_addr, Learned(be_addr), true, FlowInfo());
}

Decision Table::Decide(std::uint32_t be_addr, const FlowInfo& flow) const {
  if (!loaded_) {
    return Decide(be_addr);
  }
  return MatchRules(be_addr, Learned(be_addr), true, flow);
}

Decision Table::DecideDomain(const std::string& domain, const FlowInfo& flow) const {
  if (!loaded_) {
    return DecideDomain(domain);
  }
  return MatchRules(0, domain, false, flow);
}

bool Table::HasFlowRules() const { return Cur().flow_rules_; }

Decision Table::DecideDomain(const std::string& domain) const {
  if (!loaded_) {
    Decision d;
    d.outbound = "direct";
    d.type = "direct";
    d.domain = Lower(domain);
    d.allow = true;
    return d;
  }
  return MatchRules(0, domain, false, FlowInfo());
}

Decision Table::DecideDest(std::uint32_t be_addr) const {
  return DecideDest(be_addr, FlowInfo());
}

Decision Table::DecideDest(std::uint32_t be_addr, const FlowInfo& flow) const {
  if (!fake_ip_.Enabled() || !fake_ip_.Contains(be_addr)) {
    return Decide(be_addr, flow);
  }
  std::string host;
  if (!fake_ip_.Find(be_addr, &host)) {
    Decision d;
    d.outbound = "reject";
    d.type = "missing";
    d.allow = false;
    return d;
  }
  if (host.find(':') != std::string::npos) {
    return DecideV6Literal(host, flow);
  }
  return DecideDomain(host, flow);
}



const UrltestGroup* Table::FindUrltest(const std::string& name) const {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.urltests_.size(); ++i) {
    if (R_.urltests_[i].name == name) {
      return &R_.urltests_[i];
    }
  }
  return 0;
}

std::size_t Table::BalancerSelect(const std::vector<int>& delays, bool ready, int strategy,
                                  std::size_t rr, std::size_t n) {
  if (n == 0) {
    return 0;
  }
  std::vector<std::size_t> alive;
  alive.reserve(n);
  std::size_t best = n;
  int best_ms = 0;
  for (std::size_t i = 0; i < n; ++i) {
    // delays：>=0 活着；-1 观测失败；-2 还没观测到（random/roundRobin 当活）。
    const int ms = i < delays.size() ? delays[i] : -2;
    bool ok = true;
    if (ready) {
      ok = strategy == kBalLeastPing ? (ms >= 0) : (ms != -1);
    }
    if (!ok) {
      continue;
    }
    alive.push_back(i);
    if (strategy == kBalLeastPing && ready && ms >= 0) {
      if (best >= n || ms < best_ms) {
        best = i;
        best_ms = ms;
      }
    }
  }
  if (alive.empty()) {
    return n;
  }
  if (strategy == kBalLeastPing) {
    return ready && best < n ? best : alive[0];
  }
  return alive[rr % alive.size()];
}

namespace {

bool LoadBetter(const LoadNode& a, const LoadNode& b) {
  if (a.deviation_ms != b.deviation_ms) {
    return a.deviation_ms < b.deviation_ms;
  }
  if (a.avg_ms != b.avg_ms) {
    return a.avg_ms < b.avg_ms;
  }
  if (a.count_fail != b.count_fail) {
    return a.count_fail < b.count_fail;
  }
  if (a.count_all != b.count_all) {
    return a.count_all > b.count_all;
  }
  return a.idx < b.idx;
}

}  // namespace

std::size_t Table::LeastLoadSelect(const std::vector<LoadNode>& nodes,
                                   const LeastLoadSettings& cfg, std::size_t rr) {
  std::vector<LoadNode> ok;
  ok.reserve(nodes.size());
  for (std::size_t i = 0; i < nodes.size(); ++i) {
    const LoadNode& n = nodes[i];
    if (n.delay_ms < 0 && n.avg_ms < 0) {
      continue;
    }
    if (!n.count_all || n.count_all == n.count_fail) {
      continue;
    }
    const int rtt = n.avg_ms >= 0 ? n.avg_ms : n.delay_ms;
    if (cfg.max_rtt_ms > 0 && rtt >= cfg.max_rtt_ms) {
      continue;
    }
    if (cfg.tolerance > 0 && n.count_all > 0) {
      const float fail = static_cast<float>(n.count_fail) / static_cast<float>(n.count_all);
      if (fail > cfg.tolerance) {
        continue;
      }
    }
    ok.push_back(n);
  }
  if (ok.empty()) {
    return nodes.size();
  }
  for (std::size_t i = 0; i < ok.size(); ++i) {
    for (std::size_t j = i + 1; j < ok.size(); ++j) {
      if (LoadBetter(ok[j], ok[i])) {
        LoadNode tmp = ok[i];
        ok[i] = ok[j];
        ok[j] = tmp;
      }
    }
  }
  int expected = cfg.expected;
  if (expected <= 0) {
    expected = 1;
  }
  if (expected > static_cast<int>(ok.size())) {
    expected = static_cast<int>(ok.size());
  }
  int count = expected;
  if (!cfg.baselines_ms.empty()) {
    count = 0;
    for (std::size_t b = 0; b < cfg.baselines_ms.size(); ++b) {
      const int base = cfg.baselines_ms[b];
      for (std::size_t i = static_cast<std::size_t>(count); i < ok.size(); ++i) {
        if (ok[i].deviation_ms >= base) {
          break;
        }
        count = static_cast<int>(i + 1);
      }
      if (count >= expected) {
        break;
      }
    }
    if (cfg.expected > 0 && count < expected) {
      count = expected;
    }
  }
  if (count <= 0) {
    return nodes.size();
  }
  if (count > static_cast<int>(ok.size())) {
    count = static_cast<int>(ok.size());
  }
  return ok[rr % static_cast<std::size_t>(count)].idx;
}

std::string Table::PickBalancer(const UrltestGroup& g, std::uint32_t dest_be) const {
  Route& R_ = Cur();
  const std::size_t n = g.members.size();
  if (n == 0) {
    return g.fallback;
  }
  std::vector<int> delays(n, -2);
  bool ready = false;
  {
    std::lock_guard<std::mutex> lock(obs_mu_);
    ready = obs_ready_;
    for (std::size_t i = 0; i < n; ++i) {
      for (std::size_t s = 0; s < obs_status_.size(); ++s) {
        if (obs_status_[s].tag == g.members[i]) {
          delays[i] = obs_status_[s].alive ? obs_status_[s].delay_ms : -1;
          break;
        }
      }
    }
  }
  const bool pin = dest_be != 0 && (g.strategy == kBalRandom || g.strategy == kBalRoundRobin ||
                                    g.strategy == kBalLeastLoad);
  std::size_t group_i = R_.urltests_.size();
  for (std::size_t i = 0; i < R_.urltests_.size(); ++i) {
    if (&R_.urltests_[i] == &g) {
      group_i = i;
      break;
    }
  }
  if (pin && group_i < R_.urltests_.size()) {
    const std::uint32_t gen = generation_.load(std::memory_order_relaxed);
    const std::size_t slot = (static_cast<std::size_t>(dest_be) ^ group_i) & 63u;
    std::lock_guard<std::mutex> lock(obs_mu_);
    PinSlot& p = R_.pins_[slot];
    if (p.valid && p.dst_be == dest_be && p.gen == gen && p.group_i == group_i &&
        p.member_i < n) {
      const int ms = delays[p.member_i];
      bool ok = !ready || (g.strategy == kBalLeastPing ? ms >= 0 : ms != -1);
      if (g.strategy == kBalLeastLoad && ready) {
        ok = false;
        for (std::size_t s = 0; s < obs_status_.size(); ++s) {
          if (obs_status_[s].tag == g.members[p.member_i]) {
            const ObserveStatus& st = obs_status_[s];
            ok = st.count_all > 0 && st.count_all != st.count_fail;
            break;
          }
        }
      }
      if (ok) {
        return g.members[p.member_i];
      }
    }
  }
  std::size_t cursor = g.rr;
  if (g.strategy == kBalRandom || g.strategy == kBalLeastLoad) {
    std::uint32_t x = rng_.load(std::memory_order_relaxed);
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    if (x == 0) {
      x = 1;
    }
    rng_.store(x, std::memory_order_relaxed);
    cursor = static_cast<std::size_t>(x);
  }
  std::size_t idx = n;
  if (g.strategy == kBalLeastLoad) {
    std::vector<LoadNode> nodes(n);
    {
      std::lock_guard<std::mutex> lock(obs_mu_);
      for (std::size_t i = 0; i < n; ++i) {
        nodes[i].idx = i;
        nodes[i].delay_ms = delays[i];
        for (std::size_t s = 0; s < obs_status_.size(); ++s) {
          if (obs_status_[s].tag == g.members[i]) {
            nodes[i].avg_ms = obs_status_[s].avg_ms;
            nodes[i].deviation_ms = obs_status_[s].deviation_ms;
            nodes[i].count_all = obs_status_[s].count_all;
            nodes[i].count_fail = obs_status_[s].count_fail;
            if (obs_status_[s].delay_ms >= 0) {
              nodes[i].delay_ms = obs_status_[s].delay_ms;
            }
            break;
          }
        }
      }
    }
    LeastLoadSettings cfg;
    cfg.expected = g.load_expected;
    cfg.max_rtt_ms = g.load_max_rtt_ms;
    cfg.tolerance = g.load_tolerance;
    cfg.baselines_ms = g.load_baselines_ms;
    idx = LeastLoadSelect(nodes, cfg, cursor);
  } else {
    idx = BalancerSelect(delays, ready, g.strategy, cursor, n);
  }
  if (g.strategy == kBalRoundRobin) {
    g.rr = cursor + 1;
  }
  if (idx >= n) {
    return g.fallback.empty() ? g.members[0] : g.fallback;
  }
  g.winner = idx;
  if (pin && group_i < R_.urltests_.size()) {
    const std::uint32_t gen = generation_.load(std::memory_order_relaxed);
    const std::size_t slot = (static_cast<std::size_t>(dest_be) ^ group_i) & 63u;
    std::lock_guard<std::mutex> lock(obs_mu_);
    R_.pins_[slot].dst_be = dest_be;
    R_.pins_[slot].gen = gen;
    R_.pins_[slot].group_i = group_i;
    R_.pins_[slot].member_i = idx;
    R_.pins_[slot].valid = true;
  }
  return g.members[idx];
}

std::string Table::ResolveName(const std::string& name, std::uint32_t dest_be,
                               std::vector<std::string>* path, int depth) const {
  if (depth > 4) {
    return std::string();
  }
  if (path != 0) {
    path->push_back(name);
  }
  if (name == GlobalName()) {
    const std::string sel = GlobalSelected();
    if (sel.empty() || sel == GlobalName()) {
      return std::string();
    }
    // GLOBAL 可以选中组，再往下解（selector → urltest / balancer 最多再一层）。
    return ResolveName(sel, dest_be, path, depth + 1);
  }
  const UrltestGroup* g = FindUrltest(name);
  if (g == 0 || g->members.empty()) {
    return name;
  }
  std::string pick;
  if (g->strategy != kBalNone) {
    pick = PickBalancer(*g, dest_be);
  } else {
    std::size_t idx = g->winner;
    if (idx >= g->members.size()) {
      idx = 0;
    }
    pick = g->members[idx];
  }
  if (pick.empty()) {
    return name;
  }
  // selector 选中的是 urltest / balancer 时再解一层（加载时只放行这一种嵌套）。
  const UrltestGroup* inner = FindUrltest(pick);
  if (g->selector && inner != 0 && !inner->selector) {
    return ResolveName(pick, dest_be, path, depth + 1);
  }
  if (path != 0) {
    path->push_back(pick);
  }
  return pick;
}

std::vector<std::string> Table::GroupPath(const std::string& name) const {
  std::vector<std::string> path;
  ResolveName(name, 0, &path);
  return path;
}

bool Table::HasObservatory() const { return !observatory_.subject_selector.empty(); }

bool Table::HasBurst() const { return observatory_.burst && observatory_.sampling > 0; }

const ObservatoryConfig& Table::Observatory() const { return observatory_; }

std::vector<std::string> Table::ObservatorySubjects() const {
  Route& R_ = Cur();
  std::vector<std::string> out;
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    const Outbound& ob = R_.outbounds_[i];
    if (ob.type == "urltest" || ob.type == "selector" || ob.type == "balancer" ||
        ob.type == "reject") {
      continue;
    }
    bool hit = false;
    for (std::size_t p = 0; p < observatory_.subject_selector.size(); ++p) {
      const std::string& pref = observatory_.subject_selector[p];
      if (!pref.empty() && ob.name.size() >= pref.size() &&
          ob.name.compare(0, pref.size(), pref) == 0) {
        hit = true;
        break;
      }
    }
    if (hit) {
      out.push_back(ob.name);
    }
  }
  return out;
}

void Table::SetObserveStatus(const std::vector<ObserveStatus>& status) {
  {
    std::lock_guard<std::mutex> lock(obs_mu_);
    obs_status_ = status;
    if (HasBurst()) {
      const int cap = observatory_.sampling;
      for (std::size_t i = 0; i < obs_status_.size(); ++i) {
        ObserveStatus& s = obs_status_[i];
        BurstRing* ring = 0;
        for (std::size_t r = 0; r < burst_rings_.size(); ++r) {
          if (burst_rings_[r].tag == s.tag) {
            ring = &burst_rings_[r];
            break;
          }
        }
        if (ring == 0) {
          BurstRing nr;
          nr.tag = s.tag;
          nr.rtt.assign(static_cast<std::size_t>(cap), -2);
          nr.idx = -1;
          burst_rings_.push_back(nr);
          ring = &burst_rings_.back();
        }
        if (static_cast<int>(ring->rtt.size()) != cap) {
          ring->rtt.assign(static_cast<std::size_t>(cap), -2);
          ring->idx = -1;
        }
        ring->idx = (ring->idx + 1) % cap;
        ring->rtt[static_cast<std::size_t>(ring->idx)] = s.delay_ms;
        int all = 0;
        int fail = 0;
        long long sum = 0;
        int ok = 0;
        int min_ms = 0;
        int max_ms = 0;
        for (std::size_t k = 0; k < ring->rtt.size(); ++k) {
          const int v = ring->rtt[k];
          if (v == -2) {
            continue;
          }
          all++;
          if (v < 0) {
            fail++;
            continue;
          }
          if (ok == 0 || v < min_ms) {
            min_ms = v;
          }
          if (ok == 0 || v > max_ms) {
            max_ms = v;
          }
          sum += v;
          ok++;
        }
        s.count_all = all;
        s.count_fail = fail;
        s.alive = all > 0 && all != fail;
        if (ok > 0) {
          s.avg_ms = static_cast<int>(sum / ok);
          if (ok < 2) {
            s.deviation_ms = s.avg_ms / 2;
          } else {
            double var = 0;
            for (std::size_t k = 0; k < ring->rtt.size(); ++k) {
              const int v = ring->rtt[k];
              if (v >= 0) {
                const double d = static_cast<double>(v - s.avg_ms);
                var += d * d;
              }
            }
            s.deviation_ms = static_cast<int>(std::sqrt(var / static_cast<double>(ok)));
          }
          s.delay_ms = s.avg_ms;
        } else {
          s.avg_ms = -1;
          s.deviation_ms = -1;
        }
        (void)min_ms;
        (void)max_ms;
      }
    }
    obs_ready_ = true;
  }
  generation_.fetch_add(1, std::memory_order_relaxed);
}

std::size_t Table::UrltestCount() const { return Cur().urltests_.size(); }

const UrltestGroup* Table::UrltestAt(std::size_t index) const {
  Route& R_ = Cur();
  if (index >= R_.urltests_.size()) {
    return 0;
  }
  return &R_.urltests_[index];
}

std::size_t Table::WgCount() const { return Cur().wgs_.size(); }

const WgOutbound* Table::WgAt(std::size_t index) const {
  Route& R_ = Cur();
  return index < R_.wgs_.size() ? &R_.wgs_[index] : 0;
}

std::uint32_t Table::Generation() const { return generation_.load(std::memory_order_relaxed); }

bool Table::SetUrltestWinner(const std::string& name, std::size_t index) {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.urltests_.size(); ++i) {
    if (R_.urltests_[i].name == name) {
      if (index >= R_.urltests_[i].members.size()) {
        return false;
      }
      R_.urltests_[i].winner = index;
      generation_.fetch_add(1, std::memory_order_relaxed);
      return true;
    }
  }
  return false;
}

const ApiConfig& Table::Api() const { return api_; }

ClashMode Table::GetClashMode() const {
  return static_cast<ClashMode>(clash_mode_.load(std::memory_order_relaxed));
}

void Table::SetClashMode(ClashMode mode) {
  clash_mode_.store(mode, std::memory_order_relaxed);
  generation_.fetch_add(1, std::memory_order_relaxed);
}

std::size_t Table::OutboundCount() const { return Cur().outbounds_.size(); }

bool Table::OutboundAt(std::size_t index, OutboundInfo* out) const {
  Route& R_ = Cur();
  if (index >= R_.outbounds_.size() || out == 0) {
    return false;
  }
  const Outbound& ob = R_.outbounds_[index];
  out->name = ob.name;
  out->type = ob.type;
  out->port = ob.port;
  out->server.clear();
  if (ob.server_be != 0) {
    char buf[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &ob.server_be, buf, sizeof(buf)) != 0) {
      out->server = buf;
    }
  }
  // http 没有 UDP；reject 两样都拒。其余（含 direct / 组）都能转 UDP。
  out->udp = ob.type != "http" && ob.type != "reject";
  return true;
}

std::size_t Table::RuleCount() const { return Cur().rules_.size(); }

bool Table::RuleAt(std::size_t index, RuleInfo* out) const {
  Route& R_ = Cur();
  if (index >= R_.rules_.size() || out == 0) {
    return false;
  }
  const Rule& r = R_.rules_[index];
  out->outbound = r.outbound;
  out->payload = r.value;
  if (r.kind == kCidr || r.kind == kCidr6) {
    out->type = "IP-CIDR";
  } else if (r.kind == kDomain) {
    out->type = "DOMAIN";
  } else if (r.kind == kSuffix) {
    out->type = "DOMAIN-SUFFIX";
  } else if (r.kind == kRuleSet) {
    out->type = "RuleSet";
    out->payload.clear();
    for (std::size_t i = 0; i < r.rule_sets.size(); ++i) {
      if (i != 0) {
        out->payload += ",";
      }
      out->payload += r.rule_sets[i];
    }
  } else {
    out->type = "MATCH";
    out->payload.clear();
  }
  if (!r.cond.Empty()) {
    const std::string cond = CondText(r.cond);
    out->payload += out->payload.empty() ? cond : " " + cond;
  }
  return true;
}

const std::string& Table::Final() const { return Cur().final_; }

std::string Table::GlobalSelected() const {
  Route& R_ = Cur();
  const std::size_t idx = R_.global_;
  if (idx < R_.outbounds_.size()) {
    return R_.outbounds_[idx].name;
  }
  return R_.final_;
}

int Table::Select(const std::string& group, const std::string& member) {
  Route& R_ = Cur();
  if (group == GlobalName()) {
    for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
      if (R_.outbounds_[i].name == member) {
        R_.global_ = i;
        generation_.fetch_add(1, std::memory_order_relaxed);
        return 0;
      }
    }
    return 3;
  }
  for (std::size_t i = 0; i < R_.urltests_.size(); ++i) {
    UrltestGroup& g = R_.urltests_[i];
    if (g.name != group) {
      continue;
    }
    if (!g.selector) {
      return 2;
    }
    for (std::size_t m = 0; m < g.members.size(); ++m) {
      if (g.members[m] == member) {
        g.winner = m;
        generation_.fetch_add(1, std::memory_order_relaxed);
        return 0;
      }
    }
    return 3;
  }
  return 1;
}

void Table::RecordDelay(const std::string& name, int ms) {
  DelayItem item;
  item.time = static_cast<std::int64_t>(std::time(0));
  item.ms = ms;
  std::lock_guard<std::mutex> lock(delay_mu_);
  for (std::size_t i = 0; i < delays_.size(); ++i) {
    if (delays_[i].first == name) {
      std::vector<DelayItem>& h = delays_[i].second;
      if (h.size() >= 10) {
        h.erase(h.begin());
      }
      h.push_back(item);
      return;
    }
  }
  delays_.push_back(std::make_pair(name, std::vector<DelayItem>(1, item)));
}

void Table::DelayHistory(const std::string& name, std::vector<DelayItem>* out) const {
  out->clear();
  std::lock_guard<std::mutex> lock(delay_mu_);
  for (std::size_t i = 0; i < delays_.size(); ++i) {
    if (delays_[i].first == name) {
      *out = delays_[i].second;
      return;
    }
  }
}

bool Table::SniffEnabled() const { return sniff_; }

bool Table::SniffOverrideDestination() const { return sniff_ && sniff_override_; }

bool Table::BlockQuic() const { return block_quic_; }

const std::string& Table::LogLevel() const { return Cur().log_level_; }

const std::string& Table::InboundStack() const { return inbound_stack_; }

int Table::MaxConn() const { return max_conn_; }

int Table::MaxUdp() const { return max_udp_; }

int Table::InboundMtu() const { return inbound_mtu_; }

const std::string& Table::TcpCongestion() const { return tcp_congestion_; }

bool Table::MultiQueue() const { return multi_queue_; }

int Table::UdpTimeoutSec() const { return udp_timeout_sec_; }

const std::string& Table::UdpMapping() const { return udp_mapping_; }

const std::string& Table::UdpFiltering() const { return udp_filtering_; }

int Table::UdpNatMax() const { return udp_nat_max_; }

std::uint32_t Table::NetstackPool() const { return netstack_pool_; }

std::uint32_t Table::NetstackConn() const { return netstack_conn_; }

bool Table::NetstackBusyRwnd() const { return netstack_busy_rwnd_; }

int Table::Workers() const { return workers_; }

const std::string& Table::DebugListen() const { return debug_listen_; }

int Table::MixedListenPort() const { return mixed_listen_port_; }

const std::string& Table::MixedListenHost() const { return mixed_listen_host_; }

std::string Table::ResolvePath(const std::string& maybe_rel) const {
  if (maybe_rel.empty()) {
    return maybe_rel;
  }
#ifdef _WIN32
  const bool absolute = maybe_rel[0] == '/' || maybe_rel[0] == '\\' ||
      (maybe_rel.size() >= 3 && maybe_rel[1] == ':' &&
       (maybe_rel[2] == '/' || maybe_rel[2] == '\\'));
#else
  const bool absolute = maybe_rel[0] == '/';
#endif
  if (absolute) {
    return maybe_rel;
  }
  const std::string& dir = Cur().config_dir_;
  if (dir.empty()) {
    return maybe_rel;
  }
  return dir + "/" + maybe_rel;
}

bool Table::PushRuleSetRule(const std::vector<std::string>& tags, const std::string& outbound,
                            const RuleCond& cond) {
  Route& R_ = Cur();
  if (tags.empty()) {
    PCLI_CONFIG_ERR << "rule_set tags empty\n";
    return false;
  }
  if (FindOutbound(outbound) == 0) {
    PCLI_CONFIG_ERR << "rule outbound unknown: " << outbound << "\n";
    return false;
  }
  std::shared_ptr<const RuleSetStore> rs = std::atomic_load(&rule_sets_);
  for (std::size_t i = 0; i < tags.size(); ++i) {
    if (rs == 0 || rs->Find(tags[i]) == 0) {
      PCLI_CONFIG_ERR << "rule_set unknown tag: " << tags[i] << "\n";
      return false;
    }
  }
  Rule rule;
  rule.kind = kRuleSet;
  rule.rule_sets = tags;
  rule.outbound = outbound;
  rule.cond = cond;
  R_.flow_rules_ = R_.flow_rules_ || !cond.Empty();
  R_.rules_.push_back(rule);
  return true;
}

bool Table::SniffOutboundIpOnly(std::uint32_t be_addr, const std::string& host,
                                const FlowInfo& flow, Decision* out) const {
  if (be_addr == 0 || (ntohl(be_addr) & 0xff000000u) == 0x7f000000u) {
    return false;
  }
  Route& R_ = Cur();
  bool server_hit = false;
  bool sni_hit = false;
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    const Outbound& ob = R_.outbounds_[i];
    const std::uint32_t srv = (ob.chain_real_be != 0) ? ob.chain_real_be : ob.server_be;
    bool ip_match =
        (srv != 0 && (ntohl(srv) & 0xff000000u) != 0x7f000000u && srv == be_addr) ||
        (ob.mpq.server_be != 0 && (ntohl(ob.mpq.server_be) & 0xff000000u) != 0x7f000000u &&
         ob.mpq.server_be == be_addr);
    if (!ip_match) {
      for (std::size_t j = 0; j < ob.mesh_up.size() && !ip_match; ++j) {
        const std::uint32_t h = ob.mesh_up[j].ip_be;
        if (h != 0 && (ntohl(h) & 0xff000000u) != 0x7f000000u && h == be_addr) {
          ip_match = true;
        }
      }
      for (std::size_t j = 0; j < ob.mesh_down.size() && !ip_match; ++j) {
        const std::uint32_t h = ob.mesh_down[j].ip_be;
        if (h != 0 && (ntohl(h) & 0xff000000u) != 0x7f000000u && h == be_addr) {
          ip_match = true;
        }
      }
    }
#if defined(PCLI_HAS_TCPMESH)
    bool tcpmesh_sni_hit = false;
    if (ob.type == "tcpmesh") {
      for (std::size_t j = 0; j < ob.tcpmesh_cfg.relays.size(); ++j) {
        in_addr ra;
        if (inet_pton(AF_INET, ob.tcpmesh_cfg.relays[j].host.c_str(), &ra) == 1) {
          const std::uint32_t h = ra.s_addr;
          if (h != 0 && (ntohl(h) & 0xff000000u) != 0x7f000000u && h == be_addr) {
            ip_match = true;
            if (!ob.tcpmesh_cfg.relays[j].sni.empty() &&
                Lower(ob.tcpmesh_cfg.relays[j].sni) == host) {
              tcpmesh_sni_hit = true;
            }
          }
        }
      }
    }
#endif
#if defined(PCLI_HAS_XHTTP)
    bool xhttp_down_hit = false;
    if (ob.xhttp_opts) {
      if (!ip_match) {
        const std::vector<std::uint32_t>& pool = ob.xhttp_opts->up.ip_pool.addrs_be;
        for (std::size_t j = 0; j < pool.size() && !ip_match; ++j) {
          if (pool[j] != 0 && (ntohl(pool[j]) & 0xff000000u) != 0x7f000000u &&
              pool[j] == be_addr) {
            ip_match = true;
          }
        }
      }
      if (ob.xhttp_opts->has_download) {
        const std::uint32_t d = ob.xhttp_opts->down_ep.server_be;
        if (d != 0 && (ntohl(d) & 0xff000000u) != 0x7f000000u && d == be_addr) {
          ip_match = true;
          xhttp_down_hit = true;
        }
        const std::vector<std::uint32_t>& dpool = ob.xhttp_opts->down.ip_pool.addrs_be;
        for (std::size_t j = 0; j < dpool.size() && !xhttp_down_hit; ++j) {
          if (dpool[j] != 0 && (ntohl(dpool[j]) & 0xff000000u) != 0x7f000000u &&
              dpool[j] == be_addr) {
            ip_match = true;
            xhttp_down_hit = true;
          }
        }
      }
    }
#endif
    if (!ip_match) {
      continue;
    }
    server_hit = true;
    if ((!ob.sni.empty() && Lower(ob.sni) == host) ||
        (!ob.host.empty() && Lower(ob.host) == host) ||
        (!ob.mpq.sni.empty() && ob.mpq.server_be == be_addr && Lower(ob.mpq.sni) == host)) {
      sni_hit = true;
      break;
    }
#if defined(PCLI_HAS_TCPMESH)
    if (tcpmesh_sni_hit) {
      sni_hit = true;
      break;
    }
#endif
#if defined(PCLI_HAS_XHTTP)
    if (xhttp_down_hit && ob.xhttp_opts &&
        ((!ob.xhttp_opts->down_ep.sni.empty() && Lower(ob.xhttp_opts->down_ep.sni) == host) ||
         (!ob.xhttp_opts->down.host.empty() && Lower(ob.xhttp_opts->down.host) == host))) {
      sni_hit = true;
      break;
    }
#endif
  }
  if (!server_hit) {
    return false;
  }
  Decision ip_d = MatchRules(be_addr, std::string(), true, flow);
  if (!sni_hit && !(ip_d.rule_hit && ip_d.type == "direct")) {
    return false;
  }
  ip_d.domain.clear();
  *out = ip_d;
  return true;
}

Decision Table::DecideSniff(std::uint32_t be_addr, const std::string& sniffed,
                            bool override_dest) const {
  return DecideSniff(be_addr, sniffed, override_dest, FlowInfo());
}

Decision Table::DecideSniff(std::uint32_t be_addr, const std::string& sniffed, bool override_dest,
                            const FlowInfo& flow) const {
  if (!loaded_) {
    Decision d;
    d.outbound = "direct";
    d.type = "direct";
    d.allow = true;
    if (override_dest && !sniffed.empty()) {
      d.domain = Lower(sniffed);
    }
    return d;
  }
  if (sniffed.empty()) {
    return DecideDest(be_addr, flow);
  }
  const std::string host = Lower(sniffed);
  // Fake-IP 目的地址的 CIDR 无意义，按域名（嗅探名优先）。
  if (fake_ip_.Enabled() && fake_ip_.Contains(be_addr)) {
    return DecideDomain(host, flow);
  }
  // 已配置出站服务端 IP 若带节点伪装 SNI（REALITY 等）或按 IP 显式命中直连规则，
  // 跳过嗅探域名匹配，按纯 IP 选路并清空 domain，避免在前置域名规则里发生回环劫持。
  Decision out_d;
  if (SniffOutboundIpOnly(be_addr, host, flow, &out_d)) {
    return out_d;
  }
  // 真实目的 IP：按规则顺序同时评估目的 IP 与嗅探域名，私网 / 显式 IP-CIDR 在先规则优先。
  // override_dest 仅决定是否在 Decision::domain 保留域名（代理 ATYP 用域名）。
  Decision d = MatchRules(be_addr, host, true, flow);
  if (!override_dest) {
    d.domain.clear();
  }
  return d;
}


}  // namespace route
}  // namespace pcli
