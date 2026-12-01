// sing-box dns（servers / rules / final）与 experimental → pcli。
// dns.final 指向的 server 叫 remote，规则里第一个别的 server 叫 china，其余保留原 tag。
// udp / tcp / tls / https 原样带过去（只收 IPv4 地址）。
#include "singbox_in.hpp"

#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace singbox {
namespace in {

using namespace util;

namespace {

struct DnsServer {
  std::string tag;
  std::string ip;
  /// udp / tcp / tls / https / quic / h3 / local / dhcp / fakeip / ...
  std::string kind;
  std::string port;
  std::string path;
  std::string sni;
  std::string detour;
};

/// 新式（type + server）与旧式（address: "tls://8.8.8.8"、"local"、"fakeip"）都认。
DnsServer ReadServer(const Json& s) {
  DnsServer out;
  out.tag = Text(s, "tag");
  out.kind = Text(s, "type");
  out.detour = Text(s, "detour");
  std::string host;
  const Json* tls = s.Get("tls");
  if (tls != 0 && tls->type == Json::kObject) {
    out.sni = Text(*tls, "server_name");
  }
  if (!out.kind.empty()) {
    host = Text(s, "server");
    out.port = Text(s, "server_port");
    out.path = Text(s, "path");
  } else {
    std::string addr = Text(s, "address");
    const std::size_t scheme = addr.find("://");
    if (addr == "local" || addr == "fakeip") {
      out.kind = addr;
    } else if (scheme != std::string::npos) {
      out.kind = addr.substr(0, scheme);
      host = addr.substr(scheme + 3);
    } else {
      out.kind = "udp";
      host = addr;
    }
  }
  const std::size_t slash = host.find('/');
  if (slash != std::string::npos) {
    out.path = host.substr(slash);
    host = host.substr(0, slash);
  }
  const std::size_t colon = host.find(':');
  if (colon != std::string::npos) {
    out.port = host.substr(colon + 1);
    host = host.substr(0, colon);
  }
  if (IsIpv4(host)) {
    out.ip = host;
  } else if (out.sni.empty() && (out.kind == "tls" || out.kind == "https")) {
    out.sni = host;
  }
  return out;
}

const DnsServer* FindServer(const std::vector<DnsServer>& v, const std::string& tag) {
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i].tag == tag) {
      return &v[i];
    }
  }
  return 0;
}

/// 给一个上游取 pcli 地址；系统 / 域名上游用缺省，quic / h3 降级成 UDP，写 warn。
std::string UpstreamAddr(const DnsServer* s, const std::string& fallback, InCtx* c) {
  if (s == 0) {
    return fallback;
  }
  if (s->kind == "local" || s->kind == "dhcp") {
    Warn(c, "dns server " + s->tag + ": " + s->kind + " mapped to plain UDP " + fallback);
    return fallback;
  }
  if (s->ip.empty()) {
    Warn(c, "dns server " + s->tag + ": no IPv4 address (" + s->kind + "), using " + fallback);
    return fallback;
  }
  const std::string port = s->port.empty() ? std::string() : ":" + s->port;
  if (s->kind == "udp" || s->kind == "tcp") {
    return s->kind == "udp" ? s->ip + port : "tcp://" + s->ip + port;
  }
  const std::string name = s->sni.empty() ? std::string() : "#" + s->sni;
  if (s->kind == "tls") {
    return "tls://" + s->ip + port + name;
  }
  if (s->kind == "https") {
    return "https://" + s->ip + port + (s->path.empty() ? std::string() : s->path) + name;
  }
  Warn(c, "dns server " + s->tag + ": " + s->kind + " downgraded to plain UDP " + s->ip);
  return s->ip;
}

void PutMappedServer(Json* list, const std::string& tag, const DnsServer* s,
                     const std::string& fallback, InCtx* c) {
  Json o = Obj();
  Put(&o, "tag", Str(tag));
  Put(&o, "address", Str(UpstreamAddr(s, fallback, c)));
  if (s != 0 && !s->detour.empty()) {
    Put(&o, "detour", Str(s->detour));
  }
  list->arr.push_back(o);
}

/// sing-box server tag → pcli 的 server 名。
std::string Role(const std::string& server, const std::string& final_tag,
                 const std::string& china_tag) {
  if (server == final_tag) {
    return "remote";
  }
  return server == china_tag ? std::string("china") : server;
}

void MapDnsRule(const Json& r, const std::string& final_tag, const std::string& china_tag,
                InCtx* c, Json* out) {
  const std::string action = Text(r, "action");
  if (action == "reject" || action == "predefined") {
    if (r.Get("query_type") != 0) {
      Json o = Obj();
      Put(&o, "query_type", *r.Get("query_type"));
      Put(&o, "action", Str("reject"));
      out->arr.push_back(o);
    }
    return;
  }
  if (r.Get("clash_mode") != 0 || r.Get("outbound") != 0) {
    Warn(c, "dns rule skipped (clash_mode / outbound not supported)");
    return;
  }
  const std::string server = Text(r, "server");
  const std::string role = Role(server, final_tag, china_tag);
  if (Text(r, "type") == "logical") {
    // pcli 原生只认 and + match_on:answer_ip；其他组合加载时会告警跳过。
    Json o = r;
    Erase(&o, "type");
    Put(&o, "logical", Str(Text(r, "mode").empty() ? "and" : Text(r, "mode")));
    Erase(&o, "mode");
    Put(&o, "server", Str(role));
    out->arr.push_back(o);
    return;
  }
  const bool invert = Flag(r, "invert", false);
  const std::vector<std::string> sets = List(r, "rule_set");
  if (!sets.empty()) {
    Json o = Obj();
    Put(&o, "rule_set", StrArr(sets));
    Put(&o, "server", Str(role));
    if (invert) {
      Put(&o, "invert", Bool(true));
    }
    out->arr.push_back(o);
  }
  const std::vector<std::string> domains = List(r, "domain");
  if (!domains.empty()) {
    Json o = Obj();
    Put(&o, "domain", StrArr(domains));
    Put(&o, "server", Str(role));
    if (invert) {
      Put(&o, "invert", Bool(true));
    }
    out->arr.push_back(o);
  }
  if (r.Get("domain_suffix") != 0 || r.Get("domain_keyword") != 0 || r.Get("domain_regex") != 0) {
    Warn(c, "dns rule: domain_suffix / keyword / regex not supported in dns rules, dropped");
  }
}

}  // namespace

void MapDns(const Json& in, InCtx* c) {
  const Json* dns = in.Get("dns");
  if (dns == 0 || dns->type != Json::kObject) {
    return;
  }
  std::vector<DnsServer> servers;
  const Json* list = dns->Get("servers");
  for (std::size_t i = 0; list != 0 && list->type == Json::kArray && i < list->arr.size(); ++i) {
    servers.push_back(ReadServer(list->arr[i]));
  }
  std::string final_tag = Text(*dns, "final");
  if (final_tag.empty() && !servers.empty()) {
    final_tag = servers[0].tag;
  }
  Put(&c->dns, "mode", Str("forward"));
  Put(&c->dns, "remote", Str(UpstreamAddr(FindServer(servers, final_tag), "8.8.8.8", c)));
  const Json* rl = dns->Get("rules");
  std::string china_tag;
  std::vector<std::string> extra;
  for (std::size_t i = 0; rl != 0 && rl->type == Json::kArray && i < rl->arr.size(); ++i) {
    const std::string server = Text(rl->arr[i], "server");
    if (server.empty() || server == final_tag || server == china_tag) {
      continue;
    }
    if (china_tag.empty()) {
      china_tag = server;
    } else if (!Contains(extra, server)) {
      extra.push_back(server);
    }
  }
  Json rules = Arr();
  for (std::size_t i = 0; rl != 0 && rl->type == Json::kArray && i < rl->arr.size(); ++i) {
    MapDnsRule(rl->arr[i], final_tag, china_tag, c, &rules);
  }
  const DnsServer* china_s = china_tag.empty() ? 0 : FindServer(servers, china_tag);
  const DnsServer* remote_s = FindServer(servers, final_tag);
  if (!china_tag.empty()) {
    Put(&c->dns, "china", Str(UpstreamAddr(china_s, "223.5.5.5", c)));
  }
  Json mapped = Arr();
  if (china_s != 0 && !china_s->detour.empty()) {
    PutMappedServer(&mapped, "china", china_s, "223.5.5.5", c);
  }
  if (remote_s != 0 && !remote_s->detour.empty()) {
    PutMappedServer(&mapped, "remote", remote_s, "8.8.8.8", c);
  }
  for (std::size_t i = 0; i < extra.size(); ++i) {
    PutMappedServer(&mapped, extra[i], FindServer(servers, extra[i]), "8.8.8.8", c);
  }
  if (!mapped.arr.empty()) {
    Put(&c->dns, "servers", mapped);
  }
  if (!rules.arr.empty()) {
    Put(&c->dns, "rules", rules);
    Put(&c->dns, "final", Str("remote"));
  }
  const Json* fi = dns->Get("fakeip");
  bool fake_on = false;
  std::string inet4;
  std::string inet6;
  if (fi != 0 && fi->type == Json::kObject) {
    fake_on = Flag(*fi, "enabled", false);
    inet4 = Text(*fi, "inet4_range");
    inet6 = Text(*fi, "inet6_range");
  } else if (fi != 0 && fi->type == Json::kBool) {
    fake_on = fi->flag;
  }
  // dns.strategy：ipv4_only → ipv6=false；其余（prefer_ipv4/prefer_ipv6/ipv6_only）→ ipv6=true。
  const std::string strategy = Text(*dns, "strategy");
  if (strategy == "ipv4_only") {
    Put(&c->dns, "ipv6", Bool(false));
  } else if (strategy == "prefer_ipv4" || strategy == "prefer_ipv6" || strategy == "ipv6_only") {
    Put(&c->dns, "ipv6", Bool(true));
    if (strategy != "prefer_ipv4") {
      // IPv6 三期：sing-box 的 dns.strategy 也管节点服务端解析。
      Put(&c->dns, "server_strategy", Str(strategy));
    }
  }
  if (fake_on) {
    Put(&c->dns, "fake_ip", Bool(true));
    if (!inet4.empty()) {
      Put(&c->dns, "fake_ip_range", Str(inet4));
    }
    if (!inet6.empty()) {
      Put(&c->dns, "fake_ip_range6", Str(inet6));
    }
  }
  const std::string ud = Text(*dns, "unknown_domain");
  if (!ud.empty() && ud != "proxy") {
    Put(&c->dns, "unknown_domain", Str(ud));
  }
}

void MapExperimental(const Json& in, Json* out, InCtx* c) {
  const Json* exp = in.Get("experimental");
  if (exp == 0 || exp->type != Json::kObject) {
    return;
  }
  Json o = Obj();
  const Json* clash = exp->Get("clash_api");
  if (clash != 0 && clash->type == Json::kObject) {
    Put(&o, "clash_api", *clash);
  }
  const Json* v2 = exp->Get("v2ray_api");
  if (v2 != 0 && v2->type == Json::kObject) {
    Put(&o, "v2ray_api", *v2);
  }
  if (exp->Get("cache_file") != 0) {
    Warn(c, "experimental.cache_file ignored (selections are not persisted)");
  }
  if (!o.obj.empty()) {
    Put(out, "experimental", o);
  }
}

}  // namespace in
}  // namespace singbox
}  // namespace route
}  // namespace pcli
