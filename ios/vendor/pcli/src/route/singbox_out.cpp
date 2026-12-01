// pcli 原生配置 → sing-box 客户端配置（1.11 起的写法：rule action、endpoints、新式 dns.servers）。
// pcli 专有调优没有 sing-box 对应项，写进 warns 后不输出。
#include "pcli/route/dns_upstream.hpp"
#include "pcli/route/singbox.hpp"

#include "singbox_util.hpp"

#include <cstdlib>
#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace singbox {

using json::Json;
using namespace util;

namespace {

struct OutCtx {
  std::vector<std::string>* warns;
  Json inbounds;
  Json outbounds;
  Json endpoints;
  Json rules;
  /// pcli 的 reject 出站名：规则指向它时改成 action reject，不输出 block 出站。
  std::vector<std::string> rejects;
  /// 输出了的出站 / 端点 tag（组成员引用不到的会被去掉）。
  std::vector<std::string> tags;
  /// wireguard 的 route_allowed_ips：要在规则最前面补 ip_cidr → 端点。
  Json wg_rules;
  OutCtx() : warns(0), inbounds(Arr()), outbounds(Arr()), endpoints(Arr()), rules(Arr()),
             wg_rules(Arr()) {}
};

void Warn(OutCtx* c, const std::string& m) { c->warns->push_back(m); }

bool Has(const std::vector<std::string>& v, const std::string& s) {
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i] == s) {
      return true;
    }
  }
  return false;
}

/// "IP:PORT" 拆开；只有端口时 host 用 dflt。
bool SplitListen(const std::string& spec, const std::string& dflt, std::string* host,
                 std::string* port) {
  const std::size_t colon = spec.rfind(':');
  if (colon == std::string::npos) {
    *host = dflt;
    *port = spec;
  } else {
    *host = spec.substr(0, colon);
    *port = spec.substr(colon + 1);
  }
  return !port->empty() && std::atoi(port->c_str()) > 0;
}

void ListenInbound(const std::string& type, const std::string& tag, const std::string& spec,
                   const std::string& dflt, OutCtx* c) {
  std::string host;
  std::string port;
  if (!SplitListen(spec, dflt, &host, &port)) {
    return;
  }
  Json o = Obj();
  Put(&o, "type", Str(type));
  Put(&o, "tag", Str(tag));
  Put(&o, "listen", Str(host));
  Put(&o, "listen_port", NumText(port));
  c->inbounds.arr.push_back(o);
}

void OutInbound(const Json& in, OutCtx* c) {
  const Json* ib = in.Get("inbound");
  Json tun = Obj();
  Put(&tun, "type", Str("tun"));
  Put(&tun, "tag", Str("tun-in"));
  if (ib == 0 || ib->type != Json::kObject) {
    Put(&tun, "interface_name", Str("pcli0"));
    c->inbounds.arr.push_back(tun);
    return;
  }
  const std::string name = Text(*ib, "name");
  Put(&tun, "interface_name", Str(name.empty() ? "pcli0" : name));
  const std::string addr = Text(*ib, "address");
  std::vector<std::string> tun_addrs(1, addr.empty() ? "10.8.0.2/24" : addr);
  const std::string addr6 = Text(*ib, "inet6_address");
  if (!addr6.empty()) {
    tun_addrs.push_back(addr6);
  }
  Put(&tun, "address", StrArr(tun_addrs));
  if (!Text(*ib, "mtu").empty() && Text(*ib, "mtu") != "0") {
    Put(&tun, "mtu", NumText(Text(*ib, "mtu")));
  }
  Put(&tun, "stack", Str(Text(*ib, "stack") == "system" ? "system" : "gvisor"));
  const std::string udp_timeout = Text(*ib, "udp_timeout");
  if (!udp_timeout.empty()) {
    const bool bare = udp_timeout.find_first_not_of("0123456789") == std::string::npos;
    Put(&tun, "udp_timeout", Str(bare ? udp_timeout + "s" : udp_timeout));
  }
  c->inbounds.arr.push_back(tun);
  const char* const pcli_only[] = {"workers",       "max_conn",        "max_udp",
                                   "netstack_pool", "netstack_conn",   "netstack_busy_rwnd",
                                   "tcp_congestion", "multi_queue",    "debug_listen",
                                   "udp_mapping",   "udp_filtering",   "udp_nat_max",
                                   "mixed_max_conn", "mixed_extra"};
  for (std::size_t i = 0; i < sizeof(pcli_only) / sizeof(pcli_only[0]); ++i) {
    if (ib->Get(pcli_only[i]) != 0) {
      Warn(c, std::string("inbound.") + pcli_only[i] + " is pcli-only, not exported");
    }
  }
  if (!Text(*ib, "mixed_listen").empty()) {
    ListenInbound("mixed", "mixed-in", Text(*ib, "mixed_listen"), "127.0.0.1", c);
  } else if (!Text(*ib, "mixed_listen_port").empty()) {
    ListenInbound("mixed", "mixed-in", Text(*ib, "mixed_listen_port"), "127.0.0.1", c);
  }
}

// ---------- outbounds ----------

void OutTls(const Json& ob, const std::string& type, Json* o) {
  const bool always = type == "hysteria2" || type == "tuic" || type == "anytls";
  if (!always && !Flag(ob, "tls", false) && ob.Get("reality") == 0) {
    return;
  }
  Json tls = Obj();
  Put(&tls, "enabled", Bool(true));
  PutStr(&tls, "server_name", Text(ob, "sni"));
  if (Flag(ob, "insecure", false)) {
    Put(&tls, "insecure", Bool(true));
  }
  if (!Text(ob, "alpn").empty()) {
    Put(&tls, "alpn", StrArr(std::vector<std::string>(1, Text(ob, "alpn"))));
  }
  PutStr(&tls, "certificate_path", Text(ob, "ca"));
  std::string fp;
  const Json* utls = ob.Get("utls");
  if (utls != 0 && utls->type == Json::kObject) {
    fp = Text(*utls, "fingerprint");
  }
  const Json* reality = ob.Get("reality");
  if (reality != 0 && reality->type == Json::kObject) {
    if (fp.empty()) {
      fp = Text(*reality, "fingerprint");
    }
    if (fp.empty()) {
      fp = "chrome";  // sing-box 的 REALITY 客户端必须带 uTLS
    }
    Json r = Obj();
    Put(&r, "enabled", Bool(true));
    std::string pbk = Text(*reality, "public_key");
    PutStr(&r, "public_key", pbk.empty() ? Text(*reality, "publicKey") : pbk);
    std::string sid = Text(*reality, "short_id");
    PutStr(&r, "short_id", sid.empty() ? Text(*reality, "shortId") : sid);
    Put(&tls, "reality", r);
  }
  if (!fp.empty()) {
    Json u = Obj();
    Put(&u, "enabled", Bool(true));
    Put(&u, "fingerprint", Str(fp));
    Put(&tls, "utls", u);
  }
  Put(o, "tls", tls);
}

/// network → transport。返回 false 表示 sing-box 没有这种传输（xhttp）。
bool OutTransport(const Json& ob, Json* o) {
  std::string net = Text(ob, "network");
  if (net.empty()) {
    net = Text(ob, "transport");
  }
  if (net.empty() || net == "tcp") {
    return true;
  }
  Json t = Obj();
  if (net == "ws" || net == "websocket") {
    Put(&t, "type", Str("ws"));
    PutStr(&t, "path", Text(ob, "path"));
    if (!Text(ob, "host").empty()) {
      Json h = Obj();
      Put(&h, "Host", Str(Text(ob, "host")));
      Put(&t, "headers", h);
    }
  } else if (net == "grpc" || net == "gun") {
    Put(&t, "type", Str("grpc"));
    Put(&t, "service_name", Str(Text(ob, "path").empty() ? "GunService" : Text(ob, "path")));
  } else {
    return false;
  }
  Put(o, "transport", t);
  return true;
}

/// "100 mbps" / "100" → 100。
long Mbps(const std::string& text) { return std::atol(text.c_str()); }

/// pcli 的 "20000-20010,443" → sing-box 的 ["20000:20010", "443:443"]。
Json HopPortsOut(const std::string& ports) {
  Json a = Arr();
  std::size_t at = 0;
  while (at < ports.size()) {
    std::size_t comma = ports.find(',', at);
    if (comma == std::string::npos) {
      comma = ports.size();
    }
    std::string item = ports.substr(at, comma - at);
    const std::size_t dash = item.find('-');
    item = dash == std::string::npos ? item + ":" + item : item.replace(dash, 1, ":");
    a.arr.push_back(Str(item));
    at = comma + 1;
  }
  return a;
}

/// 各协议自己的键。返回 false 表示 sing-box 没有对应出站。
bool OutProtocol(const Json& ob, const std::string& type, Json* o, OutCtx* c) {
  const std::string tag = Text(ob, "name");
  std::string password = Text(ob, "password");
  if (type == "vless" || type == "vmess" || type == "tuic") {
    PutStr(o, "uuid", Text(ob, "uuid").empty() ? password : Text(ob, "uuid"));
  }
  if (type == "vless") {
    PutStr(o, "flow", Text(ob, "flow"));
    PutStr(o, "packet_encoding", Text(ob, "packet_encoding"));
  } else if (type == "vmess") {
    PutStr(o, "security", Text(ob, "security"));
    const std::string aid = Text(ob, "alterId");
    Put(o, "alter_id", NumText(aid.empty() ? "0" : aid));
  } else if (type == "trojan" || type == "anytls") {
    PutStr(o, "password", password);
  } else if (type == "ss2022") {
    Put(o, "type", Str("shadowsocks"));
    PutStr(o, "method", Text(ob, "method"));
    PutStr(o, "password", password);
  } else if (type == "socks5" || type == "http") {
    Put(o, "type", Str(type == "socks5" ? "socks" : "http"));
    if (type == "socks5") {
      Put(o, "version", Str("5"));
    }
    PutStr(o, "username", Text(ob, "username"));
    PutStr(o, "password", password);
  } else if (type == "hysteria2") {
    PutStr(o, "password", password);
    const Json* obfs = ob.Get("obfs");
    if (obfs != 0 && obfs->type == Json::kObject) {
      Put(o, "obfs", *obfs);
    }
    if (Mbps(Text(ob, "up_mbps")) > 0) {
      Put(o, "up_mbps", Num(Mbps(Text(ob, "up_mbps"))));
    }
    if (Mbps(Text(ob, "down_mbps")) > 0) {
      Put(o, "down_mbps", Num(Mbps(Text(ob, "down_mbps"))));
    }
    if (!Text(ob, "ports").empty()) {
      Put(o, "server_ports", HopPortsOut(Text(ob, "ports")));
    }
  } else if (type == "tuic") {
    PutStr(o, "password", password);
    PutStr(o, "congestion_control", Text(ob, "cc"));
    std::string relay = Text(ob, "udp_relay_mode");
    PutStr(o, "udp_relay_mode", relay.empty() ? Text(ob, "method") : relay);
  } else if (type == "hysteria2mesh") {
    Warn(c, "outbound " + tag + ": hysteria2mesh is pcli-only, not exported");
    return false;
  } else if (type == "hy2meshlite") {
    Warn(c, "outbound " + tag + ": hy2meshlite is pcli-only, not exported");
    return false;
  } else if (type == "tcpmesh") {
    Warn(c, "outbound " + tag + ": tcpmesh is pcli-only, not exported");
    return false;
  } else {
    Warn(c, "outbound " + tag + ": type " + type + " has no sing-box equivalent, not exported");
    return false;
  }
  if (Text(ob, "cc") == "brutal" || ob.Get("mpquic") != 0 || ob.Get("conns") != 0) {
    Warn(c, "outbound " + tag + ": cc brutal / mpquic / conns are pcli-only, not exported");
  }
  return true;
}

void OutWireguard(const Json& ob, OutCtx* c) {
  const std::string tag = Text(ob, "name");
  if (!Text(ob, "wg_conf").empty()) {
    Warn(c, "wireguard " + tag + ": wg_conf file form cannot be exported, write the keys inline");
    return;
  }
  Json e = Obj();
  Put(&e, "type", Str("wireguard"));
  Put(&e, "tag", Str(tag));
  Put(&e, "address", StrArr(List(ob, "local_address")));
  PutStr(&e, "private_key", Text(ob, "private_key"));
  if (!Text(ob, "mtu").empty()) {
    Put(&e, "mtu", NumText(Text(ob, "mtu")));
  }
  Json peer = Obj();
  PutStr(&peer, "address", Text(ob, "server"));
  if (!Text(ob, "port").empty()) {
    Put(&peer, "port", NumText(Text(ob, "port")));
  }
  PutStr(&peer, "public_key", Text(ob, "peer_public_key"));
  PutStr(&peer, "pre_shared_key", Text(ob, "pre_shared_key"));
  const std::vector<std::string> allowed = List(ob, "allowed_ips");
  Put(&peer, "allowed_ips", StrArr(allowed));
  if (!Text(ob, "persistent_keepalive").empty()) {
    Put(&peer, "persistent_keepalive_interval", NumText(Text(ob, "persistent_keepalive")));
  }
  Json peers = Arr();
  peers.arr.push_back(peer);
  Put(&e, "peers", peers);
  c->endpoints.arr.push_back(e);
  c->tags.push_back(tag);
  // pcli 缺省按 allowed_ips 自动加规则；sing-box 要显式写。
  if (Flag(ob, "route_allowed_ips", true) && !allowed.empty()) {
    Json r = Obj();
    std::vector<std::string> v4;
    for (std::size_t i = 0; i < allowed.size(); ++i) {
      if (IsCidr4(allowed[i]) && allowed[i] != "0.0.0.0/0") {
        v4.push_back(allowed[i]);
      }
    }
    if (!v4.empty()) {
      Put(&r, "ip_cidr", StrArr(v4));
      Put(&r, "outbound", Str(tag));
      c->wg_rules.arr.push_back(r);
    }
  }
}

void OutGroup(const Json& ob, const std::string& type, OutCtx* c, Json* o) {
  *o = Obj();
  Put(o, "type", Str(type));
  Put(o, "tag", Str(Text(ob, "name")));
  Put(o, "outbounds", StrArr(List(ob, "outbounds")));
  PutStr(o, "default", Text(ob, "default"));
  if (type == "urltest") {
    PutStr(o, "url", Text(ob, "url"));
    std::string iv = Text(ob, "interval");
    if (!iv.empty()) {
      const bool bare = iv.find_first_not_of("0123456789") == std::string::npos;
      Put(o, "interval", Str(bare ? iv + "s" : iv));
    }
    if (!Text(ob, "tolerance").empty()) {
      Put(o, "tolerance", Num(std::atol(Text(ob, "tolerance").c_str())));
    }
  }
  if (type == "balancer") {
    const Json* st = ob.Get("strategy");
    if (st != 0) {
      Put(o, "strategy", *st);
    }
    PutStr(o, "fallback", Text(ob, "fallback"));
    const Json* sel = ob.Get("selector");
    if (sel != 0) {
      Put(o, "selector", *sel);
    }
    Warn(c, "outbound " + Text(ob, "name") +
                ": balancer is pcli/xray (not stock sing-box)");
  }
  (void)c;
}

void OutOutbound(const Json& ob, OutCtx* c) {
  const std::string tag = Text(ob, "name");
  const std::string type = Text(ob, "type");
  if (type == "reject") {
    c->rejects.push_back(tag);
    return;
  }
  if (type == "wireguard") {
    OutWireguard(ob, c);
    return;
  }
  Json o = Obj();
  if (type == "direct") {
    Put(&o, "type", Str("direct"));
    Put(&o, "tag", Str(tag));
  } else if (type == "selector" || type == "urltest" || type == "balancer") {
    OutGroup(ob, type, c, &o);
  } else {
    Put(&o, "type", Str(type));
    Put(&o, "tag", Str(tag));
    PutStr(&o, "server", Text(ob, "server"));
    if (!Text(ob, "port").empty()) {
      Put(&o, "server_port", NumText(Text(ob, "port")));
    }
    PutStr(&o, "detour", Text(ob, "detour"));
    if (!OutProtocol(ob, type, &o, c)) {
      return;
    }
    OutTls(ob, type, &o);
    if (!OutTransport(ob, &o)) {
      Warn(c, "outbound " + tag + ": transport " + Text(ob, "network") +
                  " has no sing-box equivalent, not exported");
      return;
    }
  }
  c->outbounds.arr.push_back(o);
  c->tags.push_back(tag);
}

/// 组成员里去掉没输出的（reject、xhttp、trusttunnel 等）。
void FixGroups(OutCtx* c) {
  for (std::size_t i = 0; i < c->outbounds.arr.size(); ++i) {
    Json& o = c->outbounds.arr[i];
    const Json* members = o.Get("outbounds");
    if (members == 0) {
      continue;
    }
    std::vector<std::string> keep;
    const std::vector<std::string> all = List(o, "outbounds");
    for (std::size_t m = 0; m < all.size(); ++m) {
      if (Has(c->tags, all[m])) {
        keep.push_back(all[m]);
      } else {
        Warn(c, "group " + Text(o, "tag") + ": member " + all[m] + " not exported, dropped");
      }
    }
    Put(&o, "outbounds", StrArr(keep));
    if (!Text(o, "default").empty() && !Has(keep, Text(o, "default"))) {
      Erase(&o, "default");
    }
  }
}

// ---------- route / rule sets / dns ----------

/// MapDnsServer 同一张表：china 系的名字归 china，其余 remote。
std::string DnsRole(const std::string& tag) {
  if (tag.empty() || tag == "china" || tag == "china-dns" || tag == "node-dns" ||
      tag == "system-dns") {
    return "china";
  }
  return "remote";
}

/// pcli 规则 → sing-box 规则。MATCH 不带条件时返回 false（由调用方改成 route.final）。
bool OutRule(const Json& r, OutCtx* c, Json* o) {
  *o = Obj();
  const std::string type = Text(r, "type");
  const std::string value = Text(r, "value");
  const std::vector<std::string> sets = List(r, "rule_set");
  if (!sets.empty()) {
    Put(o, "rule_set", StrArr(sets));
  } else if (type == "IP-CIDR") {
    Put(o, "ip_cidr", StrArr(std::vector<std::string>(1, value)));
  } else if (type == "DOMAIN") {
    Put(o, "domain", StrArr(std::vector<std::string>(1, value)));
  } else if (type == "DOMAIN-SUFFIX") {
    Put(o, "domain_suffix", StrArr(std::vector<std::string>(1, value)));
  }
  const char* const conds[] = {"port",          "port_range",        "source_ip_cidr",
                               "source_port",   "source_port_range", "source_ip_is_private",
                               "network",       "protocol"};
  for (std::size_t i = 0; i < sizeof(conds) / sizeof(conds[0]); ++i) {
    const Json* v = r.Get(conds[i]);
    if (v != 0) {
      Put(o, conds[i], *v);
    }
  }
  if (o->obj.empty()) {
    return false;
  }
  const std::string outbound = Text(r, "outbound");
  if (Has(c->rejects, outbound)) {
    Put(o, "action", Str("reject"));
  } else if (Has(c->tags, outbound)) {
    Put(o, "outbound", Str(outbound));
  } else {
    Warn(c, "rule to " + outbound + " dropped (that outbound is not exported)");
    o->obj.clear();
    o->type = Json::kNull;
  }
  return true;
}

Json OutRuleSet(const Json& rs) {
  Json o = Obj();
  const std::string type = Text(rs, "type");
  Put(&o, "tag", Str(Text(rs, "tag")));
  if (type == "inline") {
    Put(&o, "type", Str("inline"));
    Json rule = Obj();
    const Json* list = rs.Get("rules");
    for (std::size_t i = 0; list != 0 && list->type == Json::kArray && i < list->arr.size(); ++i) {
      std::string t = Text(list->arr[i], "type");
      if (t == "DOMAIN") {
        t = "domain";
      } else if (t == "DOMAIN-SUFFIX") {
        t = "domain_suffix";
      } else if (t == "DOMAIN-KEYWORD") {
        t = "domain_keyword";
      } else if (t == "IP-CIDR") {
        t = "ip_cidr";
      }
      std::vector<std::string> v = List(rule, t);
      v.push_back(Text(list->arr[i], "value"));
      Put(&rule, t, StrArr(v));
    }
    Json rules = Arr();
    rules.arr.push_back(rule);
    Put(&o, "rules", rules);
    return o;
  }
  std::string path = Text(rs, "path");
  if (path.empty()) {
    path = "resources/" + Text(rs, "tag") + ".srs";
  }
  Put(&o, "type", Str("local"));
  Put(&o, "format", Str("binary"));
  Put(&o, "path", Str(path));
  return o;
}

void OutRoute(const Json& in, OutCtx* c, Json* route) {
  const Json* r = in.Get("route");
  Json rules = Arr();
  const bool sniff = r != 0 && Flag(*r, "sniff", false);
  if (sniff) {
    Json s = Obj();
    Put(&s, "action", Str("sniff"));
    rules.arr.push_back(s);
    if (Flag(*r, "sniff_override_destination", true)) {
      Warn(c, "route.sniff_override_destination has no sing-box rule-action equivalent; "
              "sing-box matches the sniffed domain but keeps the original destination");
    }
  }
  if ((r != 0 && Flag(*r, "block_quic", false)) || Flag(in, "block_quic", false)) {
    Json q = Obj();
    Put(&q, "network", Str("udp"));
    Put(&q, "port", Num(443));
    Put(&q, "action", Str("reject"));
    rules.arr.push_back(q);
    Warn(c, "block_quic exported as reject udp/443 for all outbounds (pcli only blocks proxied QUIC)");
  }
  if (!c->inbounds.arr.empty() && Text(c->inbounds.arr.back(), "tag") == "dns-in") {
    Json h = Obj();
    Put(&h, "inbound", StrArr(std::vector<std::string>(1, "dns-in")));
    Put(&h, "action", Str("hijack-dns"));
    rules.arr.push_back(h);
  }
  rules.arr.insert(rules.arr.end(), c->wg_rules.arr.begin(), c->wg_rules.arr.end());
  std::string final_tag = r != 0 ? Text(*r, "final") : std::string();
  const Json* list = in.Get("rules");
  for (std::size_t i = 0; list != 0 && list->type == Json::kArray && i < list->arr.size(); ++i) {
    Json o;
    if (OutRule(list->arr[i], c, &o)) {
      if (o.type == Json::kObject) {
        rules.arr.push_back(o);
      }
      continue;
    }
    // 无条件的 MATCH：后面的规则永远到不了，就是 route.final。
    final_tag = Text(list->arr[i], "outbound");
    if (i + 1 < list->arr.size()) {
      Warn(c, "rules after an unconditional MATCH are unreachable, not exported");
    }
    break;
  }
  if (final_tag.empty()) {
    const Json* obs = in.Get("outbounds");
    if (obs != 0 && obs->type == Json::kArray && !obs->arr.empty()) {
      final_tag = Text(obs->arr[0], "name");
    }
  }
  Put(route, "rules", rules);
  const Json* sets = r != 0 ? r->Get("rule_set") : 0;
  if (sets == 0) {
    sets = in.Get("rule_set");
  }
  if (sets != 0 && sets->type == Json::kArray && !sets->arr.empty()) {
    Json out = Arr();
    for (std::size_t i = 0; i < sets->arr.size(); ++i) {
      out.arr.push_back(OutRuleSet(sets->arr[i]));
    }
    Put(route, "rule_set", out);
  }
  if (!final_tag.empty() && !Has(c->tags, final_tag)) {
    const std::string fallback = c->tags.empty() ? std::string() : c->tags[0];
    Warn(c, "route.final " + final_tag + " is not exported, using " +
                (fallback.empty() ? std::string("none") : fallback));
    final_tag = fallback;
  }
  PutStr(route, "final", final_tag);
  Put(route, "default_domain_resolver", Str("china"));
}

/// 一个 pcli DNS 地址 → sing-box 新式 server。sing-box 一个 server 只有一个地址。
Json OutDnsServer(const std::string& tag, const std::string& addr, const std::string& detour,
                  OutCtx* c) {
  Json s = Obj();
  Put(&s, "tag", Str(tag));
  DnsUpstream up;
  std::string err;
  if (!ParseDnsUpstream(addr, &up, &err)) {
    Warn(c, "dns server " + tag + " " + addr + ": " + err);
    Put(&s, "type", Str("udp"));
    Put(&s, "server", Str(tag == "china" ? "223.5.5.5" : "8.8.8.8"));
    if (!detour.empty()) {
      Put(&s, "detour", Str(detour));
    }
    return s;
  }
  Put(&s, "type", Str(DnsKindName(up.kind)));
  Put(&s, "server", Str(up.ip_text));
  const std::uint16_t def = up.kind == DnsUpstream::kTls ? 853 : up.kind == DnsUpstream::kHttps ? 443 : 53;
  if (up.port != def) {
    Put(&s, "server_port", Num(up.port));
  }
  if (up.kind == DnsUpstream::kHttps && up.path != "/dns-query") {
    Put(&s, "path", Str(up.path));
  }
  if (!up.name.empty()) {
    Json tls = Obj();
    Put(&tls, "enabled", Bool(true));
    Put(&tls, "server_name", Str(up.name));
    Put(&s, "tls", tls);
  }
  if (!detour.empty()) {
    Put(&s, "detour", Str(detour));
  }
  return s;
}

/// dns.china / dns.remote / dns.servers → sing-box servers（remote 在前）。
void OutDnsServers(const Json* d, OutCtx* c, Json* servers, std::vector<std::string>* tags) {
  struct Item {
    std::string tag;
    std::vector<std::string> addrs;
    std::string detour;
  };
  std::vector<Item> list;
  const char* const legacy[] = {"remote", "china"};
  const char* const defs[] = {"8.8.8.8", "223.5.5.5"};
  for (int i = 0; i < 2; ++i) {
    Item it;
    it.tag = legacy[i];
    if (d != 0 && d->Get(legacy[i]) != 0) {
      it.addrs = List(*d, legacy[i]);
    }
    if (it.addrs.empty()) {
      it.addrs.push_back(defs[i]);
    }
    list.push_back(it);
  }
  const Json* sv = d != 0 ? d->Get("servers") : 0;
  for (std::size_t i = 0; sv != 0 && sv->type == Json::kArray && i < sv->arr.size(); ++i) {
    const std::string tag = Text(sv->arr[i], "tag");
    const std::vector<std::string> addrs = List(sv->arr[i], "address");
    if (tag.empty() || addrs.empty()) {
      continue;
    }
    const std::string detour = Text(sv->arr[i], "detour");
    bool replaced = false;
    for (std::size_t k = 0; k < list.size(); ++k) {
      if (list[k].tag == tag) {
        list[k].addrs = addrs;
        list[k].detour = detour;
        replaced = true;
      }
    }
    if (!replaced) {
      Item it;
      it.tag = tag;
      it.addrs = addrs;
      it.detour = detour;
      list.push_back(it);
    }
  }
  for (std::size_t k = 0; k < list.size(); ++k) {
    if (list[k].addrs.size() > 1) {
      Warn(c, "dns server " + list[k].tag + ": only the first address is exported");
    }
    servers->arr.push_back(OutDnsServer(list[k].tag, list[k].addrs[0], list[k].detour, c));
    tags->push_back(list[k].tag);
  }
}

void OutDns(const Json& in, OutCtx* c, Json* dns) {
  const Json* d = in.Get("dns");
  const std::string mode = d != 0 ? Text(*d, "mode") : std::string();
  Json servers = Arr();
  if (mode == "system") {
    Json s = Obj();
    Put(&s, "type", Str("local"));
    Put(&s, "tag", Str("china"));
    servers.arr.push_back(s);
    Put(dns, "servers", servers);
    Put(dns, "final", Str("china"));
    return;
  }
  std::vector<std::string> tags;
  OutDnsServers(d, c, &servers, &tags);
  Put(dns, "servers", servers);
  Json rules = Arr();
  const Json* list = d != 0 ? d->Get("rules") : 0;
  for (std::size_t i = 0; list != 0 && list->type == Json::kArray && i < list->arr.size(); ++i) {
    const Json& r = list->arr[i];
    Json o = Obj();
    if (r.Get("query_type") != 0) {
      Put(&o, "query_type", *r.Get("query_type"));
      Put(&o, "action", Str("reject"));
      rules.arr.push_back(o);
      continue;
    }
    if (r.Get("rule_set") != 0) {
      Put(&o, "rule_set", StrArr(List(r, "rule_set")));
    } else if (r.Get("domain") != 0) {
      Put(&o, "domain", StrArr(List(r, "domain")));
    } else {
      Warn(c, "dns rule without rule_set / domain not exported");
      continue;
    }
    if (Flag(r, "invert", false)) {
      Put(&o, "invert", Bool(true));
    }
    const std::string server = Text(r, "server");
    Put(&o, "server", Str(Has(tags, server) ? server : DnsRole(server)));
    rules.arr.push_back(o);
  }
  if (!rules.arr.empty()) {
    Put(dns, "rules", rules);
  }
  const std::string final_tag = d != 0 ? Text(*d, "final") : std::string();
  Put(dns, "final", Str(final_tag.empty() ? "remote"
                                           : Has(tags, final_tag) ? final_tag : DnsRole(final_tag)));
  if (d != 0 && !Text(*d, "listen").empty()) {
    ListenInbound("direct", "dns-in", Text(*d, "listen"), "0.0.0.0", c);
  } else if (d != 0 && !Text(*d, "listen_port").empty()) {
    ListenInbound("direct", "dns-in", Text(*d, "listen_port"), "0.0.0.0", c);
  }
  if (d != 0 && !Flag(*d, "ipv6", false)) {
    Put(dns, "strategy", Str("ipv4_only"));
  }
  if (d != 0 && Flag(*d, "fake_ip", false)) {
    Json fi = Obj();
    Put(&fi, "enabled", Bool(true));
    std::string range = Text(*d, "fake_ip_range");
    if (range.empty()) {
      range = "198.18.0.0/15";
    }
    Put(&fi, "inet4_range", Str(range));
    if (Flag(*d, "ipv6", false)) {
      std::string r6 = Text(*d, "fake_ip_range6");
      Put(&fi, "inet6_range", Str(r6.empty() ? std::string("fc00::/18") : r6));
    }
    Put(dns, "fakeip", fi);
  }
  if (d != 0) {
    const std::string ud = Text(*d, "unknown_domain");
    if (!ud.empty() && ud != "proxy") {
      Put(dns, "unknown_domain", Str(ud));
    }
  }
}

void OutExperimental(const Json& in, OutCtx* c, Json* out) {
  const Json* exp = in.Get("experimental");
  if (exp == 0 || exp->type != Json::kObject) {
    return;
  }
  Json o = Obj();
  const Json* clash = exp->Get("clash_api");
  if (clash != 0 && clash->type == Json::kObject) {
    Json cl = *clash;
    if (cl.Get("route_explain_command") != 0) {
      Erase(&cl, "route_explain_command");
    }
    if (cl.Get("geo_update_command") != 0) {
      Erase(&cl, "geo_update_command");
      Warn(c, "clash_api.geo_update_command is pcli-only, not exported");
    }
    Put(&o, "clash_api", cl);
  }
  const Json* v2 = exp->Get("v2ray_api");
  if (v2 != 0 && v2->type == Json::kObject) {
    Put(&o, "v2ray_api", *v2);
  }
  if (!o.obj.empty()) {
    Put(out, "experimental", o);
  }
}

}  // namespace

bool ToSingbox(const Json& in, Json* out, std::vector<std::string>* warns) {
  if (in.type != Json::kObject || out == 0 || warns == 0) {
    return false;
  }
  OutCtx c;
  c.warns = warns;
  *out = Obj();
  const Json* log = in.Get("log");
  std::string level = log != 0 && log->type == Json::kObject ? Text(*log, "level") : Text(in, "log");
  if (!level.empty()) {
    Json l = Obj();
    Put(&l, "level", Str(level));
    Put(out, "log", l);
  }
  OutInbound(in, &c);
  const Json* obs = in.Get("outbounds");
  for (std::size_t i = 0; obs != 0 && obs->type == Json::kArray && i < obs->arr.size(); ++i) {
    OutOutbound(obs->arr[i], &c);
  }
  FixGroups(&c);
  Json dns = Obj();
  OutDns(in, &c, &dns);
  Json route = Obj();
  OutRoute(in, &c, &route);
  Put(out, "dns", dns);
  Put(out, "inbounds", c.inbounds);
  Put(out, "outbounds", c.outbounds);
  if (!c.endpoints.arr.empty()) {
    Put(out, "endpoints", c.endpoints);
  }
  Put(out, "route", route);
  OutExperimental(in, &c, out);
  const Json* observatory = in.Get("observatory");
  if (observatory != 0 && observatory->type == Json::kObject) {
    Put(out, "observatory", *observatory);
    Warn(&c, "observatory is pcli/xray (not stock sing-box)");
  }
  const Json* burst = in.Get("burstObservatory");
  if (burst == 0) {
    burst = in.Get("burst_observatory");
  }
  if (burst != 0 && burst->type == Json::kObject) {
    Put(out, "burstObservatory", *burst);
    Warn(&c, "burstObservatory is pcli/xray (not stock sing-box)");
  }
  return true;
}

}  // namespace singbox
}  // namespace route
}  // namespace pcli
