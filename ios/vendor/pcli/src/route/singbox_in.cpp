// sing-box 客户端配置 → pcli 原生配置（JSON 树）。只翻译 pcli 能做到的部分，其余写进 warns。
#include "pcli/route/singbox.hpp"

#include "singbox_in.hpp"

#include <cstdlib>
#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace singbox {

namespace in {

using namespace util;

const char* const kPrivate4[6] = {"10.0.0.0/8",  "172.16.0.0/12",  "192.168.0.0/16",
                                  "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"};

bool Contains(const std::vector<std::string>& v, const std::string& s) {
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i] == s) {
      return true;
    }
  }
  return false;
}

Json RejectOut(const std::string& tag) {
  Json o = Obj();
  Put(&o, "name", Str(tag));
  Put(&o, "type", Str("reject"));
  return o;
}

namespace {

/// sing-box 时长（"3m"、"1m30s"、"500ms"、"1h" 或纯数字秒）→ 秒，至少 1。失败返回 0。
long DurationSec(const std::string& text) {
  if (text.empty()) {
    return 0;
  }
  double total = 0;
  std::size_t i = 0;
  while (i < text.size()) {
    std::size_t j = i;
    while (j < text.size() && ((text[j] >= '0' && text[j] <= '9') || text[j] == '.')) {
      ++j;
    }
    if (j == i) {
      return 0;
    }
    const double v = std::atof(text.substr(i, j - i).c_str());
    std::size_t k = j;
    while (k < text.size() && text[k] >= 'a' && text[k] <= 'z') {
      ++k;
    }
    const std::string unit = text.substr(j, k - j);
    if (unit.empty() || unit == "s") {
      total += v;
    } else if (unit == "ms") {
      total += v / 1000;
    } else if (unit == "m") {
      total += v * 60;
    } else if (unit == "h") {
      total += v * 3600;
    } else {
      return 0;
    }
    i = k;
  }
  const long sec = static_cast<long>(total + 0.999);
  return sec < 1 ? 1 : sec;
}

// ---------- log / inbounds ----------

}  // namespace

void MapLog(const Json& in, Json* out) {
  const Json* log = in.Get("log");
  if (log == 0 || log->type != Json::kObject) {
    return;
  }
  std::string level = Text(*log, "level");
  if (level == "trace") {
    level = "debug";
  } else if (level == "fatal" || level == "panic") {
    level = "error";
  }
  if (!level.empty()) {
    Json l = Obj();
    Put(&l, "level", Str(level));
    Put(out, "log", l);
  }
}

namespace {


std::string ListenAddr(const Json& item, InCtx* c, const std::string& tag) {
  std::string host = Text(item, "listen");
  const std::string port = Text(item, "listen_port");
  if (port.empty()) {
    return std::string();
  }
  if (host.empty() || host == "::" || host == "0.0.0.0") {
    host = "0.0.0.0";
  } else if (!IsIpv4(host)) {
    Warn(c, "inbound " + tag + ": listen " + host + " is not IPv4, using 0.0.0.0");
    host = "0.0.0.0";
  }
  return host + ":" + port;
}

void MapTun(const Json& item, InCtx* c) {
  Put(&c->inbound, "type", Str("tun"));
  PutStr(&c->inbound, "name", Text(item, "interface_name"));
  std::vector<std::string> addr = List(item, "address");
  const std::vector<std::string> old = List(item, "inet4_address");
  addr.insert(addr.end(), old.begin(), old.end());
  for (std::size_t i = 0; i < addr.size(); ++i) {
    if (IsCidr4(addr[i])) {
      Put(&c->inbound, "address", Str(addr[i]));
      break;
    }
  }
  // IPv6 二期：tun 的 v6 地址（address 里带冒号的那条，或旧写法 inet6_address）。
  std::vector<std::string> addr6 = List(item, "inet6_address");
  addr6.insert(addr6.begin(), addr.begin(), addr.end());
  for (std::size_t i = 0; i < addr6.size(); ++i) {
    if (addr6[i].find(':') != std::string::npos && addr6[i].find('/') != std::string::npos) {
      Put(&c->inbound, "inet6_address", Str(addr6[i]));
      break;
    }
  }
  const std::string stack = Text(item, "stack");
  Put(&c->inbound, "stack", Str(stack == "system" ? "system" : "netstack"));
  const std::string mtu = Text(item, "mtu");
  if (!mtu.empty() && std::atoi(mtu.c_str()) >= 576) {
    Put(&c->inbound, "mtu", NumText(mtu));
  }
  if (Flag(item, "sniff", false)) {
    Put(&c->route, "sniff", Bool(true));
  }
  if (item.Get("sniff_override_destination") != 0) {
    Put(&c->route, "sniff_override_destination",
        Bool(Flag(item, "sniff_override_destination", false)));
  }
  if (Flag(item, "auto_route", false)) {
    Warn(c, "inbound tun: auto_route ignored (pcli only brings up the TUN; routing is the host's)");
  }
}

}  // namespace

void MapInbounds(const Json& in, InCtx* c) {
  const Json* ins = in.Get("inbounds");
  if (ins == 0 || ins->type != Json::kArray) {
    return;
  }
  bool have_mixed = false;
  for (std::size_t i = 0; i < ins->arr.size(); ++i) {
    const Json& item = ins->arr[i];
    const std::string type = Text(item, "type");
    const std::string tag = Text(item, "tag");
    if (type == "tun") {
      MapTun(item, c);
    } else if (type == "mixed" || type == "socks" || type == "http") {
      const std::string addr = ListenAddr(item, c, tag);
      if (have_mixed || addr.empty()) {
        Warn(c, "inbound " + tag + ": only the first mixed/socks/http inbound is used");
        continue;
      }
      have_mixed = true;
      Put(&c->inbound, "mixed_listen", Str(addr));
      if (item.Get("users") != 0) {
        Warn(c, "inbound " + tag + ": users ignored (pcli mixed inbound has no auth)");
      }
      if (Flag(item, "sniff", false)) {
        Put(&c->route, "sniff", Bool(true));
      }
    } else if (type == "direct") {
      c->direct_in.push_back(std::make_pair(tag, ListenAddr(item, c, tag)));
    } else {
      Warn(c, "inbound " + tag + ": type " + type + " not supported, ignored");
    }
  }
}

namespace {


// ---------- outbounds ----------

/// tls 对象 → pcli 扁平键（tls / sni / insecure / alpn / ca / utls / reality）。
void MapTls(const Json& item, Json* o, InCtx* c, const std::string& tag) {
  const Json* tls = item.Get("tls");
  if (tls == 0 || tls->type != Json::kObject || !Flag(*tls, "enabled", false)) {
    return;
  }
  Put(o, "tls", Bool(true));
  PutStr(o, "sni", Text(*tls, "server_name"));
  if (Flag(*tls, "insecure", false)) {
    Put(o, "insecure", Bool(true));
  }
  const std::vector<std::string> alpn = List(*tls, "alpn");
  if (!alpn.empty()) {
    Put(o, "alpn", Str(alpn[0]));
  }
  PutStr(o, "ca", Text(*tls, "certificate_path"));
  const Json* utls = tls->Get("utls");
  if (utls != 0 && utls->type == Json::kObject && Flag(*utls, "enabled", false)) {
    Json u = Obj();
    Put(&u, "enabled", Bool(true));
    PutStr(&u, "fingerprint", Text(*utls, "fingerprint"));
    Put(o, "utls", u);
  }
  const Json* reality = tls->Get("reality");
  if (reality != 0 && reality->type == Json::kObject && Flag(*reality, "enabled", false)) {
    Json r = Obj();
    Put(&r, "enabled", Bool(true));
    PutStr(&r, "public_key", Text(*reality, "public_key"));
    PutStr(&r, "short_id", Text(*reality, "short_id"));
    Put(o, "reality", r);
  }
  const Json* ech = tls->Get("ech");
  if (ech != 0 && ech->type == Json::kObject && Flag(*ech, "enabled", false)) {
    Warn(c, "outbound " + tag + ": tls.ech ignored");
  }
  if (tls->Get("certificate") != 0) {
    Warn(c, "outbound " + tag + ": inline tls.certificate ignored (use certificate_path)");
  }
}

/// transport 对象 → network/path/host。返回 false 表示 pcli 不支持这种传输。
bool MapTransport(const Json& item, Json* o, InCtx* c, const std::string& tag) {
  const Json* tr = item.Get("transport");
  if (tr == 0 || tr->type != Json::kObject) {
    return true;
  }
  const std::string type = Text(*tr, "type");
  if (type == "ws") {
    Put(o, "network", Str("ws"));
    PutStr(o, "path", Text(*tr, "path"));
    const Json* headers = tr->Get("headers");
    if (headers != 0 && headers->type == Json::kObject) {
      std::vector<std::string> host = List(*headers, "Host");
      if (host.empty()) {
        host = List(*headers, "host");
      }
      if (!host.empty()) {
        Put(o, "host", Str(host[0]));
      }
    }
    if (tr->Get("max_early_data") != 0) {
      Warn(c, "outbound " + tag + ": ws early data ignored");
    }
    return true;
  }
  if (type == "grpc") {
    Put(o, "network", Str("grpc"));
    PutStr(o, "path", Text(*tr, "service_name"));
    return true;
  }
  Warn(c, "outbound " + tag + ": transport " + type + " not supported, outbound becomes reject");
  return false;
}

void WarnCommon(const Json& item, InCtx* c, const std::string& tag) {
  const Json* mux = item.Get("multiplex");
  if (mux != 0 && mux->type == Json::kObject && Flag(*mux, "enabled", false)) {
    Warn(c, "outbound " + tag + ": multiplex ignored");
  }
  if (Flag(item, "udp_over_tcp", false) ||
      (item.Get("udp_over_tcp") != 0 && item.Get("udp_over_tcp")->type == Json::kObject)) {
    Warn(c, "outbound " + tag + ": udp_over_tcp ignored");
  }
}

/// "20000:30000" 列表 → pcli 的 "20000-30000,443"。
std::string HopPorts(const Json& item) {
  const std::vector<std::string> ports = List(item, "server_ports");
  std::string out;
  for (std::size_t i = 0; i < ports.size(); ++i) {
    std::string p = ports[i];
    const std::size_t colon = p.find(':');
    if (colon != std::string::npos) {
      p[colon] = '-';
    }
    out += out.empty() ? p : "," + p;
  }
  return out;
}

/// 有服务器的代理出站。返回 false 表示该出站只能当 reject。
bool MapProxyFields(const Json& item, const std::string& type, Json* o, InCtx* c) {
  const std::string tag = Text(item, "tag");
  if (type == "vless") {
    PutStr(o, "uuid", Text(item, "uuid"));
    PutStr(o, "flow", Text(item, "flow"));
    const std::string pe = Text(item, "packet_encoding");
    if (pe == "xudp") {
      PutStr(o, "packet_encoding", pe);
    } else if (!pe.empty()) {
      Warn(c, "outbound " + tag + ": packet_encoding " + pe + " ignored");
    }
  } else if (type == "vmess") {
    PutStr(o, "uuid", Text(item, "uuid"));
    PutStr(o, "security", Text(item, "security"));
    if (!Text(item, "alter_id").empty()) {
      Put(o, "alterId", NumText(Text(item, "alter_id")));
    }
  } else if (type == "trojan" || type == "anytls") {
    PutStr(o, "password", Text(item, "password"));
  } else if (type == "shadowsocks") {
    const std::string method = Text(item, "method");
    if (method.compare(0, 12, "2022-blake3-") != 0 || item.Get("plugin") != 0) {
      Warn(c, "outbound " + tag + ": shadowsocks " + method +
                  " not supported (only 2022-blake3-*, no plugin), outbound becomes reject");
      return false;
    }
    Put(o, "type", Str("ss2022"));
    PutStr(o, "method", method);
    PutStr(o, "password", Text(item, "password"));
  } else if (type == "socks" || type == "http") {
    const std::string ver = Text(item, "version");
    if (type == "socks" && !ver.empty() && ver != "5") {
      Warn(c, "outbound " + tag + ": socks version " + ver + " not supported, becomes reject");
      return false;
    }
    Put(o, "type", Str(type == "socks" ? "socks5" : "http"));
    PutStr(o, "username", Text(item, "username"));
    PutStr(o, "password", Text(item, "password"));
  } else if (type == "hysteria2") {
    PutStr(o, "password", Text(item, "password"));
    const Json* obfs = item.Get("obfs");
    if (obfs != 0 && obfs->type == Json::kObject) {
      Put(o, "obfs", *obfs);
    }
    PutStr(o, "up_mbps", Text(item, "up_mbps"));
    PutStr(o, "down_mbps", Text(item, "down_mbps"));
    PutStr(o, "ports", HopPorts(item));
  } else if (type == "tuic") {
    PutStr(o, "uuid", Text(item, "uuid"));
    PutStr(o, "password", Text(item, "password"));
    PutStr(o, "cc", Text(item, "congestion_control"));
    PutStr(o, "udp_relay_mode", Text(item, "udp_relay_mode"));
  } else {
    return false;
  }
  return true;
}

/// 旧式 wireguard 出站与 1.11 起的 endpoints[type=wireguard] 共用：peer 是对端那一层。
void MapWgPeer(const Json& peer, bool endpoint, Json* o) {
  PutStr(o, "server", Text(peer, endpoint ? "address" : "server"));
  const std::string port = Text(peer, endpoint ? "port" : "server_port");
  if (!port.empty()) {
    Put(o, "port", NumText(port));
  }
  PutStr(o, "peer_public_key", Text(peer, "public_key"));
  PutStr(o, "pre_shared_key", Text(peer, "pre_shared_key"));
  std::vector<std::string> allowed = List(peer, "allowed_ips");
  if (!allowed.empty()) {
    Put(o, "allowed_ips", StrArr(allowed));
  }
  const std::string ka = Text(peer, "persistent_keepalive_interval");
  if (!ka.empty()) {
    Put(o, "persistent_keepalive", NumText(ka));
  }
}

Json MapWireguard(const Json& item, bool endpoint, InCtx* c) {
  const std::string tag = Text(item, "tag");
  Json o = Obj();
  Put(&o, "name", Str(tag));
  Put(&o, "type", Str("wireguard"));
  Put(&o, "local_address", StrArr(List(item, endpoint ? "address" : "local_address")));
  PutStr(&o, "private_key", Text(item, "private_key"));
  const std::string mtu = Text(item, "mtu");
  if (!mtu.empty()) {
    Put(&o, "mtu", NumText(mtu));
  }
  const Json* peers = item.Get("peers");
  if (peers != 0 && peers->type == Json::kArray && !peers->arr.empty()) {
    if (peers->arr.size() > 1) {
      Warn(c, "wireguard " + tag + ": only the first peer is used");
    }
    MapWgPeer(peers->arr[0], endpoint, &o);
  } else if (!endpoint) {
    MapWgPeer(item, false, &o);
    PutStr(&o, "peer_public_key", Text(item, "peer_public_key"));
  }
  if (o.Get("allowed_ips") == 0) {
    Put(&o, "allowed_ips", StrArr(std::vector<std::string>(1, "0.0.0.0/0")));
  }
  // sing-box 只按路由规则把流量送进 wireguard，不像 pcli 缺省那样按 allowed_ips 自动加规则。
  Put(&o, "route_allowed_ips", Bool(false));
  if (item.Get("reserved") != 0) {
    Warn(c, "wireguard " + tag + ": reserved ignored");
  }
  return o;
}

Json MapGroup(const Json& item, const std::string& type, InCtx* c) {
  const std::string tag = Text(item, "tag");
  Json o = Obj();
  Put(&o, "name", Str(tag));
  Put(&o, "type", Str(type));
  Put(&o, "outbounds", StrArr(List(item, "outbounds")));
  PutStr(&o, "default", Text(item, "default"));
  if (type == "urltest") {
    const std::string url = Text(item, "url");
    PutStr(&o, "url", url);
    const long sec = DurationSec(Text(item, "interval"));
    if (sec > 0) {
      Put(&o, "interval", Num(sec));
    }
    PutStr(&o, "tolerance", Text(item, "tolerance"));
  }
  if (type == "balancer") {
    const Json* st = item.Get("strategy");
    if (st != 0) {
      Put(&o, "strategy", *st);
    }
    PutStr(&o, "fallback", Text(item, "fallback"));
    if (Text(item, "fallback").empty()) {
      PutStr(&o, "fallback", Text(item, "fallbackTag"));
    }
    const Json* sel = item.Get("selector");
    if (sel != 0) {
      Put(&o, "selector", *sel);
    }
  }
  return o;
}

/// 一个 sing-box 出站。dns 类型不输出（只记 tag），返回 false。
bool MapOutbound(const Json& item, InCtx* c, Json* o) {
  const std::string tag = Text(item, "tag");
  const std::string type = Text(item, "type");
  if (type == "dns") {
    c->dns_outs.push_back(tag);
    return false;
  }
  if (type == "direct") {
    *o = Obj();
    Put(o, "name", Str(tag));
    Put(o, "type", Str("direct"));
    if (item.Get("override_address") != 0 || item.Get("override_port") != 0) {
      Warn(c, "outbound " + tag + ": override_address/override_port ignored");
    }
    return true;
  }
  if (type == "block") {
    *o = RejectOut(tag);
    if (c->reject_tag.empty()) {
      c->reject_tag = tag;
    }
    return true;
  }
  if (type == "selector" || type == "urltest" || type == "balancer") {
    *o = MapGroup(item, type, c);
    return true;
  }
  if (type == "wireguard") {
    *o = MapWireguard(item, false, c);
    return true;
  }
  *o = Obj();
  Put(o, "name", Str(tag));
  Put(o, "type", Str(type));
  PutStr(o, "server", Text(item, "server"));
  if (!Text(item, "server_port").empty()) {
    Put(o, "port", NumText(Text(item, "server_port")));
  }
  // 链式代理：sing-box 出站的 detour 原样成原生 detour（加载时校验）。
  PutStr(o, "detour", Text(item, "detour"));
  WarnCommon(item, c, tag);
  if (!MapProxyFields(item, type, o, c)) {
    if (type != "shadowsocks" && type != "socks") {
      Warn(c, "outbound " + tag + ": type " + type + " not supported, becomes reject");
    }
    *o = RejectOut(tag);
    return true;
  }
  const std::string ptype = Text(*o, "type");
  MapTls(item, o, c, tag);
  if (ptype == "http" && Flag(*o, "tls", false)) {
    Warn(c, "outbound " + tag + ": http over tls not supported, becomes reject");
    *o = RejectOut(tag);
    return true;
  }
  if (!MapTransport(item, o, c, tag)) {
    *o = RejectOut(tag);
  }
  return true;
}

}  // namespace

void MapOutbounds(const Json& in, InCtx* c) {
  const char* const keys[] = {"outbounds", "endpoints"};
  for (int k = 0; k < 2; ++k) {
    const Json* list = in.Get(keys[k]);
    if (list == 0 || list->type != Json::kArray) {
      continue;
    }
    for (std::size_t i = 0; i < list->arr.size(); ++i) {
      const Json& item = list->arr[i];
      Json o;
      if (k == 1) {
        if (Text(item, "type") != "wireguard") {
          Warn(c, "endpoint " + Text(item, "tag") + ": type " + Text(item, "type") +
                      " not supported");
          continue;
        }
        o = MapWireguard(item, true, c);
      } else if (!MapOutbound(item, c, &o)) {
        continue;
      }
      c->outbounds.arr.push_back(o);
    }
  }
}


}  // namespace in
}  // namespace singbox
}  // namespace route
}  // namespace pcli
