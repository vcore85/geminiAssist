#include "pcli/config_diagnostics.hpp"
// 链式代理（outbound.detour）：加载校验和本机中转口。见 PLAN.md「2026-10-29 链式代理」。
#include "pcli/log.hpp"
#include "pcli/route/table.hpp"

#include "pcli/net/socket.hpp"

#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace {

/// 前置代理最多几跳（不含本节点）。
const int kMaxDetourDepth = 4;

/// 能挂 detour 的出站类型（真正去连一个服务端的代理）。
bool CanCarryDetour(const std::string& type) {
  return type == "trojan" || type == "vless" || type == "vmess" || type == "ss2022" ||
         type == "socks5" || type == "http" || type == "hysteria2" || type == "tuic" ||
         type == "anytls" || type == "trusttunnel";
}

/// 本节点的传输是 UDP（QUIC）：前置必须能转发 UDP。
bool NeedsUdpCarrier(const std::string& type) { return type == "hysteria2" || type == "tuic"; }

std::string JoinPath(const std::vector<std::string>& path, const std::string& tail) {
  std::string out;
  for (std::size_t i = 0; i < path.size(); ++i) {
    out += path[i];
    out += " -> ";
  }
  return out + tail;
}

void CloseQuiet(net::Socket fd) { net::CloseSocket(fd); }

/// 127.0.0.1 上同一端口号的 TCP 监听 + UDP 套接字。成功返回端口。
std::uint16_t BindPair(net::Socket* tcp_fd, net::Socket* udp_fd) {
  for (int attempt = 0; attempt < 16; ++attempt) {
    const net::Socket t = net::CreateSocket(AF_INET, SOCK_STREAM);
    if (t == net::kInvalidSocket) {
      return 0;
    }
    sockaddr_in a;
    std::memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    net::SockLen len = sizeof(a);
    if (::bind(t, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || ::listen(t, 128) != 0 ||
        ::getsockname(t, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
      CloseQuiet(t);
      return 0;
    }
    const net::Socket u = net::CreateSocket(AF_INET, SOCK_DGRAM);
    if (u == net::kInvalidSocket) {
      CloseQuiet(t);
      return 0;
    }
    const int buf = 4 * 1024 * 1024;
    net::SetSocketOption(u, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    net::SetSocketOption(u, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    if (::bind(u, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0) {
      *tcp_fd = t;
      *udp_fd = u;
      return ntohs(a.sin_port);
    }
    CloseQuiet(t);
    CloseQuiet(u);
  }
  return 0;
}

std::string Dotted(std::uint32_t be) {
  char buf[INET_ADDRSTRLEN];
  in_addr a;
  a.s_addr = be;
  return ::inet_ntop(AF_INET, &a, buf, sizeof(buf)) != 0 ? std::string(buf) : std::string("?");
}

}  // namespace

/// 从 name 沿 detour 往外走：目标要存在、不成环、不超深，QUIC 节点的前置要能转 UDP。
/// 组（selector / urltest / balancer）不算一跳，逐个成员检查。
bool Table::WalkDetour(const std::string& name, std::vector<std::string>* path, int depth,
                       bool need_udp) const {
  for (std::size_t i = 0; i < path->size(); ++i) {
    if ((*path)[i] == name) {
      PCLI_CONFIG_ERR << "outbound detour cycle: " << JoinPath(*path, name) << "\n";
      return false;
    }
  }
  if (depth > kMaxDetourDepth) {
    PCLI_CONFIG_ERR << "outbound detour chain too deep (max " << kMaxDetourDepth
              << "): " << JoinPath(*path, name) << "\n";
    return false;
  }
  const UrltestGroup* g = FindUrltest(name);
  if (g != 0) {
    path->push_back(name);
    for (std::size_t i = 0; i < g->members.size(); ++i) {
      if (!WalkDetour(g->members[i], path, depth, need_udp)) {
        path->pop_back();
        return false;
      }
    }
    if (!g->fallback.empty() && !WalkDetour(g->fallback, path, depth, need_udp)) {
      path->pop_back();
      return false;
    }
    path->pop_back();
    return true;
  }
  const Outbound* ob = FindOutbound(name);
  if (ob == 0) {
    PCLI_CONFIG_ERR << "outbound detour unknown: " << JoinPath(*path, name) << "\n";
    return false;
  }
  if (ob->type == "direct") {
    return true;
  }
  if (ob->type == "reject" || ob->type == "wireguard" || !CanCarryDetour(ob->type)) {
    PCLI_CONFIG_ERR << "outbound detour target " << name << " type " << ob->type
              << " cannot carry a chain: " << JoinPath(*path, name) << "\n";
    return false;
  }
  if (need_udp && ob->type == "http") {
    PCLI_CONFIG_ERR << "outbound detour " << JoinPath(*path, name)
              << ": next hop is QUIC (UDP) but " << name << " (http) has no UDP\n";
    return false;
  }
  if (ob->detour.empty()) {
    return true;
  }
  path->push_back(name);
  const bool ok = WalkDetour(ob->detour, path, depth + 1, need_udp);
  path->pop_back();
  return ok;
}

bool Table::ValidateDetours() {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    const Outbound& ob = R_.outbounds_[i];
    if (ob.detour.empty()) {
      continue;
    }
    if (!CanCarryDetour(ob.type)) {
      PCLI_CONFIG_ERR << "outbound " << ob.name << ": detour not allowed on type " << ob.type << "\n";
      return false;
    }
    if (ob.detour == ob.name) {
      PCLI_CONFIG_ERR << "outbound detour cycle: " << ob.name << " -> " << ob.name << "\n";
      return false;
    }
    if (!ob.ports.empty() || ob.mpq.server_be != 0 || !ob.mpq.ports.empty()) {
      PCLI_CONFIG_ERR << "outbound " << ob.name << ": detour with ports / mpquic not supported\n";
      return false;
    }
    std::vector<std::string> path(1, ob.name);
    if (!WalkDetour(ob.detour, &path, 1, NeedsUdpCarrier(ob.type))) {
      return false;
    }
  }
  return true;
}

std::vector<std::string> Table::DetourChain(const std::string& name) const {
  std::vector<std::string> out;
  const Outbound* ob = FindOutbound(name);
  while (ob != 0 && !ob->detour.empty() && out.size() < static_cast<std::size_t>(kMaxDetourDepth)) {
    out.push_back(ob->detour);
    ob = FindOutbound(ob->detour);
  }
  return out;
}

namespace {
const std::vector<sockaddr_storage>* FindV6(
    const std::vector<std::pair<std::uint32_t, std::vector<sockaddr_storage> > >& list,
    std::uint32_t be) {
  for (std::size_t i = 0; i < list.size(); ++i) {
    if (list[i].first == be) {
      return &list[i].second;
    }
  }
  return 0;
}

std::string V6HostOf(const std::vector<sockaddr_storage>& addrs) {
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    if (addrs[i].ss_family == AF_INET6) {
      char buf[INET6_ADDRSTRLEN];
      ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(&addrs[i])->sin6_addr, buf,
                  sizeof(buf));
      return buf;
    }
  }
  return std::string();
}

}  // namespace

/// IPv6 三期：服务端是 v6（占位地址）的出站改写到本机 v6 中转口；挂了非 direct 前置的留给链式。
bool Table::PrepareV6Servers() {
  if (v6relay_ || v6servers_.empty()) {
    return true;
  }
#ifdef _WIN32
  PCLI_CONFIG_ERR << "IPv6 server relay is not built for Windows W2\n";
  return false;
#else
  Route& R_ = Cur();
  std::shared_ptr<V6Relay> relay = std::make_shared<V6Relay>();
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    Outbound& ob = R_.outbounds_[i];
    if (!IsV6Placeholder(ob.server_be)) {
      continue;
    }
    const std::vector<sockaddr_storage>* addrs = FindV6(v6servers_, ob.server_be);
    if (addrs == 0 || addrs->empty()) {
      PCLI_CONFIG_ERR << "outbound " << ob.name << ": v6 server has no address\n";
      return false;
    }
    if (!ob.detour.empty()) {
      const Outbound* target = FindOutbound(ob.detour);
      if (target == 0 || target->type != "direct") {
        continue;  // 链式：PrepareChains 把 v6 文本经前置发过去
      }
    }
    if (ob.type == "wireguard" || !ob.mpq.ports.empty()) {
      PCLI_CONFIG_ERR << "outbound " << ob.name << ": " << (ob.type == "wireguard" ? "wireguard" : "mpquic")
                << " with IPv6 server not supported\n";
      return false;
    }
    V6Relay::Target t;
    t.name = ob.name;
    t.port = ob.port;
    t.hop_ports = ob.hop_ports;
    t.hop_s = ob.hop_s;
    t.addrs = *addrs;
    const std::uint16_t local = relay->Add(t);
    if (local == 0) {
      PCLI_CONFIG_ERR << "outbound " << ob.name << ": v6 relay bind 127.0.0.1 failed\n";
      return false;
    }
    std::string list;
    for (std::size_t k = 0; k < addrs->size(); ++k) {
      list += (k == 0 ? "" : ",") + SockText((*addrs)[k]);
    }
    PCLI_LOG_INFO << "v6 server " << ob.name << ": 127.0.0.1:" << local << " -> " << list << ":"
                  << ob.port << " (" << ServerStrategyName(server_strategy_) << ")";
    ob.server_be = htonl(INADDR_LOOPBACK);
    ob.port = local;
    ob.hop_relay = !ob.hop_ports.empty();
    if (!ob.hop_ports.empty() && !ob.ports.empty()) {
      ob.ports.assign(ob.ports.size(), local);
    }
    ob.hop_ports.clear();  // The relay hops on the real server, not on localhost.
  }
  if (relay->Size() > 0) {
    if (!relay->Start()) {
      return false;
    }
    v6relay_ = relay;
  }
#endif
  return true;
}

bool Table::PrepareChains() {
  Route& R_ = Cur();
  if (!PrepareV6Servers()) {
    return false;
  }
  if (!chains_.empty()) {
    return true;
  }
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    Outbound& ob = R_.outbounds_[i];
    if (ob.detour.empty()) {
      continue;
    }
    if (ob.server_be == 0 || ob.port == 0) {
      PCLI_CONFIG_ERR << "outbound " << ob.name << ": detour needs a resolved server\n";
      return false;
    }
    const Outbound* target = FindOutbound(ob.detour);
    if (target != 0 && target->type == "direct") {
      PCLI_LOG_INFO << "chain " << ob.name << " detour direct: dial as usual";
      continue;
    }
    ChainBind cb;
    cb.name = ob.name;
    cb.detour = ob.detour;
    cb.real_be = ob.server_be;
    cb.real_port = ob.port;
    cb.hop_ports = ob.hop_ports;
    cb.hop_s = ob.hop_s;
    if (IsV6Placeholder(ob.server_be)) {
      const std::vector<sockaddr_storage>* addrs = FindV6(v6servers_, ob.server_be);
      cb.real_host = addrs != 0 ? V6HostOf(*addrs) : std::string();
      if (cb.real_host.empty()) {
        PCLI_CONFIG_ERR << "outbound " << ob.name << ": chained v6 server has no IPv6 address\n";
        return false;
      }
      if (NeedsUdpCarrier(ob.type)) {
        if (!cb.hop_ports.empty()) {
          PCLI_CONFIG_ERR << "outbound " << ob.name
                    << ": hysteria2 hop_ports cannot use an IPv6 UDP detour\n";
          return false;
        }
        PCLI_LOG_WARN << "chain " << ob.name << ": QUIC node with IPv6 server over detour "
                      << ob.detour << " is not supported (UDP relay is IPv4 only)";
      }
    }
    cb.local_port = BindPair(&cb.tcp_fd, &cb.udp_fd);
    if (cb.local_port == 0) {
      PCLI_CONFIG_ERR << "outbound " << ob.name << ": chain relay bind 127.0.0.1 failed\n";
      return false;
    }
    ob.chain_real_be = ob.server_be;
    ob.chain_real_port = ob.port;
    ob.server_be = htonl(INADDR_LOOPBACK);
    ob.port = cb.local_port;
    ob.hop_ports.clear();
    PCLI_LOG_INFO << "chain " << ob.name << " via " << ob.detour << ": 127.0.0.1:"
                  << cb.local_port << " -> "
                  << (cb.real_host.empty() ? Dotted(cb.real_be) : "[" + cb.real_host + "]") << ":"
                  << cb.real_port;
    chains_.push_back(cb);
  }
  return true;
}

}  // namespace route
}  // namespace pcli
