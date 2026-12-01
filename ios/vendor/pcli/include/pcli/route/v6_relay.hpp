#pragma once

#include "pcli/net/socket.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace pcli {
namespace route {

class V6Relay;
#ifndef _WIN32
/// IPv6 三期：v6 节点服务端的本机中转（见 PLAN.md「IPv6 三期」）。
///
/// 出站服务端解析出 v6（v6 字面量、只有 AAAA、或 prefer_ipv6）时，加载后把它改写成
/// 127.0.0.1:中转口，这里一个线程把 TCP / UDP 原样搬到真实服务端：
/// - TCP：按候选地址顺序拨，250ms 交错（RFC 8305 风格 happy eyeballs），先通的留下。
/// - UDP（QUIC 节点）：每个本机源端口一条已 connect 的上游套接字；第一次发出后 3 秒没收到回包
///   就换下一个候选（握手超时回落），收到过回包后不再换。
/// - v6 出口变了（net::V6EgressGen）：拆掉 v6 上游套接字，下一个包重开（服务端看到的是 NAT 重绑）。
/// 各协议的拨号代码（quic_conn / mpq / 各 TCP 协议）因此都不用改；只有用到 v6 服务端时才起线程。
class V6Relay {
 public:
  struct Target {
    std::string name;
    std::uint16_t port;
    std::vector<std::uint16_t> hop_ports;
    int hop_s;
    /// 候选：按拨号顺序（已按策略交错 v6 / v4）。
    std::vector<sockaddr_storage> addrs;
    int tcp_fd;
    int udp_fd;
    std::uint16_t local_port;
    Target() : port(0), hop_s(30), tcp_fd(-1), udp_fd(-1), local_port(0) {}
  };

  V6Relay();
  ~V6Relay();

  /// 绑 127.0.0.1 的 TCP 监听 + UDP（同一端口号），返回端口；失败 0。
  std::uint16_t Add(const Target& t);
  bool Start();
  void Stop();
  std::size_t Size() const { return targets_.size(); }
  /// 统计：TCP 接入 / 成功 / 失败、UDP 会话、候选回落次数、egress 拆套接字次数。
  struct Stats {
    std::uint64_t tcp_in;
    std::uint64_t tcp_ok;
    std::uint64_t tcp_fail;
    std::uint64_t udp_sessions;
    std::uint64_t fallback;
    std::uint64_t egress_reset;
  };
  Stats Snapshot() const;
  static V6Relay* Current();

 private:
  struct Impl;
  void Run();
  std::vector<Target> targets_;
  std::atomic<bool> stop_;
  std::thread thread_;
  std::shared_ptr<Impl> impl_;
  V6Relay(const V6Relay&);
  V6Relay& operator=(const V6Relay&);
};
#endif

/// 出站服务端解析策略（dns.server_strategy）。
enum ServerStrategy {
  kPreferIpv4 = 0,
  kPreferIpv6 = 1,
  kIpv4Only = 2,
  kIpv6Only = 3,
};
bool ParseServerStrategy(const std::string& text, ServerStrategy* out);
const char* ServerStrategyName(ServerStrategy s);

/// 解析一个节点服务端。v4 能用（v4 字面量，或 prefer_ipv4 下有 A）时 *be 是真实地址；
/// 需要走 v6 中转时 *be 是 127.255.x.y 占位（加载后 PrepareV6Servers 改写），addrs 是候选。
/// Windows W2 不构建 relay 运行类；需要 v6 中转时明确失败，不生成占位地址。
bool ResolveServerAddrs(const std::string& host, ServerStrategy strategy, std::uint32_t* be,
                        std::vector<sockaddr_storage>* addrs);
/// 占位地址 127.255.0.0/16。
bool IsV6Placeholder(std::uint32_t be);
std::string SockText(const sockaddr_storage& a);

}  // namespace route
}  // namespace pcli
