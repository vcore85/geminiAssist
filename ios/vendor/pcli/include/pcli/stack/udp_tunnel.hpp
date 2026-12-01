#pragma once

#include "pcli/route/table.hpp"
#include "pcli/tun/device.hpp"

#include "pcli/net/socket.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace hy2 {
class Pool;
}
namespace hy2m {
class Pool;
}
namespace hy2ml {
class Pool;
}
namespace tcpmesh {
class Pool;
}
namespace tuic {
class Pool;
}
namespace stack {

/// 一条要经代理转发的 UDP 包。地址是网络序，端口是主机序。
struct UdpGram {
  std::uint32_t src;
  std::uint32_t dst;
  std::uint16_t sport;
  std::uint16_t dport;
  std::string domain;
  std::vector<std::uint8_t> payload;
  UdpGram() : src(0), dst(0), sport(0), dport(0) {}
};

/// Trojan / VLESS / VMess 的 UDP over TCP，以及 Hysteria2 / TUIC 的 QUIC 数据报。
/// Trojan / Hysteria2 按 inbound.udp_mapping 复用会话，保留逐包目的与真实来源。
/// VMess、VLESS、HY2 MESH、Lite、TUIC、AnyTLS、TrustTunnel 仍按目的另开会话。
/// Hysteria2 / TUIC 出站仍共用一条 QUIC。
/// 所有隧道 UDP 会话写回 tun 的累计字节（debug udp.bytes_down 用；线程安全）。
std::uint64_t UdpTunnelBytesDown();

class UdpTunnel {
 public:
  UdpTunnel();
  ~UdpTunnel();

  void SetEgress(const std::string& egress);
  void SetRoute(route::Table* table);
  void SetMaxFlows(int n);
  /// 空闲多少毫秒后回收。缺省 15000。
  void SetIdleMs(int ms);
#if defined(PCLI_HAS_HYSTERIA2)
  void SetHy2Pool(hy2::Pool* pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
  void SetHy2mPool(hy2m::Pool* pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  void SetHy2mlPool(hy2ml::Pool* pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
  void SetTcpMeshPool(tcpmesh::Pool* pool);
#endif
#if defined(PCLI_HAS_TUIC)
  void SetTuicPool(tuic::Pool* pool);
#endif

  /// 不是这两种协议时返回 false，调用方继续别的路径。
  bool Handle(const UdpGram& gram, const route::Decision& decision);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  void Dispatch(tun::Device* device, const std::vector<net::PollFd>& pfds);
  void Reap();
  void DropAll();
  /// 出口变化：保留能迁移的 QUIC 会话，关掉 Lite 等不支持迁移的会话。
  void DropNonQuic();
  /// 当前隧道会话数（含 hy2/tuic 与 TCP-over-UDP 代理）。
  int SessionCount() const;
  int IdleMs() const;
  /// 距上次 Reap() 的毫秒；从未 Reap 为 -1。
  int LastReapAgeMs() const;
  /// 恒为 -1：hy2/tuic 的 QUIC 定时器只由 Pool::WaitMs 计入，避免按 UDP
  /// 会话数重复扫同一条 Session 把 WaitMs 打成忙等。
  int Hy2WaitMs() const;
  int TuicWaitMs() const;

 private:
  struct Impl;
  Impl* impl_;

  UdpTunnel(const UdpTunnel&);
  UdpTunnel& operator=(const UdpTunnel&);
};

}  // namespace stack
}  // namespace pcli
