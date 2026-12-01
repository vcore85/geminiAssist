#pragma once

#include "pcli/route/table.hpp"
#include "pcli/stack/udp_nat.hpp"
#include "pcli/tun/device.hpp"
#include "pcli/stack/flow.hpp"

#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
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

class UdpTunnel;
class SsUdpRelay;
class SocksUdpRelay;
class Wire;

/// TUN 上的 IPv4 UDP。direct 走本机 datagram。trojan / vless / vmess 走 UDP over TCP。
/// hysteria2 / TUIC 经出站 Pool 共用一条 QUIC。ss2022 走到代理端口的数据报。无分片重组。单包载荷上限 1472。
/// 直连按 inbound.udp_mapping 复用。只有 address_and_port_dependent 才 connect 到目的。
/// Windows 支持 Fake-IP 直连、SOCKS5 和 Hysteria2 UDP，不支持 IPv6 或线线程隧道。
class UdpDirect {
 public:
  UdpDirect();
  ~UdpDirect();

  void SetEgress(const std::string& egress);
  void SetRoute(route::Table* table);
  void SetMaxFlows(int n);
  /// 空闲多少毫秒后回收。缺省 15000。有路由表时用 inbound.udp_timeout。
  void SetIdleMs(int ms);
#if !defined(_WIN32)
  /// workers=2 时，代理 UDP 交给线线程。空指针仍走本线程的隧道。
  void SetWire(Wire* wire);
#endif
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

  /// 是 IPv4 UDP 时处理并返回 true。其它协议返回 false。
  bool OnFrame(tun::Device* device, const std::uint8_t* frame, std::size_t length);

  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  void Dispatch(tun::Device* device, const std::vector<net::PollFd>& pfds);
  void Reap();
  /// 当前直连/映射 UDP 流数（不含隧道内部会话细项）。
  int FlowCount() const;
  /// TUN↔直连/投递累计载荷字节（不含 wire 线程内隧道回写）。
  void FillBytes(std::uint64_t* up, std::uint64_t* down) const;
  /// 出口变了：拆掉直连和代理 UDP 套接字。
  void DropAll();
#if defined(PCLI_HAS_HYSTERIA2)
  int Hy2WaitMs() const;
#endif
#if defined(PCLI_HAS_TUIC)
  int TuicWaitMs() const;
#endif

 private:
  struct Flow {
    UdpNatKey key;
    net::Socket fd;
    bool linked;
    bool dns_hijack;
    UdpNatMode filt;
    std::int64_t last_ms;
    bool dead;
    /// Fake-IP 直连解析出的真实地址；0 表示用 key.dst。
    std::uint32_t real_be;
#if defined(_WIN32)
    std::string real_host;
#endif
    UdpSeen seen;
    Flow();
  };
  struct PendingDirect {
    UdpTuple tup;
    std::string host;
    std::vector<std::vector<std::uint8_t> > hold;
    int dns_job;
    std::int64_t start_ms;
    PendingDirect();
  };

  UdpDirect(const UdpDirect&);
  UdpDirect& operator=(const UdpDirect&);

#if defined(__ANDROID__)
  bool HijackDns(const UdpTuple& tup, const std::uint8_t* data, std::size_t n, int dns_port);
#endif
  net::Socket OpenSocket(bool link, std::uint32_t dst, std::uint16_t dport) const;
  bool DirectSend(const UdpTuple& tup, const std::uint8_t* data, std::size_t n,
                  const std::string& host, std::uint32_t resolved = 0);
  void NoteDirect(Flow* flow, const UdpTuple& tup);
  bool HoldFakeDirect(const UdpTuple& tup, const std::uint8_t* data, std::size_t n,
                      const std::string& host);
  void DriveResolves();
  Flow* FindFd(net::Socket fd);
  void DropDead();

  std::string egress_;
  route::Table* route_;
#if !defined(_WIN32)
  Wire* wire_;
#else
  static constexpr void* wire_ = nullptr;
#endif
  /// 有带条件的规则时记住每条流认出的 QUIC / DNS。
  FlowProtoMemo protos_;
  std::map<UdpNatKey, Flow> flows_;
  std::map<UdpNatKey, PendingDirect> pending_;
  int max_flows_;
  int idle_ms_;
  std::uint64_t bytes_up_;
  std::uint64_t bytes_down_;
  UdpTunnel* tunnel_;
#if defined(PCLI_HAS_SS2022)
  SsUdpRelay* ss_;
#endif
#if defined(PCLI_HAS_SOCKS5)
  SocksUdpRelay* socks_;
#endif
};

}  // namespace stack
}  // namespace pcli
