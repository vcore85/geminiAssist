#pragma once

#include "pcli/route/table.hpp"
#include "pcli/tun/device.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace stack {

/// inbound.udp_mapping / udp_filtering 的三种行为。
enum UdpNatMode {
  /// 只看局域网源地址和源端口。
  kUdpNatEndpoint = 0,
  /// 再看目的地址，不看目的端口。
  kUdpNatAddress = 1,
  /// 源、目的地址和两边端口都要相同。
  kUdpNatAddrPort = 2
};

/// 配置字符串。认不出时按 endpoint_independent。
UdpNatMode UdpNatOf(const std::string& name);
/// 没有路由表时按五元组，和没有配置的旧路径一致。
UdpNatMode UdpMapMode(const route::Table* table);
UdpNatMode UdpFiltMode(const route::Table* table);

/// 一条局域网 UDP。地址是网络序，端口是主机序。
struct UdpTuple {
  std::uint32_t src;
  std::uint32_t dst;
  std::uint16_t sport;
  std::uint16_t dport;
  UdpTuple() : src(0), dst(0), sport(0), dport(0) {}
};

/// 映射键。不参与比较的字段是 0。
struct UdpNatKey {
  std::uint32_t src;
  std::uint32_t dst;
  std::uint16_t sport;
  std::uint16_t dport;
  UdpNatKey() : src(0), dst(0), sport(0), dport(0) {}
  bool operator<(const UdpNatKey& o) const;
};

UdpNatKey UdpNatKeyOf(UdpNatMode mode, const UdpTuple& tup);

/// 曾经联系过的外部目的，或一帧回包上的来源。
struct UdpPeer {
  std::uint32_t addr;
  std::uint16_t port;
  std::string domain;
  UdpPeer() : addr(0), port(0) {}
};

/// 一条映射上记住的目的。超过 256 个时丢掉最早的。
class UdpSeen {
 public:
  UdpSeen();
  /// 新目的返回 true。
  bool Note(const UdpPeer& peer);
  bool Allow(UdpNatMode filter, const UdpPeer& peer) const;
  /// 回包只有域名时，找用这个域名联系过的 IPv4。没有则 0。
  std::uint32_t IpFor(const UdpPeer& peer) const;
  std::size_t Size() const;

 private:
  struct Item {
    std::uint32_t addr;
    std::uint16_t port;
    std::string domain;
    Item() : addr(0), port(0) {}
  };
  std::vector<Item> items_;
};

/// 写回 TUN 的一包。peer 是外部来源，lan 是局域网主机。
struct UdpPath {
  std::uint32_t lan;
  std::uint32_t peer;
  std::uint16_t lan_port;
  std::uint16_t peer_port;
  const std::uint8_t* data;
  std::size_t n;
  UdpPath() : lan(0), peer(0), lan_port(0), peer_port(0), data(0), n(0) {}
};

/// 填进调用方缓冲区。放不下或载荷超过 1472 时返回 0。
std::size_t FillUdp4(std::uint8_t* pkt, std::size_t cap, const UdpPath& path);
bool WriteUdp4(tun::Device* device, const UdpPath& path);

/// 解析一帧地址。domain_code 是域名的类型字节。
struct UdpAddrIn {
  const std::uint8_t* p;
  std::size_t n;
  int domain_code;
  UdpAddrIn() : p(0), n(0), domain_code(0) {}
};

/// 吃掉的字节数。不够返回 0，类型不对返回 -1。
int ParseUdpAddr(const UdpAddrIn& in, UdpPeer* peer);

bool UdpNatSelfCheck();

}  // namespace stack
}  // namespace pcli
