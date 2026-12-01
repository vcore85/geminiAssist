#pragma once

#include "pcli/net/socket.hpp"
#if !defined(_WIN32)
#include <poll.h>
#endif

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace stack {

/// 默认路由网卡，排除 avoid（通常是 TUN）与 lo。
/// 主表没有默认路由时只查表 151、189（展锐蜂窝 / 节点出站），不 dump 全部策略表。
std::string FindEgress(const std::string& avoid);
/// 非阻塞 TCP connect；egress 非空时绑定对应出口（Windows 下为接口索引，Linux 下为 SO_BINDTODEVICE）。
net::Socket ConnectStream(std::uint32_t be_addr, std::uint16_t port, const std::string& egress);
void SetEgressWatchV6(bool on);



#if !defined(_WIN32)
/// 网卡当前的 IPv4，网络序。没有地址时返回 0。
std::uint32_t IfaceIpv4(const std::string& iface);

/// 严格 rp_filter=1 时改为松散 2，避免应答被丢。
void RelaxRpFilter(const std::string& iface);

void SetNonBlock(int fd);
/// IPv6 三期：非阻塞 AF_INET6 TCP connect（v6 直连 / v6 节点中转）。绑 v6 默认路由网卡。
/// IPv6 三期：之后打开的 EgressWatch 也订阅 v6 地址 / 路由变化（开 v6 通路或有 v6 节点时调）。
int ConnectStream6(const std::uint8_t addr[16], std::uint16_t port);
/// AF_INET6 UDP；dst 非空时 connect。绑 v6 默认路由网卡。
int OpenUdp6(const std::uint8_t* dst, std::uint16_t port);
/// be_addr 是 v6 直连目的（V6Edge 的 v6 字面量槽位）时拨 v6，返回 fd；不是返回 -2。
int DialRealV6(std::uint32_t be_addr, std::uint16_t port);

/// 看默认路由网卡和它的 IPv4。蜂窝换基站换了地址时 Poll 为真。
/// netlink 打不开时 Fd 为 -1，调用方靠 send 失败拆连接。
class EgressWatch {
 public:
  EgressWatch();
  ~EgressWatch();

  /// avoid 是 TUN 名。第一次只记下快照。
  void Open(const std::string& avoid);
  int Fd() const;
  const std::string& Iface() const;
  std::uint32_t LocalBe() const;
  /// 读净 netlink。网卡或地址变了返回 true。
  /// 当前地址是 0 时，大约每 200ms 再认一次 sipa_eth0 / 上次出口，不等主表默认路由。
  bool Poll(const std::vector<pollfd>* pfds = 0);
  /// 再读 /proc 和 ioctl。变了返回 true。
  bool Refresh();

 private:
  friend void AppendWatch(const EgressWatch& watch, std::vector<pollfd>* pfds);
  /// 地址为 0 时是否到了再探测的时间。到了会记下这一次。
  bool HoldProbeDue();
  int fd_;
  mutable int poll_i_;
  bool primed_;
  std::string avoid_;
  std::string iface_;
  /// 最近一次有 IPv4 的出口。主表路由还没回来时用它认新地址。
  std::string held_iface_;
  std::uint32_t local_be_;
  /// 上次在地址为 0 时主动探测的单调时钟，纳秒。0 表示还没探过。
  std::uint64_t hold_probe_ns_;
  EgressWatch(const EgressWatch&);
  EgressWatch& operator=(const EgressWatch&);
};

void AppendWatch(const EgressWatch& watch, std::vector<pollfd>* pfds);
void LogEgressChange(const EgressWatch& watch);
bool EgressWatchCheck();
#endif

}  // namespace stack
}  // namespace pcli
