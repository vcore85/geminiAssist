#pragma once

#include "pcli/route/table.hpp"
#include "pcli/stack/udp_tunnel.hpp"
#include "pcli/tun/device.hpp"

#include "pcli/net/socket.hpp"

#include <vector>

namespace pcli {
namespace stack {

/// SOCKS5 UDP associate。按 inbound.udp_mapping 复用一条控制 TCP。
/// 数据报套接字仍 connect 到代理；每包地址里带目的。
class SocksUdpRelay {
 public:
  SocksUdpRelay();
  ~SocksUdpRelay();

  void SetEgress(const std::string& egress);
  void SetRoute(route::Table* table);
  void SetMaxFlows(int n);
  /// 空闲多少毫秒后回收。缺省 15000。
  void SetIdleMs(int ms);
  bool Handle(const UdpGram& gram, const route::Decision& decision);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  void Dispatch(tun::Device* device, const std::vector<net::PollFd>& pfds);
  void Reap();
  void DropAll();

 private:
  struct Impl;
  Impl* impl_;

  SocksUdpRelay(const SocksUdpRelay&);
  SocksUdpRelay& operator=(const SocksUdpRelay&);
};

}  // namespace stack
}  // namespace pcli
