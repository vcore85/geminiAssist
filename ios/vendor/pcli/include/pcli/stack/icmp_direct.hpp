#pragma once

#include "pcli/route/table.hpp"
#include "pcli/tun/device.hpp"

#include <poll.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace stack {

/// IPv4 ICMP。echo 仅 direct；目的不可达等其它类型丢弃，不走出站。
class IcmpDirect {
 public:
  IcmpDirect();
  ~IcmpDirect();

  void SetEgress(const std::string& egress);
  void SetRoute(route::Table* table);
  void SetMaxEcho(int n);

  /// 是 IPv4 ICMP 时处理并返回 true。
  bool OnFrame(tun::Device* device, const std::uint8_t* frame, std::size_t length);
  void AppendPoll(std::vector<pollfd>* pfds) const;
  int Fd() const;
  void Dispatch(tun::Device* device, const std::vector<pollfd>& pfds);
  void Reap();
  /// 关掉 raw 套接字，下次 EnsureSocket 按新网卡再开。
  void DropAll();

 private:
  struct Echo {
    std::uint32_t client;
    std::uint32_t dest;
    std::uint16_t id;
    std::uint16_t seq;
    std::int64_t last_ms;
  };

  IcmpDirect(const IcmpDirect&);
  IcmpDirect& operator=(const IcmpDirect&);

  bool EnsureSocket();
  bool SendEcho(const std::uint8_t* icmp, std::size_t n, std::uint32_t dest_be);
  bool WriteReply(tun::Device* device, const Echo& echo, const std::uint8_t* icmp,
                  std::size_t n) const;

  std::string egress_;
  route::Table* route_;
  int fd_;
  bool failed_;
  std::vector<Echo> pending_;
  int max_echo_;
};

}  // namespace stack
}  // namespace pcli
