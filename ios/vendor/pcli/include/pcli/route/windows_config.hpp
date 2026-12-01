#pragma once

#include <cstdint>
#include <string>

namespace pcli {
namespace route {

/// 原生 inbound.windows 可选接管设置；纯配置类型，不依赖 Windows/TUN 运行时。
struct WindowsTunConfig {
  enum Field : std::uint32_t {
    kTun = 1u << 0,
    kAddress = 1u << 1,
    kMode = 1u << 2,
    kEgress = 1u << 3,
    kDns = 1u << 4
  };
  std::uint32_t fields = 0;
  std::string tun;
  std::string address;
  bool auto_route = false;
  std::string target;
  std::string egress_index;
  std::string egress_guid;
  std::string dns_server;
};

}  // namespace route
}  // namespace pcli
