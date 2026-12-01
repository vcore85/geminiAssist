#pragma once

#include "pcli/tun/device.hpp"

#include <string>

namespace pcli {
namespace stack {

/// 系统栈（P0）：LAN 侧 TCP 由内核终止（DNAT 到 TUN 本机监听），出站仍
/// SO_BINDTODEVICE；UDP/ICMP/DNS 复用现有路径。空 config_path 表示全部直连。
int RunStackSystem(tun::Device* device, const std::string& config_path);

}  // namespace stack
}  // namespace pcli
