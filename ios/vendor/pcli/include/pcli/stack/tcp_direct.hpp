#pragma once

#include "pcli/tun/device.hpp"

#include <string>

namespace pcli {
namespace stack {

/// 从 TUN 接 IPv4 TCP/UDP，用本机 socket 直连目标并回写 TUN。
/// 出站 socket 绑到默认路由网卡，避免再命中指向 TUN 的主机路由。
/// TCP 无拥塞控制、无数据重传；仅在半开时重发 SYN-ACK。UDP 无分片重组。
/// 空 config_path 表示全部直连。
int RunTcpDirect(tun::Device* device, const std::string& config_path);

}  // namespace stack
}  // namespace pcli
