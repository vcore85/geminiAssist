#pragma once

#include "pcli/tun/device.hpp"

#include <cstdint>
#include <string>

namespace pcli {
namespace stack {
namespace netstack {

/// 序号、校验和、RTO、SACK 计分板的固定向量。失败时不写日志。
bool SelfCheck();

/// 命令行覆盖。0 表示用配置文件，配置也缺省时用 8MB 和 256KB。
struct RunOpt {
  std::uint32_t pool_bytes;
  std::uint32_t conn_bytes;
  /// -1=跟配置/默认关；0=关；1=开。忙流自适应大窗默认关。
  int busy_rwnd;
  RunOpt() : pool_bytes(0), conn_bytes(0), busy_rwnd(-1) {}
};

/// 从 TUN 读 IPv4。TCP 在进程内终止，默认 CUBIC，可关成 Reno。
/// UDP 与 ICMP echo 走现有 direct 路径。config_path 为空则直连、不嗅探。
int Run(tun::Device* device, const std::string& config_path, const RunOpt& opt);

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
