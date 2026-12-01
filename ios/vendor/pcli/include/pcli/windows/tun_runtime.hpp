#pragma once

#include "pcli/tun/device.hpp"
#include <string>
#include <vector>

namespace pcli {
namespace route { class Table; }
namespace windows {
class NetworkMonitor;
struct EgressRequest;
struct EgressState;

/// 仅由 auto-route 生命周期消费，不直接用作命令退出码。
constexpr int kDataPlaneNetworkChanged = 3;

/// 显式 /32 或 IPv4 双 /1；DNS 仅在全路由且显式指定服务器时单独接管。
struct TunOptions {
  std::string name = "pcli-w3";
  std::string address = "198.19.254.1";
  std::string target;
  std::string egress;
  unsigned timeout_seconds = 0;
  bool auto_route = false;
  std::string dns_server;
  std::string egress_guid;
  /// CLI 显式字段覆盖配置；模式和出口各自作为一组。
  std::uint32_t override_fields = 0;
};

/// 单目标严格匹配；全路由模式仅允许可转发单播，排除适配器地址与发现多播。
struct DataPlaneOptions {
  std::string egress;
  std::uint32_t target_be = 0;
  unsigned timeout_seconds = 0;
  bool auto_route = false;
  std::uint32_t local_be = 0;
  std::vector<std::uint32_t> broadcasts_be;
  HANDLE dns_guard = nullptr;
  NetworkMonitor* network_monitor = nullptr;
  const EgressRequest* egress_request = nullptr;
  const EgressState* egress_state = nullptr;
  /// 整条命令的 GetTickCount64 截止时间，重建不能重置 timeout。
  std::uint64_t deadline_ms = 0;
  tun::Device* device = nullptr;
};

/// 创建独占 Wintun、配置所选路由、驱动数据面并按逆序清理。
int RunTun(route::Table* table, const TunOptions& options);
/// 同一数据循环；Adopt 仅用于无特权 IP 包冒烟，不创建或模拟 Wintun。
int RunDataPlane(tun::Device* device, route::Table* table,
                 const DataPlaneOptions& options, HANDLE stop);
/// 拒绝未接入所选运行循环的配置。
bool ConfigCapabilities(const route::Table& table, bool tun);
/// 只合并纯配置并验证模式/地址/出口语法，不创建或修改系统资源。
bool EffectiveTunOptions(const route::Table& table, const TunOptions& base,
                         TunOptions* effective, std::string* error);

}  // namespace windows
}  // namespace pcli
