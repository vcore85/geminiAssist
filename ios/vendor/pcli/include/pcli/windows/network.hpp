#pragma once

#include "pcli/net/socket.hpp"
#if defined(_WIN32)
#include <windows.h>
#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif
#endif
#include <netioapi.h>
#include <memory>
#include <string>
#include <vector>

namespace pcli {
namespace windows {

/// 显式索引只在启动时转为 GUID；后续不因索引复用而改选其他接口。
struct EgressRequest {
  GUID pinned_guid = {};
  bool pinned = false;
  bool default_route = true;
  std::uint32_t target_be = 0;
  std::uint32_t dns_be = 0;
};

/// 查询所得的物理出口快照；不持有系统表指针。
struct EgressState {
  GUID guid = {};
  NET_LUID luid = {};
  ULONG index = 0;
  std::uint32_t source_be = 0;
  std::uint32_t gateway_be = 0;
  ULONG route_metric = 0;
  ULONG interface_metric = 0;
  std::vector<std::uint32_t> broadcasts_be;
};

/// 两种点名方式互斥；无点名则自动选口。索引转换不要求接口已连通。
DWORD ParseEgressRequest(const std::string& index, const std::string& guid, EgressRequest* request);
std::string InterfaceGuidString(const GUID& guid);
/// Returns true for hardware Ethernet/Wi-Fi adapters and host vNICs bridged onto one (e.g. Hyper-V external switch).
bool EligibleEgressInterface(const MIB_IF_ROW2& row, bool require_hw_up = false);
/// 自动模式只比较物理 IPv4 /0，不能让本程序 /1 参与选口。
DWORD SelectEgress(const EgressRequest& request, EgressState* state, NET_LUID excluded);
/// 仅这些状态允许等待网络就绪；权限/参数/配置冲突不能当成断网吞掉。
bool EgressUnavailable(DWORD error);

/// 系统回调仅置事件；查询、回滚与重建均由同一数据 owner 执行。
class NetworkMonitor {
 public:
  NetworkMonitor();
  ~NetworkMonitor();
  NetworkMonitor(const NetworkMonitor&) = delete;
  NetworkMonitor& operator=(const NetworkMonitor&) = delete;
  DWORD Open();
  HANDLE Event() const;
  DWORD Reset();
  /// 排除本次 TUN 的地址变化；仅 capture_ready 时验证已安装的 /1 与 DNS 路径。
  DWORD Check(const EgressRequest& request, const EgressState& baseline,
              NET_LUID capture_luid, bool capture_ready, bool* changed);
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace windows
}  // namespace pcli
