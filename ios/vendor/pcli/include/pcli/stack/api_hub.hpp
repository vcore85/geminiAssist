#pragma once

#include "pcli/net/socket.hpp"

#include <string>
#include <vector>

namespace pcli {
namespace route {
class Table;
}

namespace stack {
class DnsInbound;

/// /configs 里报给面板的运行信息。
struct ApiStackInfo {
  std::string stack;
  std::string tun;
  int workers;
  /// Physical interface index on Windows; never the capture adapter name.
  std::string egress;
  int mixed_port;
  std::string mixed_host;
  /// 面板 /dns/query 走同一套 DnsInbound（Fake-IP / detour）。
  DnsInbound* dns;
  ApiStackInfo() : workers(1), mixed_port(0), dns(0) {}
};

#if defined(PCLI_HAS_API_STATS)

/// experimental.clash_api / v2ray_api 的门面。只在栈线程上用（同 DebugHub）：
/// Start 后每轮 FillPoll → poll → Drive。WaitMs 给出下一次推流的时间。
class ApiHub {
 public:
  static ApiHub& Instance();

  /// table 须在 tun-direct 生命周期内有效。配置里两个 API 都没开时什么都不做。
  /// 绑定失败只打日志、返回 false，不影响数据面。
  bool Start(route::Table* table, const ApiStackInfo& info);
  void Stop();
  bool Active() const;
#if defined(_WIN32)
  /// Stage listener/settings without changing the active service.
  bool PrepareReload(const route::Table& candidate, const ApiStackInfo& info);
  void CommitReload(const ApiStackInfo& info);
  void UpdateStackInfo(const ApiStackInfo& info);
  void AbortReload();
  void Quiesce();
  void Resume();
  std::string ReloadError() const;
#endif

  void FillPoll(std::vector<net::PollFd>* pfds);
  void Drive(const std::vector<net::PollFd>& pfds);
  /// -1 表示不需要定时唤醒。
  int WaitMs() const;
  /// 把栈的 poll 等待压到不超过 WaitMs。
  void ClampWait(int* wait_ms) const {
    const int w = WaitMs();
    if (w >= 0 && (*wait_ms < 0 || w < *wait_ms)) {
      *wait_ms = w;
    }
  }

 private:
  ApiHub();
  ApiHub(const ApiHub&);
  ApiHub& operator=(const ApiHub&);
  struct Impl;
  Impl* impl_;
};

#else

/// 两个 API 都没编进来：空实现，栈代码不用 #if。
class ApiHub {
 public:
  static ApiHub& Instance() {
    static ApiHub hub;
    return hub;
  }
  bool Start(route::Table*, const ApiStackInfo&) { return true; }
  void Stop() {}
  bool Active() const { return false; }
#if defined(_WIN32)
  bool PrepareReload(const route::Table&, const ApiStackInfo&) { return false; }
  void CommitReload(const ApiStackInfo&) {}
  void UpdateStackInfo(const ApiStackInfo&) {}
  void AbortReload() {}
  void Quiesce() {}
  void Resume() {}
  std::string ReloadError() const { return "API support is not compiled"; }
#endif
  void FillPoll(std::vector<net::PollFd>*) {}
  void Drive(const std::vector<net::PollFd>&) {}
  int WaitMs() const { return -1; }
  void ClampWait(int*) const {}
};

#endif

}  // namespace stack
}  // namespace pcli
