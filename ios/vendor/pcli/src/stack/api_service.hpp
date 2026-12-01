#pragma once

#include "pcli/net/socket.hpp"
#include "pcli/stack/api_hub.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace route {
class Table;
}

namespace stack {
namespace api {

/// ApiHub 下面的一项服务（clash / v2ray）。都在栈线程上跑。
class Service {
 public:
  virtual ~Service() {}
  virtual void FillPoll(std::vector<net::PollFd>* pfds) = 0;
  virtual void Drive(const std::vector<net::PollFd>& pfds, std::int64_t now_ms) = 0;
  /// 距下一次定时工作的毫秒数；-1 表示没有。
  virtual int WaitMs(std::int64_t now_ms) const = 0;
#if defined(_WIN32)
  virtual bool PrepareReload(const route::Table&, const ApiStackInfo&) { return false; }
  virtual void CommitReload(const ApiStackInfo&) {}
  virtual void UpdateInfo(const ApiStackInfo&) {}
  virtual void AbortReload() {}
  virtual void Quiesce() {}
  virtual void Resume() {}
  virtual bool PendingReload() const { return false; }
#endif
};

#if defined(PCLI_HAS_CLASH_API)
/// 监听失败返回 0。
Service* NewClashApi(route::Table* table, const ApiStackInfo& info, bool open = true);
#endif
#if defined(PCLI_HAS_V2RAY_API)
Service* NewV2rayApi(route::Table* table);
#endif

/// CLOCK_MONOTONIC 毫秒。
std::int64_t MonoMs();
/// 进程常驻内存（字节）。
std::uint64_t RssBytes();
/// 启动以来秒数。
std::uint32_t UptimeSec();
/// "IPv4:PORT" 绑定监听，非阻塞。失败返回 net::kInvalidSocket 并打日志。
net::Socket ListenTcp(const std::string& spec, const char* what);

}  // namespace api
}  // namespace stack
}  // namespace pcli
