#pragma once

#include "pcli/net/socket.hpp"
#include <memory>
#include <string>

namespace pcli {
namespace windows {

/// IPv4 单接口 DNS 事务：先落盘原静态值，回滚不强制覆盖检测到的外部改写。
class DnsTransaction {
 public:
  DnsTransaction();
  ~DnsTransaction();
  DnsTransaction(const DnsTransaction&) = delete;
  DnsTransaction& operator=(const DnsTransaction&) = delete;
  /// 获取独立 DNS 锁并恢复未完成日志；失败不允许开始新事务。
  DWORD Open();
  DWORD Apply(const GUID& interface_id, const std::string& server);
  DWORD Rollback();
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

/// 显式恢复未完成的 DNS 事务；不打开 Wintun、不改路由、不自动提权。
DWORD RecoverDns();

/// 同一 EXE 的无窗口守护子进程；只管理 DNS，不运行数据面。
class DnsGuard {
 public:
  DnsGuard();
  ~DnsGuard();
  DnsGuard(const DnsGuard&) = delete;
  DnsGuard& operator=(const DnsGuard&) = delete;
  /// 在创建路由之前启动子进程并确认其已取得 DNS 事务锁；此时尚未改写 DNS。
  DWORD Prepare(const GUID& interface_id, const std::string& server);
  /// 路由就绪后才允许子进程落盘和改写 DNS。
  DWORD Activate();
  /// 要求子进程恢复 DNS 并等待结果；异常死亡时尝试日志恢复。
  DWORD Close();
  HANDLE Process() const;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

/// 内部继承 HANDLE 协议入口；不能由配置指定命令或加载路径。
int RunDnsGuard(int argc, char** argv);

}  // namespace windows
}  // namespace pcli
