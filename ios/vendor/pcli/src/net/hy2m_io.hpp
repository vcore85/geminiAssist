#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <system_error>

namespace pcli {
namespace hy2m {

typedef void (*IoCallback)(void*, short);
typedef void (*IoResolveCallback)(void*, std::uint32_t, const std::error_code&);

/// 单 owner 的借用 fd 事件循环；仅 Stop() 可跨线程调用。
/// 销毁循环和回调状态前，必须先等待 Run() 所在线程退出。
class IoLoop {
 public:
  IoLoop();
  ~IoLoop();

  IoLoop(const IoLoop&) = delete;
  IoLoop& operator=(const IoLoop&) = delete;

  /// events 使用 POLLIN/POLLOUT；关闭或复用 fd 前必须 Unwatch。
  /// 就绪按 level-trigger 重新武装；回调只做有界的非阻塞工作。
  bool Watch(int fd, short events, IoCallback callback, void* context);
  void Unwatch(int fd);

  /// 单个相对单调时钟期限；相同回调/上下文保留已挂起的更早期限。
  /// 更换回调/上下文会替换期限；空回调取消期限。
  /// 仅交付一次，events=0；即使 delay_us=0 也异步交付、不递归。
  /// 定时器及其回调状态只能由 owner 线程访问。
  void Timer(std::uint64_t delay_us, IoCallback callback, void* context);

  /// 异步解析 IPv4，结果为网络字节序；数字地址不启动 DNS 辅助线程。
  /// 每上下文最多一个活动请求；含已取消但未回收请求在内最多 256 个。
  /// 重复上下文、容量耗尽或启动失败返回 false，且不交付回调。
  /// 成功启动后只在 owner 上异步交付；销毁上下文前必须 CancelResolve。
  bool Resolve4(const std::string& host, IoResolveCallback callback, void* context);
  void CancelResolve(void* context);

  /// 有界、非阻塞推进；可恢复因暂时无任务而停止的 io_context。
  void Poll();
  /// 无任务时仍保持运行；signals=true 由 Asio 接管 SIGINT/SIGTERM。
  /// 信号只停止此主循环；调用方负责停止并等待其它 owner 退出。
  void Run(bool signals = false);
  /// 跨线程安全、不可恢复的停止；后续 Poll/Run 不再恢复循环。
  /// 不访问回调上下文；已经执行中的回调可以完成。
  void Stop();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace hy2m
}  // namespace pcli
