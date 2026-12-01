#pragma once

#include "pcli/net/socket.hpp"

#if defined(_WIN32)
#include <thread>
#else
#include <pthread.h>
#endif

namespace pcli {
namespace stack {

#if defined(_WIN32)
using ThreadHandle = std::thread;
#else
using ThreadHandle = pthread_t;
#endif
/// SIGINT/SIGTERM 处理函数里调用：只置标志，信号安全。
void RequestStop();

/// 复位停止/重载/重启标志，供嵌入式运行时（如 Android JNI）在同一进程多次启停。
void ResetStop();

/// 主循环每轮 poll 之后查一次；为真时清理并返回 0。
bool StopRequested();

/// SIGHUP 处理函数里调用：置重载标志，信号安全。
void RequestReload();

/// 查重载标志并复位；为真表示有重载请求。
bool ConsumeReload();
/// clash_api 的 /restart：正常退出；平台 runtime 再启动自身。
void RequestRestart();
bool RestartRequested();

/// Linux 后台线程屏蔽退出/重载信号；Windows 使用可 join 的原生 C++ 线程。
int SpawnThread(ThreadHandle* thread, void* (*fn)(void*), void* arg);
void JoinThread(ThreadHandle* thread);

#if defined(_WIN32)
/// Windows 主线程启动时打开并纳入 socket wait；请求标志先写再通知。
/// Linux 保持原来的信号打断 poll 行为。
bool OpenStopWake();
net::Socket StopWakeFd();
void DrainStopWake();
#endif

}  // namespace stack
}  // namespace pcli
