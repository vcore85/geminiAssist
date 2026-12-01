#include "pcli/stack/stop.hpp"

#include <atomic>
#include <csignal>
#if defined(_WIN32)
#include <system_error>
#else
#include <signal.h>
#endif

namespace pcli {
namespace stack {

namespace {
// 信号处理函数和热重载后台线程都会写，用无锁原子（信号里也安全）。
std::atomic<int> g_stop(0);
std::atomic<int> g_reload(0);
std::atomic<int> g_restart(0);
#if defined(_WIN32)
net::SocketWake g_wake;
#endif

void NotifyStopWake() {
#if defined(_WIN32)
  g_wake.Notify();
#endif
}
}  // namespace

void RequestStop() {
  g_stop = 1;
  NotifyStopWake();
}

void ResetStop() {
  g_stop.store(0, std::memory_order_release);
  g_reload.store(0, std::memory_order_release);
  g_restart.store(0, std::memory_order_release);
}

bool StopRequested() { return g_stop != 0; }

void RequestReload() {
  g_reload = 1;
  NotifyStopWake();
}

void RequestRestart() {
  g_restart = 1;
  g_stop = 1;
  NotifyStopWake();
}

bool RestartRequested() { return g_restart != 0; }

bool ConsumeReload() {
  return g_reload.exchange(0) != 0;
}

int SpawnThread(ThreadHandle* thread, void* (*fn)(void*), void* arg) {
#if defined(_WIN32)
  try {
    *thread = std::thread([fn, arg]() { fn(arg); });
    return 0;
  } catch (const std::system_error& error) {
    return error.code().value();
  }
#else
  sigset_t block;
  sigset_t old;
  sigemptyset(&block);
  sigaddset(&block, SIGINT);
  sigaddset(&block, SIGTERM);
  sigaddset(&block, SIGHUP);
  pthread_sigmask(SIG_BLOCK, &block, &old);
  const int rc = ::pthread_create(thread, 0, fn, arg);
  pthread_sigmask(SIG_SETMASK, &old, 0);
  return rc;
#endif
}

void JoinThread(ThreadHandle* thread) {
#if defined(_WIN32)
  if (thread->joinable()) {
    thread->join();
  }
#else
  ::pthread_join(*thread, 0);
#endif
}

#if defined(_WIN32)
bool OpenStopWake() {
  if (!g_wake.Open()) {
    return false;
  }
  if (g_stop != 0 || g_reload != 0 || g_restart != 0) {
    g_wake.Notify();
  }
  return true;
}

net::Socket StopWakeFd() { return g_wake.Fd(); }

void DrainStopWake() { g_wake.Drain(); }
#endif

}  // namespace stack
}  // namespace pcli
