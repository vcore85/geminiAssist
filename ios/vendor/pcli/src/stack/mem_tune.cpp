#include "pcli/stack/mem_tune.hpp"

#include <sys/resource.h>
#include <time.h>
#include <atomic>
#include <cstdlib>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace pcli {
namespace stack {

namespace {

const std::int64_t kTrimEveryMs = 30000;
// 多个 worker 线程都可能调 Tick，用 CAS 抢本轮 trim 权。
std::atomic<std::int64_t> g_last_trim_ms(0);
std::atomic<std::uint64_t> g_trims(0);
std::atomic<std::uint64_t> g_released(0);
std::atomic<int> g_last_us(0);

std::int64_t MonoUs() {
  timespec ts;
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000000 + ts.tv_nsec / 1000;
}

#if defined(__GLIBC__)
/// 环境变量未设置时才 mallopt。
void TuneUnlessEnv(const char* env, int param, int value) {
  const char* v = std::getenv(env);
  if (v != 0 && v[0] != '\0') {
    return;
  }
  ::mallopt(param, value);
}
#endif

}  // namespace

void MemTuneInit() {
  rlimit rl;
  if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 65535u) {
    rlimit want = rl;
    if (want.rlim_max != RLIM_INFINITY && want.rlim_max < 65535u) {
      want.rlim_max = 65535u;
      want.rlim_cur = 65535u;
      ::setrlimit(RLIMIT_NOFILE, &want);
    }
    if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 65535u) {
      want = rl;
      want.rlim_cur = (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 65535u) ? 65535u : rl.rlim_max;
      ::setrlimit(RLIMIT_NOFILE, &want);
    }
  }
#if defined(__GLIBC__)
  TuneUnlessEnv("MALLOC_ARENA_MAX", M_ARENA_MAX, 2);
  // 不固定 M_MMAP_THRESHOLD：设成 128KB 时 system 栈下行吞吐掉到 1/10
  // （>128KB 的缓冲反复增长/释放全变成 mmap+munmap+缺页）。归还靠周期 malloc_trim。
  TuneUnlessEnv("MALLOC_TRIM_THRESHOLD_", M_TRIM_THRESHOLD, 256 * 1024);
#endif
}

void MemTrimTick() {
#if defined(__GLIBC__)
  const std::int64_t now_us = MonoUs();
  const std::int64_t now_ms = now_us / 1000;
  std::int64_t last = g_last_trim_ms.load(std::memory_order_relaxed);
  if (last == 0) {
    // 首轮只记时，避免启动时立刻 trim。
    g_last_trim_ms.compare_exchange_strong(last, now_ms);
    return;
  }
  if (now_ms - last < kTrimEveryMs ||
      !g_last_trim_ms.compare_exchange_strong(last, now_ms)) {
    return;
  }
  const int r = ::malloc_trim(0);
  g_trims.fetch_add(1, std::memory_order_relaxed);
  if (r != 0) {
    g_released.fetch_add(1, std::memory_order_relaxed);
  }
  g_last_us.store(static_cast<int>(MonoUs() - now_us), std::memory_order_relaxed);
#endif
}

MemTrimStats GetMemTrimStats() {
  MemTrimStats s;
  s.trims = g_trims.load(std::memory_order_relaxed);
  s.released = g_released.load(std::memory_order_relaxed);
  s.last_us = g_last_us.load(std::memory_order_relaxed);
  return s;
}

}  // namespace stack
}  // namespace pcli
