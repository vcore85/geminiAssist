#pragma once

#include <cstdint>

namespace pcli {
namespace stack {

/**
 * @brief 进程启动、起任何线程前调用：收紧 glibc 分配器的保留策略。
 *
 * CPE 只有 ~200MB 内存，glibc 默认行为会把已释放内存长期留在进程里：
 * 每线程一个 arena（最多 8×核数），workers=2 时多 arena 各自留空闲块。
 * 这里固定 M_ARENA_MAX=2、M_TRIM_THRESHOLD=256KB；arena 中间的空闲页由
 * MemTrimTick 的 malloc_trim(0) 还给内核。M_MMAP_THRESHOLD 保持 glibc 默认
 * （固定成小值会让大缓冲反复 mmap/munmap，实测吞吐大跌）。
 * 环境变量 MALLOC_ARENA_MAX / MALLOC_TRIM_THRESHOLD_ 已设置时尊重用户值不覆盖。
 * 非 glibc 为空操作。
 */
void MemTuneInit();

/**
 * @brief 主循环每轮调用；每 30s 至多一次 malloc_trim(0)，把 arena 内整页空闲还给内核。
 *
 * 仅 glibc 生效；开销是遍历空闲块 + madvise，按秒级节流，不在热路径上产生分配。
 */
void MemTrimTick();

/// 累计 malloc_trim 次数、确有归还次数与最近一次耗时（调试用）。
struct MemTrimStats {
  std::uint64_t trims;     ///< 已执行次数
  std::uint64_t released;  ///< malloc_trim 返回 1（确有归还）的次数
  int last_us;             ///< 最近一次耗时（微秒）
  MemTrimStats() : trims(0), released(0), last_us(0) {}
};

/// 读当前 trim 统计（原子计数，任意线程可读）。
MemTrimStats GetMemTrimStats();

}  // namespace stack
}  // namespace pcli
