#pragma once

#include <cstdint>

namespace pcli {
namespace stack {
namespace netstack {

/// 计分板区间标志。可按位组合。
enum SackFlag {
  kSackAcked = 1,
  kSackLost = 2,
  kSackRetrans = 4,
  kSackDsack = 8
};

/// 半开区间 [start, end)。序号不回绕时 end 在 start 之后。
struct SackBlock {
  std::uint32_t start;
  std::uint32_t end;
  std::uint8_t flags;
  SackBlock() : start(0), end(0), flags(0) {}
};

/// 定长 SACK 计分板。满 16 段且无法合并时插入失败。
struct Scoreboard {
  SackBlock block[16];
  int count;
  Scoreboard() : count(0) {}
};

/// 待插入的一段。
struct SackIns {
  std::uint32_t start;
  std::uint32_t end;
  std::uint8_t flags;
  SackIns() : start(0), end(0), flags(0) {}
};

/// 插入一段。相邻或重叠且 flags 相同则合并。
bool ScoreAdd(Scoreboard* sb, const SackIns& in);

/// 任一区间带有 flag 中的任意位。
bool ScoreHasFlag(const Scoreboard* sb, std::uint8_t flag);

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
