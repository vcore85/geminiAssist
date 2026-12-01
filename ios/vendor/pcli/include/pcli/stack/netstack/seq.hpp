#pragma once

#include <cstdint>

namespace pcli {
namespace stack {
namespace netstack {

/// 序号 a 是否严格在 b 之前。用有符号差，能跨 2^32 回绕。
inline bool SeqLt(std::uint32_t a, std::uint32_t b) {
  return static_cast<std::int32_t>(a - b) < 0;
}

/// a 是否在 b 之前或相等。
inline bool SeqLe(std::uint32_t a, std::uint32_t b) {
  return static_cast<std::int32_t>(a - b) <= 0;
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
