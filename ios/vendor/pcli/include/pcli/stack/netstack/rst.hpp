#pragma once

#include <cstddef>
#include <cstdint>

namespace pcli {
namespace stack {
namespace netstack {

/// 输入的一帧 IPv4。
struct RstIn {
  const std::uint8_t* data;
  std::size_t size;
  RstIn() : data(0), size(0) {}
};

/// 输出缓冲。成功时 size 为写了多少字节。
struct RstOut {
  std::uint8_t* data;
  std::size_t cap;
  std::size_t size;
  RstOut() : data(0), cap(0), size(0) {}
};

/// 若 in 是无 IP 选项的 IPv4 TCP SYN，写出 40 字节 RST。其它包返回 false。
bool BuildTcpRst(const RstIn& in, RstOut* out);

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
