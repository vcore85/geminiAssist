#pragma once

#include <cstddef>
#include <cstdint>

namespace pcli {
namespace stack {
namespace netstack {

/// IPv4 头校验和。header 里校验和字段先置 0。返回值按网络序写入两个字节。
std::uint16_t IpChecksum(const std::uint8_t* header, std::size_t len);

/// TCP 校验和的输入。src_be/dst_be 是套接字网络序地址。tcp 里校验和字段先置 0。
struct TcpCsum {
  std::uint32_t src_be;
  std::uint32_t dst_be;
  const std::uint8_t* tcp;
  std::size_t len;
  TcpCsum() : src_be(0), dst_be(0), tcp(0), len(0) {}
};

/// 计算 TCP 校验和。返回值按网络序写入 tcp 头。
std::uint16_t TcpChecksum(const TcpCsum& in);

/// 含校验和字段的缓冲区折叠后是否为 0xffff。
bool ChecksumOk(const std::uint8_t* data, std::size_t len);

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
