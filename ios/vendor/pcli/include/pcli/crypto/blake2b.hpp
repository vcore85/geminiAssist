#pragma once

#include <cstddef>
#include <cstdint>

namespace pcli {
namespace crypto {

/// BLAKE2b-256（摘要 32 字节）。单次输入，无密钥模式。
bool Blake2b256(const std::uint8_t* data, std::size_t n, std::uint8_t out[32]);

/// 空输入与 "abc" 官方向量。失败返回 false。
bool Blake2b256SelfCheck();

}  // namespace crypto
}  // namespace pcli
