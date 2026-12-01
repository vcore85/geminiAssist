#pragma once

#include <cstddef>
#include <cstdint>

namespace pcli {
namespace crypto {

/// SIP022 的会话子密钥。context 固定为 "shadowsocks 2022 session subkey"。
/// material 不超过 64 字节，out_n 为 16 或 32。只覆盖单块输入。
bool Blake3Derive(const std::uint8_t* material, std::size_t n, std::uint8_t* out,
                  std::size_t out_n);

/// 空输入哈希必须是官方向量。失败返回 false。
bool Blake3SelfCheck();

}  // namespace crypto
}  // namespace pcli
