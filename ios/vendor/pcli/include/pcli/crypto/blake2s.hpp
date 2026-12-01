#pragma once

#include <cstddef>
#include <cstdint>

namespace pcli {
namespace crypto {

/// BLAKE2s 增量状态（RFC 7693）。WireGuard 的 HASH / MAC / HMAC 都基于它。
struct Blake2s {
  std::uint32_t h[8];
  std::uint32_t t[2];
  std::uint8_t buf[64];
  std::size_t buflen;
  std::size_t outlen;
};

/// 只读字节串。
struct Span {
  const std::uint8_t* p;
  std::size_t n;
};

/// 初始化。outlen 1..32；key 可为空（n=0），否则 1..32 字节。
bool Blake2sInit(Blake2s* s, std::size_t outlen, Span key);
void Blake2sUpdate(Blake2s* s, const std::uint8_t* data, std::size_t n);
/// 写出 outlen 字节。
void Blake2sFinal(Blake2s* s, std::uint8_t* out);

/// HMAC-BLAKE2s-256（WireGuard 的 HMAC，块长 64）。
void HmacBlake2s(Span key, Span data, std::uint8_t out[32]);

/// HChaCha20：XChaCha20 的子密钥派生。nonce 取前 16 字节。
void HChaCha20(const std::uint8_t key[32], const std::uint8_t nonce16[16], std::uint8_t out[32]);

/// RFC 7693 / 官方向量与 HChaCha20 草案向量。失败返回 false。
bool Blake2sSelfCheck();

}  // namespace crypto
}  // namespace pcli
