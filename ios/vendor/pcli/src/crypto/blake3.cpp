#include "pcli/crypto/blake3.hpp"

#include <cstring>

namespace pcli {
namespace crypto {
namespace {

const std::uint32_t kIv[8] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
                              0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};

const int kPerm[16] = {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8};

const char kContext[] = "shadowsocks 2022 session subkey";

std::uint32_t RotR(std::uint32_t x, int n) {
  return (x >> n) | (x << (32 - n));
}

void G(std::uint32_t st[16], int a, int b, int c, int d, std::uint32_t mx, std::uint32_t my) {
  st[a] = st[a] + st[b] + mx;
  st[d] = RotR(st[d] ^ st[a], 16);
  st[c] = st[c] + st[d];
  st[b] = RotR(st[b] ^ st[c], 12);
  st[a] = st[a] + st[b] + my;
  st[d] = RotR(st[d] ^ st[a], 8);
  st[c] = st[c] + st[d];
  st[b] = RotR(st[b] ^ st[c], 7);
}

void Round(std::uint32_t st[16], const std::uint32_t m[16]) {
  G(st, 0, 4, 8, 12, m[0], m[1]);
  G(st, 1, 5, 9, 13, m[2], m[3]);
  G(st, 2, 6, 10, 14, m[4], m[5]);
  G(st, 3, 7, 11, 15, m[6], m[7]);
  G(st, 0, 5, 10, 15, m[8], m[9]);
  G(st, 1, 6, 11, 12, m[10], m[11]);
  G(st, 2, 7, 8, 13, m[12], m[13]);
  G(st, 3, 4, 9, 14, m[14], m[15]);
}

void Permute(std::uint32_t m[16]) {
  std::uint32_t next[16];
  for (int i = 0; i < 16; ++i) {
    next[i] = m[kPerm[i]];
  }
  std::memcpy(m, next, sizeof(next));
}

void LoadWords(const std::uint8_t block[64], std::uint32_t m[16]) {
  for (int i = 0; i < 16; ++i) {
    const std::uint8_t* p = block + i * 4;
    m[i] = static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
  }
}

void StoreWords(const std::uint32_t* w, int n, std::uint8_t* out) {
  for (int i = 0; i < n; ++i) {
    out[i * 4] = static_cast<std::uint8_t>(w[i]);
    out[i * 4 + 1] = static_cast<std::uint8_t>(w[i] >> 8);
    out[i * 4 + 2] = static_cast<std::uint8_t>(w[i] >> 16);
    out[i * 4 + 3] = static_cast<std::uint8_t>(w[i] >> 24);
  }
}

void Compress(const std::uint32_t cv[8], const std::uint8_t block[64], std::uint32_t block_len,
              std::uint32_t flags, std::uint32_t state[16]) {
  for (int i = 0; i < 8; ++i) {
    state[i] = cv[i];
  }
  state[8] = kIv[0];
  state[9] = kIv[1];
  state[10] = kIv[2];
  state[11] = kIv[3];
  state[12] = 0;
  state[13] = 0;
  state[14] = block_len;
  state[15] = flags;
  std::uint32_t m[16];
  LoadWords(block, m);
  for (int r = 0; r < 7; ++r) {
    Round(state, m);
    Permute(m);
  }
  for (int i = 0; i < 8; ++i) {
    state[i] ^= state[i + 8];
    state[i + 8] ^= cv[i];
  }
}

bool OneShot(const std::uint32_t cv[8], const std::uint8_t* data, std::size_t n, std::uint32_t base,
             std::uint8_t* out, std::size_t out_n) {
  if (n > 64 || out_n > 32 || out == 0) {
    return false;
  }
  std::uint8_t block[64];
  std::memset(block, 0, sizeof(block));
  if (n > 0 && data != 0) {
    std::memcpy(block, data, n);
  }
  std::uint32_t state[16];
  const std::uint32_t flags = base | 1u | 2u | 8u;
  Compress(cv, block, static_cast<std::uint32_t>(n), flags, state);
  std::uint8_t full[32];
  StoreWords(state, 8, full);
  std::memcpy(out, full, out_n);
  return true;
}

bool SameHex(const std::uint8_t* p, const char* hex, int n) {
  for (int i = 0; i < n; ++i) {
    int hi = hex[i * 2];
    int lo = hex[i * 2 + 1];
    hi = hi <= '9' ? hi - '0' : hi - 'a' + 10;
    lo = lo <= '9' ? lo - '0' : lo - 'a' + 10;
    const unsigned got = p[i];
    const unsigned want = static_cast<unsigned>((hi << 4) | lo);
    if (got != want) {
      return false;
    }
  }
  return true;
}

}  // namespace

bool Blake3Derive(const std::uint8_t* material, std::size_t n, std::uint8_t* out,
                  std::size_t out_n) {
  if (out == 0 || (out_n != 16 && out_n != 32) || n > 64) {
    return false;
  }
  std::uint8_t context_key[32];
  if (!OneShot(kIv, reinterpret_cast<const std::uint8_t*>(kContext), sizeof(kContext) - 1, 32u,
               context_key, 32)) {
    return false;
  }
  std::uint32_t cv[8];
  for (int i = 0; i < 8; ++i) {
    const std::uint8_t* p = context_key + i * 4;
    cv[i] = static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
            (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
  }
  return OneShot(cv, material, n, 64u, out, out_n);
}

bool Blake3SelfCheck() {
  std::uint8_t empty[32];
  if (!OneShot(kIv, 0, 0, 0, empty, 32)) {
    return false;
  }
  if (!SameHex(empty, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", 32)) {
    return false;
  }
  std::uint8_t material[32];
  std::memset(material, 0, 16);
  for (int i = 0; i < 16; ++i) {
    material[16 + i] = static_cast<std::uint8_t>(i);
  }
  std::uint8_t derived[16];
  if (!Blake3Derive(material, 32, derived, 16)) {
    return false;
  }
  return SameHex(derived, "5a84ab75171591aae7a0c69441eb7a04", 16);
}

}  // namespace crypto
}  // namespace pcli
