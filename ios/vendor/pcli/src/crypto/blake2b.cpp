#include "pcli/crypto/blake2b.hpp"

#include <cstring>

namespace pcli {
namespace crypto {
namespace {

const std::uint64_t kIv[8] = {
    0x6A09E667F3BCC908ull, 0xBB67AE8584CAA73Bull, 0x3C6EF372FE94F82Bull,
    0xA54FF53A5F1D36F1ull, 0x510E527FADE682D1ull, 0x9B05688C2B3E6C1Full,
    0x1F83D9ABFB41BD6Bull, 0x5BE0CD19137E2179ull};

const std::uint8_t kSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}};

inline std::uint64_t RotR(std::uint64_t x, int n) {
  return (x >> n) | (x << (64 - n));
}

inline void G(std::uint64_t v[16], int a, int b, int c, int d, std::uint64_t x, std::uint64_t y) {
  v[a] = v[a] + v[b] + x;
  v[d] = RotR(v[d] ^ v[a], 32);
  v[c] = v[c] + v[d];
  v[b] = RotR(v[b] ^ v[c], 24);
  v[a] = v[a] + v[b] + y;
  v[d] = RotR(v[d] ^ v[a], 16);
  v[c] = v[c] + v[d];
  v[b] = RotR(v[b] ^ v[c], 63);
}

inline void Compress(std::uint64_t h[8], const std::uint64_t m[16], std::uint64_t t0,
                     std::uint64_t t1, bool last) {
  std::uint64_t v[16];
  for (int i = 0; i < 8; ++i) {
    v[i] = h[i];
    v[i + 8] = kIv[i];
  }
  v[12] ^= t0;
  v[13] ^= t1;
  if (last) {
    v[14] = ~v[14];
  }
  for (int r = 0; r < 12; ++r) {
    const std::uint8_t* s = kSigma[r];
    G(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    G(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    G(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    G(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    G(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    G(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    G(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (int i = 0; i < 8; ++i) {
    h[i] ^= v[i] ^ v[i + 8];
  }
}

}  // namespace

bool Blake2b256(const std::uint8_t* data, std::size_t n, std::uint8_t out[32]) {
  if (out == 0 || (n > 0 && data == 0)) {
    return false;
  }
  std::uint64_t h[8];
  for (int i = 0; i < 8; ++i) {
    h[i] = kIv[i];
  }
  // 参数块：digest=32，key=0，fanout=1，depth=1
  h[0] ^= 0x01010020ull;

  std::uint64_t m[16];
  std::uint64_t t0 = 0;
  std::uint64_t t1 = 0;
  std::size_t off = 0;
  while (n - off > 128) {
    std::memcpy(m, data + off, 128);
    t0 += 128;
    if (t0 < 128) {
      ++t1;
    }
    Compress(h, m, t0, t1, false);
    off += 128;
  }
  const std::size_t left = n - off;
  std::memset(m, 0, sizeof(m));
  if (left > 0) {
    std::memcpy(m, data + off, left);
  }
  t0 += static_cast<std::uint64_t>(left);
  if (t0 < left) {
    ++t1;
  }
  Compress(h, m, t0, t1, true);
  std::memcpy(out, h, 32);
  return true;
}

bool Blake2b256SelfCheck() {
  std::uint8_t out[32];
  if (!Blake2b256(0, 0, out)) {
    return false;
  }
  const std::uint8_t empty[32] = {
      0x0e, 0x57, 0x51, 0xc0, 0x26, 0xe5, 0x43, 0xb2, 0xe8, 0xab, 0x2e, 0xb0,
      0x60, 0x99, 0xda, 0xa1, 0xd1, 0xe5, 0xdf, 0x47, 0x77, 0x8f, 0x77, 0x87,
      0xfa, 0xab, 0x45, 0xcd, 0xf1, 0x2f, 0xe3, 0xa8};
  if (std::memcmp(out, empty, 32) != 0) {
    return false;
  }
  const char abc[] = "abc";
  if (!Blake2b256(reinterpret_cast<const std::uint8_t*>(abc), 3, out)) {
    return false;
  }
  const std::uint8_t abc_dig[32] = {
      0xbd, 0xdd, 0x81, 0x3c, 0x63, 0x42, 0x39, 0x72, 0x31, 0x71, 0xef, 0x3f,
      0xee, 0x98, 0x57, 0x9b, 0x94, 0x96, 0x4e, 0x3b, 0xb1, 0xcb, 0x3e, 0x42,
      0x72, 0x62, 0xc8, 0xc0, 0x68, 0xd5, 0x23, 0x19};
  return std::memcmp(out, abc_dig, 32) == 0;
}

}  // namespace crypto
}  // namespace pcli
