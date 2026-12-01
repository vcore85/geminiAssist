#include "pcli/crypto/blake2s.hpp"

#include <cstring>

namespace pcli {
namespace crypto {
namespace {

const std::uint32_t kIv[8] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
                              0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};

const std::uint8_t kSigma[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};

inline std::uint32_t Rotr(std::uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

inline std::uint32_t Load32(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

inline void Store32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v);
  p[1] = static_cast<std::uint8_t>(v >> 8);
  p[2] = static_cast<std::uint8_t>(v >> 16);
  p[3] = static_cast<std::uint8_t>(v >> 24);
}

inline void G(std::uint32_t* v, int a, int b, int c, int d, std::uint32_t x, std::uint32_t y) {
  v[a] = v[a] + v[b] + x;
  v[d] = Rotr(v[d] ^ v[a], 16);
  v[c] = v[c] + v[d];
  v[b] = Rotr(v[b] ^ v[c], 12);
  v[a] = v[a] + v[b] + y;
  v[d] = Rotr(v[d] ^ v[a], 8);
  v[c] = v[c] + v[d];
  v[b] = Rotr(v[b] ^ v[c], 7);
}

void Compress(Blake2s* s, const std::uint8_t* block, bool last) {
  std::uint32_t m[16];
  std::uint32_t v[16];
  for (int i = 0; i < 16; ++i) {
    m[i] = Load32(block + 4 * i);
  }
  for (int i = 0; i < 8; ++i) {
    v[i] = s->h[i];
    v[i + 8] = kIv[i];
  }
  v[12] ^= s->t[0];
  v[13] ^= s->t[1];
  if (last) {
    v[14] = ~v[14];
  }
  for (int r = 0; r < 10; ++r) {
    const std::uint8_t* sg = kSigma[r];
    G(v, 0, 4, 8, 12, m[sg[0]], m[sg[1]]);
    G(v, 1, 5, 9, 13, m[sg[2]], m[sg[3]]);
    G(v, 2, 6, 10, 14, m[sg[4]], m[sg[5]]);
    G(v, 3, 7, 11, 15, m[sg[6]], m[sg[7]]);
    G(v, 0, 5, 10, 15, m[sg[8]], m[sg[9]]);
    G(v, 1, 6, 11, 12, m[sg[10]], m[sg[11]]);
    G(v, 2, 7, 8, 13, m[sg[12]], m[sg[13]]);
    G(v, 3, 4, 9, 14, m[sg[14]], m[sg[15]]);
  }
  for (int i = 0; i < 8; ++i) {
    s->h[i] ^= v[i] ^ v[i + 8];
  }
}

void AddCount(Blake2s* s, std::uint32_t n) {
  s->t[0] += n;
  if (s->t[0] < n) {
    ++s->t[1];
  }
}

inline std::uint32_t Rotl(std::uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

inline void Quarter(std::uint32_t* x, int a, int b, int c, int d) {
  x[a] += x[b];
  x[d] = Rotl(x[d] ^ x[a], 16);
  x[c] += x[d];
  x[b] = Rotl(x[b] ^ x[c], 12);
  x[a] += x[b];
  x[d] = Rotl(x[d] ^ x[a], 8);
  x[c] += x[d];
  x[b] = Rotl(x[b] ^ x[c], 7);
}

bool Hex(const char* hex, std::uint8_t* out, std::size_t n) {
  for (std::size_t i = 0; i < n; ++i) {
    unsigned v = 0;
    for (int k = 0; k < 2; ++k) {
      const char c = hex[2 * i + k];
      unsigned d = 0;
      if (c >= '0' && c <= '9') {
        d = static_cast<unsigned>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        d = static_cast<unsigned>(c - 'a' + 10);
      } else {
        return false;
      }
      v = v * 16 + d;
    }
    out[i] = static_cast<std::uint8_t>(v);
  }
  return true;
}

bool Same(const std::uint8_t* got, const char* hex, std::size_t n) {
  std::uint8_t want[64];
  return Hex(hex, want, n) && std::memcmp(got, want, n) == 0;
}

}  // namespace

bool Blake2sInit(Blake2s* s, std::size_t outlen, Span k) {
  const std::uint8_t* key = k.p;
  const std::size_t keylen = k.n;
  if (s == 0 || outlen == 0 || outlen > 32 || keylen > 32 || (keylen > 0 && key == 0)) {
    return false;
  }
  std::memset(s, 0, sizeof(*s));
  for (int i = 0; i < 8; ++i) {
    s->h[i] = kIv[i];
  }
  s->h[0] ^= 0x01010000u ^ (static_cast<std::uint32_t>(keylen) << 8) ^
             static_cast<std::uint32_t>(outlen);
  s->outlen = outlen;
  if (keylen > 0) {
    std::uint8_t block[64];
    std::memset(block, 0, sizeof(block));
    std::memcpy(block, key, keylen);
    Blake2sUpdate(s, block, 64);
  }
  return true;
}

void Blake2sUpdate(Blake2s* s, const std::uint8_t* data, std::size_t n) {
  while (n > 0) {
    // 最后一块要留到 Final 才压缩（带 last 标志），所以缓冲满且还有输入才压。
    if (s->buflen == 64) {
      AddCount(s, 64);
      Compress(s, s->buf, false);
      s->buflen = 0;
    }
    std::size_t take = 64 - s->buflen;
    if (take > n) {
      take = n;
    }
    std::memcpy(s->buf + s->buflen, data, take);
    s->buflen += take;
    data += take;
    n -= take;
  }
}

void Blake2sFinal(Blake2s* s, std::uint8_t* out) {
  AddCount(s, static_cast<std::uint32_t>(s->buflen));
  std::memset(s->buf + s->buflen, 0, 64 - s->buflen);
  Compress(s, s->buf, true);
  std::uint8_t full[32];
  for (int i = 0; i < 8; ++i) {
    Store32(full + 4 * i, s->h[i]);
  }
  std::memcpy(out, full, s->outlen);
}

void HmacBlake2s(Span key_in, Span data_in, std::uint8_t out[32]) {
  const std::uint8_t* key = key_in.p;
  const std::size_t keylen = key_in.n;
  const std::uint8_t* data = data_in.p;
  const std::size_t n = data_in.n;
  std::uint8_t k[64];
  std::memset(k, 0, sizeof(k));
  Blake2s s;
  if (keylen > 64) {
    Blake2sInit(&s, 32, Span{0, 0});
    Blake2sUpdate(&s, key, keylen);
    Blake2sFinal(&s, k);
  } else if (keylen > 0) {
    std::memcpy(k, key, keylen);
  }
  std::uint8_t pad[64];
  for (int i = 0; i < 64; ++i) {
    pad[i] = static_cast<std::uint8_t>(k[i] ^ 0x36);
  }
  std::uint8_t inner[32];
  Blake2sInit(&s, 32, Span{0, 0});
  Blake2sUpdate(&s, pad, 64);
  Blake2sUpdate(&s, data, n);
  Blake2sFinal(&s, inner);
  for (int i = 0; i < 64; ++i) {
    pad[i] = static_cast<std::uint8_t>(k[i] ^ 0x5c);
  }
  Blake2sInit(&s, 32, Span{0, 0});
  Blake2sUpdate(&s, pad, 64);
  Blake2sUpdate(&s, inner, 32);
  Blake2sFinal(&s, out);
}

void HChaCha20(const std::uint8_t key[32], const std::uint8_t nonce16[16], std::uint8_t out[32]) {
  std::uint32_t x[16];
  x[0] = 0x61707865u;
  x[1] = 0x3320646eu;
  x[2] = 0x79622d32u;
  x[3] = 0x6b206574u;
  for (int i = 0; i < 8; ++i) {
    x[4 + i] = Load32(key + 4 * i);
  }
  for (int i = 0; i < 4; ++i) {
    x[12 + i] = Load32(nonce16 + 4 * i);
  }
  for (int r = 0; r < 10; ++r) {
    Quarter(x, 0, 4, 8, 12);
    Quarter(x, 1, 5, 9, 13);
    Quarter(x, 2, 6, 10, 14);
    Quarter(x, 3, 7, 11, 15);
    Quarter(x, 0, 5, 10, 15);
    Quarter(x, 1, 6, 11, 12);
    Quarter(x, 2, 7, 8, 13);
    Quarter(x, 3, 4, 9, 14);
  }
  for (int i = 0; i < 4; ++i) {
    Store32(out + 4 * i, x[i]);
    Store32(out + 16 + 4 * i, x[12 + i]);
  }
}

bool Blake2sSelfCheck() {
  std::uint8_t out[32];
  Blake2s s;
  Blake2sInit(&s, 32, Span{0, 0});
  Blake2sUpdate(&s, reinterpret_cast<const std::uint8_t*>("abc"), 3);
  Blake2sFinal(&s, out);
  if (!Same(out, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", 32)) {
    return false;
  }
  // 官方 blake2s-kat：key=00..1f，输入 00..3f（64 字节，正好整块）。
  std::uint8_t key[32];
  std::uint8_t in[64];
  for (int i = 0; i < 64; ++i) {
    in[i] = static_cast<std::uint8_t>(i);
    if (i < 32) {
      key[i] = static_cast<std::uint8_t>(i);
    }
  }
  Blake2sInit(&s, 32, Span{key, 32});
  Blake2sUpdate(&s, in, 64);
  Blake2sFinal(&s, out);
  if (!Same(out, "8975b0577fd35566d750b362b0897a26c399136df07bababbde6203ff2954ed4", 32)) {
    return false;
  }
  // draft-irtf-cfrg-xchacha 2.2.1。
  std::uint8_t hk[32];
  std::uint8_t hn[16];
  Hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", hk, 32);
  Hex("000000090000004a0000000031415927", hn, 16);
  HChaCha20(hk, hn, out);
  return Same(out, "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", 32);
}

}  // namespace crypto
}  // namespace pcli
