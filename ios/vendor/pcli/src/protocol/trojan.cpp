#include "pcli/protocol/trojan.hpp"

#include "pcli/outbound/registry.hpp"
#include "pcli/net/ip6.hpp"

#include <cstring>
#include <iostream>

#if defined(PCLI_HAS_TROJAN)

namespace pcli {
namespace protocol {
namespace {

std::uint32_t RotR(std::uint32_t x, int n) {
  return (x >> n) | (x << (32 - n));
}

std::uint32_t ReadBe(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}

void Transform(std::uint32_t* h, const std::uint8_t* block) {
  static const std::uint32_t kK[64] = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
      0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
      0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
      0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
      0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
      0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
      0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
      0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
      0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
      0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
      0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
  std::uint32_t w[64];
  for (int i = 0; i < 16; ++i) {
    w[i] = ReadBe(block + i * 4);
  }
  for (int i = 16; i < 64; ++i) {
    const std::uint32_t s0 = RotR(w[i - 15], 7) ^ RotR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    const std::uint32_t s1 = RotR(w[i - 2], 17) ^ RotR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  std::uint32_t a = h[0];
  std::uint32_t b = h[1];
  std::uint32_t c = h[2];
  std::uint32_t d = h[3];
  std::uint32_t e = h[4];
  std::uint32_t f = h[5];
  std::uint32_t g = h[6];
  std::uint32_t hh = h[7];
  for (int i = 0; i < 64; ++i) {
    const std::uint32_t s1 = RotR(e, 6) ^ RotR(e, 11) ^ RotR(e, 25);
    const std::uint32_t ch = (e & f) ^ ((~e) & g);
    const std::uint32_t t1 = hh + s1 + ch + kK[i] + w[i];
    const std::uint32_t s0 = RotR(a, 2) ^ RotR(a, 13) ^ RotR(a, 22);
    const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const std::uint32_t t2 = s0 + maj;
    hh = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
}

void StoreBe(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>(v >> 16);
  p[2] = static_cast<std::uint8_t>(v >> 8);
  p[3] = static_cast<std::uint8_t>(v);
}

bool Sha224(const std::uint8_t* data, std::size_t len, std::uint8_t out[28]) {
  std::uint32_t h[8] = {0xc1059ed8u, 0x367cd507u, 0x3070dd17u, 0xf70e5939u,
                        0xffc00b31u, 0x68581511u, 0x64f98fa7u, 0xbefa4fa4u};
  std::size_t off = 0;
  while (len - off >= 64) {
    Transform(h, data + off);
    off += 64;
  }
  std::uint8_t block[64];
  const std::size_t rem = len - off;
  if (rem > 0) {
    std::memcpy(block, data + off, rem);
  }
  block[rem] = 0x80;
  if (rem >= 56) {
    std::memset(block + rem + 1, 0, 64 - (rem + 1));
    Transform(h, block);
    std::memset(block, 0, 64);
  } else {
    std::memset(block + rem + 1, 0, 64 - (rem + 1));
  }
  const std::uint64_t bits = static_cast<std::uint64_t>(len) * 8u;
  for (int i = 0; i < 8; ++i) {
    block[63 - i] = static_cast<std::uint8_t>(bits >> (8 * i));
  }
  Transform(h, block);
  for (int i = 0; i < 7; ++i) {
    StoreBe(out + i * 4, h[i]);
  }
  return true;
}

bool Sha224Ready() {
  static const std::uint8_t kAbc[28] = {
      0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2,
      0x55, 0xb3, 0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7};
  std::uint8_t got[28];
  const char abc[] = {'a', 'b', 'c'};
  Sha224(reinterpret_cast<const std::uint8_t*>(abc), 3, got);
  if (std::memcmp(got, kAbc, 28) != 0) {
    std::cerr << "sha224 self-check failed\n";
    return false;
  }
  return true;
}

void AppendHex(std::vector<std::uint8_t>* out, const std::uint8_t* raw, std::size_t n) {
  static const char kHex[] = "0123456789abcdef";
  for (std::size_t i = 0; i < n; ++i) {
    out->push_back(static_cast<std::uint8_t>(kHex[raw[i] >> 4]));
    out->push_back(static_cast<std::uint8_t>(kHex[raw[i] & 0x0f]));
  }
}

bool HostOk(const std::string& host) {
  if (host.empty() || host.size() > 255) {
    return false;
  }
  for (std::size_t i = 0; i < host.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(host[i]);
    if (ch <= 32 || ch >= 127) {
      return false;
    }
  }
  return true;
}

void AppendCrlf(std::vector<std::uint8_t>* out) {
  out->push_back(0x0d);
  out->push_back(0x0a);
}

}  // namespace

bool TrojanHeader(const std::string& password, const TrojanAddr& addr,
                  std::vector<std::uint8_t>* out) {
  if (out == 0 || password.empty() || addr.port == 0 || !Sha224Ready()) {
    return false;
  }
  const bool v6 = net::IsV6Literal(addr.domain);
  const bool domain = !v6 && HostOk(addr.domain);
  if (!v6 && !domain && addr.be_addr == 0) {
    return false;
  }
  std::uint8_t dig[28];
  Sha224(reinterpret_cast<const std::uint8_t*>(password.data()), password.size(), dig);
  out->clear();
  AppendHex(out, dig, 28);
  AppendCrlf(out);
  out->push_back(addr.cmd == 0 ? 0x01 : addr.cmd);
  if (v6) {
    net::PutV6Addr(addr.domain, 0x04, out);
  } else if (domain) {
    out->push_back(0x03);
    out->push_back(static_cast<std::uint8_t>(addr.domain.size()));
    out->insert(out->end(), addr.domain.begin(), addr.domain.end());
  } else {
    out->push_back(0x01);
    const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&addr.be_addr);
    out->insert(out->end(), raw, raw + 4);
  }
  out->push_back(static_cast<std::uint8_t>(addr.port >> 8));
  out->push_back(static_cast<std::uint8_t>(addr.port));
  AppendCrlf(out);
  return out->size() > 60;
}

bool TrojanUdpFrame(const TrojanAddr& addr, const std::vector<std::uint8_t>& payload,
                    std::vector<std::uint8_t>* out) {
  if (out == 0 || addr.port == 0 || payload.size() > 0xffffu) {
    return false;
  }
  const bool v6 = net::IsV6Literal(addr.domain);
  const bool domain = !v6 && HostOk(addr.domain);
  if (!v6 && !domain && addr.be_addr == 0) {
    return false;
  }
  out->clear();
  if (v6) {
    net::PutV6Addr(addr.domain, 0x04, out);
  } else if (domain) {
    out->push_back(0x03);
    out->push_back(static_cast<std::uint8_t>(addr.domain.size()));
    out->insert(out->end(), addr.domain.begin(), addr.domain.end());
  } else {
    out->push_back(0x01);
    const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&addr.be_addr);
    out->insert(out->end(), raw, raw + 4);
  }
  out->push_back(static_cast<std::uint8_t>(addr.port >> 8));
  out->push_back(static_cast<std::uint8_t>(addr.port));
  out->push_back(static_cast<std::uint8_t>(payload.size() >> 8));
  out->push_back(static_cast<std::uint8_t>(payload.size()));
  out->push_back(0x0d);
  out->push_back(0x0a);
  if (!payload.empty()) {
    out->insert(out->end(), payload.begin(), payload.end());
  }
  return true;
}

namespace {
const outbound::AutoReg kTrojanReg("trojan");
}

}  // namespace protocol
}  // namespace pcli

#endif
