/**
 * @file wg_nat_check.cpp
 * @brief wg_nat 离线自检：UDP/TCP/ICMP 出向 SNAT → 回程反向 NAT，校验和逐包验证；
 *        TCP 重分段、IP 再分片、ICMP 需要分片报文。
 */
#include "pcli/stack/wg_nat.hpp"

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#else
#include <arpa/inet.h>
#endif

#include <cstring>
#include <iostream>

namespace pcli {
namespace stack {
namespace wgnat {
namespace {

std::uint32_t Be(const char* dotted) {
  in_addr a;
  inet_pton(AF_INET, dotted, &a);
  return a.s_addr;
}

/// 测试包参数：proto、源端口（ICMP 时为 echo id）、payload 长度。
struct Spec {
  std::uint8_t proto;
  std::uint16_t sport;
  std::size_t len;
};

/// 造一个 IPv4 包（固定源/目的地址）。
std::size_t Build(std::uint8_t* p, const Spec& spec) {
  const std::uint8_t proto = spec.proto;
  const std::uint16_t sport = spec.sport;
  const std::size_t len = spec.len;
  const std::size_t l4 = proto == 6 ? 20 : 8;
  const std::size_t total = 20 + l4 + len;
  std::memset(p, 0, total);
  p[0] = 0x45;
  p[2] = static_cast<std::uint8_t>(total >> 8);
  p[3] = static_cast<std::uint8_t>(total);
  p[4] = 0x12;
  p[8] = 64;
  p[9] = proto;
  const std::uint32_t src = Be("10.55.0.2");
  const std::uint32_t dst = Be("192.168.6.1");
  std::memcpy(p + 12, &src, 4);
  std::memcpy(p + 16, &dst, 4);
  std::uint8_t* t = p + 20;
  if (proto == 1) {
    t[0] = 8;
    t[4] = static_cast<std::uint8_t>(sport >> 8);
    t[5] = static_cast<std::uint8_t>(sport);
  } else {
    t[0] = static_cast<std::uint8_t>(sport >> 8);
    t[1] = static_cast<std::uint8_t>(sport);
    t[2] = 0x1f;
    t[3] = 0x90;
    if (proto == 6) {
      t[12] = 0x50;
      t[13] = 0x02;
    } else {
      t[4] = static_cast<std::uint8_t>((8 + len) >> 8);
      t[5] = static_cast<std::uint8_t>(8 + len);
    }
  }
  for (std::size_t i = 0; i < len; ++i) {
    t[l4 + i] = static_cast<std::uint8_t>(i * 7);
  }
  FixIpChecksum(p);
  FixL4Checksum(p, total);
  return total;
}

/// IP 头与（完整包的）L4 校验和都正确。
bool Valid(const std::uint8_t* p, std::size_t n) {
  std::uint8_t copy[2048];
  if (n > sizeof(copy)) {
    return false;
  }
  std::memcpy(copy, p, n);
  FixIpChecksum(copy);
  FixL4Checksum(copy, n);
  return std::memcmp(copy, p, n) == 0;
}

/// 把出向包变成对端回包：交换地址与端口（ICMP 改成 echo reply）。
void Reflect(std::uint8_t* p, std::size_t n) {
  std::uint8_t tmp[4];
  std::memcpy(tmp, p + 12, 4);
  std::memcpy(p + 12, p + 16, 4);
  std::memcpy(p + 16, tmp, 4);
  std::uint8_t* t = p + 20;
  if (p[9] == 1) {
    t[0] = 0;
  } else {
    std::memcpy(tmp, t, 2);
    std::memcpy(t, t + 2, 2);
    std::memcpy(t + 2, tmp, 2);
  }
  FixIpChecksum(p);
  FixL4Checksum(p, n);
}

bool RoundTrip(Nat* nat, std::uint8_t proto) {
  std::uint8_t pkt[2048];
  std::uint8_t orig[2048];
  const std::size_t n = Build(pkt, Spec{proto, 40000, 100});
  std::memcpy(orig, pkt, n);
  if (!nat->Outbound(pkt, n, false) || !Valid(pkt, n)) {
    return false;
  }
  std::uint32_t src = 0;
  std::memcpy(&src, pkt + 12, 4);
  if (src != Be("192.168.201.3")) {
    return false;
  }
  Reflect(pkt, n);
  if (!nat->Inbound(pkt, n) || !Valid(pkt, n)) {
    return false;
  }
  Reflect(orig, n);
  return std::memcmp(pkt + 12, orig + 12, 8) == 0 && std::memcmp(pkt + 20, orig + 20, 4) == 0;
}

bool SplitChecks() {
  std::uint8_t pkt[4096];
  Pieces out;
  std::size_t n = Build(pkt, Spec{6, 1234, 3000});
  pkt[6] = 0x40;
  FixIpChecksum(pkt);
  if (SegmentTcp(Pkt{pkt, n}, 1420, &out) != 3) {
    return false;
  }
  std::size_t off = 0;
  for (std::size_t i = 0; i < out.lens.size(); ++i) {
    if (out.lens[i] > 1420 || !Valid(&out.buf[off], out.lens[i])) {
      return false;
    }
    off += out.lens[i];
  }
  n = Build(pkt, Spec{17, 1234, 3000});
  out.Clear();
  if (FragmentIp(Pkt{pkt, n}, 1420, &out) != 3) {
    return false;
  }
  std::uint8_t icmp[600];
  pkt[6] = 0x40;
  FixIpChecksum(pkt);
  const std::size_t len = BuildFragNeeded(Pkt{pkt, n}, 1420, icmp);
  return len == 576 && Checksum(icmp + 20, len - 20, 0) == 0 && icmp[21] == 4;
}

/// 流归属：已建映射的 TCP 流（非 pin）可被认领，别的端口不行，pinned 标志如实写回。
bool OwnsChecks(Nat* nat) {
  std::uint8_t pkt[2048];
  std::size_t n = Build(pkt, Spec{6, 41000, 10});
  bool pinned = true;
  if (nat->OwnsFlow(pkt, n, &pinned) || pinned) {
    return false;
  }
  if (!nat->Outbound(pkt, n, false)) {
    return false;
  }
  n = Build(pkt, Spec{6, 41000, 10});
  if (!nat->OwnsFlow(pkt, n, &pinned) || pinned) {
    return false;
  }
  n = Build(pkt, Spec{6, 41001, 10});
  if (!nat->Outbound(pkt, n, true)) {
    return false;
  }
  n = Build(pkt, Spec{6, 41001, 10});
  if (!nat->OwnsFlow(pkt, n, &pinned) || !pinned) {
    return false;
  }
  n = Build(pkt, Spec{6, 41002, 10});
  return !nat->OwnsFlow(pkt, n, 0);
}

}  // namespace

bool SelfCheck() {
  Nat nat;
  nat.Open(Be("192.168.201.3"), 16);
  const bool ok = RoundTrip(&nat, 17) && RoundTrip(&nat, 6) && RoundTrip(&nat, 1) &&
                  nat.Size() == 3 && SplitChecks() && OwnsChecks(&nat);
  if (!ok) {
    std::cerr << "wg-nat self-check failed\n";
  }
  return ok;
}

}  // namespace wgnat
}  // namespace stack
}  // namespace pcli
