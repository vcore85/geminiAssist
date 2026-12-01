#include "pcli/stack/netstack/rst.hpp"

#include "pcli/stack/netstack/csum.hpp"

#include <cstring>

namespace pcli {
namespace stack {
namespace netstack {
namespace {

std::uint16_t Read16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

std::uint32_t Read32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}

void Write16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v & 0xffu);
}

void Write32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
  p[3] = static_cast<std::uint8_t>(v & 0xffu);
}

void StoreAddr(std::uint8_t* p, std::uint32_t be) { std::memcpy(p, &be, 4); }

std::uint32_t LoadAddr(const std::uint8_t* p) {
  std::uint32_t be = 0;
  std::memcpy(&be, p, 4);
  return be;
}

bool SynOk(const std::uint8_t* frame, std::size_t n, std::size_t* tcp_off, std::size_t* tcp_len) {
  if (frame == 0 || n < 40 || frame[0] != 0x45 || frame[9] != 6) {
    return false;
  }
  const std::size_t total = Read16(frame + 2);
  if (total < 40 || total > n) {
    return false;
  }
  const std::uint16_t frag = Read16(frame + 6);
  if ((frag & 0x3fffu) != 0) {
    return false;
  }
  *tcp_off = 20;
  *tcp_len = total - 20;
  if (*tcp_len < 20) {
    return false;
  }
  const unsigned off = (static_cast<unsigned>(frame[20 + 12]) >> 4) * 4u;
  if (off < 20 || *tcp_len < off) {
    return false;
  }
  const unsigned flags = static_cast<unsigned>(frame[20 + 13]);
  if ((flags & 0x04u) != 0) {
    return false;
  }
  return (flags & 0x02u) != 0;
}

void FillIp(std::uint8_t* out, std::uint32_t src_be, std::uint32_t dst_be) {
  std::memset(out, 0, 20);
  out[0] = 0x45;
  Write16(out + 2, 40);
  out[8] = 64;
  out[9] = 6;
  StoreAddr(out + 12, src_be);
  StoreAddr(out + 16, dst_be);
  Write16(out + 10, IpChecksum(out, 20));
}

void FillTcp(std::uint8_t* tcp, const std::uint8_t* in_tcp, std::size_t tcp_len) {
  const std::uint16_t sport = Read16(in_tcp);
  const std::uint16_t dport = Read16(in_tcp + 2);
  const std::uint32_t seq = Read32(in_tcp + 4);
  const std::uint32_t ack = Read32(in_tcp + 8);
  const unsigned flags = static_cast<unsigned>(in_tcp[13]);
  const unsigned off = (static_cast<unsigned>(in_tcp[12]) >> 4) * 4u;
  const std::size_t payload = tcp_len - off;
  std::memset(tcp, 0, 20);
  Write16(tcp, dport);
  Write16(tcp + 2, sport);
  tcp[12] = 0x50;
  if ((flags & 0x10u) != 0) {
    Write32(tcp + 4, ack);
    tcp[13] = 0x04;
    return;
  }
  std::uint32_t seglen = static_cast<std::uint32_t>(payload) + 1u;
  if ((flags & 0x01u) != 0) {
    seglen += 1u;
  }
  Write32(tcp + 4, 0);
  Write32(tcp + 8, seq + seglen);
  tcp[13] = 0x14;
}

}  // namespace

bool BuildTcpRst(const RstIn& in, RstOut* out) {
  std::size_t tcp_off = 0;
  std::size_t tcp_len = 0;
  if (out == 0 || out->data == 0 || out->cap < 40 || !SynOk(in.data, in.size, &tcp_off, &tcp_len)) {
    return false;
  }
  const std::uint32_t src_be = LoadAddr(in.data + 12);
  const std::uint32_t dst_be = LoadAddr(in.data + 16);
  std::memset(out->data, 0, 40);
  FillIp(out->data, dst_be, src_be);
  FillTcp(out->data + 20, in.data + tcp_off, tcp_len);
  TcpCsum csum;
  csum.src_be = dst_be;
  csum.dst_be = src_be;
  csum.tcp = out->data + 20;
  csum.len = 20;
  Write16(out->data + 20 + 16, TcpChecksum(csum));
  out->size = 40;
  return true;
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
