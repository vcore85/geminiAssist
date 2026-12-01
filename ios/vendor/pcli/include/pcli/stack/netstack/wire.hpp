#pragma once

#include <cstddef>
#include <cstdint>

namespace pcli {
namespace stack {
namespace netstack {

const std::uint8_t kTcpFin = 0x01;
const std::uint8_t kTcpSyn = 0x02;
const std::uint8_t kTcpRst = 0x04;
const std::uint8_t kTcpPsh = 0x08;
const std::uint8_t kTcpAck = 0x10;

/// 一帧 IPv4 TCP。地址是报文里的原样四字节（不是主机序整数）。
struct TcpSeg {
  std::uint32_t src_be;
  std::uint32_t dst_be;
  std::uint16_t sport;
  std::uint16_t dport;
  std::uint32_t seq;
  std::uint32_t ack;
  std::uint16_t wnd;
  std::uint16_t mss;
  std::uint16_t ip_id;
  int wscale;
  std::uint8_t flags;
  bool sack_perm;
  bool ts_ok;
  std::uint32_t ts_val;
  std::uint32_t ts_ecr;
  int sack_n;
  std::uint32_t sack_l[4];
  std::uint32_t sack_r[4];
  const std::uint8_t* payload;
  std::size_t len;
  TcpSeg();
};

/// ParseTcp 的结果。payload 指向调用方缓冲，不另拷贝。
struct ParsedTcp {
  TcpSeg seg;
  bool ok;
  ParsedTcp();
};

/// WriteTcp 的输出。
struct BuiltTcp {
  std::uint8_t* data;
  std::size_t cap;
  std::size_t size;
  BuiltTcp();
};

/// 解析无 IP 选项、未分片的 IPv4 TCP，并核对 IP/TCP 校验和。
bool ParseTcp(const std::uint8_t* frame, std::size_t n, ParsedTcp* out);
/// 解析 IPv4 TCP；skip_csum 为真时跳过 TCP 全量校验和（TUN offload 已担保）。
bool ParseTcp(const std::uint8_t* frame, std::size_t n, ParsedTcp* out, bool skip_csum);

/// 组一帧 IPv4 TCP。SYN 且带了 mss 或 wscale 时写入选项。
bool WriteTcp(const TcpSeg& seg, BuiltTcp* out);
/// 仅写 IPv4+TCP 头（不含负载拷贝）。partial_csum 为真时 TCP 校验和栏写伪首部部分和（O(1)）。
bool WriteTcpHeader(const TcpSeg& seg, bool partial_csum, BuiltTcp* out);

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
