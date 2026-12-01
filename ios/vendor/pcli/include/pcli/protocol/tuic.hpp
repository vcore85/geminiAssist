#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// TUIC v5 版本号。见 tuic-protocol SPEC.md。
enum { kTuicVer = 0x05 };

enum TuicCmd {
  kTuicAuth = 0x00,
  kTuicConnect = 0x01,
  kTuicPacket = 0x02,
  kTuicDissociate = 0x03,
  kTuicHeartbeat = 0x04
};

enum TuicAddr {
  kTuicAddrDomain = 0x00,
  kTuicAddrIpv4 = 0x01,
  kTuicAddrIpv6 = 0x02,
  kTuicAddrNone = 0xff
};

enum TuicUdpMode { kTuicUdpNative = 0, kTuicUdpQuic = 1 };

/// 把 UUID 文本解成 16 字节。允许带或不带连字符。
bool TuicParseUuid(const std::string& text, std::uint8_t out[16]);

/// 地址：IPv4 或域名。be_addr 是网络序。
struct TuicTarget {
  std::uint32_t be_addr;
  std::uint16_t port;
  std::string domain;
  TuicTarget() : be_addr(0), port(0) {}
};

bool TuicPutAddr(const TuicTarget& addr, std::vector<std::uint8_t>* out);
/// 解地址。成功返回消耗字节数，失败返回 0。
std::size_t TuicTakeAddr(const std::uint8_t* p, std::size_t n, TuicTarget* addr);

/// Authenticate：VER TYPE UUID TOKEN，共 50 字节。
bool TuicEncodeAuth(const std::uint8_t uuid[16], const std::uint8_t token[32],
                    std::vector<std::uint8_t>* out);

/// Connect：VER TYPE ADDR。
bool TuicEncodeConnect(const TuicTarget& addr, std::vector<std::uint8_t>* out);

/// Packet 头（不含载荷）。native 模式下整段放进 QUIC 数据报。
struct TuicPktHdr {
  std::uint16_t assoc_id;
  std::uint16_t pkt_id;
  std::uint8_t frag_total;
  std::uint8_t frag_id;
  std::uint16_t size;
  TuicTarget addr;
  TuicPktHdr()
      : assoc_id(0), pkt_id(0), frag_total(1), frag_id(0), size(0) {}
};

bool TuicEncodePacket(const TuicPktHdr& hdr, const std::uint8_t* payload, std::size_t n,
                      std::vector<std::uint8_t>* out);
/// 解 Packet。成功时 *used 是头+载荷长度，payload 指向载荷。
bool TuicDecodePacket(const std::uint8_t* p, std::size_t n, TuicPktHdr* hdr,
                      const std::uint8_t** payload, std::size_t* used);

bool TuicEncodeHeartbeat(std::vector<std::uint8_t>* out);
bool TuicEncodeDissociate(std::uint16_t assoc_id, std::vector<std::uint8_t>* out);

/// 启动自检。失败时调用方应拒绝拨号。
bool TuicCodecOk();

}  // namespace protocol
}  // namespace pcli
