#pragma once

#include "pcli/net/sniff.hpp"
#include "pcli/route/table.hpp"

#include <cstddef>
#include <cstdint>

namespace pcli {
namespace stack {

/// 嗅探结果 → 规则 protocol 条件的位。
inline int FlowProtoOf(net::SniffProto p) {
  switch (p) {
    case net::kSniffTls:
      return route::kFlowProtoTls;
    case net::kSniffHttp:
      return route::kFlowProtoHttp;
    case net::kSniffQuic:
      return route::kFlowProtoQuic;
    case net::kSniffDns:
      return route::kFlowProtoDns;
    default:
      return route::kFlowProtoNone;
  }
}

/// TCP 流的规则上下文。地址为网络序，端口为主机序。
inline route::FlowInfo TcpFlow(std::uint32_t src_be, std::uint16_t src_port,
                               std::uint16_t dst_port, net::SniffProto proto) {
  route::FlowInfo f;
  f.src_be = src_be;
  f.src_port = src_port;
  f.dst_port = dst_port;
  f.network = route::kFlowNetTcp;
  f.protocol = FlowProtoOf(proto);
  return f;
}

/// UDP 流的规则上下文；payload 是第一包，用来认 QUIC / DNS。
inline route::FlowInfo UdpFlow(std::uint32_t src_be, std::uint16_t src_port,
                               std::uint16_t dst_port, const std::uint8_t* payload,
                               std::size_t len) {
  route::FlowInfo f;
  f.src_be = src_be;
  f.src_port = src_port;
  f.dst_port = dst_port;
  f.network = route::kFlowNetUdp;
  f.protocol = FlowProtoOf(net::SniffUdp(payload, len, dst_port));
  return f;
}

/// UDP 每包都要选路，但 QUIC 只有 Initial 包认得出：按五元组记住认出的协议，
/// 后续短包头的包沿用。定长哈希表，冲突就覆盖（最坏退回"协议未知"）。只在栈线程用。
class FlowProtoMemo {
 public:
  FlowProtoMemo() : slots_() {}

  /// proto 是本包认出的协议位（0 表示没认出）；返回这条流该用的协议位。
  int Note(std::uint32_t src_be, std::uint32_t dst_be, std::uint16_t sport, std::uint16_t dport,
           int proto) {
    const std::uint32_t h = src_be ^ (dst_be * 2654435761u) ^ (static_cast<std::uint32_t>(sport) << 16) ^ dport;
    Slot& s = slots_[(h ^ (h >> 9)) % kSlots];
    const bool same = s.src_be == src_be && s.dst_be == dst_be && s.sport == sport && s.dport == dport;
    if (proto != 0) {
      s.src_be = src_be;
      s.dst_be = dst_be;
      s.sport = sport;
      s.dport = dport;
      s.proto = proto;
      return proto;
    }
    return same ? s.proto : 0;
  }

 private:
  static const std::size_t kSlots = 512;
  struct Slot {
    std::uint32_t src_be;
    std::uint32_t dst_be;
    std::uint16_t sport;
    std::uint16_t dport;
    int proto;
  };
  Slot slots_[kSlots];
};

}  // namespace stack
}  // namespace pcli
