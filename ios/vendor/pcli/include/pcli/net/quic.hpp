#pragma once

#include <cstddef>

namespace pcli {
namespace quic {

/// 客户端自选连接 ID 长度（对端发来的短包 DCID 就是它）。
/// quic-go 估 DATAGRAM 上限时按 20 字节 CID 扣头，没算包号和帧头；
/// 首包 MTU 1280 时余量只够 CID+包号 ≤17 字节。CID 17 字节时 Hysteria2
/// 服务端按上限切出的首片装不进包被静默丢掉，>~1250 字节的 UDP 下行
/// （QUIC 握手）收不到。quic-go 自己用 4，这里取 8。
const std::size_t kClientScidLen = 8;

/// 确认编进来的是 ngtcp2 1.25.0。失败时已经写了 stderr。
bool SelfCheck();

}  // namespace quic
}  // namespace pcli
