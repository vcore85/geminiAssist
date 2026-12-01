#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace net {

/// 首包嗅探结果。TCP 识别 HTTP/1.x Host 与 TLS ClientHello SNI；UDP 只认协议（SniffUdp）。
enum SniffProto { kSniffNone = 0, kSniffHttp = 1, kSniffTls = 2, kSniffQuic = 3, kSniffDns = 4 };

enum SniffStatus {
  kSniffNeedMore = 0,  ///< 字节不够，继续攒
  kSniffFound = 1,     ///< 已得到域名
  kSniffGiveUp = 2     ///< 不是目标协议或无法再解析
};

struct SniffHit {
  SniffProto proto;
  std::string domain;
  SniffHit() : proto(kSniffNone) {}
};

/// 解析缓冲区。不修改输入。成功时 domain 已小写且去掉尾点。
SniffStatus TrySniff(const std::uint8_t* data, std::size_t len, SniffHit* out);

/// UDP 首包只判协议，不解域名：QUIC Initial（长包头，v1 / v2 / draft-29，≥1200 字节）、
/// 发往 53 端口的 DNS 查询。供规则的 protocol 条件用。
SniffProto SniffUdp(const std::uint8_t* data, std::size_t len, std::uint16_t dst_port);

/// 启动时自检：HTTP Host 与 TLS SNI 样例。
bool SniffSelfCheck();

}  // namespace net
}  // namespace pcli
