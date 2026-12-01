#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// 明文 Trojan 的目标。domain 非空时用域名地址，否则用 IPv4。
/// cmd 为 0x01（TCP）或 0x03（UDP）。
struct TrojanAddr {
  std::uint32_t be_addr;
  std::uint16_t port;
  std::uint8_t cmd;
  std::string domain;
  TrojanAddr() : be_addr(0), port(0), cmd(0x01) {}
};

/// 生成 Trojan 请求头（不含 TLS）。password 不会被写入日志。
bool TrojanHeader(const std::string& password, const TrojanAddr& addr,
                  std::vector<std::uint8_t>* out);

/// Trojan UDP 帧：[ATYP][ADDR][PORT][LEN 2][CRLF][payload]。
bool TrojanUdpFrame(const TrojanAddr& addr, const std::vector<std::uint8_t>& payload,
                    std::vector<std::uint8_t>* out);

}  // namespace protocol
}  // namespace pcli
