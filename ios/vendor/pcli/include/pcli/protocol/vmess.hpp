#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// VMess AEAD 的目标。domain 非空时用域名，否则用 IPv4。
/// cmd 为 0x01（TCP）或 0x02（UDP）。
struct VmessAddr {
  std::uint32_t be_addr;
  std::uint16_t port;
  std::uint8_t cmd;
  std::string domain;
  VmessAddr() : be_addr(0), port(0), cmd(0x01) {}
};

/// 一条 AEAD 会话。只做 aes-128-gcm，alterId 必须是 0。
/// Start 写出带时间戳的请求头。Feed 吃服务端字节并吐出明文分片。
/// UDP 时每个分片是一个包。Seal 把一块用户字节打成一个 chunk。
class Vmess {
 public:
  Vmess();
  ~Vmess();

  bool Start(const std::string& uuid, const VmessAddr& addr, std::vector<std::uint8_t>* header);
  int Feed(const std::uint8_t* data, std::size_t n,
           std::vector<std::vector<std::uint8_t> >* pieces);
  bool Seal(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out);
  bool SealEof(std::vector<std::uint8_t>* out);
  bool HeaderDone() const;
  bool PeerFin() const;

 private:
  struct Impl;
  Impl* impl_;
  Vmess(const Vmess&);
  Vmess& operator=(const Vmess&);
};

}  // namespace protocol
}  // namespace pcli
