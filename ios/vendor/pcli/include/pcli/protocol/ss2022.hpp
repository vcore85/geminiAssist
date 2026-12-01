#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// 配置里的方法和 base64 密钥长度是否匹配。不含冒号（不接受 identity 头）。
bool SsConfigOk(const std::string& method, const std::string& psk_b64);
struct SsAddr {
  std::uint32_t be_addr;
  std::uint16_t port;
  std::string domain;
  SsAddr() : be_addr(0), port(0) {}
};

/// 一条 TCP。请求带 salt、时间戳和目标地址。响应头里必须带回请求 salt。
/// 用户字节按长度块 2+16、载荷块上限 0x3FFF 转发。
class Ss2022 {
 public:
  Ss2022();
  ~Ss2022();

  bool Start(const std::string& method, const std::string& psk_b64, const SsAddr& addr,
             std::vector<std::uint8_t>* header);
  int Feed(const std::uint8_t* data, std::size_t n,
           std::vector<std::vector<std::uint8_t> >* pieces);
  bool Seal(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out);
  bool HeaderDone() const;

 private:
  struct Impl;
  Impl* impl_;
  Ss2022(const Ss2022&);
  Ss2022& operator=(const Ss2022&);
};

/// 一条 UDP 流。AES 用会话子密钥，ChaCha 用 XChaCha20-Poly1305。每个包独立。
class SsUdp {
 public:
  SsUdp();
  ~SsUdp();

  bool Init(const std::string& method, const std::string& psk_b64);
  bool Seal(const SsAddr& addr, const std::uint8_t* data, std::size_t n,
            std::vector<std::uint8_t>* out);
  int Open(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* payload);
  /// 最近一次 Open 解出的来源。还没成功过时地址和端口是 0。
  const SsAddr& Peer() const;

 private:
  struct Impl;
  Impl* impl_;
  SsUdp(const SsUdp&);
  SsUdp& operator=(const SsUdp&);
};

}  // namespace protocol
}  // namespace pcli
