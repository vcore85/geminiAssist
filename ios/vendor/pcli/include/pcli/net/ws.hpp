#pragma once

#include "pcli/net/socket.hpp"
#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace tls {
class Session;
}

namespace ws {

/// WebSocket 客户端（RFC 6455）。可叠在明文 fd 或已握手的 TLS 之上。
class Session {
 public:
  Session();
  ~Session();

  bool Open(net::Socket fd, tls::Session* tls, const std::string& path, const std::string& host);
  int Handshake();
  bool Ready() const;
  int Read(std::uint8_t* buf, std::size_t n);
  int Write(const std::uint8_t* data, std::size_t n);
  void Shutdown();
  bool WantWrite() const;

 private:
  Session(const Session&);
  Session& operator=(const Session&);
  void* impl_;
};

bool SelfCheck();

/// 标准 base64（带 = 填充）。
void B64(const std::uint8_t* in, std::size_t n, std::string* out);
/// RFC 6455 4.2.2：Sec-WebSocket-Accept = base64(SHA1(key + GUID))。
bool AcceptKey(const std::string& key_b64, std::string* accept);

}  // namespace ws
}  // namespace pcli
