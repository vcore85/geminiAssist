#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace tls {
class Session;
}

namespace anytls {

/// AnyTLS 会话（TLS 之上）。本刀：每条代理流一条 TLS，不做空闲会话池复用。
class Session {
 public:
  Session();
  ~Session();

  /// dest_host/port 为代理目标；udp=true 时目标为 UoT 魔术域名，随后 Write 走 UoT v2。
  bool Open(tls::Session* tls, const std::string& password, const std::string& dest_host,
            std::uint16_t dest_port, bool udp);
  int Handshake();
  bool Ready() const;
  int Read(std::uint8_t* buf, std::size_t n);
  /// Bytes (or a pending EOF) that Read can return without new POLLIN: decoded
  /// stream data, TLS records already decrypted, or the peer's FIN.
  bool Buffered() const;
  int Write(const std::uint8_t* data, std::size_t n);
  void Shutdown();
  bool WantWrite() const;

 private:
  Session(const Session&);
  Session& operator=(const Session&);
  void* impl_;
};

bool SelfCheck();

}  // namespace anytls
}  // namespace pcli
