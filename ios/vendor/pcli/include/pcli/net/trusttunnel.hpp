#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace tls {
class Session;
}

namespace trusttunnel {

/// TrustTunnel 客户端（本刀：HTTP/2 over TLS，TCP=CONNECT，UDP=`_udp2` 复用流）。
class Session {
 public:
  Session();
  ~Session();

  /// tcp：authority=host:port；udp：走 `_udp2`，Write/Read 为整包 payload（内部加头）。
  bool Open(tls::Session* tls, const std::string& user, const std::string& pass,
            const std::string& authority, bool udp, std::uint32_t src_be, std::uint16_t sport,
            std::uint32_t dst_be, std::uint16_t dport);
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

}  // namespace trusttunnel
}  // namespace pcli
