#pragma once

#include "pcli/net/socket.hpp"
#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace tls {
class Session;
}

namespace gun {

/// gRPC / gun 传输客户端（HTTP/2 + Hunk 双向流）。可叠明文 h2c 或 TLS(ALPN=h2)。
class Session {
 public:
  Session();
  ~Session();

  /// service 为服务名（如 GunService），authority 为 :authority。
  bool Open(net::Socket fd, tls::Session* tls, const std::string& service,
            const std::string& authority);
  int Handshake();
  bool Ready() const;
  int Read(std::uint8_t* buf, std::size_t n);
  int Write(const std::uint8_t* data, std::size_t n);
  void Shutdown();
  bool WantWrite() const;
  /// 已从套接字收下、还没交给调用方的字节（正文缓冲或 TLS 里已解密的记录）。
  /// 为真时 poll 不会再提醒，调用方要接着 Read，不能等下一次 POLLIN。
  bool Buffered() const;

 private:
  Session(const Session&);
  Session& operator=(const Session&);
  void* impl_;
};

bool SelfCheck();

}  // namespace gun
}  // namespace pcli
