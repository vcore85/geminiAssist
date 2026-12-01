#pragma once

#include "pcli/net/socket.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace tls {

/// 客户端 TLS 参数。verify 为真时用系统信任库，并可附加 ca_file。
struct Opts {
  bool verify;
  std::string sni;
  std::string ca_file;
  /// 非空且 sni 为空时按证书里的 IP SAN 校验（DoT / DoH 只写了 IP 的情况）。
  std::string verify_ip;
  /// 可选 ALPN 列表，空格或逗号分隔，例如 "h2" 或 "h2 http/1.1"。空则不设。
  std::string alpn;
  /// REALITY：服务端 X25519 公钥原文 32 字节。非空时改走 reality::Conn，verify / ca_file 不用。
  std::string reality_public_key;
  /// REALITY short id 原文，0–8 字节。
  std::string reality_short_id;
  /// REALITY 浏览器指纹（chrome / firefox / safari），空则 picotls 原样的 ClientHello。
  std::string reality_fingerprint;
  Opts() : verify(true) {}
};

/// 非阻塞 TLS 会话。fd 仍由调用方关闭。
/// Read/Write：正数为字节，0 为对端关闭，-1 为稍后重试，-2 为失败。
class Session {
 public:
  Session();
  ~Session();

  bool Open(net::Socket fd, const Opts& opts);
  /// 内存 BIO：密文走 PullCipher / PushCipher，给代理流上再叠一层 TLS（DoT/DoH）。
  bool OpenMem(const Opts& opts);
  bool Mem() const;
  /// 取出待发密文。正数、0 暂无、-2 失败。
  int PullCipher(std::uint8_t* buf, std::size_t n);
  /// 喂入收到的密文。正数已吃、0 暂满、-2 失败。
  int PushCipher(const std::uint8_t* data, std::size_t n);
  int Handshake();
  int Read(std::uint8_t* buf, std::size_t n);
  int Write(const std::uint8_t* data, std::size_t n);
  void Shutdown();
  bool WantWrite() const;
  /// 已解密、还没被 Read 取走的字节（SSL_pending）。这部分不会再触发 POLLIN。
  bool Pending() const;
  /// 协商出的是 TLS 1.3（REALITY 总是）。
  bool Tls13() const;
  /// XTLS Vision 转直连时调用：把已解密未取走的明文、再把已收到未解密的密文依次追加到 out。
  /// 之后不能再对这个方向调 Read。
  bool TakeBuffered(std::vector<std::uint8_t>* out);

 private:
  Session(const Session&);
  Session& operator=(const Session&);
  bool OpenReality(net::Socket fd, const Opts& opts);

  struct Impl;
  Impl* impl_;
};

}  // namespace tls
}  // namespace pcli
