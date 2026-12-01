#pragma once

#include "pcli/net/socket.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace reality {

/// REALITY 客户端参数。public_key 是服务端 X25519 公钥原文 32 字节，short_id 是 0–8 字节原文。
/// sni 必须是服务端 serverNames 里的名字。
struct Opts {
  std::string sni;
  std::string public_key;
  std::string short_id;
  /// ClientHello 的 ALPN，逗号或空格分隔。空则用 "h2,http/1.1"。
  std::string alpn;
  /// 浏览器指纹，tlsfp::Normalize 之后的名字（chrome / firefox / safari）。空则用 picotls 原样的 ClientHello。
  std::string fingerprint;
  /// 是否启用 TLS 1.3 Exporter（默认 false，不影响既有 VLESS REALITY 行为）。
  bool enable_exporter;

  Opts() : enable_exporter(false) {}
};

/// 解码 base64url（不带填充，xray `x25519` 输出格式）公钥，得到 32 字节。
bool DecodePublicKey(const std::string& text, std::string* out);

/// 解码十六进制 short id（0–16 个十六进制字符，偶数长度）。
bool DecodeShortId(const std::string& text, std::string* out);

/// 基于 picotls 的 REALITY TLS 1.3 客户端，接口语义同 tls::Session。
/// session id 按 Xray REALITY 客户端加密；服务端证书必须是用认证密钥 HMAC 过的临时 ed25519 证书，
/// 否则握手失败（不做“爬虫”回落）。Opts::fingerprint 为空时 ClientHello 是 picotls 原样，否则按 tls_fp 重排成浏览器布局。
/// Read/Write：正数为字节，0 为对端关闭，-1 为稍后重试，-2 为失败。
/// Write 返回 -1 时，调用方必须用同一份数据重试（与 OpenSSL 相同）。握手没完成时 Read/Write 会先推进握手。
class Conn {
 public:
  Conn();
  ~Conn();

  bool Open(net::Socket fd, const Opts& opts);
  /// 1 完成，0 继续等，-2 失败（含服务端不是 REALITY、返回真证书）。
  int Handshake();
  int Read(std::uint8_t* buf, std::size_t n);
  int Write(const std::uint8_t* data, std::size_t n);
  void Shutdown();
  bool WantWrite() const;
  bool Pending() const;
  /// 导出 RFC 8446 Exporter 密钥（仅在 Opts::enable_exporter 为 true 且握手完成后可用）。
  bool ExportSecret(const char* label, std::uint8_t* out, std::size_t out_len) const;
  /// 见 tls::Session::TakeBuffered：未取走的明文和未解密的密文追加到 out。
  bool TakeBuffered(std::vector<std::uint8_t>* out);

  /// 实现细节，只给 reality.cpp 里的 picotls 回调用。
  struct Impl;

 private:
  Conn(const Conn&);
  Conn& operator=(const Conn&);
  /// 与 OpenSSL 相同，握手没完成时 Read/Write 先推进握手。1 已完成，-1 稍后，-2 失败。
  int ImplicitHandshake();

  Impl* impl_;
};

}  // namespace reality
}  // namespace pcli
