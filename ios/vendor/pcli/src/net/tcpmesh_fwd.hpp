#pragma once

#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct ssl_ctx_st;
struct ssl_st;

namespace pcli {
namespace tcpmesh {

/// IPv4 / IPv6 CIDR 匹配规则（地址已按前缀长度归零主机位）。
struct CidrRule {
  int family;
  std::uint8_t addr[16];
  std::uint8_t prefix_len;

  CidrRule() : family(0), addr(), prefix_len(0) {}
};

/// 解析 IPv4（如 "10.99.0.0/24"）或 IPv6（如 "fc00::/7"）CIDR 文本。
bool ParseCidr(const std::string& text, CidrRule* out);

/// 判断单个 IP 文本是否命中指定 CIDR 规则。
bool MatchCidr(const CidrRule& rule, const std::string& ip_text);

/// 判断单个 IP 文本是否命中任一 CIDR 规则。
bool MatchAnyCidr(const std::vector<CidrRule>& rules, const std::string& ip_text);

/// 判断 IP 文本是否属于回环、RFC1918 私网、CGNAT/WG（100.64.0.0/10）或 IPv6 ULA/链路本地地址。
bool IsPrivateOrLoopbackIp(const std::string& ip_text);

/// 校验模式 T1 明文转发监听地址：
/// 回环与私网/WG 地址允许；通配地址（0.0.0.0 / ::）仅在 allow_plain_fwd_lan 为真时允许；公网地址一律拒绝。
bool ValidatePlainListenAddr(const std::string& listen_ip, bool allow_plain_fwd_lan);

/// 解析 64 位十六进制 SHA-256 指纹（支持大小写及可选字节间冒号分隔）。
bool ParseSha256Hex(const std::string& hex, std::uint8_t out[32]);

/// 将 32 字节 SHA-256 摘要格式化为 64 字符小写十六进制串。
std::string FormatSha256Hex(const std::uint8_t digest[32]);

class FwdConn;

/// 模式 T2 Hub 转发服务端 TLS 1.3 上下文（强制仅允许 TLS 1.3）。
class FwdTlsServerCtx {
 public:
  FwdTlsServerCtx();
  ~FwdTlsServerCtx();

  /// 从 PEM 证书链与私钥文件初始化上下文。
  bool InitFromFiles(const std::string& cert_path, const std::string& key_path);
  /// 从内存 PEM 证书链与私钥初始化上下文。
  bool InitFromPem(const std::string& cert_pem, const std::string& key_pem);
  /// 输出叶证书 DER 的 SHA-256 指纹。
  bool CertSha256(std::uint8_t out[32]) const;
  /// 是否已完成初始化。
  bool Ready() const;

 private:
  friend class FwdConn;
  FwdTlsServerCtx(const FwdTlsServerCtx&);
  FwdTlsServerCtx& operator=(const FwdTlsServerCtx&);
  void Reset();

  ssl_ctx_st* ctx_;
  std::uint8_t cert_sha256_[32];
  bool ready_;
};

/// 模式 T2 Relay 转发客户端 TLS 1.3 上下文（强制仅允许 TLS 1.3 与叶证书 SHA-256 钉扎）。
class FwdTlsClientCtx {
 public:
  FwdTlsClientCtx();
  ~FwdTlsClientCtx();

  /// 使用 32 字节叶证书 DER SHA-256 指纹初始化。
  bool InitWithPin(const std::uint8_t cert_sha256[32]);
  /// 使用十六进制 SHA-256 指纹字符串初始化。
  bool InitWithPin(const std::string& cert_sha256_hex);
  /// 是否已完成初始化。
  bool Ready() const;

 private:
  friend class FwdConn;
  FwdTlsClientCtx(const FwdTlsClientCtx&);
  FwdTlsClientCtx& operator=(const FwdTlsClientCtx&);
  void Reset();

  ssl_ctx_st* ctx_;
  std::uint8_t pin_sha256_[32];
  bool ready_;
};

/// 非阻塞转发连接统一封装：支持模式 T1（明文）与模式 T2（TLS 1.3）。
/// 底层 fd 所有权归调用方，析构不会关闭 fd。
class FwdConn {
 public:
  FwdConn();
  ~FwdConn();

  /// 以模式 T1 明文方式绑定非阻塞套接字。
  bool OpenPlain(net::Socket fd);
  /// 以模式 T2 TLS 1.3 客户端方式绑定非阻塞套接字（握手完成后校验叶证书 SHA-256）。
  bool OpenTlsClient(net::Socket fd, const FwdTlsClientCtx& ctx);
  /// 以模式 T2 TLS 1.3 服务端方式绑定非阻塞套接字。
  bool OpenTlsServer(net::Socket fd, const FwdTlsServerCtx& ctx);

  /// 推进握手：1 完成，0 进行中/需等待，-2 失败（含证书钉扎不匹配）。
  int Handshake();
  /// 非阻塞读：>0 已读字节数，0 对端 EOF，-1 EAGAIN，-2 失败。
  int Read(std::uint8_t* buf, std::size_t n);
  /// 非阻塞写：>0 已写字节数，-1 EAGAIN，-2 失败。
  int Write(const std::uint8_t* data, std::size_t n);
  /// 发起写半关闭或发送 TLS close_notify。
  void Shutdown();

  /// 上次操作是否因需要写事件而挂起。
  bool WantWrite() const;
  /// 是否为 TLS 1.3 转发连接。
  bool IsTls() const;
  /// 是否存在已解密未取出的字节（SSL_pending）。
  bool Pending() const;
  /// 握手完成后是否确认协商为 TLS 1.3。
  bool IsTls13() const;
  /// 返回绑定的底层套接字。
  net::Socket Fd() const;

 private:
  FwdConn(const FwdConn&);
  FwdConn& operator=(const FwdConn&);
  void Reset();
  bool VerifyClientPin();

  net::Socket fd_;
  ssl_st* ssl_;
  std::uint8_t expected_pin_[32];
  bool is_tls_;
  bool is_client_;
  bool handshake_done_;
  bool want_write_;
  bool failed_;
};

/// 生成单元测试用临时自签名 ECDSA P-256 证书与私钥 PEM，并可选输出叶证书 DER SHA-256。
bool GenerateSelfSignedTestCertPem(std::string* cert_pem,
                                   std::string* key_pem,
                                   std::uint8_t sha256_out[32]);

}  // namespace tcpmesh
}  // namespace pcli
