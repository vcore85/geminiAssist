#include "net/tcpmesh_fwd.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cerrno>
#include <climits>
#include <cstring>

#if OPENSSL_VERSION_NUMBER < 0x10101000L
#error "OpenSSL 1.1.1 or newer with TLS 1.3 is required"
#endif

namespace pcli {
namespace tcpmesh {
namespace {

/// 限制单次收发长度不超过 INT_MAX。
int ClampTransferSize(std::size_t n) {
  return n > static_cast<std::size_t>(INT_MAX) ? INT_MAX : static_cast<int>(n);
}

/// 获取最近一次套接字错误码（独立于 socket.cpp 以便单测独立链接）。
int LastSockErr() {
#if defined(_WIN32)
  return ::WSAGetLastError();
#else
  return errno;
#endif
}

bool IsWouldBlockErr(int err) {
#if defined(_WIN32)
  return err == WSAEWOULDBLOCK;
#else
  return err == EAGAIN || err == EWOULDBLOCK;
#endif
}

bool IsInterruptedErr(int err) {
#if defined(_WIN32)
  return err == WSAEINTR;
#else
  return err == EINTR;
#endif
}

/// 解析单个 IPv4 或 IPv6 文本地址到原始网络序字节。
bool ParseIpBytes(const std::string& ip_text, int* family_out, std::uint8_t out[16]) {
  if (family_out == 0 || out == 0 || ip_text.empty()) {
    return false;
  }
  std::memset(out, 0, 16);
  if (::inet_pton(AF_INET, ip_text.c_str(), out) == 1) {
    *family_out = AF_INET;
    return true;
  }
  if (::inet_pton(AF_INET6, ip_text.c_str(), out) == 1) {
    *family_out = AF_INET6;
    return true;
  }
  return false;
}

/// 将地址前缀长度之外的主机位全部清零。
void MaskAddrPrefix(std::uint8_t addr[16], int total_bytes, std::uint8_t prefix_len) {
  const int full_bytes = static_cast<int>(prefix_len / 8);
  const int rem_bits = static_cast<int>(prefix_len % 8);
  if (full_bytes < total_bytes) {
    if (rem_bits > 0) {
      const std::uint8_t mask = static_cast<std::uint8_t>(0xFFu << (8 - rem_bits));
      addr[full_bytes] = static_cast<std::uint8_t>(addr[full_bytes] & mask);
      if (full_bytes + 1 < total_bytes) {
        std::memset(addr + full_bytes + 1, 0, static_cast<std::size_t>(total_bytes - full_bytes - 1));
      }
    } else {
      std::memset(addr + full_bytes, 0, static_cast<std::size_t>(total_bytes - full_bytes));
    }
  }
}

/// 解析非负十进制前缀长度，拒绝前导零与非数字字符。
bool ParsePrefixLen(const std::string& s, int max_bits, std::uint8_t* out) {
  if (s.empty() || out == 0) {
    return false;
  }
  if (s.size() > 1 && s[0] == '0') {
    return false;
  }
  int val = 0;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] < '0' || s[i] > '9') {
      return false;
    }
    val = val * 10 + (s[i] - '0');
    if (val > max_bits) {
      return false;
    }
  }
  *out = static_cast<std::uint8_t>(val);
  return true;
}

bool IsIpv4MappedIpv6(const std::uint8_t addr[16]) {
  for (int i = 0; i < 10; ++i) {
    if (addr[i] != 0) {
      return false;
    }
  }
  return addr[10] == 0xFFu && addr[11] == 0xFFu;
}

bool IsIpv4Loopback(const std::uint8_t b[4]) {
  return b[0] == 127u;
}

bool IsIpv4PrivateNotLoopback(const std::uint8_t b[4]) {
  if (b[0] == 10u) {
    return true;
  }
  if (b[0] == 172u && (b[1] & 0xF0u) == 16u) {
    return true;
  }
  if (b[0] == 192u && b[1] == 168u) {
    return true;
  }
  if (b[0] == 100u && (b[1] & 0xC0u) == 64u) {
    return true;
  }
  return false;
}

bool IsIpv4Wildcard(const std::uint8_t b[4]) {
  return b[0] == 0u && b[1] == 0u && b[2] == 0u && b[3] == 0u;
}

bool IsIpv6Loopback(const std::uint8_t b[16]) {
  for (int i = 0; i < 15; ++i) {
    if (b[i] != 0u) {
      return false;
    }
  }
  return b[15] == 1u;
}

bool IsIpv6Wildcard(const std::uint8_t b[16]) {
  for (int i = 0; i < 16; ++i) {
    if (b[i] != 0u) {
      return false;
    }
  }
  return true;
}

bool IsIpv6PrivateNotLoopback(const std::uint8_t b[16]) {
  if ((b[0] & 0xFEu) == 0xFCu) {
    return true;  // fc00::/7
  }
  if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u) {
    return true;  // fe80::/10
  }
  return false;
}

int HexNibble(char ch) {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return 10 + (ch - 'a');
  }
  if (ch >= 'A' && ch <= 'F') {
    return 10 + (ch - 'A');
  }
  return -1;
}

/// 为转发 TLS 上下文配置强制仅 TLS 1.3 及非阻塞模式选项。
bool ConfigureCommonTls13Ctx(SSL_CTX* ctx) {
  if (ctx == 0) {
    return false;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
    return false;
  }
  if (SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    return false;
  }
  unsigned long opts = SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET;
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
  opts |= SSL_OP_IGNORE_UNEXPECTED_EOF;
#endif
  SSL_CTX_set_options(ctx, opts);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  return true;
}

/// 计算 X509 证书 DER 编码的 SHA-256 摘要。
bool ComputeX509Sha256(const X509* cert, std::uint8_t out[32]) {
  if (cert == 0 || out == 0) {
    return false;
  }
  unsigned int digest_len = 0;
  if (X509_digest(cert, EVP_sha256(), out, &digest_len) != 1) {
    return false;
  }
  return digest_len == 32u;
}

/// 从内存 PEM 加载服务端叶证书与可选中间证书链。
bool LoadCertChainFromPem(SSL_CTX* ctx, const std::string& cert_pem) {
  if (ctx == 0 || cert_pem.empty()) {
    return false;
  }
  BIO* bio = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
  if (bio == 0) {
    return false;
  }
  ERR_clear_error();
  X509* leaf = PEM_read_bio_X509(bio, 0, 0, 0);
  if (leaf == 0) {
    BIO_free(bio);
    return false;
  }
  if (SSL_CTX_use_certificate(ctx, leaf) != 1) {
    X509_free(leaf);
    BIO_free(bio);
    return false;
  }
  X509_free(leaf);

  for (;;) {
    ERR_clear_error();
    X509* ca = PEM_read_bio_X509(bio, 0, 0, 0);
    if (ca == 0) {
      const unsigned long err = ERR_peek_last_error();
      ERR_clear_error();
      if (ERR_GET_LIB(err) == ERR_LIB_PEM && ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
        break;
      }
      BIO_free(bio);
      return false;
    }
    if (SSL_CTX_add_extra_chain_cert(ctx, ca) != 1) {
      X509_free(ca);
      BIO_free(bio);
      return false;
    }
  }
  BIO_free(bio);
  return true;
}

/// 从内存 PEM 加载服务端私钥。
bool LoadPrivateKeyFromPem(SSL_CTX* ctx, const std::string& key_pem) {
  if (ctx == 0 || key_pem.empty()) {
    return false;
  }
  BIO* bio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
  if (bio == 0) {
    return false;
  }
  ERR_clear_error();
  EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, 0, 0, 0);
  BIO_free(bio);
  if (pkey == 0) {
    return false;
  }
  const int ok = SSL_CTX_use_PrivateKey(ctx, pkey);
  EVP_PKEY_free(pkey);
  return ok == 1;
}

bool BioToString(BIO* bio, std::string* out) {
  if (bio == 0 || out == 0) {
    return false;
  }
  char* data = 0;
  const long len = BIO_get_mem_data(bio, &data);
  if (len <= 0 || data == 0) {
    return false;
  }
  out->assign(data, static_cast<std::size_t>(len));
  return true;
}

}  // namespace

bool ParseCidr(const std::string& text, CidrRule* out) {
  if (out == 0 || text.empty()) {
    return false;
  }
  const std::size_t slash = text.find('/');
  if (slash == std::string::npos || slash == 0 || slash + 1 >= text.size()) {
    return false;
  }
  if (text.find('/', slash + 1) != std::string::npos) {
    return false;
  }
  const std::string ip_part = text.substr(0, slash);
  const std::string prefix_part = text.substr(slash + 1);

  CidrRule parsed;
  if (!ParseIpBytes(ip_part, &parsed.family, parsed.addr)) {
    return false;
  }
  const int max_bits = (parsed.family == AF_INET) ? 32 : 128;
  if (!ParsePrefixLen(prefix_part, max_bits, &parsed.prefix_len)) {
    return false;
  }
  MaskAddrPrefix(parsed.addr, max_bits / 8, parsed.prefix_len);
  *out = parsed;
  return true;
}

bool MatchCidr(const CidrRule& rule, const std::string& ip_text) {
  if (rule.family != AF_INET && rule.family != AF_INET6) {
    return false;
  }
  const int max_bits = (rule.family == AF_INET) ? 32 : 128;
  if (rule.prefix_len > static_cast<std::uint8_t>(max_bits)) {
    return false;
  }
  int family = 0;
  std::uint8_t ip_bytes[16];
  if (!ParseIpBytes(ip_text, &family, ip_bytes) || family != rule.family) {
    return false;
  }
  const std::size_t full_bytes = static_cast<std::size_t>(rule.prefix_len / 8u);
  const unsigned int rem_bits = static_cast<unsigned int>(rule.prefix_len % 8u);
  if (full_bytes > 0 && std::memcmp(rule.addr, ip_bytes, full_bytes) != 0) {
    return false;
  }
  if (rem_bits > 0) {
    const std::uint8_t mask = static_cast<std::uint8_t>(0xFFu << (8u - rem_bits));
    if ((rule.addr[full_bytes] & mask) != (ip_bytes[full_bytes] & mask)) {
      return false;
    }
  }
  return true;
}

bool MatchAnyCidr(const std::vector<CidrRule>& rules, const std::string& ip_text) {
  for (std::size_t i = 0; i < rules.size(); ++i) {
    if (MatchCidr(rules[i], ip_text)) {
      return true;
    }
  }
  return false;
}

bool IsPrivateOrLoopbackIp(const std::string& ip_text) {
  int family = 0;
  std::uint8_t addr[16];
  if (!ParseIpBytes(ip_text, &family, addr)) {
    return false;
  }
  if (family == AF_INET) {
    return IsIpv4Loopback(addr) || IsIpv4PrivateNotLoopback(addr);
  }
  if (IsIpv4MappedIpv6(addr)) {
    return IsIpv4Loopback(addr + 12) || IsIpv4PrivateNotLoopback(addr + 12);
  }
  return IsIpv6Loopback(addr) || IsIpv6PrivateNotLoopback(addr);
}

bool ValidatePlainListenAddr(const std::string& listen_ip, bool allow_plain_fwd_lan) {
  int family = 0;
  std::uint8_t addr[16];
  if (!ParseIpBytes(listen_ip, &family, addr)) {
    return false;
  }
  if (family == AF_INET) {
    if (IsIpv4Loopback(addr) || IsIpv4PrivateNotLoopback(addr)) {
      return true;
    }
    if (IsIpv4Wildcard(addr)) {
      return allow_plain_fwd_lan;
    }
    return false;
  }
  if (IsIpv4MappedIpv6(addr)) {
    const std::uint8_t* v4 = addr + 12;
    if (IsIpv4Loopback(v4) || IsIpv4PrivateNotLoopback(v4)) {
      return true;
    }
    if (IsIpv4Wildcard(v4)) {
      return allow_plain_fwd_lan;
    }
    return false;
  }
  if (IsIpv6Loopback(addr) || IsIpv6PrivateNotLoopback(addr)) {
    return true;
  }
  if (IsIpv6Wildcard(addr)) {
    return allow_plain_fwd_lan;
  }
  return false;
}

bool ParseSha256Hex(const std::string& hex, std::uint8_t out[32]) {
  if (out == 0 || hex.empty()) {
    return false;
  }
  std::uint8_t tmp[32];
  std::size_t nibbles = 0;
  bool last_colon = false;
  for (std::size_t i = 0; i < hex.size(); ++i) {
    const char ch = hex[i];
    if (ch == ':') {
      if (nibbles == 0 || (nibbles % 2u) != 0 || last_colon || nibbles >= 64u) {
        return false;
      }
      last_colon = true;
      continue;
    }
    const int val = HexNibble(ch);
    if (val < 0 || nibbles >= 64u) {
      return false;
    }
    if ((nibbles % 2u) == 0) {
      tmp[nibbles / 2u] = static_cast<std::uint8_t>(val << 4);
    } else {
      tmp[nibbles / 2u] = static_cast<std::uint8_t>(tmp[nibbles / 2u] | val);
    }
    ++nibbles;
    last_colon = false;
  }
  if (nibbles != 64u || last_colon) {
    return false;
  }
  std::memcpy(out, tmp, 32);
  return true;
}

std::string FormatSha256Hex(const std::uint8_t digest[32]) {
  static const char kHex[] = "0123456789abcdef";
  if (digest == 0) {
    return std::string();
  }
  std::string out;
  out.resize(64);
  for (std::size_t i = 0; i < 32; ++i) {
    out[i * 2u] = kHex[(digest[i] >> 4) & 0x0Fu];
    out[i * 2u + 1u] = kHex[digest[i] & 0x0Fu];
  }
  return out;
}

FwdTlsServerCtx::FwdTlsServerCtx() : ctx_(0), cert_sha256_(), ready_(false) {}

FwdTlsServerCtx::~FwdTlsServerCtx() {
  Reset();
}

void FwdTlsServerCtx::Reset() {
  if (ctx_ != 0) {
    SSL_CTX_free(ctx_);
    ctx_ = 0;
  }
  std::memset(cert_sha256_, 0, sizeof(cert_sha256_));
  ready_ = false;
}

bool FwdTlsServerCtx::InitFromFiles(const std::string& cert_path, const std::string& key_path) {
  Reset();
  if (cert_path.empty() || key_path.empty()) {
    return false;
  }
  SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
  if (!ConfigureCommonTls13Ctx(ctx)) {
    SSL_CTX_free(ctx);
    return false;
  }
  ERR_clear_error();
  if (SSL_CTX_use_certificate_chain_file(ctx, cert_path.c_str()) != 1 ||
      SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1 ||
      SSL_CTX_check_private_key(ctx) != 1) {
    SSL_CTX_free(ctx);
    return false;
  }
  const X509* leaf = SSL_CTX_get0_certificate(ctx);
  if (!ComputeX509Sha256(leaf, cert_sha256_)) {
    SSL_CTX_free(ctx);
    return false;
  }
  ctx_ = ctx;
  ready_ = true;
  return true;
}

bool FwdTlsServerCtx::InitFromPem(const std::string& cert_pem, const std::string& key_pem) {
  Reset();
  SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
  if (!ConfigureCommonTls13Ctx(ctx)) {
    SSL_CTX_free(ctx);
    return false;
  }
  if (!LoadCertChainFromPem(ctx, cert_pem) ||
      !LoadPrivateKeyFromPem(ctx, key_pem) ||
      SSL_CTX_check_private_key(ctx) != 1) {
    SSL_CTX_free(ctx);
    return false;
  }
  const X509* leaf = SSL_CTX_get0_certificate(ctx);
  if (!ComputeX509Sha256(leaf, cert_sha256_)) {
    SSL_CTX_free(ctx);
    return false;
  }
  ctx_ = ctx;
  ready_ = true;
  return true;
}

bool FwdTlsServerCtx::CertSha256(std::uint8_t out[32]) const {
  if (!ready_ || out == 0) {
    return false;
  }
  std::memcpy(out, cert_sha256_, 32);
  return true;
}

bool FwdTlsServerCtx::Ready() const {
  return ready_;
}

FwdTlsClientCtx::FwdTlsClientCtx() : ctx_(0), pin_sha256_(), ready_(false) {}

FwdTlsClientCtx::~FwdTlsClientCtx() {
  Reset();
}

void FwdTlsClientCtx::Reset() {
  if (ctx_ != 0) {
    SSL_CTX_free(ctx_);
    ctx_ = 0;
  }
  std::memset(pin_sha256_, 0, sizeof(pin_sha256_));
  ready_ = false;
}

bool FwdTlsClientCtx::InitWithPin(const std::uint8_t cert_sha256[32]) {
  Reset();
  if (cert_sha256 == 0) {
    return false;
  }
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  if (!ConfigureCommonTls13Ctx(ctx)) {
    SSL_CTX_free(ctx);
    return false;
  }
  // 转发通道使用自签名证书 + SHA-256 指纹钉扎，握手后在 FwdConn::Handshake 强制比对叶证书。
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0);
  ctx_ = ctx;
  std::memcpy(pin_sha256_, cert_sha256, 32);
  ready_ = true;
  return true;
}

bool FwdTlsClientCtx::InitWithPin(const std::string& cert_sha256_hex) {
  std::uint8_t pin[32];
  if (!ParseSha256Hex(cert_sha256_hex, pin)) {
    Reset();
    return false;
  }
  return InitWithPin(pin);
}

bool FwdTlsClientCtx::Ready() const {
  return ready_;
}

FwdConn::FwdConn()
    : fd_(net::kInvalidSocket),
      ssl_(0),
      expected_pin_(),
      is_tls_(false),
      is_client_(false),
      handshake_done_(false),
      want_write_(false),
      failed_(false) {}

FwdConn::~FwdConn() {
  Reset();
}

void FwdConn::Reset() {
  if (ssl_ != 0) {
    SSL_free(ssl_);
    ssl_ = 0;
  }
  fd_ = net::kInvalidSocket;
  std::memset(expected_pin_, 0, sizeof(expected_pin_));
  is_tls_ = false;
  is_client_ = false;
  handshake_done_ = false;
  want_write_ = false;
  failed_ = false;
}

bool FwdConn::OpenPlain(net::Socket fd) {
  Reset();
  if (fd == net::kInvalidSocket) {
    return false;
  }
  fd_ = fd;
  is_tls_ = false;
  handshake_done_ = true;
  return true;
}

bool FwdConn::OpenTlsClient(net::Socket fd, const FwdTlsClientCtx& ctx) {
  Reset();
  if (fd == net::kInvalidSocket || !ctx.Ready() || ctx.ctx_ == 0) {
    return false;
  }
  SSL* ssl = SSL_new(ctx.ctx_);
  if (ssl == 0) {
    return false;
  }
  if (SSL_set_fd(ssl, static_cast<int>(fd)) != 1) {
    SSL_free(ssl);
    return false;
  }
  SSL_set_connect_state(ssl);
  fd_ = fd;
  ssl_ = ssl;
  std::memcpy(expected_pin_, ctx.pin_sha256_, 32);
  is_tls_ = true;
  is_client_ = true;
  handshake_done_ = false;
  return true;
}

bool FwdConn::OpenTlsServer(net::Socket fd, const FwdTlsServerCtx& ctx) {
  Reset();
  if (fd == net::kInvalidSocket || !ctx.Ready() || ctx.ctx_ == 0) {
    return false;
  }
  SSL* ssl = SSL_new(ctx.ctx_);
  if (ssl == 0) {
    return false;
  }
  if (SSL_set_fd(ssl, static_cast<int>(fd)) != 1) {
    SSL_free(ssl);
    return false;
  }
  SSL_set_accept_state(ssl);
  fd_ = fd;
  ssl_ = ssl;
  is_tls_ = true;
  is_client_ = false;
  handshake_done_ = false;
  return true;
}

bool FwdConn::VerifyClientPin() {
  if (ssl_ == 0) {
    return false;
  }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  X509* peer = SSL_get1_peer_certificate(ssl_);
#else
  X509* peer = SSL_get_peer_certificate(ssl_);
#endif
  if (peer == 0) {
    return false;
  }
  std::uint8_t actual_sha256[32];
  const bool ok = ComputeX509Sha256(peer, actual_sha256);
  X509_free(peer);
  if (!ok) {
    return false;
  }
  return CRYPTO_memcmp(actual_sha256, expected_pin_, 32) == 0;
}

int FwdConn::Handshake() {
  if (fd_ == net::kInvalidSocket || failed_) {
    return -2;
  }
  if (!is_tls_) {
    return 1;
  }
  if (handshake_done_) {
    return 1;
  }
  if (ssl_ == 0) {
    failed_ = true;
    return -2;
  }
  ERR_clear_error();
  const int rc = SSL_do_handshake(ssl_);
  if (rc == 1) {
    if (SSL_version(ssl_) != TLS1_3_VERSION) {
      failed_ = true;
      want_write_ = false;
      return -2;
    }
    if (is_client_ && !VerifyClientPin()) {
      failed_ = true;
      want_write_ = false;
      return -2;
    }
    handshake_done_ = true;
    want_write_ = false;
    return 1;
  }
  const int err = SSL_get_error(ssl_, rc);
  if (err == SSL_ERROR_WANT_WRITE) {
    want_write_ = true;
    return 0;
  }
  if (err == SSL_ERROR_WANT_READ) {
    want_write_ = false;
    return 0;
  }
  failed_ = true;
  want_write_ = false;
  return -2;
}

int FwdConn::Read(std::uint8_t* buf, std::size_t n) {
  if (buf == 0 || n == 0 || fd_ == net::kInvalidSocket || failed_) {
    return -2;
  }
  const int chunk = ClampTransferSize(n);
  if (!is_tls_) {
    for (;;) {
#if defined(_WIN32)
      const int got = ::recv(fd_, reinterpret_cast<char*>(buf), chunk, 0);
#else
      const int got = static_cast<int>(::recv(fd_, buf, static_cast<std::size_t>(chunk), 0));
#endif
      if (got >= 0) {
        return got;
      }
      const int err = LastSockErr();
      if (IsInterruptedErr(err)) {
        continue;
      }
      return IsWouldBlockErr(err) ? -1 : -2;
    }
  }
  if (ssl_ == 0 || !handshake_done_) {
    return -2;
  }
  ERR_clear_error();
  const int got = SSL_read(ssl_, buf, chunk);
  if (got > 0) {
    return got;
  }
  const int err = SSL_get_error(ssl_, got);
  if (err == SSL_ERROR_WANT_READ) {
    want_write_ = false;
    return -1;
  }
  if (err == SSL_ERROR_WANT_WRITE) {
    want_write_ = true;
    return -1;
  }
  if (err == SSL_ERROR_ZERO_RETURN) {
    return 0;
  }
  if (err == SSL_ERROR_SYSCALL && got == 0 && LastSockErr() == 0 && ERR_peek_error() == 0) {
    return 0;
  }
  failed_ = true;
  return -2;
}

int FwdConn::Write(const std::uint8_t* data, std::size_t n) {
  if (data == 0 || n == 0 || fd_ == net::kInvalidSocket || failed_) {
    return -2;
  }
  const int chunk = ClampTransferSize(n);
  if (!is_tls_) {
    for (;;) {
#if defined(_WIN32)
      const int put = ::send(fd_, reinterpret_cast<const char*>(data), chunk, 0);
#else
      const int put =
          static_cast<int>(::send(fd_, data, static_cast<std::size_t>(chunk), MSG_NOSIGNAL));
#endif
      if (put > 0) {
        want_write_ = false;
        return put;
      }
      if (put == 0) {
        want_write_ = true;
        return -1;
      }
      const int err = LastSockErr();
      if (IsInterruptedErr(err)) {
        continue;
      }
      if (IsWouldBlockErr(err)) {
        want_write_ = true;
        return -1;
      }
      return -2;
    }
  }
  if (ssl_ == 0 || !handshake_done_) {
    return -2;
  }
  ERR_clear_error();
  const int put = SSL_write(ssl_, data, chunk);
  if (put > 0) {
    want_write_ = false;
    return put;
  }
  const int err = SSL_get_error(ssl_, put);
  if (err == SSL_ERROR_WANT_READ) {
    want_write_ = false;
    return -1;
  }
  if (err == SSL_ERROR_WANT_WRITE) {
    want_write_ = true;
    return -1;
  }
  failed_ = true;
  return -2;
}

void FwdConn::Shutdown() {
  if (fd_ == net::kInvalidSocket) {
    return;
  }
  if (!is_tls_) {
#if defined(_WIN32)
    ::shutdown(fd_, SD_SEND);
#else
    ::shutdown(fd_, SHUT_WR);
#endif
    return;
  }
  if (ssl_ != 0 && handshake_done_ && !failed_) {
    ERR_clear_error();
    const int rc = SSL_shutdown(ssl_);
    if (rc < 0 && SSL_get_error(ssl_, rc) == SSL_ERROR_WANT_WRITE) {
      want_write_ = true;
    } else {
      want_write_ = false;
    }
  }
}

bool FwdConn::WantWrite() const {
  return want_write_;
}

bool FwdConn::IsTls() const {
  return is_tls_;
}

bool FwdConn::Pending() const {
  return ssl_ != 0 && SSL_pending(ssl_) > 0;
}

bool FwdConn::IsTls13() const {
  return ssl_ != 0 && handshake_done_ && SSL_version(ssl_) == TLS1_3_VERSION;
}

net::Socket FwdConn::Fd() const {
  return fd_;
}

bool GenerateSelfSignedTestCertPem(std::string* cert_pem,
                                   std::string* key_pem,
                                   std::uint8_t sha256_out[32]) {
  if (cert_pem == 0 || key_pem == 0) {
    return false;
  }
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, 0);
  EVP_PKEY* pkey = 0;
  X509* cert = 0;
  BIO* cert_bio = 0;
  BIO* key_bio = 0;
  bool ok = false;

  if (pctx != 0 && EVP_PKEY_keygen_init(pctx) == 1 &&
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) == 1 &&
      EVP_PKEY_keygen(pctx, &pkey) == 1) {
    cert = X509_new();
    if (cert != 0 && X509_set_version(cert, 2) == 1 &&
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(cert), -60) != 0 &&
        X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != 0 &&
        X509_set_pubkey(cert, pkey) == 1) {
      X509_NAME* name = X509_get_subject_name(cert);
      const unsigned char cn[] = "pcli-tcpmesh-fwd-test";
      if (name != 0 &&
          X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, cn, -1, -1, 0) == 1 &&
          X509_set_issuer_name(cert, name) == 1 &&
          X509_sign(cert, pkey, EVP_sha256()) > 0) {
        cert_bio = BIO_new(BIO_s_mem());
        key_bio = BIO_new(BIO_s_mem());
        if (cert_bio != 0 && key_bio != 0 &&
            PEM_write_bio_X509(cert_bio, cert) == 1 &&
            PEM_write_bio_PrivateKey(key_bio, pkey, 0, 0, 0, 0, 0) == 1 &&
            BioToString(cert_bio, cert_pem) &&
            BioToString(key_bio, key_pem)) {
          ok = (sha256_out == 0) ? true : ComputeX509Sha256(cert, sha256_out);
        }
      }
    }
  }

  BIO_free(key_bio);
  BIO_free(cert_bio);
  X509_free(cert);
  EVP_PKEY_free(pkey);
  EVP_PKEY_CTX_free(pctx);
  return ok;
}

}  // namespace tcpmesh
}  // namespace pcli
