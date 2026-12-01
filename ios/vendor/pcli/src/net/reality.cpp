#include "pcli/net/reality.hpp"
#include "pcli/log.hpp"
#include "pcli/net/reality_kex.hpp"
#include "pcli/net/tls_fp.hpp"

#include <picotls.h>
#include <picotls/openssl.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "pcli/net/socket.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <new>
#include <vector>

namespace pcli {
namespace reality {
namespace {

/// ClientHello 中 legacy_session_id 的位置：握手头 4 + legacy_version 2 + random 32 + 长度 1。
const std::size_t kHandshakeHeader = 4;
const std::size_t kSidOffset = kHandshakeHeader + 2 + PTLS_HELLO_RANDOM_SIZE + 1;
const std::size_t kRandomOffset = kHandshakeHeader + 2;
/// 写进 session id 前三字节的客户端版本号。服务端只在配置了 min/maxClientVer 时检查。
const std::uint8_t kVersion[3] = {26, 2, 6};
/// 单次 Write 最多加密的明文。
const std::size_t kWriteChunk = 32 * 1024;
const std::size_t kReadChunk = 32 * 1024;

ptls_key_exchange_algorithm_t* kKeyExchanges[] = {&ptls_openssl_x25519, &ptls_openssl_secp256r1, 0};

ptls_cipher_suite_t* kCipherSuites[] = {
    &ptls_openssl_aes128gcmsha256, &ptls_openssl_aes256gcmsha384,
#if PTLS_OPENSSL_HAVE_CHACHA20_POLY1305
    &ptls_openssl_chacha20poly1305sha256,
#endif
    0};

/// 服务端的临时证书是 ed25519。其余算法只为让 dest 目标站也能正常应答同一个 ClientHello。
const std::uint16_t kSigAlgos[] = {
    PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256, PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256,
    PTLS_SIGNATURE_RSA_PKCS1_SHA256,       PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384,
    PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384,    0x0501 /* rsa_pkcs1_sha384 */,
    PTLS_SIGNATURE_RSA_PSS_RSAE_SHA512,    PTLS_SIGNATURE_ED25519,
    UINT16_MAX};

int B64Value(char ch) {
  if (ch >= 'A' && ch <= 'Z') {
    return ch - 'A';
  }
  if (ch >= 'a' && ch <= 'z') {
    return ch - 'a' + 26;
  }
  if (ch >= '0' && ch <= '9') {
    return ch - '0' + 52;
  }
  if (ch == '-' || ch == '+') {
    return 62;
  }
  if (ch == '_' || ch == '/') {
    return 63;
  }
  return -1;
}

int HexValue(char ch) {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return ch - 'a' + 10;
  }
  if (ch >= 'A' && ch <= 'F') {
    return ch - 'A' + 10;
  }
  return -1;
}

bool SameBytes(const std::uint8_t* a, const std::uint8_t* b, std::size_t n) {
  std::uint8_t diff = 0;
  for (std::size_t i = 0; i < n; ++i) {
    diff = static_cast<std::uint8_t>(diff | (a[i] ^ b[i]));
  }
  return diff == 0;
}

/// 拆 ALPN 文本，逗号、分号或空格分隔。
std::vector<std::string> SplitAlpn(const std::string& text) {
  std::vector<std::string> out;
  std::string cur;
  for (std::size_t i = 0; i <= text.size(); ++i) {
    const char ch = i < text.size() ? text[i] : ',';
    if (ch == ',' || ch == ' ' || ch == ';') {
      if (!cur.empty() && cur.size() <= 255) {
        out.push_back(cur);
      }
      cur.clear();
      continue;
    }
    cur.push_back(ch);
  }
  return out;
}

}  // namespace

bool DecodePublicKey(const std::string& text, std::string* out) {
  if (out == 0) {
    return false;
  }
  std::string raw;
  std::uint32_t acc = 0;
  int bits = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '=') {
      break;
    }
    const int v = B64Value(text[i]);
    if (v < 0) {
      return false;
    }
    acc = (acc << 6) | static_cast<std::uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      raw.push_back(static_cast<char>((acc >> bits) & 0xff));
    }
  }
  if (raw.size() != 32) {
    return false;
  }
  out->swap(raw);
  return true;
}

bool DecodeShortId(const std::string& text, std::string* out) {
  if (out == 0 || text.size() > 16 || text.size() % 2 != 0) {
    return false;
  }
  std::string raw;
  for (std::size_t i = 0; i < text.size(); i += 2) {
    const int hi = HexValue(text[i]);
    const int lo = HexValue(text[i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    raw.push_back(static_cast<char>((hi << 4) | lo));
  }
  out->swap(raw);
  return true;
}

struct Conn::Impl {
  /// picotls 回调的 self 指针要能找回 Impl，所以把回调结构放在首位。
  struct Hook {
    ptls_on_client_hello_built_t super;
    Impl* owner;
  };
  struct Verify {
    ptls_verify_certificate_t super;
    Impl* owner;
  };

  net::Socket fd;
  ptls_context_t ctx;
  ptls_t* tls;
  ptls_handshake_properties_t props;
  Hook hook;
  Verify verify;
  std::vector<std::string> alpn_names;
  std::vector<ptls_iovec_t> alpn_list;
  /// tlsfp 指纹名，空则不重排 ClientHello。
  std::string fingerprint;
  /// 带指纹时的 key_exchanges：FingerprintKex 在最前（有的话），后面是 X25519 / P-256 / P-384 / P-521。
  ptls_key_exchange_algorithm_t* kex_fp[6];
  /// on_client_hello_built 里 ClientHello 在发送缓冲中的起点，只给 ApplyFingerprint 用。
  std::size_t hello_start;
  std::uint8_t server_pub[32];
  std::uint8_t short_id[8];
  /// HKDF 之后的认证密钥：既是 session id 的 AES-256-GCM 密钥，也是证书 HMAC-SHA512 的密钥。
  std::uint8_t auth_key[32];
  std::uint8_t cert_pub[32];
  bool auth_ready;
  bool verified;
  /// 待发密文，out_off 之前已发出。
  ptls_buffer_t out;
  std::size_t out_off;
  /// out 里那段密文对应的明文字节数；全部发出后由 Write 返回。
  std::size_t out_plain;
  /// 收到但还没交给 picotls 的密文是 raw[raw_off, raw_end)。raw 只增不缩，避免每次 recv 都清零。
  std::vector<std::uint8_t> raw;
  std::size_t raw_off;
  std::size_t raw_end;
  /// 已解密、还没被 Read 取走的明文。
  ptls_buffer_t plain;
  std::size_t plain_off;
  bool started;
  bool done;
  bool want_write;

  Impl();
  ~Impl();
  /// 1 全部发出，0 稍后再发，-2 失败。
  int Flush();
  /// 正数为新收到的字节数，0 为对端关闭，-1 稍后，-2 失败。
  int Fill();
  int Feed();
};

namespace {

/// 带指纹时的 key_exchanges：FingerprintKex 有则放第一位（picotls 只给 [0] 带 key share），后面是普通组，
/// 给 HRR 之后的第二条 ClientHello 用。
void FillFpKex(Conn::Impl* im) {
  int n = 0;
  ptls_key_exchange_algorithm_t* fp = FingerprintKex(im->fingerprint);
  if (fp != 0) {
    im->kex_fp[n++] = fp;
  }
  im->kex_fp[n++] = &ptls_openssl_x25519;
  im->kex_fp[n++] = &ptls_openssl_secp256r1;
#ifdef PTLS_OPENSSL_HAVE_SECP384R1
  im->kex_fp[n++] = &ptls_openssl_secp384r1;
#endif
#ifdef PTLS_OPENSSL_HAVE_SECP521R1
  im->kex_fp[n++] = &ptls_openssl_secp521r1;
#endif
  im->kex_fp[n] = 0;
}

/// 按指纹把 buf 里 mess_start 起的 ClientHello 整条重写。session id 原样带过去，随后再加密。
bool ApplyFingerprint(Conn::Impl* im, ptls_key_exchange_context_t* key_share, ptls_buffer_t* buf) {
  const std::size_t mess_start = im->hello_start;
  tlsfp::HelloParts parts;
  std::string hello;
  if (!tlsfp::ParseHello(buf->base + mess_start, buf->off - mess_start, &parts)) {
    PCLI_LOG_ERROR << "reality: cannot parse client hello";
    return false;
  }
  FingerprintShares(key_share, &parts);  // 不是指纹上下文时沿用 picotls 原 hello 里的 X25519
  if (!tlsfp::BuildHello(im->fingerprint, parts, &hello)) {
    PCLI_LOG_ERROR << "reality: cannot build " << im->fingerprint << " client hello";
    return false;
  }
  buf->off = mess_start;
  return ptls_buffer__do_pushv(buf, hello.data(), hello.size()) == 0;
}

bool HasAuthShare(ptls_key_exchange_context_t* key_share) {
  if (key_share == 0 || key_share->algo == 0) {
    return false;
  }
  return key_share->algo->id == PTLS_GROUP_X25519 || key_share->algo->id == PTLS_GROUP_X25519MLKEM768;
}

int OnClientHello(ptls_on_client_hello_built_t* self, ptls_t* tls, ptls_key_exchange_context_t* key_share,
                  ptls_buffer_t* buf, std::size_t mess_start) {
  (void)tls;
  Conn::Impl* im = reinterpret_cast<Conn::Impl::Hook*>(self)->owner;
  im->hello_start = mess_start;
  if (!im->fingerprint.empty() && !ApplyFingerprint(im, key_share, buf)) {
    return PTLS_ERROR_LIBRARY;
  }
  std::uint8_t* ch = buf->base + mess_start;
  const std::size_t ch_len = buf->off - mess_start;
  if (!HasAuthShare(key_share) || ch_len < kSidOffset + 32 || ch[kSidOffset - 1] != 32) {
    PCLI_LOG_ERROR << "reality: client hello has no x25519 key share";
    return PTLS_ERROR_LIBRARY;
  }
  ptls_key_exchange_context_t* ctx = key_share;
  ptls_iovec_t shared = ptls_iovec_init(0, 0);
  int ret = ctx->on_exchange(&ctx, 0, &shared, ptls_iovec_init(im->server_pub, 32));
  if (ret != 0) {
    return ret;
  }
  std::uint8_t prk[PTLS_SHA256_DIGEST_SIZE];
  const std::uint8_t* random = ch + kRandomOffset;
  ret = ptls_hkdf_extract(&ptls_openssl_sha256, prk, ptls_iovec_init(random, 20), shared);
  ptls_clear_memory(shared.base, shared.len);
  std::free(shared.base);
  if (ret == 0) {
    ret = ptls_hkdf_expand(&ptls_openssl_sha256, im->auth_key, sizeof(im->auth_key),
                           ptls_iovec_init(prk, sizeof(prk)), ptls_iovec_init("REALITY", 7));
  }
  ptls_clear_memory(prk, sizeof(prk));
  if (ret != 0) {
    return ret;
  }
  // 明文：版本 3 字节、保留 1 字节、Unix 秒 4 字节大端、short id 8 字节。
  std::uint8_t sid_plain[16];
  std::memset(sid_plain, 0, sizeof(sid_plain));
  std::memcpy(sid_plain, kVersion, 3);
  const std::uint32_t now = static_cast<std::uint32_t>(std::time(0));
  sid_plain[4] = static_cast<std::uint8_t>(now >> 24);
  sid_plain[5] = static_cast<std::uint8_t>(now >> 16);
  sid_plain[6] = static_cast<std::uint8_t>(now >> 8);
  sid_plain[7] = static_cast<std::uint8_t>(now);
  std::memcpy(sid_plain + 8, im->short_id, 8);
  // AAD 是 session id 清零后的整条 ClientHello（含握手头），nonce 是 random[20:32]。
  std::uint8_t* sid = ch + kSidOffset;
  std::memset(sid, 0, 32);
  ptls_aead_context_t* aead = ptls_aead_new_direct(&ptls_openssl_aes256gcm, 1, im->auth_key, random + 20);
  if (aead == 0) {
    return PTLS_ERROR_LIBRARY;
  }
  std::uint8_t sealed[32];
  const std::size_t n = ptls_aead_encrypt(aead, sealed, sid_plain, sizeof(sid_plain), 0, ch, ch_len);
  ptls_aead_free(aead);
  if (n != 32) {
    return PTLS_ERROR_LIBRARY;
  }
  std::memcpy(sid, sealed, 32);
  im->auth_ready = true;
  return 0;
}

int VerifyEd25519(void* verify_ctx, std::uint16_t algo, ptls_iovec_t data, ptls_iovec_t sign) {
  if (data.base == 0) {
    return 0;  // 握手中止时 picotls 用空参数调一次，让回调释放资源
  }
  Conn::Impl* im = static_cast<Conn::Impl*>(verify_ctx);
  if (algo != PTLS_SIGNATURE_ED25519) {
    return PTLS_ALERT_ILLEGAL_PARAMETER;
  }
  EVP_PKEY* key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, 0, im->cert_pub, 32);
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  int ret = PTLS_ALERT_DECRYPT_ERROR;
  if (key != 0 && md != 0 && EVP_DigestVerifyInit(md, 0, 0, 0, key) == 1 &&
      EVP_DigestVerify(md, sign.base, sign.len, data.base, data.len) == 1) {
    ret = 0;
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(key);
  return ret;
}

/// 取叶子证书的 ed25519 公钥和签名字段。REALITY 服务端把签名字段写成 HMAC-SHA512(auth_key, 公钥)。
bool CertParts(ptls_iovec_t der, std::uint8_t pub[32], std::uint8_t sig[64]) {
  const unsigned char* p = der.base;
  X509* x = d2i_X509(0, &p, static_cast<long>(der.len));
  if (x == 0) {
    return false;
  }
  bool ok = false;
  EVP_PKEY* key = X509_get0_pubkey(x);
  const ASN1_BIT_STRING* bits = 0;
  const X509_ALGOR* alg = 0;
  X509_get0_signature(&bits, &alg, x);
  std::size_t len = 32;
  if (key != 0 && EVP_PKEY_id(key) == EVP_PKEY_ED25519 && EVP_PKEY_get_raw_public_key(key, pub, &len) == 1 &&
      len == 32 && bits != 0 && ASN1_STRING_length(bits) == 64) {
    std::memcpy(sig, ASN1_STRING_get0_data(bits), 64);
    ok = true;
  }
  X509_free(x);
  return ok;
}

int OnCertificate(ptls_verify_certificate_t* self, ptls_t* tls, const char* server_name,
                  int (**verify_sign)(void*, std::uint16_t, ptls_iovec_t, ptls_iovec_t), void** verify_data,
                  ptls_iovec_t* certs, std::size_t num_certs) {
  (void)tls;
  (void)server_name;
  Conn::Impl* im = reinterpret_cast<Conn::Impl::Verify*>(self)->owner;
  std::uint8_t sig[64];
  if (!im->auth_ready || num_certs == 0 || !CertParts(certs[0], im->cert_pub, sig)) {
    PCLI_LOG_ERROR << "reality: server sent a normal certificate (wrong public_key / short_id / sni, or not a REALITY server)";
    return PTLS_ALERT_BAD_CERTIFICATE;
  }
  std::uint8_t mac[PTLS_SHA512_DIGEST_SIZE];
  ptls_hash_context_t* h = ptls_hmac_create(&ptls_openssl_sha512, im->auth_key, sizeof(im->auth_key));
  if (h == 0) {
    return PTLS_ERROR_NO_MEMORY;
  }
  h->update(h, im->cert_pub, 32);
  h->final(h, mac, PTLS_HASH_FINAL_MODE_FREE);
  if (!SameBytes(mac, sig, 64)) {
    PCLI_LOG_ERROR << "reality: certificate HMAC mismatch (wrong public_key, short_id rejected, "
                      "or not a REALITY server)";
    return PTLS_ALERT_BAD_CERTIFICATE;
  }
  im->verified = true;
  *verify_sign = VerifyEd25519;
  *verify_data = im;
  return 0;
}

bool WouldBlock() {
  const int err = net::LastSocketError();
  return net::SocketWouldBlock(err) || net::SocketInterrupted(err);
}

}  // namespace

Conn::Impl::Impl()
    : fd(net::kInvalidSocket),
      tls(0),
      auth_ready(false),
      verified(false),
      out_off(0),
      out_plain(0),
      raw_off(0),
      raw_end(0),
      plain_off(0),
      started(false),
      done(false),
      want_write(false) {
  std::memset(&ctx, 0, sizeof(ctx));
  std::memset(&props, 0, sizeof(props));
  std::memset(&hook, 0, sizeof(hook));
  std::memset(&verify, 0, sizeof(verify));
  std::memset(kex_fp, 0, sizeof(kex_fp));
  hello_start = 0;
  std::memset(server_pub, 0, sizeof(server_pub));
  std::memset(short_id, 0, sizeof(short_id));
  std::memset(auth_key, 0, sizeof(auth_key));
  std::memset(cert_pub, 0, sizeof(cert_pub));
  ptls_buffer_init(&out, const_cast<char*>(""), 0);
  ptls_buffer_init(&plain, const_cast<char*>(""), 0);
}

Conn::Impl::~Impl() {
  if (tls != 0) {
    ptls_free(tls);
  }
  ptls_buffer_dispose(&out);
  ptls_buffer_dispose(&plain);
  ptls_clear_memory(auth_key, sizeof(auth_key));
}

int Conn::Impl::Flush() {
  while (out_off < out.off) {
    const int n = net::Send(fd, out.base + out_off, out.off - out_off);
    if (n > 0) {
      out_off += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && WouldBlock()) {
      want_write = true;
      return 0;
    }
    return -2;
  }
  out.off = 0;
  out_off = 0;
  want_write = false;
  return 1;
}

int Conn::Impl::Fill() {
  if (raw_off == raw_end) {
    raw_off = 0;
    raw_end = 0;
  }
  if (raw.size() < raw_end + kReadChunk) {
    raw.resize(raw_end + kReadChunk);
  }
  const int n = net::Recv(fd, &raw[raw_end], kReadChunk);
  if (n > 0) {
    raw_end += static_cast<std::size_t>(n);
    return static_cast<int>(n);
  }
  if (n == 0) {
    return 0;
  }
  return WouldBlock() ? -1 : -2;
}

/// 把 raw 里的密文交给 picotls，直到出明文或用完。1 有明文，0 没有，-3 close_notify，-2 失败。
int Conn::Impl::Feed() {
  while (raw_off < raw_end) {
    plain.off = 0;
    plain_off = 0;
    std::size_t used = raw_end - raw_off;
    const int ret = ptls_receive(tls, &plain, &raw[raw_off], &used);
    raw_off += used;
    if (ret == PTLS_ALERT_TO_PEER_ERROR(PTLS_ALERT_CLOSE_NOTIFY)) {
      return -3;
    }
    if (ret != 0) {
      PCLI_LOG_ERROR << "reality: receive failed " << ret;
      return -2;
    }
    if (plain.off > 0) {
      return 1;
    }
  }
  return 0;
}

Conn::Conn() : impl_(new (std::nothrow) Impl) {}

Conn::~Conn() { delete impl_; }

bool Conn::Open(net::Socket fd, const Opts& opts) {
  if (impl_ == 0 || impl_->tls != 0 || fd == net::kInvalidSocket) {
    return false;
  }
  if (opts.sni.empty() || opts.public_key.size() != 32 || opts.short_id.size() > 8) {
    PCLI_LOG_ERROR << "reality: need sni, 32-byte public_key and short_id of at most 8 bytes";
    return false;
  }
  Impl* im = impl_;
  im->fd = fd;
  std::memcpy(im->server_pub, opts.public_key.data(), 32);
  std::memcpy(im->short_id, opts.short_id.data(), opts.short_id.size());
  im->hook.super.cb = OnClientHello;
  im->hook.owner = im;
  im->verify.super.cb = OnCertificate;
  im->verify.super.algos = kSigAlgos;
  im->verify.owner = im;
  im->ctx.random_bytes = ptls_openssl_random_bytes;
  im->ctx.get_time = &ptls_get_time;
  im->fingerprint = opts.fingerprint;
  if (opts.fingerprint.empty()) {
    im->ctx.key_exchanges = kKeyExchanges;
  } else {
    FillFpKex(im);
    im->ctx.key_exchanges = im->kex_fp;
  }
  im->ctx.cipher_suites = kCipherSuites;
  im->ctx.verify_certificate = &im->verify.super;
  im->ctx.on_client_hello_built = &im->hook.super;
  // 打开中间盒兼容模式才会带 32 字节 legacy_session_id，REALITY 要用它。
  im->ctx.send_change_cipher_spec = 1;
  im->ctx.use_exporter = opts.enable_exporter ? 1 : 0;
  im->tls = ptls_client_new(&im->ctx);
  if (im->tls == 0) {
    return false;
  }
  if (ptls_set_server_name(im->tls, opts.sni.c_str(), opts.sni.size()) != 0) {
    return false;
  }
  im->alpn_names = SplitAlpn(opts.alpn.empty() ? std::string("h2,http/1.1") : opts.alpn);
  for (std::size_t i = 0; i < im->alpn_names.size(); ++i) {
    const std::string& name = im->alpn_names[i];
    im->alpn_list.push_back(ptls_iovec_init(name.data(), name.size()));
  }
  if (!im->alpn_list.empty()) {
    im->props.client.negotiated_protocols.list = &im->alpn_list[0];
    im->props.client.negotiated_protocols.count = im->alpn_list.size();
  }
  return true;
}

int Conn::Handshake() {
  Impl* im = impl_;
  if (im == 0 || im->tls == 0) {
    return -2;
  }
  if (!im->started) {
    im->started = true;
    std::size_t zero = 0;
    const int ret = ptls_handshake(im->tls, &im->out, 0, &zero, &im->props);
    if (ret != PTLS_ERROR_IN_PROGRESS) {
      PCLI_LOG_ERROR << "reality: client hello failed " << ret;
      return -2;
    }
  }
  while (true) {
    const int f = im->Flush();
    if (f != 1) {
      return f == 0 ? 0 : -2;
    }
    if (im->done) {
      return 1;
    }
    const int got = im->Fill();
    if (got == -1) {
      return 0;
    }
    if (got <= 0) {
      PCLI_LOG_ERROR << "reality: server closed during handshake";
      return -2;
    }
    std::size_t used = im->raw_end - im->raw_off;
    const int ret = ptls_handshake(im->tls, &im->out, &im->raw[im->raw_off], &used, &im->props);
    im->raw_off += used;
    if (ret == 0) {
      if (!im->verified) {
        PCLI_LOG_ERROR << "reality: handshake finished without REALITY certificate";
        return -2;
      }
      im->done = true;
    } else if (ret != PTLS_ERROR_IN_PROGRESS) {
      PCLI_LOG_ERROR << "reality: handshake failed " << ret;
      return -2;
    }
  }
}

int Conn::ImplicitHandshake() {
  if (impl_->done) {
    return 1;
  }
  const int hs = Handshake();
  return hs == 1 ? 1 : (hs == 0 ? -1 : -2);
}

int Conn::Read(std::uint8_t* buf, std::size_t n) {
  Impl* im = impl_;
  if (im == 0 || im->tls == 0 || buf == 0 || n == 0) {
    return -2;
  }
  const int hs = ImplicitHandshake();
  if (hs != 1) {
    return hs;
  }
  if (im->Flush() < 0) {
    return -2;
  }
  while (im->plain_off == im->plain.off) {
    const int fed = im->Feed();
    if (fed == -3) {
      return 0;
    }
    if (fed < 0) {
      return -2;
    }
    if (fed == 1) {
      break;
    }
    const int got = im->Fill();
    if (got <= 0) {
      return got;
    }
  }
  std::size_t take = im->plain.off - im->plain_off;
  if (take > n) {
    take = n;
  }
  std::memcpy(buf, im->plain.base + im->plain_off, take);
  im->plain_off += take;
  return static_cast<int>(take);
}

int Conn::Write(const std::uint8_t* data, std::size_t n) {
  Impl* im = impl_;
  if (im == 0 || im->tls == 0 || data == 0 || n == 0) {
    return -2;
  }
  const int hs = ImplicitHandshake();
  if (hs != 1) {
    return hs;
  }
  if (im->out_plain == 0) {
    if (im->out.off > 0) {
      // 只剩握手尾巴或告警，先发完再收新数据。
      const int f = im->Flush();
      if (f != 1) {
        return f == 0 ? -1 : -2;
      }
    }
    const std::size_t take = n < kWriteChunk ? n : kWriteChunk;
    if (ptls_send(im->tls, &im->out, data, take) != 0) {
      PCLI_LOG_ERROR << "reality: encrypt failed";
      return -2;
    }
    im->out_plain = take;
  }
  // 与 OpenSSL 相同：密文没发完就返回 -1，调用方用同一份数据重试，发完后才报告字节数。
  const int f = im->Flush();
  if (f == 0) {
    return -1;
  }
  if (f < 0) {
    return -2;
  }
  const std::size_t sent = im->out_plain;
  im->out_plain = 0;
  return static_cast<int>(sent);
}

void Conn::Shutdown() {
  Impl* im = impl_;
  if (im == 0 || im->tls == 0 || !im->done || im->out_plain != 0) {
    return;
  }
  if (ptls_send_alert(im->tls, &im->out, PTLS_ALERT_LEVEL_WARNING, PTLS_ALERT_CLOSE_NOTIFY) == 0) {
    im->Flush();
  }
}

bool Conn::WantWrite() const { return impl_ != 0 && impl_->want_write; }

bool Conn::Pending() const {
  return impl_ != 0 && (impl_->plain_off < impl_->plain.off || impl_->raw_off < impl_->raw_end);
}

bool Conn::ExportSecret(const char* label, std::uint8_t* out, std::size_t out_len) const {
  if (impl_ == 0 || !impl_->done || impl_->tls == 0 || !impl_->ctx.use_exporter ||
      label == 0 || out == 0 || out_len == 0) {
    return false;
  }
  return ptls_export_secret(impl_->tls, out, out_len, label, ptls_iovec_init(0, 0), 0) == 0;
}

bool Conn::TakeBuffered(std::vector<std::uint8_t>* out) {
  if (out == 0 || impl_ == 0) {
    return false;
  }
  if (impl_->plain_off < impl_->plain.off) {
    out->insert(out->end(), impl_->plain.base + impl_->plain_off, impl_->plain.base + impl_->plain.off);
    impl_->plain_off = impl_->plain.off;
  }
  if (impl_->raw_off < impl_->raw_end) {
    out->insert(out->end(), &impl_->raw[impl_->raw_off], &impl_->raw[impl_->raw_end]);
    impl_->raw_off = impl_->raw_end;
  }
  return true;
}

}  // namespace reality
}  // namespace pcli
