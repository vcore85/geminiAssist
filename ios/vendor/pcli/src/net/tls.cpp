#include "pcli/net/tls.hpp"
#include "pcli/log.hpp"
#include "pcli/net/socket.hpp"
#if defined(PCLI_GEMINI_MIXED)
#include "profile.hpp"
#endif
#if defined(_WIN32)
#include "pcli/net/win_cert_store.hpp"
#endif
#if defined(PCLI_HAS_REALITY)
#include "pcli/net/reality.hpp"
#endif

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <cerrno>
#include <iostream>
#include <new>
#include <string>
#include <vector>

#if OPENSSL_VERSION_NUMBER < 0x10100000L
#error "OpenSSL 1.1 or newer is required"
#endif

namespace pcli {
namespace tls {
namespace {

void LogSsl(const char* what) {
  const unsigned long err = ERR_get_error();
  if (err == 0) {
    PCLI_LOG_ERROR << what;
    return;
  }
  char buf[256];
  ERR_error_string_n(err, buf, sizeof(buf));
  PCLI_LOG_ERROR << what << " " << buf;
}

SSL_CTX* MakeCtx(const Opts& opts) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == 0) {
    LogSsl("tls ctx");
    return 0;
  }
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
  /* 对端只关 TCP、不发 close_notify 时当成正常结束。OpenSSL 1.1.1 没有该选项。 */
  SSL_CTX_set_options(ctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
#if defined(PCLI_GEMINI_MIXED)
  // Fail closed and use only the explicitly provisioned app trust store.
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, 0);
  if (!opts.verify || ga::ca_file.empty() ||
      SSL_CTX_load_verify_locations(ctx, ga::ca_file.c_str(), nullptr) != 1) {
    SSL_CTX_free(ctx);
    return nullptr;
  }
#else
  if (!opts.verify) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0);
    return ctx;
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, 0);
  SSL_CTX_set_default_verify_paths(ctx);
#if defined(_WIN32)
  pcli::net::LoadWindowsSystemRoots(SSL_CTX_get_cert_store(ctx));
#endif
  if (!opts.ca_file.empty() &&
      SSL_CTX_load_verify_locations(ctx, opts.ca_file.c_str(), 0) != 1) {
    LogSsl("tls ca");
    SSL_CTX_free(ctx);
    return 0;
  }
#endif
  return ctx;
}


bool SetAlpn(SSL* ssl, const std::string& text) {
  if (ssl == 0 || text.empty()) {
    return true;
  }
  std::vector<unsigned char> wire;
  std::string cur;
  for (std::size_t i = 0; i <= text.size(); ++i) {
    const char ch = (i < text.size()) ? text[i] : ',';
    if (ch == ',' || ch == ' ' || ch == ';' || i == text.size()) {
      if (!cur.empty()) {
        if (cur.size() > 255) {
          return false;
        }
        wire.push_back(static_cast<unsigned char>(cur.size()));
        wire.insert(wire.end(), cur.begin(), cur.end());
        cur.clear();
      }
      continue;
    }
    cur.push_back(ch);
  }
  if (wire.empty()) {
    return true;
  }
  return SSL_set_alpn_protos(ssl, wire.empty() ? 0 : &wire[0],
                             static_cast<unsigned int>(wire.size())) == 0;
}

}  // namespace

struct Session::Impl {
  SSL* ssl;
  BIO* net;
  bool want_write;
#if defined(PCLI_HAS_REALITY)
  /// 非空时所有调用转给 REALITY，ssl 不用。
  reality::Conn* real;
  Impl() : ssl(0), net(0), want_write(false), real(0) {}
#else
  Impl() : ssl(0), net(0), want_write(false) {}
#endif
};


Session::Session() : impl_(new (std::nothrow) Impl) {}

Session::~Session() {
  if (impl_ != 0 && impl_->ssl != 0) {
    SSL_free(impl_->ssl);
    impl_->ssl = 0;
  }
  if (impl_ != 0 && impl_->net != 0) {
    BIO_free(impl_->net);
    impl_->net = 0;
  }
#if defined(PCLI_HAS_REALITY)
  if (impl_ != 0) {
    delete impl_->real;
  }
#endif
  delete impl_;
  impl_ = 0;
}

bool Session::Open(net::Socket fd, const Opts& opts) {
  if (impl_ == 0 || fd == net::kInvalidSocket) {
    return false;
  }
  if (!opts.reality_public_key.empty()) {
    return OpenReality(fd, opts);
  }
  if (opts.verify && opts.sni.empty() && opts.verify_ip.empty()) {
    PCLI_LOG_ERROR << "tls sni missing";
    return false;
  }
  SSL_CTX* ctx = MakeCtx(opts);
  if (ctx == 0) {
    return false;
  }
  impl_->ssl = SSL_new(ctx);
  SSL_CTX_free(ctx);
  if (impl_->ssl == 0) {
    LogSsl("tls new");
    return false;
  }
  if (SSL_set_fd(impl_->ssl, static_cast<int>(fd)) != 1) {
    LogSsl("tls fd");
    return false;
  }
  if (!opts.sni.empty()) {
    SSL_set_tlsext_host_name(impl_->ssl, opts.sni.c_str());
    if (opts.verify && SSL_set1_host(impl_->ssl, opts.sni.c_str()) != 1) {
      LogSsl("tls host");
      return false;
    }
  }
  if (opts.verify && opts.sni.empty() &&
      X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(impl_->ssl), opts.verify_ip.c_str()) != 1) {
    LogSsl("tls ip");
    return false;
  }
  if (!SetAlpn(impl_->ssl, opts.alpn)) {
    PCLI_LOG_ERROR << "tls alpn failed";
    return false;
  }
  SSL_set_connect_state(impl_->ssl);
  return true;
}

bool Session::OpenMem(const Opts& opts) {
  if (impl_ == 0 || impl_->ssl != 0 || impl_->net != 0) {
    return false;
  }
  if (opts.verify && opts.sni.empty() && opts.verify_ip.empty()) {
    PCLI_LOG_ERROR << "tls sni missing";
    return false;
  }
  SSL_CTX* ctx = MakeCtx(opts);
  if (ctx == 0) {
    return false;
  }
  impl_->ssl = SSL_new(ctx);
  SSL_CTX_free(ctx);
  if (impl_->ssl == 0) {
    LogSsl("tls new");
    return false;
  }
  BIO* internal = 0;
  BIO* network = 0;
  if (BIO_new_bio_pair(&internal, 0, &network, 0) != 1) {
    LogSsl("tls bio pair");
    SSL_free(impl_->ssl);
    impl_->ssl = 0;
    return false;
  }
  SSL_set_bio(impl_->ssl, internal, internal);
  impl_->net = network;
  if (!opts.sni.empty()) {
    SSL_set_tlsext_host_name(impl_->ssl, opts.sni.c_str());
    if (opts.verify && SSL_set1_host(impl_->ssl, opts.sni.c_str()) != 1) {
      LogSsl("tls host");
      return false;
    }
  }
  if (opts.verify && opts.sni.empty() &&
      X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(impl_->ssl), opts.verify_ip.c_str()) != 1) {
    LogSsl("tls ip");
    return false;
  }
  if (!SetAlpn(impl_->ssl, opts.alpn)) {
    PCLI_LOG_ERROR << "tls alpn failed";
    return false;
  }
  SSL_set_connect_state(impl_->ssl);
  return true;
}

bool Session::Mem() const { return impl_ != 0 && impl_->net != 0; }

int Session::PullCipher(std::uint8_t* buf, std::size_t n) {
  if (impl_ == 0 || impl_->net == 0 || buf == 0 || n == 0) {
    return -2;
  }
  const int got = BIO_read(impl_->net, buf, static_cast<int>(n));
  if (got > 0) {
    return got;
  }
  return BIO_should_retry(impl_->net) ? 0 : -2;
}

int Session::PushCipher(const std::uint8_t* data, std::size_t n) {
  if (impl_ == 0 || impl_->net == 0 || data == 0 || n == 0) {
    return -2;
  }
  const int put = BIO_write(impl_->net, data, static_cast<int>(n));
  if (put > 0) {
    return put;
  }
  return BIO_should_retry(impl_->net) ? 0 : -2;
}

bool Session::OpenReality(net::Socket fd, const Opts& opts) {
#if defined(PCLI_HAS_REALITY)
  if (impl_ == 0 || impl_->real != 0 || impl_->ssl != 0 || fd == net::kInvalidSocket) {
    return false;
  }
  impl_->real = new (std::nothrow) reality::Conn();
  if (impl_->real == 0) {
    return false;
  }
  reality::Opts ro;
  ro.sni = opts.sni;
  ro.public_key = opts.reality_public_key;
  ro.short_id = opts.reality_short_id;
  ro.fingerprint = opts.reality_fingerprint;
  ro.alpn = opts.alpn;
  return impl_->real->Open(fd, ro);
#else
  (void)fd;
  (void)opts;
  PCLI_LOG_ERROR << "reality not built; cmake -DPCLI_ENABLE_REALITY=ON";
  return false;
#endif
}

int Session::Handshake() {
#if defined(PCLI_HAS_REALITY)
  if (impl_ != 0 && impl_->real != 0) {
    return impl_->real->Handshake();
  }
#endif
  if (impl_ == 0 || impl_->ssl == 0) {
    return -2;
  }
  ERR_clear_error();
  const int rc = SSL_do_handshake(impl_->ssl);
  if (rc == 1) {
    impl_->want_write = false;
    return 1;
  }
  const int err = SSL_get_error(impl_->ssl, rc);
  if (err == SSL_ERROR_WANT_WRITE) {
    impl_->want_write = true;
    return 0;
  }
  if (err == SSL_ERROR_WANT_READ) {
    impl_->want_write = false;
    return 0;
  }
  const long verify = SSL_get_verify_result(impl_->ssl);
  if (verify != X509_V_OK) {
    PCLI_LOG_ERROR << "tls verify " << X509_verify_cert_error_string(verify);
  }
  LogSsl("tls handshake failed");
  return -2;
}

int Session::Read(std::uint8_t* buf, std::size_t n) {
#if defined(PCLI_HAS_REALITY)
  if (impl_ != 0 && impl_->real != 0) {
    return impl_->real->Read(buf, n);
  }
#endif
  if (impl_ == 0 || impl_->ssl == 0 || buf == 0 || n == 0) {
    return -2;
  }
  ERR_clear_error();
  const int got = SSL_read(impl_->ssl, buf, static_cast<int>(n));
  if (got > 0) {
    return got;
  }
  const int err = SSL_get_error(impl_->ssl, got);
  if (err == SSL_ERROR_WANT_READ) {
    impl_->want_write = false;
    return -1;
  }
  if (err == SSL_ERROR_WANT_WRITE) {
    impl_->want_write = true;
    return -1;
  }
  if (err == SSL_ERROR_ZERO_RETURN) {
    return 0;
  }
  if (err == SSL_ERROR_SYSCALL && got == 0 && errno == 0 && ERR_peek_error() == 0) {
    return 0;
  }
  LogSsl("tls read");
  return -2;
}

int Session::Write(const std::uint8_t* data, std::size_t n) {
#if defined(PCLI_HAS_REALITY)
  if (impl_ != 0 && impl_->real != 0) {
    return impl_->real->Write(data, n);
  }
#endif
  if (impl_ == 0 || impl_->ssl == 0 || data == 0 || n == 0) {
    return -2;
  }
  ERR_clear_error();
  const int put = SSL_write(impl_->ssl, data, static_cast<int>(n));
  if (put > 0) {
    return put;
  }
  const int err = SSL_get_error(impl_->ssl, put);
  if (err == SSL_ERROR_WANT_READ) {
    impl_->want_write = false;
    return -1;
  }
  if (err == SSL_ERROR_WANT_WRITE) {
    impl_->want_write = true;
    return -1;
  }
  LogSsl("tls write");
  return -2;
}

void Session::Shutdown() {
#if defined(PCLI_HAS_REALITY)
  if (impl_ != 0 && impl_->real != 0) {
    impl_->real->Shutdown();
    return;
  }
#endif
  if (impl_ == 0 || impl_->ssl == 0) {
    return;
  }
  SSL_shutdown(impl_->ssl);
}

bool Session::WantWrite() const {
#if defined(PCLI_HAS_REALITY)
  if (impl_ != 0 && impl_->real != 0) {
    return impl_->real->WantWrite();
  }
#endif
  if (impl_ != 0 && impl_->net != 0 && BIO_ctrl_pending(impl_->net) > 0) {
    return true;
  }
  return impl_ != 0 && impl_->want_write;
}

bool Session::Pending() const {
#if defined(PCLI_HAS_REALITY)
  if (impl_ != 0 && impl_->real != 0) {
    return impl_->real->Pending();
  }
#endif
  return impl_ != 0 && impl_->ssl != 0 && SSL_pending(impl_->ssl) > 0;
}

bool Session::Tls13() const {
#if defined(PCLI_HAS_REALITY)
  if (impl_ != 0 && impl_->real != 0) {
    return true;
  }
#endif
  return impl_ != 0 && impl_->ssl != 0 && SSL_version(impl_->ssl) == TLS1_3_VERSION;
}

bool Session::TakeBuffered(std::vector<std::uint8_t>* out) {
  if (out == 0 || impl_ == 0) {
    return false;
  }
#if defined(PCLI_HAS_REALITY)
  if (impl_->real != 0) {
    return impl_->real->TakeBuffered(out);
  }
#endif
  if (impl_->ssl == 0) {
    return false;
  }
  // 套接字 BIO 没开 read_ahead，OpenSSL 只按记录长度从套接字读，没有预读的密文；
  // 只需取走当前记录里剩下的明文。
  std::uint8_t buf[4096];
  while (SSL_pending(impl_->ssl) > 0) {
    ERR_clear_error();
    const int got = SSL_read(impl_->ssl, buf, sizeof(buf));
    if (got <= 0) {
      return false;
    }
    out->insert(out->end(), buf, buf + got);
  }
  return true;
}

}  // namespace tls
}  // namespace pcli
