#include "reality_server.hpp"

#include "pcli/log.hpp"

#include <picotls.h>
#include <picotls/openssl.h>

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if !defined(_WIN32)
#include <netdb.h>
#include <sys/types.h>
#endif

#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <new>

namespace pcli {
namespace reality {
namespace {

const std::size_t kTlsRecordHeader = 5;
const std::size_t kHandshakeHeader = 4;
const std::size_t kRandomOffset = kHandshakeHeader + 2;
const std::size_t kSidOffset = kHandshakeHeader + 2 + PTLS_HELLO_RANDOM_SIZE + 1;
const std::size_t kMaxClientHelloLen = 16384;
const std::size_t kMaxCertPadTarget = 16384;
const std::size_t kHybridPubLen = 1184 + 32;
const std::size_t kHybridCtLen = 1088 + 32;
const std::size_t kHybridSsLen = 32 + 32;
const std::size_t kWriteChunk = 32 * 1024;
const std::size_t kReadChunk = 32 * 1024;

ptls_cipher_suite_t* kServerCipherSuites[] = {
    &ptls_openssl_aes128gcmsha256,
    &ptls_openssl_aes256gcmsha384,
#if PTLS_OPENSSL_HAVE_CHACHA20_POLY1305
    &ptls_openssl_chacha20poly1305sha256,
#endif
    0};

int B64Val(char ch) {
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

std::uint16_t ReadBe16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | static_cast<unsigned>(p[1]));
}

std::uint32_t ReadBe24(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 16) | (static_cast<std::uint32_t>(p[1]) << 8) |
         static_cast<std::uint32_t>(p[2]);
}

std::uint32_t ReadBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

std::string ToLowerAscii(const std::string& in) {
  std::string out = in;
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(out[i])));
  }
  return out;
}

bool ConstTimeEq(const std::uint8_t* a, const std::uint8_t* b, std::size_t n) {
  std::uint8_t diff = 0;
  for (std::size_t i = 0; i < n; ++i) {
    diff = static_cast<std::uint8_t>(diff | (a[i] ^ b[i]));
  }
  return diff == 0;
}

bool IsAllZero(const std::uint8_t* p, std::size_t n) {
  std::uint8_t acc = 0;
  for (std::size_t i = 0; i < n; ++i) {
    acc = static_cast<std::uint8_t>(acc | p[i]);
  }
  return acc == 0;
}

bool WouldBlock() {
  const int err = net::LastSocketError();
  return net::SocketWouldBlock(err) || net::SocketInterrupted(err);
}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
bool ProbeServerHybrid() {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(0, "X25519MLKEM768", 0);
  EVP_PKEY* key = 0;
  unsigned char* pub = 0;
  std::size_t n = 0;
  if (pctx != 0 && EVP_PKEY_keygen_init(pctx) > 0 && EVP_PKEY_generate(pctx, &key) > 0) {
    n = EVP_PKEY_get1_encoded_public_key(key, &pub);
  }
  const bool ok = n == kHybridPubLen && pub != 0;
  OPENSSL_free(pub);
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(pctx);
  return ok;
}
#endif

bool ServerHybridAvailable() {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  static const bool available = ProbeServerHybrid();
  return available;
#else
  return false;
#endif
}

/// 从一个或多个 TLS Handshake(0x16) 记录中重组完整的 ClientHello 握手消息（含 4 字节握手头）。
bool ExtractClientHelloMessage(const std::uint8_t* data, std::size_t len, std::vector<std::uint8_t>* out) {
  if (data == 0 || out == 0 || len < kTlsRecordHeader + kHandshakeHeader) {
    return false;
  }
  out->clear();
  std::size_t pos = 0;
  std::size_t expected = 0;
  while (pos < len) {
    if (len - pos < kTlsRecordHeader) {
      return false;
    }
    if (data[pos] != 0x16 || data[pos + 1] != 0x03 || data[pos + 2] > 0x04) {
      return false;
    }
    const std::size_t rec_len = ReadBe16(data + pos + 3);
    if (rec_len == 0 || rec_len > kMaxClientHelloLen || len - pos - kTlsRecordHeader < rec_len) {
      return false;
    }
    const std::uint8_t* rec = data + pos + kTlsRecordHeader;
    pos += kTlsRecordHeader + rec_len;
    if (out->size() + rec_len > kMaxClientHelloLen + kHandshakeHeader) {
      return false;
    }
    out->insert(out->end(), rec, rec + rec_len);
    if (expected == 0 && out->size() >= kHandshakeHeader) {
      if ((*out)[0] != 0x01) {
        return false;
      }
      expected = kHandshakeHeader + static_cast<std::size_t>(ReadBe24(&(*out)[1]));
      if (expected < kSidOffset + 32 + 2 + 1 + 2 || expected > kMaxClientHelloLen) {
        return false;
      }
    }
    if (expected != 0 && out->size() >= expected) {
      out->resize(expected);
      return true;
    }
  }
  return false;
}

struct ParsedClientHello {
  std::string sni;
  std::uint8_t x25519_pub[32];
  std::uint8_t hybrid_x25519_pub[32];
  bool has_x25519;
  bool has_hybrid_x25519;

  ParsedClientHello() : has_x25519(false), has_hybrid_x25519(false) {
    std::memset(x25519_pub, 0, sizeof(x25519_pub));
    std::memset(hybrid_x25519_pub, 0, sizeof(hybrid_x25519_pub));
  }
};

void ParseSniExtension(const std::uint8_t* ext, std::size_t len, std::string* sni_out) {
  if (len < 2) {
    return;
  }
  const std::size_t list_len = ReadBe16(ext);
  if (list_len + 2 != len) {
    return;
  }
  std::size_t p = 2;
  while (p + 3 <= len) {
    const std::uint8_t name_type = ext[p];
    const std::size_t name_len = ReadBe16(ext + p + 1);
    p += 3;
    if (name_len > len - p) {
      return;
    }
    if (name_type == 0x00 && name_len > 0 && sni_out->empty()) {
      sni_out->assign(reinterpret_cast<const char*>(ext + p), name_len);
      *sni_out = ToLowerAscii(*sni_out);
    }
    p += name_len;
  }
}

void ParseKeyShareExtension(const std::uint8_t* ext, std::size_t len, ParsedClientHello* out) {
  if (len < 2) {
    return;
  }
  const std::size_t list_len = ReadBe16(ext);
  if (list_len + 2 != len) {
    return;
  }
  std::size_t p = 2;
  while (p + 4 <= len) {
    const std::uint16_t group = ReadBe16(ext + p);
    const std::size_t klen = ReadBe16(ext + p + 2);
    p += 4;
    if (klen > len - p) {
      return;
    }
    if (group == PTLS_GROUP_X25519 && klen == 32 && !out->has_x25519) {
      std::memcpy(out->x25519_pub, ext + p, 32);
      out->has_x25519 = true;
    } else if (group == PTLS_GROUP_X25519MLKEM768 && klen == kHybridPubLen && !out->has_hybrid_x25519) {
      std::memcpy(out->hybrid_x25519_pub, ext + p + (kHybridPubLen - 32), 32);
      out->has_hybrid_x25519 = true;
    }
    p += klen;
  }
}

bool ParseClientHelloFields(const std::uint8_t* ch, std::size_t len, ParsedClientHello* out) {
  if (len < kSidOffset + 32 + 2 + 1 + 2) {
    return false;
  }
  if (ch[0] != 0x01 || ch[4] != 0x03 || ch[5] != 0x03 || ch[kSidOffset - 1] != 32) {
    return false;
  }
  std::size_t p = kSidOffset + 32;
  if (len - p < 2) {
    return false;
  }
  const std::size_t cs_len = ReadBe16(ch + p);
  p += 2;
  if (cs_len < 2 || (cs_len % 2) != 0 || cs_len > len - p) {
    return false;
  }
  p += cs_len;
  if (len - p < 1) {
    return false;
  }
  const std::size_t cm_len = ch[p++];
  if (cm_len < 1 || cm_len > len - p) {
    return false;
  }
  p += cm_len;
  if (len - p < 2) {
    return false;
  }
  const std::size_t ext_len = ReadBe16(ch + p);
  p += 2;
  if (p + ext_len != len) {
    return false;
  }
  while (p < len) {
    if (len - p < 4) {
      return false;
    }
    const std::uint16_t ext_type = ReadBe16(ch + p);
    const std::size_t elen = ReadBe16(ch + p + 2);
    p += 4;
    if (elen > len - p) {
      return false;
    }
    if (ext_type == 0x0000) {
      ParseSniExtension(ch + p, elen, &out->sni);
    } else if (ext_type == 0x0033) {
      ParseKeyShareExtension(ch + p, elen, out);
    }
    p += elen;
  }
  return true;
}

bool ComputeX25519Shared(const std::uint8_t priv_raw[32], const std::uint8_t peer_raw[32],
                         std::uint8_t shared_out[32]) {
  EVP_PKEY* priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, 0, priv_raw, 32);
  EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, 0, peer_raw, 32);
  EVP_PKEY_CTX* pctx = (priv != 0 && peer != 0) ? EVP_PKEY_CTX_new(priv, 0) : 0;
  std::size_t slen = 32;
  bool ok = false;
  if (pctx != 0 && EVP_PKEY_derive_init(pctx) == 1 && EVP_PKEY_derive_set_peer(pctx, peer) == 1 &&
      EVP_PKEY_derive(pctx, shared_out, &slen) == 1 && slen == 32 && !IsAllZero(shared_out, 32)) {
    ok = true;
  }
  EVP_PKEY_CTX_free(pctx);
  EVP_PKEY_free(peer);
  EVP_PKEY_free(priv);
  return ok;
}

bool DeriveRealityAuthKey(const std::uint8_t shared[32], const std::uint8_t random[32],
                          std::uint8_t auth_key[32]) {
  std::uint8_t prk[PTLS_SHA256_DIGEST_SIZE];
  int ret = ptls_hkdf_extract(&ptls_openssl_sha256, prk, ptls_iovec_init(random, 20),
                              ptls_iovec_init(shared, 32));
  if (ret == 0) {
    ret = ptls_hkdf_expand(&ptls_openssl_sha256, auth_key, 32, ptls_iovec_init(prk, sizeof(prk)),
                           ptls_iovec_init("REALITY", 7));
  }
  ptls_clear_memory(prk, sizeof(prk));
  return ret == 0;
}

bool MatchShortId(const std::vector<std::string>& allowed, const std::uint8_t sid[8]) {
  bool matched = false;
  for (std::size_t i = 0; i < allowed.size(); ++i) {
    if (allowed[i].size() > 8) {
      continue;
    }
    std::uint8_t padded[8];
    std::memset(padded, 0, sizeof(padded));
    if (!allowed[i].empty()) {
      std::memcpy(padded, allowed[i].data(), allowed[i].size());
    }
    if (ConstTimeEq(padded, sid, 8)) {
      matched = true;
    }
  }
  return matched;
}

bool MatchAllowedSni(const std::vector<std::string>& allowed, const std::string& sni) {
  if (allowed.empty()) {
    return true;
  }
  if (sni.empty()) {
    return false;
  }
  for (std::size_t i = 0; i < allowed.size(); ++i) {
    if (ToLowerAscii(allowed[i]) == sni) {
      return true;
    }
  }
  return false;
}

bool AddCertPaddingExt(X509* x, std::size_t pad_bytes) {
  if (pad_bytes == 0) {
    return true;
  }
  std::vector<unsigned char> rnd(pad_bytes, 0);
  if (RAND_bytes(&rnd[0], static_cast<int>(pad_bytes)) != 1) {
    return false;
  }
  ASN1_OCTET_STRING* oct = ASN1_OCTET_STRING_new();
  ASN1_OBJECT* obj = OBJ_txt2obj("1.3.6.1.4.1.60000.1", 1);
  X509_EXTENSION* ext = 0;
  bool ok = false;
  if (oct != 0 && obj != 0 && ASN1_OCTET_STRING_set(oct, &rnd[0], static_cast<int>(pad_bytes)) == 1) {
    ext = X509_EXTENSION_create_by_OBJ(0, obj, 0, oct);
    if (ext != 0 && X509_add_ext(x, ext, -1) == 1) {
      ok = true;
    }
  }
  X509_EXTENSION_free(ext);
  ASN1_OBJECT_free(obj);
  ASN1_OCTET_STRING_free(oct);
  return ok;
}

bool BuildEphemeralCertBody(X509* x, EVP_PKEY* ed_key, const std::string& cn) {
  if (X509_set_version(x, 2) != 1) {
    return false;
  }
  unsigned char serial_bytes[16];
  if (RAND_bytes(serial_bytes, sizeof(serial_bytes)) != 1) {
    return false;
  }
  serial_bytes[0] &= 0x7f;
  serial_bytes[0] |= 0x01;
  BIGNUM* bn = BN_bin2bn(serial_bytes, sizeof(serial_bytes), 0);
  const bool ser_ok = bn != 0 && BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) != 0;
  BN_free(bn);
  if (!ser_ok) {
    return false;
  }
  if (X509_gmtime_adj(X509_getm_notBefore(x), -3600) == 0 ||
      X509_gmtime_adj(X509_getm_notAfter(x), 86400L * 30L) == 0) {
    return false;
  }
  const std::string host = cn.empty() ? std::string("localhost") : cn;
  X509_NAME* name = X509_get_subject_name(x);
  if (name == 0 || X509_NAME_add_entry_by_txt(
                       name, "CN", MBSTRING_ASC,
                       reinterpret_cast<const unsigned char*>(host.c_str()),
                       static_cast<int>(host.size()), -1, 0) != 1 ||
      X509_set_issuer_name(x, name) != 1 || X509_set_pubkey(x, ed_key) != 1) {
    return false;
  }
  return true;
}

/// 铸造临时 Ed25519 REALITY 证书：外层 signatureValue 替换为 HMAC-SHA512(auth_key, ed_pub[32])。
bool MintRealityCert(const std::uint8_t auth_key[32], const std::string& sni,
                     std::size_t target_pad_len, EVP_PKEY** out_key,
                     std::vector<std::uint8_t>* out_der) {
  EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, 0);
  EVP_PKEY* ed_key = 0;
  if (kctx == 0 || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &ed_key) <= 0) {
    EVP_PKEY_free(ed_key);
    EVP_PKEY_CTX_free(kctx);
    return false;
  }
  EVP_PKEY_CTX_free(kctx);

  std::uint8_t pub[32];
  std::size_t pub_len = sizeof(pub);
  if (EVP_PKEY_get_raw_public_key(ed_key, pub, &pub_len) != 1 || pub_len != 32) {
    EVP_PKEY_free(ed_key);
    return false;
  }

  std::uint8_t mac[PTLS_SHA512_DIGEST_SIZE];
  ptls_hash_context_t* h = ptls_hmac_create(&ptls_openssl_sha512, auth_key, 32);
  if (h == 0) {
    EVP_PKEY_free(ed_key);
    return false;
  }
  h->update(h, pub, 32);
  h->final(h, mac, PTLS_HASH_FINAL_MODE_FREE);

  X509* x = X509_new();
  bool ok = x != 0 && BuildEphemeralCertBody(x, ed_key, sni) && X509_sign(x, ed_key, 0) > 0;
  if (ok && target_pad_len > 0) {
    const std::size_t clamped = target_pad_len > kMaxCertPadTarget ? kMaxCertPadTarget : target_pad_len;
    const int base_len = i2d_X509(x, 0);
    if (base_len > 0 && clamped > static_cast<std::size_t>(base_len) + 28) {
      const std::size_t pad_bytes = clamped - static_cast<std::size_t>(base_len) - 24;
      ok = AddCertPaddingExt(x, pad_bytes) && X509_sign(x, ed_key, 0) > 0;
    }
  }

  if (ok) {
    const int der_len = i2d_X509(x, 0);
    if (der_len >= 67) {
      out_der->resize(static_cast<std::size_t>(der_len));
      unsigned char* p = &(*out_der)[0];
      const int written = i2d_X509(x, &p);
      const std::size_t n = out_der->size();
      if (written == der_len && (*out_der)[n - 67] == 0x03 && (*out_der)[n - 66] == 0x41 &&
          (*out_der)[n - 65] == 0x00) {
        std::memcpy(&(*out_der)[n - 64], mac, 64);
      } else {
        ok = false;
      }
    } else {
      ok = false;
    }
  }

  X509_free(x);
  ptls_clear_memory(mac, sizeof(mac));
  if (!ok) {
    EVP_PKEY_free(ed_key);
    out_der->clear();
    return false;
  }
  *out_key = ed_key;
  return true;
}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
int AllocIovec(ptls_iovec_t* out, std::size_t n) {
  out->base = static_cast<std::uint8_t*>(std::malloc(n));
  if (out->base == 0) {
    out->len = 0;
    return PTLS_ERROR_NO_MEMORY;
  }
  out->len = n;
  return 0;
}

int EncapServerHybrid(ptls_iovec_t peer, ptls_iovec_t* ct, ptls_iovec_t* secret) {
  if (peer.len != kHybridPubLen) {
    return PTLS_ALERT_ILLEGAL_PARAMETER;
  }
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(0, "X25519MLKEM768", 0);
  EVP_PKEY* key = 0;
  int ret = PTLS_ERROR_LIBRARY;
  if (pctx == 0 || EVP_PKEY_paramgen_init(pctx) <= 0 || EVP_PKEY_paramgen(pctx, &key) <= 0 ||
      EVP_PKEY_set1_encoded_public_key(key, peer.base, peer.len) <= 0) {
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(pctx);
    return ret;
  }
  EVP_PKEY_CTX_free(pctx);
  pctx = EVP_PKEY_CTX_new_from_pkey(0, key, 0);
  std::size_t clen = 0;
  std::size_t slen = 0;
  if (pctx != 0 && EVP_PKEY_encapsulate_init(pctx, 0) > 0 &&
      EVP_PKEY_encapsulate(pctx, 0, &clen, 0, &slen) > 0 && clen == kHybridCtLen && slen == kHybridSsLen &&
      AllocIovec(ct, clen) == 0 && AllocIovec(secret, slen) == 0) {
    if (EVP_PKEY_encapsulate(pctx, ct->base, &ct->len, secret->base, &secret->len) > 0) {
      ret = 0;
    }
  }
  if (ret != 0) {
    std::free(ct->base);
    std::free(secret->base);
    *ct = ptls_iovec_init(0, 0);
    *secret = ptls_iovec_init(0, 0);
  }
  EVP_PKEY_CTX_free(pctx);
  EVP_PKEY_free(key);
  return ret;
}
#endif

}  // namespace

ServerOpts::ServerOpts() : max_time_diff_sec(120), target_cert_pad_len(0), replay_cache(0) {
  std::memset(private_key, 0, sizeof(private_key));
}

InspectInfo::InspectInfo() : timestamp(0) {
  std::memset(auth_key, 0, sizeof(auth_key));
  std::memset(short_id, 0, sizeof(short_id));
}

bool DecodePrivateKey(const std::string& text, std::uint8_t out[32]) {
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
    const int v = B64Val(text[i]);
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
  std::memcpy(out, raw.data(), 32);
  ptls_clear_memory(&raw[0], raw.size());
  return true;
}

bool DerivePublicKey(const std::uint8_t priv[32], std::uint8_t pub[32]) {
  if (priv == 0 || pub == 0) {
    return false;
  }
  EVP_PKEY* key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, 0, priv, 32);
  std::size_t len = 32;
  const bool ok = key != 0 && EVP_PKEY_get_raw_public_key(key, pub, &len) == 1 && len == 32;
  EVP_PKEY_free(key);
  return ok;
}

ReplayCache::ReplayCache(std::uint32_t window_sec, std::size_t max_entries)
    : window_sec_(window_sec), max_entries_(max_entries == 0 ? 1 : max_entries) {}

void ReplayCache::EvictExpiredLocked(std::uint64_t now_sec) {
  while (!order_.empty()) {
    const std::uint64_t ts = order_.front().first;
    if (now_sec < ts || (now_sec - ts) <= window_sec_) {
      break;
    }
    std::unordered_map<std::string, std::uint64_t>::iterator it = seen_.find(order_.front().second);
    if (it != seen_.end() && it->second == ts) {
      seen_.erase(it);
    }
    order_.pop_front();
  }
}

bool ReplayCache::CheckAndInsert(const std::uint8_t session_id[32], std::uint64_t now_sec) {
  if (session_id == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  EvictExpiredLocked(now_sec);
  const std::string key(reinterpret_cast<const char*>(session_id), 32);
  std::unordered_map<std::string, std::uint64_t>::iterator it = seen_.find(key);
  if (it != seen_.end()) {
    const std::uint64_t diff = now_sec >= it->second ? (now_sec - it->second) : (it->second - now_sec);
    if (diff <= window_sec_) {
      return false;
    }
    seen_.erase(it);
  }
  while (seen_.size() >= max_entries_ && !order_.empty()) {
    std::unordered_map<std::string, std::uint64_t>::iterator old = seen_.find(order_.front().second);
    if (old != seen_.end() && old->second == order_.front().first) {
      seen_.erase(old);
    }
    order_.pop_front();
  }
  seen_[key] = now_sec;
  order_.push_back(std::make_pair(now_sec, key));
  return true;
}

std::size_t ReplayCache::Size() const {
  std::lock_guard<std::mutex> lock(mu_);
  return seen_.size();
}

void ReplayCache::Clear() {
  std::lock_guard<std::mutex> lock(mu_);
  seen_.clear();
  order_.clear();
}

AcceptResult InspectClientHello(const ServerOpts& opts, const std::uint8_t* data, std::size_t len,
                                InspectInfo* out, std::uint64_t now_sec) {
  if (out == 0) {
    return kError;
  }
  std::vector<std::uint8_t> ch;
  if (!ExtractClientHelloMessage(data, len, &ch)) {
    return kFallback;
  }
  ParsedClientHello parsed;
  if (!ParseClientHelloFields(&ch[0], ch.size(), &parsed)) {
    return kFallback;
  }
  if (!MatchAllowedSni(opts.allowed_snis, parsed.sni)) {
    return kFallback;
  }
  const std::uint8_t* peer_x25519 = 0;
  if (parsed.has_x25519) {
    peer_x25519 = parsed.x25519_pub;
  } else if (parsed.has_hybrid_x25519) {
    peer_x25519 = parsed.hybrid_x25519_pub;
  } else {
    return kFallback;
  }

  std::uint8_t shared[32];
  if (!ComputeX25519Shared(opts.private_key, peer_x25519, shared)) {
    return kFallback;
  }
  const std::uint8_t* random = &ch[kRandomOffset];
  std::uint8_t auth_key[32];
  const bool kdf_ok = DeriveRealityAuthKey(shared, random, auth_key);
  ptls_clear_memory(shared, sizeof(shared));
  if (!kdf_ok) {
    ptls_clear_memory(auth_key, sizeof(auth_key));
    return kError;
  }

  std::uint8_t sealed_sid[32];
  std::memcpy(sealed_sid, &ch[kSidOffset], 32);
  std::memset(&ch[kSidOffset], 0, 32);
  ptls_aead_context_t* aead = ptls_aead_new_direct(&ptls_openssl_aes256gcm, 0, auth_key, random + 20);
  if (aead == 0) {
    ptls_clear_memory(auth_key, sizeof(auth_key));
    return kError;
  }
  std::uint8_t plain[32];
  const std::size_t dec_len = ptls_aead_decrypt(aead, plain, sealed_sid, 32, 0, &ch[0], ch.size());
  ptls_aead_free(aead);
  if (dec_len != 16) {
    ptls_clear_memory(auth_key, sizeof(auth_key));
    return kFallback;
  }

  const std::uint32_t ts = ReadBe32(plain + 4);
  const std::uint64_t now = now_sec != 0 ? now_sec : static_cast<std::uint64_t>(std::time(0));
  const std::uint64_t diff = now >= ts ? (now - ts) : (ts - now);
  if (diff > opts.max_time_diff_sec || !MatchShortId(opts.short_ids, plain + 8)) {
    ptls_clear_memory(auth_key, sizeof(auth_key));
    return kFallback;
  }
  if (opts.replay_cache != 0 && !opts.replay_cache->CheckAndInsert(sealed_sid, now)) {
    ptls_clear_memory(auth_key, sizeof(auth_key));
    return kFallback;
  }

  std::memcpy(out->auth_key, auth_key, 32);
  std::memcpy(out->short_id, plain + 8, 8);
  out->timestamp = ts;
  out->sni = parsed.sni;
  ptls_clear_memory(auth_key, sizeof(auth_key));
  return kAccepted;
}

bool EstimateCertLengthFromServerFlight(const std::uint8_t* data, std::size_t len, std::size_t* out_len) {
  if (data == 0 || out_len == 0 || len < kTlsRecordHeader) {
    return false;
  }
  std::size_t pos = 0;
  bool saw_sh = false;
  std::size_t enc_total = 0;
  while (pos + kTlsRecordHeader <= len) {
    const std::uint8_t type = data[pos];
    if (data[pos + 1] != 0x03 || data[pos + 2] > 0x04) {
      break;
    }
    const std::size_t rec_len = ReadBe16(data + pos + 3);
    if (rec_len == 0 || len - pos - kTlsRecordHeader < rec_len) {
      break;
    }
    if (type == 0x16) {
      saw_sh = true;
    } else if (type == 0x17 && saw_sh) {
      enc_total += rec_len;
    }
    pos += kTlsRecordHeader + rec_len;
  }
  if (!saw_sh || enc_total == 0) {
    return false;
  }
  const std::size_t overhead = 180;
  std::size_t est = enc_total > overhead ? (enc_total - overhead) : enc_total;
  if (est < 256) {
    est = 256;
  }
  if (est > kMaxCertPadTarget) {
    est = kMaxCertPadTarget;
  }
  *out_len = est;
  return true;
}

bool ProbeDestCertLength(const std::string& host, std::uint16_t port, int timeout_ms, std::size_t* out_len) {
#if defined(_WIN32)
  (void)host;
  (void)port;
  (void)timeout_ms;
  (void)out_len;
  return false;
#else
  if (host.empty() || port == 0 || timeout_ms <= 0 || out_len == 0) {
    return false;
  }
  struct addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = AF_UNSPEC;
  char port_buf[16];
  std::snprintf(port_buf, sizeof(port_buf), "%u", static_cast<unsigned>(port));
  struct addrinfo* res = 0;
  if (getaddrinfo(host.c_str(), port_buf, &hints, &res) != 0 || res == 0) {
    return false;
  }
  net::Socket fd = net::CreateSocket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd == net::kInvalidSocket) {
    freeaddrinfo(res);
    return false;
  }
  const int cr = ::connect(fd, res->ai_addr, res->ai_addrlen);
  freeaddrinfo(res);
  if (cr != 0 && !net::SocketConnectPending(net::LastSocketError())) {
    net::CloseSocket(fd);
    return false;
  }

  // 用 picotls 生成一条标准 TLS 1.3 ClientHello（仅做握手长度探测）。
  ptls_key_exchange_algorithm_t* kex[] = {&ptls_openssl_x25519, &ptls_openssl_secp256r1, 0};
  ptls_context_t ctx;
  std::memset(&ctx, 0, sizeof(ctx));
  ctx.random_bytes = ptls_openssl_random_bytes;
  ctx.get_time = &ptls_get_time;
  ctx.key_exchanges = kex;
  ctx.cipher_suites = kServerCipherSuites;
  ctx.send_change_cipher_spec = 1;
  ptls_t* tls = ptls_client_new(&ctx);
  ptls_buffer_t ch_buf;
  ptls_buffer_init(&ch_buf, const_cast<char*>(""), 0);
  std::size_t zero = 0;
  bool ch_ok = tls != 0 && ptls_set_server_name(tls, host.c_str(), host.size()) == 0 &&
               ptls_handshake(tls, &ch_buf, 0, &zero, 0) == PTLS_ERROR_IN_PROGRESS && ch_buf.off > 0;
  if (tls != 0) {
    ptls_free(tls);
  }
  if (!ch_ok) {
    ptls_buffer_dispose(&ch_buf);
    net::CloseSocket(fd);
    return false;
  }

  const std::chrono::steady_clock::time_point deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  std::size_t sent = 0;
  std::vector<std::uint8_t> resp;
  std::uint8_t tmp[4096];
  bool ok = false;
  while (true) {
    const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      break;
    }
    const int rem_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    net::PollFd pfd;
    pfd.fd = fd;
    pfd.events = sent < ch_buf.off ? POLLOUT : POLLIN;
    pfd.revents = 0;
    const int pr = net::Poll(&pfd, 1, rem_ms > 0 ? rem_ms : 1);
    if (pr <= 0) {
      break;
    }
    if (sent < ch_buf.off) {
      int so_err = 0;
      net::SockLen so_len = sizeof(so_err);
      if (net::GetSocketOption(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
        break;
      }
      const int n = net::Send(fd, ch_buf.base + sent, ch_buf.off - sent);
      if (n > 0) {
        sent += static_cast<std::size_t>(n);
      } else if (!WouldBlock()) {
        break;
      }
      continue;
    }
    const int n = net::Recv(fd, tmp, sizeof(tmp));
    if (n > 0) {
      resp.insert(resp.end(), tmp, tmp + n);
      if (EstimateCertLengthFromServerFlight(&resp[0], resp.size(), out_len)) {
        ok = true;
      }
      if (resp.size() >= kMaxCertPadTarget) {
        break;
      }
    } else if (n == 0 || !WouldBlock()) {
      break;
    }
  }
  ptls_buffer_dispose(&ch_buf);
  net::CloseSocket(fd);
  return ok;
#endif
}

struct ServerConn::Impl {
  struct Sign {
    ptls_sign_certificate_t super;
    Impl* owner;
  };
  struct OnHello {
    ptls_on_client_hello_t super;
    Impl* owner;
  };

  net::Socket fd;
  ptls_context_t ctx;
  ptls_t* tls;
  ptls_handshake_properties_t props;
  Sign sign;
  OnHello on_ch;
  struct st_ptls_key_exchange_algorithm_t kex_storage[3];
  ptls_key_exchange_algorithm_t* kex_ptrs[4];
  EVP_PKEY* ed_key;
  std::vector<std::uint8_t> cert_der;
  ptls_iovec_t cert_vec;
  std::uint16_t negotiated_group;
  ptls_buffer_t out;
  std::size_t out_off;
  std::size_t out_plain;
  std::vector<std::uint8_t> raw;
  std::size_t raw_off;
  std::size_t raw_end;
  ptls_buffer_t plain;
  std::size_t plain_off;
  bool done;
  bool want_write;
  bool shutdown_sent;

  Impl();
  ~Impl();
  int Flush();
  int Fill();
  int Feed();
};

namespace {

int ServerKexExchange(const ptls_key_exchange_algorithm_t* algo, ptls_iovec_t* pubkey,
                      ptls_iovec_t* secret, ptls_iovec_t peerkey) {
  ServerConn::Impl* im = reinterpret_cast<ServerConn::Impl*>(algo->data);
  *pubkey = ptls_iovec_init(0, 0);
  *secret = ptls_iovec_init(0, 0);
  int ret = PTLS_ERROR_LIBRARY;
  if (algo->id == PTLS_GROUP_X25519MLKEM768) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    ret = EncapServerHybrid(peerkey, pubkey, secret);
#else
    ret = PTLS_ALERT_HANDSHAKE_FAILURE;
#endif
  } else if (algo->id == PTLS_GROUP_X25519) {
    ret = ptls_openssl_x25519.exchange(&ptls_openssl_x25519, pubkey, secret, peerkey);
  } else if (algo->id == PTLS_GROUP_SECP256R1) {
    ret = ptls_openssl_secp256r1.exchange(&ptls_openssl_secp256r1, pubkey, secret, peerkey);
  }
  if (ret == 0 && im != 0) {
    im->negotiated_group = algo->id;
  }
  return ret;
}

void InitServerKex(ServerConn::Impl* im) {
  int n = 0;
  if (ServerHybridAvailable()) {
    struct st_ptls_key_exchange_algorithm_t& a = im->kex_storage[n];
    std::memset(&a, 0, sizeof(a));
    a.id = PTLS_GROUP_X25519MLKEM768;
    a.exchange = ServerKexExchange;
    a.data = reinterpret_cast<intptr_t>(im);
    a.name = PTLS_GROUP_NAME_X25519MLKEM768;
    im->kex_ptrs[n] = &a;
    ++n;
  }
  {
    struct st_ptls_key_exchange_algorithm_t& a = im->kex_storage[n];
    std::memset(&a, 0, sizeof(a));
    a.id = PTLS_GROUP_X25519;
    a.exchange = ServerKexExchange;
    a.data = reinterpret_cast<intptr_t>(im);
    a.name = PTLS_GROUP_NAME_X25519;
    im->kex_ptrs[n] = &a;
    ++n;
  }
  {
    struct st_ptls_key_exchange_algorithm_t& a = im->kex_storage[n];
    std::memset(&a, 0, sizeof(a));
    a.id = PTLS_GROUP_SECP256R1;
    a.exchange = ServerKexExchange;
    a.data = reinterpret_cast<intptr_t>(im);
    a.name = PTLS_GROUP_NAME_SECP256R1;
    im->kex_ptrs[n] = &a;
    ++n;
  }
  im->kex_ptrs[n] = 0;
}

int SignEd25519(ptls_sign_certificate_t* self, ptls_t* tls, ptls_async_job_t** async,
                std::uint16_t* selected_algorithm, ptls_buffer_t* output, ptls_iovec_t input,
                const std::uint16_t* algorithms, std::size_t num_algorithms) {
  (void)tls;
  (void)async;
  (void)algorithms;
  (void)num_algorithms;
  ServerConn::Impl* im = reinterpret_cast<ServerConn::Impl::Sign*>(self)->owner;
  if (im == 0 || im->ed_key == 0) {
    return PTLS_ERROR_LIBRARY;
  }
  *selected_algorithm = PTLS_SIGNATURE_ED25519;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  if (md == 0) {
    return PTLS_ERROR_NO_MEMORY;
  }
  std::size_t sig_len = 64;
  int ret = PTLS_ERROR_LIBRARY;
  if (EVP_DigestSignInit(md, 0, 0, 0, im->ed_key) == 1 && ptls_buffer_reserve(output, sig_len) == 0 &&
      EVP_DigestSign(md, output->base + output->off, &sig_len, input.base, input.len) == 1 &&
      sig_len == 64) {
    output->off += sig_len;
    ret = 0;
  }
  EVP_MD_CTX_free(md);
  return ret;
}

int OnServerClientHello(ptls_on_client_hello_t* self, ptls_t* tls,
                        ptls_on_client_hello_parameters_t* params) {
  (void)self;
  if (params->server_name.len > 0) {
    ptls_set_server_name(tls, reinterpret_cast<const char*>(params->server_name.base),
                         params->server_name.len);
  }
  if (params->negotiated_protocols.count > 0) {
    const ptls_iovec_t* chosen = &params->negotiated_protocols.list[0];
    for (std::size_t i = 0; i < params->negotiated_protocols.count; ++i) {
      const ptls_iovec_t& p = params->negotiated_protocols.list[i];
      if (p.len == 2 && std::memcmp(p.base, "h2", 2) == 0) {
        chosen = &p;
        break;
      }
    }
    ptls_set_negotiated_protocol(tls, reinterpret_cast<const char*>(chosen->base), chosen->len);
  }
  return 0;
}

}  // namespace

ServerConn::Impl::Impl()
    : fd(net::kInvalidSocket),
      tls(0),
      ed_key(0),
      cert_vec(ptls_iovec_init(0, 0)),
      negotiated_group(0),
      out_off(0),
      out_plain(0),
      raw_off(0),
      raw_end(0),
      plain_off(0),
      done(false),
      want_write(false),
      shutdown_sent(false) {
  std::memset(&ctx, 0, sizeof(ctx));
  std::memset(&props, 0, sizeof(props));
  std::memset(&sign, 0, sizeof(sign));
  std::memset(&on_ch, 0, sizeof(on_ch));
  std::memset(kex_storage, 0, sizeof(kex_storage));
  std::memset(kex_ptrs, 0, sizeof(kex_ptrs));
  ptls_buffer_init(&out, const_cast<char*>(""), 0);
  ptls_buffer_init(&plain, const_cast<char*>(""), 0);
}

ServerConn::Impl::~Impl() {
  if (tls != 0) {
    ptls_free(tls);
  }
  EVP_PKEY_free(ed_key);
  ptls_buffer_dispose(&out);
  ptls_buffer_dispose(&plain);
}

int ServerConn::Impl::Flush() {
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

int ServerConn::Impl::Fill() {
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

int ServerConn::Impl::Feed() {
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
      PCLI_LOG_ERROR << "reality-server: receive failed " << ret;
      return -2;
    }
    if (plain.off > 0) {
      return 1;
    }
  }
  return 0;
}

ServerConn::ServerConn() : impl_(new (std::nothrow) Impl) {}

ServerConn::~ServerConn() { delete impl_; }

AcceptResult ServerConn::Open(net::Socket fd, const ServerOpts& opts, const std::uint8_t* initial_ch,
                              std::size_t initial_ch_len, std::uint64_t now_sec) {
  if (impl_ == 0 || impl_->tls != 0 || fd == net::kInvalidSocket) {
    return kError;
  }
  InspectInfo info;
  const AcceptResult verdict = InspectClientHello(opts, initial_ch, initial_ch_len, &info, now_sec);
  if (verdict != kAccepted) {
    return verdict;
  }

  Impl* im = impl_;
  const bool minted = MintRealityCert(info.auth_key, info.sni, opts.target_cert_pad_len, &im->ed_key,
                                      &im->cert_der);
  ptls_clear_memory(info.auth_key, sizeof(info.auth_key));
  if (!minted || im->cert_der.empty()) {
    return kError;
  }

  im->fd = fd;
  InitServerKex(im);
  im->sign.super.cb = SignEd25519;
  im->sign.owner = im;
  im->on_ch.super.cb = OnServerClientHello;
  im->on_ch.owner = im;
  im->cert_vec = ptls_iovec_init(&im->cert_der[0], im->cert_der.size());

  im->ctx.random_bytes = ptls_openssl_random_bytes;
  im->ctx.get_time = &ptls_get_time;
  im->ctx.key_exchanges = im->kex_ptrs;
  im->ctx.cipher_suites = kServerCipherSuites;
  im->ctx.certificates.list = &im->cert_vec;
  im->ctx.certificates.count = 1;
  im->ctx.sign_certificate = &im->sign.super;
  im->ctx.on_client_hello = &im->on_ch.super;
  im->ctx.use_exporter = 1;
  im->ctx.send_change_cipher_spec = 1;

  im->tls = ptls_server_new(&im->ctx);
  if (im->tls == 0) {
    return kError;
  }

  im->raw.assign(initial_ch, initial_ch + initial_ch_len);
  im->raw_off = 0;
  im->raw_end = initial_ch_len;
  std::size_t used = im->raw_end;
  const int ret = ptls_handshake(im->tls, &im->out, &im->raw[0], &used, &im->props);
  im->raw_off = used;
  if (ret == 0) {
    im->done = true;
  } else if (ret != PTLS_ERROR_IN_PROGRESS) {
    PCLI_LOG_ERROR << "reality-server: initial handshake failed " << ret;
    ptls_free(im->tls);
    im->tls = 0;
    im->out.off = 0;
    im->out_off = 0;
    return kError;
  }
  im->want_write = im->out.off > im->out_off;
  return kAccepted;
}

int ServerConn::Handshake() {
  Impl* im = impl_;
  if (im == 0 || im->tls == 0) {
    return -2;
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
      PCLI_LOG_ERROR << "reality-server: client closed during handshake";
      return -2;
    }
    std::size_t used = im->raw_end - im->raw_off;
    const int ret = ptls_handshake(im->tls, &im->out, &im->raw[im->raw_off], &used, &im->props);
    im->raw_off += used;
    if (ret == 0) {
      im->done = true;
    } else if (ret != PTLS_ERROR_IN_PROGRESS) {
      PCLI_LOG_ERROR << "reality-server: handshake failed " << ret;
      return -2;
    }
  }
}

int ServerConn::ImplicitHandshake() {
  if (impl_->done) {
    return 1;
  }
  const int hs = Handshake();
  return hs == 1 ? 1 : (hs == 0 ? -1 : -2);
}

int ServerConn::Read(std::uint8_t* buf, std::size_t n) {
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

int ServerConn::Write(const std::uint8_t* data, std::size_t n) {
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
      const int f = im->Flush();
      if (f != 1) {
        return f == 0 ? -1 : -2;
      }
    }
    const std::size_t take = n < kWriteChunk ? n : kWriteChunk;
    if (ptls_send(im->tls, &im->out, data, take) != 0) {
      PCLI_LOG_ERROR << "reality-server: encrypt failed";
      return -2;
    }
    im->out_plain = take;
  }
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

void ServerConn::Shutdown() {
  Impl* im = impl_;
  if (im == 0 || im->tls == 0 || !im->done || im->out_plain != 0 || im->shutdown_sent) {
    return;
  }
  im->shutdown_sent = true;
  if (ptls_send_alert(im->tls, &im->out, PTLS_ALERT_LEVEL_WARNING, PTLS_ALERT_CLOSE_NOTIFY) == 0) {
    im->Flush();
  }
}

bool ServerConn::WantWrite() const { return impl_ != 0 && impl_->want_write; }

bool ServerConn::Pending() const {
  return impl_ != 0 && (impl_->plain_off < impl_->plain.off || impl_->raw_off < impl_->raw_end);
}

bool ServerConn::ExportSecret(const char* label, std::uint8_t* out, std::size_t out_len) const {
  if (impl_ == 0 || !impl_->done || impl_->tls == 0 || !impl_->ctx.use_exporter ||
      label == 0 || out == 0 || out_len == 0) {
    return false;
  }
  return ptls_export_secret(impl_->tls, out, out_len, label, ptls_iovec_init(0, 0), 0) == 0;
}

std::uint16_t ServerConn::NegotiatedGroupId() const {
  return impl_ != 0 ? impl_->negotiated_group : 0;
}

}  // namespace reality
}  // namespace pcli
