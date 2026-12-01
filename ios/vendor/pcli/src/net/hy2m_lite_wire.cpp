#include "net/hy2m_lite_wire.hpp"

#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <cstring>

namespace pcli {
namespace hy2ml {

namespace {

const std::size_t kSaltLen = 12;
const std::size_t kKeyLen = 16;
const std::size_t kTagLen = 16;
const std::size_t kHdrLen = 8;
const std::size_t kX25519Len = 32;
const std::size_t kClientHelloFixedPt = 47;  // ver(1)+pub(32)+ts(8)+nonce(4)+flags(1)+padlen(1)
const std::size_t kClientHelloMaxPad = 128;
const std::size_t kServerHelloFixedPt = 40;  // ver(1)+pub(32)+sid(2)+nonce(4)+padlen(1)
const std::size_t kServerHelloMaxPad = 64;
const std::uint64_t kMaxClockSkewSec = 120;

inline void WriteBe16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
  p[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

inline void WriteBe32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
  p[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

inline void WriteBe64(std::uint8_t* p, std::uint64_t v) {
  WriteBe32(p, static_cast<std::uint32_t>(v >> 32));
  WriteBe32(p + 4, static_cast<std::uint32_t>(v & 0xFFFFFFFFu));
}

inline std::uint16_t ReadBe16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                    static_cast<std::uint16_t>(p[1]));
}

inline std::uint32_t ReadBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

inline std::uint64_t ReadBe64(const std::uint8_t* p) {
  return (static_cast<std::uint64_t>(ReadBe32(p)) << 32) |
         static_cast<std::uint64_t>(ReadBe32(p + 4));
}

struct GcmCtx {
  const std::uint8_t* key;
  const std::uint8_t* nonce;
  const std::uint8_t* aad;
  std::size_t aad_len;
};

/// RFC 5869 HKDF-Extract（HMAC-SHA256）。
bool HkdfExtract(const std::uint8_t* salt, std::size_t salt_len,
                 const std::uint8_t* ikm, std::size_t ikm_len,
                 std::uint8_t prk[32]) {
  static const std::uint8_t kZeroSalt[32] = {0};
  const std::uint8_t* s = (salt != NULL && salt_len > 0) ? salt : kZeroSalt;
  int s_len = (salt != NULL && salt_len > 0) ? static_cast<int>(salt_len) : 32;
  unsigned int out_len = 0;
  if (HMAC(EVP_sha256(), s, s_len, ikm, ikm_len, prk, &out_len) == NULL) {
    return false;
  }
  return out_len == 32;
}

/// RFC 5869 HKDF-Expand（HMAC-SHA256，支持任意 <= 255*32 字节输出）。
bool HkdfExpand(const std::uint8_t prk[32], const char* info,
                std::size_t info_len, std::uint8_t* okm, std::size_t okm_len) {
  if (okm_len == 0 || okm_len > 255u * 32u) return false;
  std::vector<std::uint8_t> msg(32 + info_len + 1);
  std::uint8_t t[32];
  std::size_t t_len = 0;
  std::size_t written = 0;
  std::uint8_t counter = 1;
  while (written < okm_len) {
    std::size_t pos = 0;
    if (t_len > 0) {
      std::memcpy(&msg[0], t, t_len);
      pos += t_len;
    }
    if (info_len > 0) {
      std::memcpy(&msg[pos], info, info_len);
      pos += info_len;
    }
    msg[pos++] = counter++;
    unsigned int md_len = 0;
    if (HMAC(EVP_sha256(), prk, 32, &msg[0], pos, t, &md_len) == NULL ||
        md_len != 32) {
      OPENSSL_cleanse(t, sizeof(t));
      return false;
    }
    t_len = 32;
    std::size_t take = okm_len - written;
    if (take > 32) take = 32;
    std::memcpy(okm + written, t, take);
    written += take;
  }
  OPENSSL_cleanse(t, sizeof(t));
  return true;
}

/// 派生握手单次加密密钥：HKDF(psk, salt, label) -> 16B。
bool DeriveHandshakeKey(const std::string& psk, const std::uint8_t salt[12],
                        const char* label, std::uint8_t key_out[16]) {
  std::uint8_t prk[32];
  bool ok = HkdfExtract(salt, kSaltLen,
                        reinterpret_cast<const std::uint8_t*>(psk.data()),
                        psk.size(), prk) &&
            HkdfExpand(prk, label, std::strlen(label), key_out, kKeyLen);
  OPENSSL_cleanse(prk, sizeof(prk));
  return ok;
}

inline bool KeyEq16(const std::uint8_t a[16], const std::uint8_t b[16]) {
  std::uint64_t a0 = 0;
  std::uint64_t a1 = 0;
  std::uint64_t b0 = 0;
  std::uint64_t b1 = 0;
  std::memcpy(&a0, a, 8);
  std::memcpy(&a1, a + 8, 8);
  std::memcpy(&b0, b, 8);
  std::memcpy(&b1, b + 8, 8);
  return ((a0 ^ b0) | (a1 ^ b1)) == 0;
}

/// 线程局部 AES-128-GCM / AES-128-ECB 密钥调度缓存（消除逐包 EVP_CIPHER_CTX 分配与密钥扩展）。
struct CipherCacheEntry {
  bool used;
  std::uint8_t key[16];
  EVP_CIPHER_CTX* ctx;
  CipherCacheEntry() : used(false), ctx(NULL) {
    std::memset(key, 0, sizeof(key));
  }
  ~CipherCacheEntry() {
    if (ctx != NULL) EVP_CIPHER_CTX_free(ctx);
  }
};

struct ThreadCipherCache {
  static const int kSlots = 8;
  CipherCacheEntry gcm_enc[kSlots];
  CipherCacheEntry gcm_dec[kSlots];
  CipherCacheEntry ecb_enc[kSlots];
  int next_ge;
  int next_gd;
  int next_ee;
  int last_ge;
  int last_gd;
  int last_ee;
  ThreadCipherCache()
      : next_ge(0),
        next_gd(0),
        next_ee(0),
        last_ge(0),
        last_gd(0),
        last_ee(0) {}

  EVP_CIPHER_CTX* GetGcmEnc(const std::uint8_t key[16]) {
    if (gcm_enc[last_ge].used && KeyEq16(gcm_enc[last_ge].key, key)) {
      return gcm_enc[last_ge].ctx;
    }
    for (int i = 0; i < kSlots; ++i) {
      if (gcm_enc[i].used && KeyEq16(gcm_enc[i].key, key)) {
        last_ge = i;
        return gcm_enc[i].ctx;
      }
    }
    int slot = next_ge++ % kSlots;
    CipherCacheEntry& e = gcm_enc[slot];
    if (e.ctx == NULL) e.ctx = EVP_CIPHER_CTX_new();
    if (e.ctx == NULL) return NULL;
    if (EVP_CIPHER_CTX_reset(e.ctx) != 1 ||
        EVP_EncryptInit_ex(e.ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(e.ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_EncryptInit_ex(e.ctx, NULL, NULL, key, NULL) != 1) {
      e.used = false;
      return NULL;
    }
    std::memcpy(e.key, key, 16);
    e.used = true;
    last_ge = slot;
    return e.ctx;
  }

  EVP_CIPHER_CTX* GetGcmDec(const std::uint8_t key[16]) {
    if (gcm_dec[last_gd].used && KeyEq16(gcm_dec[last_gd].key, key)) {
      return gcm_dec[last_gd].ctx;
    }
    for (int i = 0; i < kSlots; ++i) {
      if (gcm_dec[i].used && KeyEq16(gcm_dec[i].key, key)) {
        last_gd = i;
        return gcm_dec[i].ctx;
      }
    }
    int slot = next_gd++ % kSlots;
    CipherCacheEntry& e = gcm_dec[slot];
    if (e.ctx == NULL) e.ctx = EVP_CIPHER_CTX_new();
    if (e.ctx == NULL) return NULL;
    if (EVP_CIPHER_CTX_reset(e.ctx) != 1 ||
        EVP_DecryptInit_ex(e.ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(e.ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_DecryptInit_ex(e.ctx, NULL, NULL, key, NULL) != 1) {
      e.used = false;
      return NULL;
    }
    std::memcpy(e.key, key, 16);
    e.used = true;
    last_gd = slot;
    return e.ctx;
  }

  EVP_CIPHER_CTX* GetEcbEnc(const std::uint8_t key[16]) {
    if (ecb_enc[last_ee].used && KeyEq16(ecb_enc[last_ee].key, key)) {
      return ecb_enc[last_ee].ctx;
    }
    for (int i = 0; i < kSlots; ++i) {
      if (ecb_enc[i].used && KeyEq16(ecb_enc[i].key, key)) {
        last_ee = i;
        return ecb_enc[i].ctx;
      }
    }
    int slot = next_ee++ % kSlots;
    CipherCacheEntry& e = ecb_enc[slot];
    if (e.ctx == NULL) e.ctx = EVP_CIPHER_CTX_new();
    if (e.ctx == NULL) return NULL;
    if (EVP_CIPHER_CTX_reset(e.ctx) != 1 ||
        EVP_EncryptInit_ex(e.ctx, EVP_aes_128_ecb(), NULL, key, NULL) != 1 ||
        EVP_CIPHER_CTX_set_padding(e.ctx, 0) != 1) {
      e.used = false;
      return NULL;
    }
    std::memcpy(e.key, key, 16);
    e.used = true;
    last_ee = slot;
    return e.ctx;
  }
};

ThreadCipherCache& GetCipherCache() {
  thread_local ThreadCipherCache cache;
  return cache;
}

/// AES-128-GCM 加密（复用预扩展密钥调度）。
bool Aes128GcmSeal(const GcmCtx& g, const std::uint8_t* pt, std::size_t pt_len,
                   std::uint8_t* ct_out, std::uint8_t tag_out[16]) {
  EVP_CIPHER_CTX* ctx = GetCipherCache().GetGcmEnc(g.key);
  if (ctx == NULL) return false;
  int outl = 0;
  int finl = 0;
  if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, g.nonce) != 1) return false;
  if (g.aad != NULL && g.aad_len > 0) {
    if (EVP_EncryptUpdate(ctx, NULL, &outl, g.aad,
                          static_cast<int>(g.aad_len)) != 1) {
      return false;
    }
  }
  if (pt_len > 0) {
    if (EVP_EncryptUpdate(ctx, ct_out, &outl, pt, static_cast<int>(pt_len)) !=
        1) {
      return false;
    }
  } else {
    outl = 0;
  }
  if (EVP_EncryptFinal_ex(ctx, ct_out + outl, &finl) != 1) return false;
  if (static_cast<std::size_t>(outl + finl) != pt_len) return false;
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_out) != 1) {
    return false;
  }
  return true;
}

/// AES-128-GCM 解密并校验 Tag（复用预扩展密钥调度）。
bool Aes128GcmOpen(const GcmCtx& g, const std::uint8_t* ct, std::size_t ct_len,
                   const std::uint8_t tag[16], std::uint8_t* pt_out) {
  EVP_CIPHER_CTX* ctx = GetCipherCache().GetGcmDec(g.key);
  if (ctx == NULL) return false;
  int outl = 0;
  int finl = 0;
  if (EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, g.nonce) != 1) return false;
  if (g.aad != NULL && g.aad_len > 0) {
    if (EVP_DecryptUpdate(ctx, NULL, &outl, g.aad,
                          static_cast<int>(g.aad_len)) != 1) {
      return false;
    }
  }
  if (ct_len > 0) {
    if (EVP_DecryptUpdate(ctx, pt_out, &outl, ct, static_cast<int>(ct_len)) !=
        1) {
      return false;
    }
  } else {
    outl = 0;
  }
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                          const_cast<std::uint8_t*>(tag)) != 1) {
    return false;
  }
  if (EVP_DecryptFinal_ex(ctx, pt_out + outl, &finl) != 1) return false;
  return static_cast<std::size_t>(outl + finl) == ct_len;
}

/// AES-128-ECB(k_hdr, tag[0..15]) 取前 8 字节作为包头掩码（复用预扩展密钥调度）。
bool ComputeHeaderMask(const std::uint8_t k_hdr[16],
                       const std::uint8_t tag[16],
                       std::uint8_t mask_out[8]) {
  EVP_CIPHER_CTX* ctx = GetCipherCache().GetEcbEnc(k_hdr);
  if (ctx == NULL) return false;
  std::uint8_t block[16];
  int outl = 0;
  if (EVP_EncryptUpdate(ctx, block, &outl, tag, 16) != 1 || outl != 16) {
    return false;
  }
  std::memcpy(mask_out, block, kHdrLen);
  return true;
}

void EncodePlainHeader(const PktHeader& hdr, std::uint8_t out[8]) {
  WriteBe16(out, hdr.session_id);
  out[2] = hdr.path_id;
  out[3] = hdr.flags;
  WriteBe32(out + 4, hdr.pkt_seq);
}

void DecodePlainHeader(const std::uint8_t in[8], PktHeader* out) {
  out->session_id = ReadBe16(in);
  out->path_id = in[2];
  out->flags = in[3];
  out->pkt_seq = ReadBe32(in + 4);
}

/// 写入 atype + addr + port(2B)，返回写入字节数（0 表示失败或空间不足）。
std::size_t WriteAddrPort(std::uint8_t* buf, std::size_t cap,
                          const std::string& host, std::uint16_t port) {
  if (buf == NULL || host.empty()) return 0;
  struct in_addr in4;
  if (inet_pton(AF_INET, host.c_str(), &in4) == 1) {
    if (cap < 7) return 0;  // atype(1) + ipv4(4) + port(2)
    buf[0] = kAddrIpv4;
    std::memcpy(buf + 1, &in4.s_addr, 4);
    WriteBe16(buf + 5, port);
    return 7;
  }
  if (host.size() > 255) return 0;
  std::size_t need = 1 + 1 + host.size() + 2;
  if (cap < need) return 0;
  buf[0] = kAddrDomain;
  buf[1] = static_cast<std::uint8_t>(host.size());
  std::memcpy(buf + 2, host.data(), host.size());
  WriteBe16(buf + 2 + host.size(), port);
  return need;
}

}  // namespace

// ======================== ReplayFilter ========================

bool ReplayFilter::CheckAndAccept(std::uint32_t seq) {
  if (seq == 0 || seq >= kPacketSeqLimit) return false;
  if (!initialized_) {
    std::memset(words_, 0, sizeof(words_));
    initialized_ = true;
    highest_ = seq;
    words_[(seq >> 6) & (kWindowWords - 1u)] = 1ULL << (seq & 63u);
    return true;
  }
  if (seq > highest_) {
    std::uint32_t shift = seq - highest_;
    if (shift >= kWindowBits) {
      std::memset(words_, 0, sizeof(words_));
    } else {
      std::uint32_t cur = highest_ + 1u;
      for (std::uint32_t i = 0; i < shift; ++i, ++cur) {
        words_[(cur >> 6) & (kWindowWords - 1u)] &= ~(1ULL << (cur & 63u));
      }
    }
    words_[(seq >> 6) & (kWindowWords - 1u)] |= (1ULL << (seq & 63u));
    highest_ = seq;
    return true;
  }
  std::uint32_t back = highest_ - seq;
  if (back >= kWindowBits) return false;
  std::size_t wi = (seq >> 6) & (kWindowWords - 1u);
  std::uint64_t bit = 1ULL << (seq & 63u);
  if ((words_[wi] & bit) != 0ULL) return false;
  words_[wi] |= bit;
  return true;
}

void ReplayFilter::Reset() {
  initialized_ = false;
  highest_ = 0;
  std::memset(words_, 0, sizeof(words_));
}

// ======================== Handshake & Keys ========================

bool GenerateX25519(X25519KeyPair* out) {
  if (out == NULL) return false;
  out->valid = false;
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  if (pctx == NULL) return false;
  EVP_PKEY* pkey = NULL;
  bool ok = false;
  do {
    if (EVP_PKEY_keygen_init(pctx) != 1) break;
    if (EVP_PKEY_keygen(pctx, &pkey) != 1 || pkey == NULL) break;
    std::size_t priv_len = kX25519Len;
    std::size_t pub_len = kX25519Len;
    if (EVP_PKEY_get_raw_private_key(pkey, out->priv, &priv_len) != 1 ||
        priv_len != kX25519Len) {
      break;
    }
    if (EVP_PKEY_get_raw_public_key(pkey, out->pub, &pub_len) != 1 ||
        pub_len != kX25519Len) {
      break;
    }
    out->valid = true;
    ok = true;
  } while (false);
  if (pkey != NULL) EVP_PKEY_free(pkey);
  EVP_PKEY_CTX_free(pctx);
  return ok;
}

bool EncodeClientHello(const std::string& psk, const X25519KeyPair& kp,
                       std::uint64_t now_sec, std::uint32_t client_nonce,
                       std::vector<std::uint8_t>* out,
                       std::uint8_t salt_out[12]) {
  if (psk.empty() || !kp.valid || out == NULL || salt_out == NULL) return false;
  std::uint8_t salt[kSaltLen];
  std::uint8_t pad_rand = 0;
  if (RAND_bytes(salt, static_cast<int>(kSaltLen)) != 1) return false;
  if (RAND_bytes(&pad_rand, 1) != 1) return false;
  std::size_t pad_len = static_cast<std::size_t>(pad_rand) % (kClientHelloMaxPad + 1);

  std::uint8_t pt[kClientHelloFixedPt + kClientHelloMaxPad];
  pt[0] = kProtoVer;
  std::memcpy(pt + 1, kp.pub, kX25519Len);
  WriteBe64(pt + 33, now_sec);
  WriteBe32(pt + 41, client_nonce);
  pt[45] = 0;
  pt[46] = static_cast<std::uint8_t>(pad_len);
  if (pad_len > 0 && RAND_bytes(pt + kClientHelloFixedPt,
                                static_cast<int>(pad_len)) != 1) {
    return false;
  }

  std::uint8_t key[kKeyLen];
  if (!DeriveHandshakeKey(psk, salt, "hml-ch", key)) return false;

  std::size_t pt_len = kClientHelloFixedPt + pad_len;
  out->resize(kSaltLen + pt_len + kTagLen);
  std::memcpy(&(*out)[0], salt, kSaltLen);
  GcmCtx g;
  g.key = key;
  g.nonce = salt;
  g.aad = salt;
  g.aad_len = kSaltLen;
  bool ok = Aes128GcmSeal(g, pt, pt_len, &(*out)[kSaltLen],
                          &(*out)[kSaltLen + pt_len]);
  OPENSSL_cleanse(key, sizeof(key));
  if (!ok) {
    out->clear();
    return false;
  }
  std::memcpy(salt_out, salt, kSaltLen);
  return true;
}

bool DecodeClientHello(const std::string& psk, const std::uint8_t* wire,
                       std::size_t wire_len, std::uint64_t now_sec,
                       ClientHelloInfo* out) {
  if (psk.empty() || wire == NULL || out == NULL) return false;
  const std::size_t min_len = kSaltLen + kClientHelloFixedPt + kTagLen;
  const std::size_t max_len = min_len + kClientHelloMaxPad;
  if (wire_len < min_len || wire_len > max_len) return false;

  const std::uint8_t* salt = wire;
  std::size_t pt_len = wire_len - kSaltLen - kTagLen;
  const std::uint8_t* ct = wire + kSaltLen;
  const std::uint8_t* tag = wire + kSaltLen + pt_len;

  std::uint8_t key[kKeyLen];
  if (!DeriveHandshakeKey(psk, salt, "hml-ch", key)) return false;

  std::uint8_t pt[kClientHelloFixedPt + kClientHelloMaxPad];
  GcmCtx g;
  g.key = key;
  g.nonce = salt;
  g.aad = salt;
  g.aad_len = kSaltLen;
  bool ok = Aes128GcmOpen(g, ct, pt_len, tag, pt);
  OPENSSL_cleanse(key, sizeof(key));
  if (!ok) return false;

  if (pt[0] != kProtoVer) return false;
  std::uint8_t pad_len = pt[46];
  if (pad_len > kClientHelloMaxPad ||
      kClientHelloFixedPt + static_cast<std::size_t>(pad_len) != pt_len) {
    return false;
  }
  std::uint64_t ts_sec = ReadBe64(pt + 33);
  std::uint64_t skew = (now_sec >= ts_sec) ? (now_sec - ts_sec) : (ts_sec - now_sec);
  if (skew > kMaxClockSkewSec) return false;

  std::memcpy(out->salt, salt, kSaltLen);
  std::memcpy(out->client_pub, pt + 1, kX25519Len);
  out->ts_sec = ts_sec;
  out->client_nonce = ReadBe32(pt + 41);
  out->flags = pt[45];
  return true;
}

bool EncodeServerHello(const std::string& psk, const X25519KeyPair& kp,
                       std::uint16_t session_id, std::uint32_t client_nonce,
                       std::vector<std::uint8_t>* out,
                       std::uint8_t salt_s_out[12]) {
  if (psk.empty() || !kp.valid || out == NULL || salt_s_out == NULL) return false;
  std::uint8_t salt_s[kSaltLen];
  std::uint8_t pad_rand = 0;
  if (RAND_bytes(salt_s, static_cast<int>(kSaltLen)) != 1) return false;
  if (RAND_bytes(&pad_rand, 1) != 1) return false;
  std::size_t pad_len = static_cast<std::size_t>(pad_rand) % (kServerHelloMaxPad + 1);

  std::uint8_t pt[kServerHelloFixedPt + kServerHelloMaxPad];
  pt[0] = kProtoVer;
  std::memcpy(pt + 1, kp.pub, kX25519Len);
  WriteBe16(pt + 33, session_id);
  WriteBe32(pt + 35, client_nonce);
  pt[39] = static_cast<std::uint8_t>(pad_len);
  if (pad_len > 0 && RAND_bytes(pt + kServerHelloFixedPt,
                                static_cast<int>(pad_len)) != 1) {
    return false;
  }

  std::uint8_t key[kKeyLen];
  if (!DeriveHandshakeKey(psk, salt_s, "hml-sh", key)) return false;

  std::size_t pt_len = kServerHelloFixedPt + pad_len;
  out->resize(kSaltLen + pt_len + kTagLen);
  std::memcpy(&(*out)[0], salt_s, kSaltLen);
  GcmCtx g;
  g.key = key;
  g.nonce = salt_s;
  g.aad = salt_s;
  g.aad_len = kSaltLen;
  bool ok = Aes128GcmSeal(g, pt, pt_len, &(*out)[kSaltLen],
                          &(*out)[kSaltLen + pt_len]);
  OPENSSL_cleanse(key, sizeof(key));
  if (!ok) {
    out->clear();
    return false;
  }
  std::memcpy(salt_s_out, salt_s, kSaltLen);
  return true;
}

bool DecodeServerHello(const std::string& psk, const std::uint8_t* wire,
                       std::size_t wire_len, ServerHelloInfo* out) {
  if (psk.empty() || wire == NULL || out == NULL) return false;
  const std::size_t min_len = kSaltLen + kServerHelloFixedPt + kTagLen;
  const std::size_t max_len = min_len + kServerHelloMaxPad;
  if (wire_len < min_len || wire_len > max_len) return false;

  const std::uint8_t* salt_s = wire;
  std::size_t pt_len = wire_len - kSaltLen - kTagLen;
  const std::uint8_t* ct = wire + kSaltLen;
  const std::uint8_t* tag = wire + kSaltLen + pt_len;

  std::uint8_t key[kKeyLen];
  if (!DeriveHandshakeKey(psk, salt_s, "hml-sh", key)) return false;

  std::uint8_t pt[kServerHelloFixedPt + kServerHelloMaxPad];
  GcmCtx g;
  g.key = key;
  g.nonce = salt_s;
  g.aad = salt_s;
  g.aad_len = kSaltLen;
  bool ok = Aes128GcmOpen(g, ct, pt_len, tag, pt);
  OPENSSL_cleanse(key, sizeof(key));
  if (!ok) return false;

  if (pt[0] != kProtoVer) return false;
  std::uint8_t pad_len = pt[39];
  if (pad_len > kServerHelloMaxPad ||
      kServerHelloFixedPt + static_cast<std::size_t>(pad_len) != pt_len) {
    return false;
  }

  std::memcpy(out->salt_s, salt_s, kSaltLen);
  std::memcpy(out->server_pub, pt + 1, kX25519Len);
  out->session_id = ReadBe16(pt + 33);
  out->client_nonce = ReadBe32(pt + 35);
  return true;
}

bool DeriveSessionKeys(const std::uint8_t my_priv[32],
                       const std::uint8_t peer_pub[32],
                       const std::string& psk,
                       const std::uint8_t salt_c[12],
                       const std::uint8_t salt_s[12],
                       SessionKeys* out) {
  if (my_priv == NULL || peer_pub == NULL || psk.empty() || salt_c == NULL ||
      salt_s == NULL || out == NULL) {
    return false;
  }
  out->valid = false;

  EVP_PKEY* priv_key =
      EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, my_priv, kX25519Len);
  EVP_PKEY* pub_key =
      EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, kX25519Len);
  EVP_PKEY_CTX* ctx =
      (priv_key != NULL) ? EVP_PKEY_CTX_new(priv_key, NULL) : NULL;

  std::uint8_t shared[kX25519Len];
  std::size_t shared_len = kX25519Len;
  bool dh_ok = (priv_key != NULL && pub_key != NULL && ctx != NULL &&
                EVP_PKEY_derive_init(ctx) == 1 &&
                EVP_PKEY_derive_set_peer(ctx, pub_key) == 1 &&
                EVP_PKEY_derive(ctx, shared, &shared_len) == 1 &&
                shared_len == kX25519Len);
  if (ctx != NULL) EVP_PKEY_CTX_free(ctx);
  if (pub_key != NULL) EVP_PKEY_free(pub_key);
  if (priv_key != NULL) EVP_PKEY_free(priv_key);
  if (!dh_ok) {
    OPENSSL_cleanse(shared, sizeof(shared));
    return false;
  }

  std::uint8_t non_zero = 0;
  for (std::size_t i = 0; i < kX25519Len; ++i) non_zero |= shared[i];
  if (non_zero == 0) {
    OPENSSL_cleanse(shared, sizeof(shared));
    return false;
  }

  std::uint8_t salt[kSaltLen * 2];
  std::memcpy(salt, salt_c, kSaltLen);
  std::memcpy(salt + kSaltLen, salt_s, kSaltLen);

  std::vector<std::uint8_t> ikm(kX25519Len + psk.size());
  std::memcpy(&ikm[0], shared, kX25519Len);
  std::memcpy(&ikm[kX25519Len], psk.data(), psk.size());

  std::uint8_t prk[32];
  bool ok = HkdfExtract(salt, sizeof(salt), &ikm[0], ikm.size(), prk) &&
            HkdfExpand(prk, "hml-k-c2s", 9, out->k_c2s, kKeyLen) &&
            HkdfExpand(prk, "hml-k-s2c", 9, out->k_s2c, kKeyLen) &&
            HkdfExpand(prk, "hml-hdr-c2s", 11, out->k_hdr_c2s, kKeyLen) &&
            HkdfExpand(prk, "hml-hdr-s2c", 11, out->k_hdr_s2c, kKeyLen);

  OPENSSL_cleanse(shared, sizeof(shared));
  OPENSSL_cleanse(&ikm[0], ikm.size());
  OPENSSL_cleanse(prk, sizeof(prk));
  if (!ok) return false;
  out->valid = true;
  return true;
}

// ======================== Data Packet Seal / Open ========================

std::size_t SealPacket(const SessionKeys& keys, std::uint8_t dir,
                       const PktHeader& hdr, const std::uint8_t* pt,
                       std::size_t pt_len, std::uint8_t* out,
                       std::size_t out_cap) {
  if (!keys.valid || dir > 1u || out == NULL || hdr.pkt_seq == 0 ||
      hdr.pkt_seq >= kPacketSeqLimit || pt_len > kMaxWirePacket - kWireOverhead) {
    return 0;
  }
  if (pt_len > 0 && pt == NULL) return 0;
  if (out_cap < kWireOverhead || pt_len > out_cap - kWireOverhead) return 0;

  const std::uint8_t* k_aead = (dir == 0u) ? keys.k_c2s : keys.k_s2c;
  const std::uint8_t* k_hdr = (dir == 0u) ? keys.k_hdr_c2s : keys.k_hdr_s2c;

  std::uint8_t plain_hdr[kHdrLen];
  EncodePlainHeader(hdr, plain_hdr);

  std::uint8_t nonce[12];
  nonce[0] = dir;
  nonce[1] = 0;
  nonce[2] = 0;
  nonce[3] = 0;
  std::memcpy(nonce + 4, plain_hdr, kHdrLen);

  std::uint8_t* ct_out = out + kHdrLen;
  std::uint8_t* tag_out = out + kHdrLen + pt_len;

  GcmCtx g;
  g.key = k_aead;
  g.nonce = nonce;
  g.aad = plain_hdr;
  g.aad_len = kHdrLen;
  if (!Aes128GcmSeal(g, pt, pt_len, ct_out, tag_out)) return 0;

  std::uint8_t mask[kHdrLen];
  if (!ComputeHeaderMask(k_hdr, tag_out, mask)) return 0;
  for (std::size_t i = 0; i < kHdrLen; ++i) {
    out[i] = static_cast<std::uint8_t>(plain_hdr[i] ^ mask[i]);
  }
  return pt_len + kWireOverhead;
}

bool UnmaskHeader(const std::uint8_t k_hdr[16], const std::uint8_t* wire,
                  std::size_t wire_len, PktHeader* out) {
  if (k_hdr == NULL || wire == NULL || out == NULL ||
      wire_len < kWireOverhead || wire_len > kMaxWirePacket) {
    return false;
  }
  const std::uint8_t* tag = wire + wire_len - kTagLen;
  std::uint8_t mask[kHdrLen];
  if (!ComputeHeaderMask(k_hdr, tag, mask)) return false;
  std::uint8_t plain_hdr[kHdrLen];
  for (std::size_t i = 0; i < kHdrLen; ++i) {
    plain_hdr[i] = static_cast<std::uint8_t>(wire[i] ^ mask[i]);
  }
  DecodePlainHeader(plain_hdr, out);
  return true;
}

int OpenPacketWithHeader(const SessionKeys& keys, std::uint8_t dir,
                         const PktHeader& hdr, const std::uint8_t* wire,
                         std::size_t wire_len, std::uint8_t* pt_out,
                         std::size_t pt_cap) {
  if (!keys.valid || dir > 1u || wire == NULL || wire_len < kWireOverhead ||
      wire_len > kMaxWirePacket || hdr.pkt_seq == 0 ||
      hdr.pkt_seq >= kPacketSeqLimit) {
    return -1;
  }
  std::size_t pt_len = wire_len - kWireOverhead;
  if (pt_len > pt_cap || (pt_len > 0 && pt_out == NULL)) return -1;

  const std::uint8_t* k_aead = (dir == 0u) ? keys.k_c2s : keys.k_s2c;
  const std::uint8_t* ct = wire + kHdrLen;
  const std::uint8_t* tag = wire + wire_len - kTagLen;

  std::uint8_t plain_hdr[kHdrLen];
  EncodePlainHeader(hdr, plain_hdr);

  std::uint8_t nonce[12];
  nonce[0] = dir;
  nonce[1] = 0;
  nonce[2] = 0;
  nonce[3] = 0;
  std::memcpy(nonce + 4, plain_hdr, kHdrLen);

  GcmCtx g;
  g.key = k_aead;
  g.nonce = nonce;
  g.aad = plain_hdr;
  g.aad_len = kHdrLen;
  if (!Aes128GcmOpen(g, ct, pt_len, tag, pt_out)) return -1;
  return static_cast<int>(pt_len);
}

int OpenPacket(const SessionKeys& keys, std::uint8_t dir,
               const std::uint8_t* wire, std::size_t wire_len,
               PktHeader* hdr_out, std::uint8_t* pt_out, std::size_t pt_cap) {
  if (!keys.valid || dir > 1u || wire == NULL || hdr_out == NULL ||
      wire_len < kWireOverhead) {
    return -1;
  }
  const std::uint8_t* k_hdr = (dir == 0u) ? keys.k_hdr_c2s : keys.k_hdr_s2c;
  PktHeader hdr;
  if (!UnmaskHeader(k_hdr, wire, wire_len, &hdr)) return -1;
  int pt_len = OpenPacketWithHeader(keys, dir, hdr, wire, wire_len, pt_out,
                                    pt_cap);
  if (pt_len < 0) return -1;
  *hdr_out = hdr;
  return pt_len;
}

// ======================== Inner Frame Encoders ========================

std::size_t PutStreamDataLast(std::uint8_t* buf, std::size_t cap,
                              std::uint16_t stream_id, std::uint32_t offset,
                              const std::uint8_t* data, std::size_t len) {
  if (buf == NULL || (len > 0 && data == NULL) || cap < 7 || len > cap - 7) {
    return 0;
  }
  buf[0] = kFrameStreamDataLast;
  WriteBe16(buf + 1, stream_id);
  WriteBe32(buf + 3, offset);
  if (len > 0) std::memcpy(buf + 7, data, len);
  return 7 + len;
}

std::size_t PutStreamData(std::uint8_t* buf, std::size_t cap,
                          std::uint16_t stream_id, std::uint32_t offset,
                          const std::uint8_t* data, std::size_t len) {
  if (buf == NULL || (len > 0 && data == NULL) || len > 0xFFFFu ||
      cap < 9 || len > cap - 9) {
    return 0;
  }
  buf[0] = kFrameStreamData;
  WriteBe16(buf + 1, stream_id);
  WriteBe32(buf + 3, offset);
  WriteBe16(buf + 7, static_cast<std::uint16_t>(len));
  if (len > 0) std::memcpy(buf + 9, data, len);
  return 9 + len;
}

std::size_t PutSack(std::uint8_t* buf, std::size_t cap, const SackFrame& f) {
  if (buf == NULL || cap < 40) return 0;
  buf[0] = kFrameSack;
  WriteBe32(buf + 1, f.largest_seq);
  WriteBe16(buf + 5, f.delay_16us);
  WriteBe64(buf + 7, f.bitmap[0]);
  WriteBe64(buf + 15, f.bitmap[1]);
  WriteBe64(buf + 23, f.bitmap[2]);
  WriteBe64(buf + 31, f.bitmap[3]);
  buf[39] = f.path_id;
  return 40;
}

std::size_t PutStreamOpen(std::uint8_t* buf, std::size_t cap,
                          std::uint16_t stream_id, const std::string& host,
                          std::uint16_t port) {
  if (buf == NULL || cap < 3) return 0;
  std::size_t addr_len = WriteAddrPort(buf + 3, cap - 3, host, port);
  if (addr_len == 0) return 0;
  buf[0] = kFrameStreamOpen;
  WriteBe16(buf + 1, stream_id);
  return 3 + addr_len;
}

std::size_t PutStreamOpenOk(std::uint8_t* buf, std::size_t cap,
                            std::uint16_t stream_id, std::uint8_t status) {
  if (buf == NULL || cap < 4) return 0;
  buf[0] = kFrameStreamOpenOk;
  WriteBe16(buf + 1, stream_id);
  buf[3] = status;
  return 4;
}

std::size_t PutStreamFin(std::uint8_t* buf, std::size_t cap,
                         std::uint16_t stream_id, std::uint32_t final_offset) {
  if (buf == NULL || cap < 7) return 0;
  buf[0] = kFrameStreamFin;
  WriteBe16(buf + 1, stream_id);
  WriteBe32(buf + 3, final_offset);
  return 7;
}

std::size_t PutStreamRst(std::uint8_t* buf, std::size_t cap,
                         std::uint16_t stream_id, std::uint8_t code) {
  if (buf == NULL || cap < 4) return 0;
  buf[0] = kFrameStreamRst;
  WriteBe16(buf + 1, stream_id);
  buf[3] = code;
  return 4;
}

std::size_t PutStreamWin(std::uint8_t* buf, std::size_t cap,
                         std::uint16_t stream_id, std::uint32_t max_offset) {
  if (buf == NULL || cap < 7) return 0;
  buf[0] = kFrameStreamWin;
  WriteBe16(buf + 1, stream_id);
  WriteBe32(buf + 3, max_offset);
  return 7;
}

std::size_t PutUdpDg(std::uint8_t* buf, std::size_t cap, std::uint16_t sid,
                     const std::string& host, std::uint16_t port,
                     const std::uint8_t* data, std::size_t len) {
  if (buf == NULL || (len > 0 && data == NULL) || cap < 3) return 0;
  std::size_t addr_len = WriteAddrPort(buf + 3, cap - 3, host, port);
  if (addr_len == 0) return 0;
  std::size_t hdr_len = 3 + addr_len;
  if (len > cap - hdr_len) return 0;
  buf[0] = kFrameUdpDg;
  WriteBe16(buf + 1, sid);
  if (len > 0) std::memcpy(buf + hdr_len, data, len);
  return hdr_len + len;
}

std::size_t PutPathPing(std::uint8_t* buf, std::size_t cap,
                        std::uint8_t type, std::uint8_t path_id,
                        std::uint64_t tx_us) {
  if (buf == NULL || cap < 10) return 0;
  if (type != kFramePathPing && type != kFramePathPong) return 0;
  buf[0] = type;
  buf[1] = path_id;
  WriteBe64(buf + 2, tx_us);
  return 10;
}

std::size_t PutPathTable(std::uint8_t* buf, std::size_t cap,
                         const std::vector<PathTableEntry>& entries) {
  if (buf == NULL || entries.size() > 255u) return 0;
  std::size_t need = 2 + entries.size() * 8;
  if (cap < need) return 0;
  buf[0] = kFramePathTable;
  buf[1] = static_cast<std::uint8_t>(entries.size());
  std::size_t off = 2;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    const PathTableEntry& e = entries[i];
    buf[off] = e.role;
    std::memcpy(buf + off + 1, &e.ip_be, 4);
    WriteBe16(buf + off + 5, e.port);
    buf[off + 7] = e.nport;
    off += 8;
  }
  return off;
}

static bool ValidFecParity(const FecParityFrame& f) {
  return f.group_n > 0 && f.group_n <= kFecMaxGroupN && f.base_seq > 0 &&
         f.base_seq < kPacketSeqLimit - f.group_n &&
         f.xor_len > kFecLengthPrefix && f.xor_len <= kFecMaxPayload &&
         f.xor_data_len == f.xor_len && f.xor_data != NULL;
}

std::size_t PutFecParity(std::uint8_t* buf, std::size_t cap,
                         const FecParityFrame& f) {
  if (!ValidFecParity(f) || buf == NULL || cap < kFecHeaderLen + f.xor_len) {
    return 0;
  }
  buf[0] = kFrameFecParity;
  WriteBe16(buf + 1, f.group_id);
  WriteBe32(buf + 3, f.base_seq);
  buf[7] = f.group_n;
  WriteBe16(buf + 8, f.xor_len);
  std::memcpy(buf + kFecHeaderLen, f.xor_data, f.xor_len);
  return kFecHeaderLen + f.xor_len;
}

bool ParseFecParity(const std::uint8_t* pt, std::size_t pt_len,
                    FecParityFrame* out) {
  if (out == NULL || pt == NULL || pt_len < kFecHeaderLen ||
      pt[0] != kFrameFecParity) return false;
  FecParityFrame f;
  f.group_id = ReadBe16(pt + 1);
  f.base_seq = ReadBe32(pt + 3);
  f.group_n = pt[7];
  f.xor_len = ReadBe16(pt + 8);
  f.xor_data = pt + kFecHeaderLen;
  f.xor_data_len = pt_len - kFecHeaderLen;
  if (!ValidFecParity(f)) return false;
  *out = f;
  return true;
}

std::size_t PutPathClose(std::uint8_t* buf, std::size_t cap,
                         std::uint8_t path_id) {
  if (buf == NULL || cap < 2) return 0;
  buf[0] = kFramePathClose;
  buf[1] = path_id;
  return 2;
}

void XorAccumulate(std::uint8_t* dst, const std::uint8_t* src, std::size_t len) {
  if (dst == NULL || src == NULL) return;
  std::size_t i = 0;
  for (; i + 32u <= len; i += 32u) {
    std::uint64_t a0, a1, a2, a3;
    std::uint64_t b0, b1, b2, b3;
    std::memcpy(&a0, dst + i, 8u);
    std::memcpy(&a1, dst + i + 8u, 8u);
    std::memcpy(&a2, dst + i + 16u, 8u);
    std::memcpy(&a3, dst + i + 24u, 8u);
    std::memcpy(&b0, src + i, 8u);
    std::memcpy(&b1, src + i + 8u, 8u);
    std::memcpy(&b2, src + i + 16u, 8u);
    std::memcpy(&b3, src + i + 24u, 8u);
    a0 ^= b0;
    a1 ^= b1;
    a2 ^= b2;
    a3 ^= b3;
    std::memcpy(dst + i, &a0, 8u);
    std::memcpy(dst + i + 8u, &a1, 8u);
    std::memcpy(dst + i + 16u, &a2, 8u);
    std::memcpy(dst + i + 24u, &a3, 8u);
  }
  for (; i + 8u <= len; i += 8u) {
    std::uint64_t a = 0;
    std::uint64_t b = 0;
    std::memcpy(&a, dst + i, 8u);
    std::memcpy(&b, src + i, 8u);
    a ^= b;
    std::memcpy(dst + i, &a, 8u);
  }
  for (; i < len; ++i) {
    dst[i] ^= src[i];
  }
}

// ======================== pcli-lfwd/1 Hello ========================

bool EncodeLfwdHello(const std::string& token,
                     const std::vector<std::uint16_t>& ports,
                     std::vector<std::uint8_t>* out) {
  if (out == NULL || token.size() > 255u || ports.size() > 255u) return false;
  std::size_t total = 4 + 1 + 1 + token.size() + 1 + ports.size() * 2;
  out->resize(total);
  std::uint8_t* p = &(*out)[0];
  p[0] = 'H';
  p[1] = 'M';
  p[2] = 'L';
  p[3] = 'F';
  p[4] = kProtoVer;
  p[5] = static_cast<std::uint8_t>(token.size());
  if (!token.empty()) std::memcpy(p + 6, token.data(), token.size());
  std::size_t off = 6 + token.size();
  p[off++] = static_cast<std::uint8_t>(ports.size());
  for (std::size_t i = 0; i < ports.size(); ++i) {
    WriteBe16(p + off, ports[i]);
    off += 2;
  }
  return true;
}

bool DecodeLfwdHello(const std::uint8_t* data, std::size_t len,
                     std::string* token, std::vector<std::uint16_t>* ports) {
  if (data == NULL || token == NULL || ports == NULL || len < 7) return false;
  if (std::memcmp(data, "HMLF", 4) != 0 || data[4] != kProtoVer) return false;
  std::size_t tlen = data[5];
  if (6 + tlen + 1 > len) return false;
  std::size_t nports = data[6 + tlen];
  if (6 + tlen + 1 + nports * 2 != len) return false;
  token->assign(reinterpret_cast<const char*>(data + 6), tlen);
  ports->clear();
  ports->reserve(nports);
  std::size_t off = 6 + tlen + 1;
  for (std::size_t i = 0; i < nports; ++i) {
    ports->push_back(ReadBe16(data + off));
    off += 2;
  }
  return true;
}

}  // namespace hy2ml
}  // namespace pcli
