#include "pcli/net/reality_kex.hpp"

#include "pcli/net/tls_fp.hpp"

#include <picotls.h>
#include <picotls/openssl.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace pcli {
namespace reality {
namespace {

/// X25519MLKEM768：公钥 1184+32，密文 1088+32，共享密钥 32+32。
const std::size_t kHybridPub = tlsfp::kHybridShareLen;
const std::size_t kHybridCt = 1088 + 32;
const std::size_t kHybridSs = 32 + 32;
const std::size_t kX25519 = 32;
const std::size_t kP256 = 65;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L

/// 浏览器指纹的 key share 上下文：可选 hybrid（A）、单独的 X25519（B）、可选 P-256（C），三把互不复用。
struct FpCtx {
  ptls_key_exchange_context_t super;
  EVP_PKEY* hybrid;
  EVP_PKEY* x25519_b;
  EVP_PKEY* p256;
  std::uint8_t hybrid_pub[1216];
  std::uint8_t x25519_b_pub[32];
  std::uint8_t p256_pub[65];
};

void FpFree(FpCtx* ctx) {
  if (ctx == 0) {
    return;
  }
  EVP_PKEY_free(ctx->hybrid);
  EVP_PKEY_free(ctx->x25519_b);
  EVP_PKEY_free(ctx->p256);
  ptls_clear_memory(ctx, sizeof(*ctx));
  std::free(ctx);
}

EVP_PKEY* NewKem(const char* name) {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(0, name, 0);
  EVP_PKEY* key = 0;
  if (pctx == 0 || EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_generate(pctx, &key) <= 0) {
    EVP_PKEY_free(key);
    key = 0;
  }
  EVP_PKEY_CTX_free(pctx);
  return key;
}

EVP_PKEY* NewX25519() {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, 0);
  EVP_PKEY* key = 0;
  if (pctx == 0 || EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &key) <= 0) {
    EVP_PKEY_free(key);
    key = 0;
  }
  EVP_PKEY_CTX_free(pctx);
  return key;
}

EVP_PKEY* NewP256() {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, 0);
  EVP_PKEY* key = 0;
  if (pctx == 0 || EVP_PKEY_keygen_init(pctx) <= 0 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0 || EVP_PKEY_keygen(pctx, &key) <= 0) {
    EVP_PKEY_free(key);
    key = 0;
  }
  EVP_PKEY_CTX_free(pctx);
  return key;
}

int CopyPub(EVP_PKEY* key, std::uint8_t* out, std::size_t want) {
  unsigned char* p = 0;
  const std::size_t n = EVP_PKEY_get1_encoded_public_key(key, &p);
  const int ok = n == want && p != 0;
  if (ok) {
    std::memcpy(out, p, want);
  }
  OPENSSL_free(p);
  return ok ? 0 : PTLS_ERROR_LIBRARY;
}

int AllocSecret(ptls_iovec_t* secret, std::size_t n) {
  secret->base = static_cast<uint8_t*>(std::malloc(n));
  if (secret->base == 0) {
    secret->len = 0;
    return PTLS_ERROR_NO_MEMORY;
  }
  secret->len = n;
  return 0;
}

int DecapHybrid(EVP_PKEY* hybrid, ptls_iovec_t ct, ptls_iovec_t* secret) {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_pkey(0, hybrid, 0);
  int ret = PTLS_ERROR_LIBRARY;
  if (pctx == 0 || EVP_PKEY_decapsulate_init(pctx, 0) <= 0) {
    EVP_PKEY_CTX_free(pctx);
    return ret;
  }
  std::size_t slen = 0;
  if (EVP_PKEY_decapsulate(pctx, 0, &slen, ct.base, ct.len) <= 0 || slen != kHybridSs) {
    EVP_PKEY_CTX_free(pctx);
    return ret;
  }
  ret = AllocSecret(secret, slen);
  if (ret == 0 && EVP_PKEY_decapsulate(pctx, secret->base, &secret->len, ct.base, ct.len) <= 0) {
    std::free(secret->base);
    *secret = ptls_iovec_init(0, 0);
    ret = PTLS_ERROR_LIBRARY;
  }
  EVP_PKEY_CTX_free(pctx);
  return ret;
}

/// 由对端编码公钥建 EVP_PKEY：X25519 用原始 32 字节，P-256 用未压缩点（参数从 priv 拷）。
EVP_PKEY* PeerKey(EVP_PKEY* priv, ptls_iovec_t peer) {
  if (EVP_PKEY_get_base_id(priv) == EVP_PKEY_X25519) {
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, 0, peer.base, peer.len);
  }
  EVP_PKEY* pub = EVP_PKEY_new();
  if (pub == 0 || EVP_PKEY_copy_parameters(pub, priv) != 1 ||
      EVP_PKEY_set1_encoded_public_key(pub, peer.base, peer.len) != 1) {
    EVP_PKEY_free(pub);
    return 0;
  }
  return pub;
}

/// X25519 或 P-256 的 ECDH，共享密钥 want 字节（X25519 32、P-256 取 x 坐标 32）。全 0 的 X25519 结果拒绝。
int DeriveEcdh(EVP_PKEY* priv, ptls_iovec_t peer, ptls_iovec_t* secret) {
  EVP_PKEY* pub = PeerKey(priv, peer);
  EVP_PKEY_CTX* pctx = pub != 0 ? EVP_PKEY_CTX_new(priv, 0) : 0;
  int ret = PTLS_ERROR_LIBRARY;
  if (pctx != 0 && EVP_PKEY_derive_init(pctx) == 1 && EVP_PKEY_derive_set_peer(pctx, pub) == 1) {
    std::size_t slen = 0;
    if (EVP_PKEY_derive(pctx, 0, &slen) == 1 && slen == 32 && AllocSecret(secret, slen) == 0) {
      if (EVP_PKEY_derive(pctx, secret->base, &secret->len) == 1) {
        static const std::uint8_t kZero[32] = {0};
        ret = std::memcmp(secret->base, kZero, 32) == 0 ? PTLS_ERROR_INCOMPATIBLE_KEY : 0;
      }
      if (ret != 0) {
        std::free(secret->base);
        *secret = ptls_iovec_init(0, 0);
      }
    }
  } else if (pub == 0) {
    ret = PTLS_ALERT_ILLEGAL_PARAMETER;
  }
  EVP_PKEY_CTX_free(pctx);
  EVP_PKEY_free(pub);
  return ret;
}

/// 服务端回的 key share 按长度分辨：1120 是 hybrid 密文，32 是 X25519（B），65 是 P-256（C）。
int FpOnExchange(ptls_key_exchange_context_t** pctx, int release, ptls_iovec_t* secret, ptls_iovec_t peerkey) {
  FpCtx* ctx = reinterpret_cast<FpCtx*>(*pctx);
  int ret = 0;
  if (secret != 0) {
    *secret = ptls_iovec_init(0, 0);
    if (peerkey.len == kHybridCt && ctx->hybrid != 0) {
      ret = DecapHybrid(ctx->hybrid, peerkey, secret);
    } else if (peerkey.len == kX25519) {
      ret = DeriveEcdh(ctx->x25519_b, peerkey, secret);
    } else if (peerkey.len == kP256 && ctx->p256 != 0) {
      ret = DeriveEcdh(ctx->p256, peerkey, secret);
    } else {
      ret = PTLS_ALERT_ILLEGAL_PARAMETER;
    }
  }
  if (release) {
    FpFree(ctx);
    *pctx = 0;
  }
  return ret;
}

bool HasAltGroup(const ptls_key_exchange_algorithm_t* algo, std::uint16_t group) {
  for (const std::uint16_t* p = algo->pcli_alt_ids; p != 0 && *p != 0; ++p) {
    if (*p == group) {
      return true;
    }
  }
  return false;
}

/// 按算法生成各把密钥：id 是 X25519MLKEM768 时带 hybrid，备选组里有 P-256 时带 P-256。
bool FpKeygen(const ptls_key_exchange_algorithm_t* algo, FpCtx* ctx) {
  ctx->x25519_b = NewX25519();
  if (ctx->x25519_b == 0 || CopyPub(ctx->x25519_b, ctx->x25519_b_pub, kX25519) != 0) {
    return false;
  }
  if (algo->id == PTLS_GROUP_X25519MLKEM768) {
    ctx->hybrid = NewKem("X25519MLKEM768");
    if (ctx->hybrid == 0 || CopyPub(ctx->hybrid, ctx->hybrid_pub, kHybridPub) != 0) {
      return false;
    }
  }
  if (HasAltGroup(algo, PTLS_GROUP_SECP256R1)) {
    ctx->p256 = NewP256();
    if (ctx->p256 == 0 || CopyPub(ctx->p256, ctx->p256_pub, kP256) != 0) {
      return false;
    }
  }
  return true;
}

int FpCreate(const ptls_key_exchange_algorithm_t* algo, ptls_key_exchange_context_t** pctx) {
  FpCtx* ctx = static_cast<FpCtx*>(std::malloc(sizeof(FpCtx)));
  if (ctx == 0) {
    return PTLS_ERROR_NO_MEMORY;
  }
  std::memset(ctx, 0, sizeof(*ctx));
  ctx->super.algo = algo;
  ctx->super.on_exchange = FpOnExchange;
  if (!FpKeygen(algo, ctx)) {
    FpFree(ctx);
    return PTLS_ERROR_LIBRARY;
  }
  ctx->super.pubkey = ctx->hybrid != 0 ? ptls_iovec_init(ctx->hybrid_pub, kHybridPub)
                                       : ptls_iovec_init(ctx->x25519_b_pub, kX25519);
  *pctx = &ctx->super;
  return 0;
}

int EncapHybrid(ptls_iovec_t peer, ptls_iovec_t* ct, ptls_iovec_t* secret) {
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
      EVP_PKEY_encapsulate(pctx, 0, &clen, 0, &slen) > 0 && clen == kHybridCt && slen == kHybridSs &&
      AllocSecret(ct, clen) == 0 && AllocSecret(secret, slen) == 0) {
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

int HybridExchange(const ptls_key_exchange_algorithm_t* algo, ptls_iovec_t* pubkey, ptls_iovec_t* secret,
                   ptls_iovec_t peerkey) {
  (void)algo;
  *pubkey = ptls_iovec_init(0, 0);
  *secret = ptls_iovec_init(0, 0);
  if (peerkey.len == kHybridPub) {
    return EncapHybrid(peerkey, pubkey, secret);
  }
  if (peerkey.len != kX25519) {
    return PTLS_ALERT_ILLEGAL_PARAMETER;
  }
  ptls_key_exchange_context_t* ctx = 0;
  const int cret = ptls_openssl_x25519.create(&ptls_openssl_x25519, &ctx);
  if (cret != 0) {
    return cret;
  }
  pubkey->base = static_cast<uint8_t*>(std::malloc(ctx->pubkey.len));
  if (pubkey->base == 0) {
    ctx->on_exchange(&ctx, 1, 0, ptls_iovec_init(0, 0));
    return PTLS_ERROR_NO_MEMORY;
  }
  std::memcpy(pubkey->base, ctx->pubkey.base, ctx->pubkey.len);
  pubkey->len = ctx->pubkey.len;
  const int ret = ctx->on_exchange(&ctx, 1, secret, peerkey);
  if (ret != 0) {
    std::free(pubkey->base);
    *pubkey = ptls_iovec_init(0, 0);
  }
  return ret;
}

const std::uint16_t kAltX25519[] = {PTLS_GROUP_X25519, 0};
const std::uint16_t kAltX25519P256[] = {PTLS_GROUP_X25519, PTLS_GROUP_SECP256R1, 0};
const std::uint16_t kAltP256[] = {PTLS_GROUP_SECP256R1, 0};

// ptls_key_exchange_algorithm_t 是 const struct，只能在初始化时填字段（顺序见 picotls.h）。
/// Chrome：X25519MLKEM768 + X25519。
ptls_key_exchange_algorithm_t kHybrid = {PTLS_GROUP_X25519MLKEM768, FpCreate, HybridExchange, 0,
                                         PTLS_GROUP_NAME_X25519MLKEM768, kAltX25519};
/// Firefox：X25519MLKEM768 + X25519 + P-256。
ptls_key_exchange_algorithm_t kHybridP256 = {PTLS_GROUP_X25519MLKEM768, FpCreate, HybridExchange, 0,
                                             PTLS_GROUP_NAME_X25519MLKEM768, kAltX25519P256};
/// Firefox（无 ML-KEM）：X25519 + P-256。
ptls_key_exchange_algorithm_t kX25519P256 = {PTLS_GROUP_X25519, FpCreate, HybridExchange, 0, PTLS_GROUP_NAME_X25519, kAltP256};

bool IsFpAlgo(const ptls_key_exchange_algorithm_t* algo) {
  return algo == &kHybrid || algo == &kHybridP256 || algo == &kX25519P256;
}

bool ProbeHybrid() {
  EVP_PKEY* key = NewKem("X25519MLKEM768");
  unsigned char* pub = 0;
  const std::size_t n = key != 0 ? EVP_PKEY_get1_encoded_public_key(key, &pub) : 0;
  const bool ok = n == kHybridPub && pub != 0;
  OPENSSL_free(pub);
  EVP_PKEY_free(key);
  return ok;
}

#endif  // OPENSSL 3

}  // namespace

ptls_key_exchange_algorithm_t* FingerprintKex(const std::string& preset) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  const bool hy = HybridAvailable();
  if (preset == "chrome") {
    return hy ? &kHybrid : 0;
  }
  if (preset == "firefox") {
    return hy ? &kHybridP256 : &kX25519P256;
  }
  return 0;
#else
  (void)preset;
  return 0;
#endif
}

bool FingerprintShares(ptls_key_exchange_context_t* ctx, tlsfp::HelloParts* parts) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  if (ctx == 0 || parts == 0 || !IsFpAlgo(ctx->algo)) {
    return false;
  }
  FpCtx* f = reinterpret_cast<FpCtx*>(ctx);
  parts->x25519.assign(reinterpret_cast<const char*>(f->x25519_b_pub), kX25519);
  parts->mlkem.clear();
  parts->p256.clear();
  if (f->hybrid != 0) {
    parts->mlkem.assign(reinterpret_cast<const char*>(f->hybrid_pub), kHybridPub);
  }
  if (f->p256 != 0) {
    parts->p256.assign(reinterpret_cast<const char*>(f->p256_pub), kP256);
  }
  return true;
#else
  (void)ctx;
  (void)parts;
  return false;
#endif
}

bool HybridAvailable() {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  // 局部静态的初始化是线程安全的（C++11），workers=2 时栈线程和线线程可能同时首次调用。
  static const bool available = ProbeHybrid();
  return available;
#else
  return false;
#endif
}

}  // namespace reality
}  // namespace pcli
