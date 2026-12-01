#include "pcli/protocol/wireguard.hpp"

#include "pcli/crypto/blake2s.hpp"
#include "pcli/outbound/registry.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>
#if defined(_WIN32)
#include <chrono>
#else
#include <time.h>
#endif

#include <cstring>

namespace pcli {
namespace protocol {
namespace wg {
namespace {

const outbound::AutoReg kWgReg("wireguard");

const char kConstruction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const char kIdentifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
const char kLabelMac1[] = "mac1----";
const char kLabelCookie[] = "cookie--";
const std::uint64_t kRejectAfterMessages = 0xFFFFFFFFFFFFFFFFull - (1ull << 13);
const std::uint64_t kWindowBits = 128u * 64u;

void Wipe(void* p, std::size_t n) {
  volatile std::uint8_t* v = static_cast<volatile std::uint8_t*>(p);
  while (n-- > 0) {
    *v++ = 0;
  }
}

void Put32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v);
  p[1] = static_cast<std::uint8_t>(v >> 8);
  p[2] = static_cast<std::uint8_t>(v >> 16);
  p[3] = static_cast<std::uint8_t>(v >> 24);
}

std::uint32_t Get32(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

void Put64(std::uint8_t* p, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    p[i] = static_cast<std::uint8_t>(v >> (8 * i));
  }
}

std::uint64_t Get64(const std::uint8_t* p) {
  std::uint64_t v = 0;
  for (int i = 7; i >= 0; --i) {
    v = (v << 8) | p[i];
  }
  return v;
}

/// HASH(a || b)。out 可与 a 重叠（先全部读入再写）。
void Hash2(Bytes a, Bytes b, std::uint8_t out[32]) {
  crypto::Blake2s s;
  crypto::Blake2sInit(&s, 32, crypto::Span{0, 0});
  crypto::Blake2sUpdate(&s, a.p, a.n);
  if (b.n > 0) {
    crypto::Blake2sUpdate(&s, b.p, b.n);
  }
  crypto::Blake2sFinal(&s, out);
}

/// H = HASH(H || data)。
void MixHash(Key* h, Bytes data) {
  const Bytes cur = {h->b, 32};
  Hash2(cur, data, h->b);
}

/// 16 字节 keyed BLAKE2s（mac1 / mac2）。
void Mac16(Bytes key, Bytes data, std::uint8_t out[16]) {
  crypto::Blake2s s;
  crypto::Blake2sInit(&s, 16, crypto::Span{key.p, key.n});
  crypto::Blake2sUpdate(&s, data.p, data.n);
  crypto::Blake2sFinal(&s, out);
}

/// KDF：C 是链密钥，input 是输入材料，outs 个输出（1..3）依次写到 o1/o2/o3。
struct KdfOut {
  std::uint8_t* o1;
  std::uint8_t* o2;
  std::uint8_t* o3;
};

void Kdf(const Key& c, Bytes input, KdfOut out) {
  std::uint8_t t0[32];
  std::uint8_t t[33];
  const crypto::Span k0 = {t0, 32};
  crypto::HmacBlake2s(crypto::Span{c.b, 32}, crypto::Span{input.p, input.n}, t0);
  t[0] = 1;
  crypto::HmacBlake2s(k0, crypto::Span{t, 1}, t);
  std::uint8_t t1[32];
  std::memcpy(t1, t, 32);
  if (out.o2 != 0 || out.o3 != 0) {
    t[32] = 2;
    crypto::HmacBlake2s(k0, crypto::Span{t, 33}, t);
  }
  std::uint8_t t2[32];
  std::memcpy(t2, t, 32);
  if (out.o3 != 0) {
    t[32] = 3;
    crypto::HmacBlake2s(k0, crypto::Span{t, 33}, t);
    std::memcpy(out.o3, t, 32);
  }
  if (out.o2 != 0) {
    std::memcpy(out.o2, t2, 32);
  }
  std::memcpy(out.o1, t1, 32);
  Wipe(t0, sizeof(t0));
  Wipe(t, sizeof(t));
  Wipe(t1, sizeof(t1));
  Wipe(t2, sizeof(t2));
}

Bytes B(const std::uint8_t* p, std::size_t n) {
  Bytes b;
  b.p = p;
  b.n = n;
  return b;
}

Bytes B(const Key& k) { return B(k.b, 32); }

/// 一次性 ChaCha20-Poly1305。enc 为真时 out = 密文||tag（in.n+16），否则 in 含 tag。
struct Aead {
  const std::uint8_t* key;
  std::uint64_t counter;
  Bytes ad;
  const std::uint8_t* nonce24;
};

bool Seal(const Aead& a, Bytes in, std::uint8_t* out) {
  std::uint8_t nonce[12];
  std::uint8_t subkey[32];
  const std::uint8_t* key = a.key;
  std::memset(nonce, 0, sizeof(nonce));
  if (a.nonce24 != 0) {
    crypto::HChaCha20(a.key, a.nonce24, subkey);
    key = subkey;
    std::memcpy(nonce + 4, a.nonce24 + 16, 8);
  } else {
    Put64(nonce + 4, a.counter);
  }
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  bool ok = ctx != 0 && EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), 0, key, nonce) == 1 &&
            (a.ad.n == 0 || EVP_EncryptUpdate(ctx, 0, &len, a.ad.p, static_cast<int>(a.ad.n)) == 1) &&
            (in.n == 0 || EVP_EncryptUpdate(ctx, out, &len, in.p, static_cast<int>(in.n)) == 1) &&
            EVP_EncryptFinal_ex(ctx, out + in.n, &len) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out + in.n) == 1;
  EVP_CIPHER_CTX_free(ctx);
  Wipe(subkey, sizeof(subkey));
  return ok;
}

bool Open(const Aead& a, Bytes in, std::uint8_t* out) {
  if (in.n < kTagLen) {
    return false;
  }
  std::uint8_t nonce[12];
  std::uint8_t subkey[32];
  std::uint8_t tag[16];
  const std::uint8_t* key = a.key;
  std::memset(nonce, 0, sizeof(nonce));
  if (a.nonce24 != 0) {
    crypto::HChaCha20(a.key, a.nonce24, subkey);
    key = subkey;
    std::memcpy(nonce + 4, a.nonce24 + 16, 8);
  } else {
    Put64(nonce + 4, a.counter);
  }
  const std::size_t n = in.n - kTagLen;
  std::memcpy(tag, in.p + n, 16);
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  bool ok = ctx != 0 && EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), 0, key, nonce) == 1 &&
            (a.ad.n == 0 || EVP_DecryptUpdate(ctx, 0, &len, a.ad.p, static_cast<int>(a.ad.n)) == 1) &&
            (n == 0 || EVP_DecryptUpdate(ctx, out, &len, in.p, static_cast<int>(n)) == 1) &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
            EVP_DecryptFinal_ex(ctx, out + n, &len) == 1;
  EVP_CIPHER_CTX_free(ctx);
  Wipe(subkey, sizeof(subkey));
  return ok;
}

Aead HsAead(const std::uint8_t* key, const Key& h) {
  Aead a;
  a.key = key;
  a.counter = 0;
  a.ad = B(h);
  a.nonce24 = 0;
  return a;
}

EVP_PKEY* RawKey(const Key& k, bool priv) {
  return priv ? EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, 0, k.b, 32)
              : EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, 0, k.b, 32);
}

/// X25519(priv, pub)。全零结果视为失败。
bool Dh(const Key& priv, const Key& pub, Key* out) {
  EVP_PKEY* a = RawKey(priv, true);
  EVP_PKEY* b = RawKey(pub, false);
  EVP_PKEY_CTX* ctx = a != 0 ? EVP_PKEY_CTX_new(a, 0) : 0;
  std::size_t len = 32;
  bool ok = ctx != 0 && b != 0 && EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_derive_set_peer(ctx, b) == 1 && EVP_PKEY_derive(ctx, out->b, &len) == 1 &&
            len == 32;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(a);
  EVP_PKEY_free(b);
  std::uint8_t acc = 0;
  for (int i = 0; i < 32; ++i) {
    acc = static_cast<std::uint8_t>(acc | out->b[i]);
  }
  return ok && acc != 0;
}

/// 初始 C = HASH(CONSTRUCTION)，H = HASH(HASH(C || IDENTIFIER) || responder_pub)。
void InitChain(const Key& responder_pub, Key* c, Key* h) {
  Hash2(B(reinterpret_cast<const std::uint8_t*>(kConstruction), sizeof(kConstruction) - 1),
        B(0, 0), c->b);
  Hash2(B(c->b, 32),
        B(reinterpret_cast<const std::uint8_t*>(kIdentifier), sizeof(kIdentifier) - 1), h->b);
  MixHash(h, B(responder_pub));
}

void Tai64n(Handshake* hs, std::uint8_t out[12]) {
  const std::uint64_t kNs = 1000000000ull;
#if defined(_WIN32)
  const auto now_dur = std::chrono::system_clock::now().time_since_epoch();
  std::uint64_t now = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(now_dur).count());
#else
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  std::uint64_t now = static_cast<std::uint64_t>(ts.tv_sec) * kNs + static_cast<std::uint64_t>(ts.tv_nsec);
#endif
  if (now <= hs->stamp_ns) {
    now = hs->stamp_ns + 1000000ull;
  }
  hs->stamp_ns = now;
  const std::uint64_t secs = 0x400000000000000aull + now / kNs;
  const std::uint32_t ns = static_cast<std::uint32_t>(now % kNs);
  for (int i = 0; i < 8; ++i) {
    out[i] = static_cast<std::uint8_t>(secs >> (56 - 8 * i));
  }
  for (int i = 0; i < 4; ++i) {
    out[8 + i] = static_cast<std::uint8_t>(ns >> (24 - 8 * i));
  }
}

std::int64_t NowMs() {
#if defined(_WIN32)
  return static_cast<std::int64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
#else
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
#endif
}

/// 待盖 MAC 的消息：msg 可写，body 是消息到 mac1 前的长度。
struct MacSpot {
  std::uint8_t* msg;
  std::size_t body;
};

/// 写 mac1，有 20 秒内的 cookie 时写 mac2。
void StampMacs(const Identity& id, Handshake* hs, MacSpot at) {
  std::uint8_t* msg = at.msg;
  const std::size_t body = at.body;
  Mac16(B(id.mac1_peer), B(msg, body), msg + body);
  std::memcpy(hs->last_mac1, msg + body, 16);
  if (hs->has_cookie && NowMs() - hs->cookie_ms < 120000 - 10000) {
    Mac16(B(hs->cookie, 16), B(msg, body + 16), msg + body + 16);
  } else {
    std::memset(msg + body + 16, 0, 16);
  }
}

bool Mac1Ok(const Identity& id, Bytes msg, std::size_t body) {
  std::uint8_t mac[16];
  Mac16(B(id.mac1_self), B(msg.p, body), mac);
  return CRYPTO_memcmp(mac, msg.p + body, 16) == 0;
}

bool NewEphemeral(Handshake* hs) { return RandomKey(&hs->e_priv) && PublicKey(hs->e_priv, &hs->e_pub); }

int B64Val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

bool InitKeypair(Keypair* kp, const std::uint8_t* send, const std::uint8_t* recv) {
  kp->tx = EVP_CIPHER_CTX_new();
  kp->rx = EVP_CIPHER_CTX_new();
  return kp->tx != 0 && kp->rx != 0 &&
         EVP_EncryptInit_ex(kp->tx, EVP_chacha20_poly1305(), 0, send, 0) == 1 &&
         EVP_DecryptInit_ex(kp->rx, EVP_chacha20_poly1305(), 0, recv, 0) == 1;
}

void FreeKeypair(Keypair* kp) {
  EVP_CIPHER_CTX_free(kp->tx);
  EVP_CIPHER_CTX_free(kp->rx);
  kp->tx = 0;
  kp->rx = 0;
  kp->live = false;
}

/// 计数器已通过认证后才调用：在窗口内且未见过则记下并返回 true。
bool ReplayAccept(Replay* r, std::uint64_t counter) {
  if (counter >= kRejectAfterMessages) {
    return false;
  }
  const std::uint64_t idx = counter >> 6;
  if (counter > r->top) {
    const std::uint64_t cur = r->top >> 6;
    std::uint64_t diff = idx - cur;
    if (diff > 128) {
      diff = 128;
    }
    for (std::uint64_t i = 1; i <= diff; ++i) {
      r->bits[(cur + i) & 127] = 0;
    }
    r->top = counter;
  } else if (r->top - counter >= kWindowBits - 64) {
    return false;
  }
  const std::uint64_t bit = 1ull << (counter & 63);
  std::uint64_t& word = r->bits[idx & 127];
  if ((word & bit) != 0) {
    return false;
  }
  word |= bit;
  return true;
}

}  // namespace

Handshake::Handshake()
    : state(kNone),
      local_index(0),
      remote_index(0),
      cookie_ms(0),
      has_cookie(false),
      stamp_ns(0) {
  std::memset(&c, 0, sizeof(c));
  std::memset(&h, 0, sizeof(h));
  std::memset(&e_priv, 0, sizeof(e_priv));
  std::memset(&e_pub, 0, sizeof(e_pub));
  std::memset(&remote_e, 0, sizeof(remote_e));
  std::memset(last_ts, 0, sizeof(last_ts));
  std::memset(last_mac1, 0, sizeof(last_mac1));
  std::memset(cookie, 0, sizeof(cookie));
}

Replay::Replay() : top(0) { std::memset(bits, 0, sizeof(bits)); }

Keypair::Keypair()
    : tx(0), rx(0), local_index(0), remote_index(0), send_counter(0), born_ms(0),
      initiator(false), live(false) {}

Keypair::~Keypair() { FreeKeypair(this); }

bool KeyFromBase64(const std::string& text, Key* out) {
  if (out == 0 || text.size() != 44 || text[43] != '=') {
    return false;
  }
  std::uint8_t buf[33];
  std::size_t n = 0;
  for (std::size_t i = 0; i < 44; i += 4) {
    int v[4];
    for (int k = 0; k < 4; ++k) {
      v[k] = text[i + k] == '=' ? 0 : B64Val(text[i + k]);
      if (v[k] < 0) {
        return false;
      }
    }
    const std::uint32_t w = (static_cast<std::uint32_t>(v[0]) << 18) |
                            (static_cast<std::uint32_t>(v[1]) << 12) |
                            (static_cast<std::uint32_t>(v[2]) << 6) | static_cast<std::uint32_t>(v[3]);
    buf[n++] = static_cast<std::uint8_t>(w >> 16);
    if (n < 33) {
      buf[n++] = static_cast<std::uint8_t>(w >> 8);
    }
    if (n < 33) {
      buf[n++] = static_cast<std::uint8_t>(w);
    }
  }
  std::memcpy(out->b, buf, 32);
  Wipe(buf, sizeof(buf));
  return true;
}

bool PublicKey(const Key& priv, Key* pub) {
  EVP_PKEY* k = RawKey(priv, true);
  std::size_t len = 32;
  const bool ok = k != 0 && EVP_PKEY_get_raw_public_key(k, pub->b, &len) == 1 && len == 32;
  EVP_PKEY_free(k);
  return ok;
}

bool RandomKey(Key* out) {
  if (RAND_bytes(out->b, 32) != 1) {
    return false;
  }
  out->b[0] &= 248;
  out->b[31] = static_cast<std::uint8_t>((out->b[31] & 127) | 64);
  return true;
}

bool MakeIdentity(const IdentityKeys& keys, Identity* out) {
  if (out == 0) {
    return false;
  }
  const Key& priv = keys.priv;
  const Key& peer_pub = keys.peer_pub;
  out->priv = priv;
  out->peer_pub = peer_pub;
  if (keys.has_psk) {
    out->psk = keys.psk;
  } else {
    std::memset(out->psk.b, 0, 32);
  }
  if (!PublicKey(priv, &out->pub) || !Dh(priv, peer_pub, &out->static_ss)) {
    return false;
  }
  const std::uint8_t* m1 = reinterpret_cast<const std::uint8_t*>(kLabelMac1);
  const std::uint8_t* ck = reinterpret_cast<const std::uint8_t*>(kLabelCookie);
  Hash2(B(m1, 8), B(peer_pub), out->mac1_peer.b);
  Hash2(B(m1, 8), B(out->pub), out->mac1_self.b);
  Hash2(B(ck, 8), B(peer_pub), out->cookie_peer.b);
  return true;
}

bool CreateInitiation(const Identity& id, Handshake* hs, Out* out) {
  if (hs == 0 || out == 0 || out->cap < kInitLen || !NewEphemeral(hs)) {
    return false;
  }
  std::uint8_t* m = out->p;
  std::memset(m, 0, kInitLen);
  m[0] = kMsgInit;
  Put32(m + 4, hs->local_index);
  InitChain(id.peer_pub, &hs->c, &hs->h);
  KdfOut k1 = {hs->c.b, 0, 0};
  Kdf(hs->c, B(hs->e_pub), k1);
  std::memcpy(m + 8, hs->e_pub.b, 32);
  MixHash(&hs->h, B(hs->e_pub));
  Key ss;
  Key key;
  if (!Dh(hs->e_priv, id.peer_pub, &ss)) {
    return false;
  }
  KdfOut k2 = {hs->c.b, key.b, 0};
  Kdf(hs->c, B(ss), k2);
  if (!Seal(HsAead(key.b, hs->h), B(id.pub), m + 40)) {
    return false;
  }
  MixHash(&hs->h, B(m + 40, 48));
  Kdf(hs->c, B(id.static_ss), k2);
  std::uint8_t ts[12];
  Tai64n(hs, ts);
  if (!Seal(HsAead(key.b, hs->h), B(ts, 12), m + 88)) {
    return false;
  }
  MixHash(&hs->h, B(m + 88, 28));
  Wipe(&ss, sizeof(ss));
  Wipe(&key, sizeof(key));
  StampMacs(id, hs, MacSpot{m, 116});
  hs->state = Handshake::kInitSent;
  out->n = kInitLen;
  return true;
}

bool ConsumeResponse(const Identity& id, Handshake* hs, Bytes msg) {
  if (hs == 0 || msg.n != kRespLen || msg.p[0] != kMsgResp ||
      hs->state != Handshake::kInitSent || Get32(msg.p + 8) != hs->local_index ||
      !Mac1Ok(id, msg, 60)) {
    return false;
  }
  Key c = hs->c;
  Key h = hs->h;
  Key e;
  Key ss;
  Key t;
  Key key;
  std::memcpy(e.b, msg.p + 12, 32);
  KdfOut k1 = {c.b, 0, 0};
  Kdf(c, B(e), k1);
  MixHash(&h, B(e));
  if (!Dh(hs->e_priv, e, &ss)) {
    return false;
  }
  Kdf(c, B(ss), k1);
  if (!Dh(id.priv, e, &ss)) {
    return false;
  }
  Kdf(c, B(ss), k1);
  KdfOut k3 = {c.b, t.b, key.b};
  Kdf(c, B(id.psk), k3);
  MixHash(&h, B(t));
  std::uint8_t empty[1];
  if (!Open(HsAead(key.b, h), B(msg.p + 44, 16), empty)) {
    return false;
  }
  MixHash(&h, B(msg.p + 44, 16));
  hs->c = c;
  hs->h = h;
  hs->remote_index = Get32(msg.p + 4);
  hs->state = Handshake::kInitConsumed;
  Wipe(&ss, sizeof(ss));
  Wipe(&key, sizeof(key));
  return true;
}

bool ConsumeInitiation(const Identity& id, Handshake* hs, Bytes msg) {
  if (hs == 0 || msg.n != kInitLen || msg.p[0] != kMsgInit || !Mac1Ok(id, msg, 116)) {
    return false;
  }
  Key c;
  Key h;
  Key e;
  Key ss;
  Key key;
  InitChain(id.pub, &c, &h);
  std::memcpy(e.b, msg.p + 8, 32);
  KdfOut k1 = {c.b, 0, 0};
  Kdf(c, B(e), k1);
  MixHash(&h, B(e));
  if (!Dh(id.priv, e, &ss)) {
    return false;
  }
  KdfOut k2 = {c.b, key.b, 0};
  Kdf(c, B(ss), k2);
  Key spub;
  if (!Open(HsAead(key.b, h), B(msg.p + 40, 48), spub.b) ||
      CRYPTO_memcmp(spub.b, id.peer_pub.b, 32) != 0) {
    return false;
  }
  MixHash(&h, B(msg.p + 40, 48));
  Kdf(c, B(id.static_ss), k2);
  std::uint8_t ts[12];
  if (!Open(HsAead(key.b, h), B(msg.p + 88, 28), ts) ||
      std::memcmp(ts, hs->last_ts, 12) <= 0) {
    return false;
  }
  MixHash(&h, B(msg.p + 88, 28));
  std::memcpy(hs->last_ts, ts, 12);
  hs->c = c;
  hs->h = h;
  hs->remote_e = e;
  hs->remote_index = Get32(msg.p + 4);
  hs->state = Handshake::kInitConsumed;
  Wipe(&ss, sizeof(ss));
  Wipe(&key, sizeof(key));
  return true;
}

bool CreateResponse(const Identity& id, Handshake* hs, Out* out) {
  if (hs == 0 || out == 0 || out->cap < kRespLen || hs->state != Handshake::kInitConsumed ||
      !NewEphemeral(hs)) {
    return false;
  }
  std::uint8_t* m = out->p;
  std::memset(m, 0, kRespLen);
  m[0] = kMsgResp;
  Put32(m + 4, hs->local_index);
  Put32(m + 8, hs->remote_index);
  KdfOut k1 = {hs->c.b, 0, 0};
  Kdf(hs->c, B(hs->e_pub), k1);
  std::memcpy(m + 12, hs->e_pub.b, 32);
  MixHash(&hs->h, B(hs->e_pub));
  Key ss;
  if (!Dh(hs->e_priv, hs->remote_e, &ss)) {
    return false;
  }
  Kdf(hs->c, B(ss), k1);
  if (!Dh(hs->e_priv, id.peer_pub, &ss)) {
    return false;
  }
  Kdf(hs->c, B(ss), k1);
  Key t;
  Key key;
  KdfOut k3 = {hs->c.b, t.b, key.b};
  Kdf(hs->c, B(id.psk), k3);
  MixHash(&hs->h, B(t));
  if (!Seal(HsAead(key.b, hs->h), B(0, 0), m + 44)) {
    return false;
  }
  MixHash(&hs->h, B(m + 44, 16));
  Wipe(&ss, sizeof(ss));
  Wipe(&key, sizeof(key));
  StampMacs(id, hs, MacSpot{m, 60});
  out->n = kRespLen;
  return true;
}

bool ConsumeCookie(const Identity& id, Handshake* hs, Bytes msg) {
  if (hs == 0 || msg.n != kCookieLen || msg.p[0] != kMsgCookie ||
      Get32(msg.p + 4) != hs->local_index) {
    return false;
  }
  Aead a;
  a.key = id.cookie_peer.b;
  a.counter = 0;
  a.ad = B(hs->last_mac1, 16);
  a.nonce24 = msg.p + 8;
  std::uint8_t cookie[16];
  if (!Open(a, B(msg.p + 32, 32), cookie)) {
    return false;
  }
  std::memcpy(hs->cookie, cookie, 16);
  hs->cookie_ms = NowMs();
  hs->has_cookie = true;
  return true;
}

bool DeriveKeypair(Handshake* hs, Keypair* kp, std::int64_t now_ms) {
  if (hs == 0 || kp == 0 || hs->state != Handshake::kInitConsumed) {
    return false;
  }
  Key t1;
  Key t2;
  KdfOut k2 = {t1.b, t2.b, 0};
  Kdf(hs->c, B(0, 0), k2);
  FreeKeypair(kp);
  const bool ok = kp->initiator ? InitKeypair(kp, t1.b, t2.b) : InitKeypair(kp, t2.b, t1.b);
  kp->local_index = hs->local_index;
  kp->remote_index = hs->remote_index;
  kp->send_counter = 0;
  kp->replay = Replay();
  kp->born_ms = now_ms;
  kp->live = ok;
  Wipe(&t1, sizeof(t1));
  Wipe(&t2, sizeof(t2));
  Wipe(&hs->c, sizeof(hs->c));
  Wipe(&hs->h, sizeof(hs->h));
  Wipe(&hs->e_priv, sizeof(hs->e_priv));
  Wipe(&hs->remote_e, sizeof(hs->remote_e));
  hs->state = Handshake::kNone;
  return ok;
}

void ClearKeypair(Keypair* kp) {
  if (kp != 0) {
    FreeKeypair(kp);
    kp->send_counter = 0;
    kp->replay = Replay();
  }
}

bool SealData(Keypair* kp, Bytes plain, Out* out) {
  const std::size_t padded = (plain.n + 15) & ~static_cast<std::size_t>(15);
  if (kp == 0 || !kp->live || out == 0 || out->cap < kDataHdr + padded + kTagLen ||
      kp->send_counter >= kRejectAfterMessages) {
    return false;
  }
  std::uint8_t* m = out->p;
  m[0] = kMsgData;
  m[1] = m[2] = m[3] = 0;
  Put32(m + 4, kp->remote_index);
  const std::uint64_t ctr = kp->send_counter++;
  Put64(m + 8, ctr);
  if (plain.n > 0 && plain.p != m + kDataHdr) {
    std::memmove(m + kDataHdr, plain.p, plain.n);
  }
  std::memset(m + kDataHdr + plain.n, 0, padded - plain.n);
  std::uint8_t nonce[12];
  std::memset(nonce, 0, 4);
  Put64(nonce + 4, ctr);
  int len = 0;
  std::uint8_t* body = m + kDataHdr;
  const bool ok = EVP_EncryptInit_ex(kp->tx, 0, 0, 0, nonce) == 1 &&
                  (padded == 0 || EVP_EncryptUpdate(kp->tx, body, &len, body,
                                                    static_cast<int>(padded)) == 1) &&
                  EVP_EncryptFinal_ex(kp->tx, body + padded, &len) == 1 &&
                  EVP_CIPHER_CTX_ctrl(kp->tx, EVP_CTRL_AEAD_GET_TAG, 16, body + padded) == 1;
  out->n = kDataHdr + padded + kTagLen;
  return ok;
}

bool OpenData(Keypair* kp, Bytes msg, Out* out) {
  if (kp == 0 || !kp->live || out == 0 || msg.n < kDataHdr + kTagLen || msg.p[0] != kMsgData) {
    return false;
  }
  const std::size_t n = msg.n - kDataHdr - kTagLen;
  if (out->cap < n) {
    return false;
  }
  const std::uint64_t ctr = Get64(msg.p + 8);
  if (ctr >= kRejectAfterMessages || (ctr <= kp->replay.top && kp->replay.top - ctr >= kWindowBits - 64)) {
    return false;
  }
  std::uint8_t nonce[12];
  std::memset(nonce, 0, 4);
  Put64(nonce + 4, ctr);
  std::uint8_t tag[16];
  std::memcpy(tag, msg.p + kDataHdr + n, 16);
  int len = 0;
  const bool ok = EVP_DecryptInit_ex(kp->rx, 0, 0, 0, nonce) == 1 &&
                  (n == 0 || EVP_DecryptUpdate(kp->rx, out->p, &len, msg.p + kDataHdr,
                                               static_cast<int>(n)) == 1) &&
                  EVP_CIPHER_CTX_ctrl(kp->rx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
                  EVP_DecryptFinal_ex(kp->rx, out->p + n, &len) == 1;
  if (!ok || !ReplayAccept(&kp->replay, ctr)) {
    return false;
  }
  out->n = n;
  return true;
}

std::uint32_t DataReceiver(Bytes msg) { return msg.n >= 8 ? Get32(msg.p + 4) : 0; }

namespace {

/// 自检用：握手双方的密钥。
struct Pair {
  Keypair a;
  Keypair b;
};

/// A 发起、B 响应走完一次握手，派生双方密钥。
bool PairUp(const Identity& a, const Identity& b, Pair* out) {
  Keypair* ka = &out->a;
  Keypair* kb = &out->b;
  Handshake ha;
  Handshake hb;
  ha.local_index = 0x11111111u;
  hb.local_index = 0x22222222u;
  std::uint8_t init[kInitLen];
  std::uint8_t resp[kRespLen];
  Out oi = {init, sizeof(init), 0};
  Out orr = {resp, sizeof(resp), 0};
  if (!CreateInitiation(a, &ha, &oi) || !ConsumeInitiation(b, &hb, B(init, oi.n))) {
    return false;
  }
  // 同一条 Initiation 重放：时间戳不再增大，必须拒绝。
  Handshake again = hb;
  if (ConsumeInitiation(b, &again, B(init, oi.n))) {
    return false;
  }
  if (!CreateResponse(b, &hb, &orr) || !ConsumeResponse(a, &ha, B(resp, orr.n))) {
    return false;
  }
  ka->initiator = true;
  kb->initiator = false;
  return DeriveKeypair(&ha, ka, 0) && DeriveKeypair(&hb, kb, 0) &&
         ka->remote_index == hb.local_index && kb->remote_index == ha.local_index;
}

/// from 封一个包，to 解开并比对；再投一次同一条必须被重放窗口拒。
bool RoundTrip(Keypair* from, Keypair* to, std::size_t n) {
  std::uint8_t plain[200];
  std::uint8_t wire[300];
  std::uint8_t back[300];
  for (std::size_t i = 0; i < n; ++i) {
    plain[i] = static_cast<std::uint8_t>(i * 7 + 1);
  }
  Out ow = {wire, sizeof(wire), 0};
  Out ob = {back, sizeof(back), 0};
  if (!SealData(from, B(plain, n), &ow) || DataReceiver(B(wire, ow.n)) != to->local_index ||
      !OpenData(to, B(wire, ow.n), &ob) || ob.n < n || std::memcmp(back, plain, n) != 0) {
    return false;
  }
  return !OpenData(to, B(wire, ow.n), &ob);
}

/// 时间戳下限：对端见过"未来"时间戳后，按墙钟发的 initiation 被拒；带下限的严格递增被收。
bool CheckStampFloor(const Identity& a, const Identity& b) {
#if defined(_WIN32)
  const auto cur_sec = std::chrono::duration_cast<std::chrono::seconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  const std::uint64_t ahead = (static_cast<std::uint64_t>(cur_sec) + 3600) * 1000000000ull;
#else
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  const std::uint64_t ahead = (static_cast<std::uint64_t>(ts.tv_sec) + 3600) * 1000000000ull;
#endif
  Handshake ha;
  Handshake hb;
  ha.stamp_ns = ahead;
  std::uint8_t init[kInitLen];
  Out o = {init, sizeof(init), 0};
  if (!CreateInitiation(a, &ha, &o) || !ConsumeInitiation(b, &hb, B(init, o.n)) ||
      ha.stamp_ns <= ahead) {
    return false;
  }
  Handshake wall;
  o.n = 0;
  if (!CreateInitiation(a, &wall, &o) || ConsumeInitiation(b, &hb, B(init, o.n))) {
    return false;
  }
  o.n = 0;
  return CreateInitiation(a, &ha, &o) && ConsumeInitiation(b, &hb, B(init, o.n));
}

bool CheckPair(const Key* psk) {
  IdentityKeys ka;
  IdentityKeys kb;
  ka.has_psk = kb.has_psk = psk != 0;
  if (psk != 0) {
    ka.psk = kb.psk = *psk;
  }
  Identity a;
  Identity b;
  if (!RandomKey(&ka.priv) || !RandomKey(&kb.priv) || !PublicKey(ka.priv, &kb.peer_pub) ||
      !PublicKey(kb.priv, &ka.peer_pub) || !MakeIdentity(ka, &a) || !MakeIdentity(kb, &b)) {
    return false;
  }
  Pair p;
  return PairUp(a, b, &p) && CheckStampFloor(a, b) && RoundTrip(&p.a, &p.b, 100) && RoundTrip(&p.b, &p.a, 33) &&
         RoundTrip(&p.a, &p.b, 0);
}

}  // namespace

bool SelfCheck() {
  if (!crypto::Blake2sSelfCheck()) {
    return false;
  }
  Key psk;
  Key bad;
  if (!KeyFromBase64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", &psk) || psk.b[31] != 31 ||
      KeyFromBase64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", &bad)) {
    return false;
  }
  return CheckPair(0) && CheckPair(&psk);
}

}  // namespace wg
}  // namespace protocol
}  // namespace pcli
