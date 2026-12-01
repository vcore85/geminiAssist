#include "pcli/protocol/ss2022.hpp"

#include "pcli/crypto/blake3.hpp"
#include "pcli/outbound/registry.hpp"
#include "pcli/net/ip6.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <ctime>
#include <cstring>
#include <iostream>
#include <new>
#include <vector>

#if defined(PCLI_HAS_SS2022)

namespace pcli {
namespace protocol {
namespace {

const int kAes128 = 1;
const int kAes256 = 2;
const int kChacha = 3;
// Sending stays at 0x3FFF (always valid). Receiving must take up to 0xFFFF:
// SIP022 lifts the AEAD 0x3FFF cap and xray / sing-box send 64 KiB chunks.
const std::size_t kMaxChunk = 0x3FFF;
// One max chunk (2+16 length, 0xFFFF+16 payload) plus one read still fits.
const std::size_t kMaxRecvBuf = 4 * 65536;

struct AeadIn {
  bool seal;
  int kind;
  const std::uint8_t* key;
  int key_n;
  const std::uint8_t* nonce;
  int nonce_n;
  const std::uint8_t* in;
  std::size_t in_n;
};

struct Cipher {
  int kind;
  int key_n;
  std::uint8_t key[32];
  std::uint8_t nonce[12];
  Cipher() : kind(0), key_n(0) {
    std::memset(key, 0, sizeof(key));
    std::memset(nonce, 0, sizeof(nonce));
  }
};

struct Box {
  Cipher send;
  Cipher recv;
  std::uint8_t psk[32];
  std::uint8_t salt[32];
  int kind;
  int key_n;
  bool header_done;
  bool recv_ready;
  int phase;
  std::size_t expect;
  std::vector<std::uint8_t> buf;
  Box() : kind(0), key_n(0), header_done(false), recv_ready(false), phase(0), expect(0) {
    std::memset(psk, 0, sizeof(psk));
    std::memset(salt, 0, sizeof(salt));
  }
};

struct UdpBox {
  std::uint8_t psk[32];
  std::uint8_t session[8];
  int kind;
  int key_n;
  std::uint64_t packet_id;
  UdpBox() : kind(0), key_n(0), packet_id(0) {
    std::memset(psk, 0, sizeof(psk));
    std::memset(session, 0, sizeof(session));
  }
};

int HexNibble(char ch) {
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
  if (ch == '+' || ch == '-') {
    return 62;
  }
  if (ch == '/' || ch == '_') {
    return 63;
  }
  return -1;
}

bool DecodeB64(const std::string& text, std::vector<std::uint8_t>* out) {
  if (out == 0 || text.empty() || text.size() > 256) {
    return false;
  }
  out->clear();
  int val = 0;
  int bits = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '=') {
      break;
    }
    const int n = B64Val(text[i]);
    if (n < 0) {
      return false;
    }
    val = (val << 6) | n;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out->push_back(static_cast<std::uint8_t>((val >> bits) & 0xff));
    }
  }
  return !out->empty();
}

int MethodKind(const std::string& method) {
  if (method == "2022-blake3-aes-128-gcm") {
    return kAes128;
  }
  if (method == "2022-blake3-aes-256-gcm") {
    return kAes256;
  }
  if (method == "2022-blake3-chacha20-poly1305") {
    return kChacha;
  }
  return 0;
}

int KeyLen(int kind) {
  if (kind == kAes128) {
    return 16;
  }
  if (kind == kAes256 || kind == kChacha) {
    return 32;
  }
  return 0;
}

bool TakeKey(const std::string& method, const std::string& b64, int* kind, std::uint8_t* psk,
             int* key_n) {
  if (kind == 0 || psk == 0 || key_n == 0 || b64.find(':') != std::string::npos) {
    return false;
  }
  *kind = MethodKind(method);
  *key_n = KeyLen(*kind);
  if (*key_n == 0) {
    return false;
  }
  std::vector<std::uint8_t> raw;
  if (!DecodeB64(b64, &raw) || static_cast<int>(raw.size()) != *key_n) {
    return false;
  }
  std::memcpy(psk, &raw[0], static_cast<std::size_t>(*key_n));
  return true;
}

void WriteBe16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v);
}

void WriteBe64(std::uint8_t* p, std::uint64_t v) {
  for (int i = 7; i >= 0; --i) {
    p[i] = static_cast<std::uint8_t>(v);
    v >>= 8;
  }
}

std::uint16_t ReadBe16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

std::uint64_t ReadBe64(const std::uint8_t* p) {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | p[i];
  }
  return v;
}

bool HostOk(const std::string& host) {
  if (host.empty() || host.size() > 255) {
    return false;
  }
  for (std::size_t i = 0; i < host.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(host[i]);
    if (ch <= 32 || ch >= 127) {
      return false;
    }
  }
  return true;
}

bool PutAddr(const SsAddr& addr, std::vector<std::uint8_t>* out) {
  if (out == 0 || addr.port == 0) {
    return false;
  }
  const bool v6 = net::IsV6Literal(addr.domain);
  const bool domain = !v6 && !addr.domain.empty();
  if (domain && !HostOk(addr.domain)) {
    return false;
  }
  if (!v6 && !domain && addr.be_addr == 0) {
    return false;
  }
  if (v6) {
    net::PutV6Addr(addr.domain, 0x04, out);
  } else if (domain) {
    out->push_back(0x03);
    out->push_back(static_cast<std::uint8_t>(addr.domain.size()));
    out->insert(out->end(), addr.domain.begin(), addr.domain.end());
  } else {
    out->push_back(0x01);
    const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&addr.be_addr);
    out->insert(out->end(), raw, raw + 4);
  }
  out->push_back(static_cast<std::uint8_t>(addr.port >> 8));
  out->push_back(static_cast<std::uint8_t>(addr.port));
  out->push_back(0);
  out->push_back(0);
  return true;
}

bool SkipAddr(const std::uint8_t* p, std::size_t n, std::size_t* used) {
  if (p == 0 || used == 0 || n < 1) {
    return false;
  }
  if (p[0] == 0x01) {
    if (n < 7) {
      return false;
    }
    *used = 7;
    return true;
  }
  if (p[0] != 0x03 || n < 2) {
    return false;
  }
  const std::size_t len = p[1];
  if (n < 2 + len + 2) {
    return false;
  }
  *used = 2 + len + 2;
  return true;
}

std::uint32_t RotL(std::uint32_t x, int n) {
  return (x << n) | (x >> (32 - n));
}

void Quarter(std::uint32_t s[16], int a, int b, int c, int d) {
  s[a] += s[b];
  s[d] ^= s[a];
  s[d] = RotL(s[d], 16);
  s[c] += s[d];
  s[b] ^= s[c];
  s[b] = RotL(s[b], 12);
  s[a] += s[b];
  s[d] ^= s[a];
  s[d] = RotL(s[d], 8);
  s[c] += s[d];
  s[b] ^= s[c];
  s[b] = RotL(s[b], 7);
}

void LoadLe(const std::uint8_t* p, int n, std::uint32_t* out) {
  for (int i = 0; i < n; ++i) {
    const std::uint8_t* b = p + i * 4;
    out[i] = static_cast<std::uint32_t>(b[0]) | (static_cast<std::uint32_t>(b[1]) << 8) |
             (static_cast<std::uint32_t>(b[2]) << 16) | (static_cast<std::uint32_t>(b[3]) << 24);
  }
}

void StoreLe(const std::uint32_t* w, int n, std::uint8_t* out) {
  for (int i = 0; i < n; ++i) {
    out[i * 4] = static_cast<std::uint8_t>(w[i]);
    out[i * 4 + 1] = static_cast<std::uint8_t>(w[i] >> 8);
    out[i * 4 + 2] = static_cast<std::uint8_t>(w[i] >> 16);
    out[i * 4 + 3] = static_cast<std::uint8_t>(w[i] >> 24);
  }
}

bool HChaCha(const std::uint8_t key[32], const std::uint8_t nonce[16], std::uint8_t out[32]) {
  std::uint32_t s[16];
  s[0] = 0x61707865u;
  s[1] = 0x3320646eu;
  s[2] = 0x79622d32u;
  s[3] = 0x6b206574u;
  LoadLe(key, 8, s + 4);
  LoadLe(nonce, 4, s + 12);
  for (int i = 0; i < 10; ++i) {
    Quarter(s, 0, 4, 8, 12);
    Quarter(s, 1, 5, 9, 13);
    Quarter(s, 2, 6, 10, 14);
    Quarter(s, 3, 7, 11, 15);
    Quarter(s, 0, 5, 10, 15);
    Quarter(s, 1, 6, 11, 12);
    Quarter(s, 2, 7, 8, 13);
    Quarter(s, 3, 4, 9, 14);
  }
  std::uint32_t mix[8];
  std::memcpy(mix, s, 4 * sizeof(std::uint32_t));
  std::memcpy(mix + 4, s + 12, 4 * sizeof(std::uint32_t));
  StoreLe(mix, 8, out);
  return true;
}

const EVP_CIPHER* CipherOf(int kind) {
  if (kind == kAes128) {
    return EVP_aes_128_gcm();
  }
  if (kind == kAes256) {
    return EVP_aes_256_gcm();
  }
  if (kind == kChacha) {
    return EVP_chacha20_poly1305();
  }
  return 0;
}

bool RawAead(const AeadIn& job, std::vector<std::uint8_t>* out) {
  if (out == 0 || job.key == 0 || job.nonce == 0 || job.nonce_n != 12 || CipherOf(job.kind) == 0) {
    return false;
  }
  if (!job.seal && job.in_n < 16) {
    return false;
  }
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == 0) {
    return false;
  }
  int ok = EVP_CipherInit_ex(ctx, CipherOf(job.kind), 0, 0, 0, job.seal ? 1 : 0);
  if (ok == 1) {
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, 0);
  }
  if (ok == 1) {
    ok = EVP_CipherInit_ex(ctx, 0, 0, job.key, job.nonce, job.seal ? 1 : 0);
  }
  const std::size_t body = job.seal ? job.in_n : job.in_n - 16;
  std::vector<std::uint8_t> raw(body + 16);
  int len = 0;
  if (ok == 1 && body > 0) {
    ok = EVP_CipherUpdate(ctx, &raw[0], &len, job.in, static_cast<int>(body));
  }
  if (!job.seal && ok == 1) {
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                             const_cast<std::uint8_t*>(job.in + body));
  }
  int fin = 0;
  std::uint8_t tail[16];
  if (ok == 1) {
    ok = EVP_CipherFinal_ex(ctx, tail, &fin);
  }
  if (job.seal && ok == 1) {
    std::uint8_t tag[16];
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    if (ok == 1) {
      out->assign(raw.begin(), raw.begin() + len);
      out->insert(out->end(), tag, tag + 16);
    }
  }
  if (!job.seal && ok == 1) {
    out->assign(raw.begin(), raw.begin() + len);
  }
  EVP_CIPHER_CTX_free(ctx);
  return ok == 1;
}

bool XChaCha(const AeadIn& job, std::vector<std::uint8_t>* out) {
  if (job.kind != kChacha || job.key_n != 32 || job.nonce_n != 24) {
    return false;
  }
  std::uint8_t sub[32];
  std::uint8_t n12[12];
  if (!HChaCha(job.key, job.nonce, sub)) {
    return false;
  }
  std::memset(n12, 0, 4);
  std::memcpy(n12 + 4, job.nonce + 16, 8);
  AeadIn next = job;
  next.key = sub;
  next.key_n = 32;
  next.nonce = n12;
  next.nonce_n = 12;
  return RawAead(next, out);
}

bool Aead(const AeadIn& job, std::vector<std::uint8_t>* out) {
  if (job.nonce_n == 24) {
    return XChaCha(job, out);
  }
  return RawAead(job, out);
}

void BumpNonce(Cipher* c) {
  unsigned carry = 1;
  for (int i = 0; i < 12 && carry != 0; ++i) {
    const unsigned sum = static_cast<unsigned>(c->nonce[i]) + carry;
    c->nonce[i] = static_cast<std::uint8_t>(sum);
    carry = sum >> 8;
  }
}

bool Crypt(Cipher* c, bool seal, const std::uint8_t* in, std::size_t n, std::vector<std::uint8_t>* out) {
  if (c == 0) {
    return false;
  }
  AeadIn job;
  job.seal = seal;
  job.kind = c->kind;
  job.key = c->key;
  job.key_n = c->key_n;
  job.nonce = c->nonce;
  job.nonce_n = 12;
  job.in = in;
  job.in_n = n;
  if (!Aead(job, out)) {
    return false;
  }
  BumpNonce(c);
  return true;
}

bool AesEcb(const std::uint8_t* key, int key_n, const std::uint8_t in[16], std::uint8_t out[16],
            bool enc) {
  const EVP_CIPHER* cipher = key_n == 16 ? EVP_aes_128_ecb() : EVP_aes_256_ecb();
  if (key == 0 || (key_n != 16 && key_n != 32)) {
    return false;
  }
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == 0) {
    return false;
  }
  int ok = EVP_CipherInit_ex(ctx, cipher, 0, key, 0, enc ? 1 : 0);
  if (ok == 1) {
    EVP_CIPHER_CTX_set_padding(ctx, 0);
  }
  int len = 0;
  int fin = 0;
  if (ok == 1) {
    ok = EVP_CipherUpdate(ctx, out, &len, in, 16);
  }
  if (ok == 1) {
    ok = EVP_CipherFinal_ex(ctx, out + len, &fin);
  }
  EVP_CIPHER_CTX_free(ctx);
  return ok == 1 && len + fin == 16;
}

bool Derive(const std::uint8_t* psk, int key_n, const std::uint8_t* extra, int extra_n,
            std::uint8_t* out) {
  if (psk == 0 || extra == 0 || out == 0 || key_n <= 0 || extra_n <= 0) {
    return false;
  }
  std::vector<std::uint8_t> material(static_cast<std::size_t>(key_n + extra_n));
  std::memcpy(&material[0], psk, static_cast<std::size_t>(key_n));
  std::memcpy(&material[static_cast<std::size_t>(key_n)], extra, static_cast<std::size_t>(extra_n));
  return crypto::Blake3Derive(&material[0], material.size(), out, static_cast<std::size_t>(key_n));
}

bool Arm(Cipher* c, int kind, const std::uint8_t* psk, int key_n, const std::uint8_t* salt) {
  c->kind = kind;
  c->key_n = key_n;
  std::memset(c->nonce, 0, sizeof(c->nonce));
  return Derive(psk, key_n, salt, key_n, c->key);
}

bool FillRand(std::uint8_t* p, int n) {
  return RAND_bytes(p, n) == 1;
}

std::uint64_t NowSec() {
  return static_cast<std::uint64_t>(std::time(0));
}

bool TimeOk(std::uint64_t stamp) {
  const std::uint64_t now = NowSec();
  const std::uint64_t diff = now > stamp ? now - stamp : stamp - now;
  return diff <= 30;
}

bool SealBlock(Cipher* c, const std::uint8_t* plain, std::size_t n, std::vector<std::uint8_t>* out) {
  std::vector<std::uint8_t> ct;
  if (!Crypt(c, true, plain, n, &ct)) {
    return false;
  }
  out->insert(out->end(), ct.begin(), ct.end());
  return true;
}

bool OpenBlock(Cipher* c, const std::uint8_t* ct, std::size_t n, std::vector<std::uint8_t>* plain) {
  return Crypt(c, false, ct, n, plain);
}

bool Handshake(Box* box, const SsAddr& addr, std::uint64_t now, const std::uint8_t* salt,
               std::vector<std::uint8_t>* header) {
  if (box == 0 || header == 0 || salt == 0) {
    return false;
  }
  std::memcpy(box->salt, salt, static_cast<std::size_t>(box->key_n));
  if (!Arm(&box->send, box->kind, box->psk, box->key_n, box->salt)) {
    return false;
  }
  std::vector<std::uint8_t> body;
  // PutAddr ends with padding_len=0. SIP022 requires nonzero padding or initial
  // payload in the request variable header. Dial seals and flushes this header
  // before any application payload exists, so always add random padding here.
  if (!PutAddr(addr, &body) || body.size() < 2) {
    return false;
  }
  std::uint8_t rnd = 0;
  if (!FillRand(&rnd, 1)) {
    return false;
  }
  const std::uint16_t pad = static_cast<std::uint16_t>((rnd % 64) + 1);
  if (body.size() + static_cast<std::size_t>(pad) > kMaxChunk) {
    return false;
  }
  WriteBe16(&body[body.size() - 2], pad);
  const std::size_t pad_off = body.size();
  body.resize(pad_off + static_cast<std::size_t>(pad));
  if (!FillRand(&body[pad_off], static_cast<int>(pad))) {
    return false;
  }
  std::uint8_t fixed[11];
  fixed[0] = 0;
  WriteBe64(fixed + 1, now);
  WriteBe16(fixed + 9, static_cast<std::uint16_t>(body.size()));
  header->assign(box->salt, box->salt + box->key_n);
  if (!SealBlock(&box->send, fixed, 11, header)) {
    return false;
  }
  return SealBlock(&box->send, &body[0], body.size(), header);
}

int TakeSalt(Box* box) {
  if (static_cast<int>(box->buf.size()) < box->key_n) {
    return 0;
  }
  if (!Arm(&box->recv, box->kind, box->psk, box->key_n, &box->buf[0])) {
    return -1;
  }
  box->buf.erase(box->buf.begin(), box->buf.begin() + box->key_n);
  box->phase = 1;
  box->expect = static_cast<std::size_t>(11 + box->key_n + 16);
  return 1;
}

int TakeFixed(Box* box) {
  if (box->buf.size() < box->expect) {
    return 0;
  }
  std::vector<std::uint8_t> plain;
  if (!OpenBlock(&box->recv, &box->buf[0], box->expect, &plain)) {
    return -1;
  }
  const std::size_t need = static_cast<std::size_t>(11 + box->key_n);
  if (plain.size() != need || plain[0] != 1 ||
      std::memcmp(&plain[9], box->salt, static_cast<std::size_t>(box->key_n)) != 0) {
    return -1;
  }
  const std::uint64_t stamp = ReadBe64(&plain[1]);
  if (!TimeOk(stamp)) {
    return -1;
  }
  const std::uint16_t n = ReadBe16(&plain[9 + box->key_n]);
  box->buf.erase(box->buf.begin(), box->buf.begin() + box->expect);
  box->expect = static_cast<std::size_t>(n) + 16;
  box->phase = 2;
  box->header_done = true;
  return 1;
}

int TakeData(Box* box, std::vector<std::vector<std::uint8_t> >* pieces) {
  if (box->buf.size() < box->expect) {
    return 0;
  }
  std::vector<std::uint8_t> plain;
  if (!OpenBlock(&box->recv, &box->buf[0], box->expect, &plain)) {
    return -1;
  }
  box->buf.erase(box->buf.begin(), box->buf.begin() + box->expect);
  box->phase = 3;
  if (pieces != 0 && !plain.empty()) {
    pieces->push_back(plain);
  }
  return 1;
}

int TakeLen(Box* box) {
  if (box->buf.size() < 18) {
    return 0;
  }
  std::vector<std::uint8_t> plain;
  if (!OpenBlock(&box->recv, &box->buf[0], 18, &plain) || plain.size() != 2) {
    return -1;
  }
  const std::uint16_t n = ReadBe16(&plain[0]);
  box->buf.erase(box->buf.begin(), box->buf.begin() + 18);
  box->expect = static_cast<std::size_t>(n) + 16;
  box->phase = 4;
  return 1;
}

int Drain(Box* box, std::vector<std::vector<std::uint8_t> >* pieces) {
  if (box->buf.size() > kMaxRecvBuf) {
    return -1;
  }
  // Every step consumes bytes, so run until a chunk is incomplete: a cap here
  // left whole chunks parked in buf until the next read (which may never come).
  for (;;) {
    int rc = 0;
    if (box->phase == 0) {
      rc = TakeSalt(box);
    } else if (box->phase == 1) {
      rc = TakeFixed(box);
    } else if (box->phase == 2 || box->phase == 4) {
      rc = TakeData(box, pieces);
    } else if (box->phase == 3) {
      rc = TakeLen(box);
    } else {
      return -1;
    }
    if (rc <= 0) {
      return rc;
    }
  }
}

bool PushChunk(Box* box, const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  if (n > kMaxChunk) {
    return false;
  }
  std::uint8_t lenb[2];
  WriteBe16(lenb, static_cast<std::uint16_t>(n));
  out->clear();
  if (!SealBlock(&box->send, lenb, 2, out)) {
    return false;
  }
  return SealBlock(&box->send, data, n, out);
}

bool FillSs(const std::uint8_t* p, std::size_t n, SsAddr* addr) {
  if (p == 0 || addr == 0 || n < 1) {
    return false;
  }
  addr->domain.clear();
  addr->be_addr = 0;
  addr->port = 0;
  if (p[0] == 0x01) {
    if (n < 7) {
      return false;
    }
    std::memcpy(&addr->be_addr, p + 1, 4);
    addr->port = static_cast<std::uint16_t>((p[5] << 8) | p[6]);
    return true;
  }
  if (p[0] != 0x03 || n < 2) {
    return false;
  }
  const std::size_t len = p[1];
  if (n < 2 + len + 2) {
    return false;
  }
  addr->domain.assign(reinterpret_cast<const char*>(p + 2), len);
  const std::size_t at = 2 + len;
  addr->port = static_cast<std::uint16_t>((p[at] << 8) | p[at + 1]);
  return true;
}

bool ParseBody(const std::uint8_t* p, std::size_t n, const std::uint8_t expect_session[8], bool aes,
               std::vector<std::uint8_t>* payload, SsAddr* from) {
  const std::size_t off0 = aes ? 0 : 16;
  if (p == 0 || payload == 0 || n < off0 + 1 + 8 + 8 + 2) {
    return false;
  }
  if (p[off0] != 1 || !TimeOk(ReadBe64(p + off0 + 1))) {
    return false;
  }
  if (std::memcmp(p + off0 + 9, expect_session, 8) != 0) {
    return false;
  }
  std::size_t off = off0 + 1 + 8 + 8;
  const std::uint16_t pad = ReadBe16(p + off);
  off += 2;
  if (pad > 900 || n < off + pad) {
    return false;
  }
  off += pad;
  std::size_t used = 0;
  if (!SkipAddr(p + off, n - off, &used)) {
    return false;
  }
  if (from != 0 && !FillSs(p + off, used, from)) {
    return false;
  }
  off += used;
  payload->assign(p + off, p + n);
  return true;
}

bool SealUdp(UdpBox* box, const SsAddr& addr, const std::uint8_t* data, std::size_t n,
             std::vector<std::uint8_t>* out) {
  if (box == 0 || out == 0 || n > 2048) {
    return false;
  }
  std::vector<std::uint8_t> body;
  if (box->kind == kChacha) {
    body.insert(body.end(), box->session, box->session + 8);
    std::uint8_t id[8];
    WriteBe64(id, box->packet_id);
    body.insert(body.end(), id, id + 8);
  }
  body.push_back(0);
  std::uint8_t ts[8];
  WriteBe64(ts, NowSec());
  body.insert(body.end(), ts, ts + 8);
  body.push_back(0);
  body.push_back(0);
  if (!PutAddr(addr, &body)) {
    return false;
  }
  body.resize(body.size() - 2);
  if (n > 0 && data != 0) {
    body.insert(body.end(), data, data + n);
  }
  std::uint8_t sub[32];
  std::uint8_t header[16];
  std::memcpy(header, box->session, 8);
  WriteBe64(header + 8, box->packet_id);
  AeadIn job;
  job.seal = true;
  job.kind = box->kind == kChacha ? kChacha : box->kind;
  job.in = &body[0];
  job.in_n = body.size();
  std::vector<std::uint8_t> ct;
  if (box->kind == kChacha) {
    std::uint8_t nonce[24];
    if (!FillRand(nonce, 24)) {
      return false;
    }
    job.key = box->psk;
    job.key_n = box->key_n;
    job.nonce = nonce;
    job.nonce_n = 24;
    if (!Aead(job, &ct)) {
      return false;
    }
    out->assign(nonce, nonce + 24);
    out->insert(out->end(), ct.begin(), ct.end());
  } else {
    if (!Derive(box->psk, box->key_n, box->session, 8, sub)) {
      return false;
    }
    job.key = sub;
    job.key_n = box->key_n;
    job.nonce = header + 4;
    job.nonce_n = 12;
    if (!Aead(job, &ct) || !AesEcb(box->psk, box->key_n, header, header, true)) {
      return false;
    }
    out->assign(header, header + 16);
    out->insert(out->end(), ct.begin(), ct.end());
  }
  box->packet_id += 1;
  return true;
}

bool OpenUdp(const UdpBox& box, const std::uint8_t* data, std::size_t n,
             std::vector<std::uint8_t>* payload, SsAddr* from) {
  if (data == 0 || payload == 0) {
    return false;
  }
  if (box.kind == kChacha) {
    if (n < 24 + 16) {
      return false;
    }
    AeadIn job;
    job.seal = false;
    job.kind = kChacha;
    job.key = box.psk;
    job.key_n = box.key_n;
    job.nonce = data;
    job.nonce_n = 24;
    job.in = data + 24;
    job.in_n = n - 24;
    std::vector<std::uint8_t> plain;
    if (!Aead(job, &plain)) {
      return false;
    }
    return ParseBody(&plain[0], plain.size(), box.session, false, payload, from);
  }
  if (n < 16 + 16) {
    return false;
  }
  std::uint8_t header[16];
  if (!AesEcb(box.psk, box.key_n, data, header, false)) {
    return false;
  }
  std::uint8_t sub[32];
  if (!Derive(box.psk, box.key_n, header, 8, sub)) {
    return false;
  }
  AeadIn job;
  job.seal = false;
  job.kind = box.kind;
  job.key = sub;
  job.key_n = box.key_n;
  job.nonce = header + 4;
  job.nonce_n = 12;
  job.in = data + 16;
  job.in_n = n - 16;
  std::vector<std::uint8_t> plain;
  if (!Aead(job, &plain)) {
    return false;
  }
  return ParseBody(&plain[0], plain.size(), box.session, true, payload, from);
}

bool SameHex(const std::uint8_t* p, const char* hex) {
  for (int i = 0; i < 16; ++i) {
    const int hi = HexNibble(hex[i * 2]);
    const int lo = HexNibble(hex[i * 2 + 1]);
    if (p[i] != static_cast<std::uint8_t>((hi << 4) | lo)) {
      return false;
    }
  }
  return true;
}

bool HChaChaOk() {
  std::uint8_t key[32];
  for (int i = 0; i < 32; ++i) {
    key[i] = static_cast<std::uint8_t>(i);
  }
  const std::uint8_t nonce[16] = {0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a,
                                  0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59, 0x27};
  std::uint8_t out[32];
  if (!HChaCha(key, nonce, out)) {
    return false;
  }
  return SameHex(out, "82413b4227b27bfed30e42508a877d73") &&
         SameHex(out + 16, "a0f9e4d58a74a853c12ec41326d3ecdc");
}

bool TcpRound() {
  Box box;
  box.kind = kAes128;
  box.key_n = 16;
  std::uint8_t salt[16];
  for (int i = 0; i < 16; ++i) {
    salt[i] = static_cast<std::uint8_t>(i);
  }
  SsAddr addr;
  const std::uint8_t ip[4] = {1, 2, 3, 4};
  std::memcpy(&addr.be_addr, ip, 4);
  addr.port = 80;
  std::vector<std::uint8_t> req;
  if (!Handshake(&box, addr, NowSec(), salt, &req)) {
    return false;
  }
  Box server;
  server.kind = kAes128;
  server.key_n = 16;
  std::memcpy(server.psk, box.psk, 16);
  if (!Arm(&server.recv, kAes128, server.psk, 16, salt)) {
    return false;
  }
  std::vector<std::uint8_t> fixed;
  std::vector<std::uint8_t> body;
  if (!OpenBlock(&server.recv, &req[16], 27, &fixed) || fixed.size() != 11 || fixed[0] != 0) {
    return false;
  }
  const std::uint16_t blen = ReadBe16(&fixed[9]);
  if (!OpenBlock(&server.recv, &req[16 + 27], static_cast<std::size_t>(blen) + 16, &body)) {
    return false;
  }
  if (body.size() < 9 || body[0] != 1 || std::memcmp(&body[1], ip, 4) != 0) {
    return false;
  }
  // ATYP(1)+IPv4(4)+port(2)+padding_len(2); SIP022 forbids padding_len=0 with no payload.
  const std::uint16_t pad = ReadBe16(&body[7]);
  if (pad == 0 || body.size() != static_cast<std::size_t>(9 + pad)) {
    return false;
  }
  std::uint8_t server_salt[16];
  for (int i = 0; i < 16; ++i) {
    server_salt[i] = static_cast<std::uint8_t>(0x40 + i);
  }
  if (!Arm(&server.send, kAes128, server.psk, 16, server_salt)) {
    return false;
  }
  const char* ping = "ping";
  std::uint8_t head[11 + 16];
  head[0] = 1;
  WriteBe64(head + 1, NowSec());
  std::memcpy(head + 9, salt, 16);
  WriteBe16(head + 25, 4);
  std::vector<std::uint8_t> resp;
  resp.assign(server_salt, server_salt + 16);
  if (!SealBlock(&server.send, head, 27, &resp)) {
    return false;
  }
  if (!SealBlock(&server.send, reinterpret_cast<const std::uint8_t*>(ping), 4, &resp)) {
    return false;
  }
  box.buf = resp;
  std::vector<std::vector<std::uint8_t> > pieces;
  if (Drain(&box, &pieces) != 0 || !box.header_done || pieces.size() != 1 || pieces[0].size() != 4) {
    return false;
  }
  if (std::memcmp(&pieces[0][0], ping, 4) != 0) {
    return false;
  }
  // A 0xFFFF chunk (SIP022 max) then 40 tiny chunks, fed in two reads.
  std::vector<std::uint8_t> big(0xFFFF, 0x5a);
  std::vector<std::uint8_t> more;
  std::uint8_t len[2];
  WriteBe16(len, 0xFFFF);
  if (!SealBlock(&server.send, len, 2, &more) || !SealBlock(&server.send, &big[0], big.size(), &more)) {
    return false;
  }
  for (int i = 0; i < 40; ++i) {
    WriteBe16(len, 1);
    const std::uint8_t one = static_cast<std::uint8_t>(i);
    if (!SealBlock(&server.send, len, 2, &more) || !SealBlock(&server.send, &one, 1, &more)) {
      return false;
    }
  }
  pieces.clear();
  const std::size_t cut = 30000;
  box.buf.insert(box.buf.end(), more.begin(), more.begin() + cut);
  if (Drain(&box, &pieces) != 0 || !pieces.empty()) {
    return false;
  }
  box.buf.insert(box.buf.end(), more.begin() + cut, more.end());
  if (Drain(&box, &pieces) != 0 || pieces.size() != 41 || pieces[0] != big || !box.buf.empty()) {
    return false;
  }
  return pieces[40].size() == 1 && pieces[40][0] == 39;
}

bool UdpRound() {
  UdpBox box;
  box.kind = kAes128;
  box.key_n = 16;
  for (int i = 0; i < 8; ++i) {
    box.session[i] = static_cast<std::uint8_t>(0x10 + i);
  }
  SsAddr addr;
  const std::uint8_t ip[4] = {8, 8, 8, 8};
  std::memcpy(&addr.be_addr, ip, 4);
  addr.port = 53;
  const char* ping = "udp!";
  std::vector<std::uint8_t> pkt;
  if (!SealUdp(&box, addr, reinterpret_cast<const std::uint8_t*>(ping), 4, &pkt)) {
    return false;
  }
  std::uint8_t header[16];
  if (!AesEcb(box.psk, 16, &pkt[0], header, false)) {
    return false;
  }
  if (std::memcmp(header, box.session, 8) != 0 || ReadBe64(header + 8) != 0) {
    return false;
  }
  std::vector<std::uint8_t> body;
  body.push_back(1);
  std::uint8_t ts[8];
  WriteBe64(ts, NowSec());
  body.insert(body.end(), ts, ts + 8);
  body.insert(body.end(), box.session, box.session + 8);
  body.push_back(0);
  body.push_back(0);
  body.push_back(0x01);
  body.insert(body.end(), ip, ip + 4);
  body.push_back(0);
  body.push_back(53);
  body.insert(body.end(), ping, ping + 4);
  std::uint8_t sub[16];
  std::uint8_t sh[16];
  std::memset(sh, 0x22, 8);
  std::memset(sh + 8, 0, 8);
  if (!Derive(box.psk, 16, sh, 8, sub)) {
    return false;
  }
  AeadIn job;
  job.seal = true;
  job.kind = kAes128;
  job.key = sub;
  job.key_n = 16;
  job.nonce = sh + 4;
  job.nonce_n = 12;
  job.in = &body[0];
  job.in_n = body.size();
  std::vector<std::uint8_t> ct;
  std::uint8_t ech[16];
  if (!Aead(job, &ct) || !AesEcb(box.psk, 16, sh, ech, true)) {
    return false;
  }
  std::vector<std::uint8_t> wire(ech, ech + 16);
  wire.insert(wire.end(), ct.begin(), ct.end());
  std::vector<std::uint8_t> got;
  SsAddr got_addr;
  if (!OpenUdp(box, &wire[0], wire.size(), &got, &got_addr) || got.size() != 4) {
    return false;
  }
  if (got_addr.port != 53 || std::memcmp(&got_addr.be_addr, ip, 4) != 0 ||
      !got_addr.domain.empty()) {
    return false;
  }
  return std::memcmp(&got[0], ping, 4) == 0;
}

bool SelfCheck() {
  if (!crypto::Blake3SelfCheck() || !HChaChaOk()) {
    return false;
  }
  return TcpRound() && UdpRound();
}

bool Ready() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  state = 1;
  if (!SelfCheck()) {
    state = -1;
    std::cerr << "ss2022 self-check failed\n";
    return false;
  }
  return true;
}

}  // namespace

bool SsConfigOk(const std::string& method, const std::string& psk_b64) {
  int kind = 0;
  int key_n = 0;
  std::uint8_t psk[32];
  const bool ok = TakeKey(method, psk_b64, &kind, psk, &key_n);
  std::memset(psk, 0, sizeof(psk));
  return ok;
}

struct Ss2022::Impl {
  Box box;
};

Ss2022::Ss2022() : impl_(new (std::nothrow) Impl) {}

Ss2022::~Ss2022() { delete impl_; }

bool Ss2022::Start(const std::string& method, const std::string& psk_b64, const SsAddr& addr,
                   std::vector<std::uint8_t>* header) {
  if (impl_ == 0 || header == 0 || !Ready()) {
    return false;
  }
  if (!TakeKey(method, psk_b64, &impl_->box.kind, impl_->box.psk, &impl_->box.key_n)) {
    return false;
  }
  std::uint8_t salt[32];
  if (!FillRand(salt, impl_->box.key_n)) {
    return false;
  }
  return Handshake(&impl_->box, addr, NowSec(), salt, header);
}

int Ss2022::Feed(const std::uint8_t* data, std::size_t n,
                 std::vector<std::vector<std::uint8_t> >* pieces) {
  if (impl_ == 0) {
    return -1;
  }
  if (n > 0 && data != 0) {
    impl_->box.buf.insert(impl_->box.buf.end(), data, data + n);
  }
  return Drain(&impl_->box, pieces);
}

bool Ss2022::Seal(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  if (impl_ == 0 || out == 0 || data == 0 || n == 0) {
    return false;
  }
  return PushChunk(&impl_->box, data, n, out);
}

bool Ss2022::HeaderDone() const { return impl_ != 0 && impl_->box.header_done; }

struct SsUdp::Impl {
  UdpBox box;
  SsAddr peer;
};

SsUdp::SsUdp() : impl_(new (std::nothrow) Impl) {}

SsUdp::~SsUdp() { delete impl_; }

bool SsUdp::Init(const std::string& method, const std::string& psk_b64) {
  if (impl_ == 0 || !Ready()) {
    return false;
  }
  if (!TakeKey(method, psk_b64, &impl_->box.kind, impl_->box.psk, &impl_->box.key_n)) {
    return false;
  }
  impl_->box.packet_id = 0;
  return FillRand(impl_->box.session, 8);
}

bool SsUdp::Seal(const SsAddr& addr, const std::uint8_t* data, std::size_t n,
                 std::vector<std::uint8_t>* out) {
  if (impl_ == 0) {
    return false;
  }
  return SealUdp(&impl_->box, addr, data, n, out);
}

int SsUdp::Open(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* payload) {
  if (impl_ == 0 || payload == 0) {
    return -1;
  }
  SsAddr from;
  if (!OpenUdp(impl_->box, data, n, payload, &from)) {
    return -1;
  }
  impl_->peer = from;
  return 1;
}

const SsAddr& SsUdp::Peer() const {
  static const SsAddr kEmpty;
  if (impl_ == 0) {
    return kEmpty;
  }
  return impl_->peer;
}

namespace {

struct Boot {
  Boot() { Ready(); }
};

const outbound::AutoReg kSsReg("ss2022");
const Boot kSsBoot;

}  // namespace
}  // namespace protocol
}  // namespace pcli

#endif
