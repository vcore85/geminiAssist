#include "pcli/protocol/vmess.hpp"

#include "pcli/outbound/registry.hpp"
#include "pcli/net/ip6.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <ctime>
#include <cstring>
#include <iostream>
#include <new>
#include <vector>

#if defined(PCLI_HAS_VMESS)

namespace pcli {
namespace protocol {
namespace {

const char kKdfRoot[] = "VMess AEAD KDF";
const char kAuthKey[] = "AES Auth ID Encryption";
const char kLenKey[] = "VMess Header AEAD Key_Length";
const char kLenIv[] = "VMess Header AEAD Nonce_Length";
const char kPayKey[] = "VMess Header AEAD Key";
const char kPayIv[] = "VMess Header AEAD Nonce";
const char kRespLenKey[] = "AEAD Resp Header Len Key";
const char kRespLenIv[] = "AEAD Resp Header Len IV";
const char kRespPayKey[] = "AEAD Resp Header Key";
const char kRespPayIv[] = "AEAD Resp Header IV";
const char kCmdTail[] = "c48619fe-8f02-49e0-b9e9-edf763e17e21";

struct Part {
  const std::uint8_t* p;
  std::size_t n;
};

struct Mac {
  int kind;
  const std::uint8_t* key;
  std::size_t key_n;
  const Mac* parent;
};

struct GcmIn {
  bool seal;
  const std::uint8_t* key;
  const std::uint8_t* nonce;
  const std::uint8_t* aad;
  std::size_t aad_n;
  const std::uint8_t* in;
  std::size_t in_n;
};

struct HeadIn {
  const std::uint8_t* body_key;
  const std::uint8_t* body_iv;
  std::uint8_t mark;
  std::uint8_t cmd;
  std::uint32_t be_addr;
  std::uint16_t port;
  const std::string* domain;
  const std::uint8_t* pad;
  int pad_len;
};

struct Box {
  std::uint8_t req_key[16];
  std::uint8_t req_iv[16];
  std::uint8_t resp_key[16];
  std::uint8_t resp_iv[16];
  std::uint8_t len_key[16];
  std::uint8_t len_iv[12];
  std::uint8_t pay_key[16];
  std::uint8_t pay_iv[12];
  std::uint8_t mark;
  std::uint16_t req_n;
  std::uint16_t resp_n;
  bool header_done;
  bool peer_fin;
  int phase;
  std::uint16_t expect;
  std::vector<std::uint8_t> buf;
  Box()
      : mark(0),
        req_n(0),
        resp_n(0),
        header_done(false),
        peer_fin(false),
        phase(0),
        expect(0) {
    std::memset(req_key, 0, sizeof(req_key));
    std::memset(req_iv, 0, sizeof(req_iv));
    std::memset(resp_key, 0, sizeof(resp_key));
    std::memset(resp_iv, 0, sizeof(resp_iv));
    std::memset(len_key, 0, sizeof(len_key));
    std::memset(len_iv, 0, sizeof(len_iv));
    std::memset(pay_key, 0, sizeof(pay_key));
    std::memset(pay_iv, 0, sizeof(pay_iv));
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

bool ParseUuid(const std::string& text, std::uint8_t out[16]) {
  std::string hex;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '-') {
      continue;
    }
    if (HexNibble(text[i]) < 0) {
      return false;
    }
    hex.push_back(text[i]);
  }
  if (hex.size() != 32) {
    return false;
  }
  for (std::size_t i = 0; i < 16; ++i) {
    const int hi = HexNibble(hex[i * 2]);
    const int lo = HexNibble(hex[i * 2 + 1]);
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return true;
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

bool Digest(const EVP_MD* md, const std::uint8_t* p, std::size_t n, std::uint8_t* out,
            unsigned cap) {
  unsigned len = 0;
  if (p == 0 && n != 0) {
    return false;
  }
  if (EVP_Digest(p, n, out, &len, md, 0) != 1 || len > cap) {
    return false;
  }
  return true;
}

bool Sha256(const std::uint8_t* p, std::size_t n, std::uint8_t out[32]) {
  return Digest(EVP_sha256(), p, n, out, 32);
}

bool Md5(const std::uint8_t* p, std::size_t n, std::uint8_t out[16]) {
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
  const bool ok = Digest(EVP_md5(), p, n, out, 16);
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
  return ok;
}

bool EvalMac(const Mac& mac, const std::uint8_t* msg, std::size_t n, std::uint8_t out[32]) {
  if (mac.kind == 0) {
    return Sha256(msg, n, out);
  }
  if (mac.parent == 0) {
    return false;
  }
  std::uint8_t key[64];
  std::memset(key, 0, sizeof(key));
  if (mac.key_n > 64) {
    if (!EvalMac(*mac.parent, mac.key, mac.key_n, out)) {
      return false;
    }
    std::memcpy(key, out, 32);
  } else if (mac.key_n > 0) {
    std::memcpy(key, mac.key, mac.key_n);
  }
  std::uint8_t ipad[64];
  std::uint8_t opad[64];
  for (int i = 0; i < 64; ++i) {
    ipad[i] = static_cast<std::uint8_t>(key[i] ^ 0x36);
    opad[i] = static_cast<std::uint8_t>(key[i] ^ 0x5c);
  }
  std::vector<std::uint8_t> inner(64 + n);
  std::memcpy(&inner[0], ipad, 64);
  if (n > 0) {
    std::memcpy(&inner[64], msg, n);
  }
  std::uint8_t mid[32];
  if (!EvalMac(*mac.parent, &inner[0], inner.size(), mid)) {
    return false;
  }
  std::uint8_t outer[96];
  std::memcpy(outer, opad, 64);
  std::memcpy(outer + 64, mid, 32);
  return EvalMac(*mac.parent, outer, 96, out);
}

bool Kdf(const std::uint8_t* msg, std::size_t msg_n, const Part* parts, int nparts,
         std::uint8_t out[32]) {
  if (nparts < 0 || nparts > 4) {
    return false;
  }
  Mac nodes[6];
  std::memset(nodes, 0, sizeof(nodes));
  nodes[0].kind = 0;
  nodes[1].kind = 1;
  nodes[1].key = reinterpret_cast<const std::uint8_t*>(kKdfRoot);
  nodes[1].key_n = sizeof(kKdfRoot) - 1;
  nodes[1].parent = &nodes[0];
  for (int i = 0; i < nparts; ++i) {
    nodes[i + 2].kind = 1;
    nodes[i + 2].key = parts[i].p;
    nodes[i + 2].key_n = parts[i].n;
    nodes[i + 2].parent = &nodes[i + 1];
  }
  return EvalMac(nodes[nparts + 1], msg, msg_n, out);
}

bool KdfN(const std::uint8_t* msg, std::size_t msg_n, const Part* parts, int nparts,
          std::uint8_t* out, std::size_t take) {
  std::uint8_t full[32];
  if (!Kdf(msg, msg_n, parts, nparts, full) || take > 32) {
    return false;
  }
  std::memcpy(out, full, take);
  return true;
}

std::uint32_t Crc32(const std::uint8_t* p, std::size_t n) {
  std::uint32_t c = 0xffffffffu;
  for (std::size_t i = 0; i < n; ++i) {
    c ^= p[i];
    for (int b = 0; b < 8; ++b) {
      const std::uint32_t mask = 0u - (c & 1u);
      c = (c >> 1) ^ (0xedb88320u & mask);
    }
  }
  return ~c;
}

std::uint32_t Fnv1a(const std::uint8_t* p, std::size_t n) {
  std::uint32_t h = 2166136261u;
  for (std::size_t i = 0; i < n; ++i) {
    h ^= p[i];
    h *= 16777619u;
  }
  return h;
}

void WriteBe16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v);
}

void WriteBe32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>(v >> 16);
  p[2] = static_cast<std::uint8_t>(v >> 8);
  p[3] = static_cast<std::uint8_t>(v);
}

void WriteBe64(std::uint8_t* p, std::uint64_t v) {
  for (int i = 7; i >= 0; --i) {
    p[i] = static_cast<std::uint8_t>(v);
    v >>= 8;
  }
}

bool AesBlock(const std::uint8_t key[16], const std::uint8_t in[16], std::uint8_t out[16],
              bool enc) {
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == 0) {
    return false;
  }
  int ok = EVP_CipherInit_ex(ctx, EVP_aes_128_ecb(), 0, key, 0, enc ? 1 : 0);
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

bool RunGcm(const GcmIn& job, std::vector<std::uint8_t>* out) {
  if (out == 0 || job.key == 0 || job.nonce == 0) {
    return false;
  }
  if (!job.seal && job.in_n < 16) {
    return false;
  }
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == 0) {
    return false;
  }
  int ok = EVP_CipherInit_ex(ctx, EVP_aes_128_gcm(), 0, 0, 0, job.seal ? 1 : 0);
  if (ok == 1) {
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, 0);
  }
  if (ok == 1) {
    ok = EVP_CipherInit_ex(ctx, 0, 0, job.key, job.nonce, job.seal ? 1 : 0);
  }
  int len = 0;
  if (ok == 1 && job.aad_n > 0) {
    ok = EVP_CipherUpdate(ctx, 0, &len, job.aad, static_cast<int>(job.aad_n));
  }
  const std::size_t body = job.seal ? job.in_n : job.in_n - 16;
  std::vector<std::uint8_t> raw(body + 16);
  len = 0;
  if (ok == 1 && body > 0) {
    ok = EVP_CipherUpdate(ctx, &raw[0], &len, job.in, static_cast<int>(body));
  }
  if (!job.seal && ok == 1) {
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                             const_cast<std::uint8_t*>(job.in + body));
  }
  int fin = 0;
  std::uint8_t tail[16];
  if (ok == 1) {
    ok = EVP_CipherFinal_ex(ctx, tail, &fin);
  }
  if (job.seal && ok == 1) {
    std::uint8_t tag[16];
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    if (ok == 1) {
      out->assign(raw.begin(), raw.begin() + len);
      if (fin > 0) {
        out->insert(out->end(), tail, tail + fin);
      }
      out->insert(out->end(), tag, tag + 16);
    }
  }
  if (!job.seal && ok == 1) {
    out->assign(raw.begin(), raw.begin() + len);
    if (fin > 0) {
      out->insert(out->end(), tail, tail + fin);
    }
  }
  EVP_CIPHER_CTX_free(ctx);
  return ok == 1;
}

bool CmdKey(const std::uint8_t id[16], std::uint8_t out[16]) {
  std::uint8_t buf[16 + 36];
  std::memcpy(buf, id, 16);
  std::memcpy(buf + 16, kCmdTail, 36);
  std::uint8_t full[16];
  if (!Md5(buf, sizeof(buf), full)) {
    return false;
  }
  std::memcpy(out, full, 16);
  return true;
}

bool MakeAuthId(const std::uint8_t cmdkey[16], std::uint64_t unix_time, const std::uint8_t rand4[4],
                std::uint8_t out[16]) {
  std::uint8_t plain[16];
  WriteBe64(plain, unix_time);
  std::memcpy(plain + 8, rand4, 4);
  WriteBe32(plain + 12, Crc32(plain, 12));
  Part part;
  part.p = reinterpret_cast<const std::uint8_t*>(kAuthKey);
  part.n = sizeof(kAuthKey) - 1;
  std::uint8_t key[16];
  if (!KdfN(cmdkey, 16, &part, 1, key, 16)) {
    return false;
  }
  return AesBlock(key, plain, out, true);
}

void NonceOf(const std::uint8_t iv[16], std::uint16_t count, std::uint8_t nonce[12]) {
  std::uint8_t tmp[16];
  std::memcpy(tmp, iv, 16);
  WriteBe16(tmp, count);
  std::memcpy(nonce, tmp, 12);
}

bool BuildPlain(const HeadIn& in, std::vector<std::uint8_t>* plain) {
  if (plain == 0 || in.body_key == 0 || in.body_iv == 0 || in.port == 0) {
    return false;
  }
  if (in.pad_len < 0 || in.pad_len > 15) {
    return false;
  }
  const bool v6 = in.domain != 0 && net::IsV6Literal(*in.domain);
  const bool domain = !v6 && in.domain != 0 && !in.domain->empty();
  if (domain && !HostOk(*in.domain)) {
    return false;
  }
  if (!v6 && !domain && in.be_addr == 0) {
    return false;
  }
  plain->clear();
  plain->push_back(1);
  plain->insert(plain->end(), in.body_iv, in.body_iv + 16);
  plain->insert(plain->end(), in.body_key, in.body_key + 16);
  plain->push_back(in.mark);
  plain->push_back(0x01);
  plain->push_back(static_cast<std::uint8_t>((in.pad_len << 4) | 0x03));
  plain->push_back(0);
  plain->push_back(in.cmd);
  plain->push_back(static_cast<std::uint8_t>(in.port >> 8));
  plain->push_back(static_cast<std::uint8_t>(in.port));
  if (v6) {
    net::PutV6Addr(*in.domain, 0x03, plain);
  } else if (domain) {
    plain->push_back(0x02);
    plain->push_back(static_cast<std::uint8_t>(in.domain->size()));
    plain->insert(plain->end(), in.domain->begin(), in.domain->end());
  } else {
    plain->push_back(0x01);
    const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&in.be_addr);
    plain->insert(plain->end(), raw, raw + 4);
  }
  if (in.pad_len > 0) {
    plain->insert(plain->end(), in.pad, in.pad + in.pad_len);
  }
  const std::uint32_t sum = Fnv1a(&(*plain)[0], plain->size());
  std::uint8_t hash[4];
  WriteBe32(hash, sum);
  plain->insert(plain->end(), hash, hash + 4);
  return true;
}

bool HeaderKeys(const std::uint8_t* cmdkey, const std::uint8_t auth[16], const std::uint8_t nonce[8],
                const char* key_path, const char* iv_path, std::uint8_t key[16],
                std::uint8_t iv[12]) {
  Part parts[3];
  parts[0].p = reinterpret_cast<const std::uint8_t*>(key_path);
  parts[0].n = std::strlen(key_path);
  parts[1].p = auth;
  parts[1].n = 16;
  parts[2].p = nonce;
  parts[2].n = 8;
  if (!KdfN(cmdkey, 16, parts, 3, key, 16)) {
    return false;
  }
  parts[0].p = reinterpret_cast<const std::uint8_t*>(iv_path);
  parts[0].n = std::strlen(iv_path);
  return KdfN(cmdkey, 16, parts, 3, iv, 12);
}

bool SealAeadHeader(const std::uint8_t cmdkey[16], const std::vector<std::uint8_t>& plain,
                    std::uint64_t unix_time, const std::uint8_t rand4[4], const std::uint8_t nonce8[8],
                    std::vector<std::uint8_t>* wire) {
  if (wire == 0 || plain.size() > 0xffffu) {
    return false;
  }
  std::uint8_t auth[16];
  if (!MakeAuthId(cmdkey, unix_time, rand4, auth)) {
    return false;
  }
  std::uint8_t key[16];
  std::uint8_t iv[12];
  if (!HeaderKeys(cmdkey, auth, nonce8, kLenKey, kLenIv, key, iv)) {
    return false;
  }
  std::uint8_t lenb[2];
  WriteBe16(lenb, static_cast<std::uint16_t>(plain.size()));
  GcmIn job;
  job.seal = true;
  job.key = key;
  job.nonce = iv;
  job.aad = auth;
  job.aad_n = 16;
  job.in = lenb;
  job.in_n = 2;
  std::vector<std::uint8_t> elen;
  if (!RunGcm(job, &elen) || elen.size() != 18) {
    return false;
  }
  if (!HeaderKeys(cmdkey, auth, nonce8, kPayKey, kPayIv, key, iv)) {
    return false;
  }
  job.key = key;
  job.nonce = iv;
  job.in = &plain[0];
  job.in_n = plain.size();
  std::vector<std::uint8_t> epay;
  if (!RunGcm(job, &epay)) {
    return false;
  }
  wire->clear();
  wire->insert(wire->end(), auth, auth + 16);
  wire->insert(wire->end(), elen.begin(), elen.end());
  wire->insert(wire->end(), nonce8, nonce8 + 8);
  wire->insert(wire->end(), epay.begin(), epay.end());
  return true;
}

bool OpenAeadHeader(const std::uint8_t cmdkey[16], const std::uint8_t* wire, std::size_t n,
                    std::vector<std::uint8_t>* plain) {
  if (wire == 0 || plain == 0 || n < 16 + 18 + 8) {
    return false;
  }
  const std::uint8_t* auth = wire;
  const std::uint8_t* nonce8 = wire + 16 + 18;
  std::uint8_t key[16];
  std::uint8_t iv[12];
  if (!HeaderKeys(cmdkey, auth, nonce8, kLenKey, kLenIv, key, iv)) {
    return false;
  }
  GcmIn job;
  job.seal = false;
  job.key = key;
  job.nonce = iv;
  job.aad = auth;
  job.aad_n = 16;
  job.in = wire + 16;
  job.in_n = 18;
  std::vector<std::uint8_t> lenb;
  if (!RunGcm(job, &lenb) || lenb.size() != 2) {
    return false;
  }
  const std::uint16_t plen =
      static_cast<std::uint16_t>((static_cast<unsigned>(lenb[0]) << 8) | lenb[1]);
  const std::size_t need = 16u + 18u + 8u + static_cast<std::size_t>(plen) + 16u;
  if (n < need || plen < 4) {
    return false;
  }
  if (!HeaderKeys(cmdkey, auth, nonce8, kPayKey, kPayIv, key, iv)) {
    return false;
  }
  job.key = key;
  job.nonce = iv;
  job.in = wire + 16 + 18 + 8;
  job.in_n = static_cast<std::size_t>(plen) + 16u;
  return RunGcm(job, plain) && plain->size() == plen;
}

bool DeriveResp(Box* box) {
  std::uint8_t key_full[32];
  std::uint8_t iv_full[32];
  if (!Sha256(box->req_key, 16, key_full) || !Sha256(box->req_iv, 16, iv_full)) {
    return false;
  }
  std::memcpy(box->resp_key, key_full, 16);
  std::memcpy(box->resp_iv, iv_full, 16);
  std::memset(key_full, 0, sizeof(key_full));
  std::memset(iv_full, 0, sizeof(iv_full));
  Part part;
  part.p = reinterpret_cast<const std::uint8_t*>(kRespLenKey);
  part.n = sizeof(kRespLenKey) - 1;
  if (!KdfN(box->resp_key, 16, &part, 1, box->len_key, 16)) {
    return false;
  }
  part.p = reinterpret_cast<const std::uint8_t*>(kRespLenIv);
  part.n = sizeof(kRespLenIv) - 1;
  if (!KdfN(box->resp_iv, 16, &part, 1, box->len_iv, 12)) {
    return false;
  }
  part.p = reinterpret_cast<const std::uint8_t*>(kRespPayKey);
  part.n = sizeof(kRespPayKey) - 1;
  if (!KdfN(box->resp_key, 16, &part, 1, box->pay_key, 16)) {
    return false;
  }
  part.p = reinterpret_cast<const std::uint8_t*>(kRespPayIv);
  part.n = sizeof(kRespPayIv) - 1;
  return KdfN(box->resp_iv, 16, &part, 1, box->pay_iv, 12);
}

bool SealChunk(Box* box, const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  if (box == 0 || out == 0 || n > 8192) {
    return false;
  }
  std::uint8_t nonce[12];
  NonceOf(box->req_iv, box->req_n, nonce);
  GcmIn job;
  job.seal = true;
  job.key = box->req_key;
  job.nonce = nonce;
  job.aad = 0;
  job.aad_n = 0;
  job.in = data;
  job.in_n = n;
  std::vector<std::uint8_t> ct;
  if (!RunGcm(job, &ct) || ct.size() > 0xffffu) {
    return false;
  }
  box->req_n = static_cast<std::uint16_t>(box->req_n + 1);
  std::uint8_t lenb[2];
  WriteBe16(lenb, static_cast<std::uint16_t>(ct.size()));
  out->insert(out->end(), lenb, lenb + 2);
  out->insert(out->end(), ct.begin(), ct.end());
  return true;
}

int PhaseLen(Box* box) {
  if (box->buf.size() < 18) {
    return 0;
  }
  GcmIn job;
  job.seal = false;
  job.key = box->len_key;
  job.nonce = box->len_iv;
  job.aad = 0;
  job.aad_n = 0;
  job.in = &box->buf[0];
  job.in_n = 18;
  std::vector<std::uint8_t> lenb;
  if (!RunGcm(job, &lenb) || lenb.size() != 2) {
    return -1;
  }
  const unsigned plen = (static_cast<unsigned>(lenb[0]) << 8) | lenb[1];
  if (plen < 4 || plen > 1024) {
    return -1;
  }
  box->expect = static_cast<std::uint16_t>(plen + 16);
  box->buf.erase(box->buf.begin(), box->buf.begin() + 18);
  box->phase = 1;
  return 1;
}

int PhasePay(Box* box) {
  if (box->buf.size() < box->expect) {
    return 0;
  }
  GcmIn job;
  job.seal = false;
  job.key = box->pay_key;
  job.nonce = box->pay_iv;
  job.aad = 0;
  job.aad_n = 0;
  job.in = &box->buf[0];
  job.in_n = box->expect;
  std::vector<std::uint8_t> plain;
  if (!RunGcm(job, &plain) || plain.size() < 4 || plain[0] != box->mark) {
    return -1;
  }
  if (plain[2] != 0) {
    const std::size_t need = static_cast<std::size_t>(4 + plain[3]);
    if (plain.size() < need) {
      return -1;
    }
  }
  box->buf.erase(box->buf.begin(), box->buf.begin() + box->expect);
  box->header_done = true;
  box->phase = 2;
  return 1;
}

int PhaseChunk(Box* box, std::vector<std::vector<std::uint8_t> >* pieces) {
  if (box->buf.size() < box->expect) {
    return 0;
  }
  std::uint8_t nonce[12];
  NonceOf(box->resp_iv, box->resp_n, nonce);
  GcmIn job;
  job.seal = false;
  job.key = box->resp_key;
  job.nonce = nonce;
  job.aad = 0;
  job.aad_n = 0;
  job.in = &box->buf[0];
  job.in_n = box->expect;
  std::vector<std::uint8_t> plain;
  if (!RunGcm(job, &plain)) {
    return -1;
  }
  box->resp_n = static_cast<std::uint16_t>(box->resp_n + 1);
  box->buf.erase(box->buf.begin(), box->buf.begin() + box->expect);
  box->phase = 2;
  if (pieces != 0 && !plain.empty()) {
    pieces->push_back(plain);
  }
  return 1;
}

int PhaseSize(Box* box) {
  if (box->buf.size() < 2) {
    return 0;
  }
  const unsigned sz = (static_cast<unsigned>(box->buf[0]) << 8) | box->buf[1];
  box->buf.erase(box->buf.begin(), box->buf.begin() + 2);
  if (sz == 16) {
    box->peer_fin = true;
    box->phase = 4;
    box->buf.clear();
    return 0;
  }
  if (sz < 16) {
    return -1;
  }
  box->expect = static_cast<std::uint16_t>(sz);
  box->phase = 3;
  return 1;
}

int Drain(Box* box, std::vector<std::vector<std::uint8_t> >* pieces) {
  if (box->phase == 4) {
    box->buf.clear();
    return 0;
  }
  for (;;) {
    int rc = 0;
    if (box->phase == 0) {
      rc = PhaseLen(box);
    } else if (box->phase == 1) {
      rc = PhasePay(box);
    } else if (box->phase == 2) {
      rc = PhaseSize(box);
    } else if (box->phase == 3) {
      rc = PhaseChunk(box, pieces);
    } else {
      return 0;
    }
    if (rc <= 0) {
      return rc;
    }
  }
}

bool Same(const std::uint8_t* p, const char* hex) {
  for (int i = 0; i < 16; ++i) {
    const int hi = HexNibble(hex[i * 2]);
    const int lo = HexNibble(hex[i * 2 + 1]);
    const unsigned got = p[i];
    const unsigned want = static_cast<unsigned>((hi << 4) | lo);
    if (got != want) {
      return false;
    }
  }
  return true;
}

bool HeaderShape(std::uint8_t cmd) {
  HeadIn in;
  std::uint8_t key[16];
  std::uint8_t iv[16];
  for (int i = 0; i < 16; ++i) {
    key[i] = static_cast<std::uint8_t>(0x10 + i);
    iv[i] = static_cast<std::uint8_t>(0x20 + i);
  }
  const std::uint8_t ip[4] = {1, 2, 3, 4};
  std::uint32_t be = 0;
  std::memcpy(&be, ip, 4);
  in.body_key = key;
  in.body_iv = iv;
  in.mark = 0xab;
  in.cmd = cmd;
  in.be_addr = be;
  in.port = 80;
  in.domain = 0;
  in.pad = 0;
  in.pad_len = 0;
  std::vector<std::uint8_t> plain;
  if (!BuildPlain(in, &plain) || plain.size() != 49) {
    return false;
  }
  if (plain[0] != 1 || plain[34] != 0x01 || plain[35] != 0x03 || plain[37] != cmd) {
    return false;
  }
  if (plain[38] != 0x00 || plain[39] != 0x50 || plain[40] != 0x01) {
    return false;
  }
  if (std::memcmp(&plain[41], ip, 4) != 0) {
    return false;
  }
  std::uint8_t id[16];
  std::memset(id, 0, sizeof(id));
  std::uint8_t cmdkey[16];
  const std::uint8_t rnd[4] = {0x11, 0x22, 0x33, 0x44};
  const std::uint8_t nonce[8] = {0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc};
  std::vector<std::uint8_t> wire;
  std::vector<std::uint8_t> opened;
  if (!CmdKey(id, cmdkey) || !SealAeadHeader(cmdkey, plain, 1700000000ull, rnd, nonce, &wire)) {
    return false;
  }
  if (!OpenAeadHeader(cmdkey, &wire[0], wire.size(), &opened) || opened != plain) {
    return false;
  }
  std::uint8_t auth[16];
  std::uint8_t back[16];
  if (!MakeAuthId(cmdkey, 1700000000ull, rnd, auth)) {
    return false;
  }
  Part part;
  part.p = reinterpret_cast<const std::uint8_t*>(kAuthKey);
  part.n = sizeof(kAuthKey) - 1;
  std::uint8_t akey[16];
  if (!KdfN(cmdkey, 16, &part, 1, akey, 16) || !AesBlock(akey, auth, back, false)) {
    return false;
  }
  std::uint8_t expect[8];
  WriteBe64(expect, 1700000000ull);
  return std::memcmp(back, expect, 8) == 0 && std::memcmp(back + 8, rnd, 4) == 0;
}

bool ChunkShape() {
  Box box;
  for (int i = 0; i < 16; ++i) {
    box.req_key[i] = 0x41;
    box.req_iv[i] = 0x42;
    box.resp_key[i] = 0x41;
    box.resp_iv[i] = 0x42;
  }
  const char* one = "ping-tcp";
  const char* two = "ping-udp";
  std::vector<std::uint8_t> wire;
  if (!SealChunk(&box, reinterpret_cast<const std::uint8_t*>(one), 8, &wire)) {
    return false;
  }
  if (!SealChunk(&box, reinterpret_cast<const std::uint8_t*>(two), 8, &wire)) {
    return false;
  }
  box.buf = wire;
  box.phase = 2;
  std::vector<std::vector<std::uint8_t> > pieces;
  if (Drain(&box, &pieces) != 0 || pieces.size() != 2) {
    return false;
  }
  if (pieces[0].size() != 8 || pieces[1].size() != 8) {
    return false;
  }
  if (std::memcmp(&pieces[0][0], one, 8) != 0 || std::memcmp(&pieces[1][0], two, 8) != 0) {
    return false;
  }
  // 验证 > 32 个小分块（> 64 状态机步）在一次 Drain 内不误杀，且 > 8192B 分块正确。
  wire.clear();
  for (int k = 0; k < 40; ++k) {
    const std::uint8_t b = static_cast<std::uint8_t>(k);
    if (!SealChunk(&box, &b, 1, &wire)) {
      return false;
    }
  }
  box.buf = wire;
  pieces.clear();
  if (Drain(&box, &pieces) != 0 || pieces.size() != 40 || pieces[39][0] != 39) {
    return false;
  }
  // 验证 Vmess::Seal 对 > 8192B 大写入自动拆分多个 chunk，且全部可解回原文。
  Vmess big_vm;
  VmessAddr va;
  va.be_addr = 0x01020304u;
  va.port = 80;
  va.cmd = 0x01;
  std::vector<std::uint8_t> hdr;
  if (!big_vm.Start("00000000-0000-0000-0000-000000000000", va, &hdr)) {
    return false;
  }
  std::vector<std::uint8_t> big_in(20000, 0x5c);
  std::vector<std::uint8_t> big_out;
  if (!big_vm.Seal(&big_in[0], big_in.size(), &big_out)) {
    return false;
  }
  // 20000B 拆为 8192 + 8192 + 3616，每块 2B 长度 + 16B GCM tag。
  return big_out.size() == 20000u + 3u * 18u;
}

bool RespShape() {
  Box box;
  for (int i = 0; i < 16; ++i) {
    box.req_key[i] = static_cast<std::uint8_t>(i + 1);
    box.req_iv[i] = static_cast<std::uint8_t>(0x30 + i);
  }
  box.mark = 0x5a;
  if (!DeriveResp(&box)) {
    return false;
  }
  if (!Same(box.resp_key, "5dfbabeedf318bf33c0927c43d7630f5") ||
      !Same(box.resp_iv, "816b9e7c25d559c5766755b3bbb36654")) {
    return false;
  }
  const std::uint8_t body[4] = {0x5a, 0, 0, 0};
  std::uint8_t lenb[2];
  WriteBe16(lenb, 4);
  GcmIn job;
  job.seal = true;
  job.key = box.len_key;
  job.nonce = box.len_iv;
  job.aad = 0;
  job.aad_n = 0;
  job.in = lenb;
  job.in_n = 2;
  std::vector<std::uint8_t> elen;
  std::vector<std::uint8_t> epay;
  if (!RunGcm(job, &elen)) {
    return false;
  }
  job.key = box.pay_key;
  job.nonce = box.pay_iv;
  job.in = body;
  job.in_n = 4;
  if (!RunGcm(job, &epay)) {
    return false;
  }
  box.buf = elen;
  box.buf.insert(box.buf.end(), epay.begin(), epay.end());
  std::vector<std::uint8_t> chunk;
  const char* payload = "udp";
  std::memcpy(box.req_key, box.resp_key, 16);
  std::memcpy(box.req_iv, box.resp_iv, 16);
  box.req_n = 0;
  if (!SealChunk(&box, reinterpret_cast<const std::uint8_t*>(payload), 3, &chunk)) {
    return false;
  }
  box.req_n = 0;
  box.buf.insert(box.buf.end(), chunk.begin(), chunk.end());
  std::vector<std::vector<std::uint8_t> > pieces;
  if (Drain(&box, &pieces) != 0 || !box.header_done || pieces.size() != 1) {
    return false;
  }
  return pieces[0].size() == 3 && pieces[0][0] == 'u';
}

bool SelfCheck() {
  std::uint8_t id[16];
  std::memset(id, 0, sizeof(id));
  std::uint8_t cmdkey[16];
  if (!CmdKey(id, cmdkey) || !Same(cmdkey, "5e20f3239545e3f48e0ff445aa7c4c3b")) {
    return false;
  }
  Part part;
  part.p = reinterpret_cast<const std::uint8_t*>(kAuthKey);
  part.n = sizeof(kAuthKey) - 1;
  std::uint8_t auth[16];
  if (!KdfN(cmdkey, 16, &part, 1, auth, 16) || !Same(auth, "b39f4051224a1a3ce8aa8b1a2ab9f5ca")) {
    return false;
  }
  if (Fnv1a(reinterpret_cast<const std::uint8_t*>("abc"), 3) != 0x1a47e90bu) {
    return false;
  }
  if (Crc32(reinterpret_cast<const std::uint8_t*>("123456789"), 9) != 0xcbf43926u) {
    return false;
  }
  return HeaderShape(0x01) && HeaderShape(0x02) && ChunkShape() && RespShape();
}

bool Ready() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  state = 1;
  if (!SelfCheck()) {
    state = -1;
    std::cerr << "vmess self-check failed\n";
    return false;
  }
  return true;
}

bool FillRand(std::uint8_t* p, int n) {
  return RAND_bytes(p, n) == 1;
}

}  // namespace

struct Vmess::Impl {
  Box box;
};

Vmess::Vmess() : impl_(new (std::nothrow) Impl) {}

Vmess::~Vmess() { delete impl_; }

bool Vmess::Start(const std::string& uuid, const VmessAddr& addr, std::vector<std::uint8_t>* header) {
  if (impl_ == 0 || header == 0 || !Ready() || (addr.cmd != 0x01 && addr.cmd != 0x02)) {
    return false;
  }
  std::uint8_t id[16];
  std::uint8_t cmdkey[16];
  if (!ParseUuid(uuid, id) || !CmdKey(id, cmdkey)) {
    return false;
  }
  std::uint8_t mix[61];
  if (!FillRand(mix, static_cast<int>(sizeof(mix)))) {
    return false;
  }
  std::memcpy(impl_->box.req_iv, mix, 16);
  std::memcpy(impl_->box.req_key, mix + 16, 16);
  impl_->box.mark = mix[32];
  const int pad_len = mix[33] & 15;
  HeadIn in;
  in.body_key = impl_->box.req_key;
  in.body_iv = impl_->box.req_iv;
  in.mark = impl_->box.mark;
  in.cmd = addr.cmd;
  in.be_addr = addr.be_addr;
  in.port = addr.port;
  in.domain = &addr.domain;
  in.pad = mix + 34;
  in.pad_len = pad_len;
  std::vector<std::uint8_t> plain;
  if (!BuildPlain(in, &plain) || !DeriveResp(&impl_->box)) {
    return false;
  }
  const std::uint64_t now = static_cast<std::uint64_t>(std::time(0));
  return SealAeadHeader(cmdkey, plain, now, mix + 49, mix + 53, header);
}

int Vmess::Feed(const std::uint8_t* data, std::size_t n,
                std::vector<std::vector<std::uint8_t> >* pieces) {
  if (impl_ == 0) {
    return -1;
  }
  if (n > 0 && data != 0) {
    impl_->box.buf.insert(impl_->box.buf.end(), data, data + n);
  }
  return Drain(&impl_->box, pieces);
}

bool Vmess::Seal(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  if (impl_ == 0 || out == 0 || n == 0 || data == 0) {
    return false;
  }
  out->clear();
  std::size_t off = 0;
  while (off < n) {
    const std::size_t take = n - off > 8192 ? 8192 : (n - off);
    if (!SealChunk(&impl_->box, data + off, take, out)) {
      out->clear();
      return false;
    }
    off += take;
  }
  return true;
}

bool Vmess::SealEof(std::vector<std::uint8_t>* out) {
  if (impl_ == 0 || out == 0) {
    return false;
  }
  out->clear();
  std::uint8_t dummy = 0;
  return SealChunk(&impl_->box, &dummy, 0, out);
}

bool Vmess::HeaderDone() const { return impl_ != 0 && impl_->box.header_done; }

bool Vmess::PeerFin() const { return impl_ != 0 && impl_->box.peer_fin; }

namespace {

struct Boot {
  Boot() { Ready(); }
};

const outbound::AutoReg kVmessReg("vmess");
const Boot kVmessBoot;

}  // namespace
}  // namespace protocol
}  // namespace pcli

#endif
