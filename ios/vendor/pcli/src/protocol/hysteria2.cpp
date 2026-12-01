#include "pcli/protocol/hysteria2.hpp"

#include "pcli/outbound/registry.hpp"

#include "pcli/crypto/blake2b.hpp"

#include <openssl/rand.h>

#include <cstring>
#include <iostream>

namespace pcli {
namespace protocol {
namespace {

const int kAuthPad = 256;
const int kTcpPad = 64;
const char kAlphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

void FillPad(std::string* pad, int n) {
  pad->assign(static_cast<std::size_t>(n), 'a');
  unsigned char rnd[512];
  const int take = n > 512 ? 512 : n;
  if (RAND_bytes(rnd, take) != 1) {
    return;
  }
  for (int i = 0; i < take; ++i) {
    (*pad)[static_cast<std::size_t>(i)] = kAlphabet[rnd[i] % 62];
  }
}

bool PadOk(const std::string& s, int n) {
  if (static_cast<int>(s.size()) != n) {
    return false;
  }
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (std::strchr(kAlphabet, s[i]) == 0) {
      return false;
    }
  }
  return true;
}

bool FindHdr(const std::vector<Hy2Hdr>& hdrs, const char* name, std::string* value) {
  for (std::size_t i = 0; i < hdrs.size(); ++i) {
    if (hdrs[i].name == name) {
      *value = hdrs[i].value;
      return true;
    }
  }
  return false;
}

bool VarintOk() {
  std::vector<std::uint8_t> b;
  if (!Hy2PutVarint(&b, 0x401) || b.size() != 2 || b[0] != 0x44 || b[1] != 0x01) {
    return false;
  }
  std::size_t i = 0;
  std::uint64_t v = 0;
  if (!Hy2TakeVarint(&b[0], b.size(), &i, &v) || v != 0x401 || i != 2) {
    return false;
  }
  b.clear();
  if (!Hy2PutVarint(&b, 63) || b.size() != 1 || b[0] != 63) {
    return false;
  }
  return true;
}

bool AuthOk() {
  std::vector<Hy2Hdr> hdrs;
  if (!Hy2AuthHeaders("example-password", "0", &hdrs)) {
    return false;
  }
  if (hdrs.size() < 4 || hdrs[0].name != ":method" || hdrs[1].name != ":scheme" ||
      hdrs[2].name != ":authority" || hdrs[3].name != ":path") {
    return false;
  }
  std::string v;
  if (!FindHdr(hdrs, ":method", &v) || v != "POST") {
    return false;
  }
  if (!FindHdr(hdrs, ":scheme", &v) || v != "https") {
    return false;
  }
  if (!FindHdr(hdrs, ":authority", &v) || v != "hysteria") {
    return false;
  }
  if (!FindHdr(hdrs, ":path", &v) || v != "/auth") {
    return false;
  }
  if (!FindHdr(hdrs, "hysteria-auth", &v) || v != "example-password") {
    return false;
  }
  if (!FindHdr(hdrs, "hysteria-cc-rx", &v) || v != "0") {
    return false;
  }
  std::vector<Hy2Hdr> rated;
  if (!Hy2AuthHeaders("example-password", "12500000", &rated) ||
      !FindHdr(rated, "hysteria-cc-rx", &v) || v != "12500000") {
    return false;
  }
  return FindHdr(hdrs, "hysteria-padding", &v) && PadOk(v, kAuthPad);
}

bool TcpOk() {
  std::vector<std::uint8_t> req;
  if (!Hy2EncodeTcpRequest("1.1.1.1:80", &req) || req.size() < 4) {
    return false;
  }
  std::size_t i = 0;
  std::uint64_t t = 0;
  std::uint64_t alen = 0;
  if (!Hy2TakeVarint(&req[0], req.size(), &i, &t) || t != 0x401) {
    return false;
  }
  if (!Hy2TakeVarint(&req[0], req.size(), &i, &alen) || alen != 10) {
    return false;
  }
  if (i + 10 > req.size()) {
    return false;
  }
  const std::string addr(reinterpret_cast<const char*>(&req[i]), 10);
  if (addr != "1.1.1.1:80") {
    return false;
  }
  std::string decoded;
  std::size_t used = 0;
  if (Hy2DecodeTcpRequest(&req[0], req.size(), &decoded, &used) != 1 || decoded != "1.1.1.1:80" ||
      used != req.size()) {
    return false;
  }
  std::vector<std::uint8_t> ureq;
  if (!Hy2EncodeUdpStreamRequest("8.8.8.8:443", &ureq) || ureq.size() < 4) {
    return false;
  }
  std::uint64_t ucmd = 0;
  std::string uaddr;
  std::size_t uused = 0;
  if (Hy2DecodeStreamRequest(&ureq[0], ureq.size(), &ucmd, &uaddr, &uused) != 1 ||
      ucmd != kHy2CmdUdpStream || uaddr != "8.8.8.8:443" || uused != ureq.size()) {
    return false;
  }
  std::vector<std::uint8_t> ok_resp;
  if (!Hy2EncodeTcpResponse(0, &ok_resp) || ok_resp.empty() || ok_resp[0] != 0) {
    return false;
  }
  std::vector<std::uint8_t> resp;
  resp.push_back(0);
  Hy2PutVarint(&resp, 2);
  resp.push_back('o');
  resp.push_back('k');
  Hy2PutVarint(&resp, 2);
  resp.push_back('a');
  resp.push_back('a');
  Hy2TcpResp parsed;
  if (Hy2DecodeTcpResponse(&resp[0], resp.size() - 1, &parsed) != 0) {
    return false;
  }
  if (Hy2DecodeTcpResponse(&resp[0], resp.size(), &parsed) != 1 || parsed.status != 0) {
    return false;
  }
  resp[0] = 1;
  if (Hy2DecodeTcpResponse(&resp[0], resp.size(), &parsed) != -1) {
    return false;
  }
  return true;
}

bool UdpOk() {
  Hy2Udp msg;
  msg.sid = 7;
  msg.pid = 9;
  msg.frag = 0;
  msg.count = 1;
  msg.addr = "8.8.8.8:53";
  msg.data.push_back(0x11);
  msg.data.push_back(0x22);
  std::vector<std::uint8_t> raw;
  if (!Hy2EncodeUdp(msg, &raw)) {
    return false;
  }
  Hy2Udp back;
  if (!Hy2DecodeUdp(&raw[0], raw.size(), &back)) {
    return false;
  }
  if (back.sid != 7 || back.pid != 9 || back.frag != 0 || back.count != 1) {
    return false;
  }
  if (back.addr != msg.addr || back.data.size() != 2 || back.data[0] != 0x11) {
    return false;
  }
  return Hy2DecodeUdp(&raw[0], 4, &back) == false;
}


bool KeyFromSalt(const std::string& psk, const std::uint8_t salt[8], std::uint8_t key[32]) {
  std::uint8_t stack[512];
  std::uint8_t* mat = stack;
  std::vector<std::uint8_t> heap;
  const std::size_t need = psk.size() + 8;
  if (need > sizeof(stack)) {
    heap.resize(need);
    mat = &heap[0];
  }
  if (!psk.empty()) {
    std::memcpy(mat, psk.data(), psk.size());
  }
  std::memcpy(mat + psk.size(), salt, 8);
  return crypto::Blake2b256(mat, need, key);
}

// 数据面是单线程。盐从一块 RAND_bytes 里切，避免每个包进 DRBG。
bool TakeSalt(std::uint8_t out[8]) {
  static std::uint8_t pool[256];
  static std::size_t at = sizeof(pool);
  if (at + 8 > sizeof(pool)) {
    if (RAND_bytes(pool, static_cast<int>(sizeof(pool))) != 1) {
      return false;
    }
    at = 0;
  }
  std::memcpy(out, pool + at, 8);
  at += 8;
  return true;
}

void XorPayload(std::uint8_t* payload, std::size_t n, const std::uint8_t key[32]) {
  for (std::size_t i = 0; i < n; ++i) {
    payload[i] = static_cast<std::uint8_t>(payload[i] ^ key[i % 32]);
  }
}

bool SalamanderOk() {
  if (!crypto::Blake2b256SelfCheck()) {
    return false;
  }
  const std::string psk = "example-obfs-password";
  const std::uint8_t salt[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
  const char plain_c[] = "hello hy2 salamander";
  const std::size_t plain_n = sizeof(plain_c) - 1;
  std::uint8_t wire[8 + 64];
  std::memcpy(wire, salt, 8);
  std::memcpy(wire + 8, plain_c, plain_n);
  std::uint8_t key[32];
  if (!KeyFromSalt(psk, salt, key)) {
    return false;
  }
  XorPayload(wire + 8, plain_n, key);
  const std::uint8_t expect_ct[20] = {
      0x19, 0x74, 0x75, 0x8e, 0x1f, 0x93, 0x97, 0x06, 0xf2, 0x76,
      0x7f, 0xf0, 0x4c, 0x56, 0xfa, 0x81, 0x74, 0x4b, 0x54, 0x90};
  if (std::memcmp(wire + 8, expect_ct, 20) != 0) {
    return false;
  }
  std::uint8_t back[64];
  std::size_t back_n = 0;
  if (!Hy2SalamanderUnwrap(psk, wire, 8 + plain_n, back, sizeof(back), &back_n)) {
    return false;
  }
  if (back_n != plain_n || std::memcmp(back, plain_c, plain_n) != 0) {
    return false;
  }
  if (Hy2SalamanderUnwrap(psk, wire, 8, back, sizeof(back), &back_n)) {
    return false;
  }
  if (Hy2SalamanderWrap("abc", reinterpret_cast<const std::uint8_t*>(plain_c), plain_n, wire,
                        sizeof(wire), &back_n)) {
    return false;
  }
  return true;
}

bool CodecCheck() {
  return VarintOk() && AuthOk() && TcpOk() && UdpOk() && SalamanderOk();
}

bool Ready() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  state = 1;
  if (!CodecCheck()) {
    state = -1;
    std::cerr << "hysteria2 self-check failed\n";
    return false;
  }
  return true;
}

struct Boot {
  Boot() { Ready(); }
};

const outbound::AutoReg kHy2Reg("hysteria2");
const Boot kHy2Boot;

}  // namespace

bool Hy2PutVarint(std::vector<std::uint8_t>* out, std::uint64_t v) {
  if (out == 0 || v > 4611686018427387903ull) {
    return false;
  }
  if (v <= 63) {
    out->push_back(static_cast<std::uint8_t>(v));
    return true;
  }
  if (v <= 16383) {
    out->push_back(static_cast<std::uint8_t>((v >> 8) | 0x40u));
    out->push_back(static_cast<std::uint8_t>(v));
    return true;
  }
  if (v <= 1073741823ull) {
    out->push_back(static_cast<std::uint8_t>((v >> 24) | 0x80u));
    out->push_back(static_cast<std::uint8_t>(v >> 16));
    out->push_back(static_cast<std::uint8_t>(v >> 8));
    out->push_back(static_cast<std::uint8_t>(v));
    return true;
  }
  out->push_back(static_cast<std::uint8_t>((v >> 56) | 0xc0u));
  for (int shift = 48; shift >= 0; shift -= 8) {
    out->push_back(static_cast<std::uint8_t>(v >> shift));
  }
  return true;
}

bool Hy2TakeVarint(const std::uint8_t* p, std::size_t n, std::size_t* i, std::uint64_t* v) {
  if (p == 0 || i == 0 || v == 0 || *i >= n) {
    return false;
  }
  const std::uint8_t b = p[*i];
  const int len = 1 << (b >> 6);
  if (*i + static_cast<std::size_t>(len) > n) {
    return false;
  }
  std::uint64_t x = b & 0x3fu;
  for (int k = 1; k < len; ++k) {
    x = (x << 8) | p[*i + static_cast<std::size_t>(k)];
  }
  *i += static_cast<std::size_t>(len);
  *v = x;
  return true;
}

bool Hy2AuthHeaders(const std::string& auth, const std::string& rx,
                    std::vector<Hy2Hdr>* hdrs) {
  if (hdrs == 0 || auth.empty() || auth.size() > 512) {
    return false;
  }
  const std::string rate = rx.empty() ? std::string("0") : rx;
  if (rate.size() > 20) {
    return false;
  }
  std::string pad;
  FillPad(&pad, kAuthPad);
  // RFC 9114：伪头必须全部在普通头前面。quic-go 见到顺序不对就拒掉这条流。
  const char* const names[] = {":method",       ":scheme",        ":authority", ":path",
                               "hysteria-auth", "hysteria-cc-rx", "hysteria-padding"};
  const std::string values[] = {"POST", "https", "hysteria", "/auth", auth, rate, pad};
  hdrs->clear();
  for (std::size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
    Hy2Hdr h;
    h.name = names[i];
    h.value = values[i];
    hdrs->push_back(h);
  }
  return true;
}

bool Hy2EncodeStreamRequest(std::uint64_t cmd, const std::string& addr, std::vector<std::uint8_t>* out) {
  if (out == 0 || addr.empty() || addr.size() > 2048) {
    return false;
  }
  std::string pad;
  FillPad(&pad, kTcpPad);
  out->clear();
  if (!Hy2PutVarint(out, cmd) || !Hy2PutVarint(out, addr.size())) {
    return false;
  }
  out->insert(out->end(), addr.begin(), addr.end());
  if (!Hy2PutVarint(out, pad.size())) {
    return false;
  }
  out->insert(out->end(), pad.begin(), pad.end());
  return true;
}

bool Hy2EncodeTcpRequest(const std::string& addr, std::vector<std::uint8_t>* out) {
  return Hy2EncodeStreamRequest(kHy2CmdTcp, addr, out);
}

bool Hy2EncodeUdpStreamRequest(const std::string& addr, std::vector<std::uint8_t>* out) {
  return Hy2EncodeStreamRequest(kHy2CmdUdpStream, addr, out);
}

int Hy2DecodeStreamRequest(const std::uint8_t* p, std::size_t n, std::uint64_t* cmd,
                           std::string* addr, std::size_t* used) {
  if (p == 0 || cmd == 0 || addr == 0 || used == 0) {
    return -1;
  }
  std::size_t i = 0;
  std::uint64_t t = 0;
  std::uint64_t alen = 0;
  if (!Hy2TakeVarint(p, n, &i, &t)) {
    return 0;
  }
  if (t != kHy2CmdTcp && t != kHy2CmdUdpStream) {
    return -1;
  }
  *cmd = t;
  if (!Hy2TakeVarint(p, n, &i, &alen)) {
    return 0;
  }
  if (alen == 0 || alen > 2048) {
    return -1;
  }
  if (i + static_cast<std::size_t>(alen) > n) {
    return 0;
  }
  addr->assign(reinterpret_cast<const char*>(p + i), static_cast<std::size_t>(alen));
  i += static_cast<std::size_t>(alen);
  std::uint64_t plen = 0;
  if (!Hy2TakeVarint(p, n, &i, &plen)) {
    return 0;
  }
  if (plen > 4096) {
    return -1;
  }
  if (i + static_cast<std::size_t>(plen) > n) {
    return 0;
  }
  i += static_cast<std::size_t>(plen);
  *used = i;
  return 1;
}

int Hy2DecodeTcpRequest(const std::uint8_t* p, std::size_t n, std::string* addr, std::size_t* used) {
  std::uint64_t cmd = 0;
  const int rc = Hy2DecodeStreamRequest(p, n, &cmd, addr, used);
  if (rc == 1 && cmd != kHy2CmdTcp) {
    return -1;
  }
  return rc;
}

bool Hy2EncodeTcpResponse(int status, std::vector<std::uint8_t>* out) {
  if (out == 0) {
    return false;
  }
  out->clear();
  out->push_back(status == 0 ? 0 : 1);
  return Hy2PutVarint(out, 0) && Hy2PutVarint(out, 0);
}

int Hy2DecodeTcpResponse(const std::uint8_t* p, std::size_t n, Hy2TcpResp* out) {
  if (p == 0 || out == 0 || n == 0) {
    return 0;
  }
  std::size_t i = 1;
  std::uint64_t msg_len = 0;
  if (!Hy2TakeVarint(p, n, &i, &msg_len)) {
    return 0;
  }
  if (msg_len > 2048 || i + msg_len > n) {
    return i + msg_len > n && msg_len <= 2048 ? 0 : -1;
  }
  i += static_cast<std::size_t>(msg_len);
  std::uint64_t pad_len = 0;
  if (!Hy2TakeVarint(p, n, &i, &pad_len)) {
    return 0;
  }
  if (pad_len > 4096 || i + pad_len > n) {
    return i + pad_len > n && pad_len <= 4096 ? 0 : -1;
  }
  i += static_cast<std::size_t>(pad_len);
  out->used = i;
  out->status = p[0];
  return p[0] == 0 ? 1 : -1;
}

bool Hy2EncodeUdp(const Hy2Udp& msg, std::vector<std::uint8_t>* out) {
  if (out == 0 || msg.addr.empty() || msg.addr.size() > 2048 || msg.data.empty() ||
      msg.count == 0 || msg.frag >= msg.count) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<std::uint8_t>(msg.sid >> 24));
  out->push_back(static_cast<std::uint8_t>(msg.sid >> 16));
  out->push_back(static_cast<std::uint8_t>(msg.sid >> 8));
  out->push_back(static_cast<std::uint8_t>(msg.sid));
  out->push_back(static_cast<std::uint8_t>(msg.pid >> 8));
  out->push_back(static_cast<std::uint8_t>(msg.pid));
  out->push_back(msg.frag);
  out->push_back(msg.count);
  if (!Hy2PutVarint(out, msg.addr.size())) {
    return false;
  }
  out->insert(out->end(), msg.addr.begin(), msg.addr.end());
  out->insert(out->end(), msg.data.begin(), msg.data.end());
  return true;
}

std::size_t Hy2EncodeUdpHdr(std::uint32_t sid, std::uint16_t pid, std::uint8_t frag,
                            std::uint8_t count, const std::string& addr,
                            std::uint8_t* out, std::size_t cap) {
  if (out == 0 || addr.empty() || addr.size() > 2048 || count == 0 || frag >= count) {
    return 0;
  }
  const std::size_t alen = addr.size();
  const std::size_t vlen = (alen <= 63) ? 1 : 2;
  const std::size_t total = 8 + vlen + alen;
  if (cap < total) {
    return 0;
  }
  out[0] = static_cast<std::uint8_t>(sid >> 24);
  out[1] = static_cast<std::uint8_t>(sid >> 16);
  out[2] = static_cast<std::uint8_t>(sid >> 8);
  out[3] = static_cast<std::uint8_t>(sid);
  out[4] = static_cast<std::uint8_t>(pid >> 8);
  out[5] = static_cast<std::uint8_t>(pid);
  out[6] = frag;
  out[7] = count;
  if (alen <= 63) {
    out[8] = static_cast<std::uint8_t>(alen);
  } else {
    out[8] = static_cast<std::uint8_t>((alen >> 8) | 0x40u);
    out[9] = static_cast<std::uint8_t>(alen);
  }
  std::memcpy(out + 8 + vlen, addr.data(), alen);
  return total;
}

bool Hy2DecodeUdp(const std::uint8_t* p, std::size_t n, Hy2Udp* msg, bool need_addr) {
  if (p == 0 || msg == 0 || n < 10) {
    return false;
  }
  msg->sid = (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
             (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
  msg->pid = static_cast<std::uint16_t>((p[4] << 8) | p[5]);
  msg->frag = p[6];
  msg->count = p[7];
  std::size_t i = 8;
  std::uint64_t alen = 0;
  if (!Hy2TakeVarint(p, n, &i, &alen) || alen == 0 || alen > 2048) {
    return false;
  }
  if (i + alen >= n) {
    return false;
  }
  if (need_addr) {
    msg->addr.assign(reinterpret_cast<const char*>(p + i), static_cast<std::size_t>(alen));
  } else {
    msg->addr.clear();
  }
  i += static_cast<std::size_t>(alen);
  msg->data.assign(p + i, p + n);
  return msg->count > 0 && msg->frag < msg->count && !msg->data.empty();
}


bool Hy2SalamanderWrap(const std::string& psk, const std::uint8_t* in, std::size_t n,
                       std::uint8_t* out, std::size_t out_cap, std::size_t* out_n) {
  if (psk.size() < 4 || in == 0 || n == 0 || out == 0 || out_n == 0) {
    return false;
  }
  if (out_cap < n + 8) {
    return false;
  }
  if (!TakeSalt(out)) {
    return false;
  }
  std::uint8_t key[32];
  if (!KeyFromSalt(psk, out, key)) {
    return false;
  }
  for (std::size_t i = 0; i < n; ++i) {
    out[8 + i] = static_cast<std::uint8_t>(in[i] ^ key[i % 32]);
  }
  *out_n = n + 8;
  return true;
}

bool Hy2SalamanderUnwrap(const std::string& psk, const std::uint8_t* in, std::size_t n,
                         std::uint8_t* out, std::size_t out_cap, std::size_t* out_n) {
  if (psk.size() < 4 || in == 0 || out == 0 || out_n == 0) {
    return false;
  }
  if (n <= 8) {
    return false;
  }
  const std::size_t payload_n = n - 8;
  if (out_cap < payload_n) {
    return false;
  }
  std::uint8_t key[32];
  if (!KeyFromSalt(psk, in, key)) {
    return false;
  }
  for (std::size_t i = 0; i < payload_n; ++i) {
    out[i] = static_cast<std::uint8_t>(in[8 + i] ^ key[i % 32]);
  }
  *out_n = payload_n;
  return true;
}

bool Hy2CodecOk() { return Ready(); }

}  // namespace protocol
}  // namespace pcli
