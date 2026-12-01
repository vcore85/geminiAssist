#include "pcli/net/anytls.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/log.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <new>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include "pcli/net/tls.hpp"
#include "pcli/outbound/registry.hpp"
#include "pcli/version.hpp"

namespace pcli {
namespace anytls {
namespace {

const std::uint8_t kCmdWaste = 0;
const std::uint8_t kCmdSyn = 1;
const std::uint8_t kCmdPsh = 2;
const std::uint8_t kCmdFin = 3;
const std::uint8_t kCmdSettings = 4;
const std::uint8_t kCmdAlert = 5;
const std::uint8_t kCmdUpdatePadding = 6;
const std::uint8_t kCmdSynAck = 7;
const std::uint8_t kCmdHeartReq = 8;
const std::uint8_t kCmdHeartResp = 9;
const std::uint8_t kCmdServerSettings = 10;

// Default paddingScheme（含末尾换行）；padding0=30。
const char kDefaultScheme[] =
    "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
    "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000\n";
const std::uint16_t kPad0 = 30;
const char kUotHost[] = "sp.v2.udp-over-tcp.arpa";

const outbound::AutoReg kAnytlsReg("anytls");

void AppendU16(std::vector<std::uint8_t>* out, std::uint16_t v) {
  out->push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
  out->push_back(static_cast<std::uint8_t>(v & 0xff));
}

void AppendU32(std::vector<std::uint8_t>* out, std::uint32_t v) {
  out->push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
  out->push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
  out->push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
  out->push_back(static_cast<std::uint8_t>(v & 0xff));
}

bool Sha256(const std::string& in, std::uint8_t out[32]) {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (ctx == 0) {
    return false;
  }
  unsigned int len = 0;
  const bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), 0) == 1 &&
                  EVP_DigestUpdate(ctx, in.data(), in.size()) == 1 &&
                  EVP_DigestFinal_ex(ctx, out, &len) == 1 && len == 32;
  EVP_MD_CTX_free(ctx);
  return ok;
}

bool Md5Hex(const std::string& in, std::string* hex) {
  std::uint8_t dig[16];
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (ctx == 0) {
    return false;
  }
  unsigned int len = 0;
  const bool ok = EVP_DigestInit_ex(ctx, EVP_md5(), 0) == 1 &&
                  EVP_DigestUpdate(ctx, in.data(), in.size()) == 1 &&
                  EVP_DigestFinal_ex(ctx, dig, &len) == 1 && len == 16;
  EVP_MD_CTX_free(ctx);
  if (!ok || hex == 0) {
    return false;
  }
  static const char* kH = "0123456789abcdef";
  hex->clear();
  for (int i = 0; i < 16; ++i) {
    hex->push_back(kH[dig[i] >> 4]);
    hex->push_back(kH[dig[i] & 15]);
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

void AppendSocksAddr(std::vector<std::uint8_t>* out, const std::string& host,
                     std::uint16_t port) {
  unsigned a = 0, b = 0, c = 0, d = 0;
  char extra = 0;
  if (net::PutV6Addr(host, 0x04, out)) {
    AppendU16(out, port);
    return;
  }
  if (std::sscanf(host.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) == 4 && a < 256 &&
      b < 256 && c < 256 && d < 256) {
    out->push_back(0x01);
    out->push_back(static_cast<std::uint8_t>(a));
    out->push_back(static_cast<std::uint8_t>(b));
    out->push_back(static_cast<std::uint8_t>(c));
    out->push_back(static_cast<std::uint8_t>(d));
  } else {
    out->push_back(0x03);
    out->push_back(static_cast<std::uint8_t>(host.size()));
    out->insert(out->end(), host.begin(), host.end());
  }
  AppendU16(out, port);
}

void AppendFrame(std::vector<std::uint8_t>* out, std::uint8_t cmd, std::uint32_t sid,
                 const std::uint8_t* data, std::size_t n) {
  out->push_back(cmd);
  AppendU32(out, sid);
  AppendU16(out, static_cast<std::uint16_t>(n));
  if (n > 0 && data != 0) {
    out->insert(out->end(), data, data + n);
  }
}

}  // namespace

struct Impl {
  tls::Session* tls;
  bool ready;
  bool dead;
  bool want_write;
  bool udp;
  bool auth_sent;
  bool pkt1_sent;
  bool waiting_synack;
  bool uot_hdr_sent;
  bool peer_fin;
  std::uint32_t stream_id;
  std::string password;
  std::string dest_host;
  std::uint16_t dest_port;
  std::string real_host;  // UDP 真实目标
  std::uint16_t real_port;
  std::vector<std::uint8_t> tx;
  std::vector<std::uint8_t> rx;
  std::vector<std::uint8_t> app_rx;
  std::vector<std::uint8_t> uot_rx;  // UDP 拼包缓冲
  std::size_t owed;  // 已封进 tx、待写空后报给调用方的输入字节
  Impl()
      : tls(0),
        ready(false),
        dead(false),
        want_write(false),
        udp(false),
        auth_sent(false),
        pkt1_sent(false),
        waiting_synack(true),
        uot_hdr_sent(false),
        peer_fin(false),
        stream_id(1),
        dest_port(0),
        real_port(0),
        owed(0) {}
};

Impl* S(void* p) { return static_cast<Impl*>(p); }

int FlushTx(Impl* s) {
  while (!s->tx.empty()) {
    const int n = s->tls->Write(&s->tx[0], s->tx.size());
    if (n == -1) {
      s->want_write = true;
      return 0;
    }
    if (n <= 0) {
      s->dead = true;
      return -1;
    }
    s->tx.erase(s->tx.begin(), s->tx.begin() + static_cast<std::ptrdiff_t>(n));
  }
  s->want_write = false;
  return 1;
}

int PumpRx(Impl* s) {
  std::uint8_t buf[4096];
  for (;;) {
    const int n = s->tls->Read(buf, sizeof(buf));
    if (n == -1) {
      return 0;
    }
    if (n == 0) {
      s->dead = true;
      return -1;
    }
    if (n < 0) {
      s->dead = true;
      return -1;
    }
    s->rx.insert(s->rx.end(), buf, buf + n);
    if (n < static_cast<int>(sizeof(buf))) {
      return 0;
    }
  }
}

int HandleFrames(Impl* s) {
  while (s->rx.size() >= 7) {
    const std::uint8_t cmd = s->rx[0];
    const std::uint32_t sid = (static_cast<std::uint32_t>(s->rx[1]) << 24) |
                              (static_cast<std::uint32_t>(s->rx[2]) << 16) |
                              (static_cast<std::uint32_t>(s->rx[3]) << 8) |
                              static_cast<std::uint32_t>(s->rx[4]);
    const std::uint16_t len =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(s->rx[5]) << 8) | s->rx[6]);
    if (s->rx.size() < 7u + len) {
      return 0;
    }
    const std::uint8_t* data = len > 0 ? &s->rx[7] : 0;
    if (cmd == kCmdWaste) {
      // discard
    } else if (cmd == kCmdAlert) {
      if (len > 0) {
        PCLI_LOG_WARN << "anytls alert: "
                      << std::string(reinterpret_cast<const char*>(data),
                                     static_cast<std::size_t>(len));
      }
      s->dead = true;
      return -1;
    } else if (cmd == kCmdSynAck) {
      if (sid == s->stream_id) {
        if (len > 0) {
          s->dead = true;
          return -1;
        }
        s->waiting_synack = false;
        s->ready = true;
      }
    } else if (cmd == kCmdPsh) {
      if (sid == s->stream_id && len > 0) {
        if (s->udp) {
          s->uot_rx.insert(s->uot_rx.end(), data, data + len);
        } else {
          s->app_rx.insert(s->app_rx.end(), data, data + len);
        }
      }
    } else if (cmd == kCmdFin) {
      if (sid == s->stream_id) {
        s->peer_fin = true;
      }
    } else if (cmd == kCmdHeartReq) {
      AppendFrame(&s->tx, kCmdHeartResp, 0, 0, 0);
    } else if (cmd == kCmdUpdatePadding || cmd == kCmdServerSettings ||
               cmd == kCmdHeartResp) {
      // ignore body；本刀不做空闲会话池，不应用新 paddingScheme
    }
    s->rx.erase(s->rx.begin(), s->rx.begin() + static_cast<std::ptrdiff_t>(7 + len));
  }
  if (s->udp) {
    while (s->uot_rx.size() >= 2) {
      const std::uint16_t plen =
          static_cast<std::uint16_t>((static_cast<std::uint16_t>(s->uot_rx[0]) << 8) |
                                     s->uot_rx[1]);
      if (s->uot_rx.size() < 2u + plen) {
        break;
      }
      s->app_rx.insert(s->app_rx.end(), s->uot_rx.begin() + 2,
                       s->uot_rx.begin() + 2 + plen);
      s->uot_rx.erase(s->uot_rx.begin(),
                      s->uot_rx.begin() + static_cast<std::ptrdiff_t>(2 + plen));
    }
  }
  return 0;
}

bool BuildAuth(Impl* s) {
  std::uint8_t dig[32];
  if (!Sha256(s->password, dig)) {
    return false;
  }
  s->tx.insert(s->tx.end(), dig, dig + 32);
  AppendU16(&s->tx, kPad0);
  std::uint8_t pad[kPad0];
  if (RAND_bytes(pad, kPad0) != 1) {
    std::memset(pad, 0, kPad0);
  }
  s->tx.insert(s->tx.end(), pad, pad + kPad0);
  return true;
}

bool BuildPkt1(Impl* s) {
  std::string md5;
  if (!Md5Hex(kDefaultScheme, &md5)) {
    return false;
  }
  std::string settings = "v=2\nclient=pcli/";
  settings += kVersionString;
  settings += "\npadding-md5=";
  settings += md5;
  AppendFrame(&s->tx, kCmdSettings, 0,
              reinterpret_cast<const std::uint8_t*>(settings.data()), settings.size());
  AppendFrame(&s->tx, kCmdSyn, s->stream_id, 0, 0);
  std::vector<std::uint8_t> addr;
  AppendSocksAddr(&addr, s->dest_host, s->dest_port);
  AppendFrame(&s->tx, kCmdPsh, s->stream_id, &addr[0], addr.size());
  // 包 1 策略 100-400：不足则 cmdWaste 填充到 100。
  if (s->tx.size() < 100) {
    const std::size_t need = 100 - s->tx.size();
    // frame overhead 7；最少填充 need-7（若 need>7）
    std::size_t fill = need > 7 ? need - 7 : 1;
    if (fill > 65000) {
      fill = 65000;
    }
    std::vector<std::uint8_t> zeros(fill, 0);
    AppendFrame(&s->tx, kCmdWaste, 0, &zeros[0], zeros.size());
  }
  return true;
}

Session::Session() : impl_(new (std::nothrow) Impl) {}

Session::~Session() {
  delete static_cast<Impl*>(impl_);
  impl_ = 0;
}

bool Session::Open(tls::Session* tls, const std::string& password, const std::string& dest_host,
                   std::uint16_t dest_port, bool udp) {
  if (impl_ == 0 || tls == 0 || password.empty() || !HostOk(dest_host) || dest_port == 0) {
    return false;
  }
  Impl* s = S(impl_);
  s->tls = tls;
  s->password = password;
  s->udp = udp;
  s->ready = false;
  s->dead = false;
  s->want_write = false;
  s->auth_sent = false;
  s->pkt1_sent = false;
  s->waiting_synack = true;
  s->uot_hdr_sent = false;
  s->peer_fin = false;
  s->stream_id = 1;
  s->tx.clear();
  s->rx.clear();
  s->app_rx.clear();
  s->uot_rx.clear();
  s->owed = 0;
  if (udp) {
    s->dest_host = kUotHost;
    s->dest_port = 443;
    s->real_host = dest_host;
    s->real_port = dest_port;
  } else {
    s->dest_host = dest_host;
    s->dest_port = dest_port;
    s->real_host.clear();
    s->real_port = 0;
  }
  return true;
}

int Session::Handshake() {
  Impl* s = S(impl_);
  if (s == 0 || s->tls == 0 || s->dead) {
    return -1;
  }
  if (!s->auth_sent) {
    if (!BuildAuth(s)) {
      s->dead = true;
      return -1;
    }
    s->auth_sent = true;
  }
  if (!s->pkt1_sent) {
    // 先刷出 auth（包 0），再组包 1，使包计数符合 paddingScheme。
    const int f0 = FlushTx(s);
    if (f0 < 0) {
      return -1;
    }
    if (f0 == 0) {
      return 0;
    }
    if (!BuildPkt1(s)) {
      s->dead = true;
      return -1;
    }
    s->pkt1_sent = true;
  }
  if (FlushTx(s) < 0) {
    return -1;
  }
  if (PumpRx(s) < 0) {
    return -1;
  }
  if (HandleFrames(s) < 0) {
    return -1;
  }
  if (FlushTx(s) < 0) {
    return -1;
  }
  // UoT: sing-box reads the UoT request (isConnect + destination) before it
  // dials and sends SYNACK, so waiting for SYNACK here deadlocks. Like the
  // reference client, send right after SYN; a SYNACK carrying an error still
  // kills the stream in HandleFrames. TCP keeps waiting so a failed dial is
  // reported before the TUN side is answered.
  if (s->udp && !s->ready && s->tx.empty()) {
    s->ready = true;
  }
  if (s->ready) {
    return 1;
  }
  return 0;
}

bool Session::Buffered() const {
  const Impl* s = static_cast<const Impl*>(impl_);
  if (s == 0 || !s->ready || s->dead) {
    return false;
  }
  return !s->app_rx.empty() || s->peer_fin || (s->tls != 0 && s->tls->Pending());
}

bool Session::Ready() const {
  const Impl* s = static_cast<const Impl*>(impl_);
  return s != 0 && s->ready && !s->dead;
}

int Session::Read(std::uint8_t* buf, std::size_t n) {
  Impl* s = S(impl_);
  if (s == 0 || s->tls == 0 || buf == 0 || n == 0 || s->dead) {
    return -2;
  }
  if (!s->ready) {
    return -1;
  }
  if (PumpRx(s) < 0) {
    return s->app_rx.empty() ? -2 : 0;
  }
  if (HandleFrames(s) < 0) {
    return -2;
  }
  if (FlushTx(s) < 0) {
    return -2;
  }
  if (s->app_rx.empty()) {
    if (s->peer_fin) {
      return 0;
    }
    return -1;
  }
  const std::size_t take = s->app_rx.size() < n ? s->app_rx.size() : n;
  std::memcpy(buf, &s->app_rx[0], take);
  s->app_rx.erase(s->app_rx.begin(), s->app_rx.begin() + static_cast<std::ptrdiff_t>(take));
  return static_cast<int>(take);
}

int Session::Write(const std::uint8_t* data, std::size_t n) {
  Impl* s = S(impl_);
  if (s == 0 || s->tls == 0 || data == 0 || n == 0 || s->dead || !s->ready) {
    return -2;
  }
  if (!s->tx.empty()) {
    if (FlushTx(s) < 0) {
      return -2;
    }
    if (!s->tx.empty()) {
      return -1;
    }
  }
  if (s->owed > 0) {
    // 上一帧已封进 tx 并刚刷完：调用方带同一段重试，直接报吃下，绝不重复封 PSH。
    if (n < s->owed) {
      s->dead = true;
      return -2;
    }
    const std::size_t k = s->owed;
    s->owed = 0;
    return static_cast<int>(k);
  }
  std::size_t take = n;
  if (s->udp) {
    if (n > 65535) {
      return -2;
    }
    std::vector<std::uint8_t> payload;
    if (!s->uot_hdr_sent) {
      // sing uot.ReadRequest: isConnect + SOCKS address (M.SocksaddrSerializer:
      // 0x01 / 0x03 / 0x04). The 0x00/0x01/0x02 AddrParser is only for
      // per-packet addresses in non-connect mode, which pcli does not use.
      payload.push_back(1);  // isConnect
      AppendSocksAddr(&payload, s->real_host, s->real_port);
      s->uot_hdr_sent = true;
    }
    AppendU16(&payload, static_cast<std::uint16_t>(n));
    payload.insert(payload.end(), data, data + n);
    std::size_t off = 0;
    while (off < payload.size()) {
      const std::size_t chunk =
          payload.size() - off > 65535 ? 65535 : (payload.size() - off);
      AppendFrame(&s->tx, kCmdPsh, s->stream_id, &payload[off], chunk);
      off += chunk;
    }
  } else {
    if (take > 65535) {
      take = 65535;
    }
    AppendFrame(&s->tx, kCmdPsh, s->stream_id, data, take);
  }
  if (FlushTx(s) < 0) {
    return -2;
  }
  if (!s->tx.empty()) {
    s->owed = take;
    return -1;
  }
  return static_cast<int>(take);
}

void Session::Shutdown() {
  Impl* s = S(impl_);
  if (s == 0 || s->tls == 0 || s->dead) {
    return;
  }
  if (s->ready && !s->peer_fin) {
    AppendFrame(&s->tx, kCmdFin, s->stream_id, 0, 0);
    FlushTx(s);
  }
}

bool Session::WantWrite() const {
  const Impl* s = static_cast<const Impl*>(impl_);
  return s != 0 && (s->want_write || !s->tx.empty() || (s->tls != 0 && s->tls->WantWrite()));
}

bool SelfCheck() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  std::uint8_t dig[32];
  if (!Sha256("example-password", dig)) {
    state = -1;
    std::cerr << "anytls self-check failed\n";
    return false;
  }
  std::string md5;
  if (!Md5Hex(kDefaultScheme, &md5) || md5 != "305fc37916c150b282ecb61e9ee141d7") {
    state = -1;
    std::cerr << "anytls self-check failed\n";
    return false;
  }
  std::vector<std::uint8_t> addr;
  AppendSocksAddr(&addr, "1.2.3.4", 443);
  if (addr.size() != 7 || addr[0] != 0x01) {
    state = -1;
    std::cerr << "anytls self-check failed\n";
    return false;
  }
  state = 1;
  return true;
}

namespace {
struct Boot {
  Boot() { SelfCheck(); }
} kBoot;
}  // namespace

}  // namespace anytls
}  // namespace pcli
