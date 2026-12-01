#include "pcli/net/trusttunnel.hpp"

#include "pcli/net/socket.hpp"
#include <cstring>
#include <iostream>
#include <memory>
#include <new>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>

#include "pcli/net/h2conn.hpp"
#include "pcli/net/tls.hpp"
#include "pcli/outbound/registry.hpp"
#include "pcli/version.hpp"

namespace pcli {
namespace trusttunnel {
namespace {

/// 每流 / 连接级接收窗口（同先前：流 128KB，连接再补 128KB）。
const std::uint32_t kInitWindow = 131072;
const outbound::AutoReg kReg("trusttunnel");

void AppendU32(std::vector<std::uint8_t>* out, std::uint32_t v) {
  out->push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
  out->push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
  out->push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
  out->push_back(static_cast<std::uint8_t>(v & 0xff));
}

bool B64(const std::string& in, std::string* out) {
  BIO* b64 = BIO_new(BIO_f_base64());
  BIO* mem = BIO_new(BIO_s_mem());
  if (b64 == 0 || mem == 0) {
    if (b64) BIO_free(b64);
    if (mem) BIO_free(mem);
    return false;
  }
  BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
  BIO_push(b64, mem);
  if (BIO_write(b64, in.data(), static_cast<int>(in.size())) <= 0 || BIO_flush(b64) != 1) {
    BIO_free_all(b64);
    return false;
  }
  BUF_MEM* ptr = 0;
  BIO_get_mem_ptr(b64, &ptr);
  if (ptr == 0 || ptr->data == 0) {
    BIO_free_all(b64);
    return false;
  }
  out->assign(ptr->data, ptr->length);
  BIO_free_all(b64);
  return true;
}

bool AuthOk(const std::string& user, const std::string& pass) {
  return !user.empty() && user.size() <= 128 && pass.size() <= 256;
}

}  // namespace

struct Impl {
  std::unique_ptr<h2::Conn> conn;
  bool ready;
  bool dead;
  bool udp;
  int id;
  std::string user;
  std::string pass;
  std::string authority;
  std::uint32_t src_be;
  std::uint16_t sport;
  std::uint32_t dst_be;
  std::uint16_t dport;
  std::vector<std::uint8_t> app_rx;
  std::vector<std::uint8_t> udp_rx;
  Impl()
      : ready(false), dead(false), udp(false), id(-1), src_be(0), sport(0), dst_be(0), dport(0) {}
};

Impl* S(void* p) { return static_cast<Impl*>(p); }

bool BuildConnect(const Impl* s, h2::Request* req) {
  std::string b64;
  if (!B64(s->user + ":" + s->pass, &b64)) return false;
  req->method = "CONNECT";
  req->authority = s->udp ? std::string("_udp2") : s->authority;
  const std::string ua = s->udp ? std::string("linux _udp2")
                                : std::string("linux pcli/") + kVersionString;
  req->headers.push_back(hpack::Header("user-agent", ua));
  req->headers.push_back(hpack::Header("proxy-authorization", "Basic " + b64));
  return true;
}

void PadIp(std::uint8_t out[16], std::uint32_t be) {
  std::memset(out, 0, 12);
  std::memcpy(out + 12, &be, 4);
}

void ParseUdpDown(Impl* s) {
  while (s->udp_rx.size() >= 4) {
    const std::uint32_t total =
        (static_cast<std::uint32_t>(s->udp_rx[0]) << 24) |
        (static_cast<std::uint32_t>(s->udp_rx[1]) << 16) |
        (static_cast<std::uint32_t>(s->udp_rx[2]) << 8) |
        static_cast<std::uint32_t>(s->udp_rx[3]);
    if (total > 64u * 1024u) {
      s->dead = true;
      return;
    }
    if (s->udp_rx.size() < 4u + total) return;
    // skip src(16)+sport(2)+dst(16)+dport(2) = 36, rest payload
    if (total < 36) {
      s->udp_rx.erase(s->udp_rx.begin(),
                      s->udp_rx.begin() + static_cast<std::ptrdiff_t>(4 + total));
      continue;
    }
    const std::uint8_t* body = &s->udp_rx[4];
    const std::size_t plen = total - 36;
    s->app_rx.insert(s->app_rx.end(), body + 36, body + 36 + plen);
    s->udp_rx.erase(s->udp_rx.begin(),
                    s->udp_rx.begin() + static_cast<std::ptrdiff_t>(4 + total));
  }
}

/// 读走流里的正文进 app_rx（UDP 先拆包）。返回 Recv 的最后结果。
int Drain(Impl* s) {
  int r = 0;
  for (;;) {
    std::uint8_t tmp[16384];
    r = s->conn->Recv(static_cast<std::uint32_t>(s->id), tmp, sizeof(tmp));
    if (r <= 0) {
      return r;
    }
    if (s->udp) {
      s->udp_rx.insert(s->udp_rx.end(), tmp, tmp + r);
      ParseUdpDown(s);
    } else {
      s->app_rx.insert(s->app_rx.end(), tmp, tmp + r);
    }
  }
}

Session::Session() : impl_(new (std::nothrow) Impl) {}
Session::~Session() {
  delete static_cast<Impl*>(impl_);
  impl_ = 0;
}

bool Session::Open(tls::Session* tls, const std::string& user, const std::string& pass,
                   const std::string& authority, bool udp, std::uint32_t src_be,
                   std::uint16_t sport, std::uint32_t dst_be, std::uint16_t dport) {
  if (impl_ == 0 || tls == 0 || !AuthOk(user, pass)) return false;
  if (!udp && (authority.empty() || authority.size() > 255)) return false;
  Impl* s = S(impl_);
  s->user = user;
  s->pass = pass;
  s->authority = authority;
  s->udp = udp;
  s->src_be = src_be;
  s->sport = sport;
  s->dst_be = dst_be;
  s->dport = dport;
  s->ready = false;
  s->dead = false;
  s->id = -1;
  s->app_rx.clear();
  s->udp_rx.clear();
  s->conn.reset(new (std::nothrow) h2::Conn);
  h2::Opts opts;
  opts.stream_window = kInitWindow;
  opts.conn_window = 65535 + kInitWindow;
  return s->conn && s->conn->Open(-1, tls, opts);
}

int Session::Handshake() {
  Impl* s = S(impl_);
  if (s == 0 || !s->conn || s->dead) return -1;
  if (s->ready) return 1;
  if (s->id < 0) {
    h2::Request req;
    if (!BuildConnect(s, &req) || (s->id = s->conn->OpenStream(req)) < 0) {
      s->dead = true;
      return -1;
    }
  }
  // CONNECT 要等到 200 才算通。
  if (s->conn->Flush() < 0 || s->conn->Pump() < 0) {
    s->dead = true;
    return -1;
  }
  const int status = s->conn->Status(static_cast<std::uint32_t>(s->id));
  if ((status != 0 && status != 200) ||
      (status == 0 && s->conn->Ended(static_cast<std::uint32_t>(s->id)))) {
    s->dead = true;
    return -1;
  }
  s->ready = status == 200;
  return s->ready ? 1 : 0;
}

bool Session::Ready() const {
  const Impl* s = static_cast<const Impl*>(impl_);
  return s != 0 && s->ready && !s->dead;
}

int Session::Read(std::uint8_t* buf, std::size_t n) {
  Impl* s = S(impl_);
  if (s == 0 || !s->ready || s->dead || buf == 0 || n == 0) return -2;
  int r = -1;
  if (s->app_rx.empty()) {
    s->conn->Pump();
    r = Drain(s);
    if (s->dead) return -2;
  }
  if (s->app_rx.empty()) return r;
  const std::size_t take = s->app_rx.size() < n ? s->app_rx.size() : n;
  std::memcpy(buf, &s->app_rx[0], take);
  s->app_rx.erase(s->app_rx.begin(), s->app_rx.begin() + static_cast<std::ptrdiff_t>(take));
  return static_cast<int>(take);
}

int Session::Write(const std::uint8_t* data, std::size_t n) {
  Impl* s = S(impl_);
  if (s == 0 || !s->ready || s->dead || data == 0 || n == 0) return -2;
  const std::uint32_t id = static_cast<std::uint32_t>(s->id);
  if (s->conn->Flush() < 0) return -2;
  const std::int64_t room = s->conn->SendRoom(id);
  if (s->udp) {
    std::vector<std::uint8_t> payload;
    // Length | src16 | sport | dst16 | dport | appNameLen=0 | payload
    const std::uint32_t total = 16 + 2 + 16 + 2 + 1 + static_cast<std::uint32_t>(n);
    AppendU32(&payload, total);
    std::uint8_t ip[16];
    PadIp(ip, s->src_be);
    payload.insert(payload.end(), ip, ip + 16);
    payload.push_back(static_cast<std::uint8_t>(s->sport >> 8));
    payload.push_back(static_cast<std::uint8_t>(s->sport & 0xff));
    PadIp(ip, s->dst_be);
    payload.insert(payload.end(), ip, ip + 16);
    payload.push_back(static_cast<std::uint8_t>(s->dport >> 8));
    payload.push_back(static_cast<std::uint8_t>(s->dport & 0xff));
    payload.push_back(0);  // app name len
    payload.insert(payload.end(), data, data + n);
    if (payload.size() > 16384) return -2;
    if (room < static_cast<std::int64_t>(payload.size())) return -1;
    if (s->conn->Send(id, &payload[0], payload.size(), false) !=
        static_cast<int>(payload.size())) {
      return -2;
    }
    if (s->conn->Flush() < 0) return -2;
    return static_cast<int>(n);
  }
  if (room <= 0) return -1;
  std::size_t take = n > 16384 ? 16384 : n;
  if (take > static_cast<std::size_t>(room)) {
    take = static_cast<std::size_t>(room);
  }
  if (s->conn->Send(id, data, take, false) != static_cast<int>(take)) {
    return -2;
  }
  if (s->conn->Flush() < 0) return -2;
  return static_cast<int>(take);
}

void Session::Shutdown() {
  Impl* s = S(impl_);
  if (s == 0 || s->dead || !s->ready) return;
  s->conn->Send(static_cast<std::uint32_t>(s->id), 0, 0, true);  // DATA END_STREAM
  s->conn->Flush();
}

bool Session::WantWrite() const {
  const Impl* s = static_cast<const Impl*>(impl_);
  return s != 0 && s->conn && s->conn->WantWrite();
}

bool SelfCheck() {
  static int state = 0;
  if (state != 0) return state > 0;
  std::string b64;
  if (!B64("u:p", &b64) || b64.empty()) {
    state = -1;
    std::cerr << "trusttunnel self-check failed\n";
    return false;
  }
  state = 1;
  return true;
}

namespace {
struct Boot {
  Boot() { SelfCheck(); }
} kBoot;
}

}  // namespace trusttunnel
}  // namespace pcli
