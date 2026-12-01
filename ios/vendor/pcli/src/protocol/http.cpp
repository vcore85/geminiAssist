#include "pcli/protocol/http.hpp"

#include "pcli/outbound/registry.hpp"
#include "pcli/net/ip6.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <new>
#include <vector>

#if defined(PCLI_HAS_HTTP)

namespace pcli {
namespace protocol {
namespace {

const std::size_t kMaxHdr = 4096;

void Wipe(std::string* text) {
  if (text == 0) {
    return;
  }
  for (std::size_t i = 0; i < text->size(); ++i) {
    (*text)[i] = '\0';
  }
  text->clear();
}

bool Token(const std::string& s) {
  if (s.empty() || s.size() > 255) {
    return false;
  }
  for (std::size_t i = 0; i < s.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c <= 0x20 || c >= 0x7f) {
      return false;
    }
  }
  return true;
}

bool B64(const std::string& in, std::string* out) {
  static const char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if (out == 0) {
    return false;
  }
  out->clear();
  std::size_t i = 0;
  while (i < in.size()) {
    const unsigned a = static_cast<unsigned char>(in[i]);
    const bool b_ok = i + 1 < in.size();
    const bool c_ok = i + 2 < in.size();
    const unsigned b = b_ok ? static_cast<unsigned char>(in[i + 1]) : 0;
    const unsigned c = c_ok ? static_cast<unsigned char>(in[i + 2]) : 0;
    const unsigned n = (a << 16) | (b << 8) | c;
    out->push_back(kTab[(n >> 18) & 63]);
    out->push_back(kTab[(n >> 12) & 63]);
    out->push_back(b_ok ? kTab[(n >> 6) & 63] : '=');
    out->push_back(c_ok ? kTab[n & 63] : '=');
    if (!b_ok) {
      break;
    }
    i += c_ok ? 3 : 2;
    if (!c_ok) {
      break;
    }
  }
  return true;
}

bool HostOf(const HttpAddr& addr, std::string* host) {
  if (host == 0) {
    return false;
  }
  if (net::IsV6Literal(addr.domain)) {
    std::uint8_t raw[16];
    net::ParseV6Literal(addr.domain, raw);
    *host = "[" + net::V6Text(raw) + "]";
    return true;
  }
  if (!addr.domain.empty()) {
    if (!Token(addr.domain) || addr.domain.find(':') != std::string::npos ||
        addr.domain.find('/') != std::string::npos) {
      return false;
    }
    *host = addr.domain;
    return true;
  }
  if (addr.be_addr == 0) {
    return false;
  }
  const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&addr.be_addr);
  char buf[32];
  const int n = std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", raw[0], raw[1], raw[2], raw[3]);
  if (n <= 0 || static_cast<std::size_t>(n) >= sizeof(buf)) {
    return false;
  }
  host->assign(buf, buf + n);
  return true;
}

bool AppendAuth(const HttpCfg& cfg, std::string* req) {
  if (cfg.user.empty()) {
    return cfg.pass.empty();
  }
  if (!Token(cfg.user) || (!cfg.pass.empty() && !Token(cfg.pass))) {
    return false;
  }
  std::string raw = cfg.user;
  raw.push_back(':');
  raw.append(cfg.pass);
  std::string b64;
  const bool ok = B64(raw, &b64);
  Wipe(&raw);
  if (!ok) {
    return false;
  }
  req->append("Proxy-Authorization: Basic ");
  req->append(b64);
  req->append("\r\n");
  return true;
}

bool HttpConnect(const HttpCfg& cfg, const HttpAddr& addr, std::vector<std::uint8_t>* out) {
  if (out == 0 || addr.port == 0) {
    return false;
  }
  std::string host;
  if (!HostOf(addr, &host)) {
    return false;
  }
  char port[8];
  const int pn = std::snprintf(port, sizeof(port), "%u", static_cast<unsigned>(addr.port));
  if (pn <= 0 || static_cast<std::size_t>(pn) >= sizeof(port)) {
    return false;
  }
  std::string req = "CONNECT ";
  req.append(host);
  req.push_back(':');
  req.append(port, port + pn);
  req.append(" HTTP/1.1\r\nHost: ");
  req.append(host);
  req.push_back(':');
  req.append(port, port + pn);
  req.append("\r\n");
  if (!AppendAuth(cfg, &req)) {
    return false;
  }
  req.append("\r\n");
  out->assign(req.begin(), req.end());
  return true;
}

struct Box {
  bool header_done;
  std::vector<std::uint8_t> buf;
  Box() : header_done(false) {}
};

int FindEnd(const std::vector<std::uint8_t>& buf, std::size_t* end) {
  if (end == 0) {
    return -1;
  }
  const std::size_t lim = buf.size() < kMaxHdr ? buf.size() : kMaxHdr;
  for (std::size_t i = 0; i + 3 < lim; ++i) {
    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
      *end = i + 4;
      return 1;
    }
  }
  if (buf.size() >= kMaxHdr) {
    return -1;
  }
  return 0;
}

int Status200(const std::uint8_t* p, std::size_t n) {
  if (p == 0 || n < 14) {
    return -1;
  }
  std::size_t line = 0;
  while (line + 1 < n && !(p[line] == '\r' && p[line + 1] == '\n')) {
    ++line;
  }
  if (line + 1 >= n || line < 12) {
    return -1;
  }
  if (std::memcmp(p, "HTTP/1.", 7) != 0) {
    return -1;
  }
  if ((p[7] != '0' && p[7] != '1') || p[8] != ' ') {
    return -1;
  }
  if (p[9] < '0' || p[9] > '9' || p[10] < '0' || p[10] > '9' || p[11] < '0' || p[11] > '9') {
    return -1;
  }
  if (line > 12 && p[12] != ' ') {
    return -1;
  }
  const int code = (p[9] - '0') * 100 + (p[10] - '0') * 10 + (p[11] - '0');
  return code == 200 ? 1 : -1;
}

int Drive(Box* box, std::vector<std::vector<std::uint8_t> >* pieces) {
  if (box->header_done) {
    if (!box->buf.empty() && pieces != 0) {
      pieces->push_back(box->buf);
      box->buf.clear();
    }
    return 0;
  }
  std::size_t end = 0;
  const int got = FindEnd(box->buf, &end);
  if (got <= 0) {
    return got;
  }
  if (Status200(&box->buf[0], end) != 1) {
    return -1;
  }
  box->header_done = true;
  if (end < box->buf.size() && pieces != 0) {
    pieces->push_back(std::vector<std::uint8_t>(box->buf.begin() + static_cast<std::ptrdiff_t>(end),
                                                 box->buf.end()));
    box->buf.clear();
    return 1;
  }
  box->buf.clear();
  return 1;
}

bool Same(const std::vector<std::uint8_t>& got, const char* text) {
  const std::size_t n = std::strlen(text);
  if (got.size() != n) {
    return false;
  }
  return std::memcmp(&got[0], text, n) == 0;
}

bool PlainRound() {
  Http client;
  HttpCfg cfg;
  HttpAddr addr;
  const std::uint8_t ip[4] = {1, 2, 3, 4};
  std::memcpy(&addr.be_addr, ip, 4);
  addr.port = 80;
  std::vector<std::uint8_t> hello;
  if (!client.Start(cfg, addr, &hello) ||
      !Same(hello, "CONNECT 1.2.3.4:80 HTTP/1.1\r\nHost: 1.2.3.4:80\r\n\r\n")) {
    return false;
  }
  std::vector<std::vector<std::uint8_t> > pieces;
  const char* part = "HTTP/1.1 200";
  if (client.Feed(reinterpret_cast<const std::uint8_t*>(part), std::strlen(part), &pieces) < 0 ||
      client.HeaderDone()) {
    return false;
  }
  const char* rest = " Connection Established\r\nProxy-Agent: p\r\n\r\nping";
  if (client.Feed(reinterpret_cast<const std::uint8_t*>(rest), std::strlen(rest), &pieces) < 0 ||
      !client.HeaderDone() || pieces.size() != 1 || !Same(pieces[0], "ping")) {
    return false;
  }
  std::vector<std::uint8_t> raw;
  const std::uint8_t abc[] = {'a', 'b', 'c'};
  if (!client.Seal(abc, 3, &raw) || !Same(raw, "abc")) {
    return false;
  }
  const std::uint8_t more[] = {'z'};
  pieces.clear();
  return client.Feed(more, 1, &pieces) >= 0 && pieces.size() == 1 && Same(pieces[0], "z");
}

bool AuthRound() {
  Http client;
  HttpCfg cfg;
  cfg.user = "u";
  cfg.pass = "p";
  HttpAddr addr;
  addr.domain = "ex.test";
  addr.port = 443;
  std::vector<std::uint8_t> hello;
  const char* want =
      "CONNECT ex.test:443 HTTP/1.1\r\nHost: ex.test:443\r\n"
      "Proxy-Authorization: Basic dTpw\r\n\r\n";
  if (!client.Start(cfg, addr, &hello) || !Same(hello, want)) {
    return false;
  }
  const char* ok = "HTTP/1.0 200 OK\r\n\r\n";
  std::vector<std::vector<std::uint8_t> > pieces;
  return client.Feed(reinterpret_cast<const std::uint8_t*>(ok), std::strlen(ok), &pieces) >= 0 &&
         client.HeaderDone() && pieces.empty();
}

bool BadRound() {
  Http client;
  HttpCfg cfg;
  HttpAddr addr;
  const std::uint8_t ip[4] = {1, 2, 3, 4};
  std::memcpy(&addr.be_addr, ip, 4);
  addr.port = 80;
  std::vector<std::uint8_t> hello;
  if (!client.Start(cfg, addr, &hello)) {
    return false;
  }
  const char* deny = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
  std::vector<std::vector<std::uint8_t> > pieces;
  if (client.Feed(reinterpret_cast<const std::uint8_t*>(deny), std::strlen(deny), &pieces) >= 0 ||
      client.HeaderDone()) {
    return false;
  }
  cfg.user = "a\nb";
  if (client.Start(cfg, addr, &hello)) {
    return false;
  }
  cfg.user.clear();
  cfg.pass = "x";
  if (client.Start(cfg, addr, &hello)) {
    return false;
  }
  cfg.pass.clear();
  addr.port = 0;
  if (client.Start(cfg, addr, &hello)) {
    return false;
  }
  addr.port = 80;
  addr.domain = "bad host";
  return !client.Start(cfg, addr, &hello);
}

bool SelfCheck() { return PlainRound() && AuthRound() && BadRound(); }

bool Ready() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  state = 1;
  if (!SelfCheck()) {
    state = -1;
    std::cerr << "http self-check failed\n";
    return false;
  }
  return true;
}

}  // namespace

struct Http::Impl {
  Box box;
};

Http::Http() : impl_(new (std::nothrow) Impl) {}

Http::~Http() { delete impl_; }

bool Http::Start(const HttpCfg& cfg, const HttpAddr& addr, std::vector<std::uint8_t>* header) {
  if (impl_ == 0 || header == 0 || !Ready()) {
    return false;
  }
  if (!HttpConnect(cfg, addr, header)) {
    return false;
  }
  impl_->box = Box();
  return true;
}

int Http::Feed(const std::uint8_t* data, std::size_t n,
               std::vector<std::vector<std::uint8_t> >* pieces) {
  if (impl_ == 0 || (n > 0 && data == 0)) {
    return -1;
  }
  if (n > 0) {
    impl_->box.buf.insert(impl_->box.buf.end(), data, data + n);
  }
  const int rc = Drive(&impl_->box, pieces);
  return rc < 0 ? -1 : 0;
}

bool Http::Seal(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  if (impl_ == 0 || out == 0 || !impl_->box.header_done || data == 0 || n == 0) {
    return false;
  }
  out->assign(data, data + n);
  return true;
}

bool Http::HeaderDone() const { return impl_ != 0 && impl_->box.header_done; }

namespace {

struct Boot {
  Boot() { Ready(); }
};

const outbound::AutoReg kHttpReg("http");
const Boot kHttpBoot;

}  // namespace
}  // namespace protocol
}  // namespace pcli

#endif
