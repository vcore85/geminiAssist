#include "api_http.hpp"

#include "pcli/log.hpp"
#include "pcli/net/ws.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace pcli {
namespace stack {
namespace api {
namespace {

const std::size_t kMaxConns = 32;
const std::size_t kMaxHead = 16384;
const std::size_t kMaxBody = 65536;
/// 推流积压上限：慢客户端（后台标签页）超了就断，免得吃内存。
const std::size_t kMaxOut = 1024 * 1024;
const std::int64_t kIdleMs = 120000;

bool SameListenAddress(const std::string& a, const std::string& b) {
  if (a == b) {
    return true;
  }
  const std::size_t ac = a.rfind(':');
  const std::size_t bc = b.rfind(':');
  if (ac == std::string::npos || bc == std::string::npos) {
    return false;
  }
  in_addr aa;
  in_addr ba;
  if (::inet_pton(AF_INET, a.substr(0, ac).c_str(), &aa) != 1 ||
      ::inet_pton(AF_INET, b.substr(0, bc).c_str(), &ba) != 1) {
    return false;
  }
  return aa.s_addr == ba.s_addr &&
         static_cast<std::uint16_t>(std::atoi(a.c_str() + ac + 1)) ==
             static_cast<std::uint16_t>(std::atoi(b.c_str() + bc + 1));
}

std::string Lower(const std::string& in) {
  std::string out = in;
  for (std::size_t i = 0; i < out.size(); ++i) {
    if (out[i] >= 'A' && out[i] <= 'Z') {
      out[i] = static_cast<char>(out[i] - 'A' + 'a');
    }
  }
  return out;
}

std::string Trim(const std::string& in) {
  std::size_t a = 0;
  std::size_t b = in.size();
  while (a < b && (in[a] == ' ' || in[a] == '\t')) {
    ++a;
  }
  while (b > a && (in[b - 1] == ' ' || in[b - 1] == '\t' || in[b - 1] == '\r')) {
    --b;
  }
  return in.substr(a, b - a);
}

const char* StatusText(int status) {
  switch (status) {
    case 101:
      return "Switching Protocols";
    case 200:
      return "OK";
    case 204:
      return "No Content";
    case 302:
      return "Found";
    case 400:
      return "Bad Request";
    case 401:
      return "Unauthorized";
    case 403:
      return "Forbidden";
    case 404:
      return "Not Found";
    case 405:
      return "Method Not Allowed";
    case 413:
      return "Payload Too Large";
    case 431:
      return "Request Header Fields Too Large";
    case 500:
      return "Internal Server Error";
    case 503:
      return "Service Unavailable";
    case 504:
      return "Gateway Timeout";
    default:
      return "Unknown";
  }
}

int HexVal(char ch) {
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

/// 头值里是否含某个逗号分隔的记号（大小写不敏感），如 Connection: keep-alive, Upgrade。
bool HasToken(const std::string& value, const char* token) {
  const std::string v = Lower(value);
  const std::string t = token;
  std::size_t at = 0;
  while (at <= v.size()) {
    std::size_t comma = v.find(',', at);
    if (comma == std::string::npos) {
      comma = v.size();
    }
    if (Trim(v.substr(at, comma - at)) == t) {
      return true;
    }
    at = comma + 1;
  }
  return false;
}

}  // namespace

std::string UrlDecode(const std::string& in) {
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    const char ch = in[i];
    if (ch == '%' && i + 2 < in.size()) {
      const int hi = HexVal(in[i + 1]);
      const int lo = HexVal(in[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>(hi * 16 + lo));
        i += 2;
        continue;
      }
    }
    out.push_back(ch == '+' ? ' ' : ch);
  }
  return out;
}

std::string HttpRequest::Header(const char* name) const {
  for (std::size_t i = 0; i < headers.size(); ++i) {
    if (headers[i].first == name) {
      return headers[i].second;
    }
  }
  return std::string();
}

bool HttpRequest::HasQuery(const char* key) const {
  const std::string k = key;
  std::size_t at = 0;
  while (at <= query.size()) {
    std::size_t amp = query.find('&', at);
    if (amp == std::string::npos) {
      amp = query.size();
    }
    const std::string part = query.substr(at, amp - at);
    const std::size_t eq = part.find('=');
    if (UrlDecode(part.substr(0, eq)) == k) {
      return true;
    }
    at = amp + 1;
  }
  return false;
}

std::string HttpRequest::Query(const char* key) const {
  const std::string k = key;
  std::size_t at = 0;
  while (at <= query.size()) {
    std::size_t amp = query.find('&', at);
    if (amp == std::string::npos) {
      amp = query.size();
    }
    const std::string part = query.substr(at, amp - at);
    const std::size_t eq = part.find('=');
    if (eq != std::string::npos && UrlDecode(part.substr(0, eq)) == k) {
      return UrlDecode(part.substr(eq + 1));
    }
    at = amp + 1;
  }
  return std::string();
}

HttpServer::HttpServer()
    : listen_fd_(net::kInvalidSocket), staged_fd_(net::kInvalidSocket),
      listen_prepared_(false), reuse_listener_(false), next_id_(1), handler_(0),
      poll_base_(0), poll_n_(0), polled_(false) {}

HttpServer::~HttpServer() { Close(); }

bool HttpServer::Listen(const std::string& spec) {
  Close();
  if (!PrepareListen(spec)) {
    return false;
  }
  CommitListen();
  return Active();
}

bool HttpServer::PrepareListen(const std::string& spec) {
  AbortListen();
  reuse_listener_ = Active() && SameListenAddress(spec, listen_spec_);
  if (!spec.empty() && !reuse_listener_) {
    staged_fd_ = ListenTcp(spec, "api");
    if (staged_fd_ == net::kInvalidSocket) {
      return false;
    }
  }
  staged_spec_ = spec;
  listen_prepared_ = true;
  return true;
}

void HttpServer::CommitListen() {
  if (!listen_prepared_) {
    return;
  }
  if (!reuse_listener_) {
    net::CloseSocket(listen_fd_);
    listen_fd_ = staged_fd_;
    staged_fd_ = net::kInvalidSocket;
    listen_spec_.swap(staged_spec_);
    polled_ = false;
  }
  AbortListen();
}

void HttpServer::AbortListen() {
  net::CloseSocket(staged_fd_);
  staged_fd_ = net::kInvalidSocket;
  staged_spec_.clear();
  listen_prepared_ = false;
  reuse_listener_ = false;
}

void HttpServer::Close() {
  AbortListen();
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    Kill(conns_[i]);
    delete conns_[i];
  }
  conns_.clear();
  net::CloseSocket(listen_fd_);
  listen_fd_ = net::kInvalidSocket;
  listen_spec_.clear();
  polled_ = false;
}

HttpConn* HttpServer::Find(std::uint64_t id) {
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    if (conns_[i]->id == id && !conns_[i]->dead) {
      return conns_[i];
    }
  }
  return 0;
}

void HttpServer::DropConnectionsExcept(const std::vector<std::uint64_t>& ids) {
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    HttpConn* c = conns_[i];
    bool preserve = false;
    for (std::size_t j = 0; j < ids.size(); ++j) {
      if (c->id == ids[j]) {
        preserve = true;
        break;
      }
    }
    if (preserve) {
      c->close_after = true;
      c->in.clear();
    } else {
      Kill(c);
    }
  }
}

void HttpServer::FillPoll(std::vector<net::PollFd>* pfds) {
  polled_ = false;
  if (pfds == 0 || (!Active() && conns_.empty())) {
    return;
  }
  poll_base_ = pfds->size();
  net::PollFd p;
  p.fd = listen_fd_;
  p.events = POLLIN;
  p.revents = 0;
  pfds->push_back(p);
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    p.fd = conns_[i]->dead ? net::kInvalidSocket : conns_[i]->fd;
    p.events = static_cast<short>(POLLIN | (conns_[i]->out.empty() ? 0 : POLLOUT));
    p.revents = 0;
    pfds->push_back(p);
  }
  poll_n_ = conns_.size();
  polled_ = true;
}

void HttpServer::Drive(const std::vector<net::PollFd>& pfds, std::int64_t now_ms) {
  if (!polled_ || poll_base_ + 1 + poll_n_ > pfds.size() ||
      pfds[poll_base_].fd != listen_fd_) {
    return;
  }
  polled_ = false;
  for (std::size_t i = 0; i < poll_n_ && i < conns_.size(); ++i) {
    HttpConn* c = conns_[i];
    const short ev = pfds[poll_base_ + 1 + i].revents;
    if (c->dead || ev == 0) {
      continue;
    }
    if ((ev & POLLOUT) != 0) {
      Flush(c);
    }
    if (!c->dead && (ev & (POLLIN | POLLHUP | POLLERR)) != 0) {
      c->idle_ms = now_ms;
      ReadConn(c);
    }
  }
  if (Active() && (pfds[poll_base_].revents & POLLIN) != 0) {
    Accept(now_ms);
  }
  std::size_t keep = 0;
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    HttpConn* c = conns_[i];
    if (!c->dead && c->stream == kStreamNone && !c->parked && c->out.empty() &&
        now_ms - c->idle_ms > kIdleMs) {
      Kill(c);
    }
    if (c->dead) {
      delete c;
      continue;
    }
    conns_[keep++] = c;
  }
  conns_.resize(keep);
}

void HttpServer::Accept(std::int64_t now_ms) {
  for (int n = 0; n < 16; ++n) {
    const net::Socket fd = net::AcceptSocket(listen_fd_, 0, 0);
    if (fd == net::kInvalidSocket) {
      return;
    }
    if (conns_.size() >= kMaxConns) {
      net::CloseSocket(fd);
      continue;
    }
    HttpConn* c = new HttpConn();
    c->fd = fd;
    c->id = next_id_++;
    c->idle_ms = now_ms;
    conns_.push_back(c);
  }
}

void HttpServer::Kill(HttpConn* c) {
  if (c->fd != net::kInvalidSocket) {
    net::CloseSocket(c->fd);
    c->fd = net::kInvalidSocket;
  }
  c->dead = true;
}

void HttpServer::ReadConn(HttpConn* c) {
  char buf[8192];
  for (;;) {
    const int n = net::Recv(c->fd, buf, sizeof(buf));
    if (n > 0) {
      if (c->stream != kStreamChunked) {
        c->in.append(buf, static_cast<std::size_t>(n));
      }
      if (c->in.size() > kMaxHead + kMaxBody) {
        Kill(c);
        return;
      }
      continue;
    }
    if (n == 0) {
      Kill(c);
      return;
    }
    const int error = net::LastSocketError();
    if (net::SocketInterrupted(error)) {
      continue;
    }
    if (!net::SocketWouldBlock(error)) {
      Kill(c);
      return;
    }
    break;
  }
  if (c->stream == kStreamWs) {
    ReadWs(c);
    return;
  }
  Parse(c);
}

void HttpServer::Parse(HttpConn* c) {
  while (!c->dead && !c->parked && c->stream == kStreamNone && !c->close_after &&
         ParseOne(c)) {
  }
}

void HttpServer::Resume(HttpConn* c) {
  if (c == 0 || c->dead) {
    return;
  }
  c->parked = false;
  Parse(c);
}

bool HttpServer::ParseOne(HttpConn* c) {
  const std::size_t end = c->in.find("\r\n\r\n");
  if (end == std::string::npos) {
    if (c->in.size() > kMaxHead) {
      c->close_after = true;
      Reply(c, 431, "text/plain", "header too large\n");
    }
    return false;
  }
  HttpRequest req;
  const std::string head = c->in.substr(0, end);
  std::size_t line_end = head.find("\r\n");
  const std::string first = head.substr(0, line_end);
  const std::size_t sp1 = first.find(' ');
  const std::size_t sp2 = first.rfind(' ');
  if (sp1 == std::string::npos || sp2 == sp1) {
    c->close_after = true;
    Reply(c, 400, "text/plain", "bad request\n");
    return false;
  }
  req.method = first.substr(0, sp1);
  const std::string target = first.substr(sp1 + 1, sp2 - sp1 - 1);
  const std::string version = first.substr(sp2 + 1);
  const std::size_t q = target.find('?');
  req.path = UrlDecode(target.substr(0, q));
  if (q != std::string::npos) {
    req.query = target.substr(q + 1);
  }
  while (line_end != std::string::npos) {
    const std::size_t from = line_end + 2;
    line_end = head.find("\r\n", from);
    const std::string line = head.substr(from, line_end == std::string::npos
                                                   ? std::string::npos
                                                   : line_end - from);
    const std::size_t colon = line.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    req.headers.push_back(
        std::make_pair(Lower(Trim(line.substr(0, colon))), Trim(line.substr(colon + 1))));
  }
  std::size_t body_n = 0;
  const std::string cl = req.Header("content-length");
  if (!cl.empty()) {
    body_n = static_cast<std::size_t>(std::strtoul(cl.c_str(), 0, 10));
  }
  if (body_n > kMaxBody) {
    c->close_after = true;
    Reply(c, 413, "text/plain", "body too large\n");
    return false;
  }
  if (c->in.size() < end + 4 + body_n) {
    return false;
  }
  req.body = c->in.substr(end + 4, body_n);
  c->in.erase(0, end + 4 + body_n);
  c->origin = req.Header("origin");
  c->pna = !req.Header("access-control-request-private-network").empty();
  if (version == "HTTP/1.0" || HasToken(req.Header("connection"), "close")) {
    c->close_after = true;
  }
  if (req.method == "OPTIONS") {
    ReplyHead(c, 204,
              "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n"
              "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
              "Access-Control-Max-Age: 600\r\n",
              std::string());
    return true;
  }
  if (handler_ == 0) {
    Reply(c, 503, "text/plain", "no handler\n");
    return true;
  }
  handler_->OnRequest(c, req);
  return true;
}

std::string HttpServer::CorsHead(const HttpConn* c) const {
  std::string allow;
  bool any = cors_.origins.empty();
  for (std::size_t i = 0; i < cors_.origins.size(); ++i) {
    if (cors_.origins[i] == "*") {
      any = true;
    } else if (!c->origin.empty() && cors_.origins[i] == c->origin) {
      allow = c->origin;
    }
  }
  std::string out;
  if (any) {
    out = "Access-Control-Allow-Origin: *\r\n";
  } else if (!allow.empty()) {
    out = "Access-Control-Allow-Origin: " + allow + "\r\nVary: Origin\r\n";
  }
  if (cors_.private_network && c->pna) {
    out += "Access-Control-Allow-Private-Network: true\r\n";
  }
  return out;
}

void HttpServer::ReplyHead(HttpConn* c, int status, const std::string& extra_head,
                           const std::string& body) {
  if (c == 0 || c->dead) {
    return;
  }
  char line[96];
  std::snprintf(line, sizeof(line), "HTTP/1.1 %d %s\r\n", status, StatusText(status));
  std::string head = line;
  head += CorsHead(c);
  head += extra_head;
  std::snprintf(line, sizeof(line), "Content-Length: %u\r\n",
                static_cast<unsigned>(body.size()));
  head += line;
  head += c->close_after ? "Connection: close\r\n\r\n" : "\r\n";
  c->out += head;
  c->out += body;
  Flush(c);
}

void HttpServer::Reply(HttpConn* c, int status, const char* ctype, const std::string& body) {
  std::string head;
  if (status != 204 && ctype != 0) {
    head = std::string("Content-Type: ") + ctype + "\r\n";
  }
  ReplyHead(c, status, head, status == 204 ? std::string() : body);
}

bool HttpServer::UpgradeWs(HttpConn* c, const HttpRequest& req) {
  const std::string key = req.Header("sec-websocket-key");
  if (key.empty() || !HasToken(req.Header("upgrade"), "websocket")) {
    return false;
  }
  std::string accept;
  if (!ws::AcceptKey(key, &accept)) {
    c->close_after = true;
    Reply(c, 503, "text/plain", "websocket handshake failed\n");
    return true;
  }
  std::string head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                     "Connection: Upgrade\r\nSec-WebSocket-Accept: ";
  head += accept;
  head += "\r\n";
  head += CorsHead(c);
  head += "\r\n";
  c->out += head;
  c->stream = kStreamWs;
  c->close_after = false;
  Flush(c);
  ReadWs(c);
  return true;
}

void HttpServer::StartChunked(HttpConn* c, const char* ctype) {
  std::string head = "HTTP/1.1 200 OK\r\n";
  head += CorsHead(c);
  head += std::string("Content-Type: ") + ctype + "\r\n";
  head += "Transfer-Encoding: chunked\r\nCache-Control: no-cache\r\n\r\n";
  c->out += head;
  c->stream = kStreamChunked;
  c->in.clear();
  Flush(c);
}

void HttpServer::Push(HttpConn* c, const std::string& text) {
  if (c == 0 || c->dead) {
    return;
  }
  if (c->out.size() > kMaxOut) {
    Kill(c);
    return;
  }
  if (c->stream == kStreamWs) {
    const std::size_t n = text.size();
    c->out.push_back(static_cast<char>(0x81));
    if (n < 126) {
      c->out.push_back(static_cast<char>(n));
    } else if (n < 65536) {
      c->out.push_back(static_cast<char>(126));
      c->out.push_back(static_cast<char>((n >> 8) & 0xff));
      c->out.push_back(static_cast<char>(n & 0xff));
    } else {
      c->out.push_back(static_cast<char>(127));
      for (int i = 7; i >= 0; --i) {
        c->out.push_back(static_cast<char>((static_cast<std::uint64_t>(n) >> (8 * i)) & 0xff));
      }
    }
    c->out += text;
  } else if (c->stream == kStreamChunked) {
    char len[16];
    std::snprintf(len, sizeof(len), "%x\r\n", static_cast<unsigned>(text.size() + 1));
    c->out += len;
    c->out += text;
    c->out += "\n\r\n";
  } else {
    return;
  }
  Flush(c);
}

void HttpServer::ReadWs(HttpConn* c) {
  for (;;) {
    const std::string& in = c->in;
    if (in.size() < 2) {
      return;
    }
    const std::uint8_t b0 = static_cast<std::uint8_t>(in[0]);
    const std::uint8_t b1 = static_cast<std::uint8_t>(in[1]);
    const int op = b0 & 0x0f;
    const bool masked = (b1 & 0x80) != 0;
    std::uint64_t len = b1 & 0x7f;
    std::size_t at = 2;
    if (len == 126) {
      if (in.size() < 4) {
        return;
      }
      len = (static_cast<std::uint64_t>(static_cast<std::uint8_t>(in[2])) << 8) |
            static_cast<std::uint8_t>(in[3]);
      at = 4;
    } else if (len == 127) {
      if (in.size() < 10) {
        return;
      }
      len = 0;
      for (int i = 0; i < 8; ++i) {
        len = (len << 8) | static_cast<std::uint8_t>(in[2 + i]);
      }
      at = 10;
    }
    if (len > kMaxBody) {
      Kill(c);
      return;
    }
    const std::size_t mask_at = at;
    if (masked) {
      at += 4;
    }
    if (in.size() < at + len) {
      return;
    }
    std::string payload = in.substr(at, static_cast<std::size_t>(len));
    if (masked) {
      for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>(payload[i] ^ in[mask_at + (i & 3)]);
      }
    }
    c->in.erase(0, at + static_cast<std::size_t>(len));
    if (op == 0x8) {
      c->out += std::string("\x88\x00", 2);
      c->close_after = true;
      Flush(c);
      return;
    }
    if (op == 0x9) {
      c->out.push_back(static_cast<char>(0x8a));
      c->out.push_back(static_cast<char>(payload.size() < 126 ? payload.size() : 0));
      if (payload.size() < 126) {
        c->out += payload;
      }
      Flush(c);
    }
  }
}

void HttpServer::Flush(HttpConn* c) {
  while (!c->out.empty() && !c->dead) {
    const int n = net::Send(c->fd, c->out.data(), c->out.size());
    if (n > 0) {
      c->out.erase(0, static_cast<std::size_t>(n));
      continue;
    }
    const int error = n < 0 ? net::LastSocketError() : 0;
    if (n < 0 && net::SocketInterrupted(error)) {
      continue;
    }
    if (n < 0 && net::SocketWouldBlock(error)) {
      return;
    }
    Kill(c);
    return;
  }
  if (c->out.empty() && c->close_after && !c->parked) {
    Kill(c);
  }
}

}  // namespace api
}  // namespace stack
}  // namespace pcli
