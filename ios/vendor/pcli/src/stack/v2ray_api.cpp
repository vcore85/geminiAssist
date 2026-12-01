#include "api_service.hpp"
#include "pcli/log.hpp"
#include "pcli/net/hpack.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/conn_track.hpp"

#include <fcntl.h>
#include <regex.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace pcli {
namespace stack {
namespace api {
namespace {

const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const std::size_t kPrefaceLen = 24;
const std::size_t kMaxFrame = 16384;
const std::size_t kMaxMsg = 65536;
const std::size_t kMaxConns = 16;
const std::size_t kMaxStreams = 8;
const std::int64_t kIdleMs = 300000;

enum FrameType {
  kData = 0,
  kHeaders = 1,
  kRstStream = 3,
  kSettings = 4,
  kPing = 6,
  kGoaway = 7,
  kWindowUpdate = 8,
  kContinuation = 9
};

const std::uint8_t kEndStream = 0x1;
const std::uint8_t kAck = 0x1;
const std::uint8_t kEndHeaders = 0x4;
const std::uint8_t kPadded = 0x8;
const std::uint8_t kPriority = 0x20;

// ---------- 最小 protobuf ----------

void PutVarint(std::string* out, std::uint64_t v) {
  while (v >= 0x80) {
    out->push_back(static_cast<char>((v & 0x7f) | 0x80));
    v >>= 7;
  }
  out->push_back(static_cast<char>(v));
}

void PutBytes(std::string* out, int field, const std::string& v) {
  PutVarint(out, static_cast<std::uint64_t>(field) << 3 | 2);
  PutVarint(out, v.size());
  *out += v;
}

void PutUint(std::string* out, int field, std::uint64_t v) {
  if (v == 0) {
    return;
  }
  PutVarint(out, static_cast<std::uint64_t>(field) << 3);
  PutVarint(out, v);
}

bool GetVarint(const std::string& in, std::size_t* at, std::uint64_t* v) {
  *v = 0;
  for (int shift = 0; shift < 64 && *at < in.size(); shift += 7) {
    const std::uint8_t b = static_cast<std::uint8_t>(in[(*at)++]);
    *v |= static_cast<std::uint64_t>(b & 0x7f) << shift;
    if ((b & 0x80) == 0) {
      return true;
    }
  }
  return false;
}

/// 请求里用得到的字段：1 号字符串、2 号 bool、3 号重复字符串、4 号 bool。
struct StatsReq {
  std::string name;
  bool reset;
  std::vector<std::string> patterns;
  bool regexp;
  StatsReq() : reset(false), regexp(false) {}
};

bool ParseReq(const std::string& in, StatsReq* out) {
  std::size_t at = 0;
  while (at < in.size()) {
    std::uint64_t key = 0;
    if (!GetVarint(in, &at, &key)) {
      return false;
    }
    const int field = static_cast<int>(key >> 3);
    const int wire = static_cast<int>(key & 7);
    if (wire == 0) {
      std::uint64_t v = 0;
      if (!GetVarint(in, &at, &v)) {
        return false;
      }
      if (field == 2) {
        out->reset = v != 0;
      } else if (field == 4) {
        out->regexp = v != 0;
      }
    } else if (wire == 2) {
      std::uint64_t n = 0;
      if (!GetVarint(in, &at, &n) || n > in.size() - at) {
        return false;
      }
      const std::string s = in.substr(at, static_cast<std::size_t>(n));
      at += static_cast<std::size_t>(n);
      if (field == 1) {
        out->name = s;
      } else if (field == 3) {
        out->patterns.push_back(s);
      }
    } else if (wire == 1) {
      at += 8;
    } else if (wire == 5) {
      at += 4;
    } else {
      return false;
    }
  }
  return at == in.size();
}

std::string StatMsg(const std::string& name, std::uint64_t value) {
  std::string out;
  PutBytes(&out, 1, name);
  PutUint(&out, 2, value);
  return out;
}

// ---------- h2 帧 ----------

void PutFrame(std::string* out, int type, std::uint8_t flags, std::uint32_t stream,
              const std::string& payload) {
  const std::size_t n = payload.size();
  out->push_back(static_cast<char>((n >> 16) & 0xff));
  out->push_back(static_cast<char>((n >> 8) & 0xff));
  out->push_back(static_cast<char>(n & 0xff));
  out->push_back(static_cast<char>(type));
  out->push_back(static_cast<char>(flags));
  out->push_back(static_cast<char>((stream >> 24) & 0x7f));
  out->push_back(static_cast<char>((stream >> 16) & 0xff));
  out->push_back(static_cast<char>((stream >> 8) & 0xff));
  out->push_back(static_cast<char>(stream & 0xff));
  *out += payload;
}

std::string U32Be(std::uint32_t v) {
  std::string s(4, '\0');
  s[0] = static_cast<char>((v >> 24) & 0xff);
  s[1] = static_cast<char>((v >> 16) & 0xff);
  s[2] = static_cast<char>((v >> 8) & 0xff);
  s[3] = static_cast<char>(v & 0xff);
  return s;
}

std::string Block(const std::vector<std::pair<std::string, std::string> >& hdrs) {
  std::vector<std::uint8_t> raw;
  for (std::size_t i = 0; i < hdrs.size(); ++i) {
    hpack::PutLiteral(&raw, hdrs[i].first, hdrs[i].second);
  }
  return std::string(raw.begin(), raw.end());
}

struct H2Stream {
  std::string path;
  std::string data;
  bool have_headers;
  H2Stream() : have_headers(false) {}
};

struct H2Conn {
  int fd;
  std::string in;
  std::string out;
  bool preface;
  bool dead;
  bool closing;
  std::int64_t idle_ms;
  hpack::Decoder dec;
  std::map<std::uint32_t, H2Stream> streams;
  /// HEADERS 没带 END_HEADERS 时，后面 CONTINUATION 的流号和攒着的块。
  std::uint32_t cont_stream;
  bool cont_end_stream;
  std::string cont_block;
  H2Conn()
      : fd(-1), preface(false), dead(false), closing(false), idle_ms(0), cont_stream(0),
        cont_end_stream(false) {}
};

class V2rayApi : public Service {
 public:
  explicit V2rayApi(route::Table* table) : table_(table), listen_fd_(-1), base_(0), n_(0) {}

  ~V2rayApi() {
    for (std::size_t i = 0; i < conns_.size(); ++i) {
      Close(conns_[i]);
      delete conns_[i];
    }
    if (listen_fd_ >= 0) {
      ::close(listen_fd_);
    }
  }

  bool Open() {
    listen_fd_ = ListenTcp(table_->Api().v2ray_listen, "v2ray_api");
    if (listen_fd_ < 0) {
      return false;
    }
    PCLI_LOG_INFO << "v2ray_api listen=" << table_->Api().v2ray_listen
                  << " stats=" << (table_->Api().stats ? "on" : "off");
    return true;
  }

  void FillPoll(std::vector<pollfd>* pfds) override {
    base_ = pfds->size();
    pollfd p;
    p.fd = listen_fd_;
    p.events = POLLIN;
    p.revents = 0;
    pfds->push_back(p);
    for (std::size_t i = 0; i < conns_.size(); ++i) {
      p.fd = conns_[i]->dead ? -1 : conns_[i]->fd;
      p.events = static_cast<short>(POLLIN | (conns_[i]->out.empty() ? 0 : POLLOUT));
      pfds->push_back(p);
    }
    n_ = conns_.size();
  }

  void Drive(const std::vector<pollfd>& pfds, std::int64_t now_ms) override;

  int WaitMs(std::int64_t) const override { return -1; }

 private:
  void Accept(std::int64_t now_ms);
  void Read(H2Conn* c);
  void Flush(H2Conn* c);
  void Close(H2Conn* c);
  void Fail(H2Conn* c, std::uint32_t code);
  bool OneFrame(H2Conn* c);
  void OnHeaders(H2Conn* c, std::uint32_t sid, const std::string& block, bool end_stream);
  void OnData(H2Conn* c, std::uint32_t sid, const std::string& data, bool end_stream);
  void Answer(H2Conn* c, std::uint32_t sid, const H2Stream& s);
  void Reply(H2Conn* c, std::uint32_t sid, int status, const std::string& msg,
             const std::string& body);
  bool Wanted(const NamedCounter& c) const;
  void Collect(std::vector<std::pair<std::string, std::atomic<std::uint64_t>*> >* out) const;

  route::Table* table_;
  int listen_fd_;
  std::size_t base_;
  std::size_t n_;
  std::vector<H2Conn*> conns_;
};

void V2rayApi::Drive(const std::vector<pollfd>& pfds, std::int64_t now_ms) {
  if (listen_fd_ < 0 || base_ + 1 + n_ > pfds.size() || pfds[base_].fd != listen_fd_) {
    return;
  }
  for (std::size_t i = 0; i < n_ && i < conns_.size(); ++i) {
    H2Conn* c = conns_[i];
    const short ev = pfds[base_ + 1 + i].revents;
    if (c->dead || ev == 0) {
      continue;
    }
    if ((ev & POLLOUT) != 0) {
      Flush(c);
    }
    if (!c->dead && (ev & (POLLIN | POLLHUP | POLLERR)) != 0) {
      c->idle_ms = now_ms;
      Read(c);
    }
  }
  if ((pfds[base_].revents & POLLIN) != 0) {
    Accept(now_ms);
  }
  std::size_t keep = 0;
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    H2Conn* c = conns_[i];
    if (!c->dead && now_ms - c->idle_ms > kIdleMs) {
      Close(c);
    }
    if (c->dead) {
      delete c;
      continue;
    }
    conns_[keep++] = c;
  }
  conns_.resize(keep);
}

void V2rayApi::Accept(std::int64_t now_ms) {
  for (int i = 0; i < 8; ++i) {
    const int fd = ::accept(listen_fd_, 0, 0);
    if (fd < 0) {
      return;
    }
    if (conns_.size() >= kMaxConns) {
      ::close(fd);
      continue;
    }
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    H2Conn* c = new H2Conn();
    c->fd = fd;
    c->idle_ms = now_ms;
    // 服务端连接序言：一个 SETTINGS（最多 8 条并发流）。
    std::string settings;
    settings.push_back(0);
    settings.push_back(3);
    settings += U32Be(static_cast<std::uint32_t>(kMaxStreams));
    PutFrame(&c->out, kSettings, 0, 0, settings);
    conns_.push_back(c);
    Flush(c);
  }
}

void V2rayApi::Close(H2Conn* c) {
  if (c->fd >= 0) {
    ::close(c->fd);
    c->fd = -1;
  }
  c->dead = true;
}

void V2rayApi::Flush(H2Conn* c) {
  while (!c->out.empty() && !c->dead) {
    const ssize_t n = ::send(c->fd, c->out.data(), c->out.size(), MSG_NOSIGNAL);
    if (n > 0) {
      c->out.erase(0, static_cast<std::size_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
      return;
    }
    Close(c);
    return;
  }
  if (c->out.empty() && c->closing) {
    Close(c);
  }
}

void V2rayApi::Fail(H2Conn* c, std::uint32_t code) {
  std::string body = U32Be(0) + U32Be(code);
  PutFrame(&c->out, kGoaway, 0, 0, body);
  c->closing = true;
  Flush(c);
}

void V2rayApi::Read(H2Conn* c) {
  char buf[8192];
  for (;;) {
    const ssize_t n = ::recv(c->fd, buf, sizeof(buf), 0);
    if (n > 0) {
      c->in.append(buf, static_cast<std::size_t>(n));
      if (c->in.size() > kMaxMsg + 2 * kMaxFrame) {
        Fail(c, 0xb);
        return;
      }
      continue;
    }
    if (n == 0) {
      Close(c);
      return;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      Close(c);
      return;
    }
    break;
  }
  if (!c->preface) {
    if (c->in.size() < kPrefaceLen) {
      return;
    }
    if (c->in.compare(0, kPrefaceLen, kPreface) != 0) {
      Close(c);
      return;
    }
    c->in.erase(0, kPrefaceLen);
    c->preface = true;
  }
  while (!c->dead && !c->closing && OneFrame(c)) {
  }
  Flush(c);
}

bool V2rayApi::OneFrame(H2Conn* c) {
  if (c->in.size() < 9) {
    return false;
  }
  const std::uint8_t* h = reinterpret_cast<const std::uint8_t*>(c->in.data());
  const std::size_t len = (static_cast<std::size_t>(h[0]) << 16) | (h[1] << 8) | h[2];
  const int type = h[3];
  const std::uint8_t flags = h[4];
  const std::uint32_t sid = ((static_cast<std::uint32_t>(h[5]) & 0x7f) << 24) | (h[6] << 16) |
                            (h[7] << 8) | h[8];
  if (len > kMaxFrame) {
    Fail(c, 0x6);
    return false;
  }
  if (c->in.size() < 9 + len) {
    return false;
  }
  std::string payload = c->in.substr(9, len);
  c->in.erase(0, 9 + len);
  if (c->cont_stream != 0 && type != kContinuation) {
    Fail(c, 0x1);
    return false;
  }
  if ((type == kData || type == kHeaders) && (flags & kPadded) != 0) {
    const std::size_t pad = payload.empty() ? 0 : static_cast<std::uint8_t>(payload[0]);
    if (payload.empty() || pad + 1 > payload.size()) {
      Fail(c, 0x1);
      return false;
    }
    payload = payload.substr(1, payload.size() - 1 - pad);
  }
  switch (type) {
    case kSettings:
      if ((flags & kAck) == 0) {
        PutFrame(&c->out, kSettings, kAck, 0, std::string());
      }
      break;
    case kPing:
      if ((flags & kAck) == 0) {
        PutFrame(&c->out, kPing, kAck, 0, payload);
      }
      break;
    case kGoaway:
      c->closing = true;
      break;
    case kRstStream:
      c->streams.erase(sid);
      break;
    case kHeaders:
      if (sid == 0) {
        Fail(c, 0x1);
        return false;
      }
      if ((flags & kPriority) != 0) {
        payload = payload.size() >= 5 ? payload.substr(5) : std::string();
      }
      if ((flags & kEndHeaders) == 0) {
        c->cont_stream = sid;
        c->cont_end_stream = (flags & kEndStream) != 0;
        c->cont_block = payload;
        break;
      }
      OnHeaders(c, sid, payload, (flags & kEndStream) != 0);
      break;
    case kContinuation:
      if (sid != c->cont_stream || c->cont_block.size() + payload.size() > kMaxMsg) {
        Fail(c, 0x1);
        return false;
      }
      c->cont_block += payload;
      if ((flags & kEndHeaders) != 0) {
        const std::string block = c->cont_block;
        c->cont_stream = 0;
        c->cont_block.clear();
        OnHeaders(c, sid, block, c->cont_end_stream);
      }
      break;
    case kData:
      OnData(c, sid, payload, (flags & kEndStream) != 0);
      break;
    default:
      // WINDOW_UPDATE / PRIORITY / 未知帧：回包都很小，不做发送侧流控。
      break;
  }
  return !c->dead;
}

void V2rayApi::OnHeaders(H2Conn* c, std::uint32_t sid, const std::string& block,
                         bool end_stream) {
  std::vector<hpack::Header> hdrs;
  if (!c->dec.Decode(reinterpret_cast<const std::uint8_t*>(block.data()), block.size(),
                     &hdrs)) {
    Fail(c, 0x9);
    return;
  }
  std::map<std::uint32_t, H2Stream>::iterator it = c->streams.find(sid);
  if (it == c->streams.end()) {
    if (c->streams.size() >= kMaxStreams) {
      PutFrame(&c->out, kRstStream, 0, sid, U32Be(0x7));
      return;
    }
    it = c->streams.insert(std::make_pair(sid, H2Stream())).first;
  }
  H2Stream& s = it->second;
  if (!s.have_headers) {
    s.have_headers = true;
    for (std::size_t i = 0; i < hdrs.size(); ++i) {
      if (hdrs[i].first == ":path") {
        s.path = hdrs[i].second;
      }
    }
  }
  if (end_stream) {
    const H2Stream done = s;
    c->streams.erase(it);
    Answer(c, sid, done);
  }
}

void V2rayApi::OnData(H2Conn* c, std::uint32_t sid, const std::string& data, bool end_stream) {
  if (!data.empty()) {
    // 收到多少就还多少，客户端不会因为窗口卡住。
    PutFrame(&c->out, kWindowUpdate, 0, 0, U32Be(static_cast<std::uint32_t>(data.size())));
  }
  std::map<std::uint32_t, H2Stream>::iterator it = c->streams.find(sid);
  if (it == c->streams.end()) {
    return;
  }
  H2Stream& s = it->second;
  if (s.data.size() + data.size() > kMaxMsg) {
    PutFrame(&c->out, kRstStream, 0, sid, U32Be(0xb));
    c->streams.erase(it);
    return;
  }
  s.data += data;
  if (!data.empty() && !end_stream) {
    PutFrame(&c->out, kWindowUpdate, 0, sid, U32Be(static_cast<std::uint32_t>(data.size())));
  }
  if (end_stream) {
    const H2Stream done = s;
    c->streams.erase(it);
    Answer(c, sid, done);
  }
}

void V2rayApi::Reply(H2Conn* c, std::uint32_t sid, int status, const std::string& msg,
                     const std::string& body) {
  std::vector<std::pair<std::string, std::string> > head;
  head.push_back(std::make_pair(std::string(":status"), std::string("200")));
  head.push_back(std::make_pair(std::string("content-type"), std::string("application/grpc")));
  std::vector<std::pair<std::string, std::string> > trail;
  char code[16];
  std::snprintf(code, sizeof(code), "%d", status);
  trail.push_back(std::make_pair(std::string("grpc-status"), std::string(code)));
  if (!msg.empty()) {
    trail.push_back(std::make_pair(std::string("grpc-message"), msg));
  }
  if (status != 0) {
    // 只有尾部的应答：一个 HEADERS 带齐全部字段并结束流。
    head.insert(head.end(), trail.begin(), trail.end());
    PutFrame(&c->out, kHeaders, kEndHeaders | kEndStream, sid, Block(head));
    return;
  }
  PutFrame(&c->out, kHeaders, kEndHeaders, sid, Block(head));
  std::string framed;
  framed.push_back(0);
  framed += U32Be(static_cast<std::uint32_t>(body.size()));
  framed += body;
  for (std::size_t at = 0; at < framed.size(); at += kMaxFrame) {
    PutFrame(&c->out, kData, 0, sid, framed.substr(at, kMaxFrame));
  }
  PutFrame(&c->out, kHeaders, kEndHeaders | kEndStream, sid, Block(trail));
}

bool V2rayApi::Wanted(const NamedCounter& c) const {
  const route::ApiConfig& cfg = table_->Api();
  const std::vector<std::string>& list = c.inbound ? cfg.stats_inbounds : cfg.stats_outbounds;
  if (list.empty()) {
    return true;
  }
  for (std::size_t i = 0; i < list.size(); ++i) {
    if (list[i] == c.tag) {
      return true;
    }
  }
  return false;
}

void V2rayApi::Collect(
    std::vector<std::pair<std::string, std::atomic<std::uint64_t>*> >* out) const {
  out->clear();
  if (!table_->Api().stats) {
    return;
  }
  std::vector<NamedCounter> counters;
  ConnTrack::Instance().Counters(&counters);
  for (std::size_t i = 0; i < counters.size(); ++i) {
    if (!Wanted(counters[i])) {
      continue;
    }
    const std::string head = std::string(counters[i].inbound ? "inbound>>>" : "outbound>>>") +
                             counters[i].tag + ">>>traffic>>>";
    out->push_back(std::make_pair(head + "uplink", &counters[i].counter->up));
    out->push_back(std::make_pair(head + "downlink", &counters[i].counter->down));
  }
}

std::uint64_t ReadCounter(std::atomic<std::uint64_t>* c, bool reset) {
  return reset ? c->exchange(0, std::memory_order_relaxed)
               : c->load(std::memory_order_relaxed);
}

void V2rayApi::Answer(H2Conn* c, std::uint32_t sid, const H2Stream& s) {
  const std::size_t slash = s.path.rfind('/');
  const std::string service = slash == std::string::npos ? std::string() : s.path.substr(0, slash);
  const std::string method = slash == std::string::npos ? s.path : s.path.substr(slash + 1);
  if (service != "/xray.app.stats.command.StatsService" &&
      service != "/v2ray.core.app.stats.command.StatsService") {
    Reply(c, sid, 12, "unknown service", std::string());
    return;
  }
  StatsReq req;
  if (s.data.size() < 5 || s.data[0] != 0 ||
      !ParseReq(s.data.substr(5), &req)) {
    Reply(c, sid, 3, "bad request", std::string());
    return;
  }
  std::vector<std::pair<std::string, std::atomic<std::uint64_t>*> > all;
  Collect(&all);
  std::string body;
  if (method == "GetStats") {
    for (std::size_t i = 0; i < all.size(); ++i) {
      if (all[i].first == req.name) {
        PutBytes(&body, 1, StatMsg(all[i].first, ReadCounter(all[i].second, req.reset)));
        Reply(c, sid, 0, std::string(), body);
        return;
      }
    }
    Reply(c, sid, 2, req.name + " not found.", std::string());
    return;
  }
  if (method == "QueryStats") {
    std::vector<std::string> pats = req.patterns;
    if (!req.name.empty()) {
      pats.push_back(req.name);
    }
    std::vector<regex_t> res;
    for (std::size_t i = 0; req.regexp && i < pats.size(); ++i) {
      regex_t re;
      if (regcomp(&re, pats[i].c_str(), REG_EXTENDED | REG_NOSUB) != 0) {
        for (std::size_t k = 0; k < res.size(); ++k) {
          regfree(&res[k]);
        }
        Reply(c, sid, 3, "bad regexp " + pats[i], std::string());
        return;
      }
      res.push_back(re);
    }
    for (std::size_t i = 0; i < all.size(); ++i) {
      bool hit = pats.empty();
      for (std::size_t p = 0; !hit && p < pats.size(); ++p) {
        hit = req.regexp ? regexec(&res[p], all[i].first.c_str(), 0, 0, 0) == 0
                         : all[i].first.find(pats[p]) != std::string::npos;
      }
      if (hit) {
        PutBytes(&body, 1, StatMsg(all[i].first, ReadCounter(all[i].second, req.reset)));
      }
    }
    for (std::size_t k = 0; k < res.size(); ++k) {
      regfree(&res[k]);
    }
    Reply(c, sid, 0, std::string(), body);
    return;
  }
  if (method == "GetSysStats") {
    const std::uint64_t rss = RssBytes();
    PutUint(&body, 1, 1);
    PutUint(&body, 3, rss);
    PutUint(&body, 4, rss);
    PutUint(&body, 5, rss);
    PutUint(&body, 10, UptimeSec());
    Reply(c, sid, 0, std::string(), body);
    return;
  }
  Reply(c, sid, 12, "unimplemented " + method, std::string());
}

}  // namespace

Service* NewV2rayApi(route::Table* table) {
  V2rayApi* api = new V2rayApi(table);
  if (!api->Open()) {
    delete api;
    return 0;
  }
  return api;
}

}  // namespace api
}  // namespace stack
}  // namespace pcli
