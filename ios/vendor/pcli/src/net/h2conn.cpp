// HTTP/2 客户端连接（RFC 9113 的客户端子集）：gun、XHTTP、TrustTunnel 共用一份分帧。
#include "pcli/net/h2conn.hpp"

#include "pcli/net/socket.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>

#include "pcli/log.hpp"
#include "pcli/net/tls.hpp"

namespace pcli {
namespace h2 {
namespace {

const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const std::int64_t kDefaultWindow = 65535;
/// 我们收的最大帧（不发 SETTINGS_MAX_FRAME_SIZE，用缺省值）。
const std::size_t kMaxFrame = 16384;
/// 发送缓冲超过这个量就不再收新正文，等套接字写空。
const std::size_t kTxHigh = 256 * 1024;

const std::uint8_t kData = 0x00;
const std::uint8_t kHeaders = 0x01;
const std::uint8_t kRst = 0x03;
const std::uint8_t kSettings = 0x04;
const std::uint8_t kPing = 0x06;
const std::uint8_t kGoaway = 0x07;
const std::uint8_t kWindowUpdate = 0x08;
const std::uint8_t kContinuation = 0x09;
const std::uint8_t kEndStream = 0x01;
const std::uint8_t kAck = 0x01;
const std::uint8_t kEndHeaders = 0x04;
const std::uint8_t kPadded = 0x08;
const std::uint8_t kPriority = 0x20;

std::uint32_t Be32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

void PutBe32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 24) & 0xff);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xff);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xff);
  p[3] = static_cast<std::uint8_t>(v & 0xff);
}

}  // namespace

Conn::Conn()
    : fd_(net::kInvalidSocket), tls_(0), dead_(false), eof_(false), goaway_(false), hdr_stream_(0),
      hdr_end_stream_(false), conn_send_(kDefaultWindow), peer_init_(kDefaultWindow),
      peer_frame_(kMaxFrame), peer_streams_(100), conn_unacked_(0), next_id_(1), ping_acks_(0), rx_total_(0) {}

Conn::~Conn() {}

bool Conn::Open(net::Socket fd, tls::Session* tls, const Opts& opts) {
  if ((fd == net::kInvalidSocket && tls == 0) || opts.stream_window == 0 || opts.stream_window > 0x7fffffffu ||
      opts.conn_window < kDefaultWindow || opts.conn_window > 0x7fffffffu) {
    return false;
  }
  fd_ = fd;
  tls_ = tls;
  opts_ = opts;
  tx_.insert(tx_.end(), kPreface, kPreface + sizeof(kPreface) - 1);
  // ENABLE_PUSH=0，INITIAL_WINDOW_SIZE=每流窗口。
  std::uint8_t settings[12] = {0, 2, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0};
  PutBe32(settings + 8, opts.stream_window);
  PutFrame(kSettings, 0, 0, settings, sizeof(settings));
  if (opts.conn_window > kDefaultWindow) {
    PutWindowUpdate(0, static_cast<std::uint32_t>(opts.conn_window - kDefaultWindow));
  }
  return true;
}

int Conn::IoWrite(const std::uint8_t* p, std::size_t n) {
  if (tls_ != 0) {
    return tls_->Write(p, n);
  }
  const int w = net::Send(fd_, p, n);
  if (w > 0) {
    return w;
  }
  const int err = net::LastSocketError();
  return (w < 0 && (net::SocketWouldBlock(err) || net::SocketInterrupted(err))) ? -1 : -2;
}

int Conn::IoRead(std::uint8_t* p, std::size_t n) {
  if (tls_ != 0) {
    return tls_->Read(p, n);
  }
  const int r = net::Recv(fd_, p, n);
  if (r >= 0) {
    return r;
  }
  const int err = net::LastSocketError();
  return (net::SocketWouldBlock(err) || net::SocketInterrupted(err)) ? -1 : -2;
}

void Conn::PutFrame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream,
                    const std::uint8_t* p, std::size_t n) {
  tx_.push_back(static_cast<std::uint8_t>((n >> 16) & 0xff));
  tx_.push_back(static_cast<std::uint8_t>((n >> 8) & 0xff));
  tx_.push_back(static_cast<std::uint8_t>(n & 0xff));
  tx_.push_back(type);
  tx_.push_back(flags);
  std::uint8_t sid[4];
  PutBe32(sid, stream & 0x7fffffffu);
  tx_.insert(tx_.end(), sid, sid + 4);
  if (n > 0 && p != 0) {
    tx_.insert(tx_.end(), p, p + n);
  }
}

void Conn::PutWindowUpdate(std::uint32_t stream, std::uint32_t incr) {
  std::uint8_t p[4];
  PutBe32(p, incr & 0x7fffffffu);
  PutFrame(kWindowUpdate, 0, stream, p, 4);
}

Conn::Stream* Conn::Find(std::uint32_t id) {
  std::map<std::uint32_t, Stream>::iterator it = streams_.find(id);
  return it == streams_.end() ? 0 : &it->second;
}

const Conn::Stream* Conn::Find(std::uint32_t id) const {
  std::map<std::uint32_t, Stream>::const_iterator it = streams_.find(id);
  return it == streams_.end() ? 0 : &it->second;
}

int Conn::OpenStream(const Request& req) {
  if (dead_ || goaway_ || streams_.size() >= peer_streams_ || next_id_ > 0x7ffffff0u) {
    return -1;
  }
  const bool connect = req.method == "CONNECT";
  std::vector<std::uint8_t> block;
  hpack::PutLiteral(&block, ":method", req.method);
  if (!connect) {
    hpack::PutLiteral(&block, ":scheme", tls_ != 0 ? "https" : "http");
    hpack::PutLiteral(&block, ":path", req.path);
  }
  hpack::PutLiteral(&block, ":authority", req.authority);
  for (std::size_t i = 0; i < req.headers.size(); ++i) {
    // HTTP/2 的头名必须小写。
    std::string name = req.headers[i].first;
    for (std::size_t k = 0; k < name.size(); ++k) {
      if (name[k] >= 'A' && name[k] <= 'Z') {
        name[k] = static_cast<char>(name[k] - 'A' + 'a');
      }
    }
    hpack::PutLiteral(&block, name, req.headers[i].second);
  }
  const std::uint32_t id = next_id_;
  next_id_ += 2;
  // 头部块超过对端最大帧时拆成 HEADERS + CONTINUATION。
  std::size_t off = 0;
  bool first = true;
  do {
    const std::size_t n = block.size() - off < peer_frame_ ? block.size() - off : peer_frame_;
    const bool last = off + n >= block.size();
    std::uint8_t flags = last ? kEndHeaders : 0;
    if (first && req.end_stream) {
      flags = static_cast<std::uint8_t>(flags | kEndStream);
    }
    PutFrame(first ? kHeaders : kContinuation, flags, id, block.empty() ? 0 : &block[off], n);
    off += n;
    first = false;
  } while (off < block.size());
  Stream& s = streams_[id];
  s.send_window = peer_init_;
  s.local_fin = req.end_stream;
  return static_cast<int>(id);
}

std::int64_t Conn::SendRoom(std::uint32_t id) const {
  const Stream* s = Find(id);
  if (s == 0 || dead_ || s->local_fin || s->reset || tx_.size() >= kTxHigh) {
    return 0;
  }
  const std::int64_t room = conn_send_ < s->send_window ? conn_send_ : s->send_window;
  return room > 0 ? room : 0;
}

std::int64_t Conn::NewStreamRoom() const {
  if (dead_ || goaway_ || tx_.size() >= kTxHigh) {
    return 0;
  }
  const std::int64_t room = conn_send_ < peer_init_ ? conn_send_ : peer_init_;
  return room > 0 ? room : 0;
}

int Conn::Send(std::uint32_t id, const std::uint8_t* data, std::size_t n, bool fin) {
  Stream* s = Find(id);
  if (s == 0 || dead_ || s->local_fin || s->reset) {
    return -1;
  }
  std::size_t take = 0;
  if (n > 0 && data != 0) {
    const std::int64_t room = SendRoom(id);
    take = static_cast<std::int64_t>(n) < room ? n : static_cast<std::size_t>(room);
  }
  for (std::size_t off = 0; off < take;) {
    const std::size_t len = take - off < peer_frame_ ? take - off : peer_frame_;
    const bool end = fin && take == n && off + len >= take;
    PutFrame(kData, end ? kEndStream : 0, id, data + off, len);
    off += len;
  }
  s->send_window -= static_cast<std::int64_t>(take);
  conn_send_ -= static_cast<std::int64_t>(take);
  if (fin && take == n) {
    if (take == 0) {
      PutFrame(kData, kEndStream, id, 0, 0);
    }
    s->local_fin = true;
  }
  return static_cast<int>(take);
}

int Conn::Recv(std::uint32_t id, std::uint8_t* buf, std::size_t n) {
  Stream* s = Find(id);
  if (s == 0) {
    return -2;
  }
  const std::size_t have = s->rx.size() - s->rx_head;
  if (have > 0 && buf != 0 && n > 0) {
    const std::size_t take = have < n ? have : n;
    std::memcpy(buf, &s->rx[s->rx_head], take);
    s->rx_head += take;
    if (s->rx_head == s->rx.size()) {
      s->rx.clear();
      s->rx_head = 0;
    } else if (s->rx_head >= 64 * 1024 && s->rx_head * 2 >= s->rx.size()) {
      s->rx.erase(s->rx.begin(), s->rx.begin() + static_cast<std::ptrdiff_t>(s->rx_head));
      s->rx_head = 0;
    }
    // 流窗口按读走的量补：调用方不读，对端就停在一个窗口内。
    s->unacked += static_cast<std::int64_t>(take);
    if (!s->ended && !dead_ && s->unacked >= static_cast<std::int64_t>(opts_.stream_window / 2)) {
      PutWindowUpdate(id, static_cast<std::uint32_t>(s->unacked));
      s->unacked = 0;
      // 马上发：调用方读完通常不再写，mini 栈的 POLLOUT 只冲自己的 pending_。
      // 留在 tx_ 里对端就停在窗口上，最后的 END_STREAM 永远不来。
      Flush();
    }
    return static_cast<int>(take);
  }
  if (s->reset) {
    return -2;
  }
  if (s->ended || eof_) {
    return 0;
  }
  return dead_ ? -2 : -1;
}

int Conn::Status(std::uint32_t id) const {
  const Stream* s = Find(id);
  return s == 0 ? -1 : s->status;
}

bool Conn::Ended(std::uint32_t id) const {
  const Stream* s = Find(id);
  return s == 0 || s->ended || s->reset || eof_;
}

bool Conn::Readable(std::uint32_t id) const {
  const Stream* s = Find(id);
  return s == 0 || s->rx.size() > s->rx_head || s->ended || s->reset || dead_;
}

void Conn::Close(std::uint32_t id) {
  std::map<std::uint32_t, Stream>::iterator it = streams_.find(id);
  if (it == streams_.end()) {
    return;
  }
  if (!dead_ && !it->second.reset && !(it->second.ended && it->second.local_fin)) {
    std::uint8_t code[4];
    PutBe32(code, 0x8);  // CANCEL
    PutFrame(kRst, 0, id, code, 4);
  }
  streams_.erase(it);
}

void Conn::Ping() {
  if (dead_) {
    return;
  }
  const std::uint8_t opaque[8] = {'p', 'c', 'l', 'i', 0, 0, 0, 0};
  PutFrame(kPing, 0, 0, opaque, 8);
}

int Conn::Flush() {
  if (dead_ && !eof_) {
    return -1;
  }
  while (!tx_.empty()) {
    const int n = IoWrite(&tx_[0], tx_.size());
    if (n == -1) {
      return 0;
    }
    if (n <= 0) {
      dead_ = true;
      return -1;
    }
    tx_.erase(tx_.begin(), tx_.begin() + n);
  }
  return 1;
}

bool Conn::WantWrite() const {
  return !tx_.empty() || (tls_ != 0 && tls_->WantWrite());
}

bool Conn::Pending() const { return tls_ != 0 && tls_->Pending(); }

int Conn::Pump() {
  while (!dead_) {
    std::uint8_t tmp[16384];
    const int r = IoRead(tmp, sizeof(tmp));
    if (r == -1) {
      break;
    }
    if (r == 0) {
      // 连接被关：所有流按正常结束算（和先前 gun / split 一致）。
      eof_ = true;
      dead_ = true;
      break;
    }
    if (r < 0) {
      dead_ = true;
      break;
    }
    rx_total_ += static_cast<std::uint64_t>(r);
    rx_.insert(rx_.end(), tmp, tmp + r);
    if (HandleFrames() < 0) {
      dead_ = true;
      break;
    }
  }
  if (!dead_) {
    Flush();
  }
  return dead_ ? -1 : 0;
}

int Conn::HandleFrames() {
  std::size_t off = 0;
  int rc = 0;
  while (rx_.size() - off >= 9) {
    const std::uint8_t* h = &rx_[off];
    const std::size_t len =
        (static_cast<std::size_t>(h[0]) << 16) | (static_cast<std::size_t>(h[1]) << 8) | h[2];
    if (len > kMaxFrame) {
      rc = -1;
      break;
    }
    if (rx_.size() - off < 9 + len) {
      break;
    }
    const std::uint32_t stream = Be32(h + 5) & 0x7fffffffu;
    if (OnFrame(h[3], h[4], stream, len > 0 ? h + 9 : 0, len) < 0) {
      rc = -1;
      break;
    }
    off += 9 + len;
  }
  rx_.erase(rx_.begin(), rx_.begin() + static_cast<std::ptrdiff_t>(off));
  return rc;
}

void Conn::OnSettings(std::uint8_t flags, const std::uint8_t* p, std::size_t len) {
  if ((flags & kAck) != 0) {
    return;
  }
  for (std::size_t off = 0; p != 0 && off + 6 <= len; off += 6) {
    const unsigned id = (static_cast<unsigned>(p[off]) << 8) | p[off + 1];
    const std::uint32_t val = Be32(p + off + 2);
    if (id == 0x3) {
      peer_streams_ = val;
    } else if (id == 0x4 && val <= 0x7fffffffu) {
      const std::int64_t delta = static_cast<std::int64_t>(val) - peer_init_;
      for (std::map<std::uint32_t, Stream>::iterator it = streams_.begin(); it != streams_.end();
           ++it) {
        it->second.send_window += delta;
      }
      peer_init_ = static_cast<std::int64_t>(val);
    } else if (id == 0x5 && val >= kMaxFrame && val <= 0xffffffu) {
      // 对端肯收更大的帧也只发 16KB：和先前一致，减少队头阻塞。
      peer_frame_ = kMaxFrame;
    }
  }
  PutFrame(kSettings, kAck, 0, 0, 0);
}

int Conn::OnData(std::uint32_t stream, std::uint8_t flags, const std::uint8_t* p,
                 std::size_t len) {
  const std::uint8_t* data = p;
  std::size_t dlen = len;
  if ((flags & kPadded) != 0) {
    if (len == 0 || static_cast<std::size_t>(p[0]) >= len) {
      return -1;  // RFC 9113 §6.1: pad length must be < frame payload length
    }
    const std::size_t pad = p[0];
    data = p + 1;
    dlen = len - 1 - pad;
  }
  Stream* s = Find(stream);
  if (s != 0) {
    if (dlen > 0 && data != 0) {
      s->rx.insert(s->rx.end(), data, data + dlen);
    }
    // 填充字节不会被读走，直接记进待补窗口。
    s->unacked += static_cast<std::int64_t>(len - dlen);
    if ((flags & kEndStream) != 0) {
      s->ended = true;
    }
  }
  conn_unacked_ += static_cast<std::int64_t>(len);
  if (conn_unacked_ >= static_cast<std::int64_t>(opts_.conn_window / 2)) {
    PutWindowUpdate(0, static_cast<std::uint32_t>(conn_unacked_));
    conn_unacked_ = 0;
  }
  return 0;
}

int Conn::OnHeaderBlock() {
  std::vector<hpack::Header> hs;
  // 不管流还在不在都要解：HPACK 动态表是整条连接的。
  if (!hdr_block_.empty() && !dec_.Decode(&hdr_block_[0], hdr_block_.size(), &hs)) {
    PCLI_LOG_WARN << "h2 hpack decode failed";
    return -1;
  }
  hdr_block_.clear();
  Stream* s = Find(hdr_stream_);
  if (s == 0) {
    return 0;
  }
  if (s->status == 0 || (s->status >= 100 && s->status < 200)) {
    for (std::size_t i = 0; i < hs.size(); ++i) {
      if (hs[i].first == ":status") {
        s->status = std::atoi(hs[i].second.c_str());
      }
    }
  }
  if (hdr_end_stream_) {
    s->ended = true;
  }
  return 0;
}

void Conn::OnGoaway(const std::uint8_t* p, std::size_t len) {
  goaway_ = true;
  if (len < 8) {
    dead_ = true;
    return;
  }
  const std::uint32_t last = Be32(p) & 0x7fffffffu;
  // 编号大于 last 的流对端没处理，按被拒绝重置。
  for (std::map<std::uint32_t, Stream>::iterator it = streams_.begin(); it != streams_.end();
       ++it) {
    if (it->first > last && !it->second.ended) {
      it->second.reset = true;
    }
  }
  if (Be32(p + 4) != 0) {
    PCLI_LOG_WARN << "h2 goaway error=" << Be32(p + 4);
    dead_ = true;
  }
}

int Conn::OnFrame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream,
                  const std::uint8_t* p, std::size_t len) {
  if (type == kSettings) {
    OnSettings(flags, p, len);
  } else if (type == kWindowUpdate && len >= 4) {
    const std::int64_t incr = static_cast<std::int64_t>(Be32(p) & 0x7fffffffu);
    if (stream == 0) {
      conn_send_ += incr;
    } else if (Stream* s = Find(stream)) {
      s->send_window += incr;
    }
  } else if (type == kHeaders || type == kContinuation) {
    std::size_t off = 0;
    std::size_t end = len;
    if (type == kHeaders) {
      hdr_stream_ = stream;
      hdr_end_stream_ = (flags & kEndStream) != 0;
      hdr_block_.clear();
      if ((flags & kPadded) != 0) {
        if (len == 0 || static_cast<std::size_t>(p[0]) >= len) {
          return -1;
        }
        end = len - p[0];
        off = 1;
      }
      if ((flags & kPriority) != 0) {
        if (off + 5 > end) {
          return -1;
        }
        off += 5;
      }
    }
    if (off < end) {
      hdr_block_.insert(hdr_block_.end(), p + off, p + end);
    }
    if ((flags & kEndHeaders) != 0 && OnHeaderBlock() < 0) {
      return -1;
    }
  } else if (type == kData) {
    if (OnData(stream, flags, p, len) < 0) {
      return -1;
    }
  } else if (type == kRst && len >= 4) {
    if (Stream* s = Find(stream)) {
      // NO_ERROR 的 RST 按正常结束（grpc-go 发完 trailers 常补一个）。
      if (Be32(p) == 0) {
        s->ended = true;
      } else {
        s->reset = true;
      }
    }
  } else if (type == kGoaway) {
    OnGoaway(p, len);
    if (dead_) {
      return -1;
    }
  } else if (type == kPing && len == 8) {
    if ((flags & kAck) == 0) {
      PutFrame(kPing, kAck, 0, p, 8);
    } else {
      ++ping_acks_;
    }
  }
  return 0;
}

bool Conn::SelfCheck() {
  Conn c;
  if (!c.Open(0, 0, Opts())) {
    return false;
  }
  Request req;
  req.method = "GET";
  req.path = "/x";
  req.authority = "a";
  req.end_stream = true;
  const int id = c.OpenStream(req);
  if (id != 1 || c.Find(1) == 0) {
    return false;
  }
  // 响应 HEADERS（100 Continue -> 200 OK）+ DATA "hi" END_STREAM。
  // :status 100 = literal without indexing (0x08 name idx 8, len 3 "100"); :status 200 = 0x88.
  const std::uint8_t frames100[] = {0, 0, 5, kHeaders, kEndHeaders, 0, 0, 0, 1,
                                    0x08, 0x03, '1', '0', '0',
                                    0, 0, 1, kHeaders, kEndHeaders, 0, 0, 0, 1, 0x88,
                                    0, 0, 2, kData,    kEndStream,  0, 0, 0, 1, 'h', 'i'};
  c.rx_.assign(frames100, frames100 + sizeof(frames100));
  if (c.HandleFrames() < 0 || c.Status(1) != 200 || !c.Ended(1)) {
    return false;
  }
  std::uint8_t buf[4];
  if (c.Recv(1, buf, sizeof(buf)) != 2 || buf[0] != 'h' || c.Recv(1, buf, sizeof(buf)) != 0) {
    return false;
  }
  // 非法 DATA padding（pad_len == payload_len）必须按协议错误拒绝。
  Conn bad;
  if (!bad.Open(0, 0, Opts()) || bad.OpenStream(req) != 1) {
    return false;
  }
  const std::uint8_t bad_pad[] = {0, 0, 2, kData, kPadded, 0, 0, 0, 1, 0x02, 'x'};
  bad.rx_.assign(bad_pad, bad_pad + sizeof(bad_pad));
  return bad.HandleFrames() < 0;
}

}  // namespace h2
}  // namespace pcli
