#include "pcli/net/ws.hpp"

#include "pcli/net/tls.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "pcli/net/socket.hpp"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <new>
#include <vector>

namespace pcli {
namespace ws {
namespace {

bool PathOk(const std::string& path) {
  if (path.empty() || path[0] != '/' || path.size() > 512) {
    return false;
  }
  for (std::size_t i = 0; i < path.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(path[i]);
    if (ch < 32 || ch >= 127) {
      return false;
    }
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

}  // namespace

struct WsImpl {
  net::Socket fd;
  tls::Session* tls;
  bool ready;
  bool dead;
  bool want_write;
  std::string path;
  std::string host;
  std::string expect_accept;
  std::vector<std::uint8_t> up_tx;
  std::vector<std::uint8_t> up_rx;
  std::vector<std::uint8_t> app_rx;
  std::vector<std::uint8_t> frame_rx;
  std::vector<std::uint8_t> frame_tx;
  std::size_t owed;  // 已封进 frame_tx、还没报给调用方的输入字节
  bool in_frag;      // RFC 6455 分片消息进行中（等 FIN=1 的 continuation）
  WsImpl()
      : fd(net::kInvalidSocket),
        tls(0),
        ready(false),
        dead(false),
        want_write(false),
        owed(0),
        in_frag(false) {}
};

WsImpl* S(void* p) { return static_cast<WsImpl*>(p); }

int IoWrite(WsImpl* s, const std::uint8_t* p, std::size_t n) {
  if (s->tls != 0) {
    return s->tls->Write(p, n);
  }
  if (s->fd == net::kInvalidSocket) {
    return -2;
  }
  const int w = net::Send(s->fd, p, n);
  if (w > 0) {
    return w;
  }
  const int err = net::LastSocketError();
  return (w < 0 && (net::SocketWouldBlock(err) || net::SocketInterrupted(err))) ? -1 : -2;
}

int IoRead(WsImpl* s, std::uint8_t* p, std::size_t n) {
  if (s->tls != 0) {
    return s->tls->Read(p, n);
  }
  if (s->fd == net::kInvalidSocket) {
    return -2;
  }
  const int r = net::Recv(s->fd, p, n);
  if (r > 0) {
    return r;
  }
  if (r == 0) {
    return 0;
  }
  const int err = net::LastSocketError();
  return (net::SocketWouldBlock(err) || net::SocketInterrupted(err)) ? -1 : -2;
}

bool BuildUpgrade(WsImpl* s) {
  std::uint8_t raw[16];
  if (RAND_bytes(raw, 16) != 1) {
    return false;
  }
  std::string key;
  B64(raw, 16, &key);
  if (!AcceptKey(key, &s->expect_accept)) {
    return false;
  }
  std::string req;
  req += "GET ";
  req += s->path;
  req += " HTTP/1.1\r\nHost: ";
  req += s->host;
  req += "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ";
  req += key;
  req += "\r\nSec-WebSocket-Version: 13\r\n\r\n";
  s->up_tx.assign(req.begin(), req.end());
  return true;
}

bool HeaderDone(const std::vector<std::uint8_t>& buf, std::size_t* end) {
  for (std::size_t i = 0; i + 3 < buf.size(); ++i) {
    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
      *end = i + 4;
      return true;
    }
  }
  return false;
}

bool Parse101(const std::vector<std::uint8_t>& buf, std::size_t end, const std::string& expect) {
  std::string text(reinterpret_cast<const char*>(&buf[0]), end);
  if (text.find("HTTP/1.1 101") == std::string::npos &&
      text.find("HTTP/1.0 101") == std::string::npos) {
    return false;
  }
  // case-insensitive-ish: look for accept value
  const std::string needle = "sec-websocket-accept:";
  std::string lower = text;
  for (std::size_t i = 0; i < lower.size(); ++i) {
    if (lower[i] >= 'A' && lower[i] <= 'Z') {
      lower[i] = static_cast<char>(lower[i] - 'A' + 'a');
    }
  }
  const std::size_t pos = lower.find(needle);
  if (pos == std::string::npos) {
    return false;
  }
  std::size_t i = pos + needle.size();
  while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) {
    ++i;
  }
  std::size_t j = i;
  while (j < text.size() && text[j] != '\r' && text[j] != '\n') {
    ++j;
  }
  std::string got = text.substr(i, j - i);
  while (!got.empty() && (got[got.size() - 1] == ' ' || got[got.size() - 1] == '\t')) {
    got.erase(got.size() - 1);
  }
  return got == expect;
}

bool AppendMaskedFrame(std::uint8_t b0, const std::uint8_t* data, std::size_t n,
                       std::vector<std::uint8_t>* out) {
  if (n > 0xffff) {
    return false;
  }
  std::uint8_t mask[4];
  if (RAND_bytes(mask, 4) != 1) {
    return false;
  }
  out->push_back(b0);
  if (n < 126) {
    out->push_back(static_cast<std::uint8_t>(0x80 | n));
  } else {
    out->push_back(static_cast<std::uint8_t>(0x80 | 126));
    out->push_back(static_cast<std::uint8_t>((n >> 8) & 0xff));
    out->push_back(static_cast<std::uint8_t>(n & 0xff));
  }
  out->insert(out->end(), mask, mask + 4);
  for (std::size_t i = 0; i < n; ++i) {
    out->push_back(static_cast<std::uint8_t>(data[i] ^ mask[i & 3]));
  }
  return true;
}

bool MaskFrame(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  out->clear();
  return AppendMaskedFrame(0x82, data, n, out);  // FIN + binary
}

int FlushFrameTx(WsImpl* s) {
  while (!s->frame_tx.empty()) {
    const int w = IoWrite(s, &s->frame_tx[0], s->frame_tx.size());
    if (w == -1) {
      s->want_write = true;
      return 0;
    }
    if (w <= 0) {
      s->dead = true;
      return -1;
    }
    s->frame_tx.erase(s->frame_tx.begin(), s->frame_tx.begin() + w);
  }
  s->want_write = false;
  return 1;
}

/// 解析帧头；返回 1 已解析，0 字节不够，-1 协议错误。
int ParseFrameHead(const std::vector<std::uint8_t>& rx, std::size_t* hdr, std::uint64_t* plen) {
  if (rx.size() < 2) {
    return 0;
  }
  const std::uint8_t b1 = rx[1];
  const bool masked = (b1 & 0x80) != 0;
  std::uint64_t len = b1 & 0x7f;
  std::size_t h = 2;
  if (len == 126) {
    if (rx.size() < 4) {
      return 0;
    }
    len = (static_cast<std::uint64_t>(rx[2]) << 8) | rx[3];
    h = 4;
  } else if (len == 127) {
    if (rx.size() < 10) {
      return 0;
    }
    if ((rx[2] & 0x80) != 0) {
      return -1;  // RFC 6455 §5.2: 64-bit length MSB must be 0
    }
    len = 0;
    for (int i = 0; i < 8; ++i) {
      len = (len << 8) | rx[static_cast<std::size_t>(2 + i)];
    }
    if (len > 16u * 1024u * 1024u) {
      return -1;
    }
    h = 10;
  }
  if (masked) {
    h += 4;
  }
  if (rx.size() < h + static_cast<std::size_t>(len)) {
    return 0;
  }
  *hdr = h;
  *plen = len;
  return 1;
}

// 从 frame_rx 拆出完整应用数据到 app_rx。返回 0 等待更多字节，-1 失败/关闭。
int TakeFrames(WsImpl* s) {
  while (true) {
    std::size_t hdr = 0;
    std::uint64_t plen = 0;
    const int st = ParseFrameHead(s->frame_rx, &hdr, &plen);
    if (st <= 0) {
      return st;
    }
    const std::uint8_t b0 = s->frame_rx[0];
    const bool fin = (b0 & 0x80) != 0;
    const std::uint8_t opcode = static_cast<std::uint8_t>(b0 & 0x0f);
    const bool masked = (s->frame_rx[1] & 0x80) != 0;
    const std::uint8_t* payload = plen > 0 ? &s->frame_rx[hdr] : 0;
    const std::uint8_t* m = masked ? &s->frame_rx[hdr - 4] : 0;
    if (opcode >= 0x8) {
      // RFC 6455 §5.5: control frames must not be fragmented and payload <= 125.
      if (!fin || plen > 125) {
        return -1;
      }
      if (opcode == 0x8) {
        s->dead = true;
        return -1;
      }
      if (opcode == 0x9) {
        std::vector<std::uint8_t> ping(static_cast<std::size_t>(plen));
        for (std::size_t i = 0; i < ping.size(); ++i) {
          ping[i] = masked ? static_cast<std::uint8_t>(payload[i] ^ m[i & 3]) : payload[i];
        }
        const std::uint8_t* pp = ping.empty() ? 0 : &ping[0];
        if (!AppendMaskedFrame(0x8A, pp, ping.size(), &s->frame_tx)) {
          return -1;
        }
      } else if (opcode != 0xA) {
        return -1;
      }
      s->frame_rx.erase(s->frame_rx.begin(),
                        s->frame_rx.begin() + static_cast<std::ptrdiff_t>(hdr + plen));
      continue;
    }
    if (opcode == 0x0) {
      if (!s->in_frag) {
        return -1;
      }
      if (fin) {
        s->in_frag = false;
      }
    } else if (opcode == 0x1 || opcode == 0x2) {
      if (s->in_frag) {
        return -1;
      }
      s->in_frag = !fin;
    } else {
      return -1;
    }
    if (plen > 0) {
      if (masked) {
        for (std::uint64_t i = 0; i < plen; ++i) {
          s->app_rx.push_back(static_cast<std::uint8_t>(payload[i] ^ m[i & 3]));
        }
      } else {
        s->app_rx.insert(s->app_rx.end(), payload, payload + static_cast<std::size_t>(plen));
      }
    }
    s->frame_rx.erase(s->frame_rx.begin(),
                      s->frame_rx.begin() + static_cast<std::ptrdiff_t>(hdr + plen));
  }
}

Session::Session() : impl_(new (std::nothrow) WsImpl) {}

Session::~Session() {
  delete static_cast<WsImpl*>(impl_);
  impl_ = 0;
}

bool Session::Open(net::Socket fd, tls::Session* tls, const std::string& path, const std::string& host) {
  if (impl_ == 0 || (fd == net::kInvalidSocket && tls == 0)) {
    return false;
  }
  const std::string use_path = path.empty() ? std::string("/") : path;
  if (!PathOk(use_path) || !HostOk(host)) {
    return false;
  }
  S(impl_)->fd = fd;
  S(impl_)->tls = tls;
  S(impl_)->path = use_path;
  S(impl_)->host = host;
  return BuildUpgrade(S(impl_));
}

int Session::Handshake() {
  if (impl_ == 0 || S(impl_)->dead) {
    return -1;
  }
  if (S(impl_)->ready) {
    return 1;
  }
  while (!S(impl_)->up_tx.empty()) {
    const int n = IoWrite(S(impl_), &S(impl_)->up_tx[0], S(impl_)->up_tx.size());
    if (n == -1) {
      S(impl_)->want_write = true;
      return 0;
    }
    if (n <= 0) {
      S(impl_)->dead = true;
      return -1;
    }
    S(impl_)->up_tx.erase(S(impl_)->up_tx.begin(), S(impl_)->up_tx.begin() + n);
    S(impl_)->want_write = false;
  }
  for (;;) {
    std::uint8_t buf[1024];
    const int n = IoRead(S(impl_), buf, sizeof(buf));
    if (n == -1) {
      return 0;
    }
    if (n <= 0) {
      S(impl_)->dead = true;
      return -1;
    }
    if (S(impl_)->up_rx.size() + static_cast<std::size_t>(n) > 8192) {
      S(impl_)->dead = true;
      return -1;
    }
    S(impl_)->up_rx.insert(S(impl_)->up_rx.end(), buf, buf + n);
    std::size_t end = 0;
    if (!HeaderDone(S(impl_)->up_rx, &end)) {
      continue;
    }
    if (!Parse101(S(impl_)->up_rx, end, S(impl_)->expect_accept)) {
      S(impl_)->dead = true;
      return -1;
    }
    if (end < S(impl_)->up_rx.size()) {
      S(impl_)->frame_rx.assign(S(impl_)->up_rx.begin() + static_cast<std::ptrdiff_t>(end),
                             S(impl_)->up_rx.end());
    }
    S(impl_)->up_rx.clear();
    S(impl_)->ready = true;
    if (!S(impl_)->frame_rx.empty()) {
      if (TakeFrames(S(impl_)) < 0) {
        S(impl_)->dead = true;
        return -1;
      }
      if (!S(impl_)->frame_tx.empty() && FlushFrameTx(S(impl_)) < 0) {
        return -1;
      }
    }
    return 1;
  }
}

bool Session::Ready() const { return impl_ != 0 && S(impl_)->ready; }

bool Session::WantWrite() const {
  if (impl_ == 0) {
    return false;
  }
  if (!S(impl_)->ready) {
    return S(impl_)->want_write || !S(impl_)->up_tx.empty();
  }
  if (!S(impl_)->frame_tx.empty() || S(impl_)->want_write) {
    return true;
  }
  return S(impl_)->tls != 0 && S(impl_)->tls->WantWrite();
}

int Session::Write(const std::uint8_t* data, std::size_t n) {
  if (impl_ == 0 || !S(impl_)->ready || S(impl_)->dead || data == 0 || n == 0) {
    return 0;
  }
  WsImpl* s = S(impl_);
  if (!s->frame_tx.empty()) {
    if (FlushFrameTx(s) <= 0) {
      return s->dead ? -2 : -1;
    }
  }
  if (s->owed > 0) {
    // 上一帧已封好、刚写完：调用方拿同一段重试，这时才报吃下，不再封第二遍。
    // 先前回 -1 后调用方重发，对端收到重复字节（vmess 解密失败、断流）。
    if (n < s->owed) {
      s->dead = true;
      return -2;
    }
    const std::size_t k = s->owed;
    s->owed = 0;
    return static_cast<int>(k);
  }
  if (n > 0xffff) {
    n = 0xffff;
  }
  if (!MaskFrame(data, n, &s->frame_tx)) {
    return -2;
  }
  if (FlushFrameTx(s) < 0) {
    return -2;
  }
  if (!s->frame_tx.empty()) {
    s->owed = n;
    return -1;
  }
  return static_cast<int>(n);
}

int Session::Read(std::uint8_t* buf, std::size_t n) {
  if (impl_ == 0 || !S(impl_)->ready || buf == 0 || n == 0) {
    return 0;
  }
  if (S(impl_)->dead && S(impl_)->app_rx.empty()) {
    return 0;
  }
  if (S(impl_)->app_rx.empty()) {
    std::uint8_t tmp[4096];
    const int r = IoRead(S(impl_), tmp, sizeof(tmp));
    if (r == -1) {
      return -1;
    }
    if (r == 0) {
      S(impl_)->dead = true;
      return 0;
    }
    if (r < 0) {
      S(impl_)->dead = true;
      return -2;
    }
    S(impl_)->frame_rx.insert(S(impl_)->frame_rx.end(), tmp, tmp + r);
    const int tf = TakeFrames(S(impl_));
    if (!S(impl_)->frame_tx.empty() && FlushFrameTx(S(impl_)) < 0 && S(impl_)->app_rx.empty()) {
      return -2;
    }
    if (tf < 0 && S(impl_)->app_rx.empty()) {
      return S(impl_)->dead ? 0 : -2;
    }
  }
  if (S(impl_)->app_rx.empty()) {
    return -1;
  }
  const std::size_t take = S(impl_)->app_rx.size() < n ? S(impl_)->app_rx.size() : n;
  std::memcpy(buf, &S(impl_)->app_rx[0], take);
  S(impl_)->app_rx.erase(S(impl_)->app_rx.begin(),
                      S(impl_)->app_rx.begin() + static_cast<std::ptrdiff_t>(take));
  return static_cast<int>(take);
}

void Session::Shutdown() {
  if (impl_ == 0 || !S(impl_)->ready) {
    return;
  }
  const std::uint8_t close_frame[] = {0x88, 0x80, 0, 0, 0, 0};  // masked empty close
  // best-effort
  IoWrite(S(impl_), close_frame, sizeof(close_frame));
}

bool SelfCheck() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  std::string acc;
  if (!AcceptKey("dGhlIHNhbXBsZSBub25jZQ==", &acc) ||
      acc != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") {
    // RFC 6455 example key
    // sample nonce base64 is "dGhlIHNhbXBsZSBub25jZQ=="
    state = -1;
    std::cerr << "ws self-check failed\n";
    return false;
  }
  const std::uint8_t payload[] = {'x', 'y'};
  std::vector<std::uint8_t> frame;
  if (!MaskFrame(payload, 2, &frame) || frame.size() < 8 || frame[0] != 0x82) {
    state = -1;
    std::cerr << "ws self-check failed\n";
    return false;
  }
  // 验证 RFC 6455 分片 + 中间插入 PING 回 PONG + 64 位长度帧。
  WsImpl t;
  const std::uint8_t wire[] = {
      0x02, 0x02, 'a', 'b',                                      // FIN=0 binary "ab"
      0x89, 0x02, 'p', 'i',                                      // interleaved PING "pi"
      0x80, 0x02, 'c', 'd',                                      // FIN=1 continuation "cd"
      0x82, 0x7f, 0, 0, 0, 0, 0, 0, 0, 2, 'e', 'f'               // 64-bit len binary "ef"
  };
  t.frame_rx.assign(wire, wire + sizeof(wire));
  if (TakeFrames(&t) != 0 || t.in_frag || t.app_rx.size() != 6 ||
      std::memcmp(&t.app_rx[0], "abcdef", 6) != 0 || t.frame_tx.size() != 8 ||
      t.frame_tx[0] != 0x8A || t.frame_tx[1] != 0x82) {
    state = -1;
    std::cerr << "ws self-check failed\n";
    return false;
  }
  state = 1;
  return true;
}

struct Boot {
  Boot() { SelfCheck(); }
};
Boot g_boot;

}  // namespace ws
}  // namespace pcli
