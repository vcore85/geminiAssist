#include "pcli/net/gun.hpp"

#include <cstring>
#include <iostream>
#include <memory>
#include <new>
#include <string>
#include <vector>

#include "pcli/log.hpp"
#include "pcli/net/h2conn.hpp"
#include "pcli/net/tls.hpp"

namespace pcli {
namespace gun {
namespace {

// 一帧 DATA 一个 Hunk：载荷不超过 16384（h2::Conn 也按这个分帧）。
const std::size_t kMaxFrame = 16384;
// gRPC 包头 5 字节 + protobuf tag 1 字节 + varint 最多 3 字节（载荷 < 2^21）。
const std::size_t kHunkOverhead = 9;

void AppendU32(std::vector<std::uint8_t>* out, std::uint32_t v) {
  out->push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
  out->push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
  out->push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
  out->push_back(static_cast<std::uint8_t>(v & 0xff));
}

void AppendVarint(std::vector<std::uint8_t>* out, std::uint32_t v) {
  while (v >= 0x80) {
    out->push_back(static_cast<std::uint8_t>((v & 0x7f) | 0x80));
    v >>= 7;
  }
  out->push_back(static_cast<std::uint8_t>(v));
}

bool ServiceOk(const std::string& s) {
  if (s.empty() || s.size() > 128) {
    return false;
  }
  for (std::size_t i = 0; i < s.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(s[i]);
    const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-' ||
                    ch == '/';
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool AuthorityOk(const std::string& s) {
  if (s.empty() || s.size() > 255) {
    return false;
  }
  for (std::size_t i = 0; i < s.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(s[i]);
    if (ch <= 32 || ch >= 127) {
      return false;
    }
  }
  return true;
}

void EncodeHunk(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  // protobuf Hunk { bytes data = 1; } then gRPC envelope
  std::vector<std::uint8_t> pb;
  pb.push_back(0x0a);
  AppendVarint(&pb, static_cast<std::uint32_t>(n));
  if (n > 0) {
    pb.insert(pb.end(), data, data + n);
  }
  out->clear();
  out->push_back(0);  // not compressed
  AppendU32(out, static_cast<std::uint32_t>(pb.size()));
  out->insert(out->end(), pb.begin(), pb.end());
}

}  // namespace

struct GunImpl {
  std::unique_ptr<h2::Conn> conn;
  bool ready;
  bool dead;
  h2::Request req;
  int id;
  std::vector<std::uint8_t> app_rx;
  std::vector<std::uint8_t> grpc_rx;
  GunImpl() : ready(false), dead(false), id(-1) {}

  bool Start(net::Socket fd, tls::Session* tls) {
    conn.reset(new (std::nothrow) h2::Conn);
    // gRPC 一直用 64KB 窗口（同先前）。
    return conn && conn->Open(fd, tls, h2::Opts());
  }
};

GunImpl* S(void* p) { return static_cast<GunImpl*>(p); }

std::string TunPath(const std::string& service) {
  if (service.empty() || service[0] != '/') {
    return "/" + service + "/Tun";
  }
  // 自定义路径：没带 Tun 就补上
  std::string path = service;
  if (path.find("/Tun") == std::string::npos) {
    path += path[path.size() - 1] == '/' ? "Tun" : "/Tun";
  }
  return path;
}

bool ReadVarint(const std::uint8_t* p, std::size_t len, std::size_t* pos, std::uint64_t* out) {
  std::uint64_t val = 0;
  int shift = 0;
  while (*pos < len) {
    const std::uint8_t b = p[(*pos)++];
    val |= static_cast<std::uint64_t>(b & 0x7f) << shift;
    if ((b & 0x80) == 0) {
      *out = val;
      return true;
    }
    shift += 7;
    if (shift >= 64) {
      return false;
    }
  }
  return false;
}

bool SkipPbField(const std::uint8_t* p, std::size_t len, std::uint64_t wire_type,
                 std::size_t* pos) {
  if (wire_type == 0) {
    std::uint64_t dummy = 0;
    return ReadVarint(p, len, pos, &dummy);
  }
  if (wire_type == 1) {
    if (*pos + 8 > len) {
      return false;
    }
    *pos += 8;
    return true;
  }
  if (wire_type == 2) {
    std::uint64_t flen = 0;
    if (!ReadVarint(p, len, pos, &flen) || flen > len - *pos) {
      return false;
    }
    *pos += static_cast<std::size_t>(flen);
    return true;
  }
  if (wire_type == 5) {
    if (*pos + 4 > len) {
      return false;
    }
    *pos += 4;
    return true;
  }
  return false;
}

bool ParseGrpc(GunImpl* s) {
  while (s->grpc_rx.size() >= 5) {
    // gRPC Length-Prefixed-Message: Compressed-Flag (0=uncompressed; 未协商 gzip 拒绝压缩帧)。
    if (s->grpc_rx[0] != 0) {
      return false;
    }
    const std::uint32_t len = (static_cast<std::uint32_t>(s->grpc_rx[1]) << 24) |
                              (static_cast<std::uint32_t>(s->grpc_rx[2]) << 16) |
                              (static_cast<std::uint32_t>(s->grpc_rx[3]) << 8) |
                              static_cast<std::uint32_t>(s->grpc_rx[4]);
    if (len > 4u * 1024u * 1024u) {
      return false;
    }
    if (s->grpc_rx.size() < 5u + len) {
      return true;
    }
    const std::uint8_t* pb = &s->grpc_rx[5];
    std::size_t i = 0;
    while (i < len) {
      std::uint64_t tag = 0;
      if (!ReadVarint(pb, len, &i, &tag)) {
        return false;
      }
      const std::uint64_t field = tag >> 3;
      const std::uint64_t wtype = tag & 7;
      if (field == 1 && wtype == 2) {
        std::uint64_t flen = 0;
        if (!ReadVarint(pb, len, &i, &flen) || flen > len - i) {
          return false;
        }
        s->app_rx.insert(s->app_rx.end(), pb + i, pb + i + static_cast<std::size_t>(flen));
        i += static_cast<std::size_t>(flen);
      } else {
        if (!SkipPbField(pb, len, wtype, &i)) {
          return false;
        }
      }
    }
    s->grpc_rx.erase(s->grpc_rx.begin(),
                     s->grpc_rx.begin() + static_cast<std::ptrdiff_t>(5 + len));
  }
  return true;
}

Session::Session() : impl_(new (std::nothrow) GunImpl) {}

Session::~Session() {
  delete static_cast<GunImpl*>(impl_);
  impl_ = 0;
}

bool Session::Open(net::Socket fd, tls::Session* tls, const std::string& service,
                   const std::string& authority) {
  if (impl_ == 0 || (fd == net::kInvalidSocket && tls == 0)) {
    return false;
  }
  std::string svc = service.empty() ? std::string("GunService") : service;
  if (!ServiceOk(svc) || !AuthorityOk(authority) || !S(impl_)->Start(fd, tls)) {
    return false;
  }
  h2::Request& req = S(impl_)->req;
  req.method = "POST";
  req.path = TunPath(svc);
  req.authority = authority;
  req.headers.push_back(hpack::Header("content-type", "application/grpc"));
  req.headers.push_back(hpack::Header("te", "trailers"));
  req.headers.push_back(hpack::Header("user-agent", "pcli-gun/1"));
  return true;
}

int Session::Handshake() {
  GunImpl* s = S(impl_);
  if (s == 0 || s->dead || !s->conn) {
    return -1;
  }
  if (s->ready) {
    return 1;
  }
  if (s->id < 0) {
    s->id = s->conn->OpenStream(s->req);
    if (s->id < 0) {
      s->dead = true;
      return -1;
    }
  }
  // 请求头发出即可写 DATA，不等响应 HEADERS。xray / grpc-go 的 Tun 服务端要先读到第一个
  // Hunk 才回响应头，客户端等它就两边互等（同 PLAN M7 记录的 vmess 卡死）。
  // 响应 HEADERS / RST_STREAM 之后在 Read 里处理。
  const int f = s->conn->Flush();
  if (f < 0) {
    s->dead = true;
    return -1;
  }
  if (f == 0) {
    return 0;
  }
  s->ready = true;
  return 1;
}

bool Session::Ready() const { return impl_ != 0 && S(impl_)->ready; }

bool Session::WantWrite() const {
  return impl_ != 0 && S(impl_)->conn && S(impl_)->conn->WantWrite();
}

bool Session::Buffered() const {
  if (impl_ == 0 || !S(impl_)->ready) {
    return false;
  }
  // 流已结束（END_STREAM / RST）但调用方还没读到 0：对端可能让 TCP 连接空着不关
  // （sing-box），不会再有 POLLIN。
  const GunImpl* s = S(impl_);
  return !s->app_rx.empty() || s->dead || s->conn->Readable(static_cast<std::uint32_t>(s->id)) ||
         s->conn->Pending();
}

int Session::Write(const std::uint8_t* data, std::size_t n) {
  GunImpl* s = S(impl_);
  if (s == 0 || !s->ready || s->dead || data == 0 || n == 0) {
    return 0;
  }
  const int f = s->conn->Flush();
  if (f < 0) {
    return -2;
  }
  if (f == 0) {
    return -1;
  }
  // 一帧不超过 16KB，也不超过流级 / 连接级发送窗口。只编码能发的部分。
  const std::size_t over = kHunkOverhead;
  const std::int64_t win = s->conn->SendRoom(static_cast<std::uint32_t>(s->id));
  if (win <= static_cast<std::int64_t>(over)) {
    return -1;
  }
  std::size_t take = n;
  if (take > static_cast<std::size_t>(win) - over) {
    take = static_cast<std::size_t>(win) - over;
  }
  if (take > kMaxFrame - over) {
    take = kMaxFrame - over;
  }
  std::vector<std::uint8_t> msg;
  EncodeHunk(data, take, &msg);
  if (s->conn->Send(static_cast<std::uint32_t>(s->id), &msg[0], msg.size(), false) !=
      static_cast<int>(msg.size())) {
    s->dead = true;
    return -2;
  }
  // 已进连接发送缓冲就算收下；没写完的由 WantWrite 挂 POLLOUT 再冲。
  return s->conn->Flush() < 0 ? -2 : static_cast<int>(take);
}

int Session::Read(std::uint8_t* buf, std::size_t n) {
  GunImpl* s = S(impl_);
  if (s == 0 || !s->ready || buf == 0 || n == 0) {
    return 0;
  }
  const std::uint32_t id = static_cast<std::uint32_t>(s->id);
  if (s->app_rx.empty() && !s->dead) {
    s->conn->Pump();
    const int status = s->conn->Status(id);
    if (status != 0 && status != 200) {
      PCLI_LOG_WARN << "grpc response status " << status;
      s->dead = true;
      return -2;
    }
  }
  int r = 0;
  while (s->app_rx.empty()) {
    std::uint8_t tmp[16384];
    r = s->conn->Recv(id, tmp, sizeof(tmp));
    if (r <= 0) {
      break;
    }
    s->grpc_rx.insert(s->grpc_rx.end(), tmp, tmp + r);
    if (!ParseGrpc(s)) {
      s->dead = true;
      return -2;
    }
  }
  if (s->app_rx.empty()) {
    if (r != -1) {
      s->dead = true;
    }
    return r;
  }
  const std::size_t take = s->app_rx.size() < n ? s->app_rx.size() : n;
  std::memcpy(buf, &s->app_rx[0], take);
  s->app_rx.erase(s->app_rx.begin(), s->app_rx.begin() + static_cast<std::ptrdiff_t>(take));
  return static_cast<int>(take);
}

void Session::Shutdown() {
  GunImpl* s = S(impl_);
  if (s == 0 || !s->ready || s->dead) {
    return;
  }
  s->conn->Send(static_cast<std::uint32_t>(s->id), 0, 0, true);
  s->conn->Flush();
}

bool SelfCheck() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  std::vector<std::uint8_t> msg;
  const std::uint8_t hi[] = {'h', 'i'};
  EncodeHunk(hi, 2, &msg);
  if (msg.size() < 5 || msg[0] != 0 || TunPath("GunService") != "/GunService/Tun" ||
      TunPath("/a/") != "/a/Tun" || !h2::Conn::SelfCheck()) {
    state = -1;
    std::cerr << "gun self-check failed\n";
    return false;
  }
  // 验证：未知 protobuf 字段跳过 + 拒绝压缩标志位 != 0。
  GunImpl g;
  const std::uint8_t unk_then_data[] = {0, 0, 0, 0, 6, 0x10, 0x2a, 0x0a, 2, 'o', 'k'};
  g.grpc_rx.assign(unk_then_data, unk_then_data + sizeof(unk_then_data));
  if (!ParseGrpc(&g) || g.app_rx.size() != 2 || g.app_rx[0] != 'o' || g.app_rx[1] != 'k') {
    state = -1;
    std::cerr << "gun self-check failed\n";
    return false;
  }
  const std::uint8_t bad_comp[] = {1, 0, 0, 0, 0};
  g.grpc_rx.assign(bad_comp, bad_comp + sizeof(bad_comp));
  if (ParseGrpc(&g)) {
    state = -1;
    std::cerr << "gun self-check failed\n";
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

}  // namespace gun
}  // namespace pcli
