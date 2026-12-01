#include "pcli/stack/dns_client.hpp"
#include "pcli/stack/outbound_tcp.hpp"
#include "pcli/stack/wire.hpp"
#include "pcli/log.hpp"
#if defined(PCLI_HAS_TLS_CLIENT)
#include "pcli/net/tls.hpp"
#endif

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>

namespace pcli {
namespace stack {
namespace {

const std::int64_t kHedgeMs = 500;
const std::int64_t kJobMs = 3000;
const std::int64_t kConnectMs = 5000;
const std::int64_t kIdleMs = 60000;
const std::int64_t kPreferMs = 300000;
const int kConnsPerAddr = 4;
const int kMaxServed = 100;
const std::size_t kMaxStream = 70000;

std::int64_t NowMs() {
  timespec ts;
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

std::uint16_t GetId(const std::uint8_t* msg) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(msg[0]) << 8) | msg[1]);
}

void PutId(std::vector<std::uint8_t>* msg, std::uint16_t id) {
  (*msg)[0] = static_cast<std::uint8_t>(id >> 8);
  (*msg)[1] = static_cast<std::uint8_t>(id & 0xff);
}

std::string ConnKey(const route::DnsUpstream& up, const std::string& detour) {
  return detour + "|" + std::string(route::DnsKindName(up.kind)) + "|" + up.ip_text + "|" +
         std::to_string(up.port) + "|" + up.name + "|" + up.path;
}

sockaddr_in Dest(const route::DnsUpstream& up) {
  sockaddr_in d;
  std::memset(&d, 0, sizeof(d));
  d.sin_family = AF_INET;
  d.sin_addr.s_addr = up.ip;
  d.sin_port = htons(up.port);
  return d;
}

bool HeaderHas(const std::string& head, const char* name, const char* value) {
  const std::size_t at = head.find(std::string("\r\n") + name + ":");
  if (at == std::string::npos) {
    return false;
  }
  const std::size_t eol = head.find("\r\n", at + 2);
  return head.substr(at, eol == std::string::npos ? std::string::npos : eol - at).find(value) !=
         std::string::npos;
}

int DecodeChunked(const std::vector<std::uint8_t>& in, std::size_t pos,
                  std::vector<std::uint8_t>* body) {
  body->clear();
  for (;;) {
    std::size_t eol = pos;
    while (eol + 1 < in.size() && !(in[eol] == '\r' && in[eol + 1] == '\n')) {
      ++eol;
    }
    if (eol + 1 >= in.size()) {
      return 0;
    }
    const std::string line(in.begin() + static_cast<std::ptrdiff_t>(pos),
                           in.begin() + static_cast<std::ptrdiff_t>(eol));
    char* end = 0;
    const unsigned long size = std::strtoul(line.c_str(), &end, 16);
    if (end == line.c_str() || size > kMaxStream) {
      return -1;
    }
    if (size == 0) {
      // RFC 9112 §7.1: last-chunk 后必须消费完 trailer-section 与终止 CRLF。
      std::size_t tr = eol + 2;
      for (;;) {
        if (tr + 2 > in.size()) {
          return 0;
        }
        if (in[tr] == '\r' && in[tr + 1] == '\n') {
          return 1;
        }
        std::size_t teol = tr;
        while (teol + 1 < in.size() && !(in[teol] == '\r' && in[teol + 1] == '\n')) {
          ++teol;
        }
        if (teol + 1 >= in.size()) {
          return 0;
        }
        tr = teol + 2;
      }
    }
    const std::size_t data = eol + 2;
    if (data + size + 2 > in.size()) {
      return 0;
    }
    body->insert(body->end(), in.begin() + static_cast<std::ptrdiff_t>(data),
                 in.begin() + static_cast<std::ptrdiff_t>(data + size));
    pos = data + size + 2;
  }
}

/// DoH 应答（HTTP/1.1）。1 完整，0 还要数据，-1 错误（非 200、没有长度）。
int ParseHttp(const std::vector<std::uint8_t>& in, std::vector<std::uint8_t>* body, bool* keep) {
  const char sep[] = "\r\n\r\n";
  const std::vector<std::uint8_t>::const_iterator it =
      std::search(in.begin(), in.end(), sep, sep + 4);
  if (it == in.end()) {
    return in.size() > 16384 ? -1 : 0;
  }
  std::string head(in.begin(), it);
  for (std::size_t i = 0; i < head.size(); ++i) {
    if (head[i] >= 'A' && head[i] <= 'Z') {
      head[i] = static_cast<char>(head[i] - 'A' + 'a');
    }
  }
  const std::size_t sp = head.find(' ');
  if (head.compare(0, 5, "http/") != 0 || sp == std::string::npos ||
      std::atoi(head.c_str() + sp + 1) != 200) {
    return -1;
  }
  *keep = head.compare(0, 8, "http/1.1") == 0 || HeaderHas(head, "connection", "keep-alive");
  if (HeaderHas(head, "connection", "close")) {
    *keep = false;
  }
  const std::size_t off = static_cast<std::size_t>(it - in.begin()) + 4;
  if (HeaderHas(head, "transfer-encoding", "chunked")) {
    return DecodeChunked(in, off, body);
  }
  const std::size_t cl = head.find("\r\ncontent-length:");
  if (cl == std::string::npos) {
    return -1;
  }
  const unsigned long len = std::strtoul(head.c_str() + cl + 17, 0, 10);
  if (len > kMaxStream) {
    return -1;
  }
  if (in.size() < off + len) {
    return 0;
  }
  body->assign(in.begin() + static_cast<std::ptrdiff_t>(off),
               in.begin() + static_cast<std::ptrdiff_t>(off + len));
  return 1;
}

}  // namespace

struct DnsClient::Job {
  int id;
  std::string tag;
  std::string detour;
  std::vector<std::uint8_t> query;
  std::uint16_t orig_id;
  std::vector<route::DnsUpstream> addrs;
  int first;
  int tried;
  int live;
  std::int64_t next_hedge;
  std::int64_t deadline;
  bool tcp_retry;
  bool dead;
};

struct DnsClient::Leg {
  int id;
  int job;
  std::string detour;
  route::DnsUpstream up;
  /// 在 server 地址里的下标；TC 后的 TCP 重查为 -1。
  int addr_index;
  int fd;
  int conn;
  std::uint16_t wire_id;
  std::vector<std::uint8_t> wire;
  bool waiting;
  bool dead;
};

struct DnsClient::Conn {
  enum State { kConnecting = 0, kHandshake = 1, kIdle = 2, kWriting = 3, kReading = 4 };
  int id;
  int fd;
  route::DnsUpstream up;
  std::string detour;
  std::unique_ptr<OutboundTcp> tunnel;
  FlowPipe* pipe;
  std::string key;
  State state;
#if defined(PCLI_HAS_TLS_CLIENT)
  std::unique_ptr<tls::Session> tls;
#endif
  std::vector<std::uint8_t> out;
  std::size_t out_off;
  std::vector<std::uint8_t> in;
  std::vector<std::uint8_t> cipher_out;
  int leg;
  std::int64_t since;
  int served;
  bool dead;
};

DnsClient::DnsClient() : route_(0), wire_(0), next_id_(1), rng_(0) {
  rng_ = static_cast<std::uint32_t>(NowMs()) ^ (static_cast<std::uint32_t>(::getpid()) << 16);
  if (rng_ == 0) {
    rng_ = 0x9e3779b9u;
  }
}

DnsClient::~DnsClient() {
  for (std::size_t i = 0; i < legs_.size(); ++i) {
    if (legs_[i]->fd >= 0) {
      ::close(legs_[i]->fd);
    }
  }
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    if (!conns_[i]->dead) {
      ReleaseFd(conns_[i].get());
    }
  }
}

void DnsClient::Reset(const route::Table& table) {
  for (std::size_t i = 0; i < legs_.size(); ++i) {
    if (legs_[i]->fd >= 0) {
      ::close(legs_[i]->fd);
    }
  }
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    if (!conns_[i]->dead) {
      ReleaseFd(conns_[i].get());
    }
  }
  jobs_.clear();
  legs_.clear();
  conns_.clear();
  done_.clear();
  preferred_.clear();
  polled_.clear();
  servers_ = table.DnsServers();
  servers_epoch_ = table.ConfigEpoch();
  ca_file_ = table.DnsCaFile();
}

DnsClient::Job* DnsClient::FindJob(int id) {
  for (std::size_t i = 0; i < jobs_.size(); ++i) {
    if (jobs_[i]->id == id) {
      return jobs_[i]->dead ? 0 : jobs_[i].get();
    }
  }
  return 0;
}

DnsClient::Leg* DnsClient::FindLeg(int id) {
  for (std::size_t i = 0; i < legs_.size(); ++i) {
    if (legs_[i]->id == id) {
      return legs_[i]->dead ? 0 : legs_[i].get();
    }
  }
  return 0;
}

DnsClient::Conn* DnsClient::FindConn(int id) {
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    if (conns_[i]->id == id) {
      return conns_[i]->dead ? 0 : conns_[i].get();
    }
  }
  return 0;
}

const route::DnsServer* DnsClient::Server(const std::string& tag) const {
  for (std::size_t i = 0; i < servers_.size(); ++i) {
    if (servers_[i].tag == tag) {
      return &servers_[i];
    }
  }
  return 0;
}

int DnsClient::Submit(const std::string& tag, const std::uint8_t* msg, std::size_t length,
                      bool tcp_retry) {
  if (route_ != 0 && route_->ConfigEpoch() != servers_epoch_) {
    // 热重载换了 DNS 上游：之后的查询按新表；已建的连接按 ConnKey（含 detour / 地址）区分，
    // 旧的不再被选中，空闲超时后自己收掉。
    servers_epoch_ = route_->ConfigEpoch();
    servers_ = route_->DnsServers();
  }
  const route::DnsServer* srv = Server(tag);
  if (srv == 0) {
    srv = Server("remote");
  }
  if (msg == 0 || length < 12 || length > 65535 || srv == 0 || srv->addrs.empty()) {
    return -1;
  }
  std::unique_ptr<Job> owned(new Job);
  Job* job = owned.get();
  job->id = next_id_++;
  job->tag = srv->tag;
  job->detour = srv->detour;
  job->query.assign(msg, msg + length);
  job->orig_id = GetId(msg);
  job->addrs = srv->addrs;
  job->first = 0;
  std::map<std::string, std::pair<int, std::int64_t> >::const_iterator pref =
      preferred_.find(job->tag);
  const std::int64_t now = NowMs();
  if (pref != preferred_.end() && now - pref->second.second < kPreferMs &&
      pref->second.first < static_cast<int>(job->addrs.size())) {
    job->first = pref->second.first;
  }
  job->tried = 0;
  job->live = 0;
  job->next_hedge = now + kHedgeMs;
  job->deadline = now + kJobMs;
  job->tcp_retry = tcp_retry;
  job->dead = false;
  jobs_.push_back(std::move(owned));
  if (!StartNext(job)) {
    job->dead = true;
    return -1;
  }
  return job->id;
}

bool DnsClient::StartNext(Job* job) {
  const int n = static_cast<int>(job->addrs.size());
  while (job->tried < n) {
    const int idx = (job->first + job->tried) % n;
    ++job->tried;
    if (StartLeg(job, job->addrs[static_cast<std::size_t>(idx)], idx)) {
      job->next_hedge = NowMs() + kHedgeMs;
      return true;
    }
  }
  return false;
}

bool DnsClient::StartLeg(Job* job, const route::DnsUpstream& up, int addr_index) {
  std::unique_ptr<Leg> owned(new Leg);
  Leg* leg = owned.get();
  leg->id = next_id_++;
  leg->job = job->id;
  leg->detour = job->detour;
  leg->up = up;
  leg->addr_index = addr_index;
  leg->fd = -1;
  leg->conn = -1;
  rng_ ^= rng_ << 13;
  rng_ ^= rng_ >> 17;
  rng_ ^= rng_ << 5;
  leg->wire_id = static_cast<std::uint16_t>(rng_ & 0xffff);
  leg->wire = job->query;
  PutId(&leg->wire, leg->wire_id);
  leg->waiting = false;
  leg->dead = false;
  legs_.push_back(std::move(owned));
  if (up.kind == route::DnsUpstream::kUdp) {
    leg->dead = !StartUdpLeg(leg, leg->wire);
  } else {
    AttachStream(leg);
  }
  if (leg->dead) {
    PCLI_LOG_DEBUG << "dns-up " << up.text << " start failed";
    return false;
  }
  ++job->live;
  return true;
}

bool DnsClient::StartUdpLeg(Leg* leg, const std::vector<std::uint8_t>& wire) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    return false;
  }
  const sockaddr_in dest = Dest(leg->up);
#if defined(__ANDROID__)
  if ((ntohl(dest.sin_addr.s_addr) >> 24) != 127 && !net::ProtectSocket(fd)) {
    ::close(fd); errno = EPERM; return false;
  }
#endif
  SetNonBlock(fd);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) != 0 ||
      ::send(fd, &wire[0], wire.size(), 0) != static_cast<ssize_t>(wire.size())) {
    ::close(fd);
    return false;
  }
  leg->fd = fd;
  return true;
}

void DnsClient::AttachStream(Leg* leg) {
  const std::string key = ConnKey(leg->up, leg->detour);
  int count = 0;
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    Conn* c = conns_[i].get();
    if (c->dead || c->key != key) {
      continue;
    }
    ++count;
    if (c->state == Conn::kIdle && c->leg < 0) {
      BeginRequest(c, leg);
      return;
    }
  }
  if (count >= kConnsPerAddr) {
    leg->waiting = true;
    return;
  }
  Conn* c = OpenConn(leg->up, leg->detour);
  if (c == 0) {
    leg->dead = true;
    return;
  }
  c->leg = leg->id;
  leg->conn = c->id;
  leg->waiting = false;
}

DnsClient::Conn* DnsClient::OpenConn(const route::DnsUpstream& up, const std::string& detour) {
#if !defined(PCLI_HAS_TLS_CLIENT)
  if (up.kind != route::DnsUpstream::kTcp) {
    return 0;
  }
#endif
  std::unique_ptr<OutboundTcp> tunnel;
  FlowPipe* pipe = 0;
  int fd = -1;
  if (!detour.empty()) {
    if (route_ == 0) {
      return 0;
    }
    const route::Decision d = route_->DecideOutbound(detour, std::string());
    if (!d.allow || d.type == "direct" || d.type == "reject" || d.type == "missing") {
      // direct：下面走普通 connect。其余失败。
      if (d.type != "direct") {
        return 0;
      }
    } else if (wire_ != 0 && wire_->Running()) {
      pipe = wire_->OpenTcp(d, up.ip, up.port, 0, 0);
      if (pipe == 0) {
        return 0;
      }
      PCLI_LOG_DEBUG << "dns-up " << up.text << " detour " << detour << " wire";
    } else {
      tunnel.reset(new OutboundTcp);
      // CONNECT 目的必须是上游 IP；SNI 只给后面的 DoT/DoH TLS，不能进 SOCKS 域名 ATYP。
      if (!tunnel->Start(route_, d, up.ip, up.port, std::string())) {
        return 0;
      }
      fd = tunnel->Fd();
      PCLI_LOG_DEBUG << "dns-up " << up.text << " detour " << detour;
    }
  }
  if (!tunnel && pipe == 0) {
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      return 0;
    }
    const sockaddr_in dest = Dest(up);
#if defined(__ANDROID__)
    if ((ntohl(dest.sin_addr.s_addr) >> 24) != 127 && !net::ProtectSocket(fd)) {
      ::close(fd); errno = EPERM; return 0;
    }
#endif
    SetNonBlock(fd);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) != 0 &&
        errno != EINPROGRESS) {
      ::close(fd);
      return 0;
    }
  }
  std::unique_ptr<Conn> owned(new Conn);
  Conn* c = owned.get();
  c->id = next_id_++;
  c->fd = fd;
  c->up = up;
  c->detour = detour;
  c->tunnel = std::move(tunnel);
  c->pipe = pipe;
  c->key = ConnKey(up, detour);
  c->state = Conn::kConnecting;
  c->out_off = 0;
  c->leg = -1;
  c->since = NowMs();
  c->served = 0;
  c->dead = false;
  conns_.push_back(std::move(owned));
  return c;
}

void DnsClient::BeginRequest(Conn* c, Leg* leg) {
  c->out.clear();
  c->out_off = 0;
  c->in.clear();
  if (c->up.kind == route::DnsUpstream::kHttps) {
    const std::string host = c->up.name.empty() ? c->up.ip_text : c->up.name;
    const std::string head = "POST " + c->up.path + " HTTP/1.1\r\nHost: " + host +
                             "\r\nContent-Type: application/dns-message\r\n"
                             "Accept: application/dns-message\r\nContent-Length: " +
                             std::to_string(leg->wire.size()) + "\r\n\r\n";
    c->out.assign(head.begin(), head.end());
  } else {
    c->out.push_back(static_cast<std::uint8_t>(leg->wire.size() >> 8));
    c->out.push_back(static_cast<std::uint8_t>(leg->wire.size() & 0xff));
  }
  c->out.insert(c->out.end(), leg->wire.begin(), leg->wire.end());
  c->leg = leg->id;
  c->state = Conn::kWriting;
  c->since = NowMs();
  leg->conn = c->id;
  leg->waiting = false;
  // 写失败留在 kWriting，下一轮 poll 报错时再关；这里关会在 StartLeg 里重入 LegFailed。
  StepWrite(c);
}

void DnsClient::StepConn(Conn* c, short revents) {
  if (c->tunnel && c->state != Conn::kConnecting) {
    pollfd p;
    std::memset(&p, 0, sizeof(p));
    c->tunnel->FillPoll(&p);
    p.revents = revents;
    c->tunnel->Drive(p);
    if (c->tunnel->Dead()) {
      CloseConn(c);
      return;
    }
    c->fd = c->tunnel->Fd();
  }
  bool ok = true;
  switch (c->state) {
    case Conn::kConnecting:
      ok = StepConnect(c, revents);
      break;
    case Conn::kHandshake:
      ok = StepHandshake(c);
      break;
    case Conn::kWriting:
      ok = (revents & (POLLERR | POLLNVAL)) == 0 && StepWrite(c);
      break;
    case Conn::kReading:
      ok = StepRead(c);
      break;
    default:
      // 空闲连接可读：对端关了（或者发了没请求的数据），都不再复用。
      ok = false;
      break;
  }
  if (!ok) {
    CloseConn(c);
  }
}

bool DnsClient::StepConnect(Conn* c, short revents) {
  if (c->pipe != 0) {
    if (c->pipe->Dead()) {
      PCLI_LOG_DEBUG << "dns-up " << c->up.text << " detour failed";
      return false;
    }
    if (!c->pipe->Ready()) {
      return true;
    }
    return AfterConnect(c);
  }
  if (c->tunnel) {
    pollfd p;
    std::memset(&p, 0, sizeof(p));
    c->tunnel->FillPoll(&p);
    p.revents = revents;
    c->tunnel->Drive(p);
    if (c->tunnel->Dead()) {
      PCLI_LOG_DEBUG << "dns-up " << c->up.text << " detour failed";
      return false;
    }
    c->fd = c->tunnel->Fd();
    if (!c->tunnel->Ready()) {
      return true;
    }
    return AfterConnect(c);
  }
  int err = 0;
  socklen_t len = sizeof(err);
  if (c->fd < 0 || ::getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
    PCLI_LOG_DEBUG << "dns-up " << c->up.text << " connect failed";
    return false;
  }
  return AfterConnect(c);
}

bool DnsClient::AfterConnect(Conn* c) {
  if (c->up.kind == route::DnsUpstream::kTcp) {
    return ConnReady(c);
  }
#if defined(PCLI_HAS_TLS_CLIENT)
  tls::Opts opts;
  opts.verify = true;
  opts.sni = c->up.name;
  opts.verify_ip = c->up.name.empty() ? c->up.ip_text : std::string();
  opts.ca_file = ca_file_;
  if (c->up.kind == route::DnsUpstream::kHttps) {
    opts.alpn = "http/1.1";
  }
  c->tls.reset(new tls::Session);
  const bool stacked = c->tunnel || c->pipe != 0;
  if (stacked) {
    if (!c->tls->OpenMem(opts)) {
      return false;
    }
  } else if (!c->tls->Open(c->fd, opts)) {
    return false;
  }
  c->state = Conn::kHandshake;
  return StepHandshake(c);
#else
  (void)c;
  return false;
#endif
}

bool DnsClient::StepHandshake(Conn* c) {
#if defined(PCLI_HAS_TLS_CLIENT)
  if (c->tls->Mem() && !PullTunnel(c)) {
    return false;
  }
  const int rc = c->tls->Handshake();
  if (c->tls->Mem() && !FlushCipher(c)) {
    return false;
  }
  if (rc == 1) {
    return ConnReady(c);
  }
  if (rc < 0) {
    PCLI_LOG_WARN << "dns-up " << c->up.text << " tls handshake failed";
  }
  return rc == 0;
#else
  (void)c;
  return false;
#endif
}

bool DnsClient::ConnReady(Conn* c) {
  c->since = NowMs();
  Leg* leg = c->leg >= 0 ? FindLeg(c->leg) : 0;
  c->leg = -1;
  if (leg == 0) {
    // 原来的查询已经结束：接排队的。
    for (std::size_t i = 0; i < legs_.size(); ++i) {
      if (!legs_[i]->dead && legs_[i]->waiting &&
          ConnKey(legs_[i]->up, legs_[i]->detour) == c->key) {
        leg = legs_[i].get();
        break;
      }
    }
  }
  if (leg == 0) {
    c->state = Conn::kIdle;
    return true;
  }
  BeginRequest(c, leg);
  return !c->dead;
}

bool DnsClient::StepWrite(Conn* c) {
  while (c->out_off < c->out.size()) {
    const std::uint8_t* p = &c->out[c->out_off];
    const std::size_t left = c->out.size() - c->out_off;
    int n = 0;
#if defined(PCLI_HAS_TLS_CLIENT)
    if (c->tls) {
      n = c->tls->Write(p, left);
      if (n == -1) {
        return !c->tls->Mem() || FlushCipher(c);
      }
      if (n <= 0) {
        return false;
      }
      c->out_off += static_cast<std::size_t>(n);
      if (c->tls->Mem() && !FlushCipher(c)) {
        return false;
      }
      continue;
    }
#endif
    n = StreamWrite(c, p, left);
    if (n == 0) {
      return true;
    }
    if (n < 0) {
      return false;
    }
    c->out_off += static_cast<std::size_t>(n);
  }
#if defined(PCLI_HAS_TLS_CLIENT)
  if (c->tls && c->tls->Mem() && !FlushCipher(c)) {
    return false;
  }
#endif
  c->out.clear();
  c->out_off = 0;
  c->state = Conn::kReading;
  return true;
}

bool DnsClient::StepRead(Conn* c) {
  std::uint8_t buf[4096];
#if defined(PCLI_HAS_TLS_CLIENT)
  if (c->tls && c->tls->Mem() && !PullTunnel(c)) {
    return false;
  }
#endif
  for (;;) {
    int n = 0;
#if defined(PCLI_HAS_TLS_CLIENT)
    if (c->tls) {
      n = c->tls->Read(buf, sizeof(buf));
      if (n == -1) {
        if (c->tls->Mem() && !FlushCipher(c)) {
          return false;
        }
        break;
      }
      if (n <= 0) {
        return false;
      }
    } else
#endif
    {
      n = StreamRead(c, buf, sizeof(buf));
      if (n == -1) {
        break;
      }
      if (n <= 0) {
        return false;
      }
    }
    c->in.insert(c->in.end(), buf, buf + n);
    if (c->in.size() > kMaxStream) {
      return false;
    }
  }
  std::vector<std::uint8_t> answer;
  bool keep = true;
  if (c->up.kind == route::DnsUpstream::kHttps) {
    const int rc = ParseHttp(c->in, &answer, &keep);
    if (rc < 0) {
      PCLI_LOG_WARN << "dns-up " << c->up.text << " bad http answer";
      return false;
    }
    if (rc == 0) {
      return true;
    }
  } else {
    if (c->in.size() < 2) {
      return true;
    }
    const std::size_t len = (static_cast<std::size_t>(c->in[0]) << 8) | c->in[1];
    if (c->in.size() < 2 + len) {
      return true;
    }
    answer.assign(c->in.begin() + 2, c->in.begin() + 2 + static_cast<std::ptrdiff_t>(len));
  }
  ++c->served;
  Leg* leg = FindLeg(c->leg);
  c->leg = -1;
  c->in.clear();
  bool answer_ok = true;
  if (leg != 0) {
    leg->conn = -1;
    answer_ok = LegAnswer(leg, answer.empty() ? 0 : &answer[0], answer.size());
  }
  if (!answer_ok || !keep || c->served >= kMaxServed) {
    return false;
  }
  return ConnReady(c);
}

void DnsClient::ReleaseFd(Conn* c) {
  if (c->pipe != 0) {
    FlowPipe* held = c->pipe;
    c->pipe = 0;
    c->fd = -1;
    if (held->Idle()) {
      delete held;
    } else {
      held->Abandon();
    }
    return;
  }
  if (c->tunnel) {
    c->tunnel.reset();
    c->fd = -1;
    return;
  }
  if (c->fd >= 0) {
    ::close(c->fd);
    c->fd = -1;
  }
}

int DnsClient::StreamWrite(Conn* c, const std::uint8_t* p, std::size_t n) {
  if (c->pipe != 0) {
    if (c->pipe->Dead()) {
      return -2;
    }
    const int w = c->pipe->PushUp(p, n);
    if (w > 0 && wire_ != 0) {
      wire_->KickWire();
    }
    return w;
  }
  if (c->tunnel) {
    return c->tunnel->WriteApp(p, n);
  }
  const ssize_t w = ::send(c->fd, p, n, MSG_NOSIGNAL);
  if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
    return 0;
  }
  if (w <= 0) {
    return -2;
  }
  return static_cast<int>(w);
}

int DnsClient::StreamRead(Conn* c, std::uint8_t* buf, std::size_t n) {
  if (c->pipe != 0) {
    if (c->pipe->Dead()) {
      return -2;
    }
    const int r = c->pipe->PullDown(buf, n);
    if (r > 0) {
      return r;
    }
    if (c->pipe->DownEof()) {
      return 0;
    }
    return -1;
  }
  if (c->tunnel) {
    return c->tunnel->ReadApp(buf, n);
  }
  const ssize_t r = ::recv(c->fd, buf, n, 0);
  if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
    return -1;
  }
  if (r < 0) {
    return -2;
  }
  return static_cast<int>(r);
}

bool DnsClient::FlushCipher(Conn* c) {
#if defined(PCLI_HAS_TLS_CLIENT)
  if (c->tls == 0 || !c->tls->Mem()) {
    return true;
  }
  std::uint8_t buf[2048];
  for (;;) {
    const int n = c->tls->PullCipher(buf, sizeof(buf));
    if (n == 0) {
      break;
    }
    if (n < 0) {
      return false;
    }
    c->cipher_out.insert(c->cipher_out.end(), buf, buf + n);
  }
  while (!c->cipher_out.empty()) {
    const int w = StreamWrite(c, &c->cipher_out[0], c->cipher_out.size());
    if (w == 0) {
      return true;
    }
    if (w < 0) {
      return false;
    }
    c->cipher_out.erase(c->cipher_out.begin(),
                        c->cipher_out.begin() + static_cast<std::ptrdiff_t>(w));
  }
  return true;
#else
  (void)c;
  return true;
#endif
}

bool DnsClient::PullTunnel(Conn* c) {
#if defined(PCLI_HAS_TLS_CLIENT)
  if (c->tls == 0 || !c->tls->Mem()) {
    return true;
  }
  std::uint8_t buf[4096];
  for (;;) {
    const int n = StreamRead(c, buf, sizeof(buf));
    if (n == -1) {
      return true;
    }
    if (n <= 0) {
      return false;
    }
    const int p = c->tls->PushCipher(buf, static_cast<std::size_t>(n));
    if (p != n) {
      return false;
    }
  }
#else
  (void)c;
  return true;
#endif
}

void DnsClient::PumpDetour() {
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    Conn* c = conns_[i].get();
    if (c->dead) {
      continue;
    }
    if (c->pipe != 0 && (c->pipe->Dead() || c->pipe->DownEof())) {
      CloseConn(c);
      continue;
    }
    if (c->state == Conn::kIdle) {
      continue;
    }
    if (c->pipe != 0 || c->tunnel) {
      StepConn(c, 0);
    }
  }
}

void DnsClient::CloseConn(Conn* c) {
  if (c->dead) {
    return;
  }
#if defined(PCLI_HAS_TLS_CLIENT)
  c->tls.reset();
#endif
  ReleaseFd(c);
  c->dead = true;
  Leg* leg = c->leg >= 0 ? FindLeg(c->leg) : 0;
  c->leg = -1;
  if (leg != 0) {
    leg->conn = -1;
    LegFailed(leg);
  }
}

void DnsClient::OnUdpLeg(Leg* leg) {
  std::uint8_t buf[4096];
  for (;;) {
    const ssize_t n = ::recv(leg->fd, buf, sizeof(buf), 0);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno != EAGAIN && errno != EWOULDBLOCK) {
        LegFailed(leg);
      }
      return;
    }
    if (n >= 12 && GetId(buf) == leg->wire_id) {
      LegAnswer(leg, buf, static_cast<std::size_t>(n));
      return;
    }
  }
}

bool DnsClient::LegAnswer(Leg* leg, const std::uint8_t* msg, std::size_t length) {
  if (msg == 0 || length < 12 || GetId(msg) != leg->wire_id) {
    LegFailed(leg);
    return false;
  }
  leg->dead = true;
  if (leg->fd >= 0) {
    ::close(leg->fd);
    leg->fd = -1;
  }
  Job* job = FindJob(leg->job);
  if (job == 0) {
    return true;
  }
  --job->live;
  if (job->tcp_retry && leg->up.kind == route::DnsUpstream::kUdp && route::IsTruncated(msg, length)) {
    route::DnsUpstream tcp = leg->up;
    tcp.kind = route::DnsUpstream::kTcp;
    tcp.text = "tcp://" + tcp.ip_text + ":" + std::to_string(tcp.port);
    if (StartLeg(job, tcp, -1)) {
      PCLI_LOG_DEBUG << "dns-up " << leg->up.text << " truncated, retry over tcp";
      return true;
    }
  }
  std::vector<std::uint8_t> answer(msg, msg + length);
  PutId(&answer, job->orig_id);
  if (leg->addr_index >= 0) {
    preferred_[job->tag] = std::make_pair(leg->addr_index, NowMs());
  }
  FinishJob(job, true, answer, leg->up.text);
  return true;
}

void DnsClient::LegFailed(Leg* leg) {
  if (leg->dead) {
    return;
  }
  leg->dead = true;
  if (leg->fd >= 0) {
    ::close(leg->fd);
    leg->fd = -1;
  }
  Job* job = FindJob(leg->job);
  if (job == 0) {
    return;
  }
  --job->live;
  PCLI_LOG_DEBUG << "dns-up " << leg->up.text << " failed";
  if (!StartNext(job) && job->live <= 0) {
    FinishJob(job, false, std::vector<std::uint8_t>(), std::string());
  }
}

void DnsClient::FinishJob(Job* job, bool ok, const std::vector<std::uint8_t>& msg,
                          const std::string& up) {
  DnsAnswer a;
  a.job = job->id;
  a.ok = ok;
  a.msg = msg;
  a.upstream = up;
  done_.push_back(a);
  job->dead = true;
  DropLegs(job->id);
}

void DnsClient::DropLegs(int job) {
  // 在连接上跑着的查询让它跑完（HTTP/1.1 不能中途取消），应答到了找不到 leg 就丢掉。
  for (std::size_t i = 0; i < legs_.size(); ++i) {
    Leg* leg = legs_[i].get();
    if (leg->dead || leg->job != job) {
      continue;
    }
    leg->dead = true;
    if (leg->fd >= 0) {
      ::close(leg->fd);
      leg->fd = -1;
    }
  }
}

void DnsClient::Cancel(int job) {
  Job* j = FindJob(job);
  if (j != 0) {
    j->dead = true;
    DropLegs(job);
  }
}

void DnsClient::Timers() {
  const std::int64_t now = NowMs();
  for (std::size_t i = 0; i < jobs_.size(); ++i) {
    Job* job = jobs_[i].get();
    if (job->dead) {
      continue;
    }
    if (now >= job->deadline) {
      PCLI_LOG_DEBUG << "dns-up server=" << job->tag << " timeout";
      FinishJob(job, false, std::vector<std::uint8_t>(), std::string());
    } else if (now >= job->next_hedge && job->tried < static_cast<int>(job->addrs.size())) {
      StartNext(job);
    }
  }
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    Conn* c = conns_[i].get();
    if (c->dead) {
      continue;
    }
    const std::int64_t limit = c->state == Conn::kIdle ? kIdleMs
                               : (c->state == Conn::kConnecting || c->state == Conn::kHandshake)
                                   ? kConnectMs
                                   : kJobMs;
    if (now - c->since >= limit) {
      if (c->state != Conn::kIdle) {
        PCLI_LOG_DEBUG << "dns-up " << c->up.text << " stalled";
      }
      CloseConn(c);
    }
  }
  for (std::size_t i = 0; i < legs_.size(); ++i) {
    Leg* leg = legs_[i].get();
    if (!leg->dead && leg->waiting) {
      AttachStream(leg);
      if (leg->dead) {
        leg->dead = false;
        LegFailed(leg);
      }
    }
  }
}

void DnsClient::Sweep() {
  jobs_.erase(std::remove_if(jobs_.begin(), jobs_.end(),
                             [](const std::unique_ptr<Job>& j) { return j->dead; }),
              jobs_.end());
  legs_.erase(std::remove_if(legs_.begin(), legs_.end(),
                             [](const std::unique_ptr<Leg>& l) { return l->dead; }),
              legs_.end());
  conns_.erase(std::remove_if(conns_.begin(), conns_.end(),
                              [](const std::unique_ptr<Conn>& c) { return c->dead; }),
               conns_.end());
}

void DnsClient::FillPoll(std::vector<pollfd>* pfds) {
  polled_.clear();
  for (std::size_t i = 0; i < legs_.size(); ++i) {
    const Leg* leg = legs_[i].get();
    if (leg->dead || leg->fd < 0) {
      continue;
    }
    pollfd p;
    std::memset(&p, 0, sizeof(p));
    p.fd = leg->fd;
    p.events = POLLIN;
    pfds->push_back(p);
    PollRef ref = {0, leg->id};
    polled_[leg->fd] = ref;
  }
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    Conn* c = conns_[i].get();
    if (c->dead || c->pipe != 0) {
      continue;
    }
    pollfd p;
    std::memset(&p, 0, sizeof(p));
    if (c->tunnel) {
      c->tunnel->FillPoll(&p);
      if (p.fd < 0) {
        continue;
      }
      c->fd = p.fd;
    } else {
      if (c->fd < 0) {
        continue;
      }
      p.fd = c->fd;
      p.events = POLLIN;
      if (c->state == Conn::kConnecting) {
        p.events = POLLOUT;
      } else if (c->state == Conn::kWriting) {
#if defined(PCLI_HAS_TLS_CLIENT)
        if (c->tls && !c->tls->WantWrite()) {
          p.events = POLLIN;
        } else {
          p.events = POLLOUT;
        }
#else
        p.events = POLLOUT;
#endif
      }
#if defined(PCLI_HAS_TLS_CLIENT)
      if (c->tls && c->tls->WantWrite()) {
        p.events = static_cast<short>(p.events | POLLOUT);
      }
#endif
    }
    pfds->push_back(p);
    PollRef ref = {1, c->id};
    polled_[p.fd] = ref;
  }
}

void DnsClient::Drive(const std::vector<pollfd>& pfds) {
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if (pfds[i].revents == 0) {
      continue;
    }
    std::map<int, PollRef>::const_iterator it = polled_.find(pfds[i].fd);
    if (it == polled_.end()) {
      continue;
    }
    if (it->second.kind == 0) {
      Leg* leg = FindLeg(it->second.id);
      if (leg != 0 && leg->fd == pfds[i].fd) {
        OnUdpLeg(leg);
      }
    } else {
      Conn* c = FindConn(it->second.id);
      if (c == 0) {
        continue;
      }
      if (c->fd == pfds[i].fd || c->tunnel) {
        StepConn(c, pfds[i].revents);
      }
    }
  }
  polled_.clear();
  PumpDetour();
  Timers();
  Sweep();
}

int DnsClient::WaitMs() const {
  const std::int64_t now = NowMs();
  std::int64_t best = -1;
  for (std::size_t i = 0; i < jobs_.size(); ++i) {
    const Job* job = jobs_[i].get();
    if (job->dead) {
      continue;
    }
    std::int64_t t = job->deadline;
    if (job->tried < static_cast<int>(job->addrs.size()) && job->next_hedge < t) {
      t = job->next_hedge;
    }
    if (best < 0 || t < best) {
      best = t;
    }
  }
  for (std::size_t i = 0; i < conns_.size(); ++i) {
    const Conn* c = conns_[i].get();
    if (c->dead || c->state == Conn::kIdle) {
      continue;
    }
    const std::int64_t t = c->since + kConnectMs;
    if (best < 0 || t < best) {
      best = t;
    }
  }
  if (best < 0) {
    return -1;
  }
  return best <= now ? 0 : static_cast<int>(std::min<std::int64_t>(best - now, 60000));
}

bool DnsClient::Take(DnsAnswer* out) {
  if (done_.empty()) {
    return false;
  }
  *out = done_.front();
  done_.pop_front();
  return true;
}

}  // namespace stack
}  // namespace pcli
