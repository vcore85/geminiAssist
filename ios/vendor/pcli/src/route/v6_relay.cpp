#include "pcli/config_diagnostics.hpp"
// IPv6 三期：v6 节点服务端的本机中转。见 include/pcli/route/v6_relay.hpp 与 PLAN.md「IPv6 三期」。
#include "pcli/route/v6_relay.hpp"
#if defined(PCLI_GEMINI_MIXED)
#include "profile.hpp"
#include "resolve.hpp"
#endif

#include "pcli/log.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/net/hop.hpp"
#if defined(PCLI_HAS_HYSTERIA2)
#include <openssl/rand.h>
#endif
#include "pcli/net/route6.hpp"
#include "pcli/route/table.hpp"

#include "pcli/net/socket.hpp"
#ifndef _WIN32
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <cstring>
#include <iostream>
#include <map>
#include <mutex>

namespace pcli {
namespace route {
namespace {

#ifndef _WIN32
std::atomic<V6Relay*> g_relay(nullptr);
const std::int64_t kStaggerMs = 250;
const std::int64_t kConnectMs = 10000;
const std::int64_t kUdpFallbackMs = 3000;
const std::int64_t kUdpIdleMs = 600000;
const std::size_t kBuf = 64 * 1024;
const std::size_t kMaxTcp = 256;
const std::size_t kMaxUdp = 256;

std::int64_t NowMs() {
  timespec ts;
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

void CloseQuiet(int fd) {
  if (fd >= 0) {
    ::close(fd);
  }
}

socklen_t SockLen(const sockaddr_storage& a) {
  return a.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
}

bool IsLoop(const sockaddr_storage& a) {
  if (a.ss_family == AF_INET6) {
    return std::memcmp(&reinterpret_cast<const sockaddr_in6*>(&a)->sin6_addr, &in6addr_loopback,
                       16) == 0;
  }
  return (ntohl(reinterpret_cast<const sockaddr_in*>(&a)->sin_addr.s_addr) >> 24) == 127;
}

void BindEgress(int fd, const sockaddr_storage& a) {
  if (a.ss_family != AF_INET6 || IsLoop(a)) {
    return;
  }
  const std::string dev = net::V6EgressIface();
  if (!dev.empty()) {
    net::BindSocketEgress(fd, dev);
  }
}

int OpenTo(const sockaddr_storage& a, int type) {
  const int fd = net::CreateSocket(a.ss_family, type);
  if (fd < 0) {
    return -1;
  }
  if (type == SOCK_STREAM) {
    const int on = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  } else {
    const int buf = 4 * 1024 * 1024;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  }
  BindEgress(fd, a);
  const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&a), SockLen(a));
  if (rc != 0 && errno != EINPROGRESS) {
    ::close(fd);
    return -1;
  }
  return fd;
}
int OpenUdpHop(const sockaddr_storage& a) {
  const int fd = net::CreateSocket(a.ss_family, SOCK_DGRAM);
  if (fd < 0) return -1;
  const int buf = 4 * 1024 * 1024;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  if (a.ss_family == AF_INET6 && !IsLoop(a)) {
    const std::string dev = net::V6EgressIface();
    if (!dev.empty() && !net::BindSocketEgress(fd, dev)) {
      ::close(fd);
      return -1;
    }
  }
  return fd;
}

bool HopPeerAllowed(const sockaddr_storage& expected, const sockaddr_storage& from,
                    const std::vector<std::uint16_t>& ports) {
  if (expected.ss_family != from.ss_family) return false;
  if (from.ss_family == AF_INET6) {
    const sockaddr_in6* a = reinterpret_cast<const sockaddr_in6*>(&expected);
    const sockaddr_in6* b = reinterpret_cast<const sockaddr_in6*>(&from);
    return net::HopSource6Allowed(&a->sin6_addr, &b->sin6_addr, a->sin6_scope_id,
                                  b->sin6_scope_id, ntohs(b->sin6_port), ports);
  }
  const sockaddr_in* a = reinterpret_cast<const sockaddr_in*>(&expected);
  const sockaddr_in* b = reinterpret_cast<const sockaddr_in*>(&from);
  return net::HopSource4Allowed(a->sin_addr.s_addr, b->sin_addr.s_addr,
                                 ntohs(b->sin_port), ports);
}

void SetHopPort(sockaddr_storage* a, std::uint16_t port) {
  if (a->ss_family == AF_INET6) reinterpret_cast<sockaddr_in6*>(a)->sin6_port = htons(port);
  else reinterpret_cast<sockaddr_in*>(a)->sin_port = htons(port);
}
#endif

void Put4(std::uint32_t be, std::uint16_t port, sockaddr_storage* out) {
  std::memset(out, 0, sizeof(*out));
  sockaddr_in* a = reinterpret_cast<sockaddr_in*>(out);
  a->sin_family = AF_INET;
  a->sin_addr.s_addr = be;
  a->sin_port = htons(port);
}

void Put6(const std::uint8_t raw[16], std::uint16_t port, sockaddr_storage* out) {
  std::memset(out, 0, sizeof(*out));
  sockaddr_in6* a = reinterpret_cast<sockaddr_in6*>(out);
  a->sin6_family = AF_INET6;
  std::memcpy(&a->sin6_addr, raw, 16);
  a->sin6_port = htons(port);
}

#ifndef _WIN32
std::atomic<std::uint32_t> g_next_placeholder(0);
#endif

}  // namespace

bool ParseServerStrategy(const std::string& text, ServerStrategy* out) {
  if (text.empty() || text == "prefer_ipv4") {
    *out = kPreferIpv4;
  } else if (text == "prefer_ipv6") {
    *out = kPreferIpv6;
  } else if (text == "ipv4_only") {
    *out = kIpv4Only;
  } else if (text == "ipv6_only") {
    *out = kIpv6Only;
  } else {
    return false;
  }
  return true;
}

const char* ServerStrategyName(ServerStrategy s) {
  switch (s) {
    case kPreferIpv6:
      return "prefer_ipv6";
    case kIpv4Only:
      return "ipv4_only";
    case kIpv6Only:
      return "ipv6_only";
    default:
      return "prefer_ipv4";
  }
}

bool IsV6Placeholder(std::uint32_t be) { return (ntohl(be) & 0xffff0000u) == 0x7fff0000u; }

std::string SockText(const sockaddr_storage& a) {
  char buf[INET6_ADDRSTRLEN];
  if (a.ss_family == AF_INET6) {
    const sockaddr_in6* s = reinterpret_cast<const sockaddr_in6*>(&a);
    ::inet_ntop(AF_INET6, &s->sin6_addr, buf, sizeof(buf));
    return std::string("[") + buf + "]";
  }
  const sockaddr_in* s = reinterpret_cast<const sockaddr_in*>(&a);
  ::inet_ntop(AF_INET, &s->sin_addr, buf, sizeof(buf));
  return buf;
}

bool ResolveServerAddrs(const std::string& host, ServerStrategy strategy, std::uint32_t* be,
                        std::vector<sockaddr_storage>* addrs) {
  addrs->clear();
  *be = 0;
  in_addr a4;
  if (::inet_pton(AF_INET, host.c_str(), &a4) == 1) {
    *be = a4.s_addr;
    return true;
  }
  std::uint8_t lit[16];
  if (net::ParseV6Literal(host, lit)) {
    if (strategy == kIpv4Only) {
      return false;
    }
    sockaddr_storage s;
    Put6(lit, 0, &s);
    addrs->push_back(s);
  } else {
#if defined(PCLI_GEMINI_MIXED)
    // Config check verifies syntax and references, without network traffic.
    if (ga::checking) {
      *be = htonl(INADDR_LOOPBACK);
      return true;
    }
#endif
    std::vector<std::string> v4;
    if (strategy != kIpv6Only && ResolveV4(host, &v4) && !v4.empty() &&
        (strategy == kPreferIpv4 || strategy == kIpv4Only)) {
      // 原来的路径：直接用 A，不起中转（默认行为不变）。
      return ::inet_pton(AF_INET, v4[0].c_str(), &a4) == 1 && ((*be = a4.s_addr), true);
    }
    if (strategy == kIpv4Only) {
      return false;
    }
    std::vector<sockaddr_storage> v6;
#if defined(PCLI_GEMINI_MIXED)
    ga::Resolve(host, AF_INET6, &v6);
#else
    addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET6;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = 0;
    if (::getaddrinfo(host.c_str(), 0, &hints, &res) == 0) {
      for (addrinfo* it = res; it != 0 && v6.size() < 4; it = it->ai_next) {
        if (it->ai_family == AF_INET6 && it->ai_addr != 0) {
          sockaddr_storage s;
          std::memset(&s, 0, sizeof(s));
          std::memcpy(&s, it->ai_addr, sizeof(sockaddr_in6));
          v6.push_back(s);
        }
      }
      ::freeaddrinfo(res);
    }
#endif
    if (v6.empty()) {
      if (!v4.empty() && strategy == kPreferIpv6) {
        return ::inet_pton(AF_INET, v4[0].c_str(), &a4) == 1 && ((*be = a4.s_addr), true);
      }
      return false;
    }
    // RFC 8305：首选族在前，之后两族交错。
    std::vector<sockaddr_storage> v4s;
    for (std::size_t i = 0; i < v4.size() && i < 4; ++i) {
      if (::inet_pton(AF_INET, v4[i].c_str(), &a4) == 1) {
        sockaddr_storage s;
        Put4(a4.s_addr, 0, &s);
        v4s.push_back(s);
      }
    }
    std::size_t i6 = 0;
    std::size_t i4 = 0;
    while (i6 < v6.size() || i4 < v4s.size()) {
      if (i6 < v6.size()) {
        addrs->push_back(v6[i6++]);
      }
      if (i4 < v4s.size()) {
        addrs->push_back(v4s[i4++]);
      }
    }
  }
#ifdef _WIN32
  PCLI_CONFIG_ERR << "outbound server " << host
            << ": IPv6 server relay is not built for Windows W2\n";
  addrs->clear();
  return false;
#else
  const std::uint32_t n = g_next_placeholder.fetch_add(1) % 65534u + 1u;
  *be = htonl(0x7fff0000u | n);
  return true;
#endif
}

#ifndef _WIN32
struct V6Relay::Impl {
  struct Tcp {
    int down;  // 本机节点那一侧（accept 来的）
    int up;    // 选中的上游
    std::size_t target;
    std::vector<int> tries;
    std::vector<std::size_t> try_idx;
    std::size_t next;
    std::int64_t started;
    std::int64_t last_try;
    std::string d2u;
    std::string u2d;
    bool down_eof;
    bool up_eof;
    bool down_shut;
    bool up_shut;
    bool v6;
  };
  struct Udp {
    std::size_t target;
    sockaddr_in local;
    int up;
    std::size_t cand;
    bool got_reply;
    std::int64_t first_tx;
    std::int64_t last;
    bool v6;
    std::size_t hop_index;
    sockaddr_storage hop_dest;
    std::int64_t hop_deadline;
  };
  std::vector<Tcp> tcps;
  std::vector<Udp> udps;
  std::uint64_t gen;
  std::atomic<std::uint64_t> tcp_in, tcp_ok, tcp_fail, udp_sessions, fallback, egress_reset;
  Impl() : gen(0), tcp_in(0), tcp_ok(0), tcp_fail(0), udp_sessions(0), fallback(0),
           egress_reset(0) {}
};

V6Relay::V6Relay() : stop_(false), impl_(std::make_shared<Impl>()) {}

V6Relay::~V6Relay() {
  Stop();
  for (std::size_t i = 0; i < targets_.size(); ++i) {
    CloseQuiet(targets_[i].tcp_fd);
    CloseQuiet(targets_[i].udp_fd);
  }
}

V6Relay* V6Relay::Current() { return g_relay.load(std::memory_order_acquire); }

std::uint16_t V6Relay::Add(const Target& in) {
  Target t = in;
  for (int attempt = 0; attempt < 16; ++attempt) {
    const int tf = net::CreateSocket(AF_INET, SOCK_STREAM);
    if (tf < 0) {
      return 0;
    }
    const int on = 1;
    ::setsockopt(tf, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    sockaddr_in a;
    std::memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(a);
    if (::bind(tf, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || ::listen(tf, 128) != 0 ||
        ::getsockname(tf, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
      ::close(tf);
      return 0;
    }
    const int uf = net::CreateSocket(AF_INET, SOCK_DGRAM);
    if (uf < 0) {
      ::close(tf);
      return 0;
    }
    const int buf = 4 * 1024 * 1024;
    ::setsockopt(uf, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    ::setsockopt(uf, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    if (::bind(uf, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0) {
      t.tcp_fd = tf;
      t.udp_fd = uf;
      t.local_port = ntohs(a.sin_port);
      for (std::size_t i = 0; i < t.addrs.size(); ++i) {
        if (t.addrs[i].ss_family == AF_INET6) {
          reinterpret_cast<sockaddr_in6*>(&t.addrs[i])->sin6_port = htons(t.port);
        } else {
          reinterpret_cast<sockaddr_in*>(&t.addrs[i])->sin_port = htons(t.port);
        }
      }
      targets_.push_back(t);
      return t.local_port;
    }
    ::close(tf);
    ::close(uf);
  }
  return 0;
}

bool V6Relay::Start() {
  if (targets_.empty() || thread_.joinable()) {
    return true;
  }
  stop_.store(false);
  impl_->gen = net::V6EgressGen();
  thread_ = std::thread(&V6Relay::Run, this);
  g_relay.store(this, std::memory_order_release);
  return true;
}

void V6Relay::Stop() {
  stop_.store(true);
  if (thread_.joinable()) {
    thread_.join();
  }
  V6Relay* self = this;
  g_relay.compare_exchange_strong(self, nullptr);
  for (std::size_t i = 0; i < impl_->tcps.size(); ++i) {
    CloseQuiet(impl_->tcps[i].down);
    CloseQuiet(impl_->tcps[i].up);
    for (std::size_t k = 0; k < impl_->tcps[i].tries.size(); ++k) {
      CloseQuiet(impl_->tcps[i].tries[k]);
    }
  }
  impl_->tcps.clear();
  for (std::size_t i = 0; i < impl_->udps.size(); ++i) {
    CloseQuiet(impl_->udps[i].up);
  }
  impl_->udps.clear();
}

V6Relay::Stats V6Relay::Snapshot() const {
  Stats s;
  s.tcp_in = impl_->tcp_in.load();
  s.tcp_ok = impl_->tcp_ok.load();
  s.tcp_fail = impl_->tcp_fail.load();
  s.udp_sessions = impl_->udp_sessions.load();
  s.fallback = impl_->fallback.load();
  s.egress_reset = impl_->egress_reset.load();
  return s;
}

namespace {

/// 把 buf 尽量写进 fd；返回 false 表示连接坏了。
bool Flush(int fd, std::string* buf) {
  while (!buf->empty()) {
    const ssize_t n = net::Send(fd, buf->data(), buf->size());
    if (n > 0) {
      buf->erase(0, static_cast<std::size_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
      return true;
    }
    return false;
  }
  return true;
}

/// 读到 buf（上限 kBuf）；返回 -1 出错，0 EOF，1 正常/暂无数据。
int Pull(int fd, std::string* buf) {
  char tmp[16384];
  while (buf->size() < kBuf) {
    const ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
    if (n > 0) {
      buf->append(tmp, static_cast<std::size_t>(n));
      continue;
    }
    if (n == 0) {
      return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return 1;
    }
    return -1;
  }
  return 1;
}

bool Connected(int fd) {
  int err = 0;
  socklen_t len = sizeof(err);
  return ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0;
}

}  // namespace

void V6Relay::Run() {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGINT);
  sigaddset(&set, SIGTERM);
  sigaddset(&set, SIGHUP);
  pthread_sigmask(SIG_BLOCK, &set, 0);
  Impl& m = *impl_;
  std::vector<pollfd> pfds;
  // pfds 里每一项对应什么：kind 0=tcp 监听 1=udp 本机 2=tcp down 3=tcp up 4=tcp try 5=udp up
  struct Slot {
    int kind;
    std::size_t idx;
    std::size_t sub;
  };
  std::vector<Slot> slots;
  std::vector<std::uint8_t> udp_buf(65536);
  while (!stop_.load(std::memory_order_relaxed)) {
    const std::int64_t now = NowMs();
    // v6 出口变化：拆 v6 上游。
    const std::uint64_t gen = net::V6EgressGen();
    if (gen != m.gen) {
      m.gen = gen;
      for (std::size_t i = 0; i < m.udps.size(); ++i) {
        if (m.udps[i].v6 && m.udps[i].up >= 0) {
          ::close(m.udps[i].up);
          m.udps[i].up = -1;
          m.egress_reset.fetch_add(1);
        }
      }
      for (std::size_t i = 0; i < m.tcps.size(); ++i) {
        if (m.tcps[i].v6 && m.tcps[i].up >= 0) {
          m.tcps[i].up_eof = true;
          m.tcps[i].down_eof = true;
          m.egress_reset.fetch_add(1);
        }
      }
      PCLI_LOG_INFO << "v6 relay: egress changed, v6 upstream sockets reset";
    }
    // TCP：交错拨号 / 超时。
    for (std::size_t i = 0; i < m.tcps.size(); ++i) {
      Impl::Tcp& c = m.tcps[i];
      if (c.up >= 0) {
        continue;
      }
      const Target& t = targets_[c.target];
      if (c.next < t.addrs.size() && (c.tries.empty() || now - c.last_try >= kStaggerMs)) {
        const int fd = OpenTo(t.addrs[c.next], SOCK_STREAM);
        if (fd >= 0) {
          c.tries.push_back(fd);
          c.try_idx.push_back(c.next);
          if (c.next > 0) {
            m.fallback.fetch_add(1);
          }
        }
        ++c.next;
        c.last_try = now;
      }
      if ((c.tries.empty() && c.next >= t.addrs.size()) || now - c.started > kConnectMs) {
        c.down_eof = true;
        c.up_eof = true;
      }
    }
    // 收尸。
    for (std::size_t i = 0; i < m.tcps.size();) {
      Impl::Tcp& c = m.tcps[i];
      const bool done = c.down_eof && c.up_eof && c.d2u.empty() && c.u2d.empty();
      const bool dead = (c.up < 0 && c.down_eof) || done;
      if (dead) {
        if (c.up < 0) {
          m.tcp_fail.fetch_add(1);
          PCLI_LOG_WARN << "v6 relay " << targets_[c.target].name << ": tcp connect failed";
        }
        CloseQuiet(c.down);
        CloseQuiet(c.up);
        for (std::size_t k = 0; k < c.tries.size(); ++k) {
          CloseQuiet(c.tries[k]);
        }
        m.tcps.erase(m.tcps.begin() + static_cast<std::ptrdiff_t>(i));
        continue;
      }
      ++i;
    }
    for (std::size_t i = 0; i < m.udps.size();) {
      if (now - m.udps[i].last > kUdpIdleMs) {
        CloseQuiet(m.udps[i].up);
        m.udps.erase(m.udps.begin() + static_cast<std::ptrdiff_t>(i));
        continue;
      }
      Impl::Udp& u = m.udps[i];
      const Target& t = targets_[u.target];
      // 握手超时回落：发出后 3 秒没回包，换下一个候选。
      if (!u.got_reply && u.first_tx != 0 && now - u.first_tx > kUdpFallbackMs &&
          u.cand + 1 < t.addrs.size()) {
        CloseQuiet(u.up);
        ++u.cand;
        u.hop_dest = t.addrs[u.cand];
        if (!t.hop_ports.empty() && u.hop_index < t.hop_ports.size())
          SetHopPort(&u.hop_dest, t.hop_ports[u.hop_index]);
        u.up = t.hop_ports.empty() ? OpenTo(t.addrs[u.cand], SOCK_DGRAM)
                                   : OpenUdpHop(t.addrs[u.cand]);
        u.v6 = t.addrs[u.cand].ss_family == AF_INET6;
        u.first_tx = 0;
        m.fallback.fetch_add(1);
        PCLI_LOG_INFO << "v6 relay " << t.name << ": udp no reply, try "
                      << SockText(t.addrs[u.cand]);
      }
      ++i;
    }
    pfds.clear();
    slots.clear();
    pollfd p;
    for (std::size_t i = 0; i < targets_.size(); ++i) {
      p.fd = targets_[i].tcp_fd;
      p.events = m.tcps.size() < kMaxTcp ? POLLIN : 0;
      p.revents = 0;
      pfds.push_back(p);
      Slot s = {0, i, 0};
      slots.push_back(s);
      p.fd = targets_[i].udp_fd;
      p.events = POLLIN;
      pfds.push_back(p);
      Slot s2 = {1, i, 0};
      slots.push_back(s2);
    }
    for (std::size_t i = 0; i < m.tcps.size(); ++i) {
      Impl::Tcp& c = m.tcps[i];
      if (c.up >= 0) {
        p.fd = c.down;
        p.events = static_cast<short>((c.down_eof || c.d2u.size() >= kBuf ? 0 : POLLIN) |
                                      (c.u2d.empty() ? 0 : POLLOUT));
        pfds.push_back(p);
        Slot s = {2, i, 0};
        slots.push_back(s);
        p.fd = c.up;
        p.events = static_cast<short>((c.up_eof || c.u2d.size() >= kBuf ? 0 : POLLIN) |
                                      (c.d2u.empty() ? 0 : POLLOUT));
        pfds.push_back(p);
        Slot s2 = {3, i, 0};
        slots.push_back(s2);
      } else {
        for (std::size_t k = 0; k < c.tries.size(); ++k) {
          p.fd = c.tries[k];
          p.events = POLLOUT;
          pfds.push_back(p);
          Slot s = {4, i, k};
          slots.push_back(s);
        }
      }
    }
    for (std::size_t i = 0; i < m.udps.size(); ++i) {
      if (m.udps[i].up < 0) {
        continue;
      }
      p.fd = m.udps[i].up;
      p.events = POLLIN;
      pfds.push_back(p);
      Slot s = {5, i, 0};
      slots.push_back(s);
    }
    const int rc = ::poll(pfds.empty() ? 0 : &pfds[0], static_cast<nfds_t>(pfds.size()), 100);
    if (rc <= 0) {
      continue;
    }
    for (std::size_t j = 0; j < pfds.size(); ++j) {
      if (pfds[j].revents == 0) {
        continue;
      }
      const Slot s = slots[j];
      if (s.kind == 0) {
        for (;;) {
          const int fd = net::AcceptSocket(targets_[s.idx].tcp_fd, nullptr, nullptr);
          if (fd < 0) {
            break;
          }
          const int on = 1;
          ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
          Impl::Tcp c;
          c.down = fd;
          c.up = -1;
          c.target = s.idx;
          c.next = 0;
          c.started = NowMs();
          c.last_try = 0;
          c.down_eof = false;
          c.up_eof = false;
          c.down_shut = false;
          c.up_shut = false;
          c.v6 = false;
          m.tcps.push_back(c);
          m.tcp_in.fetch_add(1);
        }
      } else if (s.kind == 1) {
        const Target& t = targets_[s.idx];
        for (int burst = 0; burst < 64; ++burst) {
          sockaddr_in from;
          socklen_t fl = sizeof(from);
          const ssize_t n = ::recvfrom(t.udp_fd, &udp_buf[0], udp_buf.size(), 0,
                                       reinterpret_cast<sockaddr*>(&from), &fl);
          if (n < 0) {
            break;
          }
          Impl::Udp* u = 0;
          for (std::size_t k = 0; k < m.udps.size(); ++k) {
            if (m.udps[k].target == s.idx && m.udps[k].local.sin_port == from.sin_port &&
                m.udps[k].local.sin_addr.s_addr == from.sin_addr.s_addr) {
              u = &m.udps[k];
              break;
            }
          }
          if (u == 0) {
            if (m.udps.size() >= kMaxUdp || t.addrs.empty()) {
              continue;
            }
            Impl::Udp nu;
            nu.target = s.idx;
            nu.local = from;
            nu.cand = 0;
            nu.up = t.hop_ports.empty() ? OpenTo(t.addrs[0], SOCK_DGRAM)
                                         : OpenUdpHop(t.addrs[0]);
            nu.got_reply = false;
            nu.first_tx = 0;
            nu.last = NowMs();
            nu.v6 = t.addrs[0].ss_family == AF_INET6;
            nu.hop_index = t.hop_ports.size();
            nu.hop_dest = t.addrs[0];
            nu.hop_deadline = 0;
            m.udps.push_back(nu);
            m.udp_sessions.fetch_add(1);
            u = &m.udps.back();
          }
          if (u->up < 0) {
            u->up = t.hop_ports.empty() ? OpenTo(t.addrs[u->cand], SOCK_DGRAM)
                                        : OpenUdpHop(t.addrs[u->cand]);
          }
          if (u->up >= 0) {
            ssize_t sent;
            if (t.hop_ports.empty()) {
              sent = ::send(u->up, &udp_buf[0], static_cast<std::size_t>(n), 0);
            } else {
              const std::int64_t now = NowMs();
              if (net::HopDue(now, u->hop_deadline)) {
                std::uint32_t random;
#if defined(PCLI_HAS_HYSTERIA2)
                if (RAND_bytes(reinterpret_cast<unsigned char*>(&random), sizeof(random)) != 1)
                  continue;
#else
                continue;
#endif
                u->hop_index = net::HopIndex(t.hop_ports.size(), u->hop_index, random);
                const unsigned seconds = static_cast<unsigned>(t.hop_s);
                SetHopPort(&u->hop_dest, t.hop_ports[u->hop_index]);
                u->hop_deadline = now + static_cast<std::int64_t>(seconds) * 1000;
              }
              sent = ::sendto(u->up, &udp_buf[0], static_cast<std::size_t>(n), 0,
                              reinterpret_cast<const sockaddr*>(&u->hop_dest), SockLen(u->hop_dest));
            }
            if (sent >= 0 && u->first_tx == 0) u->first_tx = NowMs();
          }
          u->last = NowMs();
        }
      } else if (s.kind == 5) {
        Impl::Udp& u = m.udps[s.idx];
        for (int burst = 0; burst < 64; ++burst) {
          sockaddr_storage from;
          socklen_t from_len = sizeof(from);
          const Target& t = targets_[u.target];
          const ssize_t n = t.hop_ports.empty()
              ? ::recv(u.up, &udp_buf[0], udp_buf.size(), 0)
              : ::recvfrom(u.up, &udp_buf[0], udp_buf.size(), 0,
                           reinterpret_cast<sockaddr*>(&from), &from_len);
          if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
              // ICMP 不可达等：关掉，下个包重开（同一候选）。
              ::close(u.up);
              u.up = -1;
            }
            break;
          }
          if (!t.hop_ports.empty() &&
              (from_len < SockLen(t.addrs[u.cand]) ||
               !HopPeerAllowed(t.addrs[u.cand], from, t.hop_ports))) continue;
          u.got_reply = true;
          u.last = NowMs();
          ::sendto(targets_[u.target].udp_fd, &udp_buf[0], static_cast<std::size_t>(n), 0,
                   reinterpret_cast<const sockaddr*>(&u.local), sizeof(u.local));
        }
      } else if (s.kind == 4) {
        Impl::Tcp& c = m.tcps[s.idx];
        if (c.up >= 0 || s.sub >= c.tries.size()) {
          continue;
        }
        const int fd = c.tries[s.sub];
        if (Connected(fd)) {
          c.up = fd;
          const Target& t = targets_[c.target];
          const std::size_t chosen = c.try_idx[s.sub];
          c.v6 = t.addrs[chosen].ss_family == AF_INET6;
          for (std::size_t k = 0; k < c.tries.size(); ++k) {
            if (k != s.sub) {
              CloseQuiet(c.tries[k]);
            }
          }
          c.tries.clear();
          c.try_idx.clear();
          m.tcp_ok.fetch_add(1);
          PCLI_LOG_DEBUG << "v6 relay " << t.name << ": tcp via " << SockText(t.addrs[chosen]);
        } else {
          ::close(fd);
          c.tries.erase(c.tries.begin() + static_cast<std::ptrdiff_t>(s.sub));
          c.try_idx.erase(c.try_idx.begin() + static_cast<std::ptrdiff_t>(s.sub));
          // 这一个失败：不等 250ms，马上试下一个。
          c.last_try = 0;
          break;  // slots 里后面的 sub 下标已失效，下一轮再看
        }
      } else if (s.kind == 2 || s.kind == 3) {
        Impl::Tcp& c = m.tcps[s.idx];
        if (c.up < 0) {
          continue;
        }
        const bool is_down = s.kind == 2;
        const int fd = is_down ? c.down : c.up;
        const int other = is_down ? c.up : c.down;
        std::string* in = is_down ? &c.d2u : &c.u2d;
        std::string* out = is_down ? &c.u2d : &c.d2u;
        bool* eof = is_down ? &c.down_eof : &c.up_eof;
        bool* other_eof = is_down ? &c.up_eof : &c.down_eof;
        bool* fd_shut = is_down ? &c.down_shut : &c.up_shut;
        bool* other_shut = is_down ? &c.up_shut : &c.down_shut;
        if ((pfds[j].revents & (POLLIN | POLLHUP | POLLERR)) != 0 && !*eof) {
          const int r = Pull(fd, in);
          if (r <= 0) {
            *eof = true;
            if (r < 0) {
              c.down_eof = true;
              c.up_eof = true;
            }
          }
        }
        if (!Flush(fd, out)) {
          c.down_eof = true;
          c.up_eof = true;
          out->clear();
        } else if (*other_eof && out->empty() && !*fd_shut) {
          ::shutdown(fd, SHUT_WR);
          *fd_shut = true;
        }
        if (!Flush(other, in)) {
          c.down_eof = true;
          c.up_eof = true;
          in->clear();
        } else if (*eof && in->empty() && !*other_shut) {
          ::shutdown(other, SHUT_WR);
          *other_shut = true;
        }
      }
    }
  }
}

#endif
}  // namespace route
}  // namespace pcli
