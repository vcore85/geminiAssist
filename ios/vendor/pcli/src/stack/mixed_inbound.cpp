#include "pcli/stack/mixed_inbound.hpp"
#if defined(PCLI_GEMINI_MIXED)
#include "profile.hpp"
#endif

#include "pcli/log.hpp"
#include "pcli/net/hop.hpp"
#if defined(PCLI_HAS_HYSTERIA2)
#include <openssl/rand.h>
#endif
#include "pcli/stack/conn_track.hpp"
#include "pcli/stack/flow.hpp"
#include "pcli/stack/outbound_tcp.hpp"
#if defined(PCLI_HAS_SOCKS5)
#include "pcli/stack/socks_udp.hpp"
#endif
#if defined(PCLI_HAS_SS2022)
#include "pcli/stack/ss_udp.hpp"
#endif
#include "pcli/stack/udp_tunnel.hpp"
#include "pcli/tun/device.hpp"

#if !defined(_WIN32)
#include <fcntl.h>
#include <strings.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <iostream>
#include <mutex>
#include <new>
#include <thread>

namespace pcli {
namespace stack {
namespace {

/// 链式中转口另给的连接额度（每条经链式节点的代理 TCP 占一条）。
const std::size_t kMaxChainClients = 512;
/// 每条连接的上行 / 下行缓冲容量；普通监听口各自按配置限制连接数。
const std::size_t kUpCap = 16u * 1024u;
const std::size_t kDownCap = 32u * 1024u;
const std::size_t kHeadMax = 8192;
const std::int64_t kHandshakeMs = 10000;
const std::int64_t kDialMs = 15000;
const std::int64_t kLingerMs = 3000;

std::int64_t NowMs() {
#if defined(_WIN32)
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
#else
  timeval tv;
  ::gettimeofday(&tv, 0);
  return static_cast<std::int64_t>(tv.tv_sec) * 1000 +
         static_cast<std::int64_t>(tv.tv_usec) / 1000;
#endif
}

/// 带读偏移的字节缓冲：消费只挪偏移，攒够一半才搬一次。
class Buf {
 public:
  Buf() : off_(0) {}
  std::size_t size() const { return data_.size() - off_; }
  bool empty() const { return size() == 0; }
  const std::uint8_t* data() const { return data_.data() + off_; }
  void append(const void* p, std::size_t n) {
    const std::uint8_t* b = static_cast<const std::uint8_t*>(p);
    data_.insert(data_.end(), b, b + n);
  }
  void append(const std::string& s) { append(s.data(), s.size()); }
  void consume(std::size_t n) {
    off_ += n;
    if (off_ >= data_.size()) {
      clear();
    } else if (off_ * 2 > data_.size()) {
      data_.erase(data_.begin(), data_.begin() + static_cast<std::ptrdiff_t>(off_));
      off_ = 0;
    }
  }
  void clear() {
    data_.clear();
    off_ = 0;
  }

 private:
  std::vector<std::uint8_t> data_;
  std::size_t off_;
};

enum Phase { kGreet, kSocksAuth, kSocksReq, kHttpReq, kResolve, kDial, kRelay, kLinger, kUdpAssoc };
enum Proto { kUnknown, kSocks, kHttp };

/// 握手失败的原因，各自对应一个 SOCKS 应答码和一个 HTTP 状态行。
enum Fail { kBad, kReject, kNoName, kConnect, kTimeout, kCommand, kAddress };
const std::uint8_t kSocksCode[] = {0x01, 0x02, 0x04, 0x05, 0x04, 0x07, 0x08};
const char* const kHttpStatus[] = {"400 Bad Request",     "403 Forbidden",
                                   "502 Bad Gateway",     "502 Bad Gateway",
                                   "504 Gateway Timeout", "400 Bad Request",
                                   "502 Bad Gateway"};
const char* const kFailName[] = {"bad-request", "reject",  "resolve", "connect",
                                 "timeout",     "command", "address"};

struct Client {
  net::Socket fd;
  /// Open 后稳定的监听口索引；额度在 Close 时统一释放。
  std::size_t listener;
  Phase phase;
  Proto proto;
  Buf up;
  Buf down;
  OutboundTcp* out;
  std::int64_t deadline_ms;
  route::Decision decision;
  std::uint32_t dest_be;
  std::uint16_t dest_port;
  std::uint32_t peer_be;
  std::uint16_t peer_port;
  std::string host;
  /// SOCKS5 用户名点名的出站或组（inbound.mixed_select_outbound）；空表示按规则。
  std::string forced;
  /// 从链式中转口进来：目的固定为节点真实服务端，不做 SOCKS/HTTP 握手、不登记连接。
  bool chain;
  bool http_connect;
  bool client_eof;
  bool remote_eof;
  bool up_shut;
  bool down_shut;
  bool dead;
  std::uint64_t resolve_id;
  /// API 连接登记（API 没开时为 0）。
  ConnEntry* track;
  net::Socket udp_fd;
  net::Socket direct_udp_fd;
  std::uint16_t assoc_port;
  sockaddr_in client_udp_addr;
  bool has_client_udp_addr;
  std::map<std::pair<std::uint32_t, std::uint16_t>, std::string> domain_map;
  /// 中转内部地址，供 UDP 回包恢复域名；不会作为代理目标发出。
  std::map<std::string, std::uint32_t> udp_domain_ids;
  Client()
      : fd(net::kInvalidSocket),
        listener(0),
        phase(kGreet),
        proto(kUnknown),
        out(0),
        deadline_ms(0),
        dest_be(0),
        dest_port(0),
        peer_be(0),
        peer_port(0),
        chain(false),
        http_connect(false),
        client_eof(false),
        remote_eof(false),
        up_shut(false),
        down_shut(false),
        dead(false),
        resolve_id(0),
        track(0),
        udp_fd(net::kInvalidSocket),
        direct_udp_fd(net::kInvalidSocket),
        assoc_port(0),
        has_client_udp_addr(false) {
    std::memset(&client_udp_addr, 0, sizeof(client_udp_addr));
  }
  ~Client() {
    TrackClose(track);
    if (udp_fd != net::kInvalidSocket) {
      net::CloseSocket(udp_fd);
    }
    if (direct_udp_fd != net::kInvalidSocket) {
      net::CloseSocket(direct_udp_fd);
    }
  }

 private:
  Client(const Client&);
  Client& operator=(const Client&);
};

struct Answer {
  std::uint64_t id;
  std::uint32_t be;  ///< 0 表示解析失败
};

/// 一条后台线程做 getaddrinfo；平台唤醒通道通知数据线程，不阻塞转发。
class Resolver {
 public:
  Resolver() : started_(false), stop_(false) {}
  ~Resolver() {
    if (started_) {
      {
        std::lock_guard<std::mutex> lock(mu_);
        stop_ = true;
      }
      cv_.notify_one();
      thread_.join();
    }
  }

  net::Socket Fd() const { return wake_.Fd(); }

  bool Ask(std::uint64_t id, const std::string& name) {
    if (!started_ && !Start()) {
      return false;
    }
    {
      std::lock_guard<std::mutex> lock(mu_);
      Query q;
      q.id = id;
      q.name = name;
      queue_.push_back(q);
    }
    cv_.notify_one();
    return true;
  }

  void Take(std::vector<Answer>* out) {
    wake_.Drain();
    std::lock_guard<std::mutex> lock(mu_);
    out->swap(done_);
    done_.clear();
  }

 private:
  struct Query {
    std::uint64_t id;
    std::string name;
  };

  bool Start() {
    if (!wake_.Open()) {
      return false;
    }
    try {
      thread_ = std::thread(&Resolver::Run, this);
    } catch (const std::system_error& error) {
      PCLI_LOG_ERROR << "mixed-in resolver thread: " << error.what();
      return false;
    }
    started_ = true;
    return true;
  }

  void Run() {
    while (true) {
      Query q;
      {
        std::unique_lock<std::mutex> lock(mu_);
        cv_.wait(lock, [this] { return stop_ || !queue_.empty(); });
        if (stop_) {
          return;
        }
        q = queue_.front();
        queue_.pop_front();
      }
      Answer a;
      a.id = q.id;
      a.be = 0;
      std::vector<std::string> dotted;
      in_addr addr;
      if (route::ResolveV4(q.name, &dotted) &&
          inet_pton(AF_INET, dotted[0].c_str(), &addr) == 1) {
        a.be = addr.s_addr;
      }
      {
        std::lock_guard<std::mutex> lock(mu_);
        done_.push_back(a);
      }
      if (!wake_.Notify()) {
        PCLI_LOG_ERROR << "mixed-in resolver wake failed";
      }
    }
  }

  std::thread thread_;
  bool started_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<Query> queue_;
  std::vector<Answer> done_;
  bool stop_;
  net::SocketWake wake_;
};

bool IsDirect(const route::Decision& d) {
  return d.type == "direct";
}

bool StartsWithNoCase(const std::string& s, const char* prefix) {
  const std::size_t n = std::strlen(prefix);
#if defined(_WIN32)
  return s.size() >= n && ::_strnicmp(s.c_str(), prefix, n) == 0;
#else
  return s.size() >= n && ::strncasecmp(s.c_str(), prefix, n) == 0;
#endif
}

std::string Trim(const std::string& s) {
  const std::size_t a = s.find_first_not_of(" \t");
  if (a == std::string::npos) {
    return std::string();
  }
  const std::size_t b = s.find_last_not_of(" \t");
  return s.substr(a, b - a + 1);
}

/// host[:port] 或 [v6][:port]。端口缺省用 default_port。
bool SplitAuthority(const std::string& a, int default_port, std::string* host, int* port,
                    bool* v6) {
  *v6 = false;
  std::string rest;
  if (!a.empty() && a[0] == '[') {
    const std::size_t close = a.find(']');
    if (close == std::string::npos) {
      return false;
    }
    *host = a.substr(1, close - 1);
    rest = a.substr(close + 1);
    *v6 = true;
  } else {
    const std::size_t colon = a.find(':');
    if (colon != std::string::npos && a.find(':', colon + 1) != std::string::npos) {
      return false;
    }
    *host = a.substr(0, colon);
    rest = colon == std::string::npos ? std::string() : a.substr(colon);
  }
  if (host->empty()) {
    return false;
  }
  if (rest.empty()) {
    *port = default_port;
    return true;
  }
  return rest[0] == ':' && route::ParseBoundedUint(rest.substr(1), 1, 65535u, port);
}


}  // namespace

/// 一个监听口；forced 非空表示从这个口进来的连接固定走该出站或组（不过规则、不要 SOCKS 认证）。
struct Listener {
  net::Socket fd;
  std::uint32_t listen_be;
  std::uint16_t listen_port;
  /// 从 accept 到 Close 的活动数（含握手、拨号与 linger），普通口各自限额。
  std::size_t active;
  std::size_t max_conn;
  std::string forced;
  /// 链式中转口（fd 归 Table 所有，这里不关）。
  bool chain;
  std::uint32_t dest_be;
  std::uint16_t dest_port;
  /// IPv6 三期：链式真实服务端是 v6 时的文本（dest_be 为占位）。
  std::string dest_host;
  Listener()
      : fd(net::kInvalidSocket),
        listen_be(0),
        listen_port(0),
        active(0),
        max_conn(route::Table::kDefaultMixedMaxConn),
        chain(false),
        dest_be(0),
        dest_port(0) {}
};

bool CreateDgramPair(net::Socket* s1, net::Socket* s2) {
#if defined(_WIN32)
  net::Socket a = net::CreateSocket(AF_INET, SOCK_DGRAM);
  if (a == net::kInvalidSocket) {
    return false;
  }
  net::Socket b = net::CreateSocket(AF_INET, SOCK_DGRAM);
  if (b == net::kInvalidSocket) {
    net::CloseSocket(a);
    return false;
  }
  sockaddr_in addr_a = {};
  addr_a.sin_family = AF_INET;
  addr_a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sockaddr_in addr_b = addr_a;
  net::SockLen len_a = sizeof(addr_a);
  net::SockLen len_b = sizeof(addr_b);
  if (::bind(a, reinterpret_cast<const sockaddr*>(&addr_a), len_a) != 0 ||
      ::bind(b, reinterpret_cast<const sockaddr*>(&addr_b), len_b) != 0 ||
      ::getsockname(a, reinterpret_cast<sockaddr*>(&addr_a), &len_a) != 0 ||
      ::getsockname(b, reinterpret_cast<sockaddr*>(&addr_b), &len_b) != 0 ||
      ::connect(a, reinterpret_cast<const sockaddr*>(&addr_b), len_b) != 0 ||
      ::connect(b, reinterpret_cast<const sockaddr*>(&addr_a), len_a) != 0) {
    net::CloseSocket(a);
    net::CloseSocket(b);
    return false;
  }
  const int buf = 4 * 1024 * 1024;
  net::SetSocketOption(a, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  net::SetSocketOption(a, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  net::SetSocketOption(b, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  net::SetSocketOption(b, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  *s1 = a;
  *s2 = b;
  return true;
#else
  int sv[2];
#if defined(__APPLE__)
  if (::socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) return false;
  const int on = 1;
  for (const int fd : sv) {
    if (::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 || !net::SetSocketNonBlocking(fd) ||
        ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) != 0) {
      const int error = errno;
      net::CloseSocket(sv[0]);
      net::CloseSocket(sv[1]);
      errno = error;
      return false;
    }
  }
#else
  if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) return false;
#endif
  const int buf = 4 * 1024 * 1024;
  ::setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  ::setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  *s1 = sv[0];
  *s2 = sv[1];
  return true;
#endif
}

/// 链式中转口的 UDP 一侧与混合入站代理 UDP 隧道转发。
struct ChainUdp {
  typedef void (*SocksReplyFn)(void* ctx, std::uint32_t src_be, std::uint16_t sport,
                               std::uint16_t dport, const std::uint8_t* data, std::size_t len);

  route::Table* table;
  std::vector<route::Table::ChainBind> binds;
  struct HopState {
    std::size_t index;
    std::int64_t deadline;
    std::int64_t last;
    HopState() : index(static_cast<std::size_t>(-1)), deadline(0), last(0) {}
  };
  std::map<std::uint32_t, HopState> hops;
  UdpTunnel tunnel;
#if defined(PCLI_HAS_SS2022)
  SsUdpRelay ss;
#endif
#if defined(PCLI_HAS_SOCKS5)
  SocksUdpRelay socks;
#endif
  tun::Device dev;
  net::Socket peer;
  std::int64_t last_reap;
  std::size_t base;
  bool polled;
  std::uint64_t warned;
  SocksReplyFn on_socks_reply;
  void* socks_reply_ctx;

  ChainUdp()
      : table(0),
        peer(net::kInvalidSocket),
        last_reap(0),
        base(0),
        polled(false),
        warned(0),
        on_socks_reply(0),
        socks_reply_ctx(0) {}
  ~ChainUdp() {
    if (peer != net::kInvalidSocket) {
      net::CloseSocket(peer);
      peer = net::kInvalidSocket;
    }
  }

  bool Active() const { return peer != net::kInvalidSocket; }

  bool Open(route::Table* t) {
    table = t;
    binds = t->Chains();
    hops.clear();
    if (peer != net::kInvalidSocket) {
      return true;
    }
    net::Socket s0 = net::kInvalidSocket;
    net::Socket s1 = net::kInvalidSocket;
    if (!CreateDgramPair(&s0, &s1)) {
      PCLI_LOG_ERROR << "chain udp socket pair failed error=" << net::LastSocketError();
      return false;
    }
    dev = tun::Device::Adopt(s0, "chain");
    peer = s1;
    const int idle = t->UdpTimeoutSec() * 1000;
    tunnel.SetRoute(t);
    tunnel.SetMaxFlows(t->MaxUdp());
    tunnel.SetIdleMs(idle);
#if defined(PCLI_HAS_SS2022)
    ss.SetRoute(t);
    ss.SetMaxFlows(t->MaxUdp());
    ss.SetIdleMs(idle);
#endif
#if defined(PCLI_HAS_SOCKS5)
    socks.SetRoute(t);
    socks.SetMaxFlows(t->MaxUdp());
    socks.SetIdleMs(idle);
#endif
    return true;
  }

  void SetEgress(const std::string& egress) {
    tunnel.SetEgress(egress);
#if defined(PCLI_HAS_SS2022)
    ss.SetEgress(egress);
#endif
#if defined(PCLI_HAS_SOCKS5)
    socks.SetEgress(egress);
#endif
  }

  void DropAll(bool keep_quic) {
    if (keep_quic) {
      tunnel.DropNonQuic();
    } else {
      tunnel.DropAll();
    }
#if defined(PCLI_HAS_SS2022)
    ss.DropAll();
#endif
#if defined(PCLI_HAS_SOCKS5)
    socks.DropAll();
#endif
  }

  void FillPoll(std::vector<net::PollFd>* pfds) {
    polled = Active();
    if (!polled) {
      return;
    }
    base = pfds->size();
    net::PollFd p;
    std::memset(&p, 0, sizeof(p));
    p.events = POLLIN;
    for (std::size_t i = 0; i < binds.size(); ++i) {
      p.fd = binds[i].udp_fd;
      pfds->push_back(p);
    }
    p.fd = peer;
    pfds->push_back(p);
    tunnel.AppendPoll(pfds);
#if defined(PCLI_HAS_SS2022)
    ss.AppendPoll(pfds);
#endif
#if defined(PCLI_HAS_SOCKS5)
    socks.AppendPoll(pfds);
#endif
  }

  void Warn(const std::string& what) {
    // 每类问题按 2 的幂次打一次，不刷屏。
    ++warned;
    if ((warned & (warned - 1)) == 0) {
      PCLI_LOG_WARN << "chain udp: " << what << " (x" << warned << ")";
    }
  }

  bool SendGram(const UdpGram& g, const route::Decision& d) {
    if (d.type == "trojan" || d.type == "vless" || d.type == "vmess" || d.type == "hysteria2" ||
        d.type == "hysteria2mesh" || d.type == "hy2meshlite" || d.type == "tcpmesh" ||
        d.type == "tuic" || d.type == "anytls" || d.type == "trusttunnel") {
      if (!tunnel.Handle(g, d)) {
        Warn("via " + d.outbound + " udp failed");
        return false;
      }
      return true;
    }
#if defined(PCLI_HAS_SS2022)
    if (d.type == "ss2022") {
      return ss.Handle(g, d);
    }
#endif
#if defined(PCLI_HAS_SOCKS5)
    if (d.type == "socks5") {
      return socks.Handle(g, d);
    }
#endif
    Warn("via " + d.outbound + " (" + d.type + ") has no UDP");
    return false;
  }

  void Send(const UdpGram& g, const route::Table::ChainBind& b) {
    if (!b.real_host.empty()) {
      Warn(b.name + ": udp over detour to IPv6 server not supported");
      return;
    }
    const route::Decision d = table->DecideOutbound(b.detour, std::string());
    if (!d.allow || d.type == "reject" || d.type == "missing") {
      Warn(b.name + " detour " + b.detour + " rejected");
      return;
    }
    SendGram(g, d);
  }

  void ReadLocal(const route::Table::ChainBind& b) {
    std::uint8_t buf[65536];
    for (int k = 0; k < 64; ++k) {
      sockaddr_in from;
      net::SockLen flen = sizeof(from);
      const int n = ::recvfrom(b.udp_fd, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                               reinterpret_cast<sockaddr*>(&from), &flen);
      if (n < 0) {
        return;
      }
      if (from.sin_family != AF_INET || from.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
        continue;
      UdpGram g;
      // Fake-tun flow identity must include the chain, even when two clients
      // reuse a source port against the same server via the same detour.
      // These addresses never reach a host interface or the remote server.
      g.src = htonl(0x7f010000u | b.local_port);
      g.sport = ntohs(from.sin_port);
      g.dst = b.real_be;
      g.dport = b.real_port;
      if (!b.hop_ports.empty()) {
        const std::int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        const std::uint32_t key = (static_cast<std::uint32_t>(b.local_port) << 16) |
                                  ntohs(from.sin_port);
        HopState& state = hops[key];
        state.last = now;
        if (state.index >= b.hop_ports.size() || net::HopDue(now, state.deadline)) {
          std::uint32_t random;
#if defined(PCLI_HAS_HYSTERIA2)
          if (RAND_bytes(reinterpret_cast<unsigned char*>(&random), sizeof(random)) != 1)
            continue;
#else
          continue;
#endif
          state.index = net::HopIndex(b.hop_ports.size(), state.index, random);
          state.deadline = now + static_cast<std::int64_t>(b.hop_s) * 1000;
        }
        g.dport = b.hop_ports[state.index];
      }
      g.domain = b.real_host;
      g.payload.assign(buf, buf + n);
      Send(g, b);
    }
  }

  /// 中继写给假 tun 的 IPv4/UDP 包：源是真实服务端，目的端口是本机节点的源端口。
  void ReadBack() {
    std::uint8_t pkt[65600];
    for (int k = 0; k < 256; ++k) {
      const int n = ::recv(peer, reinterpret_cast<char*>(pkt), sizeof(pkt), 0);
      if (n <= 0) {
        return;
      }
      if (n < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17) {
        continue;
      }
      const std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0f) * 4u;
      if (ihl < 20 || static_cast<std::size_t>(n) < ihl + 8) {
        continue;
      }
      std::uint32_t src_be = 0;
      std::memcpy(&src_be, pkt + 12, 4);
      std::uint32_t dst_be = 0;
      std::memcpy(&dst_be, pkt + 16, 4);
      const std::uint16_t sport = static_cast<std::uint16_t>((pkt[ihl] << 8) | pkt[ihl + 1]);
      const std::uint16_t dport =
          static_cast<std::uint16_t>((pkt[ihl + 2] << 8) | pkt[ihl + 3]);
      bool handled = false;
      for (std::size_t i = 0; i < binds.size(); ++i) {
        if (dst_be != htonl(0x7f010000u | binds[i].local_port) ||
            binds[i].real_be != src_be ||
            (binds[i].hop_ports.empty() ? binds[i].real_port != sport
                                        : !net::HopSourceAllowed(binds[i].hop_ports, sport))) {
          continue;
        }
        if (!binds[i].hop_ports.empty()) {
          const std::uint32_t key = (static_cast<std::uint32_t>(binds[i].local_port) << 16) | dport;
          const std::map<std::uint32_t, HopState>::iterator it = hops.find(key);
          if (it == hops.end()) continue;
        }
        sockaddr_in to;
        std::memset(&to, 0, sizeof(to));
        to.sin_family = AF_INET;
        to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        to.sin_port = htons(dport);
        ::sendto(binds[i].udp_fd, reinterpret_cast<const char*>(pkt + ihl + 8),
                 static_cast<int>(static_cast<std::size_t>(n) - ihl - 8), 0,
                 reinterpret_cast<sockaddr*>(&to), sizeof(to));
        handled = true;
        break;
      }
      if (!handled && dst_be == htonl(INADDR_LOOPBACK) && on_socks_reply != 0) {
        on_socks_reply(socks_reply_ctx, src_be, sport, dport, pkt + ihl + 8,
                       static_cast<std::size_t>(n) - ihl - 8);
      }
    }
  }

  void Dispatch(const std::vector<net::PollFd>& pfds, std::int64_t now) {
    if (!polled || base + binds.size() + 1 > pfds.size() ||
        (!binds.empty() && pfds[base].fd != binds[0].udp_fd) ||
        (binds.empty() && pfds[base].fd != peer)) {
      return;
    }
    polled = false;
    for (std::size_t i = 0; i < binds.size(); ++i) {
      if ((pfds[base + i].revents & POLLIN) != 0) {
        ReadLocal(binds[i]);
      }
    }
    tunnel.Dispatch(&dev, pfds);
#if defined(PCLI_HAS_SS2022)
    ss.Dispatch(&dev, pfds);
#endif
#if defined(PCLI_HAS_SOCKS5)
    socks.Dispatch(&dev, pfds);
#endif
    if ((pfds[base + binds.size()].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
      ReadBack();
    }
    if (now - last_reap >= 1000) {
      last_reap = now;
      tunnel.Reap();
      const std::int64_t hop_now = std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count();
      for (std::map<std::uint32_t, HopState>::iterator it = hops.begin(); it != hops.end();) {
        if (hop_now - it->second.last > 600000) hops.erase(it++);
        else ++it;
      }
#if defined(PCLI_HAS_SS2022)
      ss.Reap();
#endif
#if defined(PCLI_HAS_SOCKS5)
      socks.Reap();
#endif
    }
  }

 private:
  ChainUdp(const ChainUdp&);
  ChainUdp& operator=(const ChainUdp&);
};


/// SOCKS UDP 直连域名解析挂起项；应答后由 TakeAnswers 继续发送。
struct UdpResolvePending {
  Client* client;
  std::uint16_t dest_port;
  std::string domain;
  std::vector<std::uint8_t> payload;
  UdpResolvePending() : client(0), dest_port(0) {}
};

struct MixedInbound::Impl {
  route::Table* table;
  std::vector<Listener> listeners;
  std::string egress;
  hy2::Pool* hy2;
  hy2m::Pool* hy2m;
  hy2ml::Pool* hy2ml;
  tcpmesh::Pool* tcpmesh;
  tuic::Pool* tuic;
  std::vector<Client*> clients;
  /// 所有链式中转口共用的额度，不占普通监听口的额度。
  std::size_t chain_active;
  bool polled;
  std::size_t poll_base;
  std::size_t poll_count;
  Resolver resolver;
  std::uint64_t next_id;
  std::map<std::uint64_t, UdpResolvePending> udp_pending;
  ChainUdp cudp;

  Impl()
      : table(0),
        hy2(0),
        hy2m(0),
        hy2ml(0),
        tcpmesh(0),
        tuic(0),
        chain_active(0),
        polled(false),
        poll_base(0),
        poll_count(0),
        next_id(0) {
    cudp.on_socks_reply = &OnSocksReplyStatic;
    cudp.socks_reply_ctx = this;
  }

  static void OnSocksReplyStatic(void* ctx, std::uint32_t src_be, std::uint16_t sport,
                                 std::uint16_t dport, const std::uint8_t* data,
                                 std::size_t len) {
    static_cast<Impl*>(ctx)->OnSocksUdpReply(src_be, sport, dport, data, len);
  }


  void DropUdpPending(Client* c) {
    for (std::map<std::uint64_t, UdpResolvePending>::iterator it = udp_pending.begin();
         it != udp_pending.end();) {
      if (it->second.client == c) {
        udp_pending.erase(it++);
      } else {
        ++it;
      }
    }
  }

  void Close(Client* c) {
    if (c->dead) {
      return;
    }
    c->dead = true;
    DropUdpPending(c);
    --listeners[c->listener].active;
    if (c->chain) {
      --chain_active;
    }
    net::CloseSocket(c->fd);
    c->fd = net::kInvalidSocket;
    if (c->udp_fd != net::kInvalidSocket) {
      net::CloseSocket(c->udp_fd);
      c->udp_fd = net::kInvalidSocket;
    }
    if (c->direct_udp_fd != net::kInvalidSocket) {
      net::CloseSocket(c->direct_udp_fd);
      c->direct_udp_fd = net::kInvalidSocket;
    }
    TrackClose(c->track);
    c->track = 0;
    delete c->out;
    c->out = 0;
  }

  /// 应答已排进 down：发完后半关写，等客户端关或超时再收 fd。
  void Linger(Client* c) {
    c->phase = kLinger;
    c->deadline_ms = NowMs() + kLingerMs;
    c->up.clear();
    delete c->out;
    c->out = 0;
  }

  void Reply(Client* c, Fail why) {
    if (c->chain) {
      PCLI_LOG_WARN << "chain via " << c->forced << " -> " << net_dotted(c->dest_be) << ":"
                    << c->dest_port << " fail=" << kFailName[why];
      Linger(c);
      return;
    }
    PCLI_LOG_DEBUG << "mixed-in " << (c->proto == kSocks ? "socks" : "http") << " "
                               << (c->host.empty() ? net_dotted(c->dest_be) : c->host)
                               << ":" << c->dest_port << " fail=" << kFailName[why];
    if (c->proto == kSocks) {
      const std::uint8_t r[10] = {5, kSocksCode[why], 0, 1, 0, 0, 0, 0, 0, 0};
      c->down.append(r, sizeof(r));
    } else {
      c->down.append(std::string("HTTP/1.1 ") + kHttpStatus[why] +
                     "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    }
    Linger(c);
  }

  static std::string net_dotted(std::uint32_t be) {
    char buf[INET_ADDRSTRLEN];
    in_addr a;
    a.s_addr = be;
    return ::inet_ntop(AF_INET, &a, buf, sizeof(buf)) != 0 ? std::string(buf)
                                                          : std::string("?");
  }

  void Route(Client* c) {
    if (c->dest_port == 0) {
      Reply(c, kBad);
      return;
    }
    in_addr lit;
    if (!c->host.empty() && inet_pton(AF_INET, c->host.c_str(), &lit) == 1) {
      c->dest_be = lit.s_addr;
      c->host.clear();
    }
    const route::FlowInfo flow = TcpFlow(c->peer_be, c->peer_port, c->dest_port, net::kSniffNone);
    if (!c->forced.empty()) {
      c->decision = table->DecideOutbound(c->forced, c->host);
    } else {
      c->decision =
          c->host.empty() ? table->DecideDest(c->dest_be, flow) : table->DecideDomain(c->host, flow);
    }
    if (c->host.empty() && !c->decision.domain.empty()) {
      c->host = c->decision.domain;
    }
    if (!c->decision.allow || c->decision.type == "reject") {
      Reply(c, kReject);
      return;
    }
    if ((IsDirect(c->decision) || c->decision.type == "wireguard") && c->dest_be == 0) {
      c->phase = kResolve;
      c->deadline_ms = NowMs() + kDialMs;
      c->resolve_id = ++next_id;
      if (!resolver.Ask(c->resolve_id, c->host)) {
        Reply(c, kNoName);
      }
      return;
    }
    Dial(c);
  }

  void Dial(Client* c) {
    OutboundTcp* out = new (std::nothrow) OutboundTcp();
    if (out == 0) {
      Reply(c, kConnect);
      return;
    }
    out->SetEgress(egress);
#if defined(PCLI_HAS_HYSTERIA2)
    out->SetHy2Pool(hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
    out->SetHy2mPool(hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    out->SetHy2mlPool(hy2ml);
#endif
#if defined(PCLI_HAS_TCPMESH)
    out->SetTcpMeshPool(tcpmesh);
#endif
#if defined(PCLI_HAS_TUIC)
    out->SetTuicPool(tuic);
#endif
    out->SetLan(c->peer_be, c->peer_port);
    if (!out->Start(table, c->decision, c->dest_be, c->dest_port, c->host)) {
      delete out;
      Reply(c, kConnect);
      return;
    }
    c->out = out;
    c->phase = kDial;
    c->deadline_ms = NowMs() + kDialMs;
    if (c->track == 0 && !c->chain) {
      ConnMeta meta;
      meta.inbound = kInMixed;
      meta.listen_be = listeners[c->listener].listen_be;
      meta.listen_port = listeners[c->listener].listen_port;
      meta.src_be = c->peer_be;
      meta.src_port = c->peer_port;
      meta.dst_be = c->dest_be;
      meta.dst_port = c->dest_port;
      meta.host = c->host;
      meta.decision = &c->decision;
      c->track = TrackOpen(meta);
    }
    PCLI_LOG_DEBUG << "mixed-in " << (c->proto == kSocks ? "socks" : "http") << " "
                               << (c->host.empty() ? net_dotted(c->dest_be) : c->host)
                               << ":" << c->dest_port << " via " << out->ViaTag();
  }

  void Established(Client* c) {
    if (c->proto == kSocks) {
      const std::uint8_t ok[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
      c->down.append(ok, sizeof(ok));
    } else if (c->http_connect) {
      c->down.append(std::string("HTTP/1.1 200 Connection established\r\n\r\n"));
    }
    c->phase = kRelay;
  }
  void AssociateUdp(Client* c) {
    if (c->chain) {
      Reply(c, kCommand);
      return;
    }
    if (!c->forced.empty()) {
      const route::Decision d = table->DecideOutbound(c->forced, std::string());
      if (!d.allow || d.type == "reject") {
        Reply(c, kReject);
        return;
      }
    }
    const net::Socket ufd = net::CreateSocket(AF_INET, SOCK_DGRAM);
    if (ufd == net::kInvalidSocket) {
      Reply(c, kConnect);
      return;
    }
    net::SetSocketNonBlocking(ufd);

    sockaddr_in loc;
    std::memset(&loc, 0, sizeof(loc));
    net::SockLen loc_len = sizeof(loc);
    if (::getsockname(c->fd, reinterpret_cast<sockaddr*>(&loc), &loc_len) != 0) {
      loc.sin_family = AF_INET;
      loc.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    sockaddr_in bind_sin;
    std::memset(&bind_sin, 0, sizeof(bind_sin));
    bind_sin.sin_family = AF_INET;
    bind_sin.sin_addr = loc.sin_addr;
    bind_sin.sin_port = 0;

    if (::bind(ufd, reinterpret_cast<sockaddr*>(&bind_sin), sizeof(bind_sin)) != 0) {
      PCLI_LOG_ERROR << "mixed-in udp associate bind error=" << net::LastSocketError();
      net::CloseSocket(ufd);
      Reply(c, kConnect);
      return;
    }

    if (::getsockname(ufd, reinterpret_cast<sockaddr*>(&bind_sin), &loc_len) != 0) {
      net::CloseSocket(ufd);
      Reply(c, kConnect);
      return;
    }

    c->udp_fd = ufd;
    c->assoc_port = ntohs(bind_sin.sin_port);
    c->phase = kUdpAssoc;

    if (c->track == 0) {
      ConnMeta meta;
      meta.inbound = kInMixed;
      meta.listen_be = listeners[c->listener].listen_be;
      meta.listen_port = listeners[c->listener].listen_port;
      meta.udp = true;
      meta.src_be = c->peer_be;
      meta.src_port = c->peer_port;
      meta.dst_be = c->dest_be;
      meta.dst_port = c->dest_port;
      c->track = TrackOpen(meta);
    }

    std::uint8_t ok[10] = {5, 0, 0, 1};
    std::memcpy(ok + 4, &bind_sin.sin_addr.s_addr, 4);
    ok[8] = static_cast<std::uint8_t>(c->assoc_port >> 8);
    ok[9] = static_cast<std::uint8_t>(c->assoc_port & 0xFF);
    c->down.append(ok, sizeof(ok));

    PCLI_LOG_DEBUG << "mixed-in socks udp associate bound="
                   << net_dotted(bind_sin.sin_addr.s_addr) << ":" << c->assoc_port
                   << " client=" << net_dotted(c->peer_be) << ":" << c->peer_port;
  }

  void SendSocksUdpReply(Client* c, std::uint32_t src_ip, std::uint16_t src_port,
                         const std::uint8_t* data, std::size_t len) {
    if (!c->has_client_udp_addr || c->udp_fd == net::kInvalidSocket) {
      return;
    }
    std::vector<std::uint8_t> out;
    out.reserve(32 + len);
    out.push_back(0);
    out.push_back(0);
    out.push_back(0);

    std::map<std::pair<std::uint32_t, std::uint16_t>, std::string>::iterator it =
        c->domain_map.find(std::make_pair(src_ip, src_port));
    if (it != c->domain_map.end() && !it->second.empty()) {
      out.push_back(3);
      out.push_back(static_cast<std::uint8_t>(it->second.size()));
      out.insert(out.end(), it->second.begin(), it->second.end());
    } else {
      out.push_back(1);
      const std::uint8_t* ip_bytes = reinterpret_cast<const std::uint8_t*>(&src_ip);
      out.insert(out.end(), ip_bytes, ip_bytes + 4);
    }
    out.push_back(static_cast<std::uint8_t>(src_port >> 8));
    out.push_back(static_cast<std::uint8_t>(src_port & 0xFF));
    out.insert(out.end(), data, data + len);

    ::sendto(c->udp_fd, reinterpret_cast<const char*>(out.data()),
             static_cast<int>(out.size()), 0,
             reinterpret_cast<sockaddr*>(&c->client_udp_addr), sizeof(c->client_udp_addr));
    TrackDown(c->track, len);
  }

  void OnSocksUdpReply(std::uint32_t src_be, std::uint16_t sport, std::uint16_t dport,
                       const std::uint8_t* data, std::size_t len) {
    for (std::size_t i = 0; i < clients.size(); ++i) {
      Client* c = clients[i];
      if (c->dead || c->phase != kUdpAssoc) {
        continue;
      }
      if (c->assoc_port == dport) {
        SendSocksUdpReply(c, src_be, sport, data, len);
        break;
      }
    }
  }

  bool QueueUdpResolve(Client* c, std::uint16_t dest_port, const std::string& domain,
                       const std::uint8_t* payload, std::size_t payload_len) {
    // 限制挂起解析，避免域名 UDP 洪泛撑爆队列。
    if (udp_pending.size() >= 64) {
      return false;
    }
    const std::uint64_t id = ++next_id;
    if (!resolver.Ask(id, domain)) {
      return false;
    }
    UdpResolvePending pending;
    pending.client = c;
    pending.dest_port = dest_port;
    pending.domain = domain;
    pending.payload.assign(payload, payload + payload_len);
    udp_pending[id] = pending;
    return true;
  }

  void SendDirectUdp(Client* c, std::uint32_t dest_ip, std::uint16_t dest_port,
                     const std::string& domain, const std::uint8_t* payload,
                     std::size_t payload_len) {
    if (dest_ip == 0 && !domain.empty()) {
      in_addr lit;
      if (::inet_pton(AF_INET, domain.c_str(), &lit) == 1) {
        dest_ip = lit.s_addr;
      } else if (domain == "localhost") {
        dest_ip = htonl(INADDR_LOOPBACK);
      } else {
        // 后台 Resolver 解析，不在 poll 线程上阻塞 getaddrinfo。
        QueueUdpResolve(c, dest_port, domain, payload, payload_len);
        return;
      }
    }
    if (dest_ip == 0 || dest_port == 0) {
      return;
    }
    if (c->direct_udp_fd == net::kInvalidSocket) {
      c->direct_udp_fd = net::CreateSocket(AF_INET, SOCK_DGRAM);
      if (c->direct_udp_fd == net::kInvalidSocket) {
        return;
      }
      net::SetSocketNonBlocking(c->direct_udp_fd);
      if (!egress.empty() && !net::BindSocketEgress(c->direct_udp_fd, egress)) {
        net::CloseSocket(c->direct_udp_fd);
        c->direct_udp_fd = net::kInvalidSocket;
        return;
      }
    }
    sockaddr_in target_sin;
    std::memset(&target_sin, 0, sizeof(target_sin));
    target_sin.sin_family = AF_INET;
    target_sin.sin_addr.s_addr = dest_ip;
    target_sin.sin_port = htons(dest_port);
    ::sendto(c->direct_udp_fd, reinterpret_cast<const char*>(payload),
             static_cast<int>(payload_len), 0,
             reinterpret_cast<sockaddr*>(&target_sin), sizeof(target_sin));
    if (!domain.empty()) {
      c->domain_map[std::make_pair(dest_ip, dest_port)] = domain;
    }
  }

  void ReadDirectUdp(Client* c) {
    sockaddr_in from;
    net::SockLen flen = sizeof(from);
    std::uint8_t buf[65536];
    for (int k = 0; k < 64; ++k) {
      const int n = ::recvfrom(c->direct_udp_fd, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                               reinterpret_cast<sockaddr*>(&from), &flen);
      if (n <= 0) {
        return;
      }
      SendSocksUdpReply(c, from.sin_addr.s_addr, ntohs(from.sin_port), buf,
                        static_cast<std::size_t>(n));
    }
  }

  void ReadClientUdp(Client* c) {
    sockaddr_in from;
    net::SockLen flen = sizeof(from);
    std::uint8_t buf[65536];
    for (int k = 0; k < 64; ++k) {
      const int n = ::recvfrom(c->udp_fd, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                               reinterpret_cast<sockaddr*>(&from), &flen);
      if (n <= 0) {
        return;
      }
      // RFC 1928：ASSOCIATE 请求里 DST 非零时，只认该期望 UDP 源；否则认 TCP 对端。
      const bool expect_dst = (c->dest_be != 0 || c->dest_port != 0);
      const bool addr_ok =
          expect_dst ? (c->dest_be == 0 || from.sin_addr.s_addr == c->dest_be)
                     : (from.sin_addr.s_addr == c->peer_be);
      const bool port_ok = (!expect_dst || c->dest_port == 0 ||
                            ntohs(from.sin_port) == c->dest_port);
      if (!addr_ok || !port_ok ||
          (c->has_client_udp_addr && from.sin_port != c->client_udp_addr.sin_port)) {
        continue;
      }
      if (n < 7 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0) {
        continue;
      }
      const std::uint8_t atyp = buf[3];
      std::uint32_t dest_ip = 0;
      std::uint16_t dest_port = 0;
      std::string domain;
      std::size_t hlen = 0;
      if (atyp == 1) {
        if (n < 10) continue;
        std::memcpy(&dest_ip, buf + 4, 4);
        dest_port = static_cast<std::uint16_t>((buf[8] << 8) | buf[9]);
        hlen = 10;
      } else if (atyp == 3) {
        const std::uint8_t dlen = buf[4];
        if (static_cast<std::size_t>(n) < 7u + dlen) {
          continue;
        }
        domain.assign(reinterpret_cast<const char*>(buf + 5), dlen);
        dest_port = static_cast<std::uint16_t>((buf[5 + dlen] << 8) | buf[6 + dlen]);
        hlen = 7u + dlen;
      } else {
        continue;
      }
      c->client_udp_addr = from;
      c->has_client_udp_addr = true;

      const std::uint8_t* payload = buf + hlen;
      const std::size_t payload_len = static_cast<std::size_t>(n) - hlen;
      TrackUp(c->track, payload_len);

      const route::FlowInfo flow =
          UdpFlow(from.sin_addr.s_addr, ntohs(from.sin_port), dest_port, payload, payload_len);
      route::Decision d;
      if (!c->forced.empty()) {
        d = table->DecideOutbound(c->forced, domain);
      } else {
        d = domain.empty() ? table->DecideDest(dest_ip, flow)
                           : table->DecideDomain(domain, flow);
      }
      if (!d.allow || d.type == "reject") {
        continue;
      }

      if (d.type == "direct") {
        SendDirectUdp(c, dest_ip, dest_port, domain, payload, payload_len);
      } else {
        UdpGram g;
        g.src = htonl(INADDR_LOOPBACK);
        g.sport = c->assoc_port;
        g.dst = dest_ip;
        g.dport = dest_port;
        g.domain = domain;
        if (!domain.empty()) {
          std::map<std::string, std::uint32_t>::iterator id = c->udp_domain_ids.find(domain);
          if (id == c->udp_domain_ids.end()) {
            if (c->udp_domain_ids.size() >= 65535) continue;
            const std::uint32_t value = htonl(0xf0000000u +
                static_cast<std::uint32_t>(c->udp_domain_ids.size()) + 1);
            id = c->udp_domain_ids.insert(std::make_pair(domain, value)).first;
          }
          g.dst = id->second;
        }
        g.payload.assign(payload, payload + payload_len);
        if (cudp.SendGram(g, d)) {
          if (!domain.empty()) {
            c->domain_map[std::make_pair(g.dst, dest_port)] = domain;
          }
        }
      }
    }
  }

  void ParseGreet(Client* c) {
    const std::uint8_t* d = c->up.data();
    if (c->up.size() < 2 || c->up.size() < 2u + d[1]) {
      return;
    }
    const bool no_auth = std::memchr(d + 2, 0x00, d[1]) != 0;
    const bool user_pass = std::memchr(d + 2, 0x02, d[1]) != 0;
    c->up.consume(2u + d[1]);
    // iOS requires the instance token, never unauthenticated route selection.
#if defined(PCLI_GEMINI_MIXED)
    const bool require_auth = true;
#else
    const bool require_auth = c->forced.empty() && table->MixedSelectOutbound();
#endif
    if (user_pass && require_auth) {
      const std::uint8_t ok[2] = {5, 2};
      c->down.append(ok, sizeof(ok));
      c->phase = kSocksAuth;
      return;
    }
    if (!no_auth || require_auth) {
      const std::uint8_t refuse[2] = {5, 0xFF};
      c->down.append(refuse, sizeof(refuse));
      Linger(c);
      return;
    }
    const std::uint8_t ok[2] = {5, 0};
    c->down.append(ok, sizeof(ok));
    c->phase = kSocksReq;
  }

  /// RFC 1929. iOS validates both fields against its private instance token.
  void ParseSocksAuth(Client* c) {
    const std::uint8_t* d = c->up.data();
    const std::size_t n = c->up.size();
    if (n < 2 || n < 3u + d[1] || n < 3u + d[1] + d[2u + d[1]]) {
      return;
    }
    const std::string user(reinterpret_cast<const char*>(d + 2), d[1]);
    const std::size_t need = 3u + d[1] + d[2u + d[1]];
    const bool ver_ok = d[0] == 1;
#if defined(PCLI_GEMINI_MIXED)
    const std::string password(reinterpret_cast<const char*>(d + 3u + d[1]), d[2u + d[1]]);
    const bool valid_user = ga::Authenticate(user, password);
#else
    const route::Decision probe = table->DecideOutbound(user, std::string());
    const bool valid_user = !user.empty() && probe.type != "missing";
#endif
    c->up.consume(need);
    if (!ver_ok || !valid_user) {
      PCLI_LOG_DEBUG << "mixed-in socks auth: unknown outbound '" << user << "'";
      const std::uint8_t refuse[2] = {1, 1};
      c->down.append(refuse, sizeof(refuse));
      Linger(c);
      return;
    }
#if !defined(PCLI_GEMINI_MIXED)
    c->forced = user;
#endif
    const std::uint8_t ok[2] = {1, 0};
    c->down.append(ok, sizeof(ok));
    c->phase = kSocksReq;
  }

  void ParseSocksReq(Client* c) {
    const std::uint8_t* d = c->up.data();
    const std::size_t n = c->up.size();
    if (n < 4) {
      return;
    }
    if (d[0] != 5) {
      Reply(c, kBad);
      return;
    }
    std::size_t need = 0;
    if (d[3] == 1) {
      need = 10;
    } else if (d[3] == 3) {
      if (n < 5) {
        return;
      }
      if (d[4] == 0) {
        Reply(c, kBad);
        return;
      }
      need = 7u + d[4];
    } else if (d[3] == 4) {
      need = 22;
    } else {
      Reply(c, kAddress);
      return;
    }
    if (n < need) {
      return;
    }
    c->dest_port = static_cast<std::uint16_t>((d[need - 2] << 8) | d[need - 1]);
    if (d[3] == 1) {
      std::memcpy(&c->dest_be, d + 4, 4);
    } else if (d[3] == 3) {
      c->host.assign(reinterpret_cast<const char*>(d + 5), d[4]);
    }
    const std::uint8_t cmd = d[1];
    const std::uint8_t atyp = d[3];
    c->up.consume(need);
    if (cmd == 1) {
      if (atyp == 4) {
        Reply(c, kAddress);
      } else {
        Route(c);
      }
    } else if (cmd == 3) {
      if (atyp == 4) {
        Reply(c, kAddress);
      } else {
        AssociateUdp(c);
      }
    } else {
      Reply(c, kCommand);
    }
  }

  void ParseHttp(Client* c) {
    const std::uint8_t* d = c->up.data();
    const std::uint8_t crlf2[4] = {'\r', '\n', '\r', '\n'};
    const std::uint8_t* end = std::search(d, d + c->up.size(), crlf2, crlf2 + 4);
    if (end == d + c->up.size()) {
      if (c->up.size() >= kHeadMax) {
        Reply(c, kBad);
      }
      return;
    }
    const std::size_t head_len = static_cast<std::size_t>(end - d) + 4;
    const std::string head(reinterpret_cast<const char*>(d), head_len - 2);
    const std::size_t line_end = head.find("\r\n");
    const std::string line = head.substr(0, line_end);
    const std::size_t s1 = line.find(' ');
    const std::size_t s2 = line.rfind(' ');
    if (s1 == std::string::npos || s1 == s2 || !StartsWithNoCase(line.substr(s2 + 1), "HTTP/")) {
      Reply(c, kBad);
      return;
    }
    const std::string method = line.substr(0, s1);
    const std::string target = line.substr(s1 + 1, s2 - s1 - 1);
    const std::string version = line.substr(s2 + 1);

    std::vector<std::string> fields;
    std::string host_field;
#if defined(PCLI_GEMINI_MIXED)
    std::string authorization;
    unsigned authorization_count = 0;
#endif
    for (std::size_t pos = line_end + 2; pos < head.size();) {
      const std::size_t eol = head.find("\r\n", pos);
      const std::string f = head.substr(pos, eol - pos);
      pos = eol + 2;
      if (StartsWithNoCase(f, "host:")) {
        host_field = Trim(f.substr(5));
      }
#if defined(PCLI_GEMINI_MIXED)
      if (StartsWithNoCase(f, "proxy-authorization:")) { authorization = Trim(f.substr(20)); ++authorization_count; }
#endif
      if (!StartsWithNoCase(f, "proxy-") && !StartsWithNoCase(f, "connection:") &&
          !StartsWithNoCase(f, "keep-alive:")) {
        fields.push_back(f);
      }
    }

#if defined(PCLI_GEMINI_MIXED)
    if (authorization_count != 1 || !StartsWithNoCase(authorization, "Basic ") || !ga::AuthenticateBasic(Trim(authorization.substr(6)))) {
      c->down.append("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"geminiAssist\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      Linger(c);
      return;
    }
#endif
    c->http_connect = method == "CONNECT";
    std::string authority;
    std::string path;
    int default_port = 80;
    if (c->http_connect) {
      authority = target;
      default_port = 443;
    } else if (StartsWithNoCase(target, "http://")) {
      const std::size_t slash = target.find('/', 7);
      authority = target.substr(7, slash == std::string::npos ? std::string::npos : slash - 7);
      path = slash == std::string::npos ? "/" : target.substr(slash);
    } else if (!target.empty() && target[0] == '/') {
      authority = host_field;
      path = target;
    }
    int port = 0;
    bool v6 = false;
    if (!SplitAuthority(authority, default_port, &c->host, &port, &v6)) {
      Reply(c, kBad);
      return;
    }
    c->dest_port = static_cast<std::uint16_t>(port);
    if (v6) {
      Reply(c, kAddress);
      return;
    }
    if (c->http_connect) {
      c->up.consume(head_len);
    } else {
      std::string req = method + " " + path + " " + version + "\r\n";
      for (std::size_t i = 0; i < fields.size(); ++i) {
        req += fields[i] + "\r\n";
      }
      req += "Connection: close\r\n\r\n";
      Buf rewritten;
      rewritten.append(req);
      rewritten.append(d + head_len, c->up.size() - head_len);
      c->up = rewritten;
    }
    Route(c);
  }

  void ReadHead(Client* c) {
    std::uint8_t tmp[2048];
    const std::size_t room = kHeadMax - std::min(kHeadMax, c->up.size());
    const int n = net::Recv(c->fd, tmp, std::min(room, sizeof(tmp)));
    if (n == 0 || (n < 0 && !net::SocketWouldBlock(net::LastSocketError()) &&
                   !net::SocketInterrupted(net::LastSocketError()))) {
      Close(c);
      return;
    }
    if (n > 0) {
      c->up.append(tmp, static_cast<std::size_t>(n));
    }
    if (c->proto == kUnknown && !c->up.empty()) {
      c->proto = c->up.data()[0] == 5 ? kSocks : kHttp;
      c->phase = c->proto == kSocks ? kGreet : kHttpReq;
    }
    if (c->phase == kGreet) {
      ParseGreet(c);
    }
    if (c->phase == kSocksAuth) {
      ParseSocksAuth(c);
    }
    if (c->phase == kSocksReq) {
      ParseSocksReq(c);
    } else if (c->phase == kHttpReq) {
      ParseHttp(c);
    }
  }

  bool FlushDown(Client* c) {
    while (!c->down.empty()) {
      const int n = net::Send(c->fd, c->down.data(), c->down.size());
      if (n > 0) {
        c->down.consume(static_cast<std::size_t>(n));
        continue;
      }
      return n < 0 && (net::SocketWouldBlock(net::LastSocketError()) ||
                       net::SocketInterrupted(net::LastSocketError()));
    }
    return true;
  }

  void Relay(Client* c, const net::PollFd& a, const net::PollFd& b) {
    if (c->out->Dead()) {
      c->remote_eof = true;
      Linger(c);
      return;
    }
    std::uint8_t tmp[16384];
    if (!c->client_eof && (a.revents & (POLLIN | POLLHUP | POLLERR)) != 0 &&
        c->up.size() < kUpCap) {
      const int n = net::Recv(c->fd, tmp, std::min(sizeof(tmp), kUpCap - c->up.size()));
      if (n > 0) {
        c->up.append(tmp, static_cast<std::size_t>(n));
      } else if (n == 0) {
        c->client_eof = true;
      } else if (!net::SocketWouldBlock(net::LastSocketError()) &&
                 !net::SocketInterrupted(net::LastSocketError())) {
        Close(c);
        return;
      }
    }
    while (!c->up.empty() && c->out->CanWriteApp()) {
      const int w = c->out->WriteApp(c->up.data(), std::min(c->up.size(), sizeof(tmp)));
      if (w < 0) {
        Close(c);
        return;
      }
      if (w == 0) {
        break;
      }
      TrackUp(c->track, static_cast<std::size_t>(w));
      c->up.consume(static_cast<std::size_t>(w));
    }
    if (c->client_eof && c->up.empty() && !c->up_shut) {
      c->out->ShutdownWrite();
      c->up_shut = true;
    }
    if (!c->remote_eof &&
        ((b.revents & (POLLIN | POLLHUP | POLLERR)) != 0 || c->out->WantRead())) {
      for (int i = 0; i < 16 && c->down.size() < kDownCap; ++i) {
        const int n =
            c->out->ReadApp(tmp, std::min(sizeof(tmp), kDownCap - c->down.size()));
        if (n > 0) {
          TrackDown(c->track, static_cast<std::size_t>(n));
          c->down.append(tmp, static_cast<std::size_t>(n));
        } else if (n == 0) {
          c->remote_eof = true;
          break;
        } else if (n == -1) {
          break;
        } else {
          Close(c);
          return;
        }
      }
    }
  }

  void Step(Client* c, const net::PollFd& a, const net::PollFd& b, const net::PollFd& d,
            std::int64_t now) {
    const bool readable = (a.revents & (POLLIN | POLLHUP | POLLERR)) != 0;
    switch (c->phase) {
      case kGreet:
      case kSocksAuth:
      case kSocksReq:
      case kHttpReq:
        if (readable) {
          ReadHead(c);
        }
        break;
      case kResolve:
        break;
      case kDial:
        c->out->Drive(b);
        if (c->out->Dead()) {
          Reply(c, kConnect);
        } else if (c->out->Ready()) {
          Established(c);
          Relay(c, a, b);
        }
        break;
      case kRelay:
        c->out->Drive(b);
        Relay(c, a, b);
        break;
      case kLinger:
        if (readable && c->down.empty()) {
          std::uint8_t sink[2048];
          const int n = net::Recv(c->fd, sink, sizeof(sink));
          if (n == 0 || (n < 0 && !net::SocketWouldBlock(net::LastSocketError()) &&
                         !net::SocketInterrupted(net::LastSocketError()))) {
            Close(c);
          }
        }
        break;
      case kUdpAssoc:
        if (readable) {
          std::uint8_t sink[128];
          const int n = net::Recv(c->fd, sink, sizeof(sink));
          if (n == 0 || (n < 0 && !net::SocketWouldBlock(net::LastSocketError()) &&
                         !net::SocketInterrupted(net::LastSocketError()))) {
            Close(c);
            return;
          }
        }
        if (c->udp_fd != net::kInvalidSocket && (b.revents & POLLIN) != 0) {
          ReadClientUdp(c);
        }
        if (c->direct_udp_fd != net::kInvalidSocket && (d.revents & POLLIN) != 0) {
          ReadDirectUdp(c);
        }
        break;
    }
    if (c->dead) {
      return;
    }
    if (!FlushDown(c)) {
      Close(c);
      return;
    }
    const bool timed = c->phase != kRelay && c->phase != kUdpAssoc && now >= c->deadline_ms;
    if (timed && (c->phase == kResolve || c->phase == kDial)) {
      Reply(c, kTimeout);
      FlushDown(c);
    } else if (timed) {
      Close(c);
      return;
    }
    const bool drained = c->down.empty();
    if (drained && !c->down_shut &&
        (c->phase == kLinger || (c->phase == kRelay && c->remote_eof))) {
      net::ShutdownWrite(c->fd);
      c->down_shut = true;
    }
    if (c->phase == kRelay && drained && c->remote_eof && c->up_shut &&
        c->out->CanReleaseAfterHalfClose()) {
      Close(c);
    }
  }

  void TakeAnswers() {
    std::vector<Answer> answers;
    resolver.Take(&answers);
    for (std::size_t i = 0; i < answers.size(); ++i) {
      std::map<std::uint64_t, UdpResolvePending>::iterator udp = udp_pending.find(answers[i].id);
      if (udp != udp_pending.end()) {
        UdpResolvePending pending = udp->second;
        udp_pending.erase(udp);
        if (pending.client != 0 && !pending.client->dead &&
            pending.client->phase == kUdpAssoc && answers[i].be != 0) {
          SendDirectUdp(pending.client, answers[i].be, pending.dest_port, pending.domain,
                        pending.payload.empty() ? 0 : &pending.payload[0],
                        pending.payload.size());
        }
        continue;
      }
      for (std::size_t k = 0; k < clients.size(); ++k) {
        Client* c = clients[k];
        if (c->dead || c->phase != kResolve || c->resolve_id != answers[i].id) {
          continue;
        }
        if (answers[i].be == 0) {
          Reply(c, kNoName);
        } else {
          c->dest_be = answers[i].be;
          Dial(c);
        }
        FlushDown(c);
      }
    }
  }

  void Accept(std::size_t listener, std::int64_t now) {
    Listener& ln = listeners[listener];
    for (int k = 0; k < 16; ++k) {
      sockaddr_in peer;
      net::SockLen plen = sizeof(peer);
      std::memset(&peer, 0, sizeof(peer));
      const net::Socket fd = net::AcceptSocket(ln.fd, reinterpret_cast<sockaddr*>(&peer), &plen);
      if (fd == net::kInvalidSocket) {
        return;
      }
      const std::size_t active = ln.chain ? chain_active : ln.active;
      const std::size_t cap = ln.chain ? kMaxChainClients : ln.max_conn;
      if (active >= cap) {
        PCLI_LOG_WARN << "mixed-in full (" << active << "/" << cap << "), drop client";
        net::CloseSocket(fd);
        continue;
      }
      Client* c = new (std::nothrow) Client();
      if (c == 0) {
        net::CloseSocket(fd);
        continue;
      }
      c->fd = fd;
      c->listener = listener;
      c->chain = ln.chain;
      c->forced = ln.forced;
      c->peer_be = peer.sin_addr.s_addr;
      c->peer_port = ntohs(peer.sin_port);
      c->deadline_ms = now + kHandshakeMs;
      clients.push_back(c);
      ++ln.active;
      if (ln.chain) {
        ++chain_active;
        c->dest_be = ln.dest_host.empty() ? ln.dest_be : 0;
        c->dest_port = ln.dest_port;
        c->host = ln.dest_host;
        Route(c);
      }
    }
  }

  void Reap() {
    std::size_t keep = 0;
    for (std::size_t i = 0; i < clients.size(); ++i) {
      if (clients[i]->dead) {
        delete clients[i];
      } else {
        clients[keep++] = clients[i];
      }
    }
    clients.resize(keep);
  }
};

MixedInbound::MixedInbound() : impl_(new Impl()) {}

MixedInbound::~MixedInbound() {
  DropAll();
  for (std::size_t i = 0; i < impl_->listeners.size(); ++i) {
    if (!impl_->listeners[i].chain) {
      net::CloseSocket(impl_->listeners[i].fd);
    }
  }
  delete impl_;
}

namespace {

/// 绑一个监听口，成功返回 fd，失败返回 -1。
net::Socket BindListen(const std::string& host, int port, Listener* listener) {
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<std::uint16_t>(port));
  if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1
#if defined(PCLI_GEMINI_MIXED)
      || addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK)
#endif
  ) {
    errno = EINVAL;
    return net::kInvalidSocket;
  }
  const net::Socket fd = net::CreateSocket(AF_INET, SOCK_STREAM);
  if (fd == net::kInvalidSocket) {
    PCLI_LOG_ERROR << "mixed-in socket error=" << net::LastSocketError();
    return net::kInvalidSocket;
  }
  const int on = 1;
#if defined(_WIN32)
  const int option = SO_EXCLUSIVEADDRUSE;
#else
  const int option = SO_REUSEADDR;
#endif
  if (net::SetSocketOption(fd, SOL_SOCKET, option, &on, sizeof(on)) != 0 ||
      ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(fd, 64) != 0) {
    const int error = net::LastSocketError();
    PCLI_LOG_ERROR << "mixed-in bind " << host << ":" << port << " error=" << error;
    net::CloseSocket(fd);
#if !defined(_WIN32)
    errno = error;
#endif
    return net::kInvalidSocket;
  }
  net::SockLen addr_len = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &addr_len) != 0) {
    PCLI_LOG_ERROR << "mixed-in getsockname error=" << net::LastSocketError();
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  listener->listen_be = addr.sin_addr.s_addr;
  listener->listen_port = ntohs(addr.sin_port);
  PCLI_LOG_INFO << "mixed-in listen=" << host << ":" << port << " socks5+http tcp";
  if ((ntohl(addr.sin_addr.s_addr) >> 24) != 127) {
    PCLI_LOG_WARN << "mixed-in: " << host
                  << " is not loopback and the proxy has no authentication";
  }
  return fd;
}

}  // namespace

bool MixedInbound::Open(route::Table* table) {
  impl_->table = table;
  if (table == 0) {
    return true;
  }
  if (table->MixedListenPort() > 0) {
    Listener ln;
    ln.max_conn = static_cast<std::size_t>(table->MixedMaxConn());
    ln.fd = BindListen(table->MixedListenHost(), table->MixedListenPort(), &ln);
    if (ln.fd == net::kInvalidSocket) {
      return false;
    }
    impl_->listeners.push_back(ln);
  }
  if (table->Chains().empty()) {
    const_cast<route::Table*>(table)->PrepareChains();
  }
  const std::vector<route::Table::ChainBind>& chains = table->Chains();
  for (std::size_t i = 0; i < chains.size(); ++i) {
    Listener ln;
    ln.fd = chains[i].tcp_fd;
    ln.forced = chains[i].detour;
    ln.chain = true;
    ln.dest_be = chains[i].real_be;
    ln.dest_port = chains[i].real_port;
    ln.dest_host = chains[i].real_host;
    impl_->listeners.push_back(ln);
  }
  if (!impl_->cudp.Open(table)) {
    return false;
  }
  const std::vector<route::Table::MixedExtra>& extra = table->MixedExtras();
  for (std::size_t i = 0; i < extra.size(); ++i) {
    Listener ln;
    ln.max_conn = static_cast<std::size_t>(extra[i].max_conn);
    ln.fd = BindListen(extra[i].host, extra[i].port, &ln);
    if (ln.fd == net::kInvalidSocket) {
      return false;
    }
    ln.forced = extra[i].outbound;
    if (!ln.forced.empty()) {
      PCLI_LOG_INFO << "mixed-in " << extra[i].host << ":" << extra[i].port << " -> "
                    << ln.forced;
    }
    impl_->listeners.push_back(ln);
  }
  return true;
}

bool MixedInbound::Active() const { return !impl_->listeners.empty(); }

void MixedInbound::SetEgress(const std::string& egress) {
  impl_->egress = egress;
  impl_->cudp.SetEgress(egress);
}

void MixedInbound::SetHy2Pool(hy2::Pool* pool) {
  impl_->hy2 = pool;
#if defined(PCLI_HAS_HYSTERIA2)
  impl_->cudp.tunnel.SetHy2Pool(pool);
#endif
}

void MixedInbound::SetHy2mPool(hy2m::Pool* pool) {
  impl_->hy2m = pool;
#if defined(PCLI_HAS_HY2MESH)
  impl_->cudp.tunnel.SetHy2mPool(pool);
#endif
}
void MixedInbound::SetHy2mlPool(hy2ml::Pool* pool) {
  impl_->hy2ml = pool;
#if defined(PCLI_HAS_HY2MESHLITE)
  impl_->cudp.tunnel.SetHy2mlPool(pool);
#endif
}
void MixedInbound::SetTcpMeshPool(tcpmesh::Pool* pool) {
  impl_->tcpmesh = pool;
#if defined(PCLI_HAS_TCPMESH)
  impl_->cudp.tunnel.SetTcpMeshPool(pool);
#endif
}
void MixedInbound::SetTuicPool(tuic::Pool* pool) {
  impl_->tuic = pool;
#if defined(PCLI_HAS_TUIC)
  impl_->cudp.tunnel.SetTuicPool(pool);
#endif
}

void MixedInbound::FillPoll(std::vector<net::PollFd>* pfds) {
  impl_->polled = Active();
  if (!impl_->polled) {
    return;
  }
  impl_->poll_base = pfds->size();
  impl_->poll_count = impl_->clients.size();
  net::PollFd p;
  std::memset(&p, 0, sizeof(p));
  p.events = POLLIN;
  for (std::size_t i = 0; i < impl_->listeners.size(); ++i) {
    p.fd = impl_->listeners[i].fd;
    pfds->push_back(p);
  }
  p.fd = impl_->resolver.Fd();
  pfds->push_back(p);
  for (std::size_t i = 0; i < impl_->clients.size(); ++i) {
    const Client* c = impl_->clients[i];
    net::PollFd a;
    std::memset(&a, 0, sizeof(a));
    a.fd = c->fd;
    switch (c->phase) {
      case kGreet:
      case kSocksAuth:
      case kSocksReq:
      case kHttpReq:
        a.events = POLLIN;
        break;
      case kRelay:
        if (!c->client_eof && c->up.size() < kUpCap) {
          a.events = POLLIN;
        }
        break;
      case kLinger:
        if (c->down.empty()) {
          a.events = POLLIN;
        }
        break;
      case kUdpAssoc:
        a.events = POLLIN;
        break;
      default:
        break;
    }
    if (!c->down.empty()) {
      a.events = static_cast<short>(a.events | POLLOUT);
    }
    if (a.events == 0) {
      // HUP 在 events=0 时也会返回；无事可做时交给出站池或其他 fd 唤醒。
      a.fd = net::kInvalidSocket;
    }
    pfds->push_back(a);
    net::PollFd b;
    std::memset(&b, 0, sizeof(b));
    b.fd = net::kInvalidSocket;
    if (c->out != 0) {
      c->out->FillPoll(&b);
    } else if (c->phase == kUdpAssoc && c->udp_fd != net::kInvalidSocket) {
      b.fd = c->udp_fd;
      b.events = POLLIN;
    }
    pfds->push_back(b);
    net::PollFd d;
    std::memset(&d, 0, sizeof(d));
    d.fd = net::kInvalidSocket;
    if (c->phase == kUdpAssoc && c->direct_udp_fd != net::kInvalidSocket) {
      d.fd = c->direct_udp_fd;
      d.events = POLLIN;
    }
    pfds->push_back(d);
  }
  impl_->cudp.FillPoll(pfds);
}

void MixedInbound::Dispatch(const std::vector<net::PollFd>& pfds) {
  Impl* m = impl_;
  m->cudp.Dispatch(pfds, NowMs());
  const std::size_t nl = m->listeners.size();
  if (!m->polled || m->poll_base + nl + 1 + 3 * m->poll_count > pfds.size() ||
      pfds[m->poll_base].fd != m->listeners[0].fd) {
    return;
  }
  m->polled = false;
  const net::PollFd* p = &pfds[m->poll_base];
  const std::int64_t now = NowMs();
  if ((p[nl].revents & POLLIN) != 0) {
    m->TakeAnswers();
  }
  const std::size_t n = std::min(m->poll_count, m->clients.size());
  for (std::size_t i = 0; i < n; ++i) {
    if (TrackKilled(m->clients[i]->track)) {
      m->Close(m->clients[i]);
    }
    if (!m->clients[i]->dead) {
      m->Step(m->clients[i], p[nl + 1 + 3 * i], p[nl + 2 + 3 * i], p[nl + 3 + 3 * i], now);
    }
  }
  for (std::size_t i = 0; i < nl; ++i) {
    if ((p[i].revents & POLLIN) != 0) {
      m->Accept(i, now);
    }
  }
  m->Reap();
}

int MixedInbound::WaitMs() const {
  if (impl_->clients.empty()) {
    return -1;
  }
  int wait = -1;
  const std::int64_t now = NowMs();
  for (std::size_t i = 0; i < impl_->clients.size(); ++i) {
    const Client* c = impl_->clients[i];
    if (c->dead) {
      continue;
    }
    if (c->phase != kRelay && c->phase != kUdpAssoc) {
      const int left = static_cast<int>(std::max<std::int64_t>(0, c->deadline_ms - now));
      if (wait < 0 || left < wait) {
        wait = left;
      }
    }
    // 下行队列非空不代表本地可写，等 POLLOUT。
    if (c->out == 0) {
      continue;
    }
    if (c->phase == kDial && c->out->NeedsQuicPump() && !c->out->Ready()) {
      return 0;
    }
    if (c->phase == kDial && c->out->NeedsDnsPump() && (wait < 0 || wait > 20)) {
      wait = 20;
    }
    if (c->phase != kRelay) {
      continue;
    }
    if (c->out->Dead() ||
        (!c->remote_eof && c->down.size() < kDownCap && c->out->WantRead()) ||
        (!c->up.empty() && c->out->CanWriteApp()) ||
        (c->client_eof && c->up.empty() && !c->up_shut)) {
      return 0;
    }
  }
  return wait;
}

void MixedInbound::DropAll() {
  for (std::size_t i = 0; i < impl_->clients.size(); ++i) {
    impl_->Close(impl_->clients[i]);
    delete impl_->clients[i];
  }
  impl_->clients.clear();
  impl_->polled = false;
  impl_->cudp.DropAll(false);
}

namespace {

bool QuicClient(const Client* c) {
  if (c == 0 || c->out == 0) {
    return false;
  }
  const std::string& tag = c->out->ViaTag();
  return tag == "hysteria2" || tag == "hysteria2mesh" || tag == "hy2meshlite" ||
         tag == "tcpmesh" || tag == "tuic";
}

}  // namespace

void MixedInbound::DropNonQuic() {
  std::vector<Client*> keep;
  for (std::size_t i = 0; i < impl_->clients.size(); ++i) {
    Client* c = impl_->clients[i];
    if (c->dead) {
      continue;
    }
    if (c->phase == kUdpAssoc) {
      if (c->direct_udp_fd != net::kInvalidSocket) {
        net::CloseSocket(c->direct_udp_fd);
        c->direct_udp_fd = net::kInvalidSocket;
      }
      keep.push_back(c);
      continue;
    }
    if (QuicClient(c)) {
      keep.push_back(c);
      continue;
    }
    impl_->Close(c);
    delete c;
  }
  impl_->clients.swap(keep);
  impl_->polled = false;
  impl_->cudp.DropAll(true);
}

int MixedInbound::ClientCount() const { return static_cast<int>(impl_->clients.size()); }

}  // namespace stack
}  // namespace pcli
