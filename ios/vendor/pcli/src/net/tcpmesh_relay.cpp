#include "pcli/net/tcpmesh.hpp"
#include "net/tcpmesh_fwd.hpp"
#include "net/tcpmesh_wire.hpp"
#include "pcli/log.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <time.h>

#include <openssl/rand.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace pcli {
namespace tcpmesh {
namespace {

/// Hub 建连/TLS/鉴权应答与本地回落建连超时（毫秒）。
const std::uint64_t kHubHandshakeTimeoutMs = 5000ull;
const std::uint64_t kFallbackConnectTimeoutMs = 5000ull;
/// 单次 Poll 最多接收的新连接数，避免饥饿已有活跃连接。
const int kMaxAcceptBurst = 64;
/// 单次 DrivePassthrough 最多循环轮数。
const int kMaxCopyRounds = 4;
/// 单次收发栈上暂存块大小。
const std::size_t kScratchSize = 16384u;

/// 单调时钟（毫秒），用于连接阶段超时判断。
std::uint64_t NowMs() {
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000ull +
         static_cast<std::uint64_t>(ts.tv_nsec) / 1000000ull;
}

/// 墙钟秒数，用于填充 HMTF 时间戳。
std::uint64_t NowWallSec() {
  const std::time_t now = std::time(NULL);
  return (now > 0) ? static_cast<std::uint64_t>(now) : 0ull;
}

/// 已解析的 IPv4/IPv6 端点地址。
struct ResolvedAddr {
  sockaddr_storage ss;
  net::SockLen len;
  int family;

  ResolvedAddr() : len(0), family(AF_UNSPEC) {
    std::memset(&ss, 0, sizeof(ss));
  }
};

/// 去掉 IPv6 字面量外层方括号（若存在）。
std::string StripBrackets(const std::string& host) {
  if (host.size() >= 2u && host[0] == '[' && host[host.size() - 1u] == ']') {
    return host.substr(1u, host.size() - 2u);
  }
  return host;
}

/// 解析 IPv4/IPv6 字面量或主机名为 sockaddr_storage。
bool ResolveEndpoint(const std::string& host, std::uint16_t port,
                     bool allow_port_zero, ResolvedAddr* out) {
  if (out == NULL || host.empty() || (!allow_port_zero && port == 0u)) {
    return false;
  }
  const std::string clean = StripBrackets(host);
  if (clean.empty()) return false;

  ResolvedAddr tmp;
  sockaddr_in sin4;
  std::memset(&sin4, 0, sizeof(sin4));
  if (::inet_pton(AF_INET, clean.c_str(), &sin4.sin_addr) == 1) {
    sin4.sin_family = AF_INET;
    sin4.sin_port = htons(port);
    std::memcpy(&tmp.ss, &sin4, sizeof(sin4));
    tmp.len = static_cast<net::SockLen>(sizeof(sin4));
    tmp.family = AF_INET;
    *out = tmp;
    return true;
  }

  sockaddr_in6 sin6;
  std::memset(&sin6, 0, sizeof(sin6));
  if (::inet_pton(AF_INET6, clean.c_str(), &sin6.sin6_addr) == 1) {
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(port);
    std::memcpy(&tmp.ss, &sin6, sizeof(sin6));
    tmp.len = static_cast<net::SockLen>(sizeof(sin6));
    tmp.family = AF_INET6;
    *out = tmp;
    return true;
  }

  char port_buf[16];
  std::snprintf(port_buf, sizeof(port_buf), "%u", static_cast<unsigned>(port));
  addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = NULL;
  if (::getaddrinfo(clean.c_str(), port_buf, &hints, &res) != 0 || res == NULL) {
    return false;
  }
  bool ok = false;
  for (addrinfo* cur = res; cur != NULL; cur = cur->ai_next) {
    if ((cur->ai_family == AF_INET || cur->ai_family == AF_INET6) &&
        cur->ai_addr != NULL && cur->ai_addrlen <= sizeof(tmp.ss)) {
      std::memcpy(&tmp.ss, cur->ai_addr, cur->ai_addrlen);
      tmp.len = static_cast<net::SockLen>(cur->ai_addrlen);
      tmp.family = cur->ai_family;
      ok = true;
      break;
    }
  }
  ::freeaddrinfo(res);
  if (ok) *out = tmp;
  return ok;
}

/// 更新 ResolvedAddr 中的端口号。
void SetResolvedPort(ResolvedAddr* addr, std::uint16_t port) {
  if (addr == NULL) return;
  if (addr->family == AF_INET) {
    reinterpret_cast<sockaddr_in*>(&addr->ss)->sin_port = htons(port);
  } else if (addr->family == AF_INET6) {
    reinterpret_cast<sockaddr_in6*>(&addr->ss)->sin6_port = htons(port);
  }
}

/// 读取已绑定套接字的实际监听端口。
std::uint16_t QueryBoundPort(net::Socket fd) {
  sockaddr_storage ss;
  std::memset(&ss, 0, sizeof(ss));
  net::SockLen len = static_cast<net::SockLen>(sizeof(ss));
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0) {
    return 0;
  }
  if (ss.ss_family == AF_INET) {
    return ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
  }
  if (ss.ss_family == AF_INET6) {
    return ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port);
  }
  return 0;
}

/// 创建非阻塞 TCP 监听套接字，支持 SO_REUSEADDR 与可选 SO_REUSEPORT。
net::Socket CreateListenSocket(const ResolvedAddr& addr, bool reuse_port,
                               std::uint16_t* bound_port_out) {
  net::Socket fd = net::CreateSocket(addr.family, SOCK_STREAM, 0);
  if (fd == net::kInvalidSocket) return net::kInvalidSocket;

  const int one = 1;
  (void)net::SetSocketOption(fd, SOL_SOCKET, SO_REUSEADDR, &one,
                             static_cast<net::SockLen>(sizeof(one)));
#ifdef SO_REUSEPORT
  if (reuse_port) {
    (void)net::SetSocketOption(fd, SOL_SOCKET, SO_REUSEPORT, &one,
                               static_cast<net::SockLen>(sizeof(one)));
  }
#else
  (void)reuse_port;
#endif
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr.ss), addr.len) != 0 ||
      ::listen(fd, 128) != 0) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  if (bound_port_out != NULL) {
    *bound_port_out = QueryBoundPort(fd);
  }
  return fd;
}

/// 从 sockaddr 提取客户端源地址族、网络序 IP 与主机序端口。
bool ExtractPeerAddr(const sockaddr_storage& ss, std::uint8_t* af_out,
                     std::uint8_t ip_out[16], std::uint16_t* port_out) {
  std::memset(ip_out, 0, 16);
  if (ss.ss_family == AF_INET) {
    const sockaddr_in* in4 = reinterpret_cast<const sockaddr_in*>(&ss);
    *af_out = 4u;
    std::memcpy(ip_out, &in4->sin_addr, 4u);
    *port_out = ntohs(in4->sin_port);
    return true;
  }
  if (ss.ss_family == AF_INET6) {
    const sockaddr_in6* in6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    const std::uint8_t* raw =
        reinterpret_cast<const std::uint8_t*>(&in6->sin6_addr);
    bool v4_mapped = true;
    for (int i = 0; i < 10; ++i) {
      if (raw[i] != 0u) {
        v4_mapped = false;
        break;
      }
    }
    if (v4_mapped && raw[10] == 0xFFu && raw[11] == 0xFFu) {
      *af_out = 4u;
      std::memcpy(ip_out, raw + 12u, 4u);
    } else {
      *af_out = 6u;
      std::memcpy(ip_out, raw, 16u);
    }
    *port_out = ntohs(in6->sin6_port);
    return true;
  }
  return false;
}

/// 对套接字启用 TCP_NODELAY（忽略不支持的错误）。
void SetTcpNoDelay(net::Socket fd) {
  if (fd == net::kInvalidSocket) return;
  const int one = 1;
  (void)net::SetSocketOption(fd, IPPROTO_TCP, TCP_NODELAY, &one,
                             static_cast<net::SockLen>(sizeof(one)));
}

/// 对 Hub 侧套接字应用 SO_RCVBUF 上限。
void ApplyHubRcvBuf(net::Socket fd, int rcvbuf_bytes) {
  if (fd == net::kInvalidSocket || rcvbuf_bytes <= 0) return;
  (void)net::SetSocketOption(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf_bytes,
                             static_cast<net::SockLen>(sizeof(rcvbuf_bytes)));
}

/// 对 Client 侧套接字应用 TCP_NOTSENT_LOWAT（不支持时静默忽略 ENOPROTOOPT）。
void ApplyClientNotSentLowat(net::Socket fd, int lowat_bytes) {
  if (fd == net::kInvalidSocket || lowat_bytes <= 0) return;
#ifdef TCP_NOTSENT_LOWAT
  (void)net::SetSocketOption(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat_bytes,
                             static_cast<net::SockLen>(sizeof(lowat_bytes)));
#else
  (void)lowat_bytes;
#endif
}

/// 检查非阻塞 connect 的异步完成状态（SO_ERROR）。
bool CheckConnectDone(net::Socket fd) {
  int err = 0;
  net::SockLen len = static_cast<net::SockLen>(sizeof(err));
  if (net::GetSocketOption(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
    return false;
  }
  return err == 0;
}

/// 严格有界单向字节缓冲，用于零解密透传反压控制。
class BoundedBuf {
 public:
  BoundedBuf() : head_(0), cap_(65536u) {}

  void Init(std::size_t cap) {
    cap_ = (cap > 0u) ? cap : 65536u;
    data_.clear();
    head_ = 0u;
  }

  std::size_t Size() const { return data_.size() - head_; }
  bool Empty() const { return head_ >= data_.size(); }

  std::size_t FreeSpace() const {
    const std::size_t sz = Size();
    return (sz < cap_) ? (cap_ - sz) : 0u;
  }

  const std::uint8_t* Data() const {
    return Empty() ? NULL : (&data_[0] + head_);
  }

  void Append(const std::uint8_t* p, std::size_t n) {
    if (p == NULL || n == 0u) return;
    if (head_ > 0u && head_ == data_.size()) {
      data_.clear();
      head_ = 0u;
    } else if (head_ > 0u && (head_ >= 4096u || data_.size() + n > cap_)) {
      Compact();
    }
    const std::size_t old_sz = data_.size();
    data_.resize(old_sz + n);
    std::memcpy(&data_[0] + old_sz, p, n);
  }

  void Consume(std::size_t n) {
    if (n >= Size()) {
      data_.clear();
      head_ = 0u;
      return;
    }
    head_ += n;
    if (head_ >= 16384u && head_ * 2u >= data_.size()) {
      Compact();
    }
  }

  void Clear() {
    std::vector<std::uint8_t>().swap(data_);
    head_ = 0u;
  }

 private:
  void Compact() {
    const std::size_t rem = Size();
    if (rem > 0u && head_ > 0u) {
      std::memmove(&data_[0], &data_[0] + head_, rem);
    }
    data_.resize(rem);
    head_ = 0u;
  }

  std::vector<std::uint8_t> data_;
  std::size_t head_;
  std::size_t cap_;
};

/// 跨 Worker 共享的只读配置、已解析地址与原子统计计数器。
struct SharedCtx {
  TcpRelayCfg cfg;
  ResolvedAddr listen_addr;
  ResolvedAddr hub_addr;
  ResolvedAddr fallback_addr;
  FwdTlsClientCtx fwd_tls_ctx;

  std::atomic<std::uint64_t> accepted_count;
  std::atomic<std::uint64_t> fallback_local_count;
  std::atomic<std::uint64_t> fallback_hub_count;
  std::atomic<std::uint64_t> hub_layer0_drop_count;
  std::atomic<std::uint64_t> active_conns;

  SharedCtx()
      : accepted_count(0),
        fallback_local_count(0),
        fallback_hub_count(0),
        hub_layer0_drop_count(0),
        active_conns(0) {}
};

/// 单条中继连接状态机阶段。
enum ConnState {
  kStateInitRead = 0,
  kStateHubConnect = 1,
  kStateFwdTlsHandshake = 2,
  kStateFwdAuthSend = 3,
  kStateFwdAuthWait = 4,
  kStatePassthrough = 5,
  kStateFallbackConnect = 6,
  kStateLocalFallback = 7,
  kStateClosed = 8
};

/// 单条客户端入站连接及其 Hub / 固定 dest 转发状态机。
class RelayConn {
 public:
  RelayConn(SharedCtx* shared, net::Socket cli_fd, const sockaddr_storage& peer,
            std::uint64_t now_ms)
      : shared_(shared),
        state_(kStateInitRead),
        cli_fd_(cli_fd),
        peer_fd_(net::kInvalidSocket),
        client_af_(4u),
        client_port_(0u),
        raw_ch_len_(0u),
        hmtf_sent_(0u),
        deadline_ms_(now_ms +
                     static_cast<std::uint64_t>(shared->cfg.first_pkt_timeout_ms)),
        cli_eof_(false),
        peer_eof_(false),
        cli_shut_wr_(false),
        peer_shut_wr_(false) {
    std::memset(client_ip_, 0, sizeof(client_ip_));
    if (!ExtractPeerAddr(peer, &client_af_, client_ip_, &client_port_)) {
      sockaddr_storage gs;
      std::memset(&gs, 0, sizeof(gs));
      net::SockLen glen = static_cast<net::SockLen>(sizeof(gs));
      if (::getpeername(cli_fd_, reinterpret_cast<sockaddr*>(&gs), &glen) == 0) {
        (void)ExtractPeerAddr(gs, &client_af_, client_ip_, &client_port_);
      }
    }
    cli_to_peer_.Init(shared_->cfg.copy_buf_bytes);
    peer_to_cli_.Init(shared_->cfg.copy_buf_bytes);
    shared_->active_conns.fetch_add(1, std::memory_order_relaxed);
  }

  ~RelayConn() { Close(); }

  bool IsClosed() const { return state_ == kStateClosed; }

  /// 是否存在激活超时截止时间。
  bool HasDeadline() const {
    return state_ == kStateInitRead || state_ == kStateHubConnect ||
           state_ == kStateFwdTlsHandshake || state_ == kStateFwdAuthSend ||
           state_ == kStateFwdAuthWait || state_ == kStateFallbackConnect;
  }

  /// 是否存在已在 TLS 缓冲解密待取出的挂起字节。
  bool HasPendingData() const {
    return (state_ == kStatePassthrough || state_ == kStateLocalFallback) &&
           !peer_eof_ && fwd_conn_.Pending() && peer_to_cli_.FreeSpace() > 0u;
  }

  std::uint64_t DeadlineMs() const { return deadline_ms_; }

  /// 注册本连接需要监听的 poll 事件。
  void AppendPoll(std::vector<net::PollFd>* pfds) const {
    if (state_ == kStateClosed || pfds == NULL) return;
    if (state_ == kStateInitRead) {
      PushPoll(pfds, cli_fd_, POLLIN);
      return;
    }
    if (state_ == kStateHubConnect || state_ == kStateFallbackConnect) {
      PushPoll(pfds, peer_fd_, POLLOUT);
      return;
    }
    if (state_ == kStateFwdTlsHandshake) {
      const short ev =
          static_cast<short>(POLLIN | (fwd_conn_.WantWrite() ? POLLOUT : 0));
      PushPoll(pfds, peer_fd_, ev);
      return;
    }
    if (state_ == kStateFwdAuthSend) {
      const short ev = (!fwd_conn_.IsTls() || fwd_conn_.WantWrite())
                           ? static_cast<short>(POLLOUT)
                           : static_cast<short>(POLLIN);
      PushPoll(pfds, peer_fd_, ev);
      return;
    }
    if (state_ == kStateFwdAuthWait) {
      const short ev =
          static_cast<short>(POLLIN | (fwd_conn_.WantWrite() ? POLLOUT : 0));
      PushPoll(pfds, peer_fd_, ev);
      return;
    }
    // kStatePassthrough 与 kStateLocalFallback 共用有界透传事件注册。
    short cli_ev = 0;
    if (!cli_eof_ && cli_to_peer_.FreeSpace() > 0u) cli_ev |= POLLIN;
    if (!peer_to_cli_.Empty()) cli_ev |= POLLOUT;
    if (cli_ev != 0) PushPoll(pfds, cli_fd_, cli_ev);

    short peer_ev = 0;
    if (!peer_eof_ && peer_to_cli_.FreeSpace() > 0u) peer_ev |= POLLIN;
    if (!cli_to_peer_.Empty()) {
      peer_ev |= (!fwd_conn_.IsTls() || fwd_conn_.WantWrite())
                     ? static_cast<short>(POLLOUT)
                     : static_cast<short>(POLLIN);
    } else if (fwd_conn_.WantWrite() ||
               (cli_eof_ && cli_to_peer_.Empty() && !peer_shut_wr_)) {
      peer_ev |= POLLOUT;
    }
    if (peer_ev != 0) PushPoll(pfds, peer_fd_, peer_ev);
  }

  /// 处理 poll 就绪事件，返回 true 表示产生实际处理动作。
  bool HandlePoll(const std::unordered_map<int, short>& ready,
                  std::uint64_t now_ms) {
    if (state_ == kStateClosed) return false;
    const short cli_rev = LookupRevents(ready, cli_fd_);
    const short peer_rev = LookupRevents(ready, peer_fd_);
    if (cli_rev == 0 && peer_rev == 0) {
      if ((state_ == kStatePassthrough || state_ == kStateLocalFallback) &&
          fwd_conn_.Pending() && peer_to_cli_.FreeSpace() > 0u) {
        DrivePassthrough();
        return true;
      }
      return false;
    }
    switch (state_) {
      case kStateInitRead:
        if (cli_rev != 0) DriveInitRead(now_ms);
        return cli_rev != 0;
      case kStateHubConnect:
        if (peer_rev != 0) DriveHubConnect(now_ms);
        return peer_rev != 0;
      case kStateFwdTlsHandshake:
        if (peer_rev != 0) DriveFwdTlsHandshake(now_ms);
        return peer_rev != 0;
      case kStateFwdAuthSend:
        if (peer_rev != 0) DriveFwdAuthSend(now_ms);
        return peer_rev != 0;
      case kStateFwdAuthWait:
        if (peer_rev != 0) DriveFwdAuthWait(now_ms);
        return peer_rev != 0;
      case kStateFallbackConnect:
        if (peer_rev != 0) DriveFallbackConnect();
        return peer_rev != 0;
      case kStatePassthrough:
      case kStateLocalFallback:
        if ((cli_rev & POLLERR) != 0 || (peer_rev & POLLERR) != 0) {
          Close();
          return true;
        }
        DrivePassthrough();
        return true;
      case kStateClosed:
      default:
        return false;
    }
  }

  /// 检查阶段超时并推进已解密挂起数据。
  void Tick(std::uint64_t now_ms) {
    if (state_ == kStateClosed) return;
    if (HasDeadline() && now_ms >= deadline_ms_) {
      if (state_ == kStateInitRead) {
        shared_->fallback_local_count.fetch_add(1, std::memory_order_relaxed);
        StartLocalFallback(now_ms);
      } else if (state_ == kStateFallbackConnect) {
        Close();
      } else {
        FailHubLayer0();
      }
      return;
    }
    if ((state_ == kStatePassthrough || state_ == kStateLocalFallback) &&
        fwd_conn_.Pending() && peer_to_cli_.FreeSpace() > 0u) {
      DrivePassthrough();
    }
  }

  /// 关闭连接并释放套接字与缓冲资源。
  void Close() {
    if (state_ == kStateClosed) return;
    state_ = kStateClosed;
    ClosePeer();
    if (cli_fd_ != net::kInvalidSocket) {
      net::CloseSocket(cli_fd_);
      cli_fd_ = net::kInvalidSocket;
    }
    std::vector<std::uint8_t>().swap(init_buf_);
    std::vector<std::uint8_t>().swap(hmtf_out_);
    cli_to_peer_.Clear();
    peer_to_cli_.Clear();
    shared_->active_conns.fetch_sub(1, std::memory_order_relaxed);
  }

 private:
  RelayConn(const RelayConn&);
  RelayConn& operator=(const RelayConn&);

  static void PushPoll(std::vector<net::PollFd>* pfds, net::Socket fd,
                       short events) {
    if (fd == net::kInvalidSocket || events == 0) return;
    net::PollFd p;
    std::memset(&p, 0, sizeof(p));
    p.fd = fd;
    p.events = events;
    pfds->push_back(p);
  }

  static short LookupRevents(const std::unordered_map<int, short>& ready,
                             net::Socket fd) {
    if (fd == net::kInvalidSocket || ready.empty()) return 0;
    const std::unordered_map<int, short>::const_iterator it =
        ready.find(static_cast<int>(fd));
    return (it != ready.end()) ? it->second : 0;
  }

  void ClosePeer() {
    // 析构/Reset FwdConn 不会关闭底层 fd，需先复位 SSL 再关 fd。
    fwd_conn_.~FwdConn();
    new (&fwd_conn_) FwdConn();
    if (peer_fd_ != net::kInvalidSocket) {
      net::CloseSocket(peer_fd_);
      peer_fd_ = net::kInvalidSocket;
    }
  }

  /// 第 0 层 Hub 失败或拒收：立即断开客户端且绝不回落至 dest。
  void FailHubLayer0() {
    shared_->hub_layer0_drop_count.fetch_add(1, std::memory_order_relaxed);
    Close();
  }

  /// 读取客户端首包并解析 TLS ClientHello（至多 16384B）。
  void DriveInitRead(std::uint64_t now_ms) {
    while (state_ == kStateInitRead && init_buf_.size() < kHmtfMaxClientHello) {
      const std::size_t avail = kHmtfMaxClientHello - init_buf_.size();
      std::uint8_t tmp[4096];
      const std::size_t want = std::min(sizeof(tmp), avail);
      const int n = net::Recv(cli_fd_, tmp, want);
      if (n > 0) {
        init_buf_.insert(init_buf_.end(), tmp, tmp + n);
        TlsClientHelloInfo ch_info;
        const ParseStatus st =
            ParseTlsClientHello(&init_buf_[0], init_buf_.size(), &ch_info);
        if (st == kInvalid) {
          shared_->fallback_local_count.fetch_add(1, std::memory_order_relaxed);
          StartLocalFallback(now_ms);
          return;
        }
        if (st == kComplete) {
          raw_ch_len_ = ch_info.record_len;
          StartHubConnect(now_ms);
          return;
        }
        if (init_buf_.size() >= kHmtfMaxClientHello) {
          shared_->fallback_local_count.fetch_add(1, std::memory_order_relaxed);
          StartLocalFallback(now_ms);
          return;
        }
        continue;
      }
      if (n == 0) {
        cli_eof_ = true;
        if (init_buf_.empty()) {
          Close();
        } else {
          shared_->fallback_local_count.fetch_add(1, std::memory_order_relaxed);
          StartLocalFallback(now_ms);
        }
        return;
      }
      const int err = net::LastSocketError();
      if (net::SocketInterrupted(err)) continue;
      if (net::SocketWouldBlock(err)) return;
      Close();
      return;
    }
  }

  /// 发起到唯一配置 Hub 的非阻塞 TCP 连接。
  void StartHubConnect(std::uint64_t now_ms) {
    const ResolvedAddr& hub = shared_->hub_addr;
    peer_fd_ = net::CreateSocket(hub.family, SOCK_STREAM, 0);
    if (peer_fd_ == net::kInvalidSocket) {
      FailHubLayer0();
      return;
    }
    SetTcpNoDelay(peer_fd_);
    ApplyHubRcvBuf(peer_fd_, shared_->cfg.hub_rcvbuf_bytes);
    const int rc =
        ::connect(peer_fd_, reinterpret_cast<const sockaddr*>(&hub.ss), hub.len);
    if (rc == 0) {
      OnHubConnected(now_ms);
      return;
    }
    const int err = net::LastSocketError();
    if (net::SocketConnectPending(err)) {
      state_ = kStateHubConnect;
      deadline_ms_ = now_ms + kHubHandshakeTimeoutMs;
      return;
    }
    FailHubLayer0();
  }

  void DriveHubConnect(std::uint64_t now_ms) {
    if (!CheckConnectDone(peer_fd_)) {
      FailHubLayer0();
      return;
    }
    OnHubConnected(now_ms);
  }

  /// Hub TCP 建连完成后应用套接字反压参数并启动模式 T1/T2 转发层。
  void OnHubConnected(std::uint64_t now_ms) {
    ApplyHubRcvBuf(peer_fd_, shared_->cfg.hub_rcvbuf_bytes);
    ApplyClientNotSentLowat(cli_fd_, shared_->cfg.client_notsent_lowat);
    if (shared_->cfg.hub_fwd_tls) {
      if (!fwd_conn_.OpenTlsClient(peer_fd_, shared_->fwd_tls_ctx)) {
        FailHubLayer0();
        return;
      }
      state_ = kStateFwdTlsHandshake;
      deadline_ms_ = now_ms + kHubHandshakeTimeoutMs;
      DriveFwdTlsHandshake(now_ms);
      return;
    }
    if (!fwd_conn_.OpenPlain(peer_fd_)) {
      FailHubLayer0();
      return;
    }
    StartFwdAuthSend(now_ms);
  }

  void DriveFwdTlsHandshake(std::uint64_t now_ms) {
    const int rc = fwd_conn_.Handshake();
    if (rc == 1) {
      StartFwdAuthSend(now_ms);
    } else if (rc < 0) {
      FailHubLayer0();
    }
  }

  /// 构造并发送 pcli-tfwd/1 (HMTF) 前导头（含随机 nonce 与 HMAC-SHA256）。
  void StartFwdAuthSend(std::uint64_t now_ms) {
    if (raw_ch_len_ == 0u || raw_ch_len_ > init_buf_.size() ||
        raw_ch_len_ > kHmtfMaxClientHello) {
      FailHubLayer0();
      return;
    }
    HmtfHeader hdr;
    hdr.ver = 1u;
    hdr.flags = 0u;
    hdr.relay_id = shared_->cfg.relay_id;
    hdr.ts_sec = NowWallSec();
    if (RAND_bytes(hdr.nonce, static_cast<int>(sizeof(hdr.nonce))) != 1) {
      FailHubLayer0();
      return;
    }
    hdr.client_af = client_af_;
    std::memcpy(hdr.client_ip, client_ip_, sizeof(hdr.client_ip));
    hdr.client_port = client_port_;
    hdr.client_hello = &init_buf_[0];
    hdr.client_hello_len = static_cast<std::uint16_t>(raw_ch_len_);

    hmtf_out_.clear();
    if (!EncodeHmtf(hdr, shared_->cfg.relay_secret, &hmtf_out_)) {
      FailHubLayer0();
      return;
    }
    hmtf_sent_ = 0u;
    state_ = kStateFwdAuthSend;
    deadline_ms_ = now_ms + kHubHandshakeTimeoutMs;
    DriveFwdAuthSend(now_ms);
  }

  void DriveFwdAuthSend(std::uint64_t now_ms) {
    while (hmtf_sent_ < hmtf_out_.size()) {
      const int n = fwd_conn_.Write(&hmtf_out_[hmtf_sent_],
                                    hmtf_out_.size() - hmtf_sent_);
      if (n > 0) {
        hmtf_sent_ += static_cast<std::size_t>(n);
        continue;
      }
      if (n == -1) return;
      FailHubLayer0();
      return;
    }
    std::vector<std::uint8_t>().swap(hmtf_out_);
    state_ = kStateFwdAuthWait;
    deadline_ms_ = now_ms + kHubHandshakeTimeoutMs;
    DriveFwdAuthWait(now_ms);
  }

  /// 读取 Hub 1 字节应答码：0x01 透传、0x02 本地回落、EOF/错误立即断开。
  void DriveFwdAuthWait(std::uint64_t now_ms) {
    std::uint8_t reply = 0u;
    const int n = fwd_conn_.Read(&reply, 1u);
    if (n == -1) return;
    if (n != 1) {
      FailHubLayer0();
      return;
    }
    if (reply == kHmtfAccept) {
      shared_->accepted_count.fetch_add(1, std::memory_order_relaxed);
      if (init_buf_.size() > raw_ch_len_) {
        cli_to_peer_.Append(&init_buf_[raw_ch_len_],
                            init_buf_.size() - raw_ch_len_);
      }
      std::vector<std::uint8_t>().swap(init_buf_);
      raw_ch_len_ = 0u;
      state_ = kStatePassthrough;
      DrivePassthrough();
      return;
    }
    if (reply == kHmtfFallback) {
      shared_->fallback_hub_count.fetch_add(1, std::memory_order_relaxed);
      ClosePeer();
      StartLocalFallback(now_ms);
      return;
    }
    FailHubLayer0();
  }

  /// 启动本地固定回落（仅拨号配置写死的 fallback_host:fallback_port，严禁按 SNI 拨号）。
  void StartLocalFallback(std::uint64_t now_ms) {
    ClosePeer();
    if (!init_buf_.empty()) {
      cli_to_peer_.Append(&init_buf_[0], init_buf_.size());
      std::vector<std::uint8_t>().swap(init_buf_);
    }
    raw_ch_len_ = 0u;
    const ResolvedAddr& dst = shared_->fallback_addr;
    peer_fd_ = net::CreateSocket(dst.family, SOCK_STREAM, 0);
    if (peer_fd_ == net::kInvalidSocket) {
      Close();
      return;
    }
    SetTcpNoDelay(peer_fd_);
    const int rc =
        ::connect(peer_fd_, reinterpret_cast<const sockaddr*>(&dst.ss), dst.len);
    if (rc == 0) {
      OnFallbackConnected();
      return;
    }
    const int err = net::LastSocketError();
    if (net::SocketConnectPending(err)) {
      state_ = kStateFallbackConnect;
      deadline_ms_ = now_ms + kFallbackConnectTimeoutMs;
      return;
    }
    Close();
  }

  void DriveFallbackConnect() {
    if (!CheckConnectDone(peer_fd_)) {
      Close();
      return;
    }
    OnFallbackConnected();
  }

  void OnFallbackConnected() {
    if (!fwd_conn_.OpenPlain(peer_fd_)) {
      Close();
      return;
    }
    state_ = kStateLocalFallback;
    DrivePassthrough();
  }

  /// 将 cli_to_peer_ 写入对端（Hub 或固定 dest），返回 false 表示发生致命错误已关闭。
  bool FlushCliToPeer(bool* progressed) {
    while (!cli_to_peer_.Empty()) {
      const int n = fwd_conn_.Write(cli_to_peer_.Data(), cli_to_peer_.Size());
      if (n > 0) {
        cli_to_peer_.Consume(static_cast<std::size_t>(n));
        *progressed = true;
        continue;
      }
      if (n == -1) break;
      Close();
      return false;
    }
    if (cli_eof_ && cli_to_peer_.Empty() && !peer_shut_wr_) {
      fwd_conn_.Shutdown();
      if (!fwd_conn_.WantWrite()) {
        peer_shut_wr_ = true;
      }
    }
    return true;
  }

  /// 将 peer_to_cli_ 写入客户端，返回 false 表示发生致命错误已关闭。
  bool FlushPeerToCli(bool* progressed) {
    while (!peer_to_cli_.Empty()) {
      const int n = net::Send(cli_fd_, peer_to_cli_.Data(), peer_to_cli_.Size());
      if (n > 0) {
        peer_to_cli_.Consume(static_cast<std::size_t>(n));
        *progressed = true;
        continue;
      }
      if (n == 0) break;
      const int err = net::LastSocketError();
      if (net::SocketInterrupted(err)) continue;
      if (net::SocketWouldBlock(err)) break;
      Close();
      return false;
    }
    if (peer_eof_ && peer_to_cli_.Empty() && !cli_shut_wr_) {
      (void)net::ShutdownWrite(cli_fd_);
      cli_shut_wr_ = true;
    }
    return true;
  }

  /// 在有剩余缓冲额度时从客户端非阻塞读入。
  bool ReadFromCli(bool* progressed) {
    if (cli_eof_ || cli_to_peer_.FreeSpace() == 0u) return true;
    std::uint8_t scratch[kScratchSize];
    while (!cli_eof_ && cli_to_peer_.FreeSpace() > 0u) {
      const std::size_t want = std::min(sizeof(scratch), cli_to_peer_.FreeSpace());
      const int n = net::Recv(cli_fd_, scratch, want);
      if (n > 0) {
        cli_to_peer_.Append(scratch, static_cast<std::size_t>(n));
        *progressed = true;
        continue;
      }
      if (n == 0) {
        cli_eof_ = true;
        *progressed = true;
        break;
      }
      const int err = net::LastSocketError();
      if (net::SocketInterrupted(err)) continue;
      if (net::SocketWouldBlock(err)) break;
      Close();
      return false;
    }
    return true;
  }

  /// 在有剩余缓冲额度时从对端（Hub 或固定 dest）非阻塞读入，严格保持有界反压。
  bool ReadFromPeer(bool* progressed) {
    if (peer_eof_ || peer_to_cli_.FreeSpace() == 0u) return true;
    std::uint8_t scratch[kScratchSize];
    while (!peer_eof_ && peer_to_cli_.FreeSpace() > 0u) {
      const std::size_t want = std::min(sizeof(scratch), peer_to_cli_.FreeSpace());
      const int n = fwd_conn_.Read(scratch, want);
      if (n > 0) {
        peer_to_cli_.Append(scratch, static_cast<std::size_t>(n));
        *progressed = true;
        continue;
      }
      if (n == 0) {
        peer_eof_ = true;
        *progressed = true;
        break;
      }
      if (n == -1) break;
      Close();
      return false;
    }
    return true;
  }

  /// 双向有界透传驱动（零解密，严格以 copy_buf_bytes 反压）。
  void DrivePassthrough() {
    for (int round = 0; round < kMaxCopyRounds && state_ != kStateClosed; ++round) {
      bool progressed = false;
      if (!FlushCliToPeer(&progressed)) return;
      if (!FlushPeerToCli(&progressed)) return;
      if (!ReadFromCli(&progressed)) return;
      if (!ReadFromPeer(&progressed)) return;
      if (!FlushCliToPeer(&progressed)) return;
      if (!FlushPeerToCli(&progressed)) return;
      if (cli_shut_wr_ && peer_shut_wr_) {
        Close();
        return;
      }
      if (!progressed) break;
    }
  }

  SharedCtx* shared_;
  ConnState state_;
  net::Socket cli_fd_;
  net::Socket peer_fd_;
  FwdConn fwd_conn_;

  std::uint8_t client_af_;
  std::uint8_t client_ip_[16];
  std::uint16_t client_port_;

  std::vector<std::uint8_t> init_buf_;
  std::size_t raw_ch_len_;
  std::vector<std::uint8_t> hmtf_out_;
  std::size_t hmtf_sent_;
  std::uint64_t deadline_ms_;

  BoundedBuf cli_to_peer_;
  BoundedBuf peer_to_cli_;
  bool cli_eof_;
  bool peer_eof_;
  bool cli_shut_wr_;
  bool peer_shut_wr_;
};

/// 单个事件循环 Worker（单线程独占驱动其 listen_fd_ 与全部所属连接）。
class RelayWorker {
 public:
  explicit RelayWorker(SharedCtx* shared)
      : shared_(shared), listen_fd_(net::kInvalidSocket) {}

  ~RelayWorker() {
    CloseAllConns();
    CloseListener();
  }

  void SetListener(net::Socket fd) {
    CloseListener();
    listen_fd_ = fd;
  }

  bool OpenWake() { return wake_.Open(); }
  void NotifyWake() { (void)wake_.Notify(); }

  void CloseListener() {
    if (listen_fd_ != net::kInvalidSocket) {
      net::CloseSocket(listen_fd_);
      listen_fd_ = net::kInvalidSocket;
    }
  }

  void CloseAllConns() {
    for (std::size_t i = 0; i < conns_.size(); ++i) {
      conns_[i]->Close();
    }
    conns_.clear();
  }

  void AppendPoll(std::vector<net::PollFd>* pfds) const {
    if (pfds == NULL) return;
    if (listen_fd_ != net::kInvalidSocket) {
      net::PollFd p;
      std::memset(&p, 0, sizeof(p));
      p.fd = listen_fd_;
      p.events = POLLIN;
      pfds->push_back(p);
    }
    for (std::size_t i = 0; i < conns_.size(); ++i) {
      conns_[i]->AppendPoll(pfds);
    }
  }

  bool Poll(const std::vector<net::PollFd>& pfds) {
    ready_map_.clear();
    for (std::size_t i = 0; i < pfds.size(); ++i) {
      if (pfds[i].fd != net::kInvalidSocket && pfds[i].revents != 0) {
        ready_map_[static_cast<int>(pfds[i].fd)] = pfds[i].revents;
      }
    }
    const std::uint64_t now_ms = NowMs();
    bool acted = false;

    if (listen_fd_ != net::kInvalidSocket) {
      const std::unordered_map<int, short>::const_iterator it =
          ready_map_.find(static_cast<int>(listen_fd_));
      if (it != ready_map_.end() && (it->second & POLLIN) != 0) {
        if (AcceptBurst(now_ms) > 0) acted = true;
      }
    }

    for (std::size_t i = 0; i < conns_.size(); ++i) {
      if (conns_[i]->HandlePoll(ready_map_, now_ms)) {
        acted = true;
      }
    }
    SweepClosed();
    return acted;
  }

  void Tick() {
    const std::uint64_t now_ms = NowMs();
    for (std::size_t i = 0; i < conns_.size(); ++i) {
      conns_[i]->Tick(now_ms);
    }
    SweepClosed();
  }

  int NextWaitMs() const {
    int wait_ms = 50;
    if (conns_.empty()) return wait_ms;
    const std::uint64_t now_ms = NowMs();
    for (std::size_t i = 0; i < conns_.size(); ++i) {
      if (conns_[i]->HasPendingData()) return 0;
      if (!conns_[i]->HasDeadline()) continue;
      const std::uint64_t dl = conns_[i]->DeadlineMs();
      if (dl <= now_ms) return 1;
      const std::uint64_t diff = dl - now_ms;
      if (diff < static_cast<std::uint64_t>(wait_ms)) {
        wait_ms = static_cast<int>(diff);
      }
    }
    return wait_ms < 1 ? 1 : wait_ms;
  }

  /// 独立线程 poll 循环，直至 stop 置位。
  void RunLoop(const std::atomic<bool>& stop_flag) {
    std::vector<net::PollFd> pfds;
    while (!stop_flag.load(std::memory_order_acquire)) {
      pfds.clear();
      const net::Socket wfd = wake_.Fd();
      if (wfd != net::kInvalidSocket) {
        net::PollFd wp;
        std::memset(&wp, 0, sizeof(wp));
        wp.fd = wfd;
        wp.events = POLLIN;
        pfds.push_back(wp);
      }
      AppendPoll(&pfds);
      const int wait_ms = NextWaitMs();
      const int rc =
          net::Poll(pfds.empty() ? NULL : &pfds[0], pfds.size(), wait_ms);
      if (stop_flag.load(std::memory_order_acquire)) break;
      if (rc > 0) {
        if (wfd != net::kInvalidSocket && !pfds.empty() &&
            (pfds[0].revents & POLLIN) != 0) {
          wake_.Drain();
        }
        Poll(pfds);
      }
      Tick();
    }
    CloseAllConns();
  }

 private:
  RelayWorker(const RelayWorker&);
  RelayWorker& operator=(const RelayWorker&);

  int AcceptBurst(std::uint64_t now_ms) {
    int accepted = 0;
    for (int i = 0; i < kMaxAcceptBurst; ++i) {
      sockaddr_storage peer;
      std::memset(&peer, 0, sizeof(peer));
      net::SockLen plen = static_cast<net::SockLen>(sizeof(peer));
      const net::Socket cfd =
          net::AcceptSocket(listen_fd_, reinterpret_cast<sockaddr*>(&peer), &plen);
      if (cfd == net::kInvalidSocket) {
        const int err = net::LastSocketError();
        if (net::SocketInterrupted(err)) continue;
        break;
      }
      SetTcpNoDelay(cfd);
      conns_.push_back(
          std::unique_ptr<RelayConn>(new RelayConn(shared_, cfd, peer, now_ms)));
      ++accepted;
    }
    return accepted;
  }

  void SweepClosed() {
    std::size_t dst = 0u;
    for (std::size_t i = 0; i < conns_.size(); ++i) {
      if (!conns_[i]->IsClosed()) {
        if (dst != i) conns_[dst] = std::move(conns_[i]);
        ++dst;
      }
    }
    conns_.resize(dst);
  }

  SharedCtx* shared_;
  net::Socket listen_fd_;
  net::SocketWake wake_;
  std::vector<std::unique_ptr<RelayConn> > conns_;
  std::unordered_map<int, short> ready_map_;
};

/// 校验并归一化 TcpRelayCfg 配置项（严禁记录任何密钥）。
bool ValidateAndNormalizeCfg(const TcpRelayCfg& in, TcpRelayCfg* out) {
  if (out == NULL) return false;
  if (in.hub_ip.empty() || in.hub_port == 0u || in.relay_secret.empty() ||
      in.relay_id == 0u || in.fallback_host.empty() || in.fallback_port == 0u) {
    return false;
  }
  TcpRelayCfg cfg = in;
  if (cfg.listen_ip.empty()) cfg.listen_ip = "0.0.0.0";
  if (cfg.copy_buf_bytes == 0u) {
    cfg.copy_buf_bytes = 65536u;
  } else if (cfg.copy_buf_bytes < kHmtfMaxClientHello) {
    cfg.copy_buf_bytes = kHmtfMaxClientHello;
  } else if (cfg.copy_buf_bytes > 65536u) {
    cfg.copy_buf_bytes = 65536u;
  }
  if (cfg.hub_rcvbuf_bytes <= 0) cfg.hub_rcvbuf_bytes = 262144;
  if (cfg.client_notsent_lowat <= 0) cfg.client_notsent_lowat = 131072;
  if (cfg.first_pkt_timeout_ms <= 0) cfg.first_pkt_timeout_ms = 5000;
  if (cfg.workers < 1) cfg.workers = 1;
  if (cfg.workers > 16) cfg.workers = 16;
  *out = cfg;
  return true;
}

}  // namespace

/// TcpRelay 内部实现结构体。
struct TcpRelay::Impl {
  SharedCtx shared;
  std::unique_ptr<RelayWorker> primary;
  std::vector<std::unique_ptr<RelayWorker> > extra_workers;
  std::uint16_t listen_port;
  bool started;
  std::atomic<bool> running;
  std::atomic<bool> stop_requested;
  std::mutex lifecycle_mu;
  std::mutex wake_mu;

  Impl()
      : listen_port(0),
        started(false),
        running(false),
        stop_requested(false) {}

  ~Impl() {
    Stop();
    primary.reset();
    extra_workers.clear();
  }

  bool Start(const TcpRelayCfg& raw_cfg) {
    std::lock_guard<std::mutex> lock(lifecycle_mu);
    if (started) return false;

    TcpRelayCfg cfg;
    if (!ValidateAndNormalizeCfg(raw_cfg, &cfg)) {
      PCLI_LOG_WARN << "tcpmesh relay: invalid configuration";
      return false;
    }
    if (cfg.hub_fwd_tls && !shared.fwd_tls_ctx.InitWithPin(cfg.hub_fwd_tls_pin_hex)) {
      PCLI_LOG_WARN << "tcpmesh relay: invalid hub_fwd_tls pin";
      return false;
    }
    if (!ResolveEndpoint(cfg.hub_ip, cfg.hub_port, false, &shared.hub_addr)) {
      PCLI_LOG_WARN << "tcpmesh relay: failed to resolve hub " << cfg.hub_ip;
      return false;
    }
    if (!ResolveEndpoint(cfg.fallback_host, cfg.fallback_port, false,
                         &shared.fallback_addr)) {
      PCLI_LOG_WARN << "tcpmesh relay: failed to resolve fallback "
                    << cfg.fallback_host;
      return false;
    }
    if (!ResolveEndpoint(cfg.listen_ip, cfg.listen_port, true,
                         &shared.listen_addr)) {
      PCLI_LOG_WARN << "tcpmesh relay: failed to resolve listen " << cfg.listen_ip;
      return false;
    }

    std::uint16_t bound_port = 0u;
    const net::Socket lfd =
        CreateListenSocket(shared.listen_addr, true, &bound_port);
    if (lfd == net::kInvalidSocket || bound_port == 0u) {
      if (lfd != net::kInvalidSocket) net::CloseSocket(lfd);
      PCLI_LOG_WARN << "tcpmesh relay: failed to bind " << cfg.listen_ip << ":"
                    << cfg.listen_port;
      return false;
    }
    SetResolvedPort(&shared.listen_addr, bound_port);
    shared.cfg = cfg;
    listen_port = bound_port;

    primary.reset(new RelayWorker(&shared));
    primary->SetListener(lfd);
    (void)primary->OpenWake();
    stop_requested.store(false, std::memory_order_release);
    started = true;
    return true;
  }

  bool Run(int workers) {
    {
      std::lock_guard<std::mutex> lock(lifecycle_mu);
      if (!started || running.load(std::memory_order_acquire) ||
          stop_requested.load(std::memory_order_acquire)) {
        return false;
      }
      int want = (workers > 0) ? workers : shared.cfg.workers;
      if (want < 1) want = 1;
      if (want > 16) want = 16;

      std::lock_guard<std::mutex> wlock(wake_mu);
      extra_workers.clear();
      for (int i = 1; i < want; ++i) {
        std::uint16_t extra_port = 0u;
        const net::Socket efd =
            CreateListenSocket(shared.listen_addr, true, &extra_port);
        if (efd == net::kInvalidSocket) break;
        std::unique_ptr<RelayWorker> w(new RelayWorker(&shared));
        w->SetListener(efd);
        (void)w->OpenWake();
        extra_workers.push_back(std::move(w));
      }
      running.store(true, std::memory_order_release);
    }

    std::vector<std::thread> threads;
    threads.reserve(extra_workers.size());
    for (std::size_t i = 0; i < extra_workers.size(); ++i) {
      RelayWorker* w = extra_workers[i].get();
      threads.push_back(std::thread([w, this]() { w->RunLoop(stop_requested); }));
    }
    primary->RunLoop(stop_requested);

    stop_requested.store(true, std::memory_order_release);
    NotifyAllWakes();
    for (std::size_t i = 0; i < threads.size(); ++i) {
      if (threads[i].joinable()) threads[i].join();
    }

    {
      std::lock_guard<std::mutex> lock(lifecycle_mu);
      std::lock_guard<std::mutex> wlock(wake_mu);
      extra_workers.clear();
      running.store(false, std::memory_order_release);
    }
    return true;
  }

  void NotifyAllWakes() {
    std::lock_guard<std::mutex> wlock(wake_mu);
    if (primary) primary->NotifyWake();
    for (std::size_t i = 0; i < extra_workers.size(); ++i) {
      extra_workers[i]->NotifyWake();
    }
  }

  void Stop() {
    stop_requested.store(true, std::memory_order_release);
    NotifyAllWakes();
    if (!running.load(std::memory_order_acquire)) {
      std::lock_guard<std::mutex> lock(lifecycle_mu);
      if (!running.load(std::memory_order_acquire) && primary) {
        primary->CloseAllConns();
        primary->CloseListener();
      }
    }
  }

  RelayStats Stats() const {
    RelayStats s;
    s.accepted_count = shared.accepted_count.load(std::memory_order_relaxed);
    s.fallback_local_count =
        shared.fallback_local_count.load(std::memory_order_relaxed);
    s.fallback_hub_count =
        shared.fallback_hub_count.load(std::memory_order_relaxed);
    s.hub_layer0_drop_count =
        shared.hub_layer0_drop_count.load(std::memory_order_relaxed);
    s.active_conns = shared.active_conns.load(std::memory_order_relaxed);
    return s;
  }
};

TcpRelay::TcpRelay() : impl_(new TcpRelay::Impl()) {}

TcpRelay::~TcpRelay() { delete impl_; }

bool TcpRelay::Start(const TcpRelayCfg& cfg) { return impl_->Start(cfg); }

bool TcpRelay::Run(int workers) { return impl_->Run(workers); }

void TcpRelay::Stop() { impl_->Stop(); }

void TcpRelay::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (impl_->started && impl_->primary) {
    impl_->primary->AppendPoll(pfds);
  }
}

bool TcpRelay::Poll(const std::vector<net::PollFd>& pfds) {
  if (!impl_->started || !impl_->primary) return false;
  return impl_->primary->Poll(pfds);
}

void TcpRelay::Tick() {
  if (impl_->started && impl_->primary) {
    impl_->primary->Tick();
  }
}

int TcpRelay::NextWaitMs() const {
  if (!impl_->started || !impl_->primary ||
      impl_->stop_requested.load(std::memory_order_acquire)) {
    return 1000;
  }
  return impl_->primary->NextWaitMs();
}

std::uint16_t TcpRelay::ListenPort() const { return impl_->listen_port; }

RelayStats TcpRelay::Stats() const { return impl_->Stats(); }

}  // namespace tcpmesh
}  // namespace pcli
