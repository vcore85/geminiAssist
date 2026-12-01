#include "pcli/net/tcpmesh.hpp"

#include "net/reality_server.hpp"
#include "net/tcpmesh_engine.hpp"
#include "net/tcpmesh_fwd.hpp"
#include "net/tcpmesh_wire.hpp"
#include "pcli/json.hpp"
#include "pcli/log.hpp"
#include "pcli/net/reality.hpp"

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/eventfd.h>
#endif
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <map>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcli {
namespace tcpmesh {

#if !defined(_WIN32)

namespace {

const std::size_t kMaxHmtfReadBuf = 65536u;
const std::size_t kT2BridgeCap = 65536u;
const std::size_t kSubflowTxHighWater = 131072u;
const std::size_t kTargetIoChunk = 65536u;
const std::size_t kMaxUdpSlotsPerSession = 256u;
const std::size_t kMaxRetiredSessions = 65536u;
const std::uint64_t kHandshakeTimeoutUs = 5000000ull;
const std::uint64_t kConnectTimeoutUs = 15000000ull;
const std::uint64_t kUdpIdleTimeoutUs = 60000000ull;
const std::uint64_t kRetiredSessionTtlUs = 60000000ull;

std::atomic<int> g_tcphub_sig_wake_fd(-1);
volatile sig_atomic_t g_tcphub_sig_stop = 0;

void OnTcpHubSignal(int) {
  g_tcphub_sig_stop = 1;
  const int fd = g_tcphub_sig_wake_fd.load(std::memory_order_relaxed);
  if (fd >= 0) {
    const std::uint64_t one = 1;
    const ssize_t ignored = ::write(fd, &one, sizeof(one));
    (void)ignored;
  }
}

/// 单调时钟微秒时间戳。
std::uint64_t NowUs() {
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec) / 1000ull;
}

/// 系统墙钟 Unix 秒时间戳。
std::uint64_t NowRealSec() {
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_REALTIME, &ts);
  return ts.tv_sec > 0 ? static_cast<std::uint64_t>(ts.tv_sec) : 0ull;
}

/// 确定性 64 位哈希（SplitMix64），用于 `Hash64(session_id) % W` 单所有者路由。
std::uint64_t Hash64(std::uint64_t x) {
  x += 0x9e3779b97f4a7c15ull;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
  return x ^ (x >> 31);
}

/// 常量时间安全清零敏感内存。
void ClearBytes(void* ptr, std::size_t n) {
  volatile std::uint8_t* p = static_cast<volatile std::uint8_t*>(ptr);
  for (std::size_t i = 0; i < n; ++i) {
    p[i] = 0;
  }
}

/// 常量时间比较两个字符串（用于凭据隔离校验）。
bool ConstTimeStrEq(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) {
    return false;
  }
  std::uint8_t diff = 0;
  for (std::size_t i = 0; i < a.size(); ++i) {
    diff = static_cast<std::uint8_t>(
        diff | (static_cast<std::uint8_t>(a[i]) ^ static_cast<std::uint8_t>(b[i])));
  }
  return diff == 0;
}

bool IsAllZeroKey(const std::uint8_t key[32]) {
  std::uint8_t acc = 0;
  for (std::size_t i = 0; i < 32; ++i) {
    acc = static_cast<std::uint8_t>(acc | key[i]);
  }
  return acc == 0;
}

bool IsWouldBlock() {
  const int err = net::LastSocketError();
  return net::SocketWouldBlock(err) || net::SocketInterrupted(err);
}

bool SetNonBlockAndCloexec(int fd) {
  if (fd < 0) {
    return false;
  }
  const int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
    return false;
  }
  const int fdfl = ::fcntl(fd, F_GETFD, 0);
  if (fdfl < 0 || ::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) != 0) {
    return false;
  }
  return true;
}

void SetTcpNoDelay(net::Socket fd) {
  const int one = 1;
  (void)net::SetSocketOption(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

/// 通过 SO_LINGER {1, 0} 向对端显式发送 TCP RST 并关闭套接字（禁止伪造干净 EOF）。
void ResetSocketRst(net::Socket fd) {
  if (fd == net::kInvalidSocket) {
    return;
  }
  struct linger lg;
  lg.l_onoff = 1;
  lg.l_linger = 0;
  (void)net::SetSocketOption(fd, SOL_SOCKET, SO_LINGER, &lg,
                             static_cast<net::SockLen>(sizeof(lg)));
  net::CloseSocket(fd);
}

/// 从 sockaddr 提取标准化 IP 文本（IPv4-mapped IPv6 自动还原为 IPv4）。
std::string PeerIpFromSockaddr(const sockaddr_storage& ss) {
  char buf[INET6_ADDRSTRLEN];
  std::memset(buf, 0, sizeof(buf));
  if (ss.ss_family == AF_INET) {
    const sockaddr_in* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
    if (::inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf)) != NULL) {
      return std::string(buf);
    }
    return std::string();
  }
  if (ss.ss_family == AF_INET6) {
    const sockaddr_in6* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
      in_addr v4;
      std::memcpy(&v4.s_addr, s6->sin6_addr.s6_addr + 12, 4);
      if (::inet_ntop(AF_INET, &v4, buf, sizeof(buf)) != NULL) {
        return std::string(buf);
      }
      return std::string();
    }
    if (::inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf)) != NULL) {
      return std::string(buf);
    }
  }
  return std::string();
}

/// 解析 "IP:PORT" 或 "[IPv6]:PORT" 或 "host:PORT"。
bool SplitHostPort(const std::string& text, bool allow_zero_port,
                   std::string* host_out, std::uint16_t* port_out) {
  if (text.empty() || host_out == NULL || port_out == NULL) {
    return false;
  }
  std::string host;
  std::string port_str;
  if (text[0] == '[') {
    const std::size_t rb = text.find(']');
    if (rb == std::string::npos || rb + 2 > text.size() || text[rb + 1] != ':') {
      return false;
    }
    host = text.substr(1, rb - 1);
    port_str = text.substr(rb + 2);
  } else {
    const std::size_t colon = text.rfind(':');
    if (colon == std::string::npos || text.find(':') != colon) {
      return false;
    }
    host = text.substr(0, colon);
    port_str = text.substr(colon + 1);
  }
  if (host.empty() || port_str.empty() || port_str.size() > 5) {
    return false;
  }
  unsigned long val = 0;
  for (std::size_t i = 0; i < port_str.size(); ++i) {
    if (port_str[i] < '0' || port_str[i] > '9') {
      return false;
    }
    val = val * 10ul + static_cast<unsigned long>(port_str[i] - '0');
  }
  if (val > 65535ul || (!allow_zero_port && val == 0ul)) {
    return false;
  }
  *host_out = host;
  *port_out = static_cast<std::uint16_t>(val);
  return true;
}

bool ParseJsonInt(const json::Json& j, std::int64_t* out) {
  if (j.type != json::Json::kNumber || j.text.empty() || out == NULL) {
    return false;
  }
  char* endp = NULL;
  errno = 0;
  const long long v = std::strtoll(j.text.c_str(), &endp, 10);
  if (errno != 0 || endp == NULL || *endp != '\0') {
    return false;
  }
  *out = static_cast<std::int64_t>(v);
  return true;
}

/// 跨线程轻量唤醒句柄（Linux 用单 fd eventfd，其他 POSIX 退回 pipe）。
class WakeHandle {
 public:
  WakeHandle() : read_fd_(-1), write_fd_(-1) {}
  ~WakeHandle() { Close(); }

  bool Open() {
    Close();
#if defined(__linux__)
    const int fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (fd < 0) {
      return false;
    }
    read_fd_ = fd;
    write_fd_ = fd;
    return true;
#else
    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0) {
      return false;
    }
    if (!SetNonBlockAndCloexec(fds[0]) || !SetNonBlockAndCloexec(fds[1])) {
      ::close(fds[0]);
      ::close(fds[1]);
      return false;
    }
    read_fd_ = fds[0];
    write_fd_ = fds[1];
    return true;
#endif
  }

  void Close() {
    if (read_fd_ >= 0) {
      ::close(read_fd_);
    }
    if (write_fd_ >= 0 && write_fd_ != read_fd_) {
      ::close(write_fd_);
    }
    read_fd_ = -1;
    write_fd_ = -1;
  }

  int ReadFd() const { return read_fd_; }
  int WriteFd() const { return write_fd_; }

  void Notify() const {
    if (write_fd_ < 0) {
      return;
    }
    const std::uint64_t one = 1;
    const ssize_t ignored = ::write(write_fd_, &one, sizeof(one));
    (void)ignored;
  }

  void Drain() const {
    if (read_fd_ < 0) {
      return;
    }
    std::uint8_t buf[64];
    while (::read(read_fd_, buf, sizeof(buf)) > 0) {
    }
  }

 private:
  WakeHandle(const WakeHandle&);
  WakeHandle& operator=(const WakeHandle&);
  int read_fd_;
  int write_fd_;
};

/// 根据 Hub 配置构造 SessionEngine 双向内存预算。
MemoryBudget BuildHubMemoryBudget(const TcpHubCfg& cfg) {
  const bool is_cpe = (cfg.session_mem_mb > 0 && cfg.session_mem_mb <= 16);
  MemoryBudget b = is_cpe ? MemoryBudget::CpeDefault() : MemoryBudget::RouterDefault();
  if (cfg.stream_win_mb > 0) {
    b.l1_rx_max = static_cast<std::size_t>(cfg.stream_win_mb) * 1024u * 1024u;
  }
  if (cfg.session_mem_mb > 0) {
    const std::size_t total = static_cast<std::size_t>(cfg.session_mem_mb) * 1024u * 1024u;
    b.l2_rx_cap = (total * 3u) / 4u;
    b.l2_tx_cap = total - b.l2_rx_cap;
  }
  if (cfg.l1_tx_kb > 0) {
    b.l1_tx_max = cfg.l1_tx_kb * 1024u;
  }
  if (b.l1_rx_max > b.l2_rx_cap) {
    b.l1_rx_max = b.l2_rx_cap;
  }
  if (b.l1_rx_init > b.l1_rx_max) {
    b.l1_rx_init = b.l1_rx_max;
  }
  if (b.l1_rx_floor > b.l1_rx_init) {
    b.l1_rx_floor = b.l1_rx_init;
  }
  if (b.l1_tx_max > b.l2_tx_cap) {
    b.l1_tx_max = b.l2_tx_cap;
  }
  if (b.l3_rx_cap < b.l2_rx_cap) {
    b.l3_rx_cap = b.l2_rx_cap;
  }
  if (b.l3_tx_cap < b.l2_tx_cap) {
    b.l3_tx_cap = b.l2_tx_cap;
  }
  if (cfg.max_streams > 0) {
    b.max_streams = cfg.max_streams;
  }
  return b;
}

/// 统一承载一条来自 Relay 的子流传输（兼容模式 T1 直通 fd 与模式 T2 socketpair 桥接）。
struct SubflowTransport {
  net::Socket net_fd;
  FwdConn fwd_conn;
  bool is_t2;
  net::Socket sp_tls;
  net::Socket sp_bridge;
  reality::ServerConn reality_srv;
  std::vector<std::uint8_t> fwd_to_sp;
  std::size_t fwd_to_sp_off;
  std::vector<std::uint8_t> sp_to_fwd;
  std::size_t sp_to_fwd_off;
  bool t2_eof_from_fwd;
  bool t2_broken;

  SubflowTransport()
      : net_fd(net::kInvalidSocket),
        is_t2(false),
        sp_tls(net::kInvalidSocket),
        sp_bridge(net::kInvalidSocket),
        fwd_to_sp_off(0),
        sp_to_fwd_off(0),
        t2_eof_from_fwd(false),
        t2_broken(false) {}

  ~SubflowTransport() { CloseAll(); }

  void CloseAll() {
    if (sp_tls != net::kInvalidSocket) {
      net::CloseSocket(sp_tls);
      sp_tls = net::kInvalidSocket;
    }
    if (sp_bridge != net::kInvalidSocket) {
      net::CloseSocket(sp_bridge);
      sp_bridge = net::kInvalidSocket;
    }
    if (net_fd != net::kInvalidSocket) {
      net::CloseSocket(net_fd);
      net_fd = net::kInvalidSocket;
    }
  }

  /// 初始化模式 T2 本地桥接 socketpair（sp_tls 交给 reality_srv，sp_bridge 与 fwd_conn 泵送）。
  bool OpenT2SocketPair() {
    int sp[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
      return false;
    }
    if (!SetNonBlockAndCloexec(sp[0]) || !SetNonBlockAndCloexec(sp[1])) {
      ::close(sp[0]);
      ::close(sp[1]);
      return false;
    }
    const int buf_sz = 65536;
    (void)::setsockopt(sp[0], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    (void)::setsockopt(sp[0], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    (void)::setsockopt(sp[1], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    (void)::setsockopt(sp[1], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    sp_tls = sp[0];
    sp_bridge = sp[1];
    return true;
  }

  /// 非阻塞泵送模式 T2 双向字节流（FwdConn <-> sp_bridge）。返回 false 表示底层已断。
  bool PumpT2Bridge() {
    if (!is_t2 || sp_bridge == net::kInvalidSocket) {
      return true;
    }
    // 1. FwdConn -> fwd_to_sp -> sp_bridge
    for (int round = 0; round < 8; ++round) {
      if (fwd_to_sp_off < fwd_to_sp.size()) {
        const int n = net::Send(sp_bridge, &fwd_to_sp[fwd_to_sp_off],
                                fwd_to_sp.size() - fwd_to_sp_off);
        if (n > 0) {
          fwd_to_sp_off += static_cast<std::size_t>(n);
          if (fwd_to_sp_off == fwd_to_sp.size()) {
            fwd_to_sp.clear();
            fwd_to_sp_off = 0;
          }
        } else if (n < 0 && IsWouldBlock()) {
          break;
        } else {
          t2_broken = true;
          return false;
        }
      }
      if (fwd_to_sp_off < fwd_to_sp.size() || t2_eof_from_fwd) {
        break;
      }
      const std::size_t space = kT2BridgeCap - (fwd_to_sp.size() - fwd_to_sp_off);
      if (space == 0) {
        break;
      }
      std::uint8_t tmp[16384];
      const std::size_t want = space < sizeof(tmp) ? space : sizeof(tmp);
      const int r = fwd_conn.Read(tmp, want);
      if (r > 0) {
        fwd_to_sp.insert(fwd_to_sp.end(), tmp, tmp + r);
      } else if (r == 0) {
        t2_eof_from_fwd = true;
        (void)net::ShutdownWrite(sp_bridge);
        break;
      } else if (r == -1) {
        break;
      } else {
        t2_broken = true;
        return false;
      }
    }
    // 2. sp_bridge -> sp_to_fwd -> FwdConn
    for (int round = 0; round < 8; ++round) {
      if (sp_to_fwd_off < sp_to_fwd.size()) {
        const int w = fwd_conn.Write(&sp_to_fwd[sp_to_fwd_off],
                                     sp_to_fwd.size() - sp_to_fwd_off);
        if (w > 0) {
          sp_to_fwd_off += static_cast<std::size_t>(w);
          if (sp_to_fwd_off == sp_to_fwd.size()) {
            sp_to_fwd.clear();
            sp_to_fwd_off = 0;
          }
        } else if (w == -1) {
          break;
        } else {
          t2_broken = true;
          return false;
        }
      }
      if (sp_to_fwd_off < sp_to_fwd.size()) {
        break;
      }
      std::uint8_t tmp[16384];
      const int r = net::Recv(sp_bridge, tmp, sizeof(tmp));
      if (r > 0) {
        sp_to_fwd.insert(sp_to_fwd.end(), tmp, tmp + r);
      } else if (r == 0) {
        break;
      } else if (r < 0 && IsWouldBlock()) {
        break;
      } else {
        t2_broken = true;
        return false;
      }
    }
    return !t2_broken;
  }

  /// 发送标准 TLS close_notify（模式 T2 同步刷过外层转发 TLS），然后关闭所有 fd。
  void CloseWithNotify() {
    reality_srv.Shutdown();
    if (is_t2) {
      (void)PumpT2Bridge();
      fwd_conn.Shutdown();
    }
    CloseAll();
  }

  bool WriteCongested() const {
    return is_t2 && (sp_to_fwd_off < sp_to_fwd.size());
  }

  void AppendPollFds(std::vector<net::PollFd>* pfds, bool want_tx) const {
    if (!is_t2) {
      if (net_fd == net::kInvalidSocket) {
        return;
      }
      net::PollFd p;
      p.fd = net_fd;
      p.events = POLLIN;
      if (want_tx || reality_srv.WantWrite()) {
        p.events = static_cast<short>(p.events | POLLOUT);
      }
      p.revents = 0;
      pfds->push_back(p);
      return;
    }
    if (net_fd != net::kInvalidSocket) {
      net::PollFd p;
      p.fd = net_fd;
      p.events = 0;
      if (!t2_eof_from_fwd && fwd_to_sp_off == fwd_to_sp.size()) {
        p.events = static_cast<short>(p.events | POLLIN);
      }
      if (sp_to_fwd_off < sp_to_fwd.size() || fwd_conn.WantWrite()) {
        p.events = static_cast<short>(p.events | POLLOUT);
      }
      p.revents = 0;
      if (p.events != 0) {
        pfds->push_back(p);
      }
    }
    if (sp_bridge != net::kInvalidSocket) {
      net::PollFd p;
      p.fd = sp_bridge;
      p.events = 0;
      if (sp_to_fwd_off == sp_to_fwd.size()) {
        p.events = static_cast<short>(p.events | POLLIN);
      }
      if (fwd_to_sp_off < fwd_to_sp.size()) {
        p.events = static_cast<short>(p.events | POLLOUT);
      }
      p.revents = 0;
      if (p.events != 0) {
        pfds->push_back(p);
      }
    }
    if (sp_tls != net::kInvalidSocket) {
      net::PollFd p;
      p.fd = sp_tls;
      p.events = POLLIN;
      if (want_tx || reality_srv.WantWrite()) {
        p.events = static_cast<short>(p.events | POLLOUT);
      }
      p.revents = 0;
      pfds->push_back(p);
    }
  }
};

/// 跨线程移交项：认证完毕的合法子流转交唯一 owner_worker。
struct HandoffItem {
  SubflowTransport* transport;
  SubflowBindFrame bind_frame;
  std::vector<std::uint8_t> leftover_rx;

  HandoffItem() : transport(NULL) {}
};

/// 经校验并预解析 CIDR 的中继白名单条目。
struct CompiledRelay {
  std::uint16_t relay_id;
  std::vector<CidrRule> cidrs;
  std::string secret;
  std::vector<std::string> allowed_snis;
  std::size_t target_cert_pad_len;

  CompiledRelay() : relay_id(0), target_cert_pad_len(0) {}
};

/// 接入/三层认证阶段的挂起连接。
enum PendingStage {
  kPendingFwdTls = 0,
  kPendingHmtfRead = 1,
  kPendingHmtfReplyFallback = 2,
  kPendingHmtfReplyAccept = 3,
  kPendingRealityHs = 4,
  kPendingUnbound = 5
};

struct PendingConn {
  SubflowTransport* transport;
  PendingStage stage;
  std::string peer_ip;
  std::uint64_t stage_since_us;
  std::vector<std::uint8_t> hmtf_buf;
  std::uint8_t reply_byte;
  std::vector<std::uint8_t> rx_buf;
  bool bind_hdr_ok;
  FrameHeader bind_hdr;

  PendingConn()
      : transport(NULL),
        stage(kPendingHmtfRead),
        stage_since_us(0),
        reply_byte(0),
        bind_hdr_ok(false) {}

  ~PendingConn() { delete transport; }
};

/// Hub 已绑定子流（归属单个 HubSession / owner_worker）。
struct HubSubflow {
  std::uint32_t subflow_id;
  SubflowTransport* transport;
  std::vector<std::uint8_t> rx_buf;
  std::size_t rx_off;
  std::deque<std::vector<std::uint8_t> > ctrl_tx_q;
  std::deque<std::vector<std::uint8_t> > data_tx_q;
  std::vector<std::uint8_t> inflight_buf;
  std::size_t inflight_off;
  bool inflight_is_data;
  std::size_t data_tx_bytes;

  HubSubflow()
      : subflow_id(0),
        transport(NULL),
        rx_off(0),
        inflight_off(0),
        inflight_is_data(false),
        data_tx_bytes(0) {}

  ~HubSubflow() { delete transport; }

  bool HasTxPending() const {
    return inflight_off < inflight_buf.size() || !ctrl_tx_q.empty() || !data_tx_q.empty();
  }

  void EnqueueFrame(std::vector<std::uint8_t>* bytes, bool is_control) {
    if (bytes == NULL || bytes->empty()) {
      return;
    }
    if (is_control) {
      ctrl_tx_q.push_back(std::vector<std::uint8_t>());
      ctrl_tx_q.back().swap(*bytes);
    } else {
      data_tx_bytes += bytes->size();
      data_tx_q.push_back(std::vector<std::uint8_t>());
      data_tx_q.back().swap(*bytes);
    }
  }
};

/// Hub 目标 TCP 出站槽位（每条 stream_id 唯一一个）。
struct TcpTargetSlot {
  net::Socket fd;
  bool connecting;
  bool rd_eof;
  bool wr_shutdown_sent;
  std::uint64_t connect_started_us;
  std::vector<std::uint8_t> wr_buf;
  std::size_t wr_off;

  TcpTargetSlot()
      : fd(net::kInvalidSocket),
        connecting(false),
        rd_eof(false),
        wr_shutdown_sent(false),
        connect_started_us(0),
        wr_off(0) {}

  ~TcpTargetSlot() {
    if (fd != net::kInvalidSocket) {
      net::CloseSocket(fd);
      fd = net::kInvalidSocket;
    }
  }

  void ResetAndClose() {
    if (fd != net::kInvalidSocket) {
      ResetSocketRst(fd);
      fd = net::kInvalidSocket;
    }
  }
};

/// Hub 目标 UDP 会话槽位（按 sid 复用，支持 IPv4 与 IPv6 目标）。
struct UdpTargetSlot {
  net::Socket fd4;
  net::Socket fd6;
  std::uint64_t last_active_us;

  UdpTargetSlot()
      : fd4(net::kInvalidSocket), fd6(net::kInvalidSocket), last_active_us(0) {}

  ~UdpTargetSlot() {
    if (fd4 != net::kInvalidSocket) {
      net::CloseSocket(fd4);
      fd4 = net::kInvalidSocket;
    }
    if (fd6 != net::kInvalidSocket) {
      net::CloseSocket(fd6);
      fd6 = net::kInvalidSocket;
    }
  }
};

/// 单条逻辑会话（严格由唯一 owner_worker 单线程无锁驱动）。
struct HubSession {
  std::uint64_t session_id;
  SessionEngine* engine;
  std::map<std::uint32_t, HubSubflow*> subflows;
  std::map<std::uint32_t, TcpTargetSlot*> tcp_targets;
  std::map<std::uint16_t, UdpTargetSlot*> udp_targets;

  HubSession() : session_id(0), engine(NULL) {}

  ~HubSession() {
    CloseAllTargets(false);
    CloseAllSubflowsWithNotify();
    delete engine;
    engine = NULL;
  }

  void CloseAllTargets(bool rst) {
    for (std::map<std::uint32_t, TcpTargetSlot*>::iterator it = tcp_targets.begin();
         it != tcp_targets.end(); ++it) {
      if (it->second != NULL) {
        if (rst) {
          it->second->ResetAndClose();
        }
        delete it->second;
      }
    }
    tcp_targets.clear();
    for (std::map<std::uint16_t, UdpTargetSlot*>::iterator it = udp_targets.begin();
         it != udp_targets.end(); ++it) {
      delete it->second;
    }
    udp_targets.clear();
  }

  void CloseAllSubflowsWithNotify() {
    for (std::map<std::uint32_t, HubSubflow*>::iterator it = subflows.begin();
         it != subflows.end(); ++it) {
      if (it->second != NULL && it->second->transport != NULL) {
        it->second->transport->CloseWithNotify();
      }
      delete it->second;
    }
    subflows.clear();
  }
};

/// 解析 AddrPort 为 sockaddr_storage（IPv4/IPv6 直接填表，域名调用 getaddrinfo）。
bool ResolveTargetAddr(const AddrPort& target, int socktype,
                       sockaddr_storage* out_addr, socklen_t* out_len, int* out_family) {
  if (out_addr == NULL || out_len == NULL || out_family == NULL || target.port == 0) {
    return false;
  }
  std::memset(out_addr, 0, sizeof(*out_addr));
  if (target.type == kAddrIpv4) {
    sockaddr_in* s4 = reinterpret_cast<sockaddr_in*>(out_addr);
    s4->sin_family = AF_INET;
    std::memcpy(&s4->sin_addr.s_addr, target.ip, 4);
    s4->sin_port = htons(target.port);
    *out_len = sizeof(sockaddr_in);
    *out_family = AF_INET;
    return true;
  }
  if (target.type == kAddrIpv6) {
    sockaddr_in6* s6 = reinterpret_cast<sockaddr_in6*>(out_addr);
    s6->sin6_family = AF_INET6;
    std::memcpy(s6->sin6_addr.s6_addr, target.ip, 16);
    s6->sin6_port = htons(target.port);
    *out_len = sizeof(sockaddr_in6);
    *out_family = AF_INET6;
    return true;
  }
  if (target.type == kAddrDomain && !target.domain.empty()) {
    addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = socktype;
    hints.ai_family = AF_UNSPEC;
    char port_buf[16];
    std::snprintf(port_buf, sizeof(port_buf), "%u", static_cast<unsigned>(target.port));
    addrinfo* res = NULL;
    if (::getaddrinfo(target.domain.c_str(), port_buf, &hints, &res) != 0 || res == NULL) {
      return false;
    }
    const addrinfo* chosen = NULL;
    for (addrinfo* cur = res; cur != NULL; cur = cur->ai_next) {
      if (cur->ai_addrlen > sizeof(*out_addr)) {
        continue;
      }
      if (cur->ai_family == AF_INET) {
        chosen = cur;
        break;
      }
      if (cur->ai_family == AF_INET6 && chosen == NULL) {
        chosen = cur;
      }
    }
    bool found = false;
    if (chosen != NULL) {
      std::memcpy(out_addr, chosen->ai_addr, chosen->ai_addrlen);
      *out_len = static_cast<socklen_t>(chosen->ai_addrlen);
      *out_family = chosen->ai_family;
      found = true;
    }
    ::freeaddrinfo(res);
    return found;
  }
  return false;
}

/// 将 UDP recvfrom 来源 sockaddr 转为 AddrPort。
bool SockaddrToAddrPort(const sockaddr_storage& ss, AddrPort* out) {
  if (out == NULL) {
    return false;
  }
  if (ss.ss_family == AF_INET) {
    const sockaddr_in* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
    out->type = kAddrIpv4;
    std::memset(out->ip, 0, sizeof(out->ip));
    std::memcpy(out->ip, &s4->sin_addr.s_addr, 4);
    out->domain.clear();
    out->port = ntohs(s4->sin_port);
    return true;
  }
  if (ss.ss_family == AF_INET6) {
    const sockaddr_in6* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    out->type = kAddrIpv6;
    std::memcpy(out->ip, s6->sin6_addr.s6_addr, 16);
    out->domain.clear();
    out->port = ntohs(s6->sin6_port);
    return true;
  }
  return false;
}

/// 编码带随机尾部填充的 SUBFLOW_BIND_OK 帧。
bool BuildBindOkFrame(std::uint64_t session_id, std::uint32_t subflow_id,
                      std::uint8_t status, std::uint64_t seed,
                      std::vector<std::uint8_t>* out) {
  SubflowBindOkFrame okf;
  okf.session_id = session_id;
  okf.subflow_id = subflow_id;
  okf.status = status;
  okf.max_chunk = status == 0 ? kMaxChunkSize : 0u;
  const std::uint16_t pad_len =
      static_cast<std::uint16_t>(64u + (Hash64(seed ^ session_id ^ subflow_id) % 837u));
  return EncodeSubflowBindOk(okf, true, pad_len, out);
}

/// 单个确定性所有者分区（对应 `Hash64(session_id) % W` 的唯一 owner_worker）。
class OwnerWorker {
 public:
  OwnerWorker(const TcpHubCfg& cfg, std::atomic<std::uint64_t>* target_dial_counter)
      : cfg_(cfg),
        budget_(BuildHubMemoryBudget(cfg)),
        target_dial_counter_(target_dial_counter),
        active_sessions_(0),
        active_streams_(0),
        stop_(false) {
    (void)wake_.Open();
  }

  ~OwnerWorker() {
    StopAndJoin();
    ClearAll();
  }

  void PushHandoff(HandoffItem* item) {
    if (item == NULL) {
      return;
    }
    {
      std::lock_guard<std::mutex> lk(inbox_mu_);
      inbox_.push_back(item);
    }
    wake_.Notify();
  }

  void Wake() { wake_.Notify(); }

  void StartThread() {
    stop_.store(false, std::memory_order_relaxed);
    thread_ = std::thread(&OwnerWorker::ThreadMain, this);
  }

  void RequestStop() {
    stop_.store(true, std::memory_order_relaxed);
    wake_.Notify();
  }

  void StopAndJoin() {
    RequestStop();
    std::lock_guard<std::mutex> lk(join_mu_);
    if (thread_.joinable()) {
      thread_.join();
    }
  }

  std::uint64_t ActiveSessions() const {
    return active_sessions_.load(std::memory_order_relaxed);
  }

  std::uint64_t ActiveStreams() const {
    return active_streams_.load(std::memory_order_relaxed);
  }

  void AppendPoll(std::vector<net::PollFd>* pfds, bool include_wake) const {
    if (include_wake && wake_.ReadFd() >= 0) {
      net::PollFd p;
      p.fd = wake_.ReadFd();
      p.events = POLLIN;
      p.revents = 0;
      pfds->push_back(p);
    }
    for (std::map<std::uint64_t, HubSession*>::const_iterator sit = sessions_.begin();
         sit != sessions_.end(); ++sit) {
      const HubSession* sess = sit->second;
      for (std::map<std::uint32_t, HubSubflow*>::const_iterator sfit = sess->subflows.begin();
           sfit != sess->subflows.end(); ++sfit) {
        const HubSubflow* sf = sfit->second;
        if (sf->transport != NULL) {
          sf->transport->AppendPollFds(pfds, sf->HasTxPending());
        }
      }
      AppendTargetPollFds(sess, pfds);
    }
  }

  void ProcessEvents(const std::unordered_map<int, short>& revents_map, std::uint64_t now_us) {
    if (wake_.ReadFd() >= 0 && revents_map.find(wake_.ReadFd()) != revents_map.end()) {
      wake_.Drain();
    }
    DrainInbox(now_us);
    std::vector<std::uint64_t> failed_sessions;
    for (std::map<std::uint64_t, HubSession*>::iterator sit = sessions_.begin();
         sit != sessions_.end(); ++sit) {
      HubSession* sess = sit->second;
      ProcessSessionSubflows(sess, revents_map, now_us);
      ProcessSessionTargets(sess, revents_map, now_us);
      DrainEngineOutputs(sess, now_us);
      if (sess->engine->SessionFailed()) {
        failed_sessions.push_back(sit->first);
      }
    }
    RetireSessions(failed_sessions, now_us);
    UpdateStats();
  }

  void Tick(std::uint64_t now_us) {
    DrainInbox(now_us);
    PruneRetired(now_us);
    std::vector<std::uint64_t> failed_sessions;
    for (std::map<std::uint64_t, HubSession*>::iterator sit = sessions_.begin();
         sit != sessions_.end(); ++sit) {
      HubSession* sess = sit->second;
      TickSessionTargets(sess, now_us);
      DrainEngineOutputs(sess, now_us);
      if (sess->engine->SessionFailed()) {
        failed_sessions.push_back(sit->first);
      }
    }
    RetireSessions(failed_sessions, now_us);
    UpdateStats();
  }

  int NextWaitMs(std::uint64_t now_us) const {
    int wait_ms = 50;
    for (std::map<std::uint64_t, HubSession*>::const_iterator sit = sessions_.begin();
         sit != sessions_.end(); ++sit) {
      const HubSession* sess = sit->second;
      for (std::map<std::uint32_t, HubSubflow*>::const_iterator sfit = sess->subflows.begin();
           sfit != sess->subflows.end(); ++sfit) {
        const HubSubflow* sf = sfit->second;
        const SubflowTransport* tr = sf != NULL ? sf->transport : NULL;
        if (tr == NULL) {
          continue;
        }
        if (tr->reality_srv.Pending() || (tr->is_t2 && tr->fwd_conn.Pending())) {
          return 0;
        }
        const bool has_urgent_tx =
            (sf->inflight_off < sf->inflight_buf.size()) || !sf->ctrl_tx_q.empty();
        if (has_urgent_tx && !tr->WriteCongested() && !tr->reality_srv.WantWrite()) {
          return 0;
        }
      }
      const int w = sess->engine->NextWaitMs(now_us);
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
      if (wait_ms == 0) {
        return 0;
      }
    }
    return wait_ms < 0 ? 0 : wait_ms;
  }

 private:
  void ClearAll() {
    {
      std::lock_guard<std::mutex> lk(inbox_mu_);
      for (std::size_t i = 0; i < inbox_.size(); ++i) {
        delete inbox_[i]->transport;
        delete inbox_[i];
      }
      inbox_.clear();
    }
    for (std::map<std::uint64_t, HubSession*>::iterator it = sessions_.begin();
         it != sessions_.end(); ++it) {
      delete it->second;
    }
    sessions_.clear();
    retired_sessions_.clear();
    UpdateStats();
  }

  void ThreadMain() {
    std::vector<net::PollFd> pfds;
    std::unordered_map<int, short> revents_map;
    while (!stop_.load(std::memory_order_relaxed)) {
      const std::uint64_t now_us = NowUs();
      pfds.clear();
      AppendPoll(&pfds, true);
      const int wait_ms = NextWaitMs(now_us);
      const int pr = pfds.empty() ? 0 : net::Poll(&pfds[0], pfds.size(), wait_ms);
      const std::uint64_t after_us = NowUs();
      revents_map.clear();
      if (pr > 0 || wait_ms == 0) {
        if (pr > 0) {
          for (std::size_t i = 0; i < pfds.size(); ++i) {
            if (pfds[i].revents != 0) {
              revents_map[pfds[i].fd] = pfds[i].revents;
            }
          }
        }
        ProcessEvents(revents_map, after_us);
      }
      Tick(after_us);
    }
    ClearAll();
  }

  void AppendTargetPollFds(const HubSession* sess, std::vector<net::PollFd>* pfds) const {
    for (std::map<std::uint32_t, TcpTargetSlot*>::const_iterator it = sess->tcp_targets.begin();
         it != sess->tcp_targets.end(); ++it) {
      const std::uint32_t sid = it->first;
      const TcpTargetSlot* slot = it->second;
      if (slot->fd == net::kInvalidSocket) {
        continue;
      }
      net::PollFd p;
      p.fd = slot->fd;
      p.events = 0;
      if (slot->connecting) {
        p.events = POLLOUT;
      } else {
        if (!slot->rd_eof && sess->engine->StreamTxBudgetAvail(sid) > 0) {
          p.events = static_cast<short>(p.events | POLLIN);
        }
        if (slot->wr_off < slot->wr_buf.size() || sess->engine->StreamRxAvail(sid) > 0) {
          p.events = static_cast<short>(p.events | POLLOUT);
        }
      }
      p.revents = 0;
      if (p.events != 0) {
        pfds->push_back(p);
      }
    }
    for (std::map<std::uint16_t, UdpTargetSlot*>::const_iterator it = sess->udp_targets.begin();
         it != sess->udp_targets.end(); ++it) {
      const UdpTargetSlot* u = it->second;
      if (u->fd4 != net::kInvalidSocket) {
        net::PollFd p;
        p.fd = u->fd4;
        p.events = POLLIN;
        p.revents = 0;
        pfds->push_back(p);
      }
      if (u->fd6 != net::kInvalidSocket) {
        net::PollFd p;
        p.fd = u->fd6;
        p.events = POLLIN;
        p.revents = 0;
        pfds->push_back(p);
      }
    }
  }

  void RejectBoundTransport(SubflowTransport* transport, const SubflowBindFrame& bf,
                            std::uint64_t now_us) {
    if (transport == NULL) {
      return;
    }
    std::vector<std::uint8_t> rej;
    if (BuildBindOkFrame(bf.session_id, bf.subflow_id, 1, now_us, &rej) && !rej.empty()) {
      (void)transport->reality_srv.Write(&rej[0], rej.size());
      if (transport->is_t2) {
        (void)transport->PumpT2Bridge();
      }
    }
    transport->CloseWithNotify();
    delete transport;
  }

  void DrainInbox(std::uint64_t now_us) {
    std::deque<HandoffItem*> batch;
    {
      std::lock_guard<std::mutex> lk(inbox_mu_);
      batch.swap(inbox_);
    }
    for (std::size_t i = 0; i < batch.size(); ++i) {
      HandoffItem* item = batch[i];
      HandleNewSubflow(item, now_us);
      delete item;
    }
  }

  void HandleNewSubflow(HandoffItem* item, std::uint64_t now_us) {
    if (item == NULL || item->transport == NULL) {
      return;
    }
    const SubflowBindFrame& bf = item->bind_frame;
    std::map<std::uint64_t, std::uint64_t>::iterator rit =
        retired_sessions_.find(bf.session_id);
    if (rit != retired_sessions_.end()) {
      if (now_us >= rit->second && now_us - rit->second < kRetiredSessionTtlUs) {
        RejectBoundTransport(item->transport, bf, now_us);
        item->transport = NULL;
        return;
      }
      retired_sessions_.erase(rit);
    }

    HubSession* sess = NULL;
    std::map<std::uint64_t, HubSession*>::iterator sit = sessions_.find(bf.session_id);
    if (sit != sessions_.end()) {
      sess = sit->second;
    } else {
      EngineConfig ecfg;
      ecfg.is_hub = true;
      ecfg.session_id = bf.session_id;
      ecfg.max_chunk = kMaxChunkSize;
      ecfg.grace_timeout_us = cfg_.grace_timeout_ms > 0
                                  ? static_cast<std::uint64_t>(cfg_.grace_timeout_ms) * 1000ull
                                  : 5000000ull;
      ecfg.budget = budget_;
      sess = new (std::nothrow) HubSession();
      if (sess == NULL) {
        RejectBoundTransport(item->transport, bf, now_us);
        item->transport = NULL;
        return;
      }
      sess->session_id = bf.session_id;
      sess->engine = new (std::nothrow) SessionEngine(ecfg);
      if (sess->engine == NULL) {
        delete sess;
        RejectBoundTransport(item->transport, bf, now_us);
        item->transport = NULL;
        return;
      }
      sessions_[bf.session_id] = sess;
    }

    if (sess->subflows.find(bf.subflow_id) != sess->subflows.end() ||
        !sess->engine->AddSubflow(bf.subflow_id, bf.role, bf.relay_group, now_us)) {
      RejectBoundTransport(item->transport, bf, now_us);
      item->transport = NULL;
      return;
    }

    HubSubflow* sf = new (std::nothrow) HubSubflow();
    if (sf == NULL) {
      sess->engine->FailSubflow(bf.subflow_id, now_us);
      RejectBoundTransport(item->transport, bf, now_us);
      item->transport = NULL;
      return;
    }
    sf->subflow_id = bf.subflow_id;
    sf->transport = item->transport;
    item->transport = NULL;
    sf->rx_buf.swap(item->leftover_rx);
    sess->subflows[bf.subflow_id] = sf;

    std::vector<std::uint8_t> ok_frame;
    if (BuildBindOkFrame(bf.session_id, bf.subflow_id, 0, now_us, &ok_frame) &&
        !ok_frame.empty()) {
      sf->EnqueueFrame(&ok_frame, true);
    }
    // 立即解析紧随 SUBFLOW_BIND 到达的流水线帧并刷出 BIND_OK。
    if (!sf->rx_buf.empty()) {
      ParseSubflowRx(sess, sf, now_us);
    }
    if (sess->subflows.find(bf.subflow_id) != sess->subflows.end()) {
      FlushSubflowTx(sess, sf, now_us);
    }
    DrainEngineOutputs(sess, now_us);
  }

  void ProcessSessionSubflows(HubSession* sess,
                              const std::unordered_map<int, short>& revents_map,
                              std::uint64_t now_us) {
    std::vector<std::uint32_t> sf_ids;
    sf_ids.reserve(sess->subflows.size());
    for (std::map<std::uint32_t, HubSubflow*>::iterator it = sess->subflows.begin();
         it != sess->subflows.end(); ++it) {
      sf_ids.push_back(it->first);
    }
    for (std::size_t i = 0; i < sf_ids.size(); ++i) {
      std::map<std::uint32_t, HubSubflow*>::iterator it = sess->subflows.find(sf_ids[i]);
      if (it == sess->subflows.end()) {
        continue;
      }
      HubSubflow* sf = it->second;
      SubflowTransport* tr = sf->transport;
      if (tr == NULL) {
        continue;
      }
      if (tr->is_t2) {
        if (!tr->PumpT2Bridge()) {
          FailAndEraseSubflow(sess, sf->subflow_id, false, now_us);
          continue;
        }
      }
      const bool net_hit = revents_map.find(tr->net_fd) != revents_map.end();
      const bool tls_hit =
          tr->is_t2 && (revents_map.find(tr->sp_tls) != revents_map.end() ||
                        revents_map.find(tr->sp_bridge) != revents_map.end());
      if (net_hit || tls_hit || tr->reality_srv.Pending() ||
          (tr->is_t2 && tr->fwd_conn.Pending()) || sf->HasTxPending()) {
        ReadSubflowFrames(sess, sf, now_us);
        if (sess->subflows.find(sf_ids[i]) == sess->subflows.end()) {
          continue;
        }
        FlushSubflowTx(sess, sf, now_us);
      }
    }
  }

  void ReadSubflowFrames(HubSession* sess, HubSubflow* sf, std::uint64_t now_us) {
    std::uint8_t tmp[16384];
    for (int round = 0; round < 16; ++round) {
      const int n = sf->transport->reality_srv.Read(tmp, sizeof(tmp));
      if (n > 0) {
        sf->rx_buf.insert(sf->rx_buf.end(), tmp, tmp + n);
        if (!ParseSubflowRx(sess, sf, now_us)) {
          return;
        }
      } else if (n == 0) {
        FailAndEraseSubflow(sess, sf->subflow_id, false, now_us);
        return;
      } else if (n == -1) {
        break;
      } else {
        FailAndEraseSubflow(sess, sf->subflow_id, false, now_us);
        return;
      }
    }
  }

  bool ParseSubflowRx(HubSession* sess, HubSubflow* sf, std::uint64_t now_us) {
    while (sf->rx_buf.size() - sf->rx_off >= kFrameHeaderLen) {
      FrameHeader hdr;
      DecodeFrameHeader(&sf->rx_buf[sf->rx_off], &hdr);
      if (!ValidateFrameHeader(hdr)) {
        FailAndEraseSubflow(sess, sf->subflow_id, true, now_us);
        return false;
      }
      const std::size_t total_len = kFrameHeaderLen + static_cast<std::size_t>(hdr.payload_len);
      if (sf->rx_buf.size() - sf->rx_off < total_len) {
        break;
      }
      const std::uint8_t* payload =
          hdr.payload_len > 0 ? &sf->rx_buf[sf->rx_off + kFrameHeaderLen] : NULL;
      sf->rx_off += total_len;
      if (!sess->engine->OnFrame(sf->subflow_id, hdr, payload, hdr.payload_len, now_us)) {
        FailAndEraseSubflow(sess, sf->subflow_id, true, now_us);
        return false;
      }
    }
    if (sf->rx_off == sf->rx_buf.size()) {
      sf->rx_buf.clear();
      sf->rx_off = 0;
    } else if (sf->rx_off >= 65536u) {
      const std::size_t rem = sf->rx_buf.size() - sf->rx_off;
      std::memmove(&sf->rx_buf[0], &sf->rx_buf[sf->rx_off], rem);
      sf->rx_buf.resize(rem);
      sf->rx_off = 0;
    }
    return true;
  }

  static bool IsSubflowWritable(const HubSubflow* sf) {
    if (sf == NULL || sf->transport == NULL) {
      return false;
    }
    return !sf->transport->WriteCongested() &&
           sf->data_tx_bytes < kSubflowTxHighWater &&
           !sf->transport->reality_srv.WantWrite();
  }

  void FlushSubflowTx(HubSession* sess, HubSubflow* sf, std::uint64_t now_us) {
    while (sf->HasTxPending()) {
      if (sf->inflight_off >= sf->inflight_buf.size()) {
        sf->inflight_buf.clear();
        sf->inflight_off = 0;
        sf->inflight_is_data = false;
        if (!sf->ctrl_tx_q.empty()) {
          sf->inflight_buf.swap(sf->ctrl_tx_q.front());
          sf->ctrl_tx_q.pop_front();
          sf->inflight_is_data = false;
        } else if (!sf->data_tx_q.empty()) {
          sf->inflight_buf.swap(sf->data_tx_q.front());
          sf->data_tx_q.pop_front();
          sf->inflight_is_data = true;
        } else {
          break;
        }
      }
      const std::size_t rem = sf->inflight_buf.size() - sf->inflight_off;
      if (rem == 0) {
        sf->inflight_buf.clear();
        sf->inflight_off = 0;
        sf->inflight_is_data = false;
        continue;
      }
      const int w = sf->transport->reality_srv.Write(&sf->inflight_buf[sf->inflight_off], rem);
      if (w > 0) {
        const std::size_t sent = static_cast<std::size_t>(w);
        sf->inflight_off += sent;
        if (sf->inflight_is_data) {
          sf->data_tx_bytes = sf->data_tx_bytes >= sent ? (sf->data_tx_bytes - sent) : 0u;
        }
        if (sf->inflight_off == sf->inflight_buf.size()) {
          sf->inflight_buf.clear();
          sf->inflight_off = 0;
          sf->inflight_is_data = false;
        }
      } else if (w == -1) {
        break;
      } else {
        FailAndEraseSubflow(sess, sf->subflow_id, false, now_us);
        return;
      }
    }
    if (sf->transport->is_t2) {
      if (!sf->transport->PumpT2Bridge()) {
        FailAndEraseSubflow(sess, sf->subflow_id, false, now_us);
        return;
      }
    }
    sess->engine->SetSubflowWritable(sf->subflow_id, IsSubflowWritable(sf));
  }

  void FailAndEraseSubflow(HubSession* sess, std::uint32_t sf_id,
                           bool send_close_notify, std::uint64_t now_us) {
    std::map<std::uint32_t, HubSubflow*>::iterator it = sess->subflows.find(sf_id);
    if (it != sess->subflows.end()) {
      if (it->second != NULL && it->second->transport != NULL) {
        if (send_close_notify) {
          it->second->transport->CloseWithNotify();
        } else {
          it->second->transport->CloseAll();
        }
      }
      delete it->second;
      sess->subflows.erase(it);
    }
    sess->engine->FailSubflow(sf_id, now_us);
  }

  void DrainEngineOutputs(HubSession* sess, std::uint64_t now_us) {
    sess->engine->Pump(now_us);

    // 1. 关闭引擎要求断开的违规子流（发 TLS close_notify），并立即二次 Pump 使重注入同轮发出。
    const std::vector<std::uint32_t> to_close = sess->engine->PopSubflowsToClose();
    if (!to_close.empty()) {
      for (std::size_t i = 0; i < to_close.size(); ++i) {
        FailAndEraseSubflow(sess, to_close[i], true, now_us);
      }
      sess->engine->Pump(now_us);
    }

    // 2. 处理新入站 TCP STREAM_OPEN（每条逻辑流唯一一次拨号）。
    InboundOpenEvent open_ev;
    while (sess->engine->PopInboundOpen(&open_ev)) {
      StartTargetTcpDial(sess, open_ev, now_us);
    }

    // 3. 处理入站 UDP_DG。
    InboundUdpEvent udp_ev;
    while (sess->engine->PopInboundUdp(&udp_ev)) {
      HandleInboundUdp(sess, udp_ev, now_us);
    }

    // 4. 派发待发内层帧并写向对应子流（控制帧优先队列与数据帧队列分离）。
    OutFrame of;
    while (sess->engine->PopOutFrame(&of)) {
      std::map<std::uint32_t, HubSubflow*>::iterator it = sess->subflows.find(of.subflow_id);
      if (it == sess->subflows.end() || of.bytes.empty()) {
        continue;
      }
      HubSubflow* sf = it->second;
      sf->EnqueueFrame(&of.bytes, of.is_control);
      sess->engine->SetSubflowWritable(sf->subflow_id, IsSubflowWritable(sf));
    }

    std::vector<std::uint32_t> sf_ids;
    sf_ids.reserve(sess->subflows.size());
    for (std::map<std::uint32_t, HubSubflow*>::iterator it = sess->subflows.begin();
         it != sess->subflows.end(); ++it) {
      sf_ids.push_back(it->first);
    }
    for (std::size_t i = 0; i < sf_ids.size(); ++i) {
      std::map<std::uint32_t, HubSubflow*>::iterator it = sess->subflows.find(sf_ids[i]);
      if (it != sess->subflows.end()) {
        FlushSubflowTx(sess, it->second, now_us);
      }
    }
  }

  void StartTargetTcpDial(HubSession* sess, const InboundOpenEvent& ev, std::uint64_t now_us) {
    if (target_dial_counter_ != NULL) {
      target_dial_counter_->fetch_add(1, std::memory_order_relaxed);
    }
    sockaddr_storage ss;
    socklen_t slen = 0;
    int family = AF_UNSPEC;
    if (!ResolveTargetAddr(ev.target, SOCK_STREAM, &ss, &slen, &family)) {
      sess->engine->CompleteOpen(ev.stream_id, 1, now_us);
      return;
    }
    net::Socket fd = net::CreateSocket(family, SOCK_STREAM, 0);
    if (fd == net::kInvalidSocket) {
      sess->engine->CompleteOpen(ev.stream_id, 1, now_us);
      return;
    }
    SetTcpNoDelay(fd);
    const int cr = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), slen);
    if (cr != 0 && !net::SocketConnectPending(net::LastSocketError())) {
      net::CloseSocket(fd);
      sess->engine->CompleteOpen(ev.stream_id, 1, now_us);
      return;
    }
    TcpTargetSlot* slot = new (std::nothrow) TcpTargetSlot();
    if (slot == NULL) {
      net::CloseSocket(fd);
      sess->engine->CompleteOpen(ev.stream_id, 1, now_us);
      return;
    }
    slot->fd = fd;
    slot->connecting = (cr != 0);
    slot->connect_started_us = now_us;
    std::map<std::uint32_t, TcpTargetSlot*>::iterator old = sess->tcp_targets.find(ev.stream_id);
    if (old != sess->tcp_targets.end()) {
      old->second->ResetAndClose();
      delete old->second;
      sess->tcp_targets.erase(old);
    }
    sess->tcp_targets[ev.stream_id] = slot;
    if (!slot->connecting) {
      sess->engine->CompleteOpen(ev.stream_id, 0, now_us);
    }
  }

  void HandleInboundUdp(HubSession* sess, const InboundUdpEvent& ev, std::uint64_t now_us) {
    sockaddr_storage ss;
    socklen_t slen = 0;
    int family = AF_UNSPEC;
    if (!ResolveTargetAddr(ev.target, SOCK_DGRAM, &ss, &slen, &family)) {
      return;
    }
    UdpTargetSlot* slot = GetOrCreateUdpSlot(sess, ev.sid, now_us);
    if (slot == NULL) {
      return;
    }
    net::Socket& fd_ref = (family == AF_INET6) ? slot->fd6 : slot->fd4;
    if (fd_ref == net::kInvalidSocket) {
      fd_ref = net::CreateSocket(family, SOCK_DGRAM, 0);
      if (fd_ref == net::kInvalidSocket) {
        return;
      }
      if (family == AF_INET6) {
        const int one = 1;
        (void)net::SetSocketOption(fd_ref, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
      }
    }
    const void* ptr = ev.payload.empty() ? static_cast<const void*>("")
                                         : static_cast<const void*>(&ev.payload[0]);
    (void)::sendto(fd_ref, ptr, ev.payload.size(), 0,
                   reinterpret_cast<const sockaddr*>(&ss), slen);
    slot->last_active_us = now_us;
  }

  UdpTargetSlot* GetOrCreateUdpSlot(HubSession* sess, std::uint16_t sid, std::uint64_t now_us) {
    std::map<std::uint16_t, UdpTargetSlot*>::iterator it = sess->udp_targets.find(sid);
    if (it != sess->udp_targets.end()) {
      return it->second;
    }
    if (sess->udp_targets.size() >= kMaxUdpSlotsPerSession) {
      std::map<std::uint16_t, UdpTargetSlot*>::iterator oldest = sess->udp_targets.begin();
      for (std::map<std::uint16_t, UdpTargetSlot*>::iterator cur = sess->udp_targets.begin();
           cur != sess->udp_targets.end(); ++cur) {
        if (cur->second->last_active_us < oldest->second->last_active_us) {
          oldest = cur;
        }
      }
      delete oldest->second;
      sess->udp_targets.erase(oldest);
    }
    UdpTargetSlot* slot = new (std::nothrow) UdpTargetSlot();
    if (slot == NULL) {
      return NULL;
    }
    slot->last_active_us = now_us;
    sess->udp_targets[sid] = slot;
    return slot;
  }

  void ProcessSessionTargets(HubSession* sess,
                             const std::unordered_map<int, short>& revents_map,
                             std::uint64_t now_us) {
    // 1. TCP 目标连接。
    std::vector<std::uint32_t> sids;
    sids.reserve(sess->tcp_targets.size());
    for (std::map<std::uint32_t, TcpTargetSlot*>::iterator it = sess->tcp_targets.begin();
         it != sess->tcp_targets.end(); ++it) {
      sids.push_back(it->first);
    }
    for (std::size_t i = 0; i < sids.size(); ++i) {
      const std::uint32_t sid = sids[i];
      std::map<std::uint32_t, TcpTargetSlot*>::iterator it = sess->tcp_targets.find(sid);
      if (it == sess->tcp_targets.end()) {
        continue;
      }
      TcpTargetSlot* slot = it->second;
      if (sess->engine->StreamFailed(sid)) {
        slot->ResetAndClose();
        delete slot;
        sess->tcp_targets.erase(it);
        continue;
      }
      if (!sess->engine->StreamExists(sid)) {
        if (!sess->engine->StreamPeerFin(sid)) {
          slot->ResetAndClose();
          delete slot;
          sess->tcp_targets.erase(it);
          continue;
        }
        if (slot->wr_off == slot->wr_buf.size()) {
          if (!slot->connecting && !slot->wr_shutdown_sent) {
            (void)net::ShutdownWrite(slot->fd);
            slot->wr_shutdown_sent = true;
          }
          delete slot;
          sess->tcp_targets.erase(it);
          continue;
        }
      }
      std::unordered_map<int, short>::const_iterator rit = revents_map.find(slot->fd);
      const short ev = rit != revents_map.end() ? rit->second : 0;
      if (slot->connecting) {
        if ((ev & (POLLOUT | POLLERR | POLLHUP)) != 0) {
          int so_err = 0;
          net::SockLen so_len = sizeof(so_err);
          if (net::GetSocketOption(slot->fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 &&
              so_err == 0) {
            slot->connecting = false;
            sess->engine->CompleteOpen(sid, 0, now_us);
          } else {
            delete slot;
            sess->tcp_targets.erase(it);
            sess->engine->CompleteOpen(sid, 1, now_us);
            continue;
          }
        } else {
          continue;
        }
      }
      // 写目标 TCP（隧道收 -> 目标发）。
      if (!PumpTcpTargetWrite(sess, sid, slot, now_us)) {
        slot->ResetAndClose();
        delete slot;
        sess->tcp_targets.erase(it);
        continue;
      }
      // 读目标 TCP（目标收 -> 隧道发，受 I1 StreamTxBudgetAvail 严格反压）。
      if ((ev & (POLLIN | POLLHUP | POLLERR)) != 0 && !slot->rd_eof &&
          sess->engine->StreamExists(sid)) {
        if (!PumpTcpTargetRead(sess, sid, slot, now_us)) {
          slot->ResetAndClose();
          delete slot;
          sess->tcp_targets.erase(it);
          continue;
        }
      }
      if (slot->rd_eof && slot->wr_shutdown_sent &&
          (!sess->engine->StreamExists(sid) ||
           sess->engine->GetStreamState(sid) == kStreamClosed)) {
        if (sess->engine->StreamFailed(sid)) {
          slot->ResetAndClose();
        }
        delete slot;
        sess->tcp_targets.erase(it);
      }
    }

    // 2. UDP 目标回包。
    for (std::map<std::uint16_t, UdpTargetSlot*>::iterator it = sess->udp_targets.begin();
         it != sess->udp_targets.end(); ++it) {
      UdpTargetSlot* u = it->second;
      if (u->fd4 != net::kInvalidSocket && revents_map.find(u->fd4) != revents_map.end()) {
        DrainUdpSocket(sess, it->first, u->fd4, u, now_us);
      }
      if (u->fd6 != net::kInvalidSocket && revents_map.find(u->fd6) != revents_map.end()) {
        DrainUdpSocket(sess, it->first, u->fd6, u, now_us);
      }
    }
  }

  bool PumpTcpTargetWrite(HubSession* sess, std::uint32_t sid,
                          TcpTargetSlot* slot, std::uint64_t now_us) {
    for (int round = 0; round < 4; ++round) {
      if (slot->wr_off == slot->wr_buf.size() && sess->engine->StreamRxAvail(sid) > 0) {
        slot->wr_buf.resize(kTargetIoChunk);
        const int r = sess->engine->ReadStream(sid, &slot->wr_buf[0], slot->wr_buf.size(), now_us);
        if (r > 0) {
          slot->wr_buf.resize(static_cast<std::size_t>(r));
          slot->wr_off = 0;
        } else {
          slot->wr_buf.clear();
          slot->wr_off = 0;
          if (r < 0) {
            return false;
          }
          break;
        }
      }
      if (slot->wr_off >= slot->wr_buf.size()) {
        break;
      }
      const int sent = net::Send(slot->fd, &slot->wr_buf[slot->wr_off],
                                 slot->wr_buf.size() - slot->wr_off);
      if (sent > 0) {
        slot->wr_off += static_cast<std::size_t>(sent);
        if (slot->wr_off == slot->wr_buf.size()) {
          slot->wr_buf.clear();
          slot->wr_off = 0;
        }
      } else if (sent < 0 && IsWouldBlock()) {
        break;
      } else {
        sess->engine->ResetStream(sid, kRstPeerRst, now_us);
        return false;
      }
    }
    if (slot->wr_off == slot->wr_buf.size() && sess->engine->StreamRxAvail(sid) == 0 &&
        sess->engine->StreamPeerFin(sid) && !slot->wr_shutdown_sent) {
      (void)net::ShutdownWrite(slot->fd);
      slot->wr_shutdown_sent = true;
    }
    return true;
  }

  bool PumpTcpTargetRead(HubSession* sess, std::uint32_t sid,
                         TcpTargetSlot* slot, std::uint64_t now_us) {
    const std::size_t avail = sess->engine->StreamTxBudgetAvail(sid);
    if (avail == 0) {
      return true;
    }
    const std::size_t cap = avail < kTargetIoChunk ? avail : kTargetIoChunk;
    std::vector<std::uint8_t> buf(cap);
    const int n = net::Recv(slot->fd, &buf[0], cap);
    if (n > 0) {
      const int w = sess->engine->WriteStream(sid, &buf[0], static_cast<std::size_t>(n), now_us);
      if (w < 0) {
        return false;
      }
    } else if (n == 0) {
      slot->rd_eof = true;
      sess->engine->HalfCloseStream(sid, now_us);
    } else if (!IsWouldBlock()) {
      sess->engine->ResetStream(sid, kRstPeerRst, now_us);
      return false;
    }
    return true;
  }

  void DrainUdpSocket(HubSession* sess, std::uint16_t sid, net::Socket fd,
                      UdpTargetSlot* slot, std::uint64_t now_us) {
    std::uint8_t buf[kMaxPayloadUdpDg];
    for (int round = 0; round < 16; ++round) {
      sockaddr_storage src;
      socklen_t slen = sizeof(src);
      std::memset(&src, 0, sizeof(src));
      const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0,
                                   reinterpret_cast<sockaddr*>(&src), &slen);
      if (n > 0) {
        AddrPort ap;
        if (SockaddrToAddrPort(src, &ap)) {
          (void)sess->engine->SendUdp(sid, ap, buf, static_cast<std::size_t>(n), now_us);
          slot->last_active_us = now_us;
        }
      } else if (n < 0 && IsWouldBlock()) {
        break;
      } else {
        break;
      }
    }
  }

  void TickSessionTargets(HubSession* sess, std::uint64_t now_us) {
    for (std::map<std::uint32_t, TcpTargetSlot*>::iterator it = sess->tcp_targets.begin();
         it != sess->tcp_targets.end(); ) {
      const std::uint32_t sid = it->first;
      TcpTargetSlot* slot = it->second;
      if (sess->engine->StreamFailed(sid)) {
        slot->ResetAndClose();
        delete slot;
        sess->tcp_targets.erase(it++);
        continue;
      }
      if (!sess->engine->StreamExists(sid)) {
        if (!sess->engine->StreamPeerFin(sid)) {
          slot->ResetAndClose();
          delete slot;
          sess->tcp_targets.erase(it++);
          continue;
        }
        if (slot->wr_off == slot->wr_buf.size()) {
          if (!slot->connecting && !slot->wr_shutdown_sent) {
            (void)net::ShutdownWrite(slot->fd);
            slot->wr_shutdown_sent = true;
          }
          delete slot;
          sess->tcp_targets.erase(it++);
          continue;
        }
      }
      if (slot->connecting && now_us >= slot->connect_started_us &&
          now_us - slot->connect_started_us > kConnectTimeoutUs) {
        delete slot;
        sess->tcp_targets.erase(it++);
        sess->engine->CompleteOpen(sid, 1, now_us);
        continue;
      }
      // 流已被对端半关闭且引擎收缓冲空时补发 SHUT_WR。
      if (!slot->connecting && !slot->wr_shutdown_sent &&
          slot->wr_off == slot->wr_buf.size() && sess->engine->StreamRxAvail(sid) == 0 &&
          sess->engine->StreamPeerFin(sid)) {
        (void)net::ShutdownWrite(slot->fd);
        slot->wr_shutdown_sent = true;
      }
      ++it;
    }
    for (std::map<std::uint16_t, UdpTargetSlot*>::iterator it = sess->udp_targets.begin();
         it != sess->udp_targets.end(); ) {
      if (now_us >= it->second->last_active_us &&
          now_us - it->second->last_active_us > kUdpIdleTimeoutUs) {
        delete it->second;
        sess->udp_targets.erase(it++);
      } else {
        ++it;
      }
    }
  }

  void RetireSessions(const std::vector<std::uint64_t>& ids, std::uint64_t now_us) {
    for (std::size_t i = 0; i < ids.size(); ++i) {
      std::map<std::uint64_t, HubSession*>::iterator it = sessions_.find(ids[i]);
      if (it == sessions_.end()) {
        continue;
      }
      // 会话异常终止（SESSION_GRACE 超时或会话级违规）：对所有活跃目标显式发送 TCP RST。
      it->second->CloseAllTargets(true);
      delete it->second;
      sessions_.erase(it);
      if (retired_sessions_.size() >= kMaxRetiredSessions) {
        PruneRetired(now_us);
      }
      if (retired_sessions_.size() < kMaxRetiredSessions) {
        retired_sessions_[ids[i]] = now_us;
      }
    }
  }

  void PruneRetired(std::uint64_t now_us) {
    for (std::map<std::uint64_t, std::uint64_t>::iterator it = retired_sessions_.begin();
         it != retired_sessions_.end(); ) {
      if (now_us >= it->second && now_us - it->second >= kRetiredSessionTtlUs) {
        retired_sessions_.erase(it++);
      } else {
        ++it;
      }
    }
  }

  void UpdateStats() {
    std::uint64_t streams = 0;
    for (std::map<std::uint64_t, HubSession*>::const_iterator it = sessions_.begin();
         it != sessions_.end(); ++it) {
      streams += static_cast<std::uint64_t>(it->second->engine->ActiveStreamCount());
    }
    active_sessions_.store(static_cast<std::uint64_t>(sessions_.size()),
                           std::memory_order_relaxed);
    active_streams_.store(streams, std::memory_order_relaxed);
  }

  TcpHubCfg cfg_;
  MemoryBudget budget_;
  std::atomic<std::uint64_t>* target_dial_counter_;
  WakeHandle wake_;
  std::mutex inbox_mu_;
  std::deque<HandoffItem*> inbox_;
  std::map<std::uint64_t, HubSession*> sessions_;
  std::map<std::uint64_t, std::uint64_t> retired_sessions_;
  std::atomic<std::uint64_t> active_sessions_;
  std::atomic<std::uint64_t> active_streams_;
  std::atomic<bool> stop_;
  std::mutex join_mu_;
  std::thread thread_;
};

bool BindListenSocket(const std::string& listen_ip, std::uint16_t port,
                      net::Socket* fd_out, std::uint16_t* actual_port_out) {
  sockaddr_storage ss;
  std::memset(&ss, 0, sizeof(ss));
  socklen_t slen = 0;
  int family = AF_UNSPEC;
  in_addr v4;
  in6_addr v6;
  if (::inet_pton(AF_INET, listen_ip.c_str(), &v4) == 1) {
    sockaddr_in* s4 = reinterpret_cast<sockaddr_in*>(&ss);
    s4->sin_family = AF_INET;
    s4->sin_addr = v4;
    s4->sin_port = htons(port);
    slen = sizeof(sockaddr_in);
    family = AF_INET;
  } else if (::inet_pton(AF_INET6, listen_ip.c_str(), &v6) == 1) {
    sockaddr_in6* s6 = reinterpret_cast<sockaddr_in6*>(&ss);
    s6->sin6_family = AF_INET6;
    s6->sin6_addr = v6;
    s6->sin6_port = htons(port);
    slen = sizeof(sockaddr_in6);
    family = AF_INET6;
  } else {
    return false;
  }

  net::Socket fd = net::CreateSocket(family, SOCK_STREAM, 0);
  if (fd == net::kInvalidSocket) {
    return false;
  }
  const int one = 1;
  (void)net::SetSocketOption(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), slen) != 0) {
    net::CloseSocket(fd);
    return false;
  }
  if (::listen(fd, 128) != 0) {
    net::CloseSocket(fd);
    return false;
  }
  sockaddr_storage bound;
  socklen_t blen = sizeof(bound);
  std::memset(&bound, 0, sizeof(bound));
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) != 0) {
    net::CloseSocket(fd);
    return false;
  }
  std::uint16_t bound_port = port;
  if (bound.ss_family == AF_INET) {
    bound_port = ntohs(reinterpret_cast<const sockaddr_in*>(&bound)->sin_port);
  } else if (bound.ss_family == AF_INET6) {
    bound_port = ntohs(reinterpret_cast<const sockaddr_in6*>(&bound)->sin6_port);
  }
  *fd_out = fd;
  *actual_port_out = bound_port;
  return true;
}

}  // namespace

// ======================== TcpHub::Impl ========================

struct TcpHub::Impl {
  TcpHubCfg cfg;
  net::Socket listen_fd;
  std::uint16_t listen_port;
  bool started;
  bool threaded;
  std::atomic<bool> stop_requested;
  WakeHandle accept_wake;
  FwdTlsServerCtx fwd_tls_ctx;
  std::map<std::uint16_t, CompiledRelay> relays;
  HmtfReplayCache hmtf_replay_cache;
  reality::ReplayCache reality_replay_cache;
  std::vector<PendingConn*> pending;
  std::vector<OwnerWorker*> workers;

  std::atomic<std::uint64_t> layer0_reject_count;
  std::atomic<std::uint64_t> layer1_fallback_count;
  std::atomic<std::uint64_t> layer2_reject_count;
  std::atomic<std::uint64_t> target_dial_count;

  Impl()
      : listen_fd(net::kInvalidSocket),
        listen_port(0),
        started(false),
        threaded(false),
        stop_requested(false),
        hmtf_replay_cache(kHmtfDefaultReplayCap, kHmtfReplayTtlSec),
        reality_replay_cache(240, 65536),
        layer0_reject_count(0),
        layer1_fallback_count(0),
        layer2_reject_count(0),
        target_dial_count(0) {}

  ~Impl() {
    StopAll();
    ClearState();
  }

  void ClearState() {
    for (std::size_t i = 0; i < pending.size(); ++i) {
      delete pending[i];
    }
    pending.clear();
    for (std::size_t i = 0; i < workers.size(); ++i) {
      delete workers[i];
    }
    workers.clear();
    if (listen_fd != net::kInvalidSocket) {
      net::CloseSocket(listen_fd);
      listen_fd = net::kInvalidSocket;
    }
    accept_wake.Close();
    listen_port = 0;
    started = false;
  }

  void RequestStopAll() {
    stop_requested.store(true, std::memory_order_relaxed);
    accept_wake.Notify();
    for (std::size_t i = 0; i < workers.size(); ++i) {
      workers[i]->RequestStop();
    }
  }

  void StopAll() {
    RequestStopAll();
    for (std::size_t i = 0; i < workers.size(); ++i) {
      workers[i]->StopAndJoin();
    }
    threaded = false;
  }

  bool ValidateAndCompileConfig(const TcpHubCfg& c) {
    if (c.session_psk.empty() || c.session_psk.size() > 255u) {
      PCLI_LOG_ERROR << "tcpmesh-hub: invalid session_psk length";
      return false;
    }
    if (c.relays.empty()) {
      PCLI_LOG_ERROR << "tcpmesh-hub: relays list must not be empty";
      return false;
    }
    if (IsAllZeroKey(c.reality_private_key)) {
      PCLI_LOG_ERROR << "tcpmesh-hub: missing reality private_key";
      return false;
    }
    std::uint8_t pub_check[32];
    if (!reality::DerivePublicKey(c.reality_private_key, pub_check)) {
      PCLI_LOG_ERROR << "tcpmesh-hub: invalid reality private_key";
      return false;
    }
    ClearBytes(pub_check, sizeof(pub_check));

    if (!c.fwd_tls_enabled &&
        !ValidatePlainListenAddr(c.listen_ip, c.allow_plain_fwd_lan)) {
      PCLI_LOG_ERROR << "tcpmesh-hub: plain forwarding forbidden on address " << c.listen_ip;
      return false;
    }

    std::map<std::uint16_t, CompiledRelay> compiled;
    for (std::size_t i = 0; i < c.relays.size(); ++i) {
      const HubRelayEntry& re = c.relays[i];
      if (re.relay_id == 0 || compiled.find(re.relay_id) != compiled.end()) {
        PCLI_LOG_ERROR << "tcpmesh-hub: invalid or duplicate relay_id";
        return false;
      }
      if (re.secret.empty() || re.secret.size() > 255u) {
        PCLI_LOG_ERROR << "tcpmesh-hub: invalid relay secret for relay_id=" << re.relay_id;
        return false;
      }
      if (ConstTimeStrEq(re.secret, c.session_psk)) {
        PCLI_LOG_ERROR << "tcpmesh-hub: relay secret must not equal session_psk (relay_id="
                       << re.relay_id << ")";
        return false;
      }
      if (re.allow_cidrs.empty()) {
        PCLI_LOG_ERROR << "tcpmesh-hub: allow_cidrs empty for relay_id=" << re.relay_id;
        return false;
      }
      CompiledRelay cr;
      cr.relay_id = re.relay_id;
      cr.secret = re.secret;
      cr.allowed_snis = re.allowed_snis;
      cr.target_cert_pad_len = re.target_cert_pad_len;
      for (std::size_t j = 0; j < re.allow_cidrs.size(); ++j) {
        CidrRule rule;
        if (!ParseCidr(re.allow_cidrs[j], &rule)) {
          PCLI_LOG_ERROR << "tcpmesh-hub: invalid CIDR in relay_id=" << re.relay_id;
          return false;
        }
        cr.cidrs.push_back(rule);
      }
      compiled[cr.relay_id] = cr;
    }

    if (c.fwd_tls_enabled) {
      bool tls_ok = false;
      if (!c.fwd_tls_cert_pem.empty() || !c.fwd_tls_key_pem.empty()) {
        tls_ok = fwd_tls_ctx.InitFromPem(c.fwd_tls_cert_pem, c.fwd_tls_key_pem);
      } else {
        tls_ok = fwd_tls_ctx.InitFromFiles(c.fwd_tls_cert_path, c.fwd_tls_key_path);
      }
      if (!tls_ok) {
        PCLI_LOG_ERROR << "tcpmesh-hub: failed to initialize fwd_tls server context";
        return false;
      }
    }

    relays.swap(compiled);
    return true;
  }

  bool RebuildWorkers(int count) {
    int w = count;
    if (w < 1) {
      w = 1;
    }
    if (w > 16) {
      w = 16;
    }
    for (std::size_t i = 0; i < workers.size(); ++i) {
      delete workers[i];
    }
    workers.clear();
    workers.reserve(static_cast<std::size_t>(w));
    for (int i = 0; i < w; ++i) {
      OwnerWorker* ow = new (std::nothrow) OwnerWorker(cfg, &target_dial_count);
      if (ow == NULL) {
        return false;
      }
      workers.push_back(ow);
    }
    return true;
  }

  void AcceptIncoming(std::uint64_t now_us) {
    for (int round = 0; round < 64; ++round) {
      sockaddr_storage peer;
      net::SockLen plen = sizeof(peer);
      std::memset(&peer, 0, sizeof(peer));
      net::Socket cfd = net::AcceptSocket(listen_fd, reinterpret_cast<sockaddr*>(&peer), &plen);
      if (cfd == net::kInvalidSocket) {
        break;
      }
      SetTcpNoDelay(cfd);
      PendingConn* pc = new (std::nothrow) PendingConn();
      SubflowTransport* tr = new (std::nothrow) SubflowTransport();
      if (pc == NULL || tr == NULL) {
        delete pc;
        delete tr;
        net::CloseSocket(cfd);
        continue;
      }
      tr->net_fd = cfd;
      tr->is_t2 = cfg.fwd_tls_enabled;
      bool opened = false;
      if (cfg.fwd_tls_enabled) {
        opened = tr->fwd_conn.OpenTlsServer(cfd, fwd_tls_ctx);
        pc->stage = kPendingFwdTls;
      } else {
        opened = tr->fwd_conn.OpenPlain(cfd);
        pc->stage = kPendingHmtfRead;
      }
      if (!opened) {
        delete tr;
        delete pc;
        continue;
      }
      pc->transport = tr;
      pc->peer_ip = PeerIpFromSockaddr(peer);
      pc->stage_since_us = now_us;
      pending.push_back(pc);
      // 尝试立即推进首步握手。
      if (!DrivePendingConn(pc, now_us)) {
        pending.pop_back();
        delete pc;
      }
    }
  }

  /// 驱动单条挂起连接的三层认证状态机；返回 false 表示连接已结束（关闭或已移交 worker）。
  bool DrivePendingConn(PendingConn* pc, std::uint64_t now_us) {
    if (pc == NULL || pc->transport == NULL) {
      return false;
    }
    switch (pc->stage) {
      case kPendingFwdTls:
        return DriveFwdTls(pc, now_us);
      case kPendingHmtfRead:
        return DriveHmtfRead(pc, now_us);
      case kPendingHmtfReplyFallback:
        return DriveHmtfReply(pc, false, now_us);
      case kPendingHmtfReplyAccept:
        return DriveHmtfReply(pc, true, now_us);
      case kPendingRealityHs:
        return DriveRealityHs(pc, now_us);
      case kPendingUnbound:
        return DriveUnbound(pc, now_us);
    }
    return false;
  }

  bool DriveFwdTls(PendingConn* pc, std::uint64_t now_us) {
    const int hr = pc->transport->fwd_conn.Handshake();
    if (hr == 1) {
      pc->stage = kPendingHmtfRead;
      pc->stage_since_us = now_us;
      return DriveHmtfRead(pc, now_us);
    }
    return hr == 0;
  }

  bool DriveHmtfRead(PendingConn* pc, std::uint64_t now_us) {
    std::uint8_t tmp[8192];
    for (int round = 0; round < 8; ++round) {
      if (pc->hmtf_buf.size() >= kMaxHmtfReadBuf) {
        layer0_reject_count.fetch_add(1, std::memory_order_relaxed);
        return false;
      }
      const std::size_t cap = std::min<std::size_t>(sizeof(tmp),
                                                    kMaxHmtfReadBuf - pc->hmtf_buf.size());
      const int n = pc->transport->fwd_conn.Read(tmp, cap);
      if (n > 0) {
        pc->hmtf_buf.insert(pc->hmtf_buf.end(), tmp, tmp + n);
      } else if (n == 0) {
        layer0_reject_count.fetch_add(1, std::memory_order_relaxed);
        return false;
      } else if (n == -1) {
        break;
      } else {
        layer0_reject_count.fetch_add(1, std::memory_order_relaxed);
        return false;
      }

      HmtfHeader hdr;
      std::size_t consumed = 0;
      const ParseStatus st =
          DecodeHmtf(&pc->hmtf_buf[0], pc->hmtf_buf.size(), &hdr, &consumed);
      if (st == kNeedMore) {
        continue;
      }
      if (st == kInvalid) {
        layer0_reject_count.fetch_add(1, std::memory_order_relaxed);
        return false;
      }
      return HandleHmtfComplete(pc, hdr, consumed, now_us);
    }
    return true;
  }

  bool HandleHmtfComplete(PendingConn* pc, const HmtfHeader& hdr,
                          std::size_t consumed, std::uint64_t now_us) {
    // 第 0 层鉴权：relay_id + 源 IP CIDR + HMAC-SHA256 & 120s 防重放。
    std::map<std::uint16_t, CompiledRelay>::const_iterator rit = relays.find(hdr.relay_id);
    const std::uint64_t wall_sec = NowRealSec();
    if (rit == relays.end() || !MatchAnyCidr(rit->second.cidrs, pc->peer_ip) ||
        !VerifyHmtfAuth(hdr, rit->second.secret, wall_sec, &hmtf_replay_cache)) {
      layer0_reject_count.fetch_add(1, std::memory_order_relaxed);
      // 严禁发送 kHmtfFallback，直接关闭连接（发送 0 字节）。
      return false;
    }

    const CompiledRelay& relay = rit->second;
    std::vector<std::uint8_t> raw_ch;
    if (hdr.client_hello != NULL && hdr.client_hello_len > 0) {
      raw_ch.assign(hdr.client_hello, hdr.client_hello + hdr.client_hello_len);
    }
    std::vector<std::uint8_t> trailing;
    if (consumed < pc->hmtf_buf.size()) {
      trailing.assign(pc->hmtf_buf.begin() + static_cast<std::ptrdiff_t>(consumed),
                      pc->hmtf_buf.end());
    }
    pc->hmtf_buf.clear();

    // 第 1 层 REALITY 握手前预检。
    reality::ServerOpts sopts;
    std::memcpy(sopts.private_key, cfg.reality_private_key, 32);
    sopts.short_ids = cfg.short_ids;
    sopts.allowed_snis = relay.allowed_snis;
    sopts.target_cert_pad_len = relay.target_cert_pad_len;
    sopts.replay_cache = &reality_replay_cache;

    reality::AcceptResult verdict = reality::kError;
    if (!pc->transport->is_t2) {
      verdict = pc->transport->reality_srv.Open(
          pc->transport->net_fd, sopts, raw_ch.empty() ? NULL : &raw_ch[0],
          raw_ch.size(), wall_sec);
    } else {
      reality::InspectInfo info;
      verdict = reality::InspectClientHello(
          sopts, raw_ch.empty() ? NULL : &raw_ch[0], raw_ch.size(), &info, wall_sec);
      ClearBytes(info.auth_key, sizeof(info.auth_key));
      if (verdict == reality::kAccepted) {
        if (!pc->transport->OpenT2SocketPair()) {
          ClearBytes(sopts.private_key, sizeof(sopts.private_key));
          return false;
        }
        sopts.replay_cache = NULL;  // InspectClientHello 已登记防重放，勿重复写入。
        verdict = pc->transport->reality_srv.Open(
            pc->transport->sp_tls, sopts, raw_ch.empty() ? NULL : &raw_ch[0],
            raw_ch.size(), wall_sec);
        if (verdict == reality::kAccepted && !trailing.empty()) {
          pc->transport->fwd_to_sp.insert(pc->transport->fwd_to_sp.end(),
                                          trailing.begin(), trailing.end());
        }
      }
    }
    ClearBytes(sopts.private_key, sizeof(sopts.private_key));

    if (verdict == reality::kFallback) {
      layer1_fallback_count.fetch_add(1, std::memory_order_relaxed);
      pc->reply_byte = kHmtfFallback;
      pc->stage = kPendingHmtfReplyFallback;
      pc->stage_since_us = now_us;
      return DriveHmtfReply(pc, false, now_us);
    }
    if (verdict == reality::kAccepted) {
      pc->reply_byte = kHmtfAccept;
      pc->stage = kPendingHmtfReplyAccept;
      pc->stage_since_us = now_us;
      return DriveHmtfReply(pc, true, now_us);
    }
    return false;
  }

  bool DriveHmtfReply(PendingConn* pc, bool accepted, std::uint64_t now_us) {
    const int w = pc->transport->fwd_conn.Write(&pc->reply_byte, 1);
    if (w == 1) {
      if (!accepted) {
        if (pc->transport->is_t2) {
          pc->transport->fwd_conn.Shutdown();
        }
        return false;
      }
      pc->stage = kPendingRealityHs;
      pc->stage_since_us = now_us;
      return DriveRealityHs(pc, now_us);
    }
    return w == -1;
  }

  bool DriveRealityHs(PendingConn* pc, std::uint64_t now_us) {
    if (pc->transport->is_t2 && !pc->transport->PumpT2Bridge()) {
      return false;
    }
    const int hr = pc->transport->reality_srv.Handshake();
    if (pc->transport->is_t2 && !pc->transport->PumpT2Bridge()) {
      return false;
    }
    if (hr == 1) {
      pc->stage = kPendingUnbound;
      pc->stage_since_us = now_us;
      return DriveUnbound(pc, now_us);
    }
    return hr == 0;
  }

  bool DriveUnbound(PendingConn* pc, std::uint64_t now_us) {
    if (pc->transport->is_t2 && !pc->transport->PumpT2Bridge()) {
      layer2_reject_count.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    for (int round = 0; round < 8; ++round) {
      std::size_t need = 0;
      if (!pc->bind_hdr_ok) {
        need = kFrameHeaderLen - pc->rx_buf.size();
      } else {
        const std::size_t total =
            kFrameHeaderLen + static_cast<std::size_t>(pc->bind_hdr.payload_len);
        need = total > pc->rx_buf.size() ? (total - pc->rx_buf.size()) : 0u;
      }
      if (need > 0) {
        std::uint8_t tmp[4096];
        const std::size_t cap = need < sizeof(tmp) ? need : sizeof(tmp);
        const int n = pc->transport->reality_srv.Read(tmp, cap);
        if (n > 0) {
          pc->rx_buf.insert(pc->rx_buf.end(), tmp, tmp + n);
        } else if (n == -1) {
          break;
        } else {
          layer2_reject_count.fetch_add(1, std::memory_order_relaxed);
          pc->transport->CloseWithNotify();
          return false;
        }
      }
      if (!pc->bind_hdr_ok && pc->rx_buf.size() >= kFrameHeaderLen) {
        DecodeFrameHeader(&pc->rx_buf[0], &pc->bind_hdr);
        if (!ValidateFrameHeader(pc->bind_hdr) || pc->bind_hdr.type != kFrameSubflowBind) {
          layer2_reject_count.fetch_add(1, std::memory_order_relaxed);
          pc->transport->CloseWithNotify();
          return false;
        }
        pc->bind_hdr_ok = true;
      }
      if (pc->bind_hdr_ok) {
        const std::size_t total =
            kFrameHeaderLen + static_cast<std::size_t>(pc->bind_hdr.payload_len);
        if (pc->rx_buf.size() >= total) {
          return CompleteSubflowBind(pc, total, now_us);
        }
      }
    }
    return true;
  }

  bool CompleteSubflowBind(PendingConn* pc, std::size_t total, std::uint64_t now_us) {
    (void)now_us;
    SubflowBindFrame bf;
    const std::uint8_t* payload =
        pc->bind_hdr.payload_len > 0 ? &pc->rx_buf[kFrameHeaderLen] : NULL;
    std::uint8_t exp32[kBindExporterLen];
    std::memset(exp32, 0, sizeof(exp32));
    const bool decoded = DecodeSubflowBind(pc->bind_hdr, payload, pc->bind_hdr.payload_len, &bf);
    const bool exported = decoded && pc->transport->reality_srv.ExportSecret(
                                         kBindExporterLabel, exp32, sizeof(exp32));
    const bool verified =
        exported && VerifySubflowBind(bf, cfg.session_psk, exp32, NowRealSec());
    ClearBytes(exp32, sizeof(exp32));
    if (!verified) {
      layer2_reject_count.fetch_add(1, std::memory_order_relaxed);
      pc->transport->CloseWithNotify();
      return false;
    }

    HandoffItem* item = new (std::nothrow) HandoffItem();
    if (item == NULL || workers.empty()) {
      delete item;
      pc->transport->CloseWithNotify();
      return false;
    }
    item->transport = pc->transport;
    pc->transport = NULL;  // 所有权移交 owner_worker。
    item->bind_frame = bf;
    if (pc->rx_buf.size() > total) {
      item->leftover_rx.assign(pc->rx_buf.begin() + static_cast<std::ptrdiff_t>(total),
                               pc->rx_buf.end());
    }
    const std::size_t owner_idx =
        static_cast<std::size_t>(Hash64(bf.session_id) % workers.size());
    workers[owner_idx]->PushHandoff(item);
    return false;  // 从 pending 移除（transport 已移交，~PendingConn 不会销毁它）。
  }

  void AppendAcceptPoll(std::vector<net::PollFd>* pfds, bool include_wake) const {
    if (include_wake && accept_wake.ReadFd() >= 0) {
      net::PollFd p;
      p.fd = accept_wake.ReadFd();
      p.events = POLLIN;
      p.revents = 0;
      pfds->push_back(p);
    }
    if (listen_fd != net::kInvalidSocket) {
      net::PollFd p;
      p.fd = listen_fd;
      p.events = POLLIN;
      p.revents = 0;
      pfds->push_back(p);
    }
    for (std::size_t i = 0; i < pending.size(); ++i) {
      const PendingConn* pc = pending[i];
      if (pc == NULL || pc->transport == NULL) {
        continue;
      }
      if (pc->stage == kPendingFwdTls || pc->stage == kPendingHmtfRead ||
          pc->stage == kPendingHmtfReplyFallback || pc->stage == kPendingHmtfReplyAccept) {
        net::PollFd p;
        p.fd = pc->transport->net_fd;
        if (pc->stage == kPendingHmtfReplyFallback || pc->stage == kPendingHmtfReplyAccept ||
            pc->transport->fwd_conn.WantWrite()) {
          p.events = POLLOUT;
        } else {
          p.events = POLLIN;
        }
        p.revents = 0;
        pfds->push_back(p);
      } else {
        pc->transport->AppendPollFds(pfds, false);
      }
    }
  }

  void ProcessAcceptEvents(const std::unordered_map<int, short>& revents_map,
                           std::uint64_t now_us) {
    if (accept_wake.ReadFd() >= 0 && revents_map.find(accept_wake.ReadFd()) != revents_map.end()) {
      accept_wake.Drain();
    }
    if (listen_fd != net::kInvalidSocket &&
        revents_map.find(listen_fd) != revents_map.end()) {
      AcceptIncoming(now_us);
    }
    std::size_t i = 0;
    while (i < pending.size()) {
      PendingConn* pc = pending[i];
      SubflowTransport* tr = pc->transport;
      bool active = (revents_map.find(tr->net_fd) != revents_map.end()) ||
                    tr->reality_srv.Pending() || tr->fwd_conn.Pending();
      if (!active && tr->is_t2) {
        active = (tr->sp_tls != net::kInvalidSocket &&
                  revents_map.find(tr->sp_tls) != revents_map.end()) ||
                 (tr->sp_bridge != net::kInvalidSocket &&
                  revents_map.find(tr->sp_bridge) != revents_map.end());
      }
      if (active && !DrivePendingConn(pc, now_us)) {
        delete pc;
        pending[i] = pending.back();
        pending.pop_back();
        continue;
      }
      ++i;
    }
  }

  int AcceptNextWaitMs() const {
    for (std::size_t i = 0; i < pending.size(); ++i) {
      const PendingConn* pc = pending[i];
      if (pc == NULL || pc->transport == NULL) {
        continue;
      }
      if (pc->transport->reality_srv.Pending() || pc->transport->fwd_conn.Pending()) {
        return 0;
      }
    }
    return 50;
  }

  void TickPending(std::uint64_t now_us) {
    const std::uint64_t bind_timeout_us =
        static_cast<std::uint64_t>(cfg.bind_timeout_ms > 0 ? cfg.bind_timeout_ms : 5000) * 1000ull;
    std::size_t i = 0;
    while (i < pending.size()) {
      PendingConn* pc = pending[i];
      const std::uint64_t limit =
          (pc->stage == kPendingUnbound) ? bind_timeout_us : kHandshakeTimeoutUs;
      if (now_us >= pc->stage_since_us && now_us - pc->stage_since_us >= limit) {
        if (pc->stage == kPendingUnbound) {
          layer2_reject_count.fetch_add(1, std::memory_order_relaxed);
          if (pc->transport != NULL) {
            pc->transport->CloseWithNotify();
          }
        }
        delete pc;
        pending[i] = pending.back();
        pending.pop_back();
        continue;
      }
      ++i;
    }
  }
};

// ======================== TcpHub 公开接口 ========================

TcpHub::TcpHub() : impl_(new (std::nothrow) Impl()) {}

TcpHub::~TcpHub() { delete impl_; }

bool TcpHub::Start(const TcpHubCfg& cfg) {
  if (impl_ == NULL) {
    return false;
  }
  impl_->StopAll();
  impl_->ClearState();
  if (!impl_->ValidateAndCompileConfig(cfg)) {
    return false;
  }
  impl_->cfg = cfg;
  if (impl_->cfg.workers < 1) {
    impl_->cfg.workers = 1;
  } else if (impl_->cfg.workers > 16) {
    impl_->cfg.workers = 16;
  }
  if (!impl_->accept_wake.Open()) {
    return false;
  }
  if (!BindListenSocket(cfg.listen_ip, cfg.listen_port,
                        &impl_->listen_fd, &impl_->listen_port)) {
    PCLI_LOG_ERROR << "tcpmesh-hub: bind/listen failed on " << cfg.listen_ip
                   << ":" << cfg.listen_port;
    impl_->ClearState();
    return false;
  }
  if (!impl_->RebuildWorkers(impl_->cfg.workers)) {
    impl_->ClearState();
    return false;
  }
  impl_->stop_requested.store(false, std::memory_order_relaxed);
  impl_->started = true;
  return true;
}

bool TcpHub::Run(int workers) {
  if (impl_ == NULL || !impl_->started) {
    return false;
  }
  int w = workers > 0 ? workers : impl_->cfg.workers;
  if (w < 1) {
    w = 1;
  } else if (w > 16) {
    w = 16;
  }
  if (static_cast<int>(impl_->workers.size()) != w) {
    if (!impl_->RebuildWorkers(w)) {
      return false;
    }
  }
  impl_->stop_requested.store(false, std::memory_order_relaxed);
  g_tcphub_sig_stop = 0;
  g_tcphub_sig_wake_fd.store(impl_->accept_wake.WriteFd(), std::memory_order_relaxed);
  void (*prev_int)(int) = ::signal(SIGINT, OnTcpHubSignal);
  void (*prev_term)(int) = ::signal(SIGTERM, OnTcpHubSignal);

  impl_->threaded = true;
  for (std::size_t i = 0; i < impl_->workers.size(); ++i) {
    impl_->workers[i]->StartThread();
  }

  std::vector<net::PollFd> pfds;
  std::unordered_map<int, short> revents_map;
  while (!impl_->stop_requested.load(std::memory_order_relaxed) && !g_tcphub_sig_stop) {
    pfds.clear();
    impl_->AppendAcceptPoll(&pfds, true);
    const int wait_ms = impl_->AcceptNextWaitMs();
    const int pr = pfds.empty() ? 0 : net::Poll(&pfds[0], pfds.size(), wait_ms);
    const std::uint64_t now_us = NowUs();
    if (pr > 0 || wait_ms == 0) {
      revents_map.clear();
      if (pr > 0) {
        for (std::size_t i = 0; i < pfds.size(); ++i) {
          if (pfds[i].revents != 0) {
            revents_map[pfds[i].fd] = pfds[i].revents;
          }
        }
      }
      impl_->ProcessAcceptEvents(revents_map, now_us);
    }
    impl_->TickPending(now_us);
  }

  g_tcphub_sig_wake_fd.store(-1, std::memory_order_relaxed);
  (void)::signal(SIGINT, prev_int);
  (void)::signal(SIGTERM, prev_term);
  impl_->StopAll();
  return true;
}

void TcpHub::Stop() {
  if (impl_ != NULL) {
    impl_->RequestStopAll();
  }
}

void TcpHub::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (impl_ == NULL || !impl_->started || pfds == NULL) {
    return;
  }
  impl_->AppendAcceptPoll(pfds, false);
  if (!impl_->threaded) {
    for (std::size_t i = 0; i < impl_->workers.size(); ++i) {
      impl_->workers[i]->AppendPoll(pfds, false);
    }
  }
}

bool TcpHub::Poll(const std::vector<net::PollFd>& pfds) {
  if (impl_ == NULL || !impl_->started) {
    return false;
  }
  std::unordered_map<int, short> revents_map;
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if (pfds[i].revents != 0) {
      revents_map[pfds[i].fd] = pfds[i].revents;
    }
  }
  const std::uint64_t now_us = NowUs();
  impl_->ProcessAcceptEvents(revents_map, now_us);
  if (!impl_->threaded) {
    for (std::size_t i = 0; i < impl_->workers.size(); ++i) {
      impl_->workers[i]->ProcessEvents(revents_map, now_us);
    }
  }
  return true;
}

void TcpHub::Tick() {
  if (impl_ == NULL || !impl_->started) {
    return;
  }
  const std::uint64_t now_us = NowUs();
  impl_->TickPending(now_us);
  if (!impl_->threaded) {
    for (std::size_t i = 0; i < impl_->workers.size(); ++i) {
      impl_->workers[i]->Tick(now_us);
    }
  }
}

int TcpHub::NextWaitMs() const {
  if (impl_ == NULL || !impl_->started) {
    return 50;
  }
  int wait_ms = impl_->AcceptNextWaitMs();
  if (wait_ms <= 0) {
    return 0;
  }
  if (!impl_->threaded) {
    const std::uint64_t now_us = NowUs();
    for (std::size_t i = 0; i < impl_->workers.size(); ++i) {
      const int w = impl_->workers[i]->NextWaitMs(now_us);
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
      if (wait_ms <= 0) {
        return 0;
      }
    }
  }
  if (wait_ms < 0) {
    return 0;
  }
  if (wait_ms > 50) {
    return 50;
  }
  return wait_ms;
}

std::uint16_t TcpHub::ListenPort() const {
  return impl_ != NULL ? impl_->listen_port : 0;
}

HubStats TcpHub::Stats() const {
  HubStats s;
  if (impl_ == NULL) {
    return s;
  }
  s.layer0_reject_count = impl_->layer0_reject_count.load(std::memory_order_relaxed);
  s.layer1_fallback_count = impl_->layer1_fallback_count.load(std::memory_order_relaxed);
  s.layer2_reject_count = impl_->layer2_reject_count.load(std::memory_order_relaxed);
  s.target_dial_count = impl_->target_dial_count.load(std::memory_order_relaxed);
  for (std::size_t i = 0; i < impl_->workers.size(); ++i) {
    s.active_sessions += impl_->workers[i]->ActiveSessions();
    s.active_streams += impl_->workers[i]->ActiveStreams();
  }
  return s;
}

// ======================== LoadTcpHubConfigFile ========================

namespace {

bool ParseRelayJsonEntry(const json::Json& item, const std::string& session_psk,
                         HubRelayEntry* out, std::string* err_out) {
  if (item.type != json::Json::kObject) {
    *err_out = "relay entry must be object";
    return false;
  }
  const json::Json* j_id = item.Get("relay_id");
  std::int64_t rid = 0;
  if (j_id == NULL || !ParseJsonInt(*j_id, &rid) || rid < 1 || rid > 65535) {
    *err_out = "relay_id must be integer 1..65535";
    return false;
  }
  out->relay_id = static_cast<std::uint16_t>(rid);

  const json::Json* j_cidrs = item.Get("allow_cidrs");
  if (j_cidrs == NULL || j_cidrs->type != json::Json::kArray || j_cidrs->arr.empty()) {
    *err_out = "allow_cidrs must be non-empty array";
    return false;
  }
  for (std::size_t i = 0; i < j_cidrs->arr.size(); ++i) {
    const json::Json& cj = j_cidrs->arr[i];
    CidrRule rule;
    if (cj.type != json::Json::kString || !ParseCidr(cj.text, &rule)) {
      *err_out = "invalid CIDR in allow_cidrs";
      return false;
    }
    out->allow_cidrs.push_back(cj.text);
  }

  const json::Json* j_secret = item.Get("secret");
  if (j_secret == NULL || j_secret->type != json::Json::kString ||
      j_secret->text.empty() || j_secret->text.size() > 255u) {
    *err_out = "relay secret must be 1..255 byte string";
    return false;
  }
  if (ConstTimeStrEq(j_secret->text, session_psk)) {
    *err_out = "relay secret must not equal session_psk";
    return false;
  }
  out->secret = j_secret->text;

  const json::Json* j_snis = item.Get("allowed_snis");
  if (j_snis != NULL) {
    if (j_snis->type != json::Json::kArray) {
      *err_out = "allowed_snis must be array";
      return false;
    }
    for (std::size_t i = 0; i < j_snis->arr.size(); ++i) {
      if (j_snis->arr[i].type != json::Json::kString || j_snis->arr[i].text.empty()) {
        *err_out = "allowed_snis items must be non-empty strings";
        return false;
      }
      out->allowed_snis.push_back(j_snis->arr[i].text);
    }
  }

  const json::Json* j_probe = item.Get("probe_dest");
  if (j_probe != NULL) {
    if (j_probe->type != json::Json::kString ||
        !SplitHostPort(j_probe->text, false, &out->probe_dest_host, &out->probe_dest_port)) {
      *err_out = "invalid probe_dest (expected host:port)";
      return false;
    }
  }

  const json::Json* j_pad = item.Get("target_cert_pad_len");
  if (j_pad != NULL) {
    std::int64_t pad = 0;
    if (!ParseJsonInt(*j_pad, &pad) || pad < 0 || pad > 16384) {
      *err_out = "target_cert_pad_len must be integer 0..16384";
      return false;
    }
    out->target_cert_pad_len = static_cast<std::size_t>(pad);
  }
  return true;
}

bool ParseHubRealitySection(const json::Json& root, TcpHubCfg* cfg, std::string* err_out) {
  const json::Json* j_reality = root.Get("reality");
  if (j_reality == NULL || j_reality->type != json::Json::kObject) {
    *err_out = "missing reality object";
    return false;
  }
  const json::Json* j_priv = j_reality->Get("private_key");
  if (j_priv == NULL || j_priv->type != json::Json::kString ||
      !reality::DecodePrivateKey(j_priv->text, cfg->reality_private_key)) {
    *err_out = "invalid reality.private_key";
    return false;
  }
  const json::Json* j_sids = j_reality->Get("short_ids");
  if (j_sids != NULL) {
    if (j_sids->type != json::Json::kArray) {
      *err_out = "reality.short_ids must be array";
      return false;
    }
    for (std::size_t i = 0; i < j_sids->arr.size(); ++i) {
      if (j_sids->arr[i].type != json::Json::kString) {
        *err_out = "reality.short_ids items must be hex strings";
        return false;
      }
      std::string decoded;
      if (!reality::DecodeShortId(j_sids->arr[i].text, &decoded)) {
        *err_out = "invalid hex in reality.short_ids";
        return false;
      }
      cfg->short_ids.push_back(decoded);
    }
  }
  return true;
}

bool ParseHubOptionalLimits(const json::Json& root, TcpHubCfg* cfg, std::string* err_out) {
  const json::Json* j_workers = root.Get("workers");
  if (j_workers != NULL) {
    std::int64_t v = 0;
    if (!ParseJsonInt(*j_workers, &v) || v < 1 || v > 16) {
      *err_out = "workers must be integer 1..16";
      return false;
    }
    cfg->workers = static_cast<int>(v);
  }
  const json::Json* j_sw = root.Get("stream_win_mb");
  if (j_sw != NULL) {
    std::int64_t v = 0;
    if (!ParseJsonInt(*j_sw, &v) || v < 1 || v > 64) {
      *err_out = "stream_win_mb must be integer 1..64";
      return false;
    }
    cfg->stream_win_mb = static_cast<int>(v);
  }
  const json::Json* j_sm = root.Get("session_mem_mb");
  if (j_sm != NULL) {
    std::int64_t v = 0;
    if (!ParseJsonInt(*j_sm, &v) || v < 4 || v > 512) {
      *err_out = "session_mem_mb must be integer 4..512";
      return false;
    }
    cfg->session_mem_mb = static_cast<int>(v);
  }
  const json::Json* j_ms = root.Get("max_streams");
  if (j_ms != NULL) {
    std::int64_t v = 0;
    if (!ParseJsonInt(*j_ms, &v) || v < 1 || v > static_cast<std::int64_t>(kMaxStreamRecords)) {
      *err_out = "max_streams out of range";
      return false;
    }
    cfg->max_streams = static_cast<std::size_t>(v);
  }
  const json::Json* j_bt = root.Get("bind_timeout_ms");
  if (j_bt != NULL) {
    std::int64_t v = 0;
    if (!ParseJsonInt(*j_bt, &v) || v < 100 || v > 60000) {
      *err_out = "bind_timeout_ms must be integer 100..60000";
      return false;
    }
    cfg->bind_timeout_ms = static_cast<int>(v);
  }
  const json::Json* j_l1_tx = root.Get("l1_tx_kb");
  if (j_l1_tx != NULL) {
    std::int64_t v = 0;
    if (!ParseJsonInt(*j_l1_tx, &v) || v < 0 || v > 65536) {
      *err_out = "l1_tx_kb must be integer 0..65536";
      return false;
    }
    cfg->l1_tx_kb = static_cast<std::size_t>(v);
  }
  const json::Json* j_gt = root.Get("grace_timeout_ms");
  if (j_gt != NULL) {
    std::int64_t v = 0;
    if (!ParseJsonInt(*j_gt, &v) || v < 100 || v > 60000) {
      *err_out = "grace_timeout_ms must be integer 100..60000";
      return false;
    }
    cfg->grace_timeout_ms = static_cast<int>(v);
  }
  return true;
}

}  // namespace

bool LoadTcpHubConfigFile(const std::string& path, TcpHubCfg* out, std::string* err_out) {
  std::string local_err;
  std::string* err = err_out != NULL ? err_out : &local_err;
  err->clear();
  if (out == NULL || path.empty()) {
    *err = "invalid arguments";
    return false;
  }

  std::ifstream ifs(path.c_str(), std::ios::in | std::ios::binary);
  if (!ifs) {
    *err = "cannot open config file";
    return false;
  }
  std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
  if (content.empty()) {
    *err = "empty config file";
    return false;
  }

  json::Json root;
  json::Parser parser(content);
  if (!parser.Parse(&root) || root.type != json::Json::kObject) {
    *err = "invalid JSON object";
    return false;
  }

  TcpHubCfg cfg;
  const json::Json* j_listen = root.Get("listen");
  if (j_listen == NULL || j_listen->type != json::Json::kString ||
      !SplitHostPort(j_listen->text, true, &cfg.listen_ip, &cfg.listen_port)) {
    *err = "missing or invalid listen (expected IP:PORT)";
    return false;
  }

  const json::Json* j_lan = root.Get("allow_plain_fwd_lan");
  if (j_lan != NULL) {
    if (j_lan->type != json::Json::kBool) {
      *err = "allow_plain_fwd_lan must be boolean";
      return false;
    }
    cfg.allow_plain_fwd_lan = j_lan->flag;
  }

  const json::Json* j_ftls = root.Get("fwd_tls");
  if (j_ftls != NULL) {
    if (j_ftls->type != json::Json::kObject) {
      *err = "fwd_tls must be object";
      return false;
    }
    const json::Json* j_en = j_ftls->Get("enabled");
    if (j_en != NULL) {
      if (j_en->type != json::Json::kBool) {
        *err = "fwd_tls.enabled must be boolean";
        return false;
      }
      cfg.fwd_tls_enabled = j_en->flag;
    }
    const json::Json* j_cert = j_ftls->Get("cert");
    const json::Json* j_key = j_ftls->Get("key");
    if (j_cert != NULL && j_cert->type == json::Json::kString) {
      cfg.fwd_tls_cert_path = j_cert->text;
    }
    if (j_key != NULL && j_key->type == json::Json::kString) {
      cfg.fwd_tls_key_path = j_key->text;
    }
    if (cfg.fwd_tls_enabled && (cfg.fwd_tls_cert_path.empty() || cfg.fwd_tls_key_path.empty())) {
      *err = "fwd_tls enabled requires cert and key paths";
      return false;
    }
  }

  const json::Json* j_psk = root.Get("session_psk");
  if (j_psk == NULL || j_psk->type != json::Json::kString ||
      j_psk->text.empty() || j_psk->text.size() > 255u) {
    *err = "session_psk must be 1..255 byte string";
    return false;
  }
  cfg.session_psk = j_psk->text;

  if (!ParseHubRealitySection(root, &cfg, err)) {
    return false;
  }

  const json::Json* j_relays = root.Get("relays");
  if (j_relays == NULL || j_relays->type != json::Json::kArray || j_relays->arr.empty()) {
    *err = "relays must be non-empty array";
    return false;
  }
  std::map<std::uint16_t, bool> seen_ids;
  for (std::size_t i = 0; i < j_relays->arr.size(); ++i) {
    HubRelayEntry entry;
    if (!ParseRelayJsonEntry(j_relays->arr[i], cfg.session_psk, &entry, err)) {
      return false;
    }
    if (seen_ids.find(entry.relay_id) != seen_ids.end()) {
      *err = "duplicate relay_id in relays";
      return false;
    }
    seen_ids[entry.relay_id] = true;
    cfg.relays.push_back(entry);
  }

  if (!ParseHubOptionalLimits(root, &cfg, err)) {
    return false;
  }

  *out = cfg;
  return true;
}

#else  // defined(_WIN32)

struct TcpHub::Impl {};
TcpHub::TcpHub() : impl_(NULL) {}
TcpHub::~TcpHub() {}
bool TcpHub::Start(const TcpHubCfg&) { return false; }
bool TcpHub::Run(int) { return false; }
void TcpHub::Stop() {}
void TcpHub::AppendPoll(std::vector<net::PollFd>*) const {}
bool TcpHub::Poll(const std::vector<net::PollFd>&) { return false; }
void TcpHub::Tick() {}
int TcpHub::NextWaitMs() const { return 1000; }
std::uint16_t TcpHub::ListenPort() const { return 0; }
HubStats TcpHub::Stats() const { return HubStats(); }
bool LoadTcpHubConfigFile(const std::string&, TcpHubCfg*, std::string* err_out) {
  if (err_out != NULL) {
    *err_out = "tcpmesh hub not supported on Windows";
  }
  return false;
}

#endif  // !defined(_WIN32)

}  // namespace tcpmesh
}  // namespace pcli
