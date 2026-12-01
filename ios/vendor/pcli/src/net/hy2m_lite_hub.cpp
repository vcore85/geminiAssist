#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/net/hy2m_lite.hpp"
#include "hy2m_lite_engine.hpp"
#include "hy2m_lite_wire.hpp"

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/epoll.h>
#include <sys/eventfd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "pcli/log.hpp"

#if !defined(MSG_NOSIGNAL)
#define MSG_NOSIGNAL 0
#endif

namespace pcli {
namespace hy2ml {

namespace {

const std::uint8_t kLfwdData = 0x01;
const std::uint8_t kLfwdKeepalive = 0x02;
const std::uint8_t kLfwdHelloAck = 0x80;

const int kBurst = 128;
const std::size_t kMaxUdpPayload = 2048;
const std::size_t kMaxSessions = 256;
const std::size_t kMaxUdpSocketsPerSession = 64;
const std::size_t kReplayCacheSize = 4096;
const std::size_t kRouteHintMask = 1023;
const std::size_t kHubTcpHighWater = 2u * 1024u * 1024u;
const std::size_t kHubTcpLowWater = 1u * 1024u * 1024u;

const std::uint64_t kReapIntervalUs = 200000ull;
const std::uint64_t kRelayDeadUs = 30000000ull;     ///< 30s 中继超时判定离线
const std::uint64_t kHelloRetryWindowUs = 10000000ull;
const std::uint64_t kHelloMinRetryUs = 250000ull;
/// 最早可接受未来 120s 的 Hello，至时间戳过期最多需保留 241s。
const std::uint64_t kHelloReplayUs = 241000000ull;
const std::uint64_t kSessionIdleUs = 180000000ull;  ///< 180s 会话空闲回收
const std::uint64_t kUdpIdleUs = 120000000ull;      ///< 120s 上游 UDP 套接字回收

/// 全局信号唤醒写端（异步信号安全）。
std::atomic<int> g_hub_wake_fd(-1);
volatile sig_atomic_t g_hub_sig_stop = 0;

void OnHubSignalStop(int) {
  g_hub_sig_stop = 1;
  const int fd = g_hub_wake_fd.load(std::memory_order_relaxed);
  if (fd >= 0) {
    const char b = 1;
    const ssize_t ignored = ::write(fd, &b, 1);
    (void)ignored;
  }
}

std::uint64_t NowUs() {
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec) / 1000ull;
}

std::uint64_t NowRealSec() {
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_REALTIME, &ts);
  return ts.tv_sec > 0 ? static_cast<std::uint64_t>(ts.tv_sec) : 0ull;
}

bool SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

bool SetCloseOnExec(int fd) {
  const int flags = ::fcntl(fd, F_GETFD, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

void TuneHubUdpSocket(int fd) {
  if (fd < 0) return;
  int buf_size = 8 * 1024 * 1024;
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));
}

bool TokenEquals(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  std::uint8_t diff = 0;
  for (std::size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

bool SameAddr(const sockaddr_in& a, const sockaddr_in& b) {
  return a.sin_addr.s_addr == b.sin_addr.s_addr && a.sin_port == b.sin_port;
}

bool IsLoopback(std::uint32_t ip_be) {
  return (ntohl(ip_be) >> 24) == 127u;
}

std::uint16_t GetBe16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                    static_cast<std::uint16_t>(p[1]));
}

std::uint32_t GetBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

void PutBe16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
  p[1] = static_cast<std::uint8_t>(v & 0xffu);
}

void PutBe32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
  p[3] = static_cast<std::uint8_t>(v & 0xffu);
}

bool ContainsIp(const std::vector<std::uint32_t>& list, std::uint32_t ip_be) {
  for (std::size_t i = 0; i < list.size(); ++i) {
    if (list[i] == ip_be) return true;
  }
  return false;
}

/// 解析 IPv4 字面量（无阻塞快路径）或域名（IPv4）。
bool ResolveIpv4(const std::string& host, std::uint16_t port, int socktype,
                 sockaddr_in* out) {
  if (out == NULL || host.empty() || port == 0) return false;
  std::memset(out, 0, sizeof(*out));
  out->sin_family = AF_INET;
  out->sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &out->sin_addr) == 1) {
    return true;
  }
  addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = socktype;
  addrinfo* res = NULL;
  if (::getaddrinfo(host.c_str(), NULL, &hints, &res) != 0 || res == NULL) {
    return false;
  }
  const sockaddr_in* sa = reinterpret_cast<const sockaddr_in*>(res->ai_addr);
  out->sin_addr = sa->sin_addr;
  ::freeaddrinfo(res);
  return true;
}

/// 已注册的 pcli-lfwd/1 中继记录。
struct RelayEntry {
  sockaddr_in peer;
  std::uint32_t source_ip_be;
  std::uint32_t advertise_ip_be;
  std::uint8_t role;
  std::uint8_t relay_group;
  bool alive;
  std::shared_ptr<std::atomic<bool> > registration;
  std::uint64_t last_seen_us;
  std::vector<std::uint16_t> ports;

  RelayEntry()
      : source_ip_be(0),
        advertise_ip_be(0),
        role(kRoleBoth),
        relay_group(0),
        alive(false),
        last_seen_us(0) {
    std::memset(&peer, 0, sizeof(peer));
  }
};

/// WAN 入包来源与回程路由（中继或直连）。
struct PathRoute {
  bool bound;
  bool via_relay;
  sockaddr_in peer;
  std::uint16_t listen_port;
  std::uint32_t path_tag;
  std::uint8_t role;
  std::uint8_t relay_group;
  std::shared_ptr<std::atomic<bool> > registration;
  std::uint32_t latest_seq;

  PathRoute()
      : bound(false),
        via_relay(false),
        listen_port(0),
        path_tag(0),
        role(kRoleBoth),
        relay_group(0),
        latest_seq(0) {
    std::memset(&peer, 0, sizeof(peer));
  }

  bool CanUse() const {
    return bound && (!via_relay ||
        (registration && registration->load(std::memory_order_acquire)));
  }

  bool SameEndpoint(const PathRoute& o) const {
    return via_relay == o.via_relay && SameAddr(peer, o.peer) &&
           listen_port == o.listen_port && path_tag == o.path_tag &&
           registration == o.registration;
  }
};

/// 直到时间戳过期都不驱逐 Salt。仅待确认、原路由上的相同请求可重发原密文。
struct HelloReplayEntry {
  PathRoute route;
  std::vector<std::uint8_t> request;
  std::vector<std::uint8_t> response;
  std::shared_ptr<std::atomic<bool> > confirmed;
  std::uint64_t created_us;
  std::uint64_t last_send_us;
};

using HelloSalt = std::array<std::uint8_t, 12>;
struct SaltReplayCache {
  std::map<HelloSalt, HelloReplayEntry> entries;
  std::deque<HelloSalt> insertion_order;

  void Expire(std::uint64_t now_us) {
    while (!insertion_order.empty()) {
      const auto it = entries.find(insertion_order.front());
      if (now_us - it->second.created_us < kHelloReplayUs) break;
      entries.erase(it);
      insertion_order.pop_front();
    }
  }
};

/// 上游非阻塞 TCP 流状态。
struct UpstreamTcp {
  int fd;
  bool connecting;
  bool connected;
  bool up_eof;
  bool down_eof;
  bool backpressured;
  std::uint32_t epoll_events;
  std::uint64_t last_active_us;
  std::size_t last_tx_pending;
  std::vector<std::uint8_t> write_buf;
  std::size_t write_off;

  UpstreamTcp()
      : fd(-1),
        connecting(false),
        connected(false),
        up_eof(false),
        down_eof(false),
        backpressured(false),
        epoll_events(0),
        last_active_us(0),
        last_tx_pending(0),
        write_off(0) {}
};

/// 上游非阻塞 UDP 套接字状态。
struct UpstreamUdp {
  int fd;
  std::uint64_t last_active_us;
  std::string host;
  std::string peer_ip;
  std::uint16_t port;

  UpstreamUdp() : fd(-1), last_active_us(0), port(0) {}
};

/// 单个已认证客户端会话。
struct Session {
  std::uint16_t session_id;
  SessionKeys keys;
  std::shared_ptr<std::atomic<bool> > confirmed;
  std::unique_ptr<SessionEngine> engine;
  PathRoute routes[kMaxPaths];
  std::map<std::uint16_t, UpstreamTcp> tcp_streams;
  std::map<std::uint16_t, UpstreamUdp> udp_sockets;
  std::uint64_t last_rx_us;
  std::size_t backpressured_count;
  std::uint64_t diag_last_us;   ///< 诊断日志上次输出时刻
  std::uint64_t diag_last_dlv;  ///< 诊断日志上次累计交付字节

  Session()
      : session_id(0),
        last_rx_us(0),
        backpressured_count(0),
        diag_last_us(0),
        diag_last_dlv(0) {}
};

inline std::size_t HashPathRoute(const PathRoute& src) {
  std::uint64_t k =
      (static_cast<std::uint64_t>(src.peer.sin_addr.s_addr) << 32) ^
      (static_cast<std::uint64_t>(src.peer.sin_port) << 16) ^
      static_cast<std::uint64_t>(src.path_tag) ^
      (static_cast<std::uint64_t>(src.listen_port) << 1);
  k ^= (k >> 33);
  k *= 0xff51afd7ed558ccdull;
  k ^= (k >> 33);
  return static_cast<std::size_t>(k) & kRouteHintMask;
}

/// 跨 worker 会话路由表项（Worker 0 分发只读查询 k_hdr_c2s）。
struct SharedSessionSlot {
  std::atomic<bool> active;
  int worker_idx;
  SessionKeys keys;
  SharedSessionSlot() : active(false), worker_idx(0) {}
};

struct SharedSessionTable {
  SharedSessionSlot slots[kMaxSessions + 1];
  std::atomic<int> worker_load[16];
  std::atomic<std::uint16_t> route_sid_hint[kRouteHintMask + 1];
  std::atomic<std::uint16_t> last_matched_sid;
  SharedSessionTable() : last_matched_sid(0) {
    for (auto& hint : route_sid_hint) hint.store(0, std::memory_order_relaxed);
    for (int i = 0; i < 16; ++i) {
      worker_load[i].store(0, std::memory_order_relaxed);
    }
  }
};

enum HubInboxMsgType : std::uint8_t {
  kHubMsgPacket = 1,
  kHubMsgNewSession = 2,
  kHubMsgPathTable = 3
};

struct HubInboxItem {
  std::uint8_t type;
  std::uint16_t sid;
  std::uint64_t now_us;
  PktHeader hdr;
  PathRoute src;
  SessionKeys keys;
  std::shared_ptr<std::atomic<bool> > confirmed;
  std::size_t wire_len;
  std::uint8_t wire[kMaxWirePacket];
  std::vector<PathTableEntry> path_table;

  HubInboxItem() : type(0), sid(0), now_us(0), wire_len(0) {}
};

struct HubInbox {
  static const unsigned kCapacity = 2048;
  std::array<HubInboxItem, kCapacity> items;
  std::atomic<unsigned> head;
  std::atomic<unsigned> tail;
  int wake_r;
  int wake_w;
  bool is_eventfd;

  HubInbox() : head(0), tail(0), wake_r(-1), wake_w(-1), is_eventfd(false) {}

  ~HubInbox() {
    if (wake_r >= 0) ::close(wake_r);
    if (!is_eventfd && wake_w >= 0) ::close(wake_w);
  }

  bool Init() {
#if defined(__linux__)
    const int efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd >= 0) {
      wake_r = efd;
      wake_w = efd;
      is_eventfd = true;
      return true;
    }
#endif
    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0) return false;
    if (!SetNonBlock(fds[0]) || !SetNonBlock(fds[1]) ||
        !SetCloseOnExec(fds[0]) || !SetCloseOnExec(fds[1])) {
      ::close(fds[0]);
      ::close(fds[1]);
      return false;
    }
    wake_r = fds[0];
    wake_w = fds[1];
    is_eventfd = false;
    return true;
  }

  void Wake() {
    if (wake_w < 0) return;
    if (is_eventfd) {
      const std::uint64_t one = 1;
      const ssize_t ignored = ::write(wake_w, &one, sizeof(one));
      (void)ignored;
    } else {
      const char b = 1;
      const ssize_t ignored = ::write(wake_w, &b, 1);
      (void)ignored;
    }
  }

  void DrainWake() {
    if (wake_r < 0) return;
    if (is_eventfd) {
      std::uint64_t val = 0;
      const ssize_t ignored = ::read(wake_r, &val, sizeof(val));
      (void)ignored;
    } else {
      char buf[64];
      while (::read(wake_r, buf, sizeof(buf)) > 0) {}
    }
  }

  bool PushPacket(std::uint16_t sid, const PktHeader& hdr,
                  const PathRoute& src, const std::uint8_t* wire,
                  std::size_t wire_len, std::uint64_t now_us) {
    if (wire_len == 0 || wire_len > kMaxWirePacket) return false;
    const unsigned h = head.load(std::memory_order_relaxed);
    if (h - tail.load(std::memory_order_acquire) == kCapacity) return false;
    HubInboxItem& it = items[h % kCapacity];
    it.type = kHubMsgPacket;
    it.sid = sid;
    it.now_us = now_us;
    it.hdr = hdr;
    it.src = src;
    it.wire_len = wire_len;
    std::memcpy(it.wire, wire, wire_len);
    head.store(h + 1, std::memory_order_release);
    return true;
  }

  /// 单生产者：先预留，再公布会话，最后对 owner 提交消息。
  HubInboxItem* PrepareNewSession() {
    const unsigned h = head.load(std::memory_order_relaxed);
    if (h - tail.load(std::memory_order_acquire) == kCapacity) return NULL;
    return &items[h % kCapacity];
  }

  void CommitNewSession() {
    head.store(head.load(std::memory_order_relaxed) + 1u, std::memory_order_release);
  }

  bool PushPathTable(const std::vector<PathTableEntry>& tbl,
                     std::uint64_t now_us) {
    const unsigned h = head.load(std::memory_order_relaxed);
    if (h - tail.load(std::memory_order_acquire) == kCapacity) return false;
    HubInboxItem& it = items[h % kCapacity];
    it.type = kHubMsgPathTable;
    it.now_us = now_us;
    it.path_table = tbl;
    head.store(h + 1, std::memory_order_release);
    return true;
  }
};

/// 套接字反查表项（O(log N) 事件分发）。
struct FdRef {
  std::uint16_t session_id;
  std::uint16_t id;
  bool is_udp;

  FdRef() : session_id(0), id(0), is_udp(false) {}
  FdRef(std::uint16_t s, std::uint16_t i, bool u)
      : session_id(s), id(i), is_udp(u) {}
};

/// 批量 UDP 发送缓冲（Linux 使用 sendmmsg，其它 POSIX 退回 sendto）。
struct UdpTxBatch {
  int count;
  sockaddr_in dsts[kBurst];
  std::uint8_t bufs[kBurst][kMaxWirePacket + kLfwdHdrLen];
  std::size_t lens[kBurst];
#if defined(__linux__)
  iovec iovs[kBurst];
  mmsghdr msgs[kBurst];
#endif

  UdpTxBatch() : count(0) {
    std::memset(dsts, 0, sizeof(dsts));
    std::memset(lens, 0, sizeof(lens));
#if defined(__linux__)
    std::memset(msgs, 0, sizeof(msgs));
    for (int i = 0; i < kBurst; ++i) {
      iovs[i].iov_base = bufs[i];
      iovs[i].iov_len = 0;
      msgs[i].msg_hdr.msg_name = &dsts[i];
      msgs[i].msg_hdr.msg_namelen = sizeof(dsts[i]);
      msgs[i].msg_hdr.msg_iov = &iovs[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
    }
#endif
  }

  void Flush(int fd) {
    if (count <= 0 || fd < 0) {
      count = 0;
      return;
    }
#if defined(__linux__)
    for (int i = 0; i < count; ++i) {
      iovs[i].iov_len = lens[i];
      msgs[i].msg_hdr.msg_namelen = sizeof(dsts[i]);
      msgs[i].msg_hdr.msg_flags = 0;
      msgs[i].msg_len = 0;
    }
    int sent = 0;
    while (sent < count) {
      const int rc = ::sendmmsg(
          fd, msgs + sent, static_cast<unsigned int>(count - sent), MSG_DONTWAIT);
      if (rc > 0) {
        sent += rc;
        continue;
      }
      if (rc < 0 && errno == EINTR) continue;
      break;
    }
#else
    for (int i = 0; i < count; ++i) {
      (void)::sendto(fd, bufs[i], lens[i], MSG_DONTWAIT,
                     reinterpret_cast<const sockaddr*>(&dsts[i]),
                     sizeof(dsts[i]));
    }
#endif
    count = 0;
  }

  std::uint8_t* PrepareSlot(int fd, const PathRoute& route) {
    if (count >= kBurst) Flush(fd);
    std::uint8_t* dst = bufs[count];
    if (route.via_relay) {
      dst[0] = kLfwdData;
      dst[1] = 0;
      PutBe16(dst + 2, route.listen_port);
      PutBe32(dst + 4, route.path_tag);
      return dst + kLfwdHdrLen;
    }
    return dst;
  }

  void CommitSlot(int fd, const PathRoute& route, std::size_t wire_len) {
    if (wire_len == 0 || wire_len > kMaxWirePacket) return;
    dsts[count] = route.peer;
    lens[count] = route.via_relay ? (kLfwdHdrLen + wire_len) : wire_len;
    ++count;
    if (count >= kBurst) Flush(fd);
  }

  bool Push(int fd, const PathRoute& route, const std::uint8_t* wire,
            std::size_t wire_len) {
    if (wire_len == 0 || wire_len > kMaxWirePacket) return false;
    std::uint8_t* slot = PrepareSlot(fd, route);
    std::memcpy(slot, wire, wire_len);
    CommitSlot(fd, route, wire_len);
    return true;
  }
};

/// 批量 UDP 接收缓冲（放堆上避免大栈帧）。
struct UdpRxBatch {
  sockaddr_in froms[kBurst];
  std::uint8_t bufs[kBurst][kMaxUdpPayload];
#if defined(__linux__)
  iovec iovs[kBurst];
  mmsghdr msgs[kBurst];
#endif

  UdpRxBatch() {
    std::memset(froms, 0, sizeof(froms));
#if defined(__linux__)
    std::memset(msgs, 0, sizeof(msgs));
    for (int i = 0; i < kBurst; ++i) {
      iovs[i].iov_base = bufs[i];
      iovs[i].iov_len = sizeof(bufs[i]);
      msgs[i].msg_hdr.msg_name = &froms[i];
      msgs[i].msg_hdr.msg_namelen = sizeof(froms[i]);
      msgs[i].msg_hdr.msg_iov = &iovs[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
    }
#endif
  }
};

}  // namespace

struct LiteHub::Impl {
  LiteHubCfg cfg;
  int udp_fd;
  bool owns_udp_fd;
  int worker_idx;
  int total_workers;
  int next_worker_rr;
  std::uint16_t listen_port;
  int stop_pipe[2];
  int epoll_fd;
  std::atomic<bool> stop_requested;
  std::atomic<bool> running;

  std::vector<RelayEntry> relays;
  std::map<std::uint32_t, std::uint8_t> ip_to_group;
  std::uint8_t next_group;

  SaltReplayCache replay_cache;
  SharedSessionTable local_shared_table;
  SharedSessionTable* shared_table;
  std::unique_ptr<HubInbox> inbox;
  std::vector<std::unique_ptr<Impl> > sub_workers;

  std::map<std::uint16_t, std::unique_ptr<Session> > sessions;
  std::uint16_t next_session_id;
  std::map<int, FdRef> fd_map;
  std::vector<FdRef> fd_table;

  std::unique_ptr<UdpRxBatch> rx_batch;
  std::unique_ptr<UdpTxBatch> tx_batch;

  bool has_more_tx;

  Impl()
      : udp_fd(-1),
        owns_udp_fd(true),
        worker_idx(0),
        total_workers(1),
        next_worker_rr(0),
        listen_port(0),
        epoll_fd(-1),
        stop_requested(false),
        running(false),
        next_group(1),
        shared_table(&local_shared_table),
        next_session_id(1),
        rx_batch(new UdpRxBatch()),
        tx_batch(new UdpTxBatch()),
        has_more_tx(false) {
    stop_pipe[0] = -1;
    stop_pipe[1] = -1;
  }

  ~Impl() { CloseAll(); }

  void SetFdRef(int fd, const FdRef& ref) {
    if (fd < 0) return;
    fd_map[fd] = ref;
    if (fd < 65536) {
      const std::size_t idx = static_cast<std::size_t>(fd);
      if (idx >= fd_table.size()) {
        std::size_t next_sz = fd_table.empty() ? 256u : (fd_table.size() * 2u);
        if (next_sz <= idx) next_sz = idx + 1u;
        fd_table.resize(next_sz);
      }
      fd_table[idx] = ref;
    }
  }

  void ClearFdRef(int fd) {
    if (fd < 0) return;
    fd_map.erase(fd);
    const std::size_t idx = static_cast<std::size_t>(fd);
    if (idx < fd_table.size()) {
      fd_table[idx] = FdRef();
    }
  }

  const FdRef* LookupFdRef(int fd) const {
    if (fd < 0) return NULL;
    const std::size_t idx = static_cast<std::size_t>(fd);
    if (idx < fd_table.size()) {
      const FdRef& r = fd_table[idx];
      return (r.session_id != 0) ? &r : NULL;
    }
    std::map<int, FdRef>::const_iterator it = fd_map.find(fd);
    return (it != fd_map.end()) ? &it->second : NULL;
  }

  void EpollAdd(int fd, std::uint32_t events) {
#if defined(__linux__)
    if (epoll_fd < 0 || fd < 0) return;
    epoll_event ev;
    std::memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.fd = fd;
    if (::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev) != 0 && errno == EEXIST) {
      (void)::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev);
    }
#else
    (void)fd;
    (void)events;
#endif
  }

  void EpollMod(int fd, std::uint32_t events) {
#if defined(__linux__)
    if (epoll_fd < 0 || fd < 0) return;
    epoll_event ev;
    std::memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.fd = fd;
    (void)::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev);
#else
    (void)fd;
    (void)events;
#endif
  }

  void EpollDel(int fd) {
#if defined(__linux__)
    if (epoll_fd < 0 || fd < 0) return;
    (void)::epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, NULL);
#else
    (void)fd;
#endif
  }

  void SyncTcpEpollWithPending(Session* sess, UpstreamTcp* u,
                               std::size_t tx_pending) {
#if defined(__linux__)
    if (epoll_fd < 0 || u->fd < 0) return;
    std::uint32_t want = 0;
    if (u->connecting) {
      want = EPOLLOUT;
    } else {
      if (!u->up_eof) {
        // 迟滞水位控制：满 512KiB 暂停 EPOLLIN，排空至 <= 256KiB 再恢复，消除 epoll_ctl 抖动与大缓冲膨胀。
        const bool had_in = (u->epoll_events & EPOLLIN) != 0;
        const std::size_t thresh = had_in ? kHubTcpHighWater : kHubTcpLowWater;
        if (tx_pending < thresh) {
          want |= EPOLLIN;
          if (u->backpressured) {
            u->backpressured = false;
            if (sess != NULL && sess->backpressured_count > 0) {
              sess->backpressured_count--;
            }
          }
        } else if (!u->backpressured) {
          u->backpressured = true;
          if (sess != NULL) sess->backpressured_count++;
        }
      }
      if (u->write_off < u->write_buf.size()) {
        want |= EPOLLOUT;
      }
    }
    if (want != u->epoll_events) {
      if (want == 0) {
        // Linux epoll 即使 events==0 仍持续触发 EPOLLHUP/EPOLLERR，必须 DEL。
        EpollDel(u->fd);
      } else if (u->epoll_events == 0) {
        EpollAdd(u->fd, want);
      } else {
        EpollMod(u->fd, want);
      }
      u->epoll_events = want;
    }
#else
    (void)sess;
    (void)u;
    (void)tx_pending;
#endif
  }

  void SyncTcpEpoll(Session* sess, std::uint16_t sid, UpstreamTcp* u) {
    SyncTcpEpollWithPending(sess, u, sess->engine->StreamTxPending(sid));
  }

  void CloseTcpFd(Session* sess, UpstreamTcp* u) {
    if (u->backpressured) {
      u->backpressured = false;
      if (sess != NULL && sess->backpressured_count > 0) {
        sess->backpressured_count--;
      }
    }
    if (u->fd < 0) return;
    if (u->epoll_events != 0) {
      EpollDel(u->fd);
      u->epoll_events = 0;
    }
    ClearFdRef(u->fd);
    ::close(u->fd);
    u->fd = -1;
  }

  void CloseUdpFd(UpstreamUdp* u) {
    if (u->fd < 0) return;
    EpollDel(u->fd);
    ClearFdRef(u->fd);
    ::close(u->fd);
    u->fd = -1;
  }

  void UnregisterSharedSession(std::uint16_t sid) {
    if (shared_table == NULL || sid == 0 || sid > kMaxSessions) return;
    SharedSessionSlot& slot = shared_table->slots[sid];
    const int w = slot.worker_idx;
    if (slot.active.exchange(false, std::memory_order_acq_rel)) {
      if (w >= 0 && w < 16) {
        shared_table->worker_load[w].fetch_sub(1, std::memory_order_relaxed);
      }
    }
  }

  void CloseSession(Session* sess) {
    if (sess == NULL) return;
    sess->confirmed->store(true, std::memory_order_release);
    UnregisterSharedSession(sess->session_id);
    for (std::map<std::uint16_t, UpstreamTcp>::iterator it =
             sess->tcp_streams.begin();
         it != sess->tcp_streams.end(); ++it) {
      CloseTcpFd(sess, &it->second);
    }
    sess->tcp_streams.clear();
    sess->backpressured_count = 0;
    for (std::map<std::uint16_t, UpstreamUdp>::iterator it =
             sess->udp_sockets.begin();
         it != sess->udp_sockets.end(); ++it) {
      CloseUdpFd(&it->second);
    }
    sess->udp_sockets.clear();
  }

  void CloseAll() {
    for (std::size_t i = 0; i < sub_workers.size(); ++i) {
      if (sub_workers[i]) sub_workers[i]->CloseAll();
    }
    sub_workers.clear();
    for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
             sessions.begin();
         it != sessions.end(); ++it) {
      CloseSession(it->second.get());
    }
    sessions.clear();
    fd_map.clear();
    fd_table.clear();
    if (epoll_fd >= 0) {
      ::close(epoll_fd);
      epoll_fd = -1;
    }
    if (owns_udp_fd && udp_fd >= 0) {
      ::close(udp_fd);
      udp_fd = -1;
    }
    if (stop_pipe[0] >= 0) {
      ::close(stop_pipe[0]);
      stop_pipe[0] = -1;
    }
    if (stop_pipe[1] >= 0) {
      ::close(stop_pipe[1]);
      stop_pipe[1] = -1;
    }
    listen_port = 0;
  }

  void WakeStop() {
    stop_requested.store(true, std::memory_order_release);
    if (stop_pipe[1] >= 0) {
      const char b = 1;
      const ssize_t ignored = ::write(stop_pipe[1], &b, 1);
      (void)ignored;
    }
    if (inbox) inbox->Wake();
  }

  std::uint32_t ResolveAdvertiseIp(std::uint32_t source_ip_be) const {
    for (std::size_t i = 0; i < cfg.relay_advertise.size(); ++i) {
      if (cfg.relay_advertise[i].source_be == source_ip_be &&
          cfg.relay_advertise[i].public_be != 0) {
        return cfg.relay_advertise[i].public_be;
      }
    }
    return source_ip_be;
  }

  std::uint8_t ResolveRelayRole(std::uint32_t source_ip_be) const {
    if (cfg.relay_up.empty() && cfg.relay_down.empty()) return kRoleBoth;
    std::uint8_t role = 0;
    if (ContainsIp(cfg.relay_up, source_ip_be)) role |= kRoleUp;
    if (ContainsIp(cfg.relay_down, source_ip_be)) role |= kRoleDown;
    return role;
  }

  std::uint8_t AssignRelayGroup(std::uint32_t source_ip_be) {
    std::map<std::uint32_t, std::uint8_t>::iterator it =
        ip_to_group.find(source_ip_be);
    if (it != ip_to_group.end()) return it->second;
    std::uint8_t g = next_group++;
    if (g == 0) g = next_group++;
    ip_to_group[source_ip_be] = g;
    return g;
  }

  RelayEntry* FindRelay(const sockaddr_in& peer) {
    for (std::size_t i = 0; i < relays.size(); ++i) {
      if (SameAddr(relays[i].peer, peer)) return &relays[i];
    }
    return NULL;
  }

  void BuildPathTable(std::vector<PathTableEntry>* out) const {
    out->clear();
    for (std::size_t i = 0; i < relays.size(); ++i) {
      const RelayEntry& r = relays[i];
      if (!r.alive || r.ports.empty()) continue;
      std::vector<std::uint16_t> sorted = r.ports;
      std::sort(sorted.begin(), sorted.end());
      sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
      const std::uint8_t roles[2] = {kRoleUp, kRoleDown};
      for (int ri = 0; ri < 2; ++ri) {
        if ((r.role & roles[ri]) == 0) continue;
        std::size_t idx = 0;
        while (idx < sorted.size() && out->size() < 255u) {
          const std::uint16_t start = sorted[idx];
          std::uint8_t run = 1;
          while (idx + run < sorted.size() && run < 255u &&
                 sorted[idx + run] ==
                     static_cast<std::uint16_t>(start + run)) {
            ++run;
          }
          PathTableEntry e;
          e.role = roles[ri];
          e.ip_be = r.advertise_ip_be;
          e.port = start;
          e.nport = run;
          out->push_back(e);
          idx += run;
        }
      }
    }
  }

  void BroadcastPathTable() {
    std::vector<PathTableEntry> tbl;
    BuildPathTable(&tbl);
    if (tbl.empty()) return;
    for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
             sessions.begin();
         it != sessions.end(); ++it) {
      it->second->engine->QueuePathTable(tbl);
    }
    const std::uint64_t now_us = NowUs();
    for (std::size_t i = 0; i < sub_workers.size(); ++i) {
      if (sub_workers[i] && sub_workers[i]->inbox) {
        if (sub_workers[i]->inbox->PushPathTable(tbl, now_us)) {
          sub_workers[i]->inbox->Wake();
        }
      }
    }
  }

  void HandleRelayHello(const sockaddr_in& from, const std::uint8_t* data,
                        std::size_t len, std::uint64_t now_us) {
    std::string token;
    std::vector<std::uint16_t> ports;
    if (!DecodeLfwdHello(data, len, &token, &ports)) return;
    if (!TokenEquals(token, cfg.token)) return;
    std::sort(ports.begin(), ports.end());
    ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
    if (ports.empty() || ports.front() == 0) return;
    const std::uint32_t src_ip = from.sin_addr.s_addr;
    const std::uint8_t role = ResolveRelayRole(src_ip);
    if (role == 0) return;

    RelayEntry* entry = FindRelay(from);
    bool changed = false;
    if (entry == NULL) {
      RelayEntry r;
      r.peer = from;
      r.source_ip_be = src_ip;
      r.advertise_ip_be = ResolveAdvertiseIp(src_ip);
      r.role = role;
      r.relay_group = AssignRelayGroup(src_ip);
      r.alive = true;
      r.registration = std::make_shared<std::atomic<bool> >(true);
      r.last_seen_us = now_us;
      r.ports = ports;
      relays.push_back(r);
      changed = true;
    } else {
      if (!entry->alive || entry->ports != ports || entry->role != role) {
        entry->registration->store(false, std::memory_order_release);
        entry->registration = std::make_shared<std::atomic<bool> >(true);
        changed = true;
      }
      entry->role = role;
      entry->advertise_ip_be = ResolveAdvertiseIp(src_ip);
      entry->alive = true;
      entry->last_seen_us = now_us;
      entry->ports = ports;
    }

    const std::uint8_t ack[5] = {'H', 'M', 'L', 'F', kLfwdHelloAck};
    (void)::sendto(udp_fd, ack, sizeof(ack), MSG_DONTWAIT,
                   reinterpret_cast<const sockaddr*>(&from), sizeof(from));
    if (changed) BroadcastPathTable();
  }

  std::uint16_t AllocSessionId() {
    for (std::size_t tries = 0; tries < kMaxSessions; ++tries) {
      std::uint16_t sid = next_session_id++;
      if (sid == 0 || sid > kMaxSessions) {
        sid = 1;
        next_session_id = 2;
      }
      if (shared_table != NULL &&
          shared_table->slots[sid].active.load(std::memory_order_acquire)) {
        continue;
      }
      if (sessions.find(sid) == sessions.end()) return sid;
    }
    return 0;
  }

  int PickTargetWorker() {
    if (total_workers <= 1 || sub_workers.empty()) return 0;
    int best_w = 0;
    int best_load = 0x7fffffff;
    for (int k = 0; k < total_workers; ++k) {
      int w = (next_worker_rr + k) % total_workers;
      int load = shared_table->worker_load[w].load(std::memory_order_relaxed);
      if (load < best_load) {
        best_load = load;
        best_w = w;
      }
    }
    next_worker_rr = (best_w + 1) % total_workers;
    return best_w;
  }

  void BindSessionPath(Session* sess, const PktHeader& hdr,
                       const PathRoute& src) {
    PathRoute& cur = sess->routes[hdr.path_id];
    if (cur.bound && hdr.pkt_seq <= cur.latest_seq) return;
    const bool changed = !cur.bound || !cur.SameEndpoint(src) ||
                         cur.role != src.role || cur.relay_group != src.relay_group;
    if (changed) {
      cur = src;
      if (sess->engine->AddPath(hdr.path_id, src.role, src.relay_group, true)) {
        sess->engine->InheritPathBbr(hdr.path_id);
      }
    }
    cur.latest_seq = hdr.pkt_seq;
  }

  struct WanPacket {
    const PathRoute& src;
    const std::uint8_t* wire;
    std::size_t wire_len;
    std::uint64_t now_us;
  };

  bool AcceptSessionPacket(Session* sess, const PktHeader& hdr, const WanPacket& packet) {
    if (!packet.src.CanUse()) return false;
    std::uint8_t pt[kMaxPtLen];
    const int pt_len = OpenPacketWithHeader(sess->keys, 0, hdr, packet.wire,
                                            packet.wire_len, pt, sizeof(pt));
    if (pt_len <= 0) return false;
    // 认证与重放检查通过后才更新路由、握手确认和会话存活时间。
    sess->engine->OnInPacket(packet.now_us, hdr, pt, static_cast<std::size_t>(pt_len), [&]() {
      BindSessionPath(sess, hdr, packet.src);
      auto& hint = shared_table->route_sid_hint[HashPathRoute(packet.src)];
      if (hint.load(std::memory_order_relaxed) != sess->session_id) {
        hint.store(sess->session_id, std::memory_order_relaxed);
        shared_table->last_matched_sid.store(sess->session_id, std::memory_order_relaxed);
      }
      sess->last_rx_us = packet.now_us;
      if (!sess->confirmed->load(std::memory_order_relaxed)) {
        sess->confirmed->store(true, std::memory_order_release);
      }
    });
    return true;
  }

  bool TryDispatchSid(std::uint16_t sid, const WanPacket& packet,
                      bool hint_hit, std::uint64_t* woke_mask) {
    if (sid == 0 || sid > kMaxSessions || shared_table == NULL) return false;
    SharedSessionSlot& slot = shared_table->slots[sid];
    if (!slot.active.load(std::memory_order_acquire)) return false;

    PktHeader hdr;
    if (!UnmaskHeader(slot.keys.k_hdr_c2s, packet.wire, packet.wire_len, &hdr)) return false;
    if (hdr.session_id != sid || hdr.path_id >= kMaxPaths || hdr.pkt_seq == 0 ||
        hdr.pkt_seq >= kPacketSeqLimit) return false;

    const int w = slot.worker_idx;
    if (w == 0 || static_cast<std::size_t>(w - 1) >= sub_workers.size()) {
      std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
          sessions.find(sid);
      if (it == sessions.end()) return false;
      return AcceptSessionPacket(it->second.get(), hdr, packet);
    }

    if (!hint_hit) {
      std::uint8_t pt[kMaxPtLen];
      if (OpenPacketWithHeader(slot.keys, 0, hdr, packet.wire, packet.wire_len,
                               pt, sizeof(pt)) <= 0) return false;
    }
    Impl* sw = sub_workers[static_cast<std::size_t>(w - 1)].get();
    if (sw != NULL && sw->inbox) {
      if (sw->inbox->PushPacket(sid, hdr, packet.src, packet.wire,
                                packet.wire_len, packet.now_us)) {
        if (woke_mask != NULL) {
          *woke_mask |= (1ull << static_cast<unsigned>(w - 1));
        }
      } else {
        sw->inbox->Wake();
      }
    }
    return true;
  }

  bool TryMatchExistingSession(const WanPacket& packet, std::uint64_t* woke_mask) {
    if (packet.wire_len <= kWireOverhead || packet.wire_len > kMaxWirePacket) return false;
    const std::size_t h = HashPathRoute(packet.src);
    const std::uint16_t hint_sid = shared_table->route_sid_hint[h].load(std::memory_order_relaxed);
    const std::uint16_t last_matched_sid = shared_table->last_matched_sid.load(std::memory_order_relaxed);
    if (hint_sid != 0 &&
        TryDispatchSid(hint_sid, packet, true, woke_mask)) {
      return true;
    }
    if (last_matched_sid != 0 && last_matched_sid != hint_sid &&
        TryDispatchSid(last_matched_sid, packet, false, woke_mask)) {
      return true;
    }
    for (std::uint16_t sid = 1; sid <= kMaxSessions; ++sid) {
      if (sid == hint_sid || sid == last_matched_sid) continue;
      if (TryDispatchSid(sid, packet, false, woke_mask)) {
        return true;
      }
    }
    return false;
  }

  void CreateLocalSession(const HubInboxItem& item) {
    std::unique_ptr<Session> sess(new Session());
    sess->session_id = item.sid;
    sess->keys = item.keys;
    sess->confirmed = item.confirmed;
    sess->last_rx_us = item.now_us;
    sess->engine.reset(new SessionEngine(false, item.sid));
    sess->engine->SetFecAuto(cfg.fec_auto);
    PktHeader first;
    BindSessionPath(sess.get(), first, item.src);
    if (!item.path_table.empty()) sess->engine->QueuePathTable(item.path_table);
    sessions.emplace(item.sid, std::move(sess));
  }

  bool AdmitSession(HubInboxItem* hello, int worker, std::uint64_t* woke_mask) {
    if (worker == 0) {
      CreateLocalSession(*hello);
    } else {
      HubInbox& q = *sub_workers[static_cast<std::size_t>(worker - 1)]->inbox;
      HubInboxItem* reserved = q.PrepareNewSession();
      if (reserved == NULL) {
        q.Wake();
        return false;
      }
      reserved->type = kHubMsgNewSession;
      reserved->sid = hello->sid;
      reserved->now_us = hello->now_us;
      reserved->keys = hello->keys;
      reserved->src = hello->src;
      reserved->confirmed = hello->confirmed;
      reserved->path_table.swap(hello->path_table);
    }
    SharedSessionSlot& slot = shared_table->slots[hello->sid];
    slot.keys = hello->keys;
    slot.worker_idx = worker;
    shared_table->worker_load[worker].fetch_add(1, std::memory_order_relaxed);
    slot.active.store(true, std::memory_order_release);
    if (worker != 0) {
      HubInbox& q = *sub_workers[static_cast<std::size_t>(worker - 1)]->inbox;
      q.CommitNewSession();
      *woke_mask |= 1ull << static_cast<unsigned>(worker - 1);
    }
    return true;
  }

  void HandleClientHello(const WanPacket& packet, std::uint64_t* woke_mask) {
    ClientHelloInfo ch;
    if (!DecodeClientHello(cfg.token, packet.wire, packet.wire_len, NowRealSec(), &ch)) return;
    replay_cache.Expire(packet.now_us);
    HelloSalt salt;
    std::memcpy(salt.data(), ch.salt, salt.size());
    const auto it = replay_cache.entries.find(salt);
    if (it != replay_cache.entries.end()) {
      HelloReplayEntry& prior = it->second;
      if (packet.now_us - prior.created_us < kHelloRetryWindowUs &&
          packet.now_us - prior.last_send_us >= kHelloMinRetryUs &&
          prior.route.SameEndpoint(packet.src) &&
          packet.wire_len == prior.request.size() &&
          std::memcmp(packet.wire, prior.request.data(), packet.wire_len) == 0 &&
          !prior.confirmed->load(std::memory_order_acquire)) {
        tx_batch->Push(udp_fd, packet.src, prior.response.data(), prior.response.size());
        prior.last_send_us = packet.now_us;
      }
      return;
    }
    if (replay_cache.entries.size() >= kReplayCacheSize) return;

    HubInboxItem hello;
    hello.sid = AllocSessionId();
    if (hello.sid == 0) return;
    X25519KeyPair kp;
    if (!GenerateX25519(&kp)) return;
    HelloReplayEntry entry;
    std::uint8_t salt_s[12];
    if (!EncodeServerHello(cfg.token, kp, hello.sid, ch.client_nonce, &entry.response,
                           salt_s) ||
        !DeriveSessionKeys(kp.priv, ch.client_pub, cfg.token, ch.salt, salt_s,
                           &hello.keys)) return;
    hello.src = packet.src;
    hello.now_us = packet.now_us;
    hello.confirmed = std::make_shared<std::atomic<bool> >(false);
    BuildPathTable(&hello.path_table);
    if (!AdmitSession(&hello, PickTargetWorker(), woke_mask)) return;

    entry.route = packet.src;
    entry.request.assign(packet.wire, packet.wire + packet.wire_len);
    entry.confirmed = hello.confirmed;
    entry.created_us = entry.last_send_us = packet.now_us;
    const auto added = replay_cache.entries.emplace(salt, std::move(entry));
    replay_cache.insertion_order.push_back(salt);
    const auto& response = added.first->second.response;
    tx_batch->Push(udp_fd, packet.src, response.data(), response.size());
  }

  void HandleDatagram(const sockaddr_in& from, const std::uint8_t* data,
                      std::size_t len, std::uint64_t now_us,
                      std::uint64_t* woke_mask) {
    if (len == 0) return;
    if (len >= 7 && std::memcmp(data, "HMLF", 4) == 0) {
      HandleRelayHello(from, data, len, now_us);
      return;
    }
    RelayEntry* relay = FindRelay(from);
    if (relay != NULL) {
      if (!relay->alive) return;
      if (len == 1 && data[0] == kLfwdKeepalive) {
        relay->last_seen_us = now_us;
        const std::uint8_t ka = kLfwdKeepalive;
        (void)::sendto(udp_fd, &ka, 1, MSG_DONTWAIT,
                       reinterpret_cast<const sockaddr*>(&from), sizeof(from));
        return;
      }
      if (len <= kLfwdHdrLen || len > kLfwdHdrLen + kMaxWirePacket ||
          data[0] != kLfwdData || data[1] != 0) return;
      const std::uint16_t listen_port = GetBe16(data + 2);
      if (listen_port == 0 || !std::binary_search(relay->ports.begin(), relay->ports.end(),
                                                    listen_port)) return;
      relay->last_seen_us = now_us;
      PathRoute src;
      src.bound = true;
      src.via_relay = true;
      src.peer = from;
      src.listen_port = listen_port;
      src.path_tag = GetBe32(data + 4);
      src.role = relay->role;
      src.relay_group = relay->relay_group;
      src.registration = relay->registration;
      const WanPacket packet = {src, data + kLfwdHdrLen, len - kLfwdHdrLen, now_us};
      if (!TryMatchExistingSession(packet, woke_mask)) HandleClientHello(packet, woke_mask);
      return;
    }

    if (!cfg.allow_direct_for_test || !IsLoopback(from.sin_addr.s_addr) ||
        len > kMaxWirePacket) return;
    PathRoute direct;
    direct.bound = true;
    direct.peer = from;
    const WanPacket packet = {direct, data, len, now_us};
    if (!TryMatchExistingSession(packet, woke_mask)) HandleClientHello(packet, woke_mask);
  }

  void WakeSubWorkers(std::uint64_t woke_mask) {
    for (std::size_t i = 0; i < sub_workers.size() && woke_mask != 0; ++i) {
      if ((woke_mask & (1ull << i)) != 0 && sub_workers[i] &&
          sub_workers[i]->inbox) {
        sub_workers[i]->inbox->Wake();
      }
    }
  }

  bool DrainInbox(std::uint64_t now_us) {
    if (!inbox) return false;
    inbox->DrainWake();
    bool worked = false;
    unsigned t = inbox->tail.load(std::memory_order_relaxed);
    while (t != inbox->head.load(std::memory_order_acquire)) {
      HubInboxItem& item = inbox->items[t % HubInbox::kCapacity];
      if (item.type == kHubMsgNewSession) {
        CreateLocalSession(item);
        item.confirmed.reset();
        worked = true;
      } else if (item.type == kHubMsgPacket) {
        std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
            sessions.find(item.sid);
        if (it != sessions.end()) {
          const WanPacket packet = {item.src, item.wire, item.wire_len, now_us};
          if (AcceptSessionPacket(it->second.get(), item.hdr, packet)) worked = true;
        }
      } else if (item.type == kHubMsgPathTable) {
        for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
                 sessions.begin();
             it != sessions.end(); ++it) {
          it->second->engine->QueuePathTable(item.path_table);
        }
        worked = true;
      }
      ++t;
      inbox->tail.store(t, std::memory_order_release);
    }
    return worked;
  }

  bool RecvHubUdp(std::uint64_t now_us) {
    if (udp_fd < 0 || worker_idx != 0) return false;
    bool worked = false;
    std::uint64_t woke_mask = 0;
#if defined(__linux__)
    UdpRxBatch* rb = rx_batch.get();
    for (int round = 0; round < 16; ++round) {
      const int n = ::recvmmsg(udp_fd, rb->msgs, kBurst, MSG_DONTWAIT, NULL);
      if (n <= 0) break;
      worked = true;
      for (int i = 0; i < n; ++i) {
        if ((rb->msgs[i].msg_hdr.msg_flags & MSG_TRUNC) == 0) {
          HandleDatagram(rb->froms[i], rb->bufs[i], rb->msgs[i].msg_len, now_us,
                         &woke_mask);
        }
        rb->msgs[i].msg_hdr.msg_namelen = sizeof(rb->froms[i]);
        rb->msgs[i].msg_hdr.msg_flags = 0;
        rb->msgs[i].msg_len = 0;
      }
      if (n < kBurst) break;
    }
#else
    std::uint8_t buf[kMaxUdpPayload];
    for (int i = 0; i < kBurst * 8; ++i) {
      sockaddr_in from;
      socklen_t flen = sizeof(from);
      const ssize_t n = ::recvfrom(udp_fd, buf, sizeof(buf), MSG_DONTWAIT,
                                   reinterpret_cast<sockaddr*>(&from), &flen);
      if (n <= 0) break;
      worked = true;
      HandleDatagram(from, buf, static_cast<std::size_t>(n), now_us,
                     &woke_mask);
    }
#endif
    if (woke_mask != 0) WakeSubWorkers(woke_mask);
    return worked;
  }

  void OpenUpstreamTcp(Session* sess, const PendingStreamOpen& open,
                       std::uint64_t now_us) {
    sockaddr_in dst;
    if (!ResolveIpv4(open.host, open.port, SOCK_STREAM, &dst)) {
      sess->engine->AcceptStream(open.stream_id, 1);
      sess->engine->CloseStream(open.stream_id);
      return;
    }
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || !SetNonBlock(fd) || !SetCloseOnExec(fd)) {
      if (fd >= 0) ::close(fd);
      sess->engine->AcceptStream(open.stream_id, 1);
      sess->engine->CloseStream(open.stream_id);
      return;
    }
    int one = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int tcp_buf = 4 * 1024 * 1024;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &tcp_buf, sizeof(tcp_buf));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &tcp_buf, sizeof(tcp_buf));

    const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&dst),
                             sizeof(dst));
    if (rc < 0 && errno != EINPROGRESS) {
      ::close(fd);
      sess->engine->AcceptStream(open.stream_id, 1);
      sess->engine->CloseStream(open.stream_id);
      return;
    }
    UpstreamTcp u;
    u.fd = fd;
    u.connecting = (rc < 0);
    u.connected = (rc == 0);
    u.last_active_us = now_us;
    if (u.connected) {
      sess->engine->AcceptStream(open.stream_id, 0);
    }
    sess->tcp_streams[open.stream_id] = u;
    SetFdRef(fd, FdRef(sess->session_id, open.stream_id, false));
#if defined(__linux__)
    const std::uint32_t ev = u.connecting ? EPOLLOUT : EPOLLIN;
    sess->tcp_streams[open.stream_id].epoll_events = ev;
    EpollAdd(fd, ev);
#endif
  }

  void DropTcpStream(Session* sess, std::uint16_t sid, bool reset_peer) {
    std::map<std::uint16_t, UpstreamTcp>::iterator it =
        sess->tcp_streams.find(sid);
    if (it != sess->tcp_streams.end()) {
      CloseTcpFd(sess, &it->second);
      sess->tcp_streams.erase(it);
    }
    if (reset_peer) sess->engine->ResetStream(sid, 1);
    sess->engine->CloseStream(sid);
  }

  bool PumpTcpWrite(Session* sess, std::uint16_t sid, UpstreamTcp* u,
                    std::uint64_t now_us) {
    if (!u->connected || u->fd < 0) return false;
    bool worked = false;
    while (u->write_off < u->write_buf.size()) {
      const std::size_t rem = u->write_buf.size() - u->write_off;
      const ssize_t n = ::send(u->fd, u->write_buf.data() + u->write_off, rem,
                               MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0) {
        u->write_off += static_cast<std::size_t>(n);
        u->last_active_us = now_us;
        worked = true;
        continue;
      }
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return worked;
      DropTcpStream(sess, sid, true);
      return true;
    }
    u->write_buf.clear();
    u->write_off = 0;

    std::uint8_t tmp[65536];
    for (int iter = 0; iter < 32; ++iter) {
      if (sess->engine->StreamRxAvail(sid) == 0) break;
      const int rd = sess->engine->ReadStream(sid, tmp, sizeof(tmp));
      if (rd <= 0) break;
      u->last_active_us = now_us;
      worked = true;
      const ssize_t n = ::send(u->fd, tmp, static_cast<std::size_t>(rd),
                               MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n == rd) continue;
      if (n > 0) {
        u->write_buf.assign(tmp + n, tmp + rd);
        u->write_off = 0;
        break;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        u->write_buf.assign(tmp, tmp + rd);
        u->write_off = 0;
        break;
      }
      DropTcpStream(sess, sid, true);
      return true;
    }

    if (u->write_buf.empty() && !u->down_eof &&
        sess->engine->StreamPeerFin(sid) &&
        sess->engine->StreamRxAvail(sid) == 0) {
      (void)::shutdown(u->fd, SHUT_WR);
      u->down_eof = true;
    }
    return worked;
  }

  bool PumpTcpRead(Session* sess, std::uint16_t sid, UpstreamTcp* u,
                   std::uint64_t now_us) {
    if (!u->connected || u->up_eof || u->fd < 0) return false;
    bool worked = false;
    for (int iter = 0; iter < 32; ++iter) {
      std::size_t cap = 0;
      std::uint8_t* dst =
          sess->engine->PrepareStreamWrite(sid, 65536u, &cap);
      if (dst == NULL || cap == 0) break;
      const ssize_t n = ::recv(u->fd, dst, cap, MSG_DONTWAIT);
      if (n > 0) {
        sess->engine->CommitStreamWrite(sid, cap, static_cast<std::size_t>(n));
        u->last_active_us = now_us;
        worked = true;
        continue;
      }
      sess->engine->CommitStreamWrite(sid, cap, 0);
      if (n == 0) {
        u->up_eof = true;
        sess->engine->HalfCloseStream(sid);
        u->last_active_us = now_us;
        worked = true;
        break;
      }
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      DropTcpStream(sess, sid, true);
      return true;
    }
    return worked;
  }

  bool HandleTcpEvent(Session* sess, std::uint16_t sid, short revents,
                      std::uint64_t now_us) {
    std::map<std::uint16_t, UpstreamTcp>::iterator it =
        sess->tcp_streams.find(sid);
    if (it == sess->tcp_streams.end()) return false;
    UpstreamTcp* u = &it->second;
    if (u->connecting) {
      if ((revents & (POLLOUT | POLLERR | POLLHUP)) == 0) return false;
      int err = 0;
      socklen_t elen = sizeof(err);
      if (::getsockopt(u->fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 ||
          err != 0) {
        sess->engine->AcceptStream(sid, 1);
        DropTcpStream(sess, sid, false);
        return true;
      }
      u->connecting = false;
      u->connected = true;
      u->last_active_us = now_us;
      sess->engine->AcceptStream(sid, 0);
      (void)PumpTcpWrite(sess, sid, u, now_us);
      if (sess->tcp_streams.find(sid) != sess->tcp_streams.end()) {
        SyncTcpEpoll(sess, sid, &sess->tcp_streams[sid]);
      }
      return true;
    }

    bool worked = false;
    if ((revents & POLLOUT) != 0) {
      if (PumpTcpWrite(sess, sid, u, now_us)) worked = true;
      if (sess->tcp_streams.find(sid) == sess->tcp_streams.end()) return true;
    }
    if ((revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
      if ((revents & POLLERR) != 0) {
        DropTcpStream(sess, sid, true);
        return true;
      }
      if (PumpTcpRead(sess, sid, u, now_us)) worked = true;
      if (sess->tcp_streams.find(sid) == sess->tcp_streams.end()) return true;
    }
    SyncTcpEpoll(sess, sid, u);
    return worked;
  }

  void SendUpstreamUdp(Session* sess, const UdpDatagram& dg,
                       std::uint64_t now_us) {
    auto it = sess->udp_sockets.find(dg.sid);
    if (it == sess->udp_sockets.end()) {
      sockaddr_in dst;
      if (!ResolveIpv4(dg.host, dg.port, SOCK_DGRAM, &dst)) return;
      char ip_str[INET_ADDRSTRLEN];
      if (::inet_ntop(AF_INET, &dst.sin_addr, ip_str, sizeof(ip_str)) == NULL) return;
      if (sess->udp_sockets.size() >= kMaxUdpSocketsPerSession) {
        std::uint16_t oldest_id = 0;
        std::uint64_t oldest_us = ~0ull;
        for (std::map<std::uint16_t, UpstreamUdp>::iterator u =
                 sess->udp_sockets.begin();
             u != sess->udp_sockets.end(); ++u) {
          if (u->second.last_active_us < oldest_us) {
            oldest_us = u->second.last_active_us;
            oldest_id = u->first;
          }
        }
        std::map<std::uint16_t, UpstreamUdp>::iterator victim =
            sess->udp_sockets.find(oldest_id);
        if (victim != sess->udp_sockets.end()) {
          CloseUdpFd(&victim->second);
          sess->udp_sockets.erase(victim);
        }
      }
      const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
      if (fd < 0 || !SetNonBlock(fd) || !SetCloseOnExec(fd) ||
          ::connect(fd, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) != 0) {
        if (fd >= 0) ::close(fd);
        return;
      }
      UpstreamUdp u;
      u.fd = fd;
      u.last_active_us = now_us;
      u.host = dg.host;
      u.peer_ip = ip_str;
      u.port = dg.port;
      sess->udp_sockets[dg.sid] = std::move(u);
      SetFdRef(fd, FdRef(sess->session_id, dg.sid, true));
#if defined(__linux__)
      EpollAdd(fd, EPOLLIN);
#endif
      it = sess->udp_sockets.find(dg.sid);
    }
    UpstreamUdp& u = it->second;
    // Lite 的一个 UDP 句柄只服务首个目标；其它来源由内核丢弃。
    if (u.host != dg.host || u.port != dg.port) return;
    if (::send(u.fd, dg.payload.data(), dg.payload.size(), MSG_DONTWAIT) >= 0) {
      u.last_active_us = now_us;
    }
  }

  bool RecvUpstreamUdp(Session* sess, std::uint16_t sid,
                       std::uint64_t now_us) {
    std::map<std::uint16_t, UpstreamUdp>::iterator it =
        sess->udp_sockets.find(sid);
    if (it == sess->udp_sockets.end() || it->second.fd < 0) return false;
    bool worked = false;
    std::uint8_t buf[kMaxUdpPayload];
    for (int i = 0; i < 32; ++i) {
      UpstreamUdp& u = it->second;
      const ssize_t n = ::recv(u.fd, buf, sizeof(buf), MSG_DONTWAIT);
      if (n < 0) break;
      worked = true;
      u.last_active_us = now_us;
      sess->engine->QueueUdpDg(sid, u.peer_ip, u.port, buf, static_cast<std::size_t>(n));
    }
    return worked;
  }

  void PumpSession(Session* sess, std::uint64_t now_us) {
    PendingStreamOpen open;
    while (sess->engine->PopPendingOpen(&open)) {
      OpenUpstreamTcp(sess, open, now_us);
    }
    UdpDatagram dg;
    while (sess->engine->PopUdpDg(&dg)) {
      SendUpstreamUdp(sess, dg, now_us);
    }
    std::uint16_t sid = 0;
    while (sess->engine->PopRxDirtyStream(&sid)) {
      std::map<std::uint16_t, UpstreamTcp>::iterator it =
          sess->tcp_streams.find(sid);
      if (it == sess->tcp_streams.end()) continue;
      UpstreamTcp* u = &it->second;
      StreamIoStatus st = sess->engine->GetStreamIoStatus(sid);
      if (!st.exists || st.failed) {
        DropTcpStream(sess, sid, false);
        continue;
      }
      if (u->connected) {
        if (st.rx_avail > 0 || u->write_off < u->write_buf.size() ||
            (!u->down_eof && st.peer_fin)) {
          (void)PumpTcpWrite(sess, sid, u, now_us);
          if (sess->tcp_streams.find(sid) == sess->tcp_streams.end()) continue;
          st = sess->engine->GetStreamIoStatus(sid);
        }
        if (u->up_eof && u->down_eof && st.tx_pending == 0) {
          DropTcpStream(sess, sid, false);
          continue;
        }
        SyncTcpEpollWithPending(sess, u, st.tx_pending);
      }
    }
  }

  void ReapSessionStreams(Session* sess, std::uint64_t now_us) {
    std::vector<std::uint16_t> to_close;
    for (std::map<std::uint16_t, UpstreamTcp>::iterator it =
             sess->tcp_streams.begin();
         it != sess->tcp_streams.end();) {
      const std::uint16_t sid = it->first;
      UpstreamTcp* u = &it->second;
      ++it;
      StreamIoStatus st = sess->engine->GetStreamIoStatus(sid);
      if (!st.exists || st.failed) {
        to_close.push_back(sid);
        continue;
      }
      if (st.tx_pending != u->last_tx_pending) {
        u->last_tx_pending = st.tx_pending;
        u->last_active_us = now_us;
      }
      if (u->connected) {
        if (st.rx_avail > 0 || u->write_off < u->write_buf.size() ||
            (!u->down_eof && st.peer_fin)) {
          (void)PumpTcpWrite(sess, sid, u, now_us);
          if (sess->tcp_streams.find(sid) == sess->tcp_streams.end()) continue;
          st = sess->engine->GetStreamIoStatus(sid);
        }
        if (u->up_eof && u->down_eof && st.tx_pending == 0) {
          to_close.push_back(sid);
          continue;
        }
        // 回收客户端已半关闭或孤儿停滞的 FIN-WAIT-2 上游连接。
        if ((u->down_eof && now_us > u->last_active_us + 15000000ull) ||
            (st.tx_pending > 0 && now_us > u->last_active_us + 30000000ull)) {
          to_close.push_back(sid);
          continue;
        }
        SyncTcpEpollWithPending(sess, u, st.tx_pending);
      } else if (u->connecting && now_us > u->last_active_us + 15000000ull) {
        to_close.push_back(sid);
      }
    }
    for (std::size_t i = 0; i < to_close.size(); ++i) {
      DropTcpStream(sess, to_close[i], false);
    }
  }

  void SyncBackpressuredTcp(Session* sess, std::uint64_t now_us) {
    if (sess->backpressured_count == 0) return;
    for (std::map<std::uint16_t, UpstreamTcp>::iterator it =
             sess->tcp_streams.begin();
         it != sess->tcp_streams.end(); ++it) {
      UpstreamTcp* u = &it->second;
      if (!u->connected || u->up_eof || u->fd < 0 || !u->backpressured) {
        continue;
      }
      std::size_t pending = sess->engine->StreamTxPending(it->first);
      if (pending != u->last_tx_pending) {
        u->last_tx_pending = pending;
        u->last_active_us = now_us;
      }
      SyncTcpEpollWithPending(sess, u, pending);
      if (sess->backpressured_count == 0) break;
    }
  }

  bool FlushSessions(std::uint64_t now_us) {
    bool any_sent = false;
    has_more_tx = false;
    for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
             sessions.begin();
         it != sessions.end(); ++it) {
      Session* sess = it->second.get();
      if (!sess->confirmed->load(std::memory_order_relaxed)) continue;
      const int max_burst = kBurst * 16;
      int burst = 0;
      for (; burst < max_burst; ++burst) {
        std::uint8_t path_id = 0;
        PktHeader hdr;
        const std::uint8_t* pt_view = NULL;
        std::size_t pt_len = 0;
        if (!sess->engine->PollOutPacketView(now_us, &path_id, &hdr, &pt_view,
                                             &pt_len)) {
          break;
        }
        const PathRoute& route = sess->routes[path_id];
        if (!route.CanUse()) {
          sess->engine->RemovePath(path_id);
          continue;
        }
        std::uint8_t* wire_slot = tx_batch->PrepareSlot(udp_fd, route);
        const std::size_t wire_len = SealPacket(
            sess->keys, 1, hdr, pt_view, pt_len, wire_slot, kMaxWirePacket);
        if (wire_len == 0) {
          sess->engine->Fail();
          break;
        }
        tx_batch->CommitSlot(udp_fd, route, wire_len);
        any_sent = true;
      }
      if (burst == max_burst) {
        has_more_tx = true;
      }
    }
    tx_batch->Flush(udp_fd);
    return any_sent;
  }

  void ReapIdle(std::uint64_t now_us) {
    if (worker_idx == 0) {
      bool relay_changed = false;
      for (std::size_t i = 0; i < relays.size(); ++i) {
        if (relays[i].alive && now_us > relays[i].last_seen_us + kRelayDeadUs) {
          relays[i].alive = false;
          relays[i].registration->store(false, std::memory_order_release);
          relay_changed = true;
        }
      }
      if (relay_changed) BroadcastPathTable();
    }

    for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
             sessions.begin();
         it != sessions.end();) {
      Session* sess = it->second.get();
      const std::uint64_t idle_us = sess->confirmed->load(std::memory_order_relaxed)
                                        ? kSessionIdleUs : kHelloRetryWindowUs;
      if (sess->engine->Failed() || now_us > sess->last_rx_us + idle_us) {
        CloseSession(sess);
        sessions.erase(it++);
        continue;
      }
      ReapSessionStreams(sess, now_us);
      for (std::map<std::uint16_t, UpstreamUdp>::iterator u =
               sess->udp_sockets.begin();
           u != sess->udp_sockets.end();) {
        if (now_us > u->second.last_active_us + kUdpIdleUs) {
          CloseUdpFd(&u->second);
          sess->udp_sockets.erase(u++);
        } else {
          ++u;
        }
      }
      ++it;
    }
  }

  /// PCLI_HY2ML_DIAG=1 时每秒为有交付的会话输出一行聚合 BBR / 中继组诊断。
  void MaybeLogDiag(Session* sess, std::uint64_t now_us) {
    static const bool kDiag = (std::getenv("PCLI_HY2ML_DIAG") != NULL);
    if (!kDiag || sess->engine == NULL) return;
    if (now_us < sess->diag_last_us + 1000000ull) return;
    const std::uint64_t dlv = sess->engine->AggDeliveredBytes();
    const std::uint64_t dt = now_us - sess->diag_last_us;
    if (sess->diag_last_us != 0 && dlv > sess->diag_last_dlv) {
      const double rate =
          static_cast<double>(dlv - sess->diag_last_dlv) / static_cast<double>(dt);
      PCLI_LOG_INFO << "hy2ml-diag sid=" << sess->session_id << " dlv=" << rate
                    << "MB/s " << sess->engine->DebugLine();
    }
    sess->diag_last_us = now_us;
    sess->diag_last_dlv = dlv;
  }

  void Housekeep(std::uint64_t now_us, bool do_reap = true) {
    if (inbox) (void)DrainInbox(now_us);
    if (do_reap) ReapIdle(now_us);
    for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
             sessions.begin();
         it != sessions.end(); ++it) {
      MaybeLogDiag(it->second.get(), now_us);
    }
    for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
             sessions.begin();
         it != sessions.end(); ++it) {
      PumpSession(it->second.get(), now_us);
    }
    if (FlushSessions(now_us)) {
      for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
               sessions.begin();
           it != sessions.end(); ++it) {
        SyncBackpressuredTcp(it->second.get(), now_us);
      }
    }
  }

  int ComputeWaitMs(std::uint64_t now_us, std::uint64_t reap_at_us) const {
    if (has_more_tx) return 0;
    // 空闲会话跟着引擎下一个定时器，不再固定 10ms 唤醒。有数据或报文到期时 NextWakeUs 仍返回到期点。
    std::uint64_t earliest = reap_at_us;
    for (std::map<std::uint16_t, std::unique_ptr<Session> >::const_iterator it =
             sessions.begin();
         it != sessions.end(); ++it) {
      if (!it->second->confirmed->load(std::memory_order_relaxed)) continue;
      const std::uint64_t wake = it->second->engine->NextWakeUs(now_us);
      if (wake < earliest) earliest = wake;
    }
    if (earliest <= now_us) return 1;
    return static_cast<int>((earliest - now_us + 999ull) / 1000ull);
  }

  bool DrivePoll(const std::vector<net::PollFd>& pfds) {
    const std::uint64_t now_us = NowUs();
    bool worked = false;
    if (inbox && DrainInbox(now_us)) {
      worked = true;
    }
    if (pfds.empty()) {
      if (worker_idx == 0 && RecvHubUdp(now_us)) {
        worked = true;
      }
      std::vector<int> fds;
      fds.reserve(fd_map.size());
      for (std::map<int, FdRef>::const_iterator it = fd_map.begin();
           it != fd_map.end(); ++it) {
        fds.push_back(it->first);
      }
      for (std::size_t i = 0; i < fds.size(); ++i) {
        const FdRef* ref_ptr = LookupFdRef(fds[i]);
        if (ref_ptr == NULL) continue;
        const FdRef ref = *ref_ptr;
        std::map<std::uint16_t, std::unique_ptr<Session> >::iterator sit =
            sessions.find(ref.session_id);
        if (sit == sessions.end()) continue;
        if (ref.is_udp) {
          if (RecvUpstreamUdp(sit->second.get(), ref.id, now_us)) {
            worked = true;
          }
        } else {
          if (HandleTcpEvent(sit->second.get(), ref.id, POLLIN | POLLOUT,
                             now_us)) {
            worked = true;
          }
        }
      }
    } else {
      for (std::size_t i = 0; i < pfds.size(); ++i) {
        if (pfds[i].revents == 0) continue;
        if (worker_idx == 0 && pfds[i].fd == udp_fd) {
          if (RecvHubUdp(now_us)) {
            worked = true;
          }
          continue;
        }
        if (inbox && pfds[i].fd == inbox->wake_r) {
          if (DrainInbox(now_us)) worked = true;
          continue;
        }
        const FdRef* ref_ptr = LookupFdRef(pfds[i].fd);
        if (ref_ptr == NULL) continue;
        const FdRef ref = *ref_ptr;
        std::map<std::uint16_t, std::unique_ptr<Session> >::iterator sit =
            sessions.find(ref.session_id);
        if (sit == sessions.end()) continue;
        if (ref.is_udp) {
          if (RecvUpstreamUdp(sit->second.get(), ref.id, now_us)) {
            worked = true;
          }
        } else {
          if (HandleTcpEvent(sit->second.get(), ref.id, pfds[i].revents,
                             now_us)) {
            worked = true;
          }
        }
      }
    }
    for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
             sessions.begin();
         it != sessions.end(); ++it) {
      PumpSession(it->second.get(), now_us);
    }
    if (FlushSessions(now_us)) {
      worked = true;
      for (std::map<std::uint16_t, std::unique_ptr<Session> >::iterator it =
               sessions.begin();
           it != sessions.end(); ++it) {
        SyncBackpressuredTcp(it->second.get(), now_us);
      }
    }
    return worked;
  }

  void RunEventLoop() {
#if defined(__linux__)
    epoll_fd = ::epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd >= 0) {
      if (worker_idx == 0 && udp_fd >= 0) EpollAdd(udp_fd, EPOLLIN);
      if (inbox && inbox->wake_r >= 0) EpollAdd(inbox->wake_r, EPOLLIN);
      if (stop_pipe[0] >= 0) EpollAdd(stop_pipe[0], EPOLLIN);
      epoll_event evs[128];
      std::vector<net::PollFd> ready;
      ready.reserve(128);
      std::uint64_t last_reap_us = NowUs();
      while (!stop_requested.load(std::memory_order_acquire) &&
             !g_hub_sig_stop) {
        const std::uint64_t now_us = NowUs();
        const int wait_ms = ComputeWaitMs(now_us, last_reap_us + kReapIntervalUs);
        const int n = ::epoll_wait(epoll_fd, evs, 128, wait_ms);
        if (n > 0) {
          ready.clear();
          for (int i = 0; i < n; ++i) {
            if (evs[i].data.fd == stop_pipe[0]) {
              stop_requested.store(true, std::memory_order_release);
              continue;
            }
            net::PollFd p;
            std::memset(&p, 0, sizeof(p));
            p.fd = evs[i].data.fd;
            if ((evs[i].events & EPOLLIN) != 0) p.revents |= POLLIN;
            if ((evs[i].events & EPOLLOUT) != 0) p.revents |= POLLOUT;
            if ((evs[i].events & EPOLLERR) != 0) p.revents |= POLLERR;
            if ((evs[i].events & EPOLLHUP) != 0) p.revents |= POLLHUP;
            ready.push_back(p);
          }
          if (!ready.empty()) (void)DrivePoll(ready);
          const std::uint64_t after_us = NowUs();
          if (after_us >= last_reap_us + kReapIntervalUs) {
            last_reap_us = after_us;
            Housekeep(after_us, true);
          }
        } else {
          const std::uint64_t after_us = NowUs();
          const bool do_reap = (after_us >= last_reap_us + kReapIntervalUs);
          if (do_reap) last_reap_us = after_us;
          Housekeep(after_us, do_reap);
        }
      }
      ::close(epoll_fd);
      epoll_fd = -1;
      return;
    }
#endif
    std::vector<net::PollFd> pfds;
    std::uint64_t last_reap_us = NowUs();
    while (!stop_requested.load(std::memory_order_acquire) &&
           !g_hub_sig_stop) {
      pfds.clear();
      if (stop_pipe[0] >= 0) {
        net::PollFd sp;
        std::memset(&sp, 0, sizeof(sp));
        sp.fd = stop_pipe[0];
        sp.events = POLLIN;
        pfds.push_back(sp);
      }
      if (inbox && inbox->wake_r >= 0) {
        net::PollFd ip;
        std::memset(&ip, 0, sizeof(ip));
        ip.fd = inbox->wake_r;
        ip.events = POLLIN;
        pfds.push_back(ip);
      }
      AppendPollFds(&pfds);
      const int wait_ms = ComputeWaitMs(NowUs(), last_reap_us + kReapIntervalUs);
      const int n = ::poll(pfds.data(), pfds.size(), wait_ms);
      if (n > 0) (void)DrivePoll(pfds);
      const std::uint64_t after_us = NowUs();
      const bool do_reap = after_us >= last_reap_us + kReapIntervalUs;
      if (do_reap) last_reap_us = after_us;
      Housekeep(after_us, do_reap);
    }
  }

  void AppendPollFds(std::vector<net::PollFd>* pfds) const {
    if (pfds == NULL) return;
    if (worker_idx == 0 && udp_fd >= 0) {
      net::PollFd p;
      std::memset(&p, 0, sizeof(p));
      p.fd = udp_fd;
      p.events = POLLIN;
      pfds->push_back(p);
    }
    for (std::map<std::uint16_t, std::unique_ptr<Session> >::const_iterator
             sit = sessions.begin();
         sit != sessions.end(); ++sit) {
      const Session* sess = sit->second.get();
      for (std::map<std::uint16_t, UpstreamTcp>::const_iterator it =
               sess->tcp_streams.begin();
           it != sess->tcp_streams.end(); ++it) {
        const UpstreamTcp& u = it->second;
        if (u.fd < 0) continue;
        short ev = 0;
        if (u.connecting) {
          ev = POLLOUT;
        } else {
          if (!u.up_eof &&
              sess->engine->StreamTxPending(it->first) < kMaxTxQueueBytes) {
            ev |= POLLIN;
          }
          if (u.write_off < u.write_buf.size()) ev |= POLLOUT;
        }
        if (ev != 0) {
          net::PollFd p;
          std::memset(&p, 0, sizeof(p));
          p.fd = u.fd;
          p.events = ev;
          pfds->push_back(p);
        }
      }
      for (std::map<std::uint16_t, UpstreamUdp>::const_iterator it =
               sess->udp_sockets.begin();
           it != sess->udp_sockets.end(); ++it) {
        if (it->second.fd < 0) continue;
        net::PollFd p;
        std::memset(&p, 0, sizeof(p));
        p.fd = it->second.fd;
        p.events = POLLIN;
        pfds->push_back(p);
      }
    }
  }
};

LiteHub::LiteHub() : impl_(new Impl()) {}
LiteHub::~LiteHub() { delete impl_; }

bool LiteHub::Start(const LiteHubCfg& cfg) {
  Impl* s = impl_;
  if (cfg.token.empty() || cfg.token.size() > 255u || s->udp_fd >= 0 ||
      (cfg.allow_direct_for_test && !IsLoopback(cfg.listen_be))) {
    return false;
  }
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return false;
  int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (!SetNonBlock(fd) || !SetCloseOnExec(fd)) {
    ::close(fd);
    return false;
  }
  TuneHubUdpSocket(fd);

  sockaddr_in sin;
  std::memset(&sin, 0, sizeof(sin));
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = cfg.listen_be;
  sin.sin_port = htons(cfg.port);
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
    ::close(fd);
    return false;
  }
  socklen_t slen = sizeof(sin);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) {
    ::close(fd);
    return false;
  }
  if (::pipe(s->stop_pipe) == 0) {
    (void)SetNonBlock(s->stop_pipe[0]);
    (void)SetNonBlock(s->stop_pipe[1]);
    (void)SetCloseOnExec(s->stop_pipe[0]);
    (void)SetCloseOnExec(s->stop_pipe[1]);
  }
  s->cfg = cfg;
  s->udp_fd = fd;
  s->listen_port = ntohs(sin.sin_port);
  s->stop_requested.store(false, std::memory_order_release);
  return true;
}

bool LiteHub::Run(int workers) {
  Impl* s = impl_;
  if (workers < 1 || workers > 16 || s->udp_fd < 0 || s->cfg.allow_direct_for_test ||
      s->running.exchange(true, std::memory_order_acq_rel)) {
    return false;
  }
  s->total_workers = workers;
  s->next_worker_rr = 0;
  s->sub_workers.clear();
  for (int w = 1; w < workers; ++w) {
    std::unique_ptr<Impl> sw(new Impl());
    sw->cfg = s->cfg;
    sw->udp_fd = s->udp_fd;
    sw->owns_udp_fd = false;
    sw->worker_idx = w;
    sw->total_workers = workers;
    sw->listen_port = s->listen_port;
    sw->shared_table = s->shared_table;
    sw->inbox.reset(new HubInbox());
    if (!sw->inbox->Init()) {
      s->sub_workers.clear();
      s->total_workers = 1;
      s->running.store(false, std::memory_order_release);
      return false;
    }
    if (::pipe(sw->stop_pipe) == 0) {
      (void)SetNonBlock(sw->stop_pipe[0]);
      (void)SetNonBlock(sw->stop_pipe[1]);
      (void)SetCloseOnExec(sw->stop_pipe[0]);
      (void)SetCloseOnExec(sw->stop_pipe[1]);
    }
    s->sub_workers.push_back(std::move(sw));
  }

  g_hub_sig_stop = 0;
  g_hub_wake_fd.store(s->stop_pipe[1], std::memory_order_release);
  struct sigaction sa;
  struct sigaction old_int;
  struct sigaction old_term;
  std::memset(&sa, 0, sizeof(sa));
  sa.sa_handler = OnHubSignalStop;
  ::sigemptyset(&sa.sa_mask);
  ::sigaction(SIGINT, &sa, &old_int);
  ::sigaction(SIGTERM, &sa, &old_term);

  std::vector<std::thread> threads;
  threads.reserve(s->sub_workers.size());
  for (std::size_t i = 0; i < s->sub_workers.size(); ++i) {
    Impl* sw = s->sub_workers[i].get();
    threads.push_back(std::thread([sw]() { sw->RunEventLoop(); }));
  }

  s->RunEventLoop();

  for (std::size_t i = 0; i < s->sub_workers.size(); ++i) {
    if (s->sub_workers[i]) s->sub_workers[i]->WakeStop();
  }
  for (std::size_t i = 0; i < threads.size(); ++i) {
    if (threads[i].joinable()) threads[i].join();
  }
  s->sub_workers.clear();
  s->total_workers = 1;

  ::sigaction(SIGINT, &old_int, NULL);
  ::sigaction(SIGTERM, &old_term, NULL);
  g_hub_wake_fd.store(-1, std::memory_order_release);
  s->running.store(false, std::memory_order_release);
  return true;
}

void LiteHub::Stop() {
  // Run() 退出时通知并 join 子 worker，外部线程不访问其容器。
  impl_->WakeStop();
}

void LiteHub::AppendPoll(std::vector<net::PollFd>* pfds) const {
  impl_->AppendPollFds(pfds);
}

bool LiteHub::Poll(const std::vector<net::PollFd>& pfds) {
  if (impl_->udp_fd < 0 ||
      impl_->running.load(std::memory_order_acquire) ||
      impl_->stop_requested.load(std::memory_order_acquire)) {
    return false;
  }
  return impl_->DrivePoll(pfds);
}

void LiteHub::Tick() {
  if (impl_->udp_fd < 0 ||
      impl_->running.load(std::memory_order_acquire) ||
      impl_->stop_requested.load(std::memory_order_acquire)) {
    return;
  }
  impl_->Housekeep(NowUs());
}

std::uint16_t LiteHub::ListenPort() const { return impl_->listen_port; }

int LiteHub::FwdAlive() const {
  int cnt = 0;
  for (std::size_t i = 0; i < impl_->relays.size(); ++i) {
    if (impl_->relays[i].alive) ++cnt;
  }
  return cnt;
}

}  // namespace hy2ml
}  // namespace pcli

#else  // _WIN32

namespace pcli {
namespace hy2ml {

struct LiteHub::Impl {};

LiteHub::LiteHub() : impl_(new Impl()) {}
LiteHub::~LiteHub() { delete impl_; }
bool LiteHub::Start(const LiteHubCfg&) { return false; }
bool LiteHub::Run(int) { return false; }
void LiteHub::Stop() {}
void LiteHub::AppendPoll(std::vector<net::PollFd>*) const {}
bool LiteHub::Poll(const std::vector<net::PollFd>&) { return false; }
void LiteHub::Tick() {}
std::uint16_t LiteHub::ListenPort() const { return 0; }
int LiteHub::FwdAlive() const { return 0; }

}  // namespace hy2ml
}  // namespace pcli

#endif
