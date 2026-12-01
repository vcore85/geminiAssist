#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/net/hy2m_lite.hpp"
#include "hy2m_lite_wire.hpp"

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/epoll.h>
#include <sys/eventfd.h>
#if !defined(__ANDROID__)
#include <pthread.h>
#endif
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "pcli/log.hpp"

namespace pcli {
namespace hy2ml {

namespace {

const std::uint8_t kLfwdData = 0x01;
const std::uint8_t kLfwdKeepalive = 0x02;
const std::uint8_t kLfwdHelloAck = 0x80;

const int kBurst = 64;
const int kMaxDrainPkts = 512;
const int kRecvMmsg = 32;
const int kMaxSlots = 512;
const int kMaxListen = 255;
const std::size_t kSlotHashCap = 1024;
const std::uint16_t kSlotEmpty = 0xffffu;
const std::size_t kMaxUdpPayload = 2048;

const std::uint64_t kIdleUs = 180000000ull;       ///< 180s 空闲槽位回收
const std::uint64_t kKeepaliveUs = 8000000ull;    ///< 8s Hello / Keepalive 周期
const std::uint64_t kHelloRetryUs = 1000000ull;   ///< 未注册时 1s 重发 Hello

/// 全局信号唤醒管道写端（仅异步信号安全写）。
std::atomic<int> g_sig_wake_fd(-1);
volatile sig_atomic_t g_sig_stop = 0;

void OnSignalStop(int) {
  g_sig_stop = 1;
  const int fd = g_sig_wake_fd.load(std::memory_order_relaxed);
  if (fd >= 0) {
    const char b = 1;
    const ssize_t ignored = ::write(fd, &b, 1);
    (void)ignored;
  }
}

/// 单调时钟（微秒）。
std::uint64_t NowUs() {
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec) / 1000ull;
}

bool SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

bool SetCloseOnExec(int fd) {
  const int flags = ::fcntl(fd, F_GETFD, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

#if defined(__linux__)
bool AddEpollRead(int epfd, int fd, std::uint32_t tag) {
  epoll_event ev = {};
  ev.events = EPOLLIN;
  ev.data.u32 = tag;
  return ::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0;
}
#endif

/// 调优转发 UDP 套接字：8 MiB 收发缓冲（内核按 rmem_max/wmem_max 截断）。
void TuneFwdSocket(int fd) {
  if (fd < 0) return;
  int buf_size = 8 * 1024 * 1024;
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));
}

/// 在面向客户端的监听 UDP 套接字上应用 Linux SO_MAX_PACING_RATE。
void TuneClientPace(int fd, std::uint64_t pace_bps) {
  if (fd < 0 || pace_bps == 0) return;
#if defined(__linux__)
  const int kSoMaxPacingRate =
#if defined(SO_MAX_PACING_RATE)
      SO_MAX_PACING_RATE;
#else
      47;
#endif
  const std::uint64_t capped = pace_bps > 0xffffffffull ? 0xffffffffull : pace_bps;
  const unsigned int rate = static_cast<unsigned int>(capped);
  (void)::setsockopt(fd, SOL_SOCKET, kSoMaxPacingRate, &rate, sizeof(rate));
#else
  (void)pace_bps;
#endif
}

std::uint32_t GetBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

bool SameAddr(const sockaddr_in& a, const sockaddr_in& b) {
  return a.sin_addr.s_addr == b.sin_addr.s_addr && a.sin_port == b.sin_port;
}

bool IsLfwdHelloAck(const std::uint8_t* p, std::size_t n) {
  return p != 0 && n == 5 && p[0] == 'H' && p[1] == 'M' && p[2] == 'L' &&
         p[3] == 'F' && p[4] == kLfwdHelloAck;
}

/// 客户端监听 UDP 套接字。
struct LSock {
  int fd;
  std::uint16_t port;
  LSock() : fd(-1), port(0) {}
};

/// O(1) 槽位表项：tag = (slot_idx << 16) | gen。
struct Slot {
  bool active;
  std::uint16_t gen;
  std::uint32_t tag;
  sockaddr_in peer;
  std::uint16_t listen_port;
  int fd;
  std::uint64_t last_us;
  Slot() : active(false), gen(0), tag(0), listen_port(0), fd(-1), last_us(0) {
    std::memset(&peer, 0, sizeof(peer));
  }
};

/// 跨线程 SPSC 投递队列（仅多 worker 时由 worker 0 投递给其它 worker）。
struct InboxPacket {
  std::uint64_t received_us;
  std::uint32_t tag;
  std::size_t size;
  std::uint8_t bytes[kMaxUdpPayload];
};

struct Inbox {
  static const unsigned kCapacity = 2048;
  std::array<InboxPacket, kCapacity> packets;
  std::atomic<unsigned> head;
  std::atomic<unsigned> tail;
  int wake_r;
  int wake_w;
  bool is_eventfd;

  Inbox() : head(0), tail(0), wake_r(-1), wake_w(-1), is_eventfd(false) {}

  ~Inbox() {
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
      ssize_t n;
      do {
        n = ::write(wake_w, &one, sizeof(one));
      } while (n < 0 && errno == EINTR);
    } else {
      const char b = 1;
      ssize_t n;
      do {
        n = ::write(wake_w, &b, 1);
      } while (n < 0 && errno == EINTR);
    }
  }

  void DrainWake() {
    if (wake_r < 0) return;
    if (is_eventfd) {
      std::uint64_t val = 0;
      ssize_t n;
      do {
        n = ::read(wake_r, &val, sizeof(val));
      } while (n < 0 && errno == EINTR);
    } else {
      char buf[64];
      while (::read(wake_r, buf, sizeof(buf)) > 0) {}
    }
  }

  bool Push(std::uint32_t tag, const std::uint8_t* p, std::size_t size,
            std::uint64_t now) {
    if (size == 0 || size > kMaxUdpPayload) return false;
    const unsigned h = head.load(std::memory_order_relaxed);
    if (h - tail.load(std::memory_order_acquire) == kCapacity) return false;
    InboxPacket& pkt = packets[h % kCapacity];
    pkt.tag = tag;
    pkt.size = size;
    pkt.received_us = now;
    std::memcpy(pkt.bytes, p, size);
    head.store(h + 1, std::memory_order_release);
    return true;
  }
};

}  // namespace

struct LiteRelay::Impl {
  struct Worker {
    Impl* relay;
    int index;
    std::vector<LSock*> listeners;
    std::vector<std::uint16_t> owned_slots;
    std::vector<std::uint16_t> free_slots;
    std::uint16_t peer_hash[kSlotHashCap];
    std::unique_ptr<Inbox> inbox;

    std::uint64_t last_reap_us;
    std::uint64_t client_rx;
    std::uint64_t hub_tx;
    std::uint64_t hub_rx;
    std::uint64_t client_tx;
    std::uint64_t drops;

    bool rx_mmsg_off;
    bool tx_mmsg_off;
    int tx_batch_fd;
    int tx_batch_n;
    int tx_batch_fds[kBurst];
    std::size_t tx_batch_len[kBurst];
    sockaddr_in tx_batch_peer[kBurst];
    std::uint8_t tx_batch_buf[kBurst][kMaxUdpPayload];
    std::uint8_t rx_batch_buf[kRecvMmsg][kMaxUdpPayload];

    Worker(Impl* r, int idx)
        : relay(r),
          index(idx),
          last_reap_us(0),
          client_rx(0),
          hub_tx(0),
          hub_rx(0),
          client_tx(0),
          drops(0),
          rx_mmsg_off(false),
          tx_mmsg_off(false),
          tx_batch_fd(-1),
          tx_batch_n(0) {
      std::memset(peer_hash, 0xff, sizeof(peer_hash));
    }

    static std::size_t HashPeer(std::uint16_t listen_port, const sockaddr_in& peer) {
      std::uint64_t k = (static_cast<std::uint64_t>(peer.sin_addr.s_addr) << 32) |
                        (static_cast<std::uint64_t>(listen_port) << 16) |
                        static_cast<std::uint64_t>(peer.sin_port);
      k ^= k >> 33;
      k *= 0xff51afd7ed558ccdull;
      k ^= k >> 33;
      return static_cast<std::size_t>(k) & (kSlotHashCap - 1u);
    }

    void InsertPeerHash(std::uint16_t slot_idx);
    void RebuildPeerHash();
    Slot* FindSlotByPeer(std::uint16_t listen_port, const sockaddr_in& peer);
    Slot* AllocSlot(const sockaddr_in& peer, const LSock& ls, std::uint64_t now);

    bool RecvClientMmsg(LSock& ls, std::uint64_t* last_sent_now, bool* did_work);
    bool RecvClientFallback(LSock& ls, std::uint64_t* last_sent_now);
    bool RecvClient(LSock& ls);

    void ProcessHubPacket(const std::uint8_t* buf, std::size_t len,
                          std::uint64_t now, std::uint64_t* woke_mask);
    bool RecvHubMmsg(std::uint64_t* woke_mask, bool* did_work);
    bool RecvHubFallback(std::uint64_t* woke_mask);
    bool RecvHub();

    void Deliver(std::uint32_t tag, const std::uint8_t* p, std::size_t size,
                 std::uint64_t now);
    void SendClientSpan(int fd, const int* indices, int count);
    void FlushClientBatch();
    void WakeMask(std::uint64_t woke_mask);
    void DrainInbox();
    void Housekeep(std::uint64_t now);
#if defined(__linux__)
    bool RunEpoll();
#endif
    void RunPoll();
    void RunLoop();
  };

  LiteRelayCfg cfg;
  std::vector<LSock> socks;
  int hub_fd;
  int stop_pipe[2];
  sockaddr_in hub_addr;
  std::vector<std::uint8_t> hello;
  std::uint16_t listen_port;

  Slot slots[kMaxSlots];
  Worker* slot_owner[kMaxSlots];  ///< Prepare 后不变；槽位本身只由 owner 读写。
  std::vector<std::unique_ptr<Worker> > workers;

  std::atomic<bool> ready;
  std::atomic<std::uint64_t> last_data_tx_us;
  std::uint64_t last_hub_us;
  std::uint64_t last_hello_us;
  std::uint64_t last_keep_us;

  std::mutex lifecycle;
  std::atomic<bool> stop_requested;
  std::atomic<bool> running;
  bool runtime_used;

  Impl()
      : hub_fd(-1),
        listen_port(0),
        ready(false),
        last_data_tx_us(0),
        last_hub_us(0),
        last_hello_us(0),
        last_keep_us(0),
        stop_requested(false),
        running(false),
        runtime_used(false) {
    stop_pipe[0] = -1;
    stop_pipe[1] = -1;
    std::memset(&hub_addr, 0, sizeof(hub_addr));
    std::memset(slot_owner, 0, sizeof(slot_owner));
  }

  ~Impl() {
    Stop();
    workers.clear();
    CloseSockets();
  }

  void CloseSockets();
  bool OpenStopPipe();
  bool Listen();
  bool OpenHub();
  bool Prepare(int count);
  void SendHello(std::uint64_t now);
  void SendKeepalive(std::uint64_t now);
  void NoteDataTx(std::uint64_t now);
  void Stop();
};

void LiteRelay::Impl::CloseSockets() {
  if (hub_fd >= 0) {
    ::close(hub_fd);
    hub_fd = -1;
  }
  for (std::size_t i = 0; i < socks.size(); ++i) {
    if (socks[i].fd >= 0) {
      ::close(socks[i].fd);
    }
  }
  socks.clear();
  if (stop_pipe[0] >= 0) {
    ::close(stop_pipe[0]);
    stop_pipe[0] = -1;
  }
  if (stop_pipe[1] >= 0) {
    ::close(stop_pipe[1]);
    stop_pipe[1] = -1;
  }
}

bool LiteRelay::Impl::OpenStopPipe() {
  if (stop_pipe[0] >= 0) return true;
  if (::pipe(stop_pipe) != 0) return false;
  if (!SetNonBlock(stop_pipe[0]) || !SetNonBlock(stop_pipe[1]) ||
      !SetCloseOnExec(stop_pipe[0]) || !SetCloseOnExec(stop_pipe[1])) {
    ::close(stop_pipe[0]);
    ::close(stop_pipe[1]);
    stop_pipe[0] = -1;
    stop_pipe[1] = -1;
    return false;
  }
  return true;
}

bool LiteRelay::Impl::Listen() {
  std::vector<std::uint16_t> want = cfg.ports;
  if (want.empty()) {
    want.push_back(cfg.port);
  }
  if (want.empty() || static_cast<int>(want.size()) > kMaxListen) {
    return false;
  }
  socks.reserve(want.size());
  for (std::size_t i = 0; i < want.size(); ++i) {
    LSock ls;
    ls.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (ls.fd < 0 || !SetNonBlock(ls.fd) || !SetCloseOnExec(ls.fd)) {
      if (ls.fd >= 0) ::close(ls.fd);
      return false;
    }
    TuneFwdSocket(ls.fd);
    TuneClientPace(ls.fd, cfg.client_pace_bps);
    sockaddr_in a;
    std::memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(want[i]);
    a.sin_addr.s_addr = cfg.listen_be;
    if (::bind(ls.fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
      ::close(ls.fd);
      return false;
    }
    socklen_t al = sizeof(a);
    if (::getsockname(ls.fd, reinterpret_cast<sockaddr*>(&a), &al) == 0) {
      ls.port = ntohs(a.sin_port);
    } else {
      ls.port = want[i];
    }
    if (ls.port == 0) {
      ::close(ls.fd);
      return false;
    }
    want[i] = ls.port;
    socks.push_back(ls);
  }
  listen_port = want[0];
  cfg.port = listen_port;
  cfg.ports = want;
  return true;
}

bool LiteRelay::Impl::OpenHub() {
  if (cfg.hub_be == 0 || cfg.hub_port == 0 || cfg.token.empty()) {
    return false;
  }
  hub_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (hub_fd < 0 || !SetNonBlock(hub_fd) || !SetCloseOnExec(hub_fd)) {
    if (hub_fd >= 0) {
      ::close(hub_fd);
      hub_fd = -1;
    }
    return false;
  }
  TuneFwdSocket(hub_fd);
  hub_addr.sin_family = AF_INET;
  hub_addr.sin_port = htons(cfg.hub_port);
  hub_addr.sin_addr.s_addr = cfg.hub_be;
  sockaddr_in source;
  std::memset(&source, 0, sizeof(source));
  source.sin_family = AF_INET;
  source.sin_addr.s_addr = cfg.listen_be;
  if ((cfg.listen_be != 0 &&
       ::bind(hub_fd, reinterpret_cast<sockaddr*>(&source), sizeof(source)) != 0) ||
      ::connect(hub_fd, reinterpret_cast<sockaddr*>(&hub_addr), sizeof(hub_addr)) != 0) {
    ::close(hub_fd);
    hub_fd = -1;
    return false;
  }
  return true;
}

bool LiteRelay::Impl::Prepare(int count) {
  if (!workers.empty()) {
    return static_cast<int>(workers.size()) == count;
  }
  if (!OpenStopPipe()) {
    return false;
  }
  for (int i = 0; i < count; ++i) {
    workers.emplace_back(new Worker(this, i));
    if (i > 0) {
      workers[static_cast<std::size_t>(i)]->inbox.reset(new Inbox());
      if (!workers[static_cast<std::size_t>(i)]->inbox->Init()) {
        workers.clear();
        return false;
      }
    }
  }
  for (std::size_t i = 0; i < socks.size(); ++i) {
    const std::size_t wi = i % static_cast<std::size_t>(count);
    workers[wi]->listeners.push_back(&socks[i]);
  }
  // 仅向持有监听口的 worker 分配槽位；无监听口的 worker 不会收到客户端包。
  std::vector<Worker*> active_workers;
  for (std::size_t i = 0; i < workers.size(); ++i) {
    if (!workers[i]->listeners.empty()) {
      active_workers.push_back(workers[i].get());
    }
  }
  if (active_workers.empty()) {
    active_workers.push_back(workers[0].get());
  }
  for (int idx = 0; idx < kMaxSlots; ++idx) {
    Worker* w = active_workers[static_cast<std::size_t>(idx) % active_workers.size()];
    slot_owner[idx] = w;
    w->owned_slots.push_back(static_cast<std::uint16_t>(idx));
    w->free_slots.push_back(static_cast<std::uint16_t>(idx));
  }
  return true;
}

void LiteRelay::Impl::SendHello(std::uint64_t now) {
  if (hub_fd < 0 || hello.empty()) return;
  (void)::send(hub_fd, hello.data(), hello.size(), MSG_DONTWAIT);
  last_hello_us = now;
}

void LiteRelay::Impl::SendKeepalive(std::uint64_t now) {
  if (hub_fd < 0) return;
  const std::uint8_t pkt = kLfwdKeepalive;
  (void)::send(hub_fd, &pkt, 1, MSG_DONTWAIT);
  last_keep_us = now;
}

void LiteRelay::Impl::NoteDataTx(std::uint64_t now) {
  std::uint64_t prev = last_data_tx_us.load(std::memory_order_relaxed);
  if (now < prev + 100000ull) return;
  while (prev < now &&
         !last_data_tx_us.compare_exchange_weak(prev, now, std::memory_order_relaxed)) {}
}

void LiteRelay::Impl::Stop() {
  std::lock_guard<std::mutex> lock(lifecycle);
  stop_requested.store(true, std::memory_order_release);
  if (stop_pipe[1] >= 0) {
    const char b = 1;
    ssize_t n;
    do {
      n = ::write(stop_pipe[1], &b, 1);
    } while (n < 0 && errno == EINTR);
  }
}

void LiteRelay::Impl::Worker::InsertPeerHash(std::uint16_t slot_idx) {
  const Slot& s = relay->slots[slot_idx];
  std::size_t h = HashPeer(s.listen_port, s.peer);
  while (peer_hash[h] != kSlotEmpty) {
    h = (h + 1u) & (kSlotHashCap - 1u);
  }
  peer_hash[h] = slot_idx;
}

void LiteRelay::Impl::Worker::RebuildPeerHash() {
  std::memset(peer_hash, 0xff, sizeof(peer_hash));
  for (std::size_t i = 0; i < owned_slots.size(); ++i) {
    const std::uint16_t idx = owned_slots[i];
    if (relay->slots[idx].active) {
      InsertPeerHash(idx);
    }
  }
}

Slot* LiteRelay::Impl::Worker::FindSlotByPeer(std::uint16_t listen_port,
                                              const sockaddr_in& peer) {
  std::size_t h = HashPeer(listen_port, peer);
  for (std::size_t step = 0; step < kSlotHashCap; ++step) {
    const std::uint16_t idx = peer_hash[h];
    if (idx == kSlotEmpty) return 0;
    Slot& s = relay->slots[idx];
    if (s.active && s.listen_port == listen_port && SameAddr(s.peer, peer)) {
      return &s;
    }
    h = (h + 1u) & (kSlotHashCap - 1u);
  }
  return 0;
}

Slot* LiteRelay::Impl::Worker::AllocSlot(const sockaddr_in& peer, const LSock& ls,
                                         std::uint64_t now) {
  if (Slot* existing = FindSlotByPeer(ls.port, peer)) {
    existing->fd = ls.fd;
    existing->last_us = now;
    return existing;
  }
  std::uint16_t idx = kSlotEmpty;
  bool evicted = false;
  if (!free_slots.empty()) {
    idx = free_slots.back();
    free_slots.pop_back();
  } else if (!owned_slots.empty()) {
    std::uint16_t victim = owned_slots[0];
    std::uint64_t oldest = relay->slots[victim].last_us;
    for (std::size_t i = 1; i < owned_slots.size(); ++i) {
      const std::uint16_t cand = owned_slots[i];
      if (relay->slots[cand].last_us < oldest) {
        oldest = relay->slots[cand].last_us;
        victim = cand;
      }
    }
    idx = victim;
    evicted = true;
  }
  if (idx == kSlotEmpty) return 0;
  Slot& s = relay->slots[idx];
  s.gen = (s.gen == 0xffffu) ? 1u : static_cast<std::uint16_t>(s.gen + 1u);
  s.active = true;
  s.tag = (static_cast<std::uint32_t>(idx) << 16) | static_cast<std::uint32_t>(s.gen);
  s.peer = peer;
  s.listen_port = ls.port;
  s.fd = ls.fd;
  s.last_us = now;
  if (evicted) {
    RebuildPeerHash();
  } else {
    InsertPeerHash(idx);
  }
  return &s;
}

bool LiteRelay::Impl::Worker::RecvClientMmsg(LSock& ls, std::uint64_t* last_sent_now,
                                             bool* did_work) {
#if defined(__linux__)
  sockaddr_in froms[kRecvMmsg];
  mmsghdr rx_msgs[kRecvMmsg];
  iovec rx_iovs[kRecvMmsg];
  std::uint8_t tx_headers[kRecvMmsg][kLfwdHdrLen];
  mmsghdr tx_msgs[kRecvMmsg];
  iovec tx_iovs[kRecvMmsg][2];
  std::memset(rx_msgs, 0, sizeof(rx_msgs));
  for (int j = 0; j < kRecvMmsg; ++j) {
    rx_iovs[j].iov_base = rx_batch_buf[j];
    rx_iovs[j].iov_len = sizeof(rx_batch_buf[j]);
    rx_msgs[j].msg_hdr.msg_name = &froms[j];
    rx_msgs[j].msg_hdr.msg_namelen = sizeof(froms[j]);
    rx_msgs[j].msg_hdr.msg_iov = &rx_iovs[j];
    rx_msgs[j].msg_hdr.msg_iovlen = 1;
    tx_headers[j][0] = kLfwdData;
    tx_headers[j][1] = 0;
    tx_headers[j][2] = static_cast<std::uint8_t>((ls.port >> 8) & 0xffu);
    tx_headers[j][3] = static_cast<std::uint8_t>(ls.port & 0xffu);
  }
  int got = 0;
  for (int attempts = 0; got < kMaxDrainPkts && attempts < kBurst; ++attempts) {
    const int want =
        kRecvMmsg < (kMaxDrainPkts - got) ? kRecvMmsg : (kMaxDrainPkts - got);
    for (int j = 0; j < want; ++j) {
      rx_msgs[j].msg_hdr.msg_namelen = sizeof(froms[j]);
      rx_msgs[j].msg_hdr.msg_flags = 0;
      rx_msgs[j].msg_len = 0;
    }
    const int n = ::recvmmsg(ls.fd, rx_msgs, static_cast<unsigned>(want), MSG_DONTWAIT, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && got == 0 && (errno == ENOSYS || errno == EINVAL)) {
      rx_mmsg_off = true;
      return false;
    }
    if (n <= 0) break;
    *did_work = true;
    const std::uint64_t now = NowUs();
    int tx_n = 0;
    for (int j = 0; j < n; ++j) {
      ++got;
      ++client_rx;
      const std::size_t pn = rx_msgs[j].msg_len;
      if (pn == 0 || pn > kMaxUdpPayload) {
        ++drops;
        continue;
      }
      Slot* slot = AllocSlot(froms[j], ls, now);
      if (slot == 0) {
        ++drops;
        continue;
      }
      tx_headers[tx_n][4] = static_cast<std::uint8_t>((slot->tag >> 24) & 0xffu);
      tx_headers[tx_n][5] = static_cast<std::uint8_t>((slot->tag >> 16) & 0xffu);
      tx_headers[tx_n][6] = static_cast<std::uint8_t>((slot->tag >> 8) & 0xffu);
      tx_headers[tx_n][7] = static_cast<std::uint8_t>(slot->tag & 0xffu);
      tx_iovs[tx_n][0].iov_base = tx_headers[tx_n];
      tx_iovs[tx_n][0].iov_len = kLfwdHdrLen;
      tx_iovs[tx_n][1].iov_base = rx_batch_buf[j];
      tx_iovs[tx_n][1].iov_len = pn;
      std::memset(&tx_msgs[tx_n], 0, sizeof(tx_msgs[tx_n]));
      tx_msgs[tx_n].msg_hdr.msg_iov = tx_iovs[tx_n];
      tx_msgs[tx_n].msg_hdr.msg_iovlen = 2;
      ++tx_n;
    }
    if (tx_n > 0) {
      int sent = 0;
      if (!tx_mmsg_off && tx_n > 1) {
        int r = -1;
        for (int a = 0; a < 4 && r < 0; ++a) {
#if defined(SYS_sendmmsg) && !defined(__GLIBC__)
          r = static_cast<int>(::syscall(SYS_sendmmsg, relay->hub_fd, tx_msgs,
                                         static_cast<unsigned>(tx_n), MSG_DONTWAIT));
#else
          r = ::sendmmsg(relay->hub_fd, tx_msgs, static_cast<unsigned>(tx_n), MSG_DONTWAIT);
#endif
          if (r >= 0 || errno != EINTR) break;
        }
        if (r > 0) {
          hub_tx += static_cast<std::uint64_t>(r);
          sent = r;
          *last_sent_now = now;
        } else if (r < 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
          tx_mmsg_off = true;
        }
      }
      for (int j = sent; j < tx_n; ++j) {
        const ssize_t exp = static_cast<ssize_t>(kLfwdHdrLen + tx_iovs[j][1].iov_len);
        if (::sendmsg(relay->hub_fd, &tx_msgs[j].msg_hdr, MSG_DONTWAIT) == exp) {
          ++hub_tx;
          *last_sent_now = now;
        } else {
          ++drops;
        }
      }
    }
    if (n < want) break;
  }
  return true;
#else
  (void)ls;
  (void)last_sent_now;
  (void)did_work;
  return false;
#endif
}

bool LiteRelay::Impl::Worker::RecvClientFallback(LSock& ls, std::uint64_t* last_sent_now) {
  std::uint8_t buf[kMaxUdpPayload];
  std::uint8_t hdr[kLfwdHdrLen];
  hdr[0] = kLfwdData;
  hdr[1] = 0;
  hdr[2] = static_cast<std::uint8_t>((ls.port >> 8) & 0xffu);
  hdr[3] = static_cast<std::uint8_t>(ls.port & 0xffu);
  iovec iov[2];
  iov[0].iov_base = hdr;
  iov[0].iov_len = kLfwdHdrLen;
  msghdr mh;
  std::memset(&mh, 0, sizeof(mh));
  mh.msg_iov = iov;
  mh.msg_iovlen = 2;
  bool did_work = false;
  for (int k = 0; k < kBurst; ++k) {
    sockaddr_in from;
    std::memset(&from, 0, sizeof(from));
    socklen_t fl = sizeof(from);
    const ssize_t n = ::recvfrom(ls.fd, buf, sizeof(buf), MSG_DONTWAIT,
                                 reinterpret_cast<sockaddr*>(&from), &fl);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    did_work = true;
    ++client_rx;
    if (n == 0) {
      ++drops;
      continue;
    }
    const std::uint64_t now = NowUs();
    Slot* slot = AllocSlot(from, ls, now);
    if (slot == 0) {
      ++drops;
      continue;
    }
    hdr[4] = static_cast<std::uint8_t>((slot->tag >> 24) & 0xffu);
    hdr[5] = static_cast<std::uint8_t>((slot->tag >> 16) & 0xffu);
    hdr[6] = static_cast<std::uint8_t>((slot->tag >> 8) & 0xffu);
    hdr[7] = static_cast<std::uint8_t>(slot->tag & 0xffu);
    iov[1].iov_base = buf;
    iov[1].iov_len = static_cast<std::size_t>(n);
    if (::sendmsg(relay->hub_fd, &mh, MSG_DONTWAIT) ==
        static_cast<ssize_t>(kLfwdHdrLen + static_cast<std::size_t>(n))) {
      ++hub_tx;
      *last_sent_now = now;
    } else {
      ++drops;
    }
  }
  return did_work;
}

bool LiteRelay::Impl::Worker::RecvClient(LSock& ls) {
  std::uint64_t last_sent_now = 0;
  bool did_work = false;
  if (!rx_mmsg_off && RecvClientMmsg(ls, &last_sent_now, &did_work)) {
    if (last_sent_now != 0) relay->NoteDataTx(last_sent_now);
    return did_work;
  }
  did_work = RecvClientFallback(ls, &last_sent_now);
  if (last_sent_now != 0) relay->NoteDataTx(last_sent_now);
  return did_work;
}

void LiteRelay::Impl::Worker::ProcessHubPacket(const std::uint8_t* buf, std::size_t len,
                                               std::uint64_t now,
                                               std::uint64_t* woke_mask) {
  ++hub_rx;
  if (IsLfwdHelloAck(buf, len)) {
    relay->last_hub_us = now;
    relay->ready.store(true, std::memory_order_release);
    return;
  }
  if (len >= 1 && buf[0] == kLfwdKeepalive) {
    relay->last_hub_us = now;
    return;
  }
  if (len <= kLfwdHdrLen || buf[0] != kLfwdData) {
    ++drops;
    return;
  }
  const std::uint32_t tag = GetBe32(buf + 4);
  const std::uint32_t slot_idx = tag >> 16;
  const std::uint16_t gen = static_cast<std::uint16_t>(tag & 0xffffu);
  if (slot_idx >= static_cast<std::uint32_t>(kMaxSlots) || gen == 0) {
    ++drops;
    return;
  }
  relay->last_hub_us = now;
  const std::uint8_t* payload = buf + kLfwdHdrLen;
  const std::size_t plen = len - kLfwdHdrLen;
  // 只按固定归属投递；槽位代际由 owner 在实际发送前校验。
  Worker* const owner = relay->slot_owner[slot_idx];
  if (owner == this) {
    Deliver(tag, payload, plen, now);
  } else if (owner && owner->inbox && owner->inbox->Push(tag, payload, plen, now)) {
    *woke_mask |= 1ull << owner->index;
  } else {
    ++drops;
  }
}

bool LiteRelay::Impl::Worker::RecvHubMmsg(std::uint64_t* woke_mask, bool* did_work) {
#if defined(__linux__)
  mmsghdr msgs[kRecvMmsg];
  iovec iovs[kRecvMmsg];
  int got = 0;
  for (int attempts = 0; got < kMaxDrainPkts && attempts < kBurst; ++attempts) {
    std::memset(msgs, 0, sizeof(msgs));
    const int want =
        kRecvMmsg < (kMaxDrainPkts - got) ? kRecvMmsg : (kMaxDrainPkts - got);
    for (int j = 0; j < want; ++j) {
      iovs[j].iov_base = rx_batch_buf[j];
      iovs[j].iov_len = sizeof(rx_batch_buf[j]);
      msgs[j].msg_hdr.msg_iov = &iovs[j];
      msgs[j].msg_hdr.msg_iovlen = 1;
    }
    const int n =
        ::recvmmsg(relay->hub_fd, msgs, static_cast<unsigned>(want), MSG_DONTWAIT, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && got == 0 && (errno == ENOSYS || errno == EINVAL)) {
      rx_mmsg_off = true;
      return false;
    }
    if (n <= 0) break;
    *did_work = true;
    const std::uint64_t now = NowUs();
    for (int j = 0; j < n; ++j) {
      ++got;
      ProcessHubPacket(rx_batch_buf[j], msgs[j].msg_len, now, woke_mask);
    }
    if (n < want) break;
  }
  return true;
#else
  (void)woke_mask;
  (void)did_work;
  return false;
#endif
}

bool LiteRelay::Impl::Worker::RecvHubFallback(std::uint64_t* woke_mask) {
  std::uint8_t buf[kMaxUdpPayload];
  bool did_work = false;
  for (int k = 0; k < kBurst; ++k) {
    const ssize_t n = ::recv(relay->hub_fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    did_work = true;
    ProcessHubPacket(buf, static_cast<std::size_t>(n), NowUs(), woke_mask);
  }
  return did_work;
}

bool LiteRelay::Impl::Worker::RecvHub() {
  std::uint64_t woke_mask = 0;
  bool did_work = false;
  if (rx_mmsg_off || !RecvHubMmsg(&woke_mask, &did_work)) {
    did_work = RecvHubFallback(&woke_mask);
  }
  FlushClientBatch();
  WakeMask(woke_mask);
  return did_work;
}

void LiteRelay::Impl::Worker::Deliver(std::uint32_t tag, const std::uint8_t* p,
                                      std::size_t size, std::uint64_t now) {
  const std::uint32_t idx = tag >> 16;
  const std::uint16_t gen = static_cast<std::uint16_t>(tag & 0xffffu);
  if (idx >= static_cast<std::uint32_t>(kMaxSlots) || gen == 0 ||
      relay->slot_owner[idx] != this) {
    ++drops;
    return;
  }
  Slot& slot = relay->slots[idx];
  if (!slot.active || slot.gen != gen || slot.fd < 0 || size == 0 ||
      size > kMaxUdpPayload) {
    ++drops;
    return;
  }
  slot.last_us = std::max(slot.last_us, now);
  if (tx_batch_n >= kBurst) {
    FlushClientBatch();
  }
  const int b = tx_batch_n;
  std::memcpy(tx_batch_buf[b], p, size);
  if (b == 0) {
    tx_batch_fd = slot.fd;
  } else if (tx_batch_fd != slot.fd) {
    tx_batch_fd = -2;
  }
  tx_batch_fds[b] = slot.fd;
  tx_batch_len[b] = size;
  tx_batch_peer[b] = slot.peer;
  ++tx_batch_n;
}

void LiteRelay::Impl::Worker::SendClientSpan(int fd, const int* indices, int count) {
  if (fd < 0 || count <= 0) return;
  int sent = 0;
#if defined(__linux__)
  if (!tx_mmsg_off && count > 1) {
    mmsghdr msgs[kBurst];
    iovec iovs[kBurst];
    std::memset(msgs, 0, static_cast<std::size_t>(count) * sizeof(mmsghdr));
    for (int i = 0; i < count; ++i) {
      const int idx = indices[i];
      iovs[i].iov_base = tx_batch_buf[idx];
      iovs[i].iov_len = tx_batch_len[idx];
      msgs[i].msg_hdr.msg_name = &tx_batch_peer[idx];
      msgs[i].msg_hdr.msg_namelen = sizeof(tx_batch_peer[idx]);
      msgs[i].msg_hdr.msg_iov = &iovs[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
    }
    int r = -1;
    for (int a = 0; a < 4 && r < 0; ++a) {
#if defined(SYS_sendmmsg) && !defined(__GLIBC__)
      r = static_cast<int>(::syscall(SYS_sendmmsg, fd, msgs,
                                     static_cast<unsigned>(count), MSG_DONTWAIT));
#else
      r = ::sendmmsg(fd, msgs, static_cast<unsigned>(count), MSG_DONTWAIT);
#endif
      if (r >= 0 || errno != EINTR) break;
    }
    if (r == count) {
      client_tx += static_cast<std::uint64_t>(count);
      return;
    }
    if (r > 0) {
      client_tx += static_cast<std::uint64_t>(r);
      sent = r;
    } else if (r < 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
      tx_mmsg_off = true;
    }
  }
#endif
  for (int i = sent; i < count; ++i) {
    const int idx = indices[i];
    if (::sendto(fd, tx_batch_buf[idx], tx_batch_len[idx], MSG_DONTWAIT,
                 reinterpret_cast<sockaddr*>(&tx_batch_peer[idx]),
                 sizeof(tx_batch_peer[idx])) ==
        static_cast<ssize_t>(tx_batch_len[idx])) {
      ++client_tx;
    } else {
      ++drops;
    }
  }
}

void LiteRelay::Impl::Worker::FlushClientBatch() {
  if (tx_batch_n <= 0) {
    tx_batch_n = 0;
    tx_batch_fd = -1;
    return;
  }
  const int count = tx_batch_n;
  const int uniform_fd = tx_batch_fd;
  tx_batch_n = 0;
  tx_batch_fd = -1;
  int indices[kBurst];
  if (uniform_fd >= 0) {
    for (int i = 0; i < count; ++i) indices[i] = i;
    SendClientSpan(uniform_fd, indices, count);
    return;
  }
  bool done[kBurst];
  std::memset(done, 0, static_cast<std::size_t>(count));
  for (int i = 0; i < count; ++i) {
    if (done[i]) continue;
    const int fd = tx_batch_fds[i];
    int span = 0;
    for (int j = i; j < count; ++j) {
      if (!done[j] && tx_batch_fds[j] == fd) {
        done[j] = true;
        indices[span++] = j;
      }
    }
    SendClientSpan(fd, indices, span);
  }
}

void LiteRelay::Impl::Worker::WakeMask(std::uint64_t woke_mask) {
  if (woke_mask == 0) return;
  for (std::size_t i = 0; i < relay->workers.size() && i < 64; ++i) {
    if ((woke_mask & (1ull << i)) != 0 && relay->workers[i] &&
        relay->workers[i]->inbox) {
      relay->workers[i]->inbox->Wake();
    }
  }
}

void LiteRelay::Impl::Worker::DrainInbox() {
  if (!inbox) return;
  inbox->DrainWake();
  unsigned t = inbox->tail.load(std::memory_order_relaxed);
  const unsigned h = inbox->head.load(std::memory_order_acquire);
  unsigned drained = 0;
  for (int k = 0; k < 512 && t != h; ++k) {
    const InboxPacket& pkt = inbox->packets[t % Inbox::kCapacity];
    Deliver(pkt.tag, pkt.bytes, pkt.size, pkt.received_us);
    ++t;
    ++drained;
  }
  if (drained > 0) {
    inbox->tail.store(t, std::memory_order_release);
  }
  FlushClientBatch();
  if (t != inbox->head.load(std::memory_order_acquire)) {
    inbox->Wake();
  }
}

void LiteRelay::Impl::Worker::Housekeep(std::uint64_t now) {
  if (last_reap_us == 0 || now >= last_reap_us + 5000000ull) {
    last_reap_us = now;
    bool removed = false;
    for (std::size_t i = 0; i < owned_slots.size(); ++i) {
      const std::uint16_t idx = owned_slots[i];
      Slot& s = relay->slots[idx];
      if (s.active && now > s.last_us + kIdleUs) {
        s.active = false;
        free_slots.push_back(idx);
        removed = true;
      }
    }
    if (removed) {
      RebuildPeerHash();
    }
  }
  if (index == 0) {
    if (relay->ready.load(std::memory_order_acquire) && relay->last_hub_us != 0 &&
        now > relay->last_hub_us + kIdleUs) {
      relay->ready.store(false, std::memory_order_release);
      relay->last_hello_us = 0;
    }
    if (!relay->ready.load(std::memory_order_acquire)) {
      if (relay->last_hello_us == 0 || now >= relay->last_hello_us + kHelloRetryUs) {
        relay->SendHello(now);
      }
    } else if (now >= relay->last_hello_us + kKeepaliveUs) {
      relay->SendHello(now);
    }
    const std::uint64_t last_tx = relay->last_data_tx_us.load(std::memory_order_relaxed);
    if (now >= relay->last_keep_us + kKeepaliveUs &&
        (last_tx == 0 || now >= last_tx + kKeepaliveUs)) {
      relay->SendKeepalive(now);
    }
  }
}

#if defined(__linux__)
bool LiteRelay::Impl::Worker::RunEpoll() {
  const int epfd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epfd < 0) return false;
  const std::uint32_t kTagStop = 0x80000001u;
  const std::uint32_t kTagHub = 0x80000002u;
  const std::uint32_t kTagInbox = 0x80000003u;
  bool registered = AddEpollRead(epfd, relay->stop_pipe[0], kTagStop);
  if (index == 0) {
    registered = registered && AddEpollRead(epfd, relay->hub_fd, kTagHub);
  } else if (inbox) {
    registered = registered && AddEpollRead(epfd, inbox->wake_r, kTagInbox);
  }
  for (std::size_t i = 0; registered && i < listeners.size(); ++i) {
    registered = AddEpollRead(epfd, listeners[i]->fd, static_cast<std::uint32_t>(i));
  }
  if (!registered) {
    ::close(epfd);
    return false;
  }
  epoll_event evs[64];
  std::uint64_t last_hk_us = NowUs();
  while (!relay->stop_requested.load(std::memory_order_acquire) && g_sig_stop == 0) {
    const int n = ::epoll_wait(epfd, evs, 64, 200);
    if (n < 0 && errno != EINTR) break;
    if (relay->stop_requested.load(std::memory_order_acquire) || g_sig_stop != 0) break;
    for (int i = 0; i < n; ++i) {
      const std::uint32_t tag = evs[i].data.u32;
      if (tag == kTagStop) {
        break;
      } else if (tag == kTagHub) {
        RecvHub();
      } else if (tag == kTagInbox) {
        DrainInbox();
      } else if (tag < listeners.size()) {
        RecvClient(*listeners[tag]);
      }
    }
    const std::uint64_t now_us = NowUs();
    if (n <= 0 || now_us >= last_hk_us + 200000ull) {
      last_hk_us = now_us;
      Housekeep(now_us);
    }
  }
  ::close(epfd);
  return true;
}
#endif

void LiteRelay::Impl::Worker::RunPoll() {
  std::vector<pollfd> pfds;
  pfds.reserve(2 + listeners.size());
  pollfd p_stop;
  std::memset(&p_stop, 0, sizeof(p_stop));
  p_stop.fd = relay->stop_pipe[0];
  p_stop.events = POLLIN;
  pfds.push_back(p_stop);

  int hub_pos = -1;
  int inbox_pos = -1;
  if (index == 0) {
    pollfd p_hub;
    std::memset(&p_hub, 0, sizeof(p_hub));
    p_hub.fd = relay->hub_fd;
    p_hub.events = POLLIN;
    hub_pos = static_cast<int>(pfds.size());
    pfds.push_back(p_hub);
  } else if (inbox) {
    pollfd p_in;
    std::memset(&p_in, 0, sizeof(p_in));
    p_in.fd = inbox->wake_r;
    p_in.events = POLLIN;
    inbox_pos = static_cast<int>(pfds.size());
    pfds.push_back(p_in);
  }
  const std::size_t listen_base = pfds.size();
  for (std::size_t i = 0; i < listeners.size(); ++i) {
    pollfd p_ls;
    std::memset(&p_ls, 0, sizeof(p_ls));
    p_ls.fd = listeners[i]->fd;
    p_ls.events = POLLIN;
    pfds.push_back(p_ls);
  }

  while (!relay->stop_requested.load(std::memory_order_acquire) && g_sig_stop == 0) {
    for (std::size_t i = 0; i < pfds.size(); ++i) {
      pfds[i].revents = 0;
    }
    const int n = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 200);
    if (n < 0 && errno != EINTR) break;
    if (relay->stop_requested.load(std::memory_order_acquire) || g_sig_stop != 0) break;
    if (n > 0) {
      if (hub_pos >= 0 && (pfds[static_cast<std::size_t>(hub_pos)].revents & POLLIN) != 0) {
        RecvHub();
      }
      if (inbox_pos >= 0 &&
          (pfds[static_cast<std::size_t>(inbox_pos)].revents & POLLIN) != 0) {
        DrainInbox();
      }
      for (std::size_t i = 0; i < listeners.size(); ++i) {
        if ((pfds[listen_base + i].revents & POLLIN) != 0) {
          RecvClient(*listeners[i]);
        }
      }
    }
    Housekeep(NowUs());
  }
}

void LiteRelay::Impl::Worker::RunLoop() {
  PCLI_LOG_INFO << "hy2ml relay worker=" << index
                << " start listeners=" << listeners.size();
#if defined(__linux__)
  if (!RunEpoll()) RunPoll();
#else
  RunPoll();
#endif
  PCLI_LOG_INFO << "hy2ml relay worker=" << index << " exit client_rx=" << client_rx
                << " hub_tx=" << hub_tx << " hub_rx=" << hub_rx
                << " client_tx=" << client_tx << " drops=" << drops;
}

LiteRelay::LiteRelay() : impl_(new LiteRelay::Impl()) {}

LiteRelay::~LiteRelay() { delete impl_; }

bool LiteRelay::Start(const LiteRelayCfg& cfg) {
  Impl* s = impl_;
  std::lock_guard<std::mutex> lock(s->lifecycle);
  if (cfg.token.empty() || cfg.hub_be == 0 || cfg.hub_port == 0 ||
      s->hub_fd >= 0 || !s->socks.empty() || s->stop_requested.load()) {
    return false;
  }
  s->cfg = cfg;
  if (!s->Listen() || !s->OpenHub()) {
    s->CloseSockets();
    return false;
  }
  if (!EncodeLfwdHello(s->cfg.token, s->cfg.ports, &s->hello)) {
    s->CloseSockets();
    return false;
  }
  const std::uint64_t now = NowUs();
  s->last_keep_us = now;
  s->SendHello(now);
  return true;
}

bool LiteRelay::Run(int workers) {
  Impl* s = impl_;
  {
    std::lock_guard<std::mutex> lock(s->lifecycle);
    if (workers < 1 || workers > 16 || s->hub_fd < 0 || s->runtime_used ||
        s->stop_requested.load(std::memory_order_acquire) || !s->Prepare(workers)) {
      return false;
    }
    s->runtime_used = true;
    s->running.store(true, std::memory_order_release);
  }

  g_sig_stop = 0;
  g_sig_wake_fd.store(s->stop_pipe[1], std::memory_order_release);
  struct sigaction sa;
  struct sigaction old_int;
  struct sigaction old_term;
  std::memset(&sa, 0, sizeof(sa));
  sa.sa_handler = OnSignalStop;
  ::sigemptyset(&sa.sa_mask);
  ::sigaction(SIGINT, &sa, &old_int);
  ::sigaction(SIGTERM, &sa, &old_term);

  std::vector<std::thread> threads;
  threads.reserve(static_cast<std::size_t>(workers - 1));
  for (int i = 1; i < workers; ++i) {
    Impl::Worker* w = s->workers[static_cast<std::size_t>(i)].get();
    threads.emplace_back([w]() { w->RunLoop(); });
  }
  s->workers[0]->RunLoop();
  s->Stop();
  for (std::size_t i = 0; i < threads.size(); ++i) {
    threads[i].join();
  }
  ::sigaction(SIGINT, &old_int, 0);
  ::sigaction(SIGTERM, &old_term, 0);
  g_sig_wake_fd.store(-1, std::memory_order_release);
  s->running.store(false, std::memory_order_release);
  return true;
}

void LiteRelay::Stop() { impl_->Stop(); }

void LiteRelay::AppendPoll(std::vector<net::PollFd>* pfds) const {
  const Impl* s = impl_;
  if (pfds == 0) return;
  for (std::size_t i = 0; i < s->socks.size(); ++i) {
    net::PollFd p;
    std::memset(&p, 0, sizeof(p));
    p.fd = s->socks[i].fd;
    p.events = POLLIN;
    pfds->push_back(p);
  }
  if (s->hub_fd >= 0) {
    net::PollFd p;
    std::memset(&p, 0, sizeof(p));
    p.fd = s->hub_fd;
    p.events = POLLIN;
    pfds->push_back(p);
  }
}

bool LiteRelay::Poll(const std::vector<net::PollFd>& pfds) {
  Impl* s = impl_;
  // 轮询期间独占 worker 0，避免与 Tick 或 Run 的启动重叠。
  std::lock_guard<std::mutex> lock(s->lifecycle);
  if (s->hub_fd < 0 || s->running.load(std::memory_order_acquire) ||
      s->stop_requested.load(std::memory_order_acquire) || !s->Prepare(1)) {
    return false;
  }
  Impl::Worker* w = s->workers[0].get();
  bool worked = false;
  if (pfds.empty()) {
    if (w->RecvHub()) worked = true;
    for (std::size_t i = 0; i < s->socks.size(); ++i) {
      if (w->RecvClient(s->socks[i])) worked = true;
    }
    return worked;
  }
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if ((pfds[i].revents & POLLIN) == 0) continue;
    if (pfds[i].fd == s->hub_fd) {
      if (w->RecvHub()) worked = true;
      continue;
    }
    for (std::size_t j = 0; j < s->socks.size(); ++j) {
      if (pfds[i].fd == s->socks[j].fd) {
        if (w->RecvClient(s->socks[j])) worked = true;
        break;
      }
    }
  }
  return worked;
}

void LiteRelay::Tick() {
  Impl* s = impl_;
  std::lock_guard<std::mutex> lock(s->lifecycle);
  if (s->hub_fd < 0 || s->running.load(std::memory_order_acquire) ||
      s->stop_requested.load(std::memory_order_acquire) || !s->Prepare(1)) {
    return;
  }
  s->workers[0]->Housekeep(NowUs());
}

std::uint16_t LiteRelay::ListenPort() const { return impl_->listen_port; }

}  // namespace hy2ml
}  // namespace pcli

#else  // _WIN32

namespace pcli {
namespace hy2ml {

struct LiteRelay::Impl {};

LiteRelay::LiteRelay() : impl_(new Impl()) {}
LiteRelay::~LiteRelay() { delete impl_; }
bool LiteRelay::Start(const LiteRelayCfg&) { return false; }
bool LiteRelay::Run(int) { return false; }
void LiteRelay::Stop() {}
void LiteRelay::AppendPoll(std::vector<net::PollFd>*) const {}
bool LiteRelay::Poll(const std::vector<net::PollFd>&) { return false; }
void LiteRelay::Tick() {}
std::uint16_t LiteRelay::ListenPort() const { return 0; }

}  // namespace hy2ml
}  // namespace pcli

#endif
