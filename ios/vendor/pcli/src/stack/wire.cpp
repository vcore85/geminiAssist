#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/stack/wire.hpp"
#include "pcli/log.hpp"
#include "pcli/stack/check_hub.hpp"
#include "pcli/stack/mixed_inbound.hpp"

#include "pcli/stack/egress.hpp"
#include "pcli/stack/hot_converge.hpp"
#include "pcli/stack/outbound_tcp.hpp"
#if defined(PCLI_HAS_XHTTP)
#include "pcli/stack/xhttp_pool.hpp"
#endif
#include "pcli/stack/stop.hpp"

#include <pthread.h>
#include <sched.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <new>
#include <mutex>
#include <poll.h>
#include <sstream>
#include <string>
#include <vector>

#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
#include "pcli/net/hy2m_lite.hpp"
#endif
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif

namespace pcli {
namespace stack {
namespace {

const std::uint32_t kRingCap = 131072u;
/// 与 inbound.max_conn 默认值对齐。测速页会在一次 poll 间隙里塞上百条 SYN。
const std::uint32_t kCmdCap = 8192;
const int kUdpCap = 2048;
const int kUdpPayload = 1472;
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
constexpr std::chrono::milliseconds kLiteSnapshotInterval(100);
#endif

struct ByteRing {
  std::uint8_t* buf;
  std::uint32_t cap;
  alignas(64) std::atomic<std::uint32_t> tail;
  alignas(64) std::atomic<std::uint32_t> head;
  ByteRing() : buf(0), cap(0), tail(0), head(0) {}
};

bool RingOpen(ByteRing* ring, std::uint32_t cap) {
  if (ring == 0 || cap == 0 || (cap & (cap - 1u)) != 0) {
    return false;
  }
  ring->buf = new (std::nothrow) std::uint8_t[cap];
  if (ring->buf == 0) {
    return false;
  }
  ring->cap = cap;
  ring->tail.store(0, std::memory_order_relaxed);
  ring->head.store(0, std::memory_order_relaxed);
  return true;
}

void RingClose(ByteRing* ring) {
  if (ring == 0) {
    return;
  }
  delete[] ring->buf;
  ring->buf = 0;
  ring->cap = 0;
}

std::uint32_t RingSize(const ByteRing* ring) {
  const std::uint32_t tail = ring->tail.load(std::memory_order_acquire);
  const std::uint32_t head = ring->head.load(std::memory_order_relaxed);
  return tail - head;
}

std::uint32_t RingFree(const ByteRing* ring) {
  const std::uint32_t tail = ring->tail.load(std::memory_order_relaxed);
  const std::uint32_t head = ring->head.load(std::memory_order_acquire);
  const std::uint32_t have = tail - head;
  if (have >= ring->cap) {
    return 0;
  }
  return ring->cap - have;
}

void RingCopyOut(std::uint8_t* dst, const std::uint8_t* base, std::uint32_t off, std::uint32_t n,
                 std::uint32_t cap) {
  const std::uint32_t first = cap - off;
  if (first >= n) {
    std::memcpy(dst, base + off, n);
    return;
  }
  std::memcpy(dst, base + off, first);
  std::memcpy(dst + first, base, n - first);
}

std::uint32_t RingPush(ByteRing* ring, const std::uint8_t* data, std::uint32_t n) {
  if (ring == 0 || ring->buf == 0 || data == 0 || n == 0) {
    return 0;
  }
  const std::uint32_t tail = ring->tail.load(std::memory_order_relaxed);
  const std::uint32_t room = RingFree(ring);
  if (room == 0) {
    return 0;
  }
  if (n > room) {
    n = room;
  }
  const std::uint32_t off = tail & (ring->cap - 1u);
  const std::uint32_t first = ring->cap - off;
  if (first >= n) {
    std::memcpy(ring->buf + off, data, n);
  } else {
    std::memcpy(ring->buf + off, data, first);
    std::memcpy(ring->buf, data + first, n - first);
  }
  ring->tail.store(tail + n, std::memory_order_release);
  return n;
}

std::uint32_t RingPeek(const ByteRing* ring, std::uint8_t* data, std::uint32_t n) {
  if (ring == 0 || ring->buf == 0 || data == 0 || n == 0) {
    return 0;
  }
  const std::uint32_t head = ring->head.load(std::memory_order_relaxed);
  const std::uint32_t have = RingSize(ring);
  if (have == 0) {
    return 0;
  }
  if (n > have) {
    n = have;
  }
  const std::uint32_t off = head & (ring->cap - 1u);
  RingCopyOut(data, ring->buf, off, n, ring->cap);
  return n;
}

void RingDrop(ByteRing* ring, std::uint32_t n) {
  if (ring == 0 || n == 0) {
    return;
  }
  const std::uint32_t head = ring->head.load(std::memory_order_relaxed);
  ring->head.store(head + n, std::memory_order_release);
}

std::uint32_t RingPull(ByteRing* ring, std::uint8_t* data, std::uint32_t n) {
  const std::uint32_t got = RingPeek(ring, data, n);
  RingDrop(ring, got);
  return got;
}

int MakeEvent() {
  return ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
}

void Poke(int fd) {
  const std::uint64_t one = 1;
  if (fd < 0) {
    return;
  }
  if (::write(fd, &one, sizeof(one)) < 0 && errno != EAGAIN) {
    return;
  }
}

void DrainFd(int fd) {
  if (fd < 0) {
    return;
  }
  for (;;) {
    std::uint64_t value = 0;
    const ssize_t n = ::read(fd, &value, sizeof(value));
    if (n > 0) {
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
}

void Pin(pthread_t thread, int cpu) {
#ifdef __ANDROID__
  // Bionic does not expose pthread_setaffinity_np for arbitrary threads.
  (void)thread;
  (void)cpu;
#else
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(cpu, &set);
  if (::pthread_setaffinity_np(thread, sizeof(set), &set) != 0) {
    PCLI_LOG_WARN << "wire pin cpu" << cpu << " failed errno=" << errno;
  }
#endif
}

void CopyCap(char* dst, std::uint16_t* n, const std::string& src, std::uint16_t cap) {
  std::uint16_t m = static_cast<std::uint16_t>(src.size());
  if (m > cap) {
    m = cap;
  }
  if (m != 0) {
    std::memcpy(dst, src.data(), m);
  }
  *n = m;
}

struct UdpCmd {
  std::uint32_t src;
  std::uint32_t dst;
  std::uint16_t sport;
  std::uint16_t dport;
  std::uint16_t n;
  std::uint16_t dom_n;
  std::uint16_t type_n;
  std::uint16_t out_n;
  std::uint16_t dec_n;
  char domain[256];
  char type[32];
  char outbound[128];
  char dec_dom[256];
  std::uint8_t payload[kUdpPayload];
  bool allow;
  UdpCmd()
      : src(0), dst(0), sport(0), dport(0), n(0), dom_n(0), type_n(0), out_n(0), dec_n(0), allow(false) {
    domain[0] = 0;
    type[0] = 0;
    outbound[0] = 0;
    dec_dom[0] = 0;
  }
};

}  // namespace

struct FlowPipe::Rings {
  ByteRing up;
  ByteRing down;
  std::atomic<int> ready;
  std::atomic<int> dead;
  std::atomic<int> eof;
  std::atomic<int> shut;
  std::atomic<int> up_fin_done;
  std::atomic<int> stop;
  std::atomic<int> idle;
  std::atomic<int> noted;
  Rings() : ready(0), dead(0), eof(0), shut(0), up_fin_done(0), stop(0), idle(0), noted(0) {}
};

/// 栈线程这一侧共用的状态：一个 eventfd 唤醒栈线程，dying 只在栈线程碰。
struct Wire::Impl {
  std::vector<Lane*> lanes;
  int stack_fd;
  bool started;
  alignas(64) std::atomic<int> stack_asleep;
  alignas(64) std::atomic<int> stack_kick;
  std::atomic<std::uint64_t> kicks;
  std::vector<FlowPipe*> dying;
  std::string egress;

  Impl() : stack_fd(-1), started(false), stack_asleep(0), stack_kick(0), kicks(0) {}
  ~Impl();

  void KickStack() {
    kicks.fetch_add(1, std::memory_order_relaxed);
    stack_kick.store(1, std::memory_order_seq_cst);
    if (stack_asleep.exchange(0, std::memory_order_seq_cst) == 1) {
      Poke(stack_fd);
    }
  }
  void StopAll();
  void ReapDying();
};

struct Wire::Lane {
  struct Slot {
    FlowPipe* pipe;
    OutboundTcp* out;
    int poll_i;
    bool shut;
    bool seen_ready;
    Slot() : pipe(0), out(0), poll_i(-1), shut(false), seen_ready(false) {}
  };

  route::Table* rules;
  /// 见 ConvergeConfig。
  std::uint32_t cfg_epoch = 0;
  tun::Device* device;
  std::string egress;
  int max_udp;
  int idle_ms;
  Wire::Impl* hub;
  int index;
  int cpu;
  int wire_fd;
  pthread_t thread;
  bool started;
  bool joined;
  std::atomic<int> running;
  alignas(64) std::atomic<int> wire_asleep;
  alignas(64) std::atomic<int> wire_kick;
  alignas(64) std::atomic<std::uint32_t> cmd_tail;
  alignas(64) std::atomic<std::uint32_t> cmd_head;
  FlowPipe* cmds[kCmdCap];
  alignas(64) std::atomic<std::uint32_t> udp_tail;
  alignas(64) std::atomic<std::uint32_t> udp_head;
  /// 池要比 udp_q / slots / tunnel 先构造、后析构：它们持有指向池内会话的 Link。
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Pool hy2;
  std::atomic<int> stat_hy2_sessions;
  std::atomic<int> stat_hy2_streams;
  std::atomic<int> stat_hy2_rx_pending;
  std::atomic<std::uint64_t> stat_hy2_drives;
  std::atomic<bool> hy2_snap_request;
  mutable std::mutex hy2_snap_mutex;
  hy2::StreamStats hy2_snap_stats;
  hy2::ConnSnap hy2_snap_conn;
  std::string hy2_snap_json;
  std::chrono::steady_clock::time_point hy2_snap_at;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Pool hy2m;
  // 只有 owner lane 读取 Pool/QUIC；栈线程只请求并复制已发布 JSON。
  std::atomic<bool> hy2m_snap_request{false};
  std::mutex hy2m_snap_mutex;
  std::string hy2m_snap_json = "[]";
  std::chrono::steady_clock::time_point hy2m_snap_at;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  std::unique_ptr<hy2ml::Pool> hy2ml{new hy2ml::Pool};
  std::atomic<bool> hy2ml_snap_request{false};
  std::mutex hy2ml_snap_mutex;
  std::string hy2ml_snap_json = "[]";
  std::chrono::steady_clock::time_point hy2ml_snap_at;
#endif
#if defined(PCLI_HAS_TCPMESH)
  std::unique_ptr<tcpmesh::Pool> tcpmesh{new tcpmesh::Pool};
  std::atomic<bool> tcpmesh_snap_request{false};
  std::mutex tcpmesh_snap_mutex;
  std::string tcpmesh_snap_json = "[]";
  std::chrono::steady_clock::time_point tcpmesh_snap_at;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Pool tuic;
  std::atomic<bool> tuic_snap_request;
  mutable std::mutex tuic_snap_mutex;
  std::string tuic_snap_json;
  std::chrono::steady_clock::time_point tuic_snap_at;
#endif
#if defined(PCLI_HAS_XHTTP)
  /// 线线程的 XHTTP 连接池；Loop 开头设成本线程的 Current。
  XhttpPool xhttp;
#endif
  std::vector<UdpCmd> udp_q;
  std::vector<Slot> slots;
  std::atomic<std::uint64_t> drives;
  mutable std::atomic<int> last_hy2_wait_ms;
  mutable std::atomic<int> last_wire_wait_ms;
  std::atomic<int> stat_slot_count;
  std::atomic<int> stat_tunnel_sessions;
  std::atomic<int> stat_tunnel_reap_age_ms;
  EgressWatch watch;
  UdpTunnel tunnel;
  /// workers>=2：mixed 入站只在 0 号线线程上跑（声明在 Pool 之后，先于 Pool 析构）。
  MixedInbound mixed;

  Lane()
      : rules(0),
        device(0),
        max_udp(512),
        idle_ms(15000),
        hub(0),
        index(0),
        cpu(1),
        wire_fd(-1),
        thread(0),
        started(false),
        joined(true),
        running(0),
        wire_asleep(0),
        wire_kick(0),
        cmd_tail(0),
        cmd_head(0),
        udp_tail(0),
        udp_head(0),
#if defined(PCLI_HAS_HYSTERIA2)
        stat_hy2_sessions(0),
        stat_hy2_streams(0),
        stat_hy2_rx_pending(0),
        stat_hy2_drives(0),
        hy2_snap_request(false),
        hy2_snap_json("[]"),
#endif
#if defined(PCLI_HAS_TUIC)
        tuic_snap_request(false),
        tuic_snap_json("[]"),
#endif
        drives(0),
        last_hy2_wait_ms(-1),
        last_wire_wait_ms(-1),
        stat_slot_count(0),
        stat_tunnel_sessions(0),
        stat_tunnel_reap_age_ms(-1) {
    for (std::uint32_t i = 0; i < kCmdCap; ++i) {
      cmds[i] = 0;
    }
  }

  ~Lane() {
    Stop();
    Join();
    if (wire_fd >= 0) {
      ::close(wire_fd);
      wire_fd = -1;
    }
  }

  bool Start(const WireOpt& opt);
  void Stop();
  void Join();
  void Loop();
  void PublishStats();
#if defined(PCLI_HAS_HYSTERIA2)
  void PublishHy2Snapshot();
  void ReadHy2Stats(hy2::StreamStats* out);
  void ReadHy2ConnSnap(hy2::ConnSnap* out);
  std::string ReadHy2ConnsJson();
#endif
#if defined(PCLI_HAS_TUIC)
  void PublishTuicSnapshot();
  std::string ReadTuicConnsJson();
#endif
#if defined(PCLI_HAS_HY2MESH)
  void PublishHy2mSnapshot();
  std::string ReadHy2mSnapshot();
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  void PublishHy2mlSnapshot();
  std::string ReadHy2mlSnapshot();
  void ReplaceLitePool();
#endif
#if defined(PCLI_HAS_TCPMESH)
  void PublishTcpMeshSnapshot();
  std::string ReadTcpMeshSnapshot();
  void ReplaceTcpMeshPool();
#endif
  void CloseAll();
  /// 只给出口变化用：hysteria2/tuic 的 slot 留下，其余照 CloseAll 拆掉。
  void CloseNonQuic();
  bool Enqueue(FlowPipe* pipe);
  void TakeCmds();
  bool OpenOut(Slot* slot);
  void MoveUp(Slot* slot, bool* kicked);
  void MoveDown(Slot* slot, short rev, bool* kicked);
  bool PumpOne(Slot* slot, short rev, bool* kicked);
  void PumpAll(const std::vector<pollfd>& pfds);
  void Collect(std::vector<pollfd>* pfds);
  int NextWait() const;
  bool UpPending() const;
  bool DownPending() const;
  bool Poll(std::vector<pollfd>* pfds);
  void DrainUdp();
  bool OnWanChange(const std::vector<pollfd>* pfds);
  bool PostUdp(const UdpGram& gram, const route::Decision& decision);
  void KickWire();
  void KickStack();
  void DropStopped();
  static void* ThreadMain(void* arg);
};

FlowPipe::FlowPipe()
    : dest_be(0), dest_port(0), src_be(0), src_port(0), rings_(0), owner_(0), lane_(0) {}

FlowPipe::~FlowPipe() {
  if (rings_ != 0) {
    RingClose(&rings_->up);
    RingClose(&rings_->down);
  }
  delete rings_;
  rings_ = 0;
}

bool FlowPipe::Init(Wire* owner) {
  owner_ = owner;
  rings_ = new (std::nothrow) Rings();
  if (rings_ == 0 || !RingOpen(&rings_->up, kRingCap) || !RingOpen(&rings_->down, kRingCap)) {
    return false;
  }
  return true;
}

int FlowPipe::PushUp(const std::uint8_t* data, std::size_t n) {
  if (rings_ == 0 || data == 0 || n == 0) {
    return 0;
  }
  if (n > 0x7fffffffu) {
    n = 0x7fffffffu;
  }
  return static_cast<int>(RingPush(&rings_->up, data, static_cast<std::uint32_t>(n)));
}

int FlowPipe::PullDown(std::uint8_t* data, std::size_t n) {
  if (rings_ == 0 || data == 0 || n == 0) {
    return 0;
  }
  if (n > 0x7fffffffu) {
    n = 0x7fffffffu;
  }
  return static_cast<int>(RingPull(&rings_->down, data, static_cast<std::uint32_t>(n)));
}

const std::uint8_t* FlowPipe::PeekDownSpan(std::uint32_t* n) const {
  if (n != 0) *n = 0;
  if (rings_ == 0 || rings_->down.buf == 0 || n == 0) return 0;
  const std::uint32_t head = rings_->down.head.load(std::memory_order_relaxed);
  const std::uint32_t have = RingSize(&rings_->down);
  if (have == 0) return 0;
  const std::uint32_t off = head & (rings_->down.cap - 1u);
  const std::uint32_t first = rings_->down.cap - off;
  *n = have < first ? have : first;
  return rings_->down.buf + off;
}

void FlowPipe::DropDown(std::uint32_t n) {
  if (rings_ != 0) {
    RingDrop(&rings_->down, n);
  }
}

std::uint32_t FlowPipe::DownSize() const {
  return rings_ == 0 ? 0 : RingSize(&rings_->down);
}

void FlowPipe::ShutdownUp() {
  if (rings_ != 0) {
    rings_->shut.store(1, std::memory_order_release);
  }
}

void FlowPipe::Abandon() {
  if (rings_ == 0) {
    return;
  }
  rings_->stop.store(1, std::memory_order_release);
  if (rings_->noted.exchange(1, std::memory_order_acq_rel) == 0 && owner_ != 0) {
    owner_->NoteDying(this);
    return;
  }
  if (owner_ != 0) {
    owner_->KickLane(lane_);
  }
}

void FlowPipe::KickOwner() {
  if (owner_ != 0) {
    owner_->KickLane(lane_);
  }
}

bool FlowPipe::Ready() const {
  return rings_ != 0 && rings_->ready.load(std::memory_order_acquire) != 0;
}

bool FlowPipe::Dead() const {
  return rings_ != 0 && rings_->dead.load(std::memory_order_acquire) != 0;
}

bool FlowPipe::DownEof() const {
  return rings_ != 0 && rings_->eof.load(std::memory_order_acquire) != 0;
}

bool FlowPipe::UpFinDone() const {
  return rings_ != 0 && rings_->up_fin_done.load(std::memory_order_acquire) != 0;
}

bool FlowPipe::Idle() const {
  return rings_ != 0 && rings_->idle.load(std::memory_order_acquire) != 0;
}

int FlowPipe::PeekUp(std::uint8_t* data, std::uint32_t n) {
  if (rings_ == 0) {
    return 0;
  }
  return static_cast<int>(RingPeek(&rings_->up, data, n));
}

const std::uint8_t* FlowPipe::PeekUpSpan(std::uint32_t* n) const {
  if (n != 0) *n = 0;
  if (rings_ == 0 || rings_->up.buf == 0 || n == 0) return 0;
  const std::uint32_t head = rings_->up.head.load(std::memory_order_relaxed);
  const std::uint32_t have = RingSize(&rings_->up);
  if (have == 0) return 0;
  const std::uint32_t off = head & (rings_->up.cap - 1u);
  const std::uint32_t first = rings_->up.cap - off;
  *n = have < first ? have : first;
  return rings_->up.buf + off;
}

void FlowPipe::DropUp(std::uint32_t n) {
  if (rings_ != 0) {
    RingDrop(&rings_->up, n);
  }
}

std::uint32_t FlowPipe::UpSize() const {
  return rings_ == 0 ? 0 : RingSize(&rings_->up);
}

std::uint32_t FlowPipe::UpFree() const {
  return rings_ == 0 ? 0 : RingFree(&rings_->up);
}
std::uint8_t* FlowPipe::WriteUpSpan(std::uint32_t* n) {
  if (n != 0) *n = 0;
  if (rings_ == 0 || rings_->up.buf == 0 || n == 0) return 0;
  const std::uint32_t tail = rings_->up.tail.load(std::memory_order_relaxed);
  const std::uint32_t room = RingFree(&rings_->up);
  if (room == 0) return 0;
  const std::uint32_t off = tail & (rings_->up.cap - 1u);
  const std::uint32_t first = rings_->up.cap - off;
  *n = room < first ? room : first;
  return rings_->up.buf + off;
}

void FlowPipe::CommitUp(std::uint32_t n) {
  if (rings_ == 0 || n == 0) return;
  const std::uint32_t tail = rings_->up.tail.load(std::memory_order_relaxed);
  rings_->up.tail.store(tail + n, std::memory_order_release);
}


std::uint32_t FlowPipe::DownFree() const {
  return rings_ == 0 ? 0 : RingFree(&rings_->down);
}

int FlowPipe::PushDown(const std::uint8_t* data, std::uint32_t n) {
  if (rings_ == 0) {
    return 0;
  }
  return static_cast<int>(RingPush(&rings_->down, data, n));
}

std::uint8_t* FlowPipe::WriteDownSpan(std::uint32_t* n) {
  if (n != 0) *n = 0;
  if (rings_ == 0 || rings_->down.buf == 0 || n == 0) return 0;
  const std::uint32_t tail = rings_->down.tail.load(std::memory_order_relaxed);
  const std::uint32_t room = RingFree(&rings_->down);
  if (room == 0) return 0;
  const std::uint32_t off = tail & (rings_->down.cap - 1u);
  const std::uint32_t first = rings_->down.cap - off;
  *n = room < first ? room : first;
  return rings_->down.buf + off;
}

void FlowPipe::CommitDown(std::uint32_t n) {
  if (rings_ == 0 || n == 0) return;
  const std::uint32_t tail = rings_->down.tail.load(std::memory_order_relaxed);
  rings_->down.tail.store(tail + n, std::memory_order_release);
}

void FlowPipe::MarkReady() {
  if (rings_ != 0) {
    rings_->ready.store(1, std::memory_order_release);
  }
}

void FlowPipe::MarkDead() {
  if (rings_ != 0) {
    rings_->dead.store(1, std::memory_order_release);
  }
}

void FlowPipe::MarkDownEof() {
  if (rings_ != 0) {
    rings_->eof.store(1, std::memory_order_release);
  }
}

void FlowPipe::MarkUpFinDone() {
  if (rings_ != 0) {
    rings_->up_fin_done.store(1, std::memory_order_release);
  }
}

void FlowPipe::MarkIdle() {
  if (rings_ != 0) {
    rings_->idle.store(1, std::memory_order_release);
  }
}

bool FlowPipe::Stop() const {
  return rings_ != 0 && rings_->stop.load(std::memory_order_acquire) != 0;
}

bool FlowPipe::ShutUp() const {
  return rings_ != 0 && rings_->shut.load(std::memory_order_acquire) != 0;
}

WireOpt::WireOpt() : rules(0), device(0), max_udp(512), idle_ms(15000), lanes(1) {}

bool Wire::Lane::Enqueue(FlowPipe* pipe) {
  const std::uint32_t tail = cmd_tail.load(std::memory_order_relaxed);
  const std::uint32_t head = cmd_head.load(std::memory_order_acquire);
  if (tail - head >= kCmdCap) {
    return false;
  }
  cmds[tail & (kCmdCap - 1u)] = pipe;
  cmd_tail.store(tail + 1u, std::memory_order_release);
  return true;
}

bool Wire::Lane::OpenOut(Slot* slot) {
  if (slot == 0 || slot->pipe == 0) {
    return false;
  }
  OutboundTcp* out = new (std::nothrow) OutboundTcp();
  if (out == 0) {
    return false;
  }
  out->SetEgress(egress);
  out->SetLan(slot->pipe->src_be, slot->pipe->src_port);
#if defined(PCLI_HAS_HYSTERIA2)
  out->SetHy2Pool(&hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
  out->SetHy2mPool(&hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  out->SetHy2mlPool(hy2ml.get());
#endif
#if defined(PCLI_HAS_TCPMESH)
  out->SetTcpMeshPool(tcpmesh.get());
#endif
#if defined(PCLI_HAS_TUIC)
  out->SetTuicPool(&tuic);
#endif
  if (!out->Start(rules, slot->pipe->decision, slot->pipe->dest_be, slot->pipe->dest_port,
                  slot->pipe->domain)) {
    delete out;
    return false;
  }
  slot->out = out;
  return true;
}

void Wire::Lane::TakeCmds() {
  std::uint32_t head = cmd_head.load(std::memory_order_relaxed);
  const std::uint32_t tail = cmd_tail.load(std::memory_order_acquire);
  if (head == tail) return;
  bool kicked = false;
  while (head != tail) {
    FlowPipe* pipe = cmds[head & (kCmdCap - 1u)];
    head += 1u;
    if (pipe == 0) {
      continue;
    }
    Slot slot;
    slot.pipe = pipe;
    if (!pipe->Stop() && OpenOut(&slot)) {
      slots.push_back(slot);
      continue;
    }
    delete slot.out;
    pipe->MarkDead();
    pipe->MarkIdle();
    kicked = true;
  }
  cmd_head.store(head, std::memory_order_release);
  if (kicked) {
    KickStack();
  }
}

void Wire::Lane::MoveUp(Slot* slot, bool* kicked) {
  if (slot->out == 0 || !slot->out->Ready() || !slot->out->CanWriteApp()) {
    return;
  }
  bool did = false;
  for (int i = 0; i < 8; ++i) {
    if (!slot->out->CanWriteApp()) {
      break;
    }
    std::uint32_t n = 0;
    const std::uint8_t* p = slot->pipe->PeekUpSpan(&n);
    if (p == 0 || n == 0) {
      break;
    }
    const int wrote = slot->out->WriteApp(p, static_cast<std::size_t>(n));
    if (wrote < 0) {
      slot->pipe->MarkDead();
      *kicked = true;
      return;
    }
    if (wrote == 0) {
      break;
    }
    slot->pipe->DropUp(static_cast<std::uint32_t>(wrote));
    did = true;
  }
  if (did) {
    *kicked = true;
  }
}

void Wire::Lane::MoveDown(Slot* slot, short rev, bool* kicked) {
  if (slot->out == 0 || !slot->out->Ready()) {
    return;
  }
  // PeerFin 之后 WantRead 一直为真；已经 MarkDownEof 就不要再 KickStack。
  if (slot->pipe == 0 || slot->pipe->DownEof() || slot->pipe->Dead()) {
    return;
  }
  const bool hot = slot->out->WantRead() || (rev & (POLLIN | POLLHUP | POLLERR)) != 0;
  if (!hot) {
    return;
  }
  bool did = false;
  for (int i = 0; i < 8; ++i) {
    std::uint32_t room = 0;
    std::uint8_t* dst = slot->pipe->WriteDownSpan(&room);
    if (dst == 0 || room == 0) {
      break;
    }
    const int got = slot->out->ReadApp(dst, room);
    if (got > 0) {
      slot->pipe->CommitDown(static_cast<std::uint32_t>(got));
      did = true;
      continue;
    }
    if (got == 0) {
      slot->pipe->MarkDownEof();
      did = true;
    } else if (got == -2) {
      slot->pipe->MarkDead();
      did = true;
    }
    break;
  }
  if (did) {
    *kicked = true;
  }
}

bool Wire::Lane::PumpOne(Slot* slot, short rev, bool* kicked) {
  if (slot->pipe != 0 && slot->pipe->Stop()) {
    delete slot->out;
    slot->out = 0;
    slot->pipe->MarkDead();
    slot->pipe->MarkIdle();
    *kicked = true;
    return false;
  }
  // 栈已 Detach 之前就拆掉的 out：等 Stop 再 MarkIdle。
  if (slot->out == 0) {
    if (slot->pipe != 0 && slot->pipe->Stop()) {
      slot->pipe->MarkDead();
      slot->pipe->MarkIdle();
      *kicked = true;
      return false;
    }
    return true;
  }
  if (slot->out->Dead()) {
    // 不要等栈 Abandon：Dead 流仍占 StreamCount 时也要立刻 DropFlow。
    delete slot->out;
    slot->out = 0;
    slot->pipe->MarkDead();
    if (!slot->pipe->DownEof()) {
      slot->pipe->MarkDownEof();
    }
    *kicked = true;
    if (slot->pipe->Stop()) {
      slot->pipe->MarkIdle();
      return false;
    }
    return true;
  }
  if (!slot->out->Ready() || rev != 0 || slot->out->NeedsQuicPump()) {
    pollfd one;
    std::memset(&one, 0, sizeof(one));
    one.fd = slot->out->Fd();
    one.revents = rev;
    slot->out->Drive(one);
  }
  if (slot->out == 0) {
    return true;
  }
  if (slot->out->Ready() && !slot->seen_ready) {
    slot->seen_ready = true;
    slot->pipe->MarkReady();
    *kicked = true;
  }
  if (slot->out->Dead()) {
    delete slot->out;
    slot->out = 0;
    slot->pipe->MarkDead();
    if (!slot->pipe->DownEof()) {
      slot->pipe->MarkDownEof();
    }
    *kicked = true;
    if (slot->pipe->Stop()) {
      slot->pipe->MarkIdle();
      return false;
    }
    return true;
  }
  MoveUp(slot, kicked);
  MoveDown(slot, rev, kicked);
  if (slot->out == 0) {
    return true;
  }
  if (slot->pipe->ShutUp() && slot->pipe->UpSize() == 0 && !slot->shut && slot->out->Ready()) {
    slot->out->ShutdownWrite();
    slot->shut = true;
  }
  // 半关闭请求和发送完成是不同状态：Lite 引擎可能仍持有待组包的尾部。
  if (slot->shut && !slot->pipe->Dead() && slot->pipe->DownEof() && slot->pipe->UpSize() == 0 &&
      (slot->pipe->UpFinDone() || slot->out->CanReleaseAfterHalfClose())) {
    if (!slot->pipe->UpFinDone()) {
      slot->pipe->MarkUpFinDone();
      *kicked = true;
    }
    if (slot->pipe->DownSize() != 0) {
      return true;
    }
    delete slot->out;
    slot->out = 0;
    if (slot->pipe->Stop()) {
      slot->pipe->MarkDead();
      slot->pipe->MarkIdle();
      return false;
    }
  }
  return true;
}

void Wire::Lane::PumpAll(const std::vector<pollfd>& pfds) {
  bool kicked = false;
  std::size_t i = 0;
  while (i < slots.size()) {
    short rev = 0;
    const int at = slots[i].poll_i;
    if (at >= 0 && static_cast<std::size_t>(at) < pfds.size()) {
      rev = pfds[static_cast<std::size_t>(at)].revents;
    }
    if (!PumpOne(&slots[i], rev, &kicked)) {
      slots.erase(slots.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
  if (kicked) {
    KickStack();
  }
}

void Wire::Lane::Collect(std::vector<pollfd>* pfds) {
  pollfd ev;
  std::memset(&ev, 0, sizeof(ev));
  ev.fd = wire_fd;
  ev.events = POLLIN;
  pfds->push_back(ev);
  for (std::size_t i = 0; i < slots.size(); ++i) {
    slots[i].poll_i = -1;
    if (slots[i].out == 0) {
      continue;
    }
    pollfd one;
    std::memset(&one, 0, sizeof(one));
    slots[i].out->FillPoll(&one);
    if (slots[i].out->Ready() && slots[i].pipe != 0 &&
        (slots[i].pipe->DownFree() == 0 || slots[i].pipe->DownEof() || slots[i].pipe->Dead())) {
      one.events = static_cast<short>(one.events & ~POLLIN);
    }
    if (one.fd < 0 || one.events == 0) {
      continue;
    }
    pfds->push_back(one);
    slots[i].poll_i = static_cast<int>(pfds->size() - 1u);
  }
#if defined(PCLI_HAS_HYSTERIA2)
  hy2.AppendPoll(pfds);
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m.AppendPoll(pfds);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml->AppendPoll(pfds);
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh->AppendPoll(pfds);
#endif
#if defined(PCLI_HAS_TUIC)
  tuic.AppendPoll(pfds);
#endif
#if defined(PCLI_HAS_XHTTP)
  xhttp.AppendPoll(pfds);
#endif
  tunnel.AppendPoll(pfds);
  AppendWatch(watch, pfds);
  mixed.FillPoll(pfds);
}

int Wire::Lane::NextWait() const {
  int wait = 1000;
  int hy_seen = -1;
#if defined(PCLI_HAS_HYSTERIA2)
  const int hy = hy2.WaitMs();
  hy_seen = hy;
  if (hy >= 0 && hy < wait) {
    wait = hy;
  }
  if (hy2_snap_request.load(std::memory_order_acquire) && wait > 100) {
    wait = 100;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  {
    const int hm = hy2m.WaitMs();
    if (hm >= 0 && hm < wait) {
      wait = hm;
    }
  }
  // 只有未满足的快照请求才收紧空闲等待；无 debug 请求不增加周期唤醒。
  if (hy2m_snap_request.load(std::memory_order_acquire) && wait > 100) {
    wait = 100;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  {
    const int hml = hy2ml->NextWaitMs();
    if (hml >= 0 && hml < wait) {
      wait = hml;
    }
  }
  if (hy2ml_snap_request.load(std::memory_order_acquire) && wait > 100) {
    wait = 100;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  {
    const int tm = tcpmesh->NextWaitMs();
    if (tm >= 0 && tm < wait) {
      wait = tm;
    }
  }
  if (tcpmesh_snap_request.load(std::memory_order_acquire) && wait > 100) {
    wait = 100;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  const int tu = tuic.WaitMs();
  if (tu >= 0 && tu < wait) {
    wait = tu;
  }
  if (tuic_snap_request.load(std::memory_order_acquire) && wait > 100) {
    wait = 100;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  const int xw = xhttp.WaitMs();
  if (xw >= 0 && xw < wait) {
    wait = xw;
  }
#endif
  const int uh = tunnel.Hy2WaitMs();
  if (uh >= 0 && uh < wait) {
    wait = uh;
  }
  const int ut = tunnel.TuicWaitMs();
  if (ut >= 0 && ut < wait) {
    wait = ut;
  }
  if (mixed.WaitMs() == 0) {
    wait = 0;
  }
  last_hy2_wait_ms.store(hy_seen, std::memory_order_relaxed);
  last_wire_wait_ms.store(wait, std::memory_order_relaxed);
  return wait;
}

bool Wire::Lane::UpPending() const {
  const std::uint32_t tail = cmd_tail.load(std::memory_order_acquire);
  const std::uint32_t head = cmd_head.load(std::memory_order_relaxed);
  if (tail != head) {
    return true;
  }
  const std::uint32_t ut = udp_tail.load(std::memory_order_acquire);
  const std::uint32_t uh = udp_head.load(std::memory_order_relaxed);
  if (ut != uh) {
    return true;
  }
  for (std::size_t i = 0; i < slots.size(); ++i) {
    const Slot& slot = slots[i];
    if (slot.pipe != 0 && slot.out != 0 && slot.out->Ready() && slot.pipe->UpSize() > 0 &&
        slot.out->CanWriteApp()) {
      return true;
    }
  }
  return false;
}

bool Wire::Lane::DownPending() const {
  for (std::size_t i = 0; i < slots.size(); ++i) {
    const Slot& slot = slots[i];
    if (slot.pipe == 0 || slot.out == 0 || !slot.out->Ready()) {
      continue;
    }
    if (slot.pipe->DownEof() || slot.pipe->Dead()) {
      continue;
    }
    if (slot.out->WantRead() && slot.pipe->DownFree() > 0) {
      return true;
    }
  }
  return false;
}

void Wire::Lane::DrainUdp() {
  std::uint32_t head = udp_head.load(std::memory_order_relaxed);
  const std::uint32_t tail = udp_tail.load(std::memory_order_acquire);
  if (head == tail) return;
  while (head != tail) {
    const UdpCmd& cmd = udp_q[head % static_cast<std::uint32_t>(udp_q.size())];
    UdpGram gram;
    gram.src = cmd.src;
    gram.dst = cmd.dst;
    gram.sport = cmd.sport;
    gram.dport = cmd.dport;
    if (cmd.dom_n != 0) {
      gram.domain.assign(cmd.domain, cmd.domain + cmd.dom_n);
    }
    if (cmd.n != 0) {
      gram.payload.assign(cmd.payload, cmd.payload + cmd.n);
    }
    route::Decision decision;
    decision.allow = cmd.allow;
    if (cmd.type_n != 0) {
      decision.type.assign(cmd.type, cmd.type + cmd.type_n);
    }
    if (cmd.out_n != 0) {
      decision.outbound.assign(cmd.outbound, cmd.outbound + cmd.out_n);
    }
    if (cmd.dec_n != 0) {
      decision.domain.assign(cmd.dec_dom, cmd.dec_dom + cmd.dec_n);
    }
    tunnel.Handle(gram, decision);
    head += 1u;
  }
  udp_head.store(head, std::memory_order_release);
}

bool Wire::Lane::Poll(std::vector<pollfd>* pfds) {
  pfds->clear();
  Collect(pfds);
  int wait = NextWait();
  const bool pending = UpPending() || DownPending();
  if (pending) {
    wait = 0;
  }
  if (wait > 0) {
    wire_asleep.store(1, std::memory_order_seq_cst);
    if (wire_kick.exchange(0, std::memory_order_seq_cst) != 0) {
      wire_asleep.store(0, std::memory_order_seq_cst);
      wait = 0;
    }
  } else {
    wire_kick.store(0, std::memory_order_seq_cst);
  }
  const int pr =
      ::poll(pfds->empty() ? 0 : &(*pfds)[0], static_cast<nfds_t>(pfds->size()), wait);
  wire_asleep.store(0, std::memory_order_seq_cst);
  if (!pfds->empty() && ((*pfds)[0].revents & POLLIN) != 0) {
    DrainFd(wire_fd);
  }
  if (pr < 0 && errno != EINTR) {
    running.store(0, std::memory_order_release);
    return false;
  }
  return running.load(std::memory_order_acquire) != 0;
}

#if defined(PCLI_HAS_HY2MESHLITE)
void Wire::Lane::ReplaceLitePool() {
  if (index == 0) {
    CheckHub::Instance().SetEgress(egress);
  }
  hy2ml->RetireAll();
}
#endif
#if defined(PCLI_HAS_TCPMESH)
void Wire::Lane::ReplaceTcpMeshPool() {
  if (index == 0) {
    CheckHub::Instance().SetEgress(egress);
  }
  tcpmesh->RetireAll();
}
#endif

bool Wire::Lane::OnWanChange(const std::vector<pollfd>* pfds) {
  if (!watch.Poll(pfds)) {
    return false;
  }
  LogEgressChange(watch);
  egress = watch.Iface();
  RelaxRpFilter(egress);
#if defined(PCLI_HAS_HYSTERIA2)
  hy2.SetEgress(egress);
  hy2.Migrate(watch.LocalBe());
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m.SetEgress(egress);
#endif
#if defined(PCLI_HAS_TUIC)
  tuic.SetEgress(egress);
  tuic.Migrate(watch.LocalBe());
#endif
#if defined(PCLI_HAS_XHTTP)
  xhttp.RetireAll();
#endif
  CloseNonQuic();
  mixed.DropNonQuic();
  mixed.SetEgress(egress);
  tunnel.SetEgress(egress);
  tunnel.DropNonQuic();
#if defined(PCLI_HAS_HY2MESHLITE)
  ReplaceLitePool();
#endif
#if defined(PCLI_HAS_TCPMESH)
  ReplaceTcpMeshPool();
#endif
  return true;
}

void Wire::Lane::CloseAll() {
  TakeCmds();
  for (std::size_t i = 0; i < slots.size(); ++i) {
    delete slots[i].out;
    slots[i].out = 0;
    if (slots[i].pipe != 0) {
      slots[i].pipe->MarkDead();
      slots[i].pipe->MarkIdle();
    }
  }
  slots.clear();
  KickStack();
}

namespace {

bool QuicOut(const OutboundTcp* out) {
  if (out == 0) {
    return false;
  }
  const std::string& tag = out->ViaTag();
  return tag == "hysteria2" || tag == "hysteria2mesh" || tag == "tuic";
}

}  // namespace

void Wire::Lane::CloseNonQuic() {
  // 未打开的命令由 Loop 在切完池后处理，不能先拨出再关闭。
  std::vector<Slot> keep;
  for (std::size_t i = 0; i < slots.size(); ++i) {
    if (QuicOut(slots[i].out)) {
      keep.push_back(slots[i]);
      continue;
    }
    delete slots[i].out;
    slots[i].out = 0;
    if (slots[i].pipe != 0) {
      slots[i].pipe->MarkDead();
      slots[i].pipe->MarkIdle();
    }
  }
  slots.swap(keep);
  KickStack();
}

void Wire::Lane::DropStopped() {
  bool kicked = false;
  std::size_t i = 0;
  while (i < slots.size()) {
    Slot& slot = slots[i];
    if (slot.pipe != 0 && slot.pipe->Stop()) {
      delete slot.out;
      slot.out = 0;
      slot.pipe->MarkDead();
      slot.pipe->MarkIdle();
      kicked = true;
      slots.erase(slots.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
  if (kicked) {
    KickStack();
  }
}

void Wire::Lane::Loop() {
#if defined(PCLI_HAS_XHTTP)
  XhttpPool::SetCurrent(&xhttp);
#endif
  std::vector<pollfd> pfds;
  while (running.load(std::memory_order_acquire) != 0) {
    drives.store(drives.load(std::memory_order_relaxed) + 1u, std::memory_order_relaxed);
    if (OnWanChange(&pfds)) {
      // 旧套接字已关闭，新连接可能复用 fd；不能把旧 poll 结果送给它们。
      pfds.clear();
    }
    ConvergePools pools;
#if defined(PCLI_HAS_HYSTERIA2)
    pools.hy2 = &hy2;
#endif
#if defined(PCLI_HAS_HY2MESH)
    pools.hy2m = &hy2m;
#endif
#if defined(PCLI_HAS_TUIC)
    pools.tuic = &tuic;
#endif
#if defined(PCLI_HAS_XHTTP)
    pools.xhttp = &xhttp;
#endif
    ConvergeConfig(rules, &cfg_epoch, pools);
    TakeCmds();
    // 先摘已 Abandon 的 slot，再 DriveAll，避免死流继续占 StreamCount / KickStack。
    DropStopped();
#if defined(PCLI_HAS_HYSTERIA2)
    hy2.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml->Poll(pfds);
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh->Poll(pfds);
#endif
#if defined(PCLI_HAS_TUIC)
    tuic.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp.DriveAll();
#endif
    DrainUdp();
    PumpAll(pfds);
    mixed.Dispatch(pfds);
#if defined(PCLI_HAS_HYSTERIA2)
    hy2.DriveAll(0, false);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m.DriveAll(0, false);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml->Tick();
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh->Tick();
#endif
#if defined(PCLI_HAS_TUIC)
    tuic.DriveAll(0, false);
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp.DriveAll();
#endif
    if (index == 0) {
      CheckHub::Instance().Tick();
    }
    if (device != 0) {
      tunnel.Dispatch(device, pfds);
    }
    tunnel.Reap();
    PublishStats();
#if defined(PCLI_HAS_HYSTERIA2)
    PublishHy2Snapshot();
#endif
#if defined(PCLI_HAS_TUIC)
    PublishTuicSnapshot();
#endif
#if defined(PCLI_HAS_HY2MESH)
    PublishHy2mSnapshot();
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    PublishHy2mlSnapshot();
#endif
#if defined(PCLI_HAS_TCPMESH)
    PublishTcpMeshSnapshot();
#endif
    if (running.load(std::memory_order_acquire) == 0 || !Poll(&pfds)) {
      break;
    }
  }
  mixed.DropAll();
  CloseAll();
  tunnel.DropAll();
  PublishStats();
}

void Wire::Lane::PublishStats() {
  stat_slot_count.store(static_cast<int>(slots.size()), std::memory_order_relaxed);
  stat_tunnel_sessions.store(tunnel.SessionCount(), std::memory_order_relaxed);
  stat_tunnel_reap_age_ms.store(tunnel.LastReapAgeMs(), std::memory_order_relaxed);
#if defined(PCLI_HAS_HYSTERIA2)
  stat_hy2_sessions.store(hy2.SessionCount(), std::memory_order_relaxed);
  stat_hy2_streams.store(hy2.StreamCount(), std::memory_order_relaxed);
  stat_hy2_rx_pending.store(hy2.RxPendingCount(), std::memory_order_relaxed);
  stat_hy2_drives.store(hy2.DriveCount(), std::memory_order_relaxed);
#endif
}

#if defined(PCLI_HAS_HYSTERIA2)
void Wire::Lane::PublishHy2Snapshot() {
  const bool req = hy2_snap_request.load(std::memory_order_acquire);
  const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
  const bool first = (hy2_snap_at == std::chrono::steady_clock::time_point());
  if (!first) {
    const std::chrono::steady_clock::duration elapsed = now - hy2_snap_at;
    if (req) {
      if (elapsed < std::chrono::milliseconds(50)) {
        return;
      }
    } else if (elapsed < std::chrono::milliseconds(200)) {
      return;
    }
  }
  hy2_snap_request.exchange(false, std::memory_order_acq_rel);
  hy2_snap_at = now;
  hy2::StreamStats stats;
  hy2.FillStreamStats(&stats);
  hy2::ConnSnap conn;
  if (index == 0) {
    hy2.FillConnSnap(&conn);
  }
  std::string json = hy2.ConnsJson();
  std::lock_guard<std::mutex> lock(hy2_snap_mutex);
  hy2_snap_stats = stats;
  if (index == 0) {
    hy2_snap_conn = conn;
  }
  hy2_snap_json.swap(json);
}

void Wire::Lane::ReadHy2Stats(hy2::StreamStats* out) {
  hy2_snap_request.store(true, std::memory_order_release);
  KickWire();
  std::lock_guard<std::mutex> lock(hy2_snap_mutex);
  *out = hy2_snap_stats;
}

void Wire::Lane::ReadHy2ConnSnap(hy2::ConnSnap* out) {
  hy2_snap_request.store(true, std::memory_order_release);
  KickWire();
  std::lock_guard<std::mutex> lock(hy2_snap_mutex);
  *out = hy2_snap_conn;
}

std::string Wire::Lane::ReadHy2ConnsJson() {
  hy2_snap_request.store(true, std::memory_order_release);
  KickWire();
  std::lock_guard<std::mutex> lock(hy2_snap_mutex);
  return hy2_snap_json;
}
#endif

#if defined(PCLI_HAS_TUIC)
void Wire::Lane::PublishTuicSnapshot() {
  const bool req = tuic_snap_request.load(std::memory_order_acquire);
  const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
  const bool first = (tuic_snap_at == std::chrono::steady_clock::time_point());
  if (!first) {
    const std::chrono::steady_clock::duration elapsed = now - tuic_snap_at;
    if (req) {
      if (elapsed < std::chrono::milliseconds(50)) {
        return;
      }
    } else if (elapsed < std::chrono::milliseconds(200)) {
      return;
    }
  }
  tuic_snap_request.exchange(false, std::memory_order_acq_rel);
  tuic_snap_at = now;
  std::string json = tuic.ConnsJson();
  std::lock_guard<std::mutex> lock(tuic_snap_mutex);
  tuic_snap_json.swap(json);
}

std::string Wire::Lane::ReadTuicConnsJson() {
  tuic_snap_request.store(true, std::memory_order_release);
  KickWire();
  std::lock_guard<std::mutex> lock(tuic_snap_mutex);
  return tuic_snap_json;
}
#endif

#if defined(PCLI_HAS_HY2MESH)
void Wire::Lane::PublishHy2mSnapshot() {
  if (!hy2m_snap_request.load(std::memory_order_acquire)) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  if (hy2m_snap_at != std::chrono::steady_clock::time_point() &&
      now - hy2m_snap_at < std::chrono::milliseconds(100)) {
    return;
  }
  hy2m_snap_request.exchange(false, std::memory_order_acq_rel);
  hy2m_snap_at = now;
  // 在数据所有者线程构建，mutex 不覆盖流/QUIC 遍历或正常数据面。
  std::string json = hy2m.SessionsJson();
  std::lock_guard<std::mutex> lock(hy2m_snap_mutex);
  hy2m_snap_json.swap(json);
}

std::string Wire::Lane::ReadHy2mSnapshot() {
  hy2m_snap_request.store(true, std::memory_order_release);
  KickWire();
  std::lock_guard<std::mutex> lock(hy2m_snap_mutex);
  return hy2m_snap_json;
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
void Wire::Lane::PublishHy2mlSnapshot() {
  if (!hy2ml_snap_request.load(std::memory_order_acquire)) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  if (hy2ml_snap_at != std::chrono::steady_clock::time_point() &&
      now - hy2ml_snap_at < kLiteSnapshotInterval) {
    return;
  }
  std::string json = hy2ml->SessionsJson();
  std::lock_guard<std::mutex> lock(hy2ml_snap_mutex);
  hy2ml_snap_json.swap(json);
  hy2ml_snap_at = now;
  hy2ml_snap_request.store(false, std::memory_order_release);
}

std::string Wire::Lane::ReadHy2mlSnapshot() {
  bool kick = false;
  std::string json;
  {
    std::lock_guard<std::mutex> lock(hy2ml_snap_mutex);
    const auto now = std::chrono::steady_clock::now();
    if (hy2ml_snap_at == std::chrono::steady_clock::time_point() ||
        now - hy2ml_snap_at >= kLiteSnapshotInterval) {
      kick = !hy2ml_snap_request.exchange(true, std::memory_order_acq_rel);
    }
    json = hy2ml_snap_json;
  }
  if (kick) {
    KickWire();
  }
  return json;
}
#endif

#if defined(PCLI_HAS_TCPMESH)
void Wire::Lane::PublishTcpMeshSnapshot() {
  if (!tcpmesh_snap_request.load(std::memory_order_acquire)) {
    return;
  }
  const auto now = std::chrono::steady_clock::now();
  if (tcpmesh_snap_at != std::chrono::steady_clock::time_point() &&
      now - tcpmesh_snap_at < kLiteSnapshotInterval) {
    return;
  }
  std::string json = tcpmesh->SessionsJson();
  std::lock_guard<std::mutex> lock(tcpmesh_snap_mutex);
  tcpmesh_snap_json.swap(json);
  tcpmesh_snap_at = now;
  tcpmesh_snap_request.store(false, std::memory_order_release);
}

std::string Wire::Lane::ReadTcpMeshSnapshot() {
  bool kick = false;
  std::string json;
  {
    std::lock_guard<std::mutex> lock(tcpmesh_snap_mutex);
    const auto now = std::chrono::steady_clock::now();
    if (tcpmesh_snap_at == std::chrono::steady_clock::time_point() ||
        now - tcpmesh_snap_at >= kLiteSnapshotInterval) {
      kick = !tcpmesh_snap_request.exchange(true, std::memory_order_acq_rel);
    }
    json = tcpmesh_snap_json;
  }
  if (kick) {
    KickWire();
  }
  return json;
}
#endif

void* Wire::Lane::ThreadMain(void* arg) {
  Lane* impl = static_cast<Lane*>(arg);
  impl->Loop();
  return 0;
}

bool Wire::Lane::Start(const WireOpt& opt) {
  if (opt.device == 0) {
    return false;
  }
  rules = opt.rules;
  device = opt.device;
  egress = opt.egress;
  max_udp = opt.max_udp > 0 ? opt.max_udp : 512;
  idle_ms = opt.idle_ms > 0 ? opt.idle_ms : 15000;
  wire_fd = MakeEvent();
  if (wire_fd < 0) {
    return false;
  }
  udp_q.resize(static_cast<std::size_t>(kUdpCap));
  tunnel.SetEgress(egress);
  tunnel.SetRoute(rules);
  tunnel.SetMaxFlows(max_udp);
  tunnel.SetIdleMs(idle_ms);
  watch.Open(device->Name());
#if defined(PCLI_HAS_HYSTERIA2)
  tunnel.SetHy2Pool(&hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
  tunnel.SetHy2mPool(&hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  tunnel.SetHy2mlPool(hy2ml.get());
#endif
#if defined(PCLI_HAS_TCPMESH)
  tunnel.SetTcpMeshPool(tcpmesh.get());
#endif
#if defined(PCLI_HAS_TUIC)
  tunnel.SetTuicPool(&tuic);
#endif
  // mixed 入站和测速只挂在 0 号线线程：监听口只能绑一次，CheckHub 只认一套池。
  if (index == 0) {
    if (!mixed.Open(rules)) {
      return false;
    }
    mixed.SetEgress(egress);
#if defined(PCLI_HAS_HYSTERIA2)
    mixed.SetHy2Pool(&hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
    mixed.SetHy2mPool(&hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    mixed.SetHy2mlPool(hy2ml.get());
#endif
#if defined(PCLI_HAS_TCPMESH)
    mixed.SetTcpMeshPool(tcpmesh.get());
#endif
#if defined(PCLI_HAS_TUIC)
    mixed.SetTuicPool(&tuic);
#endif
    CheckHub& chk = CheckHub::Instance();
    chk.SetEgress(egress);
#if defined(PCLI_HAS_HYSTERIA2)
    chk.SetHy2Pool(&hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
    chk.SetHy2mPool(&hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    chk.SetHy2mlPool(hy2ml.get());
#endif
#if defined(PCLI_HAS_TCPMESH)
    chk.SetTcpMeshPool(tcpmesh.get());
#endif
#if defined(PCLI_HAS_TUIC)
    chk.SetTuicPool(&tuic);
#endif
  }
  running.store(1, std::memory_order_release);
  if (SpawnThread(&thread, &Lane::ThreadMain, this) != 0) {
    running.store(0, std::memory_order_release);
    return false;
  }
  started = true;
  joined = false;
  Pin(thread, cpu);
  return true;
}

void Wire::Lane::Stop() {
  if (!started) {
    return;
  }
  running.store(0, std::memory_order_release);
  KickWire();
}

void Wire::Lane::Join() {
  if (!started) {
    return;
  }
  if (!joined) {
    ::pthread_join(thread, 0);
    joined = true;
  }
  started = false;
}

void Wire::Lane::KickWire() {
  wire_kick.store(1, std::memory_order_seq_cst);
  if (wire_asleep.exchange(0, std::memory_order_seq_cst) == 1) {
    Poke(wire_fd);
  }
}

void Wire::Lane::KickStack() { hub->KickStack(); }

bool Wire::Lane::PostUdp(const UdpGram& gram, const route::Decision& decision) {
  if (udp_q.empty() || gram.payload.size() > static_cast<std::size_t>(kUdpPayload)) {
    return false;
  }
#if defined(PCLI_HAS_HY2MESHLITE)
  // 目的或出站名过长即丢弃；不能截断成另一条有效路由。
  if (decision.type == "hy2meshlite" &&
      (gram.domain.size() > 255 || decision.outbound.size() > 127)) {
    return false;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (decision.type == "tcpmesh" &&
      (gram.domain.size() > 255 || decision.outbound.size() > 127)) {
    return false;
  }
#endif
  const std::uint32_t tail = udp_tail.load(std::memory_order_relaxed);
  const std::uint32_t head = udp_head.load(std::memory_order_acquire);
  if (tail - head >= udp_q.size()) {
    return false;
  }
  UdpCmd& cmd = udp_q[tail % static_cast<std::uint32_t>(udp_q.size())];
  cmd.src = gram.src;
  cmd.dst = gram.dst;
  cmd.sport = gram.sport;
  cmd.dport = gram.dport;
  cmd.allow = decision.allow;
  cmd.n = static_cast<std::uint16_t>(gram.payload.size());
  if (cmd.n != 0) {
    std::memcpy(cmd.payload, &gram.payload[0], cmd.n);
  }
  CopyCap(cmd.domain, &cmd.dom_n, gram.domain, 255);
  CopyCap(cmd.type, &cmd.type_n, decision.type, 31);
  CopyCap(cmd.outbound, &cmd.out_n, decision.outbound, 127);
  CopyCap(cmd.dec_dom, &cmd.dec_n, decision.domain, 255);
  udp_tail.store(tail + 1u, std::memory_order_release);
  KickWire();
  return true;
}

Wire::Impl::~Impl() {
  StopAll();
  for (std::size_t i = 0; i < lanes.size(); ++i) {
    delete lanes[i];
  }
  lanes.clear();
  if (stack_fd >= 0) {
    ::close(stack_fd);
    stack_fd = -1;
  }
}

void Wire::Impl::StopAll() {
  if (!started) {
    return;
  }
  for (std::size_t i = 0; i < lanes.size(); ++i) {
    lanes[i]->Stop();
  }
  for (std::size_t i = 0; i < lanes.size(); ++i) {
    lanes[i]->Join();
  }
  CheckHub::Instance().ClearPools();
  ReapDying();
  started = false;
}

void Wire::Impl::ReapDying() {
  std::vector<FlowPipe*> left;
  for (std::size_t i = 0; i < dying.size(); ++i) {
    FlowPipe* pipe = dying[i];
    if (pipe != 0 && pipe->Idle()) {
      delete pipe;
    } else if (pipe != 0) {
      left.push_back(pipe);
    }
  }
  dying.swap(left);
}

namespace {

std::uint32_t MixLane(std::uint32_t h) {
  h ^= h >> 16;
  h *= 0x7feb352dU;
  h ^= h >> 15;
  h *= 0x846ca68bU;
  h ^= h >> 16;
  return h;
}

}  // namespace

int WireLaneFor(std::uint32_t a_be, std::uint16_t a_port, std::uint32_t b_be, std::uint16_t b_port,
                int lanes) {
  if (lanes <= 1) {
    return 0;
  }
  std::uint32_t h = MixLane(a_be ^ 0x9e3779b9U);
  h = MixLane(h ^ (static_cast<std::uint32_t>(a_port) << 16 | b_port));
  h = MixLane(h ^ b_be);
  return static_cast<int>(h % static_cast<std::uint32_t>(lanes));
}

int WireCpuCount() {
  const long n = ::sysconf(_SC_NPROCESSORS_ONLN);
  return n > 0 ? static_cast<int>(n) : 1;
}

Wire::Wire() : impl_(0) {}

Wire::~Wire() {
  Stop();
  delete impl_;
  impl_ = 0;
}

bool Wire::Start(const WireOpt& opt) {
  if (impl_ != 0 && impl_->started) {
    return true;
  }
  delete impl_;
  impl_ = new (std::nothrow) Impl();
  if (impl_ == 0 || opt.device == 0) {
    return false;
  }
  int n = opt.lanes > 0 ? opt.lanes : 1;
  impl_->egress = opt.egress;
  impl_->stack_fd = MakeEvent();
  if (impl_->stack_fd < 0) {
    return false;
  }
  const int ncpu = WireCpuCount();
  for (int i = 0; i < n; ++i) {
    Lane* lane = new (std::nothrow) Lane();
    if (lane == 0) {
      impl_->started = true;
      impl_->StopAll();
      return false;
    }
    lane->hub = impl_;
    lane->index = i;
    // 栈线程钉 CPU0，第 i 个线线程钉 CPU(i+1)%ncpu；双核时和原来一样是 CPU1。
    lane->cpu = ncpu > 1 ? (i + 1) % ncpu : 1;
    impl_->lanes.push_back(lane);
    if (!lane->Start(opt)) {
      impl_->started = true;
      impl_->StopAll();
      return false;
    }
    impl_->started = true;
  }
  Pin(::pthread_self(), 0);
  if (n == 1) {
    PCLI_LOG_INFO << "wire workers=2 cpu0=stack cpu1=wire";
  } else {
    std::ostringstream cpus;
    for (int i = 0; i < n; ++i) {
      cpus << (i == 0 ? "" : ",") << impl_->lanes[static_cast<std::size_t>(i)]->cpu;
    }
    PCLI_LOG_INFO << "wire workers=" << (n + 1) << " cpu0=stack wire_cpus=" << cpus.str();
  }
  return true;
}

void Wire::Stop() {
  if (impl_ != 0) {
    impl_->StopAll();
  }
}

bool Wire::Running() const { return impl_ != 0 && impl_->started; }

int Wire::Lanes() const { return impl_ == 0 ? 0 : static_cast<int>(impl_->lanes.size()); }

int Wire::QueueDepth() const {
  if (impl_ == 0 || !impl_->started) {
    return 0;
  }
  int sum = 0;
  for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
    const Lane* l = impl_->lanes[i];
    const std::uint32_t ct = l->cmd_tail.load(std::memory_order_acquire);
    const std::uint32_t ch = l->cmd_head.load(std::memory_order_acquire);
    const std::uint32_t ut = l->udp_tail.load(std::memory_order_acquire);
    const std::uint32_t uh = l->udp_head.load(std::memory_order_acquire);
    sum += static_cast<int>((ct - ch) + (ut - uh));
  }
  return sum;
}

std::uint64_t Wire::DriveCount() const {
  std::uint64_t sum = 0;
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
      sum += impl_->lanes[i]->drives.load(std::memory_order_relaxed);
    }
  }
  return sum;
}

namespace {

std::string JoinJsonArrays(const std::vector<std::string>& parts) {
  std::string out("[");
  bool first = true;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    const std::string& p = parts[i];
    if (p.size() < 2 || p[0] != '[') {
      continue;
    }
    const std::string inner = p.substr(1, p.size() - 2);
    if (inner.find_first_not_of(" \t\r\n") == std::string::npos) {
      continue;
    }
    if (!first) {
      out += ",";
    }
    out += inner;
    first = false;
  }
  out += "]";
  return out;
}

}  // namespace

#if defined(PCLI_HAS_HYSTERIA2)
int Wire::Hy2Sessions() const {
  int sum = 0;
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
      sum += impl_->lanes[i]->stat_hy2_sessions.load(std::memory_order_relaxed);
    }
  }
  return sum;
}

int Wire::Hy2Streams() const {
  int sum = 0;
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
      sum += impl_->lanes[i]->stat_hy2_streams.load(std::memory_order_relaxed);
    }
  }
  return sum;
}

int Wire::Hy2RxPending() const {
  int sum = 0;
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
      sum += impl_->lanes[i]->stat_hy2_rx_pending.load(std::memory_order_relaxed);
    }
  }
  return sum;
}

std::uint64_t Wire::Hy2DriveCount() const {
  std::uint64_t sum = 0;
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
      sum += impl_->lanes[i]->stat_hy2_drives.load(std::memory_order_relaxed);
    }
  }
  return sum;
}

void Wire::FillHy2Stats(hy2::StreamStats* out) const {
  if (out == 0) {
    return;
  }
  *out = hy2::StreamStats();
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
    hy2::StreamStats one;
    impl_->lanes[i]->ReadHy2Stats(&one);
    out->live += one.live;
    out->orphan += one.orphan;
    out->failed += one.failed;
    out->held += one.held;
    out->fin_local += one.fin_local;
    out->fin_peer += one.fin_peer;
    out->open += one.open;
    out->udp += one.udp;
    out->app_unsent += one.app_unsent;
    out->rx_live += one.rx_live;
    out->rx_cap += one.rx_cap;
    out->tx_live += one.tx_live;
  }
}

void Wire::FillHy2ConnSnap(hy2::ConnSnap* out) const {
  if (out == 0) {
    return;
  }
  *out = hy2::ConnSnap();
  // 单条连接的快照：多线线程时只取 0 号（mixed/测速也在 0 号上）。
  if (impl_ != 0 && !impl_->lanes.empty()) {
    impl_->lanes[0]->ReadHy2ConnSnap(out);
  }
}

std::string Wire::Hy2ConnsJson() const {
  if (impl_ == 0) {
    return std::string("[]");
  }
  std::vector<std::string> parts;
  for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
    parts.push_back(impl_->lanes[i]->ReadHy2ConnsJson());
  }
  return JoinJsonArrays(parts);
}
#endif

#if defined(PCLI_HAS_TUIC)
std::string Wire::TuicConnsJson() const {
  if (impl_ == 0) {
    return std::string("[]");
  }
  std::vector<std::string> parts;
  for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
    parts.push_back(impl_->lanes[i]->ReadTuicConnsJson());
  }
  return JoinJsonArrays(parts);
}
#endif

#if defined(PCLI_HAS_HY2MESH)
std::string Wire::Hy2mSessionsJson() const {
  if (impl_ == 0) {
    return std::string("[]");
  }
  std::vector<std::string> parts;
  for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
    parts.push_back(impl_->lanes[i]->ReadHy2mSnapshot());
  }
  return JoinJsonArrays(parts);
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
std::string Wire::Hy2mlSessionsJson() const {
  if (impl_ == 0) {
    return std::string("[]");
  }
  std::vector<std::string> parts;
  for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
    parts.push_back(impl_->lanes[i]->ReadHy2mlSnapshot());
  }
  return JoinJsonArrays(parts);
}
#endif

#if defined(PCLI_HAS_TCPMESH)
std::string Wire::TcpMeshSessionsJson() const {
  if (impl_ == 0) {
    return std::string("[]");
  }
  std::vector<std::string> parts;
  for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
    parts.push_back(impl_->lanes[i]->ReadTcpMeshSnapshot());
  }
  return JoinJsonArrays(parts);
}
#endif

int Wire::SlotCount() const {
  int sum = 0;
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
      sum += impl_->lanes[i]->stat_slot_count.load(std::memory_order_relaxed);
    }
  }
  return sum;
}

std::uint64_t Wire::KickStackCount() const {
  return impl_ == 0 ? 0 : impl_->kicks.load(std::memory_order_relaxed);
}

int Wire::TunnelSessions() const {
  int sum = 0;
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
      sum += impl_->lanes[i]->stat_tunnel_sessions.load(std::memory_order_relaxed);
    }
  }
  return sum;
}

int Wire::TunnelIdleMs() const {
  return impl_ == 0 || impl_->lanes.empty() ? 0 : impl_->lanes[0]->idle_ms;
}

int Wire::TunnelLastReapAgeMs() const {
  if (impl_ == 0 || impl_->lanes.empty()) {
    return -1;
  }
  int worst = -1;
  for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
    const int age = impl_->lanes[i]->stat_tunnel_reap_age_ms.load(std::memory_order_relaxed);
    if (age > worst) {
      worst = age;
    }
  }
  return worst;
}

void Wire::FillWaitBreak(int* hy2_ms, int* wire_ms) const {
  const Lane* l = impl_ == 0 || impl_->lanes.empty() ? 0 : impl_->lanes[0];
  if (hy2_ms != 0) {
    *hy2_ms = l == 0 ? -1 : l->last_hy2_wait_ms.load(std::memory_order_relaxed);
  }
  if (wire_ms != 0) {
    *wire_ms = l == 0 ? -1 : l->last_wire_wait_ms.load(std::memory_order_relaxed);
  }
}

FlowPipe* Wire::OpenTcp(const route::Decision& decision, std::uint32_t dest_be,
                        std::uint16_t dest_port, std::uint32_t src_be,
                        std::uint16_t src_port) {
  if (!Running() || impl_->lanes.empty()) {
    return 0;
  }
  const int at = WireLaneFor(src_be, src_port, dest_be, dest_port,
                             static_cast<int>(impl_->lanes.size()));
  Lane* lane = impl_->lanes[static_cast<std::size_t>(at)];
  FlowPipe* pipe = new (std::nothrow) FlowPipe();
  if (pipe == 0 || !pipe->Init(this)) {
    delete pipe;
    return 0;
  }
  pipe->lane_ = at;
  pipe->decision = decision;
  pipe->dest_be = dest_be;
  pipe->dest_port = dest_port;
  pipe->src_be = src_be;
  pipe->src_port = src_port;
  pipe->domain = decision.domain;
  if (!lane->Enqueue(pipe)) {
    PCLI_LOG_WARN << "wire tcp queue full";
    delete pipe;
    return 0;
  }
  lane->KickWire();
  return pipe;
}

bool Wire::PostUdp(const UdpGram& gram, const route::Decision& decision) {
  if (!Running() || impl_->lanes.empty()) {
    return false;
  }
  // 只按客户端 src:sport 分：同一个本地 UDP 口的所有会话落在同一线线程（full-cone）。
  const int at = WireLaneFor(gram.src, gram.sport, 0, 0, static_cast<int>(impl_->lanes.size()));
  return impl_->lanes[static_cast<std::size_t>(at)]->PostUdp(gram, decision);
}

int Wire::StackFd() const { return impl_ == 0 ? -1 : impl_->stack_fd; }

void Wire::Arm() {
  if (impl_ != 0) {
    impl_->stack_asleep.store(1, std::memory_order_seq_cst);
  }
}

void Wire::Disarm() {
  if (impl_ != 0) {
    impl_->stack_asleep.store(0, std::memory_order_seq_cst);
  }
}

void Wire::DrainStack() {
  if (impl_ != 0) {
    DrainFd(impl_->stack_fd);
  }
}

bool Wire::ConsumeWake() {
  if (impl_ == 0) {
    return false;
  }
  if (impl_->stack_kick.exchange(0, std::memory_order_seq_cst) != 0) {
    DrainFd(impl_->stack_fd);
    return true;
  }
  return false;
}

bool Wire::TakeStackKick() {
  if (impl_ == 0) {
    return false;
  }
  return impl_->stack_kick.exchange(0, std::memory_order_seq_cst) != 0;
}

void Wire::KickWire() {
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->lanes.size(); ++i) {
      impl_->lanes[i]->KickWire();
    }
  }
}

void Wire::KickLane(int lane) {
  if (impl_ == 0 || impl_->lanes.empty()) {
    return;
  }
  if (lane < 0 || static_cast<std::size_t>(lane) >= impl_->lanes.size()) {
    lane = 0;
  }
  impl_->lanes[static_cast<std::size_t>(lane)]->KickWire();
}

void Wire::ReapDying() {
  if (impl_ != 0) {
    impl_->ReapDying();
  }
}

void Wire::NoteDying(FlowPipe* pipe) {
  if (impl_ == 0 || pipe == 0) {
    return;
  }
  impl_->dying.push_back(pipe);
  KickLane(pipe->lane_);
}

namespace {

bool CheckFill() {
  ByteRing ring;
  if (!RingOpen(&ring, 8)) {
    return false;
  }
  std::uint8_t raw[8];
  for (int i = 0; i < 8; ++i) {
    raw[0] = static_cast<std::uint8_t>(i);
    if (RingPush(&ring, raw, 1) != 1) {
      RingClose(&ring);
      return false;
    }
  }
  raw[0] = 9;
  if (RingPush(&ring, raw, 1) != 0) {
    RingClose(&ring);
    return false;
  }
  if (RingPull(&ring, raw, 1) != 1 || raw[0] != 0) {
    RingClose(&ring);
    return false;
  }
  raw[0] = 9;
  if (RingPush(&ring, raw, 1) != 1) {
    RingClose(&ring);
    return false;
  }
  std::uint8_t out[8];
  if (RingPull(&ring, out, 8) != 8) {
    RingClose(&ring);
    return false;
  }
  for (int i = 0; i < 7; ++i) {
    if (out[i] != static_cast<std::uint8_t>(i + 1)) {
      RingClose(&ring);
      return false;
    }
  }
  if (out[7] != 9) {
    RingClose(&ring);
    return false;
  }
  RingClose(&ring);
  return true;
}

struct EchoJob {
  ByteRing* ring;
  int fail;
  EchoJob() : ring(0), fail(0) {}
};

void* EchoMain(void* arg) {
  EchoJob* job = static_cast<EchoJob*>(arg);
  std::uint8_t buf[128];
  std::uint32_t got = 0;
  while (got < 4096u) {
    const std::uint32_t n = RingPull(job->ring, buf, sizeof(buf));
    if (n == 0) {
      ::sched_yield();
      continue;
    }
    for (std::uint32_t i = 0; i < n; ++i) {
      if (buf[i] != static_cast<std::uint8_t>((got + i) & 0xffu)) {
        job->fail = 1;
        return 0;
      }
    }
    got += n;
  }
  return 0;
}

bool CheckThread() {
  ByteRing ring;
  if (!RingOpen(&ring, kRingCap)) {
    return false;
  }
  EchoJob job;
  job.ring = &ring;
  pthread_t thread;
  if (::pthread_create(&thread, 0, EchoMain, &job) != 0) {
    RingClose(&ring);
    return false;
  }
  std::uint8_t block[256];
  std::uint32_t sent = 0;
  while (sent < 4096u) {
    const std::uint32_t n = 256u;
    for (std::uint32_t i = 0; i < n; ++i) {
      block[i] = static_cast<std::uint8_t>((sent + i) & 0xffu);
    }
    const std::uint32_t put = RingPush(&ring, block, n);
    sent += put;
    if (put == 0) {
      ::sched_yield();
    }
  }
  ::pthread_join(thread, 0);
  const bool ok = job.fail == 0 && RingSize(&ring) == 0;
  RingClose(&ring);
  return ok;
}

bool CheckEvent() {
  const int fd = MakeEvent();
  if (fd < 0) {
    return false;
  }
  Poke(fd);
  pollfd one;
  std::memset(&one, 0, sizeof(one));
  one.fd = fd;
  one.events = POLLIN;
  const int pr = ::poll(&one, 1, 200);
  DrainFd(fd);
  ::close(fd);
  return pr == 1 && (one.revents & POLLIN) != 0;
}

}  // namespace

static bool CheckLaneHash() {
  if (WireLaneFor(0x0a000002U, 40000, 0x08080808U, 443, 1) != 0) {
    return false;
  }
  int seen[4] = {0, 0, 0, 0};
  for (std::uint32_t i = 0; i < 256; ++i) {
    const std::uint32_t src = 0xc0a80000U | i;
    const int a = WireLaneFor(src, static_cast<std::uint16_t>(50000 + i), 0x01020304U, 443, 4);
    const int b = WireLaneFor(src, static_cast<std::uint16_t>(50000 + i), 0x01020304U, 443, 4);
    if (a != b || a < 0 || a >= 4) {
      return false;
    }
    seen[a] += 1;
  }
  for (int i = 0; i < 4; ++i) {
    if (seen[i] < 16) {
      return false;
    }
  }
  return true;
}

bool WireSelfCheck() { return CheckFill() && CheckThread() && CheckEvent() && CheckLaneHash(); }

}  // namespace stack
}  // namespace pcli
