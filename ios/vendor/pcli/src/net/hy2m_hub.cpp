#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/net/hy2m.hpp"
#include "pcli/net/hy2m_aff.h"

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <cstddef>
#include <algorithm>
#include <condition_variable>
#include <atomic>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <map>
#include <new>
#include <vector>

#include "hy2m_mp.hpp"
#include "hy2m_quality.hpp"
#include "mpq_quic.hpp"
#include "hy2m_io.hpp"
#include "hy2m_adapt.hpp"
#include "hy2m_edge.hpp"
#include "pcli/log.hpp"
#include "pcli/protocol/hysteria2.hpp"

extern "C" {
#include "picoquic.h"
#include "picoquic_internal.h"
}

namespace pcli {
namespace hy2m {
struct HConn;
// 内部链接注入点；生产默认只使用节点 ceil，不从低 ACK 推断线路容量。
__attribute__((weak)) std::uint64_t Hy2mAdaptEdgeLimit(
    std::uint64_t, std::uint32_t, std::uint64_t ceiling) { return ceiling; }
__attribute__((weak)) void Hy2mAdaptObserve(const AdaptApplied&) {}
namespace {

const int kBurst = 64;
const int kRecvMmsg = 32;
const std::size_t kVirtHashCap = 1024;
const std::uint16_t kVirtEmpty = 0xffffu;
const std::size_t kTcpReadAhead = 512u * 1024u;
const std::size_t kTcpResumeRoom = 16384u;
const std::uint64_t kAuthUs = 10000000;
const std::uint64_t kCloseDelayUs = 200000;
const std::uint64_t kUdpIdleUs = 30000000;
const std::uint64_t kFwdIdleUs = 180000000;
const std::uint64_t kSchedCooldownUs = 2000000;
const int kMaxTcp = 8000;
const int kMaxUdp = 8000;
const int kMaxFwd = 8;
const int kMaxVirt = 512;
const std::uint64_t kDownTickUs = 100000;
const std::uint64_t kDownRefreshUs = 50000;
// 每个节点共用控制池；未验证握手和闲路也必须从节点目标内取份额。
const std::uint64_t kDownControlBps = 16u * 1024u;
// 每流每预算 IP 的固定单位；不等宽条带以累积差分分配，避免整数除法丢单位。
const std::uint64_t kDownUnits = 10080;

struct HDownBudget {
  std::uint64_t bps;
  char pad0[56];
  std::atomic<std::uint64_t> flows;
  char pad1[56];
  std::atomic<std::uint64_t> units;
  char pad2[56];
  std::atomic<std::uint64_t> controls;
  char pad3[56];
  std::atomic<std::uint64_t> reserved;
  explicit HDownBudget(std::uint64_t rate)
      : bps(rate), flows(0), units(0), controls(0), reserved(0) {}
};

struct HDownShare {
  std::shared_ptr<HDownBudget> budget;
  std::uint64_t published;
  std::uint64_t staged;
  std::uint64_t published_control;
  std::uint64_t staged_control;
  std::uint64_t bps;
  std::uint64_t next_bps;
  std::uint64_t next_control_bps;
  std::uint64_t assigned_units;
  std::uint64_t assigned_control;
  HDownShare() : published(0), staged(0), published_control(0), staged_control(0),
      bps(0), next_bps(0), next_control_bps(0),
      assigned_units(0), assigned_control(0) {}
};

/// 最高 1,000,000Mbps 与大批流的需求单位相乘可超出 64 位；只在定期分配时使用。
std::uint64_t DownPart(std::uint64_t rate, std::uint64_t part, std::uint64_t total) {
  return total == 0 ? 0 :
      static_cast<std::uint64_t>(static_cast<__uint128_t>(rate) * part / total);
}

std::uint64_t DownPathBps(HDownShare* share, std::uint64_t units, std::uint64_t control_units) {
  // 累积差分保留整数余数；包括零份额在内，所有路径之和恰好为 owner 的预留。
  if (units == 0) {
    const std::uint64_t before = share->assigned_control;
    share->assigned_control += control_units;
    return DownPart(share->next_control_bps, before + control_units, share->staged_control) -
           DownPart(share->next_control_bps, before, share->staged_control);
  }
  const std::uint64_t before = share->assigned_units;
  share->assigned_units += units;
  const std::uint64_t active = share->next_bps - share->next_control_bps;
  return DownPart(active, before + units, share->staged) -
         DownPart(active, before, share->staged);
}

/// 仅活跃下行需求持有租约；闲流保留 affinity，不占全局 budget.flows。
/// 本连接 PickAff 的端口 load 仍计闲流，避免跳口后闲流互相看不见而扎堆。
struct HDownLease {
  std::shared_ptr<HDownBudget> budgets[kMaxFwd];
  int count;
  HDownLease() : count(0) {}
  ~HDownLease() { Clear(); }
  bool Active() const { return count != 0; }
  void Clear() {
    for (int i = 0; i < count; ++i) {
      budgets[i]->flows.fetch_sub(1, std::memory_order_relaxed);
      budgets[i].reset();
    }
    count = 0;
  }
  bool Set(const std::shared_ptr<HDownBudget>* next, int n) {
    bool changed = n != count;
    for (int i = 0; i < count; ++i) {
      bool found = false;
      for (int j = 0; j < n; ++j) found = found || budgets[i] == next[j];
      if (!found) {
        budgets[i]->flows.fetch_sub(1, std::memory_order_relaxed);
        changed = true;
      }
    }
    for (int i = 0; i < n; ++i) {
      bool found = false;
      for (int j = 0; j < count; ++j) found = found || next[i] == budgets[j];
      if (!found) {
        next[i]->flows.fetch_add(1, std::memory_order_relaxed);
        changed = true;
      }
    }
    for (int i = 0; i < n; ++i) budgets[i] = next[i];
    for (int i = n; i < count; ++i) budgets[i].reset();
    count = n;
    return changed;
  }
};

std::uint32_t HubCidHash(const std::uint8_t* cid, std::size_t length) {
  std::uint32_t hash = 2166136261u;
  for (std::size_t i = 0; i < length; ++i) hash = (hash ^ cid[i]) * 16777619u;
  return hash;
}

std::uint32_t VirtIp() { return htonl(0xF0000001u); }


struct AddrKey {
  std::uint32_t ip;
  std::uint16_t port;
  std::uint16_t local;
  AddrKey() : ip(0), port(0), local(0) {}
  bool operator<(const AddrKey& o) const {
    if (ip != o.ip) {
      return ip < o.ip;
    }
    if (port != o.port) {
      return port < o.port;
    }
    return local < o.local;
  }
};

AddrKey MakeKey(const sockaddr_in& from, std::uint16_t local) {
  AddrKey k;
  k.ip = from.sin_addr.s_addr;
  k.port = from.sin_port;
  k.local = local;
  return k;
}

struct HStripeSet {
  const picoquic_path_t* paths[kMaxDownFlowPaths];
  AddrKey groups[kMaxDownFlowPaths];
  int group_index[kMaxDownFlowPaths];
  std::uint16_t ports[kMaxDownFlowPaths];
  int live[kMaxDownFlowPaths];
  int size;
  int group_count;
  int width[kMaxDownFlowPaths];
  HStripeSet() : size(0), group_count(0) {
    std::memset(live, 0, sizeof(live));
  }
};

struct HRelayLane {
  std::atomic<std::uint64_t> bytes;
  // 分离各 owner 的写入缓存行；不依赖 C++17 的 over-aligned new。
  char padding[128 - sizeof(std::atomic<std::uint64_t>)];
  HRelayLane() : bytes(0) {}
};

struct HRelayCounters {
  HRelayLane lanes[16];
};

struct HRelayAccounting {
  std::uint64_t local;
  std::shared_ptr<HRelayCounters> shared;
  HRelayAccounting() : local(0) {}
  void Shard() {
    if (shared) return;
    shared.reset(new HRelayCounters());
    shared->lanes[0].bytes.store(local, std::memory_order_relaxed);
  }
  void Add(unsigned owner, std::size_t size) {
    if (!shared) {
      local += size;
      return;
    }
    // 每条 lane 只有其 owner 写入；调度器只读，无逐包全局 RMW。
    std::atomic<std::uint64_t>& bytes = shared->lanes[owner].bytes;
    bytes.store(bytes.load(std::memory_order_relaxed) + size, std::memory_order_relaxed);
  }
  std::uint64_t Total(unsigned count) const {
    if (!shared) return local;
    std::uint64_t total = 0;
    for (unsigned i = 0; i < count; ++i)
      total += shared->lanes[i].bytes.load(std::memory_order_relaxed);
    return total;
  }
};

struct FwdPeer {
  sockaddr_in from;
  // 发布地址与登记/转发源分离；权限、预算和虚拟路径始终使用 from。
  std::uint32_t public_be;
  std::uint16_t hub_port;
  bool authed;
  std::uint64_t last_us;
  HRelayAccounting traffic;
  bool dead;
  std::vector<std::uint16_t> listen_ports;
  std::vector<PubRange> pubs;
  FwdPeer() : public_be(0), hub_port(0), authed(false), last_us(0), dead(false) {
    std::memset(&from, 0, sizeof(from));
  }
};

struct VirtPath {
  std::uint16_t port;
  std::uint32_t tag;
  sockaddr_in relay;
  std::uint16_t hub_port;
  std::uint64_t last_us;
  FwdPeer* fwd_peer;
  VirtPath() : port(0), tag(0), hub_port(0), last_us(0), fwd_peer(0) {
    std::memset(&relay, 0, sizeof(relay));
  }
};

bool SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

// -1 invalid, 0 hostname, 1 numeric IPv4. Never resolve on the QUIC owner.
int SplitHostPort(const std::string& s, std::string* host, sockaddr_in* out) {
  const std::size_t colon = s.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 >= s.size()) {
    return -1;
  }
  int port = 0;
  for (std::size_t i = colon + 1; i < s.size(); ++i) {
    if (s[i] < '0' || s[i] > '9') {
      return -1;
    }
    port = port * 10 + (s[i] - '0');
    if (port > 65535) {
      return -1;
    }
  }
  if (port <= 0) {
    return -1;
  }
  sockaddr_in a;
  std::memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(static_cast<std::uint16_t>(port));
  *host = s.substr(0, colon);
  const bool numeric = ::inet_pton(AF_INET, host->c_str(), &a.sin_addr) == 1;
  *out = a;
  return numeric ? 1 : 0;
}

struct HOrigin {
  IoLoop* loop;
  HConn* conn;
  bool resolving;
  std::uint16_t port_be;
  HDownLease down_lease;
  HOrigin() : loop(0), conn(0), resolving(false), port_be(0) {}
  void Cancel() {
    if (loop != 0) loop->CancelResolve(this);
    resolving = false;
  }
  void Forget(int fd) { if (loop != 0 && fd >= 0) loop->Unwatch(fd); }
};

struct HTcp : HOrigin {
  std::int64_t stream;
  int fd;
  bool is_udp;
  std::string req;
  std::string sock_tx;
  std::size_t sock_tx_off;
  std::uint64_t queued_offset;
  bool req_done;
  bool resp_sent;
  bool connecting;
  bool fin_peer;
  bool fin_local;
  bool in_tcp_blocked;
  short watched_events;
  std::uint64_t aff_id[kMaxDownFlowPaths];
  int aff_n;
  std::uint64_t aff_epoch;
  HTcp()
      : stream(-1),
        fd(-1),
        is_udp(false),
        sock_tx_off(0),
        queued_offset(0),
        req_done(false),
        resp_sent(false),
        connecting(false),
        fin_peer(false),
        fin_local(false),
        in_tcp_blocked(false),
        watched_events(0),
        aff_n(0),
        aff_epoch(0) {
  }
  std::size_t SockTxAvail() const {
    return sock_tx.size() > sock_tx_off ? sock_tx.size() - sock_tx_off : 0;
  }
  bool SockTxEmpty() const { return SockTxAvail() == 0; }
  const char* SockTxData() const { return sock_tx.data() + sock_tx_off; }
  void SockTxClear() {
    sock_tx.clear();
    sock_tx_off = 0;
  }
  void SockTxConsume(std::size_t n) {
    sock_tx_off += n;
    if (sock_tx_off >= sock_tx.size()) {
      sock_tx.clear();
      sock_tx_off = 0;
    } else if (sock_tx_off >= 65536u && sock_tx_off * 2u >= sock_tx.size()) {
      sock_tx.erase(0, sock_tx_off);
      sock_tx_off = 0;
    }
  }
  ~HTcp() {
    Cancel();
    if (fd >= 0) {
      Forget(fd);
      ::close(fd);
    }
  }
};

struct HOriginPackets {
  std::uint8_t data[32][PICOQUIC_MAX_PACKET_SIZE];
  std::size_t length[32];
  unsigned head;
  unsigned count;
  HOriginPackets() : head(0), count(0) {}
  bool Empty() const { return count == 0; }
  bool Push(const std::uint8_t* bytes, std::size_t size) {
    if (count == 32 || size > sizeof(data[0])) return false;
    const unsigned tail = (head + count) % 32;
    std::memcpy(data[tail], bytes, size);
    length[tail] = size;
    ++count;
    return true;
  }
  const std::uint8_t* Front() const { return data[head]; }
  std::size_t FrontSize() const { return length[head]; }
  void Pop() { head = (head + 1) % 32; --count; }
};

struct HUdp : HOrigin {
  std::uint32_t sid;
  int fd;
  sockaddr_in peer;
  std::uint16_t pid;
  std::string addr_str;
  std::uint64_t last_us;
  std::uint64_t down_until;
  std::uint64_t aff_id[kMaxDownFlowPaths];
  int aff_n;
  std::uint64_t aff_epoch;
  HOriginPackets sock_tx;
  bool down_pending;
  HUdp() : sid(0), fd(-1), pid(0), last_us(0), down_until(0),
      aff_n(0), aff_epoch(0), down_pending(false) {
    std::memset(&peer, 0, sizeof(peer));
    std::memset(aff_id, 0, sizeof(aff_id));
  }
  ~HUdp() {
    Cancel();
    if (fd >= 0) {
      Forget(fd);
      ::close(fd);
    }
  }
};

}  // namespace

struct HConn {
  Hub::Impl* hub;
  picoquic_cnx_t* cnx;
  bool authed;
  bool dead;
  std::uint64_t t_open;
  std::uint64_t close_at;
  std::string ctl_in;
  std::map<std::int64_t, HTcp*> tcps;
  std::map<std::uint32_t, HUdp*> udps;
  std::set<HTcp*> tcp_blocked;
  mpq::DgQueue dg_out;
  std::vector<PathHop> assigned;
  std::uint64_t last_switch_us;
  int flow_n;
  bool relay_stripe;
  int relay_ports;
  std::uint64_t rx_bps = 0;
  std::uint64_t debug_us;
  std::uint64_t debug_bytes;
  std::uint64_t aff_epoch;
  std::uint64_t down_units[kMaxPaths];
  std::uint64_t adapt_generation = 0;
  std::uint64_t adapt_debug_us = 0;
  alloc::Row adapt_active_until{};
  alloc::Row adapt_nominal{};
  /// PCLI PATCH（relay_adapt 自锁修复）：按组边证据 + 本连接接入总预算（区分共享瓶颈与单边劣化）。
  EdgeSet adapt_edge;
  // 路径/派表事件合并到 Drive 收包结束后处理；正常 UDP 收发只比较 epoch。
  bool aff_dirty;
  bool io_changed;
  mutable HUdp* last_udp;
  /// PCLI PATCH（mpquic-opt 第 2 项）：下行端口质量（unique path id → 质量）；cfg.mp.quality 关时为空。
  std::map<std::uint64_t, PortQuality> quality;
  std::uint64_t quality_at = 0;
  /// 第 5 项组上限的下次重算时刻。
  std::uint64_t cap_at = 0;
  HConn(Hub::Impl* h, picoquic_cnx_t* c)
      : hub(h),
        cnx(c),
        authed(false),
        dead(false),
        t_open(0),
        close_at(0),
        dg_out(1024),
        last_switch_us(0),
        flow_n(kDefaultFlowPaths),
        relay_stripe(false),
        relay_ports(1),
        debug_us(0),
        debug_bytes(0),
        aff_epoch(1),
        aff_dirty(true), io_changed(false), last_udp(0) {
  }
  ~HConn();
};

struct LSock {
  int fd;
  std::uint16_t port;
  std::uint16_t port_be;
  Hub::Impl* hub;
  LSock() : fd(-1), port(0), port_be(0), hub(0) {}
};


struct HPacket {
  LSock socket;
  sockaddr_in from;
  sockaddr_in to;
  std::size_t size;
  std::uint8_t data[2048];
};

struct HPeerState {
  sockaddr_in from;
  std::uint32_t public_be;
  std::uint16_t hub_port;
  std::uint16_t ports[kMaxListen];
  int count;
  PubRange pubs[kMaxListen];
  int pub_count;
  bool dead;
  std::uint64_t last_us;
  HRelayAccounting traffic;
  HPeerState() : public_be(0), hub_port(0), count(0), pub_count(0), dead(false), last_us(0) {
    std::memset(&from, 0, sizeof(from));
    std::memset(ports, 0, sizeof(ports));
  }
};

struct HMailbox {
  static const unsigned kCap = 1024;
  /// 仅保护低频控制面 peers / peers_dirty，数据面 packets 走无锁 SPSC。
  std::mutex mutex;
  HPacket packets[kCap];
  char pad0[64];
  std::atomic<unsigned> head;
  char pad1[64];
  std::atomic<unsigned> tail;
  char pad2[64];
  HPeerState peers[kMaxFwd];
  int peer_count;
  bool peers_dirty;
  int fd;
  std::atomic<std::uint64_t> dropped;
  HMailbox() : head(0), tail(0), peer_count(0), peers_dirty(false), fd(-1), dropped(0) {}
};
/// owner 线程观测（item 0）。只在事件回调入口/出口、整段收包和整段 Flush 处取时钟。
struct HubProf {
  /// 事件回调（收包/定时/邮箱/TCP/UDP 源站）总耗时，即 owner 忙时间；不含 DNS 完成回调。
  std::uint64_t busy_ns = 0;
  std::uint64_t callbacks = 0;
  /// 整段 Recv / 邮箱 Ingest：recvmsg + 转发解析 + picoquic_incoming_packet_ex。
  std::uint64_t rx_ns = 0;
  std::uint64_t rx_pkts = 0;
  /// 整段 Flush：picoquic_prepare_next_packet_ex + sendto。
  std::uint64_t tx_ns = 0;
  std::uint64_t tx_pkts = 0;
  std::uint64_t tx_bytes = 0;
  /// 定时器迟到：Schedule 期望时刻到 TimerReady 实际运行。
  std::uint64_t late_n = 0;
  std::uint64_t late_us_sum = 0;
  std::uint64_t late_us_max = 0;
};

struct Hub::Impl {
  HubCfg cfg;
  /// picoquic 保留 cc_opt 的指针，必须与 QUIC 引擎同寿命。
  mpq::QuicOpt quic_opt;
  std::uint64_t clock;
  picoquic_quic_t* quic;
  std::uint64_t recv_budget_;
  std::vector<LSock> socks;
  std::uint16_t listen_port;
  std::map<picoquic_cnx_t*, HConn*> conns;
  std::vector<HConn*> graveyard;
  std::map<AddrKey, FwdPeer> fwds;
  std::map<std::uint32_t, HDownShare> down_rates;
  std::uint64_t down_at;
  std::shared_ptr<AdaptController> adapt;
  std::vector<std::uint32_t> adapt_ips;
  std::vector<VirtPath> virts;
  std::uint16_t next_virt;
  bool hold_assign;
  IoLoop io;
  std::map<int, short> interests;
  std::vector<HConn*> changed;
  std::vector<std::unique_ptr<Impl> > workers;
  std::vector<std::thread> threads;
  std::unique_ptr<HMailbox> mailbox;
  Impl* primary;
  unsigned worker_id;
  unsigned worker_count;
  std::uint64_t house_at;
  // 中继死亡按自身期限唤醒，不量化到全连接清理的 1 秒周期。
  std::uint64_t peer_at;
  std::uint64_t peer_timeout;
  std::uint64_t rx_packets;
  std::uint64_t rx_bytes;
  std::uint64_t accepted;
  HubProf prof;
  /// 上次周期日志时的快照，日志打区间增量。
  HubProf prof_last;
  std::uint64_t prof_log_at = 0;
  /// 已挂定时器的期望到期时刻（微秒，0 = 无），与 IoLoop 保留更早期限的语义一致。
  std::uint64_t timer_due_us = 0;
  bool rx_mmsg_off = false;
  bool tx_mmsg_off = false;
  bool tx_gso_on = []() {
    const char* value = std::getenv("PCLI_HY2M_UDP_OFFLOAD");
    return value != 0 && std::strcmp(value, "1") == 0;
  }();
  std::uint64_t tx_gso_submitted = 0;
  std::uint64_t tx_gso_success = 0;
  std::uint64_t tx_gso_segments = 0;
  std::uint64_t tx_gso_failed = 0;
  int tx_batch_fd = -1;
  int tx_batch_n = 0;
  std::uint8_t tx_batch_hdr[kBurst][5];
  std::uint8_t tx_batch_buf[kBurst][PICOQUIC_MAX_PACKET_SIZE];
  std::size_t tx_batch_len[kBurst];
  sockaddr_in tx_batch_peer[kBurst];
  HPacket rx_batch_pkts[kRecvMmsg];
  std::uint16_t virt_by_fwd[kVirtHashCap];
  std::uint16_t virt_by_port[kVirtHashCap];
  std::size_t tx_virt_i = 0;
  mutable std::size_t virt_hint = 0;
  std::uint16_t tx_virt_port = 0;
  int tx_virt_fd = -1;
  std::uint16_t tx_virt_hub_port = 0;
  int tx_sock_fd = -1;
  std::uint16_t tx_sock_port_be = 0;
  std::mutex runtime_mutex;
  std::condition_variable runtime_done;
  bool running;
  bool stopping;
  std::atomic<bool> runtime_failed;
  Impl() : clock(0), quic(0), recv_budget_(0), listen_port(0), down_at(0),
      next_virt(1), hold_assign(false), primary(this), worker_id(0), worker_count(1),
      house_at(0), peer_at(~0ull), peer_timeout(0), rx_packets(0), rx_bytes(0), accepted(0),
      running(false), stopping(false), runtime_failed(false) {
    std::memset(virt_by_fwd, 0xff, sizeof(virt_by_fwd));
    std::memset(virt_by_port, 0xff, sizeof(virt_by_port));
  }
  void RebuildVirtIndex();
  ~Impl();
  bool InitQuic();
  bool StartIo();
  void AfterIo();
  void Schedule();
  void ResumeTcp(HConn* c);
  void WatchTcp(HConn* c, HTcp* t);
  void WatchUdp(HConn* c, HUdp* u);
  void FlushUdp(HUdp* u);
  void ForgetTcp(HTcp* t);
  bool DialTcp(HTcp* t, const std::string& addr);
  bool DialUdp(HUdp* u, const std::string& addr);
  void FailTcp(HTcp* t);
  void OnCtlStream(HConn* c, const std::uint8_t* p, std::size_t n);
  void FinishUdpStream(HConn* c, HTcp* t);
  bool DialUdpStream(HTcp* t, const std::string& addr);
  static void UdpStreamResolved(void* ctx, std::uint32_t ip, const std::error_code& error);
  static void TcpResolved(void* ctx, std::uint32_t ip, const std::error_code& error);
  static void UdpResolved(void* ctx, std::uint32_t ip, const std::error_code& error);
  void Ingest(const HPacket& packet);
  void Route(const HPacket& packet);
  unsigned Owner(const std::uint8_t* data, std::size_t size) const;
  bool Enqueue(const HPacket& packet);
  void PublishPeers();
  void ApplyPeers();
  void RunWorker();
  static void ListenerReady(void* ctx, short events);
  static void TcpReady(void* ctx, short events);
  static void UdpReady(void* ctx, short events);
  static void TimerReady(void* ctx, short events);
  static void MailReady(void* ctx, short events);
  bool Listen();
  void Recv(const LSock& ls);
  bool RecvBatch(const LSock& ls);
  void FillTo(HPacket* packet, const LSock& ls, msghdr* mh);
  bool OnFwd(const LSock& ls, const sockaddr_in& from, const sockaddr_in& to, const std::uint8_t* p,
             std::size_t n);
  bool OnHello(const LSock& ls, const sockaddr_in& from, const std::uint8_t* p, std::size_t n);
  bool OnFwdData(const LSock& ls, const sockaddr_in& from, const sockaddr_in& to,
                 const std::uint8_t* p, std::size_t n);
  bool OnFwdUnbound(const LSock& ls, const sockaddr_in& from, const sockaddr_in& to,
                    const std::uint8_t* p, std::size_t n);
  bool RetirePeer(const AddrKey& key, const sockaddr_in& from,
                  const std::vector<std::uint16_t>& ports, HRelayAccounting* retired);
  VirtPath* FindVirt(const sockaddr_in& relay, std::uint16_t hub_port, std::uint32_t tag);
  VirtPath* AllocVirt(const sockaddr_in& relay, std::uint16_t hub_port, std::uint32_t tag);
  const VirtPath* VirtByPort(std::uint16_t virt_port) const;
  VirtPath* FindVirtForCnx(picoquic_cnx_t* cnx, const sockaddr_in& relay, std::uint16_t hub_port,
                           std::uint16_t listen);
  bool PrepareVirt(std::uint16_t virt_port, std::size_t n, int* out_fd, VirtPath** out_v);
  bool QueueVirt(const std::uint8_t* data, std::size_t n, std::uint16_t virt_port);
  void FlushVirtBatch();
  int SendVirtGsoBatch(int fd, int count);
  bool SendVirt(const std::uint8_t* data, std::size_t n, std::uint16_t virt_port);
  void ReapFwd();
  void ReapDead();
  void KickAssign();
  bool SwitchAway(HConn* c, const FwdPeer* dead);
  bool OverloadDown(HConn* c);
  void QualityConn(HConn* c);
  void CapConn(HConn* c);
  /// 新选路用的质量等级；未知 / 关闭时为 good。
  int QualityOf(const HConn* c, std::uint64_t uid) const;
  bool SendPkt(const std::uint8_t* data, std::size_t n, const sockaddr_storage& to,
               const sockaddr_storage& from);
  void Tick() {
    const std::uint64_t now = mpq::NowUs();
    clock = now > clock ? now : clock + 1;
  }
  void SendCtl(HConn* c, std::uint8_t type, const std::string& body);
  void SendAssign(HConn* c);
  bool SwitchDown(HConn* c);
  void OnAuth(HConn* c, const std::string& body);
  bool OnFlow(HConn* c, const std::string& body);
  bool OnRxRate(HConn* c, const std::string& body);
  int PathRole(HConn* c, std::uint64_t uid) const;
  bool DownPath(HConn* c, const picoquic_path_t* p, AddrKey* group) const;
  bool BudgetPath(picoquic_cnx_t* cnx, const picoquic_path_t* p, AddrKey* group) const;
  void CensusDown();
  void ApplyDown();
  bool AffGroup(HConn* c, const std::uint64_t* ids, int n, AddrKey* group) const;
  int PickAff(HConn* c, int want, std::uint64_t* ids, int old_n, std::uint64_t salt) const;
  void StripeSet(HConn* c, HStripeSet* set) const;
  int PickStripe(HConn* c, std::uint64_t* ids, int old_n, std::uint64_t salt = 0) const;
  std::uint16_t DownPort(const picoquic_path_t* path) const;
  void LeaseDown(HConn* c, HOrigin* origin, const std::uint64_t* ids, int n);
  void CountDown(HConn* c);
  void WeightDown(HConn* c, const std::uint64_t* ids, int n);
  void RefreshDown();
  void AdaptDown();
  bool NeedsPin(HConn* c, const std::uint64_t* ids, int n) const;
  void NoteRecv(HConn* c);
  void PinStream(HConn* c, std::int64_t stream);
  void PinUdp(HConn* c, HUdp* u);
  void PinAll(HConn* c);
  void PrepareDg(HConn* c, void* ctx, std::size_t room, std::uint64_t path_id);
  void MarkDgPending(HConn* c);
  void OnStream(HConn* c, std::int64_t id, const std::uint8_t* p, std::size_t n, bool fin);
  void OnDatagram(HConn* c, const std::uint8_t* p, std::size_t n);
  void PumpTcp(HConn* c, HTcp* t);
  void PumpUdp(HConn* c, HUdp* u);
  void OnReset(HConn* c, std::int64_t id);
  void ReapConn(HConn* c);
  void Flush();
  void Reap();
  void DebugConn(HConn* c);
  void DebugPath(HConn* c, const picoquic_path_t* p) const;
  void LogProf(bool final_line);
};

namespace {

/// 事件回调计时：构造取一次、析构取一次，回调提前 return 也计入。
class ProfScope {
 public:
  explicit ProfScope(HubProf* prof) : prof_(prof), t0_(mpq::NowNs()) {}
  ~ProfScope() {
    prof_->busy_ns += mpq::NowNs() - t0_;
    ++prof_->callbacks;
  }

 private:
  HubProf* prof_;
  std::uint64_t t0_;
  ProfScope(const ProfScope&);
  ProfScope& operator=(const ProfScope&);
};

}  // namespace

HConn::~HConn() {
  hub->changed.erase(std::remove(hub->changed.begin(), hub->changed.end(), this), hub->changed.end());
  for (std::map<std::int64_t, HTcp*>::iterator it = tcps.begin(); it != tcps.end(); ++it) {
    hub->ForgetTcp(it->second);
    delete it->second;
  }
  for (std::map<std::uint32_t, HUdp*>::iterator it = udps.begin(); it != udps.end(); ++it) {
    hub->interests.erase(it->second->fd);
    delete it->second;
  }
}

void Hub::Impl::SendCtl(HConn* c, std::uint8_t type, const std::string& body) {
  std::string out;
  if (c == 0 || c->cnx == 0 || !PutCtl(type, body, &out)) {
    return;
  }
  picoquic_add_to_stream(c->cnx, 0, reinterpret_cast<const std::uint8_t*>(out.data()), out.size(),
                         0);
}

namespace {

void SortPorts(std::vector<std::uint16_t>* ports) {
  if (ports == 0) {
    return;
  }
  for (std::size_t i = 1; i < ports->size(); ++i) {
    const std::uint16_t v = (*ports)[i];
    std::size_t j = i;
    while (j > 0 && (*ports)[j - 1] > v) {
      (*ports)[j] = (*ports)[j - 1];
      --j;
    }
    (*ports)[j] = v;
  }
}

void AddHop(std::vector<PathHop>* out, std::uint8_t role, std::uint32_t ip_be, std::uint16_t port,
            std::uint8_t nport, std::uint16_t listen = 0) {
  if (out == 0 || static_cast<int>(out->size()) >= kMaxPathHops) {
    return;
  }
  PathHop h;
  h.role = role;
  h.ip_be = ip_be;
  h.port = port;
  h.nport = nport;
  h.listen = listen;
  out->push_back(h);
}

const PubRange* FindPub(const FwdPeer& peer, std::uint16_t listen) {
  for (std::size_t i = 0; i < peer.pubs.size(); ++i) {
    if (peer.pubs[i].listen == listen) {
      return &peer.pubs[i];
    }
  }
  return 0;
}

void PackPeer(const FwdPeer& peer, std::uint8_t role, std::vector<PathHop>* out) {
  std::vector<std::uint16_t> ports = peer.listen_ports;
  SortPorts(&ports);
  if (!peer.pubs.empty()) {
    for (std::size_t i = 0; i < ports.size(); ++i) {
      const PubRange* pub = FindPub(peer, ports[i]);
      if (pub != 0) {
        AddHop(out, role, peer.public_be, pub->pub_start, pub->pub_n, ports[i]);
      } else {
        AddHop(out, role, peer.public_be, ports[i], 1, ports[i]);
      }
    }
    return;
  }
  std::size_t i = 0;
  while (i < ports.size()) {
    const std::uint16_t start = ports[i];
    int n = 1;
    while (i + static_cast<std::size_t>(n) < ports.size() && n < kMaxNport &&
           ports[i + static_cast<std::size_t>(n)] ==
               static_cast<std::uint16_t>(start + n)) {
      ++n;
    }
    AddHop(out, role, peer.public_be, start, static_cast<std::uint8_t>(n), 0);
    i += static_cast<std::size_t>(n);
  }
}

bool HopOnPeer(const PathHop& h, const FwdPeer& p) {
  if (h.ip_be != p.public_be) {
    return false;
  }
  if (h.listen != 0) {
    for (std::size_t i = 0; i < p.listen_ports.size(); ++i) {
      if (p.listen_ports[i] == h.listen) {
        return true;
      }
    }
    return false;
  }
  const unsigned last = static_cast<unsigned>(h.port) + h.nport;
  for (std::size_t i = 0; i < p.listen_ports.size(); ++i) {
    const unsigned port = p.listen_ports[i];
    if (port >= h.port && port < last) {
      return true;
    }
  }
  return false;
}
/// 两表均空才使用历史自动角色；Start 拒绝仅提供一张表。
bool ExplicitRoles(const HubCfg& cfg) {
  return !cfg.relay_up.empty() || !cfg.relay_down.empty();
}

/// 显式模式按中继注册的源 IPv4 授权，端口和注册顺序不影响角色。
bool AllowsRole(const HubCfg& cfg, const FwdPeer& peer, std::uint8_t role) {
  if (!ExplicitRoles(cfg)) {
    return true;
  }
  const std::vector<std::uint32_t>& ips = role == kRoleUp ? cfg.relay_up : cfg.relay_down;
  for (std::size_t i = 0; i < ips.size(); ++i) {
    if (ips[i] == peer.from.sin_addr.s_addr) {
      return true;
    }
  }
  return false;
}

std::uint32_t RelayPublicIp(const HubCfg& cfg, std::uint32_t source_be) {
  for (std::size_t i = 0; i < cfg.relay_advertise.size(); ++i) {
    if (cfg.relay_advertise[i].source_be == source_be) {
      return cfg.relay_advertise[i].public_be;
    }
  }
  return source_be;
}

bool ValidRelayAdvertise(const HubCfg& cfg) {
  std::set<std::uint32_t> seen;
  for (std::size_t i = 0; i < cfg.relay_advertise.size(); ++i) {
    const RelayAdvertise& address = cfg.relay_advertise[i];
    const std::uint32_t source = ntohl(address.source_be);
    const std::uint32_t published = ntohl(address.public_be);
    if (source == 0 || source == INADDR_BROADCAST || IN_MULTICAST(source) ||
        published == 0 || published == INADDR_BROADCAST || IN_MULTICAST(published) ||
        !seen.insert(address.source_be).second) {
      return false;
    }
  }
  return true;
}

bool ValidDownRates(const HubCfg& cfg) {
  if (cfg.relay_adapt && (cfg.cc != "brutal" || cfg.relay_down_rates.empty())) return false;
  if (cfg.relay_down_rates.empty()) return true;
  if (cfg.cc != "brutal" || cfg.relay_up.empty() || cfg.relay_down.empty()) return false;
  std::set<std::uint32_t> seen;
  for (std::size_t i = 0; i < cfg.relay_down_rates.size(); ++i) {
    const RelayDownRate& rate = cfg.relay_down_rates[i];
    if (rate.bps == 0 || rate.bps > 125000000000ull ||
        std::find(cfg.relay_down.begin(), cfg.relay_down.end(), rate.ip_be) == cfg.relay_down.end() ||
        !seen.insert(rate.ip_be).second) return false;
  }
  for (std::size_t i = 0; i < cfg.relay_down.size(); ++i) {
    if (seen.count(cfg.relay_down[i]) == 0) return false;
  }
  return true;
}

/// 同一中继可承担两方向，但同方向的派表不得重复追加。
bool PeerHasRole(const FwdPeer& peer, const std::vector<PathHop>& hops, std::uint8_t role) {
  for (std::size_t i = 0; i < hops.size(); ++i) {
    if ((hops[i].role & role) != 0 && HopOnPeer(hops[i], peer)) {
      return true;
    }
  }
  return false;
}

/// 只在允许的角色中找替代；已有该角色的路径不重复派发。
const FwdPeer* ExplicitSpare(const HubCfg& cfg, const std::vector<const FwdPeer*>& peers,
                             const std::vector<PathHop>& assigned, std::uint8_t role) {
  const FwdPeer* spare = 0;
  for (std::size_t i = 0; i < peers.size(); ++i) {
    if (AllowsRole(cfg, *peers[i], role) && !PeerHasRole(*peers[i], assigned, role)) {
      spare = peers[i];
    }
  }
  return spare;
}


bool PeerAssigned(const FwdPeer& p, const std::vector<PathHop>& hops) {
  for (std::size_t i = 0; i < hops.size(); ++i) {
    if (HopOnPeer(hops[i], p)) {
      return true;
    }
  }
  return false;
}

bool SameHop(const PathHop& a, const PathHop& b) {
  return a.role == b.role && a.ip_be == b.ip_be && a.port == b.port && a.nport == b.nport &&
         a.listen == b.listen;
}
/// 去重派表中的完整角色/端口段，供显式增量补派使用。
bool HasHop(const std::vector<PathHop>& hops, const PathHop& hop) {
  for (std::size_t i = 0; i < hops.size(); ++i) {
    if (SameHop(hops[i], hop)) {
      return true;
    }
  }
  return false;
}


void CollectPeers(const std::map<AddrKey, FwdPeer>& fwds, std::vector<const FwdPeer*>* out) {
  if (out == 0) {
    return;
  }
  out->clear();
  for (std::map<AddrKey, FwdPeer>::const_iterator it = fwds.begin(); it != fwds.end(); ++it) {
    if (it->second.authed && !it->second.dead && !it->second.listen_ports.empty()) {
      out->push_back(&it->second);
    }
  }
}

}  // namespace

void Hub::Impl::SendAssign(HConn* c) {
  std::vector<const FwdPeer*> peers;
  CollectPeers(fwds, &peers);
  if (peers.empty() || c == 0) {
    return;
  }
  std::vector<PathHop> hops;
  const bool both = peers.size() == 1;
  for (std::size_t i = 0; i < peers.size(); ++i) {
    if (ExplicitRoles(cfg)) {
      if (AllowsRole(cfg, *peers[i], kRoleUp)) {
        PackPeer(*peers[i], kRoleUp, &hops);
      }
      if (AllowsRole(cfg, *peers[i], kRoleDown)) {
        PackPeer(*peers[i], kRoleDown, &hops);
      }
    } else if (both) {
      PackPeer(*peers[i], kRoleUp, &hops);
      PackPeer(*peers[i], kRoleDown, &hops);
    } else if ((i % 2) == 0) {
      PackPeer(*peers[i], kRoleUp, &hops);
    } else {
      PackPeer(*peers[i], kRoleDown, &hops);
    }
  }
  if (ExplicitRoles(cfg) || c->relay_stripe) {
    std::vector<PathHop> add;
    for (std::size_t i = 0; i < hops.size(); ++i) {
      if (!HasHop(c->assigned, hops[i]) && !HasHop(add, hops[i])) {
        add.push_back(hops[i]);
      }
    }
    std::string body;
    if (!add.empty() && PutPathTable(add, &body)) {
      SendCtl(c, kCtlPathAssign, body);
      c->assigned.insert(c->assigned.end(), add.begin(), add.end());
      c->aff_dirty = true;
    }
    return;
  }
  std::string body;
  if (PutPathTable(hops, &body)) {
    SendCtl(c, kCtlPathAssign, body);
    c->assigned = hops;
    c->aff_dirty = true;
  }
}

int Hub::Impl::PathRole(HConn* c, std::uint64_t uid) const {
  if (c == 0 || c->cnx == 0) {
    return 0;
  }
  sockaddr_storage peer;
  if (picoquic_get_path_addr(c->cnx, uid, 2, &peer) != 0) {
    return ExplicitRoles(cfg) ? 0 : kRoleUp | kRoleDown;
  }
  const sockaddr_in* a = reinterpret_cast<const sockaddr_in*>(&peer);
  if (a->sin_family != AF_INET) {
    return 0;
  }
  if (a->sin_addr.s_addr != VirtIp()) {
    return ExplicitRoles(cfg) ? 0 : (kRoleUp | kRoleDown);
  }
  const std::uint16_t vp = ntohs(a->sin_port);
  std::uint16_t listen = 0;
  std::uint32_t ip = 0;
  const FwdPeer* relay = 0;
  if (const VirtPath* v = VirtByPort(vp)) {
    std::map<AddrKey, FwdPeer>::const_iterator it = fwds.find(MakeKey(v->relay, v->hub_port));
    if (it == fwds.end() || !it->second.authed || it->second.dead) {
      return 0;
    }
    relay = &it->second;
    listen = static_cast<std::uint16_t>(v->tag >> 16);
    ip = relay->public_be;
  }
  if (listen == 0 || c->assigned.empty()) {
    return (ExplicitRoles(cfg) || c->relay_stripe) ? 0 : kRoleDown;
  }
  std::uint8_t role = 0;
  for (std::size_t i = 0; i < c->assigned.size(); ++i) {
    const PathHop& h = c->assigned[i];
    if (h.ip_be != ip) {
      continue;
    }
    if (h.listen != 0) {
      if (listen == h.listen) {
        role = static_cast<std::uint8_t>(role | h.role);
      }
      continue;
    }
    const unsigned last = static_cast<unsigned>(h.port) + h.nport;
    if (listen >= h.port && listen < last) {
      role = static_cast<std::uint8_t>(role | h.role);
    }
  }
  if (relay != 0 && ExplicitRoles(cfg)) {
    if (!AllowsRole(cfg, *relay, kRoleUp)) role &= ~kRoleUp;
    if (!AllowsRole(cfg, *relay, kRoleDown)) role &= ~kRoleDown;
  }
  return static_cast<int>(role);
}

bool Hub::Impl::DownPath(HConn* c, const picoquic_path_t* p, AddrKey* group) const {
  if (c == 0 || c->cnx == 0 || p == 0 || p->path_is_demoted || p->first_tuple == 0 ||
      !p->first_tuple->challenge_verified || (PathRole(c, p->unique_path_id) & kRoleDown) == 0) {
    return false;
  }
  const sockaddr_in* peer = reinterpret_cast<const sockaddr_in*>(&p->first_tuple->peer_addr);
  if (peer->sin_family != AF_INET) {
    return false;
  }
  *group = AddrKey();
  if (peer->sin_addr.s_addr != VirtIp()) {
    return !ExplicitRoles(cfg) && !c->relay_stripe && down_rates.empty();  // 不允许直连绕过节点预算或中继分片。
  }
  if (const VirtPath* v = VirtByPort(ntohs(peer->sin_port))) {
    const AddrKey key = MakeKey(v->relay, v->hub_port);
    std::map<AddrKey, FwdPeer>::const_iterator it = fwds.find(key);
    if (it == fwds.end() || !it->second.authed || it->second.dead) {
      return false;
    }
    if (c->relay_stripe && !down_rates.empty() && down_rates.find(key.ip) == down_rates.end()) {
      return false;
    }
    if (c->relay_stripe &&
        std::find(it->second.listen_ports.begin(), it->second.listen_ports.end(),
                  static_cast<std::uint16_t>(v->tag >> 16)) == it->second.listen_ports.end()) {
      return false;
    }
    *group = key;
    return true;
  }
  return false;
}

bool Hub::Impl::AffGroup(HConn* c, const std::uint64_t* ids, int n, AddrKey* group) const {
  for (int j = 0; j < n; ++j) {
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      const picoquic_path_t* p = c->cnx->path[i];
      if (p != 0 && p->unique_path_id == ids[j] && DownPath(c, p, group)) {
        return true;
      }
    }
  }
  return false;
}

std::uint16_t Hub::Impl::DownPort(const picoquic_path_t* path) const {
  const sockaddr_in* peer = reinterpret_cast<const sockaddr_in*>(&path->first_tuple->peer_addr);
  const VirtPath* v = VirtByPort(ntohs(peer->sin_port));
  return v == 0 ? 0 : static_cast<std::uint16_t>(v->tag >> 16);
}

void Hub::Impl::StripeSet(HConn* c, HStripeSet* set) const {
  for (int i = 0; i < c->cnx->nb_paths && set->size < kMaxDownFlowPaths; ++i) {
    const picoquic_path_t* path = c->cnx->path[i];
    AddrKey key;
    if (!DownPath(c, path, &key)) continue;
    const std::uint16_t port = DownPort(path);
    if (port == 0) continue;
    int group = 0;
    while (group < set->group_count &&
           ((key < set->groups[group]) || (set->groups[group] < key))) ++group;
    if (group == set->group_count) set->groups[set->group_count++] = key;
    bool seen = false;
    for (int j = 0; j < set->size; ++j)
      seen = seen || (set->group_index[j] == group && set->ports[j] == port);
    if (!seen) ++set->live[group];
    set->paths[set->size] = path;
    set->ports[set->size] = port;
    set->group_index[set->size++] = group;
  }
  const int limit = std::max(1, std::min(c->relay_ports, kMaxRelayPorts));
  for (int i = 0; i < set->group_count; ++i)
    set->width[i] = std::min(limit, set->live[i]);
}

int Hub::Impl::PickStripe(HConn* c, std::uint64_t* ids, int old_n, std::uint64_t salt) const {
  const bool probe = cfg.mp.quality &&
      QualityProbeFlow(hy2m_aff_mix32(salt ^ 0x51ed270b27a6ef3bull), cfg.mp.q_probe_pct);
  HStripeSet set;
  StripeSet(c, &set);
  std::uint64_t selected[kMaxDownFlowPaths];
  int n = 0;
  for (int group = 0; group < set.group_count; ++group) {
    std::uint16_t ports[kMaxRelayPorts];
    int count = 0;
    // Preserve each group's surviving choices before filling new ports.
    for (int old = 0; old < old_n && count < set.width[group]; ++old) {
      for (int i = 0; i < set.size; ++i) {
        if (set.group_index[i] != group || set.paths[i]->unique_path_id != ids[old]) continue;
        bool seen = false;
        for (int j = 0; j < count; ++j) seen = seen || ports[j] == set.ports[i];
        if (!seen) {
          ports[count++] = set.ports[i];
          selected[n++] = ids[old];
        }
        break;
      }
    }
    while (count < set.width[group]) {
      int best = -1;
      QualityChoice best_choice;
      for (int i = 0; i < set.size; ++i) {
        if (set.group_index[i] != group) continue;
        bool seen = false;
        for (int j = 0; j < count; ++j) seen = seen || ports[j] == set.ports[i];
        QualityChoice choice;
        choice.level = QualityOf(c, set.paths[i]->unique_path_id);
        choice.sent_us = set.paths[i]->last_sent_time;
        if (!seen && (best < 0 || QualityBetterStripe(choice, best_choice, probe && count == 0,
                             static_cast<std::uint64_t>(cfg.mp.q_window_ms) * 1000ull))) {
          best = i;
          best_choice = choice;
        }
      }
      if (best < 0) break;
      ports[count++] = set.ports[best];
      selected[n++] = set.paths[best]->unique_path_id;
    }
  }
  std::memcpy(ids, selected, static_cast<std::size_t>(n) * sizeof(*ids));
  return n;
}

int Hub::Impl::PickAff(HConn* c, int want, std::uint64_t* ids, int old_n,
                       std::uint64_t salt) const {
  if (c == 0 || c->cnx == 0 || ids == 0 || want < 1) {
    return 0;
  }
  if (c->relay_stripe) return PickStripe(c, ids, old_n, salt);
  want = want > kMaxFlowPaths ? kMaxFlowPaths : want;
  AddrKey group;
  bool grouped = AffGroup(c, ids, old_n, &group);
  int n = 0;
  for (int j = 0; j < old_n && n < want; ++j) {
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      const picoquic_path_t* p = c->cnx->path[i];
      AddrKey key;
      if (p != 0 && p->unique_path_id == ids[j] && DownPath(c, p, &key) &&
          !(key < group) && !(group < key)) {
        ids[n++] = p->unique_path_id;
        break;
      }
    }
  }
  // PCLI PATCH（mpquic-opt 第 2 项）：按流哈希抽少量探测流仍可选隔离端口。
  const bool probe = cfg.mp.quality &&
                     QualityProbeFlow(hy2m_aff_mix32(salt ^ 0x51ed270b27a6ef3bull), cfg.mp.q_probe_pct);
  const int nb_paths = c->cnx->nb_paths < 64 ? c->cnx->nb_paths : 64;
  int path_load[64];
  std::memset(path_load, 0, static_cast<std::size_t>(nb_paths) * sizeof(int));
  if (n < want && nb_paths > 0) {
    for (std::map<std::int64_t, HTcp*>::const_iterator it = c->tcps.begin();
         it != c->tcps.end(); ++it) {
      for (int j = 0; j < it->second->aff_n; ++j) {
        const std::uint64_t aid = it->second->aff_id[j];
        for (int i = 0; i < nb_paths; ++i) {
          if (c->cnx->path[i] != 0 && c->cnx->path[i]->unique_path_id == aid) {
            ++path_load[i];
            break;
          }
        }
      }
    }
    for (std::map<std::uint32_t, HUdp*>::const_iterator it = c->udps.begin();
         it != c->udps.end(); ++it) {
      for (int j = 0; j < it->second->aff_n; ++j) {
        const std::uint64_t aid = it->second->aff_id[j];
        for (int i = 0; i < nb_paths; ++i) {
          if (c->cnx->path[i] != 0 && c->cnx->path[i]->unique_path_id == aid) {
            ++path_load[i];
            break;
          }
        }
      }
    }
  }
  while (n < want) {
    const picoquic_path_t* best = 0;
    QualityChoice best_choice;
    const bool weighted = !grouped && !down_rates.empty();
    AddrKey best_group;
    for (int i = 0; i < nb_paths; ++i) {
      const picoquic_path_t* p = c->cnx->path[i];
      AddrKey key;
      if (!DownPath(c, p, &key) || (grouped && ((key < group) || (group < key)))) {
        continue;
      }
      double weight = 0;
      if (weighted) {
        std::map<std::uint32_t, HDownShare>::const_iterator rate = down_rates.find(key.ip);
        if (rate == down_rates.end()) continue;
        const HDownBudget& budget = *rate->second.budget;
        weight = static_cast<double>(budget.flows.load(std::memory_order_relaxed) + 1) /
                 static_cast<double>(budget.bps);
      }
      bool seen = false;
      for (int j = 0; j < n; ++j) {
        seen = seen || ids[j] == p->unique_path_id;
      }
      if (seen) {
        continue;
      }
      // 本连接端口负载含闲流；全局 budget.flows 仍只计活跃租约。
      QualityChoice choice;
      choice.level = QualityOf(c, p->unique_path_id);
      choice.load = path_load[i];
      choice.mix = hy2m_aff_mix32(p->unique_path_id ^ salt);
      choice.weight = weight;
      if (best == 0 || QualityBetterHub(choice, best_choice, probe && n == 0, weighted)) {
        best = p;
        best_choice = choice;
        best_group = key;
      }
    }
    if (best == 0) {
      break;
    }
    group = best_group;
    grouped = true;
    ids[n++] = best->unique_path_id;
  }
  return n;
}
void Hub::Impl::LeaseDown(HConn* c, HOrigin* origin, const std::uint64_t* ids, int n) {
  if (down_rates.empty()) return;
  std::shared_ptr<HDownBudget> next[kMaxFwd];
  int count = 0;
  const int groups = c->relay_stripe ? n : (n == 0 ? 0 : 1);
  for (int j = 0; j < groups; ++j) {
    AddrKey group;
    if (!AffGroup(c, ids + j, c->relay_stripe ? 1 : n, &group)) continue;
    std::map<std::uint32_t, HDownShare>::iterator it = down_rates.find(group.ip);
    if (it == down_rates.end()) continue;
    bool seen = false;
    for (int i = 0; i < count; ++i) seen = seen || next[i] == it->second.budget;
    if (!seen && count < kMaxFwd) next[count++] = it->second.budget;
  }
  if (origin->down_lease.Set(next, count)) down_at = 0;
}

/// 累积差分使任意 1..32 路的总单位严格守恒，余数最多造成一路相差一个单位。
std::uint64_t Hy2mDownUnitShare(const std::uint32_t* ips, int count, int at, bool stripe) {
  int total = count;
  int rank = at;
  if (stripe) {
    total = 0;
    rank = 0;
    for (int i = 0; i < count; ++i) {
      if (ips[i] != ips[at]) continue;
      ++total;
      if (i < at) ++rank;
    }
  }
  return kDownUnits * static_cast<std::uint64_t>(rank + 1) / total -
         kDownUnits * static_cast<std::uint64_t>(rank) / total;
}

void Hub::Impl::WeightDown(HConn* c, const std::uint64_t* ids, int n) {
  int selected[kMaxDownFlowPaths];
  std::uint32_t ips[kMaxDownFlowPaths];
  int count = 0;
  for (int j = 0; j < n && count < kMaxDownFlowPaths; ++j) {
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      AddrKey group;
      const picoquic_path_t* path = c->cnx->path[i];
      if (path != 0 && path->unique_path_id == ids[j] && DownPath(c, path, &group) &&
          down_rates.find(group.ip) != down_rates.end()) {
        ips[count] = group.ip;
        selected[count++] = i;
        break;
      }
    }
  }
  for (int j = 0; j < count; ++j) {
    c->down_units[selected[j]] += Hy2mDownUnitShare(ips, count, j, c->relay_stripe);
  }
}

/// ready_only 排除无发送信用的等待队列；保留尾部所有权时仍计入未发送正文。
bool StreamDownPending(picoquic_stream_head_t* stream, bool ready_only = false) {
  if (stream->stream_id == 0 || stream->reset_requested) return false;
  if (stream->send_queue != 0 &&
      (!ready_only || (stream->sent_offset < stream->maxdata_remote &&
                      stream->cnx->data_sent < stream->cnx->maxdata_remote))) return true;
  if (stream->send_queue == 0 && stream->fin_requested && !stream->fin_sent) return true;
  const std::uint64_t end = stream->sent_offset + (stream->fin_sent ? 1u : 0u);
  return end > 0 && picoquic_check_sack_list(&stream->sack_list, 0, end - 1) == 0;
}

void Hub::Impl::CountDown(HConn* c) {
  std::memset(c->down_units, 0, sizeof(c->down_units));
  for (std::map<std::int64_t, HTcp*>::iterator it = c->tcps.begin();
       it != c->tcps.end(); ++it) {
    PinStream(c, it->first);
    HTcp* t = it->second;
    if (t->down_lease.Active()) WeightDown(c, t->aff_id, t->aff_n);
  }
  for (std::map<std::uint32_t, HUdp*>::iterator it = c->udps.begin(); it != c->udps.end(); ++it)
    it->second->down_pending = false;
  for (std::size_t j = 0; j < c->dg_out.Size(); ++j) {
    const std::uint8_t* p = c->dg_out.At(static_cast<int>(j));
    if (c->dg_out.LenAt(static_cast<int>(j)) < 4) continue;
    const std::uint32_t sid = (static_cast<std::uint32_t>(p[0]) << 24) |
        (static_cast<std::uint32_t>(p[1]) << 16) | (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
    std::map<std::uint32_t, HUdp*>::iterator it = c->udps.find(sid);
    if (it != c->udps.end()) it->second->down_pending = true;
  }
  for (std::map<std::uint32_t, HUdp*>::iterator it = c->udps.begin(); it != c->udps.end(); ++it) {
    HUdp* u = it->second;
    u->down_pending = u->down_pending || clock < u->down_until;
    PinUdp(c, u);
    if (u->down_pending) WeightDown(c, u->aff_id, u->aff_n);
  }
  for (int i = 0; i < c->cnx->nb_paths; ++i) {
    AddrKey group;
    if (!DownPath(c, c->cnx->path[i], &group)) continue;
    std::map<std::uint32_t, HDownShare>::iterator it = down_rates.find(group.ip);
    if (it != down_rates.end()) it->second.staged += c->down_units[i];
  }
}

/// 新握手短时优先使用既有控制池，不增加全局控制池或数据额度。
std::uint64_t ControlUnits(const HConn* c, const picoquic_cnx_t* cnx,
                           std::uint64_t now) {
  if (!cnx || now < cnx->start_time || now - cnx->start_time >= 3000000 ||
      (c && c->dead)) return 1;
  if (!c || !c->authed) return 64;
  return c->tcps.empty() && c->udps.empty() ? 16 : 1;
}

/// 先预留新增份额，路径降速后才释放旧份额；其它 owner 的旧速率不会被重复许出。
bool ReserveDown(HDownShare* share, bool adaptive) {
  HDownBudget& budget = *share->budget;
  const std::uint64_t total = budget.units.load(std::memory_order_relaxed);
  // 只为真实闲路扣控制池；跨 owner 旧数据预留最多在后续 tick 降速后让出。
  const std::uint64_t controls = budget.controls.load(std::memory_order_relaxed);
  // 固定与自适应模式都保留完整控制池，满载时 TLS/派表不能与全部闲路平分四分之一池。
  const std::uint64_t ctrl_cap = kDownControlBps;
  const std::uint64_t pool = controls == 0 ? 0 :
      std::min(ctrl_cap, std::max<std::uint64_t>(1, budget.bps / 2));
  const std::uint64_t control = DownPart(pool, share->staged_control, controls);
  const std::uint64_t want = (adaptive ? share->staged :
      DownPart(budget.bps - pool, share->staged, total)) + control;
  share->next_bps = std::min(want, share->bps);
  share->next_control_bps = std::min(control, share->next_bps);
  if (want <= share->bps) return false;
  std::uint64_t reserved = budget.reserved.load(std::memory_order_relaxed);
  for (;;) {
    const std::uint64_t room = reserved < budget.bps ? budget.bps - reserved : 0;
    const std::uint64_t take = std::min(want - share->bps, room);
    if (take == 0) {
      share->next_control_bps = std::min(control, share->bps);
      return share->next_bps < want;
    }
    if (budget.reserved.compare_exchange_weak(reserved, reserved + take,
                                             std::memory_order_relaxed)) {
      share->next_bps = share->bps + take;
      share->next_control_bps = std::min(control, share->next_bps);
      return share->next_bps < want;
    }
  }
}

bool Hub::Impl::BudgetPath(picoquic_cnx_t*, const picoquic_path_t* p, AddrKey* group) const {
  if (p == 0 || p->first_tuple == 0) return false;
  const sockaddr_in* peer = reinterpret_cast<const sockaddr_in*>(&p->first_tuple->peer_addr);
  if (peer->sin_family != AF_INET || peer->sin_addr.s_addr != VirtIp()) return false;
  if (const VirtPath* v = VirtByPort(ntohs(peer->sin_port))) {
    const AddrKey key = MakeKey(v->relay, v->hub_port);
    std::map<AddrKey, FwdPeer>::const_iterator it = fwds.find(key);
    if (it == fwds.end() || !it->second.authed || down_rates.find(key.ip) == down_rates.end())
      return false;
    *group = key;
    return true;
  }
  return false;
}

void Hub::Impl::CensusDown() {
  for (std::map<std::uint32_t, HDownShare>::iterator it = down_rates.begin();
       it != down_rates.end(); ++it) it->second.staged_control = 0;
  // TLS 握手尚未调用 AcceptCb 的连接也在引擎列表中。
  for (picoquic_cnx_t* cnx = picoquic_get_first_cnx(quic); cnx != 0;
       cnx = picoquic_get_next_cnx(cnx)) {
    std::map<picoquic_cnx_t*, HConn*>::const_iterator it = conns.find(cnx);
    HConn* c = it == conns.end() ? 0 : it->second;
    for (int i = 0; i < cnx->nb_paths; ++i) {
      AddrKey group;
      if (!BudgetPath(cnx, cnx->path[i], &group)) continue;
      if (c == 0 || !c->authed || c->dead || c->down_units[i] == 0)
        down_rates.find(group.ip)->second.staged_control +=
            ControlUnits(c, cnx, clock);
    }
  }
}

void Hub::Impl::ApplyDown() {
  for (std::map<std::uint32_t, HDownShare>::iterator it = down_rates.begin();
       it != down_rates.end(); ++it) {
    it->second.assigned_units = 0;
    it->second.assigned_control = 0;
  }
  for (picoquic_cnx_t* cnx = picoquic_get_first_cnx(quic); cnx != 0;
       cnx = picoquic_get_next_cnx(cnx)) {
    std::map<picoquic_cnx_t*, HConn*>::const_iterator it = conns.find(cnx);
    HConn* c = it == conns.end() ? 0 : it->second;
    AdaptApplied observed;
    observed.owner = worker_id;
    observed.generation = c ? c->adapt_generation : 0;
    const int nb_paths = std::min(cnx->nb_paths, kMaxPaths);
    std::uint64_t path_bps[kMaxPaths]{};
    bool budgeted[kMaxPaths]{};
    std::uint64_t total_nominal = 0;
    for (int i = 0; i < nb_paths; ++i) {
      AddrKey group;
      picoquic_path_t* path = cnx->path[i];
      if (!BudgetPath(cnx, path, &group)) {
        mpq::SetBrutalRate(cnx, path, 0);
        continue;
      }
      budgeted[i] = true;
      const std::uint64_t units = c != 0 && c->authed && !c->dead ? c->down_units[i] : 0;
      const auto nominal = DownPathBps(&down_rates.find(group.ip)->second, units,
                                     ControlUnits(c, cnx, clock));
      path_bps[i] = nominal;
      total_nominal += nominal;
      if (adapt) {
        const auto found = std::find(adapt_ips.begin(), adapt_ips.end(), group.ip);
        if (found != adapt_ips.end()) {
          const auto g = static_cast<std::size_t>(found - adapt_ips.begin());
          observed.nominal[g] += nominal;
          observed.pacing[g] += path->pacing.rate;
          observed.delivered[g] += path->delivered;
        }
      }
    }
    if (!adapt && c != 0 && c->rx_bps > 0 && total_nominal > c->rx_bps) {
      std::uint64_t cum = 0;
      for (int i = 0; i < nb_paths; ++i) {
        if (!budgeted[i]) continue;
        const std::uint64_t next_cum = cum + path_bps[i];
        path_bps[i] = DownPart(c->rx_bps, next_cum, total_nominal) -
                      DownPart(c->rx_bps, cum, total_nominal);
        cum = next_cum;
      }
    }
    for (int i = 0; i < nb_paths; ++i) {
      if (budgeted[i]) mpq::SetBrutalRate(cnx, cnx->path[i], path_bps[i]);
    }
    if (adapt && observed.generation != 0) {
      c->adapt_nominal = observed.nominal;
      Hy2mAdaptObserve(observed);
    }
  }
}

/**
 * 排除源站供给不足和接收信用阻塞，只有至少 64KiB 可发送正文才算饱和。
 * PCLI PATCH（relay_adapt 自锁修复）：按组判定——一条积压的流只让它真能发往的组（亲和内路径
 * 所在组；未钉则全部组）算积压。原先整连接一个布尔，别的组的积压会让空闲/低份额组被误判拥塞。
 * groups[i] = 第 i 条路径所在 adapt 组，-1 表示不参与。
 */
std::array<bool, alloc::kGroups> AdaptBacklogged(const HConn* c, const int* groups) {
  std::array<bool, alloc::kGroups> out{};
  const std::uint64_t threshold = 64 * 1024;
  if (c->cnx->data_sent >= c->cnx->maxdata_remote ||
      c->cnx->maxdata_remote - c->cnx->data_sent < threshold) return out;
  for (auto it = c->tcps.begin(); it != c->tcps.end(); ++it) {
    const auto* stream = picoquic_find_stream(c->cnx, static_cast<std::uint64_t>(it->first));
    if (!stream || stream->reset_requested || stream->sent_offset >= stream->maxdata_remote ||
        stream->maxdata_remote - stream->sent_offset < threshold) continue;
    std::uint64_t queued = 0;
    for (auto* node = stream->send_queue; node && queued < threshold; node = node->next_stream_data) {
      if (node->length > node->offset) queued += node->length - node->offset;
    }
    if (queued < threshold) continue;
    const HTcp* t = it->second;
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      if (groups[i] < 0) continue;
      bool usable = t->aff_n == 0;
      for (int j = 0; j < t->aff_n && !usable; ++j)
        usable = c->cnx->path[i]->unique_path_id == t->aff_id[j];
      if (usable) out[static_cast<std::size_t>(groups[i])] = true;
    }
  }
  return out;
}

/** 采样和应用均在 QUIC owner；控制线程只看到按节点 IP 聚合的值。 */
void Hub::Impl::AdaptDown() {
  std::shared_ptr<AdaptController::Samples> samples(new AdaptController::Samples());
  const std::uint64_t now = AdaptController::Now();
  const auto result = adapt->Read();
  for (auto it = down_rates.begin(); it != down_rates.end(); ++it) it->second.staged = 0;
  for (auto it = conns.begin(); it != conns.end(); ++it) {
    HConn* c = it->second;
    if (!c->authed || c->dead) continue;
    if (c->adapt_generation == 0) c->adapt_generation = adapt->Generation();
    AdaptSample sample;
    sample.generation = c->adapt_generation;
    sample.at = now;
    sample.client.spread = c->relay_stripe;
    alloc::Row weights{};
    alloc::Row reachable{};
    std::array<EdgeSample, alloc::kGroups> edge_samples{};
    int groups[kMaxPaths];
    std::fill(groups, groups + kMaxPaths, -1);
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      AddrKey key;
      if (!DownPath(c, c->cnx->path[i], &key)) continue;
      const auto found = std::find(adapt_ips.begin(), adapt_ips.end(), key.ip);
      if (found == adapt_ips.end()) continue;
      const int g = static_cast<int>(found - adapt_ips.begin());
      groups[i] = g;
      reachable[g] = 1;
      weights[g] += c->down_units[i];
      const picoquic_path_t* p = c->cnx->path[i];
      EdgeSample& evidence = edge_samples[g];
      evidence.sent += p->bytes_sent;
      // 组内路径集合签名（与数组顺序无关）：加口/删口时 EdgeSet 重建采样基线。
      evidence.ports += (p->unique_path_id + 1) * 0x9E3779B97F4A7C15ull;
      if (p->rtt_is_initialized) {
        evidence.rtt = std::max(evidence.rtt, p->smoothed_rtt);
        evidence.rtt_min = std::max(evidence.rtt_min, p->rtt_min);
      }
      sample.delivered[g] += p->delivered;
      sample.lost[g] += p->total_bytes_lost;
      sample.inflight[g] += p->bytes_in_transit;
      sample.rtt[g] = std::max(sample.rtt[g], p->smoothed_rtt);
    }
    const std::array<bool, alloc::kGroups> backlogged = AdaptBacklogged(c, groups);
    std::array<bool, alloc::kGroups> live{};
    alloc::Row ceilings{}, learned{};
    for (std::size_t g = 0; g < adapt_ips.size(); ++g) {
      if (weights[g] != 0) c->adapt_active_until[g] = now + 1000000;
      if (!reachable[g] || now >= c->adapt_active_until[g]) continue;
      live[g] = true;
      ceilings[g] = down_rates.find(adapt_ips[g])->second.budget->bps;
      EdgeSample& evidence = edge_samples[g];
      evidence.at = now;
      evidence.delivered = sample.delivered[g];
      evidence.lost = sample.lost[g];
      evidence.nominal = c->adapt_nominal[g];
      evidence.backlogged = backlogged[g] && weights[g] != 0 && evidence.rtt_min > 0;
      sample.client.demand += ceilings[g];
    }
    // 接入总预算 access 只由“多组同时排队膨胀”（共享瓶颈）证据或客户端 rx_bps 降低；
    // 不从 app/flow-control 限速反推（闲置/受限窗口不计入）。
    const std::uint64_t rx_cap =
        c->rx_bps > 0 ? std::min(sample.client.demand, c->rx_bps) : sample.client.demand;
    std::uint64_t access = rx_cap;
    c->adapt_edge.Update(now, edge_samples, live, ceilings, rx_cap, &learned, &access);
    for (std::size_t g = 0; g < adapt_ips.size(); ++g) {
      if (!live[g]) continue;
      sample.client.edge[g] = std::min(learned[g],
          Hy2mAdaptEdgeLimit(sample.generation, adapt_ips[g], ceilings[g]));
    }
    sample.client.access = std::min(access, rx_cap);
    if (sample.client.minimum > sample.client.access) {
      sample.client.minimum = sample.client.access;
    }
    samples->push_back(sample);
    alloc::Row granted{}, used{};
    if (result && result->expires > now) {
      const auto row = result->rows.find(sample.generation);
      if (row != result->rows.end()) granted = row->second;
    }
    for (std::size_t g = 0; g < adapt_ips.size(); ++g)
      granted[g] = std::min(granted[g], sample.client.edge[g]);
    if (log::ShouldLog(log::kDebug) && now >= c->adapt_debug_us + 2000000) {
      c->adapt_debug_us = now;
      for (std::size_t g = 0; g < adapt_ips.size(); ++g) {
        PCLI_LOG_DEBUG << "hy2m hub allocation generation=" << c->adapt_generation
            << " owner=" << worker_id << " group=" << g << " units=" << weights[g]
            << " edge_Bps=" << sample.client.edge[g] << " granted_Bps=" << granted[g]
            << " demand_Bps=" << sample.client.demand << " access_Bps=" << sample.client.access
            << " rx_Bps=" << c->rx_bps
            << " backlogged=" << backlogged[g] << " edge_cap_Bps=" << c->adapt_edge.GroupLimit(static_cast<int>(g)).Cap()
            << " stale=" << c->adapt_edge.GroupLimit(static_cast<int>(g)).Stale()
            << " shared=" << c->adapt_edge.Shared();
      }
    }
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      const int g = groups[i];
      const std::uint64_t weight = c->down_units[i];
      c->down_units[i] = 0;
      if (g < 0 || weight == 0) continue;
      c->down_units[i] = DownPart(granted[g], used[g] + weight, weights[g]) -
          DownPart(granted[g], used[g], weights[g]);
      used[g] += weight;
      down_rates.find(adapt_ips[g])->second.staged += c->down_units[i];
    }
  }
  adapt->Publish(worker_id, samples);
}

void Hub::Impl::RefreshDown() {
  if (down_rates.empty() || clock < down_at) return;
  for (std::map<std::uint32_t, HDownShare>::iterator it = down_rates.begin();
       it != down_rates.end(); ++it) it->second.staged = 0;
  for (std::map<picoquic_cnx_t*, HConn*>::iterator it = conns.begin(); it != conns.end(); ++it) {
    if (it->second->authed && !it->second->dead) CountDown(it->second);
  }
  if (adapt) AdaptDown();
  CensusDown();
  for (std::map<std::uint32_t, HDownShare>::iterator it = down_rates.begin();
       it != down_rates.end(); ++it) {
    HDownShare& share = it->second;
    if (share.staged >= share.published)
      share.budget->units.fetch_add(share.staged - share.published, std::memory_order_relaxed);
    else
      share.budget->units.fetch_sub(share.published - share.staged, std::memory_order_relaxed);
    share.published = share.staged;
    if (share.staged_control >= share.published_control)
      share.budget->controls.fetch_add(share.staged_control - share.published_control,
                                      std::memory_order_relaxed);
    else
      share.budget->controls.fetch_sub(share.published_control - share.staged_control,
                                      std::memory_order_relaxed);
    share.published_control = share.staged_control;
  }
  bool unmet = false;
  for (std::map<std::uint32_t, HDownShare>::iterator it = down_rates.begin();
       it != down_rates.end(); ++it) {
    if (ReserveDown(&it->second, static_cast<bool>(adapt))) unmet = true;
  }
  ApplyDown();
  for (std::map<std::uint32_t, HDownShare>::iterator it = down_rates.begin();
       it != down_rates.end(); ++it) {
    HDownShare& share = it->second;
    if (share.next_bps < share.bps)
      share.budget->reserved.fetch_sub(share.bps - share.next_bps, std::memory_order_relaxed);
    share.bps = share.next_bps;
  }
  down_at = clock + (unmet ? std::min<std::uint64_t>(kDownRefreshUs, 10000ull) : kDownRefreshUs);
}


bool Hub::Impl::NeedsPin(HConn* c, const std::uint64_t* ids, int n) const {
  if (c == 0 || c->cnx == 0) {
    return false;
  }
  if (c->relay_stripe) {
    std::uint64_t next[kMaxDownFlowPaths];
    std::memcpy(next, ids, static_cast<std::size_t>(n) * sizeof(*ids));
    const int count = PickStripe(c, next, n);
    if (n != count) return true;
    for (int i = 0; i < count; ++i) {
      bool found = false;
      for (int j = 0; j < n; ++j) found = found || next[i] == ids[j];
      if (!found) return true;
    }
    return false;
  }
  AddrKey group;
  const bool grouped = AffGroup(c, ids, n, &group);
  int live = 0;
  int matched = 0;
  for (int i = 0; i < c->cnx->nb_paths; ++i) {
    const picoquic_path_t* p = c->cnx->path[i];
    AddrKey key;
    if (!DownPath(c, p, &key) || (grouped && ((key < group) || (group < key)))) {
      continue;
    }
    ++live;
    for (int j = 0; j < n; ++j) {
      matched += ids[j] == p->unique_path_id;
    }
  }
  const int want = live < c->flow_n ? live : c->flow_n;
  return n != want || matched != n;
}

void Hub::Impl::NoteRecv(HConn* c) {
  if (c == 0 || c->cnx == 0 || quic == 0) {
    return;
  }
  int n = 0;
  for (int i = 0; i < c->cnx->nb_paths; ++i) {
    picoquic_path_t* p = c->cnx->path[i];
    if (p != 0 && !p->path_is_demoted && p->first_tuple != 0 && p->first_tuple->challenge_verified) {
      ++n;
    }
  }
  const std::uint64_t want = PathWindowBudget(n);
  if (want > recv_budget_) {
    picoquic_set_max_data_control(quic, want);
    recv_budget_ = want;
  }
}


void Hub::Impl::PinStream(HConn* c, std::int64_t stream) {
  if (c == 0 || c->cnx == 0 || stream <= 0) {
    return;
  }
  std::map<std::int64_t, HTcp*>::iterator it = c->tcps.find(stream);
  HTcp* self = it == c->tcps.end() ? 0 : it->second;
  if (self == 0) return;
  picoquic_stream_head_t* s = picoquic_find_stream(c->cnx, static_cast<std::uint64_t>(stream));
  if (s != 0 && self->aff_n == 0) s->affinity_required = 1;
  bool down_idle = false;
  if (!down_rates.empty()) {
    // 已发送且很快 ACK 的短窗口下载同样会在采样点队列为空；不能误当闲流。
    const bool recent = s != 0 && s->last_time_data_sent != 0 &&
        clock >= s->last_time_data_sent && clock - s->last_time_data_sent < kDownTickUs;
    if (s == 0 || s->reset_requested || (!recent && !StreamDownPending(s, true))) {
      self->down_lease.Clear();
      down_idle = true;
    }
  }
  if ((!c->aff_dirty && self->aff_epoch == c->aff_epoch && self->aff_n > 0 &&
       (down_rates.empty() || self->down_lease.Active())) ||
      !NeedsPin(c, self->aff_id, self->aff_n)) {
    if (down_rates.empty() || !down_idle) self->aff_epoch = c->aff_epoch;
    if (!down_idle) LeaseDown(c, self, self->aff_id, self->aff_n);
    return;
  }
  self->aff_epoch = c->aff_epoch;
  std::uint64_t ids[kMaxDownFlowPaths];
  std::memcpy(ids, self->aff_id, sizeof(ids));
  const int n = PickAff(c, c->flow_n, ids, self->aff_n, static_cast<std::uint64_t>(stream));
  if (n > 0 && picoquic_set_stream_path_affinity_n(
                   c->cnx, static_cast<std::uint64_t>(stream), ids, n) == 0) {
    self->aff_n = n;
    for (int i = 0; i < n; ++i) {
      self->aff_id[i] = ids[i];
    }
    if (!down_idle) LeaseDown(c, self, ids, n);
  }
  if (n == 0) {
    picoquic_set_stream_path_affinity_n(c->cnx, static_cast<std::uint64_t>(stream), 0, 0);
    picoquic_stream_head_t* s2 = picoquic_find_stream(c->cnx, static_cast<std::uint64_t>(stream));
    if (s2 != 0) s2->affinity_required = 1;
    self->aff_n = 0;
    self->down_lease.Clear();
  }
}

void Hub::Impl::PinUdp(HConn* c, HUdp* u) {
  if (c == 0 || c->cnx == 0 || u == 0) return;
  bool down_idle = false;
  if (!down_rates.empty() && !u->down_pending && clock >= u->down_until) {
    u->down_lease.Clear();
    down_idle = true;
  }
  if (!c->aff_dirty && u->aff_epoch == c->aff_epoch && u->aff_n > 0 &&
      (down_rates.empty() || down_idle || u->down_lease.Active())) return;
  u->aff_epoch = c->aff_epoch;
  if (!NeedsPin(c, u->aff_id, u->aff_n)) {
    if (!down_idle) LeaseDown(c, u, u->aff_id, u->aff_n);
    return;
  }
  const std::uint16_t dport = ntohs(u->peer.sin_port);
  if (c->relay_stripe && dport != 443) {
    const picoquic_path_t* best = 0;
    std::uint64_t best_score = UINT64_MAX;
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      const picoquic_path_t* p = c->cnx->path[i];
      AddrKey key;
      if (!DownPath(c, p, &key)) continue;
      std::uint64_t rtt = p->rtt_sample > p->smoothed_rtt ? p->rtt_sample : p->smoothed_rtt;
      if (rtt == 0) rtt = p->rtt_min > 0 ? p->rtt_min : 300000;
      std::uint64_t score = rtt + 4 * p->rtt_variant + p->nb_retransmit * 20000ull;
      if (p->nb_losses_found > 0) score += 10000ull;
      if (score < best_score) {
        best_score = score;
        best = p;
      }
    }
    if (best != 0) {
      u->aff_n = 1;
      u->aff_id[0] = best->unique_path_id;
      if (!down_idle) LeaseDown(c, u, u->aff_id, 1);
      return;
    }
  }
  std::uint64_t ids[kMaxDownFlowPaths];
  std::memcpy(ids, u->aff_id, sizeof(ids));
  const int n = PickAff(c, c->flow_n, ids, u->aff_n, u->sid);
  u->aff_n = n;
  for (int i = 0; i < n; ++i) {
    u->aff_id[i] = ids[i];
  }
  if (!down_idle) LeaseDown(c, u, ids, n);
}

void Hub::Impl::PinAll(HConn* c) {
  if (c == 0) {
    return;
  }
  ++c->aff_epoch;
  for (std::map<std::int64_t, HTcp*>::iterator it = c->tcps.begin(); it != c->tcps.end(); ++it) {
    PinStream(c, it->first);
  }
  for (std::map<std::uint32_t, HUdp*>::iterator it = c->udps.begin(); it != c->udps.end(); ++it) {
    PinUdp(c, it->second);
  }
  if (c->dg_out.Size() > 0) {
    MarkDgPending(c);
  }
}

int LookupHubUdpAff(const void* arg, std::uint32_t sid, const std::uint64_t** ids) {
  const HConn* c = static_cast<const HConn*>(arg);
  if (c == 0) {
    return -1;
  }
  if (c->last_udp != 0 && c->last_udp->sid == sid) {
    *ids = c->last_udp->aff_id;
    return c->last_udp->aff_n;
  }
  std::map<std::uint32_t, HUdp*>::const_iterator it = c->udps.find(sid);
  if (it == c->udps.end() || it->second == 0) {
    return -1;
  }
  c->last_udp = it->second;
  *ids = it->second->aff_id;
  return it->second->aff_n;
}

void Hub::Impl::MarkDgPending(HConn* c) {
  if (c == 0) {
    return;
  }
  c->dg_out.MarkAff(c->cnx, LookupHubUdpAff, c);
}

void Hub::Impl::PrepareDg(HConn* c, void* ctx, std::size_t room, std::uint64_t path_id) {
  mpq::DgAffCtx aff;
  aff.cnx = c->cnx;
  aff.path_id = path_id;
  aff.now_us = clock;
  aff.fn = LookupHubUdpAff;
  aff.arg = c;
  c->dg_out.PrepareAff(ctx, room, aff);
}

bool Hub::Impl::SwitchDown(HConn* c) {
  if (c == 0 || !c->authed || c->cnx == 0 || ExplicitRoles(cfg) || c->relay_stripe) {
    return false;
  }
  std::vector<const FwdPeer*> peers;
  CollectPeers(fwds, &peers);
  const FwdPeer* oldp = 0;
  std::vector<PathHop> drop;
  for (std::size_t i = 0; i < c->assigned.size(); ++i) {
    const PathHop& h = c->assigned[i];
    if ((h.role & kRoleDown) == 0) {
      continue;
    }
    for (std::size_t j = 0; j < peers.size(); ++j) {
      if (!HopOnPeer(h, *peers[j])) {
        continue;
      }
      if (oldp == 0) {
        oldp = peers[j];
      }
      if (oldp == peers[j]) {
        PathHop d = h;
        d.role = kRoleDown;
        drop.push_back(d);
      }
    }
  }
  if (oldp == 0 || drop.empty()) {
    return false;
  }
  const FwdPeer* neu = 0;
  for (std::size_t i = 0; i < peers.size(); ++i) {
    if (peers[i] != oldp && !PeerAssigned(*peers[i], c->assigned)) {
      neu = peers[i];
    }
  }
  if (neu == 0) {
    for (std::size_t i = 0; i < peers.size(); ++i) {
      if (peers[i] != oldp) {
        neu = peers[i];
        break;
      }
    }
  }
  if (neu == 0) {
    return false;
  }
  std::vector<PathHop> add;
  PackPeer(*neu, kRoleDown, &add);
  std::string body;
  if (add.empty() || !PutPathTable(add, &body)) {
    return false;
  }
  SendCtl(c, kCtlPathAssign, body);
  if (!PutPathTable(drop, &body)) {
    return false;
  }
  SendCtl(c, kCtlPathRevoke, body);
  std::vector<PathHop> next;
  for (std::size_t i = 0; i < c->assigned.size(); ++i) {
    bool gone = false;
    for (std::size_t j = 0; j < drop.size(); ++j) {
      if (SameHop(c->assigned[i], drop[j])) {
        gone = true;
      }
    }
    if (!gone) {
      next.push_back(c->assigned[i]);
    }
  }
  for (std::size_t i = 0; i < add.size(); ++i) {
    next.push_back(add[i]);
  }
  c->assigned = next;
  c->last_switch_us = clock;
  PinAll(c);
  return true;
}

void ReplaceHops(std::vector<PathHop>* assigned, const std::vector<PathHop>& drop,
                 const std::vector<PathHop>& add) {
  if (assigned == 0) {
    return;
  }
  std::vector<PathHop> next;
  for (std::size_t i = 0; i < assigned->size(); ++i) {
    bool gone = false;
    for (std::size_t j = 0; j < drop.size(); ++j) {
      if (SameHop((*assigned)[i], drop[j])) {
        gone = true;
      }
    }
    if (!gone) {
      next.push_back((*assigned)[i]);
    }
  }
  for (std::size_t i = 0; i < add.size(); ++i) {
    next.push_back(add[i]);
  }
  *assigned = next;
}

bool Hub::Impl::SwitchAway(HConn* c, const FwdPeer* dead) {
  if (c == 0 || !c->authed || dead == 0 || c->cnx == 0) {
    return false;
  }
  std::uint8_t lost = 0;
  std::vector<PathHop> drop;
  for (std::size_t i = 0; i < c->assigned.size(); ++i) {
    if (!HopOnPeer(c->assigned[i], *dead)) {
      continue;
    }
    lost = static_cast<std::uint8_t>(lost | c->assigned[i].role);
    drop.push_back(c->assigned[i]);
  }
  if (drop.empty()) {
    return false;
  }
  std::vector<const FwdPeer*> peers;
  CollectPeers(fwds, &peers);
  const FwdPeer* neu = 0;
  std::vector<PathHop> add;
  if (ExplicitRoles(cfg)) {
    const std::uint8_t roles[] = {kRoleUp, kRoleDown};
    for (std::size_t i = 0; i < sizeof(roles) / sizeof(roles[0]); ++i) {
      if ((lost & roles[i]) == 0) {
        continue;
      }
      neu = ExplicitSpare(cfg, peers, c->assigned, roles[i]);
      if (neu != 0) {
        PackPeer(*neu, roles[i], &add);
      }
    }
  } else {
    for (std::size_t i = 0; i < peers.size(); ++i) {
      if (peers[i] != dead && !PeerAssigned(*peers[i], c->assigned)) {
        neu = peers[i];
      }
    }
    if (neu == 0) {
      for (std::size_t i = 0; i < peers.size(); ++i) {
        if (peers[i] != dead) {
          neu = peers[i];
          break;
        }
      }
    }
    if (neu != 0) {
      if ((lost & kRoleUp) != 0) {
        PackPeer(*neu, kRoleUp, &add);
      }
      if ((lost & kRoleDown) != 0) {
        PackPeer(*neu, kRoleDown, &add);
      }
    }
  }
  std::string body;
  if (!add.empty() && PutPathTable(add, &body)) {
    SendCtl(c, kCtlPathAssign, body);
  }
  if (!PutPathTable(drop, &body)) {
    return false;
  }
  SendCtl(c, kCtlPathRevoke, body);
  ReplaceHops(&c->assigned, drop, add);
  c->last_switch_us = clock;
  PinAll(c);
  return true;
}

// 每 200ms 更新本连接各下行路径质量；原地更新，不再每周期重建整张 std::map。
void Hub::Impl::QualityConn(HConn* c) {
  if (!cfg.mp.quality || c->cnx == 0 || clock < c->quality_at) return;
  c->quality_at = clock + 200000;
  const QualityCfg qc = MpQuality(cfg.mp);
  const std::uint64_t fresh_us = static_cast<std::uint64_t>(qc.bw_fresh_ms) * 1000ull;
  std::uint64_t ref_rtt = 0;
  std::uint64_t ref_bw = 0;
  for (int i = 0; i < c->cnx->nb_paths; ++i) {
    const picoquic_path_t* p = c->cnx->path[i];
    AddrKey key;
    if (!DownPath(c, p, &key)) continue;
    if (p->rtt_min > 0 && (ref_rtt == 0 || p->rtt_min < ref_rtt)) ref_rtt = p->rtt_min;
    if (p->delivered_time_last + fresh_us >= clock && !p->last_bw_estimate_path_limited &&
        !PathRateLimited(c->cnx, p) && p->bandwidth_estimate > ref_bw)
      ref_bw = p->bandwidth_estimate;
  }
  std::uint64_t seen_ids[64];
  int seen_n = 0;
  for (int i = 0; i < c->cnx->nb_paths; ++i) {
    const picoquic_path_t* p = c->cnx->path[i];
    AddrKey key;
    picoquic_path_quality_t q;
    if (!DownPath(c, p, &key) || picoquic_get_path_quality(c->cnx, p->unique_path_id, &q) != 0)
      continue;
    QualityInput in;
    in.now_us = clock;
    in.sent_pkts = q.sent;
    in.lost_pkts = q.lost;
    in.srtt_us = q.rtt;
    in.ref_rtt_us = ref_rtt;
    in.bw = p->bandwidth_estimate;
    in.ref_bw = ref_bw;
    in.bw_fresh = p->delivered_time_last + fresh_us >= clock;
    in.app_limited = p->last_bw_estimate_path_limited != 0 || PathRateLimited(c->cnx, p);
    PortQuality& pq = c->quality[p->unique_path_id];
    pq.Update(qc, in);
    if (seen_n < 64) seen_ids[seen_n++] = p->unique_path_id;
  }
  for (std::map<std::uint64_t, PortQuality>::iterator it = c->quality.begin();
       it != c->quality.end();) {
    bool live = false;
    for (int j = 0; j < seen_n; ++j) {
      if (seen_ids[j] == it->first) {
        live = true;
        break;
      }
    }
    if (!live) {
      c->quality.erase(it++);
    } else {
      ++it;
    }
  }
}

// 每 200ms 把每个有上限的中继组的额度均分给本连接在该组内最近 200ms 发过包的下行路径
// （没有活跃路径时按 1 条算），写进 pacing 上限；无上限组的路径保持 0（不限）。
// 只钳 pacing，不动拥塞控制状态；新活跃路径最多在一个周期内让组总和越过上限。
void Hub::Impl::CapConn(HConn* c) {
  if (cfg.relay_down_caps.empty() || c->cnx == 0 || clock < c->cap_at) return;
  c->cap_at = clock + 200000;
  for (std::size_t r = 0; r < cfg.relay_down_caps.size(); ++r) {
    const RelayDownRate& cap = cfg.relay_down_caps[r];
    int active = 0;
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      const picoquic_path_t* p = c->cnx->path[i];
      AddrKey key;
      if (DownPath(c, p, &key) && key.ip == cap.ip_be && p->last_sent_time + 200000 >= clock)
        ++active;
    }
    // 上限 ≥1Mbps、路径 ≤kMaxPaths，份额不会小到饿死路径。
    const std::uint64_t share = std::max<std::uint64_t>(cap.bps / std::max(1, active), 1);
    for (int i = 0; i < c->cnx->nb_paths; ++i) {
      picoquic_path_t* p = c->cnx->path[i];
      AddrKey key;
      if (DownPath(c, p, &key) && key.ip == cap.ip_be) p->pacing.pcli_rate_cap = share;
    }
  }
}

int Hub::Impl::QualityOf(const HConn* c, std::uint64_t uid) const {
  std::map<std::uint64_t, PortQuality>::const_iterator it = c->quality.find(uid);
  return it == c->quality.end() ? kQualityGood : it->second.Level();
}

bool Hub::Impl::OverloadDown(HConn* c) {
  if (ExplicitRoles(cfg) || c == 0 || !c->authed || c->relay_stripe ||
      clock < c->last_switch_us + kSchedCooldownUs) {
    return false;
  }
  std::vector<const FwdPeer*> peers;
  CollectPeers(fwds, &peers);
  const FwdPeer* cur = 0;
  for (std::size_t i = 0; i < c->assigned.size() && cur == 0; ++i) {
    if ((c->assigned[i].role & kRoleDown) == 0) {
      continue;
    }
    for (std::size_t j = 0; j < peers.size(); ++j) {
      if (HopOnPeer(c->assigned[i], *peers[j])) {
        cur = peers[j];
        break;
      }
    }
  }
  if (cur == 0) {
    return false;
  }
  const FwdPeer* spare = 0;
  for (std::size_t i = 0; i < peers.size(); ++i) {
    if (peers[i] != cur && !PeerAssigned(*peers[i], c->assigned)) {
      spare = peers[i];
    }
  }
  // 已分配的上行不是备用；上下行字节不对称是正常下载，不能据此反复换路。
  if (spare == 0 || cur->traffic.Total(worker_count) <
                        spare->traffic.Total(worker_count) + OverloadBytes()) {
    return false;
  }
  return SwitchDown(c);
}

void Hub::Impl::KickAssign() {
  if (hold_assign) {
    return;
  }
  for (std::map<picoquic_cnx_t*, HConn*>::iterator it = conns.begin(); it != conns.end(); ++it) {
    HConn* c = it->second;
    if (c->authed && !c->dead && (ExplicitRoles(cfg) || c->relay_stripe || c->assigned.empty())) {
      SendAssign(c);
      if (c->relay_stripe) {
        PinAll(c);
        if (!down_rates.empty()) down_at = 0;
      }
    }
  }
}

void Hub::Impl::OnAuth(HConn* c, const std::string& body) {
  if (c->authed || c->dead || c->close_at != 0) {
    return;
  }
  const bool ok = !body.empty() && static_cast<std::uint8_t>(body[0]) == kVersion &&
                  SameToken(body.substr(1), cfg.token);
  if (!ok) {
    PCLI_LOG_WARN << "hy2m hub auth failed (len=" << body.size() << " ver="
                  << (body.empty() ? -1 : static_cast<int>(static_cast<std::uint8_t>(body[0])))
                  << ")";
    SendCtl(c, kCtlErr, std::string(1, static_cast<char>(kCodeBadAuth)));
    c->close_at = clock + kCloseDelayUs;
    house_at = std::min(house_at, c->close_at);
    return;
  }
  c->authed = true;
  PCLI_LOG_DEBUG << "hy2m hub auth ok";
  if (!hold_assign) {
    SendAssign(c);
  }
  std::string okb(1, static_cast<char>(1));
  SendCtl(c, kCtlOk, okb);
}

bool Hub::Impl::OnFlow(HConn* c, const std::string& body) {
  const bool stripe = body.size() == 3;
  const int n = body.empty() ? 0 : static_cast<unsigned char>(body[0]);
  const int ports = stripe ? static_cast<unsigned char>(body[2]) : 1;
  const bool valid = n >= 1 && n <= kMaxFlowPaths &&
      (body.size() == 1 || (stripe && body[1] == 1 && ports >= 1 && ports <= kMaxRelayPorts));
  if (!valid || (c->relay_stripe && !stripe)) {
    SendCtl(c, kCtlErr, std::string(1, static_cast<char>(kCodeProto)));
    picoquic_close(c->cnx, kCodeProto);
    return false;
  }
  c->flow_n = n;
  c->relay_stripe = stripe;
  c->cnx->pcli_eat_enabled = stripe && cfg.stripe_scheduler == "eat";
  c->relay_ports = ports;
  if (stripe) {
    if (!hold_assign) SendAssign(c);
    SendCtl(c, kCtlFlow, body);  // Explicit support ACK; old hubs never send this.
  }
  PinAll(c);
  return true;
}

bool Hub::Impl::OnRxRate(HConn* c, const std::string& body) {
  std::uint64_t rate = 0;
  if (TakeRxRate(body, &rate) != 1) {
    SendCtl(c, kCtlErr, std::string(1, static_cast<char>(kCodeProto)));
    picoquic_close(c->cnx, kCodeProto);
    return false;
  }
  c->rx_bps = rate;
  down_at = 0;
  return true;
}

bool OpenTcpSock(HTcp* t, const sockaddr_in& dst) {
  t->fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (t->fd < 0 || !SetNonBlock(t->fd)) {
    if (t->fd >= 0) {
      ::close(t->fd);
      t->fd = -1;
    }
    PCLI_LOG_WARN << "hy2m hub tcp socket failed: " << std::strerror(errno);
    return false;
  }
  const int r = ::connect(t->fd, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
  if (r != 0 && errno != EINPROGRESS) {
    PCLI_LOG_WARN << "hy2m hub tcp connect stream=" << t->stream
                  << " failed: " << std::strerror(errno);
    ::close(t->fd);
    t->fd = -1;
    return false;
  }
  t->connecting = r != 0;
  PCLI_LOG_DEBUG << "hy2m hub tcp dial stream=" << t->stream
                 << (t->connecting ? " connecting" : " connected");
  return true;
}

void CloseOrigin(HTcp* t) {
  if (t != 0) {
    t->Cancel();
    if (t->down_lease.Active()) {
      picoquic_stream_head_t* stream = t->conn == 0 || t->conn->cnx == 0 ? 0 :
          picoquic_find_stream(t->conn->cnx, static_cast<std::uint64_t>(t->stream));
      if (stream == 0 || !StreamDownPending(stream)) {
        t->down_lease.Clear();
        if (t->conn != 0) t->conn->hub->down_at = 0;
      }
    }
  }
  if (t != 0 && t->fd >= 0) {
    if (t->conn != 0) t->conn->hub->ForgetTcp(t);
    ::close(t->fd);
    t->fd = -1;
  }
}

// Called only by a write-ready callback, never by a polling probe.
int FinishConnect(HTcp* t) {
  if (t == 0 || t->fd < 0) return -1;
  if (!t->connecting) return 1;
  int err = 0;
  socklen_t el = sizeof(err);
  if (::getsockopt(t->fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
    return -1;
  }
  t->connecting = false;
  return 1;
}

/// 只限制未组包的预读；已发送、待 ACK 的 BDP 仍由 QUIC 持有。
std::size_t TcpSendRoom(HConn* c, const HTcp* t) {
  if (c == 0 || c->cnx == 0 || t == 0) {
    return 0;
  }
  const picoquic_stream_head_t* stream =
      picoquic_find_stream(c->cnx, static_cast<std::uint64_t>(t->stream));
  const std::uint64_t sent = stream == 0 ? 0 : stream->sent_offset;
  const std::uint64_t pending = t->queued_offset > sent ? t->queued_offset - sent : 0;
  return pending < kTcpReadAhead ? kTcpReadAhead - static_cast<std::size_t>(pending) : 0;
}

void SendTcpResp(HConn* c, HTcp* t, int status) {
  if (c == 0 || t == 0 || t->resp_sent || c->cnx == 0) {
    return;
  }
  std::vector<std::uint8_t> resp;
  protocol::Hy2EncodeTcpResponse(status, &resp);
  const int fin = status == 0 ? 0 : 1;
  if (picoquic_add_to_stream(c->cnx, static_cast<std::uint64_t>(t->stream), &resp[0],
                             resp.size(), fin) == 0) {
    t->queued_offset += resp.size();
    if (!c->hub->down_rates.empty()) c->hub->PinStream(c, t->stream);
  }
  t->resp_sent = true;
  if (status != 0) {
    t->fin_local = true;
  }
}

bool OpenUdpSock(HUdp* u) {
  u->fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (u->fd >= 0) {
    int buf_size = 4 * 1024 * 1024;
    ::setsockopt(u->fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
    ::setsockopt(u->fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));
#if defined(SO_BUSY_POLL)
    int busy = 50;
    ::setsockopt(u->fd, SOL_SOCKET, SO_BUSY_POLL, &busy, sizeof(busy));
#endif
  }
  if (u->fd >= 0 && SetNonBlock(u->fd) &&
      ::connect(u->fd, reinterpret_cast<const sockaddr*>(&u->peer), sizeof(u->peer)) == 0)
    return true;
  if (u->fd >= 0) {
    ::close(u->fd);
    u->fd = -1;
  }
  return false;
}
bool OpenUdpStreamSock(HTcp* t, const sockaddr_in& dst) {
  t->fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (t->fd >= 0) {
    int buf_size = 4 * 1024 * 1024;
    ::setsockopt(t->fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
    ::setsockopt(t->fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));
  }
  if (t->fd >= 0 && SetNonBlock(t->fd) &&
      ::connect(t->fd, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) == 0) {
    t->connecting = false;
    return true;
  }
  if (t->fd >= 0) {
    ::close(t->fd);
    t->fd = -1;
  }
  return false;
}

bool Hub::Impl::DialUdpStream(HTcp* t, const std::string& addr) {
  std::string host;
  sockaddr_in dst;
  const int kind = SplitHostPort(addr, &host, &dst);
  if (kind < 0) return false;
  if (kind == 1) return OpenUdpStreamSock(t, dst);
  t->port_be = dst.sin_port;
  t->resolving = true;
  if (io.Resolve4(host, UdpStreamResolved, static_cast<HOrigin*>(t))) return true;
  t->resolving = false;
  return false;
}

void Hub::Impl::UdpStreamResolved(void* ctx, std::uint32_t ip, const std::error_code& error) {
  HTcp* t = static_cast<HTcp*>(static_cast<HOrigin*>(ctx));
  HConn* c = t->conn;
  Impl* s = c->hub;
  t->resolving = false;
  if (c->dead || c->cnx == 0) return;
  s->Tick();
  sockaddr_in dst = {};
  dst.sin_family = AF_INET;
  dst.sin_port = t->port_be;
  dst.sin_addr.s_addr = ip;
  if (error || !OpenUdpStreamSock(t, dst)) {
    s->FailTcp(t);
  } else {
    SendTcpResp(c, t, 0);
    s->PinStream(c, t->stream);
    s->PumpTcp(c, t);
    s->WatchTcp(c, t);
  }
  s->AfterIo();
}

bool Hub::Impl::DialTcp(HTcp* t, const std::string& addr) {
  std::string host;
  sockaddr_in dst;
  const int kind = SplitHostPort(addr, &host, &dst);
  if (kind < 0) return false;
  if (kind == 1) return OpenTcpSock(t, dst);
  t->port_be = dst.sin_port;
  t->resolving = true;
  if (io.Resolve4(host, TcpResolved, static_cast<HOrigin*>(t))) return true;
  t->resolving = false;
  return false;
}

bool Hub::Impl::DialUdp(HUdp* u, const std::string& addr) {
  std::string host;
  const int kind = SplitHostPort(addr, &host, &u->peer);
  u->addr_str = addr;
  if (kind < 0) return false;
  if (kind == 1) return OpenUdpSock(u);
  u->resolving = true;
  if (io.Resolve4(host, UdpResolved, static_cast<HOrigin*>(u))) return true;
  u->resolving = false;
  return false;
}

void Hub::Impl::FailTcp(HTcp* t) {
  t->req_done = true;
  CloseOrigin(t);
  SendTcpResp(t->conn, t, 1);
  if (t->conn->cnx != 0 && !t->fin_peer)
    picoquic_stop_sending(t->conn->cnx, static_cast<std::uint64_t>(t->stream), 1);
  t->req.clear();
  t->SockTxClear();
}

void Hub::Impl::TcpResolved(void* ctx, std::uint32_t ip, const std::error_code& error) {
  HTcp* t = static_cast<HTcp*>(static_cast<HOrigin*>(ctx));
  HConn* c = t->conn;
  Impl* s = c->hub;
  t->resolving = false;
  if (c->dead || c->cnx == 0) return;
  s->Tick();
  sockaddr_in dst = {};
  dst.sin_family = AF_INET;
  dst.sin_port = t->port_be;
  dst.sin_addr.s_addr = ip;
  if (error || !OpenTcpSock(t, dst)) {
    s->FailTcp(t);
  } else {
    if (!t->connecting) s->PumpTcp(c, t);
    s->WatchTcp(c, t);
  }
  s->AfterIo();
}

void Hub::Impl::UdpResolved(void* ctx, std::uint32_t ip, const std::error_code& error) {
  HUdp* u = static_cast<HUdp*>(static_cast<HOrigin*>(ctx));
  HConn* c = u->conn;
  Impl* s = c->hub;
  u->resolving = false;
  if (c->dead || c->cnx == 0) return;
  s->Tick();
  u->peer.sin_addr.s_addr = ip;
  if (error || !OpenUdpSock(u)) {
    if (c->last_udp == u) c->last_udp = 0;
    c->udps.erase(u->sid);
    delete u;
  } else {
    s->FlushUdp(u);
    s->WatchUdp(c, u);
  }
  s->AfterIo();
}

void Hub::Impl::OnCtlStream(HConn* c, const std::uint8_t* p, std::size_t n) {
  if (c->cnx != 0) {
    picoquic_set_stream_priority(c->cnx, 0, kPrioCtl);
  }
  if (c->close_at != 0 || c->dead) {
    return;
  }
  c->ctl_in.append(reinterpret_cast<const char*>(p), n);
  for (;;) {
    if (c->close_at != 0 || c->dead) {
      break;
    }
    CtlMsg m;
    const int r = TakeCtl(&c->ctl_in, &m);
    if (r < 0) {
      picoquic_close(c->cnx, kCodeProto);
      break;
    }
    if (r == 0) {
      break;
    }
    if (m.type == kCtlAuth) {
      OnAuth(c, m.body);
      if (c->close_at != 0 || c->dead) {
        break;
      }
    } else if (!c->authed) {
      break;
    } else if (m.type == kCtlPathOk) {
      std::uint32_t ip = 0;
      std::uint16_t port = 0;
      if (TakePathOk(m.body, &ip, &port) == 1) {
        c->aff_dirty = true;
      }
    } else if (m.type == kCtlFlow) {
      if (!OnFlow(c, m.body)) break;
    } else if (m.type == kCtlRxRate && !IgnoreRxRateForTest()) {
      if (!OnRxRate(c, m.body)) break;
    } else if (m.type == kCtlClose) {
      c->dead = true;
      c->close_at = clock;
      house_at = std::min(house_at, c->close_at);
    }
  }
}

bool UdpFramePending(const char* data, std::size_t avail);

void Hub::Impl::FinishUdpStream(HConn* c, HTcp* t) {
  if (!t->fin_local && c->cnx != 0) {
    picoquic_add_to_stream(c->cnx, static_cast<std::uint64_t>(t->stream), 0, 0, 1);
    if (!down_rates.empty()) PinStream(c, t->stream);
  }
  t->fin_local = true;
  CloseOrigin(t);
}

void Hub::Impl::OnStream(HConn* c, std::int64_t id, const std::uint8_t* p, std::size_t n, bool fin) {
  if (id == 0) {
    OnCtlStream(c, p, n);
    return;
  }
  if (!c->authed) {
    return;
  }
  HTcp* t = 0;
  std::map<std::int64_t, HTcp*>::iterator it = c->tcps.find(id);
  if (it == c->tcps.end()) {
    if (static_cast<int>(c->tcps.size()) >= kMaxTcp) {
      PCLI_LOG_WARN << "hy2m hub tcp cap " << kMaxTcp;
      if (c->cnx != 0) {
        picoquic_reset_stream(c->cnx, static_cast<std::uint64_t>(id), 1);
        picoquic_stop_sending(c->cnx, static_cast<std::uint64_t>(id), 1);
      }
      return;
    }
    t = new HTcp();
    t->loop = &io;
    t->conn = c;
    t->stream = id;
    c->tcps[id] = t;
    PinStream(c, id);
    if (c->cnx != 0) {
      picoquic_set_stream_priority(c->cnx, static_cast<std::uint64_t>(id), kPrioData);
      picoquic_set_app_flow_control(c->cnx, static_cast<std::uint64_t>(id), 1);
    }
  } else {
    t = it->second;
  }
  if (fin) t->fin_peer = true;
  if (!t->req_done) {
    if (n > 65536 || t->req.size() > 65536 - n) {
      FailTcp(t);
      return;
    }
    t->req.append(reinterpret_cast<const char*>(p), n);
    std::string addr;
    std::size_t used = 0;
    std::uint64_t cmd = 0;
    const int rc = protocol::Hy2DecodeStreamRequest(
        reinterpret_cast<const std::uint8_t*>(t->req.data()), t->req.size(), &cmd, &addr, &used);
    if (rc == 0) {
      if (fin) FailTcp(t);
      return;
    }
    t->req_done = true;
    if (rc < 0) {
      FailTcp(t);
      return;
    }
    t->is_udp = (cmd == protocol::kHy2CmdUdpStream);
    const bool dial_ok = t->is_udp ? DialUdpStream(t, addr) : DialTcp(t, addr);
    if (!dial_ok) {
      FailTcp(t);
      return;
    }
    if (used < t->req.size()) {
      if (t->resolving && t->req.size() - used > kTcpReadAhead) {
        OnReset(c, id);
        t->req.clear();
        return;
      }
      t->sock_tx.assign(t->req.data() + used, t->req.size() - used);
      t->sock_tx_off = 0;
    }
    t->req.clear();
    if (!t->connecting && !t->resolving) {
      SendTcpResp(c, t, 0);
      PinStream(c, t->stream);
    }
  } else if (n > 0) {
    if (t->resolving && n > kTcpReadAhead - t->SockTxAvail()) {
      OnReset(c, id);
      return;
    }
    t->sock_tx.append(reinterpret_cast<const char*>(p), n);
  }
  if (fin) {
    if (t->fd >= 0 && !t->connecting) {
      if (t->is_udp) {
        if (!UdpFramePending(t->SockTxData(), t->SockTxAvail())) {
          FinishUdpStream(c, t);
        }
      } else if (t->SockTxEmpty()) {
        ::shutdown(t->fd, SHUT_WR);
      }
    }
  }
  WatchTcp(c, t);
}

void Hub::Impl::OnDatagram(HConn* c, const std::uint8_t* p, std::size_t n) {
  if (!c->authed) {
    return;
  }
  protocol::Hy2Udp msg;
  if (!protocol::Hy2DecodeUdp(p, n, &msg)) {
    return;
  }
  HUdp* u = 0;
  std::map<std::uint32_t, HUdp*>::iterator it = c->udps.find(msg.sid);
  if (it == c->udps.end()) {
    if (static_cast<int>(c->udps.size()) >= kMaxUdp) {
      PCLI_LOG_WARN << "hy2m hub udp cap " << kMaxUdp;
      return;
    }
    u = new HUdp();
    u->loop = &io;
    u->conn = c;
    u->sid = msg.sid;
    if (!DialUdp(u, msg.addr)) {
      delete u;
      return;
    }
    c->udps[msg.sid] = u;
    if (!u->resolving) WatchUdp(c, u);
  } else {
    u = it->second;
  }
  PinUdp(c, u);
  u->last_us = clock;
  if (u->resolving) {
    if (!msg.data.empty()) u->sock_tx.Push(&msg.data[0], msg.data.size());
    return;
  }
  if (!msg.data.empty()) {
    if (u->sock_tx.Empty()) {
      const ssize_t sent = ::send(u->fd, &msg.data[0], msg.data.size(),
                                   MSG_DONTWAIT | MSG_NOSIGNAL);
      if (sent >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) return;
    }
    u->sock_tx.Push(&msg.data[0], msg.data.size());
    WatchUdp(c, u);
  }
}

/// UoStream 单帧读缓冲（含 2 字节长度头）；发送余量不足一帧时不读 UDP 口。
const std::size_t kUdpStreamFrame = 2048;

/// UoStream 的 sock_tx 是否至少有一整帧可发；只剩半帧时不应等 POLLOUT。
bool UdpFramePending(const char* data, std::size_t avail) {
  if (avail < 2) return false;
  const std::size_t plen = (static_cast<std::size_t>(static_cast<std::uint8_t>(data[0])) << 8) |
                           static_cast<std::uint8_t>(data[1]);
  return avail >= 2u + plen;
}

bool FlushSockTx(HTcp* t) {
  if (t == 0 || t->fd < 0 || t->SockTxEmpty() || t->connecting) return true;
  if (t->is_udp) {
    while (t->SockTxAvail() >= 2) {
      const std::uint8_t* ptr = reinterpret_cast<const std::uint8_t*>(t->SockTxData());
      const std::uint16_t plen = (static_cast<std::uint16_t>(ptr[0]) << 8) | ptr[1];
      if (t->SockTxAvail() < 2u + plen) {
        break;
      }
      const ssize_t n = ::send(t->fd, ptr + 2, plen, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return true;
      }
      if (n < 0) {
        return false;
      }
      t->SockTxConsume(2u + plen);
    }
    return true;
  }
  while (!t->SockTxEmpty()) {
    const ssize_t n = ::send(t->fd, t->SockTxData(), t->SockTxAvail(),
                             MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n > 0) {
      t->SockTxConsume(static_cast<std::size_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
      return true;
    }
    return n >= 0;
  }
  return true;
}

void Hub::Impl::PumpTcp(HConn* c, HTcp* t) {
  if (t->fd < 0 || c->cnx == 0) {
    return;
  }
  if (!t->is_udp) {
    const int cr = FinishConnect(t);
    if (cr == 0) {
      return;
    }
    if (cr < 0) {
      PCLI_LOG_WARN << "hy2m hub tcp connect finish failed stream=" << t->stream;
      picoquic_reset_stream(c->cnx, static_cast<std::uint64_t>(t->stream), 1);
      picoquic_stop_sending(c->cnx, static_cast<std::uint64_t>(t->stream), 1);
      CloseOrigin(t);
      t->fin_local = true;
      return;
    }
  }
  if (!t->resp_sent) {
    PCLI_LOG_DEBUG << "hy2m hub " << (t->is_udp ? "udp-stream" : "tcp") << " connected stream=" << t->stream;
  }
  SendTcpResp(c, t, 0);
  if (!FlushSockTx(t)) {
    OnReset(c, t->stream);
    return;
  }
  if (t->SockTxAvail() < kTcpReadAhead) {
    picoquic_open_flow_control(c->cnx, static_cast<std::uint64_t>(t->stream), kPathWindow);
  }
  if (t->fin_peer && t->fd >= 0) {
    if (t->is_udp) {
      if (!UdpFramePending(t->SockTxData(), t->SockTxAvail())) {
        FinishUdpStream(c, t);
        return;
      }
    } else if (t->SockTxEmpty()) {
      if (t->fin_local) {
        CloseOrigin(t);
        return;
      }
      ::shutdown(t->fd, SHUT_WR);
    }
  }
  if (t->fin_local) {
    return;
  }
  std::size_t room = TcpSendRoom(c, t);
  if (room == 0) {
    return;
  }
  if (t->is_udp) {
    std::uint8_t buf[kUdpStreamFrame];
    while (room >= sizeof(buf)) {
      const ssize_t n = ::recv(t->fd, buf + 2, sizeof(buf) - 2, MSG_DONTWAIT);
      if (n <= 0) break;
      const std::uint16_t plen = static_cast<std::uint16_t>(n);
      buf[0] = static_cast<std::uint8_t>((plen >> 8) & 0xff);
      buf[1] = static_cast<std::uint8_t>(plen & 0xff);
      if (picoquic_add_to_stream(c->cnx, static_cast<std::uint64_t>(t->stream),
                                 buf, 2 + plen, 0) != 0) {
        picoquic_reset_stream(c->cnx, static_cast<std::uint64_t>(t->stream), 1);
        picoquic_stop_sending(c->cnx, static_cast<std::uint64_t>(t->stream), 1);
        CloseOrigin(t);
        t->fin_local = true;
        return;
      }
      t->queued_offset += 2 + plen;
      if (!c->hub->down_rates.empty()) c->hub->PinStream(c, t->stream);
      if (room > 2u + plen) room -= 2u + plen; else room = 0;
    }
    return;
  }
  // 一轮最多读 64KB 保持 BBR 不被标成 app-limited；单块 4KB 留在 musl mallocng 小类复用池，
  // 避免 16KB 频繁 malloc/free 触发 __madvise 与内核页表锁自旋。
  std::size_t pulled = 0;
  while (pulled < (64u * 1024u) && room > 0) {
    std::uint8_t buf[4096];
    const std::size_t take = room < sizeof(buf) ? room : sizeof(buf);
    const ssize_t n = ::recv(t->fd, buf, take, MSG_DONTWAIT);
    if (n > 0) {
      if (picoquic_add_to_stream(c->cnx, static_cast<std::uint64_t>(t->stream), buf,
                                 static_cast<std::size_t>(n), 0) != 0) {
        picoquic_reset_stream(c->cnx, static_cast<std::uint64_t>(t->stream), 1);
        picoquic_stop_sending(c->cnx, static_cast<std::uint64_t>(t->stream), 1);
        CloseOrigin(t);
        t->fin_local = true;
        return;
      }
      pulled += static_cast<std::size_t>(n);
      t->queued_offset += static_cast<std::size_t>(n);
      if (!down_rates.empty() && !t->down_lease.Active()) PinStream(c, t->stream);
      room -= static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      picoquic_add_to_stream(c->cnx, static_cast<std::uint64_t>(t->stream), 0, 0, 1);
      if (!down_rates.empty()) PinStream(c, t->stream);
      t->fin_local = true;
      if (t->fin_peer && t->SockTxEmpty()) {
        CloseOrigin(t);
      }
    } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
      picoquic_reset_stream(c->cnx, static_cast<std::uint64_t>(t->stream), 1);
      picoquic_stop_sending(c->cnx, static_cast<std::uint64_t>(t->stream), 1);
      CloseOrigin(t);
      t->fin_local = true;
    }
    return;
  }
}

void Hub::Impl::OnReset(HConn* c, std::int64_t id) {
  if (c == 0 || id == 0) {
    return;
  }
  if (c->cnx != 0) {
    picoquic_reset_stream(c->cnx, static_cast<std::uint64_t>(id), 0);
    picoquic_stop_sending(c->cnx, static_cast<std::uint64_t>(id), 0);
  }
  std::map<std::int64_t, HTcp*>::iterator it = c->tcps.find(id);
  if (it == c->tcps.end()) {
    return;
  }
  HTcp* t = it->second;
  t->fin_peer = true;
  t->fin_local = true;
  CloseOrigin(t);
}

void Hub::Impl::ReapConn(HConn* c) {
  if (c == 0) {
    return;
  }
  for (std::map<std::int64_t, HTcp*>::iterator it = c->tcps.begin(); it != c->tcps.end();) {
    HTcp* t = it->second;
    const bool dead = t->fin_local && (t->fin_peer || t->fd < 0);
    picoquic_stream_head_t* stream = down_rates.empty() || c->cnx == 0 ? 0 :
        picoquic_find_stream(c->cnx, static_cast<std::uint64_t>(t->stream));
    const bool tail = stream != 0 && StreamDownPending(stream);
    if (!dead || tail) {
      ++it;
      continue;
    }
    ForgetTcp(t);
    delete t;
    c->tcps.erase(it++);
  }
  for (std::map<std::uint32_t, HUdp*>::iterator it = c->udps.begin(); it != c->udps.end();) {
    HUdp* u = it->second;
    if (u->last_us != 0 && clock <= u->last_us + kUdpIdleUs) {
      ++it;
      continue;
    }
    io.Unwatch(u->fd);
    interests.erase(u->fd);
    if (c->last_udp == u) c->last_udp = 0;
    delete u;
    c->udps.erase(it++);
  }
}

void Hub::Impl::PumpUdp(HConn* c, HUdp* u) {
  if (u->fd < 0) {
    return;
  }
  PinUdp(c, u);
  std::uint8_t buf[1400];
  bool pushed = false;
  for (int k = 0; k < 128; ++k) {
    const ssize_t n = ::recv(u->fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) {
      break;
    }
    std::uint8_t hdr[256];
    const std::size_t hn = protocol::Hy2EncodeUdpHdr(
        u->sid, u->pid++, 0, 1, u->addr_str, hdr, sizeof(hdr));
    if (hn > 0 && c->dg_out.PushHdr(hdr, hn, buf, static_cast<std::size_t>(n)) && c->cnx != 0) {
      if (!down_rates.empty()) {
        const bool resumed = clock >= u->down_until || !u->down_lease.Active();
        u->down_until = clock + kDownTickUs;
        u->down_pending = true;
        PinUdp(c, u);
        if (resumed) down_at = 0;
      }
      pushed = true;
    }
    u->last_us = clock;
  }
  if (pushed) {
    MarkDgPending(c);
  }
}

int ConnCb(picoquic_cnx_t* cnx, std::uint64_t stream_id, std::uint8_t* bytes, std::size_t length,
           picoquic_call_back_event_t ev, void* ctx, void*) {
  HConn* c = static_cast<HConn*>(ctx);
  if (c == 0 || c->cnx != cnx) {
    return 0;
  }
  Hub::Impl* s = c->hub;
  if (!c->io_changed) {
    c->io_changed = true;
    s->changed.push_back(c);
  }
  switch (ev) {
    case picoquic_callback_path_deleted: {
      // PCLI PATCH（路径存活）：被删路径记原因、角色与双向空闲时长（路径此时仍在 cnx->path[]）。
      const std::uint8_t role = s->PathRole(c, stream_id);
      PCLI_LOG_INFO << "hy2m hub path gone id=" << stream_id << " role="
                    << (role == (kRoleUp | kRoleDown) ? "both" : role == kRoleUp ? "up" :
                        role == kRoleDown ? "down" : "none")
                    << PathGoneLine(cnx, stream_id, s->clock);
    }
    // fall through
    case picoquic_callback_path_available:
    case picoquic_callback_path_suspended:
      s->NoteRecv(c);
      c->aff_dirty = true;
      if (!s->down_rates.empty()) s->down_at = 0;
      break;
    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin:
      s->OnStream(c, static_cast<std::int64_t>(stream_id), bytes, length,
                  ev == picoquic_callback_stream_fin);
      break;
    case picoquic_callback_stream_reset:
    case picoquic_callback_stop_sending:
      s->OnReset(c, static_cast<std::int64_t>(stream_id));
      break;
    case picoquic_callback_datagram:
      s->OnDatagram(c, bytes, length);
      break;
    case picoquic_callback_prepare_datagram:
      s->PrepareDg(c, bytes, length, stream_id);
      break;
    case picoquic_callback_close:
    case picoquic_callback_application_close:
    case picoquic_callback_stateless_reset:
      PCLI_LOG_DEBUG << "hy2m hub conn close ev=" << static_cast<int>(ev);
      c->dead = true;
      for (std::map<std::int64_t, HTcp*>::iterator it = c->tcps.begin(); it != c->tcps.end(); ++it) {
        it->second->down_lease.Clear();
        s->ForgetTcp(it->second);
      }
      for (std::map<std::uint32_t, HUdp*>::iterator it = c->udps.begin(); it != c->udps.end(); ++it) {
        it->second->Cancel();
        it->second->down_lease.Clear();
        s->io.Unwatch(it->second->fd);
        s->interests.erase(it->second->fd);
      }
      c->cnx = 0;
      s->conns.erase(cnx);
      s->graveyard.push_back(c);
      picoquic_set_callback(cnx, 0, 0);
      break;
    default:
      break;
  }
  return 0;
}

int AcceptCb(picoquic_cnx_t* cnx, std::uint64_t stream_id, std::uint8_t* bytes, std::size_t length,
             picoquic_call_back_event_t ev, void* ctx, void* sctx) {
  Hub::Impl* s = static_cast<Hub::Impl*>(ctx);
  if (s == 0 || cnx == 0) {
    return 0;
  }
  if (ev == picoquic_callback_close || ev == picoquic_callback_application_close ||
      ev == picoquic_callback_stateless_reset) {
    return 0;
  }
  std::map<picoquic_cnx_t*, HConn*>::iterator it = s->conns.find(cnx);
  HConn* c = 0;
  if (it != s->conns.end()) {
    c = it->second;
  } else {
    c = new HConn(s, cnx);
    ++s->accepted;
    c->t_open = s->clock;
    s->conns[cnx] = c;
    picoquic_set_callback(cnx, ConnCb, c);
    picoquic_enable_keep_alive(cnx, 2000000);
    ApplyMp(cnx, s->cfg.mp);
  }
  return ConnCb(cnx, stream_id, bytes, length, ev, c, sctx);
}

bool Hub::Impl::Listen() {
  std::vector<std::uint16_t> want = cfg.ports;
  if (want.empty()) {
    want.push_back(cfg.port);
  }
  if (want.empty() || static_cast<int>(want.size()) > kMaxListen) {
    return false;
  }
  for (std::size_t i = 0; i < want.size(); ++i) {
    LSock ls;
    ls.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (ls.fd < 0 || !SetNonBlock(ls.fd)) {
      if (ls.fd >= 0) {
        ::close(ls.fd);
      }
      return false;
    }
    const int one = 1;
    ::setsockopt(ls.fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
    int buf_size = 8 * 1024 * 1024;
    ::setsockopt(ls.fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
    ::setsockopt(ls.fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));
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
    ls.port_be = htons(ls.port);
    ls.hub = this;
    socks.push_back(ls);
  }
  listen_port = socks[0].port;
  cfg.port = listen_port;
  cfg.ports.clear();
  for (std::size_t i = 0; i < socks.size(); ++i) {
    cfg.ports.push_back(socks[i].port);
  }
  return true;
}

namespace {
inline std::size_t HashVirtFwd(std::uint32_t ip, std::uint16_t rport, std::uint16_t hport,
                               std::uint32_t tag) {
  std::uint64_t k = (static_cast<std::uint64_t>(ip) << 32) ^
                    (static_cast<std::uint64_t>(tag) << 16) ^
                    (static_cast<std::uint64_t>(rport) << 16) ^
                    static_cast<std::uint64_t>(hport);
  k ^= k >> 33;
  k *= 0xff51afd7ed558ccdull;
  k ^= k >> 33;
  return static_cast<std::size_t>(k) & (kVirtHashCap - 1u);
}
inline std::size_t HashVirtPort(std::uint16_t vport) {
  std::uint32_t x = vport;
  x ^= x >> 8;
  x *= 0x7feb352du;
  x ^= x >> 15;
  return static_cast<std::size_t>(x) & (kVirtHashCap - 1u);
}
}  // namespace

void Hub::Impl::RebuildVirtIndex() {
  std::memset(virt_by_fwd, 0xff, sizeof(virt_by_fwd));
  std::memset(virt_by_port, 0xff, sizeof(virt_by_port));
  for (std::size_t i = 0; i < virts.size(); ++i) {
    VirtPath& v = virts[i];
    const AddrKey key = MakeKey(v.relay, v.hub_port);
    std::map<AddrKey, FwdPeer>::iterator it = fwds.find(key);
    v.fwd_peer = it != fwds.end() ? &it->second : 0;
    std::size_t h = HashVirtFwd(v.relay.sin_addr.s_addr, v.relay.sin_port, v.hub_port, v.tag);
    while (virt_by_fwd[h] != kVirtEmpty) h = (h + 1u) & (kVirtHashCap - 1u);
    virt_by_fwd[h] = static_cast<std::uint16_t>(i);
    std::size_t p = HashVirtPort(v.port);
    while (virt_by_port[p] != kVirtEmpty) p = (p + 1u) & (kVirtHashCap - 1u);
    virt_by_port[p] = static_cast<std::uint16_t>(i);
  }
}

VirtPath* Hub::Impl::FindVirt(const sockaddr_in& relay, std::uint16_t hub_port, std::uint32_t tag) {
  std::size_t h = HashVirtFwd(relay.sin_addr.s_addr, relay.sin_port, hub_port, tag);
  for (std::size_t step = 0; step < kVirtHashCap; ++step) {
    const std::uint16_t idx = virt_by_fwd[h];
    if (idx == kVirtEmpty) return 0;
    VirtPath& v = virts[idx];
    if (v.tag == tag && v.hub_port == hub_port &&
        v.relay.sin_addr.s_addr == relay.sin_addr.s_addr &&
        v.relay.sin_port == relay.sin_port) {
      return &v;
    }
    h = (h + 1u) & (kVirtHashCap - 1u);
  }
  return 0;
}

VirtPath* Hub::Impl::AllocVirt(const sockaddr_in& relay, std::uint16_t hub_port, std::uint32_t tag) {
  VirtPath* v = FindVirt(relay, hub_port, tag);
  if (v != 0) {
    return v;
  }
  if (static_cast<int>(virts.size()) >= kMaxVirt) {
    return 0;
  }
  std::uint16_t used[kMaxVirt];
  for (std::size_t i = 0; i < virts.size(); ++i) {
    used[i] = virts[i].port;
  }
  // 虚拟源口也会过 picoquic 防放大黑名单；不能分到 7/17/19 等被拒的口。
  std::uint16_t port = 0;
  do {
    port = TakeU16(&next_virt, virts.empty() ? 0 : used, static_cast<int>(virts.size()));
  } while (port != 0 && picoquic_check_port_blocked(port));
  if (port == 0) {
    return 0;
  }
  VirtPath n;
  n.port = port;
  n.tag = tag;
  n.relay = relay;
  n.hub_port = hub_port;
  n.last_us = clock;
  virts.push_back(n);
  RebuildVirtIndex();
  return &virts.back();
}

const VirtPath* Hub::Impl::VirtByPort(std::uint16_t virt_port) const {
  std::size_t p = HashVirtPort(virt_port);
  for (std::size_t step = 0; step < kVirtHashCap; ++step) {
    const std::uint16_t idx = virt_by_port[p];
    if (idx == kVirtEmpty) return 0;
    if (virts[idx].port == virt_port) return &virts[idx];
    p = (p + 1u) & (kVirtHashCap - 1u);
  }
  return 0;
}

/// 同一逻辑中继换 UDP 源口时移交虚拟路径，退休旧登记而不撤销仍有效的派表。
bool Hub::Impl::RetirePeer(const AddrKey& key, const sockaddr_in& from,
                           const std::vector<std::uint16_t>& ports, HRelayAccounting* retired) {
  bool moved = false;
  for (std::map<AddrKey, FwdPeer>::iterator it = fwds.begin(); it != fwds.end();) {
    if (it->first.ip == key.ip && it->first.port == key.port && it->first.local == key.local) {
      ++it;
      continue;
    }
    const FwdPeer& old = it->second;
    if (old.from.sin_addr.s_addr != from.sin_addr.s_addr || old.listen_ports != ports) {
      ++it;
      continue;
    }
    if (retired != 0) *retired = old.traffic;
    moved = true;
    for (std::size_t i = 0; i < virts.size(); ++i) {
      VirtPath& v = virts[i];
      if (v.hub_port == old.hub_port && v.relay.sin_addr.s_addr == old.from.sin_addr.s_addr &&
          v.relay.sin_port == old.from.sin_port) {
        v.relay = from;
        v.hub_port = key.local;
      }
    }
    fwds.erase(it++);
  }
  if (moved) RebuildVirtIndex();
  return moved;
}

bool Hub::Impl::OnHello(const LSock& ls, const sockaddr_in& from, const std::uint8_t* p,
                        std::size_t n) {
  std::string token;
  std::vector<std::uint16_t> ports;
  std::vector<PubRange> pubs;
  const int r = TakeFwdHello(p, n, &token, &ports, &pubs);
  if (r == 0) {
    return false;
  }
  if (r < 0 || !SameToken(token, cfg.token)) {
    return true;
  }
  SortPorts(&ports);
  const AddrKey key = MakeKey(from, ls.port);
  HRelayAccounting retired;
  const bool moved = RetirePeer(key, from, ports, &retired);
  const bool fresh = fwds.find(key) == fwds.end();
  if (fresh && static_cast<int>(fwds.size()) >= kMaxFwd) {
    return true;
  }
  FwdPeer& peer = fwds[key];
  if (moved) peer.traffic = std::move(retired);
  if (worker_count > 1) peer.traffic.Shard();
  const bool was_dead = peer.dead;
  const bool ports_changed = peer.listen_ports != ports || peer.pubs != pubs;
  peer.from = from;
  peer.public_be = RelayPublicIp(cfg, from.sin_addr.s_addr);
  peer.hub_port = ls.port;
  peer.authed = true;
  peer.dead = false;
  peer.last_us = clock;
  peer_at = std::min(peer_at, clock + DeadUs() + 1);
  peer.listen_ports = ports;
  peer.pubs = pubs;
  std::string ok;
  if (PutFwdOk(&ok)) {
    ::sendto(ls.fd, ok.data(), ok.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&from),
             sizeof(from));
  }
  if (fresh || was_dead || ports_changed) {
    RebuildVirtIndex();
    KickAssign();
  }
  return true;
}

bool Hub::Impl::OnFwdData(const LSock& ls, const sockaddr_in& from, const sockaddr_in& to,
                          const std::uint8_t* p, std::size_t n) {
  std::uint8_t type = 0;
  std::uint32_t tag = 0;
  const std::uint8_t* payload = 0;
  std::size_t pn = 0;
  const int r = TakeFwdFrame(p, n, &type, &tag, &payload, &pn);
  if (r != 1) {
    return r != 0;
  }
  const AddrKey key = MakeKey(from, ls.port);
  std::map<AddrKey, FwdPeer>::iterator it = fwds.find(key);
  if (it == fwds.end() || !it->second.authed) {
    // 未登记源也可能是首字节恰为 1/2 的合法 grease QUIC 短头。
    return false;
  }
  const bool was_dead = it->second.dead;
  it->second.last_us = clock;
  it->second.dead = false;
  if (was_dead) {
    if (primary == this) peer_at = std::min(peer_at, clock + DeadUs() + 1);
    KickAssign();
  }
  if (type == kFwdKeep) {
    return true;
  }
  if (worker_count == 1) it->second.traffic.Add(worker_id, pn);
  if (quic == 0 || payload == 0 || pn == 0) {
    return true;
  }
  VirtPath* v = AllocVirt(from, ls.port, tag);
  if (v == 0) {
    return true;
  }
  v->last_us = clock;
  sockaddr_in virt;
  std::memset(&virt, 0, sizeof(virt));
  virt.sin_family = AF_INET;
  virt.sin_addr.s_addr = VirtIp();
  virt.sin_port = htons(v->port);
  sockaddr_in local = to;
  picoquic_cnx_t* first = 0;
  picoquic_incoming_packet_ex(quic, const_cast<std::uint8_t*>(payload), pn,
                              reinterpret_cast<sockaddr*>(&virt), reinterpret_cast<sockaddr*>(&local),
                              0, 0, &first, clock);
  if (first != 0) {
    HConn* c = static_cast<HConn*>(first->callback_ctx);
    if (c != 0 && c->cnx == first) ResumeTcp(c);
  }
  return true;
}

VirtPath* Hub::Impl::FindVirtForCnx(picoquic_cnx_t* cnx, const sockaddr_in& relay,
                                    std::uint16_t hub_port, std::uint16_t listen) {
  if (cnx == 0 || listen == 0) {
    return 0;
  }
  VirtPath* found = 0;
  int hits = 0;
  for (int i = 0; i < cnx->nb_paths; ++i) {
    picoquic_path_t* path = cnx->path[i];
    if (path == 0 || path->first_tuple == 0) {
      continue;
    }
    const sockaddr_in* peer =
        reinterpret_cast<const sockaddr_in*>(&path->first_tuple->peer_addr);
    if (peer->sin_family != AF_INET || peer->sin_addr.s_addr != VirtIp()) {
      continue;
    }
    const std::uint16_t vp = ntohs(peer->sin_port);
    for (std::size_t j = 0; j < virts.size(); ++j) {
      VirtPath& v = virts[j];
      if (v.port != vp || v.hub_port != hub_port ||
          v.relay.sin_addr.s_addr != relay.sin_addr.s_addr ||
          v.relay.sin_port != relay.sin_port) {
        continue;
      }
      if (static_cast<std::uint16_t>(v.tag >> 16) != listen) {
        continue;
      }
      found = &v;
      ++hits;
    }
  }
  return hits == 1 ? found : 0;
}

bool Hub::Impl::OnFwdUnbound(const LSock& ls, const sockaddr_in& from, const sockaddr_in& to,
                             const std::uint8_t* p, std::size_t n) {
  std::uint16_t listen = 0;
  std::uint32_t peer_ip = 0;
  std::uint16_t peer_port = 0;
  const std::uint8_t* payload = 0;
  std::size_t pn = 0;
  const int r = TakeFwdUnbound(p, n, &listen, &peer_ip, &peer_port, &payload, &pn);
  if (r != 1) {
    return r != 0;
  }
  const AddrKey key = MakeKey(from, ls.port);
  std::map<AddrKey, FwdPeer>::iterator it = fwds.find(key);
  if (it == fwds.end() || !it->second.authed || quic == 0 || payload == 0 || pn == 0) {
    return true;
  }
  it->second.last_us = clock;
  it->second.dead = false;
  picoquic_connection_id_t cid;
  std::memset(&cid, 0, sizeof(cid));
  if ((payload[0] & 0x80) == 0) {
    if (pn < 9 || picoquic_parse_connection_id(payload + 1, 8, &cid) == 0) {
      return true;
    }
  } else {
    if (pn < 7) {
      return true;
    }
    const std::uint8_t dcil = payload[5];
    if (dcil == 0 || dcil > 20 || pn < static_cast<std::size_t>(6 + dcil) ||
        picoquic_parse_connection_id(payload + 6, dcil, &cid) == 0) {
      return true;
    }
  }
  picoquic_cnx_t* cnx = picoquic_cnx_by_id(quic, cid, 0);
  VirtPath* v = FindVirtForCnx(cnx, from, ls.port, listen);
  if (cnx == 0 || v == 0) {
    return true;
  }
  const std::uint64_t prev_rx = cnx->nb_packets_received;
  sockaddr_in virt;
  std::memset(&virt, 0, sizeof(virt));
  virt.sin_family = AF_INET;
  virt.sin_addr.s_addr = VirtIp();
  virt.sin_port = htons(v->port);
  sockaddr_in local = to;
  picoquic_cnx_t* first = 0;
  const int irc =
      picoquic_incoming_packet_ex(quic, const_cast<std::uint8_t*>(payload), pn,
                                  reinterpret_cast<sockaddr*>(&virt),
                                  reinterpret_cast<sockaddr*>(&local), 0, 0, &first, clock);
  if (irc != 0 || first == 0 || first != cnx || first->nb_packets_received <= prev_rx) {
    return true;
  }
  v->last_us = clock;
  std::map<picoquic_cnx_t*, HConn*>::iterator connection = conns.find(first);
  if (connection != conns.end()) {
    ResumeTcp(connection->second);
  }
  // DCID 只用于定位；只有注入成功才授权回程地址更新。
  std::string reb;
  if (PutFwdRebind(v->tag, peer_ip, peer_port, &reb)) {
    ::sendto(ls.fd, reb.data(), reb.size(), MSG_DONTWAIT,
             reinterpret_cast<const sockaddr*>(&from), sizeof(from));
  }
  return true;
}

bool Hub::Impl::OnFwd(const LSock& ls, const sockaddr_in& from, const sockaddr_in& to,
                      const std::uint8_t* p, std::size_t n) {
  if (p == 0 || n == 0) {
    return false;
  }
  if (p[0] == kFwdData || p[0] == kFwdKeep) {
    return OnFwdData(ls, from, to, p, n);
  }
  if (p[0] == kFwdUnbound) {
    return OnFwdUnbound(ls, from, to, p, n);
  }
  return OnHello(ls, from, p, n);
}

bool Hub::Impl::PrepareVirt(std::uint16_t virt_port, std::size_t n, int* out_fd, VirtPath** out_v) {
  VirtPath* v = 0;
  std::size_t p = HashVirtPort(virt_port);
  for (std::size_t step = 0; step < kVirtHashCap; ++step) {
    const std::uint16_t idx = virt_by_port[p];
    if (idx == kVirtEmpty) break;
    if (virts[idx].port == virt_port) {
      v = &virts[idx];
      break;
    }
    p = (p + 1u) & (kVirtHashCap - 1u);
  }
  if (v == 0) {
    return false;
  }
  int fd = -1;
  if (tx_virt_fd >= 0 && tx_virt_port == virt_port && tx_virt_hub_port == v->hub_port) {
    fd = tx_virt_fd;
  } else if (socks.size() == 1) {
    fd = socks[0].fd;
  } else {
    for (std::size_t i = 0; i < socks.size(); ++i) {
      if (socks[i].port == v->hub_port) {
        fd = socks[i].fd;
        break;
      }
    }
  }
  tx_virt_fd = fd;
  tx_virt_port = virt_port;
  tx_virt_hub_port = v->hub_port;
  if (fd < 0) {
    return false;
  }
  v->last_us = clock;
  if (v->fwd_peer != 0) {
    v->fwd_peer->traffic.Add(worker_id, n);
  }
  *out_fd = fd;
  *out_v = v;
  return true;
}

int Hub::Impl::SendVirtGsoBatch(int fd, int count) {
#if defined(__linux__)
  // 先 O(count) 判断是否全部发往同一目标；同目标零重排开销，多目标按 (ip, port) 稳定分桶以提升 GSO 合并率。
  bool multi_peer = false;
  for (int i = 1; i < count; ++i) {
    if (tx_batch_peer[i].sin_family != tx_batch_peer[0].sin_family ||
        tx_batch_peer[i].sin_addr.s_addr != tx_batch_peer[0].sin_addr.s_addr ||
        tx_batch_peer[i].sin_port != tx_batch_peer[0].sin_port) {
      multi_peer = true;
      break;
    }
  }
  int order[kBurst];
  if (!multi_peer) {
    for (int i = 0; i < count; ++i) order[i] = i;
  } else {
    bool used[kBurst];
    std::memset(used, 0, static_cast<std::size_t>(count));
    int out_n = 0;
    for (int i = 0; i < count; ++i) {
      if (used[i]) continue;
      for (int j = i; j < count; ++j) {
        if (!used[j] && tx_batch_peer[j].sin_family == tx_batch_peer[i].sin_family &&
            tx_batch_peer[j].sin_addr.s_addr == tx_batch_peer[i].sin_addr.s_addr &&
            tx_batch_peer[j].sin_port == tx_batch_peer[i].sin_port) {
          used[j] = true;
          order[out_n++] = j;
        }
      }
    }
  }
  mmsghdr msgs[kBurst];
  iovec iovs[kBurst * 2];
  union Control {
    cmsghdr align;
    char data[CMSG_SPACE(sizeof(std::uint16_t))];
  } controls[kBurst];
  int ends[kBurst];
  int segments[kBurst];
  std::memset(msgs, 0, sizeof(msgs));
  int nmsg = 0;
  for (int i = 0; i < count;) {
    const int start = i;
    const int first = order[start];
    const std::size_t wire = 5 + tx_batch_len[first];
    std::size_t total = wire;
    ++i;
    while (i < count && i - start < 64 &&
           tx_batch_peer[first].sin_family == AF_INET &&
           tx_batch_peer[order[i]].sin_family == AF_INET &&
           tx_batch_peer[order[i]].sin_addr.s_addr == tx_batch_peer[first].sin_addr.s_addr &&
           tx_batch_peer[order[i]].sin_port == tx_batch_peer[first].sin_port &&
           5 + tx_batch_len[order[i]] <= wire && total + 5 + tx_batch_len[order[i]] <= 65507) {
      const std::size_t next = 5 + tx_batch_len[order[i]];
      total += next;
      ++i;
      if (next < wire) break;
    }
    for (int j = start; j < i; ++j) {
      const int idx = order[j];
      iovs[2 * j].iov_base = tx_batch_hdr[idx];
      iovs[2 * j].iov_len = 5;
      iovs[2 * j + 1].iov_base = tx_batch_buf[idx];
      iovs[2 * j + 1].iov_len = tx_batch_len[idx];
    }
    msghdr& mh = msgs[nmsg].msg_hdr;
    mh.msg_name = &tx_batch_peer[first];
    mh.msg_namelen = sizeof(tx_batch_peer[first]);
    mh.msg_iov = &iovs[2 * start];
    mh.msg_iovlen = 2 * (i - start);
    segments[nmsg] = i - start;
    ends[nmsg] = i;
    if (i - start > 1) {
      std::memset(&controls[nmsg], 0, sizeof(controls[nmsg]));
      mh.msg_control = controls[nmsg].data;
      mh.msg_controllen = sizeof(controls[nmsg].data);
      cmsghdr* cmsg = CMSG_FIRSTHDR(&mh);
      cmsg->cmsg_level = IPPROTO_UDP;
      cmsg->cmsg_type = 103;  // UDP_SEGMENT, including with older Linux headers.
      cmsg->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
      const std::uint16_t size = static_cast<std::uint16_t>(wire);
      std::memcpy(CMSG_DATA(cmsg), &size, sizeof(size));
      ++tx_gso_submitted;
    }
    ++nmsg;
  }
  int r = -1;
  for (int attempt = 0; attempt < 4 && r < 0; ++attempt) {
#if defined(SYS_sendmmsg) && !defined(__GLIBC__)
    r = static_cast<int>(::syscall(SYS_sendmmsg, fd, msgs,
                                   static_cast<unsigned>(nmsg), MSG_DONTWAIT));
#else
    r = ::sendmmsg(fd, msgs, static_cast<unsigned>(nmsg), MSG_DONTWAIT);
#endif
    if (r >= 0 || errno != EINTR) break;
  }
  if (r < 0) {
    if (segments[0] > 1) {
      ++tx_gso_failed;
      if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP)
        tx_gso_on = false;
    }
    if (errno == ENOSYS) tx_mmsg_off = true;
    return 0;
  }
  for (int i = 0; i < r; ++i) {
    if (segments[i] > 1) {
      ++tx_gso_success;
      tx_gso_segments += segments[i];
    }
  }
  const int done = r == 0 ? 0 : ends[r - 1];
  if (!multi_peer || done == count || done == 0) {
    return done;
  }
  // 多目标分桶后遇到短发送：按 order 补发剩余包，避免回退路径重复发已成功的乱序索引。
  for (int i = done; i < count; ++i) {
    const int idx = order[i];
    iovec iov[2];
    iov[0].iov_base = tx_batch_hdr[idx];
    iov[0].iov_len = 5;
    iov[1].iov_base = tx_batch_buf[idx];
    iov[1].iov_len = tx_batch_len[idx];
    msghdr mh;
    std::memset(&mh, 0, sizeof(mh));
    mh.msg_name = &tx_batch_peer[idx];
    mh.msg_namelen = sizeof(tx_batch_peer[idx]);
    mh.msg_iov = iov;
    mh.msg_iovlen = 2;
    (void)::sendmsg(fd, &mh, MSG_DONTWAIT);
  }
  return count;
#else
  (void)fd;
  (void)count;
  return 0;
#endif
}

void Hub::Impl::FlushVirtBatch() {
  if (tx_batch_n <= 0 || tx_batch_fd < 0) {
    tx_batch_n = 0;
    tx_batch_fd = -1;
    return;
  }
  const int fd = tx_batch_fd;
  const int count = tx_batch_n;
  tx_batch_n = 0;
  tx_batch_fd = -1;
#if defined(__linux__)
  int sent = 0;
  if (!tx_mmsg_off && count > 1 && tx_gso_on) {
    sent = SendVirtGsoBatch(fd, count);
    if (sent == count) return;
  } else if (!tx_mmsg_off && count > 1) {
    mmsghdr msgs[kBurst];
    iovec iovs[kBurst][2];
    std::memset(msgs, 0, static_cast<std::size_t>(count) * sizeof(mmsghdr));
    for (int i = 0; i < count; ++i) {
      iovs[i][0].iov_base = tx_batch_hdr[i];
      iovs[i][0].iov_len = 5;
      iovs[i][1].iov_base = tx_batch_buf[i];
      iovs[i][1].iov_len = tx_batch_len[i];
      msgs[i].msg_hdr.msg_name = &tx_batch_peer[i];
      msgs[i].msg_hdr.msg_namelen = sizeof(tx_batch_peer[i]);
      msgs[i].msg_hdr.msg_iov = iovs[i];
      msgs[i].msg_hdr.msg_iovlen = 2;
    }
    int r = -1;
    for (int attempt = 0; attempt < 4 && r < 0; ++attempt) {
#if defined(SYS_sendmmsg) && !defined(__GLIBC__)
      // musl 64 位 sendmmsg() 在用户态逐包转调 sendmsg()；msgs 已整块清零 __pad1/__pad2，直接进内核。
      r = static_cast<int>(
          ::syscall(SYS_sendmmsg, fd, msgs, static_cast<unsigned>(count), MSG_DONTWAIT));
#else
      r = ::sendmmsg(fd, msgs, static_cast<unsigned>(count), MSG_DONTWAIT);
#endif
      if (r >= 0 || errno != EINTR) break;
    }
    // sendmmsg 在第一个失败处停下。短计数或单包错误不能丢掉后面中继的包。
    if (r == count) return;
    if (r > 0) sent = r;
    else if (r < 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
      tx_mmsg_off = true;
    }
  }
#else
  const int sent = 0;
#endif
  for (int i = sent; i < count; ++i) {
    iovec iov[2];
    iov[0].iov_base = tx_batch_hdr[i];
    iov[0].iov_len = 5;
    iov[1].iov_base = tx_batch_buf[i];
    iov[1].iov_len = tx_batch_len[i];
    msghdr mh;
    std::memset(&mh, 0, sizeof(mh));
    mh.msg_name = &tx_batch_peer[i];
    mh.msg_namelen = sizeof(tx_batch_peer[i]);
    mh.msg_iov = iov;
    mh.msg_iovlen = 2;
    ::sendmsg(fd, &mh, MSG_DONTWAIT);
  }
}

bool Hub::Impl::QueueVirt(const std::uint8_t* data, std::size_t n, std::uint16_t virt_port) {
  int fd = -1;
  VirtPath* v = 0;
  if (!PrepareVirt(virt_port, n, &fd, &v)) {
    return true;
  }
  if (tx_batch_n > 0 && (tx_batch_fd != fd || tx_batch_n >= kBurst)) {
    FlushVirtBatch();
  }
  const int idx = tx_batch_n++;
  tx_batch_fd = fd;
  tx_batch_hdr[idx][0] = kFwdData;
  tx_batch_hdr[idx][1] = static_cast<std::uint8_t>(v->tag >> 24);
  tx_batch_hdr[idx][2] = static_cast<std::uint8_t>(v->tag >> 16);
  tx_batch_hdr[idx][3] = static_cast<std::uint8_t>(v->tag >> 8);
  tx_batch_hdr[idx][4] = static_cast<std::uint8_t>(v->tag);
  if (data != tx_batch_buf[idx] && n > 0) {
    std::memcpy(tx_batch_buf[idx], data, n);
  }
  tx_batch_len[idx] = n;
  tx_batch_peer[idx] = v->relay;
  return true;
}

bool Hub::Impl::SendVirt(const std::uint8_t* data, std::size_t n, std::uint16_t virt_port) {
  int fd = -1;
  VirtPath* v = 0;
  if (!PrepareVirt(virt_port, n, &fd, &v)) {
    return true;
  }
  std::uint8_t header[5] = {kFwdData,
                          static_cast<std::uint8_t>(v->tag >> 24),
                          static_cast<std::uint8_t>(v->tag >> 16),
                          static_cast<std::uint8_t>(v->tag >> 8),
                          static_cast<std::uint8_t>(v->tag)};
  iovec iov[2];
  iov[0].iov_base = header;
  iov[0].iov_len = sizeof(header);
  iov[1].iov_base = const_cast<std::uint8_t*>(data);
  iov[1].iov_len = n;
  msghdr mh;
  std::memset(&mh, 0, sizeof(mh));
  mh.msg_name = &v->relay;
  mh.msg_namelen = sizeof(v->relay);
  mh.msg_iov = iov;
  mh.msg_iovlen = 2;
  ::sendmsg(fd, &mh, MSG_DONTWAIT);
  return true;
}

void Hub::Impl::ReapDead() {
  peer_at = ~0ull;
  peer_timeout = DeadUs();
  for (std::map<AddrKey, FwdPeer>::iterator it = fwds.begin(); it != fwds.end(); ++it) {
    if (!it->second.authed || it->second.dead) {
      continue;
    }
    if (it->second.last_us == 0) continue;
    const std::uint64_t deadline = it->second.last_us + peer_timeout + 1;
    if (clock < deadline) {
      peer_at = std::min(peer_at, deadline);
      continue;
    }
    it->second.dead = true;
    for (std::map<picoquic_cnx_t*, HConn*>::iterator jt = conns.begin(); jt != conns.end(); ++jt) {
      SwitchAway(jt->second, &it->second);
    }
  }
}

void Hub::Impl::ReapFwd() {
  bool virt_changed = false;
  for (std::map<AddrKey, FwdPeer>::iterator it = fwds.begin(); it != fwds.end();) {
    if (primary != this || (it->second.last_us != 0 && clock <= it->second.last_us + kFwdIdleUs)) {
      ++it;
      continue;
    }
    const sockaddr_in from = it->second.from;
    const std::uint16_t hub_port = it->second.hub_port;
    fwds.erase(it++);
    virt_changed = true;
    for (std::size_t i = 0; i < virts.size();) {
      if (virts[i].hub_port == hub_port && virts[i].relay.sin_addr.s_addr == from.sin_addr.s_addr &&
          virts[i].relay.sin_port == from.sin_port) {
        virts.erase(virts.begin() + static_cast<std::ptrdiff_t>(i));
      } else {
        ++i;
      }
    }
  }
  for (std::size_t i = 0; i < virts.size();) {
    if (virts[i].last_us != 0 && clock <= virts[i].last_us + kFwdIdleUs) {
      ++i;
      continue;
    }
    virts.erase(virts.begin() + static_cast<std::ptrdiff_t>(i));
    virt_changed = true;
  }
  if (virt_changed) {
    RebuildVirtIndex();
  }
}

void Hub::Impl::FillTo(HPacket* packet, const LSock& ls, msghdr* mh) {
  std::memset(&packet->to, 0, sizeof(packet->to));
  packet->to.sin_family = AF_INET;
  packet->to.sin_port = ls.port_be;
  packet->to.sin_addr.s_addr = cfg.listen_be;
  if (mh == 0) {
    return;
  }
  for (cmsghdr* cm = CMSG_FIRSTHDR(mh); cm != 0; cm = CMSG_NXTHDR(mh, cm)) {
    if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO) {
      packet->to.sin_addr = reinterpret_cast<const in_pktinfo*>(CMSG_DATA(cm))->ipi_addr;
    }
  }
}

bool Hub::Impl::RecvBatch(const LSock& ls) {
#if defined(__linux__)
  mmsghdr msgs[kRecvMmsg];
  iovec iovs[kRecvMmsg];
  alignas(cmsghdr) char cbufs[kRecvMmsg][CMSG_SPACE(sizeof(in_pktinfo))];
  std::memset(msgs, 0, sizeof(msgs));
  for (int j = 0; j < kRecvMmsg; ++j) {
    rx_batch_pkts[j].socket = ls;
    iovs[j].iov_base = rx_batch_pkts[j].data;
    iovs[j].iov_len = sizeof(rx_batch_pkts[j].data);
    msgs[j].msg_hdr.msg_name = &rx_batch_pkts[j].from;
    msgs[j].msg_hdr.msg_namelen = sizeof(rx_batch_pkts[j].from);
    msgs[j].msg_hdr.msg_iov = &iovs[j];
    msgs[j].msg_hdr.msg_iovlen = 1;
    msgs[j].msg_hdr.msg_control = cbufs[j];
    msgs[j].msg_hdr.msg_controllen = sizeof(cbufs[j]);
  }
  int got = 0;
  for (int attempts = 0; got < kBurst && attempts < kBurst; ++attempts) {
    const int want = kRecvMmsg < (kBurst - got) ? kRecvMmsg : (kBurst - got);
    for (int j = 0; j < want; ++j) {
      rx_batch_pkts[j].socket = ls;
      msgs[j].msg_hdr.msg_namelen = sizeof(rx_batch_pkts[j].from);
      msgs[j].msg_hdr.msg_controllen = sizeof(cbufs[j]);
      msgs[j].msg_hdr.msg_flags = 0;
      msgs[j].msg_len = 0;
    }
    const int n = ::recvmmsg(ls.fd, msgs, static_cast<unsigned>(want), MSG_DONTWAIT, 0);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && got == 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
      rx_mmsg_off = true;
      return false;
    }
    if (n <= 0) {
      break;
    }
    got += n;
    Tick();
    for (int j = 0; j < n; ++j) {
      if ((msgs[j].msg_hdr.msg_flags & MSG_TRUNC) != 0 || msgs[j].msg_len == 0) {
        continue;
      }
      HPacket& packet = rx_batch_pkts[j];
      packet.size = static_cast<std::size_t>(msgs[j].msg_len);
      if (packet.size > sizeof(packet.data)) {
        continue;
      }
      FillTo(&packet, ls, &msgs[j].msg_hdr);
      Route(packet);
    }
    if (n < want) {
      break;
    }
  }
  return true;
#else
  (void)ls;
  rx_mmsg_off = true;
  return false;
#endif
}

void Hub::Impl::Recv(const LSock& ls) {
  const std::uint64_t r0 = mpq::NowNs();
  struct RxTime {
    HubProf* prof;
    std::uint64_t t0;
    ~RxTime() { prof->rx_ns += mpq::NowNs() - t0; }
  } rx_time = {&prof, r0};
  if (!rx_mmsg_off && RecvBatch(ls)) {
    return;
  }
  HPacket packet;
  packet.socket = ls;
  alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(in_pktinfo))];
  for (int k = 0; k < kBurst; ++k) {
    std::memset(&packet.from, 0, sizeof(packet.from));
    iovec iov = {packet.data, sizeof(packet.data)};
    msghdr mh = {};
    mh.msg_name = &packet.from;
    mh.msg_namelen = sizeof(packet.from);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    const ssize_t n = ::recvmsg(ls.fd, &mh, MSG_DONTWAIT);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return;
    if ((mh.msg_flags & MSG_TRUNC) != 0) continue;
    packet.size = static_cast<std::size_t>(n);
    FillTo(&packet, ls, &mh);
    Tick();
    Route(packet);
  }
}

bool Hub::Impl::SendPkt(const std::uint8_t* data, std::size_t n, const sockaddr_storage& to,
                        const sockaddr_storage& from) {
  const sockaddr_in* t = reinterpret_cast<const sockaddr_in*>(&to);
  if (t->sin_family == AF_INET && t->sin_addr.s_addr == VirtIp()) {
    return SendVirt(data, n, ntohs(t->sin_port));
  }
  const sockaddr_in* f = reinterpret_cast<const sockaddr_in*>(&from);
  int fd = socks.empty() ? -1 : socks[0].fd;
  if (socks.size() > 1) {
    if (tx_sock_fd >= 0 && tx_sock_port_be == f->sin_port) {
      fd = tx_sock_fd;
    } else {
      for (std::size_t i = 0; i < socks.size(); ++i) {
        if (socks[i].port_be == f->sin_port) {
          fd = socks[i].fd;
          break;
        }
      }
      tx_sock_fd = fd;
      tx_sock_port_be = f->sin_port;
    }
  }
  if (fd < 0) {
    return true;
  }
  ::sendto(fd, data, n, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&to), sizeof(sockaddr_in));
  return true;
}

namespace {

void LogAffinity(log::LogLine* line, const std::uint64_t* ids, int n) {
  *line << " aff=[";
  for (int i = 0; i < n; ++i) {
    *line << (i == 0 ? "" : ",") << ids[i];
  }
  *line << "]";
}

void LogPeer(log::LogLine* line, const sockaddr_in& peer) {
  char ip[INET_ADDRSTRLEN] = {};
  ::inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
  *line << ip << ":" << ntohs(peer.sin_port);
}

}  // namespace

void Hub::Impl::DebugPath(HConn* c, const picoquic_path_t* p) const {
  if (p == 0 || p->first_tuple == 0) {
    return;
  }
  const sockaddr_in& peer =
      *reinterpret_cast<const sockaddr_in*>(&p->first_tuple->peer_addr);
  const VirtPath* virt = peer.sin_addr.s_addr == VirtIp() ? VirtByPort(ntohs(peer.sin_port)) : 0;
  picoquic_path_quality_t q = {};
  picoquic_get_path_quality(c->cnx, p->unique_path_id, &q);
  std::uint64_t brutal_ack_pm = 0, brutal_target = 0;
  if (c->cnx->congestion_alg == mpq::BrutalAlgo()) {
    c->cnx->congestion_alg->alg_observe(const_cast<picoquic_path_t*>(p),
                                      &brutal_ack_pm, &brutal_target);
  }
  log::LogLine line(log::kDebug);
  line << "hy2m hub path conn=" << static_cast<const void*>(c)
       << " id=" << p->unique_path_id << " peer=";
  LogPeer(&line, virt == 0 ? peer : virt->relay);
  if (virt != 0) {
    line << " relay_listen=" << (virt->tag >> 16) << " group=";
    LogPeer(&line, virt->relay);
    line << "/" << virt->hub_port;
  } else {
    line << " group=direct";
  }
  line << " role=" << PathRole(c, p->unique_path_id)
       << " verified=" << p->first_tuple->challenge_verified
       << " backup=" << p->path_is_backup << " demoted=" << p->path_is_demoted
       << " cwnd_B=" << q.cwin << " inflight_B=" << q.bytes_in_transit
       << " pacing_Bps=" << q.pacing_rate << " rtt_us=" << q.rtt
       << " delivered_B=" << p->delivered << " lost_B=" << p->total_bytes_lost
       << " bw_est_Bps=" << p->bandwidth_estimate
       << " bw_path_limited=" << p->last_bw_estimate_path_limited
       << " sched_polled=" << p->polled << " sched_selected=" << p->selected
       << " pacing_blocked=" << p->paced << " cwnd_blocked=" << p->congested
       << " brutal_target_Bps=" << brutal_target << " brutal_ack_pm=" << brutal_ack_pm
       << " sent_pkts=" << q.sent << " lost_pkts=" << q.lost
       << " spurious_pkts=" << q.spurious_losses << " reorder_us=" << q.max_reorder_delay
       << " reorder_pkts=" << q.max_reorder_gap
       << " sent_B=" << q.bytes_sent << " recv_B=" << q.bytes_received;
  if (p->pacing.pcli_rate_cap != 0) line << " cap_Bps=" << p->pacing.pcli_rate_cap;
  if (c->cnx->pcli_mp.active) {
    line << " mp_suspect=" << p->pcli_suspect << " mp_gated=" << p->pcli_gated
         << " mp_suspect_n=" << p->pcli_suspect_count << " mp_copy_pkts=" << p->pcli_copy_pkts;
  }
}

void Hub::Impl::DebugConn(HConn* c) {
  if (!log::ShouldLog(log::kDebug) || c->cnx == 0 || clock < c->debug_us + 2000000) {
    return;
  }
  std::uint64_t bytes = 0;
  bool pending = c->dg_out.Size() != 0;
  for (int i = 0; i < c->cnx->nb_paths; ++i) {
    const picoquic_path_t* p = c->cnx->path[i];
    if (p != 0) {
      bytes += p->delivered + p->bytes_in_transit;
      pending = pending || p->bytes_in_transit != 0;
    }
  }
  for (std::map<std::int64_t, HTcp*>::const_iterator it = c->tcps.begin();
       it != c->tcps.end(); ++it) {
    pending = pending || TcpSendRoom(c, it->second) < kTcpReadAhead;
  }
  const bool active = bytes != c->debug_bytes || pending;
  c->debug_bytes = bytes;
  c->debug_us = clock;
  if (!active) {
    return;
  }
  if (adapt) {
    for (auto it = down_rates.begin(); it != down_rates.end(); ++it) {
      const auto& share = it->second;
      PCLI_LOG_DEBUG << "hy2m hub budget owner=" << worker_id << " ip=" << it->first
          << " target_Bps=" << share.budget->bps << " reserved_Bps="
          << share.budget->reserved.load(std::memory_order_relaxed)
          << " applied_Bps=" << share.bps << " staged_Bps=" << share.staged
          << " control_Bps=" << share.next_control_bps
          << " control_units=" << share.staged_control;
    }
  }
  PCLI_LOG_DEBUG << "hy2m hub send conn=" << static_cast<const void*>(c)
                 << " tcp=" << c->tcps.size() << " udp=" << c->udps.size()
                 << " flow_paths=" << c->flow_n << " dg_pending=" << c->dg_out.Size()
                 << " stripe_eat=" << c->cnx->pcli_eat_enabled
                 << " dg_sent=" << c->dg_out.sent() << " dg_dropped=" << c->dg_out.dropped()
                 << MpLine(c->cnx);
  for (std::map<std::int64_t, HTcp*>::const_iterator it = c->tcps.begin();
       it != c->tcps.end(); ++it) {
    const HTcp* t = it->second;
    const std::size_t room = TcpSendRoom(c, t);
    log::LogLine line(log::kDebug);
    line << "hy2m hub TCP conn=" << static_cast<const void*>(c) << " stream=" << t->stream
         << " pending_B=" << kTcpReadAhead - room << " backpressure=" << (room == 0)
         << " origin_pending_B=" << t->SockTxAvail() << " connecting=" << t->connecting;
    LogAffinity(&line, t->aff_id, t->aff_n);
  }
  for (std::map<std::uint32_t, HUdp*>::const_iterator it = c->udps.begin();
       it != c->udps.end(); ++it) {
    log::LogLine line(log::kDebug);
    line << "hy2m hub UDP conn=" << static_cast<const void*>(c) << " sid=" << it->first;
    LogAffinity(&line, it->second->aff_id, it->second->aff_n);
  }
  for (int i = 0; i < c->cnx->nb_paths; ++i) {
    DebugPath(c, c->cnx->path[i]);
  }
}

void Hub::Impl::Flush() {
  if (quic == 0 || socks.empty()) {
    return;
  }
  const std::uint64_t f0 = mpq::NowNs();
  for (int sent = 0; sent < kBurst; ++sent) {
    std::uint8_t* buf = tx_batch_buf[tx_batch_n < kBurst ? tx_batch_n : 0];
    std::size_t len = 0;
    sockaddr_storage to;
    sockaddr_storage from;
    from.ss_family = 0;
    int if_index = 0;
    picoquic_cnx_t* last = 0;
    if ((sent & 7) == 0) Tick();
    const int prc = picoquic_prepare_next_packet_ex(
        quic, clock, buf, PICOQUIC_MAX_PACKET_SIZE, &len, &to, &from, &if_index, 0, &last, 0);
    if (prc != 0 || len == 0) {
      break;
    }
    const sockaddr_in* t = reinterpret_cast<const sockaddr_in*>(&to);
    if (t->sin_family == AF_INET && t->sin_addr.s_addr == VirtIp()) {
      QueueVirt(buf, len, ntohs(t->sin_port));
    } else {
      FlushVirtBatch();
      SendPkt(buf, len, to, from);
    }
    ++prof.tx_pkts;
    prof.tx_bytes += len;
    if (last != 0) {
      HConn* c = static_cast<HConn*>(last->callback_ctx);
      if (c != 0 && c->cnx == last && !c->io_changed) {
        c->io_changed = true;
        changed.push_back(c);
      }
    }
  }
  FlushVirtBatch();
  while (!changed.empty()) {
    HConn* c = changed.back();
    changed.pop_back();
    c->io_changed = false;
    if (c->cnx != 0) ResumeTcp(c);
  }
  prof.tx_ns += mpq::NowNs() - f0;
}

void Hub::Impl::Reap() {
  std::vector<picoquic_cnx_t*> to_close;
  for (std::map<picoquic_cnx_t*, HConn*>::iterator it = conns.begin(); it != conns.end(); ++it) {
    HConn* c = it->second;
    ReapConn(c);
    if (!c->authed && clock > c->t_open + kAuthUs) {
      if (c->cnx != 0) {
        to_close.push_back(c->cnx);
      }
      c->dead = true;
      c->t_open = ~0ull / 2;
    } else if (c->close_at != 0 && clock >= c->close_at && c->cnx != 0) {
      to_close.push_back(c->cnx);
      c->dead = true;
      c->close_at = 0;
    }
  }
  for (std::size_t i = 0; i < to_close.size(); ++i) {
    picoquic_close(to_close[i], kCodeBadAuth);
  }
  for (std::size_t i = 0; i < graveyard.size(); ++i) {
    delete graveyard[i];
  }
  graveyard.clear();
  if (primary == this) ReapDead();
  ReapFwd();
  if (primary == this) PublishPeers();
  for (std::map<picoquic_cnx_t*, HConn*>::iterator it = conns.begin(); it != conns.end(); ++it) {
    if (it->second->authed && !it->second->dead) {
      OverloadDown(it->second);
      DebugConn(it->second);
    }
  }
}

void Hub::Impl::ForgetTcp(HTcp* t) {
  t->Cancel();
  if (t->in_tcp_blocked) {
    if (t->conn != 0) t->conn->tcp_blocked.erase(t);
    t->in_tcp_blocked = false;
  }
  if (t->watched_events != 0 || t->fd >= 0) {
    io.Unwatch(t->fd);
    interests.erase(t->fd);
    t->watched_events = 0;
  }
}

void Hub::Impl::WatchTcp(HConn* c, HTcp* t) {
  if (t->fd < 0 || c->cnx == 0) return;
  short events = 0;
  const bool tx_pending = t->is_udp ? UdpFramePending(t->SockTxData(), t->SockTxAvail())
                                    : !t->SockTxEmpty();
  if (t->connecting || tx_pending) events = POLLOUT;
  if (!t->connecting && !t->fin_local) {
    const bool blocked = t->in_tcp_blocked;
    const std::size_t min_room = t->is_udp ? kUdpStreamFrame : (blocked ? kTcpResumeRoom : 1u);
    if (TcpSendRoom(c, t) >= min_room) {
      events = static_cast<short>(events | POLLIN);
      if (blocked) {
        c->tcp_blocked.erase(t);
        t->in_tcp_blocked = false;
      }
    } else if (!blocked) {
      c->tcp_blocked.insert(t);
      t->in_tcp_blocked = true;
    }
  }
  if (events == t->watched_events) return;
  if (events == 0) {
    io.Unwatch(t->fd);
    interests.erase(t->fd);
    t->watched_events = 0;
  } else if (io.Watch(t->fd, events, TcpReady, t)) {
    interests[t->fd] = events;
    t->watched_events = events;
  } else {
    t->watched_events = 0;
    OnReset(c, t->stream);
  }
}

void Hub::Impl::ResumeTcp(HConn* c) {
  for (std::set<HTcp*>::iterator it = c->tcp_blocked.begin(); it != c->tcp_blocked.end();) {
    HTcp* t = *it++;
    const std::size_t min_room = t->is_udp ? kUdpStreamFrame : kTcpResumeRoom;
    if (TcpSendRoom(c, t) >= min_room) {
      PumpTcp(c, t);
      WatchTcp(c, t);
    }
  }
}

void Hub::Impl::WatchUdp(HConn*, HUdp* u) {
  const short events = static_cast<short>(POLLIN | (u->sock_tx.Empty() ? 0 : POLLOUT));
  if (io.Watch(u->fd, events, UdpReady, u)) interests[u->fd] = events;
}

void Hub::Impl::FlushUdp(HUdp* u) {
  for (int k = 0; k < kBurst && !u->sock_tx.Empty(); ++k) {
    const ssize_t n = ::send(u->fd, u->sock_tx.Front(), u->sock_tx.FrontSize(),
                             MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    u->sock_tx.Pop();
  }
}

void Hub::Impl::TcpReady(void* ctx, short) {
  HTcp* t = static_cast<HTcp*>(ctx);
  HConn* c = t->conn;
  Impl* s = c->hub;
  ProfScope scope(&s->prof);
  s->Tick();
  s->PumpTcp(c, t);
  s->WatchTcp(c, t);
  s->AfterIo();
}

void Hub::Impl::UdpReady(void* ctx, short) {
  HUdp* u = static_cast<HUdp*>(ctx);
  Impl* s = u->conn->hub;
  ProfScope scope(&s->prof);
  s->Tick();
  s->FlushUdp(u);
  s->WatchUdp(u->conn, u);
  s->PumpUdp(u->conn, u);
  s->AfterIo();
}

void Hub::Impl::ListenerReady(void* ctx, short) {
  LSock* ls = static_cast<LSock*>(ctx);
  Impl* s = ls->hub;
  ProfScope scope(&s->prof);
  s->Recv(*ls);
  s->AfterIo();
}

void Hub::Impl::TimerReady(void* ctx, short) {
  Impl* s = static_cast<Impl*>(ctx);
  ProfScope scope(&s->prof);
  s->Tick();
  if (s->timer_due_us != 0 && s->clock > s->timer_due_us) {
    const std::uint64_t late = s->clock - s->timer_due_us;
    ++s->prof.late_n;
    s->prof.late_us_sum += late;
    s->prof.late_us_max = std::max(s->prof.late_us_max, late);
  }
  s->timer_due_us = 0;
  s->AfterIo();
}

void Hub::Impl::Schedule() {
  Tick();
  std::uint64_t deadline = primary == this ? std::min(house_at, peer_at) : house_at;
  if (!down_rates.empty()) deadline = std::min(deadline, down_at);
  const std::uint64_t until = deadline > clock ? deadline - clock : 0;
  const std::int64_t delay = picoquic_get_next_wake_delay(quic, clock, until);
  const std::uint64_t wait = delay > 0 ? static_cast<std::uint64_t>(delay) : 0;
  if (timer_due_us == 0 || clock + wait < timer_due_us) {
    timer_due_us = clock + wait;
  }
  io.Timer(wait, TimerReady, this);
}

void Hub::Impl::LogProf(bool final_line) {
  if (!final_line && (!log::ShouldLog(log::kDebug) || clock < prof_log_at)) {
    return;
  }
  prof_log_at = clock + 10000000;
  const HubProf& a = prof;
  const HubProf& b = final_line ? HubProf() : prof_last;
  const std::uint64_t rx = a.rx_pkts - b.rx_pkts;
  const std::uint64_t tx = a.tx_pkts - b.tx_pkts;
  const std::uint64_t late = a.late_n - b.late_n;
  log::LogLine line(final_line ? log::kInfo : log::kDebug);
  line << "hy2m hub prof owner=" << worker_id << (final_line ? " total" : " last10s")
       << " busy_ms=" << (a.busy_ns - b.busy_ns) / 1000000
       << " callbacks=" << a.callbacks - b.callbacks
       << " rx_pkts=" << rx << " rx_ns_per_pkt=" << (rx == 0 ? 0 : (a.rx_ns - b.rx_ns) / rx)
       << " tx_pkts=" << tx << " tx_ns_per_pkt=" << (tx == 0 ? 0 : (a.tx_ns - b.tx_ns) / tx)
       << " tx_B=" << a.tx_bytes - b.tx_bytes << " timer_late_n=" << late
       << " timer_late_avg_us=" << (late == 0 ? 0 : (a.late_us_sum - b.late_us_sum) / late)
       << " timer_late_max_us=" << a.late_us_max;
  prof_last = prof;
  // 区间最大值：打印后清零，下一区间重新取。
  prof.late_us_max = 0;
}

void Hub::Impl::AfterIo() {
  // HoldAssign 等配置可在 Start 前调用，此时没有可推进的 QUIC 引擎。
  if (quic == 0) {
    return;
  }
  Tick();
  while (!changed.empty()) {
    HConn* c = changed.back();
    changed.pop_back();
    c->io_changed = false;
    if (c->cnx == 0) continue;
    if (c->aff_dirty) {
      c->aff_dirty = false;
      PinAll(c);
    }
    ResumeTcp(c);
  }
  if (clock >= house_at) {
    house_at = clock + 1000000;
    Reap();
  } else if (primary == this && (clock >= peer_at || peer_timeout != DeadUs())) {
    ReapDead();
    PublishPeers();
  }
  RefreshDown();
  // PCLI PATCH（mpquic-opt 第 2/5 项）：各自 200ms 节流；两个功能都关时只是一次判空。
  if (cfg.mp.quality || !cfg.relay_down_caps.empty()) {
    for (std::map<picoquic_cnx_t*, HConn*>::iterator it = conns.begin(); it != conns.end(); ++it) {
      if (!it->second->authed || it->second->dead) continue;
      QualityConn(it->second);
      CapConn(it->second);
    }
  }
  Flush();
  LogProf(false);
  Schedule();
}

bool Hub::Impl::StartIo() {
  changed.reserve(kMaxActive);
  if (primary == this) {
    for (std::size_t i = 0; i < socks.size(); ++i) {
      socks[i].hub = this;
      if (!io.Watch(socks[i].fd, POLLIN, ListenerReady, &socks[i])) return false;
      interests[socks[i].fd] = POLLIN;
    }
  } else {
    if (!io.Watch(mailbox->fd, POLLIN, MailReady, this)) return false;
    interests[mailbox->fd] = POLLIN;
  }
  house_at = clock + 1000000;
  down_at = clock;
  Schedule();
  return true;
}

void Hub::Impl::Ingest(const HPacket& packet) {
  Tick();
  ++rx_packets;
  ++prof.rx_pkts;
  rx_bytes += packet.size;
  if (OnFwd(packet.socket, packet.from, packet.to, packet.data, packet.size)) return;
  if (ExplicitRoles(cfg)) return;
  picoquic_cnx_t* first = 0;
  picoquic_incoming_packet_ex(quic, const_cast<std::uint8_t*>(packet.data), packet.size,
      reinterpret_cast<sockaddr*>(const_cast<sockaddr_in*>(&packet.from)),
      reinterpret_cast<sockaddr*>(const_cast<sockaddr_in*>(&packet.to)), 0, 0, &first, clock);
  if (first != 0) {
    HConn* c = static_cast<HConn*>(first->callback_ctx);
    if (c != 0 && c->cnx == first) ResumeTcp(c);
  }
}

unsigned Hub::Impl::Owner(const std::uint8_t* data, std::size_t size) const {
  // 协商后的合法 QUIC 包可 grease 固定位；这里只解析 CID，协议校验交给 owner。
  if (size < 2) return worker_count;
  const std::uint8_t* cid = data + 1;
  std::size_t length = 8;
  if ((data[0] & 0x80) != 0) {
    if (size < 7) return worker_count;
    length = data[5];
    if (length == 0 || length > 20 || size < 7 + length ||
        data[6 + length] > 20 || size < 7 + length + data[6 + length])
      return worker_count;
    cid = data + 6;
  } else if (size < 1 + length) {
    return worker_count;
  }
  return HubCidHash(cid, length) % worker_count;
}

void Hub::Impl::Route(const HPacket& packet) {
  if (worker_count == 1) {
    Ingest(packet);
    return;
  }
  const std::uint8_t* payload = packet.data;
  std::size_t length = packet.size;
  std::map<AddrKey, FwdPeer>::iterator it = fwds.end();
  if (packet.data[0] == kFwdData || packet.data[0] == kFwdKeep ||
      packet.data[0] == kFwdUnbound)
    it = fwds.find(MakeKey(packet.from, packet.socket.port));
  if (it != fwds.end() && it->second.authed) {
    std::uint8_t type = 0;
    std::uint32_t tag = 0;
    if (packet.data[0] == kFwdUnbound) {
      std::uint16_t listen = 0;
      std::uint32_t peer_ip = 0;
      std::uint16_t peer_port = 0;
      if (TakeFwdUnbound(packet.data, packet.size, &listen, &peer_ip, &peer_port, &payload,
                         &length) != 1) {
        return;
      }
      (void)listen;
      (void)peer_ip;
      (void)peer_port;
      type = kFwdUnbound;
    } else if (TakeFwdFrame(packet.data, packet.size, &type, &tag, &payload, &length) != 1) {
      return;
    }
    const bool dead = it->second.dead;
    it->second.last_us = clock;
    it->second.dead = false;
    if (dead) {
      peer_at = std::min(peer_at, clock + DeadUs() + 1);
      KickAssign();
      PublishPeers();
    }
    if (type == kFwdKeep) return;
    if (type != kFwdUnbound) {
      it->second.traffic.Add(worker_id, length);
    }
  } else if (OnHello(packet.socket, packet.from, packet.data, packet.size)) {
    PublishPeers();
    return;
  } else if (ExplicitRoles(cfg)) {
    return;
  }
  const unsigned owner = Owner(payload, length);
  if (owner == 0) {
    Ingest(packet);
  } else if (owner < worker_count) {
    workers[owner - 1]->Enqueue(packet);
  }
}

bool Hub::Impl::Enqueue(const HPacket& packet) {
  HMailbox& box = *mailbox;
  const unsigned h = box.head.load(std::memory_order_relaxed);
  const unsigned t = box.tail.load(std::memory_order_acquire);
  if (h - t >= HMailbox::kCap) {
    box.dropped.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  HPacket& dst = box.packets[h & (HMailbox::kCap - 1u)];
  dst.socket = packet.socket;
  dst.from = packet.from;
  dst.to = packet.to;
  dst.size = packet.size;
  std::memcpy(dst.data, packet.data, packet.size);
  box.head.store(h + 1u, std::memory_order_seq_cst);
  if (h == box.tail.load(std::memory_order_seq_cst)) {
    const std::uint64_t one = 1;
    const ssize_t ignored = ::write(box.fd, &one, sizeof(one));
    (void)ignored;
  }
  return true;
}

void Hub::Impl::MailReady(void* ctx, short) {
  Impl* s = static_cast<Impl*>(ctx);
  ProfScope scope(&s->prof);
  const std::uint64_t r0 = mpq::NowNs();
  std::uint64_t value;
  const ssize_t ignored = ::read(s->mailbox->fd, &value, sizeof(value));
  (void)ignored;
  s->Tick();
  s->ApplyPeers();
  HMailbox& box = *s->mailbox;
  unsigned t = box.tail.load(std::memory_order_relaxed);
  const unsigned h = box.head.load(std::memory_order_acquire);
  unsigned drained = 0;
  for (int k = 0; k < 128 && t != h; ++k) {
    const HPacket& packet = box.packets[t & (HMailbox::kCap - 1u)];
    s->Ingest(packet);
    ++t;
    ++drained;
  }
  if (drained > 0) {
    box.tail.store(t, std::memory_order_seq_cst);
  }
  s->prof.rx_ns += mpq::NowNs() - r0;
  bool more = (t != box.head.load(std::memory_order_seq_cst));
  if (!more) {
    std::lock_guard<std::mutex> lock(box.mutex);
    more = box.peers_dirty;
  }
  if (more) {
    const std::uint64_t one = 1;
    const ssize_t written = ::write(box.fd, &one, sizeof(one));
    (void)written;
  }
  s->AfterIo();
}

void Hub::Impl::PublishPeers() {
  if (workers.empty()) return;
  for (std::size_t w = 0; w < workers.size(); ++w) {
    HMailbox& box = *workers[w]->mailbox;
    {
      std::lock_guard<std::mutex> lock(box.mutex);
      box.peer_count = 0;
      for (std::map<AddrKey, FwdPeer>::const_iterator it = fwds.begin(); it != fwds.end(); ++it) {
        if (!it->second.authed || box.peer_count == kMaxFwd) continue;
        HPeerState& state = box.peers[box.peer_count++];
        state.from = it->second.from;
        state.public_be = it->second.public_be;
        state.hub_port = it->second.hub_port;
        state.dead = it->second.dead;
        state.last_us = it->second.last_us;
        state.traffic = it->second.traffic;
        state.count = static_cast<int>(it->second.listen_ports.size());
        state.count = std::min(state.count, kMaxListen);
        for (int i = 0; i < state.count; ++i) state.ports[i] = it->second.listen_ports[i];
        state.pub_count = static_cast<int>(it->second.pubs.size());
        state.pub_count = std::min(state.pub_count, kMaxListen);
        for (int i = 0; i < state.pub_count; ++i) state.pubs[i] = it->second.pubs[i];
      }
      box.peers_dirty = true;
    }
    const std::uint64_t one = 1;
    const ssize_t ignored = ::write(box.fd, &one, sizeof(one));
    (void)ignored;
  }
}

void Hub::Impl::ApplyPeers() {
  HPeerState states[kMaxFwd];
  int count = 0;
  {
    std::lock_guard<std::mutex> lock(mailbox->mutex);
    if (!mailbox->peers_dirty) return;
    count = mailbox->peer_count;
    std::copy(mailbox->peers, mailbox->peers + count, states);
    mailbox->peers_dirty = false;
  }
  std::set<AddrKey> live;
  bool assign = false;
  for (int i = 0; i < count; ++i) {
    const HPeerState& state = states[i];
    const AddrKey key = MakeKey(state.from, state.hub_port);
    live.insert(key);
    std::vector<std::uint16_t> ports(state.ports, state.ports + state.count);
    std::vector<PubRange> pubs(state.pubs, state.pubs + state.pub_count);
    RetirePeer(key, state.from, ports, 0);
    const bool fresh = fwds.find(key) == fwds.end();
    FwdPeer& peer = fwds[key];
    const bool was_dead = peer.dead;
    const bool ports_changed = peer.listen_ports != ports || peer.pubs != pubs;
    peer.from = state.from;
    peer.public_be = state.public_be;
    peer.hub_port = state.hub_port;
    peer.authed = true;
    peer.dead = state.dead;
    peer.last_us = state.last_us;
    peer.traffic = state.traffic;
    peer.listen_ports.swap(ports);
    peer.pubs.swap(pubs);
    assign = assign || fresh || ports_changed || (was_dead && !peer.dead);
    if (peer.dead && !was_dead) {
      for (std::map<picoquic_cnx_t*, HConn*>::iterator it = conns.begin(); it != conns.end(); ++it)
        SwitchAway(it->second, &peer);
    }
  }
  for (std::map<AddrKey, FwdPeer>::iterator it = fwds.begin(); it != fwds.end();) {
    if (live.find(it->first) != live.end()) {
      ++it;
      continue;
    }
    FwdPeer& missing = it->second;
    missing.dead = true;
    for (std::map<picoquic_cnx_t*, HConn*>::iterator c = conns.begin(); c != conns.end(); ++c) {
      const bool switched = SwitchAway(c->second, &missing);
      if (switched) assign = true;
    }
    for (std::size_t i = 0; i < virts.size();) {
      const VirtPath& v = virts[i];
      if (v.hub_port == missing.hub_port &&
          v.relay.sin_addr.s_addr == missing.from.sin_addr.s_addr &&
          v.relay.sin_port == missing.from.sin_port)
        virts.erase(virts.begin() + static_cast<std::ptrdiff_t>(i));
      else
        ++i;
    }
    fwds.erase(it++);
  }
  RebuildVirtIndex();
  if (assign) KickAssign();
}

void Hub::Impl::RunWorker() {
  try {
    PCLI_LOG_INFO << "hy2m hub worker=" << worker_id << " start";
    io.Run(false);
    const std::uint64_t dropped = mailbox->dropped.load(std::memory_order_relaxed);
    PCLI_LOG_INFO << "hy2m hub worker=" << worker_id << " exit accepted=" << accepted
        << " rx_packets=" << rx_packets << " rx_bytes=" << rx_bytes
        << " mailbox_dropped=" << dropped;
    LogProf(true);
  } catch (...) {
    primary->runtime_failed.store(true, std::memory_order_release);
    // 不取 runtime_mutex：启动失败时主线程可能持锁等待本线程退出。
    // 主 owner 退出 Run 后负责停止并 join 所有其它 owner。
    primary->io.Stop();
  }
}

bool Hub::Run(int count) {
  Impl* s = impl_;
  {
    std::lock_guard<std::mutex> lock(s->runtime_mutex);
    if (count < 1 || count > 16 || s->quic == 0 || s->running || s->stopping) return false;
    if (count > 1 && !s->conns.empty()) return false;
    s->worker_count = static_cast<unsigned>(count);
    if (count > 1) {
      for (std::map<AddrKey, FwdPeer>::iterator it = s->fwds.begin(); it != s->fwds.end(); ++it)
        it->second.traffic.Shard();
    }
    for (int i = 1; i < count; ++i) {
      std::unique_ptr<Impl> worker(new Impl());
      worker->primary = s;
      worker->worker_id = static_cast<unsigned>(i);
      worker->worker_count = static_cast<unsigned>(count);
      worker->cfg = s->cfg;
      worker->adapt = s->adapt;
      worker->adapt_ips = s->adapt_ips;
      for (std::map<std::uint32_t, HDownShare>::const_iterator it = s->down_rates.begin();
           it != s->down_rates.end(); ++it)
        worker->down_rates[it->first].budget = it->second.budget;
      worker->hold_assign = s->hold_assign;
      worker->socks = s->socks;
      worker->listen_port = s->listen_port;
      worker->mailbox.reset(new HMailbox());
      worker->mailbox->fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
      worker->Tick();
      if (worker->mailbox->fd < 0 || !worker->InitQuic() || !worker->StartIo()) {
        s->workers.clear();
        s->worker_count = 1;
        return false;
      }
      s->workers.push_back(std::move(worker));
    }
    s->PublishPeers();
    s->running = true;
    try {
      s->threads.reserve(s->workers.size());
      for (std::size_t i = 0; i < s->workers.size(); ++i)
        s->threads.push_back(std::thread(&Impl::RunWorker, s->workers[i].get()));
    } catch (...) {
      s->io.Stop();
      for (std::size_t i = 0; i < s->workers.size(); ++i) s->workers[i]->io.Stop();
      for (std::size_t i = 0; i < s->threads.size(); ++i) s->threads[i].join();
      s->threads.clear();
      s->running = false;
      s->stopping = true;
      s->runtime_done.notify_all();
      return false;
    }
  }
  try {
    PCLI_LOG_INFO << "hy2m hub worker=0 start workers=" << count;
    s->io.Run(true);
  } catch (...) {
    s->runtime_failed.store(true, std::memory_order_release);
  }
  Stop();
  for (std::size_t i = 0; i < s->threads.size(); ++i) s->threads[i].join();
  try {
    PCLI_LOG_INFO << "hy2m hub worker=0 exit accepted=" << s->accepted
        << " rx_packets=" << s->rx_packets << " rx_bytes=" << s->rx_bytes;
  } catch (...) {
    s->runtime_failed.store(true, std::memory_order_release);
  }
  const bool success = !s->runtime_failed.load(std::memory_order_acquire);
  {
    std::lock_guard<std::mutex> lock(s->runtime_mutex);
    s->threads.clear();
    s->running = false;
    s->runtime_done.notify_all();
  }
  return success;
}

void Hub::Stop() {
  Impl* s = impl_;
  std::lock_guard<std::mutex> lock(s->runtime_mutex);
  s->stopping = true;
  if (s->adapt) s->adapt->Stop();
  s->io.Stop();
  for (std::size_t i = 0; i < s->workers.size(); ++i) s->workers[i]->io.Stop();
}

Hub::Hub() : impl_(new Hub::Impl()) {}

Hub::Impl::~Impl() {
  if (tx_gso_on || tx_gso_submitted != 0) {
    PCLI_LOG_INFO << "hy2m hub gso owner=" << worker_id
                  << " submitted=" << tx_gso_submitted
                  << " success=" << tx_gso_success
                  << " segments=" << tx_gso_segments
                  << " failed=" << tx_gso_failed;
  }
  if (adapt) adapt->Publish(worker_id, std::shared_ptr<const AdaptController::Samples>());
  workers.clear();
  adapt.reset();
  for (std::map<std::uint32_t, HDownShare>::iterator it = down_rates.begin();
       it != down_rates.end(); ++it) {
    it->second.budget->units.fetch_sub(it->second.published, std::memory_order_relaxed);
    it->second.budget->controls.fetch_sub(it->second.published_control, std::memory_order_relaxed);
    it->second.budget->reserved.fetch_sub(it->second.bps, std::memory_order_relaxed);
  }
  if (quic != 0) {
    Tick();
    picoquic_free(quic);
    quic = 0;
  }
  for (std::map<picoquic_cnx_t*, HConn*>::iterator it = conns.begin(); it != conns.end(); ++it)
    delete it->second;
  for (std::size_t i = 0; i < graveyard.size(); ++i) delete graveyard[i];
  if (mailbox && mailbox->fd >= 0) {
    io.Unwatch(mailbox->fd);
    ::close(mailbox->fd);
  }
  if (primary == this) {
    for (std::size_t i = 0; i < socks.size(); ++i) {
      io.Unwatch(socks[i].fd);
      ::close(socks[i].fd);
    }
  }
}

Hub::~Hub() {
  Stop();
  std::unique_lock<std::mutex> lock(impl_->runtime_mutex);
  impl_->runtime_done.wait(lock, [this]() { return !impl_->running; });
  lock.unlock();
  delete impl_;
}

bool Hub::Start(const HubCfg& cfg) {
  Hub::Impl* s = impl_;
  if (cfg.cert_file.empty() || cfg.key_file.empty() || cfg.token.empty()) {
    return false;
  }
  if (cfg.relay_up.empty() != cfg.relay_down.empty() ||
      (!cfg.stripe_scheduler.empty() && cfg.stripe_scheduler != "legacy" &&
       cfg.stripe_scheduler != "eat") ||
      !ValidDownRates(cfg) || !ValidRelayAdvertise(cfg)) {
    return false;
  }
  rlimit rl;
  if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 65535u) {
    rlimit want = rl;
    if (want.rlim_max != RLIM_INFINITY && want.rlim_max < 65535u) {
      want.rlim_max = 65535u;
      want.rlim_cur = 65535u;
      ::setrlimit(RLIMIT_NOFILE, &want);
    }
    if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 65535u) {
      want = rl;
      want.rlim_cur = (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 65535u) ? 65535u : rl.rlim_max;
      ::setrlimit(RLIMIT_NOFILE, &want);
    }
  }
  s->cfg = cfg;
  for (std::size_t i = 0; i < cfg.relay_down_rates.size(); ++i) {
    const RelayDownRate& rate = cfg.relay_down_rates[i];
    s->down_rates[rate.ip_be].budget.reset(new HDownBudget(rate.bps));
  }
  if (!cfg.relay_down_rates.empty()) {
    // 上行专用登记仍要回 TLS/派表/ACK。使用独立的源身份控制预算，
    // 不借用任何下行节点份额；DownPath 的角色检查禁止其承载下行正文。
    // 与节点控制池相同，64KiB/s 目标至多预留一半（32KiB/s），
    // 所有路径、会话和 worker 共同分配，不给直连/未知源发放信用。
    for (std::size_t i = 0; i < cfg.relay_up.size(); ++i) {
      if (s->down_rates.find(cfg.relay_up[i]) == s->down_rates.end()) {
        s->down_rates[cfg.relay_up[i]].budget.reset(new HDownBudget(kDownControlBps));
      }
    }
  }
  if (cfg.relay_adapt) {
    alloc::Row caps{};
    for (std::size_t i = 0; i < cfg.relay_down_rates.size(); ++i) {
      const std::uint32_t ip = cfg.relay_down_rates[i].ip_be;
      if (std::find(s->adapt_ips.begin(), s->adapt_ips.end(), ip) != s->adapt_ips.end()) continue;
      if (s->adapt_ips.size() == alloc::kGroups) return false;
      const std::uint64_t bps = s->down_rates[ip].budget->bps;
      // 固定留出控制和有界恢复探测池；未用的池不作为数据份额再许出。
      caps[s->adapt_ips.size()] =
          bps - std::min(kDownControlBps, std::max<std::uint64_t>(1, bps / 2));
      s->adapt_ips.push_back(ip);
    }
    try { s->adapt.reset(new AdaptController(caps, static_cast<int>(s->adapt_ips.size()))); }
    catch (...) { return false; }
  }
  s->Tick();
  if (!s->Listen()) {
    return false;
  }
  return s->InitQuic() && s->StartIo();
}

void HubCid(picoquic_quic_t*, picoquic_connection_id_t local,
            picoquic_connection_id_t, void* ctx, picoquic_connection_id_t* result) {
  Hub::Impl* s = static_cast<Hub::Impl*>(ctx);
  *result = local;
  // Hash encodes the owner in every CID, including rotation and multipath CIDs.
  // Route all DCIDs identically, even when a later Initial uses our server CID.
  while (HubCidHash(result->id, result->id_len) % s->worker_count != s->worker_id) {
    for (int i = result->id_len - 1; i >= 0; --i) {
      if (++result->id[i] != 0) break;
    }
  }
}

bool Hub::Impl::InitQuic() {
  Impl* s = this;
  mpq::QuicOpt& opt = s->quic_opt;
  opt.server = true;
  opt.cert_file = cfg.cert_file;
  opt.key_file = cfg.key_file;
  opt.paths = kMaxPaths;
  opt.clock = &s->clock;
  opt.cc = cfg.cc.empty() ? "bbr" : cfg.cc;
  if (opt.cc == "brutal" && (cfg.tx_bps > 0 || !down_rates.empty())) {
    char buf[32];
    const std::uint64_t rate = down_rates.empty() ? cfg.tx_bps : 0;
    std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(rate));
    opt.cc_opt = buf;
  }
  opt.cb = AcceptCb;
  opt.cb_ctx = s;
  opt.alpn = AlpnOrDefault(cfg.alpn);
  // Hub 不知道中继是否混淆，统一给 5 字节转发头 / 8 字节盐预留较大开销。
  opt.wire_extra = static_cast<int>(mpq::kObfsSalt);
  s->quic = mpq::NewQuic(opt);
  if (s->quic == 0) {
    return false;
  }
  picoquic_set_default_priority(s->quic, kPrioData);
  picoquic_set_default_datagram_priority(s->quic, kPrioData);
  picoquic_set_default_tp_value(s->quic, picoquic_tp_initial_max_stream_data_bidi_remote, kPathWindow);
  picoquic_set_max_data_control(s->quic, PathWindowBudget(kMaxActive));
  s->recv_budget_ = PathWindowBudget(kMaxActive);
  if (picoquic_set_default_connection_id_length(quic, 8) != 0) return false;
  quic->cnx_id_callback_fn = HubCid;
  quic->cnx_id_callback_ctx = this;
  return true;
}

void Hub::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (pfds == 0) return;
  for (std::map<int, short>::const_iterator it = impl_->interests.begin();
       it != impl_->interests.end(); ++it) {
    net::PollFd p = {};
    p.fd = it->first;
    p.events = it->second;
    pfds->push_back(p);
  }
}

void Hub::Drive(const std::vector<net::PollFd>*) {
  impl_->io.Poll();
}

int Hub::WaitMs() const {
  Hub::Impl* s = impl_;
  if (s->quic == 0) {
    return 50;
  }
  const std::uint64_t now = mpq::NowUs() > s->clock ? mpq::NowUs() : s->clock;
  std::uint64_t deadline = std::min(s->house_at, s->peer_at);
  if (!s->down_rates.empty()) deadline = std::min(deadline, s->down_at);
  const std::uint64_t house = deadline > now ? deadline - now : 0;
  const std::int64_t us = picoquic_get_next_wake_delay(s->quic, now, house);
  if (us <= 0) {
    return 0;
  }
  const int ms = static_cast<int>((us + 999) / 1000);
  return ms > 1000 ? 1000 : ms;
}

std::uint16_t Hub::ListenPort() const { return impl_->listen_port; }

std::vector<std::uint16_t> Hub::ListenPorts() const { return impl_->cfg.ports; }

int Hub::ConnCount() const { return static_cast<int>(impl_->conns.size()); }

bool Hub::SwitchDown() {
  bool any = false;
  Hub::Impl* s = impl_;
  for (std::map<picoquic_cnx_t*, HConn*>::iterator it = s->conns.begin(); it != s->conns.end();
       ++it) {
    if (s->SwitchDown(it->second)) {
      any = true;
    }
  }
  s->AfterIo();
  return any;
}

void Hub::HoldAssign(bool hold) {
  Hub::Impl* s = impl_;
  s->hold_assign = hold;
  if (!hold) {
    s->KickAssign();
  }
  s->AfterIo();
}

int Hub::FwdAlive() const {
  int n = 0;
  const Hub::Impl* s = impl_;
  for (std::map<AddrKey, FwdPeer>::const_iterator it = s->fwds.begin(); it != s->fwds.end(); ++it) {
    if (it->second.authed && !it->second.dead) {
      ++n;
    }
  }
  return n;
}

int Hub::FwdDead() const {
  int n = 0;
  const Hub::Impl* s = impl_;
  for (std::map<AddrKey, FwdPeer>::const_iterator it = s->fwds.begin(); it != s->fwds.end(); ++it) {
    if (it->second.dead) {
      ++n;
    }
  }
  return n;
}

std::string Hub::FwdDebug() const {
  const Hub::Impl* s = impl_;
  std::string o;
  for (std::map<AddrKey, FwdPeer>::const_iterator it = s->fwds.begin(); it != s->fwds.end(); ++it) {
    o += it->second.dead ? "D" : "A";
    for (std::size_t i = 0; i < it->second.listen_ports.size(); ++i) {
      char b[16];
      std::snprintf(b, sizeof(b), ":%u", static_cast<unsigned>(it->second.listen_ports[i]));
      o += b;
    }
    o += ';';
  }
  o += "asg=";
  if (!s->conns.empty()) {
    const std::vector<PathHop>& hops = s->conns.begin()->second->assigned;
    for (std::size_t i = 0; i < hops.size(); ++i) {
      char b[24];
      std::snprintf(b, sizeof(b), "%u/%u,", static_cast<unsigned>(hops[i].port),
                    static_cast<unsigned>(hops[i].role));
      o += b;
    }
  }
  return o;
}

std::uint16_t Hub::AssignedDownPort() const {
  const Hub::Impl* s = impl_;
  if (s->conns.empty()) {
    return 0;
  }
  const std::vector<PathHop>& hops = s->conns.begin()->second->assigned;
  for (std::size_t i = 0; i < hops.size(); ++i) {
    if ((hops[i].role & kRoleDown) != 0) {
      return hops[i].port;
    }
  }
  return 0;
}

bool Hub::AgeListen(std::uint16_t port) {
  Hub::Impl* s = impl_;
  s->Tick();
  for (std::map<AddrKey, FwdPeer>::iterator it = s->fwds.begin(); it != s->fwds.end(); ++it) {
    for (std::size_t i = 0; i < it->second.listen_ports.size(); ++i) {
      if (it->second.listen_ports[i] != port) {
        continue;
      }
      if (s->clock > DeadUs() + 1) {
        it->second.last_us = s->clock - DeadUs() - 1;
      } else {
        it->second.last_us = 1;
      }
      s->house_at = s->clock;
      s->AfterIo();
      return true;
    }
  }
  return false;
}

}  // namespace hy2m
}  // namespace pcli

#endif
