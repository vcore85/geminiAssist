#include "pcli/net/tcpmesh.hpp"

#include "net/tcpmesh_engine.hpp"
#include "net/tcpmesh_wire.hpp"
#include "pcli/log.hpp"
#include "pcli/net/reality.hpp"
#include "pcli/net/socket.hpp"
#include "pcli/outbound/registry.hpp"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/rand.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcli {
namespace tcpmesh {

namespace {

const outbound::AutoReg kTcpMeshReg("tcpmesh");

const std::uint64_t kBindTimeoutUs = 10000000ull;
const std::uint64_t kReconnectMinUs = 200000ull;
const std::uint64_t kReconnectMaxUs = 5000000ull;
const std::uint64_t kStableSubflowUs = 1000000ull;
const std::uint64_t kOpenTimeoutUs = 15000000ull;
const std::uint64_t kLazyScaleMinUs = 50000ull;
const std::uint64_t kLazyScaleMaxUs = 300000ull;
const std::uint64_t kIdleShrinkMinUs = 90000000ull;
const std::uint64_t kIdleShrinkMaxUs = 180000000ull;
const std::uint64_t kRotateBytesMin = (1ull << 30);
const std::uint64_t kRotateBytesMax = (4ull << 30);
const std::uint64_t kRotateRetryBackoffUs = 1000000ull;
const std::uint32_t kStreamIdRetireThreshold = 0x7FFFF800u;
const std::uint8_t kDrainRotate = 1u;
const std::uint8_t kDrainIdle = 2u;
const std::size_t kTxBackpressureBytes = 131072u;
const std::size_t kMaxUdpEarlyQueue = 32u;
const std::size_t kMaxUdpRxQueue = 256u;
const int kMaxFramesPerPoll = 256;
const int kMaxSubflowsPerDir = 16;

enum ClientSubflowState : std::uint8_t {
  kSfConnecting = 0,
  kSfHandshaking = 1,
  kSfBindSent = 2,
  kSfActive = 3,
  kSfDraining = 4,
  kSfClosed = 5
};

std::uint64_t NowUs() {
  struct timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec) / 1000ull;
}

std::uint64_t WallSec() {
  struct timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_REALTIME, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec);
}

bool FillRandomBytes(std::uint8_t* out, std::size_t len) {
  if (out == NULL || len == 0) return false;
  if (RAND_bytes(out, static_cast<int>(len)) == 1) return true;
  std::uint64_t x = NowUs() ^ (WallSec() << 17) ^ 0x9e3779b97f4a7c15ull;
  for (std::size_t i = 0; i < len; ++i) {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    out[i] = static_cast<std::uint8_t>(x & 0xFFu);
  }
  return true;
}

std::uint64_t RandomNonZeroU64() {
  std::uint64_t v = 0;
  for (int i = 0; i < 4 && v == 0; ++i) {
    FillRandomBytes(reinterpret_cast<std::uint8_t*>(&v), sizeof(v));
  }
  if (v == 0) v = (NowUs() | 1ull);
  return v;
}

std::uint16_t RandomPadLen(std::uint16_t lo, std::uint16_t hi) {
  if (hi <= lo) return lo;
  std::uint16_t r = 0;
  FillRandomBytes(reinterpret_cast<std::uint8_t*>(&r), sizeof(r));
  return static_cast<std::uint16_t>(lo + (r % static_cast<std::uint16_t>(hi - lo + 1u)));
}

std::uint64_t RandomRangeU64(std::uint64_t lo, std::uint64_t hi) {
  if (hi <= lo) return lo;
  std::uint64_t span = hi - lo;
  std::uint64_t r = 0;
  FillRandomBytes(reinterpret_cast<std::uint8_t*>(&r), sizeof(r));
  if (span == ~static_cast<std::uint64_t>(0)) return r;
  return lo + (r % (span + 1ull));
}

void AppendU32Key(std::string* out, std::uint32_t v) {
  char buf[20];
  std::snprintf(buf, sizeof(buf), ":%u", static_cast<unsigned>(v));
  out->append(buf);
}

std::string MakeCfgKey(const ClientCfg& cfg) {
  std::string key;
  key.reserve(256);
  key.append(cfg.auth);
  key.push_back('|');
  key.append(cfg.egress);
  key.push_back('|');
  key.append(cfg.fingerprint);
  key.push_back('|');
  key.append(cfg.alpn);
  key.push_back('|');
  key.append(cfg.reality_public_key);
  key.push_back('|');
  key.append(cfg.reality_short_id);
  key.push_back('|');
  key.append(cfg.stripe);
  AppendU32Key(&key, static_cast<std::uint32_t>(cfg.sessions));
  AppendU32Key(&key, cfg.failover_up ? 1u : 0u);
  AppendU32Key(&key, static_cast<std::uint32_t>(cfg.stream_win_mb));
  AppendU32Key(&key, static_cast<std::uint32_t>(cfg.session_mem_mb));
  AppendU32Key(&key, cfg.lazy_scale ? 1u : 0u);
  AppendU32Key(&key, static_cast<std::uint32_t>(cfg.rotate_s));
  for (std::size_t i = 0; i < cfg.relays.size(); ++i) {
    const RelayEndpoint& r = cfg.relays[i];
    key.append("|R:");
    key.append(r.tag);
    key.push_back(':');
    key.append(r.host);
    AppendU32Key(&key, r.port);
    AppendU32Key(&key, r.role);
    key.push_back(':');
    key.append(r.sni);
    AppendU32Key(&key, static_cast<std::uint32_t>(r.subflows_up));
    AppendU32Key(&key, static_cast<std::uint32_t>(r.subflows_down));
    AppendU32Key(&key, r.relay_group);
  }
  return key;
}

bool ValidateClientCfg(const ClientCfg& cfg) {
  if (cfg.auth.empty() || cfg.auth.size() > 255u) return false;
  if (cfg.reality_public_key.size() != 32u) return false;
  if (cfg.reality_short_id.size() > 8u) return false;
  if (cfg.relays.empty()) return false;
  for (std::size_t i = 0; i < cfg.relays.size(); ++i) {
    if (cfg.relays[i].host.empty() || cfg.relays[i].port == 0) return false;
  }
  return true;
}

EngineConfig BuildEngineConfig(const ClientCfg& cfg) {
  EngineConfig ec;
  ec.is_hub = false;
  ec.session_id = RandomNonZeroU64();
  ec.stripe_auto = (cfg.stripe == "auto" || cfg.stripe.empty());
  ec.stripe_force = (cfg.stripe == "force");
  ec.failover_up = cfg.failover_up;

  int sess_mb = cfg.session_mem_mb > 0 ? cfg.session_mem_mb : 48;
  int win_mb = cfg.stream_win_mb > 0 ? cfg.stream_win_mb : 16;
  const std::size_t kMiB = 1024u * 1024u;

  if (sess_mb <= 16) {
    ec.budget = MemoryBudget::CpeDefault();
  } else {
    ec.budget = MemoryBudget::RouterDefault();
  }

  std::size_t sess_bytes = static_cast<std::size_t>(sess_mb) * kMiB;
  std::size_t l2_rx = (sess_bytes * 3u) / 4u;
  std::size_t l2_tx = sess_bytes - l2_rx;
  if (l2_rx < ec.budget.l1_rx_floor) l2_rx = ec.budget.l1_rx_floor;
  if (l2_tx < 262144u) l2_tx = 262144u;

  ec.budget.l2_rx_cap = l2_rx;
  ec.budget.l2_tx_cap = l2_tx;
  if (ec.budget.l3_rx_cap < l2_rx) ec.budget.l3_rx_cap = l2_rx;
  if (ec.budget.l3_tx_cap < l2_tx) ec.budget.l3_tx_cap = l2_tx;

  std::size_t win_bytes = static_cast<std::size_t>(win_mb) * kMiB;
  if (win_bytes > l2_rx) win_bytes = l2_rx;
  if (win_bytes < ec.budget.l1_rx_floor) win_bytes = ec.budget.l1_rx_floor;
  ec.budget.l1_rx_max = win_bytes;
  if (ec.budget.l1_rx_init > ec.budget.l1_rx_max) {
    ec.budget.l1_rx_init = ec.budget.l1_rx_max;
  }
  if (ec.budget.l1_tx_max > l2_tx) {
    ec.budget.l1_tx_max = l2_tx;
  }
  return ec;
}

bool ResolveEndpoint(const std::string& host, std::uint16_t port,
                     struct sockaddr_storage* ss_out, net::SockLen* len_out) {
  std::memset(ss_out, 0, sizeof(*ss_out));
  struct in_addr v4;
  if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
    struct sockaddr_in* sin = reinterpret_cast<struct sockaddr_in*>(ss_out);
    sin->sin_family = AF_INET;
    sin->sin_addr = v4;
    sin->sin_port = htons(port);
    *len_out = static_cast<net::SockLen>(sizeof(struct sockaddr_in));
    return true;
  }
  struct in6_addr v6;
  if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
    struct sockaddr_in6* sin6 = reinterpret_cast<struct sockaddr_in6*>(ss_out);
    sin6->sin6_family = AF_INET6;
    sin6->sin6_addr = v6;
    sin6->sin6_port = htons(port);
    *len_out = static_cast<net::SockLen>(sizeof(struct sockaddr_in6));
    return true;
  }
  struct addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  char port_buf[16];
  std::snprintf(port_buf, sizeof(port_buf), "%u", static_cast<unsigned>(port));
  struct addrinfo* res = NULL;
  if (::getaddrinfo(host.c_str(), port_buf, &hints, &res) != 0 || res == NULL) {
    return false;
  }
  bool ok = false;
  for (struct addrinfo* p = res; p != NULL; p = p->ai_next) {
    if ((p->ai_family == AF_INET || p->ai_family == AF_INET6) &&
        p->ai_addr != NULL && p->ai_addrlen <= sizeof(*ss_out)) {
      std::memcpy(ss_out, p->ai_addr, p->ai_addrlen);
      *len_out = static_cast<net::SockLen>(p->ai_addrlen);
      ok = true;
      break;
    }
  }
  ::freeaddrinfo(res);
  return ok;
}

// ======================== RealitySubflowTransport ========================

/// 基于非阻塞 TCP + picotls REALITY（开启 TLS 1.3 Exporter）的子流传输实现。
class RealitySubflowTransport : public ISubflowTransport {
 public:
  RealitySubflowTransport()
      : fd_(net::kInvalidSocket), connecting_(false), opened_(false) {}

  ~RealitySubflowTransport() { CloseSocket(); }

  /// 发起非阻塞 TCP 连接并在建连完成后开启 REALITY（强制 enable_exporter=true）。
  bool StartConnect(const std::string& host, std::uint16_t port,
                    const std::string& egress, const reality::Opts& opts) {
    CloseSocket();
    opts_ = opts;
    opts_.enable_exporter = true;

    struct sockaddr_storage ss;
    net::SockLen slen = 0;
    if (!ResolveEndpoint(host, port, &ss, &slen)) {
      return false;
    }

    fd_ = net::CreateSocket(ss.ss_family, SOCK_STREAM, 0);
    if (fd_ == net::kInvalidSocket) {
      return false;
    }

    int one = 1;
    net::SetSocketOption(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (!egress.empty() && !net::BindSocketEgress(fd_, egress)) {
      CloseSocket();
      return false;
    }

    int rc = ::connect(fd_, reinterpret_cast<const struct sockaddr*>(&ss), slen);
    if (rc == 0) {
      connecting_ = false;
      if (!OpenReality()) {
        CloseSocket();
        return false;
      }
      return true;
    }
    int err = net::LastSocketError();
    if (net::SocketConnectPending(err)) {
      connecting_ = true;
      return true;
    }
    CloseSocket();
    return false;
  }

  bool IsConnecting() const { return connecting_; }

  /// 检查非阻塞 connect 结果：1 完成并打开 REALITY，0 继续等，-2 失败。
  int CheckConnect() {
    if (!connecting_) return opened_ ? 1 : -2;
    if (fd_ == net::kInvalidSocket) return -2;
    int so_err = 0;
    net::SockLen len = static_cast<net::SockLen>(sizeof(so_err));
    if (net::GetSocketOption(fd_, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0) {
      return -2;
    }
    if (so_err != 0) {
      return -2;
    }
    connecting_ = false;
    return OpenReality() ? 1 : -2;
  }

  int Handshake() {
    if (connecting_) return 0;
    if (!opened_) return -2;
    return conn_.Handshake();
  }

  int Read(std::uint8_t* buf, std::size_t n) {
    if (!opened_) return -2;
    return conn_.Read(buf, n);
  }

  int Write(const std::uint8_t* data, std::size_t n) {
    if (!opened_) return -2;
    return conn_.Write(data, n);
  }

  void Shutdown() {
    if (opened_) {
      conn_.Shutdown();
    }
  }

  bool WantWrite() const {
    if (connecting_) return true;
    if (!opened_) return false;
    return conn_.WantWrite();
  }

  bool Pending() const {
    if (!opened_) return false;
    return conn_.Pending();
  }

  net::Socket Fd() const { return fd_; }

  bool ExportSecret(const char* label, std::uint8_t* out,
                    std::size_t out_len) const {
    if (!opened_) return false;
    return conn_.ExportSecret(label, out, out_len);
  }

  void CloseSocket() {
    if (fd_ != net::kInvalidSocket) {
      net::CloseSocket(fd_);
      fd_ = net::kInvalidSocket;
    }
    connecting_ = false;
    opened_ = false;
  }

 private:
  bool OpenReality() {
    if (fd_ == net::kInvalidSocket) return false;
    opened_ = conn_.Open(fd_, opts_);
    return opened_;
  }

  net::Socket fd_;
  bool connecting_;
  bool opened_;
  reality::Opts opts_;
  reality::Conn conn_;
};

// ======================== 子流与句柄状态结构 ========================

struct ClientSession;

struct ClientSubflow {
  std::uint32_t subflow_id;
  std::uint8_t role;
  std::uint8_t relay_group;
  ClientSubflowState state;
  std::uint64_t created_us;
  std::uint64_t active_since_us;
  std::uint64_t rotate_at_us;
  std::uint64_t rotate_at_bytes;
  std::unique_ptr<RealitySubflowTransport> transport;

  // 流式帧接收缓冲（先读 10B 帧头并校验，通过后再分配 payload）
  std::uint8_t hdr_buf[kFrameHeaderLen];
  std::size_t hdr_got;
  bool have_hdr;
  FrameHeader cur_hdr;
  std::vector<std::uint8_t> payload_buf;
  std::size_t payload_got;

  // 发送队列：控制帧优先于数据帧；inflight_buf 保持原位直至 Write 成功以遵循重试语义
  std::deque<std::vector<std::uint8_t> > ctrl_tx_q;
  std::deque<std::vector<std::uint8_t> > data_tx_q;
  std::vector<std::uint8_t> inflight_buf;
  std::size_t inflight_off;
  bool inflight_is_data;
  std::size_t data_tx_bytes;

  ClientSubflow()
      : subflow_id(0),
        role(kRoleBidir),
        relay_group(1),
        state(kSfClosed),
        created_us(0),
        active_since_us(0),
        rotate_at_us(0),
        rotate_at_bytes(0),
        hdr_got(0),
        have_hdr(false),
        payload_got(0),
        inflight_off(0),
        inflight_is_data(false),
        data_tx_bytes(0) {
    std::memset(hdr_buf, 0, sizeof(hdr_buf));
  }

  bool HasTxPending() const {
    return inflight_off < inflight_buf.size() || !ctrl_tx_q.empty() ||
           !data_tx_q.empty();
  }

  bool IsDataWritable() const {
    return (data_tx_bytes < kTxBackpressureBytes) &&
           transport && !transport->WantWrite();
  }

  void EnqueueFrame(std::vector<std::uint8_t>* bytes, bool is_control) {
    if (bytes == NULL || bytes->empty()) return;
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

struct SubflowSlot {
  std::size_t relay_idx;
  std::uint8_t role;
  std::uint8_t relay_group;
  bool is_primary;
  bool enabled;
  std::uint64_t backoff_us;
  std::uint64_t next_connect_us;
  std::uint64_t rotate_retry_us;
  std::unique_ptr<ClientSubflow> sf;
  std::unique_ptr<ClientSubflow> pending_sf;

  SubflowSlot()
      : relay_idx(0),
        role(kRoleBidir),
        relay_group(1),
        is_primary(false),
        enabled(false),
        backoff_us(kReconnectMinUs),
        next_connect_us(0),
        rotate_retry_us(0) {}

  SubflowSlot(SubflowSlot&&) = default;
  SubflowSlot& operator=(SubflowSlot&&) = default;
};

struct StreamHandleState {
  std::weak_ptr<ClientSession> session;
  std::uint32_t stream_id;
  AddrPort target;
  std::uint64_t created_us;
  bool opened;
  bool closed;
  bool failed;

  StreamHandleState()
      : stream_id(0), created_us(0), opened(false), closed(false), failed(false) {}
};

struct EarlyUdpDg {
  AddrPort target;
  std::vector<std::uint8_t> payload;
};

struct RxUdpDg {
  std::string host;
  std::uint16_t port;
  std::vector<std::uint8_t> payload;
  RxUdpDg() : port(0) {}
};

struct UdpHandleState {
  std::weak_ptr<ClientSession> session;
  std::uint16_t sid;
  bool closed;
  bool failed;
  std::deque<EarlyUdpDg> early_tx;
  std::deque<RxUdpDg> rx_queue;

  UdpHandleState() : sid(0), closed(false), failed(false) {}
};

// ======================== ClientSession ========================

struct ClientSession : public std::enable_shared_from_this<ClientSession> {
  ClientCfg cfg;
  std::string cfg_key;
  EngineConfig eng_cfg;
  std::unique_ptr<SessionEngine> engine;
  std::vector<SubflowSlot> slots;
  std::vector<std::unique_ptr<ClientSubflow> > draining_sfs;
  std::uint32_t next_subflow_id;
  std::uint16_t next_udp_sid;
  std::uint64_t next_scale_us;
  std::uint64_t last_activity_us;
  std::uint64_t idle_since_us;
  std::uint64_t idle_shrink_delay_us;
  bool retiring;
  bool failed;

  std::vector<std::shared_ptr<StreamHandleState> > tcp_handles;
  std::vector<std::shared_ptr<UdpHandleState> > udp_handles;

  ClientSession(const ClientCfg& c, const std::string& key)
      : cfg(c),
        cfg_key(key),
        eng_cfg(BuildEngineConfig(c)),
        engine(new SessionEngine(eng_cfg)),
        next_subflow_id(1),
        next_udp_sid(1),
        next_scale_us(0),
        last_activity_us(0),
        idle_since_us(0),
        idle_shrink_delay_us(0),
        retiring(false),
        failed(false) {}

  ~ClientSession() { CloseAllSubflows(false); }

  bool Start(std::uint64_t now_us) {
    InitSlots();
    if (slots.empty()) return false;
    bool dialed_any = false;
    for (std::size_t i = 0; i < slots.size(); ++i) {
      if (slots[i].enabled) {
        if (DialSlot(&slots[i], now_us)) {
          dialed_any = true;
        }
      }
    }
    return dialed_any || !slots.empty();
  }

  void InitSlots() {
    slots.clear();
    bool primary_picked = false;
    for (std::size_t i = 0; i < cfg.relays.size(); ++i) {
      const RelayEndpoint& r = cfg.relays[i];
      std::uint8_t grp = r.relay_group != 0
                             ? r.relay_group
                             : static_cast<std::uint8_t>((i % 255u) + 1u);
      std::uint8_t r_role = r.role;
      if (r_role != kRoleUp && r_role != kRoleDown && r_role != kRoleBidir) {
        r_role = kRoleBidir;
      }

      if (r_role == kRoleBidir) {
        int n_up = std::max(1, std::min(r.subflows_up, kMaxSubflowsPerDir));
        int n_down = std::max(0, std::min(r.subflows_down, kMaxSubflowsPerDir));
        for (int k = 0; k < n_up; ++k) {
          SubflowSlot sl;
          sl.relay_idx = i;
          sl.role = (k == 0 || n_down == 0) ? kRoleBidir : kRoleUp;
          sl.relay_group = grp;
          sl.enabled = !cfg.lazy_scale;
          if (!primary_picked) {
            sl.is_primary = true;
            sl.enabled = true;
            primary_picked = true;
          }
          slots.push_back(std::move(sl));
        }
        for (int k = 0; k < n_down; ++k) {
          SubflowSlot sl;
          sl.relay_idx = i;
          sl.role = kRoleDown;
          sl.relay_group = grp;
          sl.enabled = !cfg.lazy_scale;
          slots.push_back(std::move(sl));
        }
      } else if (r_role == kRoleUp) {
        int n_up = std::max(1, std::min(r.subflows_up, kMaxSubflowsPerDir));
        for (int k = 0; k < n_up; ++k) {
          SubflowSlot sl;
          sl.relay_idx = i;
          sl.role = kRoleUp;
          sl.relay_group = grp;
          sl.enabled = !cfg.lazy_scale;
          if (!primary_picked) {
            sl.is_primary = true;
            sl.enabled = true;
            primary_picked = true;
          }
          slots.push_back(std::move(sl));
        }
      } else {
        int n_down = std::max(1, std::min(r.subflows_down, kMaxSubflowsPerDir));
        for (int k = 0; k < n_down; ++k) {
          SubflowSlot sl;
          sl.relay_idx = i;
          sl.role = kRoleDown;
          sl.relay_group = grp;
          sl.enabled = !cfg.lazy_scale;
          slots.push_back(std::move(sl));
        }
      }
    }
    if (!primary_picked && !slots.empty()) {
      slots[0].is_primary = true;
      slots[0].enabled = true;
    }
  }

  void ArmSubflowRotation(ClientSubflow* sf, std::uint64_t now_us) {
    if (sf == NULL) return;
    if (cfg.rotate_s > 0) {
      std::uint64_t base_s = static_cast<std::uint64_t>(cfg.rotate_s);
      sf->rotate_at_us =
          now_us + RandomRangeU64(base_s * 500000ull, base_s * 1500000ull);
      sf->rotate_at_bytes = RandomRangeU64(kRotateBytesMin, kRotateBytesMax);
    } else {
      sf->rotate_at_us = 0;
      sf->rotate_at_bytes = 0;
    }
  }

  void CloseSubflowPtr(std::unique_ptr<ClientSubflow>* sf_ptr,
                       bool send_close_notify) {
    if (sf_ptr == NULL || !(*sf_ptr)) return;
    ClientSubflow* sf = sf_ptr->get();
    if (send_close_notify && sf->transport) {
      sf->transport->Shutdown();
    }
    if (sf->transport) {
      sf->transport->CloseSocket();
    }
    sf->state = kSfClosed;
    sf_ptr->reset();
  }

  std::unique_ptr<ClientSubflow> CreateAndConnectSubflow(
      const SubflowSlot& slot, std::uint64_t now_us) {
    if (slot.relay_idx >= cfg.relays.size()) {
      return std::unique_ptr<ClientSubflow>();
    }
    const RelayEndpoint& r = cfg.relays[slot.relay_idx];

    reality::Opts ropts;
    ropts.sni = r.sni.empty() ? r.host : r.sni;
    ropts.public_key = cfg.reality_public_key;
    ropts.short_id = cfg.reality_short_id;
    ropts.alpn = cfg.alpn;
    ropts.fingerprint = cfg.fingerprint;
    ropts.enable_exporter = true;

    std::unique_ptr<RealitySubflowTransport> tr(new RealitySubflowTransport());
    if (!tr->StartConnect(r.host, r.port, cfg.egress, ropts)) {
      return std::unique_ptr<ClientSubflow>();
    }

    std::unique_ptr<ClientSubflow> sf(new ClientSubflow());
    sf->subflow_id = next_subflow_id++;
    if (next_subflow_id == 0) next_subflow_id = 1;
    sf->role = slot.role;
    sf->relay_group = slot.relay_group;
    sf->created_us = now_us;
    sf->state = tr->IsConnecting() ? kSfConnecting : kSfHandshaking;
    sf->transport.swap(tr);
    return sf;
  }

  bool DialSlot(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || slot->relay_idx >= cfg.relays.size()) return false;
    std::unique_ptr<ClientSubflow> sf = CreateAndConnectSubflow(*slot, now_us);
    if (!sf) {
      ScheduleReconnect(slot, now_us, false);
      return false;
    }
    slot->sf.swap(sf);
    if (slot->sf->state == kSfHandshaking) {
      DriveHandshake(slot, now_us);
    }
    return true;
  }

  bool DialPendingSlot(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || slot->relay_idx >= cfg.relays.size()) return false;
    std::unique_ptr<ClientSubflow> sf = CreateAndConnectSubflow(*slot, now_us);
    if (!sf) {
      slot->rotate_retry_us = now_us + kRotateRetryBackoffUs;
      return false;
    }
    slot->pending_sf.swap(sf);
    if (slot->pending_sf->state == kSfHandshaking) {
      DrivePendingHandshake(slot, now_us);
    }
    return true;
  }

  void ScheduleReconnect(SubflowSlot* slot, std::uint64_t now_us,
                         bool immediate) {
    if (slot == NULL) return;
    if (immediate) {
      slot->backoff_us = kReconnectMinUs;
      slot->next_connect_us = now_us;
      return;
    }
    if (engine && engine->InGrace()) {
      slot->backoff_us = kReconnectMinUs;
      slot->next_connect_us = now_us + kReconnectMinUs;
      return;
    }
    slot->next_connect_us = now_us + slot->backoff_us;
    std::uint64_t next_bo = slot->backoff_us * 2ull;
    if (next_bo > kReconnectMaxUs) next_bo = kReconnectMaxUs;
    slot->backoff_us = next_bo;
  }

  void DropSlotSubflow(SubflowSlot* slot, std::uint64_t now_us,
                       bool send_close_notify) {
    if (slot == NULL || !slot->sf) return;
    ClientSubflow* sf = slot->sf.get();
    bool was_active = (sf->state == kSfActive || sf->state == kSfDraining);
    bool was_stable =
        was_active && sf->active_since_us > 0 &&
        now_us >= sf->active_since_us &&
        (now_us - sf->active_since_us) >= kStableSubflowUs;
    std::uint32_t sf_id = sf->subflow_id;

    CloseSubflowPtr(&slot->sf, send_close_notify);

    if (was_active && engine) {
      engine->FailSubflow(sf_id, now_us);
    }
    if (!failed && slot->enabled) {
      if (slot->pending_sf) {
        slot->sf.swap(slot->pending_sf);
        slot->rotate_retry_us = 0;
      } else {
        ScheduleReconnect(slot, now_us, was_stable);
      }
      if (engine && engine->InGrace()) {
        for (std::size_t i = 0; i < slots.size(); ++i) {
          if (slots[i].enabled && !slots[i].sf && !slots[i].pending_sf) {
            slots[i].backoff_us = kReconnectMinUs;
            if (slots[i].next_connect_us > now_us + kReconnectMinUs) {
              slots[i].next_connect_us = now_us + kReconnectMinUs;
            }
          }
        }
      }
    }
  }

  void DropPendingSubflow(SubflowSlot* slot, std::uint64_t now_us,
                          bool send_close_notify) {
    if (slot == NULL || !slot->pending_sf) return;
    CloseSubflowPtr(&slot->pending_sf, send_close_notify);
    slot->rotate_retry_us = now_us + kRotateRetryBackoffUs;
  }

  void DropDrainingSubflow(std::size_t idx, std::uint64_t now_us,
                           bool send_close_notify, bool notify_engine) {
    if (idx >= draining_sfs.size() || !draining_sfs[idx]) return;
    ClientSubflow* sf = draining_sfs[idx].get();
    bool was_active = (sf->state == kSfActive || sf->state == kSfDraining);
    std::uint32_t sf_id = sf->subflow_id;
    CloseSubflowPtr(&draining_sfs[idx], send_close_notify);
    draining_sfs.erase(draining_sfs.begin() + static_cast<std::ptrdiff_t>(idx));
    if (notify_engine && was_active && engine) {
      engine->FailSubflow(sf_id, now_us);
    }
  }

  void CloseAllSubflows(bool send_close_notify) {
    for (std::size_t i = 0; i < slots.size(); ++i) {
      CloseSubflowPtr(&slots[i].sf, send_close_notify);
      CloseSubflowPtr(&slots[i].pending_sf, send_close_notify);
    }
    for (std::size_t i = 0; i < draining_sfs.size(); ++i) {
      CloseSubflowPtr(&draining_sfs[i], send_close_notify);
    }
    draining_sfs.clear();
  }

  ClientSubflow* FindSubflowById(std::uint32_t sf_id,
                                 SubflowSlot** slot_out) {
    for (std::size_t i = 0; i < slots.size(); ++i) {
      if (slots[i].sf && slots[i].sf->subflow_id == sf_id) {
        if (slot_out != NULL) *slot_out = &slots[i];
        return slots[i].sf.get();
      }
    }
    for (std::size_t i = 0; i < draining_sfs.size(); ++i) {
      if (draining_sfs[i] && draining_sfs[i]->subflow_id == sf_id) {
        if (slot_out != NULL) *slot_out = NULL;
        return draining_sfs[i].get();
      }
    }
    return NULL;
  }

  bool SendSubflowBind(ClientSubflow* sf) {
    if (sf == NULL || !sf->transport) return false;
    std::uint8_t exp32[kBindExporterLen];
    if (!sf->transport->ExportSecret(kBindExporterLabel, exp32,
                                     sizeof(exp32))) {
      return false;
    }

    SubflowBindFrame bf;
    bf.session_id = eng_cfg.session_id;
    bf.subflow_id = sf->subflow_id;
    bf.role = sf->role;
    bf.relay_group = sf->relay_group;
    bf.flags_bind = 0;
    bf.ts_sec = WallSec();
    FillRandomBytes(bf.nonce, sizeof(bf.nonce));

    if (!ComputeSubflowBindMac(bf, cfg.auth, exp32, bf.mac)) {
      return false;
    }
    std::memset(exp32, 0, sizeof(exp32));

    std::uint16_t pad_len = RandomPadLen(64u, 900u);
    std::vector<std::uint8_t> wire;
    if (!EncodeSubflowBind(bf, pad_len, &wire)) {
      return false;
    }
    sf->EnqueueFrame(&wire, true);
    sf->state = kSfBindSent;
    return true;
  }

  bool DriveHandshake(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || !slot->sf || !slot->sf->transport) return false;
    ClientSubflow* sf = slot->sf.get();
    int hs = sf->transport->Handshake();
    if (hs == 0) return false;
    if (hs < 0) {
      DropSlotSubflow(slot, now_us, false);
      return true;
    }
    if (!SendSubflowBind(sf)) {
      DropSlotSubflow(slot, now_us, true);
      return true;
    }
    FlushSubflowTx(slot, now_us);
    return true;
  }

  bool DrivePendingHandshake(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || !slot->pending_sf || !slot->pending_sf->transport) {
      return false;
    }
    ClientSubflow* sf = slot->pending_sf.get();
    int hs = sf->transport->Handshake();
    if (hs == 0) return false;
    if (hs < 0) {
      DropPendingSubflow(slot, now_us, false);
      return true;
    }
    if (!SendSubflowBind(sf)) {
      DropPendingSubflow(slot, now_us, true);
      return true;
    }
    FlushPendingTx(slot, now_us);
    return true;
  }

  int FlushSubflowTxRaw(ClientSubflow* sf) {
    if (sf == NULL || !sf->transport) return 0;
    bool wrote_any = false;

    for (int iter = 0; iter < 128; ++iter) {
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

      const std::uint8_t* ptr = &sf->inflight_buf[sf->inflight_off];
      std::size_t rem = sf->inflight_buf.size() - sf->inflight_off;
      int n = sf->transport->Write(ptr, rem);
      if (n > 0) {
        std::size_t sent = static_cast<std::size_t>(n);
        sf->inflight_off += sent;
        if (sf->inflight_is_data) {
          if (sf->data_tx_bytes >= sent) {
            sf->data_tx_bytes -= sent;
          } else {
            sf->data_tx_bytes = 0;
          }
        }
        wrote_any = true;
      } else if (n == -1) {
        break;
      } else {
        return -1;
      }
    }

    if (engine && (sf->state == kSfActive || sf->state == kSfDraining)) {
      engine->SetSubflowWritable(sf->subflow_id, sf->IsDataWritable());
    }
    return wrote_any ? 1 : 0;
  }

  bool FlushSubflowTx(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || !slot->sf || !slot->sf->transport) return false;
    int rc = FlushSubflowTxRaw(slot->sf.get());
    if (rc < 0) {
      DropSlotSubflow(slot, now_us, false);
      return true;
    }
    return rc > 0;
  }

  bool FlushPendingTx(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || !slot->pending_sf || !slot->pending_sf->transport) {
      return false;
    }
    int rc = FlushSubflowTxRaw(slot->pending_sf.get());
    if (rc < 0) {
      DropPendingSubflow(slot, now_us, false);
      return true;
    }
    return rc > 0;
  }

  bool FlushDrainingTx(std::size_t idx, std::uint64_t now_us) {
    if (idx >= draining_sfs.size() || !draining_sfs[idx] ||
        !draining_sfs[idx]->transport) {
      return false;
    }
    int rc = FlushSubflowTxRaw(draining_sfs[idx].get());
    if (rc < 0) {
      DropDrainingSubflow(idx, now_us, false, true);
      return true;
    }
    return rc > 0;
  }

  int ReadOneFrameRaw(ClientSubflow* sf) {
    if (sf == NULL || !sf->transport) return 0;
    if (!sf->have_hdr) {
      int n = sf->transport->Read(sf->hdr_buf + sf->hdr_got,
                                  kFrameHeaderLen - sf->hdr_got);
      if (n > 0) {
        sf->hdr_got += static_cast<std::size_t>(n);
        if (sf->hdr_got < kFrameHeaderLen) return 0;
        DecodeFrameHeader(sf->hdr_buf, &sf->cur_hdr);
        if (!ValidateFrameHeader(sf->cur_hdr)) return -2;
        sf->have_hdr = true;
        sf->payload_got = 0;
        sf->payload_buf.resize(sf->cur_hdr.payload_len);
      } else if (n == -1) {
        return 0;
      } else {
        return -1;
      }
    }

    if (sf->have_hdr && sf->payload_got < sf->cur_hdr.payload_len) {
      std::size_t need = sf->cur_hdr.payload_len - sf->payload_got;
      int n = sf->transport->Read(&sf->payload_buf[sf->payload_got], need);
      if (n > 0) {
        sf->payload_got += static_cast<std::size_t>(n);
        if (sf->payload_got < sf->cur_hdr.payload_len) return 0;
      } else if (n == -1) {
        return 0;
      } else {
        return -1;
      }
    }
    return (sf->have_hdr && sf->payload_got == sf->cur_hdr.payload_len) ? 1 : 0;
  }

  void ResetFrameParser(ClientSubflow* sf) {
    sf->have_hdr = false;
    sf->hdr_got = 0;
    sf->payload_got = 0;
    sf->payload_buf.clear();
  }

  bool HandleFrame(SubflowSlot* slot, std::uint64_t now_us) {
    ClientSubflow* sf = slot->sf.get();
    const std::uint8_t* payload =
        sf->payload_buf.empty() ? NULL : &sf->payload_buf[0];
    std::size_t plen = sf->payload_buf.size();

    if (sf->state == kSfBindSent) {
      if (sf->cur_hdr.type != kFrameSubflowBindOk) {
        DropSlotSubflow(slot, now_us, true);
        return false;
      }
      SubflowBindOkFrame ok;
      if (!DecodeSubflowBindOk(sf->cur_hdr, payload, plen, &ok) ||
          ok.status != 0 || ok.session_id != eng_cfg.session_id ||
          ok.subflow_id != sf->subflow_id || ok.max_chunk < kMinMaxChunk ||
          ok.max_chunk > kMaxChunkSize) {
        DropSlotSubflow(slot, now_us, true);
        return false;
      }
      sf->state = kSfActive;
      sf->active_since_us = now_us;
      ArmSubflowRotation(sf, now_us);
      slot->backoff_us = kReconnectMinUs;
      engine->AddSubflow(sf->subflow_id, sf->role, sf->relay_group, now_us);
      engine->SetSubflowWritable(sf->subflow_id, sf->IsDataWritable());
      TryOpenPendingStreams(now_us);
      FlushEarlyUdp(now_us);
      return true;
    }

    if (!engine->OnFrame(sf->subflow_id, sf->cur_hdr, payload, plen, now_us)) {
      DropSlotSubflow(slot, now_us, true);
      return false;
    }

    const SubflowState* st = engine->FindSubflow(sf->subflow_id);
    if (st != NULL && st->lifecycle == kSubflowDraining) {
      sf->state = kSfDraining;
    }
    return true;
  }

  bool HandlePendingBindOk(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || !slot->pending_sf) return false;
    ClientSubflow* psf = slot->pending_sf.get();
    const std::uint8_t* payload =
        psf->payload_buf.empty() ? NULL : &psf->payload_buf[0];
    std::size_t plen = psf->payload_buf.size();

    if (psf->state != kSfBindSent ||
        psf->cur_hdr.type != kFrameSubflowBindOk) {
      DropPendingSubflow(slot, now_us, true);
      return false;
    }
    SubflowBindOkFrame ok;
    if (!DecodeSubflowBindOk(psf->cur_hdr, payload, plen, &ok) ||
        ok.status != 0 || ok.session_id != eng_cfg.session_id ||
        ok.subflow_id != psf->subflow_id || ok.max_chunk < kMinMaxChunk ||
        ok.max_chunk > kMaxChunkSize) {
      DropPendingSubflow(slot, now_us, true);
      return false;
    }

    ResetFrameParser(psf);
    psf->state = kSfActive;
    psf->active_since_us = now_us;
    ArmSubflowRotation(psf, now_us);
    engine->AddSubflow(psf->subflow_id, psf->role, psf->relay_group, now_us);
    engine->SetSubflowWritable(psf->subflow_id, psf->IsDataWritable());

    std::unique_ptr<ClientSubflow> old_sf;
    old_sf.swap(slot->sf);
    slot->sf.swap(slot->pending_sf);
    slot->backoff_us = kReconnectMinUs;
    slot->rotate_retry_us = 0;

    if (old_sf) {
      if (old_sf->state == kSfActive) {
        std::uint32_t old_id = old_sf->subflow_id;
        old_sf->state = kSfDraining;
        draining_sfs.push_back(std::move(old_sf));
        engine->DrainSubflow(old_id, kDrainRotate, now_us);
      } else if (old_sf->state == kSfDraining) {
        draining_sfs.push_back(std::move(old_sf));
      } else {
        CloseSubflowPtr(&old_sf, old_sf->state == kSfBindSent);
      }
    }

    TryOpenPendingStreams(now_us);
    FlushEarlyUdp(now_us);
    return true;
  }

  bool ReadSubflowFrames(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || !slot->sf || !slot->sf->transport) return false;
    bool got_any = false;

    for (int count = 0; count < kMaxFramesPerPoll; ++count) {
      if (!slot->sf) break;
      ClientSubflow* sf = slot->sf.get();
      if (sf->state != kSfBindSent && sf->state != kSfActive &&
          sf->state != kSfDraining) {
        break;
      }

      int rc = ReadOneFrameRaw(sf);
      if (rc == 1) {
        got_any = true;
        bool keep = HandleFrame(slot, now_us);
        if (!keep || !slot->sf) return true;
        ResetFrameParser(sf);
      } else if (rc == 0) {
        break;
      } else {
        DropSlotSubflow(slot, now_us, rc == -2);
        return true;
      }
    }
    return got_any;
  }

  bool ReadPendingFrames(SubflowSlot* slot, std::uint64_t now_us) {
    if (slot == NULL || !slot->pending_sf || !slot->pending_sf->transport) {
      return false;
    }
    ClientSubflow* psf = slot->pending_sf.get();
    if (psf->state != kSfBindSent) return false;

    int rc = ReadOneFrameRaw(psf);
    if (rc == 1) {
      if (HandlePendingBindOk(slot, now_us) && slot->sf &&
          slot->sf->transport && slot->sf->transport->Pending()) {
        ReadSubflowFrames(slot, now_us);
      }
      return true;
    }
    if (rc < 0) {
      DropPendingSubflow(slot, now_us, rc == -2);
      return true;
    }
    return false;
  }

  bool ReadDrainingFrames(std::size_t idx, std::uint64_t now_us) {
    if (idx >= draining_sfs.size() || !draining_sfs[idx] ||
        !draining_sfs[idx]->transport) {
      return false;
    }
    std::uint32_t sf_id = draining_sfs[idx]->subflow_id;
    bool got_any = false;

    for (int count = 0; count < kMaxFramesPerPoll; ++count) {
      if (idx >= draining_sfs.size() || !draining_sfs[idx] ||
          draining_sfs[idx]->subflow_id != sf_id) {
        break;
      }
      ClientSubflow* sf = draining_sfs[idx].get();
      if (sf->state != kSfDraining && sf->state != kSfActive) break;

      int rc = ReadOneFrameRaw(sf);
      if (rc == 1) {
        got_any = true;
        const std::uint8_t* payload =
            sf->payload_buf.empty() ? NULL : &sf->payload_buf[0];
        std::size_t plen = sf->payload_buf.size();
        if (!engine->OnFrame(sf->subflow_id, sf->cur_hdr, payload, plen,
                             now_us)) {
          DropDrainingSubflow(idx, now_us, true, true);
          return true;
        }
        ResetFrameParser(sf);
      } else if (rc == 0) {
        break;
      } else {
        DropDrainingSubflow(idx, now_us, rc == -2, true);
        return true;
      }
    }
    return got_any;
  }

  bool CloseRequestedSubflows(std::uint64_t now_us) {
    if (!engine) return false;
    std::vector<std::uint32_t> to_close = engine->PopSubflowsToClose();
    bool closed_any = false;
    for (std::size_t i = 0; i < to_close.size(); ++i) {
      std::uint32_t sf_id = to_close[i];
      bool found = false;
      for (std::size_t j = 0; j < slots.size(); ++j) {
        if (slots[j].sf && slots[j].sf->subflow_id == sf_id) {
          DropSlotSubflow(&slots[j], now_us, true);
          closed_any = true;
          found = true;
          break;
        }
      }
      if (found) continue;
      for (std::size_t k = 0; k < draining_sfs.size(); ++k) {
        if (draining_sfs[k] && draining_sfs[k]->subflow_id == sf_id) {
          DropDrainingSubflow(k, now_us, true, false);
          closed_any = true;
          break;
        }
      }
    }
    return closed_any;
  }

  bool DrainEngineAndFlush(std::uint64_t now_us) {
    if (!engine || failed) return false;
    bool activity = false;
    OutFrame out;
    while (engine->PopOutFrame(&out)) {
      ClientSubflow* sf = FindSubflowById(out.subflow_id, NULL);
      if (sf == NULL) continue;
      sf->EnqueueFrame(&out.bytes, out.is_control);
      if (!out.is_control &&
          (sf->state == kSfActive || sf->state == kSfDraining)) {
        engine->SetSubflowWritable(sf->subflow_id, sf->IsDataWritable());
      }
      activity = true;
    }
    for (std::size_t i = 0; i < slots.size(); ++i) {
      if (slots[i].sf &&
          (slots[i].sf->HasTxPending() ||
           (slots[i].sf->transport && slots[i].sf->transport->WantWrite()))) {
        if (slots[i].sf->state == kSfBindSent ||
            slots[i].sf->state == kSfActive ||
            slots[i].sf->state == kSfDraining) {
          if (FlushSubflowTx(&slots[i], now_us)) {
            activity = true;
          }
        }
      }
      if (slots[i].pending_sf && slots[i].pending_sf->state == kSfBindSent &&
          (slots[i].pending_sf->HasTxPending() ||
           (slots[i].pending_sf->transport &&
            slots[i].pending_sf->transport->WantWrite()))) {
        if (FlushPendingTx(&slots[i], now_us)) {
          activity = true;
        }
      }
    }
    for (std::size_t k = draining_sfs.size(); k > 0; --k) {
      ClientSubflow* dsf = draining_sfs[k - 1u].get();
      if (dsf != NULL &&
          (dsf->HasTxPending() ||
           (dsf->transport && dsf->transport->WantWrite()))) {
        if (FlushDrainingTx(k - 1u, now_us)) {
          activity = true;
        }
      }
    }
    return activity;
  }

  void PumpAndFlush(std::uint64_t now_us) {
    if (!engine || failed) return;
    engine->Pump(now_us);
    if (CloseRequestedSubflows(now_us) && !engine->SessionFailed()) {
      engine->Pump(now_us);
      (void)CloseRequestedSubflows(now_us);
    }
    DrainEngineAndFlush(now_us);
    DrainInboundUdp();
    if (engine->SessionFailed()) {
      MarkFailed();
    }
  }

  void TryOpenPendingStreams(std::uint64_t now_us) {
    if (!engine || failed) return;
    for (std::size_t i = 0; i < tcp_handles.size(); ++i) {
      StreamHandleState* h = tcp_handles[i].get();
      if (h->closed || h->failed || h->opened) continue;
      if (now_us >= h->created_us && (now_us - h->created_us) >= kOpenTimeoutUs) {
        h->failed = true;
        continue;
      }
      if (engine->ActiveSubflowCount() > 0 && engine->CanOpenStream()) {
        std::uint32_t sid = engine->OpenStream(h->target, now_us);
        if (sid != 0) {
          h->stream_id = sid;
          h->opened = true;
        }
      }
    }
  }

  void FlushEarlyUdp(std::uint64_t now_us) {
    if (!engine || failed || engine->ActiveSubflowCount() == 0) return;
    for (std::size_t i = 0; i < udp_handles.size(); ++i) {
      UdpHandleState* h = udp_handles[i].get();
      if (h->closed || h->failed || h->early_tx.empty()) continue;
      while (!h->early_tx.empty()) {
        const EarlyUdpDg& dg = h->early_tx.front();
        const std::uint8_t* ptr =
            dg.payload.empty() ? NULL : &dg.payload[0];
        engine->SendUdp(h->sid, dg.target, ptr, dg.payload.size(), now_us);
        h->early_tx.pop_front();
      }
    }
  }

  void DrainInboundUdp() {
    if (!engine || failed) return;
    InboundUdpEvent ev;
    while (engine->PopInboundUdp(&ev)) {
      for (std::size_t i = 0; i < udp_handles.size(); ++i) {
        UdpHandleState* h = udp_handles[i].get();
        if (h->sid != ev.sid || h->closed || h->failed) continue;
        if (h->rx_queue.size() >= kMaxUdpRxQueue) {
          h->rx_queue.pop_front();
        }
        RxUdpDg dg;
        dg.host = AddrPortHostString(ev.target);
        dg.port = ev.target.port;
        dg.payload.swap(ev.payload);
        h->rx_queue.push_back(RxUdpDg());
        h->rx_queue.back().host.swap(dg.host);
        h->rx_queue.back().port = dg.port;
        h->rx_queue.back().payload.swap(dg.payload);
        break;
      }
    }
  }

  bool HasDisabledSlot() const {
    for (std::size_t i = 0; i < slots.size(); ++i) {
      if (!slots[i].enabled) return true;
    }
    return false;
  }

  bool HasNonPrimaryEnabledSlot() const {
    for (std::size_t i = 0; i < slots.size(); ++i) {
      if (!slots[i].is_primary && slots[i].enabled) return true;
    }
    return false;
  }

  bool HasLazyScaleTraffic() const {
    if (!engine) return false;
    return engine->ActiveStreamCount() >= 2u || engine->RxPoolUsed() > 0 ||
           engine->TxPoolUsed() > 0;
  }

  std::size_t PickNextDisabledSlot() const {
    for (std::size_t i = 0; i < slots.size(); ++i) {
      if (slots[i].enabled) continue;
      std::uint8_t grp = slots[i].relay_group;
      bool grp_enabled = false;
      for (std::size_t j = 0; j < slots.size(); ++j) {
        if (slots[j].enabled && slots[j].relay_group == grp) {
          grp_enabled = true;
          break;
        }
      }
      if (!grp_enabled) return i;
    }
    for (std::size_t i = 0; i < slots.size(); ++i) {
      if (!slots[i].enabled) return i;
    }
    return slots.size();
  }

  void MaybeScaleSlots(std::uint64_t now_us) {
    if (!cfg.lazy_scale || !engine || failed) return;
    if (!HasLazyScaleTraffic()) return;
    std::size_t pick = PickNextDisabledSlot();
    if (pick >= slots.size()) {
      next_scale_us = 0;
      return;
    }
    if (next_scale_us == 0) {
      next_scale_us =
          now_us + RandomRangeU64(kLazyScaleMinUs, kLazyScaleMaxUs);
      return;
    }
    if (now_us < next_scale_us) return;

    slots[pick].enabled = true;
    slots[pick].backoff_us = kReconnectMinUs;
    slots[pick].next_connect_us = 0;
    DialSlot(&slots[pick], now_us);
    if (HasDisabledSlot()) {
      next_scale_us =
          now_us + RandomRangeU64(kLazyScaleMinUs, kLazyScaleMaxUs);
    } else {
      next_scale_us = 0;
    }
  }

  void MaybeIdleShrink(std::uint64_t now_us) {
    if (!engine || failed) return;
    bool busy = (engine->ActiveStreamCount() > 0 || !tcp_handles.empty() ||
                 !udp_handles.empty());
    if (busy) {
      last_activity_us = now_us;
      idle_since_us = 0;
      return;
    }
    if (!cfg.lazy_scale) return;
    next_scale_us = 0;
    if (!HasNonPrimaryEnabledSlot()) {
      idle_since_us = 0;
      return;
    }
    if (idle_since_us == 0) {
      idle_since_us = now_us;
      idle_shrink_delay_us =
          RandomRangeU64(kIdleShrinkMinUs, kIdleShrinkMaxUs);
      return;
    }
    if (now_us < idle_since_us + idle_shrink_delay_us) return;

    for (std::size_t i = slots.size(); i > 0; --i) {
      SubflowSlot& sl = slots[i - 1u];
      if (sl.is_primary || !sl.enabled) continue;
      sl.enabled = false;
      if (sl.pending_sf) {
        CloseSubflowPtr(&sl.pending_sf, sl.pending_sf->state == kSfBindSent);
      }
      if (sl.sf) {
        if (sl.sf->state == kSfActive) {
          std::uint32_t sf_id = sl.sf->subflow_id;
          sl.sf->state = kSfDraining;
          draining_sfs.push_back(std::move(sl.sf));
          engine->DrainSubflow(sf_id, kDrainIdle, now_us);
        } else if (sl.sf->state == kSfDraining) {
          draining_sfs.push_back(std::move(sl.sf));
        } else {
          CloseSubflowPtr(&sl.sf, sl.sf->state == kSfBindSent);
        }
      }
      break;
    }
    if (HasNonPrimaryEnabledSlot()) {
      idle_since_us = now_us;
      idle_shrink_delay_us =
          RandomRangeU64(kIdleShrinkMinUs, kIdleShrinkMaxUs);
    } else {
      idle_since_us = 0;
    }
  }

  void MaybeRotateSlots(std::uint64_t now_us) {
    if (cfg.rotate_s <= 0 || !engine || failed) return;
    for (std::size_t i = 0; i < slots.size(); ++i) {
      SubflowSlot& sl = slots[i];
      if (!sl.enabled || !sl.sf || sl.sf->state != kSfActive || sl.pending_sf) {
        continue;
      }
      if (now_us < sl.rotate_retry_us) continue;
      const SubflowState* st = engine->FindSubflow(sl.sf->subflow_id);
      bool time_due =
          (sl.sf->rotate_at_us > 0 && now_us >= sl.sf->rotate_at_us);
      bool bytes_due =
          (sl.sf->rotate_at_bytes > 0 && st != NULL &&
           (st->tx_bytes_sent + st->rx_bytes_total) >= sl.sf->rotate_at_bytes);
      if (time_due || bytes_due) {
        DialPendingSlot(&sl, now_us);
      }
    }
  }

  void Tick(std::uint64_t now_us) {
    if (failed) return;
    for (std::size_t i = 0; i < slots.size(); ++i) {
      SubflowSlot* sl = &slots[i];
      if (!sl->enabled) continue;
      if (!sl->sf && !sl->pending_sf) {
        if (now_us >= sl->next_connect_us) {
          DialSlot(sl, now_us);
        }
        continue;
      }
      if (sl->sf) {
        ClientSubflow* sf = sl->sf.get();
        if ((sf->state == kSfConnecting || sf->state == kSfHandshaking ||
             sf->state == kSfBindSent) &&
            now_us >= sf->created_us &&
            (now_us - sf->created_us) > kBindTimeoutUs) {
          DropSlotSubflow(sl, now_us, sf->state == kSfBindSent);
        } else if (sf->transport && sf->transport->Pending()) {
          ReadSubflowFrames(sl, now_us);
        }
      }
      if (sl->pending_sf) {
        ClientSubflow* psf = sl->pending_sf.get();
        if ((psf->state == kSfConnecting || psf->state == kSfHandshaking ||
             psf->state == kSfBindSent) &&
            now_us >= psf->created_us &&
            (now_us - psf->created_us) > kBindTimeoutUs) {
          DropPendingSubflow(sl, now_us, psf->state == kSfBindSent);
        } else if (psf->transport && psf->transport->Pending()) {
          ReadPendingFrames(sl, now_us);
        }
      }
    }
    for (std::size_t k = draining_sfs.size(); k > 0; --k) {
      ClientSubflow* dsf = draining_sfs[k - 1u].get();
      if (dsf != NULL && dsf->transport && dsf->transport->Pending()) {
        ReadDrainingFrames(k - 1u, now_us);
      }
    }

    MaybeScaleSlots(now_us);
    MaybeIdleShrink(now_us);
    MaybeRotateSlots(now_us);
    TryOpenPendingStreams(now_us);
    FlushEarlyUdp(now_us);
    PumpAndFlush(now_us);
  }

  bool PollSlot(SubflowSlot* sl, short revents, std::uint64_t now_us) {
    if (sl == NULL || !sl->sf || !sl->sf->transport) return false;
    ClientSubflow* sf = sl->sf.get();
    bool activity = false;

    if (sf->state == kSfConnecting) {
      if ((revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
        activity = true;
        int rc = sf->transport->CheckConnect();
        if (rc == 1) {
          sf->state = kSfHandshaking;
          DriveHandshake(sl, now_us);
        } else if (rc < 0) {
          DropSlotSubflow(sl, now_us, false);
        }
      }
      return activity;
    }

    if (sf->state == kSfHandshaking) {
      if ((revents & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
        activity = true;
        DriveHandshake(sl, now_us);
      }
      return activity;
    }

    if ((revents & (POLLIN | POLLERR | POLLHUP)) != 0 ||
        sf->transport->Pending()) {
      if (ReadSubflowFrames(sl, now_us)) {
        activity = true;
      }
      if (!sl->sf) return true;
    }

    if ((revents & POLLOUT) != 0 &&
        (sf->HasTxPending() || sf->transport->WantWrite())) {
      if (FlushSubflowTx(sl, now_us)) {
        activity = true;
      }
    }
    return activity;
  }

  bool PollPendingSlot(SubflowSlot* sl, short revents, std::uint64_t now_us) {
    if (sl == NULL || !sl->pending_sf || !sl->pending_sf->transport) {
      return false;
    }
    ClientSubflow* psf = sl->pending_sf.get();
    bool activity = false;

    if (psf->state == kSfConnecting) {
      if ((revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
        activity = true;
        int rc = psf->transport->CheckConnect();
        if (rc == 1) {
          psf->state = kSfHandshaking;
          DrivePendingHandshake(sl, now_us);
        } else if (rc < 0) {
          DropPendingSubflow(sl, now_us, false);
        }
      }
      return activity;
    }

    if (psf->state == kSfHandshaking) {
      if ((revents & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
        activity = true;
        DrivePendingHandshake(sl, now_us);
      }
      return activity;
    }

    if ((revents & (POLLIN | POLLERR | POLLHUP)) != 0 ||
        psf->transport->Pending()) {
      if (ReadPendingFrames(sl, now_us)) {
        activity = true;
      }
      if (!sl->pending_sf) return true;
    }

    if ((revents & POLLOUT) != 0 &&
        (psf->HasTxPending() || psf->transport->WantWrite())) {
      if (FlushPendingTx(sl, now_us)) {
        activity = true;
      }
    }
    return activity;
  }

  bool PollDrainingSubflow(std::size_t idx, short revents,
                           std::uint64_t now_us) {
    if (idx >= draining_sfs.size() || !draining_sfs[idx] ||
        !draining_sfs[idx]->transport) {
      return false;
    }
    ClientSubflow* dsf = draining_sfs[idx].get();
    std::uint32_t sf_id = dsf->subflow_id;
    bool activity = false;

    if ((revents & (POLLIN | POLLERR | POLLHUP)) != 0 ||
        dsf->transport->Pending()) {
      if (ReadDrainingFrames(idx, now_us)) {
        activity = true;
      }
      if (idx >= draining_sfs.size() || !draining_sfs[idx] ||
          draining_sfs[idx]->subflow_id != sf_id) {
        return true;
      }
    }

    if ((revents & POLLOUT) != 0 &&
        (dsf->HasTxPending() || dsf->transport->WantWrite())) {
      if (FlushDrainingTx(idx, now_us)) {
        activity = true;
      }
    }
    return activity;
  }

  void MarkFailed() {
    if (failed) return;
    failed = true;
    CloseAllSubflows(true);
    for (std::size_t i = 0; i < tcp_handles.size(); ++i) {
      tcp_handles[i]->failed = true;
      tcp_handles[i]->session.reset();
    }
    tcp_handles.clear();
    for (std::size_t i = 0; i < udp_handles.size(); ++i) {
      udp_handles[i]->failed = true;
      udp_handles[i]->early_tx.clear();
      udp_handles[i]->session.reset();
    }
    udp_handles.clear();
  }

  std::uint16_t AllocUdpSid() {
    for (int tries = 0; tries < 65535; ++tries) {
      std::uint16_t cand = next_udp_sid++;
      if (cand == 0) cand = next_udp_sid++;
      bool used = false;
      for (std::size_t i = 0; i < udp_handles.size(); ++i) {
        if (udp_handles[i]->sid == cand) {
          used = true;
          break;
        }
      }
      if (!used) return cand;
    }
    return 0;
  }

  void DetachTcp(const StreamHandleState* h) {
    for (std::size_t i = 0; i < tcp_handles.size(); ++i) {
      if (tcp_handles[i].get() == h) {
        tcp_handles.erase(tcp_handles.begin() + static_cast<std::ptrdiff_t>(i));
        break;
      }
    }
  }

  void DetachUdp(const UdpHandleState* h) {
    for (std::size_t i = 0; i < udp_handles.size(); ++i) {
      if (udp_handles[i].get() == h) {
        udp_handles.erase(udp_handles.begin() + static_cast<std::ptrdiff_t>(i));
        break;
      }
    }
  }
};

}  // namespace

// ======================== TcpStream ========================

struct TcpStream::Impl {
  std::shared_ptr<StreamHandleState> state;
};

TcpStream::TcpStream(Impl* impl) : impl_(impl) {}

TcpStream::~TcpStream() {
  Close();
  delete impl_;
}

bool TcpStream::Ready() const {
  if (impl_ == NULL || !impl_->state) return false;
  const StreamHandleState* h = impl_->state.get();
  if (h->closed || h->failed || !h->opened) return false;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return false;
  return s->engine->StreamReady(h->stream_id);
}

bool TcpStream::Failed() const {
  if (impl_ == NULL || !impl_->state) return true;
  const StreamHandleState* h = impl_->state.get();
  if (h->failed) return true;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return true;
  if (h->opened) {
    return s->engine->StreamFailed(h->stream_id);
  }
  return false;
}

bool TcpStream::PeerFin() const {
  if (impl_ == NULL || !impl_->state) return false;
  const StreamHandleState* h = impl_->state.get();
  if (!h->opened) return false;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return false;
  return s->engine->StreamPeerFin(h->stream_id);
}

int TcpStream::Read(std::uint8_t* buf, std::size_t cap) {
  if (impl_ == NULL || !impl_->state) return -1;
  StreamHandleState* h = impl_->state.get();
  if (h->closed || h->failed) return -1;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return -1;
  if (!h->opened) return 0;

  std::uint64_t now_us = NowUs();
  int n = s->engine->ReadStream(h->stream_id, buf, cap, now_us);
  if (n > 0) {
    s->DrainEngineAndFlush(now_us);
  }
  return n;
}

int TcpStream::Write(const std::uint8_t* data, std::size_t n) {
  if (impl_ == NULL || !impl_->state) return -1;
  StreamHandleState* h = impl_->state.get();
  if (h->closed || h->failed) return -1;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return -1;
  if (!h->opened) return 0;

  std::uint64_t now_us = NowUs();
  int written = s->engine->WriteStream(h->stream_id, data, n, now_us);
  if (written > 0) {
    s->PumpAndFlush(now_us);
  }
  return written;
}

void TcpStream::HalfClose() {
  if (impl_ == NULL || !impl_->state) return;
  StreamHandleState* h = impl_->state.get();
  if (h->closed || h->failed || !h->opened) return;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return;

  std::uint64_t now_us = NowUs();
  s->engine->HalfCloseStream(h->stream_id, now_us);
  s->PumpAndFlush(now_us);
}

void TcpStream::Close() {
  if (impl_ == NULL || !impl_->state) return;
  StreamHandleState* h = impl_->state.get();
  if (h->closed) return;
  h->closed = true;

  std::shared_ptr<ClientSession> s = h->session.lock();
  if (s) {
    if (h->opened && !s->failed && s->engine) {
      StreamLifecycle st = s->engine->GetStreamState(h->stream_id);
      bool cleanly_closed =
          (st == kStreamClosed || st == kStreamRstSentWaitAck ||
           (st == kStreamFinSentWaitAck && s->engine->StreamPeerFin(h->stream_id)));
      if (!cleanly_closed && s->engine->StreamExists(h->stream_id)) {
        std::uint64_t now_us = NowUs();
        s->engine->ResetStream(h->stream_id, kRstPeerRst, now_us);
        s->PumpAndFlush(now_us);
      }
    }
    s->DetachTcp(h);
  }
  h->session.reset();
}

std::size_t TcpStream::RxAvail() const {
  if (impl_ == NULL || !impl_->state) return 0;
  const StreamHandleState* h = impl_->state.get();
  if (!h->opened) return 0;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return 0;
  return s->engine->StreamRxAvail(h->stream_id);
}

std::size_t TcpStream::TxPending() const {
  if (impl_ == NULL || !impl_->state) return 0;
  const StreamHandleState* h = impl_->state.get();
  if (!h->opened) return 0;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return 0;
  return s->engine->StreamTxPending(h->stream_id);
}

// ======================== UdpSession ========================

struct UdpSession::Impl {
  std::shared_ptr<UdpHandleState> state;
};

UdpSession::UdpSession(Impl* impl) : impl_(impl) {}

UdpSession::~UdpSession() {
  Close();
  delete impl_;
}

bool UdpSession::Ready() const {
  if (impl_ == NULL || !impl_->state) return false;
  const UdpHandleState* h = impl_->state.get();
  if (h->closed || h->failed) return false;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return false;
  return s->engine->ActiveSubflowCount() > 0;
}

bool UdpSession::Failed() const {
  if (impl_ == NULL || !impl_->state) return true;
  const UdpHandleState* h = impl_->state.get();
  if (h->closed || h->failed) return true;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return true;
  return false;
}

bool UdpSession::Send(const std::string& host, std::uint16_t port,
                      const std::uint8_t* data, std::size_t n) {
  if (impl_ == NULL || !impl_->state) return false;
  UdpHandleState* h = impl_->state.get();
  if (h->closed || h->failed) return false;
  if (n > kMaxPayloadUdpDg || (n > 0 && data == NULL)) return false;

  std::shared_ptr<ClientSession> s = h->session.lock();
  if (!s || s->failed || !s->engine) return false;

  AddrPort ap;
  if (!MakeAddrPortFromHost(host, port, &ap)) return false;

  std::uint64_t now_us = NowUs();
  if (s->engine->ActiveSubflowCount() == 0) {
    if (h->early_tx.size() >= kMaxUdpEarlyQueue) return false;
    EarlyUdpDg dg;
    dg.target = ap;
    if (n > 0) dg.payload.assign(data, data + n);
    h->early_tx.push_back(EarlyUdpDg());
    h->early_tx.back().target = dg.target;
    h->early_tx.back().payload.swap(dg.payload);
    return true;
  }

  s->FlushEarlyUdp(now_us);
  if (!s->engine->SendUdp(h->sid, ap, data, n, now_us)) {
    return false;
  }
  s->DrainEngineAndFlush(now_us);
  return true;
}

bool UdpSession::Recv(std::string* host, std::uint16_t* port,
                      std::vector<std::uint8_t>* payload) {
  if (impl_ == NULL || !impl_->state) return false;
  UdpHandleState* h = impl_->state.get();
  if (h->rx_queue.empty()) return false;
  RxUdpDg& dg = h->rx_queue.front();
  if (host != NULL) *host = dg.host;
  if (port != NULL) *port = dg.port;
  if (payload != NULL) payload->swap(dg.payload);
  h->rx_queue.pop_front();
  return true;
}

void UdpSession::Close() {
  if (impl_ == NULL || !impl_->state) return;
  UdpHandleState* h = impl_->state.get();
  if (h->closed) return;
  h->closed = true;
  std::shared_ptr<ClientSession> s = h->session.lock();
  if (s) {
    s->DetachUdp(h);
  }
  h->session.reset();
  h->early_tx.clear();
  h->rx_queue.clear();
}

// ======================== Pool ========================

struct Pool::Impl {
  std::vector<std::shared_ptr<ClientSession> > sessions;
  std::unordered_map<std::string, std::size_t> rr_index;

  ~Impl() {
    for (std::size_t i = 0; i < sessions.size(); ++i) {
      sessions[i]->MarkFailed();
    }
    sessions.clear();
  }

  std::shared_ptr<ClientSession> SelectOrCreate(const ClientCfg& cfg,
                                                std::uint64_t now_us) {
    if (!ValidateClientCfg(cfg)) return std::shared_ptr<ClientSession>();
    int max_slots = cfg.sessions;
    if (max_slots < 1) max_slots = 1;
    if (max_slots > 8) max_slots = 8;

    std::string key = MakeCfgKey(cfg);
    std::vector<std::shared_ptr<ClientSession> > matching;
    for (std::size_t i = 0; i < sessions.size(); ++i) {
      ClientSession* s = sessions[i].get();
      if (s->failed || s->cfg_key != key) continue;
      if (!s->retiring && s->engine &&
          s->engine->NextClientStreamId() >= kStreamIdRetireThreshold) {
        s->retiring = true;
      }
      if (!s->retiring) {
        matching.push_back(sessions[i]);
      }
    }

    if (matching.size() < static_cast<std::size_t>(max_slots)) {
      std::shared_ptr<ClientSession> fresh(new ClientSession(cfg, key));
      if (fresh->Start(now_us)) {
        sessions.push_back(fresh);
        return fresh;
      }
      fresh->MarkFailed();
      if (matching.empty()) return std::shared_ptr<ClientSession>();
    }

    std::size_t& cur = rr_index[key];
    std::shared_ptr<ClientSession> picked = matching[cur % matching.size()];
    ++cur;
    return picked;
  }

  void ReapFailed() {
    std::size_t i = 0;
    while (i < sessions.size()) {
      ClientSession* s = sessions[i].get();
      bool retire_done =
          s->retiring && s->tcp_handles.empty() && s->udp_handles.empty() &&
          (!s->engine || s->engine->ActiveStreamCount() == 0);
      if (retire_done) {
        s->MarkFailed();
      }
      if (s->failed) {
        sessions.erase(sessions.begin() + static_cast<std::ptrdiff_t>(i));
      } else {
        ++i;
      }
    }
  }
};

Pool::Pool() : impl_(new Impl()) {}

Pool::~Pool() { delete impl_; }

TcpStream* Pool::OpenTcp(const ClientCfg& cfg, const std::string& host,
                         std::uint16_t port) {
  if (host.empty() || port == 0) return NULL;
  AddrPort ap;
  if (!MakeAddrPortFromHost(host, port, &ap)) return NULL;

  std::uint64_t now_us = NowUs();
  std::shared_ptr<ClientSession> s = impl_->SelectOrCreate(cfg, now_us);
  if (!s) return NULL;

  std::shared_ptr<StreamHandleState> hs(new StreamHandleState());
  hs->session = s;
  hs->target = ap;
  hs->created_us = now_us;

  if (s->engine && s->engine->ActiveSubflowCount() > 0 &&
      s->engine->CanOpenStream()) {
    std::uint32_t sid = s->engine->OpenStream(ap, now_us);
    if (sid != 0) {
      hs->stream_id = sid;
      hs->opened = true;
    }
  }

  s->tcp_handles.push_back(hs);
  if (hs->opened) {
    s->PumpAndFlush(now_us);
  }

  TcpStream::Impl* timpl = new TcpStream::Impl();
  timpl->state = hs;
  return new TcpStream(timpl);
}

UdpSession* Pool::OpenUdp(const ClientCfg& cfg) {
  std::uint64_t now_us = NowUs();
  std::shared_ptr<ClientSession> s = impl_->SelectOrCreate(cfg, now_us);
  if (!s) return NULL;

  std::uint16_t sid = s->AllocUdpSid();
  if (sid == 0) return NULL;

  std::shared_ptr<UdpHandleState> us(new UdpHandleState());
  us->session = s;
  us->sid = sid;
  s->udp_handles.push_back(us);

  UdpSession::Impl* uimpl = new UdpSession::Impl();
  uimpl->state = us;
  return new UdpSession(uimpl);
}

namespace {

void AppendSubflowPoll(const ClientSubflow* sf,
                       std::vector<net::PollFd>* pfds) {
  if (sf == NULL || sf->state == kSfClosed || !sf->transport) return;
  net::Socket fd = sf->transport->Fd();
  if (fd == net::kInvalidSocket) return;

  net::PollFd pfd;
  pfd.fd = fd;
  pfd.events = POLLIN;
  if (sf->state == kSfConnecting || sf->transport->WantWrite() ||
      sf->HasTxPending()) {
    pfd.events = static_cast<short>(pfd.events | POLLOUT);
  }
  pfd.revents = 0;
  pfds->push_back(pfd);
}

void ConsiderWakeUs(std::uint64_t target_us, std::uint64_t now_us,
                    int* min_ms) {
  if (target_us <= now_us) {
    if (*min_ms > 1) *min_ms = 1;
    return;
  }
  std::uint64_t diff_ms = (target_us - now_us + 999ull) / 1000ull;
  if (diff_ms < static_cast<std::uint64_t>(*min_ms)) {
    *min_ms = static_cast<int>(diff_ms);
  }
}

}  // namespace

void Pool::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (pfds == NULL) return;
  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    const ClientSession* s = impl_->sessions[i].get();
    if (s->failed) continue;
    for (std::size_t j = 0; j < s->slots.size(); ++j) {
      AppendSubflowPoll(s->slots[j].sf.get(), pfds);
      AppendSubflowPoll(s->slots[j].pending_sf.get(), pfds);
    }
    for (std::size_t k = 0; k < s->draining_sfs.size(); ++k) {
      AppendSubflowPoll(s->draining_sfs[k].get(), pfds);
    }
  }
}

bool Pool::Poll(const std::vector<net::PollFd>& pfds) {
  std::uint64_t now_us = NowUs();
  std::unordered_map<net::Socket, short> ready_map;
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if (pfds[i].revents != 0) {
      ready_map[pfds[i].fd] =
          static_cast<short>(ready_map[pfds[i].fd] | pfds[i].revents);
    }
  }

  bool activity = false;
  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    ClientSession* s = impl_->sessions[i].get();
    if (s->failed) continue;

    for (std::size_t j = 0; j < s->slots.size(); ++j) {
      SubflowSlot* sl = &s->slots[j];
      if (sl->sf && sl->sf->transport) {
        net::Socket fd = sl->sf->transport->Fd();
        short rev = 0;
        std::unordered_map<net::Socket, short>::const_iterator it =
            ready_map.find(fd);
        if (it != ready_map.end()) rev = it->second;
        if (rev != 0 || sl->sf->transport->Pending()) {
          if (s->PollSlot(sl, rev, now_us)) {
            activity = true;
          }
        }
      }
      if (sl->pending_sf && sl->pending_sf->transport) {
        net::Socket fd = sl->pending_sf->transport->Fd();
        short rev = 0;
        std::unordered_map<net::Socket, short>::const_iterator it =
            ready_map.find(fd);
        if (it != ready_map.end()) rev = it->second;
        if (rev != 0 || sl->pending_sf->transport->Pending()) {
          if (s->PollPendingSlot(sl, rev, now_us)) {
            activity = true;
          }
        }
      }
    }

    for (std::size_t k = s->draining_sfs.size(); k > 0; --k) {
      ClientSubflow* dsf = s->draining_sfs[k - 1u].get();
      if (dsf == NULL || !dsf->transport) continue;
      net::Socket fd = dsf->transport->Fd();
      short rev = 0;
      std::unordered_map<net::Socket, short>::const_iterator it =
          ready_map.find(fd);
      if (it != ready_map.end()) rev = it->second;
      if (rev != 0 || dsf->transport->Pending()) {
        if (s->PollDrainingSubflow(k - 1u, rev, now_us)) {
          activity = true;
        }
      }
    }

    s->MaybeScaleSlots(now_us);
    s->MaybeIdleShrink(now_us);
    s->MaybeRotateSlots(now_us);

    if (s->CloseRequestedSubflows(now_us)) {
      activity = true;
    }
    if (s->engine && s->engine->SessionFailed()) {
      s->MarkFailed();
      continue;
    }
    s->TryOpenPendingStreams(now_us);
    s->FlushEarlyUdp(now_us);
    if (s->engine) {
      s->engine->Pump(now_us);
    }
    if (s->CloseRequestedSubflows(now_us)) {
      activity = true;
      if (s->engine && !s->engine->SessionFailed()) {
        s->engine->Pump(now_us);
        (void)s->CloseRequestedSubflows(now_us);
      }
    }
    if (s->DrainEngineAndFlush(now_us)) {
      activity = true;
    }
    s->DrainInboundUdp();
    if (s->engine && s->engine->SessionFailed()) {
      s->MarkFailed();
    }
  }
  impl_->ReapFailed();
  return activity;
}

void Pool::Tick() {
  std::uint64_t now_us = NowUs();
  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    impl_->sessions[i]->Tick(now_us);
  }
  impl_->ReapFailed();
}

void Pool::RetireAll() {
  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    impl_->sessions[i]->MarkFailed();
  }
  impl_->ReapFailed();
}

int Pool::NextWaitMs() const {
  if (impl_->sessions.empty()) return 1000;
  std::uint64_t now_us = NowUs();
  int min_ms = 50;

  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    const ClientSession* s = impl_->sessions[i].get();
    if (s->failed) continue;
    for (std::size_t j = 0; j < s->slots.size(); ++j) {
      const SubflowSlot& sl = s->slots[j];
      if (sl.sf && sl.sf->transport && sl.sf->transport->Pending()) {
        return 0;
      }
      if (sl.pending_sf && sl.pending_sf->transport &&
          sl.pending_sf->transport->Pending()) {
        return 0;
      }
      if (!sl.enabled) continue;
      if (!sl.sf && !sl.pending_sf) {
        ConsiderWakeUs(sl.next_connect_us, now_us, &min_ms);
      }
      if (sl.sf && sl.sf->state == kSfActive && !sl.pending_sf &&
          s->cfg.rotate_s > 0 && sl.sf->rotate_at_us > 0) {
        std::uint64_t wake_us = sl.sf->rotate_at_us;
        if (sl.rotate_retry_us > wake_us) wake_us = sl.rotate_retry_us;
        ConsiderWakeUs(wake_us, now_us, &min_ms);
      }
    }
    for (std::size_t k = 0; k < s->draining_sfs.size(); ++k) {
      const ClientSubflow* dsf = s->draining_sfs[k].get();
      if (dsf != NULL && dsf->transport && dsf->transport->Pending()) {
        return 0;
      }
    }
    if (s->cfg.lazy_scale && s->HasDisabledSlot() && s->HasLazyScaleTraffic()) {
      if (s->next_scale_us == 0) {
        min_ms = std::min(min_ms, 1);
      } else {
        ConsiderWakeUs(s->next_scale_us, now_us, &min_ms);
      }
    }
    if (s->engine) {
      int ew = s->engine->NextWaitMs(now_us);
      if (ew < min_ms) min_ms = ew;
    }
  }
  if (min_ms < 0) min_ms = 0;
  if (min_ms > 50) min_ms = 50;
  return min_ms;
}

std::string Pool::SessionsJson() const {
  std::string out = "[";
  bool first = true;
  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    const ClientSession* s = impl_->sessions[i].get();
    if (s->failed || !s->engine) continue;
    if (!first) out.push_back(',');
    first = false;
    char buf[192];
    std::snprintf(
        buf, sizeof(buf),
        "{\"session_id\":%llu,\"active_subflows\":%llu,"
        "\"active_streams\":%llu,\"rx_pool\":%llu,\"tx_pool\":%llu}",
        static_cast<unsigned long long>(s->engine->SessionId()),
        static_cast<unsigned long long>(s->engine->ActiveSubflowCount()),
        static_cast<unsigned long long>(s->engine->ActiveStreamCount()),
        static_cast<unsigned long long>(s->engine->RxPoolUsed()),
        static_cast<unsigned long long>(s->engine->TxPoolUsed()));
    out.append(buf);
  }
  out.push_back(']');
  return out;
}

std::size_t Pool::SessionCount() const { return impl_->sessions.size(); }

// ======================== SelfCheck ========================

namespace {

bool SelfCheckHeaderLimits() {
  FrameHeader ok_pad;
  ok_pad.type = kFrameStreamChunk;
  ok_pad.flags = kFlagPadded;
  ok_pad.stream_id = 2u;
  ok_pad.payload_len = 69642u;
  if (!ValidateFrameHeader(ok_pad)) return false;

  FrameHeader bad_pad = ok_pad;
  bad_pad.payload_len = 69643u;
  if (ValidateFrameHeader(bad_pad)) return false;

  FrameHeader ok_unpad;
  ok_unpad.type = kFrameStreamChunk;
  ok_unpad.flags = 0;
  ok_unpad.stream_id = 2u;
  ok_unpad.payload_len = kMaxPayloadChunkUnpadded;
  if (!ValidateFrameHeader(ok_unpad)) return false;

  FrameHeader bad_unpad = ok_unpad;
  bad_unpad.payload_len = kMaxPayloadChunkUnpadded + 1u;
  if (ValidateFrameHeader(bad_unpad)) return false;

  return true;
}

bool SelfCheckUdpDomainVector() {
  const std::uint8_t kPayload[4] = {0xABu, 0xCDu, 0x01u, 0x00u};
  const std::uint8_t kExpected[31] = {
      0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x15u,
      0x00u, 0x07u, 0x03u, 0x0Bu, 0x64u, 0x6Eu, 0x73u, 0x2Eu, 0x65u, 0x78u,
      0x61u, 0x6Du, 0x70u, 0x6Cu, 0x65u, 0x00u, 0x35u, 0xABu, 0xCDu, 0x01u,
      0x00u
  };

  UdpDgFrame dg;
  dg.sid = 0x0007u;
  if (!MakeAddrPortFromHost("dns.example", 53u, &dg.target)) return false;
  dg.payload = kPayload;
  dg.payload_len = sizeof(kPayload);

  std::vector<std::uint8_t> wire;
  if (!EncodeUdpDg(dg, &wire)) return false;
  if (wire.size() != sizeof(kExpected)) return false;
  if (std::memcmp(&wire[0], kExpected, sizeof(kExpected)) != 0) return false;

  FrameHeader hdr;
  DecodeFrameHeader(&wire[0], &hdr);
  if (!ValidateFrameHeader(hdr)) return false;

  UdpDgFrame dec;
  if (!DecodeUdpDg(hdr, &wire[kFrameHeaderLen], wire.size() - kFrameHeaderLen,
                   &dec)) {
    return false;
  }
  if (dec.sid != 0x0007u || dec.target.port != 53u) return false;
  if (AddrPortHostString(dec.target) != "dns.example") return false;
  if (dec.payload_len != sizeof(kPayload)) return false;
  return std::memcmp(dec.payload, kPayload, sizeof(kPayload)) == 0;
}

bool SelfCheckAddrPortRoundTrip() {
  const char* hosts[3] = {"198.51.100.20", "2001:db8::1", "dns.example"};
  const std::uint16_t ports[3] = {443u, 8443u, 53u};
  for (int i = 0; i < 3; ++i) {
    AddrPort ap;
    if (!MakeAddrPortFromHost(hosts[i], ports[i], &ap)) return false;
    std::vector<std::uint8_t> encoded;
    if (!EncodeAddrPort(ap, &encoded)) return false;
    AddrPort dec;
    std::size_t consumed = 0;
    if (!DecodeAddrPort(&encoded[0], encoded.size(), &dec, &consumed)) {
      return false;
    }
    if (consumed != encoded.size() || dec != ap) return false;
    if (AddrPortHostString(dec) != hosts[i]) return false;
  }
  return true;
}

}  // namespace

bool SelfCheck() {
  return SelfCheckHeaderLimits() && SelfCheckUdpDomainVector() &&
         SelfCheckAddrPortRoundTrip();
}

}  // namespace tcpmesh
}  // namespace pcli
