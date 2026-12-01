#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/net/hy2m_lite.hpp"

#include "net/hy2m_lite_engine.hpp"
#include "net/hy2m_lite_wire.hpp"
#include "pcli/outbound/registry.hpp"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <vector>

namespace pcli {
namespace hy2ml {

namespace {

const outbound::AutoReg kHy2mlReg("hy2meshlite");

const int kBurst = 64;
const int kMaxFlushBatches = 8;
const int kSockBufBytes = 8 * 1024 * 1024;
const std::size_t kMaxUdpRxQueue = 256;
const std::uint8_t kNoPath = 0xFFu;

const std::uint64_t kHelloRetryUs = 500000ull;
const std::uint64_t kHelloTimeoutUs = 10000000ull;
const std::uint64_t kRxIdleDeadUs = 30000000ull;
const std::uint64_t kPingIntervalUs = 5000000ull;
const std::uint64_t kUnverifiedPingUs = 1000000ull;
const std::uint64_t kHopVerifyTimeoutUs = 5000000ull;
const std::uint64_t kHopDrainUs = 5000000ull;

enum SessionState {
  kSessHandshaking = 0,
  kSessReady = 1,
  kSessFailed = 2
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

class FastRng {
 public:
  FastRng() : state_(0) { Seed(); }

  std::uint64_t Next64() {
    std::uint64_t x = state_;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state_ = x;
    return x;
  }

  std::uint32_t Next32() { return static_cast<std::uint32_t>(Next64() >> 32); }

 private:
  void Seed() {
    std::uint64_t s = 0;
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      ssize_t n = ::read(fd, &s, sizeof(s));
      (void)n;
      ::close(fd);
    }
    if (s == 0) {
      s = NowUs() ^ (static_cast<std::uint64_t>(::getpid()) << 16) ^
          0x9e3779b97f4a7c15ull;
    }
    state_ = (s == 0) ? 0x123456789abcdef0ull : s;
  }

  std::uint64_t state_;
};

void AppendU32(std::string* out, std::uint32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), ":%u", static_cast<unsigned>(v));
  out->append(buf);
}

void AppendU64(std::string* out, std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), ":%llu", static_cast<unsigned long long>(v));
  out->append(buf);
}

std::string MakeCfgKey(const Cfg& cfg) {
  std::string key;
  key.reserve(256);
  key.append(cfg.auth);
  key.push_back('|');
  key.append(cfg.egress);
  AppendU32(&key, cfg.server_be);
  AppendU32(&key, cfg.port);
  AppendU32(&key, static_cast<std::uint32_t>(cfg.paths));
  AppendU32(&key, static_cast<std::uint32_t>(cfg.paths_up));
  AppendU32(&key, static_cast<std::uint32_t>(cfg.paths_down));
  AppendU32(&key, static_cast<std::uint32_t>(cfg.sessions));
  AppendU64(&key, cfg.hop_us);
  key.push_back(cfg.fec_auto ? '1' : '0');
  key.append("|U");
  for (std::size_t i = 0; i < cfg.up.size(); ++i) {
    AppendU32(&key, cfg.up[i].ip_be);
    AppendU32(&key, cfg.up[i].port);
  }
  key.append("|D");
  for (std::size_t i = 0; i < cfg.down.size(); ++i) {
    AppendU32(&key, cfg.down[i].ip_be);
    AppendU32(&key, cfg.down[i].port);
  }
  return key;
}

net::Socket OpenUdpPathSocket(std::uint32_t ip_be, std::uint16_t port,
                              const std::string& egress) {
  if (ip_be == 0 || port == 0) return net::kInvalidSocket;
  net::Socket fd = net::CreateSocket(AF_INET, SOCK_DGRAM, 0);
  if (fd == net::kInvalidSocket) return net::kInvalidSocket;

  int buf_sz = kSockBufBytes;
  net::SetSocketOption(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
  net::SetSocketOption(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

  if (!egress.empty() && !net::BindSocketEgress(fd, egress)) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }

  struct sockaddr_in sin;
  std::memset(&sin, 0, sizeof(sin));
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = ip_be;
  sin.sin_port = htons(port);
  if (::connect(fd, reinterpret_cast<const struct sockaddr*>(&sin),
                sizeof(sin)) != 0) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  return fd;
}

struct RelayPool {
  std::uint32_t ip_be;
  std::uint8_t relay_group;
  std::vector<std::uint16_t> ports;
  RelayPool() : ip_be(0), relay_group(0) {}
};

struct PathBinding {
  bool active;
  std::uint8_t path_id;
  std::uint8_t role;
  std::uint8_t relay_group;
  std::uint32_t ip_be;
  std::uint16_t port;
  std::uint16_t src_port;
  net::Socket fd;
  std::uint64_t created_us;
  std::uint64_t last_ping_us;
  std::uint64_t drain_until_us;
  std::uint64_t bytes_sent;
  std::uint64_t bytes_recv;
  std::uint8_t hop_replaces;
  std::uint8_t hop_replaced_by;
  int ping_retries;

  PathBinding()
      : active(false),
        path_id(0),
        role(kRoleBoth),
        relay_group(0),
        ip_be(0),
        port(0),
        src_port(0),
        fd(net::kInvalidSocket),
        created_us(0),
        last_ping_us(0),
        drain_until_us(0),
        bytes_sent(0),
        bytes_recv(0),
        hop_replaces(kNoPath),
        hop_replaced_by(kNoPath),
        ping_retries(0) {}
};

struct OutBatchItem {
  std::uint8_t path_id;
  std::size_t len;
  std::uint8_t wire[kMaxWirePacket];
  OutBatchItem() : path_id(0), len(0) {}
};

struct IoScratch {
  std::uint8_t rx_buf[kBurst][kMaxWirePacket + 1];
  std::uint8_t pt_buf[kMaxPtLen];
  OutBatchItem tx_batch[kBurst];
#if defined(__linux__)
  struct iovec rx_iov[kBurst];
  struct mmsghdr rx_msgs[kBurst];
  struct iovec tx_iov[kBurst];
  struct mmsghdr tx_msgs[kBurst];
#endif
  IoScratch() {
    std::memset(rx_buf, 0, sizeof(rx_buf));
    std::memset(pt_buf, 0, sizeof(pt_buf));
#if defined(__linux__)
    std::memset(rx_msgs, 0, sizeof(rx_msgs));
    std::memset(tx_msgs, 0, sizeof(tx_msgs));
    for (int i = 0; i < kBurst; ++i) {
      rx_iov[i].iov_base = rx_buf[i];
      rx_iov[i].iov_len = kMaxWirePacket;
      rx_msgs[i].msg_hdr.msg_iov = &rx_iov[i];
      rx_msgs[i].msg_hdr.msg_iovlen = 1;
      tx_msgs[i].msg_hdr.msg_iov = &tx_iov[i];
      tx_msgs[i].msg_hdr.msg_iovlen = 1;
    }
#endif
  }
};

struct LiteSession;

}  // namespace

struct TcpStream::Impl {
  LiteSession* sess;
  std::uint16_t stream_id;
  bool opened;
  bool closed;
  bool failed;
  std::string pending_host;
  std::uint16_t pending_port;

  Impl()
      : sess(NULL),
        stream_id(0),
        opened(false),
        closed(false),
        failed(false),
        pending_port(0) {}
};

struct UdpSession::Impl {
  LiteSession* sess;
  std::uint16_t sid;
  bool closed;
  bool failed;
  std::deque<UdpDatagram> rx_queue;

  Impl() : sess(NULL), sid(0), closed(false), failed(false) {}
};

namespace {

struct LiteSession {
  Cfg cfg;
  std::string cfg_key;
  SessionState state;
  X25519KeyPair kp;
  std::uint8_t client_salt[12];
  std::uint32_t client_nonce;
  std::vector<std::uint8_t> hello_wire;
  std::uint16_t session_id;
  SessionKeys keys;
  std::unique_ptr<SessionEngine> engine;

  std::vector<RelayPool> up_relays;
  std::vector<RelayPool> down_relays;
  PathBinding paths[kMaxActivePaths];

  std::vector<TcpStream::Impl*> tcp_streams;
  std::vector<UdpSession::Impl*> udp_sessions;
  std::uint16_t next_udp_sid;

  std::uint64_t created_us;
  std::uint64_t last_hello_us;
  std::uint64_t last_rx_us;
  std::uint64_t last_hop_us;
  std::uint64_t rx_bytes;
  std::uint64_t tx_bytes;
  bool tx_blocked;
  bool has_more_tx;

  IoScratch* scratch;
  FastRng* rng;

  LiteSession(const Cfg& c, const std::string& key, IoScratch* sc, FastRng* r)
      : cfg(c),
        cfg_key(key),
        state(kSessHandshaking),
        client_nonce(0),
        session_id(0),
        next_udp_sid(1),
        created_us(0),
        last_hello_us(0),
        last_rx_us(0),
        last_hop_us(0),
        rx_bytes(0),
        tx_bytes(0),
        tx_blocked(false),
        has_more_tx(false),
        scratch(sc),
        rng(r) {
    std::memset(client_salt, 0, sizeof(client_salt));
  }

  ~LiteSession() {
    DetachAllHandles();
    for (int i = 0; i < kMaxActivePaths; ++i) {
      ClosePath(static_cast<std::uint8_t>(i));
    }
  }

  std::size_t ActiveLoad() const {
    return tcp_streams.size() + udp_sessions.size();
  }

  int ActivePathCount() const {
    int n = 0;
    for (int i = 0; i < kMaxActivePaths; ++i) {
      if (paths[i].active) ++n;
    }
    return n;
  }

  void DetachAllHandles() {
    for (std::size_t i = 0; i < tcp_streams.size(); ++i) {
      tcp_streams[i]->sess = NULL;
      tcp_streams[i]->failed = true;
    }
    tcp_streams.clear();
    for (std::size_t i = 0; i < udp_sessions.size(); ++i) {
      udp_sessions[i]->sess = NULL;
      udp_sessions[i]->failed = true;
    }
    udp_sessions.clear();
  }

  void MarkFailed() {
    if (state == kSessFailed) return;
    state = kSessFailed;
    DetachAllHandles();
    for (int i = 0; i < kMaxActivePaths; ++i) {
      ClosePath(static_cast<std::uint8_t>(i));
    }
  }

  void ClosePath(std::uint8_t pid) {
    if (pid >= kMaxActivePaths) return;
    PathBinding& p = paths[pid];
    if (p.fd != net::kInvalidSocket) {
      net::CloseSocket(p.fd);
      p.fd = net::kInvalidSocket;
    }
    if (p.active && engine) {
      engine->RemovePath(pid);
    }
    p = PathBinding();
  }

  void GroupDests(const std::vector<Dest>& dests, std::uint8_t* next_group,
                  std::vector<RelayPool>* out) {
    out->clear();
    for (std::size_t i = 0; i < dests.size(); ++i) {
      if (dests[i].ip_be == 0 || dests[i].port == 0) continue;
      std::size_t idx = out->size();
      for (std::size_t j = 0; j < out->size(); ++j) {
        if ((*out)[j].ip_be == dests[i].ip_be) {
          idx = j;
          break;
        }
      }
      if (idx == out->size()) {
        RelayPool rp;
        rp.ip_be = dests[i].ip_be;
        rp.relay_group = (*next_group)++;
        out->push_back(rp);
      }
      std::vector<std::uint16_t>& ports = (*out)[idx].ports;
      if (std::find(ports.begin(), ports.end(), dests[i].port) == ports.end()) {
        ports.push_back(dests[i].port);
      }
    }
  }

  void BuildRelayPools() {
    std::uint8_t next_group = 0;
    GroupDests(cfg.up, &next_group, &up_relays);
    GroupDests(cfg.down, &next_group, &down_relays);
    if (up_relays.empty() && cfg.server_be != 0 && cfg.port != 0) {
      RelayPool rp;
      rp.ip_be = cfg.server_be;
      rp.relay_group = next_group++;
      rp.ports.push_back(cfg.port);
      up_relays.push_back(rp);
    }
  }

  bool IsEndpointUsed(std::uint32_t ip_be, std::uint16_t port) const {
    for (int i = 0; i < kMaxActivePaths; ++i) {
      if (paths[i].active && paths[i].ip_be == ip_be &&
          paths[i].port == port) {
        return true;
      }
    }
    return false;
  }

  std::uint16_t PickPort(const RelayPool& pool, bool randomize) const {
    if (pool.ports.empty()) return 0;
    std::vector<std::uint16_t> unused;
    for (std::size_t i = 0; i < pool.ports.size(); ++i) {
      if (!IsEndpointUsed(pool.ip_be, pool.ports[i])) {
        unused.push_back(pool.ports[i]);
      }
    }
    if (!unused.empty()) {
      std::size_t idx = randomize ? (rng->Next32() % unused.size()) : 0;
      return unused[idx];
    }
    std::size_t idx = randomize ? (rng->Next32() % pool.ports.size()) : 0;
    return pool.ports[idx];
  }

  int AllocFreePathSlot() const {
    for (int i = 1; i < kMaxActivePaths; ++i) {
      if (!paths[i].active) return i;
    }
    return -1;
  }

  bool BindPath(std::uint8_t pid, std::uint8_t role, const RelayPool& pool,
                std::uint16_t port, std::uint64_t now_us) {
    if (pid >= kMaxActivePaths || paths[pid].active) return false;
    net::Socket fd = OpenUdpPathSocket(pool.ip_be, port, cfg.egress);
    if (fd == net::kInvalidSocket) return false;

    PathBinding& b = paths[pid];
    b = PathBinding();
    b.active = true;
    b.path_id = pid;
    b.role = role;
    b.relay_group = pool.relay_group;
    b.ip_be = pool.ip_be;
    b.port = port;
    b.fd = fd;
    struct sockaddr_in local_sin;
    socklen_t local_len = sizeof(local_sin);
    if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&local_sin),
                      &local_len) == 0 &&
        local_sin.sin_family == AF_INET) {
      b.src_port = ntohs(local_sin.sin_port);
    }
    b.created_us = now_us;
    b.last_ping_us = now_us;
    if (engine) {
      bool verified = (pid == 0);
      engine->AddPath(pid, role, pool.relay_group, verified);
      if (!verified) {
        engine->QueuePathPing(pid, now_us);
      }
    }
    return true;
  }

  bool StartHandshake(std::uint64_t now_us) {
    BuildRelayPools();
    // 上下行分离至少需要两个槽位，不能握手后才发现没有下行。
    if (cfg.auth.empty() || up_relays.empty() || up_relays[0].ports.empty() ||
        (!down_relays.empty() && cfg.paths < 2)) {
      state = kSessFailed;
      return false;
    }
    std::uint8_t p0_role = down_relays.empty() ? kRoleBoth : kRoleUp;
    if (!BindPath(0, p0_role, up_relays[0], up_relays[0].ports[0], now_us)) {
      state = kSessFailed;
      return false;
    }
    if (!GenerateX25519(&kp)) {
      MarkFailed();
      return false;
    }
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&client_nonce),
                   sizeof(client_nonce)) != 1) {
      MarkFailed();
      return false;
    }
    if (!EncodeClientHello(cfg.auth, kp, WallSec(), client_nonce, &hello_wire,
                           client_salt)) {
      MarkFailed();
      return false;
    }
    created_us = now_us;
    last_rx_us = now_us;
    last_hop_us = now_us;
    SendHello(now_us);
    return true;
  }

  void SendHello(std::uint64_t now_us) {
    if (!paths[0].active || paths[0].fd == net::kInvalidSocket) return;
    int sent = net::Send(paths[0].fd, hello_wire.data(), hello_wire.size());
    if (sent > 0) {
      const std::uint64_t nbytes = static_cast<std::uint64_t>(sent);
      tx_bytes += nbytes;
      paths[0].bytes_sent += nbytes;
    }
    last_hello_us = now_us;
  }

  void OpenSecondaryPaths(std::uint64_t now_us) {
    int total = cfg.paths;
    if (total < 1) total = 1;
    if (total > kMaxActivePaths) total = kMaxActivePaths;

    if (down_relays.empty()) {
      std::size_t n_rel = up_relays.size();
      for (int k = 1; k < total; ++k) {
        int slot = AllocFreePathSlot();
        if (slot < 0) break;
        const RelayPool& rp = up_relays[static_cast<std::size_t>(k) % n_rel];
        std::uint16_t port = PickPort(rp, false);
        BindPath(static_cast<std::uint8_t>(slot), kRoleBoth, rp, port, now_us);
      }
      return;
    }

    int n_up = cfg.paths_up;
    if (n_up <= 0) {
      n_up = cfg.paths_down > 0 ? total - cfg.paths_down : total / 2;
    }
    n_up = std::max(1, std::min(n_up, total - 1));
    int n_down = total - n_up;
    if (cfg.paths_down > 0) n_down = std::min(n_down, cfg.paths_down);

    // Path 0 already occupies 1 slot on up_relays[0].
    std::size_t n_up_rel = up_relays.size();
    for (int k = 1; k < n_up; ++k) {
      int slot = AllocFreePathSlot();
      if (slot < 0) break;
      const RelayPool& rp = up_relays[static_cast<std::size_t>(k) % n_up_rel];
      std::uint16_t port = PickPort(rp, false);
      BindPath(static_cast<std::uint8_t>(slot), kRoleUp, rp, port, now_us);
    }

    std::size_t n_dn_rel = down_relays.size();
    for (int k = 0; k < n_down; ++k) {
      int slot = AllocFreePathSlot();
      if (slot < 0) break;
      const RelayPool& rp = down_relays[static_cast<std::size_t>(k) % n_dn_rel];
      std::uint16_t port = PickPort(rp, false);
      BindPath(static_cast<std::uint8_t>(slot), kRoleDown, rp, port, now_us);
    }
  }

  void OnHandshakeReady(const ServerHelloInfo& sh, std::uint64_t now_us) {
    session_id = sh.session_id;
    engine.reset(new SessionEngine(true, session_id));
    engine->SetFecAuto(cfg.fec_auto);
    engine->AddPath(0, paths[0].role, paths[0].relay_group, true);
    state = kSessReady;
    last_rx_us = now_us;
    last_hop_us = now_us;

    // 首个认证包确认握手；纯 UDP 空闲会话也不必等周期保活。
    engine->QueuePathPing(0, now_us);
    OpenSecondaryPaths(now_us);

    for (std::size_t i = 0; i < tcp_streams.size(); ++i) {
      TcpStream::Impl* st = tcp_streams[i];
      if (!st->opened && !st->closed && !st->failed) {
        std::uint16_t sid =
            engine->OpenStream(st->pending_host, st->pending_port);
        if (sid == 0) {
          st->failed = true;
        } else {
          st->stream_id = sid;
          st->opened = true;
        }
      }
    }
    FlushOut(now_us);
  }

  void DrainEngineUdp() {
    if (!engine) return;
    UdpDatagram dg;
    while (engine->PopUdpDg(&dg)) {
      for (std::size_t i = 0; i < udp_sessions.size(); ++i) {
        if (udp_sessions[i]->sid == dg.sid && !udp_sessions[i]->closed) {
          if (udp_sessions[i]->rx_queue.size() < kMaxUdpRxQueue) {
            udp_sessions[i]->rx_queue.push_back(dg);
          }
          break;
        }
      }
    }
  }

  void CheckVerifiedHops(std::uint64_t now_us) {
    if (!engine) return;
    for (int i = 1; i < kMaxActivePaths; ++i) {
      PathBinding& np = paths[i];
      if (!np.active || np.hop_replaces == kNoPath) continue;
      const PathState* ps = engine->GetPath(np.path_id);
      if (ps != NULL && ps->verified) {
        engine->InheritPathBbr(np.path_id);
        std::uint8_t old_pid = np.hop_replaces;
        np.hop_replaces = kNoPath;
        if (old_pid < kMaxActivePaths && paths[old_pid].active) {
          engine->SetPathDemoted(old_pid, true);
          engine->QueuePathClose(old_pid);
          paths[old_pid].drain_until_us = now_us + kHopDrainUs;
          paths[old_pid].hop_replaced_by = kNoPath;
        }
      }
    }
  }

  void OnRecvPacket(std::uint8_t path_id, const std::uint8_t* data,
                    std::size_t len, std::uint64_t now_us) {
    if (state == kSessHandshaking) {
      ServerHelloInfo sh;
      if (path_id != 0 || !DecodeServerHello(cfg.auth, data, len, &sh)) return;
      if (sh.client_nonce != client_nonce || sh.session_id == 0) return;
      if (!DeriveSessionKeys(kp.priv, sh.server_pub, cfg.auth, client_salt,
                             sh.salt_s, &keys)) {
        return;
      }
      rx_bytes += len;
      if (path_id < kMaxActivePaths) paths[path_id].bytes_recv += len;
      OnHandshakeReady(sh, now_us);
      return;
    }
    if (state != kSessReady || !engine) return;
    PktHeader hdr;
    int pt_len = OpenPacket(keys, 1, data, len, &hdr, scratch->pt_buf,
                            sizeof(scratch->pt_buf));
    if (pt_len <= 0 || !engine->OnInPacket(now_us, path_id, hdr, scratch->pt_buf,
                                          static_cast<std::size_t>(pt_len))) return;
    if (engine->Failed()) {
      MarkFailed();
      return;
    }
    rx_bytes += len;
    if (path_id < kMaxActivePaths) paths[path_id].bytes_recv += len;
    last_rx_us = now_us;
    std::vector<PathTableEntry> ignored_tbl;
    while (engine->PopPathTable(&ignored_tbl)) {}
    DrainEngineUdp();
    CheckVerifiedHops(now_us);
  }

  bool SendBatch(std::size_t count) {
    bool blocked = false;
    std::size_t i = 0;
    while (i < count) {
      std::uint8_t pid = scratch->tx_batch[i].path_id;
      std::size_t j = i + 1;
      while (j < count && scratch->tx_batch[j].path_id == pid) ++j;

      net::Socket fd =
          (pid < kMaxActivePaths && paths[pid].active) ? paths[pid].fd : -1;
      if (fd == net::kInvalidSocket) {
        i = j;
        continue;
      }
      std::size_t run = j - i;
#if defined(__linux__)
      if (run > 1) {
        for (std::size_t k = 0; k < run; ++k) {
          scratch->tx_iov[k].iov_base = scratch->tx_batch[i + k].wire;
          scratch->tx_iov[k].iov_len = scratch->tx_batch[i + k].len;
          std::memset(&scratch->tx_msgs[k], 0, sizeof(scratch->tx_msgs[k]));
          scratch->tx_msgs[k].msg_hdr.msg_iov = &scratch->tx_iov[k];
          scratch->tx_msgs[k].msg_hdr.msg_iovlen = 1;
        }
        int sent = ::sendmmsg(fd, scratch->tx_msgs,
                              static_cast<unsigned int>(run), MSG_DONTWAIT);
        if (sent > 0) {
          for (int k = 0; k < sent; ++k) {
            const std::uint64_t nbytes = scratch->tx_msgs[k].msg_len;
            tx_bytes += nbytes;
            paths[pid].bytes_sent += nbytes;
          }
          if (static_cast<std::size_t>(sent) < run) blocked = true;
        } else if (sent < 0 && net::SocketWouldBlock(net::LastSocketError())) {
          blocked = true;
        }
        i = j;
        continue;
      }
#endif
      for (std::size_t k = i; k < j; ++k) {
        int sent = net::Send(fd, scratch->tx_batch[k].wire,
                             scratch->tx_batch[k].len);
        if (sent > 0) {
          const std::uint64_t nbytes = static_cast<std::uint64_t>(sent);
          tx_bytes += nbytes;
          paths[pid].bytes_sent += nbytes;
        } else if (sent < 0 && net::SocketWouldBlock(net::LastSocketError())) {
          blocked = true;
          break;
        }
      }
      i = j;
    }
    return !blocked;
  }

  bool FlushOut(std::uint64_t now_us) {
    if (state != kSessReady || !engine) return false;
    bool did_work = false;
    tx_blocked = false;
    has_more_tx = false;
    for (int batch = 0; batch < kMaxFlushBatches; ++batch) {
      std::size_t count = 0;
      while (count < static_cast<std::size_t>(kBurst)) {
        std::uint8_t pid = 0;
        PktHeader hdr;
        const std::uint8_t* pt_view = NULL;
        std::size_t pt_len = 0;
        if (!engine->PollOutPacketView(now_us, &pid, &hdr, &pt_view, &pt_len)) {
          break;
        }
        OutBatchItem& item = scratch->tx_batch[count];
        item.path_id = pid;
        item.len = SealPacket(keys, 0, hdr, pt_view, pt_len, item.wire,
                              sizeof(item.wire));
        if (item.len == 0) {
          engine->Fail();
          break;
        }
        ++count;
        did_work = true;
      }
      if (engine->Failed()) {
        MarkFailed();
        break;
      }
      if (count == 0) break;
      if (!SendBatch(count)) {
        tx_blocked = true;
        break;
      }
      if (batch + 1 == kMaxFlushBatches &&
          count == static_cast<std::size_t>(kBurst)) {
        has_more_tx = true;
      }
    }
    return did_work;
  }

  const RelayPool* FindRelayPool(std::uint8_t role, std::uint32_t ip_be) const {
    const std::vector<RelayPool>& vec =
        (role == kRoleDown && !down_relays.empty()) ? down_relays : up_relays;
    for (std::size_t i = 0; i < vec.size(); ++i) {
      if (vec[i].ip_be == ip_be) return &vec[i];
    }
    return NULL;
  }

  void TryPortHop(std::uint64_t now_us) {
    if (cfg.hop_us == 0 || now_us - last_hop_us < cfg.hop_us) return;
    int free_slot = AllocFreePathSlot();
    if (free_slot < 0) return;

    // Avoid overlapping hops while another hop is verifying or draining.
    for (int i = 1; i < kMaxActivePaths; ++i) {
      if (paths[i].active &&
          (paths[i].hop_replaces != kNoPath || paths[i].drain_until_us != 0)) {
        return;
      }
    }

    int oldest = -1;
    std::uint64_t oldest_ts = ~0ull;
    const RelayPool* oldest_pool = NULL;
    for (int i = 1; i < kMaxActivePaths; ++i) {
      const PathBinding& p = paths[i];
      if (!p.active || p.drain_until_us != 0 || p.hop_replaced_by != kNoPath) {
        continue;
      }
      const PathState* ps = engine->GetPath(p.path_id);
      const RelayPool* rp = FindRelayPool(p.role, p.ip_be);
      if (ps == NULL || !ps->verified || rp == NULL ||
          std::none_of(rp->ports.begin(), rp->ports.end(), [this, rp](std::uint16_t port) {
            return !IsEndpointUsed(rp->ip_be, port);
          })) continue;
      if (p.created_us < oldest_ts) {
        oldest_ts = p.created_us;
        oldest = i;
        oldest_pool = rp;
      }
    }
    if (oldest < 0 || oldest_pool == NULL) {
      last_hop_us = now_us;
      return;
    }

    std::uint16_t new_port = PickPort(*oldest_pool, true);
    if (new_port == 0 || IsEndpointUsed(oldest_pool->ip_be, new_port)) {
      last_hop_us = now_us;
      return;
    }
    std::uint8_t new_pid = static_cast<std::uint8_t>(free_slot);
    if (BindPath(new_pid, paths[oldest].role, *oldest_pool, new_port, now_us)) {
      paths[new_pid].hop_replaces = static_cast<std::uint8_t>(oldest);
      paths[oldest].hop_replaced_by = new_pid;
    }
    last_hop_us = now_us;
  }

  void MaintainPaths(std::uint64_t now_us) {
    if (!engine) return;
    CheckVerifiedHops(now_us);
    for (int i = 0; i < kMaxActivePaths; ++i) {
      PathBinding& p = paths[i];
      if (!p.active) continue;
      if (p.drain_until_us != 0 && now_us >= p.drain_until_us) {
        ClosePath(static_cast<std::uint8_t>(i));
        continue;
      }
      if (p.hop_replaces != kNoPath &&
          now_us - p.created_us >= kHopVerifyTimeoutUs) {
        std::uint8_t old_pid = p.hop_replaces;
        if (old_pid < kMaxActivePaths && paths[old_pid].active) {
          paths[old_pid].hop_replaced_by = kNoPath;
        }
        ClosePath(static_cast<std::uint8_t>(i));
        continue;
      }
      if (p.drain_until_us != 0) continue;
      const PathState* ps = engine->GetPath(p.path_id);
      bool verified = (ps != NULL && ps->verified);
      bool slow_retry = (!verified && p.ping_retries >= 5);
      std::uint64_t interval =
          (verified || slow_retry) ? kPingIntervalUs : kUnverifiedPingUs;
      if (now_us - p.last_ping_us >= interval) {
        engine->QueuePathPing(p.path_id, now_us);
        p.last_ping_us = now_us;
        if (!verified && p.ping_retries < 5) ++p.ping_retries;
      }
    }
    TryPortHop(now_us);
  }

  void Tick(std::uint64_t now_us) {
    if (state == kSessFailed) return;
    if (state == kSessHandshaking) {
      if (now_us - created_us >= kHelloTimeoutUs) {
        MarkFailed();
        return;
      }
      if (now_us - last_hello_us >= kHelloRetryUs) {
        SendHello(now_us);
      }
      return;
    }
    if (now_us - last_rx_us >= kRxIdleDeadUs) {
      MarkFailed();
      return;
    }
    MaintainPaths(now_us);
    FlushOut(now_us);
  }

  std::uint16_t AllocUdpSid() {
    for (int tries = 0; tries < 65535; ++tries) {
      std::uint16_t cand = next_udp_sid++;
      if (cand == 0) cand = next_udp_sid++;
      bool used = false;
      for (std::size_t i = 0; i < udp_sessions.size(); ++i) {
        if (udp_sessions[i]->sid == cand) {
          used = true;
          break;
        }
      }
      if (!used) return cand;
    }
    return 0;
  }

  void DetachTcp(TcpStream::Impl* st) {
    for (std::size_t i = 0; i < tcp_streams.size(); ++i) {
      if (tcp_streams[i] == st) {
        tcp_streams.erase(tcp_streams.begin() + static_cast<std::ptrdiff_t>(i));
        break;
      }
    }
  }

  void DetachUdp(UdpSession::Impl* us) {
    for (std::size_t i = 0; i < udp_sessions.size(); ++i) {
      if (udp_sessions[i] == us) {
        udp_sessions.erase(udp_sessions.begin() +
                           static_cast<std::ptrdiff_t>(i));
        break;
      }
    }
  }
};

}  // namespace

// ======================== TcpStream ========================

TcpStream::TcpStream(Impl* impl) : impl_(impl) {}

TcpStream::~TcpStream() {
  Close();
  delete impl_;
}

bool TcpStream::Ready() const {
  if (impl_ == NULL || impl_->closed || impl_->failed || impl_->sess == NULL) {
    return false;
  }
  if (impl_->sess->state != kSessReady || !impl_->opened ||
      !impl_->sess->engine) {
    return false;
  }
  return impl_->sess->engine->StreamReady(impl_->stream_id);
}

bool TcpStream::Failed() const {
  if (impl_ == NULL || impl_->failed || impl_->sess == NULL) return true;
  if (impl_->sess->state == kSessFailed) return true;
  if (impl_->opened && impl_->sess->engine) {
    return impl_->sess->engine->StreamFailed(impl_->stream_id);
  }
  return false;
}

bool TcpStream::PeerFin() const {
  if (impl_ == NULL || impl_->sess == NULL || !impl_->opened ||
      !impl_->sess->engine) {
    return false;
  }
  return impl_->sess->engine->StreamPeerFin(impl_->stream_id);
}

int TcpStream::Read(std::uint8_t* buf, std::size_t cap) {
  if (impl_ == NULL || impl_->closed || impl_->failed || impl_->sess == NULL) {
    return -1;
  }
  if (!impl_->opened || !impl_->sess->engine) return 0;
  int n = impl_->sess->engine->ReadStream(impl_->stream_id, buf, cap);
  if (n > 0) {
    std::uint64_t now_us = NowUs();
    if (impl_->sess->engine->HasUrgentOut(now_us)) {
      impl_->sess->FlushOut(now_us);
    }
  }
  return n;
}

int TcpStream::Write(const std::uint8_t* data, std::size_t n) {
  if (impl_ == NULL || impl_->closed || impl_->failed || impl_->sess == NULL) {
    return -1;
  }
  if (impl_->sess->state == kSessFailed) return -1;
  if (!impl_->opened || !impl_->sess->engine) return 0;
  int written = impl_->sess->engine->WriteStream(impl_->stream_id, data, n);
  if (written > 0) {
    std::uint64_t now_us = NowUs();
    if (impl_->sess->engine->StreamTxPending(impl_->stream_id) >= 32768u ||
        impl_->sess->engine->HasUrgentOut(now_us)) {
      impl_->sess->FlushOut(now_us);
    }
  }
  return written;
}

void TcpStream::HalfClose() {
  if (impl_ == NULL || impl_->closed || impl_->sess == NULL) return;
  if (impl_->opened && impl_->sess->engine) {
    impl_->sess->engine->HalfCloseStream(impl_->stream_id);
    impl_->sess->FlushOut(NowUs());
  }
}

void TcpStream::Close() {
  if (impl_ == NULL || impl_->closed) return;
  impl_->closed = true;
  if (impl_->sess != NULL) {
    if (impl_->opened && impl_->sess->engine) {
      impl_->sess->engine->CloseStream(impl_->stream_id);
      impl_->sess->FlushOut(NowUs());
    }
    impl_->sess->DetachTcp(impl_);
    impl_->sess = NULL;
  }
}

std::size_t TcpStream::RxAvail() const {
  if (impl_ == NULL || impl_->sess == NULL || !impl_->opened ||
      !impl_->sess->engine) {
    return 0;
  }
  return impl_->sess->engine->StreamRxAvail(impl_->stream_id);
}

std::size_t TcpStream::TxPending() const {
  if (impl_ == NULL || impl_->sess == NULL || !impl_->opened ||
      !impl_->sess->engine) {
    return 0;
  }
  return impl_->sess->engine->StreamTxPending(impl_->stream_id);
}

// ======================== UdpSession ========================

UdpSession::UdpSession(Impl* impl) : impl_(impl) {}

UdpSession::~UdpSession() {
  Close();
  delete impl_;
}

bool UdpSession::Ready() const {
  if (impl_ == NULL || impl_->closed || impl_->failed || impl_->sess == NULL) {
    return false;
  }
  return impl_->sess->state == kSessReady && impl_->sess->engine != NULL;
}

bool UdpSession::Failed() const {
  if (impl_ == NULL || impl_->closed || impl_->failed || impl_->sess == NULL) {
    return true;
  }
  return impl_->sess->state == kSessFailed;
}

bool UdpSession::Send(const std::string& host, std::uint16_t port,
                      const std::uint8_t* data, std::size_t n) {
  if (!Ready()) return false;
  if (!impl_->sess->engine->QueueUdpDg(impl_->sid, host, port, data, n)) {
    return false;
  }
  impl_->sess->FlushOut(NowUs());
  return true;
}

bool UdpSession::Recv(std::string* host, std::uint16_t* port,
                      std::vector<std::uint8_t>* payload) {
  if (impl_ == NULL || impl_->rx_queue.empty()) return false;
  const UdpDatagram& dg = impl_->rx_queue.front();
  if (host != NULL) *host = dg.host;
  if (port != NULL) *port = dg.port;
  if (payload != NULL) *payload = dg.payload;
  impl_->rx_queue.pop_front();
  return true;
}

void UdpSession::Close() {
  if (impl_ == NULL || impl_->closed) return;
  impl_->closed = true;
  if (impl_->sess != NULL) {
    impl_->sess->DetachUdp(impl_);
    impl_->sess = NULL;
  }
  impl_->rx_queue.clear();
}

// ======================== Pool ========================

struct Pool::Impl {
  std::vector<LiteSession*> sessions;
  std::unique_ptr<IoScratch> scratch;
  FastRng rng;

  Impl() : scratch(new IoScratch()) {}

  ~Impl() {
    for (std::size_t i = 0; i < sessions.size(); ++i) {
      delete sessions[i];
    }
    sessions.clear();
  }

  LiteSession* SelectOrDialSession(const Cfg& cfg, std::uint64_t now_us,
                                   bool for_tcp) {
    if (cfg.auth.empty()) return NULL;
    int max_slots = cfg.sessions;
    if (max_slots < 1) max_slots = 1;
    if (max_slots > 8) max_slots = 8;

    std::string key = MakeCfgKey(cfg);
    int live_count = 0;
    LiteSession* best_ready = NULL;
    std::size_t best_ready_score = ~static_cast<std::size_t>(0);
    std::size_t best_ready_primary = ~static_cast<std::size_t>(0);
    LiteSession* best_hs = NULL;
    std::size_t best_hs_score = ~static_cast<std::size_t>(0);
    std::size_t best_hs_primary = ~static_cast<std::size_t>(0);

    for (std::size_t i = 0; i < sessions.size(); ++i) {
      LiteSession* s = sessions[i];
      if (s->state == kSessFailed || s->cfg_key != key) continue;
      ++live_count;
      std::size_t primary =
          for_tcp ? s->tcp_streams.size() : s->udp_sessions.size();
      std::size_t secondary =
          for_tcp ? s->udp_sessions.size() : s->tcp_streams.size();
      std::size_t score = (primary << 12) + std::min<std::size_t>(secondary, 4095u);
      if (s->state == kSessReady && score < best_ready_score) {
        best_ready = s;
        best_ready_score = score;
        best_ready_primary = primary;
      } else if (s->state == kSessHandshaking && score < best_hs_score) {
        best_hs = s;
        best_hs_score = score;
        best_hs_primary = primary;
      }
    }

    if (best_ready != NULL && best_ready_primary == 0) return best_ready;
    if (live_count < max_slots) {
      LiteSession* fresh = new LiteSession(cfg, key, scratch.get(), &rng);
      if (fresh->StartHandshake(now_us)) {
        sessions.push_back(fresh);
        return fresh;
      }
      delete fresh;
    }
    if (best_ready != NULL && best_hs != NULL) {
      return (best_hs_primary < best_ready_primary) ? best_hs : best_ready;
    }
    if (best_ready != NULL) return best_ready;
    return best_hs;
  }

  bool DrainSocket(LiteSession* s, std::uint8_t pid, std::uint64_t now_us) {
    net::Socket fd = s->paths[pid].fd;
    if (fd == net::kInvalidSocket) return false;
    bool got = false;
#if defined(__linux__)
    for (int round = 0; round < 16; ++round) {
      int n = ::recvmmsg(fd, scratch->rx_msgs,
                         static_cast<unsigned int>(kBurst), MSG_DONTWAIT, NULL);
      if (n <= 0) break;
      got = true;
      for (int i = 0; i < n; ++i) {
        std::size_t pkt_len = scratch->rx_msgs[i].msg_len;
        int flags = scratch->rx_msgs[i].msg_hdr.msg_flags;
        scratch->rx_msgs[i].msg_len = 0;
        scratch->rx_msgs[i].msg_hdr.msg_flags = 0;
        if ((flags & MSG_TRUNC) == 0 && pkt_len > 0 && pkt_len <= kMaxWirePacket) {
          s->OnRecvPacket(pid, scratch->rx_buf[i], pkt_len, now_us);
          if (s->state == kSessFailed) return true;
        }
      }
      if (n < kBurst) break;
    }
#else
    for (int i = 0; i < kBurst * 8; ++i) {
      int n = net::Recv(fd, scratch->rx_buf[0], sizeof(scratch->rx_buf[0]));
      if (n <= 0) break;
      got = true;
      if (static_cast<std::size_t>(n) <= kMaxWirePacket) {
        s->OnRecvPacket(pid, scratch->rx_buf[0], static_cast<std::size_t>(n), now_us);
        if (s->state == kSessFailed) return true;
      }
    }
#endif
    return got;
  }

  void ReapFailed() {
    std::size_t i = 0;
    while (i < sessions.size()) {
      if (sessions[i]->state == kSessFailed) {
        delete sessions[i];
        sessions.erase(sessions.begin() + static_cast<std::ptrdiff_t>(i));
      } else {
        ++i;
      }
    }
  }
};

Pool::Pool() : impl_(new Impl()) {}

Pool::~Pool() { delete impl_; }

TcpStream* Pool::OpenTcp(const Cfg& cfg, const std::string& host,
                         std::uint16_t port) {
  if (host.empty() || port == 0) return NULL;
  std::uint64_t now_us = NowUs();
  LiteSession* s = impl_->SelectOrDialSession(cfg, now_us, true);
  if (s == NULL) return NULL;

  TcpStream::Impl* st = new TcpStream::Impl();
  st->sess = s;
  st->pending_host = host;
  st->pending_port = port;

  if (s->state == kSessReady && s->engine) {
    std::uint16_t sid = s->engine->OpenStream(host, port);
    if (sid == 0) {
      delete st;
      return NULL;
    }
    st->stream_id = sid;
    st->opened = true;
    s->tcp_streams.push_back(st);
    s->FlushOut(now_us);
  } else {
    s->tcp_streams.push_back(st);
  }
  return new TcpStream(st);
}

UdpSession* Pool::OpenUdp(const Cfg& cfg) {
  std::uint64_t now_us = NowUs();
  LiteSession* s = impl_->SelectOrDialSession(cfg, now_us, false);
  if (s == NULL) return NULL;

  std::uint16_t sid = s->AllocUdpSid();
  if (sid == 0) return NULL;

  UdpSession::Impl* us = new UdpSession::Impl();
  us->sess = s;
  us->sid = sid;
  s->udp_sessions.push_back(us);
  return new UdpSession(us);
}

void Pool::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (pfds == NULL) return;
  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    const LiteSession* s = impl_->sessions[i];
    if (s->state == kSessFailed) continue;
    for (int p = 0; p < kMaxActivePaths; ++p) {
      if (s->paths[p].active && s->paths[p].fd != net::kInvalidSocket) {
        net::PollFd pfd;
        pfd.fd = s->paths[p].fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pfds->push_back(pfd);
      }
    }
  }
}

bool Pool::Poll(const std::vector<net::PollFd>& pfds) {
  std::uint64_t now_us = NowUs();
  bool activity = false;
  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    LiteSession* s = impl_->sessions[i];
    if (s->state == kSessFailed) continue;
    bool sess_rx = false;
    for (int p = 0; p < kMaxActivePaths; ++p) {
      if (!s->paths[p].active || s->paths[p].fd == net::kInvalidSocket) {
        continue;
      }
      net::Socket fd = s->paths[p].fd;
      bool readable = false;
      for (std::size_t k = 0; k < pfds.size(); ++k) {
        if (pfds[k].fd == fd &&
            (pfds[k].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
          readable = true;
          break;
        }
      }
      if (readable &&
          impl_->DrainSocket(s, static_cast<std::uint8_t>(p), now_us)) {
        sess_rx = true;
        activity = true;
      }
    }
    if (s->state == kSessReady && s->FlushOut(now_us)) {
      activity = true;
    } else if (sess_rx) {
      activity = true;
    }
  }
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
  std::uint64_t min_wait_us = 50000ull;

  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    const LiteSession* s = impl_->sessions[i];
    if (s->state == kSessReady && s->has_more_tx && !s->tx_blocked) {
      return 0;
    }
    if (s->state == kSessHandshaking) {
      std::uint64_t next_hello = s->last_hello_us + kHelloRetryUs;
      std::uint64_t diff = (next_hello > now_us) ? (next_hello - now_us) : 1000ull;
      if (diff < min_wait_us) min_wait_us = diff;
    } else if (s->state == kSessReady && s->engine) {
      std::uint64_t wake_us = s->engine->NextWakeUs(now_us);
      std::uint64_t diff = (wake_us > now_us) ? (wake_us - now_us) : 1000ull;
      if (diff < min_wait_us) min_wait_us = diff;
    }
  }
  int ms = static_cast<int>((min_wait_us + 999ull) / 1000ull);
  if (ms < 1) ms = 1;
  if (ms > 50) ms = 50;
  return ms;
}

namespace {

const char* LiteRoleName(std::uint8_t role) {
  if (role == kRoleUp) return "up";
  if (role == kRoleDown) return "down";
  return "both";
}

void AppendLitePathJson(const LiteSession& s, const PathBinding& b,
                        std::string* out) {
  char ip[INET_ADDRSTRLEN] = {};
  in_addr addr;
  addr.s_addr = b.ip_be;
  ::inet_ntop(AF_INET, &addr, ip, sizeof(ip));
  const PathState* ps = s.engine ? s.engine->GetPath(b.path_id) : NULL;
  const bool valid = (ps != NULL && ps->verified);
  const bool up =
      (s.state == kSessReady && ps != NULL && ps->active && !ps->demoted);
  const bool retiring = (b.drain_until_us != 0 || b.hop_replaced_by != kNoPath);
  const std::uint64_t rtt_us =
      ps != NULL ? (ps->srtt_us > 0 ? ps->srtt_us : ps->min_rtt_us) : 0ull;
  const std::uint64_t rtt_min_us = ps != NULL ? ps->min_rtt_us : 0ull;
  const std::uint64_t cwnd = ps != NULL ? ps->cwnd_bytes : 0ull;
  const std::uint64_t bif = ps != NULL ? ps->bytes_in_flight : 0ull;
  const std::uint64_t pacing = ps != NULL ? ps->pacing_rate_bps : 0ull;
  const std::uint64_t bw = ps != NULL ? ps->bw_est_bps : 0ull;
  const std::uint64_t delivered = ps != NULL ? ps->delivered_bytes : 0ull;
  const std::uint64_t sent_pkts = ps != NULL ? ps->sent_pkts : 0ull;
  const std::uint64_t lost_pkts = ps != NULL ? ps->lost_pkts : 0ull;
  char buf[512];
  std::snprintf(
      buf, sizeof(buf),
      "{\"id\":%u,\"role\":\"%s\",\"ip\":\"%s\",\"port\":%u,\"src\":%u,"
      "\"valid\":%s,\"up\":%s,\"retiring\":%s,\"revoked\":false,\"backup\":false,"
      "\"rtt_us\":%llu,\"rtt_min_us\":%llu,\"cwnd\":%llu,"
      "\"bytes_in_flight\":%llu,\"pacing_bytes_s\":%llu,"
      "\"bandwidth_estimate_bytes_s\":%llu,\"delivered_bytes\":%llu,"
      "\"bytes_sent\":%llu,\"bytes_recv\":%llu,"
      "\"sent_pkts\":%llu,\"lost_pkts\":%llu}",
      static_cast<unsigned>(b.path_id), LiteRoleName(b.role), ip,
      static_cast<unsigned>(b.port), static_cast<unsigned>(b.src_port),
      valid ? "true" : "false", up ? "true" : "false",
      retiring ? "true" : "false",
      static_cast<unsigned long long>(rtt_us),
      static_cast<unsigned long long>(rtt_min_us),
      static_cast<unsigned long long>(cwnd),
      static_cast<unsigned long long>(bif),
      static_cast<unsigned long long>(pacing),
      static_cast<unsigned long long>(bw),
      static_cast<unsigned long long>(delivered),
      static_cast<unsigned long long>(b.bytes_sent),
      static_cast<unsigned long long>(b.bytes_recv),
      static_cast<unsigned long long>(sent_pkts),
      static_cast<unsigned long long>(lost_pkts));
  out->append(buf);
}

void AppendLiteSessionJson(const LiteSession& s, std::uint64_t now_us,
                           std::string* out) {
  const char* st_str = "failed";
  if (s.state == kSessHandshaking) {
    st_str = "handshaking";
  } else if (s.state == kSessReady) {
    st_str = "ready";
  }
  std::uint64_t ready_cnt = 0;
  std::uint64_t failed_cnt = 0;
  std::uint64_t rx_pending = 0;
  std::uint64_t tx_pending = 0;
  for (std::size_t i = 0; i < s.tcp_streams.size(); ++i) {
    const TcpStream::Impl* st = s.tcp_streams[i];
    if (st->failed) {
      ++failed_cnt;
    } else if (st->opened && !st->closed) {
      ++ready_cnt;
      if (s.engine) {
        rx_pending += s.engine->StreamRxAvail(st->stream_id);
        tx_pending += s.engine->StreamTxPending(st->stream_id);
      }
    }
  }
  for (std::size_t i = 0; i < s.udp_sessions.size(); ++i) {
    const UdpSession::Impl* us = s.udp_sessions[i];
    if (us->failed) {
      ++failed_cnt;
    } else if (!us->closed) {
      ++ready_cnt;
    }
    for (std::size_t j = 0; j < us->rx_queue.size(); ++j) {
      rx_pending += us->rx_queue[j].payload.size();
    }
  }
  int total = s.cfg.paths;
  if (total < 1) total = 1;
  if (total > kMaxActivePaths) total = kMaxActivePaths;
  int bind_up = total;
  int bind_down = total;
  if (!s.down_relays.empty()) {
    int n_up = s.cfg.paths_up;
    if (n_up <= 0) {
      n_up = s.cfg.paths_down > 0 ? total - s.cfg.paths_down : total / 2;
    }
    n_up = std::max(1, std::min(n_up, total - 1));
    int n_down = total - n_up;
    if (s.cfg.paths_down > 0) n_down = std::min(n_down, s.cfg.paths_down);
    bind_up = n_up;
    bind_down = n_down;
  }
  // 与 hy2m 的 mpq::NowUs() 对齐（+1000ms 偏移），使 /pcli/hy2m 的样本年龄一致。
  const std::uint64_t sampled_ms = now_us / 1000ull + 1000ull;
  const std::uint64_t down_idle_ms =
      now_us > s.last_rx_us ? (now_us - s.last_rx_us) / 1000ull : 0ull;
  const std::uint64_t fec_sent = s.engine ? s.engine->FecSentCount() : 0ull;
  const std::uint64_t fec_rec = s.engine ? s.engine->FecRecoveredCount() : 0ull;
  const std::uint64_t retx = s.engine ? s.engine->RetransmitCount() : 0ull;
  const std::uint64_t xretx =
      s.engine ? s.engine->CrossPathRetransmitCount() : 0ull;
  char buf[768];
  std::snprintf(
      buf, sizeof(buf),
      "{\"id\":%u,\"protocol\":\"hy2meshlite\",\"state\":\"%s\","
      "\"cc\":\"hy2ml-bbr\",\"cc_scope\":\"client_sender\","
      "\"tcp\":%u,\"udp\":%u,\"ready\":%llu,\"failed\":%llu,"
      "\"rx_pending\":%llu,\"tx_pending\":%llu,"
      "\"sampled_ms\":%llu,\"down_idle_ms\":%llu,"
      "\"rx_bytes\":%llu,\"tx_bytes\":%llu,"
      "\"fec_sent\":%llu,\"fec_rec\":%llu,\"retx\":%llu,\"xretx\":%llu,"
      "\"config\":{\"paths\":%d,\"paths_up\":%d,\"paths_down\":%d,"
      "\"bind_up\":%d,\"bind_down\":%d,\"transport_mode\":\"hy2ml-stripe\","
      "\"flow_paths\":%d,\"flow_paths_effective\":%d,\"hop_us\":%llu},"
      "\"paths\":[",
      static_cast<unsigned>(s.session_id), st_str,
      static_cast<unsigned>(s.tcp_streams.size()),
      static_cast<unsigned>(s.udp_sessions.size()),
      static_cast<unsigned long long>(ready_cnt),
      static_cast<unsigned long long>(failed_cnt),
      static_cast<unsigned long long>(rx_pending),
      static_cast<unsigned long long>(tx_pending),
      static_cast<unsigned long long>(sampled_ms),
      static_cast<unsigned long long>(down_idle_ms),
      static_cast<unsigned long long>(s.rx_bytes),
      static_cast<unsigned long long>(s.tx_bytes),
      static_cast<unsigned long long>(fec_sent),
      static_cast<unsigned long long>(fec_rec),
      static_cast<unsigned long long>(retx),
      static_cast<unsigned long long>(xretx), s.cfg.paths, s.cfg.paths_up,
      s.cfg.paths_down, bind_up, bind_down, s.cfg.paths, s.ActivePathCount(),
      static_cast<unsigned long long>(s.cfg.hop_us));
  out->append(buf);
  bool first_path = true;
  for (int p = 0; p < kMaxActivePaths; ++p) {
    if (!s.paths[p].active) continue;
    if (!first_path) out->push_back(',');
    first_path = false;
    AppendLitePathJson(s, s.paths[p], out);
  }
  out->append("]}");
}

}  // namespace

std::string Pool::SessionsJson() const {
  const std::uint64_t now_us = NowUs();
  std::string out = "[";
  for (std::size_t i = 0; i < impl_->sessions.size(); ++i) {
    if (i > 0) out.push_back(',');
    AppendLiteSessionJson(*impl_->sessions[i], now_us, &out);
  }
  out.push_back(']');
  return out;
}

std::size_t Pool::SessionCount() const { return impl_->sessions.size(); }

// ======================== SelfCheck ========================

namespace {

bool SelfCheckWire() {
  const std::string psk = "selfcheck-psk";
  X25519KeyPair ckp;
  X25519KeyPair skp;
  if (!GenerateX25519(&ckp) || !GenerateX25519(&skp)) return false;

  std::uint8_t salt_c[12];
  std::uint8_t salt_s[12];
  std::vector<std::uint8_t> ch_wire;
  std::vector<std::uint8_t> sh_wire;
  std::uint64_t now_sec = 1700000000ull;
  if (!EncodeClientHello(psk, ckp, now_sec, 0x12345678u, &ch_wire, salt_c)) {
    return false;
  }
  ClientHelloInfo ch_info;
  if (!DecodeClientHello(psk, ch_wire.data(), ch_wire.size(), now_sec,
                         &ch_info)) {
    return false;
  }
  if (ch_info.client_nonce != 0x12345678u) return false;
  if (DecodeClientHello("wrong-psk", ch_wire.data(), ch_wire.size(), now_sec,
                        &ch_info)) {
    return false;
  }

  if (!EncodeServerHello(psk, skp, 42u, ch_info.client_nonce, &sh_wire,
                         salt_s)) {
    return false;
  }
  ServerHelloInfo sh_info;
  if (!DecodeServerHello(psk, sh_wire.data(), sh_wire.size(), &sh_info)) {
    return false;
  }
  if (sh_info.session_id != 42u || sh_info.client_nonce != 0x12345678u) {
    return false;
  }

  SessionKeys ck;
  SessionKeys sk;
  if (!DeriveSessionKeys(ckp.priv, sh_info.server_pub, psk, salt_c,
                         sh_info.salt_s, &ck)) {
    return false;
  }
  if (!DeriveSessionKeys(skp.priv, ch_info.client_pub, psk, ch_info.salt,
                         salt_s, &sk)) {
    return false;
  }
  if (std::memcmp(ck.k_c2s, sk.k_c2s, 16) != 0 ||
      std::memcmp(ck.k_s2c, sk.k_s2c, 16) != 0) {
    return false;
  }

  const std::uint8_t msg[] = {'o', 'k', '!'};
  PktHeader hdr;
  hdr.session_id = 42u;
  hdr.path_id = 1u;
  hdr.flags = kFlagIsCtl;
  hdr.pkt_seq = 7u;
  std::uint8_t wire[128];
  std::size_t wlen =
      SealPacket(ck, 0, hdr, msg, sizeof(msg), wire, sizeof(wire));
  if (wlen != sizeof(msg) + kWireOverhead) return false;

  PktHeader out_hdr;
  std::uint8_t pt[128];
  int pt_len = OpenPacket(sk, 0, wire, wlen, &out_hdr, pt, sizeof(pt));
  if (pt_len != static_cast<int>(sizeof(msg))) return false;
  if (out_hdr.session_id != 42u || out_hdr.pkt_seq != 7u) return false;
  if (std::memcmp(pt, msg, sizeof(msg)) != 0) return false;

  ReplayFilter rf;
  if (!rf.CheckAndAccept(7u) || rf.CheckAndAccept(7u) ||
      !rf.CheckAndAccept(8u)) {
    return false;
  }
  return true;
}

bool SelfCheckEngine() {
  std::unique_ptr<SessionEngine> cli(new SessionEngine(true, 1u));
  std::unique_ptr<SessionEngine> srv(new SessionEngine(false, 1u));
  cli->AddPath(0, kRoleBoth, 0, true);
  srv->AddPath(0, kRoleBoth, 0, true);

  std::uint16_t sid = cli->OpenStream("example.com", 443u);
  if (sid == 0) return false;

  std::uint64_t t = 1000000ull;
  std::uint8_t pid = 0;
  PktHeader hdr;
  std::uint8_t pt[kMaxPtLen];
  std::size_t pt_len = 0;
  if (!cli->PollOutPacket(t, &pid, &hdr, pt, sizeof(pt), &pt_len)) return false;
  if (!srv->OnInPacket(t + 1000ull, pid, hdr, pt, pt_len)) return false;

  PendingStreamOpen po;
  if (!srv->PopPendingOpen(&po) || po.stream_id != sid ||
      po.host != "example.com" || po.port != 443u) {
    return false;
  }
  if (!srv->AcceptStream(sid, 0)) return false;
  if (!srv->PollOutPacket(t + 2000ull, &pid, &hdr, pt, sizeof(pt), &pt_len)) {
    return false;
  }
  if (!cli->OnInPacket(t + 3000ull, pid, hdr, pt, pt_len)) return false;
  return cli->StreamReady(sid);
}

}  // namespace

bool SelfCheck() { return SelfCheckWire() && SelfCheckEngine(); }

}  // namespace hy2ml
}  // namespace pcli
