#include "pcli/stack/v6_edge.hpp"
#include "pcli/net/route6.hpp"
#include "pcli/stack/debug_hub.hpp"
#include "pcli/log.hpp"
#include "pcli/stack/dns_inbound.hpp"
#include "pcli/stack/mem_tune.hpp"
#include "pcli/version.hpp"
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/mpq.hpp"
#endif

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include <cerrno>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <sstream>

namespace pcli {
namespace stack {
namespace {

std::int64_t NowMs() {
  timeval tv;
  std::memset(&tv, 0, sizeof(tv));
  ::gettimeofday(&tv, 0);
  return static_cast<std::int64_t>(tv.tv_sec) * 1000 +
         static_cast<std::int64_t>(tv.tv_usec) / 1000;
}

std::int64_t MonoMs() {
  timespec ts;
  ts.tv_sec = 0;
  ts.tv_nsec = 0;
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return NowMs();
  }
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 +
         static_cast<std::int64_t>(ts.tv_nsec) / 1000000;
}

void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

bool ParsePort(const std::string& text, int* out) {
  if (out == 0 || text.empty()) {
    return false;
  }
  unsigned v = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    v = v * 10u + static_cast<unsigned>(text[i] - '0');
    if (v > 65535u) {
      return false;
    }
  }
  if (v < 1u || v > 65535u) {
    return false;
  }
  *out = static_cast<int>(v);
  return true;
}

}  // namespace

bool ParseDebugListen(const std::string& text, std::string* out) {
  if (out == 0) {
    return false;
  }
  if (text.empty()) {
    out->clear();
    return true;
  }
  std::string host = "127.0.0.1";
  std::string port_s;
  const std::size_t colon = text.rfind(':');
  if (colon == std::string::npos) {
    port_s = text;
  } else {
    host = text.substr(0, colon);
    port_s = text.substr(colon + 1);
  }
  if (host.empty()) {
    host = "127.0.0.1";
  }
  if (host == "localhost") {
    host = "127.0.0.1";
  }
  if (host != "127.0.0.1") {
    PCLI_LOG_ERROR << "inbound.debug_listen must be localhost (127.0.0.1)";
    return false;
  }
  int port = 0;
  if (!ParsePort(port_s, &port)) {
    PCLI_LOG_ERROR << "inbound.debug_listen port invalid";
    return false;
  }
  std::ostringstream oss;
  oss << host << ':' << port;
  *out = oss.str();
  return true;
}

DebugHub& DebugHub::Instance() {
  static DebugHub hub;
  return hub;
}

DebugHub::DebugHub()
    : listen_fd_(-1),
      start_ms_(0),
      workers_(1),
      last_wait_ms_(0),
      last_slept_ms_(0),
      wait0_(0),
      loops_(0),
      wakes_(0),
      short_wake_(0),
      sw_tun_(0),
      sw_wake_(0),
      sw_out_(0),
      sw_host_(0),
      sw_udp_(0),
      sw_icmp_(0),
      sw_dns_(0),
      sw_watch_(0),
      sw_dbg_(0),
      sw_other_(0),
      pfds_(0),
      streak_wait0_(0),
      max_streak_wait0_(0),
      wait_netstack_ms_(-1),
      wait_hy2_ms_(-1),
      wait_wire_ms_(-1),
      wait_src_("default"),
      wait0_netstack_(0),
      wait0_hy2_(0),
      wait0_kick_(0),
      udp_tunnel_(0),
      udp_idle_ms_(0),
      udp_reap_age_ms_(-1),
      tcp_flows_(0),
      tcp_est_(0),
      tcp_dialing_(0),
      tcp_timewait_(0),
      tcp_closing_(0),
      tcp_other_(0),
      tcp_up_(0),
      tcp_down_(0),
      tcp_rwnd_(0),
      tcp_snd_wnd_(0),
      tcp_cwnd_(0),
      tcp_inflight_(0),
      tcp_unsent_(0),
      tcp_hold_(0),
      tcp_srtt_us_(0),
      tcp_rttvar_us_(0),
      tcp_retrans_(0),
      tcp_sample_up_(0),
      tcp_sample_down_(0),
      tcp_sample_n_(0),
      udp_flows_(0),
      udp_up_(0),
      udp_down_(0),
      hy2_sessions_(0),
      hy2_streams_(0),
      hy2_rx_pending_(0),
      hy2_orphan_(0),
      hy2_failed_(0),
      hy2_held_(0),
      hy2_fin_local_(0),
      hy2_fin_peer_(0),
      hy2_open_(0),
      hy2_udp_(0),
      hy2_app_unsent_(0),
      hy2_drives_(0),
      hy2_rx_live_(0),
      hy2_rx_cap_(0),
      hy2_tx_live_(0),
      hy2_wait0_(0),
      hy2_bytes_up_(0),
      hy2_bytes_down_(0),
      hy2_rtt_us_(0),
      hy2_rttvar_us_(0),
      hy2_min_rtt_us_(0),
      hy2_cwnd_(0),
      hy2_bif_(0),
      hy2_loss_pkts_(0),
      hy2_max_data_left_(0),
      hy2_stream_credit_min_(0),
      hy2_credit_zero_(0),
      hy2_max_stream_data_n_(0),
      hy2_max_stream_data_age_ms_(-1),
      hy2_tx_blocked_(0),
      hy2_pace_wait_(0),
      hy2_crypto_wait_(0),
      hy2_dg_(),
      hy2_conns_json_("[]"),
      tuic_conns_json_("[]"),
      hy2m_json_("[]"),
      hy2ml_json_("[]"),
      tcpmesh_json_("[]"),
      hy2m_snap_ms_(0),
      hy2m_request_(false),
      wire_alive_(false),
      wire_q_depth_(0),
      wire_q_max_(0),
      wire_blocked_ms_(0),
      wire_last_ms_(0),
      wire_slots_(0),
      wire_drives_(0),
      wire_kicks_(0),
      tun_read_eagain_(0),
      tun_write_eagain_(0),
      tun_rx_pkts_(0),
      tun_empty_polin_(0) {}

DebugHub::~DebugHub() { Stop(); }

bool DebugHub::Active() const { return listen_fd_ >= 0; }

int DebugHub::ListenFd() const { return listen_fd_; }

DebugHub::ShortWakeIds::ShortWakeIds()
    : tun_fd(-1),
      wake_fd(-1),
      icmp_fd(-1),
      watch_fd(-1),
      dbg_fd(-1),
      dns_fd(-1),
      host_begin(0),
      host_end(0),
      udp_begin(0),
      udp_end(0),
      dns_begin(0),
      dns_end(0) {}

bool DebugHub::BindListen(const std::string& host, int port) {
  Stop();
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    PCLI_LOG_ERROR << "debug-hub socket failed errno=" << errno;
    return false;
  }
  const int on = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<std::uint16_t>(port));
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    PCLI_LOG_ERROR << "debug-hub bad host";
    ::close(fd);
    return false;
  }
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    PCLI_LOG_ERROR << "debug-hub bind " << host << ":" << port << " errno=" << errno;
    ::close(fd);
    return false;
  }
  if (::listen(fd, 8) != 0) {
    PCLI_LOG_ERROR << "debug-hub listen failed errno=" << errno;
    ::close(fd);
    return false;
  }
  SetNonBlock(fd);
  listen_fd_ = fd;
  start_ms_ = MonoMs();
  if (port != 0) {
    PCLI_LOG_INFO << "debug-hub listen=" << host << ":" << port;
  }
  return true;
}

bool DebugHub::Start(const std::string& listen_spec) {
  if (listen_spec.empty()) {
    Stop();
    return true;
  }
  std::string norm;
  if (!ParseDebugListen(listen_spec, &norm) || norm.empty()) {
    return false;
  }
  const std::size_t colon = norm.rfind(':');
  const std::string host = norm.substr(0, colon);
  int port = 0;
  if (!ParsePort(norm.substr(colon + 1), &port)) {
    return false;
  }
  return BindListen(host, port);
}

void DebugHub::Stop() {
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
}

void DebugHub::FillPoll(std::vector<pollfd>* pfds) {
  if (pfds == 0 || listen_fd_ < 0) {
    return;
  }
  pollfd p;
  p.fd = listen_fd_;
  p.events = POLLIN;
  p.revents = 0;
  pfds->push_back(p);
}

void DebugHub::Drive(const std::vector<pollfd>& pfds) {
  if (listen_fd_ < 0) {
    return;
  }
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if (pfds[i].fd == listen_fd_ && (pfds[i].revents & POLLIN) != 0) {
      for (int n = 0; n < 64; ++n) {
        if (!AcceptOnce()) {
          break;
        }
      }
      return;
    }
  }
}

void DebugHub::SetStackMeta(const std::string& stack, int workers) {
  stack_ = stack;
  workers_ = workers > 0 ? workers : 1;
}

void DebugHub::NotePollSleep(int slept_ms) {
  last_slept_ms_ = slept_ms < 0 ? 0 : slept_ms;
}

void DebugHub::NotePoll(int wait_ms, int pfd_n, int poll_ret) {
  last_wait_ms_ = wait_ms;
  pfds_ = pfd_n;
  ++loops_;
  if (wait_ms == 0) {
    ++wait0_;
    ++streak_wait0_;
    if (streak_wait0_ > max_streak_wait0_) {
      max_streak_wait0_ = streak_wait0_;
    }
  } else {
    streak_wait0_ = 0;
  }
  if (poll_ret > 0) {
    ++wakes_;
    // wait_ms>0 却被 fd 立刻打断：关浏览器后 loops 暴涨而 last_wait_ms=1000 时看这个。
    if (wait_ms > 0) {
      ++short_wake_;
    }
  }
}

void DebugHub::NoteShortWakeFds(const std::vector<pollfd>& pfds,
                                const ShortWakeIds& ids) {
  bool saw_tun = false;
  bool saw_wake = false;
  bool saw_out = false;
  bool saw_host = false;
  bool saw_udp = false;
  bool saw_icmp = false;
  bool saw_dns = false;
  bool saw_watch = false;
  bool saw_dbg = false;
  bool saw_other = false;
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    const short rev = pfds[i].revents;
    if (rev == 0 || pfds[i].fd < 0) {
      continue;
    }
    const int fd = pfds[i].fd;
    if (ids.tun_fd >= 0 && fd == ids.tun_fd) {
      saw_tun = true;
    } else if (ids.wake_fd >= 0 && fd == ids.wake_fd) {
      saw_wake = true;
    } else if ((rev & POLLOUT) != 0) {
      saw_out = true;
    } else if (ids.icmp_fd >= 0 && fd == ids.icmp_fd) {
      saw_icmp = true;
    } else if (ids.watch_fd >= 0 && fd == ids.watch_fd) {
      saw_watch = true;
    } else if (ids.dbg_fd >= 0 && fd == ids.dbg_fd) {
      saw_dbg = true;
    } else if ((ids.dns_fd >= 0 && fd == ids.dns_fd) ||
               (i >= ids.dns_begin && i < ids.dns_end)) {
      saw_dns = true;
    } else if (i >= ids.host_begin && i < ids.host_end) {
      saw_host = true;
    } else if (i >= ids.udp_begin && i < ids.udp_end) {
      saw_udp = true;
    } else {
      saw_other = true;
    }
  }
  if (saw_tun) {
    ++sw_tun_;
  }
  if (saw_wake) {
    ++sw_wake_;
  }
  if (saw_out) {
    ++sw_out_;
  }
  if (saw_host) {
    ++sw_host_;
  }
  if (saw_udp) {
    ++sw_udp_;
  }
  if (saw_icmp) {
    ++sw_icmp_;
  }
  if (saw_dns) {
    ++sw_dns_;
  }
  if (saw_watch) {
    ++sw_watch_;
  }
  if (saw_dbg) {
    ++sw_dbg_;
  }
  if (saw_other) {
    ++sw_other_;
  }
}

void DebugHub::SetTcp(int flows, int est, int dialing, std::uint64_t bytes_up,
                      std::uint64_t bytes_down) {
  tcp_flows_ = flows;
  tcp_est_ = est;
  tcp_dialing_ = dialing;
  tcp_up_ = bytes_up;
  tcp_down_ = bytes_down;
}

void DebugHub::SetTcpBuckets(int est, int timewait, int closing, int other) {
  tcp_est_ = est;
  tcp_timewait_ = timewait;
  tcp_closing_ = closing;
  tcp_other_ = other;
}

void DebugHub::SetUdp(int flows, std::uint64_t bytes_up, std::uint64_t bytes_down) {
  udp_flows_ = flows;
  udp_up_ = bytes_up;
  udp_down_ = bytes_down;
}

void DebugHub::SetWg(const std::string& json) { wg_json_ = json; }

void DebugHub::SetHy2(int sessions, int streams, int rx_pending,
                      std::uint64_t drives, std::uint64_t wait0) {
  hy2_sessions_ = sessions;
  hy2_streams_ = streams;
  hy2_rx_pending_ = rx_pending;
  hy2_drives_ = drives;
  hy2_wait0_ = wait0;
}

void DebugHub::SetHy2Stats(int live, int orphan, int failed, int held, int fin_local,
                           int fin_peer, int open, int udp, int app_unsent) {
  hy2_streams_ = live;
  hy2_orphan_ = orphan;
  hy2_failed_ = failed;
  hy2_held_ = held;
  hy2_fin_local_ = fin_local;
  hy2_fin_peer_ = fin_peer;
  hy2_open_ = open;
  hy2_udp_ = udp;
  hy2_app_unsent_ = app_unsent;
}

void DebugHub::SetHy2Buf(std::uint64_t rx_live, std::uint64_t rx_cap,
                         std::uint64_t tx_live) {
  hy2_rx_live_ = rx_live;
  hy2_rx_cap_ = rx_cap;
  hy2_tx_live_ = tx_live;
}

DebugHub::TcpPoolView::TcpPoolView()
    : pool_kb(0), free_kb(0), reserve_kb(0), buf_kb(0), hold_kb(0), spare_kb(0), ooo_kb(0) {}

void DebugHub::SetTcpPool(const TcpPoolView& v) { tcp_pool_ = v; }

void DebugHub::SetWire(bool alive, int q_depth, std::uint64_t drives) {
  const std::int64_t now = NowMs();
  if (wire_last_ms_ > 0 && wire_q_depth_ > 0 && now > wire_last_ms_) {
    wire_blocked_ms_ += static_cast<std::uint64_t>(now - wire_last_ms_);
  }
  wire_last_ms_ = now;
  wire_alive_ = alive;
  wire_q_depth_ = q_depth;
  if (q_depth > wire_q_max_) {
    wire_q_max_ = q_depth;
  }
  wire_drives_ = drives;
}

void DebugHub::SetWireExtra(int slots, std::uint64_t kick_stack) {
  wire_slots_ = slots;
  wire_kicks_ = kick_stack;
}

void DebugHub::NoteWaitBreak(int netstack_ms, int hy2_ms, int wire_ms, int chosen_ms,
                             const char* src) {
  wait_netstack_ms_ = netstack_ms;
  wait_hy2_ms_ = hy2_ms;
  wait_wire_ms_ = wire_ms;
  if (src != 0 && src[0] != 0) {
    wait_src_ = src;
  } else {
    wait_src_ = "default";
  }
  if (netstack_ms == 0) {
    ++wait0_netstack_;
  }
  if (hy2_ms == 0) {
    ++wait0_hy2_;
  }
  if (src != 0 && std::strcmp(src, "kick") == 0) {
    ++wait0_kick_;
  }
  (void)chosen_ms;
}

void DebugHub::SetUdpExtra(int tunnel, int idle_ms, int reap_age_ms) {
  udp_tunnel_ = tunnel;
  udp_idle_ms_ = idle_ms;
  udp_reap_age_ms_ = reap_age_ms;
}

DebugHub::TcpWinView::TcpWinView()
    : rwnd(0),
      snd_wnd(0),
      cwnd(0),
      inflight(0),
      unsent(0),
      hold(0),
      srtt_us(0),
      rttvar_us(0),
      retrans(0),
      sample_up(0),
      sample_down(0),
      sample_n(0) {}

void DebugHub::SetTcpWin(const TcpWinView& v) {
  tcp_rwnd_ = v.rwnd;
  tcp_snd_wnd_ = v.snd_wnd;
  tcp_cwnd_ = v.cwnd;
  tcp_inflight_ = v.inflight;
  tcp_unsent_ = v.unsent;
  tcp_hold_ = v.hold;
  tcp_srtt_us_ = v.srtt_us;
  tcp_rttvar_us_ = v.rttvar_us;
  tcp_retrans_ = v.retrans;
  tcp_sample_up_ = v.sample_up;
  tcp_sample_down_ = v.sample_down;
  tcp_sample_n_ = v.sample_n;
}

DebugHub::Hy2StreamView::Hy2StreamView()
    : id(-1),
      credit(0),
      bytes_up(0),
      bytes_down(0),
      blocked(0),
      fin_local(0),
      fin_peer(0) {}

DebugHub::Hy2ConnView::Hy2ConnView()
    : bytes_up(0),
      bytes_down(0),
      rtt_us(0),
      rttvar_us(0),
      min_rtt_us(0),
      cwnd(0),
      bytes_in_flight(0),
      loss_pkts(0),
      max_data_left(0),
      stream_credit_min(0),
      credit_zero(0),
      max_stream_data_n(0),
      max_stream_data_age_ms(-1),
      tx_blocked(0),
      pace_wait(0),
      crypto_wait(0),
      dg_tx(0),
      dg_drop(0),
      dg_lost(0),
      dg_rx(0),
      dg_rx_drop(0),
      dg_tx_frag(0),
      dg_rx_frag(0) {}

void DebugHub::SetHy2Conn(const Hy2ConnView& v) {
  hy2_bytes_up_ = v.bytes_up;
  hy2_bytes_down_ = v.bytes_down;
  hy2_rtt_us_ = v.rtt_us;
  hy2_rttvar_us_ = v.rttvar_us;
  hy2_min_rtt_us_ = v.min_rtt_us;
  hy2_cwnd_ = v.cwnd;
  hy2_bif_ = v.bytes_in_flight;
  hy2_loss_pkts_ = v.loss_pkts;
  hy2_max_data_left_ = v.max_data_left;
  hy2_stream_credit_min_ = v.stream_credit_min;
  hy2_sc_ = v.credit_min_stream;
  hy2_bd_ = v.busy_down_stream;
  hy2_credit_zero_ = v.credit_zero;
  hy2_max_stream_data_n_ = v.max_stream_data_n;
  hy2_max_stream_data_age_ms_ = v.max_stream_data_age_ms;
  hy2_tx_blocked_ = v.tx_blocked;
  hy2_pace_wait_ = v.pace_wait;
  hy2_crypto_wait_ = v.crypto_wait;
  hy2_dg_[0] = v.dg_tx;
  hy2_dg_[1] = v.dg_drop;
  hy2_dg_[2] = v.dg_lost;
  hy2_dg_[3] = v.dg_rx;
  hy2_dg_[4] = v.dg_rx_drop;
  hy2_dg_[5] = v.dg_tx_frag;
  hy2_dg_[6] = v.dg_rx_frag;
}

void DebugHub::SetHy2ConnsJson(const std::string& json) {
  hy2_conns_json_ = json.empty() ? std::string("[]") : json;
}

void DebugHub::SetTuicConnsJson(const std::string& json) {
  tuic_conns_json_ = json.empty() ? std::string("[]") : json;
}

bool DebugHub::Hy2mSnapshotDue() {
  if (!Active() && !hy2m_request_) {
    return false;
  }
  const std::int64_t now = MonoMs();
  if (hy2m_snap_ms_ != 0 && now >= hy2m_snap_ms_ && now - hy2m_snap_ms_ < 100) {
    return false;
  }
  hy2m_snap_ms_ = now;
  return true;
}

void DebugHub::RequestHy2m() { hy2m_request_ = true; }

void DebugHub::SetHy2mJson(const std::string& json) {
  hy2m_json_ = json.empty() ? std::string("[]") : json;
  hy2m_request_ = false;
}

void DebugHub::SetHy2mlJson(const std::string& json) {
  hy2ml_json_ = json.empty() ? std::string("[]") : json;
  hy2m_request_ = false;
}

void DebugHub::SetTcpMeshJson(const std::string& json) {
  tcpmesh_json_ = json.empty() ? std::string("[]") : json;
  hy2m_request_ = false;
}

std::string DebugHub::Hy2mJson() const {
  return hy2m_json_.empty() ? std::string("[]") : hy2m_json_;
}

std::string DebugHub::Hy2mlJson() const {
  return hy2ml_json_.empty() ? std::string("[]") : hy2ml_json_;
}

std::string DebugHub::TcpMeshJson() const {
  return tcpmesh_json_.empty() ? std::string("[]") : tcpmesh_json_;
}

std::uint64_t DebugHub::Hy2mNowMs() const {
#if defined(PCLI_HAS_HY2MESH)
  return mpq::NowUs() / 1000;
#elif defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
  return static_cast<std::uint64_t>(MonoMs()) + 1000ull;
#else
  return 0;
#endif
}

void DebugHub::SetTun(std::uint64_t read_eagain, std::uint64_t write_eagain) {
  tun_read_eagain_ = read_eagain;
  tun_write_eagain_ = write_eagain;
}

void DebugHub::SetTunRx(std::uint64_t rx_pkts, std::uint64_t empty_polin) {
  tun_rx_pkts_ = rx_pkts;
  tun_empty_polin_ = empty_polin;
}

namespace {

/// /proc/self/status 里某个 "Key:   N kB" 行的数值；读不到返回 0。
unsigned long long ProcStatusKb(const char* key) {
  FILE* f = std::fopen("/proc/self/status", "r");
  if (f == 0) {
    return 0;
  }
  const std::size_t klen = std::strlen(key);
  char line[256];
  unsigned long long v = 0;
  while (std::fgets(line, sizeof(line), f) != 0) {
    if (std::strncmp(line, key, klen) == 0 && line[klen] == ':') {
      v = std::strtoull(line + klen + 1, 0, 10);
      break;
    }
  }
  std::fclose(f);
  return v;
}

/// 分配器视角的堆统计（KB）；非 glibc 时全 0。
struct HeapView {
  unsigned long long used_kb;   ///< 应用持有（uordblks + hblkhd）
  unsigned long long free_kb;   ///< 分配器空闲未归还（fordblks）
  unsigned long long mmap_kb;   ///< 独立 mmap 块（hblkhd）
  int arenas;                   ///< malloc_info 里 <heap 个数
  HeapView() : used_kb(0), free_kb(0), mmap_kb(0), arenas(0) {}
};

HeapView ReadHeap() {
  HeapView h;
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
  const struct mallinfo2 mi = ::mallinfo2();
  h.used_kb = (mi.uordblks + mi.hblkhd) / 1024;
  h.free_kb = mi.fordblks / 1024;
  h.mmap_kb = mi.hblkhd / 1024;
#elif defined(__GLIBC__)
  // 旧 glibc（CPE 设备 sysroot）没有 mallinfo2：退回 mallinfo，int 字段按 unsigned 读，
  // 单项 4GB 内足够设备使用。
  const struct mallinfo mi = ::mallinfo();
  const unsigned long long used = static_cast<unsigned int>(mi.uordblks);
  const unsigned long long mmap = static_cast<unsigned int>(mi.hblkhd);
  h.used_kb = (used + mmap) / 1024;
  h.free_kb = static_cast<unsigned int>(mi.fordblks) / 1024;
  h.mmap_kb = mmap / 1024;
#endif
#if defined(__GLIBC__)
  // malloc_info 自 glibc 2.10 起就有，arena 数不依赖 mallinfo2。
  char* xml = 0;
  std::size_t xlen = 0;
  FILE* mf = ::open_memstream(&xml, &xlen);
  if (mf != 0) {
    ::malloc_info(0, mf);
    std::fclose(mf);
    for (const char* p = xml; p != 0 && (p = std::strstr(p, "<heap nr=")) != 0; ++p) {
      ++h.arenas;
    }
    std::free(xml);
  }
#endif
  return h;
}

}  // namespace

std::string DebugHub::BuildMemJson() const {
  const HeapView h = ReadHeap();
  const MemTrimStats t = GetMemTrimStats();
  char buf[768];
  const int n = std::snprintf(
      buf, sizeof(buf),
      "\"mem\":{\"tcp_pool_kb\":%u,\"tcp_free_kb\":%u,\"tcp_reserve_kb\":%u,"
      "\"tcp_buf_kb\":%u,\"tcp_hold_kb\":%u,\"tcp_spare_kb\":%u,\"tcp_ooo_kb\":%u,"
      "\"rss_kb\":%llu,\"hwm_kb\":%llu,\"heap_kb\":%llu,"
      "\"free_kb\":%llu,\"mmap_kb\":%llu,\"arenas\":%d,"
      "\"hy2_rx_kb\":%llu,\"hy2_cap_kb\":%llu,\"hy2_tx_kb\":%llu,"
      "\"trims\":%llu,\"trim_released\":%llu,\"trim_us\":%d}",
      tcp_pool_.pool_kb, tcp_pool_.free_kb, tcp_pool_.reserve_kb, tcp_pool_.buf_kb,
      tcp_pool_.hold_kb, tcp_pool_.spare_kb, tcp_pool_.ooo_kb,
      ProcStatusKb("VmRSS"), ProcStatusKb("VmHWM"), h.used_kb, h.free_kb,
      h.mmap_kb, h.arenas,
      static_cast<unsigned long long>(hy2_rx_live_ / 1024),
      static_cast<unsigned long long>(hy2_rx_cap_ / 1024),
      static_cast<unsigned long long>(hy2_tx_live_ / 1024),
      static_cast<unsigned long long>(t.trims),
      static_cast<unsigned long long>(t.released), t.last_us);
  if (n <= 0 || static_cast<std::size_t>(n) >= sizeof(buf)) {
    return std::string("\"mem\":{}");
  }
  return std::string(buf, static_cast<std::size_t>(n));
}

std::string DebugHub::BuildJson() const {
  const std::int64_t now = NowMs();
  const std::int64_t mono = MonoMs();
  const std::int64_t uptime =
      start_ms_ > 0 && mono >= start_ms_ ? (mono - start_ms_) / 1000 : 0;
  // 与会话 sampled_ms 使用同一 mesh 时钟，包含 picoquic 的非零起点偏移。
  const std::uint64_t mesh_now_ms = Hy2mNowMs();
  // 会话/路径数组大小随 lane 和出站数增长；仅在接收 debug 请求时分配。
  std::vector<char> buf(16384 + hy2_conns_json_.size() + tuic_conns_json_.size() +
                        hy2m_json_.size() + hy2ml_json_.size() + tcpmesh_json_.size() +
                        wg_json_.size());
  const int n = std::snprintf(
      buf.data(), buf.size(),
      "{\"ts_ms\":%lld,\"ver\":\"%s\",\"uptime_s\":%lld,\"stack\":\"%s\",\"workers\":%d,"
      "\"poll\":{\"last_wait_ms\":%d,\"last_slept_ms\":%d,\"wait0\":%llu,\"loops\":%llu,\"wakes\":%llu,"
      "\"short_wake\":%llu,\"sw_tun\":%llu,\"sw_wake\":%llu,\"sw_out\":%llu,\"sw_host\":%llu,\"sw_udp\":%llu,\"sw_icmp\":%llu,\"sw_dns\":%llu,\"sw_watch\":%llu,\"sw_dbg\":%llu,\"sw_other\":%llu,\"pfds\":%d,\"scope\":\"stack\"},"
      "\"wait\":{\"netstack_ms\":%d,\"hy2_ms\":%d,\"wire_ms\":%d,\"src\":\"%s\","
      "\"wait0_netstack\":%llu,\"wait0_hy2\":%llu,\"wait0_kick\":%llu},"
      "\"tcp\":{\"flows\":%d,\"est\":%d,\"dialing\":%d,\"timewait\":%d,"
      "\"closing\":%d,\"other\":%d,\"bytes_up\":%llu,\"bytes_down\":%llu,"
      "\"rwnd\":%u,\"snd_wnd\":%u,\"cwnd\":%u,\"inflight\":%u,"
      "\"unsent\":%u,\"hold\":%u,\"srtt_us\":%u,\"rttvar_us\":%u,"
      "\"retrans\":%llu,\"sample_up\":%llu,\"sample_down\":%llu,\"sample_n\":%d},"
      "\"udp\":{\"flows\":%d,\"tunnel\":%d,\"idle_ms\":%d,\"reap_age_ms\":%d,"
      "\"bytes_up\":%llu,\"bytes_down\":%llu},"
      "\"hy2\":{\"sessions\":%d,\"streams\":%d,\"live\":%d,\"orphan\":%d,"
      "\"failed\":%d,\"held\":%d,\"fin_local\":%d,\"fin_peer\":%d,\"open\":%d,"
      "\"udp\":%d,\"app_unsent\":%d,\"rx_pending\":%d,\"drives\":%llu,"
      "\"wait0\":%llu,\"bytes_up\":%llu,\"bytes_down\":%llu,"
      "\"rtt_us\":%llu,\"rttvar_us\":%llu,\"min_rtt_us\":%llu,"
      "\"cwnd\":%llu,\"bytes_in_flight\":%llu,\"loss_pkts\":%llu,"
      "\"max_data_left\":%llu,\"stream_credit_min\":%llu,"
      "\"credit_zero\":%d,\"max_stream_data_n\":%llu,\"max_stream_data_age_ms\":%lld,"
      "\"sc_id\":%lld,\"sc_credit\":%llu,\"sc_up\":%llu,\"sc_down\":%llu,"
      "\"sc_blocked\":%d,\"sc_fin_local\":%d,\"sc_fin_peer\":%d,"
      "\"bd_id\":%lld,\"bd_credit\":%llu,\"bd_up\":%llu,\"bd_down\":%llu,"
      "\"bd_blocked\":%d,\"bd_fin_local\":%d,\"bd_fin_peer\":%d,"
      "\"tx_blocked\":%d,\"pace_wait\":%d,\"crypto_wait\":%d,"
      "\"dg_tx\":%llu,\"dg_drop\":%llu,\"dg_lost\":%llu,\"dg_rx\":%llu,\"dg_rx_drop\":%llu,"
      "\"dg_tx_frag\":%llu,\"dg_rx_frag\":%llu,\"conns\":%s},"
      "\"tuic\":{\"conns\":%s},"
      "\"hy2m\":{\"now_ms\":%lld,\"sessions\":%s},"
      "\"hy2ml\":{\"sessions\":%s},"
      "\"tcpmesh\":{\"sessions\":%s},"
      "\"wire\":{\"alive\":%s,\"q_depth\":%d,\"q_max\":%d,\"blocked_ms\":%llu,"
      "\"slots\":%d,\"drives\":%llu,\"kick_stack\":%llu},"
      "\"tun\":{\"read_eagain\":%llu,\"write_eagain\":%llu,\"rx_pkts\":%llu,\"empty_polin\":%llu},"
      "\"busy\":{\"streak_wait0\":%d,\"max_streak_wait0\":%d},%s%s%s}\n",
      static_cast<long long>(now), kVersionString,
      static_cast<long long>(uptime),
      stack_.c_str(), workers_, last_wait_ms_, last_slept_ms_,
      static_cast<unsigned long long>(wait0_),
      static_cast<unsigned long long>(loops_),
      static_cast<unsigned long long>(wakes_),
      static_cast<unsigned long long>(short_wake_),
      static_cast<unsigned long long>(sw_tun_),
      static_cast<unsigned long long>(sw_wake_),
      static_cast<unsigned long long>(sw_out_),
      static_cast<unsigned long long>(sw_host_),
      static_cast<unsigned long long>(sw_udp_),
      static_cast<unsigned long long>(sw_icmp_),
      static_cast<unsigned long long>(sw_dns_),
      static_cast<unsigned long long>(sw_watch_),
      static_cast<unsigned long long>(sw_dbg_),
      static_cast<unsigned long long>(sw_other_), pfds_, wait_netstack_ms_,
      wait_hy2_ms_, wait_wire_ms_, wait_src_.c_str(),
      static_cast<unsigned long long>(wait0_netstack_),
      static_cast<unsigned long long>(wait0_hy2_),
      static_cast<unsigned long long>(wait0_kick_), tcp_flows_, tcp_est_,
      tcp_dialing_, tcp_timewait_, tcp_closing_, tcp_other_,
      static_cast<unsigned long long>(tcp_up_),
      static_cast<unsigned long long>(tcp_down_), tcp_rwnd_, tcp_snd_wnd_,
      tcp_cwnd_, tcp_inflight_, tcp_unsent_, tcp_hold_, tcp_srtt_us_,
      tcp_rttvar_us_, static_cast<unsigned long long>(tcp_retrans_),
      static_cast<unsigned long long>(tcp_sample_up_),
      static_cast<unsigned long long>(tcp_sample_down_), tcp_sample_n_,
      udp_flows_, udp_tunnel_, udp_idle_ms_, udp_reap_age_ms_,
      static_cast<unsigned long long>(udp_up_),
      static_cast<unsigned long long>(udp_down_), hy2_sessions_, hy2_streams_,
      hy2_streams_, hy2_orphan_, hy2_failed_, hy2_held_, hy2_fin_local_,
      hy2_fin_peer_, hy2_open_, hy2_udp_, hy2_app_unsent_, hy2_rx_pending_,
      static_cast<unsigned long long>(hy2_drives_),
      static_cast<unsigned long long>(hy2_wait0_),
      static_cast<unsigned long long>(hy2_bytes_up_),
      static_cast<unsigned long long>(hy2_bytes_down_),
      static_cast<unsigned long long>(hy2_rtt_us_),
      static_cast<unsigned long long>(hy2_rttvar_us_),
      static_cast<unsigned long long>(hy2_min_rtt_us_),
      static_cast<unsigned long long>(hy2_cwnd_),
      static_cast<unsigned long long>(hy2_bif_),
      static_cast<unsigned long long>(hy2_loss_pkts_),
      static_cast<unsigned long long>(hy2_max_data_left_),
      static_cast<unsigned long long>(hy2_stream_credit_min_),
      hy2_credit_zero_,
      static_cast<unsigned long long>(hy2_max_stream_data_n_),
      static_cast<long long>(hy2_max_stream_data_age_ms_),
      static_cast<long long>(hy2_sc_.id),
      static_cast<unsigned long long>(hy2_sc_.credit),
      static_cast<unsigned long long>(hy2_sc_.bytes_up),
      static_cast<unsigned long long>(hy2_sc_.bytes_down),
      hy2_sc_.blocked, hy2_sc_.fin_local, hy2_sc_.fin_peer,
      static_cast<long long>(hy2_bd_.id),
      static_cast<unsigned long long>(hy2_bd_.credit),
      static_cast<unsigned long long>(hy2_bd_.bytes_up),
      static_cast<unsigned long long>(hy2_bd_.bytes_down),
      hy2_bd_.blocked, hy2_bd_.fin_local, hy2_bd_.fin_peer, hy2_tx_blocked_,
      hy2_pace_wait_, hy2_crypto_wait_, static_cast<unsigned long long>(hy2_dg_[0]),
      static_cast<unsigned long long>(hy2_dg_[1]), static_cast<unsigned long long>(hy2_dg_[2]),
      static_cast<unsigned long long>(hy2_dg_[3]), static_cast<unsigned long long>(hy2_dg_[4]),
      static_cast<unsigned long long>(hy2_dg_[5]), static_cast<unsigned long long>(hy2_dg_[6]),
      hy2_conns_json_.c_str(), tuic_conns_json_.c_str(),
      static_cast<long long>(mesh_now_ms), hy2m_json_.c_str(),
      hy2ml_json_.c_str(), tcpmesh_json_.c_str(),
      wire_alive_ ? "true" : "false",
      wire_q_depth_, wire_q_max_,
      static_cast<unsigned long long>(wire_blocked_ms_), wire_slots_,
      static_cast<unsigned long long>(wire_drives_),
      static_cast<unsigned long long>(wire_kicks_),
      static_cast<unsigned long long>(tun_read_eagain_),
      static_cast<unsigned long long>(tun_write_eagain_),
      static_cast<unsigned long long>(tun_rx_pkts_),
      static_cast<unsigned long long>(tun_empty_polin_), streak_wait0_,
      max_streak_wait0_, BuildMemJson().c_str(), wg_json_.empty() ? "" : ",",
      wg_json_.c_str());
  if (n <= 0 || static_cast<std::size_t>(n) >= buf.size()) {
    return std::string("{\"error\":\"snapshot_too_large\"}\n");
  }
  std::string out(buf.data(), static_cast<std::size_t>(n));
  // dns.ipv6=false 时的拦截计数，插在最外层 } 之前。
  const std::size_t close = out.rfind('}');
  if (close != std::string::npos) {
    char extra[128];
    std::snprintf(extra, sizeof(extra), ",\"dns_v6\":{\"blocked\":%llu,\"hidden_aaaa\":%llu}",
                  static_cast<unsigned long long>(DnsInbound::V6Blocked()),
                  static_cast<unsigned long long>(DnsInbound::V6Hidden()));
    out.insert(close, extra);
  }
  // IPv6 二期：TUN 边缘 v6↔v4 计数（只在 v6 通路开时有）。
  const V6Edge* edge = V6Edge::Current();
  const std::size_t close2 = out.rfind('}');
  if (edge != 0 && close2 != std::string::npos) {
    const V6Edge::Stats st = edge->Snapshot();
    char e6[640];
    std::snprintf(e6, sizeof(e6),
                  ",\"v6_edge\":{\"in\":%llu,\"out\":%llu,\"frag_drop\":%llu,\"ext_skip\":%llu,"
                  "\"nd_drop\":%llu,\"echo\":%llu,\"unsupported\":%llu,\"no_map\":%llu,"
                  "\"clients\":%llu,\"literals\":%llu,\"frag_in\":%llu,\"frag_ok\":%llu,"
                  "\"frag_pending\":%llu,\"v6_direct\":%llu,\"v6_reject\":%llu,"
                  "\"v6_egress\":%d}",
                  (unsigned long long)st.in, (unsigned long long)st.out,
                  (unsigned long long)st.frag_drop, (unsigned long long)st.ext_skip,
                  (unsigned long long)st.nd_drop, (unsigned long long)st.echo,
                  (unsigned long long)st.unsupported, (unsigned long long)st.no_map,
                  (unsigned long long)st.clients, (unsigned long long)st.literals,
                  (unsigned long long)st.frag_in, (unsigned long long)st.frag_ok,
                  (unsigned long long)st.frag_pending,
                  (unsigned long long)(edge->Rules() != 0 ? edge->Rules()->V6DirectCount() : 0),
                  (unsigned long long)(edge->Rules() != 0 ? edge->Rules()->V6DirectRejected() : 0),
                  net::V6EgressUp() ? 1 : 0);
    out.insert(close2, e6);
  }
  return out;
}

bool DebugHub::AcceptOnce() {
  if (listen_fd_ < 0) {
    return false;
  }
  sockaddr_in peer;
  socklen_t plen = sizeof(peer);
  const int cfd =
      ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&peer), &plen);
  if (cfd < 0) {
    return false;
  }
  const std::string line = BuildJson();
  wire_q_max_ = wire_q_depth_;
  wire_blocked_ms_ = 0;
  const char* p = line.data();
  std::size_t left = line.size();
  while (left > 0) {
    const ssize_t w = ::send(cfd, p, left, MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (w == 0) {
      break;
    }
    p += static_cast<std::size_t>(w);
    left -= static_cast<std::size_t>(w);
  }
  ::shutdown(cfd, SHUT_WR);
  ::close(cfd);
  return true;
}

bool DebugHub::SelfCheck() {
  DebugHub hub;
  hub.SetStackMeta("self_check", 1);
  hub.NotePoll(5, 2, 1);
  hub.SetTcp(1, 1, 0, 0, 0);
  if (!hub.BindListen("127.0.0.1", 0)) {
    std::cerr << "debug-hub self-check bind failed\n";
    return false;
  }
  sockaddr_in addr;
  socklen_t alen = sizeof(addr);
  if (::getsockname(hub.listen_fd_, reinterpret_cast<sockaddr*>(&addr), &alen) !=
      0) {
    std::cerr << "debug-hub self-check getsockname failed\n";
    hub.Stop();
    return false;
  }
  const int port = ntohs(addr.sin_port);
  const int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (cfd < 0) {
    hub.Stop();
    return false;
  }
  sockaddr_in dst;
  std::memset(&dst, 0, sizeof(dst));
  dst.sin_family = AF_INET;
  dst.sin_port = htons(static_cast<std::uint16_t>(port));
  ::inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
  if (::connect(cfd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) != 0) {
    std::cerr << "debug-hub self-check connect failed\n";
    ::close(cfd);
    hub.Stop();
    return false;
  }
  // Drive accept path via poll.
  std::vector<pollfd> pfds;
  hub.FillPoll(&pfds);
  ::poll(&pfds[0], 1, 200);
  hub.Drive(pfds);
  timeval tv;
  tv.tv_sec = 1;
  tv.tv_usec = 0;
  ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  std::string body;
  for (;;) {
    char chunk[4096];
    const ssize_t n = ::recv(cfd, chunk, sizeof(chunk), 0);
    if (n <= 0) {
      break;
    }
    body.append(chunk, static_cast<std::size_t>(n));
  }
  ::close(cfd);
  hub.Stop();
  if (body.empty()) {
    std::cerr << "debug-hub self-check empty reply\n";
    return false;
  }
  if (body.find("\"ts_ms\"") == std::string::npos ||
      body.find("\"ver\"") == std::string::npos ||
      body.find("\"stack\"") == std::string::npos ||
      body.find("\"poll\"") == std::string::npos ||
      body.find("\"wait\"") == std::string::npos ||
      body.find("\"short_wake\"") == std::string::npos ||
      body.find("\"sw_wake\"") == std::string::npos ||
      body.find("\"sw_udp\"") == std::string::npos ||
      body.find("\"sw_icmp\"") == std::string::npos ||
      body.find("\"tcp\"") == std::string::npos ||
      body.find("\"hy2\"") == std::string::npos ||
      body.find("\"wire\"") == std::string::npos ||
      body.find("\"rwnd\"") == std::string::npos ||
      body.find("\"rtt_us\"") == std::string::npos ||
      body.find("\"q_max\"") == std::string::npos ||
      body.find("\"read_eagain\"") == std::string::npos ||
      body.find("\"empty_polin\"") == std::string::npos ||
      body.find("\"last_slept_ms\"") == std::string::npos ||
      body.find("\"credit_zero\"") == std::string::npos ||
      body.find("\"sc_id\"") == std::string::npos ||
      body.find("\"sample_down\"") == std::string::npos ||
      body.find("\"conns\"") == std::string::npos ||
      body.find("\"hy2m\"") == std::string::npos) {
    std::cerr << "debug-hub self-check bad json\n";
    return false;
  }
  return true;
}

}  // namespace stack
}  // namespace pcli
