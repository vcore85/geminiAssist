#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/net/hy2m.hpp"
#include "pcli/net/hy2m_aff.h"
#include "pcli/outbound/registry.hpp"

#include "pcli/net/socket.hpp"
#if defined(_WIN32)
#include "pcli/net/win_cert_store.hpp"
#include <openssl/x509.h>
extern "C" {
#include <picotls/openssl.h>
}
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#include <unistd.h>
#ifdef SO_BINDTODEVICE
#include <net/if.h>
#endif
#endif

#include <algorithm>
#include <atomic>
#include <deque>
#include <cstdio>
#include <cstring>
#include <map>
#include <new>
#include <vector>

#include "hy2m_mp.hpp"
#include "hy2m_quality.hpp"
#include "hy2m_reorder.hpp"
#include "mpq_quic.hpp"
#include "pcli/log.hpp"
#include "pcli/protocol/hysteria2.hpp"

extern "C" {
#include "picoquic.h"
#include "picoquic_internal.h"
}

namespace pcli {
namespace hy2m {
namespace {

const outbound::AutoReg kHy2mReg("hysteria2mesh");


const std::uint64_t kHandshakeUs = 10000000;
const std::uint64_t kRetireUs = 5000000;
const int kBurst = 64;
const int kTxBurst = 96;
const int kRxVlen = 16;
const int kMaxFlows = 8000;
const std::size_t kRxCap = static_cast<std::size_t>(kPathWindow) + (1u << 20);
const std::size_t kTxCap = 512u * 1024u;
const std::size_t kMaxUdpRx = 1024;
// 每次开会话只分配一次；跨 pool / wire lane 保持唯一，路径 id 则仅在会话内唯一。
std::atomic<std::uint64_t> g_session_id(1);

#if defined(_WIN32)
void Hy2mFreeVerify(ptls_verify_certificate_t* v) {
  ptls_openssl_verify_certificate_t* ov = reinterpret_cast<ptls_openssl_verify_certificate_t*>(v);
  ptls_openssl_dispose_verify_certificate(ov);
  std::free(ov);
}

bool Hy2mInstallWindowsRoots(picoquic_quic_t* q, const std::string& ca_file) {
  X509_STORE* store = ptls_openssl_create_default_certificate_store();
  if (store == nullptr) {
    return false;
  }
  pcli::net::LoadWindowsSystemRoots(store);
  if (!ca_file.empty()) {
    X509_LOOKUP* lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
    if (lookup != nullptr) {
      X509_LOOKUP_load_file(lookup, ca_file.c_str(), X509_FILETYPE_PEM);
    }
  }
  ptls_openssl_verify_certificate_t* v = static_cast<ptls_openssl_verify_certificate_t*>(
      std::malloc(sizeof(ptls_openssl_verify_certificate_t)));
  if (v == nullptr || ptls_openssl_init_verify_certificate(v, store) != 0) {
    if (v != nullptr) std::free(v);
    X509_STORE_free(store);
    return false;
  }
  X509_STORE_free(store);
  picoquic_set_verify_certificate_callback(q, &v->super, Hy2mFreeVerify);
  return true;
}
#endif

bool SameDests(const std::vector<Dest>& a, const std::vector<Dest>& b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (a[i].ip_be != b[i].ip_be || a[i].port != b[i].port) {
      return false;
    }
  }
  return true;
}

const char* SessAlpn(const Cfg& c) { return AlpnOrDefault(c.alpn); }

bool RelayStripe(const Cfg& c) { return c.transport_mode == "relay-stripe"; }

int RelayPorts(const Cfg& c) {
  return std::min(kMaxRelayPorts, std::max(1, c.relay_ports));
}

std::string FlowControl(const Cfg& c) {
  std::string body(1, static_cast<char>(c.FlowWant()));
  if (RelayStripe(c)) {
    body.push_back(1);  // Relay-stripe negotiation version; legacy stays one byte.
    body.push_back(static_cast<char>(RelayPorts(c)));
  }
  return body;
}

void FillCc(mpq::QuicOpt* opt, const std::string& cc, std::uint64_t tx_bps) {
  opt->cc = cc.empty() ? "bbr" : cc;
  if (opt->cc != "brutal" || tx_bps == 0) {
    return;
  }
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(tx_bps));
  opt->cc_opt = buf;
}

bool SameCfg(const Cfg& a, const Cfg& b, const std::string& egress) {
  if (a.paths != b.paths || a.paths_up != b.paths_up || a.paths_down != b.paths_down ||
      a.flow_paths != b.flow_paths || a.hop_us != b.hop_us || a.auth != b.auth || a.sni != b.sni ||
      a.transport_mode != b.transport_mode || a.relay_ports != b.relay_ports ||
      a.sessions != b.sessions ||
      a.ca_file != b.ca_file || a.insecure != b.insecure || a.cc != b.cc || a.egress != egress ||
      a.obfs != b.obfs || a.alpn != b.alpn || a.tx_bps != b.tx_bps || a.rx_bps != b.rx_bps ||
      a.mp != b.mp) {
    return false;
  }
  if (!a.up.empty() || !b.up.empty()) {
    return SameDests(a.up, b.up) && SameDests(a.down, b.down);
  }
  return a.server_be == b.server_be && a.port == b.port && a.ports == b.ports;
}

bool SeenDest(const std::vector<Dest>& v, const Dest& d) {
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i].ip_be == d.ip_be && v[i].port == d.port) {
      return true;
    }
  }
  return false;
}
bool DestAllowed(const std::vector<Dest>& allowed, const Dest& d) {
  if (allowed.empty()) {
    return true;
  }
  for (std::size_t i = 0; i < allowed.size(); ++i) {
    if (allowed[i].ip_be == d.ip_be) {
      return true;
    }
  }
  return false;
}


void AddDests(const std::vector<Dest>& in, std::vector<Dest>* out) {
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i].ip_be == 0 || in[i].port == 0 || SeenDest(*out, in[i])) {
      continue;
    }
    if (static_cast<int>(out->size()) >= kMaxCfgDests) {
      return;
    }
    out->push_back(in[i]);
  }
}

bool WantRecv(const std::vector<net::PollFd>* pfds, net::Socket fd, int poll_i) {
  if (pfds == 0) {
    return true;
  }
  if (poll_i >= 0 && static_cast<std::size_t>(poll_i) < pfds->size()) {
    const net::PollFd& p = (*pfds)[static_cast<std::size_t>(poll_i)];
    if (p.fd == fd) {
      return (p.revents & (POLLIN | POLLERR | POLLHUP)) != 0;
    }
  }
  for (std::size_t i = 0; i < pfds->size(); ++i) {
    const net::PollFd& p = (*pfds)[i];
    if (p.fd == fd && (p.revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
      return true;
    }
  }
  return false;
}


/// 一条路径：一个已 connect 的 UDP 套接字。
struct PathSock {
  net::Socket fd;
  int poll_i;
  /// picoquic 眼里的稳定对端 / 本地（组内跳跃不改）。
  sockaddr_in peer;
  sockaddr_in local;
  /// 当前真实拨号公网口（connect 目标）。
  sockaddr_in dial;
  bool probed;
  bool up;
  bool ok_sent;
  bool revoked;
  bool retiring;
  std::uint8_t role;
  std::uint64_t unique_id;
  bool id_known;
  std::uint64_t bind_us;
  std::uint64_t up_us;
  std::uint64_t retire_us;
  /// 0=未排期；>0 为交给 picoquic 的截止时间（微秒）。
  std::uint64_t probe_at_us;
  /// 本轮恢复探路的起点；有界重试不重置，避免旧绑定时间吞掉新探路宽限。
  std::uint64_t probe_started_us;
  /// 已探但迟迟无 path id 时的有界重试次数（不含首次）。
  std::uint8_t probe_tries;
  /// 真实听口；0 表示无公网别名组。
  std::uint16_t listen;
  std::uint16_t pub_start;
  std::uint8_t pub_n;
  /// PCLI PATCH（mpquic-opt 第 2 项）：上行端口质量；cfg.mp.quality 关闭时恒为 good。
  PortQuality quality;
  PathSock()
      : fd(net::kInvalidSocket),
        poll_i(-1),
        probed(false),
        up(false),
        ok_sent(false),
        revoked(false),
        retiring(false),
        role(0),
        unique_id(0),
        id_known(false),
        bind_us(0),
        up_us(0),
        retire_us(0),
        probe_at_us(0),
        probe_started_us(0),
        probe_tries(0),
        listen(0),
        pub_start(0),
        pub_n(1) {
    std::memset(&peer, 0, sizeof(peer));
    std::memset(&local, 0, sizeof(local));
    std::memset(&dial, 0, sizeof(dial));
  }
};

struct PoolDest {
  Dest d;
  std::uint8_t role;
  std::uint64_t cool_until;
  std::uint16_t listen;
  std::uint16_t pub_start;
  std::uint8_t pub_n;
  PoolDest() : role(0), cool_until(0), listen(0), pub_start(0), pub_n(1) {}
};

struct PendingDest {
  Dest d;
  std::uint8_t role;
  PendingDest() : role(0) {}
  PendingDest(const Dest& dd, std::uint8_t r) : d(dd), role(r) {}
};

void AddPending(std::vector<PendingDest>* v, const Dest& d, std::uint8_t role) {
  for (std::size_t i = 0; i < v->size(); ++i) {
    if ((*v)[i].d.ip_be == d.ip_be && (*v)[i].d.port == d.port) {
      (*v)[i].role = static_cast<std::uint8_t>((*v)[i].role | role);
      return;
    }
  }
  v->push_back(PendingDest(d, role));
}

std::uint8_t PendingRole(const std::vector<PendingDest>& v, const Dest& d) {
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i].d.ip_be == d.ip_be && v[i].d.port == d.port) {
      return v[i].role;
    }
  }
  return 0;
}

std::string MakeTarget(const std::string& host, std::uint16_t port) {
  char buf[8];
  std::snprintf(buf, sizeof(buf), "%u", static_cast<unsigned>(port));
  std::string out = host;
  out.push_back(':');
  out.append(buf);
  return out;
}

const char* RoleName(std::uint8_t role) {
  if (role == kRoleUp) {
    return "up";
  }
  if (role == kRoleDown) {
    return "down";
  }
  if (role == (kRoleUp | kRoleDown)) {
    return "both";
  }
  return "none";
}

}  // namespace

void Cfg::CollectDests(std::vector<Dest>* out) const {
  if (out == 0) {
    return;
  }
  out->clear();
  if (!up.empty() || !down.empty()) {
    AddDests(up, out);
    AddDests(down.empty() ? up : down, out);
    return;
  }
  std::vector<std::uint16_t> ps = ports;
  if (ps.empty() && port != 0) {
    ps.push_back(port);
  }
  for (std::size_t i = 0; i < ps.size(); ++i) {
    Dest d;
    d.ip_be = server_be;
    d.port = ps[i];
    AddDests(std::vector<Dest>(1, d), out);
  }
}

int Cfg::ActivePaths() const {
  std::vector<Dest> ds;
  CollectDests(&ds);
  const int n = static_cast<int>(ds.size());
  if (n <= 0) {
    return 0;
  }
  const int want = paths > 0 ? paths : (n == 1 ? 4 : 8);
  const int cap = want < kMaxActive ? want : kMaxActive;
  return n == 1 || n >= cap ? cap : n;
}

int Cfg::FlowWant() const {
  const int n = flow_paths > 0 ? flow_paths : kDefaultFlowPaths;
  return n < kMaxFlowPaths ? n : kMaxFlowPaths;
}

int Cfg::BindWant(std::uint8_t role) const {
  int cap = paths > 0 ? paths : 4;
  if (cap > kMaxActive) {
    cap = kMaxActive;
  }
  if (paths_up > 0 || paths_down > 0) {
    const int n = role == kRoleUp ? paths_up : paths_down;
    return n < cap ? n : cap;
  }
  if (!up.empty() && !down.empty() && !SameDests(up, down)) {
    int half = cap / 2;
    if (half < 1) {
      half = 1;
    }
    if (role == kRoleUp) {
      return half;
    }
    const int d = cap - half;
    return d < 1 ? 1 : d;
  }
  return cap;
}

enum SessState { kIdle, kHandshake, kAuth, kReady, kDead };

/// 单会话 owner 线程耗时与包计数，debug JSON `prof`。每段只在入口/出口各取一次 NowNs，不在包间计时。
struct SessProf {
  std::uint64_t drives = 0;
  /// DriveSess 总耗时，即本会话占用 owner 线程的忙时间。
  std::uint64_t drive_ns = 0;
  /// 整段 ReadSock：recv + 解混淆 + picoquic_incoming_packet_ex。
  std::uint64_t rx_sys_ns = 0;
  /// 整段 Flush：picoquic_prepare_next_packet_ex + 混淆 + send。
  std::uint64_t tx_quic_ns = 0;
  std::uint64_t pkts_rx = 0;
  std::uint64_t bytes_rx = 0;
  std::uint64_t pkts_tx = 0;
  std::uint64_t bytes_tx = 0;
  /// recv/send 系统调用次数（含 EAGAIN 那次 recv）。
  std::uint64_t sys_rx = 0;
  std::uint64_t rx_truncated = 0;
  std::uint64_t sys_tx = 0;
  /// 定时唤醒迟到：上一轮 WaitMs 给出的截止时刻到本轮 Drive 开始的差值（只计 >0）。
  std::uint64_t late_n = 0;
  std::uint64_t late_us_sum = 0;
  std::uint64_t late_us_max = 0;
};

struct Flow {
  Session* sess;
  Link* link;
  void (*detach_link)(Link*);
  bool udp_mode;
  bool udp_stream;
  std::int64_t stream;
  std::uint32_t sid;
  std::uint16_t udp_pid;
  std::string target;
  std::string rx;
  std::size_t rx_off;
  std::size_t RxAvail() const { return rx_off >= rx.size() ? 0 : rx.size() - rx_off; }
  std::uint64_t queued_offset;
  /// PCLI PATCH: 有界环形重排窗口（去重、回绕、跳号、缺口期限进 WaitMs）。
  UdpReorder reorder;
  std::deque<std::vector<std::uint8_t> > udp_rx;
  bool req_sent;
  bool ready;
  bool failed;
  bool fin_local;
  bool fin_peer;
  bool orphan;
  /// 上次补流窗口之后应用读走的字节。用来节流 MAX_STREAM_DATA。
  std::size_t read_since_credit;
  std::uint64_t aff_id[kMaxFlowPaths];
  int aff_n;
  Flow()
      : sess(0),
        link(0),
        detach_link(0),
        udp_mode(false),
        udp_stream(false),
        stream(-1),
        sid(0),
        udp_pid(0),
        rx_off(0),
        queued_offset(0),
        req_sent(false),
        ready(false),
        failed(false),
        fin_local(false),
        fin_peer(false),
        orphan(false),
        read_since_credit(0),
        aff_n(0) {
    std::memset(aff_id, 0, sizeof(aff_id));
  }
};

struct Session {
  const std::uint64_t id;
  Cfg cfg;
  /// 新路径稍后仍会读取拥塞选项，不能指向 StartSess 的栈变量。
  mpq::QuicOpt quic_opt;
  std::uint64_t clock;
  bool drive_tick;
  picoquic_quic_t* quic;
  picoquic_cnx_t* cnx;
  std::vector<PathSock> paths;
  bool probe_wait;
  bool have_assign;
  SessState state;
  std::uint64_t t_start;
  std::string ctl_in;
  std::vector<Flow*> flows;
  mpq::DgQueue dg_out;
  std::vector<PendingDest> pending_new;
  std::vector<PoolDest> pool;
  std::uint32_t next_sid;
  std::uint32_t rng;
  bool udp_ok;
  bool auth_ok;
  bool stripe_ok;
  std::uint64_t last_down_us;
  std::uint64_t last_hop_us;
  std::uint64_t next_gap_us;
  int watch_n;
  int hop_n;
  int hop_dir;
  /// 劣化/删除后待立刻换口的角色位（kRoleUp|kRoleDown），不等 hop_us 周期。
  std::uint8_t replace_role_;
  std::uint64_t recv_budget_;
  std::uint64_t dg_tx_rejected;
  std::uint64_t dg_rx_drop;
  /// recvmmsg 返回 ENOSYS/EINVAL 后本会话退回逐包 recv。
  bool rx_mmsg_off;
  bool tx_mmsg_off;
  std::uint8_t rx_batch_buf[kRxVlen][2048];
  std::uint8_t tx_batch_buf[kTxBurst][PICOQUIC_MAX_PACKET_SIZE + mpq::kObfsSalt];
  std::size_t tx_batch_len[kTxBurst];
  net::Socket tx_batch_fd[kTxBurst];
  std::uint64_t quality_next_us;
  int slot_idx;
  /// 端口进入隔离的次数（会话累计）。
  std::uint64_t quality_isolations;
  /// 已释放 UDP 流的重排计数；JSON 再加上存活流。
  UdpReorder::Stats reorder_done;
  Flow* last_udp_flow;
  Flow* last_tcp_flow;
  SessProf prof;
  /// WaitMs 算出的下次定时唤醒（微秒，0 = 无）；WaitMs 为 const，故 mutable。
  mutable std::uint64_t wake_due_us;
  /// 最近 0.5~1.0 秒收发总字节数的滚动采样窗口，供多会话负载均衡选槽。
  std::uint64_t load_win_us;
  std::uint64_t load_mark_bytes;
  std::uint64_t load_prev_bytes;
  Session()
      : id(g_session_id.fetch_add(1, std::memory_order_relaxed)),
        clock(0),
        drive_tick(false),
        quic(0),
        cnx(0),
        probe_wait(false),
        have_assign(false),
        state(kIdle),
        t_start(0),
        dg_out(1024),
        next_sid(1),
        rng(1),
        udp_ok(false),
        auth_ok(false),
        stripe_ok(false),
        last_down_us(0),
        last_hop_us(0),
        next_gap_us(0),
        watch_n(0),
        hop_n(0),
        hop_dir(0),
        replace_role_(0),
        recv_budget_(0),
        dg_tx_rejected(0),
        dg_rx_drop(0),
        rx_mmsg_off(false),
        tx_mmsg_off(false),
        quality_next_us(0),
        slot_idx(0),
        quality_isolations(0),
        last_udp_flow(0),
        last_tcp_flow(0),
        wake_due_us(0),
        load_win_us(0),
        load_mark_bytes(0),
        load_prev_bytes(0) {}
  ~Session();
  net::Socket PrimaryFd() const { return paths.empty() ? net::kInvalidSocket : paths[0].fd; }
  void SampleLoad(std::uint64_t now_us) {
    const std::uint64_t total = prof.bytes_rx + prof.bytes_tx;
    if (load_win_us == 0) {
      load_win_us = now_us;
      load_mark_bytes = total;
      load_prev_bytes = 0;
      return;
    }
    if (now_us < load_win_us + 500000ULL) {
      return;
    }
    const std::uint64_t delta = total >= load_mark_bytes ? (total - load_mark_bytes) : 0;
    load_prev_bytes = (now_us - load_win_us >= 1000000ULL) ? 0 : delta;
    load_mark_bytes = total;
    load_win_us = now_us;
  }
  std::uint64_t RecentBytes(std::uint64_t now_us) {
    SampleLoad(now_us);
    const std::uint64_t total = prof.bytes_rx + prof.bytes_tx;
    const std::uint64_t cur = total >= load_mark_bytes ? (total - load_mark_bytes) : 0;
    return load_prev_bytes + cur;
  }
  int ActiveFlows() const {
    int n = 0;
    for (std::size_t i = 0; i < flows.size(); ++i) {
      const Flow* f = flows[i];
      if (f != 0 && !f->failed && !f->orphan) {
        ++n;
      }
    }
    return n;
  }
  bool OpenSock(const Dest& d, PathSock* out);
  bool OpenBoot();
  bool OpenPaths();
  void ProbePaths();
  std::uint32_t NextRng();
  bool PathNeedProbe(const PathSock& p) const;
  bool HasLiveRole(std::uint8_t role) const;
  int LiveUpRole(std::uint8_t role) const;
  std::uint64_t ImmediateUs() const;
  void ArmProbeQueue();
  void RebaseDueProbes();
  bool SubmitOneProbe(std::size_t i);
  void SubmitDueProbes();
  /// 丢掉指向同一对端、却无 PathSock 认领的 picoquic path，避免重探堆孤儿。
  void AbandonOrphansFor(const PathSock& target);
  /// 已探无 id：有界清 probed 再探；超限则换套接字。
  void RetryStuckProbes();
  /// 会话已就绪、引导口长期未通且 picoquic 已无对应 path 时，原位换 fd 到池内新目的口。
  /// 不 erase paths[0]；若引导口仍是实际 path 则不动。成功返回 true。
  bool RebindStuckBoot();
  /// 包含尚未回调 path_available 的在途路径及等待删除的路径。
  bool HasQuicPath(const PathSock& target) const;
  /// 指定角色下，已占用池槽中对端 IP 为 ip_be 的条数（含未通、退休中，不含已撤销）。
  int RelaySlotBind(std::uint8_t role, std::uint32_t ip_be) const;
  std::uint64_t NextProbeUs() const;
  void MarkPath(std::uint64_t unique_id, bool up);
  /// picoquic 已删除该 unique_id：清本地 up/id，释放绑定位并补探。
  void ForgetPath(std::uint64_t unique_id);
  bool EnsureDest(const Dest& d, std::uint8_t role);
  int UniqueDests() const;
  void GrowSources();
  /// 非 revoked 且含 role 的绑定数；跳口选路时排除 retiring。
  int LiveBind(std::uint8_t role) const;
  /// 含 retiring：FillAssigned / 裁超配用，避免跳口窗口把配额补爆。
  int SlotBind(std::uint8_t role) const;
  bool DestBound(const Dest& d, std::uint8_t role = 0) const;
  bool ListenBound(std::uint32_t ip_be, std::uint16_t listen, std::uint8_t role = 0) const;
  void FillAssigned();
  /// 派表后给握手路径补齐真实听口，防止再次绑定同组别名。
  void BindPubGroup(const PathHop& hop);
  /// 会话内 Fisher-Yates 洗牌，起步与补口均不固定首口。
  void ShuffleDests(std::vector<Dest>* dests);
  /// SlotBind(role) > BindWant 时丢掉多余口（优先 retiring，再最旧非主口）。
  bool TrimExcess(std::uint8_t role);
  void AddPool(const Dest& d, std::uint8_t role);
  void AddPool(const Dest& d, std::uint8_t role, std::uint16_t listen, std::uint16_t pub_start,
               std::uint8_t pub_n);
  void CoolDest(const Dest& d, std::uint64_t us);
  int PickPool(std::uint8_t role, const Dest* leaving = 0);
  void ArmNextHopGap();
  void HopTick();
  bool StartHop(std::uint8_t role);
  /// 组内公网口跳跃：换套接字，picoquic 地址 / path_tag 不变。
  bool IntraGroupHop(std::uint8_t role);
  /// 标记角色需尽快换口（挂起/demote/删除）；HopTick 内立刻 StartHop，不等 30s。
  void NoteReplace(std::uint8_t role);
  void FailPending();
  void SweepRetired();
  bool PathDemoted(const PathSock& p) const;
  int PickAff(std::uint8_t role, int want, std::uint64_t* ids, const Flow* self = 0) const;
  void NoteRecv();
  void PinFlow(Flow* f);
  void PinAll();
  void RemapAff(std::uint64_t old_id, std::uint64_t new_id);
  bool AffPathLive(std::uint64_t uid) const;
  bool FlowNeedsPin(const Flow* f) const;
  void PrepareDg(void* ctx, std::size_t room, std::uint64_t path_id);
  void MarkDgPending();
  void ApplyAssign(const std::string& body);
  void ApplyRevoke(const std::string& body);
  void DropSlot(std::size_t idx);
  void DropDest(std::uint32_t ip_be, std::uint16_t port);
  void HoldPath(PathSock* p);
  void RevokeDest(std::uint32_t ip_be, std::uint16_t port, std::uint8_t role);
  void NotePathUp(const PathSock& p);
  void FlushRevoked();
  void SendPathOk(PathSock* p);
  void FlushPathOk();
  int FindSock(const sockaddr_in* local, const sockaddr_in* peer) const;
  int BidirCount() const;
  void Snap(std::vector<PathSnap>* out) const;
  void Tick() {
    if (drive_tick) {
      ++clock;
      return;
    }
    const std::uint64_t now = mpq::NowUs();
    clock = now > clock ? now : clock + 1;
  }
  void DriveEnter() {
    drive_tick = false;
    Tick();
    drive_tick = true;
  }
  void DriveLeave() { drive_tick = false; }
  void Fail();
  void SendCtl(std::uint8_t type, const std::string& body);
  void OnCtl(const CtlMsg& m);
  void OnStream(std::int64_t id, const std::uint8_t* p, std::size_t n, bool fin);
  void OnReset(std::int64_t id);
  void OnStopSending(std::int64_t id);
  void OnDatagram(const std::uint8_t* p, std::size_t n);
  void FlushJitter(Flow* f, bool force);
  /// 解析 paths[i] 对应的 picoquic 路径；不可用返回 0。
  const picoquic_path_t* PathQuic(std::size_t i, std::uint64_t* uid) const;
  void QualityTick();
  /// 流当前亲和含隔离端口、且另有未隔离可用端口时需要重钉（“明显更好”才动）。
  bool QualityRepin(const Flow* f) const;
  void RxPacket(std::uint8_t* buf, std::size_t n, sockaddr_in* peer, sockaddr_in* local);
  /// 一条路径批量收包；返回 false 表示本会话不支持 recvmmsg（调用方改走逐包 recv）。
  bool ReadBatch(std::size_t i, net::Socket fd);
  void RxUdp(Flow* f, std::vector<std::uint8_t>&& data);
  void Progress();
  void OpenOne(Flow* f);
  void OpenPending();
  std::size_t TxRoom(const Flow* f) const;
  void DropFlow(Flow* f);
  void ReapOrphans();
  void ReadSock(const std::vector<net::PollFd>* pfds);
  void Flush();
  int WaitMs() const;
  bool HasLiveDown() const;
  void WatchDown();
};

Session::~Session() {
  last_tcp_flow = 0;
  last_udp_flow = 0;
  if (cnx != 0) {
    picoquic_set_callback(cnx, 0, 0);
    cnx = 0;
  }
  for (std::size_t i = 0; i < flows.size(); ++i) {
    flows[i]->failed = true;
    flows[i]->sess = 0;
    if (flows[i]->link != 0 && flows[i]->detach_link != 0) {
      flows[i]->detach_link(flows[i]->link);
      flows[i]->link = 0;
    }
    delete flows[i];
  }
  flows.clear();
  if (quic != 0) {
    picoquic_free(quic);
    quic = 0;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (paths[i].fd != net::kInvalidSocket) {
      net::CloseSocket(paths[i].fd);
      paths[i].fd = net::kInvalidSocket;
    }
  }
}

bool Session::OpenSock(const Dest& d, PathSock* out) {
  if (out == 0 || d.ip_be == 0 || d.port == 0) {
    return false;
  }
  PathSock p;
  p.fd = net::CreateSocket(AF_INET, SOCK_DGRAM, 0);
  if (p.fd == net::kInvalidSocket) {
    return false;
  }
  if (!cfg.egress.empty() && !net::BindSocketEgress(p.fd, cfg.egress)) {
    net::CloseSocket(p.fd);
    return false;
  }
  {
    int buf_size = 1024 * 1024;
    (void)net::SetSocketOption(p.fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
    (void)net::SetSocketOption(p.fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));
  }
  p.peer.sin_family = AF_INET;
  p.peer.sin_port = htons(d.port);
  p.peer.sin_addr.s_addr = d.ip_be;
  p.dial = p.peer;
  net::SockLen len = sizeof(p.local);
  if (::connect(p.fd, reinterpret_cast<sockaddr*>(&p.dial), sizeof(p.dial)) != 0 ||
      ::getsockname(p.fd, reinterpret_cast<sockaddr*>(&p.local), &len) != 0) {
    net::CloseSocket(p.fd);
    p.fd = net::kInvalidSocket;
    return false;
  }
  p.bind_us = clock;
  *out = p;
  return true;
}

bool Session::OpenBoot() {
  if (cfg.up.empty() || cfg.up[0].ip_be == 0 || cfg.up[0].port == 0) {
    return false;
  }
  PathSock p;
  const Dest& boot = cfg.up[NextRng() % cfg.up.size()];
  if (!OpenSock(boot, &p)) {
    return false;
  }
  p.probed = true;
  p.up = true;
  p.role = kRoleUp;
  AddPool(boot, kRoleUp);
  paths.push_back(p);
  if (cfg.port == 0) {
    cfg.port = boot.port;
  }
  if (cfg.server_be == 0) {
    cfg.server_be = boot.ip_be;
  }
  return true;
}

void Session::ShuffleDests(std::vector<Dest>* dests) {
  for (std::size_t n = dests->size(); n > 1; --n) {
    std::swap((*dests)[n - 1], (*dests)[NextRng() % n]);
  }
}

bool Session::OpenPaths() {
  if (!cfg.up.empty()) {
    return OpenBoot();
  }
  std::vector<Dest> ds;
  cfg.CollectDests(&ds);
  const int n = cfg.ActivePaths();
  if (n < 1 || ds.empty() || static_cast<int>(ds.size()) > kMaxCfgDests || n > kMaxActive) {
    return false;
  }
  ShuffleDests(&ds);
  const bool single = ds.size() == 1;
  for (int i = 0; i < n; ++i) {
    PathSock p;
    if (!OpenSock(single ? ds[0] : ds[static_cast<std::size_t>(i)], &p)) {
      return false;
    }
    p.role = kRoleUp | kRoleDown;
    AddPool(single ? ds[0] : ds[static_cast<std::size_t>(i)], p.role);
    paths.push_back(p);
  }
  paths[0].probed = true;
  paths[0].up = true;
  if (cfg.port == 0) {
    cfg.port = ds[0].port;
  }
  if (cfg.server_be == 0) {
    cfg.server_be = ds[0].ip_be;
  }
  return true;
}

bool Session::EnsureDest(const Dest& d, std::uint8_t role) {
  if (d.ip_be == 0 || d.port == 0 || role == 0) {
    return false;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (paths[i].peer.sin_addr.s_addr == d.ip_be &&
        (ntohs(paths[i].peer.sin_port) == d.port || ntohs(paths[i].dial.sin_port) == d.port)) {
      PathSock& p = paths[i];
      if (p.fd == net::kInvalidSocket) {
        continue;
      }
      if (p.revoked) {
        // keep/hello 恢复：先开新套接字，成功后再丢弃旧 5 元组与 probed。
        PathSock neu;
        if (!OpenSock(d, &neu)) {
          return false;
        }
        p.role = static_cast<std::uint8_t>(p.role | role);
        p.revoked = false;
        if (cnx != 0 && p.id_known &&
            picoquic_get_path_id_from_unique(cnx, p.unique_id) >= 0) {
          PCLI_LOG_INFO << "hy2m path abandon session=" << id << " id=" << p.unique_id
                        << " role=" << RoleName(p.role) << " why=revoke_rebind";
          picoquic_abandon_path(cnx, p.unique_id, 0, clock);
        }
        if (p.fd != net::kInvalidSocket) {
          net::CloseSocket(p.fd);
          p.fd = net::kInvalidSocket;
        }
        p.fd = neu.fd;
        p.local = neu.local;
        p.peer = neu.peer;
        p.dial = neu.dial;
        p.bind_us = clock;
        p.probed = false;
        p.probe_at_us = 0;
        p.probe_started_us = 0;
        p.probe_tries = 0;
        p.ok_sent = false;
        p.up = false;
        p.id_known = false;
        p.unique_id = 0;
        p.retiring = false;
        p.retire_us = 0;
      } else {
        p.role = static_cast<std::uint8_t>(p.role | role);
      }
      return true;
    }
  }
  std::uint16_t listen = 0;
  std::uint16_t pub_start = 0;
  std::uint8_t pub_n = 1;
  for (std::size_t i = 0; i < pool.size(); ++i) {
    if (pool[i].d.ip_be == d.ip_be && pool[i].d.port == d.port) {
      listen = pool[i].listen;
      pub_start = pool[i].pub_start;
      pub_n = pool[i].pub_n;
      break;
    }
  }
  if (listen != 0 && ListenBound(d.ip_be, listen, 0)) {
    for (std::size_t i = 0; i < paths.size(); ++i) {
      PathSock& p = paths[i];
      if (p.fd != net::kInvalidSocket && p.peer.sin_addr.s_addr == d.ip_be &&
          p.listen == listen && !p.revoked && !p.retiring) {
        p.role = static_cast<std::uint8_t>(p.role | role);
        return true;
      }
    }
    return false;
  }
  int active = 0;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!paths[i].retiring && !paths[i].revoked) {
      ++active;
    }
  }
  if (active >= kMaxActive || static_cast<int>(paths.size()) >= kMaxPaths) {
    return false;
  }
  PathSock p;
  if (!OpenSock(d, &p)) {
    return false;
  }
  p.role = role;
  p.listen = listen;
  p.pub_start = pub_start != 0 ? pub_start : d.port;
  p.pub_n = pub_n < 1 ? 1 : pub_n;
  paths.push_back(p);
  return true;
}

int Session::UniqueDests() const {
  int n = 0;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    bool seen = false;
    for (std::size_t j = 0; j < i; ++j) {
      if (paths[j].peer.sin_addr.s_addr == paths[i].peer.sin_addr.s_addr &&
          paths[j].peer.sin_port == paths[i].peer.sin_port) {
        seen = true;
      }
    }
    if (!seen) {
      ++n;
    }
  }
  return n;
}

void Session::GrowSources() {
  if (UniqueDests() != 1 || paths.empty() || paths[0].listen != 0) {
    return;
  }
  Dest d;
  d.ip_be = paths[0].peer.sin_addr.s_addr;
  d.port = ntohs(paths[0].peer.sin_port);
  const std::uint8_t allowed = paths[0].role;
  int left_up = cfg.BindWant(kRoleUp) - SlotBind(kRoleUp);
  int left_down = cfg.BindWant(kRoleDown) - SlotBind(kRoleDown);
  while (static_cast<int>(paths.size()) < kMaxActive) {
    std::uint8_t role = 0;
    if ((allowed & kRoleUp) != 0 && left_up > 0) {
      role = kRoleUp;
    }
    if ((allowed & kRoleDown) != 0 && left_down > 0) {
      role = static_cast<std::uint8_t>(role | kRoleDown);
    }
    if (role == 0) {
      return;
    }
    PathSock p;
    if (!OpenSock(d, &p)) {
      return;
    }
    p.role = role;
    paths.push_back(p);
    if ((role & kRoleUp) != 0) {
      --left_up;
    }
    if ((role & kRoleDown) != 0) {
      --left_down;
    }
  }
}

int Session::LiveBind(std::uint8_t role) const {
  int n = 0;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!paths[i].revoked && !paths[i].retiring && (paths[i].role & role) != 0) {
      ++n;
    }
  }
  return n;
}

int Session::SlotBind(std::uint8_t role) const {
  int n = 0;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!paths[i].revoked && (paths[i].role & role) != 0) {
      ++n;
    }
  }
  return n;
}

int Session::RelaySlotBind(std::uint8_t role, std::uint32_t ip_be) const {
  int n = 0;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!paths[i].revoked && (paths[i].role & role) != 0 &&
        paths[i].peer.sin_addr.s_addr == ip_be) {
      ++n;
    }
  }
  return n;
}

bool Session::ListenBound(std::uint32_t ip_be, std::uint16_t listen, std::uint8_t role) const {
  if (listen == 0) {
    return false;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const PathSock& p = paths[i];
    if (p.fd == net::kInvalidSocket || p.listen != listen || p.peer.sin_addr.s_addr != ip_be) {
      continue;
    }
    if (role != 0 && (p.revoked || (p.role & role) != role)) {
      continue;
    }
    return true;
  }
  return false;
}

bool Session::DestBound(const Dest& d, std::uint8_t role) const {
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const PathSock& p = paths[i];
    if (p.fd == net::kInvalidSocket || (role != 0 && (p.revoked || (p.role & role) != role))) {
      continue;
    }
    if (p.peer.sin_addr.s_addr == d.ip_be && ntohs(p.peer.sin_port) == d.port) {
      return true;
    }
    if (p.peer.sin_addr.s_addr == d.ip_be && ntohs(p.dial.sin_port) == d.port) {
      return true;
    }
  }
  for (std::size_t i = 0; i < pool.size(); ++i) {
    if (pool[i].d.ip_be == d.ip_be && pool[i].d.port == d.port && pool[i].listen != 0 &&
        ListenBound(d.ip_be, pool[i].listen, role)) {
      return true;
    }
  }
  return false;
}

/// 池按中继轮转排列；仅补缺失角色，不因目的已有另一角色而越过配额。
void Session::FillAssigned() {
  const std::uint8_t roles[] = {kRoleUp, kRoleDown};
  // 用 SlotBind（含 retiring）：跳口时旧口仍占配额，避免再补一条把上行冲到 BindWant+1。
  int left[] = {cfg.BindWant(kRoleUp) - SlotBind(kRoleUp),
                cfg.BindWant(kRoleDown) - SlotBind(kRoleDown)};
  // 先复用已建立的握手/同组路径，再按中继绑定数最少者补新口。
  for (int pass = 0; pass < 2; ++pass) {
    if (pass == 0) {
      for (std::size_t i = 0; i < pool.size(); ++i) {
        const PoolDest& entry = pool[i];
        const bool had = DestBound(entry.d);
        if (!had || clock < entry.cool_until) {
          continue;
        }
        std::uint8_t need = 0;
        for (int j = 0; j < 2; ++j) {
          if (left[j] > 0 && (entry.role & roles[j]) != 0 && !DestBound(entry.d, roles[j])) {
            need = static_cast<std::uint8_t>(need | roles[j]);
          }
        }
        if (need == 0) {
          continue;
        }
        if (!EnsureDest(entry.d, need)) {
          continue;
        }
        for (int j = 0; j < 2; ++j) {
          if ((need & roles[j]) != 0) {
            --left[j];
          }
        }
      }
      continue;
    }
    std::vector<char> skip(pool.size(), 0);
    while (left[0] > 0 || left[1] > 0) {
      int best = -1;
      int best_load = 0;
      std::uint32_t best_rnd = 0;
      std::uint8_t best_need = 0;
      for (std::size_t i = 0; i < pool.size(); ++i) {
        if (skip[i] != 0) {
          continue;
        }
        const PoolDest& entry = pool[i];
        if (DestBound(entry.d) || clock < entry.cool_until) {
          continue;
        }
        std::uint8_t need = 0;
        for (int j = 0; j < 2; ++j) {
          if (left[j] > 0 && (entry.role & roles[j]) != 0 && !DestBound(entry.d, roles[j])) {
            need = static_cast<std::uint8_t>(need | roles[j]);
          }
        }
        if (need == 0) {
          continue;
        }
        int load = 0;
        for (int j = 0; j < 2; ++j) {
          if ((need & roles[j]) != 0) {
            const int n = RelaySlotBind(roles[j], entry.d.ip_be);
            if (n > load) {
              load = n;
            }
          }
        }
        const std::uint32_t rnd = NextRng();
        if (best < 0 || load < best_load || (load == best_load && rnd < best_rnd)) {
          best = static_cast<int>(i);
          best_load = load;
          best_rnd = rnd;
          best_need = need;
        }
      }
      if (best < 0) {
        break;
      }
      const PoolDest& entry = pool[static_cast<std::size_t>(best)];
      if (!EnsureDest(entry.d, best_need)) {
        skip[static_cast<std::size_t>(best)] = 1;
        continue;
      }
      for (int j = 0; j < 2; ++j) {
        if ((best_need & roles[j]) != 0) {
          --left[j];
        }
      }
      AddPending(&pending_new, entry.d, best_need);
    }
  }
}

bool Session::TrimExcess(std::uint8_t role) {
  const int want = cfg.BindWant(role);
  if (want < 1 || SlotBind(role) <= want) {
    return false;
  }
  int victim = -1;
  for (std::size_t i = 1; i < paths.size(); ++i) {
    PathSock& p = paths[i];
    if (p.revoked || (p.role & role) == 0) {
      continue;
    }
    if (p.retiring) {
      victim = static_cast<int>(i);
      break;
    }
    if (victim < 0 || paths[static_cast<std::size_t>(victim)].bind_us > p.bind_us) {
      victim = static_cast<int>(i);
    }
  }
  if (victim < 0) {
    return false;
  }
  DropSlot(static_cast<std::size_t>(victim));
  return true;
}

void Session::AddPool(const Dest& d, std::uint8_t role) {
  AddPool(d, role, 0, 0, 1);
}

void Session::AddPool(const Dest& d, std::uint8_t role, std::uint16_t listen,
                      std::uint16_t pub_start, std::uint8_t pub_n) {
  if (d.ip_be == 0 || d.port == 0 || role == 0) {
    return;
  }
  for (std::size_t i = 0; i < pool.size(); ++i) {
    if (pool[i].d.ip_be == d.ip_be && pool[i].d.port == d.port) {
      pool[i].role = static_cast<std::uint8_t>(pool[i].role | role);
      if (listen != 0) {
        pool[i].listen = listen;
        pool[i].pub_start = pub_start;
        pool[i].pub_n = pub_n < 1 ? 1 : pub_n;
      }
      return;
    }
  }
  if (static_cast<int>(pool.size()) >= kMaxCfgDests) {
    return;
  }
  PoolDest p;
  p.d = d;
  p.role = role;
  p.listen = listen;
  p.pub_start = pub_start != 0 ? pub_start : d.port;
  p.pub_n = pub_n < 1 ? 1 : pub_n;
  pool.push_back(p);
}

void Session::CoolDest(const Dest& d, std::uint64_t us) {
  for (std::size_t i = 0; i < pool.size(); ++i) {
    if (pool[i].d.ip_be == d.ip_be && pool[i].d.port == d.port) {
      const std::uint64_t until = clock + us;
      if (until > pool[i].cool_until) {
        pool[i].cool_until = until;
      }
    }
  }
}

int Session::PickPool(std::uint8_t role, const Dest* leaving) {
  std::vector<int> free_idx;
  std::vector<int> binds;
  std::vector<std::uint32_t> rnds;
  for (std::size_t i = 0; i < pool.size(); ++i) {
    if ((pool[i].role & role) != role || clock < pool[i].cool_until || DestBound(pool[i].d)) {
      continue;
    }
    // 组内别名只走 IntraGroupHop，不探新 picoquic path。
    if (pool[i].listen != 0 && ListenBound(pool[i].d.ip_be, pool[i].listen, 0)) {
      continue;
    }
    int load = RelaySlotBind(role, pool[i].d.ip_be);
    if (leaving != 0 && leaving->ip_be == pool[i].d.ip_be && load > 0) {
      --load;
    }
    free_idx.push_back(static_cast<int>(i));
    binds.push_back(load);
    rnds.push_back(NextRng());
  }
  if (free_idx.empty()) {
    return -1;
  }
  const int pick =
      hy2m_pick_least_relay(binds.data(), rnds.data(), static_cast<int>(free_idx.size()));
  if (pick < 0) {
    return -1;
  }
  return free_idx[static_cast<std::size_t>(pick)];
}

void Session::SweepRetired() {
  bool dropped = false;
  std::size_t i = 0;
  while (i < paths.size()) {
    PathSock& p = paths[i];
    const bool gone =
        p.id_known && cnx != 0 && picoquic_get_path_id_from_unique(cnx, p.unique_id) < 0;
    // 宽限期到，或 picoquic 已无此 id（含 path_deleted 漏清、失败跳口留下的僵尸）。
    const bool due =
        gone || (p.retiring && p.retire_us != 0 && clock >= p.retire_us);
    if (!due) {
      ++i;
      continue;
    }
    if (i == 0 || paths.size() <= 1) {
      p.probe_started_us = clock;
      p.up = false;
      p.id_known = false;
      p.unique_id = 0;
      p.retiring = false;
      p.retire_us = 0;
      p.probed = false;
      p.ok_sent = false;
      dropped = true;
      ++i;
      continue;
    }
    DropSlot(i);
    dropped = true;
  }
  if (dropped) {
    FillAssigned();
    GrowSources();
    ProbePaths();
    PinAll();
  }
}

void Session::FailPending() {
  if (pending_new.empty()) {
    return;
  }
  std::vector<PendingDest> keep;
  for (std::size_t i = 0; i < pending_new.size(); ++i) {
    const PendingDest& pd = pending_new[i];
    const Dest& d = pd.d;
    bool live = false;
    for (std::size_t k = 0; k < paths.size(); ++k) {
      if (paths[k].peer.sin_addr.s_addr == d.ip_be && ntohs(paths[k].peer.sin_port) == d.port &&
          paths[k].up) {
        live = true;
      }
    }
    if (live) {
      keep.push_back(pd);
      continue;
    }
    bool old = false;
    for (std::size_t k = 0; k < paths.size(); ++k) {
      if (paths[k].peer.sin_addr.s_addr == d.ip_be && ntohs(paths[k].peer.sin_port) == d.port &&
          !paths[k].up && clock > paths[k].bind_us + HopGraceUs()) {
        old = true;
      }
    }
    if (!old) {
      keep.push_back(pd);
      continue;
    }
    CoolDest(d, kHopFailCoolUs);
    for (std::size_t k = paths.size(); k > 1;) {
      --k;
      if (paths[k].peer.sin_addr.s_addr == d.ip_be && ntohs(paths[k].peer.sin_port) == d.port &&
          !paths[k].up && clock > paths[k].bind_us + HopGraceUs()) {
        DropSlot(k);
      }
    }
    for (std::size_t k = 0; k < paths.size();) {
      PathSock& p = paths[k];
      if (!p.retiring || (p.role & pd.role) == 0) {
        ++k;
        continue;
      }
      const bool gone =
          p.id_known && cnx != 0 && picoquic_get_path_id_from_unique(cnx, p.unique_id) < 0;
      if (gone && paths.size() > 1 && k != 0) {
        DropSlot(k);
        continue;
      }
      p.retiring = false;
      p.retire_us = 0;
      if (gone) {
        p.up = false;
        p.id_known = false;
        p.unique_id = 0;
        p.probed = false;
        p.ok_sent = false;
      } else if (cnx != 0 && p.id_known) {
        picoquic_set_path_status(cnx, p.unique_id, picoquic_path_status_available);
      }
      ++k;
    }
  }
  pending_new.swap(keep);
}

bool Session::PathDemoted(const PathSock& p) const {
  if (cnx == 0 || !p.id_known) {
    return false;
  }
  const int pi = picoquic_get_path_id_from_unique(cnx, p.unique_id);
  return pi >= 0 && pi < cnx->nb_paths && cnx->path[pi] != 0 && cnx->path[pi]->path_is_demoted != 0;
}

void Session::NoteReplace(std::uint8_t role) {
  replace_role_ = static_cast<std::uint8_t>(replace_role_ | role);
}

bool Session::IntraGroupHop(std::uint8_t role) {
  int old = -1;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    PathSock& p = paths[i];
    if (p.retiring || p.revoked || (p.role & role) == 0 || p.pub_n <= 1 ||
        p.listen == 0 || !p.up) {
      continue;
    }
    if (clock < p.bind_us + HopGraceUs()) {
      continue;
    }
    if (old < 0 || paths[static_cast<std::size_t>(old)].bind_us > p.bind_us) {
      old = static_cast<int>(i);
    }
  }
  if (old < 0) {
    return false;
  }
  PathSock& path = paths[static_cast<std::size_t>(old)];
  const std::uint16_t cur = ntohs(path.dial.sin_port);
  std::vector<std::uint16_t> cands;
  for (std::uint8_t j = 0; j < path.pub_n; ++j) {
    const std::uint16_t po = static_cast<std::uint16_t>(path.pub_start + j);
    if (po == cur) {
      continue;
    }
    Dest cool;
    cool.ip_be = path.peer.sin_addr.s_addr;
    cool.port = po;
    bool chilled = false;
    for (std::size_t k = 0; k < pool.size(); ++k) {
      if (pool[k].d.ip_be == cool.ip_be && pool[k].d.port == cool.port &&
          clock < pool[k].cool_until) {
        chilled = true;
        break;
      }
    }
    if (!chilled) {
      cands.push_back(po);
    }
  }
  if (cands.empty()) {
    return false;
  }
  const std::uint16_t next =
      cands[static_cast<std::size_t>(NextRng() % static_cast<std::uint32_t>(cands.size()))];
  // 同一 fd 再 connect 到组内新公网口：源口不变，中继槽 tag 不换；
  // picoquic 逻辑 peer/local 保持首次探路地址，FindSock / 收包仍对得上。
  sockaddr_in neu_dial = path.peer;
  neu_dial.sin_port = htons(next);
  if (::connect(path.fd, reinterpret_cast<sockaddr*>(&neu_dial), sizeof(neu_dial)) != 0) {
    return false;
  }
  path.dial = neu_dial;
  path.bind_us = clock;
  Dest cooled;
  cooled.ip_be = path.peer.sin_addr.s_addr;
  cooled.port = cur;
  CoolDest(cooled, kCoolUs);
  last_hop_us = clock;
  ++hop_n;
  return true;
}

bool Session::StartHop(std::uint8_t role) {
  if (IntraGroupHop(role)) {
    return true;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (paths[i].retiring) {
      return false;
    }
  }
  if (pool.size() <= static_cast<std::size_t>(LiveBind(role))) {
    return false;
  }
  int old = -1;
  bool old_bad = false;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    PathSock& p = paths[i];
    if (i == 0 || p.listen != 0 || p.retiring || p.revoked || (p.role & role) == 0) {
      continue;
    }
    const bool bad = !p.up || PathDemoted(p);
    // 健康口仍要过宽限；已挂起/demote 的劣化口可立刻换掉。
    if (!bad && (clock < p.up_us + HopGraceUs() || clock < p.bind_us + HopGraceUs())) {
      continue;
    }
    // 劣化优先；同档取更旧 bind。
    if (old < 0 || (bad && !old_bad) ||
        (bad == old_bad && paths[static_cast<std::size_t>(old)].bind_us > p.bind_us)) {
      old = static_cast<int>(i);
      old_bad = bad;
    }
  }
  if (old < 0 || LiveBind(role) <= 1) {
    return false;
  }
  // 先定退役口再选池，使负载按「退役后」计，避免 3:3 时硬币决定堆到同一中继。
  Dest leaving;
  leaving.ip_be = paths[static_cast<std::size_t>(old)].peer.sin_addr.s_addr;
  leaving.port = ntohs(paths[static_cast<std::size_t>(old)].peer.sin_port);
  const int idx = PickPool(role, &leaving);
  if (idx < 0) {
    return false;
  }
  paths[static_cast<std::size_t>(old)].retiring = true;
  // 兜底宽限：新口迟迟不上时仍能 Sweep；MarkPath 在 pending 成功时会改成 RTT 级宽限。
  paths[static_cast<std::size_t>(old)].retire_us = clock + HopGraceUs();
  const Dest d = pool[static_cast<std::size_t>(idx)].d;
  // 只带本跳角色，避免 pool 口若曾被标成 both 把另一角色配额一并撑大。
  if (!EnsureDest(d, role)) {
    paths[static_cast<std::size_t>(old)].retiring = false;
    paths[static_cast<std::size_t>(old)].retire_us = 0;
    return false;
  }
  AddPending(&pending_new, d, role);
  HoldPath(&paths[static_cast<std::size_t>(old)]);
  last_hop_us = clock;
  ++hop_n;
  ProbePaths();
  return true;
}

void Session::ArmNextHopGap() {
  const std::uint64_t base = cfg.hop_us != 0 ? cfg.hop_us : HopUs();
  next_gap_us = hy2m_hop_gap_us(base, NextRng() % 401u);
  if (next_gap_us == 0) {
    next_gap_us = base;
  }
}

void Session::HopTick() {
  if (state != kReady || cnx == 0) {
    return;
  }
  bool hopping = false;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (paths[i].retiring) {
      hopping = true;
    }
    // demote 尚未标 retiring：下一拍紧急换口，不等 hop_us。
    if (!paths[i].retiring && !paths[i].revoked && PathDemoted(paths[i])) {
      NoteReplace(paths[i].role);
    }
  }
  if (hopping) {
    FailPending();
    SweepRetired();
  } else {
    // path_deleted → ForgetPath 只清本地；这里收回超配。
    while (TrimExcess(kRoleUp)) {
    }
    while (TrimExcess(kRoleDown)) {
    }
  }
  // 跳口中也可能因 ForgetPath 少口：始终按 SlotBind 补齐，避免干等 30s。
  if (SlotBind(kRoleUp) < cfg.BindWant(kRoleUp) || SlotBind(kRoleDown) < cfg.BindWant(kRoleDown)) {
    FillAssigned();
    GrowSources();
    ProbePaths();
    PinAll();
  }
  if (RebindStuckBoot()) {
    ProbePaths();
    PinAll();
  }
  // 劣化紧急换口：立刻 StartHop，成功则清对应位并重置周期计时。
  if ((replace_role_ & kRoleUp) != 0) {
    if (StartHop(kRoleUp)) {
      replace_role_ = static_cast<std::uint8_t>(replace_role_ & ~kRoleUp);
      ArmNextHopGap();
    }
  }
  if ((replace_role_ & kRoleDown) != 0) {
    if (StartHop(kRoleDown)) {
      replace_role_ = static_cast<std::uint8_t>(replace_role_ & ~kRoleDown);
      ArmNextHopGap();
    }
  }
  if (next_gap_us == 0) {
    ArmNextHopGap();
  }
  if (clock < last_hop_us + next_gap_us) {
    return;
  }
  if (last_hop_us == 0) {
    last_hop_us = clock;
    ArmNextHopGap();
    return;
  }
  const std::uint8_t role = hop_dir == 0 ? kRoleUp : kRoleDown;
  hop_dir = 1 - hop_dir;
  if (!StartHop(role)) {
    last_hop_us = clock > next_gap_us ? clock - next_gap_us + kHopGapUs : clock;
  } else {
    ArmNextHopGap();
  }
}

int Session::PickAff(std::uint8_t role, int want, std::uint64_t* ids, const Flow* self) const {
  if (ids == 0 || want < 1 || cnx == 0) {
    return 0;
  }
  if (want > kMaxFlowPaths) {
    want = kMaxFlowPaths;
  }
  const std::uint64_t salt =
      self != 0 ? (self->stream >= 0 ? static_cast<std::uint64_t>(self->stream) : self->sid) : 0;
  // PCLI PATCH：劣化只增加等效负载；探测流优先选隔离口，质量关闭时沿用 H21。
  const bool probe = self != 0 && cfg.mp.quality &&
                     QualityProbeFlow(hy2m_aff_mix32(salt ^ 0x51ed270b27a6ef3bull), cfg.mp.q_probe_pct);
  int n = 0;
  for (int k = 0; k < want; ++k) {
    int best = -1;
    QualityChoice best_choice;
    std::uint64_t best_id = 0;
    for (std::size_t i = 0; i < paths.size(); ++i) {
      const PathSock& p = paths[i];
      if (!p.up || p.retiring || p.revoked || (p.role & role) == 0) {
        continue;
      }
      std::uint64_t id = p.unique_id;
      if (id == 0 && i == 0 && cnx->nb_paths > 0) {
        id = cnx->path[0]->unique_path_id;
      }
      const int idx = picoquic_get_path_id_from_unique(cnx, id);
      if (idx < 0 || idx >= cnx->nb_paths) {
        continue;
      }
      const picoquic_path_t* px = cnx->path[idx];
      if (px == 0 || px->path_is_demoted || px->first_tuple == 0 ||
          !px->first_tuple->challenge_verified) {
        continue;
      }
      bool seen = false;
      for (int j = 0; j < n; ++j) {
        if (ids[j] == id) {
          seen = true;
        }
      }
      if (seen) {
        continue;
      }
      int load = 0;
      for (std::size_t j = 0; j < flows.size(); ++j) {
        const Flow* f = flows[j];
        if (f == self || f->failed || f->orphan) {
          continue;
        }
        for (int a = 0; a < f->aff_n; ++a) {
          if (f->aff_id[a] == id) {
            ++load;
          }
        }
      }
      picoquic_path_quality_t q;
      std::uint64_t cwin = 0;
      if (picoquic_get_path_quality(cnx, id, &q) == 0) {
        cwin = q.cwin;
      }
      QualityChoice choice;
      choice.level = cfg.mp.quality ? p.quality.Level() : kQualityGood;
      choice.load = load;
      choice.cwin = cwin;
      choice.mix = hy2m_aff_mix32(id ^ salt);
      if (best < 0 || QualityBetterClient(choice, best_choice, probe && n == 0)) {
        best = static_cast<int>(i);
        best_choice = choice;
        best_id = id;
      }
    }
    if (best < 0) {
      break;
    }
    ids[n++] = best_id;
  }
  return n;
}

void Session::NoteRecv() {
  int n = cfg.ActivePaths();
  int live = 0;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (paths[i].up && !paths[i].retiring && !paths[i].revoked) {
      ++live;
    }
  }
  if (live > n) {
    n = live;
  }
  const std::uint64_t want = PathWindowBudget(n);
  if (quic != 0 && want > recv_budget_) {
    picoquic_set_max_data_control(quic, want);
    recv_budget_ = want;
  }
}


void Session::PinFlow(Flow* f) {
  if (f == 0 || cnx == 0) {
    return;
  }
  std::uint64_t ids[kMaxFlowPaths];
  const int n = PickAff(kRoleUp, cfg.FlowWant(), ids, f);
  if (n < 1) {
    return;
  }
  if ((!f->udp_mode || f->udp_stream) && f->stream >= 0 &&
      picoquic_set_stream_path_affinity_n(
          cnx, static_cast<std::uint64_t>(f->stream), ids, n) != 0) {
    return;
  }
  f->aff_n = n;
  for (int i = 0; i < n; ++i) {
    f->aff_id[i] = ids[i];
  }
  if (f->udp_mode && !f->udp_stream && dg_out.Size() > 0) {
    MarkDgPending();
  }
}

bool Session::AffPathLive(std::uint64_t uid) const {
  if (cnx == 0 || picoquic_get_path_id_from_unique(cnx, uid) < 0) {
    return false;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const PathSock& p = paths[i];
    std::uint64_t pid = p.unique_id;
    if (pid == 0 && i == 0 && cnx->nb_paths > 0) {
      pid = cnx->path[0]->unique_path_id;
    }
    if (pid == uid) {
      return p.up && !p.revoked && (p.role & kRoleUp) != 0;
    }
  }
  return false;
}

bool Session::FlowNeedsPin(const Flow* f) const {
  if (f == 0 || f->aff_n <= 0) {
    return true;
  }
  for (int i = 0; i < f->aff_n; ++i) {
    if (!AffPathLive(f->aff_id[i])) {
      return true;
    }
  }
  if (f->aff_n < cfg.FlowWant()) {
    std::uint64_t ids[kMaxFlowPaths];
    if (PickAff(kRoleUp, cfg.FlowWant(), ids, f) > f->aff_n) {
      return true;
    }
  }
  return QualityRepin(f);
}

void Session::PinAll() {
  for (std::size_t i = 0; i < flows.size(); ++i) {
    if (!flows[i]->failed && !flows[i]->orphan && FlowNeedsPin(flows[i])) {
      PinFlow(flows[i]);
    }
  }
  if (dg_out.Size() > 0) {
    MarkDgPending();
  }
}

void Session::RemapAff(std::uint64_t old_id, std::uint64_t new_id) {
  if (old_id == new_id) {
    return;
  }
  for (std::size_t i = 0; i < flows.size(); ++i) {
    Flow* f = flows[i];
    bool hit = false;
    for (int j = 0; j < f->aff_n; ++j) {
      if (f->aff_id[j] == old_id) {
        f->aff_id[j] = new_id;
        hit = true;
      }
    }
    if (hit && (!f->udp_mode || f->udp_stream) && f->stream >= 0 && cnx != 0) {
      picoquic_set_stream_path_affinity_n(cnx, static_cast<std::uint64_t>(f->stream), f->aff_id,
                                          f->aff_n);
    }
  }
}

int LookupSessionFlowAff(const void* arg, std::uint32_t sid, const std::uint64_t** ids) {
  const Session* s = static_cast<const Session*>(arg);
  if (s == 0) {
    return -1;
  }
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    const Flow* f = s->flows[i];
    if (f->udp_mode && f->sid == sid) {
      if (f->failed || f->orphan) {
        return -1;
      }
      *ids = f->aff_id;
      return f->aff_n;
    }
  }
  return -1;
}

void Session::MarkDgPending() {
  dg_out.MarkAff(cnx, LookupSessionFlowAff, this);
}

void Session::PrepareDg(void* ctx, std::size_t room, std::uint64_t path_id) {
  mpq::DgAffCtx aff;
  aff.cnx = cnx;
  aff.path_id = path_id;
  aff.now_us = clock;
  aff.fn = LookupSessionFlowAff;
  aff.arg = this;
  dg_out.PrepareAff(ctx, room, aff);
}

bool Session::HasLiveRole(std::uint8_t role) const {
  if (role == 0) {
    return true;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!paths[i].revoked && (paths[i].role & role) != 0 && paths[i].up) {
      return true;
    }
  }
  return false;
}

bool Session::HasLiveDown() const { return HasLiveRole(kRoleDown); }

void Session::WatchDown() {
  if (cfg.up.empty() || state != kReady || cnx == 0) {
    return;
  }
  if (HasLiveDown()) {
    last_down_us = clock;
    return;
  }
  if (last_down_us == 0) {
    last_down_us = clock;
    return;
  }
  if (clock <= last_down_us + WatchUs()) {
    return;
  }
  last_down_us = clock;
  ++watch_n;
  if (!paths.empty()) {
    Dest boot;
    boot.ip_be = paths[0].peer.sin_addr.s_addr;
    boot.port = ntohs(paths[0].peer.sin_port);
    EnsureDest(boot, kRoleUp);
  }
  if (!paths.empty() && !paths[0].up) {
    paths[0].probed = false;
    paths[0].probe_at_us = 0;
  }
  ProbePaths();
  picoquic_enable_keep_alive(cnx, 1000000);
}

void Session::BindPubGroup(const PathHop& hop) {
  if (hop.listen == 0) return;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    PathSock& p = paths[i];
    const unsigned port = ntohs(p.dial.sin_port);
    if (p.peer.sin_addr.s_addr == hop.ip_be &&
        (port == hop.listen || (port >= hop.port && port < unsigned(hop.port) + hop.nport))) {
      p.listen = hop.listen;
      p.pub_start = hop.port;
      p.pub_n = hop.nport;
    }
  }
}

void Session::ApplyAssign(const std::string& body) {
  std::vector<PathHop> hops;
  if (TakePathTable(body, &hops) != 1) {
    Fail();
    return;
  }
  if (!have_assign) {
    // bootstrap 的 up 只用于握手；首次正式派表后角色由 hub 决定。
    pool.clear();
    for (std::size_t i = 0; i < paths.size(); ++i) {
      paths[i].role = 0;
    }
    have_assign = true;
  }
  std::vector<std::vector<Dest> > choices(hops.size());
  std::size_t max_nport = 0;
  for (std::size_t i = 0; i < hops.size(); ++i) {
    BindPubGroup(hops[i]);
    for (unsigned j = 0; j < hops[i].nport; ++j) {
      Dest d;
      d.ip_be = hops[i].ip_be;
      d.port = static_cast<std::uint16_t>(hops[i].port + j);
      choices[i].push_back(d);
    }
    ShuffleDests(&choices[i]);
    max_nport = std::max(max_nport, choices[i].size());
  }
  // 每个中继先随机选一口，再轮转补齐，保留跨中继配额分布。
  for (std::size_t j = 0; j < max_nport; ++j) {
    for (std::size_t i = 0; i < hops.size(); ++i) {
      if (j >= choices[i].size()) continue;
      const Dest& d = choices[i][j];
      std::uint8_t role = hops[i].role;
      if ((role & kRoleDown) != 0 && !cfg.down.empty() && !DestAllowed(cfg.down, d)) {
        role = static_cast<std::uint8_t>(role & ~kRoleDown);
      }
      if ((role & kRoleUp) != 0 && !cfg.up.empty() && !DestAllowed(cfg.up, d)) {
        role = static_cast<std::uint8_t>(role & ~kRoleUp);
      }
      if (role != 0) {
        AddPool(d, role, hops[i].listen, hops[i].port, hops[i].nport);
      }
    }
  }
  // 新派表后允许再探：revoke/abandon 可能留下 probe_wait，挡住 keep 恢复。
  probe_wait = false;
  FillAssigned();
  GrowSources();
  ProbePaths();
  FlushRevoked();
}

void Session::DropSlot(std::size_t idx) {
  if (idx == 0 || idx >= paths.size() || paths.size() <= 1) {
    return;
  }
  PathSock& p = paths[idx];
  if (cnx != 0 && p.id_known && picoquic_get_path_id_from_unique(cnx, p.unique_id) >= 0) {
    PCLI_LOG_INFO << "hy2m path abandon session=" << id << " id=" << p.unique_id
                  << " role=" << RoleName(p.role)
                  << " why=" << (p.retiring ? "hop_retire" : "dest_removed");
    picoquic_abandon_path(cnx, p.unique_id, 0, clock);
  }
  if (p.fd != net::kInvalidSocket) {
    net::CloseSocket(p.fd);
    p.fd = net::kInvalidSocket;
  }
  paths.erase(paths.begin() + static_cast<std::ptrdiff_t>(idx));
}

void Session::DropDest(std::uint32_t ip_be, std::uint16_t port) {
  if (paths.size() <= 1) {
    return;
  }
  std::size_t i = paths.size();
  while (i > 1) {
    --i;
    if (paths.size() <= 1) {
      return;
    }
    if (paths[i].peer.sin_addr.s_addr == ip_be && ntohs(paths[i].peer.sin_port) == port) {
      DropSlot(i);
    }
  }
}

void Session::HoldPath(PathSock* p) {
  if (p == 0 || cnx == 0 || !p->id_known) {
    return;
  }
  picoquic_set_path_status(cnx, p->unique_id, picoquic_path_status_backup);
}

void Session::RevokeDest(std::uint32_t ip_be, std::uint16_t port, std::uint8_t role) {
  int live = 0;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!paths[i].revoked) {
      ++live;
    }
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    PathSock& p = paths[i];
    if (p.peer.sin_addr.s_addr != ip_be || ntohs(p.peer.sin_port) != port) {
      continue;
    }
    p.role = static_cast<std::uint8_t>(p.role & static_cast<std::uint8_t>(~role));
    if (p.role != 0 || p.revoked) {
      continue;
    }
    if (live <= 1) {
      continue;
    }
    --live;
    p.revoked = true;
    p.probe_at_us = 0;
    HoldPath(&p);
  }
}

void Session::NotePathUp(const PathSock& p) {
  Dest d;
  d.ip_be = p.peer.sin_addr.s_addr;
  d.port = ntohs(p.peer.sin_port);
  std::vector<PendingDest> keep;
  for (std::size_t i = 0; i < pending_new.size(); ++i) {
    if (pending_new[i].d.ip_be == d.ip_be && pending_new[i].d.port == d.port) {
      continue;
    }
    keep.push_back(pending_new[i]);
  }
  pending_new.swap(keep);
}

void Session::FlushRevoked() {
  if (!pending_new.empty()) {
    return;
  }
  bool live = false;
  std::vector<Dest> gone;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!paths[i].revoked && paths[i].up) {
      live = true;
    }
    if (!paths[i].revoked) {
      continue;
    }
    Dest d;
    d.ip_be = paths[i].peer.sin_addr.s_addr;
    d.port = ntohs(paths[i].peer.sin_port);
    if (!SeenDest(gone, d)) {
      gone.push_back(d);
    }
  }
  if (!live) {
    return;
  }
  for (std::size_t i = 0; i < gone.size(); ++i) {
    DropDest(gone[i].ip_be, gone[i].port);
  }
  if (!gone.empty()) {
    FillAssigned();
    GrowSources();
    ProbePaths();
  }
}

void Session::ApplyRevoke(const std::string& body) {
  std::vector<PathHop> hops;
  if (TakePathTable(body, &hops) != 1) {
    Fail();
    return;
  }
  for (std::size_t i = 0; i < hops.size(); ++i) {
    const PathHop& h = hops[i];
    if (h.listen != 0) {
      for (std::size_t k = 0; k < paths.size(); ++k) {
        if (paths[k].peer.sin_addr.s_addr == h.ip_be && paths[k].listen == h.listen) {
          RevokeDest(h.ip_be, ntohs(paths[k].peer.sin_port), h.role);
        }
      }
      for (std::size_t k = 0; k < pool.size();) {
        if (pool[k].d.ip_be == h.ip_be && pool[k].listen == h.listen) {
          pool[k].role = static_cast<std::uint8_t>(pool[k].role & static_cast<std::uint8_t>(~h.role));
          if (pool[k].role == 0) {
            pool.erase(pool.begin() + static_cast<std::ptrdiff_t>(k));
            continue;
          }
        }
        ++k;
      }
      continue;
    }
    for (std::uint8_t j = 0; j < h.nport; ++j) {
      const std::uint16_t port = static_cast<std::uint16_t>(h.port + j);
      RevokeDest(h.ip_be, port, h.role);
      for (std::size_t k = 0; k < pool.size();) {
        if (pool[k].d.ip_be == h.ip_be && pool[k].d.port == port) {
          pool[k].role = static_cast<std::uint8_t>(pool[k].role & static_cast<std::uint8_t>(~h.role));
          if (pool[k].role == 0) {
            pool.erase(pool.begin() + static_cast<std::ptrdiff_t>(k));
            continue;
          }
        }
        ++k;
      }
    }
  }
  // 先腾出旧角色的活跃配额，再探新口；旧套接字仍留到验证成功后排空。
  FillAssigned();
  GrowSources();
  ProbePaths();
  FlushRevoked();
  PinAll();
}

void Session::SendPathOk(PathSock* p) {
  if (p == 0 || p->ok_sent || cnx == 0 || state != kReady) {
    return;
  }
  std::string body;
  if (!PutPathOk(p->peer.sin_addr.s_addr, ntohs(p->peer.sin_port), &body)) {
    return;
  }
  SendCtl(kCtlPathOk, body);
  p->ok_sent = true;
}

void Session::FlushPathOk() {
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (paths[i].up) {
      SendPathOk(&paths[i]);
    }
  }
}

void Session::ForgetPath(std::uint64_t unique_id) {
  // 在 picoquic_delete_path 回调内：路径尚未从 cnx->path[] 摘掉，禁止再 abandon；
  // 也禁止在此补口/探路（会重入 quic 并在 retiring 窗口把配额补爆）。HopTick 再补。
  int hit = -1;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (paths[i].id_known && paths[i].unique_id == unique_id) {
      hit = static_cast<int>(i);
      break;
    }
  }
  // PCLI PATCH（路径存活）：每条被删路径记一行原因（idle/challenge_failed/peer_abandon/app_abandon/
  // keepalive_dead…；app_abandon 的具体缘由与角色见此前同 id 的 “hy2m path abandon” 行，
  // 那时 PathSock 已摘除，这里 role=unknown）。
  PCLI_LOG_INFO << "hy2m path gone session=" << id << " id=" << unique_id << " role="
                << (hit < 0 ? "unknown" : RoleName(paths[static_cast<std::size_t>(hit)].role))
                << PathGoneLine(cnx, unique_id, clock);
  if (hit < 0) {
    PinAll();
    return;
  }
  PathSock& p = paths[static_cast<std::size_t>(hit)];
  p.up = false;
  p.id_known = false;
  p.unique_id = 0;
  p.retiring = false;
  p.retire_us = 0;
  p.probed = false;
  p.probe_at_us = 0;
  p.ok_sent = false;
  p.probe_started_us = clock;
  // paths[0] 保留套接字以便重探；其余口只摘本地绑定。名额已空出，HopTick 用 FillAssigned
  // 立刻补新口（不必 StartHop，避免再退役一条健康口）。
  if (hit != 0 && paths.size() > 1) {
    if (p.fd != net::kInvalidSocket) {
      net::CloseSocket(p.fd);
      p.fd = net::kInvalidSocket;
    }
    paths.erase(paths.begin() + static_cast<std::ptrdiff_t>(hit));
  }
  PinAll();
  NoteRecv();
}

void Session::MarkPath(std::uint64_t unique_id, bool up) {
  sockaddr_storage local;
  sockaddr_storage peer;
  if (cnx == 0 || picoquic_get_path_addr(cnx, unique_id, 1, &local) != 0 ||
      picoquic_get_path_addr(cnx, unique_id, 2, &peer) != 0) {
    return;
  }
  int k = FindSock(reinterpret_cast<const sockaddr_in*>(&local),
                   reinterpret_cast<const sockaddr_in*>(&peer));
  if (k < 0) {
    k = FindSock(0, reinterpret_cast<const sockaddr_in*>(&peer));
  }
  if (k < 0) {
    return;
  }
  PathSock& p = paths[static_cast<std::size_t>(k)];
  if (!up && p.up) {
    p.probe_started_us = clock;
  }
  p.up = up;
  p.unique_id = unique_id;
  p.id_known = true;
  p.probe_tries = 0;
  if (up) {
    p.up_us = clock;
    p.probe_started_us = 0;
  }
  if (p.revoked) {
    HoldPath(&p);
    return;
  }
  if (up) {
    SendPathOk(&p);
    Dest pd;
    pd.ip_be = p.peer.sin_addr.s_addr;
    pd.port = ntohs(p.peer.sin_port);
    const std::uint8_t pending_role = PendingRole(pending_new, pd);
    NotePathUp(p);
    std::uint64_t old_id = 0;
    for (std::size_t i = 0; pending_role != 0 && i < paths.size(); ++i) {
      if (paths[i].retiring && paths[i].unique_id != unique_id &&
          (paths[i].role & pending_role) != 0) {
        old_id = paths[i].unique_id;
        Dest d;
        d.ip_be = paths[i].peer.sin_addr.s_addr;
        d.port = ntohs(paths[i].peer.sin_port);
        CoolDest(d, kCoolUs);
        // 平滑退役宽限期（至少 2~3 个 RTT，最小 500ms）：
        // 老端口在宽限期内保持 backup 状态接收在途数据与发 ACK，不立即 abandon / close，由 SweepRetired 超时后注销。
        std::uint64_t rtt = 100000;
        if (cnx != 0) {
          const int pi = picoquic_get_path_id_from_unique(cnx, paths[i].unique_id);
          if (pi >= 0 && cnx->path[pi] != 0 && cnx->path[pi]->smoothed_rtt > 0) {
            rtt = cnx->path[pi]->smoothed_rtt;
          }
        }
        const std::uint64_t grace_us = rtt * 3 > 500000ull ? rtt * 3 : 500000ull;
        paths[i].retire_us = clock + grace_us;
        HoldPath(&paths[i]);
      }
    }
    if (old_id != 0 && old_id != unique_id) {
      RemapAff(old_id, unique_id);
    }
    PinAll();
  } else {
    // 挂起=劣化：登记紧急换口，HopTick 马上 StartHop，不等 30s 周期。
    if (k != 0 && !p.retiring && !p.revoked) {
      NoteReplace(p.role);
    }
    PinAll();
  }
  FlushRevoked();
  NoteRecv();
}

std::uint32_t Session::NextRng() {
  rng ^= rng << 13;
  rng ^= rng >> 7;
  rng ^= rng << 17;
  if (rng == 0) {
    rng = 1;
  }
  return rng;
}

bool Session::PathNeedProbe(const PathSock& p) const {
  return !p.probed && !p.revoked && !p.retiring && p.fd != net::kInvalidSocket;
}

std::uint64_t Session::ImmediateUs() const { return clock == 0 ? 1 : clock; }

int Session::LiveUpRole(std::uint8_t role) const {
  int n = 0;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!paths[i].revoked && paths[i].up && (paths[i].role & role) != 0) {
      ++n;
    }
  }
  return n;
}

void Session::ArmProbeQueue() {
  const std::uint64_t now = ImmediateUs();
  // 按已探通数算缺口：未探通口不能占掉「立刻放探」名额，否则双下行第二条会永远错峰。
  int short_up = cfg.BindWant(kRoleUp) - LiveUpRole(kRoleUp);
  int short_down = cfg.BindWant(kRoleDown) - LiveUpRole(kRoleDown);
  if (short_up < 0) {
    short_up = 0;
  }
  if (short_down < 0) {
    short_down = 0;
  }
  for (std::size_t i = 0; i < paths.size() && (short_up > 0 || short_down > 0); ++i) {
    PathSock& p = paths[i];
    if (!PathNeedProbe(p)) {
      continue;
    }
    bool take = false;
    if (short_up > 0 && (p.role & kRoleUp) != 0) {
      --short_up;
      take = true;
    }
    if (short_down > 0 && (p.role & kRoleDown) != 0) {
      --short_down;
      take = true;
    }
    if (!take) {
      continue;
    }
    if (p.probe_at_us == 0 || p.probe_at_us > clock) {
      p.probe_at_us = now;
    }
  }
  std::vector<int> fresh;
  std::uint64_t cursor = now;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const PathSock& p = paths[i];
    if (!PathNeedProbe(p)) {
      continue;
    }
    if (p.probe_at_us == 0) {
      fresh.push_back(static_cast<int>(i));
      continue;
    }
    if (p.probe_at_us > cursor) {
      cursor = p.probe_at_us;
    }
  }
  const int n = static_cast<int>(fresh.size());
  if (n < 1) {
    return;
  }
  for (int i = n - 1; i > 0; --i) {
    const int j = static_cast<int>(NextRng() % static_cast<std::uint32_t>(i + 1));
    const int tmp = fresh[static_cast<std::size_t>(i)];
    fresh[static_cast<std::size_t>(i)] = fresh[static_cast<std::size_t>(j)];
    fresh[static_cast<std::size_t>(j)] = tmp;
  }
  std::vector<std::uint32_t> rnd(static_cast<std::size_t>(n));
  std::vector<std::uint64_t> at(static_cast<std::size_t>(n));
  for (int i = 0; i < n; ++i) {
    rnd[static_cast<std::size_t>(i)] = NextRng();
  }
  hy2m_probe_arm job;
  job.cursor_us = cursor;
  job.t0_us = now;
  job.tail_us = HY2M_PROBE_TAIL_US;
  job.n = n;
  job.rnd = &rnd[0];
  job.out = &at[0];
  hy2m_probe_arm_batch(&job);
  for (int i = 0; i < n; ++i) {
    paths[static_cast<std::size_t>(fresh[static_cast<std::size_t>(i)])].probe_at_us =
        at[static_cast<std::size_t>(i)];
  }
}

void Session::RebaseDueProbes() {
  std::vector<int> due;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const PathSock& p = paths[i];
    if (PathNeedProbe(p) && p.probe_at_us != 0 && p.probe_at_us <= clock) {
      due.push_back(static_cast<int>(i));
    }
  }
  if (due.size() <= 1) {
    return;
  }
  for (std::size_t a = 1; a < due.size(); ++a) {
    const int x = due[a];
    std::size_t b = a;
    while (b > 0) {
      const PathSock& pb = paths[static_cast<std::size_t>(due[b - 1])];
      const PathSock& px = paths[static_cast<std::size_t>(x)];
      if (pb.probe_at_us < px.probe_at_us ||
          (pb.probe_at_us == px.probe_at_us && due[b - 1] < x)) {
        break;
      }
      due[b] = due[b - 1];
      --b;
    }
    due[b] = x;
  }
  std::vector<std::uint8_t> keep(due.size(), 0);
  int short_up = cfg.BindWant(kRoleUp) - LiveUpRole(kRoleUp);
  int short_down = cfg.BindWant(kRoleDown) - LiveUpRole(kRoleDown);
  if (short_up < 0) {
    short_up = 0;
  }
  if (short_down < 0) {
    short_down = 0;
  }
  int kept = 0;
  for (std::size_t j = 0; j < due.size() && (short_up > 0 || short_down > 0); ++j) {
    const std::uint8_t role = paths[static_cast<std::size_t>(due[j])].role;
    bool take = false;
    if (short_up > 0 && (role & kRoleUp) != 0) {
      --short_up;
      take = true;
    }
    if (short_down > 0 && (role & kRoleDown) != 0) {
      --short_down;
      take = true;
    }
    if (!take) {
      continue;
    }
    keep[j] = 1;
    ++kept;
  }
  if (kept == 0) {
    keep[0] = 1;
  }
  std::vector<std::uint64_t> old_at(due.size());
  std::vector<std::uint64_t> out_at(due.size());
  std::vector<std::uint32_t> rnd(due.size());
  for (std::size_t j = 0; j < due.size(); ++j) {
    old_at[j] = paths[static_cast<std::size_t>(due[j])].probe_at_us;
    rnd[j] = NextRng();
  }
  hy2m_probe_rebase job;
  job.now_us = ImmediateUs();
  job.due_n = static_cast<int>(due.size());
  job.keep = &keep[0];
  job.old_at = &old_at[0];
  job.out_at = &out_at[0];
  job.rnd = &rnd[0];
  hy2m_probe_rebase_due(&job);
  for (std::size_t j = 0; j < due.size(); ++j) {
    if (keep[j] == 0) {
      paths[static_cast<std::size_t>(due[j])].probe_at_us = out_at[j];
    }
  }
}

bool Session::SubmitOneProbe(std::size_t i) {
  if (i >= paths.size()) {
    return true;
  }
  PathSock& p = paths[i];
  const int ret = picoquic_probe_new_path_ex(cnx, reinterpret_cast<sockaddr*>(&p.peer),
                                             reinterpret_cast<sockaddr*>(&p.local), 0, clock, 0);
  if (ret == PICOQUIC_ERROR_PATH_ID_BLOCKED || ret == PICOQUIC_ERROR_PATH_CID_BLOCKED) {
    int already = 0;
    picoquic_subscribe_new_path_allowed(cnx, &already);
    probe_wait = already == 0;
    if (probe_wait) {
      return false;
    }
    p.probe_at_us = ImmediateUs() + hy2m_probe_gap_us(NextRng(), HY2M_PROBE_GAP_MIN_US,
                                                     HY2M_PROBE_GAP_MAX_US);
    return true;
  }
  if (ret != 0) {
    p.probe_at_us = ImmediateUs() + hy2m_probe_gap_us(NextRng(), HY2M_PROBE_GAP_MIN_US,
                                                     HY2M_PROBE_GAP_MAX_US);
    return true;
  }
  p.probed = true;
  if (p.probe_started_us == 0) {
    p.probe_started_us = ImmediateUs();
  }
  return true;
}

void Session::SubmitDueProbes() {
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const PathSock& p = paths[i];
    if (!PathNeedProbe(p) || p.probe_at_us == 0 || p.probe_at_us > clock) {
      continue;
    }
    if (!SubmitOneProbe(i)) {
      return;
    }
  }
}

void Session::AbandonOrphansFor(const PathSock& target) {
  if (cnx == 0 || target.peer.sin_family != AF_INET) {
    return;
  }
  for (int i = 0; i < cnx->nb_paths; ++i) {
    picoquic_path_t* px = cnx->path[i];
    if (px == 0 || px->first_tuple == 0 || px->path_is_demoted != 0) {
      continue;
    }
    const sockaddr_in* peer = reinterpret_cast<const sockaddr_in*>(&px->first_tuple->peer_addr);
    if (peer->sin_family != AF_INET || peer->sin_addr.s_addr != target.peer.sin_addr.s_addr ||
        peer->sin_port != target.peer.sin_port) {
      continue;
    }
    bool claimed = false;
    for (std::size_t k = 0; k < paths.size(); ++k) {
      if (paths[k].id_known && paths[k].unique_id == px->unique_path_id) {
        claimed = true;
        break;
      }
    }
    if (!claimed) {
      PCLI_LOG_INFO << "hy2m path abandon session=" << id << " id=" << px->unique_path_id
                    << " why=orphan";
      picoquic_abandon_path(cnx, px->unique_path_id, 0, clock);
    }
  }
}

bool Session::HasQuicPath(const PathSock& target) const {
  if (cnx == 0) {
    return false;
  }
  if (target.id_known && picoquic_get_path_id_from_unique(cnx, target.unique_id) >= 0) {
    return true;
  }
  for (int i = 0; i < cnx->nb_paths; ++i) {
    const picoquic_path_t* path = cnx->path[i];
    for (const picoquic_tuple_t* t = path == 0 ? 0 : path->first_tuple; t != 0;
         t = t->next_tuple) {
      const sockaddr_in* peer = reinterpret_cast<const sockaddr_in*>(&t->peer_addr);
      const sockaddr_in* local = reinterpret_cast<const sockaddr_in*>(&t->local_addr);
      if (peer->sin_family == AF_INET && local->sin_family == AF_INET &&
          peer->sin_addr.s_addr == target.peer.sin_addr.s_addr &&
          peer->sin_port == target.peer.sin_port &&
          local->sin_addr.s_addr == target.local.sin_addr.s_addr &&
          local->sin_port == target.local.sin_port) {
        return true;
      }
    }
  }
  return false;
}

bool Session::RebindStuckBoot() {
  if (paths.empty() || state != kReady) {
    return false;
  }
  PathSock& boot = paths[0];
  if (boot.revoked || boot.up || boot.listen != 0 || boot.fd == net::kInvalidSocket) {
    return false;
  }
  bool other_up = false;
  for (std::size_t i = 1; i < paths.size(); ++i) {
    if (!paths[i].revoked && paths[i].up) {
      other_up = true;
      break;
    }
  }
  if (!other_up) {
    return false;
  }
  if (HasQuicPath(boot)) {
    return false;
  }
  const std::uint64_t started = std::max(boot.bind_us, boot.probe_started_us);
  if (started == 0 || clock < started + HopGraceUs()) {
    return false;
  }
  Dest old_d;
  old_d.ip_be = boot.peer.sin_addr.s_addr;
  old_d.port = ntohs(boot.peer.sin_port);
  const std::uint8_t role = boot.role != 0 ? boot.role : static_cast<std::uint8_t>(kRoleUp);
  const int idx = PickPool(role, &old_d);
  if (idx < 0) {
    return false;
  }
  const Dest neu_d = pool[static_cast<std::size_t>(idx)].d;
  PathSock neu;
  if (!OpenSock(neu_d, &neu)) {
    return false;
  }
  if (boot.fd != net::kInvalidSocket) {
    net::CloseSocket(boot.fd);
  }
  const PoolDest& e = pool[static_cast<std::size_t>(idx)];
  boot = neu;
  boot.role = role;
  boot.probe_at_us = ImmediateUs();
  boot.probe_tries = 0;
  boot.listen = e.listen;
  boot.pub_start = e.pub_start;
  boot.pub_n = e.pub_n < 1 ? 1 : e.pub_n;
  CoolDest(old_d, kHopFailCoolUs);
  PCLI_LOG_INFO << "hy2m boot rebind session=" << id << " old_port=" << old_d.port
                << " new_port=" << neu_d.port;
  return true;
}

void Session::RetryStuckProbes() {
  bool dropped = false;
  for (std::size_t i = 0; i < paths.size();) {
    PathSock& p = paths[i];
    if (!p.probed || p.up || p.revoked || p.retiring || p.id_known ||
        p.fd == net::kInvalidSocket) {
      ++i;
      continue;
    }
    const std::uint64_t t0 = p.probe_at_us != 0 ? p.probe_at_us : p.bind_us;
    if (t0 == 0 || clock < t0 + 750000ull) {
      ++i;
      continue;
    }
    AbandonOrphansFor(p);
    if (p.probe_tries >= 2) {
      if (i != 0 && paths.size() > 1) {
        DropSlot(i);
        dropped = true;
        continue;
      }
      p.probed = false;
      p.probe_at_us = ImmediateUs();
      p.probe_tries = 0;
      ++i;
      continue;
    }
    p.probed = false;
    p.probe_at_us = ImmediateUs();
    ++p.probe_tries;
    ++i;
  }
  if (dropped) {
    FillAssigned();
    GrowSources();
  }
  // 只换 fd / 重置 probed，不在此调用 ProbePaths，以免与 ProbePaths→本函数递归。
  RebindStuckBoot();
}

std::uint64_t Session::NextProbeUs() const {
  std::uint64_t best = 0;
  if (probe_wait) {
    return 0;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const PathSock& p = paths[i];
    if (!PathNeedProbe(p) || p.probe_at_us == 0) {
      continue;
    }
    if (best == 0 || p.probe_at_us < best) {
      best = p.probe_at_us;
    }
  }
  return best;
}

/// 未探口按随机顺序累加间隔后再交给 picoquic；主握手口与缺失角色各立刻放一口。
void Session::ProbePaths() {
  if (cnx == 0 || state == kHandshake || state == kDead) {
    return;
  }
  if (probe_wait) {
    return;
  }
  ArmProbeQueue();
  RebaseDueProbes();
  RetryStuckProbes();
  SubmitDueProbes();
}

int Session::FindSock(const sockaddr_in* local, const sockaddr_in* peer) const {
  const bool known = local != 0 && local->sin_family == AF_INET && local->sin_port != 0;
  const bool pr = peer != 0 && peer->sin_family == AF_INET && peer->sin_port != 0;
  for (std::size_t i = 0; i < paths.size() && known; ++i) {
    if (paths[i].local.sin_port != local->sin_port) {
      continue;
    }
    if (!pr || (paths[i].peer.sin_port == peer->sin_port &&
                paths[i].peer.sin_addr.s_addr == peer->sin_addr.s_addr)) {
      return static_cast<int>(i);
    }
  }
  for (std::size_t i = 0; i < paths.size() && !known && pr; ++i) {
    if (paths[i].peer.sin_port == peer->sin_port &&
        paths[i].peer.sin_addr.s_addr == peer->sin_addr.s_addr) {
      return static_cast<int>(i);
    }
  }
  return -1;
}


int Session::BidirCount() const {
  if (cnx == 0) {
    return 0;
  }
  int n = 0;
  for (int i = 0; i < cnx->nb_paths; ++i) {
    picoquic_path_t* p = cnx->path[i];
    picoquic_path_quality_t q;
    std::uint64_t tx = 0;
    std::uint64_t rx = 0;
    if (picoquic_get_path_quality(cnx, p->unique_path_id, &q) == 0) {
      tx = q.bytes_sent;
      rx = q.bytes_received;
    } else {
      tx = p->bytes_sent;
      rx = p->received;
    }
    if (tx > 0 && rx > 0) {
      ++n;
    }
  }
  return n;
}

void Session::Snap(std::vector<PathSnap>* out) const {
  if (out == 0) {
    return;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const PathSock& p = paths[i];
    PathSnap ps;
    ps.session_id = id;
    ps.port = ntohs(p.peer.sin_port);
    ps.dial_port = ntohs(p.dial.sin_port);
    ps.listen_port = p.listen;
    ps.src = ntohs(p.local.sin_port);
    ps.up = p.up;
    ps.role = p.role;
    ps.ip_be = p.peer.sin_addr.s_addr;
    ps.id = p.unique_id;
    ps.retiring = p.retiring;
    ps.revoked = p.revoked;
    // 未获 id 的 socket 不得把初值 0 当作真实 bootstrap 路径。
    const int k = cnx != 0 && p.id_known
                      ? picoquic_get_path_id_from_unique(cnx, ps.id) : -1;
    picoquic_path_quality_t q;
    // picoquic 已无此 id 时本地 up 是僵尸状态；面板会显示成「已探通」。
    if (p.id_known && k < 0) {
      ps.up = false;
    }
    if (k >= 0 && picoquic_get_path_quality(cnx, ps.id, &q) == 0) {
      ps.valid = true;
      ps.backup = cnx->path[k]->path_is_backup != 0;
      ps.retiring = ps.retiring || cnx->path[k]->path_is_demoted != 0;
      ps.bytes_sent = q.bytes_sent;
      ps.bytes_recv = q.bytes_received;
      ps.rtt_us = q.rtt;
      ps.rtt_min_us = q.rtt_min;
      ps.rtt_sample_us = q.rtt_sample;
      ps.rtt_variation_us = q.rtt_variant;
      ps.cwnd = q.cwin;
      ps.bytes_in_flight = q.bytes_in_transit;
      ps.pacing_bytes_s = q.pacing_rate;
      ps.receive_bytes_s = q.receive_rate_estimate;
      const picoquic_path_t* qp = cnx->path[k];
      ps.delivered_bytes = qp->delivered;
      ps.lost_bytes = qp->total_bytes_lost;
      ps.bandwidth_estimate_bytes_s = qp->bandwidth_estimate;
      ps.bandwidth_sample_path_limited = qp->last_bw_estimate_path_limited != 0;
      ps.scheduler_polled = qp->polled > 0 ? qp->polled : 0;
      ps.scheduler_selected = qp->selected > 0 ? qp->selected : 0;
      ps.scheduler_pacing_blocked = qp->paced > 0 ? qp->paced : 0;
      ps.scheduler_cwnd_blocked = qp->congested > 0 ? qp->congested : 0;
      if (cnx->congestion_alg == mpq::BrutalAlgo()) {
        cnx->congestion_alg->alg_observe(cnx->path[k], &ps.brutal_ack_per_mille,
                                       &ps.brutal_target_bytes_s);
      }
      ps.sent_pkts = q.sent;
      ps.lost_pkts = q.lost;
      ps.timer_losses = q.timer_losses;
      ps.spurious_losses = q.spurious_losses;
      ps.max_reorder_delay_us = q.max_reorder_delay;
      ps.max_reorder_gap = q.max_reorder_gap;
      ps.mp_suspect = qp->pcli_suspect != 0;
      ps.mp_gated = qp->pcli_gated != 0;
      ps.mp_suspect_count = qp->pcli_suspect_count;
      ps.mp_copy_pkts = qp->pcli_copy_pkts;
      ps.quality = p.quality.Level();
      ps.quality_loss_pml = p.quality.LossKnown() ? static_cast<int>(p.quality.LossPml()) : -1;
    }
    out->push_back(ps);
  }
}

void Session::Fail() {
  state = kDead;
  for (std::size_t i = 0; i < flows.size(); ++i) {
    flows[i]->failed = true;
  }
}

void Session::SendCtl(std::uint8_t type, const std::string& body) {
  std::string out;
  if (cnx == 0 || !PutCtl(type, body, &out)) {
    return;
  }
  picoquic_add_to_stream(cnx, 0, reinterpret_cast<const std::uint8_t*>(out.data()), out.size(), 0);
  picoquic_set_stream_priority(cnx, 0, kPrioCtl);
}

void Session::OnCtl(const CtlMsg& m) {
  if (state == kDead) {
    return;
  }
  if (m.type == kCtlPathAssign) {
    ApplyAssign(m.body);
    return;
  }
  if (m.type == kCtlPathRevoke) {
    ApplyRevoke(m.body);
    return;
  }
  if (m.type == kCtlErr) {
    Fail();
    return;
  }
  if (state != kAuth) return;
  if (m.type == kCtlOk) {
    udp_ok = !m.body.empty() && m.body[0] != 0;
    auth_ok = true;
  } else if (m.type == kCtlFlow && RelayStripe(cfg)) {
    if (m.body != FlowControl(cfg)) {
      Fail();
      return;
    }
    stripe_ok = true;
  }
  if (!auth_ok || (RelayStripe(cfg) && !stripe_ok)) return;
  state = kReady;
  last_down_us = clock;
  for (std::size_t i = 0; i < flows.size(); ++i) {
    if (flows[i]->udp_mode && !flows[i]->udp_stream && !flows[i]->failed) flows[i]->ready = true;
  }
  FlushPathOk();
  OpenPending();
  PinAll();
}

Flow* FindTcp(Session* s, std::int64_t id) {
  if (s == 0) return 0;
  if (s->last_tcp_flow != 0 && (!s->last_tcp_flow->udp_mode || s->last_tcp_flow->udp_stream) &&
      s->last_tcp_flow->stream == id) {
    return s->last_tcp_flow;
  }
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    if ((!s->flows[i]->udp_mode || s->flows[i]->udp_stream) && s->flows[i]->stream == id) {
      s->last_tcp_flow = s->flows[i];
      return s->flows[i];
    }
  }
  return 0;
}

Flow* FindUdp(Session* s, std::uint32_t sid) {
  if (s == 0) return 0;
  if (s->last_udp_flow != 0 && s->last_udp_flow->udp_mode && s->last_udp_flow->sid == sid) {
    return s->last_udp_flow;
  }
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    if (s->flows[i]->udp_mode && s->flows[i]->sid == sid) {
      s->last_udp_flow = s->flows[i];
      return s->flows[i];
    }
  }
  return 0;
}

void TakeUdpStreamFrames(Flow* f) {
  while (f->rx.size() - f->rx_off >= 2) {
    const std::uint8_t* ptr = reinterpret_cast<const std::uint8_t*>(f->rx.data() + f->rx_off);
    const std::uint16_t plen = (static_cast<std::uint16_t>(ptr[0]) << 8) | ptr[1];
    if (plen == 0) {
      f->rx_off += 2u;
      continue;
    }
    if (f->rx.size() - f->rx_off < 2u + plen) {
      break;
    }
    if (f->udp_rx.size() >= kMaxUdpRx) {
      break;
    }
    f->udp_rx.push_back(std::vector<std::uint8_t>(ptr + 2, ptr + 2 + plen));
    f->rx_off += 2u + plen;
  }
  if (f->rx_off >= f->rx.size()) {
    f->rx.clear();
    f->rx_off = 0;
  } else if (f->rx_off >= 65536 && f->rx_off >= (f->rx.size() - f->rx_off)) {
    f->rx.erase(0, f->rx_off);
    f->rx_off = 0;
  }
}

void CreditRx(Session* s, Flow* f, bool force) {
  if (s == 0 || f == 0 || s->cnx == 0 || f->stream < 0 || (f->udp_mode && !f->udp_stream) || f->failed || !f->ready) {
    return;
  }
  if (f->udp_stream) {
    if (f->udp_rx.size() >= kMaxUdpRx / 2) {
      return;
    }
  } else if (f->RxAvail() >= (4u << 20)) {
    return;
  }
  if (!force && f->read_since_credit < (64u << 10)) {
    return;
  }
  // picoquic 的 consumed_offset 是已交给 OnStream 的字节，并非 Link::Read
  // 已消费的字节。扣除未读积压，才能把授权上界固定在应用读偏移 + 窗口。
  const std::size_t unread = f->RxAvail();
  const std::uint64_t room = unread >= kPathWindow ? 0 : kPathWindow - unread;
  if (picoquic_open_flow_control(s->cnx, static_cast<std::uint64_t>(f->stream), room) == 0) {
    f->read_since_credit = 0;
  }
}

void Session::OnStream(std::int64_t id, const std::uint8_t* p, std::size_t n, bool fin) {
  if (id == 0) {
    if (n > 0 && p != 0) {
      ctl_in.append(reinterpret_cast<const char*>(p), n);
    }
    for (;;) {
      CtlMsg m;
      const int r = TakeCtl(&ctl_in, &m);
      if (r < 0) {
        Fail();
        return;
      }
      if (r == 0) {
        if (fin) {
          Fail();
        }
        return;
      }
      OnCtl(m);
      if (state == kDead) {
        return;
      }
    }
  }
  Flow* f = FindTcp(this, id);
  if (f == 0 || f->failed) {
    if (cnx != 0) {
      picoquic_reset_stream(cnx, static_cast<std::uint64_t>(id), 0);
      picoquic_stop_sending(cnx, static_cast<std::uint64_t>(id), 0);
    }
    return;
  }
  if (!f->ready) {
    if (n > 0 && p != 0) {
      if (f->RxAvail() + n > 65536u) {
        f->failed = true;
        if (cnx != 0) {
          picoquic_reset_stream(cnx, static_cast<std::uint64_t>(id), 0);
          picoquic_stop_sending(cnx, static_cast<std::uint64_t>(id), 0);
        }
        return;
      }
      f->rx.append(reinterpret_cast<const char*>(p), n);
    }
    protocol::Hy2TcpResp resp;
    const std::size_t unread = f->RxAvail();
    const int rc = protocol::Hy2DecodeTcpResponse(
        reinterpret_cast<const std::uint8_t*>(f->rx.data() + f->rx_off), unread, &resp);
    if (rc == 0) {
      if (fin) {
        f->failed = true;
        f->fin_peer = true;
        if (cnx != 0) {
          picoquic_reset_stream(cnx, static_cast<std::uint64_t>(id), 0);
          picoquic_stop_sending(cnx, static_cast<std::uint64_t>(id), 0);
        }
      }
      return;
    }
    if (rc < 0) {
      f->failed = true;
      if (cnx != 0) {
        picoquic_reset_stream(cnx, static_cast<std::uint64_t>(id), 0);
        picoquic_stop_sending(cnx, static_cast<std::uint64_t>(id), 0);
      }
      return;
    }
    f->ready = true;
    f->rx_off += static_cast<std::size_t>(resp.used);
    if (f->rx_off >= f->rx.size()) {
      f->rx.clear();
      f->rx_off = 0;
    }
    if (f->udp_stream) {
      TakeUdpStreamFrames(f);
    }
    CreditRx(this, f, true);
  } else if (n > 0) {
    const std::size_t unread = f->RxAvail();
    if (unread + n > kRxCap) {
      PCLI_LOG_WARN << "hy2m flow rx overflow stream=" << id << " rx=" << unread
                    << " n=" << n << " cap=" << kRxCap;
      f->failed = true;
      if (cnx != 0) {
        picoquic_reset_stream(cnx, static_cast<std::uint64_t>(id), 0);
        picoquic_stop_sending(cnx, static_cast<std::uint64_t>(id), 0);
      }
      return;
    }
    if (f->rx_off >= f->rx.size()) {
      f->rx.clear();
      f->rx_off = 0;
    }
    f->rx.append(reinterpret_cast<const char*>(p), n);
    if (f->udp_stream) {
      TakeUdpStreamFrames(f);
      CreditRx(this, f, false);
    }
  }
  if (fin) {
    f->fin_peer = true;
  }
}

void Session::OnReset(std::int64_t id) {
  if (id == 0) {
    Fail();
    return;
  }
  if (cnx != 0) {
    picoquic_reset_stream(cnx, static_cast<std::uint64_t>(id), 0);
    picoquic_stop_sending(cnx, static_cast<std::uint64_t>(id), 0);
  }
  Flow* f = FindTcp(this, id);
  if (f == 0) {
    return;
  }
  f->fin_peer = true;
  f->failed = true;
}

void Session::OnStopSending(std::int64_t id) {
  if (id == 0) {
    Fail();
    return;
  }
  if (cnx != 0) {
    picoquic_reset_stream(cnx, static_cast<std::uint64_t>(id), 0);
  }
  Flow* f = FindTcp(this, id);
  if (f == 0) {
    return;
  }
  f->fin_local = true;
}

void Session::RxUdp(Flow* f, std::vector<std::uint8_t>&& data) {
  if (f->udp_rx.size() < kMaxUdpRx) {
    f->udp_rx.push_back(std::move(data));
  } else {
    ++dg_rx_drop;
  }
}

void Session::FlushJitter(Flow* f, bool force) {
  if (f == 0 || f->reorder.Held() == 0) return;
  f->reorder.Flush(clock, force, [this, f](std::vector<std::uint8_t>&& d) { RxUdp(f, std::move(d)); });
}

void Session::OnDatagram(const std::uint8_t* p, std::size_t n) {
  protocol::Hy2Udp msg;
  if (!protocol::Hy2DecodeUdp(p, n, &msg, false)) {
    return;
  }
  if (msg.count != 1 || msg.frag != 0) {
    ++dg_rx_drop;
    return;
  }
  Flow* f = FindUdp(this, msg.sid);
  if (f == 0 || f->failed) {
    return;
  }
  f->ready = true;
  f->reorder.Push(msg.pid, std::move(msg.data), clock,
                  [this, f](std::vector<std::uint8_t>&& d) { RxUdp(f, std::move(d)); });
}

void Session::DropFlow(Flow* f) {
  if (f == 0) {
    return;
  }
  AddReorderStats(f->reorder.stats(), &reorder_done);
  if (last_udp_flow == f) {
    last_udp_flow = 0;
  }
  if (last_tcp_flow == f) {
    last_tcp_flow = 0;
  }
  for (std::size_t i = flows.size(); i > 0; --i) {
    if (flows[i - 1] == f) {
      flows[i - 1] = flows.back();
      flows.pop_back();
      break;
    }
  }
  f->sess = 0;
  if (f->link != 0 && f->detach_link != 0) {
    f->detach_link(f->link);
    f->link = 0;
  }
  delete f;
}

void Session::ReapOrphans() {
  std::size_t i = 0;
  while (i < flows.size()) {
    if (flows[i] != 0 && flows[i]->orphan) {
      Flow* f = flows[i];
      if (last_udp_flow == f) {
        last_udp_flow = 0;
      }
      if (last_tcp_flow == f) {
        last_tcp_flow = 0;
      }
      flows[i] = flows.back();
      flows.pop_back();
      f->sess = 0;
      if (f->link != 0 && f->detach_link != 0) {
        f->detach_link(f->link);
        f->link = 0;
      }
      delete f;
      continue;
    }
    ++i;
  }
}

std::size_t Session::TxRoom(const Flow* f) const {
  if (f == 0 || f->stream < 0 || cnx == 0 || f->fin_local) {
    return 0;
  }
  const picoquic_stream_head_t* stream =
      picoquic_find_stream(cnx, static_cast<std::uint64_t>(f->stream));
  const std::uint64_t sent = stream == 0 ? 0 : stream->sent_offset;
  const std::uint64_t pending = f->queued_offset > sent ? f->queued_offset - sent : 0;
  return pending < kTxCap ? kTxCap - static_cast<std::size_t>(pending) : 0;
}

void Session::OpenOne(Flow* f) {
  if (state != kReady || cnx == 0 || f == 0 || (f->udp_mode && !f->udp_stream) || f->failed || f->orphan ||
      f->req_sent) {
    return;
  }
  if (f->stream < 0) {
    const std::uint64_t id = picoquic_get_next_local_stream_id(cnx, 0);
    if (id == UINT64_MAX) {
      return;
    }
    f->stream = static_cast<std::int64_t>(id);
  }
  std::vector<std::uint8_t> req;
  const bool ok = f->udp_stream ?
      protocol::Hy2EncodeUdpStreamRequest(f->target, &req) :
      protocol::Hy2EncodeTcpRequest(f->target, &req);
  if (!ok) {
    f->failed = true;
    return;
  }
  if (picoquic_add_to_stream(cnx, static_cast<std::uint64_t>(f->stream), &req[0], req.size(), 0) != 0) {
    // picoquic 没建出流时 id 仍未占用，别的 flow 会拿到同一个 id，这里放手。
    if (picoquic_find_stream(cnx, static_cast<std::uint64_t>(f->stream)) == 0) {
      f->stream = -1;
    }
    return;
  }
  f->queued_offset += req.size();
  picoquic_set_stream_priority(cnx, static_cast<std::uint64_t>(f->stream), kPrioData);
  picoquic_set_app_flow_control(cnx, static_cast<std::uint64_t>(f->stream), 1);
  f->req_sent = true;
  PinFlow(f);
}

void Session::OpenPending() {
  if (state != kReady || cnx == 0) {
    return;
  }
  for (std::size_t i = 0; i < flows.size(); ++i) {
    OpenOne(flows[i]);
  }
}

void Session::Progress() {
  if (state == kHandshake && clock > t_start + kHandshakeUs) {
    Fail();
    return;
  }
  if (state == kAuth && clock > t_start + kHandshakeUs) {
    Fail();
    return;
  }
  for (std::size_t i = 0; i < flows.size(); ++i) {
    Flow* f = flows[i];
    if (state == kReady && cnx != 0 && (!f->udp_mode || f->udp_stream) && !f->failed && !f->orphan && !f->req_sent) {
      OpenOne(f);
    }
    if (f->ready && !f->failed && f->aff_n == 0) {
      PinFlow(f);
    }
    if (f->udp_mode && f->reorder.Held() != 0) {
      FlushJitter(f, false);
    }
  }
  FlushRevoked();
  WatchDown();
  HopTick();
  QualityTick();
}

const picoquic_path_t* Session::PathQuic(std::size_t i, std::uint64_t* uid) const {
  const PathSock& p = paths[i];
  if (cnx == 0 || !p.up || p.retiring || p.revoked) {
    return 0;
  }
  std::uint64_t id = p.unique_id;
  if (id == 0 && i == 0 && cnx->nb_paths > 0) {
    id = cnx->path[0]->unique_path_id;
  }
  const int idx = picoquic_get_path_id_from_unique(cnx, id);
  if (idx < 0 || idx >= cnx->nb_paths) {
    return 0;
  }
  const picoquic_path_t* px = cnx->path[idx];
  if (px == 0 || px->path_is_demoted || px->first_tuple == 0 ||
      !px->first_tuple->challenge_verified) {
    return 0;
  }
  if (uid != 0) {
    *uid = id;
  }
  return px;
}

/// 每 200ms 用 picoquic 路径计数更新各上行端口质量；参考值取本会话可用路径中最好的 RTT 与带宽。
void Session::QualityTick() {
  if (!cfg.mp.quality || cnx == 0 || state != kReady || clock < quality_next_us) {
    return;
  }
  quality_next_us = clock + 200000;
  const QualityCfg qc = MpQuality(cfg.mp);
  const std::uint64_t fresh_us = static_cast<std::uint64_t>(qc.bw_fresh_ms) * 1000ull;
  std::uint64_t ref_rtt = 0;
  std::uint64_t ref_bw = 0;
  bool isolated_now = false;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const picoquic_path_t* px = PathQuic(i, 0);
    if (px == 0 || (paths[i].role & kRoleUp) == 0) {
      continue;
    }
    if (px->rtt_min > 0 && (ref_rtt == 0 || px->rtt_min < ref_rtt)) {
      ref_rtt = px->rtt_min;
    }
    const bool fresh = px->delivered_time_last + fresh_us >= clock;
    if (fresh && !px->last_bw_estimate_path_limited && !PathRateLimited(cnx, px) &&
        px->bandwidth_estimate > ref_bw) {
      ref_bw = px->bandwidth_estimate;
    }
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    std::uint64_t uid = 0;
    const picoquic_path_t* px = PathQuic(i, &uid);
    picoquic_path_quality_t q;
    if (px == 0 || (paths[i].role & kRoleUp) == 0 || picoquic_get_path_quality(cnx, uid, &q) != 0) {
      continue;
    }
    QualityInput in;
    in.now_us = clock;
    in.sent_pkts = q.sent;
    in.lost_pkts = q.lost;
    in.srtt_us = q.rtt;
    in.ref_rtt_us = ref_rtt;
    in.bw = px->bandwidth_estimate;
    in.ref_bw = ref_bw;
    in.bw_fresh = px->delivered_time_last + fresh_us >= clock;
    // 限速器（brutal 预算 / pacing 上限）造成的低带宽按应用受限处理，不降权。
    in.app_limited = px->last_bw_estimate_path_limited != 0 || PathRateLimited(cnx, px);
    const int was = paths[i].quality.Level();
    paths[i].quality.Update(qc, in);
    if (was != kQualityIsolated && paths[i].quality.Level() == kQualityIsolated) {
      isolated_now = true;
      ++quality_isolations;
    }
  }
  // 只在端口刚进入隔离时触发重钉；劣化与恢复只影响新选路，不打断已钉流。
  if (isolated_now) {
    PinAll();
  }
}

bool Session::QualityRepin(const Flow* f) const {
  if (!cfg.mp.quality || f == 0 || f->aff_n <= 0) {
    return false;
  }
  const std::uint64_t salt = f->stream >= 0 ? static_cast<std::uint64_t>(f->stream) : f->sid;
  if (QualityProbeFlow(hy2m_aff_mix32(salt ^ 0x51ed270b27a6ef3bull), cfg.mp.q_probe_pct)) {
    return false;
  }
  bool has_isolated = false;
  bool has_alt = false;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    std::uint64_t uid = 0;
    if (PathQuic(i, &uid) == 0 || (paths[i].role & kRoleUp) == 0) {
      continue;
    }
    bool mine = false;
    for (int a = 0; a < f->aff_n; ++a) {
      mine = mine || f->aff_id[a] == uid;
    }
    const bool isolated = paths[i].quality.Level() == kQualityIsolated;
    has_isolated = has_isolated || (mine && isolated);
    has_alt = has_alt || (!mine && !isolated);
  }
  return has_isolated && has_alt;
}

int SessCb(picoquic_cnx_t* cnx, std::uint64_t stream_id, std::uint8_t* bytes, std::size_t length,
           picoquic_call_back_event_t ev, void* ctx, void*) {
  Session* s = static_cast<Session*>(ctx);
  if (s == 0 || s->cnx != cnx) {
    return 0;
  }
  switch (ev) {
    case picoquic_callback_ready:
      if (s->state == kHandshake) {
        s->state = kAuth;
        std::string auth(1, static_cast<char>(kVersion));
        auth += s->cfg.auth;
        s->SendCtl(kCtlAuth, auth);
        s->SendCtl(kCtlFlow, FlowControl(s->cfg));
        if (s->cfg.rx_bps > 0) {
          std::string rx_body;
          if (PutRxRate(s->cfg.rx_bps, &rx_body)) {
            s->SendCtl(kCtlRxRate, rx_body);
          }
        }
        s->ProbePaths();
      }
      break;
    case picoquic_callback_path_available:
      s->MarkPath(stream_id, true);
      break;
    case picoquic_callback_path_suspended:
      s->MarkPath(stream_id, false);
      break;
    case picoquic_callback_path_deleted:
      s->ForgetPath(stream_id);
      break;
    case picoquic_callback_next_path_allowed:
      s->probe_wait = false;
      s->ProbePaths();
      break;
    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin:
      s->OnStream(static_cast<std::int64_t>(stream_id), bytes, length,
                  ev == picoquic_callback_stream_fin);
      break;
    case picoquic_callback_stream_reset:
      s->OnReset(static_cast<std::int64_t>(stream_id));
      break;
    case picoquic_callback_stop_sending:
      s->OnStopSending(static_cast<std::int64_t>(stream_id));
      break;
    case picoquic_callback_datagram:
      s->OnDatagram(bytes, length);
      break;
    case picoquic_callback_prepare_datagram:
      s->PrepareDg(bytes, length, stream_id);
      break;
    case picoquic_callback_close:
    case picoquic_callback_application_close:
    case picoquic_callback_stateless_reset:
      s->Fail();
      s->cnx = 0;
      break;
    default:
      break;
  }
  return 0;
}

void Session::ReadSock(const std::vector<net::PollFd>* pfds) {
  if (quic == 0) {
    return;
  }
  std::uint8_t buf[2048];
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const net::Socket fd = paths[i].fd;
    if (fd == net::kInvalidSocket || !WantRecv(pfds, fd, paths[i].poll_i)) {
      continue;
    }
    if (!rx_mmsg_off && ReadBatch(i, fd)) {
      continue;
    }
    // 收包回调可能增删 paths；不能把 vector 元素引用传过回调边界。
    sockaddr_in peer = paths[i].peer;
    sockaddr_in local = paths[i].local;
    for (int k = 0; k < kBurst; ++k) {
#if defined(__linux__)
      iovec iov = {buf, sizeof(buf)};
      msghdr msg = {};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      const int n = static_cast<int>(::recvmsg(fd, &msg, MSG_DONTWAIT));
#else
      const int n = net::Recv(fd, buf, sizeof(buf));
#endif
      ++prof.sys_rx;
      if (n < 0 && errno == EINTR) {
        continue;
      }
      if (n <= 0) {
        break;
      }
#if defined(__linux__)
      if ((msg.msg_flags & MSG_TRUNC) != 0) {
        ++prof.rx_truncated;
        continue;
      }
#endif
      RxPacket(buf, static_cast<std::size_t>(n), &peer, &local);
      if (i >= paths.size() || paths[i].fd != fd) {
        break;
      }
    }
  }
}

void Session::RxPacket(std::uint8_t* buf, std::size_t n, sockaddr_in* peer, sockaddr_in* local) {
  ++prof.pkts_rx;
  prof.bytes_rx += static_cast<std::uint64_t>(n);
  std::uint8_t* pkt = buf;
  if (!cfg.obfs.empty()) {
    n = mpq::ObfsUnwrap(cfg.obfs, buf, n);
    if (n == 0) {
      return;
    }
    pkt = buf + mpq::kObfsSalt;
  }
  Tick();
  picoquic_cnx_t* first = 0;
  picoquic_incoming_packet_ex(quic, pkt, n, reinterpret_cast<sockaddr*>(peer),
                              reinterpret_cast<sockaddr*>(local), 0, 0, &first, clock);
}

/// PCLI PATCH（mpquic-opt 第 3 项）：recvmmsg(vlen=8, MSG_DONTWAIT)，每路径每轮最多 kBurst 包。
/// 4.14 只有 MSG_WAITFORONE 才会在首包后转非阻塞，flags 必须自带 MSG_DONTWAIT。
/// 回调改了 paths 时，已经出队的这一批仍用复制下来的地址交给 QUIC，再停这条路径。
bool Session::ReadBatch(std::size_t i, net::Socket fd) {
#if defined(__linux__)
  mmsghdr msgs[kRxVlen];
  iovec iovs[kRxVlen];
  std::memset(msgs, 0, sizeof(msgs));
  for (int j = 0; j < kRxVlen; ++j) {
    iovs[j].iov_base = rx_batch_buf[j];
    iovs[j].iov_len = sizeof(rx_batch_buf[j]);
    msgs[j].msg_hdr.msg_iov = &iovs[j];
    msgs[j].msg_hdr.msg_iovlen = 1;
  }
  sockaddr_in peer = paths[i].peer;
  sockaddr_in local = paths[i].local;
  int got = 0;
  int attempts = 0;
  while (got < kBurst && attempts++ < kBurst) {
    const int want = std::min(kRxVlen, kBurst - got);
    for (int j = 0; j < want; ++j) {
      msgs[j].msg_hdr.msg_flags = 0;
      msgs[j].msg_len = 0;
    }
    const int n = ::recvmmsg(fd, msgs, static_cast<unsigned>(want), MSG_DONTWAIT, 0);
    ++prof.sys_rx;
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && got == 0 && (errno == ENOSYS || errno == EINVAL)) {
      rx_mmsg_off = true;
      return false;
    }
    if (n <= 0) {
      break;
    }
    got += n;
    for (int j = 0; j < n; ++j) {
      if ((msgs[j].msg_hdr.msg_flags & MSG_TRUNC) != 0) {
        ++prof.rx_truncated;
        continue;
      }
      RxPacket(rx_batch_buf[j], msgs[j].msg_len, &peer, &local);
    }
    if (n < want || i >= paths.size() || paths[i].fd != fd) {
      break;
    }
  }
  return true;
#else
  (void)i;
  (void)fd;
  rx_mmsg_off = true;
  return false;
#endif
}

void Session::Flush() {
  if (quic == 0 || paths.empty()) {
    return;
  }
  const bool has_obfs = !cfg.obfs.empty();
  const std::size_t prep_off = has_obfs ? mpq::kObfsSalt : 0;
  const std::size_t prep_cap = sizeof(tx_batch_buf[0]) - prep_off;
  int last_k = -1;
  int count = 0;
  for (int k = 0; k < kTxBurst; ++k) {
    std::size_t len = 0;
    sockaddr_storage to;
    sockaddr_storage from;
    from.ss_family = 0;
    int if_index = 0;
    if ((k & 7) == 0) {
      Tick();
    }
    std::uint8_t* const wire = tx_batch_buf[count];
    std::uint8_t* const prep_buf = wire + prep_off;
    const int prc = picoquic_prepare_next_packet_ex(quic, clock, prep_buf, prep_cap, &len, &to, &from,
                                                    &if_index, 0, 0, 0);
    if (prc != 0 || len == 0) {
      break;
    }
    const sockaddr_in* f_in = reinterpret_cast<const sockaddr_in*>(&from);
    const sockaddr_in* t_in = reinterpret_cast<const sockaddr_in*>(&to);
    int sock_k = -1;
    if (last_k >= 0 && static_cast<std::size_t>(last_k) < paths.size() &&
        f_in->sin_family == AF_INET && f_in->sin_port != 0 &&
        paths[static_cast<std::size_t>(last_k)].local.sin_port == f_in->sin_port &&
        paths[static_cast<std::size_t>(last_k)].peer.sin_port == t_in->sin_port &&
        paths[static_cast<std::size_t>(last_k)].peer.sin_addr.s_addr == t_in->sin_addr.s_addr) {
      sock_k = last_k;
    } else {
      sock_k = FindSock(f_in, t_in);
      last_k = sock_k;
    }
    if (sock_k < 0) {
      continue;
    }
    std::size_t w = len;
    if (has_obfs) {
      w = mpq::ObfsWrap(cfg.obfs, prep_buf, len, wire, sizeof(tx_batch_buf[0]));
    }
    if (w > 0) {
      tx_batch_fd[count] = paths[static_cast<std::size_t>(sock_k)].fd;
      tx_batch_len[count] = w;
      ++count;
    }
  }
  if (count == 0) {
    return;
  }
#if defined(__linux__)
  if (!tx_mmsg_off && count > 1) {
    mmsghdr msgs[kTxBurst];
    iovec iovs[kTxBurst];
    bool done[kTxBurst];
    std::memset(done, 0, static_cast<std::size_t>(count));
    for (int i = 0; i < count; ++i) {
      if (done[i]) continue;
      const net::Socket fd = tx_batch_fd[i];
      int span = 0;
      int idx_map[kTxBurst];
      for (int j = i; j < count; ++j) {
        if (!done[j] && tx_batch_fd[j] == fd) {
          done[j] = true;
          idx_map[span] = j;
          iovs[span].iov_base = tx_batch_buf[j];
          iovs[span].iov_len = tx_batch_len[j];
          std::memset(&msgs[span], 0, sizeof(msgs[span]));
          msgs[span].msg_hdr.msg_iov = &iovs[span];
          msgs[span].msg_hdr.msg_iovlen = 1;
          ++span;
        }
      }
      int sent = 0;
      if (span > 1) {
        ++prof.sys_tx;
        int r = -1;
        for (int attempt = 0; attempt < 4 && r < 0; ++attempt) {
#if defined(SYS_sendmmsg) && !defined(__GLIBC__)
          r = static_cast<int>(::syscall(SYS_sendmmsg, fd, msgs, static_cast<unsigned>(span),
                                         MSG_DONTWAIT | MSG_NOSIGNAL));
#else
          r = ::sendmmsg(fd, msgs, static_cast<unsigned>(span), MSG_DONTWAIT | MSG_NOSIGNAL);
#endif
          if (r >= 0 || errno != EINTR) break;
        }
        if (r > 0) {
          for (int s = 0; s < r; ++s) {
            ++prof.pkts_tx;
            prof.bytes_tx += tx_batch_len[idx_map[s]];
          }
          sent = r;
        } else if (r < 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
          tx_mmsg_off = true;
        }
      }
      for (int s = sent; s < span; ++s) {
        const int idx = idx_map[s];
        ++prof.sys_tx;
        if (net::Send(fd, tx_batch_buf[idx], tx_batch_len[idx]) > 0) {
          ++prof.pkts_tx;
          prof.bytes_tx += tx_batch_len[idx];
        }
      }
    }
    return;
  }
#endif
  for (int i = 0; i < count; ++i) {
    ++prof.sys_tx;
    if (net::Send(tx_batch_fd[i], tx_batch_buf[i], tx_batch_len[i]) > 0) {
      ++prof.pkts_tx;
      prof.bytes_tx += tx_batch_len[i];
    }
  }
}

int Session::WaitMs() const {
  if (state == kDead) {
    return -1;
  }
  if (quic == 0) {
    return 50;
  }
  const std::uint64_t raw_now = mpq::NowUs();
  const std::uint64_t now = raw_now > clock ? raw_now : clock;
  std::int64_t extra_us = -1;
  int due = 0;
  const std::uint64_t next_probe = NextProbeUs();
  if (next_probe != 0) {
    if (next_probe <= now) {
      due = 1;
    } else {
      extra_us = static_cast<std::int64_t>(next_probe - now);
    }
  }
  for (std::size_t i = 0; i < flows.size(); ++i) {
    const std::uint64_t reorder_due = flows[i]->reorder.Deadline();
    if (reorder_due == 0) {
      continue;
    }
    if (reorder_due <= now) {
      due = 1;
    } else {
      const std::int64_t w = static_cast<std::int64_t>(reorder_due - now);
      if (extra_us < 0 || w < extra_us) {
        extra_us = w;
      }
    }
  }
  std::int64_t us = picoquic_get_next_wake_delay(quic, now, 1000000);
  if (due) {
    us = 0;
  } else if (extra_us >= 0 && extra_us < us) {
    us = extra_us;
  }
  const int ms = us <= 0 ? 0 : static_cast<int>((us + 999) / 1000);
  wake_due_us = ms > 0 ? now + static_cast<std::uint64_t>(ms) * 1000ull : 0;
  return ms;
}

/// 用实际出口 MTU 限制本端组包，并通过 transport parameter 约束 hub 下行。
bool ConfigureMtu(Session* s, int wire_extra) {
  int mtu = 1500;
#if defined(__linux__) && defined(IP_MTU)
  for (std::size_t i = 0; i < s->paths.size(); ++i) {
    int route_mtu = 0;
    net::SockLen size = sizeof(route_mtu);
    if (net::GetSocketOption(s->paths[i].fd, IPPROTO_IP, IP_MTU, &route_mtu, &size) != 0) {
      return false;
    }
    if (route_mtu < mtu) {
      mtu = route_mtu;
    }
  }
#endif
  // IPv4 + UDP 为 28 字节；QUIC Initial 必须至少容纳 1200 字节 UDP 载荷。
  const int payload = mtu - wire_extra - 28;
  if (payload < 1200) {
    return false;
  }
  picoquic_set_mtu_max(s->quic, static_cast<std::uint32_t>(mtu - wire_extra));
  picoquic_set_default_tp_value(s->quic, picoquic_tp_max_packet_size,
                                static_cast<std::uint64_t>(payload));
  return true;
}

bool StartSess(Session* s, const Cfg& cfg) {
  std::vector<Dest> ds;
  cfg.CollectDests(&ds);
  if (cfg.auth.empty() || ds.empty() ||
      (!cfg.transport_mode.empty() && cfg.transport_mode != "flow-path" && !RelayStripe(cfg)) ||
      cfg.relay_ports < 0 || cfg.relay_ports > kMaxRelayPorts) {
    return false;
  }
  if (RelayStripe(cfg) && cfg.up.empty()) return false;
  s->cfg = cfg;
  s->Tick();
  s->t_start = s->clock;
  s->rng = static_cast<std::uint32_t>(s->clock | 1u);
  if (!s->OpenPaths()) {
    return false;
  }
  mpq::QuicOpt& opt = s->quic_opt;
  opt.ca_file = cfg.ca_file;
  opt.insecure = cfg.insecure;
  opt.paths = kMaxPaths;
  opt.clock = &s->clock;
  FillCc(&opt, cfg.cc, cfg.tx_bps);
  opt.cb = SessCb;
  opt.cb_ctx = s;
  opt.alpn = SessAlpn(cfg);
  // 两段 UDP 不叠头：relay↔hub 的 5 字节头、客户端段最多 8 字节盐，取较大者。
  // 经中继时：Client↔Relay Salamander 占 8B，Relay→Hub kFwdUnbound 占 9B，取 max 避免 1501B 分片。
  opt.wire_extra = cfg.up.empty() ? 0 : 9;
  s->quic = mpq::NewQuic(opt);
  if (s->quic == 0 || !ConfigureMtu(s, opt.wire_extra)) {
    return false;
  }
  // 限制每会话 picoquic packet / stream_data_node 回收池上限，防止单会话常驻 ~43MB 或
  // sessions=N 多会话在路由器 / UDX710 上把常驻内存放大 N 倍触发 OOM。
  const int pool_cap = cfg.sessions > 1 ? 128 : 256;
  picoquic_set_pool_limits(s->quic, pool_cap, pool_cap);
#if defined(_WIN32)
  if (!cfg.insecure) {
    Hy2mInstallWindowsRoots(s->quic, cfg.ca_file);
  }
#endif
  picoquic_set_default_priority(s->quic, kPrioData);
  picoquic_set_default_datagram_priority(s->quic, kPrioData);
  picoquic_set_default_tp_value(s->quic, picoquic_tp_initial_max_stream_data_bidi_local, kPathWindow);
  picoquic_set_default_tp_value(s->quic, picoquic_tp_initial_max_stream_data_bidi_remote, kPathWindow);
  s->NoteRecv();
  s->cnx = picoquic_create_cnx(s->quic, picoquic_null_connection_id, picoquic_null_connection_id,
                               reinterpret_cast<sockaddr*>(&s->paths[0].peer), s->clock, 0,
                               cfg.sni.empty() ? 0 : cfg.sni.c_str(), SessAlpn(cfg), 1);
  if (s->cnx == 0) {
    return false;
  }
  if (s->cnx->nb_paths > 0) {
    s->paths[0].unique_id = s->cnx->path[0]->unique_path_id;
    s->paths[0].id_known = true;
  }
  picoquic_set_callback(s->cnx, SessCb, s);
  ApplyMp(s->cnx, cfg.mp);
  if (picoquic_start_client_cnx(s->cnx) != 0) {
    s->cnx = 0;
    return false;
  }
  picoquic_enable_keep_alive(s->cnx, 2000000);
  s->state = kHandshake;
  s->Flush();
  return true;
}

void DriveSess(Session* s, const std::vector<net::PollFd>* pfds, bool recv) {
  if (s->state == kDead) {
    return;
  }
  const std::uint64_t d0 = mpq::NowNs();
  s->DriveEnter();
  if (s->wake_due_us != 0 && s->clock > s->wake_due_us) {
    const std::uint64_t late = s->clock - s->wake_due_us;
    ++s->prof.late_n;
    s->prof.late_us_sum += late;
    s->prof.late_us_max = std::max(s->prof.late_us_max, late);
  }
  s->wake_due_us = 0;
  if (recv) {
    bool want = pfds == 0;
    for (std::size_t i = 0; i < s->paths.size() && !want; ++i) {
      want = WantRecv(pfds, s->paths[i].fd, s->paths[i].poll_i);
    }
    if (want) {
      const std::uint64_t r0 = mpq::NowNs();
      s->ReadSock(pfds);
      s->prof.rx_sys_ns += mpq::NowNs() - r0;
    }
  }
  if (recv && s->state != kDead) {
    s->ProbePaths();
    s->Progress();
  }
  if (s->state != kDead) {
    const std::uint64_t f0 = mpq::NowNs();
    s->Flush();
    s->prof.tx_quic_ns += mpq::NowNs() - f0;
  }
  s->SampleLoad(s->clock);
  s->DriveLeave();
  ++s->prof.drives;
  s->prof.drive_ns += mpq::NowNs() - d0;
}

Link::Link() : sess_(0), flow_(0), owned_(false) {}

Link::~Link() {
  if (flow_ != 0) {
    flow_->link = 0;
    flow_->orphan = true;
    flow_->failed = true;
    Session* s = sess_;
    Flow* f = flow_;
    flow_ = 0;
    if (s != 0) {
      if (f->stream >= 0 && s->cnx != 0 && (!f->udp_mode || f->udp_stream)) {
        picoquic_reset_stream(s->cnx, static_cast<std::uint64_t>(f->stream), 0);
        picoquic_stop_sending(s->cnx, static_cast<std::uint64_t>(f->stream), 0);
      }
      s->DropFlow(f);
    }
  }
  if (owned_) {
    delete sess_;
  }
}

net::Socket Link::Fd() const { return sess_ == 0 ? net::kInvalidSocket : sess_->PrimaryFd(); }

int Link::Drive() {
  if (sess_ == 0) {
    return -1;
  }
  DriveSess(sess_, 0, true);
  if (flow_ != 0 && flow_->failed) {
    return -1;
  }
  if (flow_ != 0 && flow_->ready) {
    return 1;
  }
  return sess_->state == kDead ? -1 : 0;
}

int Link::WaitMs() const { return sess_ == 0 ? -1 : sess_->WaitMs(); }

bool Link::WantWrite() const { return false; }

bool Link::Ready() const { return flow_ != 0 && flow_->ready && !flow_->failed; }

bool Link::Failed() const {
  return flow_ == 0 || flow_->failed || (sess_ != 0 && sess_->state == kDead);
}

bool Link::CanWrite() const {
  return Ready() && ((flow_->udp_mode && !flow_->udp_stream) || (sess_ != 0 && sess_->TxRoom(flow_) > 0));
}

int Link::Write(const std::uint8_t* data, std::size_t n) {
  if (!Ready() || flow_->udp_mode || data == 0) {
    return -1;
  }
  const std::size_t room = sess_ == 0 ? 0 : sess_->TxRoom(flow_);
  const std::size_t take = n < room ? n : room;
  if (take == 0) {
    return 0;
  }
  if (picoquic_add_to_stream(sess_->cnx, static_cast<std::uint64_t>(flow_->stream),
                             data, take, 0) != 0) {
    return -1;
  }
  flow_->queued_offset += take;
  return static_cast<int>(take);
}

int Link::Read(std::uint8_t* data, std::size_t n) {
  if (flow_ == 0 || flow_->udp_mode || data == 0) {
    return -1;
  }
  const std::size_t avail = flow_->RxAvail();
  if (avail == 0) {
    return 0;
  }
  const std::size_t take = n < avail ? n : avail;
  std::memcpy(data, flow_->rx.data() + flow_->rx_off, take);
  flow_->rx_off += take;
  if (flow_->rx_off >= flow_->rx.size()) {
    flow_->rx.clear();
    flow_->rx_off = 0;
  } else if (flow_->rx_off >= 65536 && flow_->rx_off >= (flow_->rx.size() - flow_->rx_off)) {
    flow_->rx.erase(0, flow_->rx_off);
    flow_->rx_off = 0;
  }
  flow_->read_since_credit += take;
  CreditRx(sess_, flow_, false);
  return static_cast<int>(take);
}

bool Link::PeerFin() const { return flow_ != 0 && flow_->fin_peer && flow_->RxAvail() == 0; }

bool Link::RxPending() const {
  return flow_ != 0 && (flow_->RxAvail() > 0 || !flow_->udp_rx.empty() ||
                        (flow_->fin_peer && flow_->RxAvail() == 0));
}

void Link::ShutdownWrite() {
  if (flow_ == 0 || flow_->udp_mode || flow_->fin_local) {
    return;
  }
  flow_->fin_local = true;
  if (sess_ != 0 && sess_->cnx != 0 && flow_->stream >= 0) {
    picoquic_add_to_stream(sess_->cnx, static_cast<std::uint64_t>(flow_->stream), 0, 0, 1);
  }
}

int Link::SendDatagram(const std::uint8_t* data, std::size_t n) {
  if (flow_ == 0 || !flow_->udp_mode || sess_ == 0 || sess_->state != kReady || data == 0 || n == 0 || n > 65535) {
    return -1;
  }
  if (flow_->udp_stream) {
    if (flow_->stream < 0 || sess_->cnx == 0 || !flow_->ready || flow_->failed) {
      return 0;
    }
    if (sess_->TxRoom(flow_) < 2 + n) {
      return 0;
    }
    std::uint8_t stack_buf[2048];
    std::vector<std::uint8_t> heap_buf;
    std::uint8_t* frame = stack_buf;
    if (2 + n > sizeof(stack_buf)) {
      heap_buf.resize(2 + n);
      frame = &heap_buf[0];
    }
    const std::uint16_t plen = static_cast<std::uint16_t>(n);
    frame[0] = static_cast<std::uint8_t>((plen >> 8) & 0xff);
    frame[1] = static_cast<std::uint8_t>(plen & 0xff);
    std::memcpy(frame + 2, data, n);
    if (picoquic_add_to_stream(sess_->cnx, static_cast<std::uint64_t>(flow_->stream),
                               frame, 2 + n, 0) != 0) {
      return -1;
    }
    flow_->queued_offset += 2 + n;
    return static_cast<int>(n);
  }
  std::uint8_t hdr[256];
  const std::size_t hn = protocol::Hy2EncodeUdpHdr(
      flow_->sid, flow_->udp_pid, 0, 1, flow_->target, hdr, sizeof(hdr));
  if (hn == 0) {
    return -1;
  }
  if (hn + n > 1450u) {
    ++sess_->dg_tx_rejected;
    return 0;
  }
  ++flow_->udp_pid;
  if (!sess_->dg_out.PushHdr(hdr, hn, data, n)) {
    ++sess_->dg_tx_rejected;
    return 0;
  }
  if (sess_->cnx != 0) {
    sess_->MarkDgPending();
  }
  return static_cast<int>(n);
}

int Link::RecvDatagram(std::uint8_t* data, std::size_t cap) {
  if (data == 0 || flow_ == 0 || !flow_->udp_mode) {
    return -1;
  }
  if (!flow_->udp_stream && sess_ != 0 && flow_->reorder.Held() != 0) {
    sess_->FlushJitter(flow_, false);
  }
  if (flow_->udp_rx.empty()) {
    return -1;
  }
  const std::vector<std::uint8_t>& pkt = flow_->udp_rx[0];
  const std::size_t take = pkt.size() < cap ? pkt.size() : cap;
  const std::size_t pkt_n = pkt.size();
  if (take > 0) {
    std::memcpy(data, pkt.data(), take);
  }
  flow_->udp_rx.pop_front();
  if (flow_->udp_stream) {
    TakeUdpStreamFrames(flow_);
    flow_->read_since_credit += pkt_n;
    CreditRx(sess_, flow_, false);
  }
  return static_cast<int>(take);
}

struct Pool::Impl {
#if defined(_WIN32)
  net::SocketRuntime runtime;
#endif
  std::vector<Session*> sess;
  std::string egress;
  std::uint64_t rr_counter;
  Impl() : rr_counter(0) {}
  /// Link 仍持有失败流时保留 Session；最后一条流退出后才销毁 QUIC 和套接字。
  void ReapDead() {
    for (std::size_t i = 0; i < sess.size();) {
      Session* s = sess[i];
      if (s->state == kDead && s->flows.empty()) {
        delete s;
        sess.erase(sess.begin() + static_cast<std::ptrdiff_t>(i));
      } else {
        ++i;
      }
    }
  }
};

Pool::Pool() : impl_(new Impl()) {}

Pool::~Pool() {
  DropAll();
  delete impl_;
}

int PickSessionSlot(const SessionSlotLoad* slots, int count, int start) {
  if (slots == 0 || count <= 1) {
    return 0;
  }
  const int base = ((start % count) + count) % count;
  const std::uint64_t kBusyFloorBytes = 64ULL * 1024ULL;
  int best = -1;
  int best_tier = 3;
  std::uint64_t best_busy = 0;
  int best_flows = 0;
  for (int k = 0; k < count; ++k) {
    const int idx = (base + k) % count;
    const SessionSlotLoad& s = slots[idx];
    if (s.full) {
      continue;
    }
    const int tier = !s.exists ? 1 : (s.active_flows == 0 ? 0 : 2);
    const std::uint64_t busy = s.recent_bytes >= kBusyFloorBytes ? s.recent_bytes : 0;
    bool better = false;
    if (best < 0 || tier < best_tier) {
      better = true;
    } else if (tier == best_tier) {
      if (busy < best_busy) {
        better = true;
      } else if (busy == best_busy && s.active_flows < best_flows) {
        better = true;
      }
    }
    if (better) {
      best = idx;
      best_tier = tier;
      best_busy = busy;
      best_flows = s.active_flows;
    }
  }
  return best >= 0 ? best : base;
}

Session* Pool::Grab(const Cfg& cfg) {
  Impl* impl = impl_;
  impl->ReapDead();
  const std::string& egress = cfg.egress.empty() ? impl->egress : cfg.egress;
  const int want_sessions = cfg.sessions > 1 ? (cfg.sessions > 8 ? 8 : cfg.sessions) : 1;
  Session* by_slot[8] = {0, 0, 0, 0, 0, 0, 0, 0};
  for (std::size_t i = 0; i < impl->sess.size(); ++i) {
    Session* s = impl->sess[i];
    if (s->state != kDead && s->slot_idx >= 0 && s->slot_idx < want_sessions &&
        by_slot[s->slot_idx] == 0 && SameCfg(s->cfg, cfg, egress)) {
      by_slot[s->slot_idx] = s;
    }
  }
  int slot = 0;
  if (want_sessions > 1) {
    const std::uint64_t now = mpq::NowUs();
    SessionSlotLoad loads[8];
    for (int i = 0; i < want_sessions; ++i) {
      Session* s = by_slot[i];
      if (s == 0) {
        continue;
      }
      loads[i].exists = true;
      loads[i].full = static_cast<int>(s->flows.size()) >= kMaxFlows;
      loads[i].active_flows = s->ActiveFlows();
      loads[i].recent_bytes = s->RecentBytes(now);
    }
    const int start = static_cast<int>(impl->rr_counter % static_cast<std::uint64_t>(want_sessions));
    slot = PickSessionSlot(loads, want_sessions, start);
    impl->rr_counter = static_cast<std::uint64_t>((slot + 1) % want_sessions);
  }
  if (by_slot[slot] != 0) {
    return by_slot[slot];
  }
  Session* s = new (std::nothrow) Session();
  if (s == 0) {
    return 0;
  }
  s->slot_idx = slot;
  Cfg c = cfg;
  if (c.egress.empty()) {
    c.egress = impl->egress;
  }
  if (!StartSess(s, c)) {
    delete s;
    return 0;
  }
  impl->sess.push_back(s);
  return s;
}

Link* Pool::OpenFlow(const Cfg& cfg, bool udp, const std::string& host,
                     std::uint16_t port) {
  Session* s = Grab(cfg);
  if (s == 0 || host.empty() || port == 0) {
    return 0;
  }
  if (static_cast<int>(s->flows.size()) >= kMaxFlows) {
    PCLI_LOG_WARN << "hy2m flow cap " << kMaxFlows;
    return 0;
  }
  Flow* f = new Flow();
  f->sess = s;
  f->udp_mode = udp;
  f->target = MakeTarget(host, port);
  const bool uo_stream = udp && RelayStripe(cfg) && port == 443;
  f->udp_stream = uo_stream;
  if (udp && !uo_stream) {
    f->sid = s->next_sid++;
    f->ready = s->state == kReady;
    if (f->ready) {
      s->PinFlow(f);
    }
  }
  s->flows.push_back(f);
  s->OpenOne(f);
  Link* link = new Link();
  link->sess_ = s;
  link->flow_ = f;
  link->owned_ = false;
  f->link = link;
  f->detach_link = [](Link* l) {
    if (l != 0) {
      l->sess_ = 0;
      l->flow_ = 0;
    }
  };
  return link;
}

Link* Pool::OpenTcp(const Cfg& cfg, const std::string& host, std::uint16_t port) {
  return OpenFlow(cfg, false, host, port);
}

Link* Pool::OpenUdp(const Cfg& cfg, const std::string& host, std::uint16_t port) {
  return OpenFlow(cfg, true, host, port);
}

void Pool::DriveAll(const std::vector<net::PollFd>* pfds, bool recv) {
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    DriveSess(impl_->sess[i], pfds, recv);
  }
  impl_->ReapDead();
}

void Pool::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (pfds == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    Session* s = impl_->sess[i];
    if (s->state == kDead) {
      continue;
    }
    for (std::size_t j = 0; j < s->paths.size(); ++j) {
      s->paths[j].poll_i = -1;
      if (s->paths[j].fd == net::kInvalidSocket) {
        continue;
      }
      net::PollFd p;
      std::memset(&p, 0, sizeof(p));
      p.fd = s->paths[j].fd;
      p.events = POLLIN;
      pfds->push_back(p);
      s->paths[j].poll_i = static_cast<int>(pfds->size() - 1u);
    }
  }
}

int Pool::WaitMs() const {
  int wait = -1;
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    if (impl_->sess[i]->state == kDead) {
      continue;
    }
    const int w = impl_->sess[i]->WaitMs();
    if (w >= 0 && (wait < 0 || w < wait)) {
      wait = w;
    }
  }
  return wait;
}

void Pool::SetEgress(const std::string& iface) { impl_->egress = iface; }

void Pool::DropAll() {
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    Session* s = impl_->sess[i];
    for (std::size_t j = 0; j < s->flows.size(); ++j) {
      if (s->flows[j] != 0 && s->flows[j]->link != 0) {
        s->flows[j]->link->sess_ = 0;
        s->flows[j]->link->flow_ = 0;
        s->flows[j]->link = 0;
      }
    }
    delete s;
  }
  impl_->sess.clear();
}

void Pool::Prune(const std::vector<std::pair<std::uint32_t, std::uint16_t> >& active) {
  for (std::size_t i = 0; i < impl_->sess.size();) {
    Session* s = impl_->sess[i];
    bool keep = false;
    for (std::size_t j = 0; j < active.size(); ++j) {
      if (active[j].first == s->cfg.server_be && active[j].second == s->cfg.port) {
        keep = true;
      }
    }
    if (!keep) {
      s->Fail();
    }
    ++i;
  }
  impl_->ReapDead();
}

int Pool::SessionCount() const { return static_cast<int>(impl_->sess.size()); }

int Pool::WatchCount() const {
  int n = 0;
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    n += impl_->sess[i]->watch_n;
  }
  return n;
}

int Pool::HopCount() const {
  int n = 0;
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    n += impl_->sess[i]->hop_n;
  }
  return n;
}

bool Pool::HopOnce() {
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    Session* s = impl_->sess[i];
    if (s->state == kDead) {
      continue;
    }
    if (s->StartHop(kRoleUp) || s->StartHop(kRoleDown)) {
      return true;
    }
  }
  return false;
}

int Pool::BidirPaths() const {
  int n = 0;
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    if (impl_->sess[i]->state == kDead) {
      continue;
    }
    const int b = impl_->sess[i]->BidirCount();
    if (b > n) {
      n = b;
    }
  }
  return n;
}


void Pool::Snap(std::vector<PathSnap>* out) const {
  if (out == 0) {
    return;
  }
  out->clear();
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    if (impl_->sess[i]->state != kDead) {
      impl_->sess[i]->Snap(out);
    }
  }
}

namespace {


const char* StateName(SessState state) {
  switch (state) {
    case kIdle: return "idle";
    case kHandshake: return "handshake";
    case kAuth: return "auth";
    case kReady: return "ready";
    case kDead: return "dead";
  }
  return "dead";
}

void JsonNum(std::string* out, const char* name, std::uint64_t value) {
  char num[32];
  const int n = std::snprintf(num, sizeof(num), "%llu", static_cast<unsigned long long>(value));
  out->append(",\"");
  out->append(name);
  out->append("\":");
  out->append(num, static_cast<std::size_t>(n));
}

void JsonBool(std::string* out, const char* name, bool value) {
  out->append(",\"");
  out->append(name);
  out->append(value ? "\":true" : "\":false");
}

void AppendPathJson(const PathSnap& p, std::string* out) {
  char ip[INET_ADDRSTRLEN] = {};
  in_addr addr;
  addr.s_addr = p.ip_be;
  ::inet_ntop(AF_INET, &addr, ip, sizeof(ip));
  out->append("{\"role\":\"");
  out->append(RoleName(p.role));
  out->append("\",\"ip\":\"");
  out->append(ip);
  out->append("\"");
  JsonNum(out, "id", p.id);
  JsonBool(out, "valid", p.valid);
  JsonNum(out, "port", p.port);
  JsonNum(out, "dial_port", p.dial_port);
  JsonNum(out, "listen_port", p.listen_port);
  JsonNum(out, "src", p.src);
  JsonBool(out, "up", p.up);
  JsonBool(out, "retiring", p.retiring);
  JsonBool(out, "revoked", p.revoked);
  JsonBool(out, "backup", p.backup);
  JsonNum(out, "rtt_us", p.rtt_us);
  JsonNum(out, "rtt_min_us", p.rtt_min_us);
  JsonNum(out, "rtt_sample_us", p.rtt_sample_us);
  JsonNum(out, "rtt_variation_us", p.rtt_variation_us);
  JsonNum(out, "cwnd", p.cwnd);
  JsonNum(out, "bytes_in_flight", p.bytes_in_flight);
  JsonNum(out, "pacing_bytes_s", p.pacing_bytes_s);
  JsonNum(out, "receive_bytes_s", p.receive_bytes_s);
  JsonNum(out, "delivered_bytes", p.delivered_bytes);
  JsonNum(out, "lost_bytes", p.lost_bytes);
  JsonNum(out, "bandwidth_estimate_bytes_s", p.bandwidth_estimate_bytes_s);
  JsonBool(out, "bandwidth_sample_path_limited", p.bandwidth_sample_path_limited);
  JsonNum(out, "scheduler_polled", p.scheduler_polled);
  JsonNum(out, "scheduler_selected", p.scheduler_selected);
  JsonNum(out, "scheduler_pacing_blocked", p.scheduler_pacing_blocked);
  JsonNum(out, "scheduler_cwnd_blocked", p.scheduler_cwnd_blocked);
  JsonNum(out, "brutal_target_bytes_s", p.brutal_target_bytes_s);
  JsonNum(out, "brutal_ack_per_mille", p.brutal_ack_per_mille);
  JsonNum(out, "bytes_sent", p.bytes_sent);
  JsonNum(out, "bytes_recv", p.bytes_recv);
  JsonNum(out, "sent_pkts", p.sent_pkts);
  JsonNum(out, "lost_pkts", p.lost_pkts);
  JsonNum(out, "timer_losses", p.timer_losses);
  JsonNum(out, "spurious_losses", p.spurious_losses);
  JsonNum(out, "max_reorder_delay_us", p.max_reorder_delay_us);
  JsonNum(out, "max_reorder_gap", p.max_reorder_gap);
  JsonBool(out, "mp_suspect", p.mp_suspect);
  JsonBool(out, "mp_gated", p.mp_gated);
  JsonNum(out, "mp_suspect_count", p.mp_suspect_count);
  JsonNum(out, "mp_copy_pkts", p.mp_copy_pkts);
  JsonNum(out, "quality", p.quality);
  out->append(",\"quality_loss_pml\":");
  out->append(std::to_string(p.quality_loss_pml));
  out->append("}");
}

struct FlowTotals {
  std::uint64_t tcp = 0, udp = 0, ready = 0, failed = 0, orphan = 0;
  std::uint64_t rx_pending = 0, tx_pending = 0;
  std::uint64_t rx_credit_paused = 0, rx_credit_pending = 0;
  std::uint64_t dg_rx_queue = 0, dg_rx_pending_bytes = 0;
};

FlowTotals CountFlows(const Session& s) {
  FlowTotals t;
  for (std::size_t i = 0; i < s.flows.size(); ++i) {
    const Flow& f = *s.flows[i];
    if (f.orphan) {
      ++t.orphan;
      continue;
    }
    if (f.failed) {
      ++t.failed;
    } else {
      f.udp_mode ? ++t.udp : ++t.tcp;
      if (f.ready) {
        ++t.ready;
      }
    }
    t.rx_pending += f.RxAvail();
    t.dg_rx_queue += f.udp_rx.size();
    for (std::size_t j = 0; j < f.udp_rx.size(); ++j) {
      t.dg_rx_pending_bytes += f.udp_rx[j].size();
    }
    if (f.udp_mode) {
      continue;
    }
    if (f.ready && !f.failed && f.stream >= 0 && s.cnx != 0) {
      t.rx_credit_pending += f.read_since_credit;
      if (f.RxAvail() >= (4u << 20)) {
        ++t.rx_credit_paused;
      }
    }
    const picoquic_stream_head_t* stream = f.stream >= 0 && s.cnx != 0
        ? picoquic_find_stream(s.cnx, static_cast<std::uint64_t>(f.stream)) : 0;
    // 只数尚未组包的应用队列；不能把已经在途、等待 ACK 的 BDP 算作积压。
    for (const picoquic_stream_queue_node_t* q = stream == 0 ? 0 : stream->send_queue;
         q != 0; q = q->next_stream_data) {
      t.tx_pending += q->length > q->offset ? q->length - q->offset : 0;
    }
  }
  t.rx_pending += t.dg_rx_pending_bytes;
  return t;
}

/// 会话 owner 线程观测：忙时间、每包成本、定时迟到。每包 ns 用整段耗时 / 包数，含 picoquic 处理。
void AppendProfJson(const Session& s, std::uint64_t now, std::string* out) {
  const SessProf& f = s.prof;
  const std::uint64_t wall_us = now > s.t_start ? now - s.t_start : 0;
  out->append(",\"prof\":{\"drives\":");
  out->append(std::to_string(f.drives));
  JsonNum(out, "drive_ms", f.drive_ns / 1000000);
  JsonNum(out, "rx_sys_ms", f.rx_sys_ns / 1000000);
  JsonNum(out, "tx_quic_ms", f.tx_quic_ns / 1000000);
  JsonNum(out, "wall_ms", wall_us / 1000);
  // 忙比例（千分比）：drive_ns / wall；单线程 poll 循环里多会话之和即 owner 线程占用。
  JsonNum(out, "busy_per_mille", wall_us == 0 ? 0 : f.drive_ns / wall_us);
  JsonNum(out, "pkts_rx", f.pkts_rx);
  JsonNum(out, "pkts_tx", f.pkts_tx);
  JsonNum(out, "bytes_rx", f.bytes_rx);
  JsonNum(out, "bytes_tx", f.bytes_tx);
  JsonNum(out, "sys_rx", f.sys_rx);
  JsonNum(out, "rx_truncated", f.rx_truncated);
  JsonNum(out, "sys_tx", f.sys_tx);
  JsonNum(out, "rx_ns_per_pkt", f.pkts_rx == 0 ? 0 : f.rx_sys_ns / f.pkts_rx);
  JsonNum(out, "tx_ns_per_pkt", f.pkts_tx == 0 ? 0 : f.tx_quic_ns / f.pkts_tx);
  JsonNum(out, "late_n", f.late_n);
  JsonNum(out, "late_us_avg", f.late_n == 0 ? 0 : f.late_us_sum / f.late_n);
  JsonNum(out, "late_us_max", f.late_us_max);
  out->push_back('}');
}

void AppendSessionJson(const Session& s, std::vector<PathSnap>* snap, std::string* out) {
  char ip[INET_ADDRSTRLEN] = {};
  in_addr addr;
  addr.s_addr = s.cfg.server_be;
  ::inet_ntop(AF_INET, &addr, ip, sizeof(ip));
  out->append("{\"state\":\"");
  out->append(StateName(s.state));
  out->append("\",\"server_ip\":\"");
  out->append(ip);
  out->append("\",\"cc\":\"");
  // NewQuic 已拒绝未知 cc；quic_opt.cc 只可能是已验证的算法名。
  out->append(s.quic_opt.cc);
  out->append("\",\"cc_scope\":\"client_sender\"");
  JsonNum(out, "id", s.id);
  JsonNum(out, "server_port", s.cfg.port);
  const FlowTotals t = CountFlows(s);
  std::uint64_t dg_tx_pending = 0;
  for (std::size_t i = 0; i < s.dg_out.Size(); ++i) {
    dg_tx_pending += s.dg_out.LenAt(static_cast<int>(i));
  }
  JsonNum(out, "tcp", t.tcp);
  JsonNum(out, "udp", t.udp);
  JsonNum(out, "ready", t.ready);
  JsonNum(out, "failed", t.failed);
  JsonNum(out, "orphan", t.orphan);
  JsonNum(out, "rx_pending", t.rx_pending);
  JsonNum(out, "tx_pending", t.tx_pending + dg_tx_pending);
  JsonNum(out, "rx_credit_paused", t.rx_credit_paused);
  JsonNum(out, "rx_credit_pending", t.rx_credit_pending);
  JsonNum(out, "dg_tx_queue", s.dg_out.Size());
  JsonNum(out, "dg_tx_pending_bytes", dg_tx_pending);
  JsonNum(out, "dg_tx", s.dg_out.sent());
  JsonNum(out, "dg_drop", s.dg_out.dropped());
  JsonNum(out, "dg_tx_rejected", s.dg_tx_rejected);
  JsonNum(out, "dg_rx_queue", t.dg_rx_queue);
  JsonNum(out, "dg_rx_pending_bytes", t.dg_rx_pending_bytes);
  JsonNum(out, "dg_rx_drop", s.dg_rx_drop);
  UdpReorder::Stats ro = s.reorder_done;
  for (std::size_t i = 0; i < s.flows.size(); ++i) {
    AddReorderStats(s.flows[i]->reorder.stats(), &ro);
  }
  JsonNum(out, "dg_rx_dup", ro.dups);
  JsonNum(out, "dg_rx_late", ro.late);
  JsonNum(out, "dg_rx_gap_skipped", ro.skipped);
  JsonNum(out, "dg_rx_resync", ro.resyncs);
  JsonNum(out, "dg_rx_reordered", ro.held);
  JsonNum(out, "dg_rx_old_drops", ro.old_drops);
  JsonNum(out, "dg_rx_allocation_drops", ro.allocation_drops);
  JsonNum(out, "quality_isolations", s.quality_isolations);
  JsonBool(out, "quality_enabled", s.cfg.mp.quality);
  const std::uint64_t now = mpq::NowUs();
  JsonNum(out, "sampled_ms", now / 1000);
  const std::uint64_t received = s.cnx == 0 ? s.t_start : s.cnx->latest_receive_time;
  JsonNum(out, "down_idle_ms", now > received ? (now - received) / 1000 : 0);
  JsonNum(out, "watch", s.watch_n);
  JsonNum(out, "hop", s.hop_n);
  AppendProfJson(s, now, out);
  AppendMpJson(s.cnx, out);
  out->append(",\"config\":{\"paths\":");
  out->append(std::to_string(s.cfg.paths));
  JsonNum(out, "paths_up", s.cfg.paths_up);
  JsonNum(out, "paths_down", s.cfg.paths_down);
  JsonNum(out, "flow_paths", s.cfg.flow_paths);
  out->append(",\"transport_mode\":\"");
  out->append(RelayStripe(s.cfg) ? "relay-stripe" : "flow-path");
  out->push_back('"');
  JsonNum(out, "relay_ports", s.cfg.relay_ports);
  JsonNum(out, "active_paths", s.cfg.ActivePaths());
  JsonNum(out, "bind_up", s.cfg.BindWant(kRoleUp));
  JsonNum(out, "bind_down", s.cfg.BindWant(kRoleDown));
  JsonNum(out, "flow_paths_effective", s.cfg.FlowWant());
  JsonNum(out, "hop_us", s.cfg.hop_us);
  JsonNum(out, "tx_bps", s.cfg.tx_bps);
  JsonNum(out, "rx_bps", s.cfg.rx_bps);
  out->append("},\"paths\":[");
  snap->clear();
  s.Snap(snap);
  for (std::size_t i = 0; i < snap->size(); ++i) {
    if (i != 0) {
      out->append(",");
    }
    AppendPathJson((*snap)[i], out);
  }
  out->append("]}");
}

}  // namespace

std::string Pool::SessionsJson() const {
  std::size_t capacity = 2;
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    capacity += 1024 + impl_->sess[i]->paths.size() * 1200;
  }
  std::vector<PathSnap> snap;
  std::string out;
  out.reserve(capacity);
  out.append("[");
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    if (i != 0) {
      out.append(",");
    }
    AppendSessionJson(*impl_->sess[i], &snap, &out);
  }
  out.append("]");
  return out;
}

}  // namespace hy2m
}  // namespace pcli
