#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/net/mpq.hpp"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <new>

#include "mpq_quic.hpp"
#include "pcli_patch.h"

extern "C" {
#include "picoquic_internal.h"
}
#include "pcli/log.hpp"

namespace pcli {
namespace mpq {

namespace {

const std::size_t kDgQueueMax = 1024;

const std::uint64_t kHandshakeUs = 10000000;
const std::uint64_t kAuthUs = 10000000;
const int kRecvBurst = 64;
/// WantRecv 之后 recvmmsg 一批最多这么多；EAGAIN 停这一条路径。
const int kRecvMmsg = 8;
/// 路径被 picoquic 删掉（判定失效）后多久再探一次。端口恢复后路径自己回来。
const std::uint64_t kRetryUs = 15000000;
const int kSendBurst = 256;
/// 端口池：每秒评一次路径；建起来不满 kJudgeAgeUs 的不评（拥塞控制还在爬）。
const std::uint64_t kJudgeUs = 1000000;
const std::uint64_t kJudgeAgeUs = 8000000;
/// 健康分到这个值就换端口（坏一秒 +1，好一秒 -1）。
const int kBadSwap = 8;
/// 两次换端口至少隔这么久；换下的端口冷却多久不再选；被 picoquic 删掉的冷却短一些。
const std::uint64_t kSwapGapUs = 3000000;
const std::uint64_t kCoolUs = 300000000;
const std::uint64_t kCoolDeadUs = 60000000;
/// 放弃的路径套接字留多久再关（PATH_ABANDON 与对端的尾包还要走它）。
const std::uint64_t kRetireUs = 5000000;
/// 一条路径 1s 发出超过这么多才算上行在用（判丢包、判本端闸门）。
const std::uint64_t kBusyTx = 64 * 1024;
/// 通道在发数据报、却这么久没收到任何通道数据报：隧道卡死（外层还能过路径探测，数据不通），
/// 拆掉让下一条内层连接重建隧道。比 hy2/TUIC 握手超时（10s）短，比外层空闲超时（30s）短得多。
const std::uint64_t kStallUs = 8000000;

bool SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

/// pfds 为 0：全读。否则只读数组里该 fd 带 POLLIN/ERR/HUP 的项（同一 fd 可能登记两次）。
bool WantRecv(const std::vector<pollfd>* pfds, int fd) {
  if (pfds == 0) {
    return true;
  }
  for (std::size_t i = 0; i < pfds->size(); ++i) {
    const pollfd& p = (*pfds)[i];
    if (p.fd == fd && (p.revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
      return true;
    }
  }
  return false;
}

/// 连续端口合成区间："30001-30100,30200"。
std::string PortList(const std::vector<std::uint16_t>& ports) {
  std::string s;
  for (std::size_t i = 0; i < ports.size();) {
    std::size_t j = i;
    while (j + 1 < ports.size() && ports[j + 1] == ports[j] + 1) {
      ++j;
    }
    char b[16];
    if (j == i) {
      std::snprintf(b, sizeof(b), "%s%u", i == 0 ? "" : ",", static_cast<unsigned>(ports[i]));
    } else {
      std::snprintf(b, sizeof(b), "%s%u-%u", i == 0 ? "" : ",", static_cast<unsigned>(ports[i]),
                    static_cast<unsigned>(ports[j]));
    }
    s += b;
    i = j + 1;
  }
  return s;
}

}  // namespace

/// 一条路径：一个已 connect 的 UDP 套接字。
struct PathSock {
  static const std::uint64_t kNoUid = ~0ull;
  int fd;
  sockaddr_in peer;
  sockaddr_in local;
  bool probed;
  bool up;
  bool down_primary;
  std::uint64_t unique_id;
  /// 被删后下一次重探的时刻；0 表示不用等。
  std::uint64_t retry_us;
  /// cfg.ports 下标。
  int port_idx;
  /// 已放弃（换端口），retire_us 到了关套接字。
  bool retiring;
  std::uint64_t retire_us;
  /// 路径 up 的时刻；健康分；上一轮评分时的累计收发与丢包。
  std::uint64_t up_us;
  int bad;
  /// 健康分非零以来出现过的坏原因：1 闸门，2 中继报坏（下行），4 RTT 高，8 丢包。
  int why;
  /// 中继发来 PATH_BAD：下一次评分直接换。
  bool relay_bad;
  std::uint64_t rx_prev;
  std::uint64_t tx_prev;
  std::uint64_t lost_prev;
  PathSock()
      : fd(-1),
        probed(false),
        up(false),
        down_primary(false),
        unique_id(kNoUid),
        retry_us(0),
        port_idx(0),
        retiring(false),
        retire_us(0),
        up_us(0),
        bad(0),
        why(0),
        relay_bad(false),
        rx_prev(0),
        tx_prev(0),
        lost_prev(0) {
    std::memset(&peer, 0, sizeof(peer));
    std::memset(&local, 0, sizeof(local));
  }
};

const std::uint64_t PathSock::kNoUid;

enum TunState { kIdle, kHandshake, kAuth, kReady, kDead };

struct TunnelImpl {
  TunnelCfg cfg;
  std::uint64_t clock;
  /// Drive 轮内 Tick 只 +1，入口用墙钟追上。
  bool drive_tick;
  picoquic_quic_t* quic;
  picoquic_cnx_t* cnx;
  std::vector<PathSock> paths;
  TunState state;
  std::uint64_t t_start;
  std::uint64_t t_ready;
  std::string ctl_in;
  std::map<std::uint16_t, Channel*> chans;
  std::uint16_t next_chan;
  DgQueue dg_out;
  std::uint64_t dg_rx;
  std::uint64_t dg_drop;
  Reorder::Stats ro_closed;
  Prof prof;
  PathGate gate;
  bool probe_wait;
  /// 端口池：cfg.ports 每个端口冷却到何时；换端口次数；下次评分 / 上次换端口时刻。
  std::vector<std::uint64_t> cool_until;
  std::uint64_t swaps;
  std::uint64_t next_judge;
  std::uint64_t last_swap;
  std::uint64_t rng;
  std::uint64_t rx_drop;
  /// 卡死检测：上次看到的发出 / 收到数据报数；最后一次收到后第一次发出的时刻（0 表示没在等）。
  std::uint64_t stall_tx;
  std::uint64_t stall_rx;
  std::uint64_t stall_since;

  TunnelImpl()
      : clock(0),
        drive_tick(false),
        quic(0),
        cnx(0),
        state(kIdle),
        t_start(0),
        t_ready(0),
        next_chan(1),
        dg_out(kDgQueueMax),
        dg_rx(0),
        dg_drop(0),
        probe_wait(false),
        swaps(0),
        next_judge(0),
        last_swap(0),
        rng(0),
        rx_drop(0),
        stall_tx(0),
        stall_rx(0),
        stall_since(0) {}

  void Tick() {
    // Drive 入口用墙钟追上（poll 睡醒）。同一轮包间只 +1：
    // last_sent_time 必须严格递增，否则 sort_available_paths 的 <
    // 会反复挑第一条 cwin 还够的路径。
    if (drive_tick) {
      ++clock;
      return;
    }
    const std::uint64_t now = NowUs();
    clock = now > clock ? now : clock + 1;
  }
  void DriveEnter() {
    drive_tick = false;
    Tick();
    drive_tick = true;
  }
  void DriveLeave() { drive_tick = false; }
  bool OpenPaths();
  bool OpenSock(int port_idx, PathSock* out);
  int PickPort();
  void Judge();
  bool Stalled();
  bool Swap(std::size_t i, const char* why, std::uint64_t cool_us);
  void Retire();
  void SendCtl(std::uint8_t type, const std::string& body);
  void OnCtl(const CtlMsg& m);
  void OnStream(const std::uint8_t* bytes, std::size_t n);
  void OnDatagram(const std::uint8_t* bytes, std::size_t n, std::uint64_t path);
  void OnPrepareDatagram(void* ctx, std::size_t room);
  void Fail(const char* why);
  void ProbePaths();
  void ReadAll(const std::vector<pollfd>* pfds);
  void Flush();
  int FindSock(const sockaddr_in* local, const sockaddr_in* peer) const;
  void SendPkt(const std::uint8_t* data, std::size_t n, const sockaddr_storage& to,
               const sockaddr_storage& from);
  bool Queue(std::uint16_t chan, std::uint32_t seq, const std::uint8_t* data, std::size_t n);
  void Detach(Channel* c);
  void MarkPath(std::uint64_t unique_id, bool up);
  void DownBackup(std::uint64_t unique_id);
  bool PromoteDownPrimary(std::size_t skip);
  void DropPath(std::uint64_t unique_id);
  void DriveBody(const std::vector<pollfd>* pfds, bool recv);
};

namespace {

int TunnelCb(picoquic_cnx_t* cnx, std::uint64_t stream_id, std::uint8_t* bytes,
             std::size_t length, picoquic_call_back_event_t ev, void* ctx, void*) {
  TunnelImpl* t = static_cast<TunnelImpl*>(ctx);
  if (t == 0 || cnx != t->cnx) {
    return 0;
  }
  switch (ev) {
    case picoquic_callback_ready:
      if (t->state == kHandshake) {
        t->state = kAuth;
        t->t_ready = t->clock;
        t->ProbePaths();
      }
      break;
    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin:
      if (stream_id == 0) {
        t->OnStream(bytes, length);
        if (ev == picoquic_callback_stream_fin && t->state != kDead) {
          t->Fail("control fin");
        }
      }
      break;
    case picoquic_callback_datagram:
      t->OnDatagram(bytes, length, stream_id);
      break;
    case picoquic_callback_prepare_datagram:
      t->OnPrepareDatagram(bytes, length);
      break;
    case picoquic_callback_path_available:
      t->MarkPath(stream_id, true);
      break;
    case picoquic_callback_path_suspended:
      t->MarkPath(stream_id, false);
      break;
    case picoquic_callback_path_deleted:
      t->DropPath(stream_id);
      break;
    case picoquic_callback_next_path_allowed:
      t->probe_wait = false;
      t->ProbePaths();
      break;
    case picoquic_callback_close:
    case picoquic_callback_application_close:
    case picoquic_callback_stateless_reset:
      t->cnx = 0;
      t->Fail(ev == picoquic_callback_stateless_reset ? "stateless reset" : "closed");
      break;
    default:
      break;
  }
  return 0;
}

}  // namespace

namespace {

/// 日志里的路径名："port=30054 src=51234"。
std::string PathTag(const PathSock& p) {
  return "port=" + std::to_string(ntohs(p.peer.sin_port)) +
         " src=" + std::to_string(ntohs(p.local.sin_port));
}

}  // namespace

/// 建一个 connect 到 cfg.ports[port_idx] 的非阻塞 UDP 套接字。
bool TunnelImpl::OpenSock(int port_idx, PathSock* out) {
  PathSock p;
  p.port_idx = port_idx;
  p.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (p.fd < 0 || !SetNonBlock(p.fd)) {
    if (p.fd >= 0) {
      ::close(p.fd);
    }
    return false;
  }
  const int sock_buf = 2 * 1024 * 1024;
  ::setsockopt(p.fd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf));
  ::setsockopt(p.fd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf));
  if (!cfg.egress.empty()) {
    ::setsockopt(p.fd, SOL_SOCKET, SO_BINDTODEVICE, cfg.egress.c_str(),
                 static_cast<socklen_t>(cfg.egress.size() + 1));
  }
  p.peer.sin_family = AF_INET;
  p.peer.sin_port = htons(cfg.ports[static_cast<std::size_t>(port_idx)]);
  p.peer.sin_addr.s_addr = cfg.server_be;
  socklen_t len = sizeof(p.local);
  if (::connect(p.fd, reinterpret_cast<sockaddr*>(&p.peer), sizeof(p.peer)) != 0 ||
      ::getsockname(p.fd, reinterpret_cast<sockaddr*>(&p.local), &len) != 0) {
    ::close(p.fd);
    return false;
  }
  *out = p;
  return true;
}

/// 从池里随机挑一个没在用、不在冷却的端口；没有返回 -1。单端口模式总是 0（换的是源端口）。
int TunnelImpl::PickPort() {
  if (cfg.SinglePort()) {
    return 0;
  }
  std::vector<int> free_idx;
  for (std::size_t k = 0; k < cfg.ports.size(); ++k) {
    bool used = clock < cool_until[k];
    for (std::size_t i = 0; i < paths.size() && !used; ++i) {
      used = paths[i].port_idx == static_cast<int>(k);
    }
    if (!used) {
      free_idx.push_back(static_cast<int>(k));
    }
  }
  if (free_idx.empty()) {
    return -1;
  }
  rng ^= rng << 13;
  rng ^= rng >> 7;
  rng ^= rng << 17;
  return free_idx[static_cast<std::size_t>(rng % free_idx.size())];
}

/// 开 ActivePaths() 条路径。端口池比活跃数大时随机挑，首条也随机。
bool TunnelImpl::OpenPaths() {
  cool_until.assign(cfg.ports.size(), 0);
  rng = NowNs() | 1;
  const bool pool = static_cast<int>(cfg.ports.size()) > cfg.ActivePaths();
  for (int i = 0; i < cfg.ActivePaths(); ++i) {
    const int idx = cfg.SinglePort() ? 0 : (pool ? PickPort() : i);
    PathSock p;
    if (idx < 0 || !OpenSock(idx, &p)) {
      return false;
    }
    paths.push_back(p);
  }
  paths[0].probed = true;
  paths[0].up = true;
  paths[0].down_primary = true;
  paths[0].unique_id = 0;
  paths[0].up_us = clock;
  return true;
}

void TunnelImpl::SendCtl(std::uint8_t type, const std::string& body) {
  std::string out;
  if (cnx == 0 || !PutCtl(type, body, &out)) {
    return;
  }
  picoquic_add_to_stream(cnx, 0, reinterpret_cast<const std::uint8_t*>(out.data()), out.size(),
                         0);
}

void TunnelImpl::Fail(const char* why) {
  if (state == kDead) {
    return;
  }
  PCLI_LOG_WARN << "mpq down reason=" << why << " ports=" << PortList(cfg.ports);
  state = kDead;
  for (std::map<std::uint16_t, Channel*>::iterator it = chans.begin(); it != chans.end(); ++it) {
    it->second->state_ = -1;
  }
  dg_out.Clear();
}

void TunnelImpl::MarkPath(std::uint64_t unique_id, bool up) {
  sockaddr_storage local;
  sockaddr_storage peer;
  if (cnx == 0 || picoquic_get_path_addr(cnx, unique_id, 1, &local) != 0 ||
      picoquic_get_path_addr(cnx, unique_id, 2, &peer) != 0) {
    return;
  }
  const int k = FindSock(reinterpret_cast<const sockaddr_in*>(&local),
                         reinterpret_cast<const sockaddr_in*>(&peer));
  if (k < 0 || paths[static_cast<std::size_t>(k)].retiring) {
    return;
  }
  PathSock& p = paths[static_cast<std::size_t>(k)];
  if (up && !p.up) {
    p.up_us = clock;
    p.bad = 0;
    p.rx_prev = 0;
    p.tx_prev = 0;
    p.lost_prev = 0;
  }
  p.up = up;
  p.unique_id = unique_id;
  if (up && !p.down_primary && cfg.down_single) {
    DownBackup(unique_id);
  }
  PCLI_LOG_INFO << "mpq path " << (up ? "up " : "down ") << PathTag(p);
}

/// 让中继把这条路径当备用（不往这里发下行），本端照常用它发上行。
/// picoquic_set_path_status 会同时把本端标成备用，所以发完帧再清掉本端标记。
/// 中继的首条路径出问题（重传）时，picoquic 会自己把备用路径提上来。
void TunnelImpl::DownBackup(std::uint64_t unique_id) {
  if (picoquic_set_path_status(cnx, unique_id, picoquic_path_status_backup) != 0) {
    return;
  }
  const int idx = picoquic_get_path_id_from_unique(cnx, unique_id);
  if (idx >= 0) {
    cnx->path[idx]->path_is_backup = 0;
  }
}

bool TunnelImpl::PromoteDownPrimary(std::size_t skip) {
  for (std::size_t j = 0; j < paths.size(); ++j) {
    if (j == skip || paths[j].retiring || !paths[j].up ||
        paths[j].unique_id == PathSock::kNoUid) {
      continue;
    }
    paths[j].down_primary = true;
    if (cfg.down_single && cnx != 0) {
      picoquic_set_path_status(cnx, paths[j].unique_id, picoquic_path_status_available);
    }
    return true;
  }
  return false;
}

/// picoquic 删掉了这条路径（判定失效）。池里有空端口就换一个，否则过 kRetryUs 再探同一端口。
void TunnelImpl::DropPath(std::uint64_t unique_id) {
  for (std::size_t i = 0; i < paths.size(); ++i) {
    PathSock& p = paths[i];
    if (p.unique_id == PathSock::kNoUid || p.unique_id != unique_id || p.retiring ||
        !(p.up || p.probed)) {
      continue;
    }
    p.up = false;
    if (state == kReady && Swap(i, "dead", kCoolDeadUs)) {
      return;
    }
    if (p.down_primary && PromoteDownPrimary(i)) {
      p.down_primary = false;
    }
    p.probed = false;
    p.unique_id = PathSock::kNoUid;
    p.retry_us = clock + kRetryUs;
    PCLI_LOG_INFO << "mpq path down " << PathTag(p) << " retry_s="
                  << static_cast<unsigned>(kRetryUs / 1000000);
    return;
  }
}

/// 换掉 paths[i]：放弃它的路径（若还在），端口冷却 cool_us，开池里另一个端口。
/// 池里没有可用端口时什么都不做，返回 false。
bool TunnelImpl::Swap(std::size_t i, const char* why, std::uint64_t cool_us) {
  const int next = PickPort();
  if (next < 0 || cnx == 0) {
    return false;
  }
  PathSock fresh;
  if (!OpenSock(next, &fresh)) {
    return false;
  }
  PathSock& old = paths[i];
  if (old.unique_id != PathSock::kNoUid &&
      picoquic_get_path_id_from_unique(cnx, old.unique_id) >= 0 &&
      picoquic_abandon_path(cnx, old.unique_id, 0, clock) != 0) {
    ::close(fresh.fd);
    return false;
  }
  if (!cfg.SinglePort()) {
    cool_until[static_cast<std::size_t>(old.port_idx)] = clock + cool_us;
  }
  const bool was_primary = old.down_primary;
  old.down_primary = false;
  old.retiring = true;
  old.up = false;
  old.retire_us = clock + kRetireUs;
  ++swaps;
  last_swap = clock;
  PCLI_LOG_INFO << "mpq path swap " << PathTag(old) << " -> " << PathTag(fresh) << " reason=" << why
                << " bad=" << old.bad << ((old.why & 1) ? " gated" : "")
                << ((old.why & 2) ? " relay" : "") << ((old.why & 4) ? " rtt" : "")
                << ((old.why & 8) ? " loss" : "");
  if (was_primary && !PromoteDownPrimary(i)) {
    fresh.down_primary = true;
  }
  paths.push_back(fresh);
  return true;
}

/// 关掉放弃满 kRetireUs 的套接字。
void TunnelImpl::Retire() {
  for (std::size_t i = 0; i < paths.size();) {
    if (!paths[i].retiring || clock < paths[i].retire_us) {
      ++i;
      continue;
    }
    ::close(paths[i].fd);
    paths.erase(paths.begin() + static_cast<std::ptrdiff_t>(i));
  }
}

/// 每秒给每条路径打分，最差且分数到 kBadSwap 的那条换端口（每 kSwapGapUs 最多一次）。
/// 坏：上行忙时本端闸门闸着（上行坍缩）；RTT > 各路径中位数 ×2 + 100ms；丢包（按 1200 字节/包估）
/// 超过发送量的 1/4。中继报 PATH_BAD（下行反复坍缩）直接记满分。
void TunnelImpl::Judge() {
  if (cnx == 0 || clock < next_judge) {
    return;
  }
  next_judge = clock + kJudgeUs;
  std::vector<std::uint64_t> rtts;
  std::uint64_t tx_total = 0;
  int live = 0;
  std::vector<picoquic_path_quality_t> q(paths.size());
  std::vector<bool> ok(paths.size(), false);
  for (std::size_t i = 0; i < paths.size(); ++i) {
    PathSock& p = paths[i];
    if (p.retiring || !p.up || picoquic_get_path_quality(cnx, p.unique_id, &q[i]) != 0) {
      continue;
    }
    ok[i] = true;
    ++live;
    tx_total += q[i].bytes_sent - p.tx_prev;
    rtts.push_back(q[i].rtt);
  }
  std::sort(rtts.begin(), rtts.end());
  const std::uint64_t mid_rtt = rtts.empty() ? 0 : rtts[(rtts.size() - 1) / 2];
  int worst = -1;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (!ok[i]) {
      continue;
    }
    PathSock& p = paths[i];
    const std::uint64_t tx = q[i].bytes_sent - p.tx_prev;
    const std::uint64_t lost = (q[i].lost - p.lost_prev) * 1200;
    p.rx_prev = q[i].bytes_received;
    p.tx_prev = q[i].bytes_sent;
    p.lost_prev = q[i].lost;
    if (live < 2 || (clock < p.up_us + kJudgeAgeUs && !p.relay_bad)) {
      continue;
    }
    // 下行好坏由中继判（PATH_BAD）：按收到的份额判不准，中继调度本来就偏向少数路径。
    const bool relay = p.relay_bad;
    if (relay) {
      p.relay_bad = false;
      p.bad = p.bad > kBadSwap ? p.bad : kBadSwap;
    }
    const bool laggy = q[i].rtt > mid_rtt * 2 + 100000;
    const bool lossy = tx > kBusyTx && lost * 4 > tx;
    // 本端闸门只在上行确实在发时算数：纯 ACK 的路径 pacing / RTT 不准。
    const bool gated = gate.Gated(p.unique_id) && tx_total > kBusyTx * static_cast<std::uint64_t>(live);
    const int why = (gated ? 1 : 0) | (relay ? 2 : 0) | (laggy ? 4 : 0) | (lossy ? 8 : 0);
    if (relay) {
      p.why |= why;
    } else if (why != 0) {
      p.bad = p.bad < 2 * kBadSwap ? p.bad + 1 : p.bad;
      p.why |= why;
    } else if (p.bad > 0 && --p.bad == 0) {
      p.why = 0;
    }
    if (p.bad >= kBadSwap && (worst < 0 || p.bad > paths[static_cast<std::size_t>(worst)].bad)) {
      worst = static_cast<int>(i);
    }
  }
  if (worst >= 0 && clock >= last_swap + kSwapGapUs) {
    Swap(static_cast<std::size_t>(worst), "bad", kCoolUs);
  }
}

/// 发出过数据报而 kStallUs 内没有任何通道收到数据报，返回 true。
/// 只看通道数据报：路径探测的回包不算（实测外层能换端口、过探测，数据报却一个都回不来）。
bool TunnelImpl::Stalled() {
  const std::uint64_t tx = dg_out.sent();
  if (dg_rx != stall_rx) {
    stall_rx = dg_rx;
    stall_tx = tx;
    stall_since = 0;
    return false;
  }
  if (tx != stall_tx) {
    stall_tx = tx;
    stall_since = stall_since == 0 ? clock : stall_since;
  }
  if (stall_since == 0 || clock < stall_since + kStallUs) {
    return false;
  }
  PCLI_LOG_WARN << "mpq stall no_rx_ms=" << (clock - stall_since) / 1000 << " dg_tx=" << tx
                << " dg_rx=" << dg_rx << " chans=" << chans.size() << " swaps=" << swaps;
  return true;
}

void TunnelImpl::ProbePaths() {
  if (cnx == 0 || probe_wait || state == kHandshake || state == kDead) {
    return;
  }
  for (std::size_t i = 0; i < paths.size(); ++i) {
    PathSock& p = paths[i];
    if (p.probed || p.retiring || clock < p.retry_us) {
      continue;
    }
    const int ret = picoquic_probe_new_path_ex(cnx, reinterpret_cast<sockaddr*>(&p.peer),
                                               reinterpret_cast<sockaddr*>(&p.local), 0, clock, 0);
    if (ret == PICOQUIC_ERROR_PATH_ID_BLOCKED || ret == PICOQUIC_ERROR_PATH_CID_BLOCKED) {
      int already = 0;
      picoquic_subscribe_new_path_allowed(cnx, &already);
      probe_wait = already == 0;
      if (probe_wait) {
        return;
      }
      continue;
    }
    p.probed = true;
    if (ret != 0) {
      // 探不出去（如四元组还挂在旧路径上）：下一轮再试。
      p.probed = false;
      p.unique_id = PathSock::kNoUid;
      p.retry_us = clock + kRetryUs;
      PCLI_LOG_WARN << "mpq probe fail " << PathTag(p) << " err=" << ret;
    } else if (cnx->nb_paths > 0) {
      p.unique_id = cnx->path[cnx->nb_paths - 1]->unique_path_id;
    }
  }
}

void TunnelImpl::OnStream(const std::uint8_t* bytes, std::size_t n) {
  if (n > 0 && bytes != 0) {
    ctl_in.append(reinterpret_cast<const char*>(bytes), n);
  }
  for (;;) {
    CtlMsg m;
    const int r = TakeCtl(&ctl_in, &m);
    if (r == 0) {
      return;
    }
    if (r < 0) {
      Fail("bad control");
      if (cnx != 0) {
        picoquic_close(cnx, kCodeProto);
      }
      return;
    }
    OnCtl(m);
  }
}

void TunnelImpl::OnCtl(const CtlMsg& m) {
  std::uint16_t chan = 0;
  if (m.type == kCtlOk) {
    if (state == kAuth) {
      state = kReady;
      PCLI_LOG_INFO << "mpq ok paths=" << paths.size() << " pool=" << cfg.ports.size()
                    << " ports=" << PortList(cfg.ports);
    }
    return;
  }
  if (m.type == kCtlErr) {
    const int code = m.body.empty() ? 0 : static_cast<std::uint8_t>(m.body[0]);
    PCLI_LOG_WARN << (code == kCodeBadAuth ? "mpq auth fail" : "mpq relay error")
                  << " code=" << code;
    Fail("relay error");
    return;
  }
  if (m.type == kCtlPathBad && m.body.size() == 4) {
    std::uint64_t id = 0;
    for (int k = 0; k < 4; ++k) {
      id = (id << 8) | static_cast<std::uint8_t>(m.body[static_cast<std::size_t>(k)]);
    }
    for (std::size_t i = 0; i < paths.size(); ++i) {
      if (!paths[i].retiring && paths[i].up && paths[i].unique_id == id) {
        paths[i].relay_bad = true;
        PCLI_LOG_INFO << "mpq relay reports bad path " << PathTag(paths[i]);
      }
    }
    return;
  }
  if (!ChanOf(m.body, &chan)) {
    return;
  }
  std::map<std::uint16_t, Channel*>::iterator it = chans.find(chan);
  if (it == chans.end()) {
    return;
  }
  Channel* c = it->second;
  if (m.type == kCtlOpened && c->state_ == 0) {
    c->state_ = 1;
    while (!c->pend_.Empty()) {
      if (Queue(c->id_, c->seq_tx_, c->pend_.At(0), c->pend_.LenAt(0))) {
        ++c->seq_tx_;
      }
      c->pend_.Pop();
    }
  } else if (m.type == kCtlOpenFail || m.type == kCtlClose) {
    const int code = m.body.size() > 2 ? static_cast<std::uint8_t>(m.body[2]) : 0;
    PCLI_LOG_WARN << "mpq channel " << chan << " closed code=" << code;
    c->state_ = -1;
  }
}

void TunnelImpl::OnDatagram(const std::uint8_t* bytes, std::size_t n, std::uint64_t path) {
  std::uint16_t chan = 0;
  std::uint32_t seq = 0;
  if (!GetDgHdr(bytes, n, &chan, &seq)) {
    return;
  }
  std::map<std::uint16_t, Channel*>::iterator it = chans.find(chan);
  if (it == chans.end() || it->second->state_ != 1) {
    return;
  }
  ++dg_rx;
  Reorder::Pkt p;
  p.seq = seq;
  p.path = path;
  p.data = bytes + kDgHdr;
  p.len = n - kDgHdr;
  it->second->rx_order_.Push(p, clock, it->second);
}

void TunnelImpl::OnPrepareDatagram(void* ctx, std::size_t room) {
  dg_out.Prepare(ctx, room, clock);
}

bool TunnelImpl::Queue(std::uint16_t chan, std::uint32_t seq, const std::uint8_t* data,
                       std::size_t n) {
  std::uint8_t hdr[kDgHdr];
  if (n > Channel::kMaxInner) {
    ++dg_drop;
    return false;
  }
  PutDgHdr(hdr, chan, seq);
  if (!dg_out.PushHdr(hdr, kDgHdr, data, n)) {
    ++dg_drop;
    return false;
  }
  if (cnx != 0) {
    picoquic_mark_datagram_ready(cnx, 1);
  }
  return true;
}

void TunnelImpl::Detach(Channel* c) {
  ro_closed.delivered += c->rx_order_.stats().delivered;
  ro_closed.held += c->rx_order_.stats().held;
  ro_closed.late += c->rx_order_.stats().late;
  ro_closed.skipped += c->rx_order_.stats().skipped;
  ro_closed.timeout += c->rx_order_.stats().timeout;
  ro_closed.dup += c->rx_order_.stats().dup;
  chans.erase(c->id_);
  if (state == kReady && c->state_ >= 0) {
    SendCtl(kCtlClose, ChanBytes(c->id_));
  }
}

/// WantRecv 的路径 recvmmsg(vlen=8, MSG_DONTWAIT, timeout=NULL)。EAGAIN 停这一条。
/// 4.14 不会在第一包后自动加 MSG_DONTWAIT（只有 MSG_WAITFORONE 才会），flags 必须自带。
void TunnelImpl::ReadAll(const std::vector<pollfd>* pfds) {
  std::uint8_t bufs[kRecvMmsg][PICOQUIC_MAX_PACKET_SIZE + kObfsSalt];
  mmsghdr msgs[kRecvMmsg];
  iovec iovs[kRecvMmsg];
  for (std::size_t i = 0; i < paths.size() && quic != 0 && state != kDead; ++i) {
    const int fd = paths[i].fd;
    sockaddr_in peer = paths[i].peer;
    sockaddr_in local = paths[i].local;
    if (!WantRecv(pfds, fd)) {
      continue;
    }
    int got = 0;
    while (got < kRecvBurst && quic != 0 && state != kDead && i < paths.size() &&
           paths[i].fd == fd) {
      std::memset(msgs, 0, sizeof(msgs));
      for (int j = 0; j < kRecvMmsg; ++j) {
        iovs[j].iov_base = bufs[j];
        iovs[j].iov_len = sizeof(bufs[j]);
        msgs[j].msg_hdr.msg_iov = &iovs[j];
        msgs[j].msg_hdr.msg_iovlen = 1;
      }
      const int n = ::recvmmsg(fd, msgs, kRecvMmsg, MSG_DONTWAIT, 0);
      ++prof.sys_rx;
      if (n <= 0) {
        break;
      }
      got += n;
      for (int j = 0; j < n && quic != 0 && state != kDead; ++j) {
        const unsigned int nbytes = msgs[j].msg_len;
        std::uint8_t* pkt = bufs[j];
        std::size_t pkt_n = static_cast<std::size_t>(nbytes);
        if (!cfg.obfs.empty()) {
          pkt_n = ObfsUnwrap(cfg.obfs, bufs[j], pkt_n);
          pkt = bufs[j] + kObfsSalt;
          if (pkt_n == 0) {
            continue;
          }
        }
        Tick();
        picoquic_cnx_t* first = 0;
        picoquic_incoming_packet_ex(quic, pkt, pkt_n, reinterpret_cast<sockaddr*>(&peer),
                                    reinterpret_cast<sockaddr*>(&local), 0, 0, &first, clock);
        ++prof.pkts_rx;
        prof.bytes_rx += static_cast<std::uint64_t>(nbytes);
      }
      if (n < kRecvMmsg) {
        break;
      }
    }
  }
}

/// 按本地源端口找套接字；本地地址还没定（首条路径收到包前）时按对端端口找第一个。
/// 两种模式下各套接字的源端口都不同，单端口模式各路径对端端口相同。没有返回 -1。
int TunnelImpl::FindSock(const sockaddr_in* local, const sockaddr_in* peer) const {
  const bool known = local->sin_family == AF_INET && local->sin_port != 0;
  for (std::size_t i = 0; i < paths.size() && known; ++i) {
    if (paths[i].local.sin_port == local->sin_port) {
      return static_cast<int>(i);
    }
  }
  for (std::size_t i = 0; i < paths.size() && !known; ++i) {
    if (!paths[i].retiring && paths[i].peer.sin_port == peer->sin_port) {
      return static_cast<int>(i);
    }
  }
  return -1;
}

void TunnelImpl::SendPkt(const std::uint8_t* data, std::size_t n, const sockaddr_storage& to,
                         const sockaddr_storage& from) {
  const int k = FindSock(reinterpret_cast<const sockaddr_in*>(&from),
                         reinterpret_cast<const sockaddr_in*>(&to));
  if (k < 0) {
    return;
  }
  std::uint8_t wire[PICOQUIC_MAX_PACKET_SIZE + kObfsSalt];
  if (!cfg.obfs.empty()) {
    n = ObfsWrap(cfg.obfs, data, n, wire, sizeof(wire));
    data = wire;
    if (n == 0) {
      return;
    }
  }
  const int fd = paths[static_cast<std::size_t>(k)].fd;
  const ssize_t w = ::send(fd, data, n, MSG_DONTWAIT);
  ++prof.sys_tx;
  if (w > 0) {
    ++prof.pkts_tx;
    prof.bytes_tx += static_cast<std::uint64_t>(w);
  }
}

void TunnelImpl::Flush() {
  // 单包准备：不让 picoquic 在同一缓冲区里把 4 个包全打到同一条 path_x，保证逐包跨路径轮转。
  std::uint8_t buf[PICOQUIC_MAX_PACKET_SIZE];
  for (int k = 0; k < kSendBurst && quic != 0; ++k) {
    std::size_t len = 0;
    sockaddr_storage to;
    sockaddr_storage from;
    // picoquic 会写 from；未填时 ss_family=0，FindSock 按对端端口退回。
    from.ss_family = 0;
    int if_index = 0;
    picoquic_connection_id_t log_cid;
    picoquic_cnx_t* last = 0;
    Tick();
    const int prc = picoquic_prepare_next_packet_ex(quic, clock, buf, sizeof(buf), &len, &to,
                                                    &from, &if_index, &log_cid, &last, 0);
    if (prc != 0 || len == 0) {
      return;
    }
    SendPkt(buf, len, to, from);
  }
}

Tunnel::Tunnel(const TunnelCfg& cfg) : impl_(new TunnelImpl()) { impl_->cfg = cfg; }

Tunnel::~Tunnel() {
  TunnelImpl* t = impl_;
  for (std::map<std::uint16_t, Channel*>::iterator it = t->chans.begin(); it != t->chans.end();
       ++it) {
    it->second->t_ = 0;
    it->second->state_ = -1;
  }
  t->chans.clear();
  if (t->quic != 0) {
    t->Tick();
    picoquic_free(t->quic);
  }
  for (std::size_t i = 0; i < t->paths.size(); ++i) {
    if (t->paths[i].fd >= 0) {
      ::close(t->paths[i].fd);
    }
  }
  delete t;
}

bool Tunnel::Start() {
  TunnelImpl* t = impl_;
  if (t->state != kIdle || t->cfg.ports.empty() ||
      static_cast<int>(t->cfg.ports.size()) > kMaxPorts || t->cfg.paths < 0 ||
      t->cfg.paths > kMaxActive) {
    return false;
  }
  t->Tick();
  t->t_start = t->clock;
  if (!t->OpenPaths()) {
    t->Fail("socket");
    return false;
  }
  QuicOpt opt;
  opt.ca_file = t->cfg.ca_file;
  opt.insecure = t->cfg.insecure;
  // 路径号额度按上限给：换端口时旧路径还没删完新路径就要用新号。
  opt.paths = kMaxPaths;
  opt.clock = &t->clock;
  opt.cc = t->cfg.cc;
  opt.cb = TunnelCb;
  opt.cb_ctx = t;
  opt.wire_extra = t->cfg.obfs.empty() ? 0 : static_cast<int>(kObfsSalt);
  const char* alpn = AlpnOrDefault(t->cfg.alpn);
  opt.alpn = alpn;
  t->quic = NewQuic(opt);
  if (t->quic == 0) {
    t->Fail("quic ctx");
    return false;
  }
  t->cnx = picoquic_create_cnx(t->quic, picoquic_null_connection_id, picoquic_null_connection_id,
                               reinterpret_cast<sockaddr*>(&t->paths[0].peer), t->clock, 0,
                               t->cfg.sni.empty() ? 0 : t->cfg.sni.c_str(), alpn, 1);
  if (t->cnx == 0) {
    t->Fail("cnx");
    return false;
  }
  picoquic_set_callback(t->cnx, TunnelCb, t);
  if (picoquic_start_client_cnx(t->cnx) != 0) {
    t->cnx = 0;
    t->Fail("start");
    return false;
  }
  t->state = kHandshake;
  std::string auth(1, static_cast<char>(kVersion));
  auth += t->cfg.token;
  t->SendCtl(kCtlAuth, auth);
  t->Flush();
  return true;
}

Channel* Tunnel::Open(const std::string& upstream) {
  TunnelImpl* t = impl_;
  if (t->state == kDead || t->state == kIdle || upstream.empty() || upstream.size() > 255) {
    return 0;
  }
  for (int guard = 0; guard < 65536; ++guard) {
    const std::uint16_t id = t->next_chan++;
    if (id == 0 || t->chans.count(id) != 0) {
      continue;
    }
    Channel* c = new Channel(t, id, t->cfg.reorder_us);
    t->chans[id] = c;
    t->SendCtl(kCtlOpen, ChanBytes(id) + upstream);
    return c;
  }
  return 0;
}

void Tunnel::AppendPoll(std::vector<pollfd>* pfds) const {
  const TunnelImpl* t = impl_;
  if (t->state == kDead) {
    return;
  }
  for (std::size_t i = 0; i < t->paths.size(); ++i) {
    pollfd p;
    p.fd = t->paths[i].fd;
    p.events = POLLIN;
    p.revents = 0;
    pfds->push_back(p);
  }
}

void Tunnel::Drive(const std::vector<pollfd>* pfds, bool recv) {
  TunnelImpl* t = impl_;
  if (t->state == kDead || t->quic == 0) {
    return;
  }
  const std::uint64_t d0 = NowNs();
  ++t->prof.drives;
  t->DriveBody(pfds, recv);
  t->prof.drive_ns += NowNs() - d0;
}

void TunnelImpl::DriveBody(const std::vector<pollfd>* pfds, bool recv) {
  TunnelImpl* t = this;
  t->DriveEnter();
  if (recv) {
    const std::uint64_t t0 = NowNs();
    t->ReadAll(pfds);
    t->prof.rx_sys_ns += NowNs() - t0;
  }
  if (t->state == kReady) {
    t->gate.Run(t->cnx, t->clock);
  }
  if (t->state == kHandshake && t->clock > t->t_start + kHandshakeUs) {
    t->Fail("handshake timeout");
  } else if (t->state == kAuth && t->clock > t->t_ready + kAuthUs) {
    t->Fail("auth timeout");
  } else if (t->state == kReady && t->Stalled()) {
    t->Fail("stall");
  }
  const std::uint64_t r0 = NowNs();
  for (std::map<std::uint16_t, Channel*>::iterator it = t->chans.begin(); it != t->chans.end();
       ++it) {
    it->second->rx_order_.Expire(t->clock, it->second);
  }
  t->prof.reorder_ns += NowNs() - r0;
  if (t->state == kDead) {
    if (t->cnx != 0) {
      picoquic_close(t->cnx, 0);
      const std::uint64_t f0 = NowNs();
      t->Flush();
      t->prof.tx_quic_ns += NowNs() - f0;
      t->cnx = 0;
    }
    t->DriveLeave();
    return;
  }
  if (t->state == kReady) {
    t->Judge();
    t->ProbePaths();
  }
  t->Retire();
  const std::uint64_t f0 = NowNs();
  t->Flush();
  t->prof.tx_quic_ns += NowNs() - f0;
  t->DriveLeave();
}

int Tunnel::WaitMs() const {
  TunnelImpl* t = impl_;
  if (t->state == kDead || t->quic == 0) {
    return 1000;
  }
  const std::uint64_t wall = NowUs();
  const std::uint64_t now = wall > t->clock ? wall : t->clock;
  std::int64_t us = picoquic_get_next_wake_delay(t->quic, now, 1000000);
  for (std::map<std::uint16_t, Channel*>::const_iterator it = t->chans.begin();
       it != t->chans.end(); ++it) {
    const std::int64_t w = it->second->rx_order_.WaitUs(now);
    if (w >= 0 && w < us) {
      us = w;
    }
  }
  if (us <= 0) {
    return 0;
  }
  return static_cast<int>((us + 999) / 1000);
}

bool Tunnel::Ready() const { return impl_->state == kReady; }
bool Tunnel::Failed() const { return impl_->state == kDead; }
int Tunnel::ChannelCount() const { return static_cast<int>(impl_->chans.size()); }
int Tunnel::PrimaryFd() const { return impl_->paths.empty() ? -1 : impl_->paths[0].fd; }
const TunnelCfg& Tunnel::cfg() const { return impl_->cfg; }

void Tunnel::Snap(TunnelSnap* out) const {
  const TunnelImpl* t = impl_;
  static const char* const kNames[] = {"idle", "handshake", "auth", "ready", "down"};
  out->state = kNames[t->state];
  out->channels = static_cast<int>(t->chans.size());
  out->dg_tx = t->dg_out.sent();
  out->dg_rx = t->dg_rx;
  out->dg_drop = t->dg_drop + t->dg_out.dropped();
  out->reorder = t->ro_closed;
  out->prof = t->prof;
  for (std::map<std::uint16_t, Channel*>::const_iterator it = t->chans.begin();
       it != t->chans.end(); ++it) {
    const Reorder::Stats& s = it->second->rx_order_.stats();
    out->reorder.delivered += s.delivered;
    out->reorder.held += s.held;
    out->reorder.late += s.late;
    out->reorder.skipped += s.skipped;
    out->reorder.timeout += s.timeout;
    out->reorder.dup += s.dup;
  }
  out->swaps = t->swaps;
  out->pool = static_cast<int>(t->cfg.ports.size());
  out->cooling = 0;
  for (std::size_t k = 0; k < t->cool_until.size(); ++k) {
    out->cooling += t->clock < t->cool_until[k] ? 1 : 0;
  }
  out->rx_drop = t->rx_drop;
  out->paths.clear();
  for (std::size_t i = 0; i < t->paths.size(); ++i) {
    if (t->paths[i].retiring) {
      continue;
    }
    PathSnap ps;
    ps.port = ntohs(t->paths[i].peer.sin_port);
    ps.src = ntohs(t->paths[i].local.sin_port);
    ps.up = t->paths[i].up;
    ps.bad = t->paths[i].bad;
    ps.age_s = ps.up ? static_cast<std::uint32_t>((t->clock - t->paths[i].up_us) / 1000000) : 0;
    picoquic_path_quality_t q;
    if (t->cnx != 0 && ps.up &&
        picoquic_get_path_quality(t->cnx, t->paths[i].unique_id, &q) == 0) {
      ps.rtt_us = q.rtt;
      ps.cwnd = q.cwin;
      ps.bytes_sent = q.bytes_sent;
      ps.bytes_recv = q.bytes_received;
      ps.lost = q.lost;
      ps.pace = q.pacing_rate;
      ps.gated = t->gate.Gated(t->paths[i].unique_id);
    }
    out->paths.push_back(ps);
  }
}

TunnelSet::TunnelSet() {}

TunnelSet::~TunnelSet() { Clear(); }

Tunnel* TunnelSet::For(const TunnelCfg& cfg, const std::string& egress) {
  for (std::size_t i = 0; i < slots_.size(); ++i) {
    const Slot& sl = slots_[i];
    if (!sl.tun->Failed() && sl.egress == egress && SameTunnel(sl.tun->cfg(), cfg)) {
      return sl.tun;
    }
  }
  TunnelCfg tc = cfg;
  tc.egress = egress;
  Tunnel* tun = new (std::nothrow) Tunnel(tc);
  if (tun == 0 || !tun->Start()) {
    delete tun;
    return 0;
  }
  Slot sl;
  sl.tun = tun;
  sl.egress = egress;
  sl.idle_since = 0;
  slots_.push_back(sl);
  return tun;
}

void TunnelSet::Drive(const std::vector<pollfd>* pfds, bool recv) {
  for (std::size_t i = 0; i < slots_.size(); ++i) {
    slots_[i].tun->Drive(pfds, recv);
  }
}

void TunnelSet::AppendPoll(std::vector<pollfd>* pfds) const {
  for (std::size_t i = 0; i < slots_.size(); ++i) {
    slots_[i].tun->AppendPoll(pfds);
  }
}

int TunnelSet::WaitMs() const {
  int wait = -1;
  for (std::size_t i = 0; i < slots_.size(); ++i) {
    const int w = slots_[i].tun->WaitMs();
    if (w >= 0 && (wait < 0 || w < wait)) {
      wait = w;
    }
  }
  return wait;
}

void TunnelSet::Reap() {
  const std::uint64_t kIdleUs = 60000000;
  const std::uint64_t now = NowUs();
  for (std::size_t i = 0; i < slots_.size();) {
    Slot& sl = slots_[i];
    const bool empty = sl.tun->ChannelCount() == 0;
    if (!empty) {
      sl.idle_since = 0;
    } else if (sl.idle_since == 0) {
      sl.idle_since = now;
    }
    if (empty && (sl.tun->Failed() || now > sl.idle_since + kIdleUs)) {
      delete sl.tun;
      slots_.erase(slots_.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
}

void TunnelSet::Clear() {
  for (std::size_t i = 0; i < slots_.size(); ++i) {
    delete slots_[i].tun;
  }
  slots_.clear();
}

std::string TunnelJson(const Tunnel& t) {
  TunnelSnap snap;
  t.Snap(&snap);
  char buf[1024];
  std::snprintf(buf, sizeof(buf),
                "{\"state\":\"%s\",\"channels\":%d,\"dg_tx\":%llu,\"dg_rx\":%llu,"
                "\"dg_drop\":%llu,\"rx_drop\":%llu,\"pool\":%d,\"cooling\":%d,\"swaps\":%llu,"
                "\"reorder\":{\"held\":%llu,\"late\":%llu,"
                "\"skipped\":%llu,\"timeout\":%llu},\"paths\":[",
                snap.state, snap.channels, static_cast<unsigned long long>(snap.dg_tx),
                static_cast<unsigned long long>(snap.dg_rx),
                static_cast<unsigned long long>(snap.dg_drop),
                static_cast<unsigned long long>(snap.rx_drop), snap.pool, snap.cooling,
                static_cast<unsigned long long>(snap.swaps),
                static_cast<unsigned long long>(snap.reorder.held),
                static_cast<unsigned long long>(snap.reorder.late),
                static_cast<unsigned long long>(snap.reorder.skipped),
                static_cast<unsigned long long>(snap.reorder.timeout));
  std::string out(buf);
  for (std::size_t i = 0; i < snap.paths.size(); ++i) {
    const PathSnap& p = snap.paths[i];
    std::snprintf(buf, sizeof(buf),
                  "%s{\"port\":%u,\"src\":%u,\"up\":%s,\"rtt\":%llu,\"cwnd\":%llu,\"tx\":%llu,"
                  "\"rx\":%llu,\"lost\":%llu,\"pace\":%llu,\"gated\":%s,\"bad\":%d,"
                  "\"age\":%u}",
                  i == 0 ? "" : ",", static_cast<unsigned>(p.port), static_cast<unsigned>(p.src),
                  p.up ? "true" : "false",
                  static_cast<unsigned long long>(p.rtt_us), static_cast<unsigned long long>(p.cwnd),
                  static_cast<unsigned long long>(p.bytes_sent),
                  static_cast<unsigned long long>(p.bytes_recv),
                  static_cast<unsigned long long>(p.lost), static_cast<unsigned long long>(p.pace),
                  p.gated ? "true" : "false", p.bad, static_cast<unsigned>(p.age_s));
    out += buf;
  }
  const Prof& f = snap.prof;
  std::snprintf(buf, sizeof(buf),
                "],\"prof\":{\"drives\":%llu,\"drive_ms\":%llu,\"rx_sys_ms\":%llu,"
                "\"rx_quic_ms\":%llu,\"reorder_ms\":%llu,\"tx_quic_ms\":%llu,"
                "\"tx_sys_ms\":%llu,\"queue_ms\":%llu,\"pkts_rx\":%llu,\"pkts_tx\":%llu,"
                "\"bytes_rx\":%llu,\"bytes_tx\":%llu,\"sys_rx\":%llu,\"sys_tx\":%llu,"
                "\"bw_reject\":%llu,\"pace_clamp\":%llu}}",
                static_cast<unsigned long long>(f.drives),
                static_cast<unsigned long long>(f.drive_ns / 1000000),
                static_cast<unsigned long long>(f.rx_sys_ns / 1000000),
                static_cast<unsigned long long>(f.rx_quic_ns / 1000000),
                static_cast<unsigned long long>(f.reorder_ns / 1000000),
                static_cast<unsigned long long>(f.tx_quic_ns / 1000000),
                static_cast<unsigned long long>(f.tx_sys_ns / 1000000),
                static_cast<unsigned long long>(f.queue_ns / 1000000),
                static_cast<unsigned long long>(f.pkts_rx),
                static_cast<unsigned long long>(f.pkts_tx),
                static_cast<unsigned long long>(f.bytes_rx),
                static_cast<unsigned long long>(f.bytes_tx),
                static_cast<unsigned long long>(f.sys_rx),
                static_cast<unsigned long long>(f.sys_tx),
                static_cast<unsigned long long>(
                    __atomic_load_n(&pcli_bw_reject.count, __ATOMIC_RELAXED)),
                static_cast<unsigned long long>(
                    __atomic_load_n(&pcli_bw_reject.pacing_clamped, __ATOMIC_RELAXED)));
  out += buf;
  return out;
}

Channel::Channel(TunnelImpl* t, std::uint16_t id, std::uint32_t reorder_us)
    : t_(t), id_(id), state_(0), seq_tx_(0), rx_order_(reorder_us), rx_(kRxMax), pend_(kPendMax) {}

Channel::~Channel() {
  if (t_ != 0) {
    t_->Detach(this);
  }
}

bool Channel::Ready() const { return state_ == 1; }
bool Channel::Failed() const { return state_ < 0; }

int Channel::Send(const std::uint8_t* data, std::size_t n) {
  if (state_ < 0 || t_ == 0) {
    return -1;
  }
  if (n > kMaxInner) {
    ++t_->dg_drop;
    return 0;
  }
  if (state_ == 0) {
    return pend_.Push(data, n) ? 1 : 0;
  }
  if (!t_->Queue(id_, seq_tx_, data, n)) {
    return 0;
  }
  ++seq_tx_;
  return 1;
}

int Channel::Recv(std::uint8_t* data, std::size_t cap) {
  if (rx_.Empty()) {
    return state_ < 0 ? -1 : 0;
  }
  const std::size_t n = rx_.LenAt(0) < cap ? rx_.LenAt(0) : cap;
  if (n > 0) {
    std::memcpy(data, rx_.At(0), n);
  }
  rx_.Pop();
  return static_cast<int>(n);
}

bool Channel::RxPending() const { return !rx_.Empty(); }

void Channel::Deliver(const std::uint8_t* data, std::size_t n) {
  if (n == 0) {
    return;
  }
  if (!rx_.Push(data, n)) {
    if (t_ != 0) {
      ++t_->rx_drop;
    }
  }
}

}  // namespace mpq
}  // namespace pcli
