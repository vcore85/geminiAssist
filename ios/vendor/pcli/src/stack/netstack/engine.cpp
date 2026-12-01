#include "pcli/stack/v6_edge.hpp"
#include "pcli/stack/netstack/engine.hpp"

#include "pcli/stack/api_hub.hpp"
#include "pcli/stack/dns_inbound.hpp"
#include "pcli/stack/egress.hpp"
#include "pcli/stack/icmp_direct.hpp"
#include "pcli/stack/netstack/cong.hpp"
#include "pcli/stack/netstack/host.hpp"
#include "pcli/stack/netstack/wire.hpp"
#include "pool.hpp"
#include "pcli/stack/stop.hpp"
#include "pcli/stack/udp_direct.hpp"
#include "pcli/stack/urltest.hpp"
#include "pcli/stack/wire.hpp"
#include "pcli/stack/debug_hub.hpp"
#include "pcli/stack/mem_tune.hpp"
#include "pcli/stack/check_hub.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/wg_hub.hpp"
#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#include "pcli/route/table.hpp"
#include "pcli/log.hpp"
#include <sstream>

#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <iostream>
#include <vector>

namespace pcli {
namespace stack {
namespace netstack {
namespace {

void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

bool Again(const std::error_code& ec) {
  return ec.value() == EAGAIN || ec.value() == EWOULDBLOCK;
}

std::uint64_t g_tun_read_eagain = 0;
std::uint64_t g_tun_write_eagain = 0;
std::uint64_t g_tun_rx_pkts = 0;
std::uint64_t g_tun_empty_polin = 0;

/// TUN poll 报 POLLIN 但 read 立刻 EAGAIN：level-trigger 会空转一核。
/// 退避 5ms，真实包下一轮还能读到。
const int kTunSpuriousMs = 5;
/// hy2/tcp 快照扫 PCB 和组 JSON，热路径最多 10Hz。
const std::uint64_t kDbgSnapUs = 100000;

void NapMs(int ms) {
  if (ms <= 0) {
    return;
  }
  timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = static_cast<long>(ms % 1000) * 1000000L;
  ::nanosleep(&ts, 0);
}

std::uint64_t MonoUs() {
  timespec ts;
  ts.tv_sec = 0;
  ts.tv_nsec = 0;
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec) / 1000ull;
}

int MssFromMtu(int mtu) {
  if (mtu == 0) {
    mtu = 1500;
  }
  if (mtu < 576) {
    mtu = 576;
  }
  int mss = mtu - 40;
  if (mss < 536) {
    mss = 536;
  }
  return mss;
}

int CongOf(const route::Table* rules) {
  if (rules == 0) {
    return kCongCubic;
  }
  const std::string& name = rules->TcpCongestion();
  if (name == "reno") {
    return kCongReno;
  }
  if (name == "bbr") {
    return kCongBbr;
  }
  return kCongCubic;
}

const char* TxName(int cong) {
  if (cong == kCongReno) {
    return "reno";
  }
  if (cong == kCongBbr) {
    return "bbr";
  }
  return "cubic";
}

struct Tune {
  int mss;
  int mtu;
  std::uint32_t pool_bytes;
  std::uint32_t conn_bytes;
  bool busy_rwnd;
  Tune() : mss(1460), mtu(1500), pool_bytes(0), conn_bytes(0), busy_rwnd(false) {}
};

void PutSize(std::ostream& out, std::uint32_t n) {
  char text[16];
  FormatByteSize(n, text, sizeof(text));
  out << text;
}

void LogStart(const tun::Device& device, const route::Table* rules, const Tune& tune) {
  const char* cfg = "cubic";
  if (rules != 0 && !rules->TcpCongestion().empty()) {
    cfg = rules->TcpCongestion().c_str();
  }
  const bool off = device.Offload();
  const int cong = CongOf(rules);
  std::ostringstream ss;
  ss << "netstack on " << device.Name() << " offload=" << (off ? "on" : "off")
     << " mtu=" << tune.mtu << " gso_max=" << (off ? kGsoMaxBytes : 0)
     << " gso_segs=" << (off ? kGsoMaxSegs : 0) << " cong=" << cfg << " tx=" << TxName(cong)
     << " pool=";
  PutSize(ss, tune.pool_bytes);
  ss << " conn=";
  PutSize(ss, tune.conn_bytes);
  ss << " busy_rwnd=" << (tune.busy_rwnd ? "on" : "off")
     << " workers=" << (rules != 0 ? rules->Workers() : 1);
  PCLI_LOG_INFO << ss.str();
}

struct FlushOut {
  bool ok;
  bool blocked;
  FlushOut() : ok(true), blocked(false) {}
};

int TunTxSink(void* ctx, const tun::TcpVecReq& req) {
  tun::Device* device = static_cast<tun::Device*>(ctx);
  if (device == 0) {
    return -1;
  }
  const Result<std::size_t> wrote = device->WriteTcpVec(req);
  if (wrote.Ok() && wrote.Value() == req.total_len) {
    return 1;
  }
  if (!wrote.Ok() && Again(wrote.Error())) {
    ++g_tun_write_eagain;
    return 0;
  }
  return -1;
}

FlushOut FlushDev(Host* host, tun::Device* device) {
  FlushOut out;
  if (host->TxFailed()) {
    out.ok = false;
    return out;
  }
  const std::uint8_t* data = 0;
  std::size_t n = 0;
  while (host->Front(&data, &n)) {
    const std::uint16_t gso = host->FrontGso();
    const bool partial = host->FrontPartialCsum();
    const Result<std::size_t> wrote =
        (gso == 0 && !partial) ? device->Write(data, n)
                               : device->WriteTcpOffload(data, n, gso, partial);
    if (!wrote.Ok()) {
      if (Again(wrote.Error())) {
        ++g_tun_write_eagain;
        out.blocked = true;
        return out;
      }
      out.ok = false;
      return out;
    }
    if (wrote.Value() != n) {
      out.blocked = true;
      return out;
    }
    host->PopFront();
  }
  host->ResetTxBlocked();
  return out;
}

struct DevBuf {
  unsigned char* data;
  std::size_t cap;
};

struct Ingress {
  Host* host;
  tun::Device* device;
  UdpDirect* udp;
  IcmpDirect* icmp;
  WgHub* wg;
};

void OnPacket(const Ingress& in, std::uint8_t* data, std::size_t n, bool csum_valid) {
  if (in.wg != 0 && in.wg->Divert(data, n)) {
    return;
  }
  ParsedTcp parsed;
  if (ParseTcp(data, n, &parsed, csum_valid)) {
    in.host->InputParsed(parsed);
    return;
  }
  if (in.icmp != 0 && in.icmp->OnFrame(in.device, data, n)) {
    return;
  }
  if (in.udp != 0) {
    in.udp->OnFrame(in.device, data, n);
  }
}

/// 排空 TUN（每批上限 64 包避免单向上行饿死下行）。返回读到的包数；设备错误为 -1。
int DrainDev(const Ingress& in, const DevBuf& buf, bool* more) {
  if (more != 0) {
    *more = false;
  }
  unsigned char* buffer = buf.data;
  const std::size_t cap = buf.cap;
  int pkts = 0;
  in.host->BeginBatch();
  while (pkts < 64) {
    bool csum_valid = false;
    const Result<std::size_t> n = in.device->ReadPacket(buffer, cap, &csum_valid);
    if (!n.Ok()) {
      if (Again(n.Error())) {
        ++g_tun_read_eagain;
        in.host->EndBatch();
        return pkts;
      }
      in.host->EndBatch();
      return -1;
    }
    if (n.Value() == 0) {
      in.host->EndBatch();
      return -1;
    }
    OnPacket(in, buffer, n.Value(), csum_valid);
    ++pkts;
    ++g_tun_rx_pkts;
  }
  in.host->EndBatch();
  if (more != 0) {
    *more = true;
  }
  return pkts;
}

Tune OpenTune(tun::Device* device, const route::Table* rules) {
  Tune tune;
  const int cfg = rules != 0 ? rules->InboundMtu() : 0;
  if (device->Offload()) {
    if (cfg == 0) {
      tune.mtu = device->SetMtu(65535) ? 65535 : 1500;
    } else {
      tune.mtu = cfg;
      device->SetMtu(cfg);
    }
  } else {
    tune.mtu = cfg == 0 ? 1500 : cfg;
  }
  tune.mss = MssFromMtu(tune.mtu);
  return tune;
}

/// poll 前武装 eventfd。只在真正要睡时 Arm，避免 level-trigger 未排空空转。
/// 顺带把 WaitMs 拆解写进 DebugHub（热路径仅几次整数赋值）。
int ArmedWait(Host* host, Wire* wire) {
  DebugHub& dbg = DebugHub::Instance();
  if (host == 0) {
    dbg.NoteWaitBreak(-1, -1, -1, 1000, "default");
    return 1000;
  }
  if (wire == 0 || !wire->Running()) {
    const int w = host->WaitMs();
    dbg.NoteWaitBreak(w, -1, -1, w, "netstack");
    return w;
  }
  // poll 返回后若 wake_fd 就绪已排空；未决定睡眠前不要 Arm。
  const int net = host->WaitMs();
  int hy = -1;
  int ww = -1;
  wire->FillWaitBreak(&hy, &ww);
  if (net == 0) {
    dbg.NoteWaitBreak(net, hy, ww, 0, "netstack");
    return 0;
  }
  // Arm 前已置位的 kick（线线程在 Disarm 期间 KickStack 只记 flag）。
  if (wire->TakeStackKick()) {
    dbg.NoteWaitBreak(net, hy, ww, 0, "kick");
    return 0;
  }
  wire->Arm();
  // Arm 之后并发 KickStack 会 poke；ConsumeWake 取 flag 并排空 eventfd。
  if (wire->ConsumeWake()) {
    wire->Disarm();
    dbg.NoteWaitBreak(net, hy, ww, 0, "kick");
    return 0;
  }
  dbg.NoteWaitBreak(net, hy, ww, net, "netstack");
  return net;
}

/// workers>=2 才启动（workers-1 个线线程）。失败时调用方退出，Wire 析构会收掉没跑起来的 fd。
bool OpenWorkers(Wire* wire, tun::Device* device, const HostOpt& opt) {
  if (wire == 0 || device == 0 || opt.rules == 0 || opt.rules->Workers() < 2) {
    return true;
  }
  WireOpt wopt;
  wopt.rules = opt.rules;
  wopt.device = device;
  wopt.egress = opt.egress;
  wopt.max_udp = opt.rules->MaxUdp();
  const int idle = opt.rules->UdpTimeoutSec() * 1000;
  wopt.idle_ms = idle > 0 ? idle : 15000;
  wopt.lanes = opt.rules->Workers() - 1;
  if (!wire->Start(wopt)) {
    PCLI_LOG_ERROR << "wire thread failed";
    return false;
  }
  return true;
}

}  // namespace

int Run(tun::Device* device, const std::string& config_path, const RunOpt& run) {
  if (device == 0 || !device->IsOpen()) {
    return 1;
  }
  route::Table table;
  route::Table* rules = 0;
  if (!config_path.empty()) {
    if (!table.LoadFile(config_path) || !table.PrepareChains()) {
      return 1;
    }
    rules = &table;
  }
  // IPv6 二期：dns.ipv6 + fake_ip 时在 TUN 边缘做 v6↔v4；默认关，什么都不分配。
  V6EdgeGuard v6_edge(device, rules);
  Host host;
  HostOpt opt;
  opt.max_conn = rules != 0 ? rules->MaxConn() : 512;
  std::uint32_t pool_bytes = run.pool_bytes;
  std::uint32_t conn_bytes = run.conn_bytes;
  if (pool_bytes == 0 && rules != 0) {
    pool_bytes = rules->NetstackPool();
  }
  if (conn_bytes == 0 && rules != 0) {
    conn_bytes = rules->NetstackConn();
  }
  PoolBudget budget;
  if (!FitBudget(pool_bytes, conn_bytes, &budget)) {
    PCLI_LOG_ERROR << BudgetRangeText();
    return 1;
  }
  const Tune opened = OpenTune(device, rules);
  Tune tune = opened;
  tune.pool_bytes = budget.pool_bytes;
  tune.conn_bytes = budget.conn_bytes;
  bool busy = false;
  if (run.busy_rwnd >= 0) {
    busy = run.busy_rwnd != 0;
  } else if (rules != 0) {
    busy = rules->NetstackBusyRwnd();
  }
  tune.busy_rwnd = busy;
  opt.pool_bytes = budget.pool_bytes;
  opt.conn_bytes = budget.conn_bytes;
  opt.busy_rwnd = busy;
  opt.mss = tune.mss;
  opt.cong = CongOf(rules);
  opt.gso = device->Offload();
  opt.rules = rules;
  opt.egress = FindEgress(device->Name());
  if (!host.Open(opt)) {
    PCLI_LOG_ERROR << "netstack pool open failed";
    return 1;
  }
  host.SetTxSink(TunTxSink, device, device->Offload());
  UdpDirect udp;
  IcmpDirect icmp;
  host.AttachUdp(&udp);
  udp.SetEgress(opt.egress);
  udp.SetRoute(rules);
  udp.SetMaxFlows(rules != 0 ? rules->MaxUdp() : 512);
  if (rules != 0) {
    udp.SetIdleMs(rules->UdpTimeoutSec() * 1000);
  }
  icmp.SetEgress(opt.egress);
  icmp.SetRoute(rules);
  icmp.SetMaxEcho(rules != 0 ? rules->MaxUdp() : 512);
  RelaxRpFilter(opt.egress);
  WgHub wg;
  {
    WgHubOpt wo;
    wo.device = device;
    wo.egress = opt.egress;
    if (!wg.Open(rules, wo)) {
      PCLI_LOG_ERROR << "wireguard open failed";
      return 1;
    }
  }
  if (rules != 0) {
    StartUrltestProbes(rules);
  }
  DnsInbound dns_in;
  if (rules != 0) {
    dns_in.SetMaxPending(rules->MaxUdp());
    if (!dns_in.Open(*rules)) {
      PCLI_LOG_ERROR << "dns-in open failed";
      return 1;
    }
  }
  DnsInbound::SetCurrent(&dns_in);
  Wire split;
  if (!OpenWorkers(&split, device, opt)) {
    return 1;
  }
  if (split.Running()) {
    host.UseWire(&split);
    udp.SetWire(&split);
    dns_in.SetWire(&split);
  }
  SetNonBlock(device->NativeFd());
  EgressWatch watch;
  watch.Open(device->Name());
  std::cout.setf(std::ios::unitbuf);
  LogStart(*device, rules, tune);
  if (opt.egress.empty()) {
    PCLI_LOG_ERROR << "no egress iface; host route via tun will blackhole";
  }
  DebugHub& dbg = DebugHub::Instance();
  dbg.SetStackMeta("netstack", rules != 0 ? rules->Workers() : 1);
  if (rules != 0 && !rules->DebugListen().empty()) {
    if (!dbg.Start(rules->DebugListen())) {
      return 1;
    }
  }
  CheckHub& chk = CheckHub::Instance();
  if (rules != 0) {
    if (!chk.Start(rules)) {
      return 1;
    }
  }
  host.BindCheckHub(opt.egress);
  // workers=2 时 mixed 入站跑在线线程（Wire 自己开），栈线程不开。
  MixedInbound mixed;
  if (!split.Running()) {
    if (!mixed.Open(rules)) {
      return 1;
    }
    host.BindMixed(&mixed);
  }
  ApiHub& api = ApiHub::Instance();
  {
    ApiStackInfo info;
    info.stack = "netstack";
    info.tun = device->Name();
    info.workers = rules != 0 ? rules->Workers() : 1;
    info.mixed_port = rules != 0 ? rules->MixedListenPort() : 0;
    info.mixed_host = rules != 0 ? rules->MixedListenHost() : std::string();
    info.dns = &dns_in;
    api.Start(rules, info);
  }
  std::uint64_t hy2_wait0_hits = 0;
  std::uint64_t last_dbg_us = 0;
  unsigned char buffer[65536 + 64];
  Ingress ingress;
  ingress.host = &host;
  ingress.device = device;
  ingress.udp = &udp;
  ingress.icmp = &icmp;
  ingress.wg = wg.Active() ? &wg : 0;
  std::vector<pollfd> pfds;
  pfds.reserve(64);
  host.SetNowUs(MonoUs());
  host.Tick();
  FlushOut flushed = FlushDev(&host, device);
  if (!flushed.ok) {
    return 1;
  }
  while (true) {
    pfds.clear();
    pollfd tun;
    std::memset(&tun, 0, sizeof(tun));
    tun.fd = device->NativeFd();
    tun.events = POLLIN;
    const std::uint8_t* pending = 0;
    std::size_t pending_n = 0;
    const bool tun_pending = host.Front(&pending, &pending_n);
    // TUN 刚 EAGAIN 时 POLLOUT 常仍为真（level-trigger），再挂 POLLOUT 会短唤醒空转。
    // 有 pending 但不挂 POLLOUT 时把 wait 压到 1ms 重试写。
    if (tun_pending && !flushed.blocked) {
      tun.events = static_cast<short>(tun.events | POLLOUT);
    }
    pfds.push_back(tun);
    DebugHub::ShortWakeIds sw;
    sw.tun_fd = tun.fd;
    const std::size_t base = pfds.size();
    host.Collect(&pfds);
    const std::size_t host_n = pfds.size() - base;
    sw.host_begin = base;
    sw.host_end = pfds.size();
    sw.udp_begin = pfds.size();
    udp.AppendPoll(&pfds);
    sw.udp_end = pfds.size();
    icmp.AppendPoll(&pfds);
    sw.icmp_fd = icmp.Fd();
    sw.dns_begin = pfds.size();
    if (rules != 0) {
      dns_in.FillPoll(&pfds);
      sw.dns_fd = dns_in.Fd();
    }
    sw.dns_end = pfds.size();
    const int wake_fd = split.Running() ? split.StackFd() : -1;
    sw.wake_fd = wake_fd;
    int wake_idx = -1;
    if (wake_fd >= 0) {
      pollfd wake;
      std::memset(&wake, 0, sizeof(wake));
      wake.fd = wake_fd;
      wake.events = POLLIN;
      wake_idx = static_cast<int>(pfds.size());
      pfds.push_back(wake);
    }
    sw.watch_fd = watch.Fd();
    AppendWatch(watch, &pfds);
    sw.dbg_fd = dbg.ListenFd();
    dbg.FillPoll(&pfds);
    chk.FillPoll(&pfds);
    mixed.FillPoll(&pfds);
    wg.FillPoll(&pfds);
    api.FillPoll(&pfds);
    int wait_ms = ArmedWait(&host, &split);
    api.ClampWait(&wait_ms);
    {
      const int dw = dns_in.WaitMs();
      if (dw >= 0 && (wait_ms < 0 || dw < wait_ms)) {
        wait_ms = dw;
      }
    }
    if (mixed.WaitMs() == 0) {
      wait_ms = 0;
    }
    if (wg.Active() && wg.WaitMs() < wait_ms) {
      wait_ms = wg.WaitMs();
    }
    if (tun_pending && flushed.blocked && wait_ms > 1) {
      wait_ms = 1;
    }
    {
      static int zero_wait_streak = 0;
      if (wait_ms == 0) {
        if (++zero_wait_streak == 10000) {
          PCLI_LOG_WARN << "netstack warn: poll wait_ms=0 hot path live=" << host.Live();
        }
      } else {
        zero_wait_streak = 0;
      }
    }
    const std::uint64_t poll_t0 = MonoUs();
    const int pr =
        ::poll(&pfds[0], static_cast<nfds_t>(pfds.size()), wait_ms);
    // 先存 errno：后面的 rule_set 重载会做文件 I/O、写日志，把 EINTR 冲掉，
    // 收到 SIGHUP 就被当成 poll 失败退出（面板「更新 GEO」/ update_resources.sh 会触发）。
    const int poll_errno = pr < 0 ? errno : 0;
    const std::uint64_t poll_t1 = MonoUs();
    const int slept_ms = static_cast<int>((poll_t1 - poll_t0) / 1000ull);
    dbg.NotePoll(wait_ms, static_cast<int>(pfds.size()), pr);
    dbg.NotePollSleep(slept_ms);
    if (wait_ms > 0 && pr > 0) {
      dbg.NoteShortWakeFds(pfds, sw);
    }
    if (split.Running()) {
      split.Disarm();
      if (wake_idx >= 0 && (pfds[static_cast<std::size_t>(wake_idx)].revents & POLLIN) != 0) {
        split.DrainStack();
      }
    }
    if (StopRequested()) {
      dbg.Stop();
      return 0;
    }
    if (ConsumeReload()) {
      if (rules != 0) {
        rules->StartHotReload(true);  // SIGHUP（LuCI）：配置为准
      }
    }
    if (pr < 0) {
      if (poll_errno == EINTR) {
        continue;
      }
      dbg.Stop();
      return 1;
    }
    host.SetNowUs(poll_t1);
    bool tun_spurious = false;
    bool tun_more = false;
    if ((pfds[0].revents & POLLIN) != 0) {
      DevBuf buf;
      buf.data = buffer;
      buf.cap = sizeof(buffer);
      const int pkts = DrainDev(ingress, buf, &tun_more);
      if (pkts < 0) {
        dbg.Stop();
        return 0;
      }
      if (pkts == 0) {
        ++g_tun_empty_polin;
        tun_spurious = true;
      }
    }
    (void)tun_more;
    dbg.SetTun(g_tun_read_eagain, g_tun_write_eagain);
    dbg.SetTunRx(g_tun_rx_pkts, g_tun_empty_polin);
    dbg.Drive(pfds);
    api.Drive(pfds);
    MemTrimTick();
    chk.Drive(pfds);
    if (split.Running() && chk.WantsTick()) {
      split.KickWire();
    }
    {
      const std::uint64_t snap_us = MonoUs();
      if (last_dbg_us == 0 || snap_us - last_dbg_us >= kDbgSnapUs) {
      last_dbg_us = snap_us;
      const int live = host.Live();
      int est = 0;
      int tw = 0;
      int closing = 0;
      int other = 0;
      host.FillTcpBuckets(&est, &tw, &closing, &other);
      Host::TcpSnap snap;
      host.FillTcpSnap(&snap);
      dbg.SetTcp(live, est, other, snap.bytes_up, snap.bytes_down);
      dbg.SetTcpBuckets(est, tw, closing, other);
      DebugHub::TcpWinView win;
      win.rwnd = snap.rwnd;
      win.snd_wnd = snap.snd_wnd;
      win.cwnd = snap.cwnd;
      win.inflight = snap.inflight;
      win.unsent = snap.unsent;
      win.hold = snap.hold;
      win.srtt_us = snap.srtt_us;
      win.rttvar_us = snap.rttvar_us;
      win.retrans = snap.retrans;
      win.sample_up = snap.sample_up;
      win.sample_down = snap.sample_down;
      win.sample_n = snap.sample_n;
      dbg.SetTcpWin(win);
      Host::PoolSnap ps;
      host.FillPoolSnap(&ps);
      DebugHub::TcpPoolView pv;
      pv.pool_kb = ps.pool_kb;
      pv.free_kb = ps.free_kb;
      pv.reserve_kb = ps.reserve_kb;
      pv.buf_kb = ps.buf_kb;
      pv.hold_kb = ps.hold_kb;
      pv.spare_kb = ps.spare_kb;
      pv.ooo_kb = ps.ooo_kb;
      dbg.SetTcpPool(pv);
      std::uint64_t udp_up = 0;
      std::uint64_t udp_down = 0;
      udp.FillBytes(&udp_up, &udp_down);
      dbg.SetUdp(udp.FlowCount(), udp_up, udp_down);
      dbg.SetWg(wg.StatsJson());
      if (split.Running()) {
        dbg.SetUdpExtra(split.TunnelSessions(), split.TunnelIdleMs(),
                        split.TunnelLastReapAgeMs());
        dbg.SetWire(true, split.QueueDepth(), split.DriveCount());
        dbg.SetWireExtra(split.SlotCount(), split.KickStackCount());
#if defined(PCLI_HAS_HYSTERIA2)
        hy2::StreamStats st;
        split.FillHy2Stats(&st);
        dbg.SetHy2(split.Hy2Sessions(), st.live, split.Hy2RxPending(),
                   split.Hy2DriveCount(), hy2_wait0_hits);
        dbg.SetHy2Stats(st.live, st.orphan, st.failed, st.held, st.fin_local,
                        st.fin_peer, st.open, st.udp, st.app_unsent);
        dbg.SetHy2Buf(st.rx_live, st.rx_cap, st.tx_live);
        hy2::ConnSnap cs;
        split.FillHy2ConnSnap(&cs);
        DebugHub::Hy2ConnView hv;
        hv.bytes_up = cs.bytes_up;
        hv.bytes_down = cs.bytes_down;
        hv.rtt_us = cs.rtt_us;
        hv.rttvar_us = cs.rttvar_us;
        hv.min_rtt_us = cs.min_rtt_us;
        hv.cwnd = cs.cwnd;
        hv.bytes_in_flight = cs.bytes_in_flight;
        hv.loss_pkts = cs.loss_pkts;
        hv.max_data_left = cs.max_data_left;
        hv.stream_credit_min = cs.stream_credit_min;
        hv.credit_min_stream.id = cs.credit_min_stream.id;
        hv.credit_min_stream.credit = cs.credit_min_stream.credit;
        hv.credit_min_stream.bytes_up = cs.credit_min_stream.bytes_up;
        hv.credit_min_stream.bytes_down = cs.credit_min_stream.bytes_down;
        hv.credit_min_stream.blocked = cs.credit_min_stream.blocked;
        hv.credit_min_stream.fin_local = cs.credit_min_stream.fin_local;
        hv.credit_min_stream.fin_peer = cs.credit_min_stream.fin_peer;
        hv.busy_down_stream.id = cs.busy_down_stream.id;
        hv.busy_down_stream.credit = cs.busy_down_stream.credit;
        hv.busy_down_stream.bytes_up = cs.busy_down_stream.bytes_up;
        hv.busy_down_stream.bytes_down = cs.busy_down_stream.bytes_down;
        hv.busy_down_stream.blocked = cs.busy_down_stream.blocked;
        hv.busy_down_stream.fin_local = cs.busy_down_stream.fin_local;
        hv.busy_down_stream.fin_peer = cs.busy_down_stream.fin_peer;
        hv.credit_zero = cs.credit_zero;
        hv.max_stream_data_n = cs.max_stream_data_n;
        hv.max_stream_data_age_ms = cs.max_stream_data_age_ms;
        hv.tx_blocked = cs.tx_blocked;
        hv.pace_wait = cs.pace_wait;
        hv.crypto_wait = cs.crypto_wait;
        hv.dg_tx = cs.dg_tx;
        hv.dg_drop = cs.dg_drop;
        hv.dg_lost = cs.dg_lost;
        hv.dg_rx = cs.dg_rx;
        hv.dg_rx_drop = cs.dg_rx_drop;
        hv.dg_tx_frag = cs.dg_tx_frag;
        hv.dg_rx_frag = cs.dg_rx_frag;
        dbg.SetHy2Conn(hv);
        dbg.SetHy2ConnsJson(split.Hy2ConnsJson());
#if defined(PCLI_HAS_TUIC)
        dbg.SetTuicConnsJson(split.TuicConnsJson());
#endif
#endif
#if defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
        if (dbg.Hy2mSnapshotDue()) {
#if defined(PCLI_HAS_HY2MESH)
          dbg.SetHy2mJson(split.Hy2mSessionsJson());
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
          dbg.SetHy2mlJson(split.Hy2mlSessionsJson());
#endif
#if defined(PCLI_HAS_TCPMESH)
          dbg.SetTcpMeshJson(split.TcpMeshSessionsJson());
#endif
        }
#endif
      } else {
        dbg.SetUdpExtra(0, 0, -1);
        dbg.SetWire(false, 0, 0);
        dbg.SetWireExtra(0, 0);
#if defined(PCLI_HAS_HYSTERIA2)
        hy2::StreamStats st;
        host.FillHy2Stats(&st);
        dbg.SetHy2(host.Hy2Sessions(), st.live, host.Hy2RxPending(),
                   host.Hy2DriveCount(), hy2_wait0_hits);
        dbg.SetHy2Stats(st.live, st.orphan, st.failed, st.held, st.fin_local,
                        st.fin_peer, st.open, st.udp, st.app_unsent);
        dbg.SetHy2Buf(st.rx_live, st.rx_cap, st.tx_live);
        hy2::ConnSnap cs;
        host.FillHy2ConnSnap(&cs);
        DebugHub::Hy2ConnView hv;
        hv.bytes_up = cs.bytes_up;
        hv.bytes_down = cs.bytes_down;
        hv.rtt_us = cs.rtt_us;
        hv.rttvar_us = cs.rttvar_us;
        hv.min_rtt_us = cs.min_rtt_us;
        hv.cwnd = cs.cwnd;
        hv.bytes_in_flight = cs.bytes_in_flight;
        hv.loss_pkts = cs.loss_pkts;
        hv.max_data_left = cs.max_data_left;
        hv.stream_credit_min = cs.stream_credit_min;
        hv.credit_min_stream.id = cs.credit_min_stream.id;
        hv.credit_min_stream.credit = cs.credit_min_stream.credit;
        hv.credit_min_stream.bytes_up = cs.credit_min_stream.bytes_up;
        hv.credit_min_stream.bytes_down = cs.credit_min_stream.bytes_down;
        hv.credit_min_stream.blocked = cs.credit_min_stream.blocked;
        hv.credit_min_stream.fin_local = cs.credit_min_stream.fin_local;
        hv.credit_min_stream.fin_peer = cs.credit_min_stream.fin_peer;
        hv.busy_down_stream.id = cs.busy_down_stream.id;
        hv.busy_down_stream.credit = cs.busy_down_stream.credit;
        hv.busy_down_stream.bytes_up = cs.busy_down_stream.bytes_up;
        hv.busy_down_stream.bytes_down = cs.busy_down_stream.bytes_down;
        hv.busy_down_stream.blocked = cs.busy_down_stream.blocked;
        hv.busy_down_stream.fin_local = cs.busy_down_stream.fin_local;
        hv.busy_down_stream.fin_peer = cs.busy_down_stream.fin_peer;
        hv.credit_zero = cs.credit_zero;
        hv.max_stream_data_n = cs.max_stream_data_n;
        hv.max_stream_data_age_ms = cs.max_stream_data_age_ms;
        hv.tx_blocked = cs.tx_blocked;
        hv.pace_wait = cs.pace_wait;
        hv.crypto_wait = cs.crypto_wait;
        hv.dg_tx = cs.dg_tx;
        hv.dg_drop = cs.dg_drop;
        hv.dg_lost = cs.dg_lost;
        hv.dg_rx = cs.dg_rx;
        hv.dg_rx_drop = cs.dg_rx_drop;
        hv.dg_tx_frag = cs.dg_tx_frag;
        hv.dg_rx_frag = cs.dg_rx_frag;
        dbg.SetHy2Conn(hv);
        dbg.SetHy2ConnsJson(host.Hy2ConnsJson());
#if defined(PCLI_HAS_TUIC)
        dbg.SetTuicConnsJson(host.TuicConnsJson());
#endif
#endif
#if defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
        if (dbg.Hy2mSnapshotDue()) {
#if defined(PCLI_HAS_HY2MESH)
          dbg.SetHy2mJson(host.Hy2mSessionsJson());
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
          dbg.SetHy2mlJson(host.Hy2mlSessionsJson());
#endif
#if defined(PCLI_HAS_TCPMESH)
          dbg.SetTcpMeshJson(host.TcpMeshSessionsJson());
#endif
        }
#endif
      }
      }
    }
    if (watch.Poll(&pfds)) {
      if (!split.Running()) {
        LogEgressChange(watch);
      }
      opt.egress = watch.Iface();
      RelaxRpFilter(opt.egress);
      udp.SetEgress(opt.egress);
      udp.DropAll();
      icmp.SetEgress(opt.egress);
      icmp.DropAll();
      mixed.DropNonQuic();
      host.ApplyEgress(opt.egress, watch.LocalBe());
      mixed.SetEgress(opt.egress);
      wg.SetEgress(opt.egress);
    }
    host.SetNowUs(MonoUs());
    udp.Reap();
    icmp.Reap();
    if (host_n > 0) {
      host.Drive(&pfds[base], host_n);
    } else {
      host.Drive(0, 0);
    }
    host.TickCheckHub();
    mixed.Dispatch(pfds);
    udp.Dispatch(device, pfds);
    icmp.Dispatch(device, pfds);
    wg.Dispatch(pfds);
    if (rules != 0) {
      dns_in.Dispatch(rules, pfds);
    }
    flushed = FlushDev(&host, device);
    if (!flushed.ok) {
      return 1;
    }
    if (tun_spurious && wait_ms > 0) {
      int nap = wait_ms;
      if (nap > kTunSpuriousMs) {
        nap = kTunSpuriousMs;
      }
      NapMs(nap);
    }
  }
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
