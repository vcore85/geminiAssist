#include "internal.hpp"
#include "pcli/stack/netstack/seq.hpp"

#include "pcli/stack/udp_direct.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/hot_converge.hpp"
#include "pcli/stack/urltest.hpp"
#if !defined(_WIN32)
#include "pcli/stack/wire.hpp"
#include "pcli/stack/check_hub.hpp"
#endif

#include <cstring>
#include <new>

namespace pcli {
namespace stack {
namespace netstack {
namespace {

int ClampMss(int mss) {
  if (mss <= 0) {
    mss = 1460;
  }
  if (mss < 536) {
    mss = 536;
  }
  if (mss > 65495) {
    mss = 65495;
  }
  return mss;
}

int ClampCap(int cap) {
  if (cap <= 0) {
    cap = 512;
  }
  if (cap > 65535) {
    cap = 65535;
  }
  return cap;
}

}  // namespace

HostOpt::HostOpt()
    : max_conn(512),
      mss(1460),
      test_app(false),
      cong(kCongCubic),
      gso(false),
      rules(0),
      pool_bytes(0),
      conn_bytes(0),
      busy_rwnd(false) {}

FlowKey::FlowKey() : client_be(0), client_port(0), dest_be(0), dest_port(0) {}

ByteSpan::ByteSpan() : data(0), len(0) {}

ConstBytes::ConstBytes() : data(0), len(0) {}

Host::Host() : impl_(0) {}

Host::~Host() { delete impl_; }

bool Host::Open(const HostOpt& opt) {
  delete impl_;
  impl_ = 0;
  Impl* made = new (std::nothrow) Impl();
  if (made == 0 || !made->pool.Open(opt.pool_bytes, opt.conn_bytes)) {
    delete made;
    return false;
  }
  const int cap = ClampCap(opt.max_conn);
  made->pcb = new (std::nothrow) detail::Pcb[static_cast<std::size_t>(cap)];
  if (made->pcb == 0) {
    delete made;
    return false;
  }
  for (int i = 0; i < cap; ++i) {
    made->pcb[i].pool = &made->pool;
  }
  impl_ = made;
  impl_->cap = cap;
  impl_->test_app = opt.test_app;
  impl_->mss = ClampMss(opt.mss);
  if (opt.cong == kCongReno) {
    impl_->cong = kCongReno;
  } else if (opt.cong == kCongBbr) {
    impl_->cong = kCongBbr;
  } else {
    impl_->cong = kCongCubic;
  }
  impl_->gso = opt.gso;
  impl_->rules = opt.rules;
  impl_->egress = opt.egress;
  impl_->wscale = 7;
  impl_->busy_rwnd_on = opt.busy_rwnd;
  impl_->busy_rwnd_n = 0;
  impl_->rwnd_sample_us = 0;
  return true;
}

void Host::SetNowUs(std::uint64_t now_us) {
  if (impl_ != 0) {
    impl_->now_us = now_us;
  }
}

std::uint64_t Host::NowUs() const { return impl_ == 0 ? 0 : impl_->now_us; }

void Host::InputParsed(const ParsedTcp& parsed) {
  if (impl_ == 0 || impl_->pcb == 0 || !parsed.ok) {
    return;
  }
  detail::Pcb* pcb = detail::FindSeg(impl_, parsed.seg);
  if (pcb == 0) {
    if ((parsed.seg.flags & kTcpSyn) != 0 && (parsed.seg.flags & kTcpAck) == 0) {
      detail::AcceptSyn(impl_, parsed);
    } else {
      detail::EmitRstAnon(impl_, parsed.seg);
    }
    return;
  }
  detail::OnSegment(impl_, pcb, parsed);
}

void Host::Input(const std::uint8_t* frame, std::size_t n) {
  if (impl_ == 0 || impl_->pcb == 0 || frame == 0 || n == 0) {
    return;
  }
  ParsedTcp parsed;
  if (!ParseTcp(frame, n, &parsed)) {
    return;
  }
  InputParsed(parsed);
}

void Host::BeginBatch() {
  if (impl_ == 0) {
    return;
  }
  impl_->in_batch = true;
  impl_->ack_pending.clear();
}

void Host::EndBatch() {
  if (impl_ == 0) {
    return;
  }
  impl_->in_batch = false;
  for (std::size_t i = 0; i < impl_->ack_pending.size(); ++i) {
    const int idx = impl_->ack_pending[i];
    if (idx < 0 || idx >= impl_->cap) {
      continue;
    }
    detail::Pcb& pcb = impl_->pcb[idx];
    pcb.batch_ack = false;
    if (pcb.state != detail::kFree && pcb.ack_due) {
      detail::EmitAck(impl_, &pcb);
    }
  }
  impl_->ack_pending.clear();
}

void Host::Tick() {
  if (impl_ == 0 || impl_->pcb == 0) {
    return;
  }
  detail::TickTimers(impl_);
  detail::PumpAll(impl_);
}

bool Host::Front(const std::uint8_t** data, std::size_t* n) const {
  if (impl_ == 0 || data == 0 || n == 0 || impl_->outq_head >= impl_->outq.size() ||
      impl_->outq[impl_->outq_head].bytes.Empty()) {
    return false;
  }
  const detail::OutFrame& frame = impl_->outq[impl_->outq_head];
  if (frame.bytes.One()) {
    const std::uint8_t* p = 0;
    std::uint32_t len = 0;
    frame.bytes.Head(frame.pool, &p, &len);
    if (p == 0 || len == 0) {
      return false;
    }
    *data = p;
    *n = len;
    return true;
  }
  if (frame.bytes.Size() > kScratchBytes || impl_->pool.scratch == 0) {
    return false;
  }
  detail::Dest dst;
  dst.p = impl_->pool.scratch;
  dst.n = frame.bytes.Size();
  frame.bytes.CopyTo(&impl_->pool, 0, dst);
  *data = impl_->pool.scratch;
  *n = frame.bytes.Size();
  return true;
}

void Host::SetTxSink(TxSinkFn fn, void* ctx, bool csum_offload) {
  if (impl_ == 0) {
    return;
  }
  impl_->tx_sink = fn;
  impl_->tx_ctx = ctx;
  impl_->tx_csum_offload = csum_offload;
  impl_->tx_blocked = false;
  impl_->tx_failed = false;
}

void Host::ResetTxBlocked() {
  if (impl_ != 0) {
    impl_->tx_blocked = false;
  }
}

bool Host::TxFailed() const { return impl_ != 0 && impl_->tx_failed; }

std::uint16_t Host::FrontGso() const {
  if (impl_ == 0 || impl_->outq_head >= impl_->outq.size()) {
    return 0;
  }
  return impl_->outq[impl_->outq_head].gso;
}

bool Host::FrontPartialCsum() const {
  if (impl_ == 0 || impl_->outq_head >= impl_->outq.size()) {
    return false;
  }
  return impl_->outq[impl_->outq_head].partial_csum;
}

void Host::PopFront() {
  if (impl_ == 0 || impl_->outq_head >= impl_->outq.size()) {
    return;
  }
  impl_->outq[impl_->outq_head].bytes.Clear(&impl_->pool);
  ++impl_->outq_head;
  if (impl_->outq_head >= impl_->outq.size()) {
    impl_->outq.clear();
    impl_->outq_head = 0;
  }
}

bool Host::Pop(std::vector<std::uint8_t>* pkt) {
  if (impl_ == 0 || pkt == 0 || impl_->outq_head >= impl_->outq.size() ||
      impl_->outq[impl_->outq_head].bytes.Empty()) {
    return false;
  }
  detail::OutFrame& frame = impl_->outq[impl_->outq_head];
  const detail::ByteQ& bytes = frame.bytes;
  const std::uint32_t len = bytes.Size();
  pkt->resize(len);
  if (len != 0) {
    detail::Dest dst;
    dst.p = &(*pkt)[0];
    dst.n = len;
    bytes.CopyTo(&impl_->pool, 0, dst);
  }
  frame.bytes.Clear(&impl_->pool);
  ++impl_->outq_head;
  if (impl_->outq_head >= impl_->outq.size()) {
    impl_->outq.clear();
    impl_->outq_head = 0;
  }
  return true;
}

int Host::WaitMs() const { return impl_ == 0 ? 1000 : detail::WaitOf(impl_); }

void Host::Collect(std::vector<net::PollFd>* pfds) {
  if (impl_ != 0) {
    detail::CollectFds(impl_, pfds);
  }
}

void Host::Drive(const net::PollFd* pfds, std::size_t n) {
  if (impl_ != 0) {
    detail::DriveFds(impl_, pfds, n);
  }
}

#if !defined(_WIN32)
void Host::UseWire(Wire* wire) {
  if (impl_ != 0) {
    impl_->wire = wire;
  }
}
#endif

namespace {

#if !defined(_WIN32)
bool QuicPcb(const detail::Pcb* pcb) {
  if (pcb == 0) {
    return false;
  }
  if (pcb->out != 0) {
    const std::string& tag = pcb->out->ViaTag();
    if (tag == "hysteria2" || tag == "hysteria2mesh" || tag == "hy2meshlite" || tag == "tcpmesh" ||
        tag == "tuic") {
      return true;
    }
  }
#if !defined(_WIN32)
  if (pcb->pipe != 0) {
    const std::string& tag = pcb->pipe->decision.type;
    if (tag == "hysteria2" || tag == "hysteria2mesh" || tag == "hy2meshlite" || tag == "tcpmesh" ||
        tag == "tuic") {
      return true;
    }
  }
#endif
  return false;
}
#endif


}  // namespace

#if !defined(_WIN32)
void Host::ApplyEgress(const std::string& iface, std::uint32_t local_be) {
  if (impl_ == 0) {
    return;
  }
  impl_->egress = iface;
  CheckHub::Instance().SetEgress(iface);
  if (impl_->wire == 0) {
#if defined(PCLI_HAS_HYSTERIA2)
    impl_->hy2.SetEgress(iface);
    impl_->hy2.Migrate(local_be);
#endif
#if defined(PCLI_HAS_HY2MESH)
    impl_->hy2m.SetEgress(iface);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    impl_->hy2ml.RetireAll();
#endif
#if defined(PCLI_HAS_TCPMESH)
    impl_->tcpmesh.RetireAll();
#endif
#if defined(PCLI_HAS_TUIC)
    impl_->tuic.SetEgress(iface);
    impl_->tuic.Migrate(local_be);
#endif
  }
#if defined(PCLI_HAS_XHTTP)
  impl_->xhttp.RetireAll();
#endif
#if !defined(PCLI_HAS_HYSTERIA2) && !defined(PCLI_HAS_TUIC)
  (void)local_be;
#endif
  if (impl_->pcb == 0) {
    return;
  }
  for (int i = 0; i < impl_->cap; ++i) {
    detail::Pcb* pcb = &impl_->pcb[i];
    if (pcb->state == detail::kFree || QuicPcb(pcb)) {
      continue;
    }
    detail::Kill(impl_, pcb, "");
  }
}

#endif

#if !defined(_WIN32)
void Host::BindCheckHub(const std::string& egress) {
  CheckHub& chk = CheckHub::Instance();
  chk.SetEgress(egress);
  if (impl_ == 0 || impl_->wire != 0) {
    return;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  chk.SetHy2Pool(&impl_->hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
  chk.SetHy2mPool(&impl_->hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  chk.SetHy2mlPool(&impl_->hy2ml);
#endif
#if defined(PCLI_HAS_TCPMESH)
  chk.SetTcpMeshPool(&impl_->tcpmesh);
#endif
#if defined(PCLI_HAS_TUIC)
  chk.SetTuicPool(&impl_->tuic);
#endif
}

#endif

void Host::BindMixed(MixedInbound* mixed) {
  if (impl_ == 0 || mixed == 0) {
    return;
  }
  mixed->SetEgress(impl_->egress);
#if defined(PCLI_HAS_HYSTERIA2)
  mixed->SetHy2Pool(&impl_->hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
  mixed->SetHy2mPool(&impl_->hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  mixed->SetHy2mlPool(&impl_->hy2ml);
#endif
#if defined(PCLI_HAS_TCPMESH)
  mixed->SetTcpMeshPool(&impl_->tcpmesh);
#endif
#if defined(PCLI_HAS_TUIC)
  mixed->SetTuicPool(&impl_->tuic);
#endif
}
#if defined(PCLI_HAS_HYSTERIA2)
hy2::Pool* Host::Hy2Pool() { return impl_ ? &impl_->hy2 : 0; }
#endif
#if defined(PCLI_HAS_HY2MESH)
hy2m::Pool* Host::Hy2mPool() { return impl_ ? &impl_->hy2m : 0; }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
hy2ml::Pool* Host::Hy2mlPool() { return impl_ ? &impl_->hy2ml : 0; }
#endif
#if defined(PCLI_HAS_TCPMESH)
tcpmesh::Pool* Host::TcpMeshPool() { return impl_ ? &impl_->tcpmesh : 0; }
#endif
#if defined(PCLI_HAS_TUIC)
tuic::Pool* Host::TuicPool() { return impl_ ? &impl_->tuic : 0; }
#endif

#if !defined(_WIN32)
void Host::TickCheckHub() {
  if (impl_ == 0 || impl_->wire != 0) {
    return;
  }
  CheckHub::Instance().Tick();
}


#endif

void Host::AttachUdp(UdpDirect* udp) {
  if (impl_ == 0 || udp == 0) {
    return;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  udp->SetHy2Pool(&impl_->hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
  udp->SetHy2mPool(&impl_->hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  udp->SetHy2mlPool(&impl_->hy2ml);
#endif
#if defined(PCLI_HAS_TCPMESH)
  udp->SetTcpMeshPool(&impl_->tcpmesh);
#endif
#if defined(PCLI_HAS_TUIC)
  udp->SetTuicPool(&impl_->tuic);
#endif
}


int Host::TestPull(const FlowKey& key, ByteSpan* buf) {
  return impl_ == 0 ? -1 : detail::PullTest(impl_, key, buf);
}

int Host::TestPush(const FlowKey& key, const ConstBytes& buf) {
  return impl_ == 0 ? -1 : detail::PushTest(impl_, key, buf);
}

bool Host::TestCanPull(const FlowKey& key) const {
  if (impl_ == 0) {
    return false;
  }
  const detail::Pcb* pcb = detail::Find(impl_, key);
  return detail::CanPullRemote(pcb);
}

void Host::TestShutdown(const FlowKey& key) {
  if (impl_ != 0) {
    detail::ShutdownTest(impl_, key);
  }
}

int Host::Live() const {
  if (impl_ == 0 || impl_->pcb == 0) {
    return 0;
  }
  int n = 0;
  for (int i = 0; i <= impl_->max_pcb_index; ++i) {
    if (impl_->pcb[i].state != detail::kFree) {
      ++n;
    }
  }
  return n;
}

void Host::FillTcpBuckets(int* est, int* timewait, int* closing, int* other) const {
  if (est != 0) {
    *est = 0;
  }
  if (timewait != 0) {
    *timewait = 0;
  }
  if (closing != 0) {
    *closing = 0;
  }
  if (other != 0) {
    *other = 0;
  }
  if (impl_ == 0 || impl_->pcb == 0) {
    return;
  }
  const int limit = impl_->max_pcb_index;
  for (int i = 0; i <= limit; ++i) {
    const detail::TcpState st = impl_->pcb[i].state;
    if (st == detail::kFree) {
      continue;
    }
    if (st == detail::kEst) {
      if (est != 0) {
        ++(*est);
      }
    } else if (st == detail::kTimeWait) {
      if (timewait != 0) {
        ++(*timewait);
      }
    } else if (st == detail::kFinWait1 || st == detail::kFinWait2 ||
               st == detail::kClosing || st == detail::kCloseWait ||
               st == detail::kLastAck) {
      if (closing != 0) {
        ++(*closing);
      }
    } else if (other != 0) {
      ++(*other);
    }
  }
}

Host::TcpSnap::TcpSnap()
    : bytes_up(0),
      bytes_down(0),
      retrans(0),
      sample_up(0),
      sample_down(0),
      rwnd(0),
      snd_wnd(0),
      cwnd(0),
      inflight(0),
      unsent(0),
      hold(0),
      srtt_us(0),
      rttvar_us(0),
      sample_n(0) {}

void Host::FillTcpSnap(TcpSnap* out) const {
  if (out == 0) {
    return;
  }
  *out = TcpSnap();
  if (impl_ == 0 || impl_->pcb == 0) {
    return;
  }
  out->bytes_up = impl_->bytes_up;
  out->bytes_down = impl_->bytes_down;
  out->retrans = impl_->retrans;
  std::uint64_t best_delta = 0;
  std::uint32_t best_rate = 0;
  std::uint32_t best_pipe = 0;
  int best = -1;
  const int limit = impl_->max_pcb_index;
  for (int i = 0; i <= limit; ++i) {
    const detail::Pcb& pcb = impl_->pcb[i];
    if (pcb.state != detail::kEst) {
      continue;
    }
    ++out->sample_n;
    const std::uint32_t pipe = detail::PipeOf(&pcb);
    // 优先近 1s 下行增量 / 速率；尚无采样时退回累计 bytes_down。
    const std::uint64_t delta =
        pcb.down_delta != 0 || pcb.down_mark != 0 ? pcb.down_delta : pcb.bytes_down;
    const std::uint32_t rate = pcb.down_rate;
    if (best < 0 || rate > best_rate ||
        (rate == best_rate && delta > best_delta) ||
        (rate == best_rate && delta == best_delta && pipe > best_pipe) ||
        (rate == best_rate && delta == best_delta && pipe == best_pipe &&
         pcb.cwnd > impl_->pcb[best].cwnd)) {
      best = i;
      best_rate = rate;
      best_delta = delta;
      best_pipe = pipe;
    }
  }
  if (best < 0) {
    return;
  }
  const detail::Pcb& pcb = impl_->pcb[best];
  out->sample_up = pcb.bytes_up;
  out->sample_down = best_delta;
  out->snd_wnd = pcb.snd_wnd;
  out->cwnd = pcb.cwnd;
  out->inflight = best_pipe;
  out->unsent = pcb.buf.Size();
  out->hold = pcb.hold.Size();
  out->srtt_us = pcb.rto.srtt_us;
  out->rttvar_us = pcb.rto.rttvar_us;
  if (SeqLt(pcb.rcv_nxt, pcb.rcv_hi)) {
    out->rwnd = pcb.rcv_hi - pcb.rcv_nxt;
  } else {
    out->rwnd = detail::RcvAvail(&pcb);
  }
}

Host::PoolSnap::PoolSnap()
    : pool_kb(0), free_kb(0), reserve_kb(0), buf_kb(0), hold_kb(0), spare_kb(0), ooo_kb(0) {}

void Host::FillPoolSnap(PoolSnap* out) const {
  if (out == 0) {
    return;
  }
  *out = PoolSnap();
  if (impl_ == 0) {
    return;
  }
  const detail::Pool& pool = impl_->pool;
  const std::uint32_t kb = kBlockBytes / 1024u;
  out->pool_kb = static_cast<std::uint32_t>(pool.nblocks) * kb;
  out->free_kb = static_cast<std::uint32_t>(pool.free_n > 0 ? pool.free_n : 0) * kb;
  out->reserve_kb = static_cast<std::uint32_t>(pool.tx_hold + pool.admit) * kb;
  std::uint64_t buf = 0;
  std::uint64_t hold = 0;
  std::uint64_t spare = 0;
  std::uint64_t ooo = 0;
  for (int i = 0; impl_->pcb != 0 && i < impl_->cap; ++i) {
    const detail::Pcb& pcb = impl_->pcb[i];
    buf += pcb.buf.Size();
    hold += pcb.hold.Size();
    spare += pcb.rcv_spare;
    ooo += pcb.ooo_bytes;
  }
  out->buf_kb = static_cast<std::uint32_t>(buf / 1024u);
  out->hold_kb = static_cast<std::uint32_t>(hold / 1024u);
  out->spare_kb = static_cast<std::uint32_t>(spare / 1024u);
  out->ooo_kb = static_cast<std::uint32_t>(ooo / 1024u);
}

#if defined(PCLI_HAS_HYSTERIA2)
int Host::Hy2Sessions() const {
  return impl_ == 0 ? 0 : impl_->hy2.SessionCount();
}

int Host::Hy2Streams() const {
  return impl_ == 0 ? 0 : impl_->hy2.StreamCount();
}

int Host::Hy2RxPending() const {
  return impl_ == 0 ? 0 : impl_->hy2.RxPendingCount();
}

std::uint64_t Host::Hy2DriveCount() const {
  return impl_ == 0 ? 0 : impl_->hy2.DriveCount();
}

void Host::FillHy2Stats(hy2::StreamStats* out) const {
  if (out == 0) {
    return;
  }
  *out = hy2::StreamStats();
  if (impl_ != 0) {
    impl_->hy2.FillStreamStats(out);
  }
}

void Host::FillHy2ConnSnap(hy2::ConnSnap* out) const {
  if (out == 0) {
    return;
  }
  *out = hy2::ConnSnap();
  if (impl_ != 0) {
    impl_->hy2.FillConnSnap(out);
  }
}

std::string Host::Hy2ConnsJson() const {
  return impl_ == 0 ? std::string("[]") : impl_->hy2.ConnsJson();
}
#endif

#if defined(PCLI_HAS_TUIC)
std::string Host::TuicConnsJson() const {
  return impl_ == 0 ? std::string("[]") : impl_->tuic.ConnsJson();
}
#endif

#if defined(PCLI_HAS_HY2MESH)
std::string Host::Hy2mSessionsJson() const {
  return impl_ == 0 ? std::string("[]") : impl_->hy2m.SessionsJson();
}
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
std::string Host::Hy2mlSessionsJson() const {
  return impl_ == 0 ? std::string("[]") : impl_->hy2ml.SessionsJson();
}
#endif
#if defined(PCLI_HAS_TCPMESH)
std::string Host::TcpMeshSessionsJson() const {
  return impl_ == 0 ? std::string("[]") : impl_->tcpmesh.SessionsJson();
}
#endif

namespace detail {
namespace {

/// 下一次保活时刻。0 表示这一轮不探测。
std::uint64_t KaNext(const Pcb* pcb) {
  if (pcb == 0 || pcb->state != kEst || pcb->peer_us == 0 || pcb->nxt != pcb->una) {
    return 0;
  }
  if (pcb->ka_due_us != 0) {
    return pcb->ka_due_us;
  }
  return pcb->peer_us + kKaIdleUs;
}

/// poll 是毫秒。到期返回 0；还没到期但不足 1ms 时睡 1ms，避免空转一核。
int RemainMs(std::uint64_t now_us, std::uint64_t due_us) {
  if (now_us >= due_us) {
    return 0;
  }
  const std::uint64_t ms = (due_us - now_us) / 1000ull;
  if (ms == 0) {
    return 1;
  }
  if (ms > 1000) {
    return 1000;
  }
  return static_cast<int>(ms);
}

}  // namespace

void KeepAlive(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0) {
    return;
  }
  const std::uint64_t due = KaNext(pcb);
  if (due == 0 || host->now_us < due) {
    return;
  }
  if (pcb->ka_probes >= kKaProbes) {
    Kill(host, pcb, "keepalive");
    return;
  }
  SegOut seg;
  seg.pcb = pcb;
  seg.seq = pcb->una - 1u;
  seg.flags = kTcpAck;
  if (!SendSeg(host, seg)) {
    pcb->ka_due_us = host->now_us + 1000000ull;
    return;
  }
  pcb->ka_probes += 1;
  pcb->ka_due_us = host->now_us + kKaIntvlUs;
}

void FinIdle(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0) {
    return;
  }
  if (pcb->state != kFinWait1 && pcb->state != kFinWait2 && pcb->state != kClosing &&
      pcb->state != kLastAck) {
    return;
  }
  if (host->now_us < pcb->peer_us + kFinIdleUs) {
    return;
  }
  Kill(host, pcb, "fin idle");
}

void TickTimers(Host::Impl* host) {
  const int limit = host->max_pcb_index;
  if (host->kill_watch.Changed()) {
    for (int i = 0; i <= limit; ++i) {
      if (TrackKilled(host->pcb[i].track)) {
        Kill(host, &host->pcb[i], "api close");
      }
    }
  }
  for (int i = 0; i <= limit; ++i) {
    Pcb& pcb = host->pcb[i];
    if (pcb.state == kFree) {
      continue;
    }
    if (pcb.state == kTimeWait) {
      if (host->now_us >= pcb.tw_us) {
        FreePcb(host, &pcb);
      }
      continue;
    }
    if (pcb.tx.rack_us != 0 && host->now_us >= pcb.tx.rack_us) {
      pcb.tx.rack_us = 0;
      SweepLoss(host, &pcb);
      if (!pcb.fast && HasLost(&pcb)) {
        EnterLoss(host, &pcb);
      }
      Transmit(host, &pcb);
    }
    if (pcb.state == kFree || pcb.state == kTimeWait) {
      continue;
    }
    if (pcb.tx.pace_us != 0 && host->now_us >= pcb.tx.pace_us) {
      pcb.tx.pace_us = 0;
      Transmit(host, &pcb);
    }
    if (pcb.state == kFree || pcb.state == kTimeWait) {
      continue;
    }
    if (pcb.tx.tlp_us != 0 && host->now_us >= pcb.tx.tlp_us &&
        (pcb.timer_us == 0 || host->now_us < pcb.timer_us)) {
      OnTlp(host, &pcb);
    }
    if (pcb.state == kFree || pcb.state == kTimeWait) {
      continue;
    }
    if (pcb.timer_us != 0 && host->now_us >= pcb.timer_us) {
      pcb.timer_us = 0;
      OnRto(host, &pcb);
    }
    if (pcb.state == kFree || pcb.state == kTimeWait) {
      continue;
    }
    KeepAlive(host, &pcb);
    if (pcb.state == kFree || pcb.state == kTimeWait) {
      continue;
    }
    FinIdle(host, &pcb);
    if (pcb.state != kFree) {
      TrimIdleRcv(host, &pcb);
    }
  }
  AdaptRwnd(host);
}

#if !defined(_WIN32)
/// 线线程已经交出栈线程这一轮能推进的字节或状态。
/// 握手完成前下行先留在环里，避免空转。
/// 发送缓冲满时不要因为 hy2 还有未读字节就把 poll 超时打成 0。
bool PipeHot(const Pcb& pcb) {
  if (pcb.pipe == 0) {
    return false;
  }
  if (pcb.pipe->Dead()) {
    return false;
  }
  if (!pcb.syn_ok) {
    return false;
  }
  if (CanPullRemote(&pcb)) {
    if (pcb.pipe->DownSize() > 0) {
      return true;
    }
    if (pcb.pipe->DownEof() && !pcb.remote_eof) {
      return true;
    }
  }
  // 上行：hold 还有字节且环有空位就立刻 FlushPipe。环满时靠 KickStack。
  return pcb.pipe->Ready() && !pcb.hold.Empty() && pcb.pipe->UpFree() > 0;
}
#endif

const int kDnsPumpMs = 5;

bool OutWake(const Pcb& pcb) {
  if (pcb.out == 0 || pcb.remote_eof) {
    return false;
  }
  if (!pcb.out->WantRead()) {
    return false;
  }
  return CanPullRemote(&pcb);
}

int WaitOf(const Host::Impl* host) {
  int wait = 1000;
  if (host == 0 || host->pcb == 0) {
    return wait;
  }
  const int limit = host->max_pcb_index;
  for (int i = 0; i <= limit; ++i) {
    const Pcb& pcb = host->pcb[i];
    if (pcb.state == kFree) {
      continue;
    }
    if (pcb.sniff_on && !pcb.decided) {
      const int left = RemainMs(host->now_us, pcb.sniff_us);
      if (left == 0) {
        return 0;
      }
      if (left < wait) {
        wait = left;
      }
    }
    if (pcb.state == kTimeWait) {
      const int left = RemainMs(host->now_us, pcb.tw_us);
      if (left == 0) {
        return 0;
      }
      if (left < wait) {
        wait = left;
      }
      continue;
    }
    if (pcb.timer_us != 0) {
      const int left = RemainMs(host->now_us, pcb.timer_us);
      if (left == 0) {
        return 0;
      }
      if (left < wait) {
        wait = left;
      }
    }
    const std::uint64_t extras[] = {pcb.tx.pace_us, pcb.tx.tlp_us, pcb.tx.rack_us};
    for (int e = 0; e < 3; ++e) {
      if (extras[e] == 0) {
        continue;
      }
      int left = RemainMs(host->now_us, extras[e]);
      // Tick 已经处理过到期定时器。再返回 0 会 poll(0) 占满一核。
      if (left == 0) {
        left = 1;
      }
      if (left < wait) {
        wait = left;
      }
    }
    {
      const std::uint64_t ka = KaNext(&pcb);
      if (ka != 0) {
        const int left = RemainMs(host->now_us, ka);
        if (left == 0) {
          return 0;
        }
        if (left < wait) {
          wait = left;
        }
      }
    }
    // Fake-IP 直连在等真实 A：最多睡 kDnsPumpMs，不要 wait=0 空转（单核会饿死 wire 线程）。
    if (pcb.out != 0 && pcb.out->NeedsDnsPump() && (wait < 0 || wait > kDnsPumpMs)) {
      wait = kDnsPumpMs;
    }
    if (OutWake(pcb)
#if !defined(_WIN32)
        || PipeHot(pcb)
#endif
    ) {
      return 0;
    }
  }
#if defined(PCLI_HAS_XHTTP)
  {
    const int w = host->xhttp.WaitMs();
    if (w >= 0 && (wait < 0 || w < wait)) {
      wait = w;
    }
  }
#endif
#if !defined(_WIN32)
  if (host->wire != 0) {
    return wait < 0 ? 0 : wait;
  }
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  {
    const int w = host->hy2.WaitMs();
    if (w >= 0 && w < wait) {
      wait = w;
    }
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  {
    const int w = host->hy2m.WaitMs();
    if (w >= 0 && w < wait) {
      wait = w;
    }
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  {
    const int w = host->hy2ml.NextWaitMs();
    if (w >= 0 && w < wait) {
      wait = w;
    }
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  {
    const int w = host->tcpmesh.NextWaitMs();
    if (w >= 0 && w < wait) {
      wait = w;
    }
  }
#endif
#if defined(PCLI_HAS_TUIC)
  {
    const int w = host->tuic.WaitMs();
    if (w >= 0 && w < wait) {
      wait = w;
    }
  }
#endif

  return wait < 0 ? 0 : wait;
}

void CollectFds(Host::Impl* host, std::vector<net::PollFd>* pfds) {
  host->slots.clear();
  if (pfds == 0 || host->pcb == 0) {
    return;
  }
  const int limit = host->max_pcb_index;
  for (int i = 0; i <= limit; ++i) {
    Pcb& pcb = host->pcb[i];
    if (pcb.state == kFree || pcb.out == 0) {
      continue;
    }
    net::PollFd pfd;
    std::memset(&pfd, 0, sizeof(pfd));
    pfd.fd = net::kInvalidSocket;
    pcb.out->FillPoll(&pfd);
    if (pcb.remote_eof || (pcb.out->Ready() && !CanPullRemote(&pcb))) {
      pfd.events = static_cast<short>(pfd.events & ~POLLIN);
    }
    if (pfd.fd == net::kInvalidSocket || pfd.events == 0) {
      continue;
    }
    pfds->push_back(pfd);
    PollSlot slot;
    slot.pcb = i;
    slot.gen = pcb.gen;
    slot.out = pcb.out;
    host->slots.push_back(slot);
  }

#if defined(PCLI_HAS_HYSTERIA2)
  if (host->wire == 0) {
    const std::size_t before = pfds->size();
    host->hy2.AppendPoll(pfds);
    for (std::size_t i = before; i < pfds->size(); ++i) {
      PollSlot slot;
      slot.pcb = -1;
      host->slots.push_back(slot);
    }
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (host->wire == 0) {
    const std::size_t before = pfds->size();
    host->hy2m.AppendPoll(pfds);
    for (std::size_t i = before; i < pfds->size(); ++i) {
      PollSlot slot;
      slot.pcb = -1;
      host->slots.push_back(slot);
    }
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (host->wire == 0) {
    const std::size_t before = pfds->size();
    host->hy2ml.AppendPoll(pfds);
    for (std::size_t i = before; i < pfds->size(); ++i) {
      PollSlot slot;
      slot.pcb = -1;
      host->slots.push_back(slot);
    }
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (host->wire == 0) {
    const std::size_t before = pfds->size();
    host->tcpmesh.AppendPoll(pfds);
    for (std::size_t i = before; i < pfds->size(); ++i) {
      PollSlot slot;
      slot.pcb = -1;
      host->slots.push_back(slot);
    }
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (host->wire == 0) {
    const std::size_t before = pfds->size();
    host->tuic.AppendPoll(pfds);
    for (std::size_t i = before; i < pfds->size(); ++i) {
      PollSlot slot;
      slot.pcb = -1;
      host->slots.push_back(slot);
    }
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  {
    const std::size_t before = pfds->size();
    host->xhttp.AppendPoll(pfds);
    for (std::size_t i = before; i < pfds->size(); ++i) {
      PollSlot slot;
      slot.pcb = -1;
      host->slots.push_back(slot);
    }
  }
#endif

}

void DriveFds(Host::Impl* host, const net::PollFd* pfds, std::size_t n) {

  if (ConvergeConfig(host->rules, &host->cfg_epoch,
#if defined(PCLI_HAS_HYSTERIA2)
                     host->wire == 0 ? &host->hy2 : 0,
#else
                     0,
#endif
#if defined(PCLI_HAS_TUIC)
                     host->wire == 0 ? &host->tuic : 0,
#else
                     0,
#endif
#if defined(PCLI_HAS_XHTTP)
                     &host->xhttp)) {
#else
                     0)) {
#endif
    StartUrltestProbes(host->rules);
  }
  const std::vector<net::PollFd>* view = 0;
  if (host->wire == 0 && pfds != 0 && n > 0) {
    host->poll_copy.assign(pfds, pfds + n);
    view = &host->poll_copy;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (host->wire == 0) {
    host->hy2.DriveAll(view);
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (host->wire == 0) {
    host->hy2m.DriveAll(view);
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (host->wire == 0) {
    if (view != 0) {
      host->hy2ml.Poll(*view);
    }
    host->hy2ml.Tick();
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (host->wire == 0) {
    if (view != 0) {
      host->tcpmesh.Poll(*view);
    }
    host->tcpmesh.Tick();
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (host->wire == 0) {
    host->tuic.DriveAll(view);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  host->xhttp.DriveAll();
#endif

  if (pfds != 0) {
    const std::size_t m = n < host->slots.size() ? n : host->slots.size();
    for (std::size_t i = 0; i < m; ++i) {
      const PollSlot& slot = host->slots[i];
      const int idx = slot.pcb;
      if (idx < 0 || idx >= host->cap) {
        continue;
      }
      Pcb& pcb = host->pcb[idx];
      if (pcb.out == 0 || pcb.state == kFree || pcb.gen != slot.gen || pcb.out != slot.out) {
        continue;
      }
      pcb.out->Drive(pfds[i]);
    }
  }
  TickTimers(host);
  PumpAll(host);
#if defined(PCLI_HAS_HYSTERIA2)
  if (host->wire == 0) {
    host->hy2.DriveAll(0, false);
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (host->wire == 0) {
    host->hy2m.DriveAll(0, false);
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (host->wire == 0) {
    host->hy2ml.Tick();
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (host->wire == 0) {
    host->tcpmesh.Tick();
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (host->wire == 0) {
    host->tuic.DriveAll(0, false);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  host->xhttp.DriveAll();
#endif

}

}  // namespace detail
}  // namespace netstack
}  // namespace stack
}  // namespace pcli
