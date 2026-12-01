#include "internal.hpp"

#include "pcli/net/packet.hpp"
#include "pcli/log.hpp"
#include <sstream>
#if !defined(_WIN32)
#include "pcli/stack/wire.hpp"
#endif
#include "pcli/stack/netstack/seq.hpp"

#include <cstring>
#include <iostream>
#include <new>
#include <utility>

namespace pcli {
namespace stack {
namespace netstack {
namespace detail {
namespace {

std::uint32_t TsNow(const Host::Impl* host) {
  return static_cast<std::uint32_t>(host->now_us / 1000ull);
}

void PutSack(Pcb* pcb, TcpSeg* seg) {
  if (pcb->tx.sack_ok == false || (seg->flags & kTcpSyn) != 0) {
    return;
  }
  int n = 0;
  if (pcb->tx.dsack && SeqLt(pcb->tx.ds_le, pcb->tx.ds_re) && n < 3) {
    seg->sack_l[n] = pcb->tx.ds_le;
    seg->sack_r[n] = pcb->tx.ds_re;
    ++n;
    pcb->tx.dsack = false;
  }
  const int count = static_cast<int>(pcb->ooo.size());
  for (int i = count - 1; i >= 0 && n < 3; --i) {
    const Block& block = pcb->ooo[static_cast<std::size_t>(i)];
    std::uint32_t end = block.seq + block.data.Size();
    std::uint32_t start = block.seq;
    if (!SeqLt(pcb->rcv_nxt, end)) {
      continue;
    }
    if (SeqLt(start, pcb->rcv_nxt)) {
      start = pcb->rcv_nxt;
    }
    if (!SeqLt(start, end)) {
      continue;
    }
    seg->sack_l[n] = start;
    seg->sack_r[n] = end;
    ++n;
  }
  seg->sack_n = n;
}

bool WriteFrame(const TcpSeg& seg, bool partial_csum, BuiltTcp* built) {
  if (!partial_csum) {
    return WriteTcp(seg, built);
  }
  BuiltTcp hdr;
  hdr.data = built->data;
  hdr.cap = built->cap;
  if (!WriteTcpHeader(seg, true, &hdr)) {
    return false;
  }
  if (hdr.size + seg.len > built->cap) {
    return false;
  }
  if (seg.len != 0) {
    if (seg.payload == 0) {
      return false;
    }
    std::memcpy(built->data + hdr.size, seg.payload, seg.len);
  }
  built->size = hdr.size + seg.len;
  return true;
}

bool QueueFit(Host::Impl* host, const TcpSeg& seg, std::uint16_t gso) {
  const int id = host->pool.Alloc(true);
  if (id < 0) {
    return false;
  }
  BuiltTcp built;
  built.data = host->pool.At(id);
  built.cap = kBlockBytes;
  const bool partial = host->tx_csum_offload;
  if (!WriteFrame(seg, partial, &built)) {
    host->pool.Free(id);
    return false;
  }
  OutFrame frame;
  frame.pool = &host->pool;
  frame.gso = gso;
  frame.partial_csum = partial;
  frame.bytes.PushBlock(&host->pool, id);
  host->pool.blk[id].len = static_cast<std::uint16_t>(built.size);
  frame.bytes.size = static_cast<std::uint32_t>(built.size);
  if (host->outq_head >= host->outq.size()) {
    host->outq.clear();
    host->outq_head = 0;
  }
  host->outq.push_back(std::move(frame));
  return true;
}

bool QueueWide(Host::Impl* host, const TcpSeg& seg, std::uint16_t gso) {
  BuiltTcp built;
  built.data = host->pool.scratch;
  built.cap = kScratchBytes;
  const bool partial = host->tx_csum_offload;
  if (!WriteFrame(seg, partial, &built)) {
    return false;
  }
  OutFrame frame;
  frame.pool = &host->pool;
  frame.gso = gso;
  frame.partial_csum = partial;
  const std::uint32_t n = static_cast<std::uint32_t>(built.size);
  if (frame.bytes.AppendFrame(&host->pool, built.data, n) != n) {
    frame.bytes.Clear(&host->pool);
    return false;
  }
  if (host->outq_head >= host->outq.size()) {
    host->outq.clear();
    host->outq_head = 0;
  }
  host->outq.push_back(std::move(frame));
  return true;
}

/// 尝试零拷贝直写 TUN：返回 1 已写出，0 需回退排队，-1 设备错。
int TryDirectTx(Host::Impl* host, const TcpSeg& seg, const SendSlab* slab, std::uint16_t gso) {
  if (host == 0 || host->tx_sink == 0 || host->tx_blocked ||
      host->outq_head < host->outq.size()) {
    return 0;
  }
  if (seg.len > 0 && !host->tx_csum_offload) {
    return 0;
  }
  std::uint8_t hdr_buf[60];
  BuiltTcp hdr;
  hdr.data = hdr_buf;
  hdr.cap = sizeof(hdr_buf);
  if (!WriteTcpHeader(seg, host->tx_csum_offload, &hdr)) {
    return 0;
  }
  tun::IoSlice slices[SendSlab::kMax + 1];
  slices[0].base = hdr_buf;
  slices[0].len = hdr.size;
  int count = 1;
  if (seg.len > 0) {
    if (slab != 0 && slab->total == seg.len && slab->count > 0) {
      for (int i = 0; i < slab->count; ++i) {
        slices[count].base = slab->ptrs[i];
        slices[count].len = slab->lens[i];
        ++count;
      }
    } else if (seg.payload != 0) {
      slices[count].base = seg.payload;
      slices[count].len = seg.len;
      ++count;
    } else {
      return 0;
    }
  }
  tun::TcpVecReq req;
  req.slices = slices;
  req.count = count;
  req.total_len = hdr.size + seg.len;
  req.gso_size = gso;
  req.partial_csum = host->tx_csum_offload;
  const int rc = host->tx_sink(host->tx_ctx, req);
  if (rc == 1) {
    return 1;
  }
  if (rc == 0) {
    host->tx_blocked = true;
    return 0;
  }
  host->tx_failed = true;
  return -1;
}

bool Queue(Host::Impl* host, const TcpSeg& seg, std::uint16_t gso) {
  if (seg.len <= kBlockBytes - 60u) {
    return QueueFit(host, seg, gso);
  }
  return QueueWide(host, seg, gso);
}

}  // namespace

void LogFlow(const Host::Impl* host, const Pcb* pcb, const std::string& ev) {
  if (host == 0 || host->test_app || pcb == 0 || ev.empty()) {
    return;
  }
  const std::string name =
      pcb->domain.empty() ? net::Dotted4(pcb->our_be) : pcb->domain;
  PCLI_LOG_DEBUG << "tcp " << net::Dotted4(pcb->their_be) << ":" << pcb->their_port << " -> "
                 << name << ":" << pcb->our_port << " " << ev;
}

Block::Block() : seq(0), fin(false), pool(0) {}

Block::~Block() { data.Clear(pool); }

Block::Block(Block&& other) noexcept
    : seq(other.seq), data(std::move(other.data)), fin(other.fin), pool(other.pool) {
  other.seq = 0;
  other.fin = false;
  other.pool = 0;
}

Block& Block::operator=(Block&& other) noexcept {
  if (this != &other) {
    data.Clear(pool);
    seq = other.seq;
    fin = other.fin;
    pool = other.pool;
    data = std::move(other.data);
    other.seq = 0;
    other.fin = false;
    other.pool = 0;
  }
  return *this;
}

OutFrame::OutFrame() : pool(0), gso(0), partial_csum(false) {}

OutFrame::~OutFrame() { bytes.Clear(pool); }

OutFrame::OutFrame(OutFrame&& other) noexcept
    : bytes(std::move(other.bytes)),
      pool(other.pool),
      gso(other.gso),
      partial_csum(other.partial_csum) {
  other.pool = 0;
  other.gso = 0;
  other.partial_csum = false;
}

OutFrame& OutFrame::operator=(OutFrame&& other) noexcept {
  if (this != &other) {
    bytes.Clear(pool);
    bytes = std::move(other.bytes);
    pool = other.pool;
    gso = other.gso;
    partial_csum = other.partial_csum;
    other.pool = 0;
    other.gso = 0;
    other.partial_csum = false;
  }
  return *this;
}

std::uint32_t RcvAvail(const Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0) {
    return 0;
  }
  return pcb->hold.TailRoom(pcb->pool) + pcb->rcv_spare;
}

void FreeSpare(Pcb* pcb) {
  if (pcb == 0) {
    return;
  }
  Pool* pool = pcb->pool;
  int id = pcb->spare_head;
  while (pool != 0 && id >= 0) {
    const int next = pool->blk[id].next;
    pool->Free(id);
    id = next;
  }
  pcb->spare_head = -1;
  pcb->spare_tail = -1;
  pcb->rcv_spare = 0;
}

void PushSpare(Pcb* pcb, int id) {
  Pool* pool = pcb->pool;
  pool->blk[id].next = -1;
  pool->blk[id].off = 0;
  pool->blk[id].len = 0;
  if (pcb->spare_head < 0) {
    pcb->spare_head = id;
    pcb->spare_tail = id;
  } else {
    pool->blk[pcb->spare_tail].next = id;
    pcb->spare_tail = id;
  }
  pcb->rcv_spare += kBlockBytes;
}

int PopSpare(Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0 || pcb->spare_head < 0) {
    return -1;
  }
  Pool* pool = pcb->pool;
  const int id = pcb->spare_head;
  pcb->spare_head = pool->blk[id].next;
  if (pcb->spare_head < 0) {
    pcb->spare_tail = -1;
  }
  if (pcb->rcv_spare >= kBlockBytes) {
    pcb->rcv_spare -= kBlockBytes;
  } else {
    pcb->rcv_spare = 0;
  }
  pool->blk[id].next = -1;
  pool->blk[id].off = 0;
  pool->blk[id].len = 0;
  return id;
}

/// 队头已经交给应用、但整块还没还回预留的字节。不计入的话，半块读取会再向池要一块。
std::uint32_t DeadPrefix(const Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0 || pcb->hold.head < 0) {
    return 0;
  }
  return pcb->pool->blk[pcb->hold.head].off;
}

void AddSat(std::uint32_t* acc, std::uint32_t n) {
  if (acc == 0 || n == 0) {
    return;
  }
  const std::uint32_t room = 0xffffffffu - *acc;
  if (n > room) {
    n = room;
  }
  *acc += n;
}

void BumpTarget(Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0) {
    return;
  }
  if (pcb->rcv_target == 0) {
    pcb->rcv_target = pcb->pool->rcv_init;
  }
  const std::uint32_t cap = RcvCap(pcb);
  for (int i = 0; i < 8; ++i) {
    const std::uint32_t cur = pcb->rcv_target;
    if (cur == 0 || cur >= cap) {
      return;
    }
    if (pcb->rcv_got < cur || pcb->rcv_app < cur) {
      return;
    }
    std::uint32_t next = cur << 1;
    if (next < cur || next > cap) {
      next = cap;
    }
    pcb->rcv_got -= cur;
    pcb->rcv_app -= cur;
    pcb->rcv_target = next;
  }
}

void GrowSpare(Host::Impl* host, Pcb* pcb, std::uint32_t want) {
  if (host == 0 || pcb == 0 || pcb->pool == 0) {
    return;
  }
  const std::uint32_t cap = RcvCap(pcb);
  const std::uint32_t init = pcb->pool->rcv_init;
  while (RcvAvail(pcb) < want) {
    const std::uint32_t have =
        pcb->hold.Size() + pcb->ooo_bytes + DeadPrefix(pcb) + RcvAvail(pcb);
    if (have >= cap) {
      return;
    }
    const int id = have < init ? host->pool.AllocAdmit() : host->pool.Alloc(false);
    if (id < 0) {
      return;
    }
    PushSpare(pcb, id);
  }
}

void TrimIdleRcv(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || pcb->pool == 0 || pcb->rcv_spare <= kIdleSpareBytes ||
      pcb->busy_rwnd || pcb->hold.Size() != 0 || pcb->ooo_bytes != 0 ||
      host->now_us < pcb->up_us + kRcvIdleUs) {
    return;
  }
  while (pcb->rcv_spare > kIdleSpareBytes) {
    const int id = PopSpare(pcb);
    if (id < 0) {
      break;
    }
    pcb->pool->Free(id);
  }
  pcb->rcv_lazy = true;
  pcb->rcv_target = pcb->pool->rcv_init;
  pcb->rcv_got = 0;
  pcb->rcv_app = 0;
}

void BackPromised(Host::Impl* host, Pcb* pcb, std::uint32_t end) {
  if (host == 0 || pcb == 0 || !pcb->rcv_lazy) {
    return;
  }
  if (SeqLt(pcb->rcv_hi, end)) {
    end = pcb->rcv_hi;
  }
  if (!SeqLt(pcb->rcv_nxt, end)) {
    return;
  }
  GrowSpare(host, pcb, end - pcb->rcv_nxt);
}

void NoteFilled(Pcb* pcb, std::uint32_t n) {
  if (pcb == 0) {
    return;
  }
  AddSat(&pcb->rcv_got, n);
  BumpTarget(pcb);
}

void NoteDrained(Pcb* pcb, std::uint32_t n) {
  if (pcb == 0) {
    return;
  }
  AddSat(&pcb->rcv_app, n);
  BumpTarget(pcb);
}

std::uint32_t FillHold(Pcb* pcb, const std::uint8_t* data, std::uint32_t n) {
  if (pcb == 0 || pcb->pool == 0 || data == 0 || n == 0) {
    return 0;
  }
  if (n > RcvAvail(pcb)) {
    n = RcvAvail(pcb);
  }
  std::uint32_t done = 0;
  while (done < n) {
    if (pcb->hold.TailRoom(pcb->pool) == 0) {
      const int id = PopSpare(pcb);
      if (id < 0) {
        return done;
      }
      pcb->hold.PushBlock(pcb->pool, id);
    }
    std::uint32_t room = pcb->hold.TailRoom(pcb->pool);
    std::uint32_t m = n - done;
    if (m > room) {
      m = room;
    }
    if (m == 0) {
      return done;
    }
    pcb->hold.WriteTail(pcb->pool, data + done, m);
    done += m;
  }
  return done;
}

Recycle HoldRecycle(Pcb* pcb) {
  Recycle back;
  if (pcb == 0) {
    return back;
  }
  back.head = &pcb->spare_head;
  back.tail = &pcb->spare_tail;
  back.bytes = &pcb->rcv_spare;
  back.other = pcb->ooo_bytes;
  back.cap = RcvCap(pcb);
  return back;
}

SndSeg::SndSeg()
    : seq(0),
      len(0),
      fin(0),
      bits(0),
      xmit(0),
      ts_val(0),
      xmit_us(0),
      order(0),
      delivered(0),
      delivered_us(0),
      app_lim(0) {}

TxCtl::TxCtl() { Reset(); }

void TxCtl::Reset() {
  snd.clear();
  order = 0;
  sack_ok = false;
  ts_ok = false;
  ts_recent = 0;
  cubic = CubicState();
  BbrReset(&bbr);
  rack_on = false;
  rack_rtt_us = 0;
  rack_xmit_us = 0;
  rack_order = 0;
  rack_end = 0;
  min_rtt_us = 0;
  reo_wnd_us = 0;
  reo_left = 0;
  recover_fs = 0;
  prr_delivered = 0;
  prr_out = 0;
  credit = 0;
  pace_stamp = 0;
  pace_us = 0;
  pace_init = false;
  tlp_us = 0;
  tlp_live = false;
  tlp_end = 0;
  rack_us = 0;
  force = 0;
  one = 0;
  dsack = false;
  ds_le = 0;
  ds_re = 0;
}

SegOut::SegOut() : pcb(0), seq(0), data(0), len(0), flags(0), gso(0) {}

Pcb::Pcb()
    : gen(0),
      pool(0),
      spare_head(-1),
      spare_tail(-1),
      rcv_spare(0),
      rcv_hi(0),
      rcv_target(0),
      rcv_got(0),
      rcv_app(0),
      busy_rwnd(false),
      down_mark(0),
      down_delta(0),
      down_rate(0),
      busy_up(0),
      busy_dn(0),
      up_us(0),
      rcv_lazy(false),
      out(0),
#if !defined(_WIN32)
      pipe(0),
#endif
      track(0),
      sniff_proto(0) {
  Clear();
}

Pcb::~Pcb() { Clear(); }

void Pcb::Clear() {
  DetachOutbound(this);
  TrackClose(track);
  track = 0;
  sniff_proto = 0;
  state = kFree;
  gen = 0;
  their_be = 0;
  our_be = 0;
  their_port = 0;
  our_port = 0;
  iss = 0;
  una = 0;
  nxt = 0;
  buf_seq = 0;
  rcv_nxt = 0;
  snd_wnd = 0;
  mss = 0;
  last_wnd = 0;
  snd_scale = 0;
  rcv_scale = 0;
  cwnd = 0;
  ssthresh = 0;
  dup_acks = 0;
  fast = false;
  recover = 0;
  syn_ok = false;
  una_retx = false;
  fin_sent = false;
  fin_rcvd = false;
  fin_acked = false;
  fin_seq = 0;
  ack_due = false;
  batch_ack = false;
  decided = false;
  sniff_on = false;
  remote_eof = false;
  shutdown_sent = false;
  cong = static_cast<std::uint8_t>(kCongCubic);
  RtoInit(&rto);
  tx.Reset();
  timer_us = 0;
  tw_us = 0;
  sniff_us = 0;
  tx_us = 0;
  peer_us = 0;
  ka_due_us = 0;
  ka_probes = 0;
  buf.Clear(pool);
  hold.Clear(pool);
  FreeSpare(this);
  ooo.clear();
  ooo_bytes = 0;
  rcv_hi = 0;
  rcv_target = 0;
  rcv_got = 0;
  rcv_app = 0;
  busy_rwnd = false;
  down_mark = 0;
  down_delta = 0;
  down_rate = 0;
  busy_up = 0;
  busy_dn = 0;
  up_us = 0;
  rcv_lazy = false;
  bytes_up = 0;
  bytes_down = 0;
  domain.clear();
}

std::uint32_t RcvCap(const Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0) {
    return 0;
  }
  // 非忙：跟 netstack_conn（默认 256KB）。高 RTT 外站需要 >64KB BDP；
  // 8m 池下仍远小于忙窗，Alloc 失败自然限流。
  if (!pcb->busy_rwnd) {
    return pcb->pool->conn_cap;
  }
  std::uint32_t cap = kRcvBusyBytes;
  // 发送方向仍受 conn_cap；接收忙窗可单独到 1MB，但不改池复用语义。
  if (cap < pcb->pool->conn_cap) {
    cap = pcb->pool->conn_cap;
  }
  return cap;
}

std::uint32_t GoalOf(const Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0) {
    return 0;
  }
  std::uint32_t goal = pcb->rcv_target != 0 ? pcb->rcv_target : pcb->pool->rcv_init;
  const std::uint32_t cap = RcvCap(pcb);
  if (goal > cap) {
    goal = cap;
  }
  return goal;
}

std::uint16_t WireWnd(Host::Impl* host, Pcb* pcb, bool syn) {
  if (host == 0 || pcb == 0) {
    return 0;
  }
  if (syn) {
    std::uint32_t want = GoalOf(pcb);
    if (want > 65535u) {
      want = 65535u;
    }
    GrowSpare(host, pcb, want);
    std::uint32_t adv = RcvAvail(pcb);
    if (adv > 65535u) {
      adv = 65535u;
    }
    const std::uint32_t edge = pcb->rcv_nxt + adv;
    if (SeqLt(pcb->rcv_hi, edge)) {
      pcb->rcv_hi = edge;
    }
    return static_cast<std::uint16_t>(adv);
  }
  const std::uint32_t cap = RcvCap(pcb);
  const std::uint32_t held = pcb->hold.Size() + pcb->ooo_bytes;
  std::uint32_t cap_room = held >= cap ? 0 : cap - held;
  const std::uint32_t shift = pcb->snd_scale < 0 ? 0 :
      static_cast<std::uint32_t>(pcb->snd_scale);
  const std::uint32_t max_wire = 65535u << shift;
  if (cap_room > max_wire) {
    cap_room = max_wire;
  }
  std::uint32_t promised = 0;
  if (SeqLt(pcb->rcv_nxt, pcb->rcv_hi)) {
    promised = pcb->rcv_hi - pcb->rcv_nxt;
  }
  std::uint32_t want = GoalOf(pcb);
  if (want > cap_room) {
    want = cap_room;
  }
  if (want < promised) {
    want = promised;
  }
  if (want > cap) {
    want = cap;
  }
  std::uint32_t avail = 0;
  if (pcb->rcv_lazy) {
    // 预留已回收：右沿保持不动（不回缩也不扩大），到达时 BackPromised 再补块。
    avail = RcvAvail(pcb) > promised ? RcvAvail(pcb) : promised;
  } else {
    GrowSpare(host, pcb, want);
    avail = RcvAvail(pcb);
  }
  if (avail > want) {
    avail = want;
  }
  std::uint32_t wnd = shift >= 31 ? 0 : (avail >> shift);
  if (wnd > 65535u) {
    wnd = 65535u;
  }
  std::uint32_t edged = wnd << shift;
  if (edged < promised && promised <= avail) {
    std::uint32_t need = promised >> shift;
    if ((need << shift) < promised && need < 65535u) {
      ++need;
    }
    if ((need << shift) <= avail && need <= 65535u) {
      wnd = need;
      edged = need << shift;
    }
  }
  if (edged > promised) {
    pcb->rcv_hi = pcb->rcv_nxt + edged;
  }
  return static_cast<std::uint16_t>(wnd);
}

std::uint16_t SendMss(const Pcb* pcb) {
  if (pcb == 0 || pcb->mss == 0) {
    return 0;
  }
  std::uint16_t mss = pcb->mss;
  if (mss > 1460) {
    mss = 1460;
  }
  if (pcb->tx.ts_ok) {
    if (mss <= 12) {
      return 1;
    }
    mss = static_cast<std::uint16_t>(mss - 12);
  }
  return mss;
}

bool SendSeg(Host::Impl* host, const SegOut& in) {
  if (host == 0 || in.pcb == 0 || in.pcb->state == kFree) {
    return false;
  }
  Pcb* pcb = in.pcb;
  const bool syn = (in.flags & kTcpSyn) != 0;
  const std::uint16_t wnd = WireWnd(host, pcb, syn);
  std::uint16_t steady = wnd;
  if (syn) {
    if (RcvAvail(pcb) < pcb->mss) {
      return false;
    }
    steady = WireWnd(host, pcb, false);
  }
  TcpSeg seg;
  seg.src_be = pcb->our_be;
  seg.dst_be = pcb->their_be;
  seg.sport = pcb->our_port;
  seg.dport = pcb->their_port;
  seg.seq = in.seq;
  seg.ack = pcb->rcv_nxt;
  seg.flags = in.flags;
  seg.wnd = wnd;
  if (syn) {
    seg.mss = pcb->mss;
    if (seg.mss > 1460) {
      seg.mss = 1460;
    }
    seg.wscale = pcb->snd_scale;
    seg.sack_perm = true;
  }
  if (pcb->tx.ts_ok) {
    seg.ts_ok = true;
    seg.ts_val = TsNow(host);
    seg.ts_ecr = pcb->tx.ts_recent;
  }
  PutSack(pcb, &seg);
  seg.payload = in.len == 0 ? 0 : in.data;
  seg.len = in.len;
  seg.ip_id = host->ip_id++;
  SendSlab slab;
  const SendSlab* slab_ptr = 0;
  if (in.len != 0 && in.data == 0) {
    if (SeqLt(in.seq, pcb->buf_seq)) {
      return false;
    }
    const std::uint32_t off = in.seq - pcb->buf_seq;
    if (off > pcb->buf.Size() || in.len > pcb->buf.Size() - off) {
      return false;
    }
    pcb->buf.CollectSend(pcb->pool, off, static_cast<std::uint32_t>(in.len), &slab);
    if (slab.total == in.len) {
      slab_ptr = &slab;
    }
  }
  const int direct_rc = TryDirectTx(host, seg, slab_ptr, in.gso);
  if (direct_rc == 1) {
    pcb->last_wnd = steady;
    pcb->ack_due = false;
    pcb->batch_ack = false;
    return true;
  }
  if (direct_rc < 0) {
    return false;
  }
  if (in.len != 0 && seg.payload == 0) {
    seg.payload = BufAt(pcb, in.seq, static_cast<std::uint32_t>(in.len));
    if (seg.payload == 0) {
      return false;
    }
  }
  if (!Queue(host, seg, in.gso)) {
    pcb->ack_due = true;
    return false;
  }
  pcb->last_wnd = steady;
  pcb->ack_due = false;
  pcb->batch_ack = false;
  return true;
}

void EmitAck(Host::Impl* host, Pcb* pcb) {
  if (pcb == 0 || pcb->state == kFree) {
    return;
  }
  SegOut seg;
  seg.pcb = pcb;
  seg.seq = pcb->nxt;
  seg.flags = kTcpAck;
  SendSeg(host, seg);
}

void EmitRstAnon(Host::Impl* host, const TcpSeg& in) {
  // 绝不对 RST 回 RST（RFC 9293 3.10.7.1）。否则无主的 RST 两端互弹：CPE 上局域网设备的
  // fake-ip 地址（198.18.0.1 ↔ 198.18.0.11）被路由回 pcli0，栈线程每秒 3 万包、CPU 100%。
  if (host == 0 || (in.flags & kTcpRst) != 0) {
    return;
  }
  TcpSeg seg;
  seg.src_be = in.dst_be;
  seg.dst_be = in.src_be;
  seg.sport = in.dport;
  seg.dport = in.sport;
  seg.wnd = 0;
  seg.ip_id = host->ip_id++;
  if ((in.flags & kTcpAck) != 0) {
    seg.seq = in.ack;
    seg.flags = kTcpRst;
  } else {
    std::uint32_t span = static_cast<std::uint32_t>(in.len);
    if ((in.flags & kTcpSyn) != 0) {
      span += 1u;
    }
    if ((in.flags & kTcpFin) != 0) {
      span += 1u;
    }
    seg.seq = 0;
    seg.ack = in.seq + span;
    seg.flags = static_cast<std::uint8_t>(kTcpRst | kTcpAck);
  }
  Queue(host, seg, 0);
}

Pcb* Find(Host::Impl* host, const FlowKey& key) {
  if (host == 0 || host->pcb == 0) {
    return 0;
  }
  if (host->last_pcb != 0 && host->last_pcb->state != kFree) {
    Pcb* p = host->last_pcb;
    if (p->their_be == key.client_be && p->their_port == key.client_port &&
        p->our_be == key.dest_be && p->our_port == key.dest_port) {
      return p;
    }
  }
  const int limit = host->max_pcb_index;
  for (int i = 0; i <= limit; ++i) {
    Pcb& pcb = host->pcb[i];
    if (pcb.state == kFree) {
      continue;
    }
    if (pcb.their_be == key.client_be && pcb.their_port == key.client_port &&
        pcb.our_be == key.dest_be && pcb.our_port == key.dest_port) {
      host->last_pcb = &pcb;
      return &pcb;
    }
  }
  return 0;
}

Pcb* FindSeg(Host::Impl* host, const TcpSeg& seg) {
  FlowKey key;
  key.client_be = seg.src_be;
  key.client_port = seg.sport;
  key.dest_be = seg.dst_be;
  key.dest_port = seg.dport;
  return Find(host, key);
}

Pcb* Alloc(Host::Impl* host) {
  if (host == 0 || host->pcb == 0) {
    return 0;
  }
  for (int i = 0; i < host->cap; ++i) {
    if (host->pcb[i].state == kFree) {
      if (i > host->max_pcb_index) {
        host->max_pcb_index = i;
      }
      host->pcb[i].gen = ++host->next_gen;
      return &host->pcb[i];
    }
  }
  return 0;
}

void DetachOutbound(Pcb* pcb) {
  if (pcb == 0) {
    return;
  }
#if !defined(_WIN32)
  if (pcb->pipe != 0) {
    FlowPipe* held = pcb->pipe;
    pcb->pipe = 0;
    if (held->Idle()) {
      delete held;
    } else {
      held->Abandon();
    }
  }
#endif
  delete pcb->out;
  pcb->out = 0;
}

void FreePcb(Host::Impl* host, Pcb* pcb) {
  if (pcb == 0) {
    return;
  }
  if (host != 0 && host->last_pcb == pcb) {
    host->last_pcb = 0;
  }
  if (pcb->busy_rwnd && host != 0 && host->busy_rwnd_n > 0) {
    --host->busy_rwnd_n;
  }
  pcb->busy_rwnd = false;
  pcb->Clear();
  if (host != 0 && host->pcb != 0) {
    const int idx = static_cast<int>(pcb - host->pcb);
    if (idx >= 0 && idx == host->max_pcb_index) {
      while (host->max_pcb_index > 0 && host->pcb[host->max_pcb_index].state == kFree) {
        --host->max_pcb_index;
      }
    }
  }
}

void Kill(Host::Impl* host, Pcb* pcb, const char* why) {
  if (host == 0 || pcb == 0 || pcb->state == kFree) {
    return;
  }
  if (why != 0 && why[0] != '\0') {
    LogFlow(host, pcb, why);
  }
  SegOut seg;
  seg.pcb = pcb;
  seg.seq = pcb->nxt;
  seg.flags = static_cast<std::uint8_t>(kTcpRst | kTcpAck);
  SendSeg(host, seg);
  FreePcb(host, pcb);
}

void AcceptSyn(Host::Impl* host, const ParsedTcp& in) {
  const TcpSeg& seg = in.seg;
  if ((seg.flags & kTcpAck) != 0) {
    EmitRstAnon(host, seg);
    return;
  }
  FlowKey key;
  key.client_be = seg.src_be;
  key.client_port = seg.sport;
  key.dest_be = seg.dst_be;
  key.dest_port = seg.dport;
  Pcb* exist = Find(host, key);
  if (exist != 0) {
    if (exist->state == kSynRcvd) {
      SegOut syn;
      syn.pcb = exist;
      syn.seq = exist->iss;
      syn.flags = static_cast<std::uint8_t>(kTcpSyn | kTcpAck);
      SendSeg(host, syn);
    }
    return;
  }
  Pcb* pcb = Alloc(host);
  if (pcb == 0) {
    EmitRstAnon(host, seg);
    return;
  }
  pcb->state = kSynRcvd;
  pcb->their_be = seg.src_be;
  pcb->our_be = seg.dst_be;
  pcb->their_port = seg.sport;
  pcb->our_port = seg.dport;
  pcb->iss = host->isn;
  host->isn += 64000u;
  pcb->una = pcb->iss;
  pcb->nxt = pcb->iss + 1u;
  pcb->buf_seq = pcb->iss + 1u;
  pcb->rcv_nxt = seg.seq + 1u;
  pcb->snd_scale = seg.wscale < 0 ? -1 : static_cast<std::int8_t>(host->wscale);
  pcb->rcv_scale = seg.wscale < 0 ? 0 : static_cast<std::uint8_t>(seg.wscale);
  std::uint16_t mss = static_cast<std::uint16_t>(host->mss);
  if (seg.mss != 0 && seg.mss < mss) {
    mss = seg.mss;
  }
  if (mss < 536u) {
    mss = 536u;
  }
  pcb->mss = mss;
  pcb->cong = static_cast<std::uint8_t>(host->cong);
  pcb->tx.sack_ok = seg.sack_perm;
  if (seg.ts_ok) {
    pcb->tx.ts_ok = true;
    pcb->tx.ts_recent = seg.ts_val;
  }
  pcb->cwnd = 10u * pcb->mss;
  pcb->ssthresh = kInitSsthresh;
  pcb->snd_wnd = seg.wnd;
  RtoInit(&pcb->rto);
  pcb->sniff_us = host->now_us + kSniffUs;
  pcb->tx_us = host->now_us;
  pcb->timer_us = host->now_us + pcb->rto.rto_us;
  pcb->rcv_hi = pcb->rcv_nxt;
  pcb->rcv_target = pcb->pool == 0 ? 0 : pcb->pool->rcv_init;
  pcb->up_us = host->now_us;
  pcb->rcv_got = 0;
  pcb->rcv_app = 0;
  SegOut syn;
  syn.pcb = pcb;
  syn.seq = pcb->iss;
  syn.flags = static_cast<std::uint8_t>(kTcpSyn | kTcpAck);
  if (!SendSeg(host, syn)) {
    FreePcb(host, pcb);
    EmitRstAnon(host, seg);
    return;
  }
  const bool sniff =
      !host->test_app && host->rules != 0 && host->rules->SniffEnabled();
  if (host->test_app || !sniff) {
    pcb->decided = true;
    if (!host->test_app) {
      Dial(host, pcb, std::string());
    }
  } else {
    pcb->sniff_on = true;
    LogFlow(host, pcb, "sniff");
  }
}

void AdaptRwnd(Host::Impl* host) {
  if (host == 0 || host->pcb == 0 || !host->busy_rwnd_on) {
    return;
  }
  if (host->rwnd_sample_us != 0 &&
      host->now_us >= host->rwnd_sample_us &&
      host->now_us - host->rwnd_sample_us < kBusySampleUs) {
    return;
  }
  std::uint64_t dt = kBusySampleUs;
  if (host->rwnd_sample_us != 0 && host->now_us > host->rwnd_sample_us) {
    dt = host->now_us - host->rwnd_sample_us;
  }
  host->rwnd_sample_us = host->now_us;
  const int limit = host->max_pcb_index;
  for (int i = 0; i <= limit; ++i) {
    Pcb* pcb = &host->pcb[i];
    if (pcb->state != kEst) {
      if (pcb->busy_rwnd) {
        pcb->busy_rwnd = false;
        if (host->busy_rwnd_n > 0) {
          --host->busy_rwnd_n;
        }
        if (pcb->pool != 0) {
          pcb->rcv_target = pcb->pool->rcv_init;
        }
      }
      continue;
    }
    std::uint64_t delta = 0;
    if (pcb->bytes_down >= pcb->down_mark) {
      delta = pcb->bytes_down - pcb->down_mark;
    }
    pcb->down_mark = pcb->bytes_down;
    pcb->down_delta = delta;
    std::uint64_t rate64 = 0;
    if (dt > 0) {
      rate64 = delta * 1000000ull / dt;
    }
    if (rate64 > 0xffffffffull) {
      rate64 = 0xffffffffull;
    }
    pcb->down_rate = static_cast<std::uint32_t>(rate64);
    if (pcb->down_rate >= kBusyDownBps) {
      if (pcb->busy_up < 255) {
        ++pcb->busy_up;
      }
      pcb->busy_dn = 0;
    } else {
      if (pcb->busy_dn < 255) {
        ++pcb->busy_dn;
      }
      pcb->busy_up = 0;
    }
    if (!pcb->busy_rwnd && pcb->busy_up >= static_cast<std::uint8_t>(kBusyPromoteN) &&
        host->busy_rwnd_n < kBusyMaxFlows) {
      const std::uint32_t prev = pcb->rcv_target != 0 ? pcb->rcv_target : pcb->pool->rcv_init;
      pcb->rcv_target = kRcvBusyBytes;
      // 先占位再长窗；Alloc 失败则撤回，不占 busy 名额。
      pcb->busy_rwnd = true;
      ++host->busy_rwnd_n;
      GrowSpare(host, pcb, kRcvBusyBytes);
      if (RcvAvail(pcb) < kRcvBusyBytes) {
        pcb->busy_rwnd = false;
        --host->busy_rwnd_n;
        pcb->rcv_target = prev;
        pcb->busy_up = 0;
      } else {
        pcb->ack_due = true;
      }
    } else if (pcb->busy_rwnd &&
               pcb->busy_dn >= static_cast<std::uint8_t>(kBusyDemoteN)) {
      pcb->busy_rwnd = false;
      if (host->busy_rwnd_n > 0) {
        --host->busy_rwnd_n;
      }
      // 降回非忙天花板（conn_cap），勿压到 rcv_init，否则高 RTT 再爬一轮。
      pcb->rcv_target = pcb->pool->conn_cap;
      // 已通告右沿不回缩；块留到连接关闭。只停止继续长大窗。
    }
  }
}


}  // namespace detail

Host::Impl::Impl()
    : pcb(0),
      cap(0),
      max_pcb_index(0),
      next_gen(0),
      test_app(false),
      mss(1460),
      wscale(7),
      cong(kCongCubic),
      gso(false),
      rules(0),
      now_us(0),
      isn(1000),
      ip_id(1),
      bytes_up(0),
      bytes_down(0),
      retrans(0),
      busy_rwnd_on(false),
      busy_rwnd_n(0),
      rwnd_sample_us(0),
      outq_head(0),
      tx_sink(0),
      tx_ctx(0),
      tx_csum_offload(false),
      tx_blocked(false),
      tx_failed(false),
      in_batch(false),
      last_pcb(0) {
  cfg_epoch = 0;
  wire = 0;
#if defined(PCLI_HAS_XHTTP)
  XhttpPool::SetCurrent(&xhttp);
#endif
}

Host::Impl::~Impl() {
  last_pcb = 0;
  delete[] pcb;
  pcb = 0;
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
