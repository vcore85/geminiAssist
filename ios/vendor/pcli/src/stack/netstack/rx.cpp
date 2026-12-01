#include "internal.hpp"

#include "pcli/stack/netstack/seq.hpp"
#if !defined(_WIN32)
#include "pcli/stack/wire.hpp"
#endif

#include <utility>

namespace pcli {
namespace stack {
namespace netstack {
namespace detail {
namespace {

std::uint32_t PeerWnd(const Pcb* pcb, std::uint16_t raw) {
  std::uint32_t wnd = raw;
  if (pcb->syn_ok && pcb->rcv_scale != 0) {
    wnd <<= pcb->rcv_scale;
  }
  return wnd;
}

std::uint32_t Avail(const Pcb* pcb) { return RcvAvail(pcb); }

void EnterTimeWait(Host::Impl* host, Pcb* pcb) {
  // LAN 已关闭，出站可能还有刚接收的上行字节。留给 Pump 排空并转 TIME-WAIT。
  if (pcb->out != 0 && (!pcb->shutdown_sent || !pcb->out->CanReleaseAfterHalfClose())) {
    return;
  }
#if !defined(_WIN32)
  if (pcb->pipe != 0 && (!pcb->pipe->UpFinDone() || pcb->pipe->DownSize() != 0)) {
    return;
  }
#endif
  pcb->state = kTimeWait;
  pcb->tw_us = host->now_us + kTimeWaitUs;
  pcb->timer_us = 0;
  DetachOutbound(pcb);
}

void ApplyFin(Host::Impl* host, Pcb* pcb) {
  if (pcb->fin_rcvd) {
    return;
  }
  pcb->fin_rcvd = true;
  pcb->rcv_nxt += 1u;
  pcb->ack_due = true;
  if (pcb->state == kEst) {
    pcb->state = kCloseWait;
  } else if (pcb->state == kFinWait1) {
    pcb->state = kClosing;
  } else if (pcb->state == kFinWait2) {
    pcb->state = kClosing;
    EnterTimeWait(host, pcb);
  }
}

void NoteFinAck(Host::Impl* host, Pcb* pcb) {
  if (!pcb->fin_sent || pcb->fin_acked || !SeqLt(pcb->fin_seq, pcb->una)) {
    return;
  }
  pcb->fin_acked = true;
  if (pcb->state == kFinWait1) {
    pcb->state = kFinWait2;
    return;
  }
  if (pcb->state == kClosing || pcb->state == kLastAck) {
    EnterTimeWait(host, pcb);
  }
}

void Consume(Pcb* pcb, std::uint32_t ack) {
  if (SeqLt(pcb->buf_seq, ack) && !pcb->buf.Empty()) {
    std::uint32_t take = ack - pcb->buf_seq;
    if (take > pcb->buf.Size()) {
      take = pcb->buf.Size();
    }
    pcb->buf.Drop(pcb->pool, take, 0);
    pcb->buf_seq += take;
  }
  pcb->una = ack;
}

void Sample(Host::Impl* host, Pcb* pcb, bool retx) {
  if (!retx && host->now_us >= pcb->tx_us) {
    std::uint64_t delta = host->now_us - pcb->tx_us;
    if (delta == 0) {
      delta = 100u;
    }
    if (delta < 60000000ull) {
      RtoNoteSample(&pcb->rto, static_cast<std::uint32_t>(delta));
      return;
    }
  }
  pcb->rto.backoff = 0;
}

void Arm(Host::Impl* host, Pcb* pcb) {
  pcb->timer_us = host->now_us + pcb->rto.rto_us;
}

bool Handshake(Host::Impl* host, Pcb* pcb, const TcpSeg& seg) {
  if (seg.ack != pcb->iss + 1u) {
    Kill(host, pcb, "bad ack");
    return false;
  }
  pcb->syn_ok = true;
  pcb->una = pcb->iss + 1u;
  pcb->state = kEst;
  if (pcb->peer_us == 0) {
    pcb->peer_us = host->now_us;
  }
  pcb->snd_wnd = PeerWnd(pcb, seg.wnd);
  Sample(host, pcb, pcb->una_retx);
  pcb->una_retx = false;
  pcb->dup_acks = 0;
  pcb->timer_us = 0;
  pcb->last_wnd = WireWnd(host, pcb, false);
  return true;
}

void CountDup(Host::Impl* host, Pcb* pcb) {
  if (pcb->nxt == pcb->una) {
    return;
  }
  pcb->dup_acks += 1;
  if (!pcb->fast && pcb->dup_acks >= 3) {
    MarkHead(pcb);
    EnterLoss(host, pcb);
  }
}

void OnDup(Host::Impl* host, Pcb* pcb, const TcpSeg& seg) {
  const std::uint32_t wnd = PeerWnd(pcb, seg.wnd);
  if (pcb->snd_wnd == 0 && seg.ack == pcb->una) {
    // 探测应答证明对端仍活着；零窗口不是网络丢包，也不是快速重传的 dup ACK。
    pcb->rto.backoff = 0;
    pcb->dup_acks = 0;
    if (wnd != 0 && pcb->nxt != pcb->una) {
      // 探测字节没有被接收，窗口重开时先补它，不能等退避后的 RTO。
      MarkHead(pcb);
      pcb->tx.force = 1;
    }
    pcb->snd_wnd = wnd;
    return;
  }
  const bool bare = seg.len == 0 && (seg.flags & kTcpFin) == 0;
  if (!bare || wnd != pcb->snd_wnd) {
    pcb->snd_wnd = wnd;
    pcb->dup_acks = 0;
    return;
  }
  if (seg.sack_n != 0) {
    return;
  }
  CountDup(host, pcb);
}

struct Adv {
  std::uint32_t got;
  bool leave;
  Adv() : got(0), leave(false) {}
};

void NoteAdvance(Host::Impl* host, Pcb* pcb, const Adv& adv) {
  const std::uint32_t got = adv.got;
  const bool exit_fast = adv.leave;
  NoteFinAck(host, pcb);
  if (pcb->state == kTimeWait) {
    return;
  }
  if (exit_fast) {
    pcb->fast = false;
    if (pcb->cong != kCongBbr) {
      pcb->cwnd = pcb->ssthresh;
      if (pcb->cwnd < pcb->mss) {
        pcb->cwnd = pcb->mss;
      }
      pcb->tx.cubic.epoch = false;
    }
  }
  pcb->dup_acks = 0;
  pcb->una_retx = false;
  if (!pcb->fast || pcb->cong == kCongBbr) {
    GrowCwnd(pcb, got, host->now_us);
  } else {
    pcb->tx.prr_delivered += got;
  }
  if (pcb->nxt == pcb->una) {
    pcb->timer_us = 0;
  } else {
    pcb->tx_us = host->now_us;
    Arm(host, pcb);
  }
}

void OnAck(Host::Impl* host, Pcb* pcb, const TcpSeg& seg) {
  if ((seg.flags & kTcpAck) == 0) {
    return;
  }
  if (!pcb->syn_ok) {
    Handshake(host, pcb, seg);
    return;
  }
  if (SeqLt(pcb->nxt, seg.ack)) {
    pcb->ack_due = true;
    return;
  }
  if (SeqLt(seg.ack, pcb->una)) {
    return;
  }
  const bool newer = SeqLt(pcb->una, seg.ack);
  const bool was_fast = pcb->fast;
  std::uint32_t got = 0;
  if (newer) {
    pcb->snd_wnd = PeerWnd(pcb, seg.wnd);
    got = DropSnd(host, pcb, seg.ack);
    Consume(pcb, seg.ack);
    if (pcb->tx.tlp_live && !SeqLt(seg.ack, pcb->tx.tlp_end)) {
      pcb->tx.tlp_live = false;
    }
  }
  const std::uint32_t sacked = ApplySack(host, pcb, seg);
  SweepLoss(host, pcb);
  if (!pcb->fast && HasLost(pcb)) {
    EnterLoss(host, pcb);
  }
  if (!newer) {
    OnDup(host, pcb, seg);
  }
  if (pcb->state == kTimeWait || pcb->state == kFree) {
    return;
  }
  if (!newer && !was_fast && pcb->fast) {
    pcb->tx.prr_delivered += sacked;
    return;
  }
  if (!newer) {
    if (pcb->fast) {
      pcb->tx.prr_delivered += sacked;
    }
    return;
  }
  const bool leave = was_fast && !SeqLt(seg.ack, pcb->recover);
  Adv adv;
  adv.got = got + sacked;
  adv.leave = leave;
  NoteAdvance(host, pcb, adv);
}

const std::size_t kMaxOooSegs = 64u;

std::uint32_t OooBlockBytes(std::uint32_t len) {
  if (len == 0) {
    return 0;
  }
  const std::uint32_t blocks = (len + kBlockBytes - 1u) / kBlockBytes;
  return blocks * kBlockBytes;
}

void PullOoo(Host::Impl* host, Pcb* pcb) {
  while (!pcb->ooo.empty()) {
    bool moved = false;
    for (std::size_t i = 0; i < pcb->ooo.size(); ) {
      Block& block = pcb->ooo[i];
      const std::uint32_t full = block.data.Size();
      const std::uint32_t end = block.seq + full;
      if (!SeqLt(pcb->rcv_nxt, end)) {
        const bool fin = block.fin;
        pcb->ooo_bytes -= full;
        pcb->ooo.erase(pcb->ooo.begin() + static_cast<std::ptrdiff_t>(i));
        if (fin && end == pcb->rcv_nxt) {
          ApplyFin(host, pcb);
        }
        moved = true;
        continue;
      }
      ++i;
    }
    for (std::size_t i = 0; i < pcb->ooo.size(); ++i) {
      Block& block = pcb->ooo[i];
      if (SeqLt(pcb->rcv_nxt, block.seq)) {
        continue;
      }
      const std::uint32_t full = block.data.Size();
      const std::uint32_t skip = pcb->rcv_nxt - block.seq;
      if (skip > 0) {
        block.data.Drop(pcb->pool, skip, 0);
      }
      const std::uint32_t left = block.data.Size();
      pcb->hold.Take(pcb->pool, &block.data);
      pcb->rcv_nxt += left;
      NoteFilled(pcb, left);
      const bool fin = block.fin;
      pcb->ooo_bytes -= full;
      pcb->ooo.erase(pcb->ooo.begin() + static_cast<std::ptrdiff_t>(i));
      pcb->ack_due = true;
      if (fin) {
        ApplyFin(host, pcb);
      }
      moved = true;
      break;
    }
    if (!moved) {
      return;
    }
  }
}

struct RxIn {
  std::uint32_t seq;
  const std::uint8_t* data;
  std::size_t len;
  bool fin;
  RxIn() : seq(0), data(0), len(0), fin(false) {}
};

void StoreOoo(Pcb* pcb, const RxIn& in) {
  if (pcb == 0 || pcb->pool == 0 || pcb->ooo.size() >= kMaxOooSegs) {
    return;
  }
  const std::uint32_t len = static_cast<std::uint32_t>(in.len);
  const std::uint32_t in_end = in.seq + len;
  std::uint32_t ooo_blk_bytes = 0;
  for (std::size_t i = 0; i < pcb->ooo.size(); ++i) {
    Block& b = pcb->ooo[i];
    const std::uint32_t b_len = b.data.Size();
    const std::uint32_t b_end = b.seq + b_len;
    if (!SeqLt(in.seq, b.seq) && !SeqLt(b_end, in_end)) {
      if (!in.fin || b.fin) {
        return;
      }
      if (in_end == b_end) {
        b.fin = true;
        return;
      }
    }
    ooo_blk_bytes += OooBlockBytes(b_len);
  }
  const std::uint32_t cap = RcvCap(pcb);
  const std::uint32_t add_blk = OooBlockBytes(len);
  if (cap == 0 || add_blk > cap || ooo_blk_bytes + add_blk > cap) {
    return;
  }
  const std::uint32_t used = pcb->hold.Size() + pcb->ooo_bytes + len;
  if (used > cap) {
    return;
  }
  Block block;
  block.seq = in.seq;
  block.fin = in.fin;
  block.pool = pcb->pool;
  if (len != 0 && in.data != 0) {
    if (block.data.Append(pcb->pool, in.data, len) != len) {
      return;
    }
  }
  pcb->ooo_bytes += block.data.Size();
  pcb->ooo.push_back(std::move(block));
}

void TakeData(Host::Impl* host, Pcb* pcb, const RxIn& in) {
  if (pcb->fin_rcvd) {
    pcb->ack_due = true;
    return;
  }
  const std::uint32_t span = static_cast<std::uint32_t>(in.len) + (in.fin ? 1u : 0u);
  if (span == 0) {
    return;
  }
  RxIn cur = in;
  const std::uint32_t end = cur.seq + span;
  if (!SeqLt(pcb->rcv_nxt, end)) {
    if (cur.len > 0) {
      pcb->tx.dsack = true;
      pcb->tx.ds_le = cur.seq;
      pcb->tx.ds_re = cur.seq + static_cast<std::uint32_t>(cur.len);
    }
    if (cur.fin && cur.seq + static_cast<std::uint32_t>(cur.len) == pcb->rcv_nxt) {
      ApplyFin(host, pcb);
    } else {
      pcb->ack_due = true;
    }
    return;
  }
  if (SeqLt(cur.seq, pcb->rcv_nxt)) {
    const std::uint32_t skip = pcb->rcv_nxt - cur.seq;
    if (skip >= cur.len) {
      if (cur.fin && cur.seq + static_cast<std::uint32_t>(cur.len) == pcb->rcv_nxt) {
        ApplyFin(host, pcb);
      }
      return;
    }
    cur.data += skip;
    cur.len -= skip;
    cur.seq = pcb->rcv_nxt;
  }
  BackPromised(host, pcb, cur.seq + static_cast<std::uint32_t>(cur.len));
  std::uint32_t avail = Avail(pcb);
  if (avail == 0 && !(cur.len == 0 && cur.fin && cur.seq == pcb->rcv_nxt)) {
    pcb->ack_due = true;
    return;
  }
  if (avail > 0 && !SeqLt(cur.seq, pcb->rcv_nxt + avail)) {
    pcb->ack_due = true;
    return;
  }
  if (cur.len > avail) {
    cur.len = avail;
    cur.fin = false;
  }
  if (cur.seq == pcb->rcv_nxt) {
    // 纯明文直连快路径：hold 为空时直接从 TUN 读缓冲写入远端 socket，免去 FillHold 拷贝与块分配。
    if (cur.len > 0 && !host->test_app && pcb->decided && pcb->hold.Empty() && pcb->out != 0 &&
        pcb->out->IsPlainDirect()) {
      const int w = pcb->out->WriteApp(cur.data, cur.len);
      if (w < 0) {
        Kill(host, pcb, "outbound dead");
        return;
      }
      if (w > 0) {
        const std::uint32_t sent = static_cast<std::uint32_t>(w);
        pcb->rcv_nxt += sent;
        pcb->up_us = host->now_us;
        pcb->rcv_lazy = false;
        NoteFilled(pcb, sent);
        NoteDrained(pcb, sent);
        host->bytes_up += sent;
        pcb->bytes_up += sent;
        TrackUp(pcb->track, sent);
        pcb->ack_due = true;
        cur.data += sent;
        cur.len -= sent;
        cur.seq = pcb->rcv_nxt;
        if (cur.len == 0) {
          if (cur.fin) {
            ApplyFin(host, pcb);
          }
          if (!pcb->ooo.empty()) {
            PullOoo(host, pcb);
          }
          return;
        }
      }
    }
    const std::uint32_t got = FillHold(pcb, cur.data, static_cast<std::uint32_t>(cur.len));
    if (got == 0 && cur.len != 0) {
      pcb->ack_due = true;
      return;
    }
    pcb->rcv_nxt += got;
    if (got > 0) {
      // 有上行数据：恢复正常预留（rcv_init 起），重新计空闲。
      pcb->up_us = host->now_us;
      pcb->rcv_lazy = false;
    }
    NoteFilled(pcb, got);
    pcb->ack_due = true;
    if (cur.fin && got == cur.len) {
      ApplyFin(host, pcb);
    }
    if (!pcb->ooo.empty()) {
      PullOoo(host, pcb);
    }
    return;
  }
  StoreOoo(pcb, cur);
  pcb->ack_due = true;
}

void NotePeer(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0) {
    return;
  }
  // 关闭中状态也记对端活动时刻，FinIdle 据此回收；保活只在 EST 跑。
  pcb->peer_us = host->now_us;
  if (pcb->state != kEst) {
    return;
  }
  pcb->ka_probes = 0;
  pcb->ka_due_us = 0;
}

bool RstHits(const Pcb* pcb, const TcpSeg& seg) {
  if (pcb->state == kSynRcvd) {
    if ((seg.flags & kTcpAck) != 0 && !SeqLt(seg.ack, pcb->una) && !SeqLt(pcb->nxt, seg.ack)) {
      return true;
    }
    return seg.seq == pcb->rcv_nxt;
  }
  std::uint32_t wnd = Avail(pcb);
  if (SeqLt(pcb->rcv_nxt, pcb->rcv_hi)) {
    const std::uint32_t promised = pcb->rcv_hi - pcb->rcv_nxt;
    if (promised > wnd) {
      wnd = promised;
    }
  }
  if (wnd == 0) {
    return seg.seq == pcb->rcv_nxt;
  }
  return !SeqLt(seg.seq, pcb->rcv_nxt) && SeqLt(seg.seq, pcb->rcv_nxt + wnd);
}

}  // namespace

void OnSegment(Host::Impl* host, Pcb* pcb, const ParsedTcp& in) {
  if (host == 0 || pcb == 0 || pcb->state == kFree) {
    return;
  }
  const TcpSeg& seg = in.seg;
  if (pcb->state == kTimeWait) {
    if ((seg.flags & (kTcpFin | kTcpSyn)) != 0 && (seg.flags & kTcpRst) == 0) {
      EmitAck(host, pcb);
    }
    return;
  }
  if ((seg.flags & kTcpRst) != 0) {
    if (RstHits(pcb, seg)) {
      FreePcb(host, pcb);
    }
    return;
  }
  if ((seg.flags & kTcpSyn) != 0 && pcb->state == kSynRcvd) {
    SegOut syn;
    syn.pcb = pcb;
    syn.seq = pcb->iss;
    syn.flags = static_cast<std::uint8_t>(kTcpSyn | kTcpAck);
    SendSeg(host, syn);
    return;
  }
  if (pcb->tx.ts_ok && seg.ts_ok && pcb->syn_ok && seg.seq != pcb->rcv_nxt) {
    if (static_cast<std::int32_t>(pcb->tx.ts_recent - seg.ts_val) > 0) {
      pcb->ack_due = true;
      EmitAck(host, pcb);
      return;
    }
  }
  if (pcb->tx.ts_ok && seg.ts_ok) {
    if (static_cast<std::int32_t>(seg.ts_val - pcb->tx.ts_recent) >= 0) {
      pcb->tx.ts_recent = seg.ts_val;
    }
  }
  if ((seg.flags & kTcpAck) != 0) {
    OnAck(host, pcb, seg);
    if (pcb->state == kFree || pcb->state == kTimeWait) {
      return;
    }
  }
  if (!pcb->syn_ok) {
    return;
  }
  if (seg.len != 0 || (seg.flags & kTcpFin) != 0) {
    RxIn rx;
    rx.seq = seg.seq;
    rx.data = seg.payload;
    rx.len = seg.len;
    rx.fin = (seg.flags & kTcpFin) != 0;
    TakeData(host, pcb, rx);
    if (pcb->state == kFree) {
      return;
    }
  }
  Pump(host, pcb);
  if (pcb->state == kFree) {
    return;
  }
  if (pcb->ack_due) {
    const bool immediate =
        !host->in_batch || !pcb->ooo.empty() || pcb->fin_rcvd || pcb->state != kEst ||
        (pcb->last_wnd == 0 && WireWnd(host, pcb, false) > 0);
    if (immediate) {
      EmitAck(host, pcb);
    } else if (!pcb->batch_ack) {
      pcb->batch_ack = true;
      host->ack_pending.push_back(static_cast<int>(pcb - host->pcb));
    }
  }
  if (pcb->state == kFree || pcb->state == kTimeWait) {
    return;
  }
  NotePeer(host, pcb);
}

}  // namespace detail
}  // namespace netstack
}  // namespace stack
}  // namespace pcli
