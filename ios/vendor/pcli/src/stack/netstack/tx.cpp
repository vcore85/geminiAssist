#include "internal.hpp"

#include "pcli/stack/netstack/seq.hpp"

namespace pcli {
namespace stack {
namespace netstack {
namespace detail {

const std::uint8_t* BufAt(const Pcb* pcb, std::uint32_t seq, std::uint32_t n) {
  if (pcb == 0 || pcb->pool == 0 || n == 0 || SeqLt(seq, pcb->buf_seq)) {
    return 0;
  }
  const std::uint32_t off = seq - pcb->buf_seq;
  if (off > pcb->buf.Size() || n > pcb->buf.Size() - off) {
    return 0;
  }
  return pcb->buf.Span(pcb->pool, off, n);
}

namespace {

std::uint32_t Unsent(const Pcb* pcb) {
  if (!pcb->syn_ok || pcb->buf.Empty()) {
    return 0;
  }
  std::uint32_t sent_end = pcb->nxt;
  if (pcb->fin_sent && !SeqLt(sent_end, pcb->fin_seq)) {
    sent_end = pcb->fin_seq;
  }
  const std::uint32_t data_end = pcb->buf_seq + pcb->buf.Size();
  if (!SeqLt(sent_end, data_end)) {
    return 0;
  }
  return data_end - sent_end;
}

void Arm(Host::Impl* host, Pcb* pcb) { pcb->timer_us = host->now_us + pcb->rto.rto_us; }

struct OutPiece {
  Pcb* pcb;
  std::uint32_t seq;
  std::size_t len;
  bool fin;
  std::uint16_t gso;
};

struct PieceTail {
  std::uint32_t seq;
  std::size_t len;
  bool fin;
  std::uint16_t gso;
  PieceTail() : seq(0), len(0), fin(false), gso(0) {}
};

bool Emit(Host::Impl* host, const OutPiece& piece);

bool EmitAt(Host::Impl* host, Pcb* pcb, const PieceTail& tail) {
  OutPiece piece;
  piece.pcb = pcb;
  piece.seq = tail.seq;
  piece.len = tail.len;
  piece.fin = tail.fin;
  piece.gso = tail.gso;
  return Emit(host, piece);
}

bool Emit(Host::Impl* host, const OutPiece& piece) {
  Pcb* pcb = piece.pcb;
  const std::uint32_t seq = piece.seq;
  const std::size_t n = piece.len;
  const bool fin = piece.fin;
  SegOut seg;
  seg.pcb = pcb;
  seg.seq = seq;
  seg.len = n;
  seg.gso = piece.gso;
  seg.data = 0;
  if (n != 0 && (host->tx_sink == 0 || !host->tx_csum_offload)) {
    seg.data = BufAt(pcb, seq, static_cast<std::uint32_t>(n));
    if (seg.data == 0) {
      return false;
    }
  }
  seg.flags = kTcpAck;
  if (n != 0) {
    seg.flags = static_cast<std::uint8_t>(seg.flags | kTcpPsh);
  }
  if (fin) {
    seg.flags = static_cast<std::uint8_t>(seg.flags | kTcpFin);
  }
  if (!SendSeg(host, seg)) {
    return false;
  }
  Sent sent;
  sent.seq = seq;
  sent.len = static_cast<std::uint32_t>(n);
  sent.fin = fin;
  RememberSend(host, pcb, sent);
  return true;
}

void MarkFin(Host::Impl* host, Pcb* pcb, std::uint32_t seq) {
  pcb->fin_sent = true;
  pcb->fin_seq = seq;
  pcb->nxt = seq + 1u;
  if (pcb->state == kEst) {
    pcb->state = kFinWait1;
  } else if (pcb->state == kCloseWait) {
    pcb->state = kLastAck;
  }
  // 从发 FIN 起重新计 FinIdle：长期空闲的 EST 刚关时不能被立刻回收。
  pcb->peer_us = host->now_us;
}

bool WantFin(const Pcb* pcb) { return pcb->remote_eof && !pcb->fin_sent && pcb->syn_ok; }

std::uint32_t WinRoom(const Pcb* pcb) {
  std::uint32_t pipe = PipeOf(pcb);
  if (pcb->fast && pcb->cong != kCongBbr) {
    const int allow = PrrAllow(pcb);
    if (allow <= 0) {
      return 0;
    }
    const std::uint32_t wnd_room = pipe >= pcb->snd_wnd ? 0 : pcb->snd_wnd - pipe;
    const std::uint32_t prr = static_cast<std::uint32_t>(allow);
    return wnd_room < prr ? wnd_room : prr;
  }
  std::uint32_t win = pcb->cwnd;
  if (pcb->snd_wnd < win) {
    win = pcb->snd_wnd;
  }
  if (pipe >= win) {
    return 0;
  }
  return win - pipe;
}

struct Budget {
  std::uint32_t n;
  bool fin;
  std::uint16_t gso;
  Budget() : n(0), fin(false), gso(0) {}
};

Budget PickLen(const Host::Impl* host, const Pcb* pcb, std::uint32_t room) {
  Budget out;
  const std::uint16_t mss = SendMss(pcb);
  if (room == 0 || mss == 0) {
    return out;
  }
  const std::uint32_t off = pcb->nxt - pcb->buf_seq;
  if (off > pcb->buf.Size()) {
    return out;
  }
  std::uint32_t left = pcb->buf.Size() - off;
  if (left == 0) {
    return out;
  }
  std::uint32_t n = left;
  if (n > room) {
    n = room;
  }
  const bool paced =
      pcb->rto.srtt_us != 0 && (pcb->cong == kCongBbr || pcb->rto.srtt_us >= 2000u);
  if (paced) {
    if (PipeOf(pcb) == 0 && pcb->tx.credit < mss) {
      const_cast<Pcb*>(pcb)->tx.credit = mss;
    }
    if (n > pcb->tx.credit) {
      n = pcb->tx.credit;
    }
  }
  if (host->gso && n > mss) {
    const std::uint32_t hdr = (pcb->tx.ts_ok || pcb->tx.sack_ok) ? 60u : 40u;
    std::uint32_t cap = GsoPayload(mss, hdr);
    if (n > cap) {
      n = cap;
    }
    n = (n / mss) * mss;
    if (n > mss) {
      out.gso = mss;
    }
  } else if (n > mss) {
    n = mss;
  }
  if (n == 0) {
    return out;
  }
  const bool last = off + n == pcb->buf.Size();
  if (last && WantFin(pcb) && n > mss) {
    n = n - mss;
    if (n > mss) {
      out.gso = mss;
    } else {
      out.gso = 0;
    }
  }
  const std::uint32_t pipe = PipeOf(pcb);
  if (n < mss && pipe > 0 && !pcb->remote_eof) {
    return out;
  }
  out.n = n;
  out.fin = off + n == pcb->buf.Size() && WantFin(pcb);
  if (out.fin) {
    out.gso = 0;
    if (out.n > mss) {
      out.n = mss;
      out.fin = off + out.n == pcb->buf.Size() && WantFin(pcb);
    }
  }
  return out;
}

void NoteBbrSend(Host::Impl* host, Pcb* pcb, std::uint32_t nxt_before) {
  if (pcb->cong != kCongBbr) {
    return;
  }
  if (Unsent(pcb) == 0 && PipeOf(pcb) < pcb->cwnd) {
    for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
      SndSeg& seg = pcb->tx.snd[i];
      if (seg.xmit == 1 && seg.xmit_us == host->now_us) {
        seg.app_lim = 1;
      }
    }
  }
  if (pcb->nxt != nxt_before) {
    BbrOnSend(&pcb->tx.bbr, pcb->nxt);
  }
}

void Spend(Pcb* pcb, std::uint32_t n) {
  if (pcb->rto.srtt_us == 0) {
    return;
  }
  if (pcb->tx.credit > n) {
    pcb->tx.credit -= n;
  } else {
    pcb->tx.credit = 0;
  }
}

bool SendLost(Host::Impl* host, Pcb* pcb, const Sent& lost) {
  PieceTail tail;
  tail.seq = lost.seq;
  tail.len = lost.len;
  tail.fin = lost.fin;
  if (!EmitAt(host, pcb, tail)) {
    return false;
  }
  const std::uint32_t n = lost.len + (lost.fin ? 1u : 0u);
  Spend(pcb, n);
  pcb->tx.prr_out += n;
  return true;
}

}  // namespace

void Retx(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || pcb->state == kFree || pcb->state == kTimeWait) {
    return;
  }
  ++host->retrans;
  pcb->una_retx = true;
  if (!pcb->syn_ok) {
    SegOut syn;
    syn.pcb = pcb;
    syn.seq = pcb->iss;
    syn.flags = static_cast<std::uint8_t>(kTcpSyn | kTcpAck);
    if (!SendSeg(host, syn)) {
      Arm(host, pcb);
      return;
    }
    Arm(host, pcb);
    return;
  }
  Sent lost;
  if (!TakeLost(pcb, &lost)) {
    if (pcb->buf.Empty()) {
      if (pcb->fin_sent && pcb->una == pcb->fin_seq) {
        PieceTail tail;
        tail.seq = pcb->fin_seq;
        tail.fin = true;
        if (!EmitAt(host, pcb, tail)) {
          Arm(host, pcb);
          return;
        }
        Arm(host, pcb);
      }
      return;
    }
    lost.seq = pcb->buf_seq;
    std::uint32_t n = pcb->buf.Size();
    const std::uint16_t mss = SendMss(pcb);
    if (mss != 0 && n > mss) {
      n = mss;
    }
    lost.len = n;
    lost.fin = WantFin(pcb) && n == pcb->buf.Size();
  }
  if (pcb->snd_wnd == 0 && lost.len > 0) {
    lost.len = 1u;
    lost.fin = false;
  }
  const bool fresh = pcb->nxt == lost.seq;
  PieceTail tail;
  tail.seq = lost.seq;
  tail.len = lost.len;
  tail.fin = lost.fin;
  if (!EmitAt(host, pcb, tail)) {
    Arm(host, pcb);
    return;
  }
  if (fresh) {
    pcb->nxt = lost.seq + lost.len;
    if (lost.fin) {
      MarkFin(host, pcb, pcb->nxt);
    }
  }
  Arm(host, pcb);
}

void Transmit(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || !pcb->syn_ok) {
    return;
  }
  if (pcb->state == kFree || pcb->state == kTimeWait || pcb->state == kSynRcvd) {
    return;
  }
  const std::uint32_t nxt_before = pcb->nxt;
  const int limit = pcb->tx.one > 0 ? 1 : 64;
  pcb->tx.one = 0;
  PaceCredit(host, pcb);
  if (pcb->tx.force) {
    Sent lost;
    if (TakeLost(pcb, &lost) && !SendLost(host, pcb, lost)) {
      pcb->tx.force = 0;
      NoteBbrSend(host, pcb, nxt_before);
      ArmAux(host, pcb);
      return;
    }
    pcb->tx.force = 0;
  }
  if (pcb->fast) {
    for (int i = 0; i < 8; ++i) {
      if (pcb->rto.srtt_us != 0 && pcb->tx.credit == 0) {
        break;
      }
      Sent lost;
      if (!TakeLost(pcb, &lost)) {
        break;
      }
      if (PrrAllow(pcb) < static_cast<int>(lost.len)) {
        break;
      }
      if (!SendLost(host, pcb, lost)) {
        break;
      }
    }
  }
  for (int guard = 0; guard < limit; ++guard) {
    const std::uint32_t unsent = Unsent(pcb);
    if (unsent == 0) {
      break;
    }
    const std::uint32_t room = WinRoom(pcb);
    if (room == 0) {
      if (PipeOf(pcb) == 0 && pcb->timer_us == 0) {
        Arm(host, pcb);
      }
      break;
    }
    if (SeqLt(pcb->nxt, pcb->buf_seq)) {
      break;
    }
    const Budget pick = PickLen(host, pcb, room);
    if (pick.n == 0) {
      break;
    }
    const bool idle = PipeOf(pcb) == 0;
    PieceTail tail;
    tail.seq = pcb->nxt;
    tail.len = pick.n;
    tail.fin = pick.fin;
    tail.gso = pick.gso;
    if (!EmitAt(host, pcb, tail)) {
      break;
    }
    pcb->nxt += pick.n;
    Spend(pcb, pick.n);
    if (pcb->fast) {
      pcb->tx.prr_out += pick.n;
    }
    if (pick.fin) {
      MarkFin(host, pcb, pcb->nxt);
    }
    if (idle) {
      pcb->tx_us = host->now_us;
      pcb->una_retx = false;
      Arm(host, pcb);
    }
  }
  if (WantFin(pcb) && Unsent(pcb) == 0 && !pcb->fin_sent) {
    const bool idle = PipeOf(pcb) == 0;
    PieceTail tail;
    tail.seq = pcb->nxt;
    tail.fin = true;
    if (!EmitAt(host, pcb, tail)) {
      return;
    }
    MarkFin(host, pcb, pcb->nxt);
    if (idle) {
      pcb->tx_us = host->now_us;
      pcb->una_retx = false;
      Arm(host, pcb);
    }
  }
  NoteBbrSend(host, pcb, nxt_before);
  ArmAux(host, pcb);
}

void OnRto(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || pcb->state == kFree || pcb->state == kTimeWait) {
    return;
  }
  const bool first = pcb->rto.backoff == 0;
  RtoOnTimeout(&pcb->rto);
  if (RtoGiveUp(&pcb->rto)) {
    Kill(host, pcb, "timeout");
    return;
  }
  pcb->fast = false;
  pcb->dup_acks = 0;
  pcb->tx.tlp_live = false;
  if (pcb->syn_ok && pcb->snd_wnd == 0) {
    // persist 保留探测退避；对端不再应答时仍由上面的 GiveUp 回收。
    Retx(host, pcb);
    return;
  }
  if (first && pcb->syn_ok) {
    const std::uint32_t flight = pcb->nxt - pcb->una;
    if (pcb->cong == kCongBbr) {
      BbrLossIn loss;
      loss.now_us = host->now_us;
      BbrNoteLoss(&pcb->tx.bbr, loss);
    } else if (pcb->cong == kCongReno) {
      pcb->ssthresh = RenoOnLoss(flight, pcb->mss);
    } else {
      pcb->ssthresh = CubicOnLoss(&pcb->tx.cubic, pcb->cwnd, pcb->mss);
    }
  }
  if (pcb->syn_ok) {
    if (pcb->cong != kCongBbr) {
      pcb->cwnd = pcb->mss == 0 ? 1u : (pcb->mss * 2u);
    }
    pcb->tx.credit = pcb->cwnd;
    MarkHead(pcb);
  }
  Retx(host, pcb);
}

}  // namespace detail
}  // namespace netstack
}  // namespace stack
}  // namespace pcli
