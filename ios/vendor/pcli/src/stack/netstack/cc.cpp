#include "internal.hpp"

#include "pcli/stack/netstack/seq.hpp"

#include <cstring>

namespace pcli {
namespace stack {
namespace netstack {
namespace detail {
namespace {

std::uint32_t TsNow(const Host::Impl* host) {
  return static_cast<std::uint32_t>(host->now_us / 1000ull);
}

std::uint32_t SegEnd(const SndSeg& seg) {
  return seg.seq + seg.len + (seg.fin ? 1u : 0u);
}

void TouchRack(Host::Impl* host, Pcb* pcb, const SndSeg& seg) {
  const bool newer = !pcb->tx.rack_on || seg.order >= pcb->tx.rack_order;
  if (!newer) {
    return;
  }
  pcb->tx.rack_on = true;
  pcb->tx.rack_order = seg.order;
  pcb->tx.rack_xmit_us = seg.xmit_us;
  pcb->tx.rack_end = SegEnd(seg);
  if (seg.xmit != 1 || host->now_us < seg.xmit_us) {
    return;
  }
  std::uint64_t delta = host->now_us - seg.xmit_us;
  if (delta == 0) {
    delta = 100u;
  } else if (delta >= 60000000ull) {
    return;
  }
  pcb->tx.rack_rtt_us = delta;
  RtoNoteSample(&pcb->rto, static_cast<std::uint32_t>(delta));
  if (pcb->tx.min_rtt_us == 0 || delta < pcb->tx.min_rtt_us) {
    pcb->tx.min_rtt_us = static_cast<std::uint32_t>(delta);
  }
  if (pcb->cong == kCongBbr) {
    BbrRttIn rtt;
    rtt.rtt_us = static_cast<std::uint32_t>(delta);
    rtt.now_us = host->now_us;
    BbrNoteRtt(&pcb->tx.bbr, rtt);
  }
}

void RememberOne(Host::Impl* host, Pcb* pcb, const Sent& sent) {
  const std::uint32_t ts = TsNow(host);
  if (pcb->tx.snd.empty() || !SeqLt(sent.seq, SegEnd(pcb->tx.snd.back()))) {
    SndSeg seg;
    seg.seq = sent.seq;
    seg.len = static_cast<std::uint16_t>(sent.len);
    seg.fin = sent.fin ? 1 : 0;
    seg.xmit = 1;
    seg.ts_val = ts;
    seg.xmit_us = host->now_us;
    seg.order = ++pcb->tx.order;
    seg.delivered = pcb->tx.bbr.delivered;
    seg.delivered_us = pcb->tx.bbr.delivered_us;
    seg.app_lim = 0;
    pcb->tx.snd.push_back(seg);
    return;
  }
  for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
    SndSeg& seg = pcb->tx.snd[i];
    if (seg.seq != sent.seq) {
      continue;
    }
    if (seg.xmit < 255) {
      seg.xmit = static_cast<std::uint8_t>(seg.xmit + 1u);
    }
    seg.xmit_us = host->now_us;
    seg.ts_val = ts;
    seg.bits = static_cast<std::uint8_t>(seg.bits & ~kSndLost);
    seg.order = ++pcb->tx.order;
    return;
  }
  SndSeg seg;
  seg.seq = sent.seq;
  seg.len = static_cast<std::uint16_t>(sent.len);
  seg.fin = sent.fin ? 1 : 0;
  seg.xmit = 1;
  seg.ts_val = ts;
  seg.xmit_us = host->now_us;
  seg.order = ++pcb->tx.order;
  seg.delivered = pcb->tx.bbr.delivered;
  seg.delivered_us = pcb->tx.bbr.delivered_us;
  seg.app_lim = 0;
  pcb->tx.snd.push_back(seg);
}

struct BbrAckBytes {
  const SndSeg* seg;
  std::uint32_t bytes;
  bool sample;
  BbrAckBytes() : seg(0), bytes(0), sample(false) {}
};

void NoteBbr(Host::Impl* host, Pcb* pcb, const BbrAckBytes& in) {
  if (host == 0 || pcb == 0 || in.seg == 0 || pcb->cong != kCongBbr || in.bytes == 0) {
    return;
  }
  if (pcb->tx.bbr.delivered < in.seg->delivered) {
    return;
  }
  pcb->tx.bbr.delivered += in.bytes;
  pcb->tx.bbr.delivered_us = host->now_us;
  if (!in.sample || in.seg->xmit != 1) {
    return;
  }
  const std::uint64_t delta = pcb->tx.bbr.delivered - in.seg->delivered;
  std::uint64_t send_el = 0;
  if (host->now_us > in.seg->xmit_us) {
    send_el = host->now_us - in.seg->xmit_us;
  }
  std::uint64_t ack_el = 0;
  if (in.seg->delivered_us != 0 && host->now_us > in.seg->delivered_us) {
    ack_el = host->now_us - in.seg->delivered_us;
  }
  std::uint64_t interval = send_el;
  if (in.seg->delivered_us != 0 && ack_el > interval) {
    interval = ack_el;
  }
  if (interval == 0 || delta == 0) {
    return;
  }
  BbrSampleIn sample;
  sample.delta_bytes = delta;
  sample.interval_us = interval;
  sample.app_limited = in.seg->app_lim != 0;
  sample.now_us = host->now_us;
  BbrNoteSample(&pcb->tx.bbr, sample);
}

struct PaceMul {
  unsigned num;
  unsigned den;
  bool bbr;
  std::uint64_t rate;
  PaceMul() : num(6), den(5), bbr(false), rate(0) {}
};

PaceMul MulOf(const Pcb* pcb) {
  PaceMul m;
  if (pcb->cwnd < pcb->ssthresh) {
    m.num = 2;
    m.den = 1;
  }
  if (pcb->fast) {
    m.num = 1;
    m.den = 1;
  }
  if (pcb->cong != kCongBbr || pcb->tx.bbr.btlbw == 0) {
    return m;
  }
  const BbrGain g = BbrPacingGain(&pcb->tx.bbr);
  const unsigned num = g.num == 0 ? 1u : g.num;
  const unsigned den = g.den == 0 ? 1u : g.den;
  const std::uint64_t rate = pcb->tx.bbr.btlbw * num / den;
  if (rate == 0) {
    return m;
  }
  m.bbr = true;
  m.num = num;
  m.den = den;
  m.rate = rate;
  return m;
}

void BbrGrow(Pcb* pcb, std::uint64_t now_us) {
  BbrAckIn in;
  in.pipe = PipeOf(pcb);
  in.mss = pcb->mss;
  in.iss = pcb->iss;
  in.una = pcb->una;
  in.now_us = now_us;
  BbrOnAck(&pcb->tx.bbr, in);
  const std::uint32_t target = BbrTargetCwnd(&pcb->tx.bbr, pcb->mss);
  if (target != 0) {
    pcb->cwnd = target;
  }
}

bool Covered(const SndSeg& seg, std::uint32_t left, std::uint32_t right) {
  const std::uint32_t end = SegEnd(seg);
  return !SeqLt(seg.seq, left) && !SeqLt(right, end);
}

std::uint64_t RackRtt(const Pcb* pcb) {
  if (pcb->tx.rack_rtt_us != 0) {
    return pcb->tx.rack_rtt_us;
  }
  return pcb->rto.srtt_us;
}

}  // namespace

void RememberSend(Host::Impl* host, Pcb* pcb, const Sent& sent) {
  if (host == 0 || pcb == 0 || (sent.len == 0 && !sent.fin)) {
    return;
  }
  if (sent.len == 0) {
    Sent fin;
    fin.seq = sent.seq;
    fin.fin = true;
    RememberOne(host, pcb, fin);
    return;
  }
  std::uint32_t left = sent.len;
  std::uint32_t at = sent.seq;
  // GSO 的实际分段扣除了时间戳选项；记账也必须沿用同一边界，
  // 否则 TakeLost 会生成超过路径 MTU 的非 GSO 重传包。
  const std::uint16_t mss = SendMss(pcb);
  while (left > 0) {
    std::uint32_t n = left;
    if (mss != 0 && n > mss) {
      n = mss;
    }
    Sent piece;
    piece.seq = at;
    piece.len = n;
    piece.fin = sent.fin && n == left;
    RememberOne(host, pcb, piece);
    at += n;
    left -= n;
  }
}

std::uint32_t DropSnd(Host::Impl* host, Pcb* pcb, std::uint32_t ack) {
  if (host == 0 || pcb == 0) {
    return 0;
  }
  std::uint32_t got = 0;
  std::vector<SndSeg>& snd = pcb->tx.snd;
  std::size_t w = 0;
  SndSeg last_sample_seg;
  bool have_sample = false;
  for (std::size_t i = 0; i < snd.size(); ++i) {
    SndSeg seg = snd[i];
    const std::uint32_t end = SegEnd(seg);
    if (!SeqLt(seg.seq, ack)) {
      if (w != i) {
        std::memmove(&snd[w], &snd[i], (snd.size() - i) * sizeof(SndSeg));
        w += (snd.size() - i);
      } else {
        w = snd.size();
      }
      break;
    }
    if (!SeqLt(ack, end)) {
      if ((seg.bits & kSndSack) == 0) {
        got += seg.len + (seg.fin ? 1u : 0u);
      }
      if (seg.xmit == 1) {
        last_sample_seg = seg;
        have_sample = true;
      }
      BbrAckBytes ack_bytes;
      ack_bytes.seg = &seg;
      ack_bytes.bytes = seg.len;
      ack_bytes.sample = true;
      NoteBbr(host, pcb, ack_bytes);
      continue;
    }
    const std::uint32_t cut = ack - seg.seq;
    std::uint32_t data = cut > seg.len ? seg.len : cut;
    if ((seg.bits & kSndSack) == 0) {
      got += data;
    }
    if (seg.xmit == 1) {
      last_sample_seg = seg;
      have_sample = true;
    }
    BbrAckBytes ack_bytes;
    ack_bytes.seg = &seg;
    ack_bytes.bytes = data;
    NoteBbr(host, pcb, ack_bytes);
    seg.seq += data;
    seg.len = static_cast<std::uint16_t>(seg.len - data);
    snd[w] = seg;
    ++w;
  }
  snd.resize(w);
  if (have_sample) {
    TouchRack(host, pcb, last_sample_seg);
  }
  return got;
}

std::uint32_t ApplySack(Host::Impl* host, Pcb* pcb, const TcpSeg& in) {
  if (host == 0 || pcb == 0 || !pcb->tx.sack_ok || in.sack_n <= 0) {
    return 0;
  }
  std::uint32_t got = 0;
  const int blocks = in.sack_n > 4 ? 4 : in.sack_n;
  for (int b = 0; b < blocks; ++b) {
    const std::uint32_t left = in.sack_l[b];
    const std::uint32_t right = in.sack_r[b];
    if (!SeqLt(left, right)) {
      continue;
    }
    if (!SeqLt(pcb->una, right)) {
      pcb->tx.reo_left = 16;
      if (pcb->tx.min_rtt_us > 0) {
        pcb->tx.reo_wnd_us = pcb->tx.min_rtt_us / 4u;
      }
      continue;
    }
    for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
      SndSeg& seg = pcb->tx.snd[i];
      if (SeqLt(right, seg.seq)) {
        break;
      }
      if ((seg.bits & kSndSack) != 0 || !Covered(seg, left, right)) {
        continue;
      }
      seg.bits = static_cast<std::uint8_t>((seg.bits | kSndSack) & ~kSndLost);
      got += seg.len + (seg.fin ? 1u : 0u);
      TouchRack(host, pcb, seg);
    }
  }
  return got;
}

void SweepLoss(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || !pcb->tx.rack_on || !pcb->syn_ok || pcb->tx.snd.empty() ||
      !SeqLt(pcb->una, pcb->tx.rack_end)) {
    return;
  }
  const std::uint64_t rtt = RackRtt(pcb);
  std::uint32_t hi = pcb->una;
  bool any_sack = false;
  std::uint32_t above = 0;
  bool hole = false;
  for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
    SndSeg& seg = pcb->tx.snd[i];
    if ((seg.bits & kSndSack) != 0) {
      const std::uint32_t end = SegEnd(seg);
      if (!any_sack || SeqLt(hi, end)) {
        hi = end;
        any_sack = true;
      }
      if (hole) {
        above += seg.len;
      }
    } else {
      hole = true;
      if ((seg.bits & kSndLost) == 0 && rtt != 0 && seg.order < pcb->tx.rack_order &&
          !SeqLt(pcb->tx.rack_end, seg.seq)) {
        const std::uint64_t due = seg.xmit_us + rtt + pcb->tx.reo_wnd_us;
        if (host->now_us >= due) {
          seg.bits = static_cast<std::uint8_t>(seg.bits | kSndLost);
        }
      }
    }
  }
  if (!hole || above < 3u * pcb->mss) {
    return;
  }
  for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
    SndSeg& seg = pcb->tx.snd[i];
    if ((seg.bits & (kSndSack | kSndLost)) == 0 && SeqLt(seg.seq, hi)) {
      seg.bits = static_cast<std::uint8_t>(seg.bits | kSndLost);
    }
  }
}

void EnterLoss(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || pcb->fast || !pcb->syn_ok) {
    return;
  }
  pcb->fast = true;
  pcb->recover = pcb->nxt;
  std::uint32_t flight = pcb->nxt - pcb->una;
  if (flight < pcb->mss) {
    flight = pcb->mss;
  }
  pcb->tx.recover_fs = flight;
  if (pcb->cong == kCongBbr) {
    BbrLossIn loss;
    loss.now_us = host->now_us;
    BbrNoteLoss(&pcb->tx.bbr, loss);
  } else if (pcb->cong == kCongReno) {
    pcb->ssthresh = RenoOnLoss(flight, pcb->mss);
  } else {
    pcb->ssthresh = CubicOnLoss(&pcb->tx.cubic, pcb->cwnd, pcb->mss);
  }
  pcb->tx.prr_delivered = 0;
  pcb->tx.prr_out = 0;
  pcb->tx.force = 1;
  if (pcb->tx.reo_left > 0) {
    pcb->tx.reo_left -= 1;
    pcb->tx.reo_wnd_us = pcb->tx.min_rtt_us / 4u;
  } else {
    pcb->tx.reo_wnd_us = 0;
  }
}

void MarkHead(Pcb* pcb) {
  if (pcb == 0) {
    return;
  }
  for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
    SndSeg& seg = pcb->tx.snd[i];
    if ((seg.bits & kSndSack) == 0) {
      seg.bits = static_cast<std::uint8_t>(seg.bits | kSndLost);
      return;
    }
  }
}

bool HasLost(const Pcb* pcb) {
  if (pcb == 0) {
    return false;
  }
  for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
    if ((pcb->tx.snd[i].bits & kSndLost) != 0) {
      return true;
    }
  }
  return false;
}

bool TakeLost(Pcb* pcb, Sent* out) {
  if (pcb == 0 || out == 0) {
    return false;
  }
  for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
    const SndSeg& seg = pcb->tx.snd[i];
    if ((seg.bits & kSndLost) == 0) {
      continue;
    }
    out->seq = seg.seq;
    out->len = seg.len;
    out->fin = seg.fin != 0;
    return true;
  }
  return false;
}

std::uint32_t PipeOf(const Pcb* pcb) {
  if (pcb == 0) {
    return 0;
  }
  std::uint32_t n = 0;
  for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
    const SndSeg& seg = pcb->tx.snd[i];
    if ((seg.bits & (kSndSack | kSndLost)) != 0) {
      continue;
    }
    n += seg.len + (seg.fin ? 1u : 0u);
  }
  return n;
}

std::uint32_t PaceCredit(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0) {
    return 0;
  }
  if (pcb->rto.srtt_us == 0 || pcb->cwnd == 0) {
    return pcb->cwnd;
  }
  if (!pcb->tx.pace_init) {
    pcb->tx.pace_init = true;
    pcb->tx.pace_stamp = host->now_us;
    pcb->tx.credit = pcb->cwnd;
    return pcb->tx.credit;
  }
  const std::uint64_t dt = host->now_us - pcb->tx.pace_stamp;
  pcb->tx.pace_stamp = host->now_us;
  const PaceMul mul = MulOf(pcb);
  std::uint64_t add = 0;
  if (mul.bbr) {
    std::uint64_t span = dt;
    if (span > 10000000ull) {
      span = 10000000ull;
    }
    if (mul.rate > 0 && span > 0) {
      const std::uint64_t per_us = mul.rate / 1000000ull;
      const std::uint64_t rem = mul.rate % 1000000ull;
      add = span * per_us + span * rem / 1000000ull;
    }
  } else if (pcb->rto.srtt_us > 0) {
    add = dt * static_cast<std::uint64_t>(pcb->cwnd) * mul.num /
          (static_cast<std::uint64_t>(pcb->rto.srtt_us) * mul.den);
  }
  std::uint64_t sum = static_cast<std::uint64_t>(pcb->tx.credit) + add;
  if (sum > pcb->cwnd) {
    sum = pcb->cwnd;
  }
  pcb->tx.credit = static_cast<std::uint32_t>(sum);
  return pcb->tx.credit;
}

int PrrAllow(const Pcb* pcb) {
  if (pcb == 0) {
    return 0;
  }
  if (pcb->cong == kCongBbr) {
    if (pcb->cwnd > 0x7fffffffu) {
      return 0x7fffffff;
    }
    return static_cast<int>(pcb->cwnd);
  }
  const std::uint32_t pipe = PipeOf(pcb);
  if (pcb->tx.recover_fs == 0) {
    return static_cast<int>(pcb->mss);
  }
  if (pipe > pcb->ssthresh) {
    const std::int64_t scaled =
        static_cast<std::int64_t>(pcb->tx.prr_delivered) * pcb->ssthresh / pcb->tx.recover_fs;
    const std::int64_t v = scaled - static_cast<std::int64_t>(pcb->tx.prr_out);
    if (v <= 0) {
      return 0;
    }
    if (v > 0x7fffffff) {
      return 0x7fffffff;
    }
    return static_cast<int>(v);
  }
  const std::uint32_t room = pcb->ssthresh - pipe;
  std::uint32_t want = pcb->mss;
  if (pcb->tx.prr_delivered > pcb->tx.prr_out) {
    const std::uint32_t gap = pcb->tx.prr_delivered - pcb->tx.prr_out;
    if (gap > want) {
      want = gap;
    }
  }
  if (want > room) {
    want = room;
  }
  return static_cast<int>(want);
}

void GrowCwnd(Pcb* pcb, std::uint32_t acked, std::uint64_t now_us) {
  if (pcb == 0 || pcb->mss == 0) {
    return;
  }
  if (pcb->cong == kCongBbr) {
    BbrGrow(pcb, now_us);
    return;
  }
  if (pcb->cwnd < pcb->ssthresh) {
    std::uint32_t add = pcb->mss;
    if (acked > add) {
      add = acked;
      const std::uint32_t cap = pcb->mss * 2u;
      if (add > cap) {
        add = cap;
      }
    }
    if (pcb->cwnd >= kInitSsthresh || add >= kInitSsthresh - pcb->cwnd) {
      pcb->cwnd = kInitSsthresh;
    } else {
      pcb->cwnd += add;
    }
    return;
  }
  if (pcb->cong == kCongReno) {
    RenoIn reno;
    reno.cwnd = pcb->cwnd;
    reno.ssthresh = pcb->ssthresh;
    reno.mss = pcb->mss;
    pcb->cwnd = RenoOnAck(reno);
    if (pcb->cwnd > kInitSsthresh) {
      pcb->cwnd = kInitSsthresh;
    }
    return;
  }
  CubicIn in;
  in.st = &pcb->tx.cubic;
  in.cwnd = pcb->cwnd;
  in.mss = pcb->mss;
  in.srtt_us = pcb->rto.srtt_us;
  in.now_us = now_us;
  pcb->cwnd = CubicOnAck(in);
  if (pcb->cwnd > kInitSsthresh) {
    pcb->cwnd = kInitSsthresh;
  }
}

/// 发送缓冲里还有没进序号的数据才 pace。FIN 走 Transmit，不要 1µs 空转。
/// credit 小于 MSS 时 1µs 的 pace_us 会让 WaitOf 变成 0/1ms，占满一核。
bool HaveUnsent(const Pcb* pcb) {
  if (pcb == 0 || !pcb->syn_ok || pcb->buf.Empty()) {
    return false;
  }
  return SeqLt(pcb->nxt, pcb->buf_seq + pcb->buf.Size());
}

void ArmAux(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0) {
    return;
  }
  pcb->tx.pace_us = 0;
  pcb->tx.tlp_us = 0;
  pcb->tx.rack_us = 0;
  if (!pcb->syn_ok || pcb->state == kFree || pcb->state == kTimeWait) {
    return;
  }
  const bool want_pace =
      pcb->rto.srtt_us > 0 && (pcb->cong == kCongBbr || pcb->rto.srtt_us >= 2000u);
  if (HaveUnsent(pcb) && want_pace && pcb->tx.credit < pcb->mss && pcb->cwnd > 0 &&
      pcb->snd_wnd > 0) {
    const PaceMul mul = MulOf(pcb);
    std::uint64_t gap = 0;
    if (mul.bbr) {
      if (mul.rate > 0) {
        gap = static_cast<std::uint64_t>(pcb->mss) * 1000000ull / mul.rate;
      }
    } else {
      gap = static_cast<std::uint64_t>(pcb->mss) * pcb->rto.srtt_us * mul.den /
            (static_cast<std::uint64_t>(pcb->cwnd) * mul.num);
    }
    if (gap == 0) {
      gap = 1;
    }
    pcb->tx.pace_us = host->now_us + gap;
  }
  if (!pcb->fast && !pcb->tx.tlp_live && pcb->rto.srtt_us > 0 && pcb->nxt != pcb->una) {
    std::uint64_t pto = 2ull * pcb->rto.srtt_us;
    const std::uint32_t flight = pcb->nxt - pcb->una;
    if (flight <= pcb->mss) {
      const std::uint64_t alt = pcb->rto.srtt_us + pcb->rto.srtt_us / 2ull + 200000ull;
      if (alt > pto) {
        pto = alt;
      }
    }
    const std::uint64_t at = host->now_us + pto;
    if (pcb->timer_us == 0 || at < pcb->timer_us) {
      pcb->tx.tlp_us = at;
    }
  }
  const std::uint64_t rtt = RackRtt(pcb);
  if (!pcb->tx.rack_on || rtt == 0 || pcb->tx.snd.empty() || !SeqLt(pcb->una, pcb->tx.rack_end)) {
    return;
  }
  std::uint64_t due = 0;
  for (std::size_t i = 0; i < pcb->tx.snd.size(); ++i) {
    const SndSeg& seg = pcb->tx.snd[i];
    if ((seg.bits & (kSndSack | kSndLost)) != 0 || seg.order >= pcb->tx.rack_order) {
      continue;
    }
    // 与 SweepLoss 一致：seq 超过 rack_end 的段不会被标丢失，不能武装已到期定时器。
    if (SeqLt(pcb->tx.rack_end, seg.seq)) {
      continue;
    }
    const std::uint64_t t = seg.xmit_us + rtt + pcb->tx.reo_wnd_us;
    if (due == 0 || t < due) {
      due = t;
    }
  }
  if (due != 0 && due <= host->now_us) {
    due = 0;
  }
  pcb->tx.rack_us = due;
}

void OnTlp(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || pcb->fast || !pcb->syn_ok || pcb->tx.tlp_live) {
    return;
  }
  if (pcb->nxt == pcb->una) {
    pcb->tx.tlp_us = 0;
    return;
  }
  pcb->tx.tlp_us = 0;
  if (pcb->tx.snd.empty()) {
    return;
  }
  const std::uint32_t data_end = pcb->buf_seq + pcb->buf.Size();
  const bool have_new = SeqLt(pcb->nxt, data_end);
  if (have_new && pcb->snd_wnd != 0) {
    const std::uint32_t before = pcb->nxt;
    pcb->tx.one = 1;
    Transmit(host, pcb);
    if (pcb->nxt != before) {
      pcb->tx.tlp_live = true;
      pcb->tx.tlp_us = 0;
      pcb->tx.tlp_end = pcb->nxt;
      return;
    }
    if (pcb->tx.snd.empty()) {
      return;
    }
  }
  const SndSeg& tail = pcb->tx.snd.back();
  Sent again;
  again.seq = tail.seq;
  again.len = tail.len;
  again.fin = tail.fin != 0;
  SegOut seg;
  seg.pcb = pcb;
  seg.seq = again.seq;
  seg.len = again.len;
  seg.data = 0;
  if (again.len != 0) {
    seg.data = BufAt(pcb, again.seq, again.len);
    if (seg.data == 0) {
      return;
    }
  }
  seg.flags = kTcpAck;
  if (again.len != 0) {
    seg.flags = static_cast<std::uint8_t>(seg.flags | kTcpPsh);
  }
  if (again.fin) {
    seg.flags = static_cast<std::uint8_t>(seg.flags | kTcpFin);
  }
  if (!SendSeg(host, seg)) {
    return;
  }
  RememberSend(host, pcb, again);
  pcb->una_retx = true;
  pcb->tx.tlp_live = true;
  pcb->tx.tlp_us = 0;
  pcb->tx.tlp_end = pcb->nxt;
}

}  // namespace detail
}  // namespace netstack
}  // namespace stack
}  // namespace pcli
