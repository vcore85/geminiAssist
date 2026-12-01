#include "pcli/stack/netstack/cong.hpp"
#include "pcli/stack/netstack/seq.hpp"

#include <cstring>

namespace pcli {
namespace stack {
namespace netstack {
namespace {

const std::uint64_t kExpireUs = 10000000ull;
const std::uint64_t kProbeMinUs = 200000ull;
const std::uint64_t kBwCap = 1000000000000ull;
const std::uint32_t kCwndCap = 65535u << 7;

BbrGain GainOf(std::uint32_t num, std::uint32_t den) {
  BbrGain g;
  g.num = num;
  g.den = den == 0 ? 1u : den;
  return g;
}

void Recompute(BbrCtrl* st, std::uint64_t now) {
  std::uint64_t horizon = kExpireUs;
  if (st->rtprop_us > 0) {
    horizon = 10ull * st->rtprop_us;
    if (horizon < 2500000ull) {
      horizon = 2500000ull;
    }
  }
  std::uint64_t best = 0;
  const int n = st->win_n > 10 ? 10 : st->win_n;
  for (int i = 0; i < n; ++i) {
    if (st->win_us[i] != 0 && now >= st->win_us[i] && now - st->win_us[i] > horizon) {
      continue;
    }
    if (st->win_bw[i] > best) {
      best = st->win_bw[i];
    }
  }
  if (st->cur_valid && st->cur_max > best) {
    best = st->cur_max;
  }
  if (best > 0) {
    st->btlbw = best;
  }
}

void PushWin(BbrCtrl* st, std::uint64_t bw, std::uint64_t now) {
  int i = st->win_i;
  if (i < 0 || i >= 10) {
    i = 0;
  }
  st->win_bw[i] = bw;
  st->win_us[i] = now;
  st->win_i = (i + 1) % 10;
  if (st->win_n < 10) {
    st->win_n += 1;
  }
}

void NoteFull(BbrCtrl* st) {
  if (st->btlbw == 0) {
    return;
  }
  if (st->full_bw == 0 || st->btlbw * 4ull >= st->full_bw * 5ull) {
    st->full_bw = st->btlbw;
    st->full_cnt = 0;
    return;
  }
  st->full_cnt += 1;
  if (st->full_cnt >= 3) {
    st->mode = kBbrDrain;
  }
}

void FinishRound(BbrCtrl* st, std::uint64_t now) {
  const bool grew = st->filled;
  if (st->cur_valid) {
    PushWin(st, st->cur_max, now);
    st->cur_valid = false;
    st->cur_max = 0;
    Recompute(st, now);
  }
  st->filled = false;
  st->round_open = false;
  if (grew && st->mode == kBbrStartup) {
    NoteFull(st);
  }
}

void EnterProbeBw(BbrCtrl* st, std::uint32_t iss, std::uint64_t now) {
  st->mode = kBbrProbeBw;
  st->cycle = static_cast<int>(iss % 8u);
  st->cycle_stamp = now;
}

void DriveDrain(BbrCtrl* st, const BbrAckIn& in) {
  if (st->mode != kBbrDrain) {
    return;
  }
  const std::uint32_t bdp = BbrBdp(st->btlbw, st->rtprop_us);
  if (in.pipe > bdp) {
    return;
  }
  EnterProbeBw(st, in.iss, in.now_us);
}

void AdvanceCycle(BbrCtrl* st, std::uint64_t now) {
  if (st->mode != kBbrProbeBw || st->rtprop_us == 0 || st->cycle_stamp == 0 ||
      now < st->cycle_stamp) {
    return;
  }
  const std::uint64_t elapsed = now - st->cycle_stamp;
  if (elapsed < st->rtprop_us) {
    return;
  }
  std::uint64_t steps = elapsed / st->rtprop_us;
  if (steps > 8ull) {
    steps = 8ull;
  }
  const std::uint64_t at = static_cast<std::uint64_t>(st->cycle) + steps;
  st->cycle = static_cast<int>(at % 8ull);
  st->cycle_stamp += steps * st->rtprop_us;
}

void EnterProbeRtt(BbrCtrl* st) {
  st->prior = st->mode;
  st->mode = kBbrProbeRtt;
  st->probe_done_us = 0;
  st->probe_rtt_sampled = false;
}

void DriveProbeRtt(BbrCtrl* st, const BbrAckIn& in) {
  std::uint32_t cap = in.mss * 4u;
  if (st->btlbw > 0 && st->rtprop_us > 0) {
    const std::uint32_t bdp = BbrBdp(st->btlbw, st->rtprop_us);
    if (bdp / 2u > cap) {
      cap = bdp / 2u;
    }
  }
  if (st->probe_done_us == 0 && in.pipe <= cap) {
    std::uint64_t hold = 50000ull;
    if (st->rtprop_us > hold && st->rtprop_us <= kProbeMinUs) {
      hold = st->rtprop_us;
    } else if (st->rtprop_us == 0) {
      hold = kProbeMinUs;
    }
    st->probe_done_us = in.now_us + hold;
  }
  if (st->probe_done_us == 0 || in.now_us < st->probe_done_us) {
    return;
  }
  int back = st->prior;
  if (back == kBbrProbeRtt) {
    back = kBbrProbeBw;
  }
  st->mode = back;
  st->probe_done_us = 0;
  st->probe_rtt_sampled = false;
  st->rtprop_stamp = in.now_us;
  if (back == kBbrProbeBw) {
    st->cycle_stamp = in.now_us;
  }
}

}  // namespace

void BbrReset(BbrCtrl* st) {
  if (st == 0) {
    return;
  }
  std::memset(st, 0, sizeof(*st));
}

std::uint32_t BbrBdp(std::uint64_t btlbw, std::uint32_t rtprop_us) {
  if (btlbw == 0 || rtprop_us == 0) {
    return 0;
  }
  const std::uint64_t v = btlbw * static_cast<std::uint64_t>(rtprop_us) / 1000000ull;
  if (v > 0xffffffffull) {
    return 0xffffffffu;
  }
  return static_cast<std::uint32_t>(v);
}

std::uint32_t BbrCwndFromBdp(const BbrCwndIn& in) {
  if (in.den == 0 || in.mss == 0) {
    return 0;
  }
  std::uint64_t v = static_cast<std::uint64_t>(in.bdp) * in.num / in.den;
  const std::uint32_t floor = in.mss * 4u;
  if (v < floor) {
    v = floor;
  }
  if (v > kCwndCap) {
    v = kCwndCap;
  }
  return static_cast<std::uint32_t>(v);
}

void BbrNoteSample(BbrCtrl* st, const BbrSampleIn& in) {
  if (st == 0 || in.interval_us == 0 || in.delta_bytes == 0 || in.delta_bytes > kBwCap) {
    return;
  }
  std::uint64_t sample = in.delta_bytes * 1000000ull / in.interval_us;
  if (sample == 0) {
    return;
  }
  if (sample > kBwCap) {
    sample = kBwCap;
  }
  if (in.app_limited && st->btlbw > 0 && sample <= st->btlbw) {
    return;
  }
  if (!st->cur_valid || sample > st->cur_max) {
    st->cur_max = sample;
  }
  st->cur_valid = true;
  if (!in.app_limited) {
    st->filled = true;
  }
  Recompute(st, in.now_us);
}

void BbrNoteRtt(BbrCtrl* st, const BbrRttIn& in) {
  if (st == 0 || in.rtt_us == 0) {
    return;
  }
  const std::uint32_t rtt = in.rtt_us < 100u ? 100u : in.rtt_us;
  if (st->mode == kBbrProbeRtt) {
    if (!st->probe_rtt_sampled || rtt < st->rtprop_us) {
      st->rtprop_us = rtt;
      st->rtprop_stamp = in.now_us;
      st->probe_rtt_sampled = true;
    }
    return;
  }
  const bool expired =
      st->rtprop_us == 0 ||
      (st->rtprop_stamp != 0 && in.now_us >= st->rtprop_stamp + kExpireUs);
  if (!expired && rtt >= st->rtprop_us) {
    return;
  }
  st->rtprop_us = rtt;
  if (!expired || st->rtprop_stamp == 0) {
    st->rtprop_stamp = in.now_us;
  }
}

void BbrNoteLoss(BbrCtrl* st, const BbrLossIn& in) {
  if (st == 0 || st->mode != kBbrStartup) {
    return;
  }
  st->mode = kBbrDrain;
  st->cycle_stamp = in.now_us;
}

void BbrOnSend(BbrCtrl* st, std::uint32_t nxt) {
  if (st == 0 || st->round_open) {
    return;
  }
  st->round_end = nxt;
  st->round_open = true;
}

void BbrOnAck(BbrCtrl* st, const BbrAckIn& in) {
  if (st == 0) {
    return;
  }
  if (st->round_open && !SeqLt(in.una, st->round_end)) {
    FinishRound(st, in.now_us);
  }
  DriveDrain(st, in);
  AdvanceCycle(st, in.now_us);
  if (st->mode != kBbrProbeRtt && st->rtprop_stamp != 0 &&
      in.now_us >= st->rtprop_stamp + kExpireUs) {
    EnterProbeRtt(st);
  }
  if (st->mode == kBbrProbeRtt) {
    DriveProbeRtt(st, in);
  }
}

BbrGain BbrPacingGain(const BbrCtrl* st) {
  if (st == 0 || st->mode == kBbrProbeRtt) {
    return GainOf(1, 1);
  }
  if (st->mode == kBbrStartup) {
    return GainOf(289, 100);
  }
  if (st->mode == kBbrDrain) {
    return GainOf(100, 289);
  }
  static const std::uint32_t kNum[8] = {5u, 3u, 1u, 1u, 1u, 1u, 1u, 1u};
  static const std::uint32_t kDen[8] = {4u, 4u, 1u, 1u, 1u, 1u, 1u, 1u};
  int i = st->cycle;
  if (i < 0 || i > 7) {
    i = 0;
  }
  return GainOf(kNum[i], kDen[i]);
}

BbrGain BbrCwndGain(const BbrCtrl* st) {
  if (st == 0 || st->mode == kBbrProbeRtt) {
    return GainOf(1, 1);
  }
  if (st->mode == kBbrProbeBw) {
    return GainOf(2, 1);
  }
  return GainOf(289, 100);
}

std::uint32_t BbrTargetCwnd(const BbrCtrl* st, std::uint32_t mss) {
  if (st == 0 || mss == 0) {
    return 0;
  }
  if (st->mode == kBbrProbeRtt) {
    if (st->btlbw > 0 && st->rtprop_us > 0) {
      const std::uint32_t bdp = BbrBdp(st->btlbw, st->rtprop_us);
      std::uint32_t half = bdp / 2u;
      if (half > mss * 4u) {
        return half > 65535u ? 65535u : half;
      }
    }
    return mss * 4u;
  }
  if (st->btlbw == 0 || st->rtprop_us == 0) {
    return 0;
  }
  const BbrGain g = BbrCwndGain(st);
  BbrCwndIn in;
  in.bdp = BbrBdp(st->btlbw, st->rtprop_us);
  in.num = g.num;
  in.den = g.den;
  in.mss = mss;
  return BbrCwndFromBdp(in);
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
