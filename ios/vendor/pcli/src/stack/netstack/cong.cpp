#include "pcli/stack/netstack/cong.hpp"

namespace pcli {
namespace stack {
namespace netstack {
namespace {

const double kCubeC = 0.4;
const double kCubeBeta = 0.7;
const std::uint32_t kCwndCap = 65535u << 7;

std::uint32_t AddCwnd(std::uint32_t cwnd, std::uint32_t inc) {
  if (cwnd >= kCwndCap || inc >= kCwndCap - cwnd) {
    return kCwndCap;
  }
  return cwnd + inc;
}

double Cbrt(double x) {
  if (x <= 0) {
    return 0;
  }
  double g = x;
  if (g > 1) {
    g = x / 3;
  }
  for (int i = 0; i < 24; ++i) {
    const double g2 = g * g;
    if (g2 < 1e-12) {
      break;
    }
    g = (2.0 * g + x / g2) / 3.0;
  }
  return g;
}

double TargetSegs(const CubicState* st, double t_sec, std::uint32_t srtt_us) {
  if (st == 0 || st->w_max <= 0) {
    return 0;
  }
  const double dt = t_sec - st->k_sec;
  double target = st->w_max + kCubeC * dt * dt * dt;
  double rtt = srtt_us > 0 ? static_cast<double>(srtt_us) / 1000000.0 : 0.001;
  if (rtt < 0.0005) {
    rtt = 0.0005;
  }
  const double friendly = 3.0 * (1.0 - kCubeBeta) / (1.0 + kCubeBeta);
  const double west = st->w_max * kCubeBeta + friendly * (t_sec / rtt);
  if (west > target) {
    target = west;
  }
  return target;
}

}  // namespace

std::uint32_t GsoPayload(std::uint16_t mss, std::uint32_t hdr_len) {
  if (mss == 0) {
    return 0;
  }
  std::uint32_t room = kGsoMaxBytes > hdr_len ? kGsoMaxBytes - hdr_len : mss;
  const std::uint32_t by_segs = static_cast<std::uint32_t>(kGsoMaxSegs) * mss;
  if (room > by_segs) {
    room = by_segs;
  }
  room = (room / mss) * mss;
  if (room == 0) {
    room = mss;
  }
  return room;
}

std::uint32_t CubicOnLoss(CubicState* st, std::uint32_t cwnd, std::uint32_t mss) {
  if (st == 0 || mss == 0) {
    return cwnd;
  }
  double w = static_cast<double>(cwnd) / static_cast<double>(mss);
  if (w < 1) {
    w = 1;
  }
  if (st->w_max > 0 && w < st->w_max) {
    st->w_max = w * (1.0 + kCubeBeta) / 2.0;
  } else {
    st->w_max = w;
  }
  st->epoch = false;
  st->k_sec = Cbrt(st->w_max * (1.0 - kCubeBeta) / kCubeC);
  std::uint32_t ss = static_cast<std::uint32_t>(static_cast<double>(cwnd) * kCubeBeta);
  const std::uint32_t floor = mss * 2u;
  if (ss < floor) {
    ss = floor;
  }
  return ss;
}

std::uint32_t CubicOnAck(const CubicIn& in) {
  if (in.st == 0 || in.mss == 0 || in.cwnd == 0) {
    return in.cwnd;
  }
  if (in.st->w_max <= 0) {
    RenoIn reno;
    reno.cwnd = in.cwnd;
    reno.mss = in.mss;
    reno.ssthresh = in.cwnd;
    return RenoOnAck(reno);
  }
  if (!in.st->epoch) {
    in.st->epoch = true;
    in.st->epoch_us = in.now_us;
  }
  double t = 0;
  if (in.now_us >= in.st->epoch_us) {
    t = static_cast<double>(in.now_us - in.st->epoch_us) / 1000000.0;
  }
  const double w = static_cast<double>(in.cwnd) / static_cast<double>(in.mss);
  const double target = TargetSegs(in.st, t, in.srtt_us);
  if (target <= w + 0.0001) {
    std::uint32_t inc =
        static_cast<std::uint32_t>(static_cast<std::uint64_t>(in.mss) * in.mss / in.cwnd);
    if (inc < in.mss / 8u) {
      inc = in.mss / 8u;
    }
    return AddCwnd(in.cwnd, inc);
  }
  double cnt = w / (target - w);
  if (cnt < 1) {
    cnt = 1;
  }
  std::uint32_t inc = static_cast<std::uint32_t>(static_cast<double>(in.mss) / cnt);
  if (inc < 1u) {
    inc = 1u;
  }
  if (inc > in.mss) {
    inc = in.mss;
  }
  return AddCwnd(in.cwnd, inc);
}

double CubicSegs(const CubicState* st, double t_sec, std::uint32_t srtt_us) {
  return TargetSegs(st, t_sec, srtt_us);
}

std::uint32_t RenoOnAck(const RenoIn& in) {
  if (in.mss == 0 || in.cwnd == 0) {
    return in.cwnd;
  }
  if (in.cwnd < in.ssthresh) {
    return AddCwnd(in.cwnd, in.mss);
  }
  std::uint32_t inc =
      static_cast<std::uint32_t>(static_cast<std::uint64_t>(in.mss) * in.mss / in.cwnd);
  if (inc < in.mss / 8u) {
    inc = in.mss / 8u;
  }
  return AddCwnd(in.cwnd, inc);
}

std::uint32_t RenoOnLoss(std::uint32_t flight, std::uint32_t mss) {
  std::uint32_t half = flight * 7u / 10u;
  const std::uint32_t floor = mss * 4u;
  if (half < floor) {
    half = floor;
  }
  return half;
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
