#pragma once

#include <cstdint>

namespace pcli {
namespace stack {
namespace netstack {

/// 与 UDX710 上 eth0/tether 的 gso_max_size、gso_max_segs 一致。
const std::uint32_t kGsoMaxBytes = 64000u;
const int kGsoMaxSegs = 64;

const int kCongCubic = 0;
const int kCongReno = 1;
const int kCongBbr = 2;

/// BBRv1 的四个模式。数值 0 是 Startup，方便整块清零。
const int kBbrStartup = 0;
const int kBbrDrain = 1;
const int kBbrProbeBw = 2;
const int kBbrProbeRtt = 3;

/// 一次 GSO 能带的 TCP 载荷。按 mss 对齐，且不超过 64 段。
std::uint32_t GsoPayload(std::uint16_t mss, std::uint32_t hdr_len);

struct CubicState {
  double w_max;
  double k_sec;
  bool epoch;
  std::uint64_t epoch_us;
  CubicState() : w_max(0), k_sec(0), epoch(false), epoch_us(0) {}
};

/// 丢包后的慢启动阈值，单位字节。同时记下 W_max 和 K。
std::uint32_t CubicOnLoss(CubicState* st, std::uint32_t cwnd, std::uint32_t mss);

struct CubicIn {
  CubicState* st;
  std::uint32_t cwnd;
  std::uint32_t mss;
  std::uint32_t srtt_us;
  std::uint64_t now_us;
  CubicIn() : st(0), cwnd(0), mss(0), srtt_us(0), now_us(0) {}
};

/// 拥塞避免里每来一个 ACK 后的拥塞窗口，单位字节。
std::uint32_t CubicOnAck(const CubicIn& in);

/// t 秒时的 CUBIC 目标，单位是段。供自检核对凹段和 TCP 友好区。
double CubicSegs(const CubicState* st, double t_sec, std::uint32_t srtt_us);

struct RenoIn {
  std::uint32_t cwnd;
  std::uint32_t ssthresh;
  std::uint32_t mss;
  RenoIn() : cwnd(0), ssthresh(0), mss(0) {}
};

std::uint32_t RenoOnAck(const RenoIn& in);
std::uint32_t RenoOnLoss(std::uint32_t flight, std::uint32_t mss);

/// 一条连接上的 BBRv1。用 BbrReset 清零，不要自己赋一半字段。
struct BbrCtrl {
  int mode;
  int prior;
  int cycle;
  int full_cnt;
  int win_n;
  int win_i;
  bool round_open;
  bool cur_valid;
  bool filled;
  bool probe_rtt_sampled;
  std::uint32_t rtprop_us;
  std::uint32_t round_end;
  std::uint64_t btlbw;
  std::uint64_t full_bw;
  std::uint64_t delivered;
  std::uint64_t delivered_us;
  std::uint64_t rtprop_stamp;
  std::uint64_t cycle_stamp;
  std::uint64_t probe_done_us;
  std::uint64_t cur_max;
  std::uint64_t win_bw[10];
  std::uint64_t win_us[10];
};

struct BbrGain {
  std::uint32_t num;
  std::uint32_t den;
  BbrGain() : num(1), den(1) {}
};

struct BbrSampleIn {
  std::uint64_t delta_bytes;
  std::uint64_t interval_us;
  std::uint64_t now_us;
  bool app_limited;
  BbrSampleIn() : delta_bytes(0), interval_us(0), now_us(0), app_limited(false) {}
};

struct BbrRttIn {
  std::uint32_t rtt_us;
  std::uint64_t now_us;
  BbrRttIn() : rtt_us(0), now_us(0) {}
};

struct BbrLossIn {
  std::uint64_t now_us;
  BbrLossIn() : now_us(0) {}
};

struct BbrAckIn {
  std::uint32_t pipe;
  std::uint32_t mss;
  std::uint32_t iss;
  std::uint32_t una;
  std::uint64_t now_us;
  BbrAckIn() : pipe(0), mss(0), iss(0), una(0), now_us(0) {}
};

struct BbrCwndIn {
  std::uint32_t bdp;
  std::uint32_t num;
  std::uint32_t den;
  std::uint32_t mss;
  BbrCwndIn() : bdp(0), num(1), den(1), mss(0) {}
};

void BbrReset(BbrCtrl* st);

/// BtlBw（字节/秒）乘 RTprop（微秒），得到 BDP 字节数。
std::uint32_t BbrBdp(std::uint64_t btlbw, std::uint32_t rtprop_us);

/// cwnd = num/den * BDP，至少 4 个 MSS，不超过窗口缩放 7 的发送缓冲。
std::uint32_t BbrCwndFromBdp(const BbrCwndIn& in);

void BbrNoteSample(BbrCtrl* st, const BbrSampleIn& in);
void BbrNoteRtt(BbrCtrl* st, const BbrRttIn& in);
void BbrNoteLoss(BbrCtrl* st, const BbrLossIn& in);
void BbrOnSend(BbrCtrl* st, std::uint32_t nxt);
void BbrOnAck(BbrCtrl* st, const BbrAckIn& in);
BbrGain BbrPacingGain(const BbrCtrl* st);
BbrGain BbrCwndGain(const BbrCtrl* st);

/// 当前模式的目标拥塞窗口。还没有带宽或 RTprop 时返回 0，调用方保持原窗口。
std::uint32_t BbrTargetCwnd(const BbrCtrl* st, std::uint32_t mss);

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
