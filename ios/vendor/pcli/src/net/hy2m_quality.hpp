#pragma once

#include <cstdint>

#include "pcli/net/hy2m_mp.hpp"
#include "pcli/net/hy2m_aff.h"

namespace pcli {
namespace hy2m {

/// 端口质量软降权（mpquic-opt 第 2 项）。PCLI PATCH。全部是实验参数，默认关闭（MpCfg::quality）。
struct QualityCfg {
  bool on = false;
  std::uint32_t window_ms = 3000;   ///< 丢包滑动窗口
  std::uint32_t min_samples = 64;   ///< 窗口内发送包数少于此不判丢包率
  std::uint32_t loss_pml = 50;      ///< 窗口丢包率 ≥ 千分之 N 判劣化
  std::uint32_t rtt_pct = 250;      ///< srtt ≥ 参考 RTT×pct/100 且多出 ≥20ms 判劣化
  std::uint32_t bw_pct = 0;         ///< 0 关；>0 时带宽 < 参考×pct/100 判劣化（只用新鲜、非应用受限样本）
  std::uint32_t bw_fresh_ms = 1000; ///< 带宽样本新鲜度
  std::uint32_t isolate_ms = 5000;  ///< 劣化持续这么久升级为隔离
  std::uint32_t recover_ms = 3000;  ///< 连续正常这么久降一级
  std::uint32_t probe_pct = 5;      ///< 被隔离端口仍分给约 N% 的流，用作探测
};

inline QualityCfg MpQuality(const MpCfg& m) {
  QualityCfg q;
  q.on = m.quality;
  q.window_ms = m.q_window_ms;
  q.min_samples = m.q_min_samples;
  q.loss_pml = m.q_loss_pml;
  q.rtt_pct = m.q_rtt_pct;
  q.bw_pct = m.q_bw_pct;
  q.isolate_ms = m.q_isolate_ms;
  q.recover_ms = m.q_recover_ms;
  q.probe_pct = m.q_probe_pct;
  return q;
}

/// 一次采样输入（累计计数 + 当前值）。参考值取同一会话其它可用路径中的最好值。
struct QualityInput {
  std::uint64_t now_us = 0;
  std::uint64_t sent_pkts = 0;
  std::uint64_t lost_pkts = 0;
  std::uint64_t srtt_us = 0;
  std::uint64_t ref_rtt_us = 0;
  std::uint64_t bw = 0;
  std::uint64_t ref_bw = 0;
  bool bw_fresh = false;
  bool app_limited = true;
};

enum QualityLevel { kQualityGood = 0, kQualityDegraded = 1, kQualityIsolated = 2 };

class PortQuality {
 public:
  static const int kSnaps = 9;

  void Update(const QualityCfg& cfg, const QualityInput& in) {
    const std::uint64_t now = in.now_us;
    const std::uint64_t window = static_cast<std::uint64_t>(cfg.window_ms) * 1000ull;
    if (n_ == 0 || now >= snap_t_[Last()] + window / (kSnaps - 1)) {
      head_ = n_ < kSnaps ? head_ : (head_ + 1) % kSnaps;
      n_ = n_ < kSnaps ? n_ + 1 : n_;
      const int at = Last();
      snap_t_[at] = now;
      snap_sent_[at] = in.sent_pkts;
      snap_lost_[at] = in.lost_pkts;
    }
    // 窗口起点：不早于 now-window 的最老快照。
    int first = -1;
    for (int k = 0; k < n_; ++k) {
      const int at = (head_ + k) % kSnaps;
      if (snap_t_[at] + window >= now) {
        first = at;
        break;
      }
    }
    loss_known_ = false;
    if (first >= 0 && in.sent_pkts >= snap_sent_[first]) {
      const std::uint64_t ds = in.sent_pkts - snap_sent_[first];
      const std::uint64_t dl = in.lost_pkts >= snap_lost_[first] ? in.lost_pkts - snap_lost_[first] : 0;
      if (ds >= cfg.min_samples && ds > 0) {
        loss_known_ = true;
        loss_pml_ = static_cast<std::uint32_t>(dl * 1000ull / ds);
      }
    }
    const bool loss_bad = loss_known_ && loss_pml_ >= cfg.loss_pml;
    const bool rtt_bad = in.ref_rtt_us > 0 && in.srtt_us * 100ull >= in.ref_rtt_us * cfg.rtt_pct &&
                         in.srtt_us >= in.ref_rtt_us + 20000ull;
    const bool bw_bad = cfg.bw_pct > 0 && in.bw_fresh && !in.app_limited && in.ref_bw > 0 &&
                        in.bw * 100ull < in.ref_bw * cfg.bw_pct;
    bad_ = loss_bad || rtt_bad || bw_bad;
    if (bad_) {
      good_ = false;
      if (!bad_run_) {
        bad_run_ = true;
        bad_since_ = now;
      }
      if (now >= bad_since_ + static_cast<std::uint64_t>(cfg.isolate_ms) * 1000ull) {
        level_ = kQualityIsolated;
      } else if (level_ < kQualityDegraded) {
        level_ = kQualityDegraded;
      }
      return;
    }
    bad_run_ = false;
    if (level_ == kQualityGood) {
      good_ = false;
      return;
    }
    if (!good_) {
      good_ = true;
      good_since_ = now;
    }
    if (now >= good_since_ + static_cast<std::uint64_t>(cfg.recover_ms) * 1000ull) {
      level_ = level_ == kQualityIsolated ? kQualityDegraded : kQualityGood;
      good_since_ = now;  // 再降一级需要再一个 recover 周期
    }
  }

  int Level() const { return level_; }
  bool LossKnown() const { return loss_known_; }
  std::uint32_t LossPml() const { return loss_pml_; }

 private:
  int Last() const { return (head_ + n_ - 1) % kSnaps; }

  std::uint64_t snap_t_[kSnaps] = {};
  std::uint64_t snap_sent_[kSnaps] = {};
  std::uint64_t snap_lost_[kSnaps] = {};
  std::uint64_t bad_since_ = 0;
  std::uint64_t good_since_ = 0;
  std::uint32_t loss_pml_ = 0;
  int head_ = 0;
  int n_ = 0;
  int level_ = kQualityGood;
  bool loss_known_ = false;
  bool bad_ = false;
  bool bad_run_ = false;  ///< 正处于连续劣化中（bad_since_ 有效）
  bool good_ = false;     ///< 劣化后正处于连续正常中（good_since_ 有效）
};

/// 劣化与正常同级，交由等效负载软降权；隔离只在无其它候选时兜底。
/// 抽中的探测流优先取隔离口，保证正常口存在时仍能产生业务采样。
inline int QualityRank(int level, bool probe) {
  return level == kQualityIsolated ? (probe ? -1 : 1) : 0;
}

inline int QualityLoad(int load, int level, bool /*probe*/) {
  return level == kQualityGood ? load : 2 * load + 2;
}

/// 真实选路共用的候选比较输入；质量关闭时 level 保持 good，沿用 H21 平手顺序。
struct QualityChoice {
  int level = kQualityGood;
  int load = 0;
  std::uint32_t mix = 0;
  std::uint64_t cwin = 0;
  double weight = 0;
  std::uint64_t sent_us = 0;
};

inline bool QualityBetterClient(const QualityChoice& a, const QualityChoice& b, bool probe) {
  const int ar = QualityRank(a.level, probe), br = QualityRank(b.level, probe);
  return ar < br || (ar == br &&
      hy2m_aff_better_client(QualityLoad(a.load, a.level, probe), a.cwin, a.mix,
                            QualityLoad(b.load, b.level, probe), b.cwin, b.mix));
}

inline bool QualityBetterHub(const QualityChoice& a, const QualityChoice& b,
                             bool probe, bool weighted) {
  const int ar = QualityRank(a.level, probe), br = QualityRank(b.level, probe);
  return ar < br || (ar == br && ((weighted && a.weight < b.weight) ||
      ((!weighted || a.weight == b.weight) &&
       hy2m_aff_better_hub(QualityLoad(a.load, a.level, probe), a.mix,
                           QualityLoad(b.load, b.level, probe), b.mix))));
}

/// Stripe 没有流负载，以有限时间惩罚软降权；够久未发送的劣化口仍可补位。
inline std::uint64_t QualityStripeTime(const QualityChoice& a, std::uint64_t penalty_us) {
  const std::uint64_t penalty = a.level == kQualityGood ? 0 : penalty_us;
  return UINT64_MAX - a.sent_us < penalty ? UINT64_MAX : a.sent_us + penalty;
}

inline bool QualityBetterStripe(const QualityChoice& a, const QualityChoice& b,
                                bool probe, std::uint64_t penalty_us) {
  const int ar = QualityRank(a.level, probe), br = QualityRank(b.level, probe);
  return ar < br || (ar == br && QualityStripeTime(a, penalty_us) < QualityStripeTime(b, penalty_us));
}

/// 流是否抽中做探测（稳定：同一 mix 恒定）。
inline bool QualityProbeFlow(std::uint32_t mix, std::uint32_t probe_pct) {
  return probe_pct > 0 && mix % 100u < probe_pct;
}

}  // namespace hy2m
}  // namespace pcli
