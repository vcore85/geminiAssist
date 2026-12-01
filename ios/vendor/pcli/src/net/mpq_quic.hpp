#pragma once

// picoquic 的公共设置，只给 src/net/mpq*.cpp 与 src/relay 用（要 picoquic 头）。

#include "pcli/net/mpq.hpp"

#include <cstdint>
#include <string>
#include <vector>

extern "C" {
#include <picotls.h>
#include "picoquic.h"
#include "picoquic_utils.h"
}

namespace pcli {
namespace mpq {

/// 建 picoquic 上下文的参数。
struct QuicOpt {
  bool server;
  /// 服务端 PEM 证书链与私钥。都空时由调用方另装（自检）。
  std::string cert_file;
  std::string key_file;
  /// 客户端校验用 CA（PEM）。insecure 时不看。
  std::string ca_file;
  bool insecure;
  /// 本端允许的路径数（含首条），1..PICOQUIC_NB_PATH_TARGET。
  int paths;
  /// 单调时钟（微秒），picoquic 的 p_simulated_time 指向它。调用 picoquic 前先写 NowUs()。
  std::uint64_t* clock;
  picoquic_stream_data_cb_fn cb;
  void* cb_ctx;
  /// 外层拥塞控制：bbr（缺省）/ bbr1 / cubic / newreno / brutal。
  std::string cc;
  /// brutal 的 option_string（字节/秒十进制）；非空时在 QUIC 引擎销毁前不得失效或修改。
  std::string cc_opt;
  /// 每包线上多出的字节（混淆盐）：MTU 上限相应压低，线上仍不超过 1500。
  int wire_extra;
  /// ALPN；空则用 `h3`。填 `pcli-mpq/1` 连旧中继。
  const char* alpn;
  QuicOpt();
};

/// picoquic Brutal（固定速率，丢包按近 5 秒确认率补偿）。H6 hy2m 用。
picoquic_congestion_algorithm_t* BrutalAlgo();
/// 仅由 QUIC owner 调整 Brutal 路径目标速率；保留丢包历史，非 Brutal / 空状态返回 false。
/// 零目标关闭正文拥塞窗口（不禁用核心 ACK/PTO）；空 option 仍沿用默认目标。
bool SetBrutalRate(picoquic_cnx_t* cnx, picoquic_path_t* path, std::uint64_t bps);

/// 发送端路径闸门：坍缩的路径暂时不排数据，流量都给其他路径。
/// 判据：pacing 不到最好路径的 1/kRateDiv，或 smoothed RTT > 各路径中位数 × 2 + 50ms
/// （原先比最快路径 × 1.5：空闲路径 RTT 不含排队，忙路径一排队就被摘，4 端口实测 70 次开关）。
/// 摘掉后等 1s→2s→…→8s 放回，放回时重置这条路径的拥塞控制（重新慢启动），
/// 观察 1.5s 不判；连续健康 5s 退避回 1s。至少留一条健康路径。
/// 只判最近 200ms 有数据被确认的路径（空闲路径的 RTT / pacing 是旧值）。
/// 环境变量 PCLI_MPQ_GATE=0 关闭（诊断对比用）。
/// 只改本端 path_is_backup，不发 PATH_BACKUP 帧；对端标成备用的路径不碰。
class PathGate {
 public:
  static const int kSlots = 32;
  PathGate();
  /// 每轮 Drive 调；内部每 200ms 判一次。
  void Run(picoquic_cnx_t* cnx, std::uint64_t now_us);
  /// 这条路径（unique id）当前被闸住。
  bool Gated(std::uint64_t unique_id) const;
  /// 反复坍缩：连续 kChronic 次被闸、中间没有健康满 5s（1+2+4s 闸 + 观察期，至少约 12s）。
  bool Chronic(std::uint64_t unique_id) const;
  /// 已处理（如已通知换端口）：清掉计数。
  void Forgive(std::uint64_t unique_id);
  /// 最近一次被闸的原因：1 慢（pacing），2 RTT 高，4 卡死（有在途数据但久无确认）。
  int Why(std::uint64_t unique_id) const;
  static const int kChronic = 4;
  std::uint64_t gate_count() const { return gates_; }

 private:
  struct Slot {
    bool used;
    std::uint64_t id;
    bool gated;
    std::uint64_t until_us;    ///< 闸住到何时
    std::uint64_t probe_us;    ///< 放回后观察期到何时
    std::uint64_t backoff_us;
    std::uint64_t healthy_us;  ///< 连续健康起点
    std::uint64_t delivered;   ///< 上一轮看到的 path->delivered；没前进说明 RTT/pacing 是旧值，不判
    int strikes;               ///< 连续被闸次数
    int why;                   ///< 最近一次被闸的原因
    std::uint64_t acked_us;    ///< 最近一次看到 delivered 前进
    Slot()
        : used(false), id(0), gated(false), until_us(0), probe_us(0), backoff_us(0), healthy_us(0),
          delivered(0), strikes(0), why(0), acked_us(0) {}
  };
  Slot* Find(std::uint64_t id, bool make);
  std::uint64_t next_us_;
  std::uint64_t gates_;
  bool off_;
  Slot slots_[kSlots];
};

/// 按 4 字节大端 sid 查 UDP 流的亲和路径集合（返回条数 0..32；<0 表示流已销毁）。
typedef int (*DgAffFn)(const void* arg, std::uint32_t sid, const std::uint64_t** ids);

struct DgAffCtx {
  picoquic_cnx_t* cnx;
  std::uint64_t path_id;
  std::uint64_t now_us;
  DgAffFn fn;
  const void* arg;
};

/// 待发数据报队列，接 picoquic_callback_prepare_datagram。
/// 队头装不进这个包的剩余空间时，从前 kScan 个里挑第一个装得下的先发（接收端会重排）：
/// 新路径 MTU 还没探上来、或包里已有 ACK 时，小包照样走。没有装得下的就等别的路径；
/// 队头连续装不下满 kStuckUs 就丢掉（计入 dropped），免得队头一直堵、整条连接停发。
class DgQueue {
 public:
  static const int kScan = 32;
  static const std::uint64_t kStuckUs = 100000;
  explicit DgQueue(int cap) : q_(cap), miss_us_(0), sent_(0), dropped_(0) {}
  std::size_t Size() const { return q_.Size(); }
  void Clear() { q_.Clear(); }
  bool Push(const std::uint8_t* p, std::size_t n) { return q_.Push(p, n); }
  bool PushHdr(const std::uint8_t* hdr, std::size_t hn, const std::uint8_t* body, std::size_t bn) {
    return q_.PushHdr(hdr, hn, body, bn);
  }
  /// 回调里调：填一个数据报或告诉 picoquic 这次没有。
  void Prepare(void* ctx, std::size_t room, std::uint64_t now_us);
  /// 自检 / hy2m 按路径筛数据报。
  void MarkAff(picoquic_cnx_t* cnx, DgAffFn fn, const void* arg) const;
  void PrepareAff(void* ctx, std::size_t room, const DgAffCtx& aff);
  const std::uint8_t* At(int i) const { return q_.At(i); }
  std::size_t LenAt(int i) const { return q_.LenAt(i); }
  void Erase(int i) { q_.Erase(i); }
  std::uint64_t sent() const { return sent_; }
  std::uint64_t dropped() const { return dropped_; }

 private:
  ByteQ q_;
  std::uint64_t miss_us_;
  std::uint64_t sent_;
  std::uint64_t dropped_;
};

/// 按名字取外层拥塞控制；空串是 bbr，未知名字返回 0。
picoquic_congestion_algorithm_t* CcAlgo(const std::string& name);

/// 建上下文并做公共设置：只留 X25519、开 multipath、DATAGRAM 1500、
/// 路径回调、拥塞控制（opt.cc）、idle 30s、MTU 上限 1500。失败返回 0（已打 stderr 原因由调用方决定）。
picoquic_quic_t* NewQuic(const QuicOpt& opt);

}  // namespace mpq
}  // namespace pcli
