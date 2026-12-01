#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <string>
#include <vector>

#include "pcli/net/hy2m_lite.hpp"
#include "net/hy2m_lite_wire.hpp"

namespace pcli {
namespace hy2ml {

/// 单会话最大路径槽位数。
const int kMaxPaths = 32;
/// 初始发送环形缓冲区大小（2 的幂，按需倍增至 kSendRingSize，降低空闲/客户端内存占用）。
const std::size_t kInitSendRingSize = 2048;
/// O(1) 发送环形缓冲区最大容量（2 的幂，支撑 180ms RTT 千兆+ 聚合吞吐）。
const std::size_t kSendRingSize = 32768;
const std::size_t kSendRingMask = kSendRingSize - 1;
/// 单包明文载荷最大字节数。
const std::size_t kMaxPtLen = kMaxWirePacket - kWireOverhead;
/// 为 FEC_PARITY 预留 10B 帧头 + 2B 长度前缀后的单包常规数据明文上限。
const std::size_t kMaxDataPtLen = kFecMaxPayload - kFecLengthPrefix;
/// 流初始流控窗口（48 MiB，适配 180ms RTT 下 1Gbps 单流 BDP 与丢包 HoL 恢复缓冲，按需分配）。
const std::uint32_t kInitStreamWin = 48u * 1024u * 1024u;
/// 流发送预读队列上限（4 MiB，2 的幂环形缓冲按需扩容，消除千兆单流 pacer 断流）。
const std::size_t kMaxTxQueueBytes = 4u * 1024u * 1024u;
/// 路径 MTU 估算值（用于 BBR 窗口计算）。
const std::uint64_t kMtuBytes = 1400ull;
/// 路径初始拥塞窗口（32 * MTU）。
const std::uint64_t kInitCwndBytes = 32ull * kMtuBytes;
/// 单路径最大拥塞窗口（16384 * MTU ≈ 22.9 MB，支撑单路高 BDP 千兆吞吐）。
const std::uint64_t kMaxPathCwndBytes = 16384ull * kMtuBytes;
/// 跳端口 BBR 继承所需的最低带宽阈值（256 KiB/s）。
const std::uint64_t kInheritBwFloorBps = 256ull * 1024ull;
/// 调度估算最小带宽下限（125000 B/s = 1 Mbps）。
const std::uint64_t kMinBwFloorBps = 125000ull;
/// 路径角色掩码。
const std::uint8_t kRoleUp = 1;
const std::uint8_t kRoleDown = 2;
const std::uint8_t kRoleBoth = 3;
/// 接收端 FEC 恢复组环形槽位数（适配高带宽多中继乱序）。
const int kFecRxGroups = 32;
/// 接收端最近明文缓存槽位数（用于 FEC 0-RTT 异或恢复，按需分配）。
const std::size_t kRxRecentSize = 512;
const std::size_t kRxRecentMask = kRxRecentSize - 1;
/// 跨路径快重传环形队列容量。
const std::size_t kRetxQueueCap = 2048;
/// 单会话最大中继组数。
const int kMaxRelayGroups = 16;

/// 单条传输路径状态与轻量 BBR + Pacing 参数。
struct PathState {
  std::uint8_t path_id;
  std::uint8_t role;         ///< 1=up, 2=down, 3=both
  std::uint8_t relay_group;  ///< 中继组编号（用于多中继条带化）
  bool active;
  bool verified;
  bool demoted;

  std::uint64_t min_rtt_us;
  std::uint64_t srtt_us;
  std::uint64_t bw_est_bps;      ///< 10 轮窗口最大交付率（字节/秒）
  std::uint64_t cwnd_bytes;
  std::uint64_t bytes_in_flight;
  std::uint64_t pacing_rate_bps;
  std::uint64_t inv_bw_q24;
  std::uint64_t inv_pace_q24;
  std::uint64_t next_send_us;
  std::uint64_t last_rx_us;
  std::uint64_t last_ack_us;
  std::uint64_t pending_ping_us;

  std::uint64_t sent_pkts;
  std::uint64_t lost_pkts;
  std::uint64_t delivered_bytes;
  bool filled_pipe;

  std::uint64_t bw_samples[10];
  std::uint32_t bw_round;
  std::uint64_t round_start_us;
  std::uint64_t round_delivered;
  std::uint64_t full_bw_bps;
  std::uint8_t full_bw_cnt;
  std::uint32_t next_path_seq;
  std::uint32_t largest_acked_path_seq;
  bool has_acked_path_seq;
  std::uint32_t head_pkt_seq;
  std::uint32_t tail_pkt_seq;
  bool has_inflight_head;
  std::uint8_t pto_count;
  std::uint32_t round_acked_pkts;
  std::uint32_t round_lost_pkts;
  std::uint16_t loss_pml;
  std::uint8_t reorder_thresh;
  std::uint64_t path_inflight_cap;

  PathState();
};

/// O(1) 发送环形缓冲区单槽元数据（与 send_buf_ 分离以保持热路径 L2 缓存紧凑）。
struct SentSlot {
  std::uint32_t pkt_seq;
  std::uint32_t orig_seq;
  std::uint32_t path_seq;
  std::uint32_t next_path_pkt_seq;
  std::uint8_t path_id;
  std::uint8_t flags;
  std::uint64_t send_us;
  std::uint64_t delivered_at_send;
  std::uint64_t delivered_time_at_send;
  std::uint64_t first_sent_at_send;
  std::uint16_t len;
  std::uint16_t stream_id;
  std::uint32_t offset;
  bool is_fin;
  bool is_open;
  bool in_flight;
  bool retransmitted;
  bool retransmitted_once;
  bool reliable;
  bool acked;
  bool occupied;

  SentSlot();
};

/// 2 的幂环形字节队列（O(1) 读写，零 memmove，复用已分配容量消除缺页）。
struct ByteQueue {
  std::vector<std::uint8_t> data;
  std::size_t head;
  std::size_t tail;
  ByteQueue() : head(0), tail(0) {}
  std::size_t size() const { return tail - head; }
  bool empty() const { return head == tail; }
  void clear() {
    head = 0;
    tail = 0;
  }
  void EnsureCapacity(std::size_t need_total) {
    std::size_t cur_cap = data.size();
    if (need_total <= cur_cap && (cur_cap & (cur_cap - 1u)) == 0 &&
        cur_cap > 0) {
      return;
    }
    std::size_t next_cap = (cur_cap >= 65536u && (cur_cap & (cur_cap - 1u)) == 0)
                               ? cur_cap
                               : 65536u;
    while (next_cap < need_total) {
      next_cap *= 2u;
    }
    std::size_t cur_sz = size();
    if (cur_sz == 0 || cur_cap == 0) {
      data.resize(next_cap);
      head = 0;
      tail = 0;
      return;
    }
    std::vector<std::uint8_t> next_buf(next_cap);
    if ((cur_cap & (cur_cap - 1u)) == 0) {
      std::size_t mask = cur_cap - 1u;
      std::size_t h_idx = head & mask;
      std::size_t first = std::min(cur_sz, cur_cap - h_idx);
      std::memcpy(&next_buf[0], &data[h_idx], first);
      if (cur_sz > first) {
        std::memcpy(&next_buf[first], &data[0], cur_sz - first);
      }
    } else {
      std::memcpy(&next_buf[0], &data[head], cur_sz);
    }
    data.swap(next_buf);
    head = 0;
    tail = cur_sz;
  }
  std::uint8_t* PrepareWrite(std::size_t max_len,
                             std::size_t* contig_out = NULL) {
    if (max_len == 0) {
      if (contig_out != NULL) *contig_out = 0;
      return 0;
    }
    if (head == tail) {
      head = 0;
      tail = 0;
    }
    EnsureCapacity(size() + max_len);
    std::size_t cap = data.size();
    std::size_t mask = cap - 1u;
    std::size_t t_idx = tail & mask;
    std::size_t free_space = cap - size();
    std::size_t to_end = cap - t_idx;
    std::size_t contig = std::min(max_len, std::min(free_space, to_end));
    if (contig_out != NULL) *contig_out = contig;
    return &data[t_idx];
  }
  void CommitWrite(std::size_t max_len, std::size_t actual_len) {
    (void)max_len;
    tail += actual_len;
  }
  void Push(const std::uint8_t* p, std::size_t n) {
    if (n == 0 || p == 0) return;
    if (head == tail) {
      head = 0;
      tail = 0;
    }
    EnsureCapacity(size() + n);
    std::size_t cap = data.size();
    std::size_t mask = cap - 1u;
    std::size_t t_idx = tail & mask;
    std::size_t first = std::min(n, cap - t_idx);
    std::memcpy(&data[t_idx], p, first);
    if (n > first) {
      std::memcpy(&data[0], p + first, n - first);
    }
    tail += n;
  }
  std::size_t Pop(std::uint8_t* out, std::size_t cap) {
    std::size_t avail = size();
    std::size_t take = (cap < avail) ? cap : avail;
    if (take == 0) return 0;
    std::size_t dcap = data.size();
    std::size_t mask = dcap - 1u;
    std::size_t h_idx = head & mask;
    std::size_t first = std::min(take, dcap - h_idx);
    std::memcpy(out, &data[h_idx], first);
    if (take > first) {
      std::memcpy(out + first, &data[0], take - first);
    }
    head += take;
    if (head == tail) {
      head = 0;
      tail = 0;
    }
    return take;
  }
};

/// 单次查找汇总流 I/O 状态（消除热路径多次 std::map 查找）。
struct StreamIoStatus {
  bool exists;
  bool ready;
  bool failed;
  bool peer_fin;
  std::size_t rx_avail;
  std::size_t tx_pending;
  StreamIoStatus()
      : exists(false),
        ready(false),
        failed(true),
        peer_fin(false),
        rx_avail(0),
        tx_pending(0) {}
};

/// 对端新流打开请求（供 Hub / 对端拉取）。
struct PendingStreamOpen {
  std::uint16_t stream_id;
  std::string host;
  std::uint16_t port;
  PendingStreamOpen() : stream_id(0), port(0) {}
};

/// 不可靠 UDP 数据报。
struct UdpDatagram {
  std::uint16_t sid;
  std::string host;
  std::uint16_t port;
  std::vector<std::uint8_t> payload;
  UdpDatagram() : sid(0), port(0) {}
};

/// 单条可靠逻辑流状态。
struct StreamState {
  std::uint16_t stream_id;
  std::string host;
  std::uint16_t port;
  bool open_sent;
  bool open_acked;
  bool peer_fin;
  bool peer_fin_frame;
  bool local_fin_queued;
  bool local_fin_sent;
  bool reset;
  bool in_tx_ready;
  bool in_rx_dirty;
  std::uint8_t reset_code;

  ByteQueue tx_queue;
  std::uint32_t tx_offset;
  std::uint32_t peer_max_offset;

  std::uint32_t rx_next_offset;
  std::uint32_t rx_max_offset;
  std::uint32_t rx_highest_offset;
  std::uint32_t rx_final_offset;
  std::size_t rx_ooo_bytes;
  std::map<std::uint32_t, std::vector<std::uint8_t> > rx_ooo;
  ByteQueue rx_ready;

  StreamState();
};

/// Client 与 Hub 共用的 O(1) 多路径可靠流 + 不可靠 UDP + 自适应 FEC 传输引擎。
class SessionEngine {
 public:
  /// tx_seq_limit 可进一步缩短发送密钥寿命（上限不含）。
  SessionEngine(bool is_client, std::uint16_t session_id,
                std::uint32_t tx_seq_limit = kPacketSeqLimit);
  ~SessionEngine();
  bool Failed() const { return failed_; }
  void Fail() { failed_ = true; }

  /// 会话元信息。
  bool IsClient() const { return is_client_; }
  std::uint8_t Dir() const { return is_client_ ? 0u : 1u; }
  std::uint16_t SessionId() const { return session_id_; }

  /// 路径管理与多中继调度。
  bool AddPath(std::uint8_t path_id, std::uint8_t role,
               std::uint8_t relay_group, bool verified = true);
  void RemovePath(std::uint8_t path_id);
  void SetPathVerified(std::uint8_t path_id, bool verified);
  void SetPathDemoted(std::uint8_t path_id, bool demoted);
  /// 跳端口 BBR 继承：有 filled_pipe 且 bw>=256KiB/s 时继承带宽，否则仅继承 min_rtt 并保持 Startup。
  bool InheritPathBbr(std::uint8_t new_path_id);
  /// 多中继最早到达选路（avoid_path=0xFF 表示不规避）。
  int SelectSendPath(std::uint8_t want_role, std::uint64_t now_us,
                     std::uint8_t avoid_path) const;
  const PathState* GetPath(std::uint8_t path_id) const;
  PathState* MutablePath(std::uint8_t path_id);
  void QueuePathPing(std::uint8_t path_id, std::uint64_t now_us);
  void QueuePathClose(std::uint8_t path_id);
  void QueuePathTable(const std::vector<PathTableEntry>& entries);
  bool PopPathTable(std::vector<PathTableEntry>* out);

  /// 可靠流接口。
  std::uint16_t OpenStream(const std::string& host, std::uint16_t port);
  bool PopPendingOpen(PendingStreamOpen* out);
  bool PopRxDirtyStream(std::uint16_t* stream_id_out);
  bool AcceptStream(std::uint16_t stream_id, std::uint8_t status = 0);
  int WriteStream(std::uint16_t stream_id, const std::uint8_t* data,
                  std::size_t len);
  std::uint8_t* PrepareStreamWrite(std::uint16_t stream_id,
                                   std::size_t max_len,
                                   std::size_t* cap_out);
  void CommitStreamWrite(std::uint16_t stream_id, std::size_t reserved_len,
                         std::size_t actual_len);
  int ReadStream(std::uint16_t stream_id, std::uint8_t* buf, std::size_t cap);
  void HalfCloseStream(std::uint16_t stream_id);
  void ResetStream(std::uint16_t stream_id, std::uint8_t code = 0);
  void CloseStream(std::uint16_t stream_id);
  StreamIoStatus GetStreamIoStatus(std::uint16_t stream_id) const;
  bool StreamReady(std::uint16_t stream_id) const;
  bool StreamFailed(std::uint16_t stream_id) const;
  bool StreamPeerFin(std::uint16_t stream_id) const;
  std::size_t StreamRxAvail(std::uint16_t stream_id) const;
  std::size_t StreamTxPending(std::uint16_t stream_id) const;
  /// 是否存在待立刻发出的控制帧、重传或立即 SACK。
  bool HasUrgentOut(std::uint64_t now_us) const;

  /// 不可靠 UDP 数据报接口。
  bool QueueUdpDg(std::uint16_t sid, const std::string& host,
                  std::uint16_t port, const std::uint8_t* data,
                  std::size_t len);
  bool PopUdpDg(UdpDatagram* out);

  /// 自适应轻量 XOR FEC 控制。
  void SetFecAuto(bool on) { fec_auto_ = on; }
  void SetForceFec(bool on) { force_fec_ = on; }
  bool FecEnabled() const;

  /// 与套接字解耦的纯内存包收发接口。
  bool PollOutPacket(std::uint64_t now_us, std::uint8_t* path_id_out,
                     PktHeader* hdr_out, std::uint8_t* pt_out,
                     std::size_t pt_cap, std::size_t* pt_len_out);
  bool PollOutPacketView(std::uint64_t now_us, std::uint8_t* path_id_out,
                         PktHeader* hdr_out, const std::uint8_t** pt_view_out,
                         std::size_t* pt_len_out);
  bool OnInPacket(std::uint64_t now_us, std::uint8_t path_id,
                  const PktHeader& hdr, const std::uint8_t* pt,
                  std::size_t pt_len);
  /// 调用方先验证 AEAD；只有通过重放检查后，才安装回程路由并处理帧。
  template <typename BindPath>
  bool OnInPacket(std::uint64_t now_us, const PktHeader& hdr,
                  const std::uint8_t* pt, std::size_t pt_len, BindPath bind) {
    if (!AcceptInbound(hdr, pt, pt_len)) return false;
    bind();
    if (!failed_) ProcessInbound(now_us, hdr, pt, pt_len);
    return true;
  }
  std::uint64_t NextWakeUs(std::uint64_t now_us) const;

  /// 统计指标。
  std::uint64_t FecRecoveredCount() const { return fec_recovered_; }
  std::uint64_t FecSentCount() const { return fec_sent_; }
  std::uint64_t RetransmitCount() const { return retransmit_count_; }
  std::uint64_t CrossPathRetransmitCount() const { return cross_path_retx_; }
  /// 已确认交付的累计字节数（含报文开销，用于周期诊断差分）。
  std::uint64_t AggDeliveredBytes() const { return agg_delivered_bytes_; }
  /// 单行诊断摘要：聚合 BBR 状态与逐中继组在途/带宽/丢包（非热路径，仅供周期日志）。
  std::string DebugLine() const;

 private:
  struct RetxItem {
    std::uint32_t orig_seq;
    std::uint8_t avoid_path;
    std::uint8_t flags;
    std::uint16_t len;
    std::uint16_t stream_id;
    std::uint32_t offset;
    bool is_fin;
    bool is_open;
    std::uint8_t buf[kMaxWirePacket];
    RetxItem();
  };

  struct CtlFrameItem {
    std::uint16_t stream_id;
    bool is_fin;
    bool is_open;
    std::vector<std::uint8_t> data;
    CtlFrameItem() : stream_id(0), is_fin(false), is_open(false) {}
  };

  struct PingItem {
    std::uint8_t type;
    std::uint8_t path_id;
    std::uint64_t tx_us;
    PingItem() : type(0), path_id(0), tx_us(0) {}
  };

  struct PendingFecTx {
    bool valid;
    std::uint16_t group_id;
    std::uint32_t base_seq;
    std::uint8_t group_n;
    std::uint8_t avoid_path;
    std::uint16_t xor_len;
    std::uint8_t xor_data[kMaxPtLen];
    PendingFecTx();
  };

  struct RxRecentSlot {
    bool valid;
    std::uint32_t pkt_seq;
    std::uint16_t pt_len;
    std::uint8_t pt[kMaxPtLen];
    RxRecentSlot() : valid(false), pkt_seq(0), pt_len(0) {}
  };

  struct FecRxGroup {
    bool active;
    bool recovered;
    bool has_parity;
    std::uint16_t group_id;
    std::uint32_t base_seq;
    std::uint8_t group_n;
    std::uint32_t seen_mask;
    std::uint8_t seen_count;
    std::uint16_t xor_len;
    std::uint8_t xor_acc[kMaxPtLen];
    FecRxGroup();
  };

  struct OutPktOut {
    std::uint8_t* path_id;
    PktHeader* hdr;
    std::uint8_t* pt;
    std::size_t cap;
    std::size_t* len;
  };

  SessionEngine(const SessionEngine&);
  SessionEngine& operator=(const SessionEngine&);

  std::uint8_t WantRole() const { return is_client_ ? kRoleUp : kRoleDown; }
  void RebuildActivePaths();
  void RefreshPeerStatsCache();
  StreamState* FindStream(std::uint16_t stream_id);
  const StreamState* FindStream(std::uint16_t stream_id) const;
  void CheckStreamTxReady(StreamState* st);
  void MarkStreamRxDirty(StreamState* st);
  void MarkStreamReset(StreamState* st, std::uint8_t code);
  void AdvancePathInflightHead(PathState* p);
  void RequeuePathInflight(std::uint8_t path_id);
  void QueueAutoRst(std::uint16_t stream_id);
  int SelectPathPass(std::uint8_t want_role, std::uint64_t now_us,
                     std::uint8_t avoid_path, int pass,
                     bool relax_cc = false) const;
  int SelectSendPathEx(std::uint8_t want_role, std::uint64_t now_us,
                       std::uint8_t avoid_path, bool allow_cwnd_margin,
                       bool bypass_cc) const;
  int SelectAckPath(std::uint8_t want_role) const;
  void UpdatePathBbrOnAck(std::uint8_t path_id, std::uint64_t now_us,
                          std::uint64_t send_us, std::size_t bytes,
                          std::uint64_t rtt_us);
  void UpdateAggBbrOnAck(std::uint64_t now_us, const SentSlot& slot,
                         std::size_t bytes, std::uint64_t rtt_us);
  void MaybeAdvanceAggRound(std::uint64_t now_us, std::uint32_t acked_seq);
  void RefreshAggBbrTargets();
  void AdvancePathPace(std::uint8_t path_id, std::uint64_t now_us,
                       std::size_t wire_len, bool pace_agg = true);
  void ApplySack(std::uint64_t now_us, const SackFrame& sack);
  void DetectSackLosses(std::uint64_t now_us, std::uint32_t largest_seq,
                        std::uint8_t sack_path_id);
  void AckOneSeq(std::uint64_t now_us, std::uint32_t seq,
                 std::uint64_t ack_delay_us, bool is_largest);
  void AdvanceOldestUnacked();
  void CheckPto(std::uint64_t now_us);
  bool MarkSlotLost(SentSlot* slot, bool force_evict = false,
                    bool high_prio = false);
  void RecordLossWindowDecay();

  void FoldTxFec(std::uint32_t seq, std::uint8_t path_id,
                 const std::uint8_t* pt, std::size_t pt_len);
  void RecordRxForFec(std::uint64_t now_us, std::uint8_t path_id,
                      std::uint32_t seq, const std::uint8_t* pt,
                      std::size_t pt_len);
  void OnFecParity(std::uint64_t now_us, std::uint8_t path_id,
                   const FecParityFrame& f);
  bool AccumulateFecMember(FecRxGroup* g, std::uint32_t idx,
                           const std::uint8_t* pt, std::size_t pt_len);
  void TryRecoverFecGroup(std::uint64_t now_us, std::uint8_t path_id,
                          FecRxGroup* g);

  bool EmitOldestPto(std::uint64_t now_us, OutPktOut* out);
  bool EmitPendingFec(std::uint64_t now_us, OutPktOut* out);
  bool EmitPing(OutPktOut* out);
  bool EmitStandaloneSack(std::uint64_t now_us, OutPktOut* out);
  bool EmitRetx(std::uint64_t now_us, OutPktOut* out);
  bool EmitCtlFrames(std::uint64_t now_us, OutPktOut* out);
  bool EmitUdp(std::uint64_t now_us, OutPktOut* out);
  bool EmitStreamData(std::uint64_t now_us, OutPktOut* out);
  bool NeedSackNow(std::uint64_t now_us) const;
  bool HasDirtyRxBlock() const;
  bool BuildBlockSackFrame(int block_idx, SackFrame* out) const;
  std::size_t AppendPiggybackSack(std::uint64_t now_us, std::uint8_t* buf,
                                  std::size_t cap, std::uint8_t* flags,
                                  std::size_t max_bytes = 200u);
  void RecordSentSlot(std::uint32_t seq, std::uint8_t path_id,
                      std::uint64_t now_us, const OutPktOut& pkt,
                      bool reliable = true);
  bool PollOut(std::uint64_t now_us, OutPktOut* out);
  bool AcceptInbound(const PktHeader& hdr, const std::uint8_t* pt,
                     std::size_t pt_len);
  void ProcessInbound(std::uint64_t now_us, const PktHeader& hdr,
                      const std::uint8_t* pt, std::size_t pt_len);

  bool DecodeFrames(std::uint64_t now_us, std::uint8_t path_id,
                    const std::uint8_t* pt, std::size_t pt_len);
  bool DecodeAuxFrame(std::uint64_t now_us, std::uint8_t path_id,
                      const std::uint8_t* pt, std::size_t pt_len,
                      std::size_t* off);
  void OnStreamData(std::uint16_t stream_id, std::uint32_t offset,
                    const std::uint8_t* data, std::size_t len);
  void OnStreamOpen(std::uint16_t stream_id, const std::string& host,
                    std::uint16_t port);
  void OnStreamOpenOk(std::uint16_t stream_id, std::uint8_t status);
  void OnStreamFin(std::uint16_t stream_id, std::uint32_t final_offset);
  void OnStreamRst(std::uint16_t stream_id, std::uint8_t code);
  void OnStreamWin(std::uint16_t stream_id, std::uint32_t max_offset);
  void DrainRxOoo(StreamState* st);
  void PushBlockSack(int block_idx);
  void PushSingleSack(std::uint32_t seq, std::uint8_t path_id);
  bool RecordRxSeq(std::uint64_t now_us, std::uint8_t path_id,
                   std::uint32_t seq, bool ack_eliciting);
  bool HasSendRingRoom(std::size_t reserve = 64u) const;
  void MaybeGrowSendRing(std::size_t reserve = 512u);
  std::uint8_t* SendBufPtr(std::uint32_t seq) {
    return &send_buf_[static_cast<std::size_t>(seq & ring_mask_) *
                      kMaxWirePacket];
  }
  const std::uint8_t* SendBufPtr(std::uint32_t seq) const {
    return &send_buf_[static_cast<std::size_t>(seq & ring_mask_) *
                      kMaxWirePacket];
  }
  bool HasPendingData() const;
  std::uint64_t AggPaceBurstUs() const;
  int CountActiveSendPaths(std::uint8_t want_role) const;
  bool HasAvailableSendPath(std::uint8_t want_role) const;

  /// 中继组独立拥塞与交付率统计（用于非对称双中继拥塞隔离，防止慢中继丢包拖垮快中继）。
  struct RelayGroupStat {
    std::uint8_t group_id;
    bool active;
    bool congested;
    std::uint64_t round_acked_bytes;
    std::uint64_t round_acked_pkts;
    std::uint64_t round_lost_pkts;
    std::uint64_t bw_samples[6];
    std::uint32_t bw_round;
    std::uint64_t bw_est_bps;
    std::uint64_t min_rtt_us;
    std::uint64_t inflight_cap;
    std::uint64_t inv_pace_q24;
    std::uint64_t next_send_us;
    RelayGroupStat()
        : group_id(0),
          active(false),
          congested(false),
          round_acked_bytes(0),
          round_acked_pkts(0),
          round_lost_pkts(0),
          bw_round(0),
          bw_est_bps(0),
          min_rtt_us(0),
          inflight_cap(0),
          inv_pace_q24(0),
          next_send_us(0) {
      std::memset(bw_samples, 0, sizeof(bw_samples));
    }
  };
  void RefreshGroupPacing();
  RelayGroupStat* FindOrCreateGroup(std::uint8_t group_id);
  const RelayGroupStat* FindGroup(std::uint8_t group_id) const;
  std::uint64_t ComputeGroupInflight(std::uint8_t group_id,
                                     std::uint8_t want_role) const;
  bool HasHealthyOtherGroup(std::uint8_t congested_group,
                            std::uint8_t want_role) const;
  bool HasHealthyOtherPath(std::uint8_t skip_path,
                           std::uint8_t want_role) const;
  void EvaluatePathHealth(std::uint64_t rtt, bool* healthy_high_loss,
                          int* healthy_paths);

  static const std::size_t kRxBitmapWords = 64;
  static const int kRxBitmapBlocks = 16;

  enum AggBbrPhase {
    kAggStartup = 0,
    kAggDrain = 1,
    kAggCruise = 2,
    kAggProbeUp = 3,
    kAggProbeDrain = 4
  };

  bool is_client_;
  std::uint16_t session_id_;
  bool failed_;
  const std::uint32_t tx_seq_limit_;
  PathState paths_[kMaxPaths];
  std::uint8_t active_path_ids_[kMaxPaths];
  int active_path_count_;
  std::uint64_t cached_max_peer_bw_;
  std::uint64_t cached_max_peer_inv_bw_q24_;
  std::uint64_t cached_min_peer_srtt_;
  mutable std::uint8_t burst_path_id_;
  mutable std::uint8_t burst_path_left_;
  mutable std::uint32_t ack_path_rr_;

  /// 会话级聚合 BBRv2 拥塞与 Pacing 状态（防止多路径共享瓶颈时总速率叠加 N 倍自拥塞）。
  bool agg_has_sample_;
  bool agg_filled_pipe_;
  std::uint8_t agg_phase_;
  std::uint8_t agg_full_bw_cnt_;
  std::uint8_t agg_cruise_rounds_;
  std::uint8_t agg_drain_rounds_;
  std::uint8_t agg_probe_up_rounds_;
  RelayGroupStat relay_groups_[kMaxRelayGroups];
  int relay_group_count_;
  std::uint64_t agg_bytes_in_flight_;
  std::uint64_t agg_delivered_bytes_;
  std::uint64_t agg_delivered_time_us_;
  std::uint64_t agg_first_sent_us_;
  std::uint64_t agg_last_ack_us_;
  std::uint64_t agg_min_rtt_us_;
  std::uint64_t agg_srtt_us_;
  std::uint64_t agg_bw_samples_[8];
  std::uint32_t agg_bw_round_;
  std::uint64_t agg_bw_est_bps_;
  std::uint64_t agg_full_bw_bps_;
  std::uint64_t agg_probe_base_bw_;
  std::uint64_t agg_cwnd_bytes_;
  std::uint64_t agg_inflight_hi_;
  std::uint64_t agg_pacing_rate_bps_;
  std::uint64_t agg_inv_pace_q24_;
  std::uint64_t agg_next_send_us_;
  std::uint64_t agg_round_start_us_;
  std::uint32_t agg_round_end_seq_;
  std::uint64_t agg_round_acked_bytes_;
  std::uint64_t agg_round_acked_pkts_;
  std::uint64_t agg_round_lost_pkts_;
  std::uint64_t agg_round_max_bw_;

  std::size_t ring_cap_;
  std::size_t ring_mask_;
  std::vector<SentSlot> send_ring_;
  std::vector<std::uint8_t> send_buf_;
  std::uint8_t scratch_pt_[kMaxWirePacket];
  std::uint32_t next_tx_seq_;
  std::uint32_t oldest_unacked_seq_;
  std::uint64_t last_pto_check_us_;

  std::vector<RetxItem> retx_queue_;
  std::size_t retx_head_;
  std::size_t retx_tail_;
  std::size_t retx_count_;

  std::deque<CtlFrameItem> ctl_tx_queue_;
  std::deque<PingItem> ping_tx_queue_;
  std::deque<UdpDatagram> udp_tx_queue_;
  std::deque<UdpDatagram> udp_rx_queue_;
  std::deque<PendingStreamOpen> pending_opens_;
  std::deque<std::uint16_t> tx_ready_streams_;
  std::deque<std::uint16_t> rx_dirty_streams_;
  std::deque<std::vector<PathTableEntry> > rx_path_tables_;

  std::map<std::uint16_t, StreamState> streams_;
  mutable std::uint16_t cached_stream_id_;
  mutable StreamState* cached_stream_ptr_;
  std::vector<std::vector<std::uint8_t> > tx_buf_pool_;
  std::vector<std::vector<std::uint8_t> > ooo_buf_pool_;
  std::uint16_t next_stream_id_;
  std::uint16_t rr_stream_cursor_;
  std::size_t total_stream_tx_bytes_;
  std::uint16_t last_auto_rst_sid_;

  ReplayFilter replay_;
  bool rx_seq_init_;
  std::uint32_t rx_largest_seq_;
  std::uint64_t rx_largest_time_us_;
  std::uint64_t rx_bitmap_[kRxBitmapWords];
  std::uint8_t rx_block_dirty_[kRxBitmapBlocks];
  std::uint8_t rx_last_path_id_;
  std::uint32_t ack_eliciting_rx_;
  std::uint64_t first_unacked_rx_us_;
  bool force_ack_;
  std::deque<SackFrame> pending_sacks_;

  bool fec_auto_;
  bool force_fec_;
  std::uint64_t recent_acked_pkts_;
  std::uint64_t recent_lost_pkts_;
  std::uint16_t fec_tx_group_id_;
  std::uint32_t fec_tx_base_seq_;
  std::uint8_t fec_tx_count_;
  std::uint8_t fec_tx_last_path_;
  std::uint16_t fec_tx_max_len_;
  std::uint8_t fec_tx_xor_[kMaxPtLen];
  PendingFecTx pending_fec_tx_;

  std::vector<RxRecentSlot> rx_recent_;
  FecRxGroup fec_rx_[kFecRxGroups];

  std::uint64_t fec_recovered_;
  std::uint64_t fec_sent_;
  std::uint64_t retransmit_count_;
  std::uint64_t cross_path_retx_;
};

}  // namespace hy2ml
}  // namespace pcli
