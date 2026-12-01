#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

#include "net/tcpmesh_wire.hpp"
#include "pcli/net/tcpmesh.hpp"

namespace pcli {
namespace tcpmesh {

/// 会话级双向总内存硬预算配置（落实不变式 I1，见规范 §6.2）。
struct MemoryBudget {
  std::size_t l1_rx_max;    ///< 单流最大接收信用预扣（字节）
  std::size_t l1_rx_init;   ///< 单流初始接收窗口（字节）
  std::size_t l1_rx_floor;  ///< 单流保底接收窗口（字节）
  std::size_t l1_tx_max;    ///< 单流最大发送保留额度（字节）
  std::size_t l2_rx_cap;    ///< 单会话接收预扣池硬上限（字节）
  std::size_t l2_tx_cap;    ///< 单会话发送保留池硬上限（字节）
  std::size_t l3_rx_cap;    ///< 整机接收预扣池硬上限（字节）
  std::size_t l3_tx_cap;    ///< 整机发送保留池硬上限（字节）
  std::size_t max_streams;  ///< 单会话并发活跃流上限

  MemoryBudget();

  /// 软路由默认档位（L1_rx=16MiB, L1_tx=4MiB, L2=36+12=48MiB, L3=48+16=64MiB, 1024 流）。
  static MemoryBudget RouterDefault();
  /// UDX710 CPE 档位（L1_rx=2MiB, L1_tx=512KiB, L2=9+3=12MiB, L3=12+4=16MiB, 128 流）。
  static MemoryBudget CpeDefault();
};

/// SessionEngine 初始化配置。
struct EngineConfig {
  bool is_hub;                     ///< true=Hub 侧，false=Client 侧
  std::uint64_t session_id;
  std::uint32_t max_chunk;         ///< 协商单块上限（16384..65536）
  bool stripe_auto;                ///< 单流 >=256KiB 且 >=2 健康组时自动条带化
  bool stripe_force;               ///< 强制条带化（用于测试）
  bool failover_up;                ///< 主中继全断时允许 down 承载业务上行
  bool enable_stream_padding;      ///< 流首（前 4 块或前 4 KiB）启用 FLAG_PADDED 混淆（默认 true）
  std::uint64_t grace_timeout_us;  ///< SESSION_GRACE 超时（默认 5s）
  std::uint64_t gap_expire_us;     ///< 未见 OPEN 缺口作废期 t_gap_expire（默认 60s）
  std::uint64_t fin_ack_guard_us;  ///< 墓碑最小 FIN_ACK/RST_ACK 保护期（默认 5s）
  std::uint64_t tombstone_ttl_us;  ///< 墓碑常规保留期（默认 60s）
  std::size_t max_stream_records;  ///< active + closed 硬上限（默认 kMaxStreamRecords=16384）
  MemoryBudget budget;

  EngineConfig();
};

/// 子流状态枚举（对应规范 §4.4）。
enum SubflowLifecycle : std::uint8_t {
  kSubflowActive = 0,
  kSubflowDraining = 1,
  kSubflowFailed = 2
};

/// 业务流生命周期状态枚举（对应规范 §4.5）。
enum StreamLifecycle : std::uint8_t {
  kStreamOpening = 0,
  kStreamOpenPinned = 1,
  kStreamOpenStriped = 2,
  kStreamFinSentWaitAck = 3,
  kStreamPeerFinRecv = 4,
  kStreamRstSentWaitAck = 5,
  kStreamClosed = 6
};

/// 单条子流的端到端遥测与反压状态。
struct SubflowState {
  std::uint32_t subflow_id;
  std::uint8_t role;           ///< kRoleUp / kRoleDown / kRoleBidir
  std::uint8_t relay_group;
  SubflowLifecycle lifecycle;
  bool local_writable;

  std::uint64_t tx_bytes_sent;         ///< 本端写入该子流的明文帧总字节数
  std::uint64_t acked_rx_bytes;        ///< 对端 SUBFLOW_ACK 确认的累计明文字节数
  std::uint64_t rx_bytes_total;        ///< 本端在该子流收到的累计明文帧字节数
  std::uint64_t last_ack_sent_bytes;   ///< 上次向对端发送 SUBFLOW_ACK 时的 rx_bytes
  std::uint64_t last_ack_sent_us;
  std::uint64_t rx_rate_win_start_us;
  std::uint64_t rx_rate_win_bytes;
  std::uint64_t prev_rate_win_bytes;
  std::uint64_t prev_rate_win_us;
  std::uint64_t last_rx_us;
  std::uint64_t last_ack_rx_us;
  std::uint64_t rx_rate_bps;

  std::uint64_t e2e_srtt_us;
  std::uint64_t e2e_min_rtt_us;
  std::uint64_t e2e_rate_bps;
  std::uint64_t e2e_inflight_cap;
  std::uint64_t capped_since_us;
  std::uint64_t last_probe_us;
  std::uint64_t probe_backoff_us;
  std::uint64_t last_ping_us;
  std::uint64_t next_ping_us;
  std::uint64_t last_data_tx_us;
  std::uint64_t last_data_rx_us;
  std::uint64_t drain_started_us;
  std::uint64_t reinject_win_start_us;
  std::uint32_t reinject_count;
  std::uint64_t cooldown_until_us;

  SubflowState();
};

/// 引擎产生的待发帧（由 Client/Hub 网络层写入对应 subflow_id 的 TLS 通道）。
struct OutFrame {
  std::uint32_t subflow_id;
  std::uint8_t frame_type;
  std::uint32_t stream_id;
  bool is_control;
  std::vector<std::uint8_t> bytes;

  OutFrame() : subflow_id(0), frame_type(0), stream_id(0), is_control(false) {}
};

/// Hub 侧收到合法新 STREAM_OPEN 后抛给上层执行唯一一次目标 TCP 拨号的事件。
struct InboundOpenEvent {
  std::uint32_t stream_id;
  std::uint8_t flags_mode;
  AddrPort target;
  std::uint32_t init_win;

  InboundOpenEvent() : stream_id(0), flags_mode(0), init_win(0) {}
};

/// 收到 UDP_DG 后抛给上层的事件。
struct InboundUdpEvent {
  std::uint16_t sid;
  AddrPort target;
  std::vector<std::uint8_t> payload;

  InboundUdpEvent() : sid(0) {}
};

/// `pcli-tcpmesh/1` 纯内存单所有者核心状态机（同时驱动 Client 与 Hub 侧）。
/// 严格实现冻结规范 v10 的三条不变式（I1 双向总内存守恒、I2 单所有者安全水位与槽位预留、I3 双向对称控制面快照）。
class SessionEngine {
 public:
  explicit SessionEngine(const EngineConfig& cfg);
  ~SessionEngine();

  // ======================== 子流生命周期与调度遥测 ========================

  /// 注册新绑定子流（自动触发 I3 双向对称 STREAM_WIN/SUBFLOW_ACK 快照与 SESSION_GRACE 恢复）。
  bool AddSubflow(std::uint32_t subflow_id, std::uint8_t role,
                  std::uint8_t relay_group, std::uint64_t now_us);

  /// 更新子流底层 TLS/TCP 是否本地可写（EPOLLOUT 反压信号）。
  void SetSubflowWritable(std::uint32_t subflow_id, bool writable);

  /// 发起子流优雅排空（发送 SUBFLOW_DRAIN，不再派发新业务块）。
  void DrainSubflow(std::uint32_t subflow_id, std::uint8_t reason, std::uint64_t now_us);

  /// 标记子流失效：立即转派该子流未确认块/OPEN/FIN/RST、触发对称快照，若无活跃子流则进 SESSION_GRACE。
  void FailSubflow(std::uint32_t subflow_id, std::uint64_t now_us);

  /// 查询子流状态（不存在返回 NULL）。
  const SubflowState* FindSubflow(std::uint32_t subflow_id) const;

  std::size_t ActiveSubflowCount() const;
  bool InGrace() const;
  /// 会话是否已永久终止（SESSION_GRACE 超时或会话级协议违规，如 id > open_watermark + 2048）。
  bool SessionFailed() const;

  // ======================== 帧输入与协议状态推进 ========================

  /// 投递已通过帧头校验的明文帧（含 10B 帧头元信息与 payload 视图）。
  /// 返回 false 表示该子流存在协议违规（如非法 STREAM_WIN 或虚报 SUBFLOW_ACK），调用方应发 close_notify 关闭该子流。
  bool OnFrame(std::uint32_t subflow_id, const FrameHeader& hdr,
               const std::uint8_t* payload, std::size_t payload_len,
               std::uint64_t now_us);

  /// 驱动发送队列派发、端到端 ACK 上报、探活/零窗/RST/FIN/OPEN 超时重发、缺口作废与墓碑回收。
  void Pump(std::uint64_t now_us);

  /// 计算距离下次定时器触发的等待毫秒数（供 poll/epoll 休眠）。
  int NextWaitMs(std::uint64_t now_us) const;

  // ======================== 客户端与 Hub 业务流操作 ========================

  /// 客户端检查当前是否满足 ID 窗口（<=1024 偶数 ID）与流数/内存预扣条件。
  bool CanOpenStream() const;

  /// 客户端发起新 TCP 流（分配单调偶数 stream_id），无法开流（窗口满或预算不足）返回 0。
  std::uint32_t OpenStream(const AddrPort& target, std::uint64_t now_us);

  /// 客户端下一个将分配的偶数 stream_id（用于测试与诊断）。
  std::uint32_t NextClientStreamId() const;

  /// Hub 侧目标 TCP 拨号完成后回填结果（status==0 成功，否则失败并关闭流）。
  void CompleteOpen(std::uint32_t stream_id, std::uint8_t status, std::uint64_t now_us);

  bool StreamExists(std::uint32_t stream_id) const;
  bool StreamReady(std::uint32_t stream_id) const;
  bool StreamFailed(std::uint32_t stream_id) const;
  bool StreamPeerFin(std::uint32_t stream_id) const;
  StreamLifecycle GetStreamState(std::uint32_t stream_id) const;

  std::size_t StreamRxAvail(std::uint32_t stream_id) const;
  std::size_t StreamTxPending(std::uint32_t stream_id) const;
  /// 返回当前允许从本地业务端读入该流的最大字节数（同时受远端窗口与本地 L1/L2/L3 TX 预算约束）。
  std::size_t StreamTxBudgetAvail(std::uint32_t stream_id) const;

  /// 从有序接收缓存读取数据，推进 app_read_offset、返还 RX 信用并按需发出 STREAM_WIN。
  /// 返回读取字节数（0 表示暂无数据，-1 表示流已失败/不存在）。
  int ReadStream(std::uint32_t stream_id, std::uint8_t* buf, std::size_t cap,
                 std::uint64_t now_us);

  /// 从本地业务端写入数据到发送队列：立即推进 tx_read_offset 并在 L1/L2/L3 TX 预算内计费一次。
  /// 返回实际接纳字节数（0 表示窗口或本地 TX 预算已满须反压暂停读本地 TCP，-1 表示流不可写）。
  int WriteStream(std::uint32_t stream_id, const std::uint8_t* data, std::size_t n,
                  std::uint64_t now_us);

  /// 本地业务端 EOF，进入 FIN_SENT_WAIT_ACK 并发出 STREAM_FIN(final_offset)。
  void HalfCloseStream(std::uint32_t stream_id, std::uint64_t now_us);

  /// 本地主动取消或重置流：立即释放数据缓存与信用、原地转入 RST_SENT_WAIT_ACK 并发出 STREAM_RST。
  /// 若从 OPENING 取消，保留 stream_id 窗口占位直至收到观测回执（OPEN_OK / 拒绝 RST / RST_ACK）。
  void ResetStream(std::uint32_t stream_id, std::uint8_t code, std::uint64_t now_us);

  /// 发送一条 UDP_DG 数据报。
  bool SendUdp(std::uint16_t sid, const AddrPort& target,
               const std::uint8_t* data, std::size_t len, std::uint64_t now_us);

  // ======================== 输出队列与事件拉取 ========================

  bool PopOutFrame(OutFrame* out);
  bool PopInboundOpen(InboundOpenEvent* out);
  bool PopInboundUdp(InboundUdpEvent* out);
  /// 取出因协议违规需要发 TLS close_notify 并断开的子流 ID 列表。
  std::vector<std::uint32_t> PopSubflowsToClose();

  // ======================== 不变式观测接口（测试与诊断） ========================

  std::size_t RxPoolUsed() const;
  std::size_t TxPoolUsed() const;
  std::size_t ActiveStreamCount() const;
  std::size_t ClosedTombstoneCount() const;
  std::uint32_t OpenWatermark() const;
  std::uint32_t OldestUnackedOpenId() const;
  std::uint64_t SessionId() const;

  bool StreamPeerWindow(std::uint32_t stream_id, std::uint64_t* max_off,
                        std::uint64_t* rcv_next) const;
  bool StreamLocalOffsets(std::uint32_t stream_id, std::uint64_t* read_off,
                          std::uint64_t* sent_off, std::uint64_t* peer_rcv) const;

 private:
  struct Impl;
  SessionEngine(const SessionEngine&);
  SessionEngine& operator=(const SessionEngine&);
  Impl* impl_;
};

}  // namespace tcpmesh
}  // namespace pcli
