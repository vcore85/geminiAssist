#pragma once

#include <poll.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace stack {

/// 可选 localhost TCP 调试口：每接受一个客户端写一行 JSON 快照后关闭。
/// 默认关闭；热路径在未 Start 时几乎无开销。只在栈线程读写计数。
class DebugHub {
 public:
  static DebugHub& Instance();

  /// listen_spec 形如 "127.0.0.1:19099" 或 "19099"（默认绑 127.0.0.1）。
  /// 空串返回 true 且保持关闭。非环回或坏端口返回 false。
  bool Start(const std::string& listen_spec);
  void Stop();
  bool Active() const;

  void FillPoll(std::vector<pollfd>* pfds);
  /// 在 poll 之后调用；对 listen fd 上的 POLLIN 做 accept + 写快照。
  void Drive(const std::vector<pollfd>& pfds);

  void SetStackMeta(const std::string& stack, int workers);
  /// poll 前后各记一次也可；poll_ret < 0 时不计 wakes。
  void NotePoll(int wait_ms, int pfd_n, int poll_ret);
  /// 这一轮 poll() 实际睡了多少毫秒（CLOCK_MONOTONIC）。立刻返回则为 0。
  void NotePollSleep(int slept_ms);
  /// short_wake 归因：把 pfds 里有 revents 的 fd 记到命名计数（见 ShortWakeIds）。
  struct ShortWakeIds {
    int tun_fd;
    int wake_fd;
    int icmp_fd;
    int watch_fd;
    int dbg_fd;
    int dns_fd;
    std::size_t host_begin;
    std::size_t host_end;
    std::size_t udp_begin;
    std::size_t udp_end;
    std::size_t dns_begin;
    std::size_t dns_end;
    ShortWakeIds();
  };
  void NoteShortWakeFds(const std::vector<pollfd>& pfds, const ShortWakeIds& ids);
  int ListenFd() const;

  void SetTcp(int flows, int est, int dialing, std::uint64_t bytes_up,
              std::uint64_t bytes_down);
  /// PCB 状态桶；未调时保持 0。
  void SetTcpBuckets(int est, int timewait, int closing, int other);
  void SetUdp(int flows, std::uint64_t bytes_up, std::uint64_t bytes_down);
  /// wg 段（WgHub::StatsJson 的输出，空串表示没有 wg 出站）。
  void SetWg(const std::string& json);
  void SetHy2(int sessions, int streams, int rx_pending, std::uint64_t drives,
              std::uint64_t wait0);
  /// hy2 流细分；streams 仍写 live。未调时细分保持 0。
  void SetHy2Stats(int live, int orphan, int failed, int held, int fin_local,
                   int fin_peer, int open, int udp, int app_unsent);
  /// hy2 每流缓冲字节合计：rx 未读、rx capacity、tx 未确认。
  void SetHy2Buf(std::uint64_t rx_live, std::uint64_t rx_cap, std::uint64_t tx_live);
  /// netstack 固定块池占用（KB），字段同 Host::PoolSnap。未调保持 0（mini/system 栈）。
  struct TcpPoolView {
    std::uint32_t pool_kb;
    std::uint32_t free_kb;
    std::uint32_t reserve_kb;
    std::uint32_t buf_kb;
    std::uint32_t hold_kb;
    std::uint32_t spare_kb;
    std::uint32_t ooo_kb;
    TcpPoolView();
  };
  void SetTcpPool(const TcpPoolView& v);
  void SetWire(bool alive, int q_depth, std::uint64_t drives);
  void SetWireExtra(int slots, std::uint64_t kick_stack);

  /// WaitMs 拆解：各源上次取值（-1=未参与），以及谁裁成了最终 wait。
  /// src: "netstack" | "hy2" | "wire" | "kick" | "default"
  void NoteWaitBreak(int netstack_ms, int hy2_ms, int wire_ms, int chosen_ms,
                     const char* src);
  /// UDP tunnel 会话数（含 hy2/tuic）vs 直连 flows；idle_ms / 距上次 Reap 毫秒。
  void SetUdpExtra(int tunnel, int idle_ms, int reap_age_ms);

  /// 最忙下行 EST 的窗口样本（字节级）+ 累计重传。未调保持 0。
  struct TcpWinView {
    std::uint32_t rwnd;
    std::uint32_t snd_wnd;
    std::uint32_t cwnd;
    std::uint32_t inflight;
    std::uint32_t unsent;
    std::uint32_t hold;
    std::uint32_t srtt_us;
    std::uint32_t rttvar_us;
    std::uint64_t retrans;
    std::uint64_t sample_up;
    std::uint64_t sample_down;
    int sample_n;
    TcpWinView();
  };
  void SetTcpWin(const TcpWinView& v);

  /// 单条 hy2 流样本（credit_min / busy_down）。
  struct Hy2StreamView {
    std::int64_t id;
    std::uint64_t credit;
    std::uint64_t bytes_up;
    std::uint64_t bytes_down;
    int blocked;
    int fin_local;
    int fin_peer;
    Hy2StreamView();
  };

  /// hy2 QUIC：累计字节 + ngtcp2_conn_info / 背压。未调保持 0。
  struct Hy2ConnView {
    std::uint64_t bytes_up;
    std::uint64_t bytes_down;
    std::uint64_t rtt_us;
    std::uint64_t rttvar_us;
    std::uint64_t min_rtt_us;
    std::uint64_t cwnd;
    std::uint64_t bytes_in_flight;
    std::uint64_t loss_pkts;
    std::uint64_t max_data_left;
    std::uint64_t stream_credit_min;
    Hy2StreamView credit_min_stream;
    Hy2StreamView busy_down_stream;
    int credit_zero;
    std::uint64_t max_stream_data_n;
    std::int64_t max_stream_data_age_ms;
    int tx_blocked;
    int pace_wait;
    int crypto_wait;
    std::uint64_t dg_tx;
    std::uint64_t dg_drop;
    std::uint64_t dg_lost;
    std::uint64_t dg_rx;
    std::uint64_t dg_rx_drop;
    std::uint64_t dg_tx_frag;
    std::uint64_t dg_rx_frag;
    Hy2ConnView();
  };
  void SetHy2Conn(const Hy2ConnView& v);
  /// hy2/TUIC 连接池 JSON 数组（已是 [...] 文本）。
  void SetHy2ConnsJson(const std::string& json);
  void SetTuicConnsJson(const std::string& json);
  /// mesh 快照最多 10Hz。debug 口在听，或 clash_api 调过 RequestHy2m 时才组 JSON。
  bool Hy2mSnapshotDue();
  /// clash_api / 面板按需拉一次；栈线程下一轮（受 10Hz 限制）写入缓存。
  void RequestHy2m();
  /// hysteria2mesh 会话 JSON 数组（已是 [...] 文本）。
  void SetHy2mJson(const std::string& json);
  /// hy2meshlite 会话 JSON 数组（已是 [...] 文本）。
  void SetHy2mlJson(const std::string& json);
  /// tcpmesh 会话 JSON 数组（已是 [...] 文本）。
  void SetTcpMeshJson(const std::string& json);
  /// 最近一次缓存的 sessions 数组文本；无采样时为 []。
  std::string Hy2mJson() const;
  /// 最近一次缓存的 hy2meshlite sessions 数组文本；无采样时为 []。
  std::string Hy2mlJson() const;
  /// 最近一次缓存的 tcpmesh sessions 数组文本；无采样时为 []。
  std::string TcpMeshJson() const;
  /// 与 hy2m.now_ms / sampled_ms 同一 mesh 单调时钟（毫秒）；未编 HY2MESH 为 0。
  std::uint64_t Hy2mNowMs() const;

  /// TUN read/write 累计 EAGAIN（引擎侧真实计数）。
  void SetTun(std::uint64_t read_eagain, std::uint64_t write_eagain);
  /// TUN 读到的包数，以及 POLLIN 却 0 包（空转）。
  void SetTunRx(std::uint64_t rx_pkts, std::uint64_t empty_polin);

  /// 起临时口、连一次、校验 JSON 键后关掉。失败打日志。
  static bool SelfCheck();

 private:
  DebugHub();
  ~DebugHub();
  DebugHub(const DebugHub&);
  DebugHub& operator=(const DebugHub&);

  bool BindListen(const std::string& host, int port);
  bool AcceptOnce();
  std::string BuildJson() const;
  /// "mem":{...} 片段（RSS/HWM、glibc 堆、hy2 缓冲）。
  std::string BuildMemJson() const;
  std::string wg_json_;

  int listen_fd_;
  std::int64_t start_ms_;
  std::string stack_;
  int workers_;

  int last_wait_ms_;
  int last_slept_ms_;
  std::uint64_t wait0_;
  std::uint64_t loops_;
  std::uint64_t wakes_;
  std::uint64_t short_wake_;
  std::uint64_t sw_tun_;
  std::uint64_t sw_wake_;
  std::uint64_t sw_out_;
  std::uint64_t sw_host_;
  std::uint64_t sw_udp_;
  std::uint64_t sw_icmp_;
  std::uint64_t sw_dns_;
  std::uint64_t sw_watch_;
  std::uint64_t sw_dbg_;
  std::uint64_t sw_other_;
  int pfds_;
  int streak_wait0_;
  int max_streak_wait0_;

  int wait_netstack_ms_;
  int wait_hy2_ms_;
  int wait_wire_ms_;
  std::string wait_src_;
  std::uint64_t wait0_netstack_;
  std::uint64_t wait0_hy2_;
  std::uint64_t wait0_kick_;

  int udp_tunnel_;
  int udp_idle_ms_;
  int udp_reap_age_ms_;

  int tcp_flows_;
  int tcp_est_;
  int tcp_dialing_;
  int tcp_timewait_;
  int tcp_closing_;
  int tcp_other_;
  std::uint64_t tcp_up_;
  std::uint64_t tcp_down_;
  std::uint32_t tcp_rwnd_;
  std::uint32_t tcp_snd_wnd_;
  std::uint32_t tcp_cwnd_;
  std::uint32_t tcp_inflight_;
  std::uint32_t tcp_unsent_;
  std::uint32_t tcp_hold_;
  std::uint32_t tcp_srtt_us_;
  std::uint32_t tcp_rttvar_us_;
  std::uint64_t tcp_retrans_;
  std::uint64_t tcp_sample_up_;
  std::uint64_t tcp_sample_down_;
  int tcp_sample_n_;

  int udp_flows_;
  std::uint64_t udp_up_;
  std::uint64_t udp_down_;

  int hy2_sessions_;
  int hy2_streams_;
  int hy2_rx_pending_;
  int hy2_orphan_;
  int hy2_failed_;
  int hy2_held_;
  int hy2_fin_local_;
  int hy2_fin_peer_;
  int hy2_open_;
  int hy2_udp_;
  int hy2_app_unsent_;
  std::uint64_t hy2_drives_;
  std::uint64_t hy2_rx_live_;
  std::uint64_t hy2_rx_cap_;
  std::uint64_t hy2_tx_live_;
  TcpPoolView tcp_pool_;
  std::uint64_t hy2_wait0_;
  std::uint64_t hy2_bytes_up_;
  std::uint64_t hy2_bytes_down_;
  std::uint64_t hy2_rtt_us_;
  std::uint64_t hy2_rttvar_us_;
  std::uint64_t hy2_min_rtt_us_;
  std::uint64_t hy2_cwnd_;
  std::uint64_t hy2_bif_;
  std::uint64_t hy2_loss_pkts_;
  std::uint64_t hy2_max_data_left_;
  std::uint64_t hy2_stream_credit_min_;
  Hy2StreamView hy2_sc_;
  Hy2StreamView hy2_bd_;
  int hy2_credit_zero_;
  std::uint64_t hy2_max_stream_data_n_;
  std::int64_t hy2_max_stream_data_age_ms_;
  int hy2_tx_blocked_;
  int hy2_pace_wait_;
  int hy2_crypto_wait_;
  std::uint64_t hy2_dg_[7];
  std::string hy2_conns_json_;
  std::string tuic_conns_json_;
  std::string hy2m_json_;
  std::string hy2ml_json_;
  std::string tcpmesh_json_;
  std::int64_t hy2m_snap_ms_;
  /// clash_api 请求后置位；SetHy2mJson 清掉。debug 口 Active 时不依赖它。
  bool hy2m_request_;

  bool wire_alive_;
  int wire_q_depth_;
  int wire_q_max_;
  std::uint64_t wire_blocked_ms_;
  std::int64_t wire_last_ms_;
  int wire_slots_;
  std::uint64_t wire_drives_;
  std::uint64_t wire_kicks_;

  std::uint64_t tun_read_eagain_;
  std::uint64_t tun_write_eagain_;
  std::uint64_t tun_rx_pkts_;
  std::uint64_t tun_empty_polin_;
};

/// 把 "19099" / "127.0.0.1:19099" 规范成 host+":"+port；非法返回 false。
/// 空串写出空并返回 true。只允许 127.0.0.1 / localhost。
bool ParseDebugListen(const std::string& text, std::string* out);

}  // namespace stack
}  // namespace pcli
