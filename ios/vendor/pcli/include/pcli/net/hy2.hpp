#pragma once

#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcli/net/mpq.hpp"
#include "pcli/net/quic_peer.hpp"

namespace pcli {
namespace quic {
class PoolCore;
}  // namespace quic
namespace hy2 {

/// Hysteria2 拨号参数。auth / obfs_password 是配置口令，不写日志。
/// obfs_password 非空时启用 Salamander（配置阶段已校验 type=salamander 且长度≥4）。
/// 地址、TLS、多连接、MPQUIC 这些公共字段在 quic::PeerCfg。
struct Cfg : public quic::PeerCfg {
  std::string auth;
  std::string obfs_password;
  /// 客户端接收速率，字节/秒。0 表示认证头里写 0。
  std::uint64_t rx_bps;
  /// 客户端发送速率上限，字节/秒。0 表示只靠 BBR，不额外限速。
  std::uint64_t tx_bps;
  /// 客户端拥塞控制（只管上行；下行由服务端按 rx_bps 选 Brutal/BBR）：bbr|cubic|reno|brutal（按 tx_bps 固定速率），空=bbr。
  std::string cc;
  Cfg();
  quic::PeerCfg* Clone() const;
  bool SameProto(const quic::PeerCfg& o) const;
};

class Session;
class Flow;
class Pool;

/// 一条 Hysteria2 流：TCP 是 QUIC 双向流，UDP 是数据报会话号。
/// 经 Pool 打开时，同一出站共用一条 QUIC。probe 仍可 Open 独享一条。
/// Drive 在 poll 循环里调用。Ready 之后 TCP 才能收发，UDP 才能发数据报。
class Link {
 public:
  Link();
  ~Link();

  bool Open(const Cfg& cfg);
  bool SetTcp(const std::string& host, std::uint16_t port);
  bool SetUdp(const std::string& host, std::uint16_t port);
  int Fd() const;
  /// 0 还在握手，1 可以转发，-1 失败。
  int Drive();
  /// 距离下一次必须 Drive 的毫秒。没有连接时返回 -1。
  /// 有待发数据且没堵住时返回 0。已收未读不强迫 0（避免背压时忙等）。
  /// ACK / PTO 靠 UDP POLLIN 和 ngtcp2 expiry。过期定时器停在过去时，
  /// 只有握手或这一轮还没写完才 1ms，不要因为队列里还有字节就 1ms 空转。
  int WaitMs() const;
  /// 内核发送缓冲满了，poll 要带 POLLOUT。
  /// UDP 套接字平时一直可写，不能把 POLLOUT 当定时器。
  bool WantWrite() const;
  bool Ready() const;
  /// 会话或这条流已经失败。DriveAll 之后看这个，不必再 Drive 一次。
  bool Failed() const;
  /// 发送队列还能再收应用字节。
  bool CanWrite() const;
  int Write(const std::uint8_t* data, std::size_t n);
  int Read(std::uint8_t* data, std::size_t n);
  bool PeerFin() const;
  /// Buffered app bytes (or peer FIN) waiting for Read — for poll loops.
  bool RxPending() const;
  void ShutdownWrite();
  /// 使用 SetUdp 的首个目的发送（兼容单目的调用方）。
  int SendDatagram(const std::uint8_t* data, std::size_t n);
  /// 在同一 UDP 会话号内向 addr（host:port）逐包发送；握手前也保留每包目的。
  int SendDatagram(const std::uint8_t* data, std::size_t n, const std::string& addr);
  int RecvDatagram(std::uint8_t* data, std::size_t cap);
  /// 返回载荷及真实来源 addr；不把来源强制改成首个目的。
  int RecvDatagram(std::uint8_t* data, std::size_t cap, std::string* addr);

 private:
  friend class Pool;
  friend Link* OpenLink(quic::PoolCore* core, const Cfg& cfg, bool udp, const std::string& host,
                        std::uint16_t port);
  friend bool MuxCheck();
  friend bool PoolCheck();
  friend bool IsolateCheck(Link* a, Link* b);
  Session* sess_;
  Flow* flow_;
  bool owned_;
  Link(const Link&);
  Link& operator=(const Link&);
};

/// 每个出站一条 QUIC。TCP 开新流，UDP 分配会话号。无流时靠 2s PING 保活。
/// hy2 session map 上流的细分计数（含 udp_mode）。
struct StreamStats {
  int live;       ///< !failed && !orphan（与 StreamCount 一致）
  int orphan;     ///< orphan && !failed
  int failed;     ///< failed（含已 orphan）
  int held;       ///< map 里非空指针总数
  int fin_local;  ///< tcp fin_local（非 udp）
  int fin_peer;   ///< tcp fin_peer（非 udp）
  int open;       ///< tcp.id >= 0 且 !failed（已开 QUIC 流）
  int udp;        ///< udp_mode && !failed && !orphan
  int app_unsent; ///< TCP PipePending 条数 + 有 out_dg 未发完的 session 数
  std::uint64_t rx_live;  ///< 所有流 rx 未读字节（已收未交给应用）
  std::uint64_t rx_cap;   ///< 所有流 rx vector capacity 合计（实际占用）
  std::uint64_t tx_live;  ///< 所有流 tx StableBuf 未确认字节
  StreamStats()
      : live(0),
        orphan(0),
        failed(0),
        held(0),
        fin_local(0),
        fin_peer(0),
        open(0),
        udp(0),
        app_unsent(0),
        rx_live(0),
        rx_cap(0),
        tx_live(0) {}
};

/// 单条 hy2 TCP 流采样（credit / 字节 / 背压 / FIN）。
struct StreamSnap {
  std::int64_t id;
  std::uint64_t credit;
  std::uint64_t bytes_up;
  std::uint64_t bytes_down;
  int blocked;    ///< credit==0 或曾 STREAM_DATA_BLOCKED 且仍有未发
  int fin_local;
  int fin_peer;
  StreamSnap();
};

/// QUIC 连接采样：应用字节 + ngtcp2_conn_info / 背压标志。
struct ConnSnap {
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
  StreamSnap credit_min_stream;  ///< 最小 stream credit 那条
  StreamSnap busy_down_stream;   ///< 下行字节最多那条
  int credit_zero;               ///< credit==0 的 TCP 流数
  std::uint64_t max_stream_data_n;     ///< 对端 MAX_STREAM_DATA 累计
  std::int64_t max_stream_data_age_ms; ///< 距上次对端 MAX_STREAM_DATA；-1=从未
  int tx_blocked;
  int pace_wait;
  int crypto_wait;
  std::uint64_t dg_tx;       ///< 上行数据报（交给 ngtcp2）
  std::uint64_t dg_drop;     ///< 上行数据报队列满丢弃
  std::uint64_t dg_lost;     ///< 上行数据报 QUIC 判丢
  std::uint64_t dg_rx;       ///< 下行数据报
  std::uint64_t dg_rx_drop;  ///< 下行数据报暂存满丢弃
  std::uint64_t dg_tx_frag;  ///< 上行分片数（内层包超过单个数据报预算）
  std::uint64_t dg_rx_frag;  ///< 下行分片数（服务端 MTU 估计偏小）
  ConnSnap();
};

/// 连接池里一条 QUIC 的调试快照（debug --json 的 conns[]）。
struct SlotSnap {
  std::uint16_t port;
  const char* state;
  std::uint64_t rtt_us;
  std::uint64_t cwnd;
  std::uint64_t bytes_up;
  std::uint64_t bytes_down;
  int streams;
  int udp_sessions;
  int reconnects;
  std::size_t path_mtu;
  std::uint64_t dg_lost;
  /// 走 MPQUIC 时这条会话所在的隧道，ConnsJson 里多一个 "mpq" 对象。
  const mpq::Tunnel* mpq;
  SlotSnap();
};

class Pool {
 public:
  Pool();
  ~Pool();

  /// 打开或复用到该出站的 QUIC，再开一条 TCP。失败返回 0，调用方 delete。
  Link* OpenTcp(const Cfg& cfg, const std::string& host, std::uint16_t port);
  /// 打开或复用到该出站的 QUIC，再开一条 UDP 会话。失败返回 0，调用方 delete。
  Link* OpenUdp(const Cfg& cfg, const std::string& host, std::uint16_t port);
  void DriveAll(const std::vector<net::PollFd>* pfds = 0, bool recv = true);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  int WaitMs() const;
  /// 出口网卡变了之后改记住的绑卡名。
  void SetEgress(const std::string& iface);
  /// 立刻拆掉这条出站的 QUIC。已有 Link 随后失败。
  void DropAll();
  /// 本机 IPv4 变成 local_be（网络序，与 sockaddr_in.sin_addr.s_addr 相同）。
  /// 调用前必须先 SetEgress。local_be 为 0 时留下已有会话，套接字错误不拆连接。
  /// 非 0 时，握手已确认且对端允许迁移的会话立刻换新套接字。
  /// 刚从 0 地址回来却绑不上时，已握手的会话继续留着。其余迁不了的拆掉并 Warm。
  /// 返回成功留下的会话数。
  int Migrate(std::uint32_t local_be);
  /// 按记住的出站再拨。没有地址时调用方不要调。
  void Warm();
  /// 热重载后按当前节点清理（见 quic::PoolCore::Prune）。
  void Prune(const std::vector<std::pair<std::uint32_t, std::uint16_t> >& active);
  /// 调试快照：存活 QUIC 会话数、流数、有未读应用字节的流数。
  int SessionCount() const;
  int StreamCount() const;
  int RxPendingCount() const;
  /// DriveAll 累计调用次数（含空池）。
  std::uint64_t DriveCount() const;
  /// 活流/孤儿/失败/仍占 map 的细分，供 debug hub。
  void FillStreamStats(StreamStats* out) const;
  /// QUIC 层字节累计 + ngtcp2_conn_info / 背压采样，供 debug hub。
  void FillConnSnap(ConnSnap* out) const;
  /// 每个出站的连接槽（含未打开的 idle），供 debug --json。
  void FillSlotSnaps(std::vector<SlotSnap>* out) const;
  /// conns 数组的 JSON 文本，空池为 []。
  std::string ConnsJson() const;

 private:
  struct Impl;
  Impl* impl_;
  Pool(const Pool&);
  Pool& operator=(const Pool&);
};

}  // namespace hy2
}  // namespace pcli
