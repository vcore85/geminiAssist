#pragma once

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_picotls.h>
#include <picotls.h>
#include <picotls/openssl.h>

#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcli/net/mpq.hpp"
#include "pcli/net/stable_buf.hpp"

namespace pcli {
namespace quic {

/// 一轮最多收 / 拼的 UDP 包数。
const int kWireN = 32;
const std::size_t kRecvCap = 65535;
/// rx 读走的前缀超过它才整体擦掉。
const std::size_t kCompact = 16 * 1024;
/// 应用发送队列上限（上行，与对端给的流窗口量级一致）。
const std::size_t kAppTxCap = 1024u * 1024u;
/// 上行数据报队列上限（条）。几百条 QUIC 流（视频）一次突发的 ACK/请求可超过 64。
const std::size_t kOutDgMax = 256;
/// 下行每流初始窗口（新开、尚未读过的流最多囤这么多）。
const std::uint64_t kRxStreamWin = 128ull * 1024ull;
/// 写包缓冲上限。ngtcp2 对 1500 MTU 的 IPv4 默认硬上限是 1452（1500-20-28），
/// 默认探测 1406、1342、1232、1444，缓冲要装得下 1444 路径才能抬到真上限。
const std::size_t kPktMax = 1452;
/**
 * 大流量会话的 ngtcp2 glitch 令牌桶（突发 / 每秒）。ngtcp2 1.25 把重复 STREAM 数据、
 * 重复 FIN、已关流上的 MAX_STREAM_DATA 都记成 glitch，默认突发 10000、每秒 330，
 * 扣光就 ERR_INTERNAL 拆整条连接。丢包线路加 MPQUIC 乱序时服务端大量补发已收数据，
 * 满速下载一两分钟就抽干。抬到单连接包率够不着的值。`Opts` 缺省就用它
 * （hy2、TUIC 两种模式、XHTTP-h3 都继承）。
 */
const std::uint64_t kGlitchBurstBulk = 1000000;
const std::uint64_t kGlitchRateBulk = 100000;

/**
 * @brief 一条由核心收发的 QUIC 流（代理流、命令流）。
 *
 * 协议层持有对象，开流后 Attach 登记；核心按登记表写 tx、收 rx、处理确认。
 * 不登记的流（HTTP/3 控制流、请求流）走 Hooks 的 OnStreamData / WriteOwned。
 */
struct Pipe {
  std::int64_t id;
  /// 已交 ngtcp2 的字节确认前地址不能动（重传按指针回读）。
  net::StableBuf tx;
  std::vector<std::uint8_t> rx;
  std::uint64_t base;
  std::uint64_t sent;
  /// 已读走的前缀。超过 kCompact 再整体擦掉，避免每包 memmove。
  std::size_t rx_off;
  bool fin_local;
  bool fin_peer;
  bool fin_done;
  /// ngtcp2 已关流（stream_close）。之后流窗口查询恒为 0，不能当阻塞。
  bool closed;
  /// 最近一次 write_stream 碰到 STREAM_DATA_BLOCKED。
  bool stream_blocked;
  /// 已 RESET 或写失败，核心不再写。
  bool failed;
  /// 代理流：应用读走后按预算补流窗口（CreditPipeRx）。false 时收到即还。
  bool app;
  /// 应用累计读走（含响应头）与初始窗口之外累计补发的流额度；窗口 = 初始 + rx_extra - rx_read。
  std::uint64_t rx_read;
  std::uint64_t rx_extra;
  /// 应用上次从这条流读走数据的时刻（ns），预算只按活跃流分。
  ngtcp2_tstamp rx_last_ns;
  Pipe();
};

/// 一个待发 UDP 包。
struct Wire {
  std::uint16_t len;
  /// 包过滤（Salamander）最多再加 8 字节。
  std::uint8_t data[kPktMax + 8];
  /// 这一包要发出去的套接字。迁移窗口里可能是旧 fd。
  net::Socket tx_fd;
};

struct Conn;

/// 一段收到的流数据（给没登记 Pipe 的流）。
struct StreamData {
  std::int64_t id;
  const std::uint8_t* data;
  std::size_t n;
  bool fin;
};

/// 包过滤（Hysteria2 Salamander）。Wrap 之后的包长 = 原长 + Overhead()。
class PacketFilter {
 public:
  virtual ~PacketFilter() {}
  virtual std::size_t Overhead() const = 0;
  virtual bool Wrap(const std::uint8_t* in, std::size_t n, std::uint8_t* out, std::size_t cap,
                    std::size_t* out_n) = 0;
  virtual bool Unwrap(const std::uint8_t* in, std::size_t n, std::uint8_t* out, std::size_t cap,
                      std::size_t* out_n) = 0;
};

/**
 * @brief 协议层挂在 Conn 上的回调。都在 Drive 里同步调用，不能 Shutdown。
 */
class Hooks {
 public:
  virtual ~Hooks() {}
  /// 每轮收包、定时器之后调用（握手没完成也调）。返回 false 拆连接。
  virtual bool Progress(Conn* c) = 0;
  /// 没登记 Pipe 的流收到数据。*used 是可以立刻还给流窗口的字节。返回 -1 拆连接。
  virtual int OnStreamData(Conn* c, const StreamData& in, std::size_t* used);
  /// 没登记 Pipe 的流有 n 字节被确认。
  virtual int OnAcked(Conn* c, std::int64_t id, std::uint64_t n);
  /// 流关闭。pipe 为登记的 Pipe（已置 closed / fin_peer），没登记时为 0。
  virtual void OnStreamClose(Conn* c, std::int64_t id, Pipe* pipe, std::uint64_t app_err);
  /// 对端 RESET_STREAM 或 STOP_SENDING（只给没登记的流）。
  virtual void OnStreamReset(Conn* c, std::int64_t id);
  /// 对端放大了这条流的发送窗口。
  virtual void OnExtendStream(Conn* c, std::int64_t id);
  /// 收到 DATAGRAM。返回 false 记一次下行丢弃。
  virtual bool OnDatagram(Conn* c, const std::uint8_t* data, std::size_t n);
  /// 登记的 app 流写失败（对端关了写方向等）。协议层记原因并 FailPipe。
  virtual void OnPipeFail(Conn* c, Pipe* pipe, const char* why);
  /// 先于登记流写一个包（HTTP/3 控制流、请求流）。返回包长，0 没有可写，-1 拆连接。
  virtual int WriteOwned(Conn* c, std::uint8_t* buf, std::size_t cap);
  /// WriteOwned 还有字节要写。
  virtual bool OwnedPending() const;
  /// 协议层自己的下一次定时（如 TUIC 应用层心跳），毫秒；-1 没有。
  virtual int WaitHintMs(const Conn* c) const;
};

/// 拨号参数。口令类字段不在这里，由协议层自己管。
struct Opts {
  /// 日志前缀，如 "hy2"。
  const char* tag;
  /// TLS ALPN，如 "h3"。
  std::string alpn;
  std::string sni;
  std::string ca_file;
  std::string egress;
  bool insecure;
  std::uint32_t server_be;
  std::uint16_t port;
  std::vector<std::uint16_t> hop_ports;
  int hop_s;
  bool hop_relay;
  /// bbr|cubic|reno|brutal，空 = bbr。
  std::string cc;
  /// 上行字节/秒。0 不限。brutal 时也是 brutal 的速率。
  std::uint64_t tx_bps;
  /// MPQUIC 外层隧道（mpq.ports 非空时开）。
  mpq::TunnelCfg mpq;
  std::string mpq_upstream;
  /// 池给的共享隧道；为 0 时自建独占隧道。
  mpq::Tunnel* mpq_tun;
  /// 包过滤，不拥有。
  PacketFilter* filter;
  /// 写包缓冲（PMTUD 硬上限），0 = 1400。最大 kPktMax。走 MPQUIC 时再夹到通道上限。
  std::size_t pkt_cap;
  /// QUIC PING 间隔，0 = 2s。
  ngtcp2_duration keep_alive;
  /// ngtcp2 glitch 令牌桶（突发 / 每秒）。缺省 kGlitchBurstBulk / kGlitchRateBulk；
  /// 显式写 0 = ngtcp2 默认（10000 / 330）。
  std::uint64_t glitch_burst;
  std::uint64_t glitch_rate;
  /// 通告给对端的单向流并发，0 = 32。
  std::uint64_t peer_uni;
  /// 不收 DATAGRAM（max_datagram_frame_size=0）。
  bool no_datagram;
  /// 开 TLS exporter（TUIC 认证用）。
  bool exporter;
  Opts();
};

/**
 * @brief 一条客户端 QUIC 连接：UDP 套接字或 MPQUIC 通道、picotls、ngtcp2、
 * 收发批处理、pacing / 令牌桶、流窗口预算、迁移与地址保持、阶段日志和看门狗。
 *
 * hy2 / TUIC / XHTTP-h3 共用。协议层通过 Hooks 接入，自己决定什么时候 ready。
 */
struct Conn {
  net::Socket fd;
  /// MPQUIC 隧道通道。fd 为 -1，收发都走它。
  mpq::Channel* mpq_ch;
  /// 池给的共享隧道；为 0 时（独占）自建 mpq_own。
  mpq::Tunnel* mpq_tun;
  mpq::Tunnel* mpq_own;
  /// 迁移期间仍要读的旧套接字。-1 表示没有。
  net::Socket fd_prev;
  sockaddr_in local_prev;
  /// 超过这个时刻还没验证完就关掉旧套接字。0 表示没在迁移。
  ngtcp2_tstamp mig_deadline;
  /// 路径验证失败。Drive 里拆连接，回调里不 Shutdown。
  bool mig_fail;
  /// 新 fd 在迁的过程中收到过对端包。官方 HY2 不回 PATH_RESPONSE 时靠这个留下会话。
  bool mig_rx;
  /// 本机 IPv4 暂时是 0。这期间套接字错误和路径验证失败都不拆连接。
  bool addr_hold;
  /// 这次 hold 已经记下的 errno。0 表示还没记。
  int hold_errno;
  /// 进入 addr hold 的单调时钟。0 表示没 hold 过。
  ngtcp2_tstamp hold_ns;
  /// write_* 填出来的发送路径，用来选 fd。
  ngtcp2_path_storage tx_ps;
  /// 这一包是从哪张本地地址收上来的。
  ngtcp2_path rx_path;
  ngtcp2_conn* conn;
  ngtcp2_crypto_picotls_ctx cptls;
  ngtcp2_crypto_conn_ref ref;
  ptls_context_t ctx;
  ptls_raw_extension_t* exts;
  ptls_openssl_verify_certificate_t verify;
  ptls_verify_certificate_t insecure;
  bool verify_on;
  bool configured;
  sockaddr_in local;
  sockaddr_in remote;
  sockaddr_in hop_remote;
  std::size_t hop_index;
  ngtcp2_tstamp hop_deadline;
  ngtcp2_path path;
  ptls_iovec_t alpn;
  std::string alpn_name;
  std::uint8_t secret[32];
  Opts opts;
  Hooks* hooks;
  bool hs_done;
  /// 协议层认证完成（hy2 233、TUIC 认证已发、h3 控制流已建）。
  bool ready;
  bool dead;
  /// 拥塞或 pacing 暂时写不出去。新的应用数据会清掉它，避免空转。
  bool tx_blocked;
  /// 上一轮 Pump 写满了次数，还有包要马上再写。
  bool tx_more;
  /// 碰到 send_quantum，等 pacing 定时器，不要空闲 1ms 空转。
  bool pace_wait;
  /// 这一轮 write_stream / datagram 真正收下了应用字节。
  bool app_got;
  /// 发出需要应答的包之后记一笔，给握手阶段用。
  ngtcp2_tstamp reply_until;
  ngtcp2_tstamp now;
  int hold_lo;
  int hold_hi;
  std::size_t out_at;
  Wire hold[kWireN];
  Wire scratch[kWireN];
  std::uint8_t io_buf[kRecvCap];
  std::uint8_t plain_buf[kRecvCap];
  std::vector<std::vector<std::uint8_t> > out_dg;
  /// 登记的流（协议层持有）。
  std::vector<Pipe*> pipes;
  const char* down_reason;
  std::uint64_t bytes_up;
  std::uint64_t bytes_down;
  /// 对端 MAX_STREAM_DATA（extend_max_stream_data）累计与最近时刻。
  std::uint64_t max_stream_data_n;
  ngtcp2_tstamp last_max_stream_data_ns;
  std::uint64_t dg_tx;       ///< 交给 ngtcp2 的上行数据报
  std::uint64_t dg_drop;     ///< 上行数据报队列满被丢（进 QUIC 之前）
  std::uint64_t dg_lost;     ///< ngtcp2 判丢的上行数据报（不重传）
  std::uint64_t dg_rx;       ///< 收到的下行数据报
  std::uint64_t dg_rx_drop;  ///< 下行数据报暂存满被丢
  std::uint64_t dg_tx_frag;  ///< 上行被拆成分片的数据报片数（count>1）
  std::uint64_t dg_rx_frag;  ///< 下行收到的分片数（服务端 MTU 估计小于内层包）
  std::size_t pmtu_seen;     ///< 已记日志的路径 UDP 载荷上限
  /// 上行字节/秒。0 不限。令牌桶盖在拥塞控制的 pacing 上。
  std::uint64_t tx_bps;
  std::uint64_t tx_tokens;
  std::uint64_t tx_frac;
  ngtcp2_tstamp tx_stamp;
  bool tx_credit_wait;
  /// 应用读走后补了流额度（MAX_STREAM_DATA 待发），必须主动写一轮。
  bool fc_due;
  /// 阶段诊断：建会话、握手完成、最近一次收包（ns），收包数。
  ngtcp2_tstamp born_ns;
  ngtcp2_tstamp hs_ns;
  ngtcp2_tstamp last_rx_ns;
  std::uint64_t rx_pkts;
  /// 最近一次应用层进展（流数据被确认 / 收到流数据或数据报 / 握手、认证完成）。
  ngtcp2_tstamp last_prog_ns;
  bool hs_logged;
  bool ready_logged;
  Conn();
};

ngtcp2_tstamp NowNs();
long long MsSince(ngtcp2_tstamp now, ngtcp2_tstamp t);

/// buf[off..] 的字节数。
std::size_t Live(const std::vector<std::uint8_t>& buf, std::size_t off);
/// 读走 off 之后整理 rx（读空释放大块，前缀超过 kCompact 才擦）。
void Compact(std::vector<std::uint8_t>* buf, std::size_t* off);

/// 开套接字（或隧道通道）、TLS、ngtcp2，并写出 Initial。失败时已 Shutdown。
bool Open(Conn* c, const Opts& o, Hooks* hooks);
/// 释放 ngtcp2 / TLS / 套接字，置 dead。登记的 Pipe 不动。
void Shutdown(Conn* c);
/// 还能开新流：没拆、不在 draining / closing。
bool Usable(const Conn* c);
/// 收包、定时器、Hooks::Progress、发包、看门狗。-1 已拆（down_reason 已设），0 未就绪，1 就绪。
int Drive(Conn* c);
/// 应用刚排了字节：马上写一轮（不收包、不跑定时器、不调 Progress）。-1 已拆。
int Flush(Conn* c);
/// 距离下一次必须 Drive 的毫秒。已拆返回 -1。
int WaitMs(const Conn* c);
/// 独占隧道（mpq_own）时把隧道的定时器也算上。
int SoloWaitMs(const Conn* c);
/// 发送被内核挡住，poll 要带 POLLOUT。
bool HoldPending(const Conn* c);
/// 套接字（迁移中的旧套接字也算）加进 poll。隧道会话没有自己的 fd。
void AppendPoll(const Conn* c, std::vector<net::PollFd>* pfds);
/// 调用方 poll 用的 fd；隧道会话给隧道首条路径的 fd。
net::Socket PollFd(const Conn* c);
/// 独占隧道由会话自己驱动；池里的隧道由池驱动。
void DriveOwnTunnel(Conn* c);
/// 当前用的隧道（独占或共享），没有为 0。
const mpq::Tunnel* TunnelOf(const Conn* c);

/// 本机地址变成 0：先挂着，不拆。
void EnterHold(Conn* c);
/// hold 期间是否已经过了协商空闲（再 migrate 会立刻 IDLE_CLOSE）。
bool HoldIdleDead(const Conn* c, ngtcp2_tstamp now);
/// 本机 IPv4 变成 local_be：同地址重绑网卡，否则迁到新套接字。
/// 1 留下（并清 hold），0 这次没迁成、旧 fd 不动，-1 迁不了（调用方拆掉）。
int Migrate(Conn* c, std::uint32_t local_be);

/// 登记 / 摘掉一条流。摘掉时把未读的 rx 还给流窗口。
void Attach(Conn* c, Pipe* pipe);
void Detach(Conn* c, Pipe* pipe);
/// RESET 这条流并停写。
void FailPipe(Conn* c, Pipe* pipe);
bool PipePending(const Pipe& pipe);
/// 应用从 app 流读走 n 字节：按总预算补流额度。
void CreditPipeRx(Conn* c, Pipe* pipe, std::size_t n);
/// 应用读走 n 字节后只还流窗口（连接窗口收包时已还）。
void CreditStreamRx(Conn* c, std::int64_t id, std::size_t n);
/// 有新的应用字节要发：清掉“写不出去”的标志。
void NoteAppTx(Conn* c);

/// 上行数据报队列里还没交给 ngtcp2 的条数。
std::size_t DgBacklog(const Conn* c);
/// 排一份上行数据报（取走 *dg 的内容）。
void QueueDatagram(Conn* c, std::vector<std::uint8_t>* dg);
/// 单个 DATAGRAM 帧载荷上限：包上限、路径上限扣包头，再与对端上限取小。
std::size_t DgPktRoom(const Conn* c);
/// ngtcp2 当前路径 UDP 载荷上限（PMTUD 前 1200）；无连接时 0。
std::size_t PathMtu(const Conn* c);
/// 对端 max_datagram_frame_size；未知时 0。
std::size_t PeerDgFrameMax(const Conn* c);
/// 写包缓冲上限（扣掉包过滤的开销）。
std::size_t PktCap(const Conn* c);

/// 阶段日志：本端地址、年龄、收包数、ngtcp2 包统计。
void LogPhase(const Conn* c, const char* what);

/// poll 超时的纯计算（自检用）。
int ExpiryWaitMs(bool ready, bool tx_more, bool pace_wait, ngtcp2_tstamp now, ngtcp2_tstamp exp);
/// 协商空闲时限已过，或剩下的时间不够做完 grace 内的路径验证。
bool IdlePast(ngtcp2_tstamp exp, ngtcp2_tstamp now, ngtcp2_duration grace);
/// 路径验证失败时还要不要留下会话（新 fd 上已经收到包）。
bool KeepAfterPvFail(bool peer_rx);
/// 写流 / 写数据报的错误里哪些只影响这一条流 / 这一份数据报（true = 已吸收，不拆连接）。
bool AbsorbStreamWrite(Conn* c, Pipe* pipe, int rv);
bool AbsorbDatagramWrite(Conn* c, int rv);

}  // namespace quic
}  // namespace pcli
