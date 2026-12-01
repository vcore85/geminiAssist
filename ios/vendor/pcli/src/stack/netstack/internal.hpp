#pragma once

#include "pcli/stack/netstack/cong.hpp"
#include "pcli/stack/netstack/host.hpp"
#include "pcli/stack/netstack/rto.hpp"
#include "pcli/stack/netstack/wire.hpp"
#include "pcli/stack/conn_track.hpp"
#include "pcli/stack/outbound_tcp.hpp"
#if defined(PCLI_HAS_XHTTP)
#include "pcli/stack/xhttp_pool.hpp"
#endif
#include "pool.hpp"

#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
#include "pcli/net/hy2m_lite.hpp"
#endif
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace stack {
class FlowPipe;
class Wire;
namespace netstack {

namespace detail {

const std::uint64_t kTimeWaitUs = 1000000ull;
const std::uint64_t kSniffUs = 200000ull;
/// 保活空闲、间隔和次数。空闲是 5 分钟，不是 Linux 的 7200 秒。
const std::uint64_t kKaIdleUs = 300000000ull;
/// 我方已发 FIN 后（FIN_WAIT1/2、CLOSING、LAST_ACK）对端多久无任何报文就 RST 回收。
/// 对端已确认 FIN 时没有在途数据、不跑 RTO，LAN 客户端不关（半关不管/设备离线）就会永远挂着，
/// 连带出站（hy2）流不释放。对应 Linux tcp_fin_timeout 60s。
const std::uint64_t kFinIdleUs = 60000000ull;
const std::uint64_t kKaIntvlUs = 75000000ull;
/// 上行（LAN→netstack）多久没有新数据就把接收预留块还给池，只留 kIdleSpareBytes。
/// 每连接 64KB 预留在 200 条空闲连接时会吃掉 16MB 池，下行只剩保底。
const std::uint64_t kRcvIdleUs = 2000000ull;
const std::uint32_t kIdleSpareBytes = 8u * 1024u;
const int kKaProbes = 9;

enum TcpState {
  kFree = 0,
  kSynRcvd,
  kEst,
  kFinWait1,
  kFinWait2,
  kClosing,
  kCloseWait,
  kLastAck,
  kTimeWait
};

struct Block {
  std::uint32_t seq;
  ByteQ data;
  bool fin;
  Pool* pool;
  Block();
  ~Block();
  Block(Block&& other) noexcept;
  Block& operator=(Block&& other) noexcept;

 private:
  Block(const Block&);
  Block& operator=(const Block&);
};

const std::uint8_t kSndSack = 1;
const std::uint8_t kSndLost = 2;

/// 已发出、尚未被累计确认的一段。
struct SndSeg {
  std::uint32_t seq;
  std::uint16_t len;
  std::uint8_t fin;
  std::uint8_t bits;
  std::uint8_t xmit;
  std::uint32_t ts_val;
  std::uint64_t xmit_us;
  std::uint64_t order;
  /// 发出这一段时已经累计确认的字节，以及当时的交付时刻。重传不覆盖。
  std::uint64_t delivered;
  std::uint64_t delivered_us;
  std::uint8_t app_lim;
  SndSeg();
};

/// 记入发送计分板的一段。
struct Sent {
  std::uint32_t seq;
  std::uint32_t len;
  bool fin;
  Sent() : seq(0), len(0), fin(false) {}
};

/// SACK、RACK、PRR、CUBIC、BBRv1 和 pacing 的每连接状态。
struct TxCtl {
  std::vector<SndSeg> snd;
  std::uint64_t order;
  bool sack_ok;
  bool ts_ok;
  std::uint32_t ts_recent;
  CubicState cubic;
  BbrCtrl bbr;
  bool rack_on;
  std::uint64_t rack_rtt_us;
  std::uint64_t rack_xmit_us;
  std::uint64_t rack_order;
  std::uint32_t rack_end;
  std::uint32_t min_rtt_us;
  std::uint32_t reo_wnd_us;
  int reo_left;
  std::uint32_t recover_fs;
  std::uint32_t prr_delivered;
  std::uint32_t prr_out;
  std::uint32_t credit;
  std::uint64_t pace_stamp;
  std::uint64_t pace_us;
  bool pace_init;
  std::uint64_t tlp_us;
  bool tlp_live;
  std::uint32_t tlp_end;
  std::uint64_t rack_us;
  int force;
  int one;
  bool dsack;
  std::uint32_t ds_le;
  std::uint32_t ds_re;
  TxCtl();
  void Reset();
};

/// 一条 TCP。槽位预分配，地址在连接存活期间不变。
struct Pcb {
  TcpState state;
  std::uint64_t gen;
  std::uint32_t their_be;
  std::uint32_t our_be;
  std::uint16_t their_port;
  std::uint16_t our_port;
  std::uint32_t iss;
  std::uint32_t una;
  std::uint32_t nxt;
  std::uint32_t buf_seq;
  std::uint32_t rcv_nxt;
  std::uint32_t snd_wnd;
  std::uint16_t mss;
  std::uint16_t last_wnd;
  std::int8_t snd_scale;  ///< -1 表示对端未协商窗口扩大，发包不带 WS 且窗口不缩放。
  std::uint8_t rcv_scale;
  std::uint32_t cwnd;
  std::uint32_t ssthresh;
  int dup_acks;
  bool fast;
  std::uint32_t recover;
  bool syn_ok;
  bool una_retx;
  bool fin_sent;
  bool fin_rcvd;
  bool fin_acked;
  std::uint32_t fin_seq;
  bool ack_due;
  bool batch_ack;
  bool decided;
  bool sniff_on;
  bool remote_eof;
  bool shutdown_sent;
  std::uint8_t cong;
  RtoState rto;
  TxCtl tx;
  std::uint64_t timer_us;
  std::uint64_t tw_us;
  std::uint64_t sniff_us;
  std::uint64_t tx_us;
  /// 上次接受对端报文的时刻。0 表示保活还没武装，不能当成从纪元起就空闲。
  std::uint64_t peer_us;
  /// 下一次保活探测的时刻。0 表示还在等满空闲。
  std::uint64_t ka_due_us;
  /// 已经发出、还没被对端报文清掉的保活次数。
  int ka_probes;
  /// 缓冲池。槽位空着时也指着 Host 的那一份，Clear 不会把它清掉。
  Pool* pool;
  int spare_head;
  int spare_tail;
  /// 已经预留给对端、还没装进 hold 的空块字节。
  std::uint32_t rcv_spare;
  /// 已经承诺的接收右沿。只向前移，避免把窗口收回已接受的数据。
  std::uint32_t rcv_hi;
  /// 当前想通告的接收字节。从 rcv_init 起，可翻到 RcvCap（非忙=conn，忙=1MB）。
  std::uint32_t rcv_target;
  /// 这次目标之内已经按序收下的字节。
  std::uint32_t rcv_got;
  /// 这次目标之内应用已经读走的字节。
  std::uint32_t rcv_app;
  /// 已提升到大接收窗（占 busy 名额）。
  bool busy_rwnd;
  /// 上一采样点的 bytes_down。
  std::uint64_t down_mark;
  /// 最近一个采样窗内的下行增量（debug 选忙用）。
  std::uint64_t down_delta;
  /// 最近估算的下行字节/秒。
  std::uint32_t down_rate;
  std::uint8_t busy_up;
  std::uint8_t busy_dn;
  /// 上次按序收下上行数据（或建连）的时刻，TrimIdleRcv 据此判空闲。
  std::uint64_t up_us;
  /// 接收预留已回收：已通告右沿内的数据到达时再向池要块，不再主动扩大右沿。
  bool rcv_lazy;
  ByteQ buf;
  ByteQ hold;
  std::vector<Block> ooo;
  std::uint32_t ooo_bytes;
  std::string domain;
  OutboundTcp* out;
#if !defined(_WIN32)
  /// workers=2 时的明文管道。out 保持空，避免两个线程碰同一个出站。
  FlowPipe* pipe;
#endif
  /// 本流应用泵累计。
  std::uint64_t bytes_up;
  std::uint64_t bytes_down;
  /// API 连接登记（API 没开时为 0）。
  ConnEntry* track;
  /// 首包嗅探认出的协议（net::SniffProto），给规则 protocol 条件用。
  int sniff_proto;
  Pcb();
  ~Pcb();
  void Clear();

 private:
  Pcb(const Pcb&);
  Pcb& operator=(const Pcb&);
};

struct PollSlot {
  int pcb;
  std::uint64_t gen;
  OutboundTcp* out;
  PollSlot() : pcb(-1), gen(0), out(0) {}
};

struct OutFrame {
  ByteQ bytes;
  Pool* pool;
  std::uint16_t gso;
  bool partial_csum;
  OutFrame();
  ~OutFrame();
  OutFrame(OutFrame&& other) noexcept;
  OutFrame& operator=(OutFrame&& other) noexcept;

 private:
  OutFrame(const OutFrame&);
  OutFrame& operator=(const OutFrame&);
};

}  // namespace detail

struct Host::Impl {
  /// 最先声明，最后析构，好让 PCB 和待写帧先把块还回来。
  detail::Pool pool;
  detail::Pcb* pcb;
  int cap;
  int max_pcb_index;
  std::uint64_t next_gen;
  /// API 关连接请求的扫描门槛。
  KillWatch kill_watch;
  bool test_app;
  int mss;
  std::uint8_t wscale;
  int cong;
  bool gso;
  route::Table* rules;
  std::uint32_t cfg_epoch = 0;
  std::string egress;
  std::uint64_t now_us;
  std::uint32_t isn;
  std::uint16_t ip_id;
  std::uint64_t bytes_up;
  std::uint64_t bytes_down;
  std::uint64_t retrans;
  /// 自适应大窗开关（默认关）。只动 per-PCB rwnd，不动池复用/上限。
  bool busy_rwnd_on;
  /// 当前 busy_rwnd==true 的 EST 数。
  int busy_rwnd_n;
  /// 上次 AdaptRwnd 采样时刻。
  std::uint64_t rwnd_sample_us;
  std::vector<detail::OutFrame> outq;
  std::size_t outq_head;
  Host::TxSinkFn tx_sink;
  void* tx_ctx;
  bool tx_csum_offload;
  bool tx_blocked;
  bool tx_failed;
  bool in_batch;
  std::vector<int> ack_pending;
  std::vector<detail::PollSlot> slots;
  /// DriveFds 把 pollfd* 拷进这里给 hy2/tuic DriveAll，复用容量。
  std::vector<net::PollFd> poll_copy;
  /// Linux TUN wire; Windows netstack always keeps this null (UseWire is Linux-only).
  Wire* wire;
  detail::Pcb* last_pcb;
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Pool hy2;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Pool hy2m;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::Pool hy2ml;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::Pool tcpmesh;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Pool tuic;
#endif
#if defined(PCLI_HAS_XHTTP)
  /// 栈线程的 XHTTP 连接池（构造时设成本线程的 Current）。
  XhttpPool xhttp;
#endif
  Impl();
  ~Impl();

 private:
  Impl(const Impl&);
  Impl& operator=(const Impl&);
};

namespace detail {

struct SegOut {
  Pcb* pcb;
  std::uint32_t seq;
  const std::uint8_t* data;
  std::size_t len;
  std::uint8_t flags;
  std::uint16_t gso;
  SegOut();
};

void LogFlow(const Host::Impl* host, const Pcb* pcb, const std::string& ev);

std::uint16_t WireWnd(Host::Impl* host, Pcb* pcb, bool syn);
std::uint32_t RcvAvail(const Pcb* pcb);
/// 本流接收目标天花板：非忙到 conn_cap（默认 256KB），忙流可到 1MB。
std::uint32_t RcvCap(const Pcb* pcb);
/// 按近 1s 下行速率提升/降回接收窗。失败闭合：池不够就不占 busy 名额。
void AdaptRwnd(Host::Impl* host);
/// 按序收下 n 字节。够一轮窗口后才允许把目标翻倍（仍受 RcvCap 限制）。
void NoteFilled(Pcb* pcb, std::uint32_t n);
/// 应用读走 n 字节。和 NoteFilled 一起决定要不要把窗口翻倍。
void NoteDrained(Pcb* pcb, std::uint32_t n);
std::uint32_t FillHold(Pcb* pcb, const std::uint8_t* data, std::uint32_t n);
Recycle HoldRecycle(Pcb* pcb);
const std::uint8_t* BufAt(const Pcb* pcb, std::uint32_t seq, std::uint32_t n);
Pcb* Find(Host::Impl* host, const FlowKey& key);
Pcb* FindSeg(Host::Impl* host, const TcpSeg& seg);
Pcb* Alloc(Host::Impl* host);
void FreePcb(Host::Impl* host, Pcb* pcb);
void Kill(Host::Impl* host, Pcb* pcb, const char* why);
/// TIME-WAIT / Clear：放开 wire OutboundTcp（hy2 Link），不要等 1s 回收。
void DetachOutbound(Pcb* pcb);
void AcceptSyn(Host::Impl* host, const ParsedTcp& in);
void OnSegment(Host::Impl* host, Pcb* pcb, const ParsedTcp& in);
void EmitRstAnon(Host::Impl* host, const TcpSeg& in);
/// 本端发出的 TCP 载荷上限。对端 MSS 按 20 字节头来，时间戳选项要扣掉，
/// 否则 1460+12+40=1512 带 DF，CPE 转到 1500 的 USB/Wi-Fi 会丢掉。
std::uint16_t SendMss(const Pcb* pcb);
bool SendSeg(Host::Impl* host, const SegOut& seg);
void Transmit(Host::Impl* host, Pcb* pcb);
void Retx(Host::Impl* host, Pcb* pcb);
void OnRto(Host::Impl* host, Pcb* pcb);
/// 关闭中状态对端空闲超过 kFinIdleUs 时 RST 回收（Tick 里调）。
void FinIdle(Host::Impl* host, Pcb* pcb);
/// 上行空闲 kRcvIdleUs 的连接把接收预留缩到 kIdleSpareBytes，块还给池供下行用。
void TrimIdleRcv(Host::Impl* host, Pcb* pcb);
/// 数据落在已通告右沿内但预留不够时按需补块（回收过预留的连接靠它接收）。
void BackPromised(Host::Impl* host, Pcb* pcb, std::uint32_t end);
void Dial(Host::Impl* host, Pcb* pcb, const std::string& domain);
void Pump(Host::Impl* host, Pcb* pcb);
void PumpAll(Host::Impl* host);
/// 发送缓冲还没到预读上限，还能从出站再读。
/// 下行可拉字节；普通额度为 0 时按 kDownFloorBytes 保底，*floor 置真表示要用 AppendAdmit。
std::uint32_t DownFit(const Pcb* pcb, bool* floor);
bool CanPullRemote(const Pcb* pcb);
void EmitAck(Host::Impl* host, Pcb* pcb);
/// 空闲的已建立连接发保活，或在第 9 次之后拆掉。
void KeepAlive(Host::Impl* host, Pcb* pcb);
void TickTimers(Host::Impl* host);
int WaitOf(const Host::Impl* host);
void CollectFds(Host::Impl* host, std::vector<net::PollFd>* pfds);
void DriveFds(Host::Impl* host, const net::PollFd* pfds, std::size_t n);
int PullTest(Host::Impl* host, const FlowKey& key, ByteSpan* buf);
int PushTest(Host::Impl* host, const FlowKey& key, const ConstBytes& buf);
void ShutdownTest(Host::Impl* host, const FlowKey& key);

void RememberSend(Host::Impl* host, Pcb* pcb, const Sent& sent);
std::uint32_t DropSnd(Host::Impl* host, Pcb* pcb, std::uint32_t ack);
std::uint32_t ApplySack(Host::Impl* host, Pcb* pcb, const TcpSeg& seg);
void SweepLoss(Host::Impl* host, Pcb* pcb);
void EnterLoss(Host::Impl* host, Pcb* pcb);
void MarkHead(Pcb* pcb);
bool HasLost(const Pcb* pcb);
bool TakeLost(Pcb* pcb, Sent* out);
std::uint32_t PipeOf(const Pcb* pcb);
std::uint32_t PaceCredit(Host::Impl* host, Pcb* pcb);
void ArmAux(Host::Impl* host, Pcb* pcb);
void OnTlp(Host::Impl* host, Pcb* pcb);
void GrowCwnd(Pcb* pcb, std::uint32_t acked, std::uint64_t now_us);
int PrrAllow(const Pcb* pcb);

}  // namespace detail
}  // namespace netstack
}  // namespace stack
}  // namespace pcli
