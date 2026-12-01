#pragma once

#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace pcli {
namespace mpq {

/// MPQUIC 外层隧道（picoquic，draft-ietf-quic-multipath）。线格式见 docs/mpquic.md。
/// 进程内自检：客户端与服务端在内存里对打，建 2 条路径并互发数据报；
/// 另测控制消息编解码与重排。失败时已经写了 stderr。
bool SelfCheck();

/// 历史线格式 ALPN（`mpquic.alpn` / `pcli-relay --alpn` 填写）。
extern const char kAlpn[];
/// 默认 ClientHello ALPN（空配置走这个）。
extern const char kAlpnH3[];
/// 空则 `h3`。
inline const char* AlpnOrDefault(const char* a) { return (a == 0 || a[0] == 0) ? kAlpnH3 : a; }
inline const char* AlpnOrDefault(const std::string& a) { return a.empty() ? kAlpnH3 : a.c_str(); }
/// 空 / `h3` / `pcli-mpq/1`。
inline bool OkAlpn(const std::string& a) { return a.empty() || a == kAlpnH3 || a == kAlpn; }
/// 线格式版本（AUTH 首字节）。
const std::uint8_t kVersion = 1;
/// 数据报头：chan(2) | seq(4)，大端。
const std::size_t kDgHdr = 6;
/// 控制消息体上限。
const std::size_t kCtlMax = 1024;
/// 同时在用的路径数上限（picoquic PICOQUIC_NB_PATH_TARGET 本地补丁为 24，
/// 换端口时旧路径还要留一会儿，所以活跃路径最多 kMaxActive）。
const int kMaxPaths = 24;
/// 客户端活跃路径上限：kMaxPaths 减去换端口时的余量。
const int kMaxActive = 16;
/// 端口池上限：中继监听、客户端可选的端口数。
const int kMaxPorts = 128;

/// 控制流（客户端双向流 0）消息类型。帧：type(1) | len(2) | body。
enum CtlType {
  kCtlAuth = 1,      ///< ver(1) | token
  kCtlOk = 2,        ///< 空
  kCtlErr = 3,       ///< code(1)
  kCtlOpen = 4,      ///< chan(2) | upstream 名
  kCtlOpened = 5,    ///< chan(2)
  kCtlOpenFail = 6,  ///< chan(2) | code(1)
  kCtlClose = 7,     ///< chan(2)
  kCtlPathBad = 8    ///< path_id(4)：多路径 Path ID（两端相同）。下行反复坍缩，客户端换端口
};

/// ERR / OPEN_FAIL 的原因码。
enum CtlCode {
  kCodeBadAuth = 1,
  kCodeNoUpstream = 2,
  kCodeLimit = 3,
  kCodeProto = 4
};

struct CtlMsg {
  std::uint8_t type;
  std::string body;
  CtlMsg() : type(0) {}
};

/// 追加一条控制消息到 out。body 超过 kCtlMax 返回 false。
bool PutCtl(std::uint8_t type, const std::string& body, std::string* out);
/// 从 buf 头部取一条消息：1 取到并从 buf 删掉，0 还不完整，-1 格式错。
int TakeCtl(std::string* buf, CtlMsg* out);
/// chan 大端两字节。
std::string ChanBytes(std::uint16_t chan);
/// body 前两字节读 chan；不足返回 false。
bool ChanOf(const std::string& body, std::uint16_t* chan);

/// 外层混淆：与 Hysteria2 Salamander 同格式，[salt(8)][载荷 XOR BLAKE2b-256(psk‖salt) 循环]。
/// 没有完整性校验：解出来的随机字节交给 picoquic 也只会被丢；中继另外先筛一遍，对探测一个包都不回。
const std::size_t kObfsSalt = 8;
/// 混淆口令长度：4..255 字节。
const std::size_t kObfsMin = 4;
const std::size_t kObfsMax = 255;
/// in 混淆进 out（容量至少 n + kObfsSalt），返回写入长度；口令长度不对或取盐失败返回 0。
std::size_t ObfsWrap(const std::string& psk, const std::uint8_t* in, std::size_t n,
                     std::uint8_t* out, std::size_t cap);
/// 原地解：载荷留在 buf + kObfsSalt，返回载荷长度；包不长于盐返回 0。
std::size_t ObfsUnwrap(const std::string& psk, std::uint8_t* buf, std::size_t n);

void PutDgHdr(std::uint8_t* out, std::uint16_t chan, std::uint32_t seq);
/// n < kDgHdr 返回 false。
bool GetDgHdr(const std::uint8_t* in, std::size_t n, std::uint16_t* chan, std::uint32_t* seq);

/// 单调时钟，纳秒（计时用，vDSO，每次约几十 ns）。
std::uint64_t NowNs();

/// 单调时钟，微秒。picoquic 的 p_simulated_time 吃这个，不受 NTP 拨钟影响。
std::uint64_t NowUs();

/// 定长包环形队列：构造时一次分配槽位，之后只 memcpy。可从中间擦（DgQueue 挑装得下的先发）。
class ByteQ {
 public:
  /// kDgHdr + Channel::kMaxInner。
  static const std::size_t kBuf = 1406;
  explicit ByteQ(int cap);
  ~ByteQ();
  std::size_t Size() const { return static_cast<std::size_t>(n_); }
  bool Empty() const { return n_ == 0; }
  bool Full() const { return n_ == cap_; }
  void Clear();
  bool Push(const std::uint8_t* p, std::size_t n);
  /// 头和载荷直接写入目标槽，避免先拼一块再拷。
  bool PushHdr(const std::uint8_t* hdr, std::size_t hn, const std::uint8_t* body, std::size_t bn);
  const std::uint8_t* At(int i) const;
  std::size_t LenAt(int i) const;
  void Erase(int i);
  void Pop() { Erase(0); }

 private:
  struct Slot {
    std::uint16_t n;
    std::uint8_t b[kBuf];
    Slot() : n(0) {}
  };
  int OrdAt(int i) const { return (head_ + i) % cap_; }
  Slot* slots_;
  int* ord_;
  int* free_;
  int cap_;
  int n_;
  int nfree_;
  int head_;
  ByteQ(const ByteQ&);
  ByteQ& operator=(const ByteQ&);
};

/// 接收端按 seq 重排。每条路径自身基本按序到达：next_ 处的空洞，在最近 1s 有包的路径
/// 不少于 2 条且都已送来更大的 seq 时立刻判丢跳过；只有 1 条活跃路径时等 hold_us。
/// 迟到包照样交付（内层 QUIC 去重）。
class Reorder {
 public:
  /// 交付目标。
  class Sink {
   public:
    virtual ~Sink() {}
    virtual void Deliver(const std::uint8_t* data, std::size_t n) = 0;
  };
  struct Pkt {
    std::uint32_t seq;
    /// 外层路径号（picoquic unique_path_id）。
    std::uint64_t path;
    const std::uint8_t* data;
    std::size_t len;
    Pkt() : seq(0), path(0), data(0), len(0) {}
  };
  struct Stats {
    std::uint64_t delivered;
    std::uint64_t held;     ///< 进过缓冲的包
    std::uint64_t late;     ///< seq 已越过，直接交付
    std::uint64_t skipped;  ///< 判丢或超时放弃的空洞
    std::uint64_t timeout;  ///< 其中靠计时器放弃的
    std::uint64_t dup;      ///< 缓冲里已有同 seq，丢弃
    Stats() : delivered(0), held(0), late(0), skipped(0), timeout(0), dup(0) {}
  };
  static const int kWindow = 512;
  static const int kPaths = 24;

  explicit Reorder(std::uint32_t hold_us);
  void Push(const Pkt& pkt, std::uint64_t now_us, Sink* sink);
  /// 交付等待超时的包。
  void Expire(std::uint64_t now_us, Sink* sink);
  /// 距下一次必须 Expire 的微秒；没有缓冲返回 -1。O(1)，跟最早入队的 t_in。
  std::int64_t WaitUs(std::uint64_t now_us) const;
  const Stats& stats() const { return stats_; }

 private:
  struct Slot {
    bool used;
    std::uint32_t seq;
    std::uint64_t t_in;
    std::uint16_t len;
    std::uint8_t data[1400];
    Slot() : used(false), seq(0), t_in(0), len(0) {}
  };
  struct PathSeq {
    bool used;
    std::uint64_t id;
    std::uint32_t max_seq;
    std::uint64_t last_us;
    PathSeq() : used(false), id(0), max_seq(0), last_us(0) {}
  };
  void Emit(Slot* s, Sink* sink);
  void FlushRun(Sink* sink);
  bool SkipToOldest(Sink* sink);
  void NotePath(std::uint64_t path, std::uint32_t seq, std::uint64_t now_us);
  bool HoleLost(std::uint64_t now_us) const;
  void SkipLost(std::uint64_t now_us, Sink* sink);
  void RefreshMin();
  void NoteInsert(std::uint32_t seq, std::uint64_t t_in);
  std::uint32_t hold_us_;
  bool started_;
  std::uint32_t next_;
  int count_;
  std::uint64_t min_t_in_;
  std::uint32_t min_seq_;
  bool have_ahead_;
  std::unique_ptr<Slot[]> slots_;
  PathSeq paths_[kPaths];
  Stats stats_;
  Reorder(const Reorder&);
  Reorder& operator=(const Reorder&);
};

/// 隧道客户端参数。token 是口令，不写日志。
struct TunnelCfg {
  std::string sni;
  std::string ca_file;
  std::string token;
  std::string egress;
  /// 中继 IPv4，网络序。
  std::uint32_t server_be;
  /// 中继端口池，1..kMaxPorts。同时用其中 paths 个，差的路径换池里别的端口。
  /// 只有一个端口时是单端口模式：paths 条路径都连这个端口，各用一个本地源端口，换路径即换源端口。
  std::vector<std::uint16_t> ports;
  /// 活跃路径数，1..kMaxActive；0 表示 min(端口数, 8)，单端口模式缺省 4。
  int paths;
  bool insecure;
  /// 重排兜底等待上限；0 关闭重排。
  std::uint32_t reorder_us;
  /// 下行只走首条路径：其余路径向中继报 PATH_BACKUP，本端上行仍用全部路径。
  bool down_single;
  /// 上行（本端）外层拥塞控制：bbr（缺省）/ bbr1 / cubic / newreno。
  std::string cc;
  /// 外层混淆口令（ObfsWrap），空为不混淆；须与中继 --obfs-file 相同。不写日志。
  std::string obfs;
  /// ClientHello ALPN；空 = h3。填 `pcli-mpq/1` 连旧中继。
  std::string alpn;
  TunnelCfg()
      : server_be(0), paths(0), insecure(false), reorder_us(100000), down_single(false) {}
  /// 实际活跃路径数。只是配置换算，放在头文件里：MPQUIC 关掉时 load.cpp 的日志也要用。
  int ActivePaths() const {
    const int n = static_cast<int>(ports.size());
    const int want = paths > 0 ? paths : (n == 1 ? 4 : 8);
    const int cap = want < kMaxActive ? want : kMaxActive;
    return n == 1 || n >= cap ? cap : n;
  }
  bool enabled() const { return !ports.empty(); }
  /// 单端口模式（见 ports）。
  bool SinglePort() const { return ports.size() == 1; }
};

/// 能不能共用一条隧道（不比较 egress，调用方另比）。
inline bool SameTunnel(const TunnelCfg& a, const TunnelCfg& b) {
  return a.server_be == b.server_be && a.ports == b.ports && a.paths == b.paths && a.token == b.token &&
         a.sni == b.sni && a.ca_file == b.ca_file && a.insecure == b.insecure &&
         a.reorder_us == b.reorder_us && a.down_single == b.down_single && a.cc == b.cc &&
         a.obfs == b.obfs && a.alpn == b.alpn;
}

/// 一条路径的调试快照。
struct PathSnap {
  std::uint16_t port;
  /// 本地源端口。
  std::uint16_t src;
  bool up;
  std::uint64_t rtt_us;
  std::uint64_t cwnd;
  std::uint64_t bytes_sent;
  std::uint64_t bytes_recv;
  std::uint64_t lost;
  /// pacing 速率（字节/秒）；被 PathGate 闸住（暂不排数据）。
  std::uint64_t pace;
  bool gated;
  /// 健康分：坏一秒 +1、好一秒 -1，到 PathPool 阈值就换端口。
  int bad;
  /// 这条路径（这个端口）建起来多少秒。
  std::uint32_t age_s;
  PathSnap()
      : port(0), src(0), up(false), rtt_us(0), cwnd(0), bytes_sent(0), bytes_recv(0), lost(0), pace(0),
        gated(false), bad(0), age_s(0) {}
};

/// 隧道分段耗时（墙钟，单调时钟 ns，poll 睡眠不算）。见 docs/mpquic.md「计时」。
/// Drive 热路径不再包间 NowNs：rx_sys 是整段 ReadAll，tx_quic 是整段 Flush。
/// rx_quic / tx_sys / queue 热路径不再单独累加（字段留给 JSON）。
struct Prof {
  std::uint64_t drives;
  std::uint64_t drive_ns;    ///< Tunnel::Drive 总耗时
  std::uint64_t rx_sys_ns;   ///< 整段 ReadAll（recv + incoming）
  std::uint64_t rx_quic_ns;  ///< 热路径不再单独累加
  std::uint64_t reorder_ns;  ///< Drive 里 Expire
  std::uint64_t tx_quic_ns;  ///< 整段 Flush（prepare + send）
  std::uint64_t tx_sys_ns;   ///< 热路径不再单独累加
  std::uint64_t queue_ns;    ///< 热路径不再单独累加
  std::uint64_t pkts_rx;
  std::uint64_t pkts_tx;
  std::uint64_t bytes_rx;
  std::uint64_t bytes_tx;
  std::uint64_t sys_rx;      ///< recvmmsg 调用次数（含停路径的那次 EAGAIN）
  std::uint64_t sys_tx;      ///< send 调用次数
  Prof()
      : drives(0), drive_ns(0), rx_sys_ns(0), rx_quic_ns(0), reorder_ns(0), tx_quic_ns(0),
        tx_sys_ns(0), queue_ns(0), pkts_rx(0), pkts_tx(0), bytes_rx(0), bytes_tx(0), sys_rx(0),
        sys_tx(0) {}
};

/// 在本机测 picotls+OpenSSL 的 AEAD：AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305，
/// 每种加密 + 解密 len 字节 iters 次，打印每包 ns 与 MB/s。返回 0 成功。
int CryptoBench(std::size_t len, int iters);

struct TunnelSnap {
  const char* state;
  int channels;
  std::uint64_t dg_tx;
  std::uint64_t dg_rx;
  std::uint64_t dg_drop;
  Reorder::Stats reorder;
  Prof prof;
  std::vector<PathSnap> paths;
  /// 换端口次数；池大小；冷却中的端口数。
  std::uint64_t swaps;
  int pool;
  int cooling;
  /// 通道接收队列满丢掉的内层包。
  std::uint64_t rx_drop;
  TunnelSnap()
      : state("idle"), channels(0), dg_tx(0), dg_rx(0), dg_drop(0), swaps(0), pool(0), cooling(0),
        rx_drop(0) {}
};

class Channel;
class Tunnel;
struct TunnelImpl;

/// debug --json 用：{"state":..,"channels":..,"dg_tx":..,"reorder":{..},"paths":[..]}。
std::string TunnelJson(const Tunnel& t);

/// 一条 MPQUIC 外层连接：N 个本地套接字各连中继一个端口，组成 N 条路径。
/// 认证后可开多个通道，每个通道在中继侧是一个 UDP 上游套接字。
/// 单线程：所有调用在同一 poll 线程。
class Tunnel {
 public:
  explicit Tunnel(const TunnelCfg& cfg);
  /// 还在用的 Channel 变成失败，之后它们的调用都是空操作。
  ~Tunnel();
  /// 建套接字、picoquic 上下文并开始握手。失败返回 false。
  bool Start();
  /// 开一个通道到中继白名单里名为 upstream 的上游。失败返回 0。调用方 delete。
  Channel* Open(const std::string& upstream);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  /// 收包、跑定时器、发包。pfds 为上一次 AppendPoll 再 poll 的结果：只 recv 有
  /// POLLIN/ERR/HUP 的路径；0 表示全读（probe / 自检）。recv=false 只 Flush。
  void Drive(const std::vector<net::PollFd>* pfds = 0, bool recv = true);
  /// 距下一次必须 Drive 的毫秒，0..1000。
  int WaitMs() const;
  /// 已认证。
  bool Ready() const;
  bool Failed() const;
  int ChannelCount() const;
  /// 首条路径的套接字；独占隧道的单 fd poll（pcli probe）用。没有时 -1。
  int PrimaryFd() const;
  void Snap(TunnelSnap* out) const;
  const TunnelCfg& cfg() const;

 private:
  TunnelImpl* impl_;
  Tunnel(const Tunnel&);
  Tunnel& operator=(const Tunnel&);
};

/// 一个出站池（hy2 / tuic）里的隧道集合：同配置同出口网卡共用一条。单线程。
class TunnelSet {
 public:
  TunnelSet();
  /// 删掉全部隧道；还挂着的通道变成失败。
  ~TunnelSet();
  /// 复用未失败的同配置隧道，否则新建并 Start。失败返回 0。
  Tunnel* For(const TunnelCfg& cfg, const std::string& egress);
  void Drive(const std::vector<net::PollFd>* pfds = 0, bool recv = true);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  /// 最近的定时器毫秒；没有隧道 -1。
  int WaitMs() const;
  /// 失败且没有通道、或没有通道超过 60s 的隧道删掉。
  void Reap();
  /// 出口变了：全部拆掉（套接字连着旧地址）。
  void Clear();
  int Count() const { return static_cast<int>(slots_.size()); }

 private:
  struct Slot {
    Tunnel* tun;
    std::string egress;
    std::uint64_t idle_since;
  };
  std::vector<Slot> slots_;
  TunnelSet(const TunnelSet&);
  TunnelSet& operator=(const TunnelSet&);
};

/// 隧道里的一个通道：承载一条内层 QUIC 连接的 UDP 包。
class Channel : public Reorder::Sink {
 public:
  /// 内层包上限：外层 1500 MTU 减 IP/UDP/QUIC/DATAGRAM 头与 6 字节通道头。
  static const std::size_t kMaxInner = 1400;
  /// 接收队列上限（包）。调用方每轮应把它读空：隧道一轮能收每路径 64 包、重排还会成批放出，
  /// 每轮只读 64 时队列会满（CPE 4 路径实测丢 8000+，计 rx_drop）。
  static const int kRxMax = 1024;
  /// OPENED 之前缓存的包数上限。
  static const int kPendMax = 32;
  ~Channel();
  /// 中继已接受（OPENED）。之前发的包先缓存，最多 kPendMax 个。
  bool Ready() const;
  bool Failed() const;
  /// 1 已排队；0 队列满丢弃（像 UDP 丢包）；-1 通道失败。
  int Send(const std::uint8_t* data, std::size_t n);
  /// 返回包长；0 暂无；-1 失败且没有剩余数据。包比 cap 大时截断。
  int Recv(std::uint8_t* data, std::size_t cap);
  bool RxPending() const;
  void Deliver(const std::uint8_t* data, std::size_t n);

 private:
  friend struct TunnelImpl;
  friend class Tunnel;
  Channel(TunnelImpl* t, std::uint16_t id, std::uint32_t reorder_us);
  TunnelImpl* t_;
  std::uint16_t id_;
  int state_;
  std::uint32_t seq_tx_;
  Reorder rx_order_;
  ByteQ rx_;
  ByteQ pend_;
  Channel(const Channel&);
  Channel& operator=(const Channel&);
};

}  // namespace mpq
}  // namespace pcli
