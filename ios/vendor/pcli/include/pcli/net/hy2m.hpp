#pragma once

#include "pcli/net/hy2m_mp.hpp"
#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace hy2m {

/// 历史变体 ALPN（`alpn` 选项填写）。空配置默认 `kAlpnH3`。
extern const char kAlpn[];
/// 默认 ClientHello ALPN（伪装成 HTTP/3）；控制流仍 AUTH。
extern const char kAlpnH3[];
inline const char* AlpnOrDefault(const std::string& a) { return a.empty() ? kAlpnH3 : a.c_str(); }
inline bool OkAlpn(const std::string& a) { return a.empty() || a == kAlpnH3 || a == kAlpn; }
/// AUTH 首字节。
const std::uint8_t kVersion = 1;
/// 控制消息体上限。
const std::size_t kCtlMax = 1024;
/// picoquic 路径槽（含跳跃时旧路径 demote）。mpq 仍用 mpq::kMaxPaths=24。
const int kMaxPaths = 40;
/// 客户端同时绑定的 UDP 套接字上限（上下行合计）。
const int kMaxActive = 32;
/// 中继 / hub `--listen` 口上限（fwd hello `listen_n` 仍是 1 字节）。
const int kMaxListen = 100;
/// 配置展开后的目的口上限（最多 4 条 hop × 100 口）。
const int kMaxCfgDests = 400;
/// 配置里 up[] / down[] 条目上限（每条还可带连续端口段）。
const int kMaxHops = 4;
/// 一条 hop 的连续端口数上限（同 PATH_ASSIGN nport，整段池）。
const int kMaxNport = 100;
/// PATH_ASSIGN / PATH_REVOKE 表条目上限。
const int kMaxPathHops = 32;
/// flow-path 模式及上行每条 LAN TCP/UDP 同时走的路径上限。
const int kMaxFlowPaths = 8;
/// 每流路径数缺省值；扩展上限不改变已有配置的行为。
const int kDefaultFlowPaths = 4;
/// 跨中继模式的每中继端口数上限。
const int kMaxRelayPorts = 4;
/// 跨中继下行亲和上限，仍受客户端总绑定数限制。
const int kMaxDownFlowPaths = kMaxActive;
/// 定期跳跃缺省间隔（30s ≈ 跨国 200ms 的 150 个 RTT，给新口慢启动）。
const std::uint64_t kHopUs = 30000000ull;
/// 新口 / 刚绑定的口这么久内不跳、不评分（8s ≈ 40 RTT）。
const std::uint64_t kHopGraceUs = 8000000ull;
/// 换下来的目的口冷却（5 分钟，与 mpq 相同）。
const std::uint64_t kCoolUs = 300000000ull;
/// 两次跳跃至少间隔（2s ≈ 10 RTT），避免丢包时连跳。
const std::uint64_t kHopGapUs = 2000000ull;
/// 新口一直探不通时冷却（1 分钟）。
const std::uint64_t kHopFailCoolUs = 60000000ull;
/// 数据流优先级。偶数：同一口上的流按上次发送时间轮转。
/// 缺省 9 是奇数，按最小 stream id 做 FIFO，测速多连接只有第一条有速率。
const std::uint8_t kPrioData = 10;
/// 控制流优先级，高于数据流，避免 PATH_ASSIGN 被大流堵住。
const std::uint8_t kPrioCtl = 0;
/// 每个 UDP 口的流控预算。连接级 MAX_DATA = 口数 × 这份，不让各口共抢一个窗口。
const std::uint64_t kPathWindow = 16ull * 1024ull * 1024ull;
inline std::uint64_t PathWindowBudget(int paths) {
  int n = paths < 1 ? 1 : paths;
  if (n > kMaxActive) {
    n = kMaxActive;
  }
  return kPathWindow * static_cast<std::uint64_t>(n);
}

/// PATH_ASSIGN role：上行。
const std::uint8_t kRoleUp = 1;
/// PATH_ASSIGN role：下行。
const std::uint8_t kRoleDown = 2;
/// 客户端 8s 无下行则再探 bootstrap（微秒）。
const std::uint64_t kWatchUs = 8000000ull;
/// 中继 3 次 8s 保活未到视为死亡（微秒）。180s 仍关空闲转发会话。
const std::uint64_t kFwdDeadUs = 24000000ull;
/// 过载换路：当前下行比备用多出的转发字节。
const std::uint64_t kOverloadBytes = 256ull * 1024ull;
/// 自检覆盖看门狗 / 死亡 / 过载字节。参数 0 表示该项用默认。
void SetSched(std::uint64_t watch_us, std::uint64_t dead_us, std::uint64_t overload_bytes);
std::uint64_t WatchUs();
std::uint64_t DeadUs();
std::uint64_t OverloadBytes();
/// 中继保活间隔，默认 `DeadUs()/3`（8s）。
std::uint64_t KeepUs();
/// 自检覆盖跳跃间隔 / 新口宽限。参数 0 表示该项用默认。
void SetHop(std::uint64_t hop_us, std::uint64_t grace_us);
std::uint64_t HopUs();
std::uint64_t HopGraceUs();
/// pcli-fwd/1 魔数。
extern const char kFwdMagic[5];
/// 转发层版本。
const std::uint8_t kFwdVer = 1;
/// Hub 对 hello 的成功标记（`HY2F | 0x80`）。
const std::uint8_t kFwdOk = 0x80;
/// 转发数据 / 保活。
const std::uint8_t kFwdData = 1;
const std::uint8_t kFwdKeep = 2;
/// 未知源端口短头：中继不新开槽，带观察对端交给 hub；AEAD 通过后 hub 回 rebind。
const std::uint8_t kFwdUnbound = 3;
/// hub→中继：更新已有 path_tag 的下行对端（组内公网口跳跃）。
const std::uint8_t kFwdRebind = 4;

/// 控制流（双向流 0）消息类型。帧：type(1) | len(2, 大端) | body。
enum CtlType {
  kCtlAuth = 1,
  kCtlOk = 2,
  kCtlErr = 3,
  kCtlPathAssign = 4,
  kCtlPathRevoke = 5,
  kCtlPathOk = 6,
  kCtlClose = 7,
  /// C→H：[flow_paths(1..8)]；跨中继扩展追加 [1, relay_ports(1..4)]，H→C 原样确认。
  kCtlFlow = 8,
  /// C→H：8 字节大端 rx_Bps（字节/秒，0 不发）。仅能降低本会话份额，Hub 侧夹紧；Hub 不回 ACK。
  kCtlRxRate = 9
};

/// Hub 侧接收客户端声明 rx_bps 的下限（1 Mbps = 125000 B/s）。
const std::uint64_t kRxFloor = 125000ull;

enum CtlCode { kCodeBadAuth = 1, kCodeProto = 4 };

struct CtlMsg {
  std::uint8_t type;
  std::string body;
  CtlMsg() : type(0) {}
};

bool PutCtl(std::uint8_t type, const std::string& body, std::string* out);
/// 1 取到，0 还不完整，-1 格式错。
int TakeCtl(std::string* buf, CtlMsg* out);
/// 口令常量时间比较。
bool SameToken(const std::string& a, const std::string& b);

/// 中继听口 → 公网端口段（防火墙 DNAT）。hello 尾部可选携带。
struct PubRange {
  std::uint16_t listen;
  std::uint16_t pub_start;
  std::uint8_t pub_n;
  PubRange() : listen(0), pub_start(0), pub_n(1) {}
};
inline bool operator==(const PubRange& a, const PubRange& b) {
  return a.listen == b.listen && a.pub_start == b.pub_start && a.pub_n == b.pub_n;
}
inline bool operator!=(const PubRange& a, const PubRange& b) { return !(a == b); }

/// pcli-fwd/1 hello：`HY2F | ver | token_len | token | listen_n | ports(BE)`，
/// 可选尾部 `map_n | (listen(2)|pub_start(2)|pub_n(1))*map_n`。
bool PutFwdHello(const std::string& token, const std::vector<std::uint16_t>& ports,
                 std::string* out);
bool PutFwdHello(const std::string& token, const std::vector<std::uint16_t>& ports,
                 const std::vector<PubRange>& pubs, std::string* out);
/// 1 取到，0 不是 HY2F，-1 格式错。pubs 非空时解析可选公网表；缺省忽略尾部。
int TakeFwdHello(const std::uint8_t* p, std::size_t n, std::string* token,
                 std::vector<std::uint16_t>* ports);
int TakeFwdHello(const std::uint8_t* p, std::size_t n, std::string* token,
                 std::vector<std::uint16_t>* ports, std::vector<PubRange>* pubs);
bool PutFwdOk(std::string* out);
bool IsFwdOk(const std::uint8_t* p, std::size_t n);
/// type=1 数据 / type=2 保活。payload 可空。
bool PutFwdFrame(std::uint8_t type, std::uint32_t tag, const std::uint8_t* p, std::size_t n,
                 std::string* out);
/// 1 取到，0 不像转发帧，-1 太短。payload 指向 p 内部。
int TakeFwdFrame(const std::uint8_t* p, std::size_t n, std::uint8_t* type, std::uint32_t* tag,
                 const std::uint8_t** payload, std::size_t* pn);
/// type=3：listen(2)|peer_ip(4)|peer_port(2)|payload。
bool PutFwdUnbound(std::uint16_t listen, std::uint32_t peer_ip_be, std::uint16_t peer_port,
                   const std::uint8_t* p, std::size_t n, std::string* out);
int TakeFwdUnbound(const std::uint8_t* p, std::size_t n, std::uint16_t* listen,
                   std::uint32_t* peer_ip_be, std::uint16_t* peer_port, const std::uint8_t** payload,
                   std::size_t* pn);
/// type=4：tag(4)|peer_ip(4)|peer_port(2)。
bool PutFwdRebind(std::uint32_t tag, std::uint32_t peer_ip_be, std::uint16_t peer_port,
                  std::string* out);
int TakeFwdRebind(const std::uint8_t* p, std::size_t n, std::uint32_t* tag,
                  std::uint32_t* peer_ip_be, std::uint16_t* peer_port);
/// uint16 分配回绕：跳过 0 和 used 里已占用的值。满了返回 0。
std::uint16_t TakeU16(std::uint16_t* next, const std::uint16_t* used, int nused);

/// PATH_ASSIGN / PATH_REVOKE 一条：role(1) ip(4) port(2) nport(1) listen(2)。
/// listen=0：port..port+nport-1 是真实听口池（H8 旧语义，每口一条路径）。
/// listen!=0：port..port+nport-1 是该听口的公网 DNAT 别名；客户端每听口一条逻辑路径，组内换公网口不探新 path。
struct PathHop {
  std::uint8_t role;
  std::uint32_t ip_be;
  std::uint16_t port;
  std::uint8_t nport;
  /// 中继真实听口；0 表示旧表（无公网别名）。
  std::uint16_t listen;
  PathHop() : role(0), ip_be(0), port(0), nport(1), listen(0) {}
};

/// 表：count(1) + 重复 PathHop。
bool PutPathTable(const std::vector<PathHop>& hops, std::string* out);
/// 1 取到，-1 格式错。
int TakePathTable(const std::string& body, std::vector<PathHop>* out);
bool PutPathOk(std::uint32_t ip_be, std::uint16_t port, std::string* out);
int TakePathOk(const std::string& body, std::uint32_t* ip_be, std::uint16_t* port);
/// kCtlRxRate 消息体编解码（8 字节大端 rx_Bps）；解码将值夹紧到 [kRxFloor, UINT64_MAX]，长度≠8 返回 -1。
bool PutRxRate(std::uint64_t rx_bps, std::string* out);
int TakeRxRate(const std::string& body, std::uint64_t* rx_bps);
/// 自检测试钩子：模拟不认识 kCtlRxRate 的旧 Hub（忽略该类型消息）。
void SetIgnoreRxRateForTest(bool ignore);
bool IgnoreRxRateForTest();

/// 启动轻量自检：纯内存控制帧、路径表与转发帧编解码检查（无 socket / 磁盘 / 时序依赖）。失败打 stderr。
bool SelfCheck();
/// 完整回环自检：控制帧 + 真实 socket 回环 TCP/UDP + 多中继 / 跳端口 / 切换。由 hy2m_sim 或显式自检调用。
bool FullSelfCheck();
/// 完整角色 / CID 重排回归，由 hy2m_sim 调用，不增加生产启动等待。
bool RelayRolesCheck();
/// 随机起步、映射去重与组内跳跃回归，仅显式仿真调用。
bool PortHopCheck();
/// 同 IP 两个独立中继的下行亲和回归，由 hy2m_sim 显式调用。
bool RelayAffinityCheck();
/// 跨中继等端口 TCP/UDP 与拓扑变化回归，仅显式仿真调用。
bool RelayStripeCheck();
/// PCLI PATCH: 启用可疑路径闸门 / 重注入（及预算冗余）后的条带与中继死亡回归，仅显式仿真调用。
bool MpStripeCheck();
/// PCLI PATCH（mpquic-opt 第 5 项）：hub 手动组上限钳住下行（bbr）。
bool RelayDownCapCheck();
/// PCLI PATCH（路径存活）：空闲/单向接收/死亡清理回归（约 80s）；fix=false 只打印对照计数。
bool PathIdleCheck(bool fix);
/// 慢读与暂停读取的真实 QUIC 回归，仅显式仿真调用。
bool BackpressureCheck();
/// 客户端 down_mbps（kCtlRxRate）回环与兼容性回归，仅显式仿真调用。
bool RxRateCheck();

/// 一个 IPv4 目的（中继或直连 hub）。
struct Dest {
  std::uint32_t ip_be;
  std::uint16_t port;
  Dest() : ip_be(0), port(0) {}
};

/// 拨号参数。auth 是口令，不写日志。
struct Cfg {
  std::string auth;
  std::string sni;
  std::string ca_file;
  std::string egress;
  std::string cc;
  /// 外层 Salamander 口令（中继听口），空为不混淆。不写日志。
  std::string obfs;
  /// 空 = h3；`pcli-hy2m/1` 为历史 ALPN。
  std::string alpn;
  std::uint32_t server_be;
  /// 握手目的口；ports 空时只用这一口（单端口多源端口）。
  std::uint16_t port;
  /// 目的口列表。空则 {port}。多于 1 口时每条路径打一个目的口。
  std::vector<std::uint16_t> ports;
  /// H3：上行中继。非空时数据面打这些地址，不用 server/port。
  std::vector<Dest> up;
  /// H3：下行中继。空则与 up 相同。
  std::vector<Dest> down;
  /// 合计绑定上限，1..kMaxActive；0 表示单口缺省 4、多口 min(n, 8)。
  int paths;
  /// 上行 / 下行分别绑定；0 表示按 paths 和角色均分。两者之和 ≤ paths（已校验）。
  int paths_up;
  int paths_down;
  /// 上行及 flow-path 下行每流路径数，1..8；0=缺省 4。
  int flow_paths;
  /// 空 / flow-path：单中继下行；relay-stripe：跨中继等端口条带。
  std::string transport_mode;
  /// relay-stripe 每中继使用 1..4 口；0 同缺省 1。
  int relay_ports;
  /// 同出站并行 QUIC 会话池大小，1..8；0/1 表示单会话（默认）。
  int sessions;
  /// 池内定期跳跃间隔微秒。0=缺省 kHopUs。
  std::uint64_t hop_us;
  /// cc=brutal 时的上行字节/秒。
  std::uint64_t tx_bps;
  /// 客户端声明的下行上限字节/秒（0=不声明）；仅通知 Hub 压低本会话下行份额。
  std::uint64_t rx_bps;
  bool insecure;
  /// 上行可疑路径闸门 / 重注入 / 冗余，默认全关。
  MpCfg mp;
  Cfg()
      : server_be(0),
        port(0),
        paths(0),
        paths_up(0),
        paths_down(0),
        flow_paths(0),
        relay_ports(1),
        sessions(1),
        hop_us(0),
        tx_bps(0),
        rx_bps(0),
        insecure(false) {}
  /// 去重后的路径目的（up∪down，否则 server+ports）。
  void CollectDests(std::vector<Dest>* out) const;
  /// 实际开的路径数（单口多源端口与 mpq 相同）。
  int ActivePaths() const;
  /// 该角色要绑定的套接字数。
  int BindWant(std::uint8_t role) const;
  /// 每流路径数，1..kMaxFlowPaths。
  int FlowWant() const;
};

/// 客户端本地发送侧路径/拥塞快照（自检 / debug）；id=0 是合法路径。
struct PathSnap {
  std::uint16_t port = 0;
  /// 当前公网拨号端口与防火墙后的真实听口（0 表示无映射）。
  std::uint16_t dial_port = 0;
  std::uint16_t listen_port = 0;
  std::uint16_t src = 0;
  bool up = false;
  std::uint64_t bytes_sent = 0;
  std::uint64_t bytes_recv = 0;
  /// kRoleUp / kRoleDown 位或。
  std::uint8_t role = 0;
  std::uint32_t ip_be = 0;
  std::uint64_t session_id = 0;
  std::uint64_t id = 0;
  /// 仅匹配到本 socket 的真实 QUIC path 且 quality 可读时为 true。
  bool valid = false;
  bool retiring = false;
  bool revoked = false;
  bool backup = false;
  std::uint64_t rtt_us = 0;
  std::uint64_t rtt_min_us = 0;
  std::uint64_t rtt_sample_us = 0;
  std::uint64_t rtt_variation_us = 0;
  std::uint64_t cwnd = 0;
  std::uint64_t bytes_in_flight = 0;
  std::uint64_t pacing_bytes_s = 0;
  std::uint64_t receive_bytes_s = 0;
  /// 本地发送路径由 ACK 确认的累计字节；不是接收端应用按序读取量。
  std::uint64_t delivered_bytes = 0;
  /// 当前判丢字节，虚假丢包确认后可回减；差分采样不得无符号下溢。
  std::uint64_t lost_bytes = 0;
  /// QUIC 交付带宽样本，不将应用或路径受限时的低样本当作容量上限。
  std::uint64_t bandwidth_estimate_bytes_s = 0;
  bool bandwidth_sample_path_limited = false;
  /// QUIC 调度检查计数，含控制发送机会，不能等同业务包或载荷分担。
  std::uint64_t scheduler_polled = 0;
  std::uint64_t scheduler_selected = 0;
  std::uint64_t scheduler_pacing_blocked = 0;
  std::uint64_t scheduler_cwnd_blocked = 0;
  /// 仅 Brutal 有效；其它算法为零。目标不含丢包补偿。
  std::uint64_t brutal_target_bytes_s = 0;
  std::uint64_t brutal_ack_per_mille = 0;
  std::uint64_t sent_pkts = 0;
  std::uint64_t lost_pkts = 0;
  std::uint64_t timer_losses = 0;
  std::uint64_t spurious_losses = 0;
  std::uint64_t max_reorder_delay_us = 0;
  std::uint64_t max_reorder_gap = 0;
  /// 可疑路径闸门（mp.suspect）：当前是否可疑 / 被闸、累计进入可疑次数、从此路径建的副本包数。
  bool mp_suspect = false;
  bool mp_gated = false;
  std::uint64_t mp_suspect_count = 0;
  std::uint64_t mp_copy_pkts = 0;
  /// 端口质量（mp.quality）：0 good / 1 degraded / 2 isolated；窗口丢包率 ‰，样本不足为 -1。
  int quality = 0;
  int quality_loss_pml = -1;
};

class Session;
class Flow;

/// 一条变体流：TCP 是 QUIC 双向流，UDP 是数据报会话号。
class Link {
 public:
  Link();
  ~Link();
  net::Socket Fd() const;
  /// 0 还在握手，1 可以转发，-1 失败。
  int Drive();
  int WaitMs() const;
  bool WantWrite() const;
  bool Ready() const;
  bool Failed() const;
  bool CanWrite() const;
  int Write(const std::uint8_t* data, std::size_t n);
  int Read(std::uint8_t* data, std::size_t n);
  bool PeerFin() const;
  bool RxPending() const;
  void ShutdownWrite();
  int SendDatagram(const std::uint8_t* data, std::size_t n);
  int RecvDatagram(std::uint8_t* data, std::size_t cap);

 private:
  friend class Pool;
  Session* sess_;
  Flow* flow_;
  bool owned_;
  Link(const Link&);
  Link& operator=(const Link&);
};

/// 多会话（sessions > 1）槽位负载快照，供 PickSessionSlot 决策。
struct SessionSlotLoad {
  /// 该槽位是否已有存活 Session。
  bool exists;
  /// 该槽位是否已达流数上限，不可再接新流。
  bool full;
  /// 当前未失败、非孤儿的活跃流数。
  int active_flows;
  /// 最近 0.5~1.0 秒内的收发总字节数。
  std::uint64_t recent_bytes;
  SessionSlotLoad() : exists(false), full(false), active_flows(0), recent_bytes(0) {}
};

/// 多会话（sessions > 1）槽位选择：
/// 1) 优先已创建且无活跃流（active_flows == 0）的空闲槽位（免握手延迟、避免大流撞车）；
/// 2) 其次尚未创建的空槽位（按需扩容，避免并发流挤进同一会话）；
/// 3) 所有槽位均已有活跃流时，按近期流量（<64KiB 视为 0，区分满速大流与空闲长连）
///    优先，其次按活跃流数最少，最后按 start 起的轮询顺序打破平局。
int PickSessionSlot(const SessionSlotLoad* slots, int count, int start);

class Pool {
 public:
  Pool();
  ~Pool();
  Link* OpenTcp(const Cfg& cfg, const std::string& host, std::uint16_t port);
  Link* OpenUdp(const Cfg& cfg, const std::string& host, std::uint16_t port);
  void DriveAll(const std::vector<net::PollFd>* pfds = 0, bool recv = true);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  int WaitMs() const;
  void SetEgress(const std::string& iface);
  void DropAll();
  void Prune(const std::vector<std::pair<std::uint32_t, std::uint16_t> >& active);
  int SessionCount() const;
  /// 当前会话里收发都大于 0 的路径数（取各会话最大）。
  int BidirPaths() const;
  void Snap(std::vector<PathSnap>* out) const;
  /// debug 会话 JSON 数组；路径拥塞指标是客户端本地发送侧，不是 hub 下行。
  std::string SessionsJson() const;
  /// 自检：看门狗触发次数（探 bootstrap）。
  int WatchCount() const;
  /// 自检：定期跳跃次数。
  int HopCount() const;
  /// 自检：立刻尝试跳一口。
  bool HopOnce();

 private:
  struct Impl;
  Impl* impl_;
  Session* Grab(const Cfg& cfg);
  Link* OpenFlow(const Cfg& cfg, bool udp, const std::string& host, std::uint16_t port);
  Pool(const Pool&);
  Pool& operator=(const Pool&);
};

/// 中继（H3）。pcli-hy2d --mode relay 与 SelfCheck 共用。不解密、不拨网站。
struct RelayCfg {
  std::uint32_t listen_be;
  std::uint16_t port;
  std::vector<std::uint16_t> ports;
  std::uint32_t hub_be;
  std::uint16_t hub_port;
  std::string token;
  /// 对 PCLI 听口的外层 Salamander 口令，空为不混淆。须与客户端 obfs 相同。
  std::string obfs;
  /// 可选公网 DNAT 别名表。非空时 hello 带给 hub。
  std::vector<PubRange> pub_map;
  /// 为 true 时把 pub_map 里的公网口也 bind（无防火墙的回环自检）；生产 DNAT 保持 false。
  bool bind_pubs;
  /// 对客户端侧每听口 UDP socket 的内核 fq 发送 pacing 上限（字节/秒，0=不限）。
  /// 仅 Linux `SO_MAX_PACING_RATE` 生效，用于抑制宿主机短停顿恢复瞬间的微突发丢包。
  std::uint64_t client_pace_bps;
  RelayCfg() : listen_be(0), port(0), hub_be(0), hub_port(0), bind_pubs(false), client_pace_bps(0) {}
};

class Relay {
 public:
  struct Impl;
  Relay();
  ~Relay();
  bool Start(const RelayCfg& cfg);
  /// Asio 服务循环；1..16 个工作线程，收到 SIGINT/SIGTERM 后停止并回收。
  bool Run(int workers);
  /// 请求停止服务循环；可由非 owner 线程调用。
  void Stop();
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  void Drive(const std::vector<net::PollFd>* pfds);
  int WaitMs() const;
  std::uint16_t ListenPort() const;
  std::vector<std::uint16_t> ListenPorts() const;
  /// 已收到 hub 的 HY2F/0x80。
  bool Ready() const;

 private:
  Impl* impl_;
  Relay(const Relay&);
  Relay& operator=(const Relay&);
};

/// Hub 按中继注册源 IPv4 共享的下行 Brutal 目标；同 IP 的所有端口共用预算。
struct RelayDownRate {
  std::uint32_t ip_be;
  std::uint64_t bps;
  RelayDownRate() : ip_be(0), bps(0) {}
};

/// 注册源 IPv4 与客户端可达发布地址分离；授权和节点预算仍按注册源匹配。
struct RelayAdvertise {
  std::uint32_t source_be;
  std::uint32_t public_be;
  RelayAdvertise() : source_be(0), public_be(0) {}
};

/// 主节点（H1/H2 直连验收；H3 同时收 pcli-fwd/1）。pcli-hy2d --mode hub 与 hy2m_sim / SelfCheck 共用。
struct HubCfg {
  std::uint32_t listen_be;
  /// 首口；ports 空时听这一口（0 = 系统分配）。
  std::uint16_t port;
  /// 监听口列表。空则 {port}。元素 0 表示该槽系统分配。
  std::vector<std::uint16_t> ports;
  /// 显式上行中继 IPv4（网络序）；两角色表均空时保留自动分配。
  std::vector<std::uint32_t> relay_up;
  /// 显式下行中继 IPv4（网络序）；启用显式模式时两表均须非空。
  std::vector<std::uint32_t> relay_down;
  /// 非空时按节点容量分配新流与发送预算；跨路径、会话和服务端 worker 共享。
  std::vector<RelayDownRate> relay_down_rates;
  /// 可选中继发布地址映射；不改变注册源身份或转发回程地址。
  std::vector<RelayAdvertise> relay_advertise;
  /// 仅 hub 的 relay-stripe 下行：空/legacy 保留旧调度，eat 启用服务时间评分。
  std::string stripe_scheduler;
  std::string cert_file;
  std::string key_file;
  std::string token;
  std::string cc;
  /// 空 = h3；`pcli-hy2m/1` 与客户端历史 ALPN 一致。
  std::string alpn;
  /// cc=brutal 时 hub 发送（客户端下行）字节/秒。
  std::uint64_t tx_bps;
  /// 默认关闭；仅显式 Brutal 节点预算使用全局连接分配。
  bool relay_adapt;
  /// 下行可疑路径闸门 / 重注入 / 冗余，默认全关（`--mp-*`）。
  MpCfg mp;
  /// PCLI PATCH（mpquic-opt 第 5 项）：非 brutal 下的手动组上限（`--relay-down-cap-mbps IP=N`）。
  /// 每个客户端连接经该中继 IP 的全部下行路径 pacing 之和不超过 bps；空 = 不限（默认）。
  std::vector<RelayDownRate> relay_down_caps;
  HubCfg() : listen_be(0), port(0), tx_bps(0), relay_adapt(false) {}
};

class Hub {
 public:
  struct Impl;
  Hub();
  ~Hub();
  bool Start(const HubCfg& cfg);
  /// Asio 服务循环；每个 QUIC 上下文固定归属一个工作线程。
  /// 运行期异常返回 false；返回前停止并等待全部 owner，随后可以安全析构。
  bool Run(int workers);
  /// 请求停止服务循环；可由非 owner 线程调用。
  void Stop();
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  void Drive(const std::vector<net::PollFd>* pfds);
  int WaitMs() const;
  std::uint16_t ListenPort() const;
  std::vector<std::uint16_t> ListenPorts() const;
  int ConnCount() const;
  /// 热切：已认证会话 PATH_ASSIGN 新下行，再 PATH_REVOKE 当前下行。没有可换中继则 false。
  bool SwitchDown();
  /// 自检：暂缓 AUTH 时 PATH_ASSIGN；false 后给已认证空表会话补派。
  void HoldAssign(bool hold);
  /// 自检：已认证且未标死的中继数。
  int FwdAlive() const;
  /// 自检：已标死的中继数。
  int FwdDead() const;
  /// 自检：中继 listen / assigned 表，便于看 SwitchAway 是否对上。
  std::string FwdDebug() const;
  /// 自检：当前派表里第一条下行 listen 口。
  std::uint16_t AssignedDownPort() const;
  /// 自检：把该 listen 口对应中继的 last_us 拨到死亡线外，下一轮 ReapDead 换路。
  bool AgeListen(std::uint16_t port);

 private:
  Impl* impl_;
  Hub(const Hub&);
  Hub& operator=(const Hub&);
};

}  // namespace hy2m
}  // namespace pcli
