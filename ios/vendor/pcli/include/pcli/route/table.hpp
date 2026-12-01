#pragma once

#include "pcli/net/hy2m_mp.hpp"
#include "pcli/net/mpq.hpp"
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif
#include "pcli/route/dns_upstream.hpp"
#include "pcli/route/fake_ip.hpp"
#include "pcli/route/ruleset.hpp"
#include "pcli/route/v6_relay.hpp"
#ifdef _WIN32
#include "pcli/route/windows_config.hpp"
#endif

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pcli {
namespace json {
struct Json;
}  // namespace json
namespace xhttp {
struct Opts;
}  // namespace xhttp
namespace route {

enum DnsMode { kDnsForward = 0, kDnsSystem = 1 };

/// dns.unknown_domain：没命中明确直连/代理域名规则、也没命中 geosite 等已加载
/// 域名规则集时（DecideDomain 落到 route.final，rule_hit=false），怎么查 DNS、
/// 是否立刻按代理合成 Fake-IP。默认 proxy，兼容现状。
enum UnknownDomain {
  kUnknownProxy = 0,                 ///< 不查真实 DNS，按代理路径 Fake-IP / 选出站
  kUnknownResolveChina = 1,          ///< 查国内 DNS，再按应答 IP（geoip 等）选路
  kUnknownResolveRemote = 2,         ///< 查国外/远程 DNS，再按应答 IP 选路
  kUnknownBothPreferChina = 3,       ///< 同时查；A 集合有交集则按交集 IP；否则国内优先
  kUnknownBothPreferRemote = 4       ///< 同时查；有交集按交集 IP；否则国外优先
};

/// 配置字符串 → UnknownDomain。不认的名字返回 false。
bool ParseUnknownDomain(const std::string& text, int* out);
/// 枚举 → 配置字符串（proxy / resolve_china / …）。
const char* UnknownDomainName(int mode);

/// dns.fake_ip_filter_mode：blacklist=命中强制真 IP；whitelist=仅命中可 Fake。
enum FakeIpFilterMode {
  kFakeIpFilterBlacklist = 0,
  kFakeIpFilterWhitelist = 1
};

/// dns.fake_ip_filter 一条（已规范化小写）。
struct FakeIpFilterEntry {
  enum Kind { kExact = 0, kSuffix = 1, kKeyword = 2, kRuleSet = 3 };
  Kind kind;
  std::string value;
  FakeIpFilterEntry() : kind(kExact) {}
};

/// blacklist / whitelist。不认的名字返回 false。
bool ParseFakeIpFilterMode(const std::string& text, int* out);
const char* FakeIpFilterModeName(int mode);
/// 解析一条 filter：exact / +.suf|*.suf|.suf / keyword:x|*x* / rule-set:tag。
bool ParseFakeIpFilterItem(const std::string& text, FakeIpFilterEntry* out);


/// 规则条件里的网络（与 IP 协议号一致）。0 表示不知道 / 不限。
enum FlowNet { kFlowNetAny = 0, kFlowNetTcp = 6, kFlowNetUdp = 17 };

/// 规则条件里的协议（位集，同 sing-box 的 protocol）。TCP 靠首包嗅探，UDP 靠 net::SniffUdp。
enum FlowProto { kFlowProtoNone = 0, kFlowProtoTls = 1, kFlowProtoHttp = 2,
                 kFlowProtoQuic = 4, kFlowProtoDns = 8 };

/// 一条流除目的地址 / 域名之外的信息，给带 port / source_* / network / protocol 条件的规则用。
/// 不知道的填 0：带对应条件的规则就不命中（同 sing-box）。
struct FlowInfo {
  std::uint16_t dst_port;
  std::uint32_t src_be;
  std::uint16_t src_port;
  int network;
  int protocol;
  FlowInfo() : dst_port(0), src_be(0), src_port(0), network(kFlowNetAny), protocol(kFlowProtoNone) {}
};

/// 端口闭区间。
struct PortRange {
  std::uint16_t lo;
  std::uint16_t hi;
};

/// IPv4 CIDR，network 为主机序。
struct CidrV4 {
  std::uint32_t network;
  int prefix;
};

/// sing-box 的 port / port_range / source_ip_cidr / source_port(_range) / network / protocol。
/// 各类之间是"且"，同一类里多个值是"或"；空表示不限。
struct RuleCond {
  std::vector<PortRange> ports;
  std::vector<CidrV4> src_cidrs;
  /// IPv6 三期：v6 源网段（v6 客户端在栈里是 100.127 内部地址，匹配时经 V6Edge 还原）。
  std::vector<IpRange6> src_cidrs6;
  std::vector<PortRange> src_ports;
  int network;
  int protocols;
  RuleCond() : network(kFlowNetAny), protocols(kFlowProtoNone) {}
  bool Empty() const {
    return ports.empty() && src_cidrs.empty() && src_cidrs6.empty() && src_ports.empty() && network == kFlowNetAny &&
           protocols == kFlowProtoNone;
  }
};

/// IPv6 三期：内部 v4 源地址（100.127/16）→ 客户端原 v6 地址。V6Edge 装上时注册，没装时为空。
typedef bool (*V6SourceFn)(std::uint32_t be_addr, std::uint8_t out[16]);
void SetV6SourceFn(V6SourceFn fn);
bool V6SourceOf(std::uint32_t be_addr, std::uint8_t out[16]);

/// 一条连接该走哪个 outbound。allow 为假表示拒绝。
/// trojan、vless、vmess 的 UDP 走各自的 TCP 隧道。ss2022 的 UDP 是到代理端口的数据报。
/// socks5 的 UDP 走 associate。http 没有 UDP。ICMP 只在 direct 上转发。
struct Decision {
  std::string outbound;
  std::string type;
  std::string domain;
  bool allow;
  /// 仅在命中显式规则时为真；落到 final_ 时为假。
  bool rule_hit;
  /// 命中的 rules_ 下标；kRuleFinal / kRuleGlobal / kRuleDirect 见 Table。
  int rule;
  /// 被解析的组名（selector / urltest / balancer / GLOBAL）；直接点名具体出站时为空。
  std::string via;
#if defined(PCLI_HAS_TCPMESH)
  /// tcpmesh 出站完整配置（仅 type == "tcpmesh" 时填充）。
  tcpmesh::ClientCfg tcpmesh_cfg;
#endif
  Decision();
};

/// 路由分析（GET /pcli/route/explain）里一条规则的判断过程。
struct RouteTraceStep {
  int index;
  std::string type;
  std::string payload;
  std::string outbound;
  /// 规则附带条件（端口 / 网络 / 来源 / 协议）的人读形式；空表示没有条件。
  std::string cond;
  /// 条件是否满足（不满足时不看目的）。
  bool cond_ok;
  bool hit;
  /// 命中的具体条目，如 "geosite-cn srs-suffix:blackberry.com"、"cidr:1.0.1.0-1.0.3.255"。
  std::string matched;
  RouteTraceStep() : index(0), cond_ok(true), hit(false) {}
};

/// 路由分析的完整轨迹。由真实决策函数（MatchRules / DecideV6Literal）边判边写，不另写一套逻辑。
struct RouteTrace {
  /// rule / global / direct（clash 模式）。
  std::string mode;
  /// 参与域名规则匹配的名字：输入的域名、Fake-IP 反查到的域名、或学到的 IP→域名。
  std::string host;
  /// 目的种类：domain / ipv4 / ipv6 / fake-ip / fake-ip6。
  std::string kind;
  /// 特殊情况说明（fake-ip 未映射、私网 v6、无 v6 出口等）。
  std::vector<std::string> notes;
  std::vector<RouteTraceStep> steps;
  bool final_used;
  /// geosite-cn 里的 Google 域名被 Steer 改走 route.final。
  bool steered;
  std::string pre_steer;
  RouteTrace() : final_used(false), steered(false) {}
};

/// hysteria2mesh 一条中继地址（网络序 IP、主机序端口）。
struct MeshHop {
  std::uint32_t ip_be;
  std::uint16_t port;
  MeshHop() : ip_be(0), port(0) {}
};

#if defined(PCLI_HAS_TCPMESH)
/// tcpmesh 单条中继草稿（加载时在 FinishTcpMesh 中校验并规范化）。
struct TcpMeshRelayDraft {
  std::string tag;
  std::string addr;
  std::string role;
  std::string sni;
  std::string subflows_up_text;
  std::string subflows_down_text;
  std::string relay_group_text;
  bool has_subflows_up;
  bool has_subflows_down;
  bool has_relay_group;
  TcpMeshRelayDraft()
      : has_subflows_up(false), has_subflows_down(false), has_relay_group(false) {}
};
#endif

/// 加载时的出站草稿。password 只留在内存，不写日志。
struct OutboundDraft {
  std::string name;
  std::string type;
  std::string server;
  std::string port_text;
  std::string password;
  std::string sni;
  std::string ca_file;
  std::string flow;
  std::string packet_encoding;
  std::string security;
  /// vless 的 `reality` 对象：public_key 为 base64url，short_id 为十六进制（加载时再解码）。
  bool has_reality;
  std::string reality_public_key;
  std::string reality_short_id;
  /// `reality.fingerprint`（chrome / firefox / safari / edge / ios / random），加载时规范化。
  std::string reality_fingerprint;
  std::string alter_id;
  std::string method;
  std::string username;
  std::string uuid;
  std::string alpn;
  std::string network;
  std::string path;
  std::string host;
  /// xhttp 上行模式：草稿里是原文（auto / stream-one / stream-up / packet-up），出站里是解析后的名字。
  std::string xhttp_mode;
  /// xhttp 的 `extra`（Xray xhttpSettings，对象或 JSON 字符串）原文。
  std::shared_ptr<json::Json> xhttp_extra;
  std::string obfs_type;
  std::string obfs_password;
  /// Hysteria2 下行，单位 Mbps。空表示不告诉对端（cc-rx 为 0）。
  std::string down_mbps;
  /// Hysteria2 上行，单位 Mbps。空表示不额外限速（仍用 BBR）。
  std::string up_mbps;
  /// Hysteria2 客户端（上行）拥塞控制：bbr（默认）| cubic | reno | brutal（需 up_mbps，按该速率固定发送）。
  std::string cc;
  /// hy2/TUIC 同时打开的 QUIC 条数原文（空=1）。
  std::string conns_text;
  /// hy2/TUIC 端口列表原文，如 "21443,21444-21450"。
  std::string ports_text;
  std::string hop_ports_text;
  /// hysteria2mesh 活跃路径数原文（空=4）。
  std::string paths_text;
  std::string paths_up_text;
  std::string paths_down_text;
  std::string flow_paths_text;
  std::string transport_mode;
  std::string relay_ports_text;
  std::string sessions_text;
  std::string hop_s_text;
  /// hysteria2mesh `mp` 对象（可疑路径闸门 / 重注入 / 冗余），已按键解析；范围在 FinishHy2m 检查。
  hy2m::MpCfg mesh_mp;
  /// hysteria2mesh 上行 / 下行中继原文（`IP:PORT` / `IP:A-B`）。
  std::vector<std::string> mesh_up;
  std::vector<std::string> mesh_down;
  /// hy2meshlite 自适应轻量 XOR FEC 开关（默认 true）。
  bool mesh_fec;
#if defined(PCLI_HAS_TCPMESH)
  /// tcpmesh 出站草稿字段（auth 只留内存，加载后擦除，不写日志）。
  std::string tcpmesh_auth;
  std::string tcpmesh_egress;
  std::string tcpmesh_fingerprint;
  std::vector<TcpMeshRelayDraft> tcpmesh_relays;
  std::string tcpmesh_stripe;
  bool tcpmesh_failover_up;
  std::string tcpmesh_stream_win_mb_text;
  std::string tcpmesh_session_mem_mb_text;
  bool tcpmesh_lazy_scale;
  std::string tcpmesh_rotate_s_text;
  tcpmesh::ClientCfg tcpmesh_cfg;
#endif
  /// hy2/TUIC 的 MPQUIC 隧道（`mpquic` 对象）原文。mpq_token 是口令，不写日志。
  bool has_mpq;
  std::string mpq_server;
  std::string mpq_ports;
  std::string mpq_sni;
  std::string mpq_ca;
  std::string mpq_token;
  std::string mpq_upstream;
  std::string mpq_reorder_ms;
  std::string mpq_down;
  std::string mpq_paths;
  std::string mpq_cc;
  /// `mpquic.alpn`：空=h3，或 `pcli-mpq/1`。
  std::string mpq_alpn;
  /// `mpquic.obfs` 对象：type 只认 salamander；password 是口令，不写日志。
  std::string mpq_obfs_type;
  std::string mpq_obfs_password;
  bool mpq_insecure;
  bool mpq_insecure_set;
  /// urltest / selector / balancer：成员名、探测 URL、间隔与容差原文（加载时再解析）。
  std::vector<std::string> members;
  /// selector：默认成员名（缺省则用 outbounds[0]）。
  std::string default_tag;
  /// balancer：Xray 式前缀（加载后展开进 members）。
  std::vector<std::string> prefixes;
  /// balancer：random / roundRobin / leastPing / leastLoad。
  std::string strategy_text;
  /// balancer：观测全失败时的出站名（Xray fallbackTag）。
  std::string fallback;
  /// leastLoad：expected / maxRTT 毫秒 / tolerance 原文 / baselines 毫秒。
  int load_expected;
  int load_max_rtt_ms;
  std::string load_tolerance_text;
  std::vector<int> load_baselines_ms;
  std::string url;
  std::string interval_text;
  std::string tolerance_text;
  /// wireguard：密钥为 base64 原文；allowed_ips 为 CIDR 原文。
  std::string private_key;
  std::string peer_public_key;
  std::string pre_shared_key;
  std::string local_address;
  std::vector<std::string> allowed_ips;
  std::string keepalive_text;
  std::string mtu_text;
  std::string wg_conf;
  bool route_allowed_ips;
  /// 前置代理（链式）：经这个出站或组去连本节点服务端。空表示直接连。
  std::string detour;
  bool tls;
  bool insecure;
  OutboundDraft();
};

/// IPv4 前缀。network 为主机序。
struct Cidr4 {
  std::uint32_t network;
  int prefix;
};

/// wireguard 出站（加载后不变）。密钥为 base64 原文，只在内存，不写日志。
struct WgOutbound {
  std::string name;
  /// Endpoint 主机名或点分 IP（运行时解析，握手连续失败时重新解析）。
  std::string server;
  /// 加载时解析到的地址，网络序；解析失败为 0。
  std::uint32_t server_be;
  std::uint16_t port;
  std::string private_key;
  std::string peer_public_key;
  /// 空表示没有 PresharedKey（全零）。
  std::string pre_shared_key;
  /// Interface Address，网络序（SNAT 源地址）。
  std::uint32_t local_be;
  std::vector<Cidr4> allowed;
  int keepalive_sec;
  int mtu;
  bool route_allowed_ips;
  /// 握手时间戳下限持久化文件（wg_conf 旁的 .stamp；内联 JSON 配置为空，不持久化）。
  std::string stamp_file;
  WgOutbound();
};

/// Trojan 拨号所需的服务器信息。
struct Proxy {
  std::string type;
  std::uint32_t server_be;
  std::uint16_t port;
  std::string password;
  std::string method;
  std::string username;
  std::string uuid;
  std::string alpn;
  std::string network;
  std::string path;
  std::string host;
  /// xhttp 上行模式：草稿里是原文（auto / stream-one / stream-up / packet-up），出站里是解析后的名字。
  std::string xhttp_mode;
  /// xhttp 的全部传输参数（extra / XMUX / downloadSettings），加载时按 Xray 补好缺省值。
  std::shared_ptr<const xhttp::Opts> xhttp_opts;
  std::string flow;
  std::string packet_encoding;
  std::string sni;
  std::string ca_file;
  /// REALITY 服务端公钥原文 32 字节；空表示普通 TLS。
  std::string reality_pbk;
  /// REALITY short id 原文，0–8 字节。
  std::string reality_sid;
  /// REALITY 浏览器指纹（tlsfp::Normalize 之后的名字），空则 picotls 原样。
  std::string reality_fp;
  std::string obfs_type;
  std::string obfs_password;
  /// 客户端接收速率，字节/秒。0 表示未知（认证头 cc-rx 为 0）。
  std::uint64_t rx_bps;
  /// 客户端发送速率上限，字节/秒。0 表示不额外限速。
  std::uint64_t tx_bps;
  /// Hysteria2 客户端拥塞控制名（bbr/cubic/reno/brutal，空=bbr）。
  std::string cc;
  /// hy2/TUIC 连接池大小，1–8，缺省 1。
  int conns;
  /// 各槽目的端口；空则全部用 port。
  std::vector<std::uint16_t> ports;
  /// Native Hysteria2 physical UDP destination ports, independent of pool slots.
  std::vector<std::uint16_t> hop_ports;
  bool hop_relay;
  /// hysteria2mesh：合计绑定上限，1..32；其它类型为 0。
  int paths;
  int paths_up;
  int paths_down;
  int flow_paths;
  std::string transport_mode;
  int relay_ports;
  int hy2m_sessions;
  int hop_s;
  /// hysteria2mesh 上行可疑路径闸门 / 重注入 / 冗余，默认全关。
  hy2m::MpCfg mesh_mp;
  /// hysteria2mesh H3：上行 / 下行中继。空表示直连 server:port。
  std::vector<MeshHop> mesh_up;
  std::vector<MeshHop> mesh_down;
  /// hy2meshlite 自适应轻量 XOR FEC 开关（默认 true）。
  bool mesh_fec;
#if defined(PCLI_HAS_TCPMESH)
  /// tcpmesh 出站完整配置（仅 type == "tcpmesh" 时有效）。
  tcpmesh::ClientCfg tcpmesh_cfg;
#endif
  /// hy2/TUIC 走 MPQUIC 隧道（ports 非空时开）。见 docs/mpquic.md。
  mpq::TunnelCfg mpq;
  /// 中继白名单里的上游名。
  std::string mpq_upstream;
  bool tls;
  bool insecure;
  Proxy();
};

/// 可拷贝的原子下标：探测线程 / API 写，各数据线程读。
struct AtomicIndex {
  std::atomic<std::size_t> v;
  AtomicIndex(std::size_t x = 0) : v(x) {}
  AtomicIndex(const AtomicIndex& o) : v(o.v.load(std::memory_order_relaxed)) {}
  AtomicIndex& operator=(const AtomicIndex& o) {
    v.store(o.v.load(std::memory_order_relaxed), std::memory_order_relaxed);
    return *this;
  }
  AtomicIndex& operator=(std::size_t x) {
    v.store(x, std::memory_order_relaxed);
    return *this;
  }
  operator std::size_t() const { return v.load(std::memory_order_relaxed); }
};

/// urltest / selector / balancer 出站组。winner 是 members 下标；未探测前为 0。
struct UrltestGroup {
  std::string name;
  std::vector<std::string> members;
  std::string url;
  std::string url_host;
  std::string url_path;
  int interval_sec;
  int tolerance_ms;
  std::uint16_t url_port;
  /// 探测 URL 是 https（内层 TLS，复用 tls::Session）。
  bool probe_tls;
  /// selector（手选，不探测）。
  bool selector;
  /// balancer：0=不是；1=random；2=roundRobin；3=leastPing；4=leastLoad。
  int strategy;
  std::string fallback;
  std::vector<std::string> prefixes;
  int load_expected;
  int load_max_rtt_ms;
  float load_tolerance;
  std::vector<int> load_baselines_ms;
  mutable AtomicIndex winner;
  /// roundRobin 游标（和 winner 分开：winner 是最近一次选中的成员下标）。
  mutable AtomicIndex rr;
  UrltestGroup();
};

/// observatory 一条出站的最近探测（probe 线程写，Decide 读）。
struct ObserveStatus {
  std::string tag;
  bool alive;
  int delay_ms;
  int avg_ms;
  int deviation_ms;
  int count_all;
  int count_fail;
  ObserveStatus()
      : alive(false), delay_ms(-1), avg_ms(-1), deviation_ms(-1), count_all(0), count_fail(0) {}
};

/// 顶层 observatory / burstObservatory。空 subject_selector 表示关闭。
struct ObservatoryConfig {
  std::vector<std::string> subject_selector;
  std::string probe_url;
  std::string url_host;
  std::string url_path;
  std::uint16_t url_port;
  int interval_sec;
  int sampling;
  int timeout_ms;
  bool enable_concurrency;
  bool probe_tls;
  bool burst;
  ObservatoryConfig();
};

enum BalancerStrategy {
  kBalNone = 0,
  kBalRandom = 1,
  kBalRoundRobin = 2,
  kBalLeastPing = 3,
  kBalLeastLoad = 4
};

/// leastLoad 候选（burst 采样统计）。
struct LoadNode {
  std::size_t idx;
  int delay_ms;
  int avg_ms;
  int deviation_ms;
  int count_all;
  int count_fail;
  LoadNode()
      : idx(0), delay_ms(-1), avg_ms(-1), deviation_ms(-1), count_all(0), count_fail(0) {}
};

/// leastLoad 配置（对照 Xray StrategyLeastLoadConfig）。
struct LeastLoadSettings {
  int expected;
  int max_rtt_ms;
  float tolerance;
  std::vector<int> baselines_ms;
  LeastLoadSettings() : expected(0), max_rtt_ms(0), tolerance(0) {}
};

/// experimental.clash_api / v2ray_api（同 sing-box）。二进制没编对应 API 时只解析不启用。
struct ApiConfig {
  /// clash_api.external_controller，"IPv4:PORT"。空表示关闭。
  std::string clash_listen;
  std::string secret;
  /// rule / global / direct
  std::string default_mode;
  std::string external_ui;
  std::string external_ui_download_url;
  /// pcli 扩展：POST /configs/geo 时在 work_dir 里 `sh -c` 跑的命令（例如插件的
  /// update_resources.sh，下完自己 SIGHUP）。空表示不支持。
  std::string geo_update_command;
  /// pcli 扩展：路由分析判断「进不进 TUN」的脚本（sh -c，工作目录 work_dir）。目的等参数走环境变量
  /// PCLI_DST / PCLI_PORT / PCLI_NET / PCLI_FAKE / PCLI_TUN，脚本 stdout 打一个 JSON 对象。
  /// 空时依次找 /usr/share/pcli/tun_explain.sh、work_dir/tun_explain.sh。
  std::string route_explain_command;
  /// 配置文件所在目录，geo_update_command 的工作目录。
  std::string work_dir;
  std::vector<std::string> allow_origin;
  bool allow_private_network;
  /// pcli 扩展（同 mihomo unified-delay）：测延迟时在同一条连接上发两次请求，只报第二次，
  /// 去掉 TCP / TLS 握手，和复用连接的 hy2 / TUIC 可比。
  bool unified_delay;
  /// v2ray_api.listen，"IPv4:PORT"。空表示关闭。
  std::string v2ray_listen;
  bool stats;
  /// 空表示全部。
  std::vector<std::string> stats_inbounds;
  std::vector<std::string> stats_outbounds;
  ApiConfig();
};

/// 只读出站视图（不含口令）。
struct OutboundInfo {
  std::string name;
  std::string type;
  std::string server;
  std::uint16_t port;
  bool udp;
  OutboundInfo() : port(0), udp(false) {}
};

/// 只读规则视图。type 用 Clash 名：IP-CIDR / DOMAIN / DOMAIN-SUFFIX / RuleSet / MATCH。
struct RuleInfo {
  std::string type;
  std::string payload;
  std::string outbound;
};

/// 一条延迟记录。ms<=0 表示超时/失败。time 为 Unix 秒。
struct DelayItem {
  std::int64_t time;
  int ms;
};

/// Clash 模式。
enum ClashMode { kModeRule = 0, kModeGlobal = 1, kModeDirect = 2 };

/// DNS 上游选择结果（dns.rules）。server 为 dns.servers 里的 tag（china / remote / 自定义）。
struct DnsChoice {
  std::string server;
  bool reject;
  bool hit;
  /// 非空：answer_ip 规则命中前置条件。server 的应答里 A 记录全部落在这些规则集才用，
  /// 否则用 fallback（从下一条规则继续判断的结果）。
  std::vector<std::string> check_sets;
  std::string fallback;
  DnsChoice();
};

/// 按配置顺序匹配 IP-CIDR / DOMAIN / DOMAIN-SUFFIX / rule_set，最后用 route.final。
class Table {
 public:
  Table();

  /// quiet：route/probe 等查询命令不打 INFO 摘要和 banner。
  bool LoadFile(const std::string& path, bool quiet = false);
#ifndef _WIN32  // Native Windows uses staged full-config reloads.
  /// 动态热重载 rule_set（只换规则集，不改 rules/dns/outbounds）。失败保留旧集。
  bool ReloadRuleSets(const std::string& path = "");
#endif
  ~Table();
  /// 热重载的结果。mode：incremental（只增删没被路由引用的节点/组）/ hot（快照原子换）/
  /// restart（改了只能重启才生效的字段）/ failed（新配置不对，旧的照用）。
  struct ReloadResult {
    std::string mode;
    std::string reason;
    std::uint64_t ticket = 0;
  };
#ifndef _WIN32
  /// 在调用线程里同步重读配置并热换（会做 getaddrinfo，别在数据线程里调）。
  /// config_wins：LuCI（SIGHUP / init.d reload）触发，selector 选中项以新配置为准，不迁移手选。
  ReloadResult HotReload(const std::string& path = "", bool config_wins = false);
  /// 需要整进程重启时调（后台线程里），由 main 设成 stack::RequestRestart。
  static void SetRestartHook(void (*fn)());
  std::uint64_t StartHotReload(bool config_wins = false);
#else
  /// Windows worker only loads; the data-plane owner validates and commits.
  struct ReloadCandidate {
    std::shared_ptr<Table> table;
    ReloadResult result;
    bool config_wins = false;
    bool force_restart = false;
  };
  std::uint64_t StartHotReload(bool config_wins = false, bool force_restart = false);
  bool TakeReloadCandidate(ReloadCandidate* out);
  std::string ReloadRestartReason(const Table& next) const;
  /// A restart result migrates candidate picks only; the owner then exchanges it.
  ReloadResult CommitReloadCandidate(ReloadCandidate* candidate);
  void CompleteReload(const ReloadResult& result);
  /// Owner-only, with all readers quiesced; call again to roll back. No logger side effects.
  void ExchangeConfiguration(Table* candidate);
  const WindowsTunConfig& WindowsTun() const { return windows_tun_; }
#endif
  /// Coalesced requests preserve config_wins (and Windows force_restart) by OR.
  /// A ticket is complete only after its owning reload outcome is published.
  bool ReloadDone(std::uint64_t ticket, ReloadResult* out) const;
  /// 每次换快照（hot / incremental）加一；各数据线程看到变了就收拢自己的连接池。
  bool LastSwapIncremental() const { return last_incr_.load(std::memory_order_acquire); }
  std::uint32_t ConfigEpoch() const { return config_epoch_.load(std::memory_order_acquire); }
  /// 当前配置里 hy2 / TUIC 节点的 (服务器, 端口)，网络序地址、主机序端口。连接池按它清理。
  void QuicEndpoints(std::vector<std::pair<std::uint32_t, std::uint16_t> >* out) const;
  /// 拿住当前快照（探测线程一轮之内用），放手前它不会被释放。
  std::shared_ptr<const void> Pin() const;
  /// 测试用：旧快照保留秒数。
  static int kGraceSec;
  std::size_t RetiredCount() const;
  /// 已加载的 rule_set 数量。
  std::size_t RuleSetCount() const;
  bool Loaded() const;
  DnsMode Mode() const;
  /// DNS 入站监听端口；-1 表示不监听。
  int DnsListenPort() const;
  /// DNS 入站绑定地址（点分 IPv4）。
  const std::string& DnsListenHost() const;
  /// 直连域名用的上游 DNS。
  const std::string& ChinaDns() const;
  /// 代理/其它域名用的上游 DNS。
  const std::string& RemoteDns() const;
  /// dns.servers（china / remote 总在）。按 tag 找，找不到返回空指针。
  const DnsServer* FindDnsServer(const std::string& tag) const;
  const std::vector<DnsServer>& DnsServers() const;
  /// DoT / DoH 校验证书附加的 CA 文件（dns.ca_file）。
  const std::string& DnsCaFile() const;
  /// dns.final 标签（无 dns.rules 时为空）。
  const std::string& DnsFinal() const;
  /// 是否配置了 dns.rules（为真时 DnsInbound 走 DecideDns）。
  bool HasDnsRules() const;
  /// 混合 Fake-IP（dns.fake_ip）。代理名本地合成 198.18，直连名仍问上游。
  bool FakeIpEnabled() const;
  bool ShouldFakeIp(const std::string& domain) const;
  /// dns.fake_ip_filter：命中策略见 FakeIpFilterMode。强制真 IP 时不合成、不改写 Fake。
  bool ForceRealIp(const std::string& domain) const;
  bool FakeIpFilterHit(const std::string& domain) const;
  int FakeIpFilterModeValue() const;
  std::size_t FakeIpFilterCount() const;

  /// dns.unknown_domain（见 UnknownDomain）。热重载随 Route 快照一起换。
  int UnknownDomainMode() const;
  /// 规则模式且 DecideDomain 未命中任何域名规则（含 geosite）。节点 hostname / canary 不算。
  bool IsUnknownDomain(const std::string& domain) const;
  bool IsFakeIp(std::uint32_t be_addr) const;
  std::uint32_t AllocFakeIp(const std::string& domain);
  /// 清 Fake-IP 池，并忘掉学到的 198.18 反查。
  void FlushFakeIp();
  bool FindFakeDomain(std::uint32_t be_addr, std::string* out) const;
  void RememberHostIp(const std::string& domain, std::uint32_t be_addr);
  std::uint32_t LookupHostIp(const std::string& domain) const;
  const std::string& FakeIpRangeText() const;
  unsigned FakeIpTtl() const;
  /// dns.ipv6（默认 false）：false 时 DNS 入站对 AAAA/HTTPS/SVCB 回空、并隐藏上游应答里的 AAAA，
  /// 让客户端回落到 IPv4 走 pcli。true 保持旧行为（pcli 仍没有 v6 数据通路）。
  bool DnsIpv6() const { return dns_ipv6_; }
  /// IPv6 二期：dns.ipv6 + dns.fake_ip 都开、且栈不是 system 时为真。
  /// 此时 TUN 收的 v6 包在边缘翻成 v4（见 stack/v6_edge），代理域名的 AAAA 回 Fake-IP v6。
  bool Ipv6Path() const;
  /// dns.fake_ip_range6 的网络地址（前 96 位有效，低 32 位放 v4 Fake-IP）。
  const std::uint8_t* FakeIp6Net() const { return fake6_net_; }
  const std::string& FakeIp6RangeText() const { return fake6_text_; }
  /// v4 Fake-IP → v6 Fake-IP（前缀 + 低 32 位）。
  void FakeIp6Of(std::uint32_t fake_be, std::uint8_t out[16]) const;
  /// v6 目的地址被拒的累计次数（私网 v6，或判直连但本机没有 v6 出口）。
  std::uint64_t V6DirectRejected() const { return v6_reject_.load(std::memory_order_relaxed); }
  /// IPv6 三期：判直连、经 pcli 用 AF_INET6 套接字直连出去的 v6 连接数（TCP + UDP 流）。
  std::uint64_t V6DirectCount() const { return v6_direct_.load(std::memory_order_relaxed); }
  void NoteV6Direct() const { v6_direct_.fetch_add(1, std::memory_order_relaxed); }
  /// IPv6 三期：直连域名的真实 AAAA 应答登记（v6 地址 → 域名，最多 4096 条，先进先出），
  /// 客户端再连这个 v6 地址时按域名走规则（不然只剩 IP 规则，会落到 final）。只在 Ipv6Path() 时用。
  void RememberDirectV6(const std::uint8_t addr[16], const std::string& domain);
  std::string DirectV6Domain(const std::uint8_t addr[16]) const;
  /// 直连域名的 AAAA 要不要回真实地址：Ipv6Path() 且本机有 v6 默认路由。
  bool RealAaaaAllowed(const std::string& qname) const;
  /// 出站 server 是主机名（非 IPv4 字面量）时为真，Fake-IP 跳过以免引导死锁。
  bool IsOutboundHost(const std::string& domain) const;

  Decision Decide(std::uint32_t be_addr) const;
  Decision DecideDomain(const std::string& domain) const;
  /// TUN / mixed 目的地址：Fake-IP 反查域名再 DecideDomain；未映射则拒绝。
  Decision DecideDest(std::uint32_t be_addr) const;
  Decision DecideDest(std::uint32_t be_addr, const FlowInfo& flow) const;
  /// v6 字面量目的（Fake-IP 池里以文本登记）。私网 → 拒绝；判直连且有 v6 出口 → direct（三期），
  /// 没有 v6 出口 → 拒绝（客户端回落 IPv4）；其余按规则走代理。
  Decision DecideV6Literal(const std::string& host, const FlowInfo& flow,
                           RouteTrace* trace = 0) const;
  /// 路由分析：target 为域名 / IPv4 / IPv6（含 Fake-IP），按 TUN 收到这个目的时的真实路径
  /// （DecideDest / DecideV6Literal / MatchRules）判断，同时把每条规则的判断写进 trace。
  Decision Explain(const std::string& target, const FlowInfo& flow, RouteTrace* trace) const;
  /// 组解析路径：name → 选中成员 →（selector 选中 urltest 时）再下一层。最后一项是具体出站。
  std::vector<std::string> GroupPath(const std::string& name) const;
  /// 同上，带端口 / 来源 / 网络 / 协议，规则里的条件才能命中。
  Decision Decide(std::uint32_t be_addr, const FlowInfo& flow) const;
  Decision DecideDomain(const std::string& domain, const FlowInfo& flow) const;
  /// 直接点名出站（或组，解析到当前成员）的 Decision，API 测速用；不过规则和 mode。
  Decision DecideOutbound(const std::string& name, const std::string& domain) const {
    return FromOutbound(name, domain);
  }
  /// 按 dns.rules 选上游；无 dns.rules 时不应调用。
  DnsChoice DecideDns(const std::string& domain) const;
  /// rule_set 匹配 API（引擎不感知 routing_mode）。
  bool MatchDomain(const std::string& tag, const std::string& host) const;
  bool MatchIp(const std::string& tag, std::uint32_t be_addr) const;
  /// 嗅探域名重匹配。按规则顺序同时评估目的 IP 与嗅探域名（私网 / 显式 IP-CIDR 等
  /// 在先规则优先）；若目的为已配置出站服务端 IP 且 SNI/Host 匹配出站伪装域名或按 IP
  /// 显式命中直连规则，则回落纯 IP 路由并清空 domain。
  /// override_dest 为真时保留 Decision::domain（代理 ATYP 用域名）；为假时清空 domain。
  Decision DecideSniff(std::uint32_t be_addr, const std::string& sniffed,
                       bool override_dest) const;
  Decision DecideSniff(std::uint32_t be_addr, const std::string& sniffed, bool override_dest,
                       const FlowInfo& flow) const;
  /// 有带条件（端口 / 来源 / 网络 / 协议）的规则时为真：只按目的 IP 缓存决策的地方（WgHub）要改按整条流。
  bool HasFlowRules() const;
  static bool CondHit(const RuleCond& cond, const FlowInfo& flow);
  /// 规则条件的人读形式（/rules 的 payload 后缀），如 "port=443-443 network=tcp"。
  static std::string CondText(const RuleCond& cond);
  void Learn(std::uint32_t be_addr, const std::string& domain);
  bool FindProxy(const std::string& name, Proxy* out) const;
  bool SniffEnabled() const;
  bool SniffOverrideDestination() const;
  /// route.block_quic：走代理的 UDP/443（QUIC）直接丢，浏览器/YouTube 回落 TCP。
  bool BlockQuic() const;
  /// log.level：debug、info、warn、error。默认 info。
  const std::string& LogLevel() const;

  /// inbound.stack：mini_userspace（默认）、system 或 netstack。
  const std::string& InboundStack() const;
  /// inbound.inet6_address（IPv6 二期），默认 fdfe:dcba:9876::1/126。
  const std::string& Inet6Address() const { return inet6_address_; }
  /// inbound.max_conn：TCP 并发上限，默认 512。
  int MaxConn() const;
  /// inbound.max_udp：UDP/会话类上限，默认 512。
  int MaxUdp() const;
  /// inbound.mtu。0 表示由 netstack 按 offload 选择。
  int InboundMtu() const;
  /// inbound.tcp_congestion。默认 cubic。
  const std::string& TcpCongestion() const;
  /// inbound.multi_queue。
  bool MultiQueue() const;
  /// inbound.udp_timeout，单位秒。默认 300。
  int UdpTimeoutSec() const;
  /// inbound.udp_mapping。
  const std::string& UdpMapping() const;
  /// inbound.udp_filtering。
  const std::string& UdpFiltering() const;
  /// inbound.udp_nat_max。默认 4096。
  int UdpNatMax() const;
  /// inbound.netstack_pool。0 表示默认 8MB。
  std::uint32_t NetstackPool() const;
  /// inbound.netstack_conn。0 表示默认 256KB。
  std::uint32_t NetstackConn() const;
  /// inbound.netstack_busy_rwnd。默认 false。
  bool NetstackBusyRwnd() const;
  /// inbound.workers。1 为单线程，2 为栈线程加线线程。默认 1。
  int Workers() const;
  /// inbound.debug_listen。空表示关闭。非空为 "127.0.0.1:PORT"。
  const std::string& DebugListen() const;
  /// inbound.mixed_listen / mixed_listen_port。-1 表示不监听。
  int MixedListenPort() const;
  /// mixed 入站绑定地址（点分 IPv4）。mixed_listen_port 时为 127.0.0.1。
  const std::string& MixedListenHost() const;
  /// mixed 代理接口的默认并发上限，沿用原硬上限。
  enum { kDefaultMixedMaxConn = 64 };
  /// inbound.mixed_max_conn：默认 mixed 监听口的并发上限。
  int MixedMaxConn() const { return mixed_max_conn_; }
  /// inbound.mixed_select_outbound：SOCKS5 用户名点名出站或组，不过规则（检测脚本用）。默认 false。
  bool MixedSelectOutbound() const { return mixed_select_outbound_; }

  /// inbound.mixed_extra 的一项：额外的 SOCKS5/HTTP 监听，可绑定固定出站（分流用）。
  struct MixedExtra {
    std::string host;      ///< 点分 IPv4
    int port;
    std::string outbound;  ///< 出站或组名；空表示按规则
    int max_conn = kDefaultMixedMaxConn;  ///< 本监听口的并发上限，包含握手中的连接
  };
  const std::vector<MixedExtra>& MixedExtras() const { return mixed_extra_; }

  /// 一条链式出站在本机的中转口（见 PLAN.md「链式代理」）。
  /// 本节点的服务端被改写成 127.0.0.1:local_port；MixedInbound 在这个口上
  /// 收 TCP / UDP，再经 detour 出站送到真实服务端 real_be:real_port。
  struct ChainBind {
    std::string name;
    std::string detour;
    std::uint32_t real_be;
    std::uint16_t real_port;
    std::vector<std::uint16_t> hop_ports;
    int hop_s;
    std::uint16_t local_port;
    net::Socket tcp_fd;
    net::Socket udp_fd;
    /// IPv6 三期：真实服务端是 v6 时为 v6 文本（real_be 是占位），经前置按域名式地址发过去。
    std::string real_host;
    ChainBind()
        : real_be(0), real_port(0), hop_s(30), local_port(0),
          tcp_fd(net::kInvalidSocket), udp_fd(net::kInvalidSocket) {}
  };
  /// IPv6 三期：dns.server_strategy（节点服务端解析），默认 prefer_ipv4。
  ServerStrategy ServerStrategyValue() const { return server_strategy_; }
  /// v6 节点中转（没有 v6 节点时为空）。
  const V6Relay* Relay() const { return v6relay_.get(); }
  /// 运行前调用一次（加载之后、任何数据线程启动之前）：给每个带 detour 的出站
  /// 绑 127.0.0.1 上的 TCP + UDP 中转口，并把出站服务端改写到这个口。失败返回 false。
  bool PrepareChains();
  const std::vector<ChainBind>& Chains() const { return chains_; }
  /// name 的前置代理链（由近到远：第一跳 detour、它的 detour……）。没有则空。
  std::vector<std::string> DetourChain(const std::string& name) const;

  /// urltest 组数。探测线程只读配置，写 winner。
  std::size_t UrltestCount() const;
  const UrltestGroup* UrltestAt(std::size_t index) const;
  /// 设置某组当前优胜成员下标。越界返回 false。
  bool SetUrltestWinner(const std::string& name, std::size_t index);
  /// 按成员名设 urltest 优胜（探测线程用：它拿的组可能是换下来的旧快照）。
  bool SetUrltestWinnerMember(const std::string& name, const std::string& member);
  /// 拿住当前快照并给出第 index 个组；超出返回空。
  std::shared_ptr<const void> PinUrltest(std::size_t index, const UrltestGroup** out) const;
  /// 把 urltest / balancer 名解析成当前优胜具体出站名；非组则原样返回。
  /// dest_be 给 random/roundRobin 按目的粘滞（UDP 每包选路时不打散）。
  std::string ResolveName(const std::string& name, std::uint32_t dest_be = 0,
                          std::vector<std::string>* path = 0, int depth = 0) const;
  /// 顶层 observatory / burstObservatory。HasObservatory 为真时探测线程会跑。
  bool HasObservatory() const;
  bool HasBurst() const;
  const ObservatoryConfig& Observatory() const;
  std::vector<std::string> ObservatorySubjects() const;
  void SetObserveStatus(const std::vector<ObserveStatus>& status);
  /// delays[i]<0 失败。ready=false 时全当活。返回下标，==n 表示走 fallback。
  static std::size_t BalancerSelect(const std::vector<int>& delays, bool ready, int strategy,
                                    std::size_t rr, std::size_t n);
  /// burst 采样 leastLoad：过滤 + 按偏差排序 + expected/baselines 截断后随机。
  /// 返回下标，==n 表示走 fallback。
  static std::size_t LeastLoadSelect(const std::vector<LoadNode>& nodes,
                                     const LeastLoadSettings& cfg, std::size_t rr);
  /// 取具体出站的 Proxy（含经 urltest 解析后）。direct/reject 返回 false。
  bool FindOutboundProxy(const std::string& name, Proxy* out) const;
  /// wireguard 出站个数与配置。
  std::size_t WgCount() const;
  const WgOutbound* WgAt(std::size_t index) const;
  /// 路由结果可能变化（学到域名、urltest 换优胜）时递增；决策缓存用它失效。
  std::uint32_t Generation() const;

  /// Decision::rule 的特殊值。
  static const int kRuleFinal = -1;
  static const int kRuleGlobal = -2;
  static const int kRuleDirect = -3;
  /// Clash 合成的全局选择器名。
  static const char* GlobalName() { return "GLOBAL"; }

  const ApiConfig& Api() const;
  /// rule / global / direct。改了 bump Generation。已有连接不动。
  ClashMode GetClashMode() const;
  void SetClashMode(ClashMode mode);
  /// 出站个数与视图（含 urltest / selector 组本身）。
  std::size_t OutboundCount() const;
  bool OutboundAt(std::size_t index, OutboundInfo* out) const;
  /// rules_ 视图（含 wg 插到最前的 IP-CIDR）。
  std::size_t RuleCount() const;
  bool RuleAt(std::size_t index, RuleInfo* out) const;
  const std::string& Final() const;
  /// GLOBAL 当前选中的出站名（默认 route.final）。
  std::string GlobalSelected() const;
  /// 手选：group 为 selector 或 GLOBAL。0 成功；1 无此组；2 不是 selector；3 不是成员。
  int Select(const std::string& group, const std::string& member);
  /// 延迟历史（最近 10 条），urltest 探测和 API 测速都写。
  void RecordDelay(const std::string& name, int ms);
  void DelayHistory(const std::string& name, std::vector<DelayItem>* out) const;

 private:
  enum Kind { kCidr = 0, kDomain = 1, kSuffix = 2, kMatch = 3, kRuleSet = 4, kCidr6 = 5 };

  struct Outbound {
    std::string name;
    std::string type;
    std::uint32_t server_be;
    std::uint16_t port;
    std::string password;
    std::string method;
    std::string username;
    std::string uuid;
    std::string alpn;
    std::string network;
    std::string path;
    std::string host;
    /// xhttp 上行模式：草稿里是原文（auto / stream-one / stream-up / packet-up），出站里是解析后的名字。
    std::string xhttp_mode;
    std::shared_ptr<const xhttp::Opts> xhttp_opts;
    std::string flow;
    std::string packet_encoding;
    std::string sni;
    std::string ca_file;
    std::string reality_pbk;
    std::string reality_sid;
    std::string reality_fp;
    std::string obfs_type;
    std::string obfs_password;
    std::uint64_t rx_bps;
    std::uint64_t tx_bps;
    std::string cc;
    int conns;
    std::vector<std::uint16_t> ports;
    std::vector<std::uint16_t> hop_ports;
    bool hop_relay;
    int paths;
    int paths_up;
    int paths_down;
    int flow_paths;
    std::string transport_mode;
    int relay_ports;
    int hy2m_sessions;
    int hop_s;
    std::vector<MeshHop> mesh_up;
    std::vector<MeshHop> mesh_down;
    bool mesh_fec;
    hy2m::MpCfg mesh_mp;
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh::ClientCfg tcpmesh_cfg;
#endif
    mpq::TunnelCfg mpq;
    std::string mpq_upstream;
    /// 前置代理（链式）出站或组名；空表示直接连服务端。
    std::string detour;
    /// PrepareChains 改写前的真实服务端（网络序 / 主机序）；没链式时为 0。
    std::uint32_t chain_real_be;
    std::uint16_t chain_real_port;
    bool tls;
    bool insecure;
    Outbound();
  };

  struct Rule {
    Kind kind;
    std::uint32_t network;
    int prefix;
    /// kCidr6 的网络地址（IPv6 二期）。
    std::uint8_t net6[16];
    std::string value;
    std::vector<std::string> rule_sets;
    std::string outbound;
    RuleCond cond;
    Rule();
  };

  /// dns.rules 条目。kAnswerCheck：logical and，pre 为查询名侧条件（全部满足），
  /// check_sets 为 answer_ip 规则集。
  struct DnsRule {
    enum Kind { kRuleSet = 0, kDomain = 1, kRejectQt = 2, kLogicalSkip = 3, kAnswerCheck = 4 };
    Kind kind;
    std::vector<std::string> rule_sets;
    std::vector<std::string> domains;
    std::string server;
    bool invert;
    std::vector<DnsRule> pre;
    std::vector<std::string> check_sets;
    DnsRule();
  };

  struct LearnItem {
    std::uint32_t addr;
    std::string domain;
  };

  const Outbound* FindOutbound(const std::string& name) const;
  const UrltestGroup* FindUrltest(const std::string& name) const;
  Decision FromOutbound(const std::string& name, const std::string& domain,
                        std::uint32_t dest_be = 0) const;
  std::string PickBalancer(const UrltestGroup& g, std::uint32_t dest_be) const;
  bool LoadObservatory(const json::Json& root);
  bool ExpandBalancerMembers();
  Decision MatchRules(std::uint32_t be_addr, const std::string& domain, bool have_ip,
                      const FlowInfo& flow, RouteTrace* trace = 0) const;

  /// geosite-cn 里的 Google 域名改走 route.final（final 不是直连时）。
  Decision Steer(const Decision& in, const std::string& host) const;
  std::string Learned(std::uint32_t be_addr) const;
  bool PushRule(const std::string& kind, const std::string& value, const std::string& outbound,
                const RuleCond& cond);
  bool PushRuleSetRule(const std::vector<std::string>& tags, const std::string& outbound,
                       const RuleCond& cond);
  bool CommitOutbound(const OutboundDraft& draft);
  bool CommitWireguard(const OutboundDraft& draft);
  /// route_allowed_ips 的 wg 出站：allowed_ips 作为 IP-CIDR 规则插到最前。
  void PrependWgRules();
  bool ValidateUrltests();
  std::string ResolvePath(const std::string& maybe_rel) const;
  std::string MapDnsServer(const std::string& tag) const;
  bool MatchDnsName(const DnsRule& r, const std::string& host) const;
  std::string DecideDnsFrom(const std::string& host, std::size_t start, bool* hit) const;
  bool LoadDnsServers(const json::Json& dns);
  /// 1：收下；0：不支持的写法，忽略；-1：配置错误。
  int LoadDnsRule(const json::Json& item, DnsRule* out);
  void EnsureDnsDefaults();
  bool ValidateDnsDetours();
  bool ValidateDetours();
  bool WalkDetour(const std::string& name, std::vector<std::string>* path, int depth,
                  bool need_udp) const;
  void NoteOutboundHost(const std::string& server);
  bool SniffOutboundIpOnly(std::uint32_t be_addr, const std::string& host,
                           const FlowInfo& flow, Decision* out) const;

  bool loaded_;
  DnsMode mode_;
  int dns_listen_port_;
  bool dns_ipv6_ = false;
  bool fake6_ok_ = false;
  std::uint8_t fake6_net_[16] = {0};
  std::string fake6_text_;
  mutable std::atomic<std::uint64_t> v6_reject_{0};
  mutable std::atomic<std::uint64_t> v6_direct_{0};
  ServerStrategy server_strategy_ = kPreferIpv4;
  /// 占位地址（127.255.x.y，网络序）→ v6 候选。加载时填，PrepareChains 时改写成中转口。
  std::vector<std::pair<std::uint32_t, std::vector<sockaddr_storage> > > v6servers_;
  std::shared_ptr<V6Relay> v6relay_;
  bool PrepareV6Servers();
  struct V6Hint {
    std::uint8_t addr[16];
    std::string domain;
  };
  mutable std::mutex v6hint_mu_;
  std::vector<V6Hint> v6hints_;
  std::size_t v6hint_next_ = 0;
  std::string dns_listen_host_;
  std::string china_dns_;
  std::string remote_dns_;
  std::string dns_ca_file_;
  FakeIpPool fake_ip_;
  /// 仅 LoadFile 阶段给 load_wg.cpp 用；运行时读 Cur().config_dir_。
  std::string config_dir_;
  bool sniff_;
  bool sniff_override_;
  bool block_quic_;
#ifdef _WIN32
  WindowsTunConfig windows_tun_;
#endif
  std::string inbound_stack_;
  std::string inet6_address_;
  int max_conn_;
  int max_udp_;
  int inbound_mtu_;
  std::string tcp_congestion_;
  bool multi_queue_;
  int udp_timeout_sec_;
  std::string udp_mapping_;
  std::string udp_filtering_;
  int udp_nat_max_;
  std::uint32_t netstack_pool_;
  std::uint32_t netstack_conn_;
  bool netstack_busy_rwnd_;
  int workers_;
  std::string debug_listen_;
  std::string mixed_listen_host_;
  int mixed_listen_port_;
  int mixed_max_conn_;
  bool mixed_select_outbound_;
  std::vector<MixedExtra> mixed_extra_;
  std::vector<ChainBind> chains_;
  ObservatoryConfig observatory_;
  mutable std::mutex obs_mu_;
  std::vector<ObserveStatus> obs_status_;
  struct BurstRing {
    std::string tag;
    std::vector<int> rtt;
    int idx;
    BurstRing() : idx(-1) {}
  };
  std::vector<BurstRing> burst_rings_;
  bool obs_ready_;
  mutable std::atomic<std::uint32_t> rng_;
  struct PinSlot {
    std::uint32_t dst_be;
    std::uint32_t gen;
    std::size_t group_i;
    std::size_t member_i;
    bool valid;
    PinSlot() : dst_be(0), gen(0), group_i(0), member_i(0), valid(false) {}
  };
  /// rules_ 里有带条件的规则（HasFlowRules）。
  std::shared_ptr<const RuleSetStore> rule_sets_;
  /// 热重载：路由相关的配置（节点、组、规则、DNS 规则/上游）放进一份快照，整份原子换。
  /// 读者每个函数开头取一次 Cur()，函数内看到的是同一份。换下来的旧快照留 kGraceSec 秒
  /// （且没人 Pin 着）才释放，期间指向旧快照的指针（FindOutbound / UrltestAt 等）照样有效。
  struct Route {
    std::vector<Outbound> outbounds_;
    std::vector<UrltestGroup> urltests_;
    std::vector<Rule> rules_;
    bool flow_rules_ = false;
    std::vector<DnsRule> dns_rules_;
    std::vector<DnsServer> dns_servers_;
    std::vector<std::string> outbound_hosts_;
    std::string final_;
    std::string dns_final_;
    /// dns.unknown_domain，见 UnknownDomain。默认 kUnknownProxy。
    int unknown_domain_ = 0;
    /// dns.fake_ip_filter_mode，默认 blacklist。
    int fake_ip_filter_mode_ = 0;
    std::vector<FakeIpFilterEntry> fake_ip_filter_;

    std::vector<WgOutbound> wgs_;
    AtomicIndex global_;
    mutable PinSlot pins_[64];
    /// 每个出站 / 组在配置里的原文哈希（判断改没改）；rest_sig_ 是除 outbounds / log 外整份配置的哈希。
    std::vector<std::pair<std::string, std::uint64_t> > ob_sig_;
    std::uint64_t rest_sig_ = 0;
    /// selector 组去掉成员列表（outbounds）后的原文哈希：只改成员、选中项没变时不影响路由。
    std::vector<std::pair<std::string, std::uint64_t> > sel_sig_;
    std::string config_path_;
    std::string config_dir_;
    std::string log_level_ = "info";
  };
  Route& Cur() const { return *cur_.load(std::memory_order_acquire); }
  std::atomic<Route*> cur_{nullptr};
  std::shared_ptr<Route> own_;
  struct Retired {
    std::int64_t at_ms;
    std::shared_ptr<Route> snap;
  };
  mutable std::mutex snap_mu_;
  std::vector<Retired> retired_;
  std::atomic<std::uint32_t> config_epoch_{0};
  std::atomic<bool> last_incr_{false};
  /// 后台重载：一个常驻线程按需拉起，析构时收掉。
  struct Reloader;
  std::shared_ptr<Reloader> reloader_;
  void InitReloader();
  std::shared_ptr<const RuleSetStore> reuse_sets_;
  std::string special_sig_;
  std::string RestartReason(const Table& next) const;
  ReloadResult Swap(Table* next, bool config_wins);
  std::string MigrateReloadPicks(Table* next, bool config_wins) const;
  struct ReloadDelta {
    std::vector<std::string> added;
    std::vector<std::string> removed;
    std::vector<std::string> changed;
    std::string hot_reason;
  };
  ReloadDelta ClassifySwap(const Table& next, const std::string& selector_reset) const;
  void PruneProbeHistory(const Route& next);
#ifdef _WIN32
  void ExchangeDnsConfiguration(Table* candidate);
  void ExchangeInboundConfiguration(Table* candidate);
#endif
  void PurgeRetired(bool force);
  void RetireCurrentSnapshot();  // snap_mu_ must be held; deduplicates rollback snapshots.
  void ComputeSpecialSig();
  static void ReloaderMain(Table* self);
  std::vector<LearnItem> learned_;
  std::atomic<std::uint32_t> generation_;
  ApiConfig api_;
  std::atomic<int> clash_mode_;
  /// outbounds_ 下标。
  mutable std::mutex delay_mu_;
  std::vector<std::pair<std::string, std::vector<DelayItem> > > delays_;
};

/// 十进制无符号整数，限定在 [lo, hi]。只认数字，不认符号和空格。
bool ParseBoundedUint(const std::string& text, unsigned lo, unsigned hi, int* out);

bool ResolveV4(const std::string& name, std::vector<std::string>* dotted);

/// xhttp 出站：解析 mode 和 `extra`（含 downloadSettings），写 ob->xhttp_mode / xhttp_opts。
/// 调用前 ob->host / ob->path 已补好（host > sni > server）。见 load_xhttp.cpp。
bool LoadXhttp(const OutboundDraft& draft, Proxy* ob);

#if defined(PCLI_HAS_TCPMESH)
/// 校验并构造 tcpmesh 出站配置（对应 docs/tcpmesh-design.md §7.1）。见 load_tcpmesh.cpp。
bool FinishTcpMesh(const OutboundDraft& draft, Proxy* ob);
#endif

/// 一段 DNS 报文。data 指向调用方的缓冲区。
struct DnsMsg {
  const std::uint8_t* data;
  std::size_t size;
  DnsMsg() : data(0), size(0) {}
};

/// 用系统解析器回答一条 A 查询。成功时写入应答并记下 A 记录。
bool SystemAnswer(const DnsMsg& query, std::vector<std::uint8_t>* out, Table* learn);

/// 从转发回来的 DNS 应答里学 A 记录。不是 DNS 则返回 false。
bool LearnResponse(const std::uint8_t* msg, std::size_t length, Table* learn);

/// 取应答里的全部 A 记录（网络序）和第一个问题名。不是应答则返回 false。
bool CollectA(const std::uint8_t* msg, std::size_t length, std::string* qname,
              std::vector<std::uint32_t>* addrs);

/// 第一个问题的 QTYPE（A=1，AAAA=28）；解析失败为 0。
unsigned QueryType(const std::uint8_t* msg, std::size_t length);

/// 应答带 TC（截断）位。
bool IsTruncated(const std::uint8_t* msg, std::size_t length);

/// 从 DNS 查询报文解析 QNAME（问题区第一个名字）。成功时写入 name。
bool ParseQueryName(const std::uint8_t* msg, std::size_t length, std::string* name);

/// 构造一条 RD 查询（ID=0）。qtype 为 A=1 等。
bool WriteQuery(const std::string& name, unsigned qtype, std::vector<std::uint8_t>* out);

/// NXDOMAIN（RCODE 3）。
bool WriteNxdomain(const std::uint8_t* query, std::size_t qlen, std::vector<std::uint8_t>* out);
/// NODATA（NOERROR、无应答，给 AAAA / 其它类型）。
bool WriteNodata(const std::uint8_t* query, std::size_t qlen, std::vector<std::uint8_t>* out);
/// 单条 A 应答。
/// IPv6 二期：一条 AAAA 的 Fake-IP v6 应答。
bool WriteFakeAaaa(const std::uint8_t* query, std::size_t qlen, const std::uint8_t addr[16],
                   unsigned ttl, std::vector<std::uint8_t>* out);
bool WriteFakeA(const std::uint8_t* query, std::size_t qlen, std::uint32_t addr_be, unsigned ttl,
                std::vector<std::uint8_t>* out);

/// 把应答里所有 A 记录的 RDATA 改成 addr_be，并写 TTL。没有 A 则返回 false。
bool PatchARecords(std::vector<std::uint8_t>* msg, std::uint32_t addr_be, unsigned ttl);

/// 把应答里所有 AAAA 记录（任何一节）原地改成私用类型 65280，长度不变、压缩指针不坏，
/// 客户端会把它当未知类型忽略。返回改掉的条数；不是合法报文返回 0。
unsigned HideAaaaRecords(std::vector<std::uint8_t>* msg);
/// IPv6 三期：取出应答里所有 AAAA 的地址（不改报文）。
void CollectAaaaRecords(const std::vector<std::uint8_t>& msg, std::vector<std::string>* raw16);

}  // namespace route
}  // namespace pcli
