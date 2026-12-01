#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "pcli/net/socket.hpp"

namespace pcli {
namespace tcpmesh {

/// 内层隧道协议名称（pcli-tcpmesh/1）。
constexpr char kProtoName[] = "pcli-tcpmesh/1";
/// 中继到 Hub 转发前导协议名称（pcli-tfwd/1）。
constexpr char kTfwdProtoName[] = "pcli-tfwd/1";
/// RFC 8446 TLS 1.3 Exporter 标签（绑定外层 REALITY 会话）。
constexpr char kBindExporterLabel[] = "EXPORTER-pcli-tcpmesh-bind";
/// Exporter 输出密钥长度（字节）。
constexpr std::size_t kBindExporterLen = 32;

/// 固定帧头长度（字节）：type(1) | flags(1) | stream_id(4) | payload_len(4)。
constexpr std::size_t kFrameHeaderLen = 10;
/// 帧载荷硬上限（字节）：最大带填充 STREAM_CHUNK = 8 + 65536 + 4096 + 2。
constexpr std::size_t kMaxFramePayload = 69642;
/// 单块数据长度协商范围（字节）。
constexpr std::uint32_t kMinMaxChunk = 16384;
constexpr std::uint32_t kMaxChunkSize = 65536;

/// `pcli-tfwd/1` 原始 TLS ClientHello 最大长度（字节）。
constexpr std::size_t kHmtfMaxClientHello = 16384;

/// Hub 对 `pcli-tfwd/1` 的单字节应答码。
enum HmtfReply : std::uint8_t {
  kHmtfAccept = 0x01,    ///< 第 0/1 层均通过，进入 REALITY 握手与零解密透传
  kHmtfFallback = 0x02   ///< 第 1 层失败，Relay 本地回落至固定 dest
};

/// 子流角色定义（见 SUBFLOW_BIND.role）。
enum SubflowRole : std::uint8_t {
  kRoleUp = 1,
  kRoleDown = 2,
  kRoleBidir = 3
};

/// 统一目标地址类型（沿用 hy2m_lite 并扩展 IPv6）。
enum AddrType : std::uint8_t {
  kAddrIpv4 = 1,
  kAddrDomain = 3,
  kAddrIpv6 = 4
};

/// 统一目标地址与端口结构（用于 STREAM_OPEN 与 UDP_DG）。
struct AddrPort {
  AddrType type;
  std::uint8_t ip[16];    ///< IPv4 使用前 4 字节（网络序），IPv6 使用全部 16 字节（网络序）
  std::string domain;     ///< type == kAddrDomain 时为 1..255B ASCII 域名
  std::uint16_t port;     ///< 主机序端口

  AddrPort() : type(kAddrIpv4), port(0) {
    std::memset(ip, 0, sizeof(ip));
  }

  /// 判断两个地址端口是否完全一致。
  bool operator==(const AddrPort& rhs) const {
    if (type != rhs.type || port != rhs.port) return false;
    if (type == kAddrIpv4) return std::memcmp(ip, rhs.ip, 4) == 0;
    if (type == kAddrIpv6) return std::memcmp(ip, rhs.ip, 16) == 0;
    if (type == kAddrDomain) return domain == rhs.domain;
    return false;
  }

  bool operator!=(const AddrPort& rhs) const { return !(*this == rhs); }
};

/// STREAM_RST / STREAM_RST_ACK 错误码定义。
enum RstCode : std::uint8_t {
  kRstPeerRst = 1,
  kRstSubflowLost = 2,
  kRstFlowControl = 3,
  kRstStreamClosed = 4,
  kRstNoUpPath = 5,
  kRstTombstoneFull = 6
};

/// 单会话流记录总槽位硬上限（active + closed <= 16384，见规范 §4.3）。
constexpr std::size_t kMaxStreamRecords = 16384;
/// 协议级双端统一 OPEN 窗口跨度（含首尾最多 1024 个偶数 ID，即 2048 步）。
constexpr std::uint32_t kMaxOpenWindowIds = 1024;
constexpr std::uint32_t kMaxOpenWindowSpan = 2048;

/// 客户端配置中的单个中继节点定义（对应规范 §7.1）。
struct RelayEndpoint {
  std::string tag;           ///< 中继标识（如 r1 / r2）
  std::string host;          ///< IPv4/IPv6 或域名
  std::uint16_t port;        ///< 端口（默认 443）
  std::uint8_t role;         ///< SubflowRole（kRoleUp / kRoleDown / kRoleBidir）
  std::string sni;           ///< 该中继独立 REALITY SNI
  int subflows_up;           ///< 上行/双向子流数（默认 1）
  int subflows_down;         ///< 下行子流数（默认 1）
  std::uint8_t relay_group;  ///< 中继组编号（1..255，0 表示按列表下标自动分配）

  RelayEndpoint()
      : port(443), role(kRoleBidir), subflows_up(1), subflows_down(1), relay_group(0) {}
};

/// 客户端 tcpmesh 出站配置（对应规范 §7.1）。
struct ClientCfg {
  std::string auth;                 ///< 会话业务口令（session_psk，必填 1..255B）
  std::string egress;               ///< 可选出口网卡名
  std::string fingerprint;          ///< REALITY 浏览器指纹（chrome/firefox/safari 或空）
  std::string alpn;                 ///< REALITY ALPN（空默认 h2,http/1.1）
  std::string reality_public_key;   ///< Hub X25519 公钥原文（32 字节）
  std::string reality_short_id;     ///< REALITY short_id 原文（0..8 字节）
  std::vector<RelayEndpoint> relays;
  int sessions;                     ///< 并行逻辑会话数（1..8，默认 1）
  std::string stripe;               ///< "auto" / "off" / "force"（默认 "auto"）
  bool failover_up;                 ///< 主中继全断时允许 down 兼任紧急上行（默认 true）
  int stream_win_mb;                ///< 单流接收窗口上限 MiB（默认 16，CPE 可设 2）
  int session_mem_mb;               ///< 单会话总内存上限 MiB（默认 48，CPE 可设 12）
  bool lazy_scale;                  ///< 懒扩容（默认 true）
  int rotate_s;                     ///< 子流寿命轮换秒数（默认 1200，0=关闭）

  ClientCfg()
      : sessions(1),
        stripe("auto"),
        failover_up(true),
        stream_win_mb(16),
        session_mem_mb(48),
        lazy_scale(true),
        rotate_s(1200) {}
};

/// 子流底层传输抽象接口（方案 A 为 REALITY TLS 1.3，预留方案 B XHTTP-Mesh 扩展）。
class ISubflowTransport {
 public:
  virtual ~ISubflowTransport() {}
  /// 推进握手：1 完成，0 继续等，-2 失败。
  virtual int Handshake() = 0;
  /// 非阻塞读：>0 字节数，0 对端 EOF，-1 EAGAIN，-2 失败。
  virtual int Read(std::uint8_t* buf, std::size_t n) = 0;
  /// 非阻塞写：>0 字节数，-1 EAGAIN，-2 失败。
  virtual int Write(const std::uint8_t* data, std::size_t n) = 0;
  /// 发起优雅关闭（发送 TLS close_notify）。
  virtual void Shutdown() = 0;
  virtual bool WantWrite() const = 0;
  virtual bool Pending() const = 0;
  virtual net::Socket Fd() const = 0;
  /// 导出 RFC 8446 TLS 1.3 Exporter 密钥（供 SUBFLOW_BIND 绑定）。
  virtual bool ExportSecret(const char* label, std::uint8_t* out, std::size_t out_len) const = 0;
};

/// 转发中继配置（`pcli-hy2d --mode tcp-relay`，零 REALITY 私钥、零 session_psk）。
struct TcpRelayCfg {
  std::string listen_ip;
  std::uint16_t listen_port;
  std::uint16_t relay_id;
  std::string hub_ip;
  std::uint16_t hub_port;
  bool hub_fwd_tls;                 ///< true=模式 T2 TLS 1.3 转发保护，false=模式 T1 私网/WG
  std::string hub_fwd_tls_pin_hex;  ///< 模式 T2 必填：Hub 转发证书 SHA-256 十六进制指纹
  std::string relay_secret;         ///< 与 Hub 共享的独立中继 HMAC 密钥（严禁复用 session_psk）
  std::string fallback_host;        ///< 固定本地回落目标主机（严禁按任意 SNI 拨号）
  std::uint16_t fallback_port;      ///< 固定本地回落目标端口（默认 443）
  int workers;                      ///< 工作线程数（1..16，默认 1）
  std::size_t copy_buf_bytes;       ///< 有界透传单向缓冲上限（默认 65536 B）
  int hub_rcvbuf_bytes;             ///< Hub 侧 SO_RCVBUF 上限（默认 262144 B）
  int client_notsent_lowat;         ///< Client 侧 TCP_NOTSENT_LOWAT（默认 131072 B）
  int first_pkt_timeout_ms;         ///< 首包收齐超时（默认 5000 ms）

  TcpRelayCfg()
      : listen_ip("0.0.0.0"),
        listen_port(443),
        relay_id(1),
        hub_port(36543),
        hub_fwd_tls(false),
        fallback_port(443),
        workers(1),
        copy_buf_bytes(65536),
        hub_rcvbuf_bytes(262144),
        client_notsent_lowat(131072),
        first_pkt_timeout_ms(5000) {}
};

/// Hub 白名单中单台已登记中继的绑定条目（对应规范 §2.3 / §7.2）。
struct HubRelayEntry {
  std::uint16_t relay_id;
  std::vector<std::string> allow_cidrs;
  std::string secret;                    ///< 独立中继密钥（必须与 session_psk 不同）
  std::vector<std::string> allowed_snis; ///< 该中继允许的 REALITY SNI 白名单
  std::string probe_dest_host;
  std::uint16_t probe_dest_port;
  std::size_t target_cert_pad_len;       ///< 可选证书对齐长度（0 表示不额外填充）

  HubRelayEntry() : relay_id(0), probe_dest_port(443), target_cert_pad_len(0) {}
};

/// Hub 配置（`pcli-hy2d --mode tcp-hub`，对应规范 §7.2）。
struct TcpHubCfg {
  std::string listen_ip;
  std::uint16_t listen_port;
  bool allow_plain_fwd_lan;         ///< 模式 T1 是否允许明文绑定 0.0.0.0（默认 false）
  bool fwd_tls_enabled;             ///< 模式 T2 TLS 1.3 转发保护开关
  std::string fwd_tls_cert_path;
  std::string fwd_tls_key_path;
  std::string fwd_tls_cert_pem;     ///< 可选内存 PEM（测试用）
  std::string fwd_tls_key_pem;      ///< 可选内存 PEM（测试用）
  std::string session_psk;          ///< 客户端业务口令（必须与所有 relay secret 分离）
  std::uint8_t reality_private_key[32];
  std::vector<std::string> short_ids; ///< 0..8 字节原文列表
  std::vector<HubRelayEntry> relays;
  int workers;                      ///< owner_worker 线程数（1..16，默认 1）
  int stream_win_mb;                ///< 单流接收窗口上限 MiB（默认 16）
  int session_mem_mb;               ///< 单会话总内存上限 MiB（默认 48，<=16 自动按 CPE 档位）
  std::size_t l1_tx_kb;             ///< 可选单流发送保留上限 KiB（0=按档位自动：软路由 4096 / CPE 512）
  std::size_t max_streams;          ///< 单会话并发流上限（默认 1024）
  int bind_timeout_ms;              ///< 第 2 层 SUBFLOW_BIND 等待超时（默认 5000 ms）
  int grace_timeout_ms;             ///< SESSION_GRACE 宽限超时（默认 5000 ms）

  TcpHubCfg()
      : listen_ip("127.0.0.1"),
        listen_port(36543),
        allow_plain_fwd_lan(false),
        fwd_tls_enabled(false),
        workers(1),
        stream_win_mb(16),
        session_mem_mb(48),
        l1_tx_kb(0),
        max_streams(1024),
        bind_timeout_ms(5000),
        grace_timeout_ms(5000) {
    std::memset(reality_private_key, 0, sizeof(reality_private_key));
  }
};

/// 单条 TCP 逻辑流句柄（与 hy2ml::TcpStream 接口完全对齐，供全栈入口无缝接入）。
class TcpStream {
 public:
  struct Impl;
  explicit TcpStream(Impl* impl);
  ~TcpStream();
  bool Ready() const;
  bool Failed() const;
  bool PeerFin() const;
  int Read(std::uint8_t* buf, std::size_t cap);
  int Write(const std::uint8_t* data, std::size_t n);
  void HalfClose();
  void Close();
  std::size_t RxAvail() const;
  std::size_t TxPending() const;
 private:
  TcpStream(const TcpStream&);
  TcpStream& operator=(const TcpStream&);
  Impl* impl_;
};

/// 单条 UDP 会话句柄（走 UDP_DG 帧，支持 IPv4/IPv6/域名目标）。
class UdpSession {
 public:
  struct Impl;
  explicit UdpSession(Impl* impl);
  ~UdpSession();
  bool Ready() const;
  bool Failed() const;
  bool Send(const std::string& host, std::uint16_t port,
            const std::uint8_t* data, std::size_t n);
  bool Recv(std::string* host, std::uint16_t* port,
            std::vector<std::uint8_t>* payload);
  void Close();
 private:
  UdpSession(const UdpSession&);
  UdpSession& operator=(const UdpSession&);
  Impl* impl_;
};

/// 客户端连接池（栈线程单 owner 驱动，零新增数据线程）。
class Pool {
 public:
  struct Impl;
  Pool();
  ~Pool();
  TcpStream* OpenTcp(const ClientCfg& cfg, const std::string& host, std::uint16_t port);
  UdpSession* OpenUdp(const ClientCfg& cfg);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  bool Poll(const std::vector<net::PollFd>& pfds);
  void Tick();
  void RetireAll();
  int NextWaitMs() const;
  std::string SessionsJson() const;
  std::size_t SessionCount() const;
 private:
  Pool(const Pool&);
  Pool& operator=(const Pool&);
  Impl* impl_;
};

/// Relay 运行统计（供诊断与 F2/F3 验收断言）。
struct RelayStats {
  std::uint64_t accepted_count;
  std::uint64_t fallback_local_count;
  std::uint64_t fallback_hub_count;
  std::uint64_t hub_layer0_drop_count;
  std::uint64_t active_conns;
  RelayStats()
      : accepted_count(0),
        fallback_local_count(0),
        fallback_hub_count(0),
        hub_layer0_drop_count(0),
        active_conns(0) {}
};

/// 零解密中继进程核心（`pcli-hy2d --mode tcp-relay`）。
class TcpRelay {
 public:
  struct Impl;
  TcpRelay();
  ~TcpRelay();
  bool Start(const TcpRelayCfg& cfg);
  bool Run(int workers);
  void Stop();
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  bool Poll(const std::vector<net::PollFd>& pfds);
  void Tick();
  int NextWaitMs() const;
  std::uint16_t ListenPort() const;
  RelayStats Stats() const;
 private:
  TcpRelay(const TcpRelay&);
  TcpRelay& operator=(const TcpRelay&);
  Impl* impl_;
};

/// Hub 运行统计（供诊断与 F2/F3/F12/F15 验收断言）。
struct HubStats {
  std::uint64_t layer0_reject_count;
  std::uint64_t layer1_fallback_count;
  std::uint64_t layer2_reject_count;
  std::uint64_t target_dial_count;
  std::uint64_t active_sessions;
  std::uint64_t active_streams;
  HubStats()
      : layer0_reject_count(0),
        layer1_fallback_count(0),
        layer2_reject_count(0),
        target_dial_count(0),
        active_sessions(0),
        active_streams(0) {}
};

/// Hub 进程核心（`pcli-hy2d --mode tcp-hub`）。
class TcpHub {
 public:
  struct Impl;
  TcpHub();
  ~TcpHub();
  bool Start(const TcpHubCfg& cfg);
  bool Run(int workers);
  void Stop();
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  bool Poll(const std::vector<net::PollFd>& pfds);
  void Tick();
  int NextWaitMs() const;
  std::uint16_t ListenPort() const;
  HubStats Stats() const;
 private:
  TcpHub(const TcpHub&);
  TcpHub& operator=(const TcpHub&);
  Impl* impl_;
};

/// 从 JSON 配置文件加载 TcpHubCfg（对应规范 §7.2，不记录敏感口令到日志）。
bool LoadTcpHubConfigFile(const std::string& path, TcpHubCfg* out, std::string* err_out);

/// 纯内存轻量自检（启动校验）。
bool SelfCheck();

}  // namespace tcpmesh
}  // namespace pcli
