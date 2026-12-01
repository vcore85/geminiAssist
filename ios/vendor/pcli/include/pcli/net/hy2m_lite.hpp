#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcli/net/hy2m.hpp"
#include "pcli/net/socket.hpp"

namespace pcli {
namespace hy2ml {

/// 客户端单个 hy2meshlite 会话允许绑定的最大路径数。
const int kMaxActivePaths = 32;
/// 单次会话最大并发流数（偶数流 ID 为客户端发起）。
const int kMaxStreams = 1024;
/// 协议版本号。
const std::uint8_t kProtoVer = 1;
/// 单包最大公网 UDP 载荷字节数（兼容 PPPoE 1492 MTU）。
const std::size_t kMaxWirePacket = 1456;
/// 数据包固定外层封装开销：8B 掩码包头 + 16B AES-128-GCM Tag。
const std::size_t kWireOverhead = 24;

/// 复用 hy2m 的中继目标地址定义（IPv4 主机序端口）。
typedef hy2m::Dest Dest;
typedef hy2m::PubRange PubRange;

/// 客户端 hy2meshlite 出站配置。
struct Cfg {
  std::string auth;            ///< Hub 口令（PSK，必填，1..255B）
  std::string egress;          ///< 可选出口网卡名
  std::uint32_t server_be;     ///< 直连 Hub IPv4（网络序，仅无 up 中继时使用）
  std::uint16_t port;          ///< 直连 Hub 端口
  std::vector<Dest> up;        ///< 上行中继地址/端口池
  std::vector<Dest> down;      ///< 下行中继地址/端口池
  int paths;                   ///< 总活跃路径上限（1..32，默认 8）
  int paths_up;                ///< 上行路径配额（0=自动）
  int paths_down;              ///< 下行路径配额（0=自动）
  int sessions;                ///< 并行会话槽数（1..8，默认 1）
  std::uint64_t hop_us;        ///< 端口跳跃周期（微秒，0=关闭）
  bool fec_auto;               ///< 是否开启自适应轻量 XOR FEC（默认 true）
  Cfg()
      : server_be(0),
        port(0),
        paths(8),
        paths_up(0),
        paths_down(0),
        sessions(1),
        hop_us(30000000ull),
        fec_auto(true) {}
};

/// 转发中继配置（`pcli-hy2d --mode lite-relay`，零加密纯 UDP 转发）。
struct LiteRelayCfg {
  std::uint32_t listen_be;
  std::uint16_t port;
  std::vector<std::uint16_t> ports;
  std::uint32_t hub_be;
  std::uint16_t hub_port;
  std::string token;
  std::vector<PubRange> pub_map;
  std::uint64_t client_pace_bps;  ///< 每听口 SO_MAX_PACING_RATE（字节/秒，0=不限）
  LiteRelayCfg()
      : listen_be(0), port(0), hub_be(0), hub_port(0), client_pace_bps(0) {}
};

/// Hub 配置（`pcli-hy2d --mode lite-hub`，必须口令认证）。
struct LiteHubCfg {
  std::uint32_t listen_be;
  std::uint16_t port;
  std::string token;                    ///< 必须非空（PSK + 中继认证口令）
  std::vector<std::uint32_t> relay_up;
  std::vector<std::uint32_t> relay_down;
  std::vector<hy2m::RelayAdvertise> relay_advertise;
  bool fec_auto;
  /// 仅允许进程内测试使用回环直连；Run() 守护进程始终要求登记中继。
  bool allow_direct_for_test;
  LiteHubCfg()
      : listen_be(0), port(0), fec_auto(true), allow_direct_for_test(false) {}
};

/// 单条 TCP 逻辑流句柄（与 hy2m::TcpStream 对齐，供 stack 无缝接入）。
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

/// 单条 UDP 会话句柄（走不可靠 UDP_DG 帧，零流开销）。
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

/// 客户端连接池（栈线程单 owner 驱动，不增加数据线程）。
class Pool {
 public:
  struct Impl;
  Pool();
  ~Pool();
  TcpStream* OpenTcp(const Cfg& cfg, const std::string& host, std::uint16_t port);
  UdpSession* OpenUdp(const Cfg& cfg);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  bool Poll(const std::vector<net::PollFd>& pfds);
  void Tick();
  /// 由池 owner 在出口切换时取消旧路径，让新流以新出口拨号。
  void RetireAll();
  int NextWaitMs() const;
  std::string SessionsJson() const;
  std::size_t SessionCount() const;
 private:
  Pool(const Pool&);
  Pool& operator=(const Pool&);
  Impl* impl_;
};

/// 零加密中继进程核心（`pcli-hy2d --mode lite-relay`）。
class LiteRelay {
 public:
  struct Impl;
  LiteRelay();
  ~LiteRelay();
  bool Start(const LiteRelayCfg& cfg);
  bool Run(int workers);
  void Stop();
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  bool Poll(const std::vector<net::PollFd>& pfds);
  void Tick();
  std::uint16_t ListenPort() const;
 private:
  LiteRelay(const LiteRelay&);
  LiteRelay& operator=(const LiteRelay&);
  Impl* impl_;
};

/// Hub 进程核心（`pcli-hy2d --mode lite-hub`）。
class LiteHub {
 public:
  struct Impl;
  LiteHub();
  ~LiteHub();
  bool Start(const LiteHubCfg& cfg);
  bool Run(int workers);
  void Stop();
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  bool Poll(const std::vector<net::PollFd>& pfds);
  void Tick();
  std::uint16_t ListenPort() const;
  int FwdAlive() const;
 private:
  LiteHub(const LiteHub&);
  LiteHub& operator=(const LiteHub&);
  Impl* impl_;
};

/// 纯内存轻量自检（启动校验）。
bool SelfCheck();

}  // namespace hy2ml
}  // namespace pcli
