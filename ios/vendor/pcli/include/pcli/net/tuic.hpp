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
namespace tuic {

/// TUIC v5 拨号参数。uuid/password 不写日志。
/// 地址、TLS、多连接、MPQUIC 这些公共字段在 quic::PeerCfg。
struct Cfg : public quic::PeerCfg {
  std::string uuid;
  std::string password;
  std::string alpn;
  /// 0=native 数据报，1=quic 单方向流。
  int udp_mode;
  Cfg();
  quic::PeerCfg* Clone() const;
  bool SameProto(const quic::PeerCfg& o) const;
};

class Session;
class Flow;
class Pool;

/// 一条 TUIC 流。经 Pool 打开时，同一出站共用一条 QUIC。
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
  int WaitMs() const;
  /// 内核发送缓冲满了，poll 要带 POLLOUT。
  bool WantWrite() const;
  bool Ready() const;
  /// 会话或这条流已经失败。DriveAll 之后看这个，不必再 Drive 一次。
  bool Failed() const;
  /// 发送队列还能再收应用字节。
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
  friend Link* OpenLink(quic::PoolCore* core, const Cfg& cfg, bool udp, const std::string& host,
                        std::uint16_t port);
  friend bool MuxCheck();
  friend bool PoolCheck();
  friend bool FragCheck();
  friend bool DissocLive(const Cfg& cfg);
  friend bool DissocQuiet(const Cfg& cfg);
  friend bool DissocCap(const Cfg& cfg);
  friend bool AssocWrap(const Cfg& cfg);
  friend bool DissociateCheck();
  friend bool QuicRelayCheck();
  friend bool IsolateCheck(Link* a, Link* b);
  Session* sess_;
  Flow* flow_;
  bool owned_;
  Link(const Link&);
  Link& operator=(const Link&);
};

/// 连接池里一条 QUIC 的调试快照。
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
  std::uint64_t dg_lost;           ///< QUIC 判丢的上行数据报
  std::uint64_t dg_tx;             ///< 交给 ngtcp2 的上行数据报
  std::uint64_t dg_rx;             ///< 收到的下行数据报
  std::uint64_t dg_tx_frag;        ///< 上行分片数（内层包超过单个数据报预算）
  std::uint64_t dg_rx_frag;        ///< 下行分片数
  std::uint64_t dg_drop_oversize;  ///< 超过 16 片被丢的内层包
  std::uint64_t udp_dissociate_tx; ///< 已排队的 Dissociate 条数
  int udp_assoc_active;            ///< 当前仍活着的 UDP assoc
  /// 服务端单向流上的 Packet（不含心跳）。数据报走 dg_rx。
  std::uint64_t udp_stream_rx;
  /**
   * quic 模式：队列满丢掉的 UDP 包，加上 open_uni_stream 因额度返回的次数。
   * 一次 TendUni 碰到 STREAM_ID_BLOCKED 只计 1。
   */
  std::uint64_t udp_stream_blocked;
  /// 走 MPQUIC 时这条会话所在的隧道，ConnsJson 里多一个 "mpq" 对象。
  const mpq::Tunnel* mpq;
  SlotSnap();
};

/// 每个出站一条 QUIC。TCP 开新 Connect 流，UDP 分配 assoc_id。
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
  /// 本机 IPv4 变成 local_be（网络序，与 sockaddr_in.sin_addr.s_addr 相同）。
  /// 调用前必须先 SetEgress。local_be 为 0 时留下已有会话，套接字错误不拆连接。
  /// 非 0 时，握手已确认且对端允许迁移的会话立刻换新套接字。
  /// 刚从 0 地址回来却绑不上时，已握手的会话继续留着。其余迁不了的拆掉并 Warm。
  /// 返回成功留下的会话数。
  int Migrate(std::uint32_t local_be);
  void Warm();
  /// 热重载后按当前节点清理（见 quic::PoolCore::Prune）。
  void Prune(const std::vector<std::pair<std::uint32_t, std::uint16_t> >& active);
  int SessionCount() const;
  void FillSlotSnaps(std::vector<SlotSnap>* out) const;
  std::string ConnsJson() const;

 private:
  struct Impl;
  Impl* impl_;
  Pool(const Pool&);
  Pool& operator=(const Pool&);
};

}  // namespace tuic
}  // namespace pcli
