#pragma once

/**
 * @file wg_tunnel.hpp
 * @brief 单个 wireguard 隧道（单 peer）：握手发起/响应、密钥轮换、计时器、暂存队列、
 *        Endpoint 域名后台（重）解析、出口 UDP socket，以及内层包的 SNAT 收发。
 *
 * 由栈线程独占；对外只有 FromTun（出向）、OnReadable（入向）和 Tick。
 */

#include "pcli/protocol/wireguard.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/wg_nat.hpp"

#include "pcli/net/socket.hpp"
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace pcli {
namespace tun {
class Device;
}
namespace stack {

/// 隧道运行环境与计时参数（毫秒）。
struct WgEnv {
  tun::Device* device;
  std::string egress;
  std::int64_t rekey_after_ms;
  std::int64_t reject_after_ms;
  std::int64_t rekey_attempt_ms;
  std::int64_t rekey_timeout_ms;
  std::int64_t keepalive_ms;
  std::int64_t udp_idle_ms;
  /// 白皮书默认值；PCLI_WG_REKEY_SEC 环境变量可缩短 rekey/reject（测试钩子）。
  WgEnv();
};

/// 计数（调试与测试用）。
struct WgStats {
  std::uint64_t handshakes;
  std::uint64_t tx_packets;
  std::uint64_t rx_packets;
  std::uint64_t tx_bytes;
  std::uint64_t rx_bytes;
  std::uint64_t dropped;
  std::uint64_t init_sent;   ///< 发出的 initiation（含重试）
  std::uint64_t send_fail;   ///< sendto 失败次数（last_errno 为最近一次）
  std::uint64_t wire_rx;     ///< socket 收到的任何报文
  std::uint64_t resp_rx;     ///< 收到长度合法的 response
  std::uint64_t resp_bad;    ///< response 不匹配/解密失败（含迟到的旧 response）
  std::uint64_t cookie_rx;   ///< cookie reply（对端过载）
  std::uint64_t data_bad;    ///< data 包找不到密钥或解密失败
  std::uint64_t gave_up;     ///< 一轮握手 90s 放弃次数
  int last_errno;
  WgStats();
};

/// 调试快照（毫秒为距今时长，-1 表示从未）。
struct WgSnap {
  std::string name;
  std::string endpoint;   ///< 当前 ip:port
  std::string egress;
  int init_tries;         ///< 本轮已发 initiation 数（0=不在握手）
  std::int64_t attempt_ms;
  std::int64_t last_hs_ms;
  std::int64_t last_rx_ms;
  std::int64_t last_data_ms;
  std::size_t staged;
  WgSnap();
};

/// 后台解析任务（与解析线程共享，线程可晚于隧道结束）。
struct WgResolveJob;

class WgTunnel {
 public:
  WgTunnel();
  ~WgTunnel();
  WgTunnel(const WgTunnel&) = delete;
  WgTunnel& operator=(const WgTunnel&) = delete;

  bool Open(const route::WgOutbound& cfg, const WgEnv& env);
  const std::string& Name() const;
  net::Socket Fd() const;
  /// TUN 读到、判定走本隧道的包：MSS 夹紧、SNAT、超 MTU 处理后加密发出（无会话则暂存）。
  void FromTun(std::uint8_t* pkt, std::size_t n, bool pinned);
  /// 包是否属于本隧道已有的流（NAT 有映射）；pinned 写回是否来自 pin。
  bool OwnsFlow(const std::uint8_t* pkt, std::size_t n, bool* pinned) const;
  /// UDP socket 可读：收净。
  void OnReadable();
  /// 计时器：握手重试/放弃、keepalive、密钥过期、NAT 回收、解析结果。
  void Tick(std::int64_t now_ms);
  /// 距下次计时器动作的毫秒数（上限 1000）。
  int WaitMs() const;
  /// 出口网卡变化：重开 socket，旧会话保留（对端按漫游处理）。
  void SetEgress(const std::string& egress);
  const WgStats& Stats() const;
  /// 调试快照（握手状态、各时间距今毫秒）。
  void Snapshot(WgSnap* out) const;

 private:
  bool OpenSocket();
  void SendInner(const std::uint8_t* p, std::size_t n);
  void Stage(const std::uint8_t* p, std::size_t n);
  void FlushStaged();
  void StartHandshake();
  void SendInitiation();
  void OnInitiation(const std::uint8_t* p, std::size_t n);
  bool OnResponse(const std::uint8_t* p, std::size_t n);
  bool OnData(std::uint8_t* p, std::size_t n);
  void DeliverInner(std::uint8_t* p, std::size_t n);
  void SendKeepalive();
  bool SendWire(const std::uint8_t* p, std::size_t n);
  bool SealAndSend(protocol::wg::Keypair* kp, const std::uint8_t* p, std::size_t n);
  protocol::wg::Keypair* Usable();
  int SlotOf(std::uint32_t local_index) const;
  int FreeSlot() const;
  void KillSlot(int* slot);
  void ExpireKeys();
  void TickHandshake();
  void TickKeepalive();
  void MaybeResolve(bool force);
  void TakeResolved();
  bool AllowedSrc(std::uint32_t src_be) const;
  std::uint32_t NewIndex();

  route::WgOutbound cfg_;
  WgEnv env_;
  protocol::wg::Identity id_;
  protocol::wg::Handshake hs_;
  protocol::wg::Handshake rhs_;
  protocol::wg::Keypair kps_[3];
  int cur_;
  int prev_;
  int next_;
  net::Socket fd_;
  sockaddr_in peer_;
  wgnat::Nat nat_;
  std::int64_t now_ms_;
  std::int64_t attempt_start_ms_;
  std::int64_t init_sent_ms_;
  std::int64_t jitter_ms_;
  int init_tries_;
  std::int64_t last_sent_ms_;
  std::int64_t last_hs_ok_ms_;
  std::int64_t keepalive_due_ms_;
  std::int64_t unanswered_ms_;
  std::int64_t reap_ms_;
  std::int64_t resolve_ms_;
  std::int64_t last_rx_ms_;
  std::int64_t last_data_ms_;
  bool hostname_;
  std::shared_ptr<WgResolveJob> job_;
  std::vector<std::uint8_t> stage_buf_;
  std::vector<std::uint16_t> stage_len_;
  std::size_t stage_head_;
  std::size_t stage_count_;
  wgnat::Pieces seg_;
  std::vector<std::uint8_t> io_buf_;
  WgStats stats_;
};

}  // namespace stack
}  // namespace pcli
