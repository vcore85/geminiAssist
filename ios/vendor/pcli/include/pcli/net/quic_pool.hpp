#pragma once

#include "pcli/net/socket.hpp"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "pcli/net/quic_conn.hpp"
#include "pcli/net/quic_peer.hpp"

namespace pcli {
namespace quic {

/// 一个出站最多同时开的 QUIC 条数。
const int kMaxConns = 8;

/**
 * @brief 池里的一条会话：核心连接 + 协议层的流。hy2 / TUIC 各自派生。
 */
class PoolSess : public Hooks {
 public:
  Conn q;
  /// Link 引用数。为 0 时池可以直接删。
  int refs;
  /// 多连接时的槽号。
  int slot;
  PoolSess() : refs(0), slot(0) {}
  virtual ~PoolSess() {}
  virtual const PeerCfg& Key() const = 0;
  virtual PeerCfg& Key() = 0;
  /// 驱动一轮。-1 已拆，0 未就绪，1 可以转发。
  virtual int DriveSess() = 0;
  /// 还能开新流（连接可用、协议层认证没失败）。
  virtual bool Usable() const { return quic::Usable(&q); }
  /// 未失败、未孤儿的流数。
  virtual int LiveFlows() const = 0;
  /// 释放协议层的流对象（连接已拆或即将删除）。
  virtual void FreeFlows() = 0;
  /// 拆连接；没有 Link 引用时连同流一起释放。
  void Teardown();

 private:
  PoolSess(const PoolSess&);
  PoolSess& operator=(const PoolSess&);
};

/// 协议层给池开会话。
class PoolProto {
 public:
  virtual ~PoolProto() {}
  /**
   * @brief 开一条会话。
   * @param cfg 单连接时是出站配置，多连接时是节点的基础配置。
   * @param slot 多连接的槽号；-1 表示单连接，按 cfg 原样开。
   * @param tun 池里的共享 MPQUIC 隧道，没有为 0。
   * @return 失败返回 0。
   */
  virtual PoolSess* Open(const PeerCfg& cfg, int slot, mpq::Tunnel* tun) = 0;
};

struct PoolImpl;

/**
 * @brief hy2 / TUIC 共用的 QUIC 连接池。
 *
 * conns=1：同一出站共用一条。conns>1：按 LAN 五元组哈希到槽，只有一条流时只开槽 0，
 * 有流了才按需开别的槽，空闲 60s 回收多开的槽。还负责出口网卡切换、地址迁移、
 * 重拨（Warm）和 MPQUIC 共享隧道。
 */
class PoolCore {
 public:
  explicit PoolCore(PoolProto* proto);
  ~PoolCore();
  /// 给一条新流挑会话（必要时新开）。失败返回 0。
  PoolSess* Pick(const PeerCfg& cfg, const std::string& host, std::uint16_t dport);
  /// pfds 为 AppendPoll 再 poll 的结果：隧道只 recv 有 POLLIN 的路径；0 表示全读。
  /// recv=false 跳过收包，只推进会话并 Flush 隧道。
  void DriveAll(const std::vector<net::PollFd>* pfds = 0, bool recv = true);
  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  int WaitMs() const;
  void SetEgress(const std::string& iface);
  void DropAll();
  /// 见 hy2::Pool::Migrate。返回留下的会话数。
  int Migrate(std::uint32_t local_be);
  void Warm();
  /// 热重载：只留 active 里 (服务器, 端口) 的会话和重拨记录；其余的流跑完再拆。
  void Prune(const std::vector<std::pair<std::uint32_t, std::uint16_t> >& active);
  int SessionCount() const;
  std::uint64_t Drives() const;
  const std::vector<PoolSess*>& Live() const;

  /// 调试快照的一个槽（有多连接节点时按节点×槽，否则按会话）。
  struct SlotView {
    PoolSess* sess;
    int reconnects;
    std::uint16_t port;
  };
  void Slots(std::vector<SlotView>* out) const;

  /// 多开槽空闲多久回收（自检改小）。
  static ngtcp2_tstamp idle_recycle_ns;

 private:
  PoolImpl* impl_;
  PoolCore(const PoolCore&);
  PoolCore& operator=(const PoolCore&);
};

/// conns 夹到 [1, kMaxConns]。
int ConnN(const PeerCfg& c);
/// 第 i 个槽的服务端端口。
std::uint16_t PortOf(const PeerCfg& c, int i);
/// LAN 五元组哈希（选槽）。
std::uint32_t FlowHash(std::uint32_t src, std::uint16_t sport, std::uint32_t dst,
                       std::uint16_t dport);
/// 槽配置的公共部分：端口、槽号，清掉 LAN 五元组。
void ToSlot(PeerCfg* c, int i);

}  // namespace quic
}  // namespace pcli
