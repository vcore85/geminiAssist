#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "pcli/net/mpq.hpp"

namespace pcli {
namespace quic {

/**
 * @brief QUIC 出站的公共拨号参数（hy2 / TUIC 的 Cfg 从这里派生）。
 *
 * 连接池只看这些字段分会话；协议自己的字段（口令、拥塞参数、UDP 模式等）
 * 经 SameProto 比较，Clone 复制整份派生配置。
 */
struct PeerCfg {
  std::string sni;
  std::string ca_file;
  std::string egress;
  std::uint32_t server_be;
  std::uint16_t port;
  bool insecure;
  /// 同时打开的 QUIC 条数，1–8，缺省 1。
  int conns;
  /// 多连接时每条连接的服务端端口（按槽号轮流取），空时都用 port。
  std::vector<std::uint16_t> ports;
  std::vector<std::uint16_t> hop_ports;
  int hop_s;
  bool hop_relay;
  /// LAN 侧五元组，只用来把流哈希到槽，不参与比较。
  std::uint32_t lan_src_be;
  std::uint16_t lan_sport;
  int slot;
  /// MPQUIC 外层隧道（mpq.ports 非空时开）。
  mpq::TunnelCfg mpq;
  std::string mpq_upstream;
  PeerCfg();
  virtual ~PeerCfg() {}
  /// 复制整份派生配置。
  virtual PeerCfg* Clone() const = 0;
  /// 协议自己的字段是否相同（o 与 this 是同一派生类型）。
  virtual bool SameProto(const PeerCfg& o) const = 0;
};

/// 同一条出站（含端口和出口网卡）。
bool SameOutbound(const PeerCfg& a, const PeerCfg& b);
/// 除出口网卡外是同一条出站。
bool SameExceptEgress(const PeerCfg& a, const PeerCfg& b);
/// 同一个多连接节点（比端口表，不比 port）。
bool SameNode(const PeerCfg& a, const PeerCfg& b);

}  // namespace quic
}  // namespace pcli
