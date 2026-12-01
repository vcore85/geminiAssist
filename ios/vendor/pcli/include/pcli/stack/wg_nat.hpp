#pragma once

/**
 * @file wg_nat.hpp
 * @brief wireguard 出站的 L3 改写：SNAT 到 Interface Address（TCP/UDP 端口、ICMP id 重映射），
 *        回程反向 NAT（含 ICMP 差错内层头与 UDP 后续分片），MSS 夹紧、TCP 重分段、IP 分片。
 *
 * 全部原地改写、无异常；表项上限固定。只处理 IPv4。
 */

#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

namespace pcli {
namespace stack {
namespace wgnat {

/// 解析出的 IPv4 头要点（端口/ICMP id 为主机序）。
struct Ip4 {
  std::size_t ihl;
  std::size_t total;
  std::uint8_t proto;
  std::uint32_t src_be;
  std::uint32_t dst_be;
  std::uint16_t frag_off;
  bool more_frags;
  bool df;
  /// 首片（frag_off==0）才有端口。
  bool has_ports;
  std::uint16_t sport;
  std::uint16_t dport;
  /// TCP flags（非 TCP 为 0）。
  std::uint8_t tcp_flags;
};

/// 解析 IPv4；长度不合法返回 false。total 不超过 n。
bool ParseIp4(const std::uint8_t* pkt, std::size_t n, Ip4* out);

/// RFC 1071 校验和（返回已取反、可直接写入的值，网络序字节按大端读写）。
std::uint16_t Checksum(const std::uint8_t* p, std::size_t n, std::uint32_t seed);
/// 重算 IPv4 头校验和。
void FixIpChecksum(std::uint8_t* pkt);
/// 重算 TCP/UDP/ICMP 整体校验和（整包、非分片时用）。
void FixL4Checksum(std::uint8_t* pkt, std::size_t n);

/// SYN 上把 MSS 选项压到不超过 mss（增量更新校验和）。非 SYN 不动。
void ClampMss(std::uint8_t* pkt, std::size_t n, std::uint16_t mss);

/// 只读包视图。
struct Pkt {
  const std::uint8_t* data;
  std::size_t len;
};

/// 切段/分片输出：各段在 buf 里紧挨，lens 给出各段长度。
struct Pieces {
  std::vector<std::uint8_t> buf;
  std::vector<std::size_t> lens;
  void Clear() {
    buf.clear();
    lens.clear();
  }
};

/// 把超过 mtu 的 TCP 包切成多段追加到 out。返回段数；不是 TCP 或已 <= mtu 返回 0。
std::size_t SegmentTcp(const Pkt& in, int mtu, Pieces* out);

/// DF 清零的包按 mtu 分片追加到 out（已是分片也可再切）；DF 置位返回 0。
std::size_t FragmentIp(const Pkt& in, int mtu, Pieces* out);

/// 生成 ICMP 3/4（需要分片），回给 in 的源，写入 out（至少 576 字节）。返回长度，0 表示不生成。
std::size_t BuildFragNeeded(const Pkt& in, int mtu, std::uint8_t* out);

/// 一条映射。端口/ id 为主机序。
struct Entry {
  std::uint32_t src_be;
  std::uint32_t dst_be;
  std::uint16_t sport;
  std::uint16_t dport;
  std::uint16_t mport;
  std::uint8_t proto;
  bool used;
  bool pinned;
  bool closing;
  std::int64_t last_ms;
  Entry();
};

/// SNAT 表。owner 线程独占，不加锁。
class Nat {
 public:
  Nat();
  /// local_be 为 Interface Address；max_entries 为表上限。
  void Open(std::uint32_t local_be, std::size_t max_entries);
  /// 出向改写；pinned 表示该流来自 pin（Decide 不再命中时也要继续走隧道）。失败返回 false。
  bool Outbound(std::uint8_t* pkt, std::size_t n, bool pinned);
  /// 入向（隧道 → TUN）改写；不属于任何映射返回 false。
  bool Inbound(std::uint8_t* pkt, std::size_t n);
  /// 出向包是否属于已有映射（含后续分片）；pinned 非空时写回该流是否来自 pin。
  bool OwnsFlow(const std::uint8_t* pkt, std::size_t n, bool* pinned) const;
  /// 清理超时项。
  void Reap(std::int64_t now_ms);
  void SetNow(std::int64_t now_ms);
  void Clear();
  std::size_t Size() const;
  std::size_t PinnedCount() const;
  /// 空闲超时（毫秒）：TCP、UDP、ICMP。
  void SetIdle(std::int64_t tcp_ms, std::int64_t udp_ms, std::int64_t icmp_ms);

 private:
  struct OutKey {
    std::uint32_t src_be;
    std::uint32_t dst_be;
    std::uint16_t sport;
    std::uint16_t dport;
    std::uint8_t proto;
    bool operator==(const OutKey& o) const;
  };
  struct OutHash {
    std::size_t operator()(const OutKey& k) const;
  };
  struct Frag {
    std::uint32_t src_be;
    std::uint32_t dst_be;
    std::uint16_t id;
    std::uint8_t proto;
    bool inbound;
    std::uint32_t rewrite_be;
    std::int64_t ms;
  };

  int Find(const Ip4& ip) const;
  int Create(const Ip4& ip, bool pinned);
  void Erase(int index);
  int EvictOldest();
  bool AllocPort(std::uint8_t proto, std::uint16_t want, std::uint16_t* out);
  void NoteFrag(const Frag& f);
  const Frag* FindFrag(const Frag& probe) const;
  bool InboundIcmpError(std::uint8_t* pkt, std::size_t n, const Ip4& ip);
  std::int64_t IdleOf(const Entry& e) const;

  std::uint32_t local_be_;
  std::vector<Entry> entries_;
  std::vector<int> free_;
  std::unordered_map<OutKey, int, OutHash> out_;
  std::unordered_map<std::uint32_t, int> in_;
  Frag frags_[32];
  std::size_t frag_next_;
  std::size_t pinned_;
  std::uint16_t next_port_;
  std::int64_t now_ms_;
  std::int64_t tcp_idle_ms_;
  std::int64_t udp_idle_ms_;
  std::int64_t icmp_idle_ms_;
};

/// 改写与分段逻辑的离线自检（构造包 → NAT → 反向 → 校验和正确）。
bool SelfCheck();

}  // namespace wgnat
}  // namespace stack
}  // namespace pcli
