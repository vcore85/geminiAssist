#pragma once

#include "pcli/route/table.hpp"
#include "pcli/tun/device.hpp"

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace pcli {
namespace stack {

/// IPv6 二期：TUN 边缘的有状态 v6↔v4 转换（类似 SIIT/NAT46），只在 route::Table::Ipv6Path() 为真时装。
///
/// - 入：客户端 v6 源地址映射到 100.127.0.0/16 里的内部 v4；目的是 Fake-IP v6（前 96 位为
///   dns.fake_ip_range6）时取低 32 位得到 198.18 Fake-IP；其他 v6 字面量以文本登记进 Fake-IP 池，
///   规则按 v6 CIDR / 私网判，判直连就拒（二期没有 v6 直连）。
/// - 出：发往内部 v4 的包翻回 v6；TCP SYN/SYN-ACK 的 MSS 压到 mtu-60；ICMPv4 错误翻成 ICMPv6。
/// - 本地：ICMPv6 echo 发往 TUN 自己的 v6 地址或 Fake-IP v6 时直接回；ND/组播丢；分片丢（计数）。
///
/// 这样 netstack / mini 栈、UDP NAT、连接表都不用改，v4 的结构体不变大；关掉时这些表一个都不分配。
class V6Edge : public tun::PacketHook {
 public:
  struct Stats {
    std::uint64_t in;
    std::uint64_t out;
    std::uint64_t frag_drop;
    std::uint64_t ext_skip;
    std::uint64_t nd_drop;
    std::uint64_t echo;
    std::uint64_t unsupported;
    std::uint64_t no_map;
    std::uint64_t clients;
    std::uint64_t literals;
    /// 三期：收到的分片数 / 重组成功的包数 / 当前在重组的条目。
    /// frag_drop 现在是重叠、超大、超时、表满而丢掉的次数（二期是所有分片）。
    std::uint64_t frag_in;
    std::uint64_t frag_ok;
    std::uint64_t frag_pending;
  };

  V6Edge();
  ~V6Edge() override;

  /// 读 MTU、配 pcli0 的 v6 地址与 Fake-IP v6 路由，装钩子。失败返回 false（v6 包照旧被丢）。
  bool Open(tun::Device* device, route::Table* table);
  void Close();

  std::size_t Ingress(std::uint8_t* frame, std::size_t len, std::size_t cap) override;
  bool Egress(const std::uint8_t* ip, std::size_t len, std::vector<std::uint8_t>* out) override;

  /// 内部 v4（100.127.x.y）对应的客户端 v6 文本；不是内部地址返回空。clash_api 显示用。
  std::string ClientText(std::uint32_t be_addr) const;
  Stats Snapshot() const;
  const route::Table* Rules() const { return table_; }

  /// 当前装着的实例（没开 v6 时为空）。
  static V6Edge* Current();
  /// 内部源地址池 100.127.0.0/16。
  static bool IsInternal(std::uint32_t be_addr);
  /// 三期 v6 直连：栈里的 v4 目的（Fake-IP 槽位）是 v6 字面量时给出真实 v6 地址。
  /// 没装 V6Edge 或不是 v6 字面量返回 false（直连拨号照旧走 v4）。
  static bool RealV6(std::uint32_t be_addr, std::uint8_t out[16]);
  /// 内部源地址 → 客户端 v6（source_ip_cidr v6 用）。
  static bool SourceV6(std::uint32_t be_addr, std::uint8_t out[16]);

  /// 纯函数测试入口（self-check / sim 用）：不配网卡，只设 MTU、表和 TUN v6 地址。
  bool OpenForTest(route::Table* table, int mtu, const std::uint8_t tun6[16]);

 private:
  struct Key {
    std::uint8_t a[16];
    bool operator<(const Key& o) const;
  };
  struct Client {
    Key addr;
    std::uint64_t tick;
  };

  bool MapSrc(const std::uint8_t* src6, std::uint32_t* out);
  bool MapDst(const std::uint8_t* dst6, std::uint32_t* out);
  void DstOf(std::uint32_t be4, std::uint8_t out[16]) const;
  std::size_t Icmp6In(std::uint8_t* f, std::size_t len, std::size_t off);
  bool IcmpOut(const std::uint8_t* ip, std::size_t len, const std::uint8_t* c6,
               std::vector<std::uint8_t>* out);
  bool PlanTun(const std::string& cidr);
  /// 三期：分片重组。返回重组后整包长度（已写回 f，不含分片头），0 表示还没齐或丢弃。
  std::size_t Reassemble(std::uint8_t* f, std::size_t len, std::size_t off, std::size_t cap);

  struct Frag {
    std::uint8_t src[16];
    std::uint8_t dst[16];
    std::uint32_t id;
    std::uint8_t nh;
    std::uint8_t hop;
    std::size_t total;  // 0：最后一片还没到
    std::size_t have;
    std::vector<std::uint8_t> data;
    std::vector<std::pair<std::size_t, std::size_t> > spans;
    std::uint64_t born_ms;
  };
  std::vector<Frag> frags_;
  std::size_t frag_bytes_;

  tun::Device* device_;
  route::Table* table_;
  int mtu_;
  std::uint8_t tun6_[16];
  int tun6_prefix_;
  mutable std::mutex mu_;
  std::map<Key, std::uint32_t> by_v6_;
  std::vector<Client> clients_;
  std::map<std::uint32_t, Key> literals_;
  std::uint64_t tick_;
  std::atomic<std::uint64_t> n_in_;
  std::atomic<std::uint64_t> n_out_;
  std::atomic<std::uint64_t> n_frag_;
  std::atomic<std::uint64_t> n_ext_;
  std::atomic<std::uint64_t> n_nd_;
  std::atomic<std::uint64_t> n_echo_;
  std::atomic<std::uint64_t> n_unsup_;
  std::atomic<std::uint64_t> n_nomap_;
  std::atomic<std::uint64_t> n_frag_ok_;
  std::atomic<std::uint64_t> n_frag_bad_;
};

/// 栈 Run 里用：table 开了 v6 通路就 new 一个 V6Edge 装到 device 上，析构时卸。
class V6EdgeGuard {
 public:
  V6EdgeGuard(tun::Device* device, route::Table* table);
  ~V6EdgeGuard();
  V6Edge* Get() { return edge_; }

 private:
  V6EdgeGuard(const V6EdgeGuard&);
  V6EdgeGuard& operator=(const V6EdgeGuard&);
  tun::Device* device_;
  V6Edge* edge_;
};

}  // namespace stack
}  // namespace pcli
