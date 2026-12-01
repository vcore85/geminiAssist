#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace pcli {
namespace route {

/// 混合 Fake-IP 池：代理域名 ↔ 198.18.x。线程安全（供栈线程与线线程并发访问）。
/// 容量 4096，LRU 淘汰；跳过网段号、广播以及 *.0 / *.255。
class FakeIpPool {
 public:
  static const std::size_t kCap = 4096;

  FakeIpPool();

  /// 关掉并清空。
  void Reset();
  /// cidr 如 198.18.0.0/15，prefix 8..24；ttl 1..86400。失败保持关闭。
  bool Configure(const std::string& cidr, unsigned ttl);

  bool Enabled() const;
  unsigned Ttl() const;
  int Prefix() const;
  const std::string& RangeText() const { return range_text_; }

  /// 地址落在配置的 CIDR 内（含未分配的）。
  bool Contains(std::uint32_t be_addr) const;
  /// 丢掉全部映射，范围和开关不动。下一次 Alloc 从网段头开始。
  void Flush();
  /// 已有映射则刷新 LRU；否则分配。失败返回 0。
  std::uint32_t Alloc(const std::string& domain);
  bool Find(std::uint32_t be_addr, std::string* out) const;
  void RememberHostIp(const std::string& domain, std::uint32_t be_addr);
  /// 没有记下的真 A 时为 0。
  std::uint32_t LookupHostIp(const std::string& domain) const;
  void Swap(FakeIpPool* other);

 private:
  struct Slot {
    std::uint32_t ip_host;
    std::string domain;
    std::uint32_t real_be;
    std::uint64_t tick;
    Slot();
  };

  std::uint32_t EvictOldest();
  std::uint32_t TakeFree();

  void ResetLocked();

  mutable std::mutex mu_;
  bool enabled_;
  unsigned ttl_;
  int prefix_;
  std::uint32_t network_;
  std::uint32_t first_;
  std::uint32_t last_;
  std::uint32_t next_;
  std::uint64_t tick_;
  std::string range_text_;
  std::vector<Slot> slots_;
  std::map<std::string, std::size_t> by_domain_;
  std::map<std::uint32_t, std::size_t> by_ip_;
};

/// 浏览器 DoH canary：use-application-dns.net / _dns.resolver.arpa。
bool IsDnsCanary(const std::string& host);

}  // namespace route
}  // namespace pcli
