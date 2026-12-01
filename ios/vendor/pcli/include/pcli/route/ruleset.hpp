#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

namespace pcli {
namespace route {

class SuccinctDomainSet;

/// 合并后的 IPv4 闭区间，主机字节序。
struct IpRange {
  std::uint32_t start;
  std::uint32_t end;
};

/// 就地排序并合并重叠或相邻区间。
void MergeIpRanges(std::vector<IpRange>* ranges);

/// IPv6 闭区间（IPv6 三期），16 字节大端。
struct IpRange6 {
  std::uint8_t start[16];
  std::uint8_t end[16];
};
void MergeIpRanges6(std::vector<IpRange6>* ranges);
/// IPv6 CIDR 文本 → 闭区间。v4 或坏文本返回 false。
bool ParseIpv6Cidr(const std::string& text, IpRange6* out);

/// 当前加载线程是否保留 v6 区间；默认 false，候选重载不能改变其他线程的解析策略。
void SetRuleSetKeepV6(bool keep);
bool RuleSetKeepV6();

/// 主机侧写出的规则集内容。域名与后缀小写、去重；区间写出前再合并。
struct RulesetV2Data {
  std::vector<std::string> domains;
  std::vector<std::string> suffixes;
  std::vector<IpRange> ranges;
  /// IPv6 三期：v6 区间（头 44/48 字节处的计数与偏移，旧读者忽略）。
  std::vector<IpRange6> ranges6;
};

/// 写出 PCLISET2：64 字节头 + 字符串表 + 域名/后缀偏移 + IPv4 区间。
bool WriteRulesetV2(const std::string& path, const RulesetV2Data& data);
/// 只写区间表（域名计数为 0）。
bool WriteRulesetV2(const std::string& path, const std::vector<IpRange>& ranges);

/// 把 IPv4 CIDR 文本转成闭区间。IPv6 或坏文本返回 false。
bool ParseIpv4Cidr(const std::string& text, IpRange* out);

/// `LoadCacheFile` 结果：Linux 可软加载缺文件；Windows W2 的 LoadFile 必须失败，不能换空集。
/// SRS 无 zlib 时所有平台均必须失败。
enum CacheLoad {
  kCacheOk = 0,
  kCacheMissing,
  kCacheSrsNeedZlib,
  kCacheInvalid
};

/// 一条本地缓存或内联规则集。IP 查合并区间；域名仍是精确/后缀集合。
class RuleSet {
 public:
  RuleSet();

  const std::string& Tag() const { return tag_; }
  void SetTag(const std::string& tag) { tag_ = tag; }
  /// 热重载：来源指纹（文件路径+大小+mtime，或 inline 原文哈希）。相同就直接共用旧的，不重读。
  const std::string& SourceKey() const { return src_key_; }
  void SetSourceKey(const std::string& k) { src_key_ = k; }

  /// 加载 PCLISET2（区间与域名表）；`SRS` 头走 sing-box .srs 直读（需 zlib）；否则当 v1 文本。
  /// Windows 使用只读文件映射，复用相同的格式校验及规则内容加载。
  CacheLoad LoadCacheFile(const std::string& path);
  /// 追加一条 DOMAIN / DOMAIN-SUFFIX / IP-CIDR（内联）。
  bool AddRule(const std::string& kind, const std::string& value);

  /// why 非空时写命中的条目（路由分析用），如 "suffix:blackberry.com"、"cidr:1.0.1.0-1.0.3.255"。
  bool MatchDomain(const std::string& host, std::string* why = 0) const;
  bool MatchIp(std::uint32_t be_addr, std::string* why = 0) const;
  /// IPv6 三期：16 字节 v6 地址是否落在 v6 区间里。
  bool MatchIp6(const std::uint8_t addr[16], std::string* why = 0) const;
  bool Empty() const;

  std::size_t DomainCount() const { return domains_.size(); }
  std::size_t SuffixCount() const { return suffixes_.size(); }
  /// `.srs` 域名集个数（每条规则一个）。
  std::size_t SrsSetCount() const;
  std::size_t CidrCount() const;
  std::size_t Cidr6Count() const;
  std::size_t KeywordCount() const { return keywords_.size(); }

 private:
  std::string src_key_;
  void Seal() const;
  bool LoadV2(const std::uint8_t* data, std::size_t n);
  bool LoadV1Text(const std::string& path);
  bool LoadSrs(const std::uint8_t* data, std::size_t n);

  std::string tag_;
  std::unordered_set<std::string> domains_;
  std::unordered_set<std::string> suffixes_;
  /// `.srs` 的 succinct 域名集；拷贝 RuleSet 时共享。
  std::shared_ptr<const std::vector<SuccinctDomainSet> > srs_domains_;
  /// `.srs` 的 domain_keyword（小写子串）。
  std::vector<std::string> keywords_;
  mutable std::vector<IpRange> ranges_;
  mutable std::vector<IpRange6> ranges6_;
  mutable bool dirty_;
};

/// tag → RuleSet。Match* 对未知 tag 返回 false。
class RuleSetStore {
 public:
  bool Add(const RuleSet& set);
  /// 热重载时复用上一份（不拷贝域名表，避免 UDX710 上 OOM）。
  bool Share(const std::shared_ptr<const RuleSet>& set);
  const RuleSet* Find(const std::string& tag) const;
  std::shared_ptr<const RuleSet> GetShared(const std::string& tag) const;
  bool MatchDomain(const std::string& tag, const std::string& host) const;
  bool MatchIp(const std::string& tag, std::uint32_t be_addr) const;
  /// 任一 tag 命中即真。
  /// why 非空时写 "tag 条目"（路由分析）。
  bool MatchDomainAny(const std::vector<std::string>& tags, const std::string& host,
                      std::string* why = 0) const;
  bool MatchIpAny(const std::vector<std::string>& tags, std::uint32_t be_addr,
                  std::string* why = 0) const;
  bool MatchIp6Any(const std::vector<std::string>& tags, const std::uint8_t addr[16],
                   std::string* why = 0) const;
  std::size_t Size() const { return sets_.size(); }
  void Clear() { sets_.clear(); }

 private:
  std::vector<std::shared_ptr<const RuleSet> > sets_;
};

}  // namespace route
}  // namespace pcli
