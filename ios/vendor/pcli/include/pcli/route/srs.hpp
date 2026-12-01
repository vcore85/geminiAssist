#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcli/route/ruleset.hpp"

namespace pcli {
namespace route {

/// sing-box `.srs` 里的 succinct 域名集（只读）。
/// 直接用文件里的位图 + 标签数组查询，不还原成字符串。
/// 键是反转后的域名；`\n` 结尾表示后缀（含根），`\r` 表示前缀（旧格式 `.x`）。
class SuccinctDomainSet {
 public:
  /// 从解压后的字节流读一个集合（对应 Go readSuccinctSet）。成功时 *used = 消耗字节数。
  bool Parse(const std::uint8_t* data, std::size_t n, std::size_t* used);
  /// host 必须已小写、无尾点。命中精确域名或任一父后缀。
  bool Match(const std::string& host) const;
  /// 估算常驻内存字节数。
  std::size_t Bytes() const;
  /// 列出全部键（正序域名）。后缀条目（含根）前缀 `+`，旧格式 `.x` 前缀条目原样带点。
  void Keys(std::vector<std::string>* out) const;

 private:
  bool Bit(const std::vector<std::uint64_t>& bm, std::size_t i) const;
  std::size_t Rank1(std::size_t i) const;
  std::size_t CountZeros(std::size_t i) const;
  /// 第 i 个 1 的位置（从 0 数）；越界返回 -1。
  long Select1(std::size_t i) const;
  void BuildIndex();

  std::vector<std::uint64_t> leaves_;
  std::vector<std::uint64_t> bitmap_;
  std::vector<std::uint8_t> labels_;
  std::vector<std::uint32_t> ranks_;
  std::vector<std::uint32_t> selects_;
};

/// 一个 `.srs` 解析后能直接用的部分。
struct SrsContent {
  std::uint8_t version;
  std::vector<SuccinctDomainSet> domain_sets;
  std::vector<IpRange> ranges;  ///< IPv4，未合并
  std::vector<IpRange6> ranges6;  ///< IPv6，未合并；只在 RuleSetKeepV6() 时收
  std::vector<std::string> keywords;  ///< domain_keyword（小写子串）
  std::size_t rules;            ///< 顶层规则数
  std::size_t skipped_rules;    ///< 语义不支持而整条跳过（AND / invert / 端口等）
  std::size_t skipped_items;    ///< regex / AdGuard 条目（未实现）
  std::size_t skipped_v6;       ///< 丢弃的 IPv6 区间（没开 v6 时）
  SrsContent() : version(0), rules(0), skipped_rules(0), skipped_items(0), skipped_v6(0) {}
};

/// 压缩段上限（不含 4 字节头）；超过则拒绝。
const std::size_t kMaxSrsCompressed = 8u * 1024u * 1024u;
/// inflate 后上限。
const std::size_t kMaxSrsInflated = 64u * 1024u * 1024u;

/// 解析整个 `.srs` 文件字节。需要 PCLI_HAVE_ZLIB；否则返回 false。
bool ParseSrs(const std::uint8_t* data, std::size_t n, SrsContent* out);

/// 文件头是否是 "SRS"。
bool LooksLikeSrs(const std::uint8_t* data, std::size_t n);

}  // namespace route
}  // namespace pcli
