#include "pcli/config_diagnostics.hpp"
#include "pcli/route/srs.hpp"

#include <cctype>
#include <cstring>
#include <string>
#include <vector>
#include <iostream>
#include <utility>

#ifdef PCLI_HAVE_ZLIB
#include <zlib.h>
#endif

namespace pcli {
namespace route {
namespace {

const char kSrsMagic[3] = {'S', 'R', 'S'};
const std::uint8_t kMaxSrsVersion = 4;
const int kMaxRuleDepth = 8;

const std::uint8_t kPrefixLabel = '\r';
const std::uint8_t kRootLabel = '\n';

enum ItemType {
  kItemQueryType = 0,
  kItemNetwork,
  kItemDomain,
  kItemDomainKeyword,
  kItemDomainRegex,
  kItemSourceIpCidr,
  kItemIpCidr,
  kItemSourcePort,
  kItemSourcePortRange,
  kItemPort,
  kItemPortRange,
  kItemProcessName,
  kItemProcessPath,
  kItemPackageName,
  kItemWifiSsid,
  kItemWifiBssid,
  kItemAdGuardDomain,
  kItemProcessPathRegex,
  kItemNetworkType,
  kItemNetworkIsExpensive,
  kItemNetworkIsConstrained,
  kItemNetworkInterfaceAddress,
  kItemDefaultInterfaceAddress,
  kItemFinal = 0xff
};

/// 带边界检查的字节读取器。任何越界都会让 ok 变 false。
struct Reader {
  const std::uint8_t* p;
  std::size_t n;
  std::size_t pos;
  bool ok;

  Reader(const std::uint8_t* data, std::size_t len) : p(data), n(len), pos(0), ok(true) {}

  std::size_t Left() const { return n - pos; }

  std::uint8_t U8() {
    if (pos >= n) {
      ok = false;
      return 0;
    }
    return p[pos++];
  }

  std::uint64_t Uvarint() {
    std::uint64_t v = 0;
    for (int shift = 0; shift < 70; shift += 7) {
      const std::uint8_t b = U8();
      if (!ok) {
        return 0;
      }
      v |= static_cast<std::uint64_t>(b & 0x7f) << shift;
      if ((b & 0x80) == 0) {
        return v;
      }
    }
    ok = false;
    return 0;
  }

  std::uint64_t U64be() {
    if (Left() < 8) {
      ok = false;
      return 0;
    }
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
      v = (v << 8) | p[pos + i];
    }
    pos += 8;
    return v;
  }

  const std::uint8_t* Take(std::size_t len) {
    if (Left() < len) {
      ok = false;
      return 0;
    }
    const std::uint8_t* out = p + pos;
    pos += len;
    return out;
  }
};

/// 读 uvarint 个数 + 每个 elem 字节的定长元素，只跳过。
void SkipFixedSlice(Reader* r, std::size_t elem) {
  const std::uint64_t cnt = r->Uvarint();
  if (!r->ok || cnt > r->Left() / elem) {
    r->ok = false;
    return;
  }
  r->Take(static_cast<std::size_t>(cnt) * elem);
}

/// v4 Prefix：uvarint 地址长度 + 字节 + uint8 前缀长度。
void SkipPrefix(Reader* r) {
  const std::uint64_t n = r->Uvarint();
  if (!r->ok || n > 16) {
    r->ok = false;
    return;
  }
  r->Take(static_cast<std::size_t>(n));
  r->U8();
}

void SkipPrefixList(Reader* r) {
  const std::uint64_t cnt = r->Uvarint();
  if (!r->ok || cnt > r->Left()) {
    r->ok = false;
    return;
  }
  for (std::uint64_t i = 0; i < cnt && r->ok; ++i) {
    SkipPrefix(r);
  }
}

/// v4 network_interface_address：uvarint 项数，每项 uint8 键 + Prefix 列表。
void SkipNetworkInterfaceAddress(Reader* r) {
  const std::uint64_t n = r->Uvarint();
  if (!r->ok || n > r->Left()) {
    r->ok = false;
    return;
  }
  for (std::uint64_t i = 0; i < n && r->ok; ++i) {
    r->U8();
    SkipPrefixList(r);
  }
}

/// 读 uvarint 个数 + 每条（uvarint 长度 + 字节）的字符串，只跳过。
void SkipStrings(Reader* r) {
  const std::uint64_t cnt = r->Uvarint();
  if (!r->ok || cnt > r->Left()) {
    r->ok = false;
    return;
  }
  for (std::uint64_t i = 0; i < cnt && r->ok; ++i) {
    const std::uint64_t len = r->Uvarint();
    if (!r->ok || len > r->Left()) {
      r->ok = false;
      return;
    }
    r->Take(static_cast<std::size_t>(len));
  }
}

/// 读字符串数组（domain_keyword），转小写追加到 out。
bool ReadStrings(Reader* r, std::vector<std::string>* out) {
  const std::uint64_t cnt = r->Uvarint();
  if (!r->ok || cnt > r->Left()) {
    return false;
  }
  for (std::uint64_t i = 0; i < cnt && r->ok; ++i) {
    const std::uint64_t len = r->Uvarint();
    if (!r->ok || len > r->Left()) {
      return false;
    }
    const std::uint8_t* p = r->Take(static_cast<std::size_t>(len));
    std::string kw(reinterpret_cast<const char*>(p), static_cast<std::size_t>(len));
    for (std::size_t k = 0; k < kw.size(); ++k) {
      kw[k] = static_cast<char>(std::tolower(static_cast<unsigned char>(kw[k])));
    }
    if (!kw.empty()) {
      out->push_back(kw);
    }
  }
  return r->ok;
}

bool ReadU64Slice(Reader* r, std::vector<std::uint64_t>* out) {
  const std::uint64_t cnt = r->Uvarint();
  if (!r->ok || cnt > r->Left() / 8) {
    return false;
  }
  out->reserve(static_cast<std::size_t>(cnt));
  for (std::uint64_t i = 0; i < cnt; ++i) {
    out->push_back(r->U64be());
  }
  return r->ok;
}

int PopCount64(std::uint64_t w) {
  w = w - ((w >> 1) & 0x5555555555555555ull);
  w = (w & 0x3333333333333333ull) + ((w >> 2) & 0x3333333333333333ull);
  w = (w + (w >> 4)) & 0x0f0f0f0f0f0f0f0full;
  return static_cast<int>((w * 0x0101010101010101ull) >> 56);
}

int Ctz64(std::uint64_t w) {
  int n = 0;
  while ((w & 1u) == 0) {
    w >>= 1;
    ++n;
  }
  return n;
}

/// 按 UTF-8 字符为单位反转（对应 Go reverseDomain）。
std::string ReverseDomain(const std::string& s) {
  std::string out(s.size(), '\0');
  std::size_t i = 0;
  const std::size_t l = s.size();
  while (i < l) {
    const std::uint8_t c = static_cast<std::uint8_t>(s[i]);
    std::size_t w = 1;
    if (c >= 0xf0) {
      w = 4;
    } else if (c >= 0xe0) {
      w = 3;
    } else if (c >= 0xc0) {
      w = 2;
    }
    if (i + w > l) {
      w = l - i;
    }
    i += w;
    std::memcpy(&out[l - i], s.data() + (i - w), w);
  }
  return out;
}

/// 解析中间态：一条 default 规则里读到的东西。
struct DefaultRule {
  SuccinctDomainSet domain;
  bool has_domain;
  std::vector<IpRange> ranges;
  std::vector<IpRange6> ranges6;
  bool has_ip;
  bool has_other;  ///< 端口 / 网络 / 进程等，AND 语义无法表达
  bool invert;
  std::vector<std::string> keywords;
  std::size_t items;  ///< regex / AdGuard
  std::size_t v6;
  DefaultRule() : has_domain(false), has_ip(false), has_other(false), invert(false), items(0), v6(0) {}
};

/// 读 IPSet：version=1，uint64 个数，每项 From/To 各为 uvarint 长度 + 字节。
bool ReadIpSet(Reader* r, DefaultRule* rule, bool keep) {
  if (r->U8() != 1 || !r->ok) {
    return false;
  }
  const std::uint64_t cnt = r->U64be();
  if (!r->ok || cnt > r->Left() / 2) {
    return false;
  }
  for (std::uint64_t i = 0; i < cnt; ++i) {
    const std::uint64_t fl = r->Uvarint();
    const std::uint8_t* from = r->ok && fl <= 16 ? r->Take(static_cast<std::size_t>(fl)) : 0;
    const std::uint64_t tl = r->Uvarint();
    const std::uint8_t* to = r->ok && tl <= 16 ? r->Take(static_cast<std::size_t>(tl)) : 0;
    if (!r->ok || from == 0 || to == 0) {
      return false;
    }
    if (fl == 4 && tl == 4) {
      IpRange rg;
      rg.start = (static_cast<std::uint32_t>(from[0]) << 24) | (static_cast<std::uint32_t>(from[1]) << 16) |
                 (static_cast<std::uint32_t>(from[2]) << 8) | from[3];
      rg.end = (static_cast<std::uint32_t>(to[0]) << 24) | (static_cast<std::uint32_t>(to[1]) << 16) |
               (static_cast<std::uint32_t>(to[2]) << 8) | to[3];
      if (keep) {
        rule->ranges.push_back(rg);
      }
    } else if (keep && fl == 16 && tl == 16 && RuleSetKeepV6()) {
      IpRange6 rg;
      std::memcpy(rg.start, from, 16);
      std::memcpy(rg.end, to, 16);
      rule->ranges6.push_back(rg);
    } else if (keep) {
      ++rule->v6;
    }
  }
  return true;
}

/// 读一个 item，遇到 Final 返回 true（done）。失败时 r->ok = false。
bool ReadItem(Reader* r, DefaultRule* rule) {
  const std::uint8_t t = r->U8();
  if (!r->ok) {
    return true;
  }
  switch (t) {
    case kItemQueryType:
    case kItemSourcePort:
    case kItemPort:
      SkipFixedSlice(r, 2);
      rule->has_other = true;
      break;
    case kItemNetworkType:
      SkipFixedSlice(r, 1);
      rule->has_other = true;
      break;
    case kItemNetwork:
    case kItemSourcePortRange:
    case kItemPortRange:
    case kItemProcessName:
    case kItemProcessPath:
    case kItemProcessPathRegex:
    case kItemPackageName:
    case kItemWifiSsid:
    case kItemWifiBssid:
      SkipStrings(r);
      rule->has_other = true;
      break;
    case kItemDomainKeyword:
      if (!ReadStrings(r, &rule->keywords)) {
        r->ok = false;
      }
      rule->has_domain = true;
      break;
    case kItemDomainRegex:
      SkipStrings(r);
      rule->has_domain = true;
      ++rule->items;
      break;
    case kItemDomain: {
      std::size_t used = 0;
      if (!rule->domain.Parse(r->p + r->pos, r->Left(), &used)) {
        r->ok = false;
        break;
      }
      r->pos += used;
      rule->has_domain = true;
      break;
    }
    case kItemAdGuardDomain: {
      SuccinctDomainSet dummy;
      std::size_t used = 0;
      if (!dummy.Parse(r->p + r->pos, r->Left(), &used)) {
        r->ok = false;
        break;
      }
      r->pos += used;
      rule->has_domain = true;
      ++rule->items;
      break;
    }
    case kItemSourceIpCidr:
      if (!ReadIpSet(r, rule, false)) {
        r->ok = false;
      }
      rule->has_other = true;
      break;
    case kItemIpCidr:
      if (!ReadIpSet(r, rule, true)) {
        r->ok = false;
      }
      rule->has_ip = true;
      break;
    case kItemNetworkIsExpensive:
    case kItemNetworkIsConstrained:
      rule->has_other = true;
      break;
    case kItemNetworkInterfaceAddress:
      SkipNetworkInterfaceAddress(r);
      rule->has_other = true;
      break;
    case kItemDefaultInterfaceAddress:
      SkipPrefixList(r);
      rule->has_other = true;
      break;
    case kItemFinal:
      rule->invert = r->U8() != 0;
      return true;
    default:
      r->ok = false;
      break;
  }
  return !r->ok;
}

bool ReadRule(Reader* r, int depth, SrsContent* out);

/// 读 logical：仅无 invert 的 OR 能展平为并集，其余整条跳过。
bool ReadLogical(Reader* r, int depth, SrsContent* out) {
  const std::uint8_t mode = r->U8();
  const std::uint64_t cnt = r->Uvarint();
  if (!r->ok || mode > 1 || cnt > r->Left()) {
    return false;
  }
  SrsContent sub;
  for (std::uint64_t i = 0; i < cnt; ++i) {
    if (!ReadRule(r, depth + 1, &sub)) {
      return false;
    }
  }
  const bool invert = r->U8() != 0;
  if (!r->ok) {
    return false;
  }
  if (mode == 1 && !invert) {
    for (std::size_t i = 0; i < sub.domain_sets.size(); ++i) {
      out->domain_sets.push_back(std::move(sub.domain_sets[i]));
    }
    out->ranges.insert(out->ranges.end(), sub.ranges.begin(), sub.ranges.end());
    out->ranges6.insert(out->ranges6.end(), sub.ranges6.begin(), sub.ranges6.end());
    out->keywords.insert(out->keywords.end(), sub.keywords.begin(), sub.keywords.end());
    out->skipped_rules += sub.skipped_rules;
  } else {
    ++out->skipped_rules;
  }
  out->skipped_items += sub.skipped_items;
  out->skipped_v6 += sub.skipped_v6;
  return true;
}

bool ReadDefault(Reader* r, SrsContent* out) {
  DefaultRule rule;
  while (!ReadItem(r, &rule)) {
  }
  if (!r->ok) {
    return false;
  }
  out->skipped_items += rule.items;
  out->skipped_v6 += rule.v6;
  const bool usable = !rule.invert && !rule.has_other && !(rule.has_domain && rule.has_ip);
  if (!usable) {
    ++out->skipped_rules;
    return true;
  }
  if (rule.has_domain && !rule.keywords.empty()) {
    out->keywords.insert(out->keywords.end(), rule.keywords.begin(), rule.keywords.end());
  }
  if (rule.has_domain && rule.domain.Bytes() > 0) {
    out->domain_sets.push_back(std::move(rule.domain));
  }
  out->ranges.insert(out->ranges.end(), rule.ranges.begin(), rule.ranges.end());
  out->ranges6.insert(out->ranges6.end(), rule.ranges6.begin(), rule.ranges6.end());
  return true;
}

bool ReadRule(Reader* r, int depth, SrsContent* out) {
  if (depth > kMaxRuleDepth) {
    return false;
  }
  const std::uint8_t t = r->U8();
  if (!r->ok) {
    return false;
  }
  if (t == 0) {
    return ReadDefault(r, out);
  }
  if (t == 1) {
    return ReadLogical(r, depth, out);
  }
  return false;
}

#ifdef PCLI_HAVE_ZLIB
/// 解压 zlib 流到 out；压缩段或 inflate 超上限视为失败。
bool Inflate(const std::uint8_t* in, std::size_t n, std::vector<std::uint8_t>* out) {
  if (n == 0 || n > kMaxSrsCompressed) {
    return false;
  }
  z_stream zs;
  std::memset(&zs, 0, sizeof(zs));
  if (inflateInit(&zs) != Z_OK) {
    return false;
  }
  zs.next_in = const_cast<Bytef*>(in);
  zs.avail_in = static_cast<uInt>(n);
  std::vector<std::uint8_t> buf;
  std::size_t cap = n * 4;
  if (cap < 4096) {
    cap = 4096;
  }
  if (cap > kMaxSrsInflated) {
    cap = kMaxSrsInflated;
  }
  buf.resize(cap);
  std::size_t have = 0;
  int rc = Z_OK;
  while (rc != Z_STREAM_END) {
    if (have == buf.size()) {
      if (buf.size() >= kMaxSrsInflated) {
        inflateEnd(&zs);
        return false;
      }
      std::size_t next = buf.size() * 2;
      if (next > kMaxSrsInflated) {
        next = kMaxSrsInflated;
      }
      if (next <= buf.size()) {
        inflateEnd(&zs);
        return false;
      }
      buf.resize(next);
    }
    zs.next_out = &buf[have];
    zs.avail_out = static_cast<uInt>(buf.size() - have);
    rc = inflate(&zs, Z_NO_FLUSH);
    have = buf.size() - zs.avail_out;
    if (have > kMaxSrsInflated) {
      inflateEnd(&zs);
      return false;
    }
    if (rc != Z_OK && rc != Z_STREAM_END) {
      inflateEnd(&zs);
      return false;
    }
    if (rc == Z_OK && zs.avail_in == 0 && zs.avail_out != 0) {
      inflateEnd(&zs);
      return false;
    }
  }
  inflateEnd(&zs);
  buf.resize(have);
  out->swap(buf);
  return true;
}
#endif

}  // namespace

bool SuccinctDomainSet::Parse(const std::uint8_t* data, std::size_t n, std::size_t* used) {
  Reader r(data, n);
  r.U8();  // 保留字节，固定 0
  leaves_.clear();
  bitmap_.clear();
  labels_.clear();
  if (!ReadU64Slice(&r, &leaves_) || !ReadU64Slice(&r, &bitmap_)) {
    return false;
  }
  const std::uint64_t nlab = r.Uvarint();
  if (!r.ok || nlab > r.Left()) {
    return false;
  }
  const std::uint8_t* lp = r.Take(static_cast<std::size_t>(nlab));
  if (!r.ok) {
    return false;
  }
  labels_.assign(lp, lp + nlab);
  std::size_t ones = 0;
  long last_one = -1;
  for (std::size_t i = 0; i < bitmap_.size(); ++i) {
    ones += static_cast<std::size_t>(PopCount64(bitmap_[i]));
    if (bitmap_[i] != 0) {
      int hi = 63;
      while (((bitmap_[i] >> hi) & 1u) == 0) {
        --hi;
      }
      last_one = static_cast<long>(i * 64 + static_cast<std::size_t>(hi));
    }
  }
  const std::size_t zeros = static_cast<std::size_t>(last_one + 1) - ones;
  if (ones != zeros + 1 || labels_.size() != zeros) {
    return false;
  }
  const std::size_t lw = (ones + 63) >> 6;
  if (leaves_.size() < lw) {
    leaves_.resize(lw, 0);
  }
  BuildIndex();
  *used = r.pos;
  return true;
}

void SuccinctDomainSet::BuildIndex() {
  ranks_.assign(bitmap_.size() + 1, 0);
  selects_.clear();
  std::uint32_t total = 0;
  for (std::size_t w = 0; w < bitmap_.size(); ++w) {
    ranks_[w] = total;
    std::uint64_t bits = bitmap_[w];
    for (int b = 0; b < 64 && bits != 0; ++b) {
      if ((bits & 1u) != 0) {
        if ((total & 31u) == 0) {
          selects_.push_back(static_cast<std::uint32_t>(w * 64 + static_cast<std::size_t>(b)));
        }
        ++total;
      }
      bits >>= 1;
    }
  }
  ranks_[bitmap_.size()] = total;
}

std::size_t SuccinctDomainSet::Bytes() const {
  return (leaves_.size() + bitmap_.size()) * 8 + labels_.size() +
         (ranks_.size() + selects_.size()) * 4;
}

void SuccinctDomainSet::Keys(std::vector<std::string>* out) const {
  if (bitmap_.empty()) {
    return;
  }
  // 深度优先。每帧是一条边：父节点、边的位图下标、父节点处的键长。键是反转域名。
  struct Edge {
    std::size_t parent;
    std::size_t bm;
    std::size_t depth;
  };
  std::vector<Edge> stack;
  std::string key;
  std::size_t node = 0;
  std::size_t bm = 0;
  bool root = true;
  while (root || !stack.empty()) {
    if (!root) {
      const Edge e = stack.back();
      stack.pop_back();
      key.resize(e.depth);
      key += static_cast<char>(labels_[e.bm - e.parent]);
      node = CountZeros(e.bm + 1);
      const long sel = node > 0 ? Select1(node - 1) : -1;
      if (sel < 0) {
        continue;
      }
      bm = static_cast<std::size_t>(sel) + 1;
    }
    root = false;
    if (Bit(leaves_, node) && !key.empty()) {
      const std::string fwd(key.rbegin(), key.rend());
      if (fwd[0] == static_cast<char>(kRootLabel)) {
        out->push_back("+" + fwd.substr(1));
      } else if (fwd[0] == static_cast<char>(kPrefixLabel)) {
        out->push_back(fwd.substr(1));
      } else {
        out->push_back(fwd);
      }
    }
    if (key.size() > 512) {
      continue;
    }
    for (; (bm >> 6) < bitmap_.size() && !Bit(bitmap_, bm); ++bm) {
      if (bm < node || bm - node >= labels_.size()) {
        break;
      }
      Edge e = {node, bm, key.size()};
      stack.push_back(e);
    }
  }
}

bool SuccinctDomainSet::Bit(const std::vector<std::uint64_t>& bm, std::size_t i) const {
  const std::size_t w = i >> 6;
  return w < bm.size() && ((bm[w] >> (i & 63)) & 1u) != 0;
}

std::size_t SuccinctDomainSet::Rank1(std::size_t i) const {
  const std::size_t w = i >> 6;
  if (w >= bitmap_.size()) {
    return ranks_[bitmap_.size()];
  }
  const std::size_t j = i & 63;
  const std::uint64_t mask = (static_cast<std::uint64_t>(1) << j) - 1;
  return ranks_[w] + static_cast<std::size_t>(PopCount64(bitmap_[w] & mask));
}

std::size_t SuccinctDomainSet::CountZeros(std::size_t i) const { return i - Rank1(i); }

long SuccinctDomainSet::Select1(std::size_t i) const {
  const std::size_t k = i >> 5;
  if (k >= selects_.size()) {
    return -1;
  }
  std::size_t w = selects_[k] >> 6;
  while (w + 1 < ranks_.size() && ranks_[w + 1] <= i) {
    ++w;
  }
  if (w >= bitmap_.size()) {
    return -1;
  }
  std::uint64_t bits = bitmap_[w];
  std::size_t skip = i - ranks_[w];
  if (static_cast<std::size_t>(PopCount64(bits)) <= skip) {
    return -1;
  }
  while (skip > 0) {
    bits &= bits - 1;
    --skip;
  }
  return static_cast<long>(w * 64 + static_cast<std::size_t>(Ctz64(bits)));
}

bool SuccinctDomainSet::Match(const std::string& host) const {
  if (bitmap_.empty() || host.empty()) {
    return false;
  }
  const std::string key = ReverseDomain(host);
  std::size_t node = 0;
  std::size_t bm = 0;
  for (std::size_t i = 0; i < key.size(); ++i) {
    const std::uint8_t c = static_cast<std::uint8_t>(key[i]);
    for (;; ++bm) {
      if ((bm >> 6) >= bitmap_.size()) {
        return false;
      }
      if (Bit(bitmap_, bm)) {
        return false;
      }
      if (bm < node || bm - node >= labels_.size()) {
        return false;
      }
      const std::uint8_t lab = labels_[bm - node];
      if (lab == kPrefixLabel) {
        return true;
      }
      if (lab == kRootLabel) {
        const std::size_t next = CountZeros(bm + 1);
        if (c == '.' && Bit(leaves_, next)) {
          return true;
        }
      }
      if (lab == c) {
        break;
      }
    }
    node = CountZeros(bm + 1);
    if (node == 0) {
      return false;
    }
    const long sel = Select1(node - 1);
    if (sel < 0) {
      return false;
    }
    bm = static_cast<std::size_t>(sel) + 1;
  }
  if (Bit(leaves_, node)) {
    return true;
  }
  for (;; ++bm) {
    if ((bm >> 6) >= bitmap_.size() || Bit(bitmap_, bm)) {
      return false;
    }
    if (bm < node || bm - node >= labels_.size()) {
      return false;
    }
    const std::uint8_t lab = labels_[bm - node];
    if (lab == kPrefixLabel || lab == kRootLabel) {
      return true;
    }
  }
}

bool LooksLikeSrs(const std::uint8_t* data, std::size_t n) {
  return data != 0 && n >= 4 && std::memcmp(data, kSrsMagic, 3) == 0;
}

bool ParseSrs(const std::uint8_t* data, std::size_t n, SrsContent* out) {
  if (out == 0 || !LooksLikeSrs(data, n)) {
    return false;
  }
  if (n > 4 + kMaxSrsCompressed) {
    PCLI_CONFIG_ERR << "srs compressed too large\n";
    return false;
  }
  const std::uint8_t version = data[3];
  if (version == 0 || version > kMaxSrsVersion) {
    PCLI_CONFIG_ERR << "srs version unsupported: " << static_cast<int>(version) << "\n";
    return false;
  }
#ifdef PCLI_HAVE_ZLIB
  std::vector<std::uint8_t> raw;
  if (!Inflate(data + 4, n - 4, &raw)) {
    PCLI_CONFIG_ERR << "srs inflate failed\n";
    return false;
  }
  Reader r(raw.empty() ? 0 : &raw[0], raw.size());
  const std::uint64_t cnt = r.Uvarint();
  if (!r.ok || cnt > r.Left()) {
    return false;
  }
  SrsContent res;
  res.version = version;
  res.rules = static_cast<std::size_t>(cnt);
  for (std::uint64_t i = 0; i < cnt; ++i) {
    if (!ReadRule(&r, 0, &res)) {
      PCLI_CONFIG_ERR << "srs rule[" << i << "] parse failed\n";
      return false;
    }
  }
  *out = std::move(res);
  return true;
#else
  PCLI_CONFIG_ERR << "srs needs a build with PCLI_STATIC_ZLIB=ON\n";
  return false;
#endif
}

}  // namespace route
}  // namespace pcli
