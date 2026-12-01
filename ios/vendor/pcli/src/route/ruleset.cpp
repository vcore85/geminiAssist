#include "pcli/config_diagnostics.hpp"
#include "pcli/route/ruleset.hpp"

#include "pcli/route/srs.hpp"
#include "pcli/net/ip6.hpp"

#include "pcli/net/socket.hpp"
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <unordered_set>

namespace pcli {
namespace route {
namespace {

const char kMagic[8] = {'P', 'C', 'L', 'I', 'S', 'E', 'T', '2'};
const std::uint32_t kHeaderSize = 64;
const std::uint32_t kMaxRanges = 2000000;
const std::uint32_t kMaxNames = 2000000;
const std::size_t kMaxNameLen = 255;

struct Blob {
  const std::uint8_t* p;
  std::size_t n;
};

struct NameTable {
  std::uint32_t count;
  std::uint32_t off;
  bool suffix;
};

std::string LowerHost(const std::string& in) {
  std::string out = in;
  for (std::size_t i = 0; i < out.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(out[i]);
    if (ch >= 'A' && ch <= 'Z') {
      out[i] = static_cast<char>(ch - 'A' + 'a');
    }
  }
  while (!out.empty() && out[out.size() - 1] == '.') {
    out.erase(out.size() - 1);
  }
  return out;
}

std::uint32_t U32le(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

void PutU32le(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v);
  p[1] = static_cast<std::uint8_t>(v >> 8);
  p[2] = static_cast<std::uint8_t>(v >> 16);
  p[3] = static_cast<std::uint8_t>(v >> 24);
}

bool RangeLess(const IpRange& a, const IpRange& b) {
  if (a.start != b.start) {
    return a.start < b.start;
  }
  return a.end < b.end;
}

std::string Trim(const std::string& in) {
  std::size_t a = 0;
  while (a < in.size() && (in[a] == ' ' || in[a] == '\t' || in[a] == '\r')) {
    ++a;
  }
  std::size_t b = in.size();
  while (b > a && (in[b - 1] == ' ' || in[b - 1] == '\t' || in[b - 1] == '\r')) {
    --b;
  }
  return in.substr(a, b - a);
}

void NormalizeNames(std::vector<std::string>* names, bool suffix) {
  if (names == 0) {
    return;
  }
  std::vector<std::string> out;
  out.reserve(names->size());
  for (std::size_t i = 0; i < names->size(); ++i) {
    std::string v = LowerHost((*names)[i]);
    if (suffix) {
      while (!v.empty() && v[0] == '.') {
        v.erase(0, 1);
      }
    }
    if (v.empty() || v.size() > kMaxNameLen) {
      continue;
    }
    out.push_back(v);
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  names->swap(out);
}

std::uint32_t PushName(std::vector<std::uint8_t>* strtab, const std::string& s) {
  const std::uint32_t off = kHeaderSize + static_cast<std::uint32_t>(strtab->size());
  strtab->insert(strtab->end(), s.begin(), s.end());
  strtab->push_back(0);
  return off;
}

bool ReadCString(const Blob& blob, std::uint32_t off, std::string* out) {
  if (out == 0 || blob.p == 0 || off < kHeaderSize || off >= blob.n) {
    return false;
  }
  std::size_t i = static_cast<std::size_t>(off);
  while (i < blob.n && blob.p[i] != 0) {
    ++i;
  }
  if (i >= blob.n) {
    return false;
  }
  const std::size_t n = i - static_cast<std::size_t>(off);
  if (n == 0 || n > kMaxNameLen) {
    return false;
  }
  out->assign(reinterpret_cast<const char*>(blob.p + off), n);
  return true;
}

bool LoadNames(const Blob& blob, const NameTable& tab, std::unordered_set<std::string>* out) {
  if (out == 0) {
    return false;
  }
  if (tab.count == 0) {
    return true;
  }
  if (tab.count > kMaxNames || tab.off < kHeaderSize) {
    return false;
  }
  const std::uint64_t need =
      static_cast<std::uint64_t>(tab.off) + static_cast<std::uint64_t>(tab.count) * 4u;
  if (need > blob.n) {
    return false;
  }
  for (std::uint32_t i = 0; i < tab.count; ++i) {
    const std::uint32_t off = U32le(blob.p + tab.off + i * 4);
    std::string s;
    if (!ReadCString(blob, off, &s)) {
      return false;
    }
    s = LowerHost(s);
    if (tab.suffix) {
      while (!s.empty() && s[0] == '.') {
        s.erase(0, 1);
      }
    }
    if (!s.empty() && s.size() <= kMaxNameLen) {
      out->insert(s);
    }
  }
  return true;
}

}  // namespace

void MergeIpRanges(std::vector<IpRange>* ranges) {
  if (ranges == 0 || ranges->size() <= 1) {
    if (ranges != 0 && ranges->size() == 1 && (*ranges)[0].start > (*ranges)[0].end) {
      ranges->clear();
    }
    return;
  }
  std::sort(ranges->begin(), ranges->end(), RangeLess);
  std::vector<IpRange> out;
  out.reserve(ranges->size());
  for (std::size_t i = 0; i < ranges->size(); ++i) {
    IpRange r = (*ranges)[i];
    if (r.start > r.end) {
      continue;
    }
    if (out.empty()) {
      out.push_back(r);
      continue;
    }
    IpRange& last = out[out.size() - 1];
    const bool join = last.end == 0xffffffffu || last.end + 1 >= r.start;
    if (join) {
      if (r.end > last.end) {
        last.end = r.end;
      }
    } else {
      out.push_back(r);
    }
  }
  ranges->swap(out);
}

namespace {
thread_local bool g_keep_v6 = false;

bool Range6Less(const IpRange6& a, const IpRange6& b) {
  return std::memcmp(a.start, b.start, 16) < 0;
}

/// a + 1 == b（128 位大端）或 a >= b：相邻或重叠可合并。
bool Adjacent6(const std::uint8_t end[16], const std::uint8_t start[16]) {
  if (std::memcmp(end, start, 16) >= 0) {
    return true;
  }
  std::uint8_t n[16];
  std::memcpy(n, end, 16);
  for (int i = 15; i >= 0; --i) {
    if (++n[i] != 0) {
      break;
    }
    if (i == 0) {
      return true;
    }
  }
  return std::memcmp(n, start, 16) >= 0;
}
}  // namespace

void SetRuleSetKeepV6(bool keep) { g_keep_v6 = keep; }
bool RuleSetKeepV6() { return g_keep_v6; }

void MergeIpRanges6(std::vector<IpRange6>* ranges) {
  if (ranges == 0 || ranges->empty()) {
    return;
  }
  std::sort(ranges->begin(), ranges->end(), Range6Less);
  std::vector<IpRange6> out;
  out.reserve(ranges->size());
  for (std::size_t i = 0; i < ranges->size(); ++i) {
    const IpRange6& r = (*ranges)[i];
    if (std::memcmp(r.start, r.end, 16) > 0) {
      continue;
    }
    if (!out.empty() && Adjacent6(out.back().end, r.start)) {
      if (std::memcmp(r.end, out.back().end, 16) > 0) {
        std::memcpy(out.back().end, r.end, 16);
      }
      continue;
    }
    out.push_back(r);
  }
  out.shrink_to_fit();
  ranges->swap(out);
}

bool ParseIpv6Cidr(const std::string& text, IpRange6* out) {
  if (out == 0 || text.find(':') == std::string::npos) {
    return false;
  }
  const std::size_t slash = text.find('/');
  const std::string ip = slash == std::string::npos ? text : text.substr(0, slash);
  int pref = 128;
  if (slash != std::string::npos) {
    const std::string bits = text.substr(slash + 1);
    if (bits.empty() || bits.size() > 3) {
      return false;
    }
    pref = 0;
    for (std::size_t i = 0; i < bits.size(); ++i) {
      if (bits[i] < '0' || bits[i] > '9') {
        return false;
      }
      pref = pref * 10 + (bits[i] - '0');
    }
    if (pref > 128) {
      return false;
    }
  }
  in6_addr a;
  if (inet_pton(AF_INET6, ip.c_str(), &a) != 1) {
    return false;
  }
  for (int i = 0; i < 16; ++i) {
    const int keep = pref - i * 8;
    const std::uint8_t mask =
        keep >= 8 ? 0xff : (keep <= 0 ? 0 : static_cast<std::uint8_t>(0xff << (8 - keep)));
    out->start[i] = static_cast<std::uint8_t>(a.s6_addr[i] & mask);
    out->end[i] = static_cast<std::uint8_t>(out->start[i] | static_cast<std::uint8_t>(~mask));
  }
  return true;
}

bool ParseIpv4Cidr(const std::string& text, IpRange* out) {
  if (out == 0) {
    return false;
  }
  const std::size_t slash = text.find('/');
  if (slash == std::string::npos || text.find(':') != std::string::npos) {
    return false;
  }
  const std::string ip = text.substr(0, slash);
  const std::string bits = text.substr(slash + 1);
  if (bits.empty() || bits.size() > 2) {
    return false;
  }
  int pref = 0;
  for (std::size_t i = 0; i < bits.size(); ++i) {
    if (bits[i] < '0' || bits[i] > '9') {
      return false;
    }
    pref = pref * 10 + (bits[i] - '0');
  }
  if (pref > 32) {
    return false;
  }
  in_addr addr;
  if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
    return false;
  }
  const std::uint32_t host = ntohl(addr.s_addr);
  std::uint32_t mask = 0;
  if (pref >= 32) {
    mask = 0xffffffffu;
  } else if (pref > 0) {
    mask = 0xffffffffu << (32 - pref);
  }
  out->start = host & mask;
  out->end = out->start | (~mask);
  return true;
}

bool WriteRulesetV2(const std::string& path, const RulesetV2Data& data) {
  RulesetV2Data out = data;
  NormalizeNames(&out.domains, false);
  NormalizeNames(&out.suffixes, true);
  MergeIpRanges(&out.ranges);
  MergeIpRanges6(&out.ranges6);
  if (out.domains.size() > kMaxNames || out.suffixes.size() > kMaxNames) {
    PCLI_CONFIG_ERR << "geogen too many names\n";
    return false;
  }
  if (out.ranges.size() > kMaxRanges) {
    PCLI_CONFIG_ERR << "geogen too many ranges\n";
    return false;
  }
  std::vector<std::uint8_t> strtab;
  std::vector<std::uint32_t> dom_off;
  std::vector<std::uint32_t> suf_off;
  dom_off.reserve(out.domains.size());
  suf_off.reserve(out.suffixes.size());
  for (std::size_t i = 0; i < out.domains.size(); ++i) {
    dom_off.push_back(PushName(&strtab, out.domains[i]));
  }
  for (std::size_t i = 0; i < out.suffixes.size(); ++i) {
    suf_off.push_back(PushName(&strtab, out.suffixes[i]));
  }
  const std::uint32_t strtab_off = kHeaderSize;
  const std::uint32_t domain_off = kHeaderSize + static_cast<std::uint32_t>(strtab.size());
  const std::uint32_t suffix_off =
      domain_off + static_cast<std::uint32_t>(dom_off.size()) * 4u;
  const std::uint32_t range_off =
      suffix_off + static_cast<std::uint32_t>(suf_off.size()) * 4u;
  const std::uint32_t range6_off =
      range_off + static_cast<std::uint32_t>(out.ranges.size()) * 8u;
  const std::uint32_t total =
      range6_off + static_cast<std::uint32_t>(out.ranges6.size()) * 32u;
  std::vector<std::uint8_t> buf(total, 0);
  std::memcpy(&buf[0], kMagic, 8);
  PutU32le(&buf[8], 2);
  PutU32le(&buf[16], static_cast<std::uint32_t>(out.domains.size()));
  PutU32le(&buf[20], static_cast<std::uint32_t>(out.suffixes.size()));
  PutU32le(&buf[24], static_cast<std::uint32_t>(out.ranges.size()));
  PutU32le(&buf[28], strtab_off);
  PutU32le(&buf[32], domain_off);
  PutU32le(&buf[36], suffix_off);
  PutU32le(&buf[40], range_off);
  // IPv6 三期：v6 区间（旧版读者不看 44/48）。
  PutU32le(&buf[44], static_cast<std::uint32_t>(out.ranges6.size()));
  PutU32le(&buf[48], out.ranges6.empty() ? 0u : range6_off);
  if (!strtab.empty()) {
    std::memcpy(&buf[strtab_off], &strtab[0], strtab.size());
  }
  for (std::size_t i = 0; i < dom_off.size(); ++i) {
    PutU32le(&buf[domain_off + i * 4], dom_off[i]);
  }
  for (std::size_t i = 0; i < suf_off.size(); ++i) {
    PutU32le(&buf[suffix_off + i * 4], suf_off[i]);
  }
  for (std::size_t i = 0; i < out.ranges.size(); ++i) {
    PutU32le(&buf[range_off + i * 8], out.ranges[i].start);
    PutU32le(&buf[range_off + i * 8 + 4], out.ranges[i].end);
  }
  for (std::size_t i = 0; i < out.ranges6.size(); ++i) {
    std::memcpy(&buf[range6_off + i * 32], out.ranges6[i].start, 16);
    std::memcpy(&buf[range6_off + i * 32 + 16], out.ranges6[i].end, 16);
  }
  std::ofstream file(path.c_str(), std::ios::binary);
  if (!file) {
    PCLI_CONFIG_ERR << "geogen out open failed: " << path << "\n";
    return false;
  }
  file.write(reinterpret_cast<const char*>(&buf[0]),
             static_cast<std::streamsize>(buf.size()));
  return static_cast<bool>(file);
}

bool WriteRulesetV2(const std::string& path, const std::vector<IpRange>& ranges) {
  RulesetV2Data data;
  data.ranges = ranges;
  return WriteRulesetV2(path, data);
}

RuleSet::RuleSet() : dirty_(false) {}

bool RuleSet::Empty() const {
  Seal();
  return domains_.empty() && suffixes_.empty() && ranges_.empty() && ranges6_.empty() &&
         SrsSetCount() == 0 && keywords_.empty();
}

std::size_t RuleSet::SrsSetCount() const {
  return srs_domains_ ? srs_domains_->size() : 0;
}

std::size_t RuleSet::CidrCount() const {
  Seal();
  return ranges_.size();
}

std::size_t RuleSet::Cidr6Count() const {
  Seal();
  return ranges6_.size();
}

void RuleSet::Seal() const {
  if (!dirty_) {
    return;
  }
  MergeIpRanges(&ranges_);
  MergeIpRanges6(&ranges6_);
  dirty_ = false;
}

bool RuleSet::AddRule(const std::string& kind, const std::string& value) {
  if (kind == "DOMAIN" || kind == "domain") {
    const std::string v = LowerHost(value);
    if (v.empty()) {
      return false;
    }
    domains_.insert(v);
    return true;
  }
  if (kind == "DOMAIN-SUFFIX" || kind == "domain_suffix") {
    std::string v = LowerHost(value);
    if (!v.empty() && v[0] == '.') {
      v.erase(0, 1);
    }
    if (v.empty()) {
      return false;
    }
    suffixes_.insert(v);
    return true;
  }
  if (kind == "DOMAIN-KEYWORD" || kind == "domain_keyword") {
    const std::string v = LowerHost(value);
    if (v.empty()) {
      return false;
    }
    keywords_.push_back(v);
    return true;
  }
  if (kind == "IP-CIDR" || kind == "ip_cidr") {
    IpRange r;
    IpRange6 r6;
    if (ParseIpv6Cidr(value, &r6)) {
      // v6 网段：开 v6 时收，否则静默忽略（和 .srs 一样，不算坏规则）。
      if (g_keep_v6) {
        ranges6_.push_back(r6);
        dirty_ = true;
      }
      return true;
    }
    if (!ParseIpv4Cidr(value, &r)) {
      return false;
    }
    ranges_.push_back(r);
    dirty_ = true;
    return true;
  }
  return false;
}

bool RuleSet::LoadV2(const std::uint8_t* data, std::size_t n) {
  if (data == 0 || n < kHeaderSize) {
    return false;
  }
  if (std::memcmp(data, kMagic, 8) != 0) {
    return false;
  }
  if (U32le(data + 8) != 2) {
    PCLI_CONFIG_ERR << "rule_set v2 version unsupported\n";
    return false;
  }
  const Blob blob = {data, n};
  NameTable domains;
  domains.count = U32le(data + 16);
  domains.off = U32le(data + 32);
  domains.suffix = false;
  NameTable suffixes;
  suffixes.count = U32le(data + 20);
  suffixes.off = U32le(data + 36);
  suffixes.suffix = true;
  const std::uint32_t n_range = U32le(data + 24);
  const std::uint32_t range_off = U32le(data + 40);
  const std::uint32_t n_range6 = U32le(data + 44);
  const std::uint32_t range6_off = U32le(data + 48);
  ranges6_.clear();
  domains_.clear();
  keywords_.clear();
  suffixes_.clear();
  ranges_.clear();
  dirty_ = false;
  if (!LoadNames(blob, domains, &domains_) || !LoadNames(blob, suffixes, &suffixes_)) {
    return false;
  }
  if (n_range > kMaxRanges) {
    return false;
  }
  if (n_range > 0) {
    if (range_off < kHeaderSize) {
      return false;
    }
    const std::uint64_t need =
        static_cast<std::uint64_t>(range_off) + static_cast<std::uint64_t>(n_range) * 8u;
    if (need > n) {
      return false;
    }
    ranges_.reserve(n_range);
    const std::uint8_t* p = data + range_off;
    for (std::uint32_t i = 0; i < n_range; ++i) {
      IpRange r;
      r.start = U32le(p + i * 8);
      r.end = U32le(p + i * 8 + 4);
      ranges_.push_back(r);
    }
    dirty_ = true;
  }
  if (n_range6 > 0 && g_keep_v6) {
    const std::uint64_t need6 =
        static_cast<std::uint64_t>(range6_off) + static_cast<std::uint64_t>(n_range6) * 32u;
    if (n_range6 > kMaxRanges || range6_off < kHeaderSize || need6 > n) {
      return false;
    }
    ranges6_.resize(n_range6);
    for (std::uint32_t i = 0; i < n_range6; ++i) {
      std::memcpy(ranges6_[i].start, data + range6_off + i * 32u, 16);
      std::memcpy(ranges6_[i].end, data + range6_off + i * 32u + 16, 16);
    }
    dirty_ = true;
  }
  if (dirty_) {
    Seal();
  }
  return true;
}

bool RuleSet::LoadSrs(const std::uint8_t* data, std::size_t n) {
  SrsContent content;
  if (!ParseSrs(data, n, &content)) {
    return false;
  }
  domains_.clear();
  suffixes_.clear();
  std::size_t bytes = 0;
  for (std::size_t i = 0; i < content.domain_sets.size(); ++i) {
    bytes += content.domain_sets[i].Bytes();
  }
  const std::size_t n_sets = content.domain_sets.size();
  if (n_sets > 0) {
    srs_domains_.reset(new std::vector<SuccinctDomainSet>(std::move(content.domain_sets)));
  } else {
    srs_domains_.reset();
  }
  ranges_.swap(content.ranges);
  ranges6_.swap(content.ranges6);
  keywords_.swap(content.keywords);
  dirty_ = true;
  Seal();
  PCLI_CONFIG_OUT << "srs v" << static_cast<int>(content.version) << " rules=" << content.rules
            << " domain_sets=" << n_sets << " (" << bytes << "B) cidr=" << ranges_.size()
            << " keywords=" << keywords_.size()
            << " skipped_rules=" << content.skipped_rules
            << " skipped_items=" << content.skipped_items
            << " cidr6=" << ranges6_.size() << " skipped_v6=" << content.skipped_v6 << "\n";
  return true;
}

#ifdef _WIN32
namespace {
bool WideRuleSetPath(const std::string& path, std::wstring* wide) {
  const int count = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, 0, 0);
  if (count <= 1 || path.find('\0') != std::string::npos) return false;
  wide->assign(static_cast<std::size_t>(count), L'\0');
  return ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, &(*wide)[0], count) == count;
}
}  // namespace
#endif

bool RuleSet::LoadV1Text(const std::string& path) {
  std::ifstream in(path.c_str());
  if (!in) {
    PCLI_CONFIG_ERR << "rule_set open failed: " << path << "\n";
    return false;
  }
  enum Sec { kNone = 0, kDomain = 1, kSuffix = 2, kCidr = 3 };
  Sec sec = kNone;
  std::string line;
  while (std::getline(in, line)) {
    if (line.find('\0') != std::string::npos) {
      PCLI_CONFIG_ERR << "rule_set v1 contains NUL byte: " << path << "\n";
      return false;
    }
    line = Trim(line);
    if (line.empty() || line[0] == '#') {
      continue;
    }
    if (line[0] == '[') {
      if (line == "[domain]") {
        sec = kDomain;
      } else if (line == "[domain_suffix]") {
        sec = kSuffix;
      } else if (line == "[ip_cidr]") {
        sec = kCidr;
      } else {
        sec = kNone;
      }
      continue;
    }
    if (sec == kDomain) {
      AddRule("domain", line);
    } else if (sec == kSuffix) {
      AddRule("domain_suffix", line);
    } else if (sec == kCidr) {
      AddRule("ip_cidr", line);
    }
  }
  Seal();
  return true;
}

CacheLoad RuleSet::LoadCacheFile(const std::string& path) {
#ifdef _WIN32
  std::wstring wide;
  const HANDLE file = WideRuleSetPath(path, &wide)
                          ? ::CreateFileW(wide.c_str(), GENERIC_READ,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                          0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0)
                          : INVALID_HANDLE_VALUE;
  if (file == INVALID_HANDLE_VALUE) {
    PCLI_CONFIG_ERR << "rule_set open failed: " << path << "\n";
    return kCacheMissing;
  }
  LARGE_INTEGER length;
  unsigned char mag[8];
  DWORD nread = 0;
  if (!::GetFileSizeEx(file, &length) || length.QuadPart < 4 ||
      !::ReadFile(file, mag, sizeof(mag), &nread, 0) || nread < 4) {
    ::CloseHandle(file);
    return LoadV1Text(path) ? kCacheOk : kCacheInvalid;
  }
  const bool srs = LooksLikeSrs(mag, static_cast<std::size_t>(nread));
  if (!srs && (nread != sizeof(mag) || std::memcmp(mag, kMagic, sizeof(mag)) != 0)) {
    ::CloseHandle(file);
    return LoadV1Text(path) ? kCacheOk : kCacheInvalid;
  }
  if (static_cast<unsigned long long>(length.QuadPart) >
          static_cast<unsigned long long>(SIZE_MAX) ||
      (srs && static_cast<unsigned long long>(length.QuadPart) > 4 + kMaxSrsCompressed)) {
    ::CloseHandle(file);
    PCLI_CONFIG_ERR << "rule_set too large: " << path << "\n";
    return kCacheInvalid;
  }
#ifndef PCLI_HAVE_ZLIB
  if (srs) {
    ::CloseHandle(file);
    PCLI_CONFIG_ERR << "srs needs a build with PCLI_STATIC_ZLIB=ON\n";
    return kCacheSrsNeedZlib;
  }
#endif
  const HANDLE mapping = ::CreateFileMappingW(file, 0, PAGE_READONLY, 0, 0, 0);
  ::CloseHandle(file);
  if (mapping == 0) {
    PCLI_CONFIG_ERR << "rule_set mapping failed: " << path << "\n";
    return kCacheInvalid;
  }
  const void* view = ::MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
  ::CloseHandle(mapping);
  if (view == 0) {
    PCLI_CONFIG_ERR << "rule_set mapping failed: " << path << "\n";
    return kCacheInvalid;
  }
  const std::uint8_t* bytes = static_cast<const std::uint8_t*>(view);
  const std::size_t size = static_cast<std::size_t>(length.QuadPart);
  const bool ok = srs ? LoadSrs(bytes, size) : LoadV2(bytes, size);
  ::UnmapViewOfFile(view);
  if (!ok) {
    PCLI_CONFIG_ERR << "rule_set " << (srs ? "srs" : "v2") << " invalid: " << path << "\n";
    return kCacheInvalid;
  }
  return kCacheOk;
#else
  const int fd = open(path.c_str(), O_RDONLY);
  if (fd < 0) {
    PCLI_CONFIG_ERR << "rule_set open failed: " << path << "\n";
    return kCacheMissing;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size < 4) {
    close(fd);
    return LoadV1Text(path) ? kCacheOk : kCacheInvalid;
  }
  unsigned char mag[8];
  const ssize_t nread = read(fd, mag, sizeof(mag));
  if (nread >= 4 && LooksLikeSrs(mag, static_cast<std::size_t>(nread))) {
    if (static_cast<std::size_t>(st.st_size) > 4 + kMaxSrsCompressed) {
      close(fd);
      PCLI_CONFIG_ERR << "rule_set srs too large: " << path << "\n";
      return kCacheInvalid;
    }
#ifndef PCLI_HAVE_ZLIB
    close(fd);
    PCLI_CONFIG_ERR << "srs needs a build with PCLI_STATIC_ZLIB=ON\n";
    return kCacheSrsNeedZlib;
#endif
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(st.st_size));
    const std::size_t head = static_cast<std::size_t>(nread) <= buf.size()
                                 ? static_cast<std::size_t>(nread)
                                 : buf.size();
    std::memcpy(&buf[0], mag, head);
    std::size_t got = head;
    while (got < buf.size()) {
      const ssize_t k = read(fd, &buf[got], buf.size() - got);
      if (k <= 0) {
        break;
      }
      got += static_cast<std::size_t>(k);
    }
    close(fd);
    if (got != buf.size() || !LoadSrs(&buf[0], buf.size())) {
      PCLI_CONFIG_ERR << "rule_set srs invalid: " << path << "\n";
      return kCacheInvalid;
    }
    return kCacheOk;
  }
  if (st.st_size < 8 || nread != 8 || std::memcmp(mag, kMagic, 8) != 0) {
    close(fd);
    return LoadV1Text(path) ? kCacheOk : kCacheInvalid;
  }
  void* map = mmap(0, static_cast<std::size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (map == MAP_FAILED) {
    PCLI_CONFIG_ERR << "rule_set mmap failed: " << path << "\n";
    return kCacheInvalid;
  }
  const bool ok = LoadV2(static_cast<const std::uint8_t*>(map),
                         static_cast<std::size_t>(st.st_size));
  munmap(map, static_cast<std::size_t>(st.st_size));
  if (!ok) {
    PCLI_CONFIG_ERR << "rule_set v2 invalid: " << path << "\n";
    return kCacheInvalid;
  }
  return kCacheOk;
#endif
}

bool RuleSet::MatchDomain(const std::string& host, std::string* why) const {
  const std::string h = LowerHost(host);
  if (h.empty()) {
    return false;
  }
  if (domains_.find(h) != domains_.end()) {
    if (why != 0) {
      *why = "domain:" + h;
    }
    return true;
  }
  if (srs_domains_) {
    for (std::size_t i = 0; i < srs_domains_->size(); ++i) {
      if ((*srs_domains_)[i].Match(h)) {
        if (why != 0) {
          // 找命中的最短父后缀（.srs 只给是/否；逐级试出是哪一条）。
          std::string hit = h;
          std::size_t pos = h.size();
          while (pos > 0) {
            const std::size_t dot = h.rfind('.', pos - 1);
            const std::string cand = dot == std::string::npos ? h : h.substr(dot + 1);
            if ((*srs_domains_)[i].Match(cand)) {
              hit = cand;
              break;
            }
            if (dot == std::string::npos) {
              break;
            }
            pos = dot;
          }
          *why = (hit == h ? "srs-domain/suffix:" : "srs-suffix:") + hit;
        }
        return true;
      }
    }
  }
  for (std::vector<std::string>::const_iterator it = keywords_.begin(); it != keywords_.end();
       ++it) {
    if (h.find(*it) != std::string::npos) {
      if (why != 0) {
        *why = "keyword:" + *it;
      }
      return true;
    }
  }
  if (suffixes_.empty()) {
    return false;
  }
  if (suffixes_.find(h) != suffixes_.end()) {
    if (why != 0) {
      *why = "suffix:" + h;
    }
    return true;
  }
  std::size_t pos = 0;
  while (pos < h.size()) {
    const std::size_t dot = h.find('.', pos);
    if (dot == std::string::npos) {
      break;
    }
    const std::string cand = h.substr(dot + 1);
    if (suffixes_.find(cand) != suffixes_.end()) {
      if (why != 0) {
        *why = "suffix:" + cand;
      }
      return true;
    }
    pos = dot + 1;
  }
  return false;
}

bool RuleSet::MatchIp(std::uint32_t be_addr, std::string* why) const {
  Seal();
  if (ranges_.empty()) {
    return false;
  }
  const std::uint32_t ip = ntohl(be_addr);
  std::size_t lo = 0;
  std::size_t hi = ranges_.size();
  while (lo < hi) {
    const std::size_t mid = lo + (hi - lo) / 2;
    if (ranges_[mid].start <= ip) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  if (lo == 0) {
    return false;
  }
  if (ip > ranges_[lo - 1].end) {
    return false;
  }
  if (why != 0) {
    char buf[64];
    const std::uint32_t a = ranges_[lo - 1].start;
    const std::uint32_t b = ranges_[lo - 1].end;
    std::snprintf(buf, sizeof(buf), "cidr:%u.%u.%u.%u-%u.%u.%u.%u", a >> 24, (a >> 16) & 255,
                  (a >> 8) & 255, a & 255, b >> 24, (b >> 16) & 255, (b >> 8) & 255, b & 255);
    *why = buf;
  }
  return true;
}

bool RuleSet::MatchIp6(const std::uint8_t addr[16], std::string* why) const {
  Seal();
  if (ranges6_.empty()) {
    return false;
  }
  std::size_t lo = 0;
  std::size_t hi = ranges6_.size();
  while (lo < hi) {
    const std::size_t mid = lo + (hi - lo) / 2;
    if (std::memcmp(ranges6_[mid].start, addr, 16) <= 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  if (lo == 0 || std::memcmp(addr, ranges6_[lo - 1].end, 16) > 0) {
    return false;
  }
  if (why != 0) {
    *why = "cidr6:" + net::V6Text(ranges6_[lo - 1].start) + "-" + net::V6Text(ranges6_[lo - 1].end);
  }
  return true;
}

bool RuleSetStore::MatchIp6Any(const std::vector<std::string>& tags,
                              const std::uint8_t addr[16], std::string* why) const {
  for (std::size_t i = 0; i < tags.size(); ++i) {
    const RuleSet* s = Find(tags[i]);
    if (s != 0 && s->MatchIp6(addr, why)) {
      if (why != 0) {
        *why = tags[i] + " " + *why;
      }
      return true;
    }
  }
  return false;
}

bool RuleSetStore::Add(const RuleSet& set) {
  if (set.Tag().empty()) {
    return false;
  }
  if (Find(set.Tag()) != 0) {
    PCLI_CONFIG_ERR << "rule_set tag duplicate: " << set.Tag() << "\n";
    return false;
  }
  sets_.push_back(std::make_shared<RuleSet>(set));
  return true;
}

bool RuleSetStore::Share(const std::shared_ptr<const RuleSet>& set) {
  if (!set || set->Tag().empty()) {
    return false;
  }
  if (Find(set->Tag()) != 0) {
    PCLI_CONFIG_ERR << "rule_set tag duplicate: " << set->Tag() << "\n";
    return false;
  }
  sets_.push_back(set);
  return true;
}

const RuleSet* RuleSetStore::Find(const std::string& tag) const {
  std::shared_ptr<const RuleSet> p = GetShared(tag);
  return p ? p.get() : 0;
}

std::shared_ptr<const RuleSet> RuleSetStore::GetShared(const std::string& tag) const {
  for (std::size_t i = 0; i < sets_.size(); ++i) {
    if (sets_[i] && sets_[i]->Tag() == tag) {
      return sets_[i];
    }
  }
  return std::shared_ptr<const RuleSet>();
}

bool RuleSetStore::MatchDomain(const std::string& tag, const std::string& host) const {
  const RuleSet* s = Find(tag);
  return s != 0 && s->MatchDomain(host);
}

bool RuleSetStore::MatchIp(const std::string& tag, std::uint32_t be_addr) const {
  const RuleSet* s = Find(tag);
  return s != 0 && s->MatchIp(be_addr);
}

bool RuleSetStore::MatchDomainAny(const std::vector<std::string>& tags,
                                 const std::string& host, std::string* why) const {
  for (std::size_t i = 0; i < tags.size(); ++i) {
    const RuleSet* s = Find(tags[i]);
    if (s != 0 && s->MatchDomain(host, why)) {
      if (why != 0) {
        *why = tags[i] + " " + *why;
      }
      return true;
    }
  }
  return false;
}

bool RuleSetStore::MatchIpAny(const std::vector<std::string>& tags,
                             std::uint32_t be_addr, std::string* why) const {
  for (std::size_t i = 0; i < tags.size(); ++i) {
    const RuleSet* s = Find(tags[i]);
    if (s != 0 && s->MatchIp(be_addr, why)) {
      if (why != 0) {
        *why = tags[i] + " " + *why;
      }
      return true;
    }
  }
  return false;
}

}  // namespace route
}  // namespace pcli
