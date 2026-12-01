#include "pcli/config_diagnostics.hpp"
#include "pcli/route/geogen.hpp"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <unordered_set>
#include <vector>

namespace pcli {
namespace route {
namespace {

bool SameCc(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    unsigned char ca = static_cast<unsigned char>(a[i]);
    unsigned char cb = static_cast<unsigned char>(b[i]);
    if (ca >= 'A' && ca <= 'Z') {
      ca = static_cast<unsigned char>(ca - 'A' + 'a');
    }
    if (cb >= 'A' && cb <= 'Z') {
      cb = static_cast<unsigned char>(cb - 'A' + 'a');
    }
    if (ca != cb) {
      return false;
    }
  }
  return true;
}

bool ReadFile(const std::string& path, std::vector<std::uint8_t>* out) {
  std::ifstream in(path.c_str(), std::ios::binary);
  if (!in) {
    PCLI_CONFIG_ERR << "geogen open failed: " << path << "\n";
    return false;
  }
  in.seekg(0, std::ios::end);
  const std::streamoff n = in.tellg();
  if (n <= 0 || n > 128 * 1024 * 1024) {
    PCLI_CONFIG_ERR << "geogen file empty or too large: " << path << "\n";
    return false;
  }
  in.seekg(0);
  out->resize(static_cast<std::size_t>(n));
  in.read(reinterpret_cast<char*>(&(*out)[0]), n);
  if (!in) {
    PCLI_CONFIG_ERR << "geogen read failed: " << path << "\n";
    return false;
  }
  return true;
}

bool ReadVarint(const std::uint8_t** p, const std::uint8_t* end, std::uint64_t* v) {
  std::uint64_t acc = 0;
  int shift = 0;
  while (*p < end && shift <= 63) {
    const std::uint8_t b = *(*p)++;
    acc |= static_cast<std::uint64_t>(b & 0x7f) << shift;
    if ((b & 0x80) == 0) {
      *v = acc;
      return true;
    }
    shift += 7;
  }
  return false;
}

bool SkipPb(const std::uint8_t** p, const std::uint8_t* end, int wt) {
  if (wt == 0) {
    std::uint64_t v = 0;
    return ReadVarint(p, end, &v);
  }
  if (wt == 1) {
    if (*p + 8 > end) {
      return false;
    }
    *p += 8;
    return true;
  }
  if (wt == 5) {
    if (*p + 4 > end) {
      return false;
    }
    *p += 4;
    return true;
  }
  if (wt != 2) {
    return false;
  }
  std::uint64_t n = 0;
  if (!ReadVarint(p, end, &n)) {
    return false;
  }
  if (n > static_cast<std::uint64_t>(end - *p)) {
    return false;
  }
  *p += static_cast<std::size_t>(n);
  return true;
}

bool BytesField(const std::uint8_t** p, const std::uint8_t* end, std::string* out) {
  std::uint64_t n = 0;
  if (!ReadVarint(p, end, &n)) {
    return false;
  }
  if (n > static_cast<std::uint64_t>(end - *p)) {
    return false;
  }
  out->assign(reinterpret_cast<const char*>(*p), static_cast<std::size_t>(n));
  *p += static_cast<std::size_t>(n);
  return true;
}

struct CidrOut {
  IpRange range;
  IpRange6 range6;
  bool ipv4;
  bool ipv6;
};

bool ParseCidr(const std::uint8_t* p, const std::uint8_t* end, CidrOut* out) {
  out->ipv4 = false;
  out->ipv6 = false;
  std::string ip;
  int prefix = -1;
  while (p < end) {
    std::uint64_t key = 0;
    if (!ReadVarint(&p, end, &key)) {
      return false;
    }
    const int field = static_cast<int>(key >> 3);
    const int wt = static_cast<int>(key & 7);
    if (field == 1 && wt == 2) {
      if (!BytesField(&p, end, &ip)) {
        return false;
      }
    } else if (field == 2 && wt == 0) {
      std::uint64_t v = 0;
      if (!ReadVarint(&p, end, &v)) {
        return false;
      }
      prefix = static_cast<int>(v);
    } else if (!SkipPb(&p, end, wt)) {
      return false;
    }
  }
  if (ip.size() == 16) {
    // IPv6 三期：保留 v6 网段（写进 PCLISET2 的 v6 区间表）。
    if (prefix < 0 || prefix > 128) {
      return true;
    }
    for (int i = 0; i < 16; ++i) {
      const int keep = prefix - i * 8;
      const std::uint8_t mask =
          keep >= 8 ? 0xff : (keep <= 0 ? 0 : static_cast<std::uint8_t>(0xff << (8 - keep)));
      out->range6.start[i] = static_cast<std::uint8_t>(static_cast<std::uint8_t>(ip[i]) & mask);
      out->range6.end[i] =
          static_cast<std::uint8_t>(out->range6.start[i] | static_cast<std::uint8_t>(~mask));
    }
    out->ipv6 = true;
    return true;
  }
  if (ip.size() != 4 || prefix < 0 || prefix > 32) {
    return true;
  }
  std::uint32_t host = (static_cast<std::uint32_t>(static_cast<std::uint8_t>(ip[0])) << 24) |
                       (static_cast<std::uint32_t>(static_cast<std::uint8_t>(ip[1])) << 16) |
                       (static_cast<std::uint32_t>(static_cast<std::uint8_t>(ip[2])) << 8) |
                       static_cast<std::uint32_t>(static_cast<std::uint8_t>(ip[3]));
  std::uint32_t mask = 0;
  if (prefix >= 32) {
    mask = 0xffffffffu;
  } else if (prefix > 0) {
    mask = 0xffffffffu << (32 - prefix);
  }
  out->range.start = host & mask;
  out->range.end = out->range.start | (~mask);
  out->ipv4 = true;
  return true;
}

struct DatAcc {
  std::vector<IpRange>* out;
  std::vector<IpRange6>* out6;
  const std::string* want;
  int ipv4;
  int skip_v6;
  int reverse;
  bool found;
};

bool ParseGeoIp(const std::uint8_t* p, const std::uint8_t* end, DatAcc* acc) {
  std::string code;
  bool reverse = false;
  std::vector<const std::uint8_t*> cidr_p;
  std::vector<std::size_t> cidr_n;
  while (p < end) {
    std::uint64_t key = 0;
    if (!ReadVarint(&p, end, &key)) {
      return false;
    }
    const int field = static_cast<int>(key >> 3);
    const int wt = static_cast<int>(key & 7);
    if (field == 1 && wt == 2) {
      if (!BytesField(&p, end, &code)) {
        return false;
      }
    } else if (field == 2 && wt == 2) {
      std::uint64_t n = 0;
      if (!ReadVarint(&p, end, &n) || n > static_cast<std::uint64_t>(end - p)) {
        return false;
      }
      cidr_p.push_back(p);
      cidr_n.push_back(static_cast<std::size_t>(n));
      p += static_cast<std::size_t>(n);
    } else if (field == 3 && wt == 0) {
      std::uint64_t v = 0;
      if (!ReadVarint(&p, end, &v)) {
        return false;
      }
      reverse = v != 0;
    } else if (!SkipPb(&p, end, wt)) {
      return false;
    }
  }
  if (!SameCc(code, *acc->want)) {
    return true;
  }
  acc->found = true;
  if (reverse) {
    acc->reverse += 1;
    return true;
  }
  for (std::size_t i = 0; i < cidr_p.size(); ++i) {
    CidrOut one;
    if (!ParseCidr(cidr_p[i], cidr_p[i] + cidr_n[i], &one)) {
      return false;
    }
    if (one.ipv6 && acc->out6 != 0) {
      acc->out6->push_back(one.range6);
      acc->skip_v6 += 1;
    } else if (one.ipv4) {
      acc->out->push_back(one.range);
      acc->ipv4 += 1;
    }
  }
  return true;
}

std::string LowerCopy(const std::string& in) {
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

bool ReadCode(const std::uint8_t* p, const std::uint8_t* end, std::string* code) {
  if (code == 0) {
    return false;
  }
  code->clear();
  while (p < end) {
    std::uint64_t key = 0;
    if (!ReadVarint(&p, end, &key)) {
      return false;
    }
    const int field = static_cast<int>(key >> 3);
    const int wt = static_cast<int>(key & 7);
    if (field == 1 && wt == 2) {
      return BytesField(&p, end, code);
    }
    if (!SkipPb(&p, end, wt)) {
      return false;
    }
  }
  return true;
}

int ClassifyEntry(const std::uint8_t* p, const std::uint8_t* end) {
  while (p < end) {
    std::uint64_t key = 0;
    if (!ReadVarint(&p, end, &key)) {
      return -1;
    }
    const int field = static_cast<int>(key >> 3);
    const int wt = static_cast<int>(key & 7);
    if (field != 2 || wt != 2) {
      if (!SkipPb(&p, end, wt)) {
        return -1;
      }
      continue;
    }
    std::uint64_t n = 0;
    if (!ReadVarint(&p, end, &n) || n > static_cast<std::uint64_t>(end - p)) {
      return -1;
    }
    const std::uint8_t* q = p;
    const std::uint8_t* qend = p + static_cast<std::size_t>(n);
    p += static_cast<std::size_t>(n);
    if (q >= qend) {
      continue;
    }
    std::uint64_t inner = 0;
    if (!ReadVarint(&q, qend, &inner)) {
      return -1;
    }
    const int ifield = static_cast<int>(inner >> 3);
    const int iwt = static_cast<int>(inner & 7);
    if (ifield == 1 && iwt == 2) {
      return 1;
    }
    if (ifield == 1 && iwt == 0) {
      return 2;
    }
  }
  return 0;
}

struct DomainOut {
  int type;
  std::string value;
};

bool ParseDomain(const std::uint8_t* p, const std::uint8_t* end, DomainOut* out) {
  out->type = 0;
  out->value.clear();
  while (p < end) {
    std::uint64_t key = 0;
    if (!ReadVarint(&p, end, &key)) {
      return false;
    }
    const int field = static_cast<int>(key >> 3);
    const int wt = static_cast<int>(key & 7);
    if (field == 1 && wt == 0) {
      std::uint64_t v = 0;
      if (!ReadVarint(&p, end, &v)) {
        return false;
      }
      out->type = static_cast<int>(v);
    } else if (field == 2 && wt == 2) {
      if (!BytesField(&p, end, &out->value)) {
        return false;
      }
    } else if (!SkipPb(&p, end, wt)) {
      return false;
    }
  }
  return true;
}

struct SiteAcc {
  std::unordered_set<std::string>* domains;
  std::unordered_set<std::string>* suffixes;
  const std::string* want;
  int full;
  int suffix;
  int skip_plain;
  int skip_re;
  bool found;
};

void AddSiteName(std::unordered_set<std::string>* dst, std::string s, bool suffix) {
  s = LowerCopy(s);
  if (suffix) {
    while (!s.empty() && s[0] == '.') {
      s.erase(0, 1);
    }
  }
  if (s.empty() || s.size() > 255) {
    return;
  }
  dst->insert(s);
}

bool ParseGeoSite(const std::uint8_t* p, const std::uint8_t* end, SiteAcc* acc) {
  std::string code;
  std::vector<const std::uint8_t*> dom_p;
  std::vector<std::size_t> dom_n;
  while (p < end) {
    std::uint64_t key = 0;
    if (!ReadVarint(&p, end, &key)) {
      return false;
    }
    const int field = static_cast<int>(key >> 3);
    const int wt = static_cast<int>(key & 7);
    if (field == 1 && wt == 2) {
      if (!BytesField(&p, end, &code)) {
        return false;
      }
    } else if (field == 2 && wt == 2) {
      std::uint64_t n = 0;
      if (!ReadVarint(&p, end, &n) || n > static_cast<std::uint64_t>(end - p)) {
        return false;
      }
      dom_p.push_back(p);
      dom_n.push_back(static_cast<std::size_t>(n));
      p += static_cast<std::size_t>(n);
    } else if (!SkipPb(&p, end, wt)) {
      return false;
    }
  }
  if (!SameCc(code, *acc->want)) {
    return true;
  }
  acc->found = true;
  for (std::size_t i = 0; i < dom_p.size(); ++i) {
    DomainOut one;
    if (!ParseDomain(dom_p[i], dom_p[i] + dom_n[i], &one)) {
      return false;
    }
    if (one.type == 3) {
      AddSiteName(acc->domains, one.value, false);
      acc->full += 1;
    } else if (one.type == 2) {
      AddSiteName(acc->suffixes, one.value, true);
      acc->suffix += 1;
    } else if (one.type == 1) {
      acc->skip_re += 1;
    } else {
      acc->skip_plain += 1;
    }
  }
  return true;
}

std::string Flag(const std::vector<std::string>& args, const std::string& key) {
  for (std::size_t i = 1; i < args.size(); ++i) {
    if (args[i] == key && i + 1 < args.size()) {
      return args[i + 1];
    }
  }
  return std::string();
}

}  // namespace

bool LoadV2rayDat(const std::string& path, const std::string& list,
                  RulesetV2Data* out) {
  if (out == 0 || list.empty()) {
    return false;
  }
  std::vector<std::uint8_t> buf;
  if (!ReadFile(path, &buf)) {
    return false;
  }
  out->domains.clear();
  out->suffixes.clear();
  out->ranges.clear();
  out->ranges6.clear();
  std::unordered_set<std::string> domains;
  std::unordered_set<std::string> suffixes;
  DatAcc ip;
  ip.out = &out->ranges;
  ip.out6 = &out->ranges6;
  ip.want = &list;
  ip.ipv4 = 0;
  ip.skip_v6 = 0;
  ip.reverse = 0;
  ip.found = false;
  SiteAcc site;
  site.domains = &domains;
  site.suffixes = &suffixes;
  site.want = &list;
  site.full = 0;
  site.suffix = 0;
  site.skip_plain = 0;
  site.skip_re = 0;
  site.found = false;
  int kind = 0;
  bool found = false;
  const std::uint8_t* p = &buf[0];
  const std::uint8_t* end = p + buf.size();
  while (p < end) {
    std::uint64_t key = 0;
    if (!ReadVarint(&p, end, &key)) {
      PCLI_CONFIG_ERR << "geogen dat truncated\n";
      return false;
    }
    const int field = static_cast<int>(key >> 3);
    const int wt = static_cast<int>(key & 7);
    if (field != 1 || wt != 2) {
      if (!SkipPb(&p, end, wt)) {
        PCLI_CONFIG_ERR << "geogen dat bad field\n";
        return false;
      }
      continue;
    }
    std::uint64_t n = 0;
    if (!ReadVarint(&p, end, &n) || n > static_cast<std::uint64_t>(end - p)) {
      PCLI_CONFIG_ERR << "geogen dat truncated\n";
      return false;
    }
    const std::uint8_t* e = p;
    const std::uint8_t* eend = p + static_cast<std::size_t>(n);
    p += static_cast<std::size_t>(n);
    std::string code;
    if (!ReadCode(e, eend, &code)) {
      PCLI_CONFIG_ERR << "geogen dat bad entry\n";
      return false;
    }
    if (!SameCc(code, list)) {
      continue;
    }
    found = true;
    const int ck = ClassifyEntry(e, eend);
    if (ck < 0) {
      PCLI_CONFIG_ERR << "geogen dat bad entry\n";
      return false;
    }
    if (kind == 0) {
      kind = ck;
    } else if (ck != 0 && ck != kind) {
      PCLI_CONFIG_ERR << "geogen dat mixed geoip/geosite list\n";
      return false;
    }
    if (kind == 1) {
      if (!ParseGeoIp(e, eend, &ip)) {
        PCLI_CONFIG_ERR << "geogen dat bad geoip\n";
        return false;
      }
    } else if (kind == 2) {
      if (!ParseGeoSite(e, eend, &site)) {
        PCLI_CONFIG_ERR << "geogen dat bad geosite\n";
        return false;
      }
    }
  }
  if (!found) {
    PCLI_CONFIG_ERR << "geogen list not found: " << list << "\n";
    return false;
  }
  if (kind == 1) {
    MergeIpRanges(&out->ranges);
    MergeIpRanges6(&out->ranges6);
    PCLI_CONFIG_OUT << "geogen dat list=" << list << " ipv4=" << ip.ipv4
              << " ipv6=" << ip.skip_v6 << " reverse=" << ip.reverse
              << " ranges=" << out->ranges.size() << " ranges6=" << out->ranges6.size() << "\n";
  } else if (kind == 2) {
    out->domains.assign(domains.begin(), domains.end());
    out->suffixes.assign(suffixes.begin(), suffixes.end());
    PCLI_CONFIG_OUT << "geogen dat list=" << list << " full=" << site.full
              << " suffix=" << site.suffix << " skip_plain=" << site.skip_plain
              << " skip_re=" << site.skip_re << "\n";
  } else {
    PCLI_CONFIG_OUT << "geogen dat list=" << list << " empty\n";
  }
  return true;
}

bool LoadGeoIpDat(const std::string& path, const std::string& list,
                  std::vector<IpRange>* out) {
  if (out == 0) {
    return false;
  }
  RulesetV2Data data;
  if (!LoadV2rayDat(path, list, &data)) {
    return false;
  }
  if (!data.domains.empty() || !data.suffixes.empty()) {
    PCLI_CONFIG_ERR << "geogen dat list is geosite: " << list << "\n";
    return false;
  }
  out->swap(data.ranges);
  return true;
}

int GeogenMain(const std::vector<std::string>& args) {
  const std::string dat = Flag(args, "--from-dat");
  const std::string mmdb = Flag(args, "--from-mmdb");
  const std::string list = Flag(args, "--list");
  const std::string cc = Flag(args, "--cc");
  std::string out = Flag(args, "-o");
  if (out.empty()) {
    out = Flag(args, "--out");
  }
  if (dat.empty() == mmdb.empty()) {
    PCLI_CONFIG_ERR << "geogen needs --from-dat or --from-mmdb\n";
    return 2;
  }
  if (out.empty()) {
    PCLI_CONFIG_ERR << "geogen needs -o\n";
    return 2;
  }
  RulesetV2Data data;
  if (!dat.empty()) {
    if (list.empty()) {
      PCLI_CONFIG_ERR << "geogen --from-dat needs --list\n";
      return 2;
    }
    if (!LoadV2rayDat(dat, list, &data)) {
      return 1;
    }
  } else {
    if (cc.empty()) {
      PCLI_CONFIG_ERR << "geogen --from-mmdb needs --cc\n";
      return 2;
    }
    if (!LoadMmdbCountry(mmdb, cc, &data.ranges)) {
      return 1;
    }
  }
  if (!WriteRulesetV2(out, data)) {
    return 1;
  }
  PCLI_CONFIG_OUT << "geogen wrote " << out << " domain=" << data.domains.size()
            << " suffix=" << data.suffixes.size()
            << " ranges=" << data.ranges.size() << " ranges6=" << data.ranges6.size() << "\n";
  return 0;
}

}  // namespace route
}  // namespace pcli
