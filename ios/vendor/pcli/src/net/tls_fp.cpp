#include "pcli/net/tls_fp.hpp"

#include <openssl/rand.h>

#include <cctype>
#include <utility>
#include <vector>

namespace pcli {
namespace tlsfp {
namespace {

const std::uint16_t kExtServerName = 0;
const std::uint16_t kExtStatusRequest = 5;
const std::uint16_t kExtGroups = 10;
const std::uint16_t kExtPointFormats = 11;
const std::uint16_t kExtSigAlgs = 13;
const std::uint16_t kExtAlpn = 16;
const std::uint16_t kExtSct = 18;
const std::uint16_t kExtPadding = 21;
const std::uint16_t kExtEms = 23;
const std::uint16_t kExtCompressCert = 27;
const std::uint16_t kExtRecordSizeLimit = 28;
const std::uint16_t kExtDelegatedCred = 34;
const std::uint16_t kExtSessionTicket = 35;
const std::uint16_t kExtVersions = 43;
const std::uint16_t kExtPskModes = 45;
const std::uint16_t kExtKeyShare = 51;
const std::uint16_t kExtAlps = 17513;
const std::uint16_t kExtEch = 65037;
const std::uint16_t kExtRenegotiation = 65281;

const std::uint16_t kGroupX25519 = 0x001d;
const std::uint16_t kGroupP256 = 0x0017;
const std::uint16_t kGroupMlkem = 0x11ec;

const std::uint16_t kChromeCiphers[] = {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
                                        0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035};
const std::uint16_t kChromeSigAlgs[] = {0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601};
const std::uint16_t kFirefoxCiphers[] = {0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030,
                                         0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035};
const std::uint16_t kFirefoxGroups[] = {0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101};
const std::uint16_t kFirefoxGroupsMlkem[] = {kGroupMlkem, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101};
const std::uint16_t kFirefoxDelegated[] = {0x0403, 0x0503, 0x0603, 0x0203};
const std::uint16_t kFirefoxSigAlgs[] = {0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
                                         0x0401, 0x0501, 0x0601, 0x0203, 0x0201};
const std::uint16_t kSafariCiphers[] = {0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030,
                                        0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d,
                                        0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a};
const std::uint16_t kSafariSigAlgs[] = {0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805,
                                        0x0805, 0x0501, 0x0806, 0x0601, 0x0201};
/// Chrome GREASE ECH 的密文长度候选（BoringSSL：128/160/192/224 加 16 字节 tag）。
const std::uint16_t kChromeEchLens[] = {144, 176, 208, 240};
const std::uint16_t kFirefoxEchLen = 239;

#define PCLI_COUNT(a) (sizeof(a) / sizeof((a)[0]))

struct Ext {
  std::uint16_t type;
  std::string data;
};

void Put8(std::string* out, unsigned v) { out->push_back(static_cast<char>(v & 0xff)); }

void Put16(std::string* out, unsigned v) {
  Put8(out, v >> 8);
  Put8(out, v);
}

void Put24(std::string* out, std::size_t v) {
  Put8(out, static_cast<unsigned>(v >> 16));
  Put16(out, static_cast<unsigned>(v));
}

std::uint16_t Get16(const std::uint8_t* p) { return static_cast<std::uint16_t>((p[0] << 8) | p[1]); }

std::string RandomBytes(std::size_t n) {
  std::string out(n, '\0');
  if (n > 0 && RAND_bytes(reinterpret_cast<unsigned char*>(&out[0]), static_cast<int>(n)) != 1) {
    return std::string();
  }
  return out;
}

/// 一次取够的随机字节，按 4 字节一取给 Below 用，免得每个随机数都调一次 RAND_bytes。
class RandomPool {
 public:
  explicit RandomPool(std::size_t words) : bytes_(RandomBytes(4 * words)), off_(0) {}

  bool ok() const { return !bytes_.empty(); }

  /// [0, n) 里的随机数；字节用完或 n 为 0 时返回 0。
  unsigned Below(unsigned n) {
    if (n == 0 || off_ + 4 > bytes_.size()) {
      return 0;
    }
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      v = (v << 8) | static_cast<std::uint8_t>(bytes_[off_++]);
    }
    return v % n;
  }

 private:
  std::string bytes_;
  std::size_t off_;
};

/// BoringSSL 每条连接的 GREASE 值：0x?A?A。
struct Grease {
  std::uint16_t cipher;
  std::uint16_t group;
  std::uint16_t ext1;
  std::uint16_t ext2;
  std::uint16_t version;
};

std::uint16_t GreaseValue(std::uint8_t r) {
  const unsigned hi = (r & 0xf0u) | 0x0au;
  return static_cast<std::uint16_t>((hi << 8) | hi);
}

Grease MakeGrease() {
  std::string r = RandomBytes(5);
  if (r.size() != 5) {
    r.assign(5, '\0');
  }
  Grease g;
  g.cipher = GreaseValue(static_cast<std::uint8_t>(r[0]));
  g.group = GreaseValue(static_cast<std::uint8_t>(r[1]));
  g.ext1 = GreaseValue(static_cast<std::uint8_t>(r[2]));
  g.ext2 = GreaseValue(static_cast<std::uint8_t>(r[3]));
  g.version = GreaseValue(static_cast<std::uint8_t>(r[4]));
  if (g.ext1 == g.ext2) {
    g.ext2 ^= 0x1010;  // 同 BoringSSL：两个 GREASE 扩展不能同号
  }
  return g;
}

/// 2 字节长度前缀的 u16 列表，可在最前面插一个 GREASE。
std::string List16(std::uint16_t grease, const std::uint16_t* v, std::size_t n) {
  std::string body;
  if (grease != 0) {
    Put16(&body, grease);
  }
  for (std::size_t i = 0; i < n; ++i) {
    Put16(&body, v[i]);
  }
  std::string out;
  Put16(&out, static_cast<unsigned>(body.size()));
  return out + body;
}

std::string Bytes(const char* p, std::size_t n) { return std::string(p, n); }

void PutShare(std::string* body, std::uint16_t group, const std::string& pub) {
  Put16(body, group);
  Put16(body, static_cast<unsigned>(pub.size()));
  *body += pub;
}

/// Chrome / Safari 的 key_share：GREASE 组带 1 字节 0，可选 X25519MLKEM768，再是 X25519。
std::string BoringKeyShare(std::uint16_t grease, const std::string& mlkem, const std::string& x25519) {
  std::string body;
  Put16(&body, grease);
  Put16(&body, 1);
  Put8(&body, 0);
  if (mlkem.size() == kHybridShareLen) {
    PutShare(&body, kGroupMlkem, mlkem);
  }
  PutShare(&body, kGroupX25519, x25519);
  std::string out;
  Put16(&out, static_cast<unsigned>(body.size()));
  return out + body;
}

bool HasMlkem(const HelloParts& parts) { return parts.mlkem.size() == kHybridShareLen; }

/// 假 ECH（outer 类型、HKDF-SHA256 + AES-128-GCM、随机 config id、32 字节随机 enc、随机密文）。
/// 取随机数失败时返回空串。
std::string GreaseEch(std::uint16_t payload_len) {
  const std::string rnd = RandomBytes(1 + 32 + payload_len);
  if (rnd.empty()) {
    return std::string();
  }
  std::string out;
  Put8(&out, 0);
  Put16(&out, 0x0001);
  Put16(&out, 0x0001);
  out += rnd.substr(0, 1);
  Put16(&out, 32);
  out += rnd.substr(1, 32);
  Put16(&out, payload_len);
  out += rnd.substr(33);
  return out;
}

/// ALPS 只在 ALPN 里有 h2 时带（Chrome 只对 h2 声明 ALPS）。
bool AlpnHasH2(const std::string& alpn) {
  for (std::size_t i = 2; i + 3 <= alpn.size();) {
    const std::size_t n = static_cast<std::uint8_t>(alpn[i]);
    if (n == 2 && alpn.compare(i + 1, 2, "h2") == 0) {
      return true;
    }
    i += 1 + n;
  }
  return false;
}

void AddExt(std::vector<Ext>* exts, std::uint16_t type, const std::string& data) {
  Ext e;
  e.type = type;
  e.data = data;
  exts->push_back(e);
}

std::size_t ExtsLen(const std::vector<Ext>& exts) {
  std::size_t n = 0;
  for (std::vector<Ext>::const_iterator it = exts.begin(); it != exts.end(); ++it) {
    n += 4 + it->data.size();
  }
  return n;
}

/// BoringSSL 的 padding：消息（含握手头）在 (0xff, 0x200) 之间时补到 512 字节。
void AddBoringPadding(std::size_t head_len, std::vector<Ext>* exts) {
  const std::size_t unpadded = 4 + head_len + 2 + ExtsLen(*exts);
  if (unpadded <= 0xff || unpadded >= 0x200) {
    return;
  }
  std::size_t pad = 0x200 - unpadded;
  pad = pad >= 4 + 1 ? pad - 4 : 1;
  AddExt(exts, kExtPadding, std::string(pad, '\0'));
}

/// 套件表：可选的 GREASE 加固定列表。
struct CipherList {
  std::uint16_t grease;
  const std::uint16_t* v;
  std::size_t n;
};

template <std::size_t N>
CipherList Ciphers(std::uint16_t grease, const std::uint16_t (&v)[N]) {
  CipherList c;
  c.grease = grease;
  c.v = v;
  c.n = N;
  return c;
}

/// 消息体里扩展之前的部分：版本、random、session id、套件、压缩方法。
std::string HelloHead(const HelloParts& parts, const CipherList& ciphers) {
  std::string head;
  Put16(&head, 0x0303);
  head += parts.random;
  Put8(&head, static_cast<unsigned>(parts.session_id.size()));
  head += parts.session_id;
  head += List16(ciphers.grease, ciphers.v, ciphers.n);
  Put8(&head, 1);
  Put8(&head, 0);
  return head;
}

std::string Assemble(const std::string& head, const std::vector<Ext>& exts) {
  std::string body = head;
  Put16(&body, static_cast<unsigned>(ExtsLen(exts)));
  for (std::vector<Ext>::const_iterator it = exts.begin(); it != exts.end(); ++it) {
    Put16(&body, it->type);
    Put16(&body, static_cast<unsigned>(it->data.size()));
    body += it->data;
  }
  std::string out;
  Put8(&out, 1);  // client_hello
  Put24(&out, body.size());
  return out + body;
}

/// Chrome 打乱中间扩展：Fisher-Yates，随机数一次取够。
bool ShuffleExts(std::vector<Ext>* mid) {
  RandomPool rnd(mid->size());
  if (!rnd.ok()) {
    return false;
  }
  for (std::size_t i = mid->size(); i > 1; --i) {
    const std::size_t j = rnd.Below(static_cast<unsigned>(i));
    std::swap((*mid)[i - 1], (*mid)[j]);
  }
  return true;
}

/// Chrome 120（有 ML-KEM 时即 Chrome 131 / uTLS HelloChrome_131）：首尾 GREASE 扩展不动，中间的扩展每条连接
/// 随机打乱（Chrome 110 起）；最后按 BoringSSL 规则补 padding（消息在 256–511 字节时）。
std::string BuildChrome(const HelloParts& parts) {
  const Grease g = MakeGrease();
  const std::uint16_t groups[] = {kGroupX25519, kGroupP256, 0x0018};
  const std::uint16_t groups_mlkem[] = {kGroupMlkem, kGroupX25519, kGroupP256, 0x0018};
  const bool hy = HasMlkem(parts);
  const std::uint16_t versions[] = {0x0304, 0x0303};
  std::string ver;
  Put8(&ver, 6);
  Put16(&ver, g.version);
  Put16(&ver, versions[0]);
  Put16(&ver, versions[1]);
  std::vector<Ext> mid;
  if (!parts.sni.empty()) {
    AddExt(&mid, kExtServerName, parts.sni);
  }
  AddExt(&mid, kExtEms, std::string());
  AddExt(&mid, kExtRenegotiation, Bytes("\x00", 1));
  AddExt(&mid, kExtGroups, List16(g.group, hy ? groups_mlkem : groups, hy ? 4 : 3));
  AddExt(&mid, kExtPointFormats, Bytes("\x01\x00", 2));
  AddExt(&mid, kExtSessionTicket, std::string());
  if (!parts.alpn.empty()) {
    AddExt(&mid, kExtAlpn, parts.alpn);
  }
  AddExt(&mid, kExtStatusRequest, Bytes("\x01\x00\x00\x00\x00", 5));
  AddExt(&mid, kExtSigAlgs, List16(0, kChromeSigAlgs, PCLI_COUNT(kChromeSigAlgs)));
  AddExt(&mid, kExtSct, std::string());
  AddExt(&mid, kExtKeyShare, BoringKeyShare(g.group, parts.mlkem, parts.x25519));
  AddExt(&mid, kExtPskModes, Bytes("\x01\x01", 2));
  AddExt(&mid, kExtVersions, ver);
  AddExt(&mid, kExtCompressCert, Bytes("\x02\x00\x02", 3));  // brotli
  if (AlpnHasH2(parts.alpn)) {
    AddExt(&mid, kExtAlps, Bytes("\x00\x03\x02h2", 5));
  }
  RandomPool rnd(1);
  const std::string ech = GreaseEch(kChromeEchLens[rnd.Below(PCLI_COUNT(kChromeEchLens))]);
  if (!rnd.ok() || ech.empty()) {
    return std::string();
  }
  AddExt(&mid, kExtEch, ech);
  if (!ShuffleExts(&mid)) {
    return std::string();
  }
  std::vector<Ext> exts;
  AddExt(&exts, g.ext1, std::string());
  exts.insert(exts.end(), mid.begin(), mid.end());
  AddExt(&exts, g.ext2, Bytes("\x00", 1));
  const std::string head = HelloHead(parts, Ciphers(g.cipher, kChromeCiphers));
  AddBoringPadding(head.size(), &exts);
  return Assemble(head, exts);
}

/// Firefox 120：固定顺序，无 GREASE。key share 是 X25519 + P-256；有 ML-KEM 时前面再加 X25519MLKEM768
/// （同 Firefox 132 起：mlkem + x25519 + secp256r1）。P-256 公钥来自 FingerprintKex 的上下文，缺了就失败。
std::string BuildFirefox(const HelloParts& parts) {
  const bool hy = HasMlkem(parts);
  const std::string ech = GreaseEch(kFirefoxEchLen);
  if (parts.p256.size() != kP256ShareLen || ech.empty()) {
    return std::string();
  }
  std::string ks_body;
  if (hy) {
    PutShare(&ks_body, kGroupMlkem, parts.mlkem);
  }
  PutShare(&ks_body, kGroupX25519, parts.x25519);
  PutShare(&ks_body, kGroupP256, parts.p256);
  std::string ks;
  Put16(&ks, static_cast<unsigned>(ks_body.size()));
  ks += ks_body;
  std::vector<Ext> exts;
  if (!parts.sni.empty()) {
    AddExt(&exts, kExtServerName, parts.sni);
  }
  AddExt(&exts, kExtEms, std::string());
  AddExt(&exts, kExtRenegotiation, Bytes("\x00", 1));
  AddExt(&exts, kExtGroups,
         hy ? List16(0, kFirefoxGroupsMlkem, PCLI_COUNT(kFirefoxGroupsMlkem))
            : List16(0, kFirefoxGroups, PCLI_COUNT(kFirefoxGroups)));
  AddExt(&exts, kExtPointFormats, Bytes("\x01\x00", 2));
  AddExt(&exts, kExtSessionTicket, std::string());
  if (!parts.alpn.empty()) {
    AddExt(&exts, kExtAlpn, parts.alpn);
  }
  AddExt(&exts, kExtStatusRequest, Bytes("\x01\x00\x00\x00\x00", 5));
  AddExt(&exts, kExtDelegatedCred, List16(0, kFirefoxDelegated, PCLI_COUNT(kFirefoxDelegated)));
  AddExt(&exts, kExtKeyShare, ks);
  AddExt(&exts, kExtVersions, Bytes("\x04\x03\x04\x03\x03", 5));
  AddExt(&exts, kExtSigAlgs, List16(0, kFirefoxSigAlgs, PCLI_COUNT(kFirefoxSigAlgs)));
  AddExt(&exts, kExtPskModes, Bytes("\x01\x01", 2));
  AddExt(&exts, kExtRecordSizeLimit, Bytes("\x40\x01", 2));
  AddExt(&exts, kExtEch, ech);
  return Assemble(HelloHead(parts, Ciphers(0, kFirefoxCiphers)), exts);
}

/// Safari 16（macOS / iOS）：固定顺序，首尾 GREASE，BoringSSL padding 到 512 字节。
/// Safari 16 不带 ML-KEM，parts.mlkem 忽略。
std::string BuildSafari(const HelloParts& parts) {
  const Grease g = MakeGrease();
  const std::uint16_t groups[] = {kGroupX25519, kGroupP256, 0x0018, 0x0019};
  std::string ver;
  Put8(&ver, 10);
  Put16(&ver, g.version);
  Put16(&ver, 0x0304);
  Put16(&ver, 0x0303);
  Put16(&ver, 0x0302);
  Put16(&ver, 0x0301);
  std::vector<Ext> exts;
  AddExt(&exts, g.ext1, std::string());
  if (!parts.sni.empty()) {
    AddExt(&exts, kExtServerName, parts.sni);
  }
  AddExt(&exts, kExtEms, std::string());
  AddExt(&exts, kExtRenegotiation, Bytes("\x00", 1));
  AddExt(&exts, kExtGroups, List16(g.group, groups, PCLI_COUNT(groups)));
  AddExt(&exts, kExtPointFormats, Bytes("\x01\x00", 2));
  if (!parts.alpn.empty()) {
    AddExt(&exts, kExtAlpn, parts.alpn);
  }
  AddExt(&exts, kExtStatusRequest, Bytes("\x01\x00\x00\x00\x00", 5));
  AddExt(&exts, kExtSigAlgs, List16(0, kSafariSigAlgs, PCLI_COUNT(kSafariSigAlgs)));
  AddExt(&exts, kExtSct, std::string());
  AddExt(&exts, kExtKeyShare, BoringKeyShare(g.group, std::string(), parts.x25519));
  AddExt(&exts, kExtPskModes, Bytes("\x01\x01", 2));
  AddExt(&exts, kExtVersions, ver);
  AddExt(&exts, kExtCompressCert, Bytes("\x02\x00\x01", 3));  // zlib
  AddExt(&exts, g.ext2, Bytes("\x00", 1));
  const std::string head = HelloHead(parts, Ciphers(g.cipher, kSafariCiphers));
  AddBoringPadding(head.size(), &exts);
  return Assemble(head, exts);
}

std::string Lower(const std::string& s) {
  std::string out(s);
  for (std::string::iterator it = out.begin(); it != out.end(); ++it) {
    *it = static_cast<char>(std::tolower(static_cast<unsigned char>(*it)));
  }
  return out;
}

/// 从 key_share 扩展取出 X25519 和可选的 X25519MLKEM768 公钥。列表长度不对返回 false。
bool ReadShares(const std::uint8_t* p, std::size_t n, HelloParts* out) {
  if (n < 2 || Get16(p) != n - 2) {
    return false;
  }
  for (std::size_t i = 2; i + 4 <= n;) {
    const std::uint16_t g = Get16(p + i);
    const std::size_t len = Get16(p + i + 2);
    if (i + 4 + len > n) {
      return false;
    }
    if (g == kGroupX25519 && len == 32) {
      out->x25519.assign(reinterpret_cast<const char*>(p + i + 4), len);
    } else if (g == kGroupP256 && len == kP256ShareLen) {
      out->p256.assign(reinterpret_cast<const char*>(p + i + 4), len);
    } else if (g == kGroupMlkem && len == kHybridShareLen) {
      out->mlkem.assign(reinterpret_cast<const char*>(p + i + 4), len);
    }
    i += 4 + len;
  }
  return true;
}

/// 固定映射的名字。random / randomized 在 Normalize 里单独处理。qq、360 是 Chromium 内核，归 chrome。
struct NameMap {
  const char* name;
  const char* preset;
};

const NameMap kNames[] = {{"", ""},         {"none", ""},       {"chrome", "chrome"}, {"edge", "chrome"},
                          {"qq", "chrome"}, {"360", "chrome"}, {"firefox", "firefox"}, {"safari", "safari"},
                          {"ios", "safari"}};

}  // namespace

bool Normalize(const std::string& name, std::string* out) {
  if (out == 0) {
    return false;
  }
  const std::string n = Lower(name);
  for (std::size_t i = 0; i < PCLI_COUNT(kNames); ++i) {
    if (n == kNames[i].name) {
      *out = kNames[i].preset;
      return true;
    }
  }
  if (n == "random" || n == "randomized" || n == "randomizednoalpn") {
    const char* presets[] = {"chrome", "firefox", "safari"};
    RandomPool rnd(1);
    *out = presets[rnd.Below(3)];
    return true;
  }
  return false;
}

const char* KnownNames() { return "chrome, firefox, safari, edge, ios, qq, 360, random, randomized, none"; }

bool ParseHello(const std::uint8_t* ch, std::size_t len, HelloParts* out) {
  // 握手头 4 + 版本 2 + random 32 + session id 长度 1
  if (ch == 0 || out == 0 || len < 4 + 2 + 32 + 1 || ch[0] != 1) {
    return false;
  }
  std::size_t p = 6;
  out->random.assign(reinterpret_cast<const char*>(ch + p), 32);
  p += 32;
  const std::size_t sid_len = ch[p++];
  if (p + sid_len + 2 > len) {
    return false;
  }
  out->session_id.assign(reinterpret_cast<const char*>(ch + p), sid_len);
  p += sid_len;
  p += 2 + Get16(ch + p);  // 套件
  if (p + 1 > len) {
    return false;
  }
  p += 1 + ch[p];  // 压缩方法
  if (p + 2 > len || p + 2 + Get16(ch + p) != len) {
    return false;
  }
  p += 2;
  out->sni.clear();
  out->alpn.clear();
  out->x25519.clear();
  out->mlkem.clear();
  out->p256.clear();
  while (p + 4 <= len) {
    const std::uint16_t type = Get16(ch + p);
    const std::size_t n = Get16(ch + p + 2);
    if (p + 4 + n > len) {
      return false;
    }
    const std::uint8_t* data = ch + p + 4;
    if (type == kExtServerName) {
      out->sni.assign(reinterpret_cast<const char*>(data), n);
    } else if (type == kExtAlpn) {
      out->alpn.assign(reinterpret_cast<const char*>(data), n);
    } else if (type == kExtKeyShare && !ReadShares(data, n, out)) {
      return false;
    }
    p += 4 + n;
  }
  return out->random.size() == 32;
}

bool BuildHello(const std::string& preset, const HelloParts& parts, std::string* out) {
  if (out == 0 || parts.random.size() != 32 || parts.x25519.size() != 32 || parts.session_id.size() > 32) {
    return false;
  }
  if (preset == "chrome") {
    *out = BuildChrome(parts);
  } else if (preset == "firefox") {
    *out = BuildFirefox(parts);
  } else if (preset == "safari") {
    *out = BuildSafari(parts);
  } else {
    return false;
  }
  return !out->empty();
}

}  // namespace tlsfp
}  // namespace pcli
