#include "pcli/net/hpack.hpp"

#include <cstring>

namespace pcli {
namespace hpack {
namespace {

#include "hpack_huff.inc"

/// 按码长分组的符号表，解码时逐位累加码字，只比同长度的符号。
struct HuffIndex {
  std::vector<int> by_len[31];
  HuffIndex() {
    for (int s = 0; s < 256; ++s) {
      by_len[kHuffLen[s]].push_back(s);
    }
  }
};

const HuffIndex& Index() {
  static const HuffIndex idx;
  return idx;
}

/// RFC 7541 附录 A。下标 1..61。
const char* const kStatic[62][2] = {
    {"", ""},
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""},
};

const std::size_t kStaticN = 61;
const std::size_t kEntryOverhead = 32;

}  // namespace

bool ReadInt(Cursor* c, int prefix, std::uint64_t* out) {
  if (c == 0 || out == 0 || c->p >= c->end || prefix < 1 || prefix > 8) {
    return false;
  }
  const std::uint64_t max = (1ull << prefix) - 1ull;
  std::uint64_t v = static_cast<std::uint64_t>(*c->p) & max;
  ++c->p;
  if (v < max) {
    *out = v;
    return true;
  }
  std::uint64_t m = 0;
  while (c->p < c->end) {
    const std::uint8_t b = *c->p;
    ++c->p;
    v += static_cast<std::uint64_t>(b & 0x7fu) << m;
    if ((b & 0x80u) == 0) {
      *out = v;
      return true;
    }
    m += 7;
    if (m > 56) {
      return false;
    }
  }
  return false;
}

void PutInt(std::vector<std::uint8_t>* out, Pref pref, std::uint64_t v) {
  const std::uint64_t max = (1ull << pref.bits) - 1ull;
  if (v < max) {
    out->push_back(static_cast<std::uint8_t>(pref.head | v));
    return;
  }
  out->push_back(static_cast<std::uint8_t>(pref.head | max));
  v -= max;
  while (v >= 128) {
    out->push_back(static_cast<std::uint8_t>((v & 0x7fu) | 0x80u));
    v >>= 7;
  }
  out->push_back(static_cast<std::uint8_t>(v));
}

void PutRaw(std::vector<std::uint8_t>* out, const std::string& s) {
  Pref pref;
  pref.bits = 7;
  pref.head = 0;
  PutInt(out, pref, s.size());
  out->insert(out->end(), s.begin(), s.end());
}

bool HuffDecode(const std::uint8_t* p, std::size_t n, std::vector<std::uint8_t>* out) {
  if (n > 8192) {
    return false;
  }
  const HuffIndex& idx = Index();
  const std::size_t total = n * 8;
  std::size_t bit = 0;
  while (bit < total) {
    std::uint32_t code = 0;
    int len = 0;
    int found = -1;
    bool ones = true;
    while (found < 0 && len < 30 && bit + static_cast<std::size_t>(len) < total) {
      const std::size_t b = bit + static_cast<std::size_t>(len);
      const std::uint32_t v = (p[b / 8] >> (7 - (b % 8))) & 1u;
      ones = ones && v == 1u;
      code = (code << 1) | v;
      ++len;
      const std::vector<int>& cand = idx.by_len[len];
      for (std::size_t i = 0; i < cand.size(); ++i) {
        if (kHuffCode[cand[i]] == code) {
          found = cand[i];
          break;
        }
      }
    }
    if (found >= 0) {
      out->push_back(static_cast<std::uint8_t>(found));
      bit += static_cast<std::size_t>(len);
      continue;
    }
    // 结尾填充：少于 8 位且全 1（EOS 前缀）。
    if (bit + static_cast<std::size_t>(len) != total || len >= 8 || !ones) {
      return false;
    }
    break;
  }
  return true;
}

bool HuffEncode(const std::uint8_t* s, std::size_t n, std::vector<std::uint8_t>* out) {
  std::uint64_t acc = 0;
  int bits = 0;
  for (std::size_t i = 0; i < n; ++i) {
    const int len = kHuffLen[s[i]];
    acc = (acc << len) | kHuffCode[s[i]];
    bits += len;
    while (bits >= 8) {
      bits -= 8;
      out->push_back(static_cast<std::uint8_t>((acc >> bits) & 0xffu));
    }
  }
  if (bits > 0) {
    const int pad = 8 - bits;
    acc = (acc << pad) | ((1ull << pad) - 1ull);
    out->push_back(static_cast<std::uint8_t>(acc & 0xffu));
  }
  return true;
}

bool ReadStr(Cursor* c, std::string* out) {
  if (c->p >= c->end) {
    return false;
  }
  const std::uint8_t first = *c->p;
  const bool huff = (first & 0x80u) != 0;
  std::uint64_t n = 0;
  if (!ReadInt(c, 7, &n) || n > 8192) {
    return false;
  }
  if (static_cast<std::size_t>(c->end - c->p) < n) {
    return false;
  }
  if (!huff) {
    out->assign(reinterpret_cast<const char*>(c->p), static_cast<std::size_t>(n));
    c->p += n;
    return true;
  }
  std::vector<std::uint8_t> raw;
  if (!HuffDecode(c->p, static_cast<std::size_t>(n), &raw)) {
    return false;
  }
  c->p += n;
  out->assign(raw.begin(), raw.end());
  return true;
}

bool Decoder::Lookup(std::uint64_t idx, Header* h) const {
  if (idx == 0) {
    return false;
  }
  if (idx <= kStaticN) {
    h->first = kStatic[idx][0];
    h->second = kStatic[idx][1];
    return true;
  }
  const std::uint64_t d = idx - kStaticN - 1;
  if (d >= dyn_.size()) {
    return false;
  }
  *h = dyn_[static_cast<std::size_t>(d)];
  return true;
}

void Decoder::Evict() {
  while (size_ > cap_ && !dyn_.empty()) {
    const Header& old = dyn_.back();
    size_ -= old.first.size() + old.second.size() + kEntryOverhead;
    dyn_.pop_back();
  }
}

void Decoder::Insert(const Header& h) {
  const std::size_t sz = h.first.size() + h.second.size() + kEntryOverhead;
  if (sz > cap_) {
    dyn_.clear();
    size_ = 0;
    return;
  }
  dyn_.push_front(h);
  size_ += sz;
  Evict();
}

bool Decoder::Decode(const std::uint8_t* p, std::size_t n, std::vector<Header>* out) {
  Cursor c;
  c.p = p;
  c.end = p + n;
  while (c.p < c.end) {
    const std::uint8_t b = *c.p;
    Header h;
    std::uint64_t idx = 0;
    if (b & 0x80u) {
      // 6.1 索引字段
      if (!ReadInt(&c, 7, &idx) || !Lookup(idx, &h)) {
        return false;
      }
      out->push_back(h);
      continue;
    }
    if ((b & 0xe0u) == 0x20u) {
      // 6.3 动态表大小更新
      if (!ReadInt(&c, 5, &idx) || idx > max_) {
        return false;
      }
      cap_ = static_cast<std::size_t>(idx);
      Evict();
      continue;
    }
    const bool add = (b & 0xc0u) == 0x40u;
    const int prefix = add ? 6 : 4;
    if (!ReadInt(&c, prefix, &idx)) {
      return false;
    }
    if (idx != 0) {
      Header named;
      if (!Lookup(idx, &named)) {
        return false;
      }
      h.first = named.first;
    } else if (!ReadStr(&c, &h.first)) {
      return false;
    }
    if (!ReadStr(&c, &h.second)) {
      return false;
    }
    if (add) {
      Insert(h);
    }
    out->push_back(h);
  }
  return true;
}

void PutLiteral(std::vector<std::uint8_t>* out, const std::string& name,
                const std::string& value) {
  out->push_back(0x00);
  PutRaw(out, name);
  PutRaw(out, value);
}

namespace {

bool HexBlock(const char* hex, std::vector<std::uint8_t>* out) {
  out->clear();
  const std::size_t n = std::strlen(hex);
  for (std::size_t i = 0; i + 1 < n; i += 2) {
    unsigned v = 0;
    for (int k = 0; k < 2; ++k) {
      const char ch = hex[i + static_cast<std::size_t>(k)];
      v <<= 4;
      if (ch >= '0' && ch <= '9') {
        v |= static_cast<unsigned>(ch - '0');
      } else if (ch >= 'a' && ch <= 'f') {
        v |= static_cast<unsigned>(ch - 'a' + 10);
      } else {
        return false;
      }
    }
    out->push_back(static_cast<std::uint8_t>(v));
  }
  return true;
}

bool Expect(Decoder* d, const char* hex, const char* const* want, std::size_t want_n) {
  std::vector<std::uint8_t> blk;
  std::vector<Header> got;
  if (!HexBlock(hex, &blk) || !d->Decode(&blk[0], blk.size(), &got) ||
      got.size() != want_n) {
    return false;
  }
  for (std::size_t i = 0; i < want_n; ++i) {
    if (got[i].first != want[i * 2] || got[i].second != want[i * 2 + 1]) {
      return false;
    }
  }
  return true;
}

}  // namespace

bool SelfCheck() {
  // C.3：不压缩，动态表
  {
    Decoder d;
    const char* r1[] = {":method", "GET", ":scheme", "http", ":path", "/",
                        ":authority", "www.example.com"};
    const char* r2[] = {":method", "GET", ":scheme", "http", ":path", "/",
                        ":authority", "www.example.com", "cache-control", "no-cache"};
    const char* r3[] = {":method", "GET", ":scheme", "https", ":path", "/index.html",
                        ":authority", "www.example.com", "custom-key", "custom-value"};
    if (!Expect(&d, "828684410f7777772e6578616d706c652e636f6d", r1, 4) ||
        !Expect(&d, "828684be58086e6f2d6361636865", r2, 5) ||
        !Expect(&d, "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565", r3, 5)) {
      return false;
    }
  }
  // C.4：Huffman
  {
    Decoder d;
    const char* r1[] = {":method", "GET", ":scheme", "http", ":path", "/",
                        ":authority", "www.example.com"};
    const char* r2[] = {":method", "GET", ":scheme", "http", ":path", "/",
                        ":authority", "www.example.com", "cache-control", "no-cache"};
    const char* r3[] = {":method", "GET", ":scheme", "https", ":path", "/index.html",
                        ":authority", "www.example.com", "custom-key", "custom-value"};
    if (!Expect(&d, "828684418cf1e3c2e5f23a6ba0ab90f4ff", r1, 4) ||
        !Expect(&d, "828684be5886a8eb10649cbf", r2, 5) ||
        !Expect(&d, "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf", r3, 5)) {
      return false;
    }
  }
  // 自编自解
  {
    std::vector<std::uint8_t> blk;
    PutLiteral(&blk, "grpc-status", "0");
    Decoder d;
    const char* r[] = {"grpc-status", "0"};
    std::vector<Header> got;
    if (!d.Decode(&blk[0], blk.size(), &got) || got.size() != 1 || got[0].first != r[0] ||
        got[0].second != r[1]) {
      return false;
    }
  }
  return true;
}

}  // namespace hpack
}  // namespace pcli
