/**
 * @file wg_nat.cpp
 * @brief wireguard 出站 L3 改写实现（见 wg_nat.hpp）。
 */
#include "pcli/stack/wg_nat.hpp"

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#else
#include <arpa/inet.h>
#endif

#include <cstring>

namespace pcli {
namespace stack {
namespace wgnat {
namespace {

const std::uint8_t kTcp = 6;
const std::uint8_t kUdp = 17;
const std::uint8_t kIcmp = 1;
const std::uint8_t kSynFlag = 0x02;
const std::uint8_t kFinFlag = 0x01;
const std::uint8_t kRstFlag = 0x04;
const std::uint8_t kAckFlag = 0x10;

std::uint16_t Rd16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}

void Wr16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v & 0xff);
}

std::uint32_t Rd32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}

void Wr32(std::uint8_t* p, std::uint32_t v) {
  Wr16(p, static_cast<std::uint16_t>(v >> 16));
  Wr16(p + 2, static_cast<std::uint16_t>(v & 0xffff));
}

/// RFC 1624：字段从 old_v 改成 new_v 后增量更新校验和。
void Adjust16(std::uint8_t* field, std::uint16_t old_v, std::uint16_t new_v) {
  std::uint32_t sum = static_cast<std::uint32_t>(~Rd16(field) & 0xffff) + (~old_v & 0xffffu) + new_v;
  sum = (sum & 0xffff) + (sum >> 16);
  sum = (sum & 0xffff) + (sum >> 16);
  Wr16(field, static_cast<std::uint16_t>(~sum & 0xffff));
}

/// 地址（内存里的网络序 4 字节）替换后的增量更新。
void Adjust32(std::uint8_t* field, std::uint32_t old_be, std::uint32_t new_be) {
  std::uint8_t o[4];
  std::uint8_t w[4];
  std::memcpy(o, &old_be, 4);
  std::memcpy(w, &new_be, 4);
  Adjust16(field, Rd16(o), Rd16(w));
  Adjust16(field, Rd16(o + 2), Rd16(w + 2));
}

/// L4 校验和字段偏移（相对 L4 头）；UDP 校验和为 0 时视为无。
std::uint8_t* L4CsumField(std::uint8_t* l4, std::uint8_t proto) {
  if (proto == kTcp) {
    return l4 + 16;
  }
  if (proto == kUdp) {
    return Rd16(l4 + 6) == 0 ? 0 : l4 + 6;
  }
  if (proto == kIcmp) {
    return l4 + 2;
  }
  return 0;
}

/// 一次字段改写：at 为偏移（地址 12 源/16 目的；端口 0 源/2 目的），value 为新值。
struct Edit {
  std::size_t at;
  std::uint32_t value;
};

/// 改 IP 源或目的地址，连带 IP 头与 L4 伪头校验和。
void RewriteAddr(std::uint8_t* pkt, const Ip4& ip, const Edit& e) {
  const std::size_t which = e.at;
  const std::uint32_t new_be = e.value;
  std::uint32_t old_be = 0;
  std::memcpy(&old_be, pkt + which, 4);
  std::memcpy(pkt + which, &new_be, 4);
  Adjust32(pkt + 10, old_be, new_be);
  if (ip.frag_off != 0 || ip.proto == kIcmp) {
    return;
  }
  std::uint8_t* field = L4CsumField(pkt + ip.ihl, ip.proto);
  if (field != 0) {
    Adjust32(field, old_be, new_be);
  }
}

/// 改端口（at=0 源端口，2 目的端口）或 ICMP id（at 忽略，固定 +4）。
void RewritePort(std::uint8_t* pkt, const Ip4& ip, const Edit& e) {
  const std::size_t off = e.at;
  const std::uint16_t value = static_cast<std::uint16_t>(e.value);
  std::uint8_t* l4 = pkt + ip.ihl;
  std::uint8_t* at = ip.proto == kIcmp ? l4 + 4 : l4 + off;
  const std::uint16_t old_v = Rd16(at);
  Wr16(at, value);
  std::uint8_t* field = L4CsumField(l4, ip.proto);
  if (field != 0) {
    Adjust16(field, old_v, value);
  }
}

bool IsIcmpError(std::uint8_t type) { return type == 3 || type == 11 || type == 12; }

}  // namespace

bool ParseIp4(const std::uint8_t* pkt, std::size_t n, Ip4* out) {
  if (pkt == 0 || n < 20 || (pkt[0] >> 4) != 4) {
    return false;
  }
  Ip4 ip;
  std::memset(&ip, 0, sizeof(ip));
  ip.ihl = static_cast<std::size_t>(pkt[0] & 0x0f) * 4u;
  ip.total = Rd16(pkt + 2);
  if (ip.ihl < 20 || ip.total < ip.ihl || ip.total > n) {
    return false;
  }
  ip.proto = pkt[9];
  std::memcpy(&ip.src_be, pkt + 12, 4);
  std::memcpy(&ip.dst_be, pkt + 16, 4);
  const std::uint16_t frag = Rd16(pkt + 6);
  ip.frag_off = static_cast<std::uint16_t>(frag & 0x1fff);
  ip.more_frags = (frag & 0x2000) != 0;
  ip.df = (frag & 0x4000) != 0;
  const std::uint8_t* l4 = pkt + ip.ihl;
  const std::size_t l4n = ip.total - ip.ihl;
  if (ip.frag_off == 0) {
    if (ip.proto == kTcp && l4n >= 20) {
      ip.has_ports = true;
      ip.sport = Rd16(l4);
      ip.dport = Rd16(l4 + 2);
      ip.tcp_flags = l4[13];
    } else if (ip.proto == kUdp && l4n >= 8) {
      ip.has_ports = true;
      ip.sport = Rd16(l4);
      ip.dport = Rd16(l4 + 2);
    } else if (ip.proto == kIcmp && l4n >= 8 && (l4[0] == 8 || l4[0] == 0)) {
      ip.has_ports = true;
      ip.sport = Rd16(l4 + 4);
      ip.dport = ip.sport;
    }
  }
  *out = ip;
  return true;
}

std::uint16_t Checksum(const std::uint8_t* p, std::size_t n, std::uint32_t seed) {
  std::uint64_t sum = seed;
  std::size_t i = 0;
  for (; i + 1 < n; i += 2) {
    sum += Rd16(p + i);
  }
  if (i < n) {
    sum += static_cast<std::uint32_t>(p[i]) << 8;
  }
  while ((sum >> 16) != 0) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum & 0xffff);
}

void FixIpChecksum(std::uint8_t* pkt) {
  const std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0f) * 4u;
  Wr16(pkt + 10, 0);
  Wr16(pkt + 10, Checksum(pkt, ihl, 0));
}

void FixL4Checksum(std::uint8_t* pkt, std::size_t n) {
  Ip4 ip;
  if (!ParseIp4(pkt, n, &ip) || ip.frag_off != 0 || ip.more_frags) {
    return;
  }
  std::uint8_t* l4 = pkt + ip.ihl;
  const std::size_t l4n = ip.total - ip.ihl;
  if (ip.proto == kIcmp && l4n >= 4) {
    Wr16(l4 + 2, 0);
    Wr16(l4 + 2, Checksum(l4, l4n, 0));
    return;
  }
  const std::size_t off = ip.proto == kTcp ? 16 : 6;
  if ((ip.proto != kTcp && ip.proto != kUdp) || l4n < off + 2) {
    return;
  }
  std::uint32_t seed = Rd16(pkt + 12) + Rd16(pkt + 14) + Rd16(pkt + 16) + Rd16(pkt + 18);
  seed += ip.proto + static_cast<std::uint32_t>(l4n);
  Wr16(l4 + off, 0);
  std::uint16_t c = Checksum(l4, l4n, seed);
  if (ip.proto == kUdp && c == 0) {
    c = 0xffff;
  }
  Wr16(l4 + off, c);
}

void ClampMss(std::uint8_t* pkt, std::size_t n, std::uint16_t mss) {
  Ip4 ip;
  if (!ParseIp4(pkt, n, &ip) || ip.proto != kTcp || !ip.has_ports ||
      (ip.tcp_flags & kSynFlag) == 0) {
    return;
  }
  std::uint8_t* tcp = pkt + ip.ihl;
  const std::size_t doff = static_cast<std::size_t>(tcp[12] >> 4) * 4u;
  if (doff < 20 || ip.ihl + doff > ip.total) {
    return;
  }
  std::size_t i = 20;
  while (i < doff) {
    const std::uint8_t kind = tcp[i];
    if (kind == 0) {
      return;
    }
    if (kind == 1) {
      ++i;
      continue;
    }
    if (i + 1 >= doff || tcp[i + 1] < 2 || i + tcp[i + 1] > doff) {
      return;
    }
    if (kind == 2 && tcp[i + 1] == 4) {
      const std::uint16_t cur = Rd16(tcp + i + 2);
      if (cur > mss) {
        Wr16(tcp + i + 2, mss);
        Adjust16(tcp + 16, cur, mss);
      }
      return;
    }
    i += tcp[i + 1];
  }
}

std::size_t SegmentTcp(const Pkt& in, int mtu, Pieces* pieces) {
  const std::uint8_t* pkt = in.data;
  std::vector<std::uint8_t>* out = &pieces->buf;
  std::vector<std::size_t>* lens = &pieces->lens;
  Ip4 ip;
  if (!ParseIp4(pkt, in.len, &ip) || ip.proto != kTcp || !ip.has_ports || ip.more_frags ||
      ip.total <= static_cast<std::size_t>(mtu)) {
    return 0;
  }
  const std::uint8_t* tcp = pkt + ip.ihl;
  const std::size_t hdr = ip.ihl + static_cast<std::size_t>(tcp[12] >> 4) * 4u;
  if (hdr + 1 > static_cast<std::size_t>(mtu) || hdr > ip.total) {
    return 0;
  }
  const std::size_t seg = static_cast<std::size_t>(mtu) - hdr;
  const std::size_t payload = ip.total - hdr;
  const std::uint32_t seq = Rd32(tcp + 4);
  const std::uint16_t id = Rd16(pkt + 4);
  std::size_t count = 0;
  for (std::size_t off = 0; off < payload; off += seg) {
    const std::size_t take = payload - off < seg ? payload - off : seg;
    const std::size_t at = out->size();
    out->resize(at + hdr + take);
    std::uint8_t* p = &(*out)[at];
    std::memcpy(p, pkt, hdr);
    std::memcpy(p + hdr, pkt + hdr + off, take);
    Wr16(p + 2, static_cast<std::uint16_t>(hdr + take));
    Wr16(p + 4, static_cast<std::uint16_t>(id + count));
    std::uint8_t* t = p + ip.ihl;
    Wr32(t + 4, seq + static_cast<std::uint32_t>(off));
    if (off + take < payload) {
      t[13] = static_cast<std::uint8_t>(t[13] & ~(kFinFlag | 0x08));
    }
    if (off != 0) {
      t[13] = static_cast<std::uint8_t>(t[13] & ~0x80);
    }
    FixIpChecksum(p);
    FixL4Checksum(p, hdr + take);
    lens->push_back(hdr + take);
    ++count;
  }
  return count;
}

std::size_t FragmentIp(const Pkt& in, int mtu, Pieces* pieces) {
  const std::uint8_t* pkt = in.data;
  std::vector<std::uint8_t>* out = &pieces->buf;
  std::vector<std::size_t>* lens = &pieces->lens;
  Ip4 ip;
  if (!ParseIp4(pkt, in.len, &ip) || ip.df || ip.total <= static_cast<std::size_t>(mtu) ||
      static_cast<std::size_t>(mtu) < ip.ihl + 8) {
    return 0;
  }
  // 已是分片也可再切：偏移累加，最后一片沿用原 MF。
  const std::size_t base = static_cast<std::size_t>(ip.frag_off) * 8u;
  const std::size_t chunk = ((static_cast<std::size_t>(mtu) - ip.ihl) / 8u) * 8u;
  const std::size_t data = ip.total - ip.ihl;
  std::size_t count = 0;
  for (std::size_t off = 0; off < data; off += chunk) {
    const std::size_t take = data - off < chunk ? data - off : chunk;
    const std::size_t at = out->size();
    out->resize(at + ip.ihl + take);
    std::uint8_t* p = &(*out)[at];
    std::memcpy(p, pkt, ip.ihl);
    std::memcpy(p + ip.ihl, pkt + ip.ihl + off, take);
    Wr16(p + 2, static_cast<std::uint16_t>(ip.ihl + take));
    std::uint16_t field = static_cast<std::uint16_t>((base + off) / 8u);
    if (off + take < data || ip.more_frags) {
      field = static_cast<std::uint16_t>(field | 0x2000);
    }
    Wr16(p + 6, field);
    FixIpChecksum(p);
    lens->push_back(ip.ihl + take);
    ++count;
  }
  return count;
}

std::size_t BuildFragNeeded(const Pkt& in, int mtu, std::uint8_t* out) {
  const std::uint8_t* pkt = in.data;
  Ip4 ip;
  if (!ParseIp4(pkt, in.len, &ip) || ip.frag_off != 0) {
    return 0;
  }
  if (ip.proto == kIcmp && ip.total > ip.ihl && IsIcmpError(pkt[ip.ihl])) {
    return 0;
  }
  std::size_t quote = ip.total < 548 ? ip.total : 548;
  const std::size_t len = 20 + 8 + quote;
  std::memset(out, 0, 28);
  out[0] = 0x45;
  Wr16(out + 2, static_cast<std::uint16_t>(len));
  out[8] = 64;
  out[9] = kIcmp;
  std::memcpy(out + 12, &ip.dst_be, 4);
  std::memcpy(out + 16, &ip.src_be, 4);
  FixIpChecksum(out);
  std::uint8_t* icmp = out + 20;
  icmp[0] = 3;
  icmp[1] = 4;
  Wr16(icmp + 6, static_cast<std::uint16_t>(mtu));
  std::memcpy(icmp + 8, pkt, quote);
  Wr16(icmp + 2, Checksum(icmp, 8 + quote, 0));
  return len;
}

Entry::Entry()
    : src_be(0), dst_be(0), sport(0), dport(0), mport(0), proto(0), used(false), pinned(false),
      closing(false), last_ms(0) {}

bool Nat::OutKey::operator==(const OutKey& o) const {
  return src_be == o.src_be && dst_be == o.dst_be && sport == o.sport && dport == o.dport &&
         proto == o.proto;
}

std::size_t Nat::OutHash::operator()(const OutKey& k) const {
  std::uint64_t h = (static_cast<std::uint64_t>(k.src_be) << 32) ^ k.dst_be;
  h ^= (static_cast<std::uint64_t>(k.sport) << 24) ^ (static_cast<std::uint64_t>(k.dport) << 8) ^
       k.proto;
  h *= 0x9e3779b97f4a7c15ull;
  return static_cast<std::size_t>(h ^ (h >> 29));
}

Nat::Nat()
    : local_be_(0),
      frag_next_(0),
      pinned_(0),
      next_port_(20000),
      now_ms_(0),
      tcp_idle_ms_(600000),
      udp_idle_ms_(180000),
      icmp_idle_ms_(30000) {
  std::memset(frags_, 0, sizeof(frags_));
}

void Nat::Open(std::uint32_t local_be, std::size_t max_entries) {
  local_be_ = local_be;
  entries_.assign(max_entries, Entry());
  free_.clear();
  for (std::size_t i = max_entries; i > 0; --i) {
    free_.push_back(static_cast<int>(i - 1));
  }
  out_.clear();
  in_.clear();
  out_.reserve(max_entries);
  in_.reserve(max_entries);
  pinned_ = 0;
}

void Nat::SetNow(std::int64_t now_ms) { now_ms_ = now_ms; }

void Nat::SetIdle(std::int64_t tcp_ms, std::int64_t udp_ms, std::int64_t icmp_ms) {
  tcp_idle_ms_ = tcp_ms;
  udp_idle_ms_ = udp_ms;
  icmp_idle_ms_ = icmp_ms;
}

std::size_t Nat::Size() const { return out_.size(); }

std::size_t Nat::PinnedCount() const { return pinned_; }

void Nat::Clear() {
  const std::size_t max_entries = entries_.size();
  Open(local_be_, max_entries);
  std::memset(frags_, 0, sizeof(frags_));
}

int Nat::Find(const Ip4& ip) const {
  OutKey k;
  k.src_be = ip.src_be;
  k.dst_be = ip.dst_be;
  k.sport = ip.sport;
  k.dport = ip.dport;
  k.proto = ip.proto;
  std::unordered_map<OutKey, int, OutHash>::const_iterator it = out_.find(k);
  return it == out_.end() ? -1 : it->second;
}

bool Nat::AllocPort(std::uint8_t proto, std::uint16_t want, std::uint16_t* out) {
  const std::uint32_t base = static_cast<std::uint32_t>(proto) << 16;
  if (want != 0 && in_.find(base | want) == in_.end()) {
    *out = want;
    return true;
  }
  for (int tries = 0; tries < 45536; ++tries) {
    const std::uint16_t p = next_port_;
    next_port_ = static_cast<std::uint16_t>(next_port_ >= 65535 ? 20000 : next_port_ + 1);
    if (in_.find(base | p) == in_.end()) {
      *out = p;
      return true;
    }
  }
  return false;
}

int Nat::EvictOldest() {
  int victim = -1;
  for (std::size_t i = 0; i < entries_.size(); ++i) {
    if (entries_[i].used && (victim < 0 || entries_[i].last_ms < entries_[victim].last_ms)) {
      victim = static_cast<int>(i);
    }
  }
  if (victim >= 0) {
    Erase(victim);
  }
  return victim;
}

int Nat::Create(const Ip4& ip, bool pinned) {
  if (entries_.empty()) {
    return -1;
  }
  if (free_.empty() && EvictOldest() < 0) {
    return -1;
  }
  std::uint16_t mport = 0;
  if (!AllocPort(ip.proto, ip.sport, &mport)) {
    return -1;
  }
  const int idx = free_.back();
  free_.pop_back();
  Entry& e = entries_[static_cast<std::size_t>(idx)];
  e.src_be = ip.src_be;
  e.dst_be = ip.dst_be;
  e.sport = ip.sport;
  e.dport = ip.dport;
  e.mport = mport;
  e.proto = ip.proto;
  e.used = true;
  e.pinned = pinned;
  e.closing = false;
  e.last_ms = now_ms_;
  OutKey k;
  k.src_be = ip.src_be;
  k.dst_be = ip.dst_be;
  k.sport = ip.sport;
  k.dport = ip.dport;
  k.proto = ip.proto;
  out_[k] = idx;
  in_[(static_cast<std::uint32_t>(ip.proto) << 16) | mport] = idx;
  pinned_ += pinned ? 1 : 0;
  return idx;
}

void Nat::Erase(int index) {
  Entry& e = entries_[static_cast<std::size_t>(index)];
  if (!e.used) {
    return;
  }
  OutKey k;
  k.src_be = e.src_be;
  k.dst_be = e.dst_be;
  k.sport = e.sport;
  k.dport = e.dport;
  k.proto = e.proto;
  out_.erase(k);
  in_.erase((static_cast<std::uint32_t>(e.proto) << 16) | e.mport);
  pinned_ -= e.pinned ? 1 : 0;
  e = Entry();
  free_.push_back(index);
}

std::int64_t Nat::IdleOf(const Entry& e) const {
  if (e.proto == kTcp) {
    return e.closing ? 10000 : tcp_idle_ms_;
  }
  return e.proto == kUdp ? udp_idle_ms_ : icmp_idle_ms_;
}

void Nat::Reap(std::int64_t now_ms) {
  now_ms_ = now_ms;
  for (std::size_t i = 0; i < entries_.size(); ++i) {
    const Entry& e = entries_[i];
    if (e.used && now_ms - e.last_ms > IdleOf(e)) {
      Erase(static_cast<int>(i));
    }
  }
}

void Nat::NoteFrag(const Frag& f) {
  frags_[frag_next_] = f;
  frags_[frag_next_].ms = now_ms_;
  frag_next_ = (frag_next_ + 1) % (sizeof(frags_) / sizeof(frags_[0]));
}

const Nat::Frag* Nat::FindFrag(const Frag& probe) const {
  for (std::size_t i = 0; i < sizeof(frags_) / sizeof(frags_[0]); ++i) {
    const Frag& f = frags_[i];
    if (f.ms != 0 && now_ms_ - f.ms < 30000 && f.inbound == probe.inbound &&
        f.src_be == probe.src_be && f.dst_be == probe.dst_be && f.id == probe.id &&
        f.proto == probe.proto) {
      return &f;
    }
  }
  return 0;
}

bool Nat::OwnsFlow(const std::uint8_t* pkt, std::size_t n, bool* pinned) const {
  if (pinned != 0) {
    *pinned = false;
  }
  if (out_.empty()) {
    return false;
  }
  Ip4 ip;
  if (!ParseIp4(pkt, n, &ip)) {
    return false;
  }
  if (ip.frag_off != 0) {
    Frag probe;
    std::memset(&probe, 0, sizeof(probe));
    probe.src_be = ip.src_be;
    probe.dst_be = ip.dst_be;
    probe.id = Rd16(pkt + 4);
    probe.proto = ip.proto;
    return FindFrag(probe) != 0;
  }
  if (!ip.has_ports) {
    return false;
  }
  const int idx = Find(ip);
  if (idx < 0) {
    return false;
  }
  if (pinned != 0) {
    *pinned = entries_[static_cast<std::size_t>(idx)].pinned;
  }
  return true;
}

bool Nat::Outbound(std::uint8_t* pkt, std::size_t n, bool pinned) {
  Ip4 ip;
  if (!ParseIp4(pkt, n, &ip)) {
    return false;
  }
  Frag f;
  std::memset(&f, 0, sizeof(f));
  f.src_be = ip.src_be;
  f.dst_be = ip.dst_be;
  f.id = Rd16(pkt + 4);
  f.proto = ip.proto;
  if (ip.frag_off != 0) {
    if (FindFrag(f) == 0) {
      return false;
    }
    RewriteAddr(pkt, ip, Edit{12, local_be_});
    return true;
  }
  if (!ip.has_ports || (ip.proto == kIcmp && pkt[ip.ihl] != 8)) {
    return false;
  }
  int idx = Find(ip);
  if (idx < 0) {
    if (ip.proto == kTcp && (ip.tcp_flags & (kSynFlag | kAckFlag)) != kSynFlag) {
      return false;
    }
    idx = Create(ip, pinned);
    if (idx < 0) {
      return false;
    }
  }
  Entry& e = entries_[static_cast<std::size_t>(idx)];
  e.last_ms = now_ms_;
  if (ip.proto == kTcp) {
    if ((ip.tcp_flags & (kFinFlag | kRstFlag)) != 0) {
      e.closing = true;
    } else if ((ip.tcp_flags & (kSynFlag | kAckFlag)) == kSynFlag) {
      e.closing = false;
    }
  }
  RewriteAddr(pkt, ip, Edit{12, local_be_});
  RewritePort(pkt, ip, Edit{0, e.mport});
  if (ip.more_frags) {
    NoteFrag(f);
  }
  return true;
}

bool Nat::InboundIcmpError(std::uint8_t* pkt, std::size_t n, const Ip4& ip) {
  std::uint8_t* icmp = pkt + ip.ihl;
  const std::size_t icmp_n = ip.total - ip.ihl;
  if (icmp_n < 8 + 20 + 8) {
    return false;
  }
  std::uint8_t* inner = icmp + 8;
  const std::size_t avail = icmp_n - 8;
  const std::size_t ihl = static_cast<std::size_t>(inner[0] & 0x0f) * 4u;
  if ((inner[0] >> 4) != 4 || ihl < 20 || ihl + 8 > avail) {
    return false;
  }
  const std::uint8_t proto = inner[9];
  std::uint8_t* l4 = inner + ihl;
  const std::uint16_t key_port = proto == kIcmp ? Rd16(l4 + 4) : Rd16(l4);
  std::unordered_map<std::uint32_t, int>::iterator it =
      in_.find((static_cast<std::uint32_t>(proto) << 16) | key_port);
  if (it == in_.end()) {
    return false;
  }
  const Entry& e = entries_[static_cast<std::size_t>(it->second)];
  std::uint32_t inner_dst = 0;
  std::memcpy(&inner_dst, inner + 16, 4);
  if (inner_dst != e.dst_be) {
    return false;
  }
  RewriteAddr(pkt, ip, Edit{16, e.src_be});
  std::uint32_t old_src = 0;
  std::memcpy(&old_src, inner + 12, 4);
  std::memcpy(inner + 12, &e.src_be, 4);
  FixIpChecksum(inner);
  std::uint8_t* at = proto == kIcmp ? l4 + 4 : l4;
  Wr16(at, e.sport);
  const std::size_t csum_off = proto == kTcp ? 16 : (proto == kUdp ? 6 : 2);
  if (ihl + csum_off + 2 <= avail && !(proto == kUdp && Rd16(l4 + 6) == 0)) {
    Adjust16(l4 + csum_off, key_port, e.sport);
    if (proto != kIcmp) {
      Adjust32(l4 + csum_off, old_src, e.src_be);
    }
  }
  Wr16(icmp + 2, 0);
  Wr16(icmp + 2, Checksum(icmp, icmp_n, 0));
  (void)n;
  return true;
}

bool Nat::Inbound(std::uint8_t* pkt, std::size_t n) {
  Ip4 ip;
  if (!ParseIp4(pkt, n, &ip) || ip.dst_be != local_be_) {
    return false;
  }
  Frag f;
  std::memset(&f, 0, sizeof(f));
  f.src_be = ip.src_be;
  f.dst_be = ip.dst_be;
  f.id = Rd16(pkt + 4);
  f.proto = ip.proto;
  f.inbound = true;
  if (ip.frag_off != 0) {
    const Frag* hit = FindFrag(f);
    if (hit == 0) {
      return false;
    }
    RewriteAddr(pkt, ip, Edit{16, hit->rewrite_be});
    return true;
  }
  if (ip.proto == kIcmp && ip.total >= ip.ihl + 8 && IsIcmpError(pkt[ip.ihl])) {
    return InboundIcmpError(pkt, n, ip);
  }
  if (!ip.has_ports || (ip.proto == kIcmp && pkt[ip.ihl] != 0)) {
    return false;
  }
  const std::uint16_t key_port = ip.proto == kIcmp ? ip.sport : ip.dport;
  std::unordered_map<std::uint32_t, int>::iterator it =
      in_.find((static_cast<std::uint32_t>(ip.proto) << 16) | key_port);
  if (it == in_.end()) {
    return false;
  }
  Entry& e = entries_[static_cast<std::size_t>(it->second)];
  if (e.dst_be != ip.src_be || (ip.proto != kIcmp && e.dport != ip.sport)) {
    return false;
  }
  e.last_ms = now_ms_;
  if (ip.proto == kTcp && (ip.tcp_flags & (kFinFlag | kRstFlag)) != 0) {
    e.closing = true;
  }
  RewriteAddr(pkt, ip, Edit{16, e.src_be});
  RewritePort(pkt, ip, Edit{2, e.sport});
  if (ip.more_frags) {
    f.rewrite_be = e.src_be;
    NoteFrag(f);
  }
  return true;
}

}  // namespace wgnat
}  // namespace stack
}  // namespace pcli
