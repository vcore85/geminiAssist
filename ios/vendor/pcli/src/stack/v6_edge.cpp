#include "pcli/stack/v6_edge.hpp"

#include "pcli/log.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/net/route6.hpp"
#include "pcli/stack/egress.hpp"

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#if !defined(PCLI_GEMINI_MIXED)
// Linux TUN route ioctls are not part of the Mixed-only iPhoneOS target.
#include <net/route.h>
#endif
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <time.h>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>

namespace pcli {
namespace stack {
namespace {

const std::uint32_t kPoolNet = 0x647f0000u;  // 100.127.0.0/16
const std::size_t kMaxClients = 65534;

std::atomic<V6Edge*> g_current(nullptr);

std::uint32_t Sum16(const std::uint8_t* p, std::size_t n, std::uint32_t s) {
  std::size_t i = 0;
  for (; i + 1 < n; i += 2) {
    s += (static_cast<std::uint32_t>(p[i]) << 8) | p[i + 1];
  }
  if (i < n) {
    s += static_cast<std::uint32_t>(p[i]) << 8;
  }
  return s;
}

std::uint16_t Fold(std::uint32_t s) {
  while ((s >> 16) != 0) {
    s = (s & 0xffffu) + (s >> 16);
  }
  return static_cast<std::uint16_t>(~s & 0xffffu);
}

void Put16(std::uint8_t* p, unsigned v) {
  p[0] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
  p[1] = static_cast<std::uint8_t>(v & 0xffu);
}

std::size_t CsumOff(std::uint8_t proto) { return proto == 6 ? 16 : (proto == 17 ? 6 : 2); }

void L4Csum4(std::uint8_t* l4, std::size_t n, std::uint8_t proto, const std::uint8_t* s4,
             const std::uint8_t* d4) {
  const std::size_t off = CsumOff(proto);
  if (off + 2 > n) {
    return;
  }
  l4[off] = 0;
  l4[off + 1] = 0;
  std::uint32_t s = Sum16(s4, 4, 0);
  s = Sum16(d4, 4, s);
  s += proto;
  s += static_cast<std::uint32_t>(n);
  s = Sum16(l4, n, s);
  std::uint16_t c = Fold(s);
  if (proto == 17 && c == 0) {
    c = 0xffff;
  }
  Put16(l4 + off, c);
}

void L4Csum6(std::uint8_t* l4, std::size_t n, std::uint8_t proto, const std::uint8_t* s6,
             const std::uint8_t* d6) {
  const std::size_t off = CsumOff(proto);
  if (off + 2 > n) {
    return;
  }
  l4[off] = 0;
  l4[off + 1] = 0;
  std::uint32_t s = Sum16(s6, 16, 0);
  s = Sum16(d6, 16, s);
  s += static_cast<std::uint32_t>(n >> 16);
  s += static_cast<std::uint32_t>(n & 0xffffu);
  s += proto;
  s = Sum16(l4, n, s);
  std::uint16_t c = Fold(s);
  if (proto == 17 && c == 0) {
    c = 0xffff;
  }
  Put16(l4 + off, c);
}

/// SYN / SYN-ACK 的 MSS 选项压到 max。
void ClampMss(std::uint8_t* tcp, std::size_t n, unsigned max) {
  if (n < 20 || (tcp[13] & 0x02) == 0) {
    return;
  }
  const std::size_t doff = static_cast<std::size_t>((tcp[12] >> 4) & 0x0f) * 4;
  if (doff < 20 || doff > n) {
    return;
  }
  std::size_t i = 20;
  while (i < doff) {
    const std::uint8_t k = tcp[i];
    if (k == 0) {
      break;
    }
    if (k == 1) {
      ++i;
      continue;
    }
    if (i + 1 >= doff) {
      break;
    }
    const std::size_t l = tcp[i + 1];
    if (l < 2 || i + l > doff) {
      break;
    }
    if (k == 2 && l == 4) {
      const unsigned m = (static_cast<unsigned>(tcp[i + 2]) << 8) | tcp[i + 3];
      if (m > max) {
        Put16(tcp + i + 2, max);
      }
    }
    i += l;
  }
}

void V4Header(std::uint8_t* f, std::size_t total, const std::uint8_t ttl_proto[2],
              std::uint32_t s4, std::uint32_t d4) {
  f[0] = 0x45;
  f[1] = 0;
  Put16(f + 2, static_cast<unsigned>(total));
  f[4] = 0;
  f[5] = 0;
  f[6] = 0x40;
  f[7] = 0;
  f[8] = ttl_proto[0];
  f[9] = ttl_proto[1];
  f[10] = 0;
  f[11] = 0;
  std::memcpy(f + 12, &s4, 4);
  std::memcpy(f + 16, &d4, 4);
  Put16(f + 10, Fold(Sum16(f, 20, 0)));
}

void V6Header(std::uint8_t* o, std::size_t plen, std::uint8_t nh, std::uint8_t hop,
              const std::uint8_t* s6, const std::uint8_t* d6) {
  o[0] = 0x60;
  o[1] = 0;
  o[2] = 0;
  o[3] = 0;
  Put16(o + 4, static_cast<unsigned>(plen));
  o[6] = nh;
  o[7] = hop;
  std::memcpy(o + 8, s6, 16);
  std::memcpy(o + 24, d6, 16);
}

#ifndef _WIN32
struct Ifreq6 {
  in6_addr addr;
  std::uint32_t prefixlen;
  int ifindex;
};
#endif

bool ParseCidr6(const std::string& text, std::uint8_t out[16], int* prefix) {
  return net::ParseCidr6(text, out, prefix);
}

}  // namespace

bool V6Edge::Key::operator<(const Key& o) const { return std::memcmp(a, o.a, 16) < 0; }

V6Edge::V6Edge()
    : device_(nullptr),
      table_(nullptr),
      mtu_(1500),
      tun6_(),
      tun6_prefix_(126),
      tick_(0),
      n_in_(0),
      n_out_(0),
      n_frag_(0),
      n_ext_(0),
      n_nd_(0),
      n_echo_(0),
      n_unsup_(0),
      n_nomap_(0),
      n_frag_ok_(0),
      n_frag_bad_(0) {
  frag_bytes_ = 0;
}

V6Edge::~V6Edge() { Close(); }

V6Edge* V6Edge::Current() { return g_current.load(std::memory_order_acquire); }

bool V6Edge::IsInternal(std::uint32_t be_addr) {
  return (ntohl(be_addr) & 0xffff0000u) == kPoolNet;
}

bool V6Edge::RealV6(std::uint32_t be_addr, std::uint8_t out[16]) {
  V6Edge* e = Current();
  if (e == nullptr) {
    return false;
  }
  std::lock_guard<std::mutex> lock(e->mu_);
  std::map<std::uint32_t, Key>::iterator it = e->literals_.find(be_addr);
  if (it == e->literals_.end()) {
    return false;
  }
  if (e->table_ != 0) {
    std::string cur;
    if (!e->table_->FindFakeDomain(be_addr, &cur) || cur != net::V6Text(it->second.a)) {
      e->literals_.erase(it);
      return false;
    }
  }
  std::memcpy(out, it->second.a, 16);
  return true;
}

bool V6Edge::SourceV6(std::uint32_t be_addr, std::uint8_t out[16]) {
  V6Edge* e = Current();
  if (e == nullptr || !IsInternal(be_addr)) {
    return false;
  }
  const std::uint32_t idx = ntohl(be_addr) - kPoolNet;
  std::lock_guard<std::mutex> lock(e->mu_);
  if (idx == 0 || idx > e->clients_.size()) {
    return false;
  }
  std::memcpy(out, e->clients_[idx - 1].addr.a, 16);
  return true;
}

bool V6Edge::PlanTun(const std::string& cidr) { return ParseCidr6(cidr, tun6_, &tun6_prefix_); }

bool V6Edge::OpenForTest(route::Table* table, int mtu, const std::uint8_t tun6[16]) {
  table_ = table;
  mtu_ = mtu;
  std::memcpy(tun6_, tun6, 16);
  g_current.store(this, std::memory_order_release);
  route::SetV6SourceFn(&V6Edge::SourceV6);
  return table_ != nullptr;
}

#if !defined(PCLI_GEMINI_MIXED)
bool V6Edge::Open(tun::Device* device, route::Table* table) {
  if (device == nullptr || table == nullptr || !PlanTun(table->Inet6Address())) {
    return false;
  }
  device_ = device;
  table_ = table;
  const std::string& name = device->Name();
  bool addr_ok = true;
  bool route_ok = true;
#if defined(_WIN32)
  mtu_ = table->InboundMtu() == 0 ? 1500 : table->InboundMtu();
  (void)name;
#else
  const int s4 = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (s4 >= 0) {
    ifreq ifr;
    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    if (::ioctl(s4, SIOCGIFMTU, &ifr) == 0 && ifr.ifr_mtu >= 1280) {
      mtu_ = ifr.ifr_mtu;
    }
    if (::ioctl(s4, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_UP) == 0) {
      ifr.ifr_flags = static_cast<short>(ifr.ifr_flags | IFF_UP);
      ::ioctl(s4, SIOCSIFFLAGS, &ifr);
    }
    ::close(s4);
  }
  const std::string knob = "/proc/sys/net/ipv6/conf/" + name + "/disable_ipv6";
  const int kf = ::open(knob.c_str(), O_WRONLY);
  if (kf >= 0) {
    ssize_t ignored = ::write(kf, "0", 1);
    (void)ignored;
    ::close(kf);
  }
  const int s6 = ::socket(AF_INET6, SOCK_DGRAM, 0);
  const unsigned ifindex = ::if_nametoindex(name.c_str());
  addr_ok = false;
  route_ok = false;
  if (s6 >= 0 && ifindex != 0) {
    Ifreq6 r;
    std::memset(&r, 0, sizeof(r));
    std::memcpy(&r.addr, tun6_, 16);
    r.prefixlen = static_cast<std::uint32_t>(tun6_prefix_);
    r.ifindex = static_cast<int>(ifindex);
    addr_ok = ::ioctl(s6, SIOCSIFADDR, &r) == 0 || errno == EEXIST;
    std::uint8_t net6[16];
    int pfx = 0;
    if (ParseCidr6(table->FakeIp6RangeText(), net6, &pfx)) {
      in6_rtmsg rt;
      std::memset(&rt, 0, sizeof(rt));
      std::memcpy(&rt.rtmsg_dst, net6, 16);
      rt.rtmsg_dst_len = static_cast<unsigned short>(pfx);
      rt.rtmsg_metric = 1;
      rt.rtmsg_flags = RTF_UP;
      rt.rtmsg_ifindex = static_cast<int>(ifindex);
      route_ok = ::ioctl(s6, SIOCADDRT, &rt) == 0 || errno == EEXIST;
    }
  }
  if (s6 >= 0) {
    ::close(s6);
  }
#endif
  device->SetHook(this);
  g_current.store(this, std::memory_order_release);
  route::SetV6SourceFn(&V6Edge::SourceV6);
  net::SetV6EgressAvoid(name);
  SetEgressWatchV6(true);
  PCLI_LOG_INFO << "ipv6 edge on dev=" << name << " inet6=" << table->Inet6Address()
                << (addr_ok ? "" : "(addr failed)") << " fake_ip6=" << table->FakeIp6RangeText()
                << (route_ok ? "" : "(route failed)") << " mtu=" << mtu_
                << " mss6=" << (mtu_ - 60) << " src_pool=100.127.0.0/16";
  return true;
}

#endif

void V6Edge::Close() {
  if (device_ != nullptr) {
    device_->SetHook(nullptr);
    device_ = nullptr;
  }
  V6Edge* self = this;
  if (g_current.compare_exchange_strong(self, nullptr)) {
    route::SetV6SourceFn(nullptr);
  }
}

bool V6Edge::MapSrc(const std::uint8_t* src6, std::uint32_t* out) {
  Key k;
  std::memcpy(k.a, src6, 16);
  std::lock_guard<std::mutex> lock(mu_);
  std::uint32_t idx = 0;
  std::map<Key, std::uint32_t>::iterator it = by_v6_.find(k);
  if (it != by_v6_.end()) {
    idx = it->second;
    clients_[idx].tick = ++tick_;
  } else {
    if (clients_.size() < kMaxClients) {
      idx = static_cast<std::uint32_t>(clients_.size());
      Client c;
      c.addr = k;
      c.tick = ++tick_;
      clients_.push_back(c);
    } else {
      // 满了淘汰最久没用的那个客户端地址（隐私地址轮换时会发生）。
      for (std::uint32_t i = 1; i < clients_.size(); ++i) {
        if (clients_[i].tick < clients_[idx].tick) {
          idx = i;
        }
      }
      by_v6_.erase(clients_[idx].addr);
      clients_[idx].addr = k;
      clients_[idx].tick = ++tick_;
    }
    by_v6_[k] = idx;
  }
  *out = htonl(kPoolNet + idx + 1);
  return true;
}

bool V6Edge::MapDst(const std::uint8_t* dst6, std::uint32_t* out) {
  if (std::memcmp(dst6, tun6_, 16) == 0) {
    return false;
  }
  if (std::memcmp(dst6, table_->FakeIp6Net(), 12) == 0) {
    std::uint32_t be = 0;
    std::memcpy(&be, dst6 + 12, 4);
    if (!table_->IsFakeIp(be)) {
      return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!literals_.empty()) {
      literals_.erase(be);
    }
    *out = be;
    return true;
  }
  // v6 字面量：文本登记进 Fake-IP 池（与域名同一 LRU），规则见 Table::DecideV6Literal。
  const std::uint32_t be = table_->AllocFakeIp(net::V6Text(dst6));
  if (be == 0) {
    return false;
  }
  Key k;
  std::memcpy(k.a, dst6, 16);
  std::lock_guard<std::mutex> lock(mu_);
  literals_[be] = k;
  *out = be;
  return true;
}

void V6Edge::DstOf(std::uint32_t be4, std::uint8_t out[16]) const {
  {
    std::lock_guard<std::mutex> lock(mu_);
    std::map<std::uint32_t, Key>::const_iterator it = literals_.find(be4);
    if (it != literals_.end()) {
      if (table_ != 0) {
        std::string cur;
        if (!table_->FindFakeDomain(be4, &cur) || cur != net::V6Text(it->second.a)) {
          const_cast<V6Edge*>(this)->literals_.erase(be4);
        } else {
          std::memcpy(out, it->second.a, 16);
          return;
        }
      } else {
        std::memcpy(out, it->second.a, 16);
        return;
      }
    }
  }
  table_->FakeIp6Of(be4, out);
}

std::size_t V6Edge::Ingress(std::uint8_t* f, std::size_t len, std::size_t cap) {
  std::uint8_t nh = 0;
  std::size_t off = 0;
  for (int pass = 0; pass < 2; ++pass) {
    if (len < 40) {
      n_unsup_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }
    const std::size_t plen = (static_cast<std::size_t>(f[4]) << 8) | f[5];
    if (plen == 0 || 40 + plen > len) {
      n_unsup_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }
    len = 40 + plen;
    nh = f[6];
    off = 40;
    for (int i = 0; i < 8 && (nh == 0 || nh == 43 || nh == 60); ++i) {
      if (off + 8 > len) {
        n_unsup_.fetch_add(1, std::memory_order_relaxed);
        return 0;
      }
      const std::uint8_t next = f[off];
      off += (static_cast<std::size_t>(f[off + 1]) + 1) * 8;
      nh = next;
      n_ext_.fetch_add(1, std::memory_order_relaxed);
    }
    if (nh != 44) {
      break;
    }
    if (pass != 0) {
      n_frag_bad_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }
    // 三期：小的分片包在边缘重组（最多 64 条 / 64KB，30 秒超时），重组好再按整包翻成 v4。
    n_frag_.fetch_add(1, std::memory_order_relaxed);
    const std::size_t whole = Reassemble(f, len, off, cap);
    if (whole == 0) {
      return 0;
    }
    len = whole;
  }
  if (off > len) {
    n_unsup_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  if (f[24] == 0xff) {
    n_nd_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  if (nh == 58) {
    return Icmp6In(f, len, off);
  }
  const std::size_t l4len = len - off;
  if ((nh != 6 && nh != 17) || (nh == 6 && l4len < 20) || (nh == 17 && l4len < 8) ||
      20 + l4len > 65535) {
    n_unsup_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  std::uint8_t src6[16];
  std::uint8_t dst6[16];
  std::memcpy(src6, f + 8, 16);
  std::memcpy(dst6, f + 24, 16);
  const std::uint8_t tp[2] = {f[7], nh};
  std::uint32_t d4 = 0;
  std::uint32_t s4 = 0;
  if (!MapDst(dst6, &d4) || !MapSrc(src6, &s4)) {
    n_nomap_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  std::memmove(f + 20, f + off, l4len);
  std::uint8_t* l4 = f + 20;
  if (nh == 6) {
    ClampMss(l4, l4len, static_cast<unsigned>(mtu_ - 60));
  } else {
    Put16(l4 + 4, static_cast<unsigned>(l4len));
  }
  V4Header(f, 20 + l4len, tp, s4, d4);
  L4Csum4(l4, l4len, nh, f + 12, f + 16);
  n_in_.fetch_add(1, std::memory_order_relaxed);
  return 20 + l4len;
}

namespace {
const std::size_t kFragMaxEntries = 64;
const std::size_t kFragMaxBytes = 64 * 1024;
const std::uint64_t kFragTimeoutMs = 30000;

std::uint64_t MonoMs() {
#if defined(_WIN32)
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
#else
  timespec ts;
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000u +
         static_cast<std::uint64_t>(ts.tv_nsec / 1000000);
#endif
}
}  // namespace

std::size_t V6Edge::Reassemble(std::uint8_t* f, std::size_t len, std::size_t off,
                               std::size_t cap) {
  if (off + 8 > len) {
    n_frag_bad_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  const std::uint8_t nh = f[off];
  const unsigned word = (static_cast<unsigned>(f[off + 2]) << 8) | f[off + 3];
  const std::size_t foff = static_cast<std::size_t>(word >> 3) * 8u;
  const bool more = (word & 1u) != 0;
  std::uint32_t id = 0;
  std::memcpy(&id, f + off + 4, 4);
  const std::uint8_t* pay = f + off + 8;
  const std::size_t n = len - off - 8;
  if (n == 0 || (more && (n % 8) != 0) || foff + n > 65535 - 40) {
    n_frag_bad_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  const std::uint64_t now = MonoMs();
  std::lock_guard<std::mutex> lock(mu_);
  // 先清超时。
  for (std::size_t i = 0; i < frags_.size();) {
    if (now - frags_[i].born_ms > kFragTimeoutMs) {
      frag_bytes_ -= frags_[i].data.size();
      frags_.erase(frags_.begin() + static_cast<std::ptrdiff_t>(i));
      n_frag_bad_.fetch_add(1, std::memory_order_relaxed);
    } else {
      ++i;
    }
  }
  std::size_t k = 0;
  for (; k < frags_.size(); ++k) {
    if (frags_[k].id == id && std::memcmp(frags_[k].src, f + 8, 16) == 0 &&
        std::memcmp(frags_[k].dst, f + 24, 16) == 0) {
      break;
    }
  }
  if (k == frags_.size()) {
    if (frags_.size() >= kFragMaxEntries) {
      n_frag_bad_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }
    Frag fr;
    std::memcpy(fr.src, f + 8, 16);
    std::memcpy(fr.dst, f + 24, 16);
    fr.id = id;
    fr.nh = 0;
    fr.hop = 0;
    fr.total = 0;
    fr.have = 0;
    fr.born_ms = now;
    frags_.push_back(fr);
  }
  Frag& fr = frags_[k];
  bool bad = false;
  for (std::size_t i = 0; i < fr.spans.size() && !bad; ++i) {
    const std::size_t a = fr.spans[i].first;
    const std::size_t b = a + fr.spans[i].second;
    bad = foff < b && a < foff + n;  // 重叠（RFC 5722：整组丢）
  }
  if (!more) {
    bad = bad || (fr.total != 0 && fr.total != foff + n) || fr.data.size() > foff + n;
  }
  bad = bad || (fr.total != 0 && foff + n > fr.total);
  const std::size_t grow = foff + n > fr.data.size() ? foff + n - fr.data.size() : 0;
  bad = bad || frag_bytes_ + grow > kFragMaxBytes || 40 + foff + n > cap;
  if (bad) {
    frag_bytes_ -= fr.data.size();
    frags_.erase(frags_.begin() + static_cast<std::ptrdiff_t>(k));
    n_frag_bad_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  if (grow > 0) {
    fr.data.resize(foff + n);
    frag_bytes_ += grow;
  }
  std::memcpy(&fr.data[foff], pay, n);
  fr.spans.push_back(std::make_pair(foff, n));
  fr.have += n;
  if (foff == 0) {
    fr.nh = nh;
    fr.hop = f[7];
  }
  if (!more) {
    fr.total = foff + n;
  }
  bool has_first = false;
  for (std::size_t i = 0; i < fr.spans.size(); ++i) {
    if (fr.spans[i].first == 0) {
      has_first = true;
      break;
    }
  }
  if (fr.total == 0 || fr.have != fr.total || !has_first) {
    return 0;
  }
  // 齐了：写回成一个不带分片头的 v6 包。
  std::uint8_t s6[16];
  std::uint8_t d6[16];
  std::memcpy(s6, fr.src, 16);
  std::memcpy(d6, fr.dst, 16);
  const std::size_t total = fr.total;
  V6Header(f, total, fr.nh, fr.hop, s6, d6);
  std::memcpy(f + 40, &fr.data[0], total);
  frag_bytes_ -= fr.data.size();
  frags_.erase(frags_.begin() + static_cast<std::ptrdiff_t>(k));
  n_frag_ok_.fetch_add(1, std::memory_order_relaxed);
  return 40 + total;
}

std::size_t V6Edge::Icmp6In(std::uint8_t* f, std::size_t len, std::size_t off) {
  if (len - off < 8) {
    n_unsup_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  const std::uint8_t type = f[off];
  if (type != 128) {
    if ((type >= 130 && type <= 137) || type == 143) {
      n_nd_.fetch_add(1, std::memory_order_relaxed);
    } else {
      n_unsup_.fetch_add(1, std::memory_order_relaxed);
    }
    return 0;
  }
  const bool mine = std::memcmp(f + 24, tun6_, 16) == 0 ||
                    std::memcmp(f + 24, table_->FakeIp6Net(), 12) == 0;
  if (!mine || device_ == nullptr) {
    n_unsup_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  const std::size_t n = len - off;
  if (off != 40) {
    std::memmove(f + 40, f + off, n);
  }
  std::uint8_t s6[16];
  std::uint8_t d6[16];
  std::memcpy(s6, f + 24, 16);
  std::memcpy(d6, f + 8, 16);
  V6Header(f, n, 58, 64, s6, d6);
  f[40] = 129;
  L4Csum6(f + 40, n, 58, s6, d6);
  device_->WriteRaw(f, 40 + n);
  n_echo_.fetch_add(1, std::memory_order_relaxed);
  return 0;
}

bool V6Edge::Egress(const std::uint8_t* ip, std::size_t len, std::vector<std::uint8_t>* out) {
  if (len < 20 || (ip[0] >> 4) != 4) {
    return false;
  }
  std::uint32_t d4 = 0;
  std::memcpy(&d4, ip + 16, 4);
  if (!IsInternal(d4)) {
    return false;
  }
  out->clear();
  const std::uint32_t idx = ntohl(d4) - kPoolNet;
  std::uint8_t c6[16];
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (idx == 0 || idx > clients_.size()) {
      n_nomap_.fetch_add(1, std::memory_order_relaxed);
      return true;
    }
    std::memcpy(c6, clients_[idx - 1].addr.a, 16);
  }
  const std::size_t ihl = static_cast<std::size_t>(ip[0] & 0x0f) * 4;
  std::size_t tot = (static_cast<std::size_t>(ip[2]) << 8) | ip[3];
  if (tot == 0 || tot > len) {
    tot = len;
  }
  if (ihl < 20 || tot < ihl + 8) {
    return true;
  }
  const std::uint8_t proto = ip[9];
  if (proto == 1) {
    if (!IcmpOut(ip, tot, c6, out)) {
      out->clear();
    }
    return true;
  }
  if (proto != 6 && proto != 17) {
    n_unsup_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  std::uint32_t s4 = 0;
  std::memcpy(&s4, ip + 12, 4);
  std::uint8_t s6[16];
  DstOf(s4, s6);
  const std::size_t l4len = tot - ihl;
  if (proto == 6 && l4len < 20) {
    n_unsup_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  out->resize(40 + l4len);
  std::uint8_t* o = &(*out)[0];
  V6Header(o, l4len, proto, ip[8], s6, c6);
  std::memcpy(o + 40, ip + ihl, l4len);
  if (proto == 6) {
    ClampMss(o + 40, l4len, static_cast<unsigned>(mtu_ - 60));
  }
  L4Csum6(o + 40, l4len, proto, o + 8, o + 24);
  n_out_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

bool V6Edge::IcmpOut(const std::uint8_t* ip, std::size_t len, const std::uint8_t* c6,
                     std::vector<std::uint8_t>* out) {
  const std::size_t ihl = static_cast<std::size_t>(ip[0] & 0x0f) * 4;
  const std::uint8_t* ic = ip + ihl;
  const std::size_t n = len - ihl;
  std::uint32_t s4 = 0;
  std::memcpy(&s4, ip + 12, 4);
  std::uint8_t s6[16];
  if (ic[0] == 0) {
    DstOf(s4, s6);
    out->resize(40 + n);
    std::uint8_t* o = &(*out)[0];
    V6Header(o, n, 58, ip[8], s6, c6);
    std::memcpy(o + 40, ic, n);
    o[40] = 129;
    L4Csum6(o + 40, n, 58, s6, c6);
    n_out_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  if (ic[0] != 3 && ic[0] != 11) {
    return false;
  }
  const std::uint8_t* in = ic + 8;
  const std::size_t in_n = n - 8;
  if (in_n < 20 || (in[0] >> 4) != 4) {
    return false;
  }
  const std::size_t iihl = static_cast<std::size_t>(in[0] & 0x0f) * 4;
  if (iihl < 20 || iihl > in_n) {
    return false;
  }
  if (table_->IsFakeIp(s4)) {
    DstOf(s4, s6);
  } else {
    std::memcpy(s6, tun6_, 16);
  }
  std::uint32_t id4 = 0;
  std::memcpy(&id4, in + 16, 4);
  std::uint8_t id6[16];
  DstOf(id4, id6);
  std::size_t body = in_n - iihl;
  const std::size_t room = 1280 - 40 - 8 - 40;
  if (body > room) {
    body = room;
  }
  std::uint8_t t = 1;
  std::uint8_t code = 0;
  std::uint32_t mtu = 0;
  if (ic[0] == 11) {
    t = 3;
    code = ic[1] <= 1 ? ic[1] : 0;
  } else if (ic[1] == 4) {
    t = 2;
    mtu = ((static_cast<std::uint32_t>(ic[6]) << 8) | ic[7]) + 20;
    if (mtu < 1280) {
      mtu = 1280;
    }
  } else if (ic[1] == 3) {
    code = 4;
  } else if (ic[1] == 9 || ic[1] == 10 || ic[1] == 13) {
    code = 1;
  }
  const std::size_t inner_plen =
      ((static_cast<std::size_t>(in[2]) << 8) | in[3]) > iihl
          ? ((static_cast<std::size_t>(in[2]) << 8) | in[3]) - iihl
          : body;
  const std::size_t icn = 8 + 40 + body;
  out->assign(40 + icn, 0);
  std::uint8_t* o = &(*out)[0];
  V6Header(o, icn, 58, 64, s6, c6);
  std::uint8_t* e = o + 40;
  e[0] = t;
  e[1] = code;
  e[4] = static_cast<std::uint8_t>(mtu >> 24);
  e[5] = static_cast<std::uint8_t>(mtu >> 16);
  e[6] = static_cast<std::uint8_t>(mtu >> 8);
  e[7] = static_cast<std::uint8_t>(mtu);
  V6Header(e + 8, inner_plen, in[9] == 1 ? 58 : in[9], in[8], c6, id6);
  std::memcpy(e + 48, in + iihl, body);
  L4Csum6(e, icn, 58, s6, c6);
  n_out_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

std::string V6Edge::ClientText(std::uint32_t be_addr) const {
  if (!IsInternal(be_addr)) {
    return std::string();
  }
  const std::uint32_t idx = ntohl(be_addr) - kPoolNet;
  std::lock_guard<std::mutex> lock(mu_);
  if (idx == 0 || idx > clients_.size()) {
    return std::string();
  }
  return net::V6Text(clients_[idx - 1].addr.a);
}

V6Edge::Stats V6Edge::Snapshot() const {
  Stats s;
  s.in = n_in_.load(std::memory_order_relaxed);
  s.out = n_out_.load(std::memory_order_relaxed);
  s.frag_drop = n_frag_bad_.load(std::memory_order_relaxed);
  s.frag_in = n_frag_.load(std::memory_order_relaxed);
  s.frag_ok = n_frag_ok_.load(std::memory_order_relaxed);
  s.ext_skip = n_ext_.load(std::memory_order_relaxed);
  s.nd_drop = n_nd_.load(std::memory_order_relaxed);
  s.echo = n_echo_.load(std::memory_order_relaxed);
  s.unsupported = n_unsup_.load(std::memory_order_relaxed);
  s.no_map = n_nomap_.load(std::memory_order_relaxed);
  std::lock_guard<std::mutex> lock(mu_);
  s.clients = clients_.size();
  s.literals = literals_.size();
  s.frag_pending = frags_.size();
  return s;
}

#if !defined(PCLI_GEMINI_MIXED)
V6EdgeGuard::V6EdgeGuard(tun::Device* device, route::Table* table)
    : device_(device), edge_(nullptr) {
  if (table == nullptr || device == nullptr) {
    return;
  }
  if (!table->Ipv6Path()) {
    if (table->DnsIpv6()) {
      PCLI_LOG_WARN << "dns.ipv6=true but IPv6 path off (needs dns.fake_ip and a non-system "
                       "stack); v6 packets on TUN are dropped";
    }
    return;
  }
  edge_ = new V6Edge();
  if (!edge_->Open(device, table)) {
    PCLI_LOG_WARN << "ipv6 edge open failed (inbound.inet6_address?)";
    delete edge_;
    edge_ = nullptr;
  }
}

V6EdgeGuard::~V6EdgeGuard() {
  if (edge_ != nullptr) {
    edge_->Close();
    delete edge_;
  }
}

#endif

}  // namespace stack
}  // namespace pcli
