#include "pcli/stack/udp_nat.hpp"

#include "pcli/stack/conn_track.hpp"

#include "pcli/net/ip6.hpp"
#include "pcli/net/socket.hpp"

#include <cstring>

#include <cerrno>

namespace pcli {
namespace stack {
namespace {

const std::size_t kMaxPayload = 1472;
const std::size_t kSeenCap = 256;

std::uint16_t Csum(const std::uint8_t* data, std::size_t length, std::uint32_t extra) {
  std::uint32_t sum = extra;
  std::size_t i = 0;
  for (; i + 1 < length; i += 2) {
    sum += static_cast<std::uint32_t>(data[i]) << 8;
    sum += data[i + 1];
  }
  if (i < length) {
    sum += static_cast<std::uint32_t>(data[i]) << 8;
  }
  while (sum >> 16) {
    sum = (sum & 0xFFFFu) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum);
}

void WriteU16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v);
}

bool CheckKeys() {
  UdpTuple a;
  a.src = 0x0100000a;
  a.dst = 0x01010101;
  a.sport = 40000;
  a.dport = 53;
  UdpTuple b = a;
  b.dport = 853;
  UdpTuple c = a;
  c.dst = 0x08080808;
  const UdpNatKey e1 = UdpNatKeyOf(kUdpNatEndpoint, a);
  const UdpNatKey e2 = UdpNatKeyOf(kUdpNatEndpoint, b);
  const UdpNatKey e3 = UdpNatKeyOf(kUdpNatEndpoint, c);
  if (e1.dst != 0 || e1.dport != 0 || e1.src != a.src || e1.sport != a.sport) {
    return false;
  }
  if (e1 < e2 || e2 < e1 || e1 < e3 || e3 < e1) {
    return false;
  }
  const UdpNatKey d1 = UdpNatKeyOf(kUdpNatAddress, a);
  const UdpNatKey d2 = UdpNatKeyOf(kUdpNatAddress, b);
  const UdpNatKey d3 = UdpNatKeyOf(kUdpNatAddress, c);
  if (d1.dport != 0 || d1.dst != a.dst || d1 < d2 || d2 < d1 || !(d1 < d3 || d3 < d1)) {
    return false;
  }
  const UdpNatKey f1 = UdpNatKeyOf(kUdpNatAddrPort, a);
  const UdpNatKey f2 = UdpNatKeyOf(kUdpNatAddrPort, b);
  if (f1.dport != 53 || f1.dst != a.dst || !(f1 < f2 || f2 < f1)) {
    return false;
  }
  UdpTuple other = a;
  other.sport = 40001;
  const UdpNatKey e4 = UdpNatKeyOf(kUdpNatEndpoint, other);
  return e1 < e4 || e4 < e1;
}

bool CheckFilter() {
  UdpSeen seen;
  UdpPeer dns;
  dns.addr = 0x01010101;
  dns.port = 53;
  dns.domain = "dns.google";
  if (!seen.Note(dns) || seen.Note(dns) || seen.Size() != 1) {
    return false;
  }
  UdpPeer other;
  other.addr = 0x08080808;
  other.port = 53;
  UdpPeer same_ip;
  same_ip.addr = dns.addr;
  same_ip.port = 853;
  UdpPeer by_name;
  by_name.port = 53;
  by_name.domain = "dns.google";
  UdpPeer bad_name;
  bad_name.port = 53;
  bad_name.domain = "other";
  if (!seen.Allow(kUdpNatEndpoint, other) || !seen.Allow(kUdpNatAddress, same_ip) ||
      seen.Allow(kUdpNatAddress, other) || !seen.Allow(kUdpNatAddrPort, dns) ||
      seen.Allow(kUdpNatAddrPort, same_ip)) {
    return false;
  }
  if (!seen.Allow(kUdpNatAddress, by_name) || !seen.Allow(kUdpNatAddrPort, by_name) ||
      seen.Allow(kUdpNatAddress, bad_name) || seen.IpFor(by_name) != dns.addr) {
    return false;
  }
  for (int i = 0; i < 300; ++i) {
    UdpPeer p;
    p.addr = 0x0a000001;
    p.port = static_cast<std::uint16_t>(i + 1);
    seen.Note(p);
  }
  if (seen.Size() != kSeenCap) {
    return false;
  }
  UdpPeer first;
  first.addr = 0x0a000001;
  first.port = 1;
  UdpPeer last;
  last.addr = 0x0a000001;
  last.port = 300;
  return !seen.Allow(kUdpNatAddrPort, first) && seen.Allow(kUdpNatAddrPort, last);
}

bool CheckAddr() {
  const std::uint8_t ip[7] = {0x01, 1, 2, 3, 4, 0x00, 53};
  UdpAddrIn in;
  in.p = ip;
  in.n = 7;
  in.domain_code = 3;
  UdpPeer peer;
  if (ParseUdpAddr(in, &peer) != 7 || peer.port != 53) {
    return false;
  }
  std::uint32_t expect = 0;
  std::memcpy(&expect, ip + 1, 4);
  if (peer.addr != expect || !peer.domain.empty()) {
    return false;
  }
  in.n = 6;
  if (ParseUdpAddr(in, &peer) != 0) {
    return false;
  }
  in.n = 7;
  in.domain_code = 2;
  if (ParseUdpAddr(in, &peer) != 7) {
    return false;
  }
  const std::uint8_t name[6] = {0x03, 2, 'a', 'b', 0x01, 0xbb};
  in.p = name;
  in.n = 6;
  in.domain_code = 3;
  if (ParseUdpAddr(in, &peer) != 6 || peer.addr != 0 || peer.domain != "ab" || peer.port != 443) {
    return false;
  }
  in.domain_code = 2;
  return ParseUdpAddr(in, &peer) < 0;
}

bool CheckPacket() {
  const std::uint8_t body[4] = {1, 2, 3, 4};
  UdpPath path;
  path.lan = 0x0a000001;
  path.peer = 0x01010101;
  path.lan_port = 40000;
  path.peer_port = 53;
  path.data = body;
  path.n = 4;
  std::uint8_t pkt[64];
  const std::size_t n = FillUdp4(pkt, sizeof(pkt), path);
  if (n != 32 || pkt[0] != 0x45 || pkt[9] != 17) {
    return false;
  }
  if (std::memcmp(pkt + 12, &path.peer, 4) != 0 || std::memcmp(pkt + 16, &path.lan, 4) != 0) {
    return false;
  }
  if (pkt[20] != 0 || pkt[21] != 53 || pkt[22] != 0x9c || pkt[23] != 0x40) {
    return false;
  }
  if (Csum(pkt, 20, 0) != 0) {
    return false;
  }
  std::uint32_t pseudo = 0;
  for (int i = 0; i < 8; i += 2) {
    pseudo += static_cast<std::uint32_t>(pkt[12 + i]) << 8;
    pseudo += pkt[13 + i];
  }
  pseudo += 17u;
  pseudo += 12u;
  if (Csum(pkt + 20, 12, pseudo) != 0) {
    return false;
  }
  path.n = 1473;
  return FillUdp4(pkt, sizeof(pkt), path) == 0;
}

}  // namespace

UdpNatMode UdpNatOf(const std::string& name) {
  if (name == "address_dependent") {
    return kUdpNatAddress;
  }
  if (name == "address_and_port_dependent") {
    return kUdpNatAddrPort;
  }
  return kUdpNatEndpoint;
}

UdpNatMode UdpMapMode(const route::Table* table) {
  if (table == 0) {
    return kUdpNatAddrPort;
  }
  return UdpNatOf(table->UdpMapping());
}

UdpNatMode UdpFiltMode(const route::Table* table) {
  if (table == 0) {
    return kUdpNatAddrPort;
  }
  return UdpNatOf(table->UdpFiltering());
}

bool UdpNatKey::operator<(const UdpNatKey& o) const {
  if (src != o.src) {
    return src < o.src;
  }
  if (dst != o.dst) {
    return dst < o.dst;
  }
  if (sport != o.sport) {
    return sport < o.sport;
  }
  return dport < o.dport;
}

UdpNatKey UdpNatKeyOf(UdpNatMode mode, const UdpTuple& tup) {
  UdpNatKey key;
  key.src = tup.src;
  key.sport = tup.sport;
  if (mode == kUdpNatAddress || mode == kUdpNatAddrPort) {
    key.dst = tup.dst;
  }
  if (mode == kUdpNatAddrPort) {
    key.dport = tup.dport;
  }
  return key;
}

UdpSeen::UdpSeen() {}

bool UdpSeen::Note(const UdpPeer& peer) {
  for (std::size_t i = 0; i < items_.size(); ++i) {
    Item& item = items_[i];
    if (item.addr == peer.addr && item.port == peer.port) {
      if (item.domain.empty() && !peer.domain.empty()) {
        item.domain = peer.domain;
      }
      return false;
    }
  }
  if (items_.size() >= kSeenCap) {
    items_.erase(items_.begin());
  }
  Item item;
  item.addr = peer.addr;
  item.port = peer.port;
  item.domain = peer.domain;
  items_.push_back(item);
  return true;
}

bool UdpSeen::Allow(UdpNatMode filter, const UdpPeer& peer) const {
  if (filter == kUdpNatEndpoint) {
    return true;
  }
  for (std::size_t i = 0; i < items_.size(); ++i) {
    const bool ip = peer.addr != 0 && items_[i].addr == peer.addr;
    const bool name =
        peer.addr == 0 && !peer.domain.empty() && items_[i].domain == peer.domain;
    if (!ip && !name) {
      continue;
    }
    if (filter == kUdpNatAddress || items_[i].port == peer.port) {
      return true;
    }
  }
  return false;
}

std::uint32_t UdpSeen::IpFor(const UdpPeer& peer) const {
  std::uint32_t loose = 0;
  if (peer.domain.empty()) {
    return 0;
  }
  for (std::size_t i = 0; i < items_.size(); ++i) {
    if (items_[i].domain != peer.domain || items_[i].addr == 0) {
      continue;
    }
    if (items_[i].port == peer.port) {
      return items_[i].addr;
    }
    if (loose == 0) {
      loose = items_[i].addr;
    }
  }
  return loose;
}

std::size_t UdpSeen::Size() const { return items_.size(); }

namespace {

std::size_t FillUdp4Impl(std::uint8_t* pkt, std::size_t cap, const UdpPath& path,
                         bool partial_csum) {
  if (pkt == 0 || path.n > kMaxPayload || (path.n > 0 && path.data == 0)) {
    return 0;
  }
  const std::size_t udp_len = 8 + path.n;
  const std::size_t total = 20 + udp_len;
  if (cap < total) {
    return 0;
  }
  std::memset(pkt, 0, 28);
  pkt[0] = 0x45;
  pkt[8] = 64;
  pkt[9] = 17;
  WriteU16(pkt + 2, static_cast<std::uint16_t>(total));
  std::memcpy(pkt + 12, &path.peer, 4);
  std::memcpy(pkt + 16, &path.lan, 4);
  WriteU16(pkt + 10, Csum(pkt, 20, 0));
  std::uint8_t* udp = pkt + 20;
  WriteU16(udp + 0, path.peer_port);
  WriteU16(udp + 2, path.lan_port);
  WriteU16(udp + 4, static_cast<std::uint16_t>(udp_len));
  if (path.n > 0) {
    std::memcpy(udp + 8, path.data, path.n);
  }
  std::uint32_t pseudo = 0;
  for (int i = 0; i < 8; i += 2) {
    pseudo += static_cast<std::uint32_t>(pkt[12 + i]) << 8;
    pseudo += pkt[13 + i];
  }
  pseudo += 17u;
  pseudo += static_cast<std::uint32_t>(udp_len);
  if (partial_csum) {
    while (pseudo >> 16) {
      pseudo = (pseudo & 0xffffu) + (pseudo >> 16);
    }
    WriteU16(udp + 6, static_cast<std::uint16_t>(pseudo));
    return total;
  }
  std::uint16_t sum = Csum(udp, udp_len, pseudo);
  if (sum == 0) {
    sum = 0xffffu;
  }
  WriteU16(udp + 6, sum);
  return total;
}

}  // namespace

std::size_t FillUdp4(std::uint8_t* pkt, std::size_t cap, const UdpPath& path) {
  return FillUdp4Impl(pkt, cap, path, false);
}

bool WriteUdp4(tun::Device* device, const UdpPath& path) {
  if (device == 0) {
    return false;
  }
#if defined(PCLI_GEMINI_MIXED)
  const bool offload = false;  // private datagram pair, no kernel TUN offload
#else
  const bool offload = device->Offload() && !device->HasHook();
#endif
  std::uint8_t pkt[1500];
  const std::size_t total = FillUdp4Impl(pkt, sizeof(pkt), path, offload);
  if (total == 0) {
    return false;
  }
#if defined(_WIN32) || defined(PCLI_GEMINI_MIXED)
  // Don't block the Mixed poll loop on its own reply queue; drop if full.
  const Result<std::size_t> n = device->Write(pkt, total);
  if (!n.Ok()) {
    return false;
  }
  TrackUdpDown(path.lan, path.lan_port, path.peer, path.peer_port, path.n);
  return true;
#else
  for (int attempt = 0; attempt < 20; ++attempt) {
    Result<std::size_t> n = offload ? device->WriteUdpOffload(pkt, total)
                                    : device->Write(pkt, total);
    if (n.Ok()) {
      TrackUdpDown(path.lan, path.lan_port, path.peer, path.peer_port, path.n);
      return true;
    }
    const int err = n.Error().value();
    if (err != EAGAIN && err != EWOULDBLOCK) {
      return false;
    }
    pollfd waitp;
    waitp.fd = device->NativeFd();
    waitp.events = POLLOUT;
    waitp.revents = 0;
    ::poll(&waitp, 1, 20);
  }
  return false;
#endif
}

int ParseUdpAddr(const UdpAddrIn& in, UdpPeer* peer) {
  if (peer == 0 || in.p == 0 || in.n < 1) {
    return 0;
  }
  peer->addr = 0;
  peer->port = 0;
  peer->domain.clear();
  if (in.p[0] == 0x01) {
    if (in.n < 7) {
      return 0;
    }
    std::memcpy(&peer->addr, in.p + 1, 4);
    peer->port = static_cast<std::uint16_t>((in.p[5] << 8) | in.p[6]);
    return 7;
  }
  if (in.p[0] == 0x04) {
    if (in.n < 19) {
      return 0;
    }
    peer->domain = net::V6Text(in.p + 1);
    peer->port = static_cast<std::uint16_t>((in.p[17] << 8) | in.p[18]);
    return peer->domain.empty() ? -1 : 19;
  }
  if (in.p[0] != static_cast<std::uint8_t>(in.domain_code) || in.n < 2) {
    return in.p[0] == static_cast<std::uint8_t>(in.domain_code) ? 0 : -1;
  }
  const std::size_t len = in.p[1];
  if (in.n < 2 + len + 2) {
    return 0;
  }
  peer->domain.assign(reinterpret_cast<const char*>(in.p + 2), len);
  const std::size_t port_at = 2 + len;
  peer->port = static_cast<std::uint16_t>((in.p[port_at] << 8) | in.p[port_at + 1]);
  return static_cast<int>(2 + len + 2);
}

bool UdpNatSelfCheck() {
  if (UdpNatOf("endpoint_independent") != kUdpNatEndpoint ||
      UdpNatOf("address_dependent") != kUdpNatAddress ||
      UdpNatOf("address_and_port_dependent") != kUdpNatAddrPort ||
      UdpNatOf("nope") != kUdpNatEndpoint) {
    return false;
  }
  if (UdpMapMode(0) != kUdpNatAddrPort || UdpFiltMode(0) != kUdpNatAddrPort) {
    return false;
  }
  return CheckKeys() && CheckFilter() && CheckAddr() && CheckPacket();
}

}  // namespace stack
}  // namespace pcli
