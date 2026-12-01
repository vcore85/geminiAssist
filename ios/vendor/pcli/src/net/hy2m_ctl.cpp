#include "pcli/net/hy2m.hpp"

#include <cstring>

namespace pcli {
namespace hy2m {

const char kAlpn[] = "pcli-hy2m/1";
const char kAlpnH3[] = "h3";

namespace {
std::uint64_t g_watch_us = 0;
std::uint64_t g_dead_us = 0;
std::uint64_t g_overload_bytes = 0;
std::uint64_t g_hop_us = 0;
std::uint64_t g_hop_grace_us = 0;
bool g_ignore_rx_rate_test = false;
}

void SetSched(std::uint64_t watch_us, std::uint64_t dead_us, std::uint64_t overload_bytes) {
  g_watch_us = watch_us;
  g_dead_us = dead_us;
  g_overload_bytes = overload_bytes;
}

std::uint64_t WatchUs() { return g_watch_us != 0 ? g_watch_us : kWatchUs; }
std::uint64_t DeadUs() { return g_dead_us != 0 ? g_dead_us : kFwdDeadUs; }
std::uint64_t OverloadBytes() { return g_overload_bytes != 0 ? g_overload_bytes : kOverloadBytes; }
std::uint64_t KeepUs() {
  const std::uint64_t k = DeadUs() / 3;
  return k >= 1000 ? k : 1000;
}

void SetHop(std::uint64_t hop_us, std::uint64_t grace_us) {
  g_hop_us = hop_us;
  g_hop_grace_us = grace_us;
}

std::uint64_t HopUs() { return g_hop_us != 0 ? g_hop_us : kHopUs; }
std::uint64_t HopGraceUs() { return g_hop_grace_us != 0 ? g_hop_grace_us : kHopGraceUs; }

bool PutCtl(std::uint8_t type, const std::string& body, std::string* out) {
  if (out == 0 || body.size() > kCtlMax) {
    return false;
  }
  out->push_back(static_cast<char>(type));
  out->push_back(static_cast<char>((body.size() >> 8) & 0xff));
  out->push_back(static_cast<char>(body.size() & 0xff));
  out->append(body);
  return true;
}

int TakeCtl(std::string* buf, CtlMsg* out) {
  if (buf == 0 || out == 0) {
    return -1;
  }
  if (buf->size() < 3) {
    return 0;
  }
  const std::size_t len = (static_cast<std::size_t>(static_cast<std::uint8_t>((*buf)[1])) << 8) |
                          static_cast<std::uint8_t>((*buf)[2]);
  if (len > kCtlMax) {
    return -1;
  }
  if (buf->size() < 3 + len) {
    return 0;
  }
  out->type = static_cast<std::uint8_t>((*buf)[0]);
  out->body = buf->substr(3, len);
  buf->erase(0, 3 + len);
  return 1;
}

bool SameToken(const std::string& a, const std::string& b) {
  unsigned char diff = static_cast<unsigned char>(a.size() != b.size());
  const std::size_t n = a.size() < b.size() ? a.size() : b.size();
  for (std::size_t i = 0; i < n; ++i) {
    diff = static_cast<unsigned char>(diff | (static_cast<unsigned char>(a[i]) ^
                                              static_cast<unsigned char>(b[i])));
  }
  return diff == 0 && a.size() == b.size();
}

namespace {

void PutBe16(std::string* o, std::uint16_t v) {
  o->push_back(static_cast<char>((v >> 8) & 0xff));
  o->push_back(static_cast<char>(v & 0xff));
}

std::uint16_t GetBe16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

bool HopOk(const PathHop& h) {
  return (h.role == kRoleUp || h.role == kRoleDown) && h.ip_be != 0 && h.port != 0 &&
         h.nport >= 1 && h.nport <= kMaxNport &&
         static_cast<unsigned>(h.port) + h.nport - 1u <= 65535u;
}

}  // namespace

bool PutPathTable(const std::vector<PathHop>& hops, std::string* out) {
  if (out == 0 || hops.empty() || static_cast<int>(hops.size()) > kMaxPathHops) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<char>(hops.size()));
  for (std::size_t i = 0; i < hops.size(); ++i) {
    const PathHop& h = hops[i];
    if (!HopOk(h)) {
      out->clear();
      return false;
    }
    out->push_back(static_cast<char>(h.role));
    out->append(reinterpret_cast<const char*>(&h.ip_be), 4);
    PutBe16(out, h.port);
    out->push_back(static_cast<char>(h.nport));
    PutBe16(out, h.listen);
  }
  return true;
}

int TakePathTable(const std::string& body, std::vector<PathHop>* out) {
  if (out == 0 || body.empty()) {
    return -1;
  }
  const std::uint8_t* p = reinterpret_cast<const std::uint8_t*>(body.data());
  const std::size_t n = static_cast<std::uint8_t>(p[0]);
  // H21：每条 10 字节；仍接受旧 8 字节表（listen=0）以便单测过渡。
  const bool v2 = body.size() == 1 + n * 10;
  const bool v1 = body.size() == 1 + n * 8;
  if (n == 0 || n > static_cast<std::size_t>(kMaxPathHops) || (!v1 && !v2)) {
    return -1;
  }
  const std::size_t stride = v2 ? 10u : 8u;
  out->clear();
  for (std::size_t i = 0; i < n; ++i) {
    const std::uint8_t* q = p + 1 + i * stride;
    PathHop h;
    h.role = q[0];
    std::memcpy(&h.ip_be, q + 1, 4);
    h.port = GetBe16(q + 5);
    h.nport = q[7];
    h.listen = v2 ? GetBe16(q + 8) : 0;
    if (!HopOk(h)) {
      out->clear();
      return -1;
    }
    out->push_back(h);
  }
  return 1;
}

bool PutPathOk(std::uint32_t ip_be, std::uint16_t port, std::string* out) {
  if (out == 0 || ip_be == 0 || port == 0) {
    return false;
  }
  out->clear();
  out->append(reinterpret_cast<const char*>(&ip_be), 4);
  PutBe16(out, port);
  return true;
}

int TakePathOk(const std::string& body, std::uint32_t* ip_be, std::uint16_t* port) {
  if (body.size() != 6) {
    return -1;
  }
  const std::uint8_t* p = reinterpret_cast<const std::uint8_t*>(body.data());
  std::uint32_t ip = 0;
  std::memcpy(&ip, p, 4);
  const std::uint16_t po = GetBe16(p + 4);
  if (ip == 0 || po == 0) {
    return -1;
  }
  if (ip_be != 0) {
    *ip_be = ip;
  }
  if (port != 0) {
    *port = po;
  }
  return 1;
}

bool PutRxRate(std::uint64_t rx_bps, std::string* out) {
  if (out == 0) {
    return false;
  }
  out->clear();
  out->reserve(8);
  for (int shift = 56; shift >= 0; shift -= 8) {
    out->push_back(static_cast<char>((rx_bps >> shift) & 0xffu));
  }
  return true;
}

int TakeRxRate(const std::string& body, std::uint64_t* rx_bps) {
  if (body.size() != 8) {
    return -1;
  }
  const std::uint8_t* p = reinterpret_cast<const std::uint8_t*>(body.data());
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | p[i];
  }
  if (rx_bps != 0) {
    *rx_bps = v < kRxFloor ? kRxFloor : v;
  }
  return 1;
}

void SetIgnoreRxRateForTest(bool ignore) { g_ignore_rx_rate_test = ignore; }
bool IgnoreRxRateForTest() { return g_ignore_rx_rate_test; }

}  // namespace hy2m
}  // namespace pcli
