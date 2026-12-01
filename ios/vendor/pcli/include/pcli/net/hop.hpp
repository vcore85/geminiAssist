#pragma once

#include <algorithm>
#include <cstring>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace pcli {
namespace net {

// A bounded, sorted set makes source-port validation independent of list size.
// Official hy2 mport may be a wide range (e.g. 20000-50000 ≈ 30k). Cap below the
// full 1..65535 span so pathological full-space lists still fail check.
const std::size_t kMaxHopPorts = 32768;
inline bool ParseHopPorts(const std::string& text, std::vector<std::uint16_t>* out) {
  if (!out || text.empty()) return false;
  std::vector<std::uint16_t> ports;
  std::size_t i = 0;
  while (i < text.size()) {
    unsigned lo = 0, hi = 0;
    if (text[i] < '0' || text[i] > '9') return false;
    do {
      lo = lo * 10 + static_cast<unsigned>(text[i++] - '0');
      if (lo > 65535) return false;
    } while (i < text.size() && text[i] >= '0' && text[i] <= '9');
    hi = lo;
    if (i < text.size() && text[i] == '-') {
      ++i;
      if (i == text.size() || text[i] < '0' || text[i] > '9') return false;
      hi = 0;
      do {
        hi = hi * 10 + static_cast<unsigned>(text[i++] - '0');
        if (hi > 65535) return false;
      } while (i < text.size() && text[i] >= '0' && text[i] <= '9');
    }
    if (!lo || hi < lo || hi - lo + 1 > kMaxHopPorts - ports.size()) return false;
    for (unsigned p = lo; p <= hi; ++p) ports.push_back(static_cast<std::uint16_t>(p));
    if (i == text.size()) break;
    if (text[i++] != ',' || i == text.size()) return false;
  }
  std::sort(ports.begin(), ports.end());
  ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
  out->swap(ports);
  return true;
}

inline bool ParseHopSeconds(const std::string& text, int* out) {
  if (!out || text.empty()) return false;
  unsigned n = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') return false;
    const unsigned digit = static_cast<unsigned>(text[i] - '0');
    const unsigned max = static_cast<unsigned>(std::numeric_limits<int>::max());
    if (n > (max - digit) / 10) return false;
    n = n * 10 + digit;
  }
  if (!n) return false;
  *out = static_cast<int>(n);
  return true;
}

inline bool HopSourceAllowed(const std::vector<std::uint16_t>& ports, std::uint16_t port) {
  return std::binary_search(ports.begin(), ports.end(), port);
}

inline bool HopSource4Allowed(std::uint32_t expected, std::uint32_t source,
                              std::uint16_t port, const std::vector<std::uint16_t>& ports) {
  return expected == source && HopSourceAllowed(ports, port);
}

inline bool HopSource6Allowed(const void* expected, const void* source, std::uint32_t expected_scope,
                             std::uint32_t source_scope, std::uint16_t port,
                             const std::vector<std::uint16_t>& ports) {
  return expected_scope == source_scope && std::memcmp(expected, source, 16) == 0 &&
         HopSourceAllowed(ports, port);
}

inline bool HopMpqCompatible(const std::vector<std::uint16_t>& ports, bool mpq_enabled) {
  return ports.empty() || !mpq_enabled;
}

inline bool HopRelayEgressAllowed(bool relay, const std::string& egress) {
  return !relay || egress.empty();
}
inline bool HopDue(std::uint64_t now, std::uint64_t deadline) {
  return deadline == 0 || now >= deadline;
}



// Call with a CSPRNG value only when opening or when the monotonic deadline expires.
inline std::size_t HopIndex(std::size_t count, std::size_t previous, std::uint32_t random) {
  if (count <= 1) return 0;
  if (previous >= count) return random % count;
  const std::size_t n = random % (count - 1);
  return n >= previous ? n + 1 : n;
}

}  // namespace net
}  // namespace pcli
