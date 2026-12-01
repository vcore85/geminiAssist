#include "pcli/net/quic.hpp"
#include "pcli/net/hop.hpp"
#include "pcli/net/quic_pool.hpp"

#include <ngtcp2/ngtcp2.h>

#include <cstring>
#include <iostream>

namespace pcli {
namespace quic {
namespace {
struct CheckPeer : PeerCfg {
  PeerCfg* Clone() const override { return new CheckPeer(*this); }
  bool SameProto(const PeerCfg&) const override { return true; }
};
}


bool SelfCheck() {
  const ngtcp2_info* info = ngtcp2_version(0);
  if (info == 0 || info->version_str == 0 ||
      std::strcmp(info->version_str, "1.25.0") != 0 ||
      info->version_num != NGTCP2_VERSION_NUM) {
    std::cerr << "quic self-check failed\n";
    return false;
  }
  std::vector<std::uint16_t> ports;
  const std::uint8_t ip6a[16] = {0};
  const std::uint8_t ip6b[16] = {1};
  int seconds = 0;
  if (!net::ParseHopPorts("443,20000-20049", &ports) || ports.size() != 51 ||
      ports.front() != 443 || ports.back() != 20049 ||
      !net::HopSourceAllowed(ports, 443) || !net::HopSourceAllowed(ports, 20049) ||
      !net::HopSource4Allowed(1, 1, 443, ports) ||
      net::HopSource4Allowed(1, 2, 443, ports) ||
      net::HopSource4Allowed(1, 1, 444, ports) ||
      !net::HopSource6Allowed(ip6a, ip6a, 0, 0, 443, ports) ||
      net::HopSource6Allowed(ip6a, ip6b, 0, 0, 443, ports) ||
      net::HopSource6Allowed(ip6a, ip6a, 1, 2, 443, ports) ||
      net::HopMpqCompatible(ports, true) || !net::HopMpqCompatible(ports, false) ||
      !net::HopMpqCompatible(std::vector<std::uint16_t>(), true) ||
      net::HopRelayEgressAllowed(true, "eth0") ||
      !net::HopRelayEgressAllowed(true, "") || !net::HopRelayEgressAllowed(false, "eth0") ||
      net::HopSourceAllowed(ports, 19999) || net::ParseHopPorts("1,,2", &ports) ||
      net::ParseHopPorts("0", &ports) || net::ParseHopPorts("1-65535", &ports) ||
      net::ParseHopPorts("2-1", &ports) || net::ParseHopPorts("1,", &ports) ||
      !net::ParseHopPorts("20000-50000", &ports) || ports.size() != 30001 ||
      ports.front() != 20000 || ports.back() != 50000 ||
      !net::HopSourceAllowed(ports, 20000) || !net::HopSourceAllowed(ports, 50000) ||
      net::HopSourceAllowed(ports, 19999) || net::HopSourceAllowed(ports, 50001) ||
      !net::ParseHopSeconds("30", &seconds) || seconds != 30 ||
      net::ParseHopSeconds("0", &seconds) || net::ParseHopSeconds("1.5", &seconds) ||
      !net::HopDue(100, 0) || net::HopDue(99, 100) || !net::HopDue(100, 100) ||
      net::HopIndex(3, 3, 2) != 2 || net::HopIndex(3, 1, 1) != 2 ||
      net::HopIndex(1, 0, 7) != 0) {
    std::cerr << "quic hop self-check failed\n";
    return false;
  }
  CheckPeer p;
  p.port = 443;
  if (PortOf(p, 0) != 443 || PortOf(p, 3) != 443) return false;
  p.ports.push_back(1234);
  p.ports.push_back(5678);
  p.hop_ports = ports;
  if (PortOf(p, 0) != 1234 || PortOf(p, 1) != 5678 || PortOf(p, 2) != 1234)
    return false;
  CheckPeer other = p;
  if (!SameOutbound(p, other)) return false;
  other.hop_s = 1;
  if (SameOutbound(p, other) || SameNode(p, other)) return false;
  return true;
}

}  // namespace quic
}  // namespace pcli
