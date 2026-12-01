#include "pcli/stack/fake_ip_direct.hpp"

#include "pcli/stack/v6_edge.hpp"

#include "pcli/net/socket.hpp"

namespace pcli {
namespace stack {

DirectFix::DirectFix() : kind(kDirectDial), be(0) {}

bool DirectFakeRange(std::uint32_t be_addr) {
  return (ntohl(be_addr) & 0xfffe0000u) == 0xc6120000u;
}

bool DirectMustNotDial(const route::Table* table, std::uint32_t be_addr) {
  if (be_addr == 0) {
    return false;
  }
  if (DirectFakeRange(be_addr)) {
    return true;
  }
  return table != 0 && table->IsFakeIp(be_addr);
}

bool DirectV6Slot(std::uint32_t be_addr) {
  std::uint8_t a6[16];
  return V6Edge::RealV6(be_addr, a6);
}

std::uint32_t PickRealA(const route::Table* table, const std::vector<std::uint32_t>& addrs) {
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    if (addrs[i] == 0) {
      continue;
    }
    if (DirectMustNotDial(table, addrs[i])) {
      continue;
    }
    const std::uint32_t host = ntohl(addrs[i]);
    if ((host >> 24) == 0 || (host >> 24) >= 224u) {
      continue;
    }
    return addrs[i];
  }
  return 0;
}

DirectFix PlanDirectDial(route::Table* table, std::uint32_t dest_be, const std::string& host) {
  DirectFix out;
  std::uint8_t a6[16];
  if (V6Edge::RealV6(dest_be, a6)) {
    out.kind = kDirectDial;
    out.be = dest_be;
    out.host = host;
    return out;
  }
  if (!DirectMustNotDial(table, dest_be)) {
    out.kind = kDirectDial;
    out.be = dest_be;
    out.host = host;
    return out;
  }
  std::string name = host;
  if (name.empty() && table != 0) {
    table->FindFakeDomain(dest_be, &name);
  }
  if (name.empty() || name.find(':') != std::string::npos) {
    out.kind = kDirectReject;
    return out;
  }
  out.host = name;
  const std::uint32_t cached = table != 0 ? table->LookupHostIp(name) : 0;
  if (cached != 0 && !DirectMustNotDial(table, cached)) {
    out.kind = kDirectDial;
    out.be = cached;
    return out;
  }
  out.kind = kDirectResolve;
  return out;
}

}  // namespace stack
}  // namespace pcli
