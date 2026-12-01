#include "pcli/windows/tun_runtime.hpp"
#include "pcli/route/table.hpp"
#include <iostream>

namespace pcli {
namespace windows {
namespace {
bool Unsupported(const char* feature) {
  std::cerr << "Windows: " << feature << " is not available in this runtime; see PLAN W3/W4\n";
  return false;
}
}  // namespace

bool ConfigCapabilities(const route::Table& table, bool tun) {
  if (!tun && table.MixedListenPort() <= 0 && table.MixedExtras().empty()) {
    std::cerr << "Windows mixed needs inbound.mixed_listen or mixed_extra\n";
    return false;
  }
  if (table.Workers() != 1 || table.MultiQueue()) {
    return Unsupported("multiple workers/queues");
  }
  if ((tun && table.InboundStack() != "netstack") ||
      (!tun && table.InboundStack() != "mini_userspace")) {
    return Unsupported(tun ? "TUN requires inbound.stack=netstack" : "inbound.stack (TUN/system/netstack)");
  }
  if (!tun && table.SniffEnabled()) {
    return Unsupported("sniff (TUN routing path)");
  }
  if (table.DnsIpv6()) {
    return Unsupported("dns.ipv6=true (Windows IPv6 dataplane not validated)");
  }
  if (table.UnknownDomainMode() == route::kUnknownBothPreferChina ||
      table.UnknownDomainMode() == route::kUnknownBothPreferRemote) {
    return Unsupported("dual unknown-domain resolution");
  }
  if (!tun && (table.DnsListenPort() > 0 || table.FakeIpEnabled() || table.HasDnsRules())) {
    return Unsupported("DNS listener/rules or Fake-IP outside TUN");
  }
  if (table.FakeIpEnabled() && table.DnsListenPort() <= 0) {
    return Unsupported("Fake-IP without DNS listener");
  }
  if (!table.FakeIpEnabled() && table.DnsListenPort() > 0) {
    return Unsupported("DNS listener without Fake-IP");
  }
  if (table.DnsListenPort() > 0) {
    if (table.Mode() != route::kDnsForward) return Unsupported("system DNS upstream");
    for (const auto& server : table.DnsServers()) {
      if (server.addrs.empty()) return Unsupported("empty DNS upstream");
    }
  }
  const route::ApiConfig& api = table.Api();
  if (!table.DebugListen().empty() || !api.v2ray_listen.empty() || api.stats) {
    return Unsupported("debug or V2Ray management API");
  }
#if !defined(PCLI_HAS_CLASH_API)
  if (!api.clash_listen.empty() || !api.external_ui.empty() ||
      !api.external_ui_download_url.empty() || !api.geo_update_command.empty() ||
      !api.route_explain_command.empty()) return Unsupported("Clash API (not built)");
#endif
  for (std::size_t i = 0; i < table.UrltestCount(); ++i) {
    const route::UrltestGroup* group = table.UrltestAt(i);
    if (group == nullptr || group->selector || group->strategy != route::kBalNone) continue;
    for (const auto& member : group->members) {
      for (std::size_t j = 0; j < table.UrltestCount(); ++j) {
        const route::UrltestGroup* nested = table.UrltestAt(j);
        if (nested != nullptr && nested->name == member) return Unsupported("nested urltest probe");
      }
    }
  }
  for (std::size_t i = 0; i < table.OutboundCount(); ++i) {
    route::OutboundInfo info;
    if (table.OutboundAt(i, &info)) {
      if (info.type == "wireguard") {
#if !defined(PCLI_HAS_WIREGUARD)
        return Unsupported("wireguard outbound (not ported to Windows; see PLAN W4)");
#else
        if (!tun) {
          return Unsupported("wireguard outbound in mixed mode (requires TUN)");
        }
#endif
      }
#if !defined(PCLI_HAS_HY2MESH)
      if (info.type == "hysteria2mesh") {
        return Unsupported("hysteria2mesh outbound (not ported to Windows; see PLAN W4)");
      }
#endif
      if (info.type == "hy2meshlite") {
        return Unsupported("hy2meshlite outbound (not ported to Windows)");
      }
      if (info.type == "tcpmesh") {
        return Unsupported("tcpmesh outbound (not ported to Windows)");
      }
    }
  }
  return true;
}

}  // namespace windows
}  // namespace pcli
