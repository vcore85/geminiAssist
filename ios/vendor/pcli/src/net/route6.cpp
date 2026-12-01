// IPv6 三期：v6 出口探测。见 PLAN.md「IPv6 三期」。
#include "pcli/net/route6.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <limits>
#endif

#include <chrono>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

namespace pcli {
namespace net {
namespace {

std::mutex g_mu;
std::string g_avoid = "pcli0";
std::string g_iface;
std::uint64_t g_checked_ms = 0;
bool g_have = false;
std::atomic<std::uint64_t> g_gen(0);
std::atomic<bool> g_dirty(true);
int g_test = -1;

std::uint64_t NowMs() {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
}

/// /proc/net/ipv6_route：dst dst_len src src_len next_hop metric refcnt use flags dev
#if defined(_WIN32)
std::string ScanDefault(const std::string& avoid) {
  MIB_IPFORWARD_TABLE2* table = nullptr;
  if (GetIpForwardTable2(AF_INET6, &table) != NO_ERROR || table == nullptr) {
    return std::string();
  }
  std::string best_iface;
  ULONG best_metric = (std::numeric_limits<ULONG>::max)();
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const MIB_IPFORWARD_ROW2& row = table->Table[i];
    if (row.DestinationPrefix.PrefixLength != 0) {
      continue;
    }
    bool all_zero = true;
    for (int b = 0; b < 16; ++b) {
      if (row.DestinationPrefix.Prefix.Ipv6.sin6_addr.s6_addr[b] != 0) {
        all_zero = false;
        break;
      }
    }
    if (!all_zero) continue;

    MIB_IF_ROW2 if_row = {};
    if_row.InterfaceLuid = row.InterfaceLuid;
    if (GetIfEntry2(&if_row) != NO_ERROR) continue;
    if (if_row.OperStatus != IfOperStatusUp) continue;
    if (if_row.Type == IF_TYPE_SOFTWARE_LOOPBACK) continue;

    char alias_buf[256] = {};
    WideCharToMultiByte(CP_UTF8, 0, if_row.Alias, -1, alias_buf, sizeof(alias_buf), nullptr, nullptr);
    const std::string if_name = alias_buf;
    if (!avoid.empty() && (if_name == avoid || if_name.find(avoid) != std::string::npos)) {
      continue;
    }
    MIB_IPINTERFACE_ROW ip_row = {};
    InitializeIpInterfaceEntry(&ip_row);
    ip_row.Family = AF_INET6;
    ip_row.InterfaceLuid = row.InterfaceLuid;
    if (GetIpInterfaceEntry(&ip_row) != NO_ERROR) continue;
    const ULONG metric = row.Metric + ip_row.Metric;
    if (best_iface.empty() || metric < best_metric) {
      best_metric = metric;
      best_iface = std::to_string(row.InterfaceIndex);
    }
  }
  FreeMibTable(table);
  return best_iface;
}
#else
std::string ScanDefault(const std::string& avoid) {
  std::FILE* f = std::fopen("/proc/net/ipv6_route", "r");
  if (f == 0) {
    return std::string();
  }
  char dst[40];
  char src[40];
  char nh[40];
  unsigned dlen = 0;
  unsigned slen = 0;
  unsigned metric = 0;
  unsigned ref = 0;
  unsigned use = 0;
  unsigned flags = 0;
  char dev[64];
  std::string best;
  unsigned best_metric = 0xffffffffu;
  while (std::fscanf(f, "%39s %x %39s %x %39s %x %x %x %x %63s", dst, &dlen, src, &slen, nh,
                     &metric, &ref, &use, &flags, dev) == 10) {
    if (dlen != 0 || std::strcmp(dst, "00000000000000000000000000000000") != 0) {
      continue;
    }
    // RTF_UP=0x1；RTF_REJECT=0x200（lo 上的 unreachable 默认路由）。
    if ((flags & 0x1u) == 0 || (flags & 0x200u) != 0) {
      continue;
    }
    const std::string d = dev;
    if (d == "lo" || d == avoid) {
      continue;
    }
    if (best.empty() || metric < best_metric) {
      best = d;
      best_metric = metric;
    }
  }
  std::fclose(f);
  return best;
}
#endif

void Refresh(bool force) {
  const std::uint64_t now = NowMs();
  if (!force && !g_dirty.load(std::memory_order_relaxed) && now - g_checked_ms < 1000 &&
      g_checked_ms != 0) {
    return;
  }
  g_dirty.store(false, std::memory_order_relaxed);
  g_checked_ms = now;
  const std::string iface =
      g_test < 0 ? ScanDefault(g_avoid) : (g_test == 0 ? std::string() : std::string("test6"));
  if (iface != g_iface || g_have != !iface.empty()) {
    g_gen.fetch_add(1, std::memory_order_relaxed);
  }
  g_iface = iface;
  g_have = !iface.empty();
}

}  // namespace

bool V6EgressUp() {
  std::lock_guard<std::mutex> lock(g_mu);
  Refresh(false);
  return g_have;
}

std::string V6EgressIface() {
  std::lock_guard<std::mutex> lock(g_mu);
  Refresh(false);
  return g_iface;
}

void SetV6EgressAvoid(const std::string& tun) {
  std::lock_guard<std::mutex> lock(g_mu);
  g_avoid = tun.empty() ? std::string("pcli0") : tun;
  g_dirty.store(true, std::memory_order_relaxed);
}

void SetV6EgressForTest(int mode) {
  std::lock_guard<std::mutex> lock(g_mu);
  g_test = mode;
  Refresh(true);
}

void MarkV6RouteDirty() { g_dirty.store(true, std::memory_order_relaxed); }

std::uint64_t V6EgressGen() {
  {
    std::lock_guard<std::mutex> lock(g_mu);
    Refresh(false);
  }
  return g_gen.load(std::memory_order_relaxed);
}

}  // namespace net
}  // namespace pcli
