#include "pcli/windows/network.hpp"
#include <algorithm>
#include <cstring>
#include <iphlpapi.h>
#include <iostream>
#include <limits>
#include <new>
#include <objbase.h>
#include <utility>

namespace pcli {
namespace windows {
namespace {

struct Tables {
  MIB_IPFORWARD_TABLE2* routes = nullptr;
  MIB_UNICASTIPADDRESS_TABLE* addresses = nullptr;
  ~Tables() {
    if (routes != nullptr) FreeMibTable(routes);
    if (addresses != nullptr) FreeMibTable(addresses);
  }
};

bool Physical(const MIB_IF_ROW2& row) {
  return EligibleEgressInterface(row, false);
}

bool Unicast(std::uint32_t address_be) {
  const ULONG value = ntohl(address_be);
  return (value >> 24) != 0 && (value >> 24) != 127 && value < 0xe0000000UL;
}

bool GuidLess(const GUID& left, const GUID& right) {
  if (left.Data1 != right.Data1) return left.Data1 < right.Data1;
  if (left.Data2 != right.Data2) return left.Data2 < right.Data2;
  if (left.Data3 != right.Data3) return left.Data3 < right.Data3;
  return std::lexicographical_compare(left.Data4, left.Data4 + 8, right.Data4, right.Data4 + 8);
}

DWORD ParseGuid(const std::string& text, GUID* guid) {
  const bool braces = text.size() == 38 && text.front() == '{' && text.back() == '}';
  if (!braces && text.size() != 36) return ERROR_INVALID_PARAMETER;
  const std::size_t start = braces ? 1 : 0;
  for (std::size_t i = 0; i < 36; ++i) {
    const char c = text[start + i];
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (c != '-') return ERROR_INVALID_PARAMETER;
    } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F'))) {
      return ERROR_INVALID_PARAMETER;
    }
  }
  const std::string canonical = braces ? text : "{" + text + "}";
  const std::wstring wide(canonical.begin(), canonical.end());
  const GUID empty = {};
  return CLSIDFromString(const_cast<wchar_t*>(wide.c_str()), guid) == S_OK && !IsEqualGUID(*guid, empty) ?
      NO_ERROR : ERROR_INVALID_PARAMETER;
}

/// 枚举也可找到断开的网卡；缺失 GUID 属于拓扑变化，绝不回退旧索引。
DWORD FindPinned(const GUID& guid, NET_LUID* luid) {
  MIB_IF_TABLE2* table = nullptr;
  DWORD error = GetIfTable2(&table);
  if (error != NO_ERROR) return error;
  error = ERROR_NOT_FOUND;
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const MIB_IF_ROW2& row = table->Table[i];
    if (!IsEqualGUID(row.InterfaceGuid, guid)) continue;
    error = Physical(row) ? NO_ERROR : ERROR_NOT_SUPPORTED;
    if (error == NO_ERROR) *luid = row.InterfaceLuid;
    break;
  }
  FreeMibTable(table);
  return error;
}

bool PreferredSource(const MIB_UNICASTIPADDRESS_TABLE& table,
                     NET_LUID luid, std::uint32_t address_be) {
  if (!Unicast(address_be)) return false;
  for (ULONG i = 0; i < table.NumEntries; ++i) {
    const MIB_UNICASTIPADDRESS_ROW& row = table.Table[i];
    if (row.InterfaceLuid.Value == luid.Value && row.Address.si_family == AF_INET &&
        row.Address.Ipv4.sin_addr.s_addr == address_be && !row.SkipAsSource &&
        row.DadState == IpDadStatePreferred && row.ValidLifetime != 0 &&
        row.PreferredLifetime != 0) return true;
  }
  return false;
}

void Broadcasts(const MIB_UNICASTIPADDRESS_TABLE& table, NET_LUID excluded,
                std::vector<std::uint32_t>* broadcasts) {
  for (ULONG i = 0; i < table.NumEntries; ++i) {
    const MIB_UNICASTIPADDRESS_ROW& row = table.Table[i];
    if (excluded.Value != 0 && row.InterfaceLuid.Value == excluded.Value) continue;
    const unsigned prefix = row.OnLinkPrefixLength;
    if (row.Address.si_family != AF_INET || prefix == 0 || prefix > 30) continue;
    const ULONG mask = 0xffffffffUL << (32 - prefix);
    broadcasts->push_back(htonl(ntohl(row.Address.Ipv4.sin_addr.s_addr) | ~mask));
  }
  std::sort(broadcasts->begin(), broadcasts->end());
  broadcasts->erase(std::unique(broadcasts->begin(), broadcasts->end()), broadcasts->end());
}

DWORD DescribeRoute(const MIB_IPFORWARD_ROW2& route, const EgressRequest& request,
                    EgressState* state) {
  MIB_IF_ROW2 link = {};
  link.InterfaceLuid = route.InterfaceLuid;
  DWORD error = GetIfEntry2(&link);
  if (error != NO_ERROR) return error;
  if (!EligibleEgressInterface(link, true)) return ERROR_NOT_SUPPORTED;
  if (request.pinned && !IsEqualGUID(link.InterfaceGuid, request.pinned_guid))
    return ERROR_NETWORK_UNREACHABLE;
  if (link.OperStatus != IfOperStatusUp || link.InterfaceAndOperStatusFlags.NotMediaConnected)
    return ERROR_NETWORK_UNREACHABLE;
  MIB_IPINTERFACE_ROW iface;
  InitializeIpInterfaceEntry(&iface);
  iface.Family = AF_INET;
  iface.InterfaceLuid = link.InterfaceLuid;
  error = GetIpInterfaceEntry(&iface);
  if (error != NO_ERROR) return error;
  if (!iface.Connected || (iface.DisableDefaultRoutes && request.default_route))
    return ERROR_NETWORK_UNREACHABLE;
  state->guid = link.InterfaceGuid;
  state->luid = link.InterfaceLuid;
  state->index = link.InterfaceIndex;
  state->gateway_be = route.NextHop.Ipv4.sin_addr.s_addr;
  state->route_metric = route.Metric;
  state->interface_metric = iface.Metric;
  return NO_ERROR;
}

bool BetterRoute(const EgressState& candidate, const EgressState& current) {
  if (current.index == 0) return true;
  const std::uint64_t cost = static_cast<std::uint64_t>(candidate.route_metric) + candidate.interface_metric;
  const std::uint64_t old_cost = static_cast<std::uint64_t>(current.route_metric) + current.interface_metric;
  if (cost != old_cost) return cost < old_cost;
  if (!IsEqualGUID(candidate.guid, current.guid)) return GuidLess(candidate.guid, current.guid);
  if (candidate.gateway_be != current.gateway_be)
    return ntohl(candidate.gateway_be) < ntohl(current.gateway_be);
  return candidate.route_metric < current.route_metric;
}

/// 自动选口只看 /0 表；受接口约束的查询仅取源地址，不发送探测包。
DWORD DefaultSource(const EgressState& state, const MIB_UNICASTIPADDRESS_TABLE& addresses,
                    std::uint32_t* address_be) {
  SOCKADDR_INET destination = {};
  destination.Ipv4.sin_family = AF_INET;
  destination.Ipv4.sin_addr.s_addr = state.gateway_be != 0 ? state.gateway_be : htonl(0x01010101UL);
  NET_LUID luid = state.luid;
  MIB_IPFORWARD_ROW2 ignored = {};
  SOCKADDR_INET source = {};
  const DWORD error = GetBestRoute2(&luid, 0, nullptr, &destination, 0, &ignored, &source);
  if (error != NO_ERROR) return error;
  if (ignored.InterfaceLuid.Value != luid.Value || source.si_family != AF_INET ||
      !PreferredSource(addresses, luid, source.Ipv4.sin_addr.s_addr))
    return ERROR_ADDRESS_NOT_ASSOCIATED;
  *address_be = source.Ipv4.sin_addr.s_addr;
  return NO_ERROR;
}

DWORD SelectDefault(const EgressRequest& request, const Tables& tables, EgressState* state) {
  for (ULONG i = 0; i < tables.routes->NumEntries; ++i) {
    const MIB_IPFORWARD_ROW2& route = tables.routes->Table[i];
    if (route.DestinationPrefix.Prefix.si_family != AF_INET ||
        route.DestinationPrefix.PrefixLength != 0 || route.Loopback || route.ValidLifetime == 0 ||
        route.NextHop.si_family != AF_INET) continue;
    EgressState candidate;
    DWORD error = DescribeRoute(route, request, &candidate);
    if (error == ERROR_NOT_SUPPORTED || EgressUnavailable(error)) continue;
    if (error != NO_ERROR) return error;
    if (!BetterRoute(candidate, *state)) continue;
    error = DefaultSource(candidate, *tables.addresses, &candidate.source_be);
    if (EgressUnavailable(error)) continue;
    if (error != NO_ERROR) return error;
    *state = std::move(candidate);
  }
  return state->index == 0 ? ERROR_NETWORK_UNREACHABLE : NO_ERROR;
}

DWORD SelectTarget(const EgressRequest& request, const Tables& tables, EgressState* state) {
  if (!Unicast(request.target_be)) return ERROR_INVALID_PARAMETER;
  NET_LUID pinned = {};
  if (request.pinned) {
    const DWORD error = FindPinned(request.pinned_guid, &pinned);
    if (error != NO_ERROR) return error;
  }
  SOCKADDR_INET destination = {};
  destination.Ipv4.sin_family = AF_INET;
  destination.Ipv4.sin_addr.s_addr = request.target_be;
  MIB_IPFORWARD_ROW2 route = {};
  SOCKADDR_INET source = {};
  DWORD error = GetBestRoute2(request.pinned ? &pinned : nullptr, 0, nullptr,
                              &destination, 0, &route, &source);
  if (error != NO_ERROR) return error;
  error = DescribeRoute(route, request, state);
  if (error != NO_ERROR) return error;
  if (route.Loopback || route.ValidLifetime == 0 || source.si_family != AF_INET ||
      !PreferredSource(*tables.addresses, state->luid, source.Ipv4.sin_addr.s_addr))
    return ERROR_ADDRESS_NOT_ASSOCIATED;
  state->source_be = source.Ipv4.sin_addr.s_addr;
  return NO_ERROR;
}

bool SameState(const EgressState& left, const EgressState& right) {
  // Metrics rank candidates in SelectDefault; once the same path wins, a Wi-Fi
  // automatic-metric update must not tear down its established connections.
  return IsEqualGUID(left.guid, right.guid) && left.luid.Value == right.luid.Value &&
      left.index == right.index && left.source_be == right.source_be &&
      left.gateway_be == right.gateway_be && left.broadcasts_be == right.broadcasts_be;
}

DWORD CaptureIntact(NET_LUID luid, bool* intact) {
  MIB_IPFORWARD_TABLE2* table = nullptr;
  const DWORD error = GetIpForwardTable2(AF_INET, &table);
  if (error != NO_ERROR) return error;
  unsigned found = 0;
  bool foreign = false;
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const MIB_IPFORWARD_ROW2& row = table->Table[i];
    if (row.DestinationPrefix.PrefixLength != 1) continue;
    const ULONG prefix = ntohl(row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr);
    const unsigned bit = prefix == 0 ? 1 : prefix == 0x80000000UL ? 2 : 0;
    if (bit == 0 || row.InterfaceLuid.Value != luid.Value ||
        row.NextHop.Ipv4.sin_addr.s_addr != 0 || row.Metric != 1 || row.Loopback ||
        row.Protocol != static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT) ||
        row.ValidLifetime == 0 || (found & bit) != 0) foreign = true;
    else found |= bit;
  }
  FreeMibTable(table);
  *intact = found == 3 && !foreign;
  return NO_ERROR;
}

DWORD DnsIntact(NET_LUID luid, std::uint32_t dns_be, bool* intact) {
  SOCKADDR_INET destination = {};
  destination.Ipv4.sin_family = AF_INET;
  destination.Ipv4.sin_addr.s_addr = dns_be;
  MIB_IPFORWARD_ROW2 route = {};
  SOCKADDR_INET source = {};
  const DWORD error = GetBestRoute2(nullptr, 0, nullptr, &destination, 0, &route, &source);
  if (error != NO_ERROR) return error;
  // 物理出口与双 /1 已确认正常；DNS 被更具体路由绕过属于配置冲突，不能反复重建。
  if (route.InterfaceLuid.Value != luid.Value || route.DestinationPrefix.PrefixLength != 1)
    return ERROR_NETWORK_UNREACHABLE;
  *intact = true;
  return NO_ERROR;
}

}  // namespace

DWORD ParseEgressRequest(const std::string& index, const std::string& guid, EgressRequest* request) {
  if (request == nullptr || (!index.empty() && !guid.empty())) return ERROR_INVALID_PARAMETER;
  EgressRequest parsed = *request;
  parsed.pinned = !index.empty() || !guid.empty();
  parsed.pinned_guid = GUID();
  if (!index.empty()) {
    ULONG value = 0;
    for (const char c : index) {
      if (c < '0' || c > '9' ||
          value > ((std::numeric_limits<ULONG>::max)() - static_cast<ULONG>(c - '0')) / 10)
        return ERROR_INVALID_PARAMETER;
      value = value * 10 + static_cast<ULONG>(c - '0');
    }
    if (value == 0) return ERROR_INVALID_PARAMETER;
    NET_LUID luid = {};
    DWORD error = ConvertInterfaceIndexToLuid(value, &luid);
    if (error != NO_ERROR) return error;
    MIB_IF_ROW2 row = {};
    row.InterfaceLuid = luid;
    error = GetIfEntry2(&row);
    if (error != NO_ERROR) return error;
    if (!Physical(row)) return ERROR_NOT_SUPPORTED;
    parsed.pinned_guid = row.InterfaceGuid;
  } else if (!guid.empty()) {
    DWORD error = ParseGuid(guid, &parsed.pinned_guid);
    if (error != NO_ERROR) return error;
    NET_LUID luid = {};
    error = FindPinned(parsed.pinned_guid, &luid);
    // 合法 GUID 可以指向暂时拔出的网卡；等待时保留该身份。
    if (error != NO_ERROR && error != ERROR_NOT_FOUND) return error;
  }
  *request = parsed;
  return NO_ERROR;
}

std::string InterfaceGuidString(const GUID& guid) {
  wchar_t buffer[39] = {};
  if (StringFromGUID2(guid, buffer, 39) != 39) return std::string();
  return std::string(buffer, buffer + 38);
}

bool EligibleEgressInterface(const MIB_IF_ROW2& row, bool require_hw_up) {
  if (row.InterfaceAndOperStatusFlags.FilterInterface) return false;
  if (row.Type != IF_TYPE_ETHERNET_CSMACD && row.Type != IF_TYPE_IEEE80211) return false;
  if (row.InterfaceAndOperStatusFlags.HardwareInterface) return true;
  // Hyper-V external virtual switch (and Windows MAC bridges) move the IP/default route
  // onto a non-hardware host vNIC sharing the underlying physical adapter's MAC address.
  if (row.Type != IF_TYPE_ETHERNET_CSMACD || row.PhysicalAddressLength == 0 ||
      row.PhysicalAddressLength > IF_MAX_PHYS_ADDRESS_LENGTH)
    return false;
  bool non_zero_mac = false;
  for (ULONG i = 0; i < row.PhysicalAddressLength; ++i) {
    if (row.PhysicalAddress[i] != 0) {
      non_zero_mac = true;
      break;
    }
  }
  if (!non_zero_mac) return false;
  MIB_IF_TABLE2* table = nullptr;
  if (GetIfTable2(&table) != NO_ERROR || table == nullptr) return false;
  bool bridged = false;
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const MIB_IF_ROW2& hw = table->Table[i];
    if (hw.InterfaceLuid.Value == row.InterfaceLuid.Value ||
        !hw.InterfaceAndOperStatusFlags.HardwareInterface ||
        hw.InterfaceAndOperStatusFlags.FilterInterface)
      continue;
    if (hw.Type != IF_TYPE_ETHERNET_CSMACD && hw.Type != IF_TYPE_IEEE80211) continue;
    if (require_hw_up &&
        (hw.OperStatus != IfOperStatusUp || hw.InterfaceAndOperStatusFlags.NotMediaConnected))
      continue;
    if (hw.PhysicalAddressLength == row.PhysicalAddressLength &&
        std::memcmp(hw.PhysicalAddress, row.PhysicalAddress, row.PhysicalAddressLength) == 0) {
      bridged = true;
      break;
    }
  }
  FreeMibTable(table);
  return bridged;
}

namespace {
DWORD SelectSnapshot(const EgressRequest& request, EgressState* state, NET_LUID excluded) {
  if (state == nullptr) return ERROR_INVALID_PARAMETER;
  if (request.pinned && request.default_route) {
    NET_LUID luid = {};
    const DWORD error = FindPinned(request.pinned_guid, &luid);
    if (error != NO_ERROR) return error;
  }
  Tables tables;
  DWORD error = GetUnicastIpAddressTable(AF_INET, &tables.addresses);
  if (error != NO_ERROR) return error;
  EgressState selected;
  if (request.default_route) {
    error = GetIpForwardTable2(AF_INET, &tables.routes);
    if (error != NO_ERROR) return error;
    error = SelectDefault(request, tables, &selected);
  } else {
    // W3 保留最具体路由选择语义，包括显式固定接口。
    error = SelectTarget(request, tables, &selected);
  }
  if (error != NO_ERROR) return error;
  Broadcasts(*tables.addresses, excluded, &selected.broadcasts_be);
  *state = std::move(selected);
  return NO_ERROR;
}
}  // namespace

DWORD SelectEgress(const EgressRequest& request, EgressState* state, NET_LUID excluded) {
  return SelectSnapshot(request, state, excluded);
}

bool EgressUnavailable(DWORD error) {
  // 仅拓扑/地址尚未就绪允许等待；参数、权限、不支持与配置冲突仍失败。
  return error == ERROR_NOT_FOUND || error == ERROR_FILE_NOT_FOUND ||
      error == ERROR_NETWORK_UNREACHABLE || error == ERROR_HOST_UNREACHABLE ||
      error == ERROR_ADDRESS_NOT_ASSOCIATED || error == ERROR_NO_NETWORK ||
      error == ERROR_DEVICE_NOT_CONNECTED || error == ERROR_NOT_READY;
}

struct NetworkMonitor::Impl {
  HANDLE event = nullptr;
  HANDLE interfaces = nullptr;
  HANDLE routes = nullptr;
  HANDLE addresses = nullptr;

  static void CALLBACK InterfaceChanged(void* context, MIB_IPINTERFACE_ROW*, MIB_NOTIFICATION_TYPE) {
    SetEvent(static_cast<Impl*>(context)->event);
  }
  static void CALLBACK RouteChanged(void* context, MIB_IPFORWARD_ROW2*, MIB_NOTIFICATION_TYPE) {
    SetEvent(static_cast<Impl*>(context)->event);
  }
  static void CALLBACK AddressChanged(void* context, MIB_UNICASTIPADDRESS_ROW*, MIB_NOTIFICATION_TYPE) {
    SetEvent(static_cast<Impl*>(context)->event);
  }

  DWORD Close() {
    DWORD error = NO_ERROR;
    HANDLE* registrations[] = {&addresses, &routes, &interfaces};
    for (HANDLE* registration : registrations) {
      if (*registration == nullptr) continue;
      // 只由 owner 注销；等回调退出后才释放事件与上下文。
      const DWORD result = CancelMibChangeNotify2(*registration);
      if (result == NO_ERROR) *registration = nullptr;
      else {
        std::cerr << "cancel Windows network notification: error=" << result
                  << "; retaining callback context until process exit\n";
        if (error == NO_ERROR) error = result;
      }
    }
    if (error == NO_ERROR && event != nullptr) {
      CloseHandle(event);
      event = nullptr;
    }
    return error;
  }
};

NetworkMonitor::NetworkMonitor() = default;

NetworkMonitor::~NetworkMonitor() {
  // 注销失败时保留上下文和事件到进程退出，不能冒险释放仍可能被回调访问的内存。
  if (impl_ && impl_->Close() != NO_ERROR) impl_.release();
}

DWORD NetworkMonitor::Open() {
  if (impl_) return NO_ERROR;
  impl_.reset(new (std::nothrow) Impl());
  if (!impl_) return ERROR_NOT_ENOUGH_MEMORY;
  impl_->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  DWORD error = impl_->event == nullptr ? GetLastError() : NO_ERROR;
  if (error == NO_ERROR)
    error = NotifyIpInterfaceChange(AF_INET, Impl::InterfaceChanged, impl_.get(), FALSE, &impl_->interfaces);
  if (error == NO_ERROR)
    error = NotifyRouteChange2(AF_INET, Impl::RouteChanged, impl_.get(), FALSE, &impl_->routes);
  if (error == NO_ERROR)
    error = NotifyUnicastIpAddressChange(AF_INET, Impl::AddressChanged, impl_.get(), FALSE, &impl_->addresses);
  if (error != NO_ERROR) {
    if (impl_->Close() != NO_ERROR) impl_.release();
    else impl_.reset();
  }
  return error;
}

HANDLE NetworkMonitor::Event() const { return impl_ ? impl_->event : nullptr; }

DWORD NetworkMonitor::Reset() {
  if (!impl_ || impl_->event == nullptr) return ERROR_INVALID_HANDLE;
  return ResetEvent(impl_->event) ? NO_ERROR : GetLastError();
}

DWORD NetworkMonitor::Check(const EgressRequest& request, const EgressState& baseline,
                            NET_LUID capture_luid, bool capture_ready, bool* changed) {
  if (changed == nullptr) return ERROR_INVALID_PARAMETER;
  *changed = false;
  // 查询前清事件；查询期间的新通知留到下一轮，转发前仍须重查。
  DWORD error = Reset();
  if (error != NO_ERROR) return error;
  EgressState current;
  error = SelectSnapshot(request, &current, capture_luid);
  if (EgressUnavailable(error)) {
    *changed = true;
    return NO_ERROR;
  }
  if (error != NO_ERROR) return error;
  if (!SameState(current, baseline)) {
    *changed = true;
    return NO_ERROR;
  }
  if (!request.default_route || !capture_ready || capture_luid.Value == 0) return NO_ERROR;
  bool intact = false;
  error = CaptureIntact(capture_luid, &intact);
  if (error != NO_ERROR) return error;
  if (intact && request.dns_be != 0) error = DnsIntact(capture_luid, request.dns_be, &intact);
  if (error != NO_ERROR) return error;
  *changed = !intact;
  return NO_ERROR;
}

}  // namespace windows
}  // namespace pcli
