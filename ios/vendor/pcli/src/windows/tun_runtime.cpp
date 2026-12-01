#include "pcli/windows/tun_runtime.hpp"
#include "pcli/route/table.hpp"
#include "pcli/windows/dns.hpp"
#include "pcli/windows/network.hpp"
#include "dataplane.hpp"
#include "pcli/net/ip6.hpp"
#include "reload.hpp"
#include "capture_guard.hpp"
#include <memory>
#include <algorithm>
#include <cstring>
#include <iphlpapi.h>
#include <iostream>

namespace pcli {
namespace windows {
namespace {
HANDLE g_stop = nullptr;
std::string g_runtime_errors;

BOOL WINAPI OnConsole(DWORD event) {
  if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT ||
      event == CTRL_LOGOFF_EVENT || event == CTRL_SHUTDOWN_EVENT) {
    if (g_stop != nullptr) SetEvent(g_stop);
    return TRUE;
  }
  return FALSE;
}

int Report(const char* operation, DWORD error) {
  if (!g_runtime_errors.empty()) g_runtime_errors += "; ";
  g_runtime_errors += std::string(operation) + " error=" + std::to_string(error);
  std::cerr << operation << ": error=" << error << " "
            << std::error_code(static_cast<int>(error), std::system_category()).message() << "\n";
  if (error == ERROR_ACCESS_DENIED || error == ERROR_PRIVILEGE_NOT_HELD) {
    std::cerr << "Run pcli tun in an elevated Windows terminal.\n";
  }
  // ERROR_BUSY (170): Global\\pcli-IPv4-auto-route is held by another live pcli.
  if (error == ERROR_BUSY && operation != nullptr &&
      std::strstr(operation, "auto-route ownership") != nullptr) {
    std::cerr << "Another pcli TUN auto-route instance is already running. "
                 "End every pcli.exe in Task Manager (or close other gogg windows), then retry.\n";
  }
  return 1;
}

/// 停止事件覆盖启动、DNS 回滚和数据循环；所有退出分支均注销处理器。
class ConsoleStop {
 public:
  ~ConsoleStop() {
    if (registered_) SetConsoleCtrlHandler(OnConsole, FALSE);
    if (g_stop != nullptr) CloseHandle(g_stop);
    g_stop = nullptr;
  }
  DWORD Open() {
    g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_stop == nullptr) return GetLastError();
    registered_ = SetConsoleCtrlHandler(OnConsole, TRUE) != FALSE;
    return registered_ ? NO_ERROR : GetLastError();
  }
 private:
  bool registered_ = false;
};

DWORD DnsAddress(const TunOptions& options, IN_ADDR* address) {
  if (options.dns_server.empty()) return NO_ERROR;
  if (!options.auto_route || InetPtonA(AF_INET, options.dns_server.c_str(), address) != 1)
    return ERROR_INVALID_PARAMETER;
  const ULONG value = ntohl(address->s_addr);
  if ((value >> 24) == 0 || ((value >> 24) == 127 && value != 0x7f000001UL) ||
      value >= 0xe0000000UL || (value & 0xfffe0000UL) == 0xc6120000UL)
    return ERROR_INVALID_PARAMETER;
  return NO_ERROR;
}

/// DNS 服务器不得走原有更具体路由绕过本次 Wintun；检查本身不发包。
DWORD DnsCapturedBy(NET_LUID luid, IN_ADDR address) {
  SOCKADDR_INET destination = {};
  destination.Ipv4.sin_family = AF_INET;
  destination.Ipv4.sin_addr = address;
  MIB_IPFORWARD_ROW2 route = {};
  SOCKADDR_INET source = {};
  const DWORD error = GetBestRoute2(nullptr, 0, nullptr, &destination, 0, &route, &source);
  if (error != NO_ERROR) return error;
  return route.InterfaceLuid.Value == luid.Value && route.DestinationPrefix.PrefixLength == 1 ?
      NO_ERROR : ERROR_NETWORK_UNREACHABLE;
}

/// 跨会话串行化本程序的全路由事务；强杀后内核释放所有权，后继可接管锁。
class AutoRouteLock {
 public:
  ~AutoRouteLock() { Close(); }
  void Close() {
    if (owned_) {
      ReleaseMutex(handle_);
      owned_ = false;
    }
    if (handle_ != nullptr) {
      CloseHandle(handle_);
      handle_ = nullptr;
    }
  }
  DWORD Open(bool enabled) {
    if (owned_) return NO_ERROR;
    if (!enabled) return NO_ERROR;
    if (handle_ != nullptr) { CloseHandle(handle_); handle_ = nullptr; }
    handle_ = CreateMutexW(nullptr, FALSE, L"Global\\pcli-IPv4-auto-route");
    if (handle_ == nullptr) return GetLastError();
    const DWORD wait = WaitForSingleObject(handle_, 0);
    owned_ = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
    return owned_ ? NO_ERROR : wait == WAIT_TIMEOUT ? ERROR_BUSY : GetLastError();
  }
 private:
  HANDLE handle_ = nullptr;
  bool owned_ = false;
};

struct Selection {
  IN_ADDR local = {};
  IN_ADDR target = {};
  bool auto_route = false;
  bool ipv6 = false;
  IN6_ADDR local6 = {};
  std::uint8_t local6_prefix = 126;
  IN6_ADDR fake_net6 = {};
  std::uint8_t fake_prefix6 = 18;
};

DWORD ValidateSelection(const route::Table* table, const TunOptions& options, Selection* selected) {
  if (options.auto_route == !options.target.empty()) return ERROR_INVALID_PARAMETER;
  selected->auto_route = options.auto_route;
  const char* target_text = options.auto_route ? "1.1.1.1" : options.target.c_str();
  if (InetPtonA(AF_INET, options.address.c_str(), &selected->local) != 1 ||
      InetPtonA(AF_INET, target_text, &selected->target) != 1) return ERROR_INVALID_PARAMETER;
  const ULONG local = ntohl(selected->local.s_addr);
  const ULONG target = ntohl(selected->target.s_addr);
  if ((local & 0xfffe0000UL) != 0xc6120000UL || local == target ||
      (target >> 24) == 0 || (target >> 24) == 127 || target >= 0xe0000000UL ||
      (target & 0xfffe0000UL) == 0xc6120000UL) return ERROR_INVALID_PARAMETER;
  if (table != nullptr && table->Ipv6Path()) {
    selected->ipv6 = true;
    std::uint8_t l6[16];
    int p6 = 0;
    if (!net::ParseCidr6(table->Inet6Address(), l6, &p6) || p6 < 8 || p6 > 128) {
      return ERROR_INVALID_PARAMETER;
    }
    std::memcpy(&selected->local6, l6, 16);
    selected->local6_prefix = static_cast<std::uint8_t>(p6);

    std::uint8_t f6[16];
    int fp6 = 0;
    if (!net::ParseCidr6(table->FakeIp6RangeText(), f6, &fp6) || fp6 < 8 || fp6 > 96) {
      return ERROR_INVALID_PARAMETER;
    }
    std::memcpy(&selected->fake_net6, f6, 16);
    selected->fake_prefix6 = static_cast<std::uint8_t>(fp6);
  }
  return NO_ERROR;
}

DWORD CaptureRoutesAvailable(const Selection& selected) {
  const ULONG target = ntohl(selected.target.s_addr);
  MIB_IPFORWARD_TABLE2* routes = nullptr;
  DWORD error = GetIpForwardTable2(AF_INET, &routes);
  if (error != NO_ERROR) return error;
  for (ULONG i = 0; i < routes->NumEntries; ++i) {
    const MIB_IPFORWARD_ROW2& existing = routes->Table[i];
    const ULONG prefix = ntohl(existing.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr);
    const bool conflict = selected.auto_route ?
        existing.DestinationPrefix.PrefixLength == 1 && (prefix == 0 || prefix == 0x80000000UL) :
        existing.DestinationPrefix.PrefixLength == 32 && prefix == target;
    if (conflict) {
      error = ERROR_ALREADY_EXISTS;
      break;
    }
  }
  FreeMibTable(routes);
  if (error == NO_ERROR && selected.ipv6) {
    MIB_IPFORWARD_TABLE2* routes6 = nullptr;
    error = GetIpForwardTable2(AF_INET6, &routes6);
    if (error == NO_ERROR && routes6 != nullptr) {
      for (ULONG i = 0; i < routes6->NumEntries; ++i) {
        const MIB_IPFORWARD_ROW2& existing = routes6->Table[i];
        if (existing.DestinationPrefix.PrefixLength == selected.fake_prefix6 &&
            std::memcmp(&existing.DestinationPrefix.Prefix.Ipv6.sin6_addr,
                        &selected.fake_net6, 16) == 0) {
          error = ERROR_ALREADY_EXISTS;
          break;
        }
      }
      FreeMibTable(routes6);
    }
  }
  return error;
}


/// 仅删除本次成功创建的路由/地址；适配器由 Device 独占并最后关闭。
class TunNetwork {
 public:
  ~TunNetwork() { Close(); }
  DWORD Open(NET_LUID luid, const Selection& selected) {
    DWORD error = CaptureRoutesAvailable(selected);
    if (error != NO_ERROR) return error;
    InitializeUnicastIpAddressEntry(&address_);
    address_.InterfaceLuid = luid;
    address_.Address.Ipv4.sin_family = AF_INET;
    address_.Address.Ipv4.sin_addr = selected.local;
    address_.OnLinkPrefixLength = 32;
    address_.DadState = IpDadStatePreferred;
    error = CreateUnicastIpAddressEntry(&address_);
    if (error != NO_ERROR) return error;
    address_active_ = true;
    MIB_IPINTERFACE_ROW iface;
    InitializeIpInterfaceEntry(&iface);
    iface.InterfaceLuid = luid;
    iface.Family = AF_INET;
    error = GetIpInterfaceEntry(&iface);
    if (error != NO_ERROR) return error;
    iface.UseAutomaticMetric = FALSE;
    iface.Metric = 5000;
    iface.SitePrefixLength = 0;
    error = SetIpInterfaceEntry(&iface);
    if (error != NO_ERROR) return error;
    route_count_ = selected.auto_route ? 2 : 1;
    for (unsigned i = 0; i < route_count_; ++i) {
      MIB_IPFORWARD_ROW2& route = routes_[i];
      InitializeIpForwardEntry(&route);
      route.InterfaceLuid = luid;
      route.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
      route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = selected.auto_route ?
          htonl(i == 0 ? 0UL : 0x80000000UL) : selected.target.s_addr;
      route.DestinationPrefix.PrefixLength = selected.auto_route ? 1 : 32;
      route.NextHop.Ipv4.sin_family = AF_INET;
      route.SitePrefixLength = 0;
      route.Loopback = FALSE;
      route.AutoconfigureAddress = FALSE;
      route.Publish = FALSE;
      route.Immortal = FALSE;
      route.Metric = 1;
      route.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
      error = CreateIpForwardEntry2(&route);
      if (error != NO_ERROR) return error;
      route_active_[i] = true;
    }
    if (selected.ipv6) {
      InitializeUnicastIpAddressEntry(&address6_);
      address6_.InterfaceLuid = luid;
      address6_.Address.si_family = AF_INET6;
      address6_.Address.Ipv6.sin6_family = AF_INET6;
      address6_.Address.Ipv6.sin6_addr = selected.local6;
      address6_.OnLinkPrefixLength = selected.local6_prefix;
      address6_.DadState = IpDadStatePreferred;
      error = CreateUnicastIpAddressEntry(&address6_);
      if (error != NO_ERROR) return error;
      address6_active_ = true;

      MIB_IPINTERFACE_ROW iface6;
      InitializeIpInterfaceEntry(&iface6);
      iface6.InterfaceLuid = luid;
      iface6.Family = AF_INET6;
      error = GetIpInterfaceEntry(&iface6);
      if (error != NO_ERROR) return error;
      iface6.UseAutomaticMetric = FALSE;
      iface6.Metric = 5000;
      iface6.SitePrefixLength = 0;
      error = SetIpInterfaceEntry(&iface6);
      if (error != NO_ERROR) return error;

      InitializeIpForwardEntry(&route6_);
      route6_.InterfaceLuid = luid;
      route6_.DestinationPrefix.Prefix.si_family = AF_INET6;
      route6_.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
      route6_.DestinationPrefix.Prefix.Ipv6.sin6_addr = selected.fake_net6;
      route6_.DestinationPrefix.PrefixLength = selected.fake_prefix6;
      route6_.NextHop.si_family = AF_INET6;
      route6_.NextHop.Ipv6.sin6_family = AF_INET6;
      route6_.SitePrefixLength = 0;
      route6_.Loopback = FALSE;
      route6_.AutoconfigureAddress = FALSE;
      route6_.Publish = FALSE;
      route6_.Immortal = FALSE;
      route6_.Metric = 1;
      route6_.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
      error = CreateIpForwardEntry2(&route6_);
      if (error != NO_ERROR) return error;
      route6_active_ = true;
    }
    return NO_ERROR;
  }
  DWORD Close() {
    DWORD error = NO_ERROR;
    if (route6_active_) {
      const DWORD result = DeleteIpForwardEntry2(&route6_);
      if (result == NO_ERROR || result == ERROR_NOT_FOUND) route6_active_ = false;
      else if (error == NO_ERROR) error = result;
    }
    if (address6_active_) {
      const DWORD result = DeleteUnicastIpAddressEntry(&address6_);
      if (result == NO_ERROR || result == ERROR_NOT_FOUND) address6_active_ = false;
      else if (error == NO_ERROR) error = result;
    }
    for (unsigned i = route_count_; i > 0; --i) {
      if (!route_active_[i - 1]) continue;
      const DWORD result = DeleteIpForwardEntry2(&routes_[i - 1]);
      if (result == NO_ERROR || result == ERROR_NOT_FOUND) route_active_[i - 1] = false;
      else if (error == NO_ERROR) error = result;
    }
    if (address_active_) {
      const DWORD result = DeleteUnicastIpAddressEntry(&address_);
      if (result == NO_ERROR || result == ERROR_NOT_FOUND) address_active_ = false;
      else if (error == NO_ERROR) error = result;
    }
    return error;
  }
 private:
  MIB_UNICASTIPADDRESS_ROW address_ = {};
  MIB_IPFORWARD_ROW2 routes_[2] = {};
  bool address_active_ = false;
  bool route_active_[2] = {};
  unsigned route_count_ = 0;
  MIB_UNICASTIPADDRESS_ROW address6_ = {};
  MIB_IPFORWARD_ROW2 route6_ = {};
  bool address6_active_ = false;
  bool route6_active_ = false;
};

struct Runtime {
  Runtime(route::Table* rules, const TunOptions& opts) : table(rules), options(opts) {}
  route::Table* table;
  TunOptions options;
  Selection selected;
  EgressRequest request;
  IN_ADDR dns_address = {};
  NetworkMonitor* monitor = nullptr;
  std::uint64_t deadline_ms = 0;
  NetworkMonitor* notifications = nullptr;
};

// Capture outlives every egress session. Only explicit shutdown or a capture
// configuration change may remove these objects; WFP covers reconfiguration.
struct Capture {
  CaptureGuard guard;
  tun::Device device;
  TunNetwork network;
  std::unique_ptr<DnsGuard> dns;
  bool dns_active = false;
  bool ready = false;
  GUID dns_guid = {};
  std::string dns_server;
  TunOptions options;
  Selection selected;
};

struct Session {
  DataPlaneOptions plane;
  EgressState state;
  std::unique_ptr<DataPlane> data;
};

constexpr int kSessionStopped = 4;

DWORD CommandFinished(std::uint64_t deadline_ms, bool* finished) {
  const DWORD wait = WaitForSingleObject(g_stop, 0);
  if (wait == WAIT_FAILED) return GetLastError();
  if (wait != WAIT_OBJECT_0 && wait != WAIT_TIMEOUT) return ERROR_INVALID_DATA;
  *finished = wait == WAIT_OBJECT_0 || stack::StopRequested() ||
      (deadline_ms != 0 && GetTickCount64() >= deadline_ms);
  return NO_ERROR;
}


int SessionStatus(const Runtime& runtime, const EgressState& state, NET_LUID capture_luid,
                  bool capture_ready) {
  bool finished = false;
  DWORD error = CommandFinished(runtime.deadline_ms, &finished);
  if (error != NO_ERROR) return Report("check command stop/deadline", error);
  if (finished) return kSessionStopped;
  if (runtime.monitor == nullptr) return 0;
  bool changed = false;
  error = runtime.monitor->Check(runtime.request, state, capture_luid, capture_ready, &changed);
  if (error != NO_ERROR) return Report("requery physical egress/capture ownership", error);
  return changed ? kDataPlaneNetworkChanged : 0;
}

int PrepareSession(const Runtime& runtime, const EgressState& state, Session* session,
                   Capture* capture) {
  const TunOptions& options = runtime.options;
  DataPlaneOptions& plane = session->plane;
  plane.egress = std::to_string(state.index);
  plane.auto_route = options.auto_route;
  plane.local_be = runtime.selected.local.s_addr;
  plane.target_be = options.auto_route ? 0 : runtime.selected.target.s_addr;
  plane.timeout_seconds = options.timeout_seconds;
  plane.deadline_ms = runtime.deadline_ms;
  plane.device = &capture->device;
  plane.network_monitor = runtime.monitor;
  if (runtime.monitor != nullptr) {
    plane.egress_request = &runtime.request;
    plane.egress_state = &state;
  }
  if (runtime.table->FakeIpEnabled()) {
    if (runtime.table->IsFakeIp(state.source_be) || runtime.table->IsFakeIp(state.gateway_be))
      return Report("Fake-IP range overlaps physical egress", ERROR_INVALID_PARAMETER);
    for (const auto broadcast : state.broadcasts_be) {
      if (runtime.table->IsFakeIp(broadcast))
        return Report("Fake-IP range overlaps interface broadcast", ERROR_INVALID_PARAMETER);
    }
    for (const auto& server : runtime.table->DnsServers()) {
      for (const auto& address : server.addrs) {
        if (runtime.table->IsFakeIp(address.ip))
          return Report("Fake-IP range overlaps DNS upstream", ERROR_INVALID_PARAMETER);
      }
    }
  }
  if (options.auto_route) plane.broadcasts_be = state.broadcasts_be;
  if (!options.dns_server.empty() &&
      std::find(plane.broadcasts_be.begin(), plane.broadcasts_be.end(),
                runtime.dns_address.s_addr) != plane.broadcasts_be.end())
    return Report("DNS server must not be an interface broadcast", ERROR_INVALID_PARAMETER);
  int status = SessionStatus(runtime, state, capture->device.NativeLuid(),
                             capture->device.IsOpen());
  if (status != 0) return status;
  // 只验证本地 socket 绑定，不发送网络探测包；显式出口不能静默回落。
  const net::Socket probe = net::CreateSocket(AF_INET, SOCK_DGRAM);
  if (probe == net::kInvalidSocket) return Report("create egress probe", net::LastSocketError());
  const bool bound = net::BindSocketEgress(probe, plane.egress);
  const int bind_error = net::LastSocketError();
  net::CloseSocket(probe);
  if (!bound) {
    status = SessionStatus(runtime, state, NET_LUID{}, false);
    return status != 0 ? status : Report("bind physical egress", static_cast<DWORD>(bind_error));
  }
  // Keep the old interface's loopback DNS throughout offline waits. A genuine
  // interface change replaces its transaction under the still-active WFP guard.
  if (capture->dns && (!IsEqualGUID(capture->dns_guid, state.guid) ||
                      capture->dns_server != options.dns_server)) {
    const DWORD error = capture->dns->Close();
    if (error != NO_ERROR) return Report("restore previous interface DNS under capture guard", error);
    capture->dns_active = false;
    capture->dns.reset();
  }
  if (!options.dns_server.empty() && !capture->dns) {
    PCLI_LOG_INFO << "tun preparing dns guard egress=" << state.index;
    capture->dns.reset(new DnsGuard());
    const DWORD error = capture->dns->Prepare(state.guid, options.dns_server);
    if (error != NO_ERROR) return Report("prepare independent DNS guard/recovery", error);
    capture->dns_guid = state.guid;
    capture->dns_server = options.dns_server;
  }
  if (capture->dns) {
    plane.dns_guard = capture->dns->Process();
    if (WaitForSingleObject(plane.dns_guard, 0) != WAIT_TIMEOUT)
      return Report("DNS guard is not running; capture remains blocked", ERROR_PROCESS_ABORTED);
  }
  if (!capture->device.IsOpen()) {
    // Spawn the DNS helper before Wintun routes: the executable may live on UNC.
    status = SessionStatus(runtime, state, NET_LUID{}, false);
    if (status != 0) return status;
    PCLI_LOG_INFO << "tun opening wintun dev=" << options.name << " egress=" << state.index;
    tun::OpenOpts opt;
    opt.name = options.name;
    Result<tun::Device> opened = tun::Device::Open(opt);
    if (!opened.Ok()) return Report("open Wintun (official DLL beside EXE; unique adapter name)",
                                   static_cast<DWORD>(opened.Error().value()));
    capture->device = opened.Take();
    capture->options = options;
    capture->selected = runtime.selected;
    PCLI_LOG_INFO << "tun configuring routes dev=" << options.name;
    DWORD error = capture->network.Open(capture->device.NativeLuid(), runtime.selected);
    if (error == NO_ERROR && options.auto_route)
      error = capture->guard.SetInterface(capture->device.NativeLuid());
    if (error != NO_ERROR) return Report("configure persistent Wintun capture/guard", error);
    capture->ready = true;
  }
  if (!capture->device.SetMtu(runtime.table->InboundMtu() == 0 ? 1500 : runtime.table->InboundMtu()))
    return Report("set Wintun MTU", ERROR_INVALID_PARAMETER);
  return SessionStatus(runtime, state, capture->device.NativeLuid(), true);
}

void AnnounceSession(const Runtime& runtime, const EgressState& state) {
  if (runtime.options.auto_route) {
    std::cout << "tun auto-route=0.0.0.0/1,128.0.0.0/1";
  } else {
    std::cout << "tun target=" << runtime.options.target << "/32";
  }
  std::cout << " address=" << runtime.options.address << " physical-index=" << state.index
            << " physical-guid=" << InterfaceGuidString(state.guid)
            << " dns=" << (runtime.options.dns_server.empty() ? "unchanged" : runtime.options.dns_server);
  if (runtime.selected.ipv6) {
    std::cout << " ipv6=true inet6=" << runtime.table->Inet6Address()
              << " fake_ip6=" << runtime.table->FakeIp6RangeText();
  }
  std::cout << " (original default routes unchanged; IPv4/IPv6 Fake-IP)\n";
}

void CloseSession(Session* session) {
  // All egress sockets and the local DNS listener stop, but the TUN routes and
  // loopback DNS setting remain owned. Offline traffic is dropped, never bypassed.
  session->data.reset();
}

bool CloseCaptureNetwork(Capture* capture) {
  DWORD dns_error = capture->dns ? capture->dns->Close() : NO_ERROR;
  capture->dns.reset();
  capture->dns_active = false;
  capture->ready = false;
  DWORD guard_error = NO_ERROR;
  if (capture->options.auto_route) guard_error = capture->guard.SetInterface(NET_LUID{});
  const DWORD route_error = capture->network.Close();
  capture->device = tun::Device();
  if (dns_error != NO_ERROR) Report("restore owned DNS (pending journal retained)", dns_error);
  if (guard_error != NO_ERROR) Report("block capture reconfiguration", guard_error);
  if (route_error != NO_ERROR) Report("rollback owned Wintun network", route_error);
  return dns_error == NO_ERROR && guard_error == NO_ERROR && route_error == NO_ERROR;
}

bool SameCapture(const Runtime& runtime, const Capture& capture) {
  const Selection& a = runtime.selected;
  const Selection& b = capture.selected;
  return capture.ready && runtime.options.name == capture.options.name &&
      a.auto_route == b.auto_route && a.local.s_addr == b.local.s_addr &&
      a.target.s_addr == b.target.s_addr && a.ipv6 == b.ipv6 &&
      (!a.ipv6 || (a.local6_prefix == b.local6_prefix && a.fake_prefix6 == b.fake_prefix6 &&
       std::memcmp(&a.local6, &b.local6, sizeof(a.local6)) == 0 &&
       std::memcmp(&a.fake_net6, &b.fake_net6, sizeof(a.fake_net6)) == 0));
}

void DropCaptured(Capture* capture) {
  if (!capture->device.IsOpen()) return;
  std::uint8_t packet[65536];
  // Bound the work so a busy host cannot starve stop/reload/network handling.
  for (unsigned i = 0; i < 256; ++i) {
    const auto read = capture->device.Read(packet, sizeof(packet));
    if (!read.Ok() || read.Value() == 0) break;
  }
}

DWORD ConfigureRuntime(Runtime* runtime, const TunOptions& options) {
  const bool same_pin = runtime->options.egress == options.egress &&
      runtime->options.egress_guid == options.egress_guid && runtime->request.pinned;
  runtime->options = options;
  DWORD error = DnsAddress(options, &runtime->dns_address);
  if (error == NO_ERROR) error = ValidateSelection(runtime->table, options, &runtime->selected);
  if (error == NO_ERROR && !same_pin)
    error = ParseEgressRequest(options.egress, options.egress_guid, &runtime->request);
  runtime->request.default_route = options.auto_route;
  runtime->request.target_be = runtime->selected.target.s_addr;
  runtime->request.dns_be = options.dns_server == "127.0.0.1" ? 0 : runtime->dns_address.s_addr;
  runtime->monitor = options.auto_route ? runtime->notifications : nullptr;
  return error;
}

int OpenSession(const Runtime& runtime, Session* session, Capture* capture,
                DWORD* offline_error = nullptr) {
  if (offline_error != nullptr) *offline_error = NO_ERROR;
  if (capture->device.IsOpen() && !SameCapture(runtime, *capture) &&
      !CloseCaptureNetwork(capture))
    return 1;
  DWORD error = SelectEgress(runtime.request, &session->state, capture->device.NativeLuid());
  if (error != NO_ERROR) {
    if (runtime.options.auto_route && EgressUnavailable(error)) {
      if (offline_error != nullptr) *offline_error = error;
      return kDataPlaneNetworkChanged;
    }
    return Report("select capture routes/physical egress", error);
  }
  int result = PrepareSession(runtime, session->state, session, capture);
  if (result != 0) return result;
  PCLI_LOG_INFO << "tun opening dataplane egress=" << session->plane.egress;
  session->data.reset(new DataPlane());
  if (!session->data->Open(runtime.table, session->plane))
    return Report("prepare netstack pools/mixed listeners", ERROR_OPEN_FAILED);
  if (!runtime.options.dns_server.empty()) {
    if (runtime.options.dns_server != "127.0.0.1") {
      error = DnsCapturedBy(capture->device.NativeLuid(), runtime.dns_address);
      if (error != NO_ERROR) return Report("DNS server must select the owned Wintun /1", error);
    }
    if (!capture->dns_active) {
      PCLI_LOG_INFO << "tun activating dns server=" << runtime.options.dns_server;
      error = capture->dns->Activate();
      if (error != NO_ERROR)
        return Report("activate DNS transaction (journal retained on recovery failure)", error);
      capture->dns_active = true;
    }
  }
  return 0;
}

bool Rebuild(Runtime* runtime, std::unique_ptr<Session>* session, Capture* capture,
             ReloadControl* reload, AutoRouteLock* lock) {
  g_runtime_errors.clear();
  const Runtime old = *runtime;
  if (*session) CloseSession(session->get());
  session->reset();
  reload->SetEgress(std::string(), false);
  reload->Exchange();
  DWORD error = ConfigureRuntime(runtime, reload->NextOptions());
  if (error == NO_ERROR) error = lock->Open(runtime->options.auto_route);
  if (error == NO_ERROR && runtime->options.auto_route) error = capture->guard.Open();
  if (error != NO_ERROR) Report("prepare candidate Windows options/capture guard", error);
  session->reset(new Session());
  int result = error == NO_ERROR ? OpenSession(*runtime, session->get(), capture) : 1;
  if (result == 0 && !runtime->options.auto_route) {
    error = capture->guard.Close();
    if (error != NO_ERROR)
      result = Report("release capture guard after explicit mode change", error);
  }
  if (result == 0 || (result == kDataPlaneNetworkChanged && runtime->options.auto_route)) {
    if (result == 0) reload->SetEgress((*session)->plane.egress, false);
    else {
      CloseSession(session->get());
      session->reset();
    }
    if (!runtime->options.auto_route) lock->Close();
    reload->Accept();
    return true;
  }
  CloseSession(session->get());
  session->reset();
  if (g_runtime_errors.empty()) g_runtime_errors = "candidate session interrupted by stop or network change";
  reload->Exchange();
  *runtime = old;
  session->reset(new Session());
  const int old_result = OpenSession(*runtime, session->get(), capture);
  bool restored = old_result == 0 ||
      (old_result == kDataPlaneNetworkChanged && runtime->options.auto_route);
  if (old_result == 0) reload->SetEgress((*session)->plane.egress, false);
  else { CloseSession(session->get()); session->reset(); }
  if (restored && !old.options.auto_route) {
    const DWORD close = capture->guard.Close();
    if (close != NO_ERROR) { Report("release candidate capture guard", close); restored = false; }
    else lock->Close();
  }
  reload->Reject(g_runtime_errors + (restored ? "; old configuration restored; capture retained" :
      "; old configuration retained; forwarding stopped; capture guard remains until explicit stop"));
  return restored;
}

bool OfflineWait(const Runtime& runtime, ReloadControl* reload, Capture* capture) {
  DropCaptured(capture);
  if (runtime.monitor != nullptr && runtime.monitor->Reset() != NO_ERROR) return false;
  int timeout = 200;
  if (runtime.deadline_ms != 0) {
    const std::uint64_t now = GetTickCount64();
    if (now >= runtime.deadline_ms) return true;
    timeout = (std::min)(timeout, static_cast<int>((std::min)(
        runtime.deadline_ms - now, static_cast<std::uint64_t>(200))));
  }
  return reload->WaitApi(g_stop, runtime.monitor == nullptr ? nullptr : runtime.monitor->Event(),
                         static_cast<DWORD>(timeout));
}
}  // namespace

bool EffectiveTunOptions(const route::Table& table, const TunOptions& base,
                         TunOptions* effective, std::string* error) {
  *effective = base;
  const route::WindowsTunConfig& config = table.WindowsTun();
  const std::uint32_t fields = config.fields & ~base.override_fields;
  using Field = route::WindowsTunConfig;
  if ((fields & Field::kTun) != 0) effective->name = config.tun;
  if ((fields & Field::kAddress) != 0) effective->address = config.address;
  if ((fields & Field::kMode) != 0) {
    effective->auto_route = config.auto_route;
    effective->target = config.target;
  }
  if ((fields & Field::kEgress) != 0) {
    effective->egress = config.egress_index;
    effective->egress_guid = config.egress_guid;
  }
  if ((fields & Field::kDns) != 0) effective->dns_server = config.dns_server;
  Selection selected;
  IN_ADDR dns = {};
  EgressRequest request;
  DWORD result = effective->name.empty() ? ERROR_INVALID_PARAMETER : ValidateSelection(&table, *effective, &selected);
  if (result == NO_ERROR && table.FakeIpEnabled()) {
    route::IpRange range = {};
    if (!route::ParseIpv4Cidr(table.FakeIpRangeText(), &range) ||
        range.start < 0xc6120000u || range.end > 0xc613ffffu ||
        table.IsFakeIp(selected.local.s_addr)) {
      *error = "Windows Fake-IP range must be within 198.18.0.0/15 and not contain the TUN address";
      return false;
    }
  }
  if (result == NO_ERROR && table.Ipv6Path()) {
    std::uint8_t net6[16];
    int pfx = 0;
    if (!net::ParseCidr6(table.FakeIp6RangeText(), net6, &pfx) || pfx < 8 || pfx > 96) {
      *error = "Windows Fake-IP IPv6 range must be /8../96";
      return false;
    }
  }
  if (result == NO_ERROR) result = DnsAddress(*effective, &dns);
  if (result == NO_ERROR) result = ParseEgressRequest(effective->egress, effective->egress_guid, &request);
  if (result == NO_ERROR && effective->dns_server == "127.0.0.1" &&
      (!table.FakeIpEnabled() || table.DnsListenHost() != "127.0.0.1" ||
       table.DnsListenPort() != 53)) result = ERROR_INVALID_PARAMETER;
  if (result == NO_ERROR && table.FakeIpEnabled() &&
      (!effective->auto_route || effective->dns_server != "127.0.0.1" ||
       table.DnsListenHost() != "127.0.0.1" || table.DnsListenPort() != 53))
    result = ERROR_INVALID_PARAMETER;
  if (result != NO_ERROR) {
    *error = "invalid effective inbound.windows/CLI TUN mode, address, DNS or egress: error=" +
        std::to_string(result);
    return false;
  }
  return true;
}

int RunTun(route::Table* table, const TunOptions& base) {
  if (table == nullptr) return 1;
  if (table->Chains().empty() && !table->PrepareChains()) {
    std::cerr << "Windows chain relay preparation failed\n";
    return 1;
  }
  TunOptions options;
  std::string validation;
  if (!EffectiveTunOptions(*table, base, &options, &validation)) {
    std::cerr << validation << "\n";
    return 1;
  }
  Runtime runtime(table, options);
  if (base.timeout_seconds != 0)
    runtime.deadline_ms = GetTickCount64() + static_cast<std::uint64_t>(base.timeout_seconds) * 1000;
  ConsoleStop console;
  DWORD error = console.Open();
  if (error != NO_ERROR) return Report("register console stop handler", error);
  NetworkMonitor monitor;
  error = monitor.Open();
  if (error != NO_ERROR) return Report("register IPv4 network change notifications", error);
  runtime.notifications = &monitor;
  error = ConfigureRuntime(&runtime, options);
  if (error != NO_ERROR) return Report("validate Windows capture options", error);
  TunOptions pinned_base = base;
  if ((base.override_fields & route::WindowsTunConfig::kEgress) != 0 && runtime.request.pinned) {
    pinned_base.egress.clear();
    pinned_base.egress_guid = InterfaceGuidString(runtime.request.pinned_guid);
    options.egress.clear();
    options.egress_guid = pinned_base.egress_guid;
    runtime.options = options;
  }
  AutoRouteLock lock;
  error = lock.Open(options.auto_route);
  if (error != NO_ERROR) return Report("acquire IPv4 auto-route ownership", error);
  Capture capture;
  if (options.auto_route) {
    error = capture.guard.Open();
    if (error != NO_ERROR) return Report("install fail-closed IPv4/IPv6 capture guard", error);
  }
  ReloadControl reload(table, &pinned_base);
  if (!reload.Open(options)) return 1;
  std::unique_ptr<Session> session;
  bool faulted = false;
  int exit_code = 0;
  bool session_ran = false;
  bool offline_logged = false;
  DWORD last_offline_error = NO_ERROR;
  for (;;) {
    bool finished = false;
    error = CommandFinished(runtime.deadline_ms, &finished);
    if (finished) break;
    if (error != NO_ERROR) {
      Report("owner stop/deadline query; capture retained", error);
      faulted = true;
      exit_code = 1;
    }
    reload.RequireRebuild(faulted);
    if (reload.Poll()) {
      faulted = !Rebuild(&runtime, &session, &capture, &reload, &lock);
      exit_code = faulted ? 1 : 0;
      offline_logged = false;
      last_offline_error = NO_ERROR;
    }
    if (!session && !faulted) {
      session.reset(new Session());
      DWORD offline_error = NO_ERROR;
      const int result = OpenSession(runtime, session.get(), &capture, &offline_error);
      if (result != 0) {
        CloseSession(session.get());
        session.reset();
        reload.SetEgress(std::string());
        if (result == kSessionStopped) continue;
        if (result != kDataPlaneNetworkChanged) {
          if (!runtime.options.auto_route) { exit_code = result; break; }
          faulted = true;
          exit_code = 1;
          std::cerr << "forwarding unavailable; TUN/DNS capture retained until explicit stop\n";
        } else if (!offline_logged || offline_error != last_offline_error) {
          offline_logged = true;
          last_offline_error = offline_error;
          PCLI_LOG_WARN << "tun waiting for eligible physical egress error=" << offline_error;
        }
        if (!OfflineWait(runtime, &reload, &capture)) {
          faulted = true;
          exit_code = 1;
          WaitForSingleObject(g_stop, 200);
        }
        continue;
      }
      offline_logged = false;
      last_offline_error = NO_ERROR;
      reload.SetEgress(session->plane.egress);
    }
    if (faulted) {
      if (!OfflineWait(runtime, &reload, &capture)) {
        exit_code = 1;
        WaitForSingleObject(g_stop, 200);
      }
      continue;
    }
    AnnounceSession(runtime, session->state);
    session_ran = true;
    const int result = session->data->Run(&capture.device, g_stop, &reload);
    if (result == kDataPlaneReload) continue;
    CloseSession(session.get());
    session.reset();
    reload.SetEgress(std::string());
    if (result == 0) break;
    if (result != kDataPlaneNetworkChanged) {
      if (!runtime.options.auto_route) { exit_code = result; break; }
      faulted = true;
      exit_code = result;
      std::cerr << "data plane failed; TUN/DNS capture retained until explicit stop\n";
      continue;
    }
    std::cout << "tun physical network changed; old connections closed; TUN/DNS capture retained; reselecting egress\n";
  }
  if (session) { CloseSession(session.get()); session.reset(); }
  // Only an explicit stop/timeout exits the protected auto-route wait.
  if (!CloseCaptureNetwork(&capture)) exit_code = 1;
  const DWORD guard_error = capture.guard.Close();
  if (guard_error != NO_ERROR) exit_code = Report("release capture guard", guard_error);
  lock.Close();
  if (session_ran && exit_code == 0) {
    std::cout << "tun cleanup complete\n";
    std::cout.flush();
  }
  return exit_code;
}

}  // namespace windows
}  // namespace pcli
