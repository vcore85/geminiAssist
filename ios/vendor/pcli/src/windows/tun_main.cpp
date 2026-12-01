#include "pcli/tun/wintun.hpp"
#include "pcli/net/icmp.hpp"
#include "pcli/version.hpp"

#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>

namespace {

volatile LONG g_stop = 0;

BOOL WINAPI OnConsole(DWORD event) {
  if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT ||
      event == CTRL_LOGOFF_EVENT || event == CTRL_SHUTDOWN_EVENT) {
    InterlockedExchange(&g_stop, 1);
    return TRUE;
  }
  return FALSE;
}

std::error_code WinError(DWORD error) {
  return std::error_code(static_cast<int>(error), std::system_category());
}

int Report(const char* operation, std::error_code error) {
  std::cerr << operation << ": " << error.category().name() << " error=" << error.value()
            << " " << error.message() << "\n";
  if (error == WinError(ERROR_ACCESS_DENIED) || error == WinError(ERROR_PRIVILEGE_NOT_HELD)) {
    std::cerr << "Run tun-ping from an elevated Windows terminal.\n";
  }
  return 1;
}

void Usage() {
  std::wcout << L"pcli-wintun " << pcli::kVersionString << L" (W1 TUN diagnostic, not the proxy core)\n"
             << L"usage:\n  pcli-wintun version\n  pcli-wintun check\n"
             << L"  pcli-wintun tun-ping [--dev NAME] [--address IPv4] [--peer IPv4]\n"
             << L"      [--count 3] [--timeout 30]\n"
             << L"After COUNT replies, keeps the adapter until TIMEOUT or Ctrl+C so queued\n"
             << L"replies can reach the requesting process before teardown.\n"
             << L"Only addresses in 198.18.0.0/15 are accepted. Creates one peer /32 route;\n"
             << L"does not change the default route or DNS. Needs Administrator and an\n"
             << L"official architecture-matched wintun.dll beside this executable.\n";
}

struct Options {
  std::wstring name = L"pcli-wintun-test";
  std::wstring address = L"198.19.254.1";
  std::wstring peer = L"198.19.254.2";
  IN_ADDR local_ip = {};
  IN_ADDR peer_ip = {};
  DWORD count = 3;
  DWORD seconds = 30;
};

bool Number(const std::wstring& text, DWORD max, DWORD* out) {
  DWORD value = 0;
  if (text.empty()) {
    return false;
  }
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < L'0' || text[i] > L'9') {
      return false;
    }
    const DWORD digit = static_cast<DWORD>(text[i] - L'0');
    if (value > (max - digit) / 10) {
      return false;
    }
    value = value * 10 + digit;
  }
  *out = value;
  return value > 0 && value <= max;
}

bool Parse(int argc, wchar_t** argv, Options* options) {
  for (int i = 2; i < argc; i += 2) {
    if (i + 1 >= argc) {
      return false;
    }
    const std::wstring key = argv[i];
    const std::wstring value = argv[i + 1];
    if (key == L"--dev") {
      options->name = value;
    } else if (key == L"--address") {
      options->address = value;
    } else if (key == L"--peer") {
      options->peer = value;
    } else if (key == L"--count") {
      if (!Number(value, 1000000, &options->count)) {
        return false;
      }
    } else if (key == L"--timeout") {
      if (!Number(value, 3600, &options->seconds)) {
        return false;
      }
    } else {
      return false;
    }
  }
  if (options->name.empty() || options->name.size() >= MAX_ADAPTER_NAME ||
      InetPtonW(AF_INET, options->address.c_str(), &options->local_ip) != 1 ||
      InetPtonW(AF_INET, options->peer.c_str(), &options->peer_ip) != 1) {
    return false;
  }
  const ULONG local = ntohl(options->local_ip.s_addr);
  const ULONG peer = ntohl(options->peer_ip.s_addr);
  return local != peer && (local & 0xfffe0000UL) == 0xc6120000UL &&
         (peer & 0xfffe0000UL) == 0xc6120000UL;
}

/// 仅持有本次创建的 /32 路由。地址属于新建适配器，关闭适配器时一并删除。
class TestNetwork {
 public:
  TestNetwork() = default;
  TestNetwork(const TestNetwork&) = delete;
  TestNetwork& operator=(const TestNetwork&) = delete;
  ~TestNetwork() { Close(); }

  std::error_code Open(NET_LUID luid, const Options& options) {
    SOCKADDR_INET destination = {};
    destination.Ipv4.sin_family = AF_INET;
    destination.Ipv4.sin_addr = options.peer_ip;
    MIB_IPFORWARD_ROW2 best = {};
    SOCKADDR_INET source = {};
    if (GetBestRoute2(nullptr, 0, nullptr, &destination, 0, &best, &source) == NO_ERROR &&
        best.DestinationPrefix.PrefixLength == 32) {
      return WinError(ERROR_ALREADY_EXISTS);
    }
    MIB_UNICASTIPADDRESS_ROW address;
    InitializeUnicastIpAddressEntry(&address);
    address.InterfaceLuid = luid;
    address.Address.Ipv4.sin_family = AF_INET;
    address.Address.Ipv4.sin_addr = options.local_ip;
    address.OnLinkPrefixLength = 32;
    address.DadState = IpDadStatePreferred;
    DWORD error = CreateUnicastIpAddressEntry(&address);
    if (error != NO_ERROR) {
      return WinError(error);
    }
    MIB_IPINTERFACE_ROW interface_row;
    InitializeIpInterfaceEntry(&interface_row);
    interface_row.InterfaceLuid = luid;
    interface_row.Family = AF_INET;
    error = GetIpInterfaceEntry(&interface_row);
    if (error != NO_ERROR) {
      return WinError(error);
    }
    interface_row.NlMtu = 1500;
    interface_row.SitePrefixLength = 0;
    interface_row.UseAutomaticMetric = FALSE;
    interface_row.Metric = 5000;
    error = SetIpInterfaceEntry(&interface_row);
    if (error != NO_ERROR) {
      return WinError(error);
    }
    InitializeIpForwardEntry(&route_);
    route_.InterfaceLuid = luid;
    route_.DestinationPrefix.Prefix = destination;
    route_.DestinationPrefix.PrefixLength = 32;
    route_.NextHop.Ipv4.sin_family = AF_INET;
    route_.SitePrefixLength = 0;
    route_.Loopback = FALSE;
    route_.AutoconfigureAddress = FALSE;
    route_.Publish = FALSE;
    route_.Immortal = FALSE;
    route_.Metric = 1;
    route_.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
    error = CreateIpForwardEntry2(&route_);
    if (error != NO_ERROR) {
      return WinError(error);
    }
    active_ = true;
    return std::error_code();
  }

  std::error_code Close() {
    if (!active_) {
      return std::error_code();
    }
    const DWORD error = DeleteIpForwardEntry2(&route_);
    if (error == NO_ERROR || error == ERROR_NOT_FOUND) {
      active_ = false;
      return std::error_code();
    }
    return WinError(error);
  }

 private:
  MIB_IPFORWARD_ROW2 route_ = {};
  bool active_ = false;
};

bool IsTestEcho(const pcli::tun::WintunPacket& packet, const Options& options) {
  const BYTE* data = packet.Data();
  if (packet.Size() < 28 || (data[0] >> 4) != 4 || data[9] != 1 ||
      (data[6] & 0x3f) != 0 || data[7] != 0 ||
      ((static_cast<DWORD>(data[2]) << 8) | data[3]) != packet.Size()) {
    return false;
  }
  const DWORD header = (data[0] & 0x0f) * 4;
  return header >= 20 && header + 8 <= packet.Size() && data[header] == 8 &&
         data[header + 1] == 0 && std::memcmp(data + 12, &options.local_ip, 4) == 0 &&
         std::memcmp(data + 16, &options.peer_ip, 4) == 0;
}

int Echo(pcli::tun::Wintun* tun, const Options& options) {
  DWORD replies = 0;
  const ULONGLONG deadline = GetTickCount64() + options.seconds * 1000ULL;
  while (GetTickCount64() < deadline) {
    if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) {
      if (replies == options.count) {
        break;
      }
      std::wcout << L"cancelled replies=" << replies << L"\n";
      return 130;
    }
    // Write 只表示入发送环；计数完成不能立刻销毁适配器，否则最后的回包可能被丢。
    // 适配器活到调用方选定的验收窗口结束，或调用方确认收到后主动停止。
    if (replies == options.count) {
      Sleep(50);
      continue;
    }
    // 每批有限次，繁忙输入也会检查停止和总超时。
    for (unsigned i = 0; i < 64 && replies < options.count; ++i) {
      pcli::Result<pcli::tun::WintunPacket> read = tun->Receive();
      if (!read.Ok()) {
        if (read.Error() == std::errc::resource_unavailable_try_again) {
          const ULONGLONG now = GetTickCount64();
          if (now >= deadline) {
            break;
          }
          const DWORD wait = static_cast<DWORD>(std::min<ULONGLONG>(100, deadline - now));
          if (WaitForSingleObject(tun->ReadEvent(), wait) == WAIT_FAILED) {
            return Report("wait Wintun", WinError(GetLastError()));
          }
          break;
        }
        return Report("receive Wintun", read.Error());
      }
      pcli::tun::WintunPacket packet = read.Take();
      if (!IsTestEcho(packet, options) ||
          !pcli::net::TurnEchoRequestIntoReply(packet.Data(), packet.Size())) {
        continue;
      }
      pcli::Result<std::size_t> sent = tun->Write(packet.Data(), packet.Size());
      if (!sent.Ok()) {
        return Report("send Wintun", sent.Error());
      }
      ++replies;
    }
  }
  std::wcout << L"replies=" << replies << L" expected=" << options.count << L"\n";
  return replies == options.count ? 0 : 1;
}

int RunPing(const Options& options) {
  pcli::Result<pcli::tun::Wintun> opened = pcli::tun::Wintun::Open(options.name);
  if (!opened.Ok()) {
    return Report("open Wintun (DLL beside EXE; unique adapter name)", opened.Error());
  }
  pcli::tun::Wintun tun = opened.Take();
  TestNetwork network;
  const std::error_code configured = network.Open(tun.Luid(), options);
  if (configured) {
    return Report("configure test address/route", configured);
  }
  if (!SetConsoleCtrlHandler(OnConsole, TRUE)) {
    return Report("install console stop handler", WinError(GetLastError()));
  }
  std::wcout << L"ready dev=" << options.name << L" address=" << options.address
             << L" peer=" << options.peer << L"/32\n" << std::flush;
  const int rc = Echo(&tun, options);
  SetConsoleCtrlHandler(OnConsole, FALSE);
  const std::error_code cleanup = network.Close();
  tun.Close();
  return cleanup ? Report("delete test route", cleanup) : rc;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc == 2 && (std::wstring(argv[1]) == L"--help" || std::wstring(argv[1]) == L"-h")) {
    Usage();
    return 0;
  }
  if (argc == 2 && std::wstring(argv[1]) == L"version") {
    std::wcout << pcli::kVersionString << L"\n";
    return 0;
  }
  if (argc == 2 && std::wstring(argv[1]) == L"check") {
    const std::error_code loaded = pcli::tun::Wintun::CheckLibrary();
    if (loaded) {
      return Report("load Wintun API (DLL must be beside EXE)", loaded);
    }
    std::wcout << L"Wintun 0.14.1 API ready (driver/adapter not tested)\n";
    return 0;
  }
  if (argc < 2 || std::wstring(argv[1]) != L"tun-ping") {
    Usage();
    return 2;
  }
  WSADATA winsock;
  const int error = WSAStartup(MAKEWORD(2, 2), &winsock);
  if (error != 0) {
    return Report("WSAStartup", WinError(static_cast<DWORD>(error)));
  }
  Options options;
  const bool valid = Parse(argc, argv, &options);
  int rc = 2;
  if (valid) {
    rc = RunPing(options);
  } else {
    Usage();
  }
  WSACleanup();
  return rc;
}
