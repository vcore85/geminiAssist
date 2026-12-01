#include "pcli/net/socket.hpp"
#include "pcli/log.hpp"
#include "pcli/outbound/registry.hpp"
#include "pcli/route/singbox.hpp"
#include "pcli/route/srs.hpp"
#include "pcli/route/ruleset.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/version.hpp"
#include "pcli/windows/tun_runtime.hpp"
#include "pcli/windows/dns.hpp"
#include "reload.hpp"
#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif

#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>
#include <memory>

namespace {

volatile LONG g_stop = 0;

BOOL WINAPI OnConsole(DWORD event) {
  if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT ||
      event == CTRL_LOGOFF_EVENT || event == CTRL_SHUTDOWN_EVENT) {
    InterlockedExchange(&g_stop, 1);
    pcli::stack::RequestStop();
    return TRUE;
  }
  return FALSE;
}

void Usage() {
  std::cerr << "pcli " << pcli::kVersionString << " Windows (mixed TCP/UDP / IPv4 Wintun netstack)\n"
            << "usage:\n  pcli version\n  pcli protocols\n"
            << "  pcli check --config FILE [--log-level LEVEL]\n"
            << "  pcli mixed --config FILE [--log-level LEVEL]\n"
            << "  pcli check-tun --config FILE\n"
            << "  pcli convert --in FILE [--to pcli|singbox] [--out FILE] [--compact]\n"
            << "  pcli srs-list --in FILE.srs\n"
            << "  pcli dns-recover\n"
            << "  pcli reload --pid PID\n"
            << "  pcli tun --config FILE [--target IPv4 | --auto-route]\n"
            << "      [--dev NAME] [--address 198.19.254.1]\n"
            << "      [--egress-index INDEX | --egress-guid {GUID}]\n"
            << "      [--timeout SECONDS] [--dns-server IPv4] [--log-level LEVEL]\n"
            << "Mixed needs no administrator or Wintun DLL. TUN needs both and binds physical egress.\n"
            << "--target installs one explicit /32; --auto-route explicitly opts into IPv4 takeover\n"
            << "with 0.0.0.0/1 and 128.0.0.0/1. Existing default routes stay unchanged.\n"
            << "DNS stays unchanged unless --auto-route --dns-server IPv4 is explicit.\n"
            << "Fake-IP requires dns.listen=127.0.0.1:53 and --dns-server 127.0.0.1.\n"
            << "DNS takeover affects only the selected physical interface's IPv4 servers;\n"
            << "a separate guard restores them. dns-recover replays pending DNS journals only.\n"
            << "Auto-route rebuilds on physical IPv4 network changes, closing existing flows.\n"
            << "No usable egress waits for notifications; timeout covers waiting and all rebuilds.\n"
            << "TUN mode may come from inbound.windows; explicit CLI fields override that block.\n"
            << "reload signals this user's protected process event; it never requests elevation.\n"
            << "An explicit index is pinned once by GUID; it never follows index reuse.\n"
            << "IPv6 is unsupported. ICMP echo is forwarded direct, not via the proxy.\n"
            << "check-tun validates configuration only.\n"
            << "Ctrl+C / Ctrl+Break stops either mode.\n";
}

bool ConvertPath(const std::string& path, std::wstring* out) {
  const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, nullptr, 0);
  if (n <= 1) return false;
  out->resize(static_cast<std::size_t>(n));
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, &(*out)[0], n) != n)
    return false;
  out->resize(static_cast<std::size_t>(n - 1));
  return true;
}

int Convert(int argc, char** argv) {
  std::string path, dest, format = "pcli";
  bool compact = false, format_seen = false;
  for (int i = 2; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--compact" && !compact) { compact = true; continue; }
    if (i + 1 == argc) { std::cerr << "invalid convert arguments\n"; return 2; }
    if (arg == "--in" && path.empty()) path = argv[++i];
    else if (arg == "--out" && dest.empty()) dest = argv[++i];
    else if (arg == "--to" && !format_seen) { format = argv[++i]; format_seen = true; }
    else { std::cerr << "invalid convert arguments\n"; return 2; }
  }
  if (path.empty() || (format != "pcli" && format != "singbox")) {
    std::cerr << "convert needs --in FILE [--to pcli|singbox] [--out FILE]\n";
    return 2;
  }
  std::wstring wide;
  if (!ConvertPath(path, &wide)) { std::cerr << "invalid input path\n"; return 1; }
  FILE* in = _wfopen(wide.c_str(), L"rb");
  if (!in) { std::cerr << "convert: open input failed\n"; return 1; }
  std::string text;
  char buf[8192];
  std::size_t n;
  while ((n = std::fread(buf, 1, sizeof(buf), in)) != 0) {
    if (text.size() + n > 16u * 1024u * 1024u) {
      std::fclose(in); std::cerr << "convert: input too large\n"; return 1;
    }
    text.append(buf, n);
  }
  const bool failed = std::ferror(in) != 0;
  std::fclose(in);
  if (failed) { std::cerr << "convert: read failed\n"; return 1; }
  pcli::json::Json native;
  std::vector<std::string> warnings;
  bool is_singbox = false;
  if (!pcli::route::singbox::ParseAny(text, &native, &warnings, &is_singbox)) {
    std::cerr << "convert: config json invalid\n"; return 1;
  }
  pcli::json::Json result = native;
  if (format == "singbox") {
    const std::size_t slash = path.find_last_of("/\\");
    pcli::route::singbox::InlineWgConf(&native, slash == std::string::npos ? "." : path.substr(0, slash), &warnings);
    if (!pcli::route::singbox::ToSingbox(native, &result, &warnings)) {
      std::cerr << "convert: to singbox failed\n"; return 1;
    }
  }
  for (const auto& warning : warnings) std::cerr << "warn: " << warning << "\n";
  const std::string body = compact ? pcli::route::singbox::DumpCompact(result)
                                   : pcli::route::singbox::Dump(result);
  if (dest.empty()) { std::cout << body; return std::cout ? 0 : 1; }
  if (!ConvertPath(dest, &wide)) { std::cerr << "invalid output path\n"; return 1; }
  FILE* out = _wfopen(wide.c_str(), L"wb");
  if (!out) { std::cerr << "convert: open output failed\n"; return 1; }
  const bool written = std::fwrite(body.data(), 1, body.size(), out) == body.size();
  const bool closed = std::fclose(out) == 0;
  if (!written || !closed) { std::cerr << "convert: write failed\n"; return 1; }
  return 0;
}
int SrsList(int argc, char** argv) {
  if (argc != 4 || std::string(argv[2]) != "--in") {
    std::cerr << "srs-list needs --in FILE.srs\n"; return 2;
  }
  std::wstring wide;
  if (!ConvertPath(argv[3], &wide)) { std::cerr << "invalid input path\n"; return 1; }
  FILE* in = _wfopen(wide.c_str(), L"rb");
  if (!in) { std::cerr << "srs-list: open failed\n"; return 1; }
  std::string raw;
  char buf[8192];
  std::size_t n;
  while ((n = std::fread(buf, 1, sizeof(buf), in)) != 0) {
    if (raw.size() + n > 16u * 1024u * 1024u) {
      std::fclose(in); std::cerr << "srs-list: input too large\n"; return 1;
    }
    raw.append(buf, n);
  }
  const bool failed = std::ferror(in) != 0;
  std::fclose(in);
  pcli::route::SrsContent content;
  const auto* data = reinterpret_cast<const std::uint8_t*>(raw.data());
  pcli::route::SetRuleSetKeepV6(true);
  if (failed || !pcli::route::LooksLikeSrs(data, raw.size()) ||
      !pcli::route::ParseSrs(data, raw.size(), &content)) {
    std::cerr << "srs-list: invalid .srs\n"; return 1;
  }
  std::vector<std::string> keys;
  for (const auto& set : content.domain_sets) set.Keys(&keys);
  for (const auto& key : keys) {
    if (key.empty()) continue;
    if (key[0] == '+' || key[0] == '.') std::cout << "domain_suffix " << key.substr(1) << "\n";
    else std::cout << "domain " << key << "\n";
  }
  for (const auto& keyword : content.keywords) std::cout << "domain_keyword " << keyword << "\n";
  pcli::route::MergeIpRanges6(&content.ranges6);
  for (const auto& range : content.ranges6) {
    char first[INET6_ADDRSTRLEN] = {}, last[INET6_ADDRSTRLEN] = {};
    if (!InetNtopA(AF_INET6, const_cast<std::uint8_t*>(range.start), first, sizeof(first)) ||
        !InetNtopA(AF_INET6, const_cast<std::uint8_t*>(range.end), last, sizeof(last))) return 1;
    std::cout << "ip_range6 " << first << "-" << last << "\n";
  }
  pcli::route::MergeIpRanges(&content.ranges);
  for (const auto& range : content.ranges) {
    std::uint64_t start = range.start, end = range.end;
    while (start <= end) {
      int bits = 32;
      while (bits > 0) {
        const std::uint64_t size = static_cast<std::uint64_t>(1) << (33 - bits);
        if ((start & (size - 1)) != 0 || start + size - 1 > end) break;
        --bits;
      }
      std::cout << "ip_cidr " << ((start >> 24) & 255) << "." << ((start >> 16) & 255)
                << "." << ((start >> 8) & 255) << "." << (start & 255) << "/" << bits << "\n";
      start += static_cast<std::uint64_t>(1) << (32 - bits);
    }
  }
  std::cerr << "srs-list: domains=" << keys.size() << " keywords=" << content.keywords.size()
            << " cidr_ranges=" << content.ranges.size() << " skipped_rules=" << content.skipped_rules
            << " skipped_items=" << content.skipped_items << "\n";
  return std::cout ? 0 : 1;
}


bool Arguments(int argc, char** argv, std::string* config,
               pcli::windows::TunOptions* options, bool tun) {
  bool target_seen = false;
  bool log_level_seen = false;
  pcli::log::Level log_level = pcli::log::kInfo;
  bool dns_seen = false;
  bool pin_seen = false;
  for (int i = 2; i < argc; ++i) {
    const std::string key = argv[i];
    if (tun && key == "--auto-route") {
      if (options->auto_route || target_seen) return false;
      options->auto_route = true;
      options->override_fields |= pcli::route::WindowsTunConfig::kMode;
      continue;
    }
    if (i + 1 == argc) return false;
    if (key == "--config" && config->empty()) {
      *config = argv[i + 1];
    } else if (key == "--log-level" || key == "-l") {
      if (!pcli::log::ParseLevel(argv[i + 1], &log_level)) {
        return false;
      }
      log_level_seen = true;
    } else if (tun && key == "--dev") {
      options->name = argv[i + 1];
      options->override_fields |= pcli::route::WindowsTunConfig::kTun;
    } else if (tun && key == "--address") {
      options->address = argv[i + 1];
      options->override_fields |= pcli::route::WindowsTunConfig::kAddress;
    } else if (tun && key == "--target" && !target_seen && !options->auto_route) {
      if (argv[i + 1][0] == '\0') return false;
      options->target = argv[i + 1];
      target_seen = true;
      options->override_fields |= pcli::route::WindowsTunConfig::kMode;
    } else if (key == "--egress-index" && !pin_seen) {
      if (argv[i + 1][0] == '\0') return false;
      options->egress = argv[i + 1];
      pin_seen = true;
      options->override_fields |= pcli::route::WindowsTunConfig::kEgress;
    } else if (key == "--egress-guid" && !pin_seen) {
      if (argv[i + 1][0] == '\0') return false;
      options->egress_guid = argv[i + 1];
      pin_seen = true;
      options->override_fields |= pcli::route::WindowsTunConfig::kEgress;
    } else if (tun && key == "--dns-server" && !dns_seen) {
      options->dns_server = argv[i + 1];
      dns_seen = true;
      options->override_fields |= pcli::route::WindowsTunConfig::kDns;
    } else if (tun && key == "--timeout") {
      const std::string value = argv[i + 1];
      unsigned seconds = 0;
      if (value.empty()) return false;
      for (std::size_t j = 0; j < value.size(); ++j) {
        if (value[j] < '0' || value[j] > '9' ||
            seconds > (3600u - static_cast<unsigned>(value[j] - '0')) / 10u) return false;
        seconds = seconds * 10u + static_cast<unsigned>(value[j] - '0');
      }
      options->timeout_seconds = seconds;
    } else {
      return false;
    }
    ++i;
  }
  if (config->empty()) return false;
  if (tun && !options->auto_route && !target_seen) return false;
  if (log_level_seen) pcli::log::SetCliLevel(log_level);
  return true;
}


struct QuicPools {
#if defined(PCLI_HAS_HYSTERIA2)
  pcli::hy2::Pool* hy2 = nullptr;
#endif
#if defined(PCLI_HAS_HY2MESH)
  pcli::hy2m::Pool* hy2m = nullptr;
#endif
#if defined(PCLI_HAS_TUIC)
  pcli::tuic::Pool* tuic = nullptr;
#endif
};

void BindPools(pcli::stack::MixedInbound* mixed, const QuicPools& pools, const std::string& egress) {
  if (mixed == nullptr) return;
  mixed->SetEgress(egress);
#if defined(PCLI_HAS_HYSTERIA2)
  if (pools.hy2 != nullptr) {
    pools.hy2->SetEgress(egress);
    mixed->SetHy2Pool(pools.hy2);
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (pools.hy2m != nullptr) {
    pools.hy2m->SetEgress(egress);
    mixed->SetHy2mPool(pools.hy2m);
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (pools.tuic != nullptr) {
    pools.tuic->SetEgress(egress);
    mixed->SetTuicPool(pools.tuic);
  }
#endif
}

bool RebuildMixed(pcli::route::Table* table, pcli::windows::ReloadControl* reload,
                  std::unique_ptr<pcli::stack::MixedInbound>* mixed,
                  const QuicPools& pools, const std::string& egress) {
  mixed->reset();
  reload->Exchange();
  mixed->reset(new pcli::stack::MixedInbound());
  BindPools(mixed->get(), pools, egress);
  if ((*mixed)->Open(table) && (*mixed)->Active()) {
    reload->Accept();
    return true;
  }
  mixed->reset();
  reload->Exchange();
  mixed->reset(new pcli::stack::MixedInbound());
  BindPools(mixed->get(), pools, egress);
  const bool restored = (*mixed)->Open(table) && (*mixed)->Active();
  if (!restored) mixed->reset();
  reload->Reject(restored ? "candidate mixed listeners failed; old configuration/listeners restored" :
      "candidate mixed listeners failed; old configuration retained, DATA PLANE STOPPED; old listeners could not reopen");
  return restored;
}

int Run(pcli::route::Table* table, const pcli::windows::TunOptions& options) {
#if defined(PCLI_HAS_HYSTERIA2)
  pcli::hy2::Pool hy2;
#endif
#if defined(PCLI_HAS_HY2MESH)
  pcli::hy2m::Pool hy2m;
#endif
#if defined(PCLI_HAS_TUIC)
  pcli::tuic::Pool tuic;
#endif

  QuicPools pools;
#if defined(PCLI_HAS_HYSTERIA2)
  pools.hy2 = &hy2;
#endif
#if defined(PCLI_HAS_HY2MESH)
  pools.hy2m = &hy2m;
#endif
#if defined(PCLI_HAS_TUIC)
  pools.tuic = &tuic;
#endif

  if (table == nullptr) return 1;
  if (table->Chains().empty() && !table->PrepareChains()) {
    std::cerr << "Windows chain relay preparation failed\n";
    return 1;
  }
  std::string current_egress = options.egress;
  std::unique_ptr<pcli::stack::MixedInbound> mixed(new pcli::stack::MixedInbound());
  BindPools(mixed.get(), pools, current_egress);
  if (!mixed->Open(table) || !mixed->Active()) {
    std::cerr << "Windows mixed failed to open listeners\n";
    return 1;
  }
  pcli::windows::ReloadControl reload(table, nullptr);
  if (!reload.Open(options)) return 1;
  reload.SetEgress(current_egress);
  if (!SetConsoleCtrlHandler(OnConsole, TRUE)) {
    std::cerr << "Windows console handler failed error=" << GetLastError() << "\n";
    return 1;
  }
  std::cout << "pcli mixed ready (Windows TCP; no TUN)\n" << std::flush;
  std::vector<pcli::net::PollFd> sockets;
  std::uint32_t cfg_epoch = table->ConfigEpoch();
  int rc = 0;
  while (InterlockedCompareExchange(&g_stop, 0, 0) == 0 && !pcli::stack::StopRequested()) {
    reload.RequireRebuild(!mixed);
    if (reload.Poll()) {
      if (!RebuildMixed(table, &reload, &mixed, pools, current_egress)) {
        rc = 1;
      }
    }
    if (pcli::stack::ConvergeConfig(table, &cfg_epoch,
#if defined(PCLI_HAS_HYSTERIA2)
                                    pools.hy2,
#else
                                    nullptr,
#endif
#if defined(PCLI_HAS_TUIC)
                                    pools.tuic,
#else
                                    nullptr,
#endif
                                    nullptr)) {
#if defined(PCLI_HAS_HY2MESH)
      if (pools.hy2m != nullptr) {
        std::vector<std::pair<std::uint32_t, std::uint16_t>> eps;
        table->QuicEndpoints(&eps);
        pools.hy2m->Prune(eps);
      }
#endif
    }
    if (!reload.NextOptions().egress.empty() && reload.NextOptions().egress != current_egress) {
      current_egress = reload.NextOptions().egress;
      BindPools(mixed.get(), pools, current_egress);
      reload.SetEgress(current_egress);
    }
    sockets.clear();
    if (mixed) mixed->FillPoll(&sockets);
#if defined(PCLI_HAS_HYSTERIA2)
    hy2.AppendPoll(&sockets);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m.AppendPoll(&sockets);
#endif
#if defined(PCLI_HAS_TUIC)
    tuic.AppendPoll(&sockets);
#endif
    reload.Api().FillPoll(&sockets);
    pcli::windows::FillOwnerWake(&sockets);
    int requested = mixed ? mixed->WaitMs() : -1;
#if defined(PCLI_HAS_HYSTERIA2)
    {
      const int hw = hy2.WaitMs();
      if (hw >= 0 && (requested < 0 || hw < requested)) requested = hw;
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    {
      const int hmw = hy2m.WaitMs();
      if (hmw >= 0 && (requested < 0 || hmw < requested)) requested = hmw;
    }
#endif
#if defined(PCLI_HAS_TUIC)
    {
      const int tw = tuic.WaitMs();
      if (tw >= 0 && (requested < 0 || tw < requested)) requested = tw;
    }
#endif
    int wait = requested < 0 ? 200 : (std::min)(requested, 200);
    reload.Api().ClampWait(&wait);
    if (pcli::net::Poll(sockets.empty() ? nullptr : &sockets[0], sockets.size(), wait) < 0) {
      const int error = pcli::net::LastSocketError();
      if (pcli::net::SocketInterrupted(error)) continue;
      std::cerr << "Windows socket wait failed error=" << error << "\n";
      rc = 1;
      break;
    }
    pcli::stack::DrainStopWake();
#if defined(PCLI_HAS_HYSTERIA2)
    hy2.DriveAll(&sockets);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m.DriveAll(&sockets);
#endif
#if defined(PCLI_HAS_TUIC)
    tuic.DriveAll(&sockets);
#endif
    if (mixed) mixed->Dispatch(sockets);
    reload.Api().Drive(sockets);
#if defined(PCLI_HAS_HYSTERIA2)
    hy2.DriveAll(nullptr, false);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m.DriveAll(nullptr, false);
#endif
#if defined(PCLI_HAS_TUIC)
    tuic.DriveAll(nullptr, false);
#endif
  }
  if (mixed) mixed->DropAll();
#if defined(PCLI_HAS_HYSTERIA2)
  hy2.DropAll();
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m.DropAll();
#endif
#if defined(PCLI_HAS_TUIC)
  tuic.DropAll();
#endif
  SetConsoleCtrlHandler(OnConsole, FALSE);
  std::cout << "pcli mixed stopped\n";
  return rc;
}

}  // namespace

int Main(int argc, char** argv) {
  std::cout.setf(std::ios::unitbuf);
  if (argc >= 2 && std::string(argv[1]) == "--internal-dns-guard")
    return pcli::windows::RunDnsGuard(argc, argv);
  if (argc == 4 && std::string(argv[1]) == "reload" && std::string(argv[2]) == "--pid")
    return pcli::windows::SignalReload(argv[3]);
  if (argc == 2 && std::string(argv[1]) == "dns-recover") {
    const DWORD error = pcli::windows::RecoverDns();
    if (error == NO_ERROR) {
      std::cout << "DNS recovery complete (no routes or Wintun changed)\n";
      return 0;
    }
    std::cerr << "DNS recovery failed: error=" << error
              << "; pending journal retained; run from an elevated terminal\n";
    return 1;
  }
  if (argc >= 2 && std::string(argv[1]) == "convert") return Convert(argc, argv);
  if (argc >= 2 && std::string(argv[1]) == "srs-list") return SrsList(argc, argv);
  if (argc == 2) {
    const std::string command = argv[1];
    if (command == "version") {
      std::cout << pcli::kVersionString << "\n";
      return 0;
    }
    if (command == "protocols") {
      const std::vector<std::string> types = pcli::outbound::Registry::Instance().BuiltTypes();
      for (std::size_t i = 0; i < types.size(); ++i) {
        std::cout << types[i] << "\n";
      }
      return 0;
    }
    if (command == "--help" || command == "-h") {
      Usage();
      return 0;
    }
  }
  const std::string command = argc > 1 ? argv[1] : "";
  if (command != "check" && command != "mixed" && command != "check-tun" && command != "tun") {
    Usage();
    return 2;
  }
  std::string config;
  pcli::windows::TunOptions options;
  if (!Arguments(argc, argv, &config, &options, command == "tun")) {
    Usage();
    return 2;
  }
  pcli::net::SocketRuntime sockets;
  if (!sockets.Ok()) {
    std::cerr << "WSAStartup failed error=" << sockets.Error() << "\n";
    return 1;
  }
  if ((command == "tun" || command == "mixed") && !pcli::stack::OpenStopWake()) {
    std::cerr << "Windows owner wake socket initialization failed\n";
    return 1;
  }
  pcli::route::Table table;
  if (!table.LoadFile(config) ||
      !pcli::windows::ConfigCapabilities(table, command == "tun" || command == "check-tun")) {
    return 1;
  }
  if ((command == "tun" || command == "mixed") && !table.PrepareChains()) {
    std::cerr << "Windows chain relay preparation failed\n";
    return 1;
  }
  if (command == "tun") return pcli::windows::RunTun(&table, options);
  return command == "mixed" ? Run(&table, options) : 0;
}

int wmain(int argc, wchar_t** wide) {
  std::vector<std::string> storage;
  std::vector<char*> arguments;
  storage.reserve(static_cast<std::size_t>(argc));
  arguments.reserve(static_cast<std::size_t>(argc) + 1);
  for (int i = 0; i < argc; ++i) {
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide[i], -1,
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
      std::cerr << "invalid Unicode command line error=" << GetLastError() << "\n";
      return 2;
    }
    std::string value(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide[i], -1,
                            &value[0], size, nullptr, nullptr) != size) return 2;
    value.resize(static_cast<std::size_t>(size - 1));
    storage.push_back(std::move(value));
  }
  for (std::string& value : storage) arguments.push_back(&value[0]);
  arguments.push_back(nullptr);
  return Main(argc, arguments.data());
}
