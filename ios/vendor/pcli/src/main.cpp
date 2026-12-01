#if defined(PCLI_HAS_WIREGUARD)
#if defined(PCLI_HAS_XHTTP)
#include "pcli/net/xhttp.hpp"
#endif
#include "pcli/protocol/wireguard.hpp"
#endif
#include "pcli/stack/wg_nat.hpp"
#include "pcli/net/icmp.hpp"
#include "pcli/net/packet.hpp"
#include "pcli/outbound/registry.hpp"
#include "pcli/route/geogen.hpp"
#include "pcli/route/singbox.hpp"
#include "pcli/route/srs.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/probe.hpp"
#include "pcli/stack/mem_tune.hpp"
#include "pcli/stack/egress.hpp"
#include "pcli/stack/kind.hpp"
#include "pcli/stack/stop.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/netstack/budget.hpp"
#include "pcli/stack/netstack/engine.hpp"
#include "pcli/stack/udp_nat.hpp"
#include "pcli/stack/stack_system.hpp"
#include "pcli/stack/tcp_direct.hpp"
#include "pcli/stack/wire.hpp"
#include "pcli/stack/debug_hub.hpp"
#include "pcli/sub/import.hpp"
#include "pcli/tun/device.hpp"
#include "pcli/version.hpp"
#include "pcli/log.hpp"
#if defined(PCLI_HAS_QUIC)
#include "pcli/net/h3.hpp"
#include "pcli/net/quic.hpp"
#endif
#if defined(PCLI_HAS_MPQUIC)
#include "pcli/net/mpq.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
#include "pcli/net/hy2m_lite.hpp"
#endif
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif
#if defined(PCLI_HAS_V2RAY_API)
#include "pcli/net/hpack.hpp"
#endif

#include <arpa/inet.h>
#include <dirent.h>
#include <unistd.h>

#include <csignal>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <iostream>
#include <string>
#include <vector>

namespace {

volatile std::sig_atomic_t g_stop = 0;

void OnSignal(int) {
  g_stop = 1;
  pcli::stack::RequestStop();
}

void OnHupSignal(int) {
  pcli::stack::RequestReload();
}

void PrintUsage() {
  std::cerr << "pcli " << pcli::kVersionString << "\n"
            << "usage:\n"
            << "  pcli version\n"
            << "  pcli protocols\n"
            << "  pcli self-check\n"
            << "  pcli tun-dump [--dev NAME]\n"
            << "  pcli tun-ping [--dev NAME]\n"
            << "  pcli mixed --config FILE (listeners only; no TUN or host route changes)\n"
            << "  pcli tun-direct [--dev NAME] [--config FILE] [--log-level LEVEL]\n"
            << "      [--netstack-pool SIZE] [--netstack-conn SIZE]\n"
            << "      [--netstack-busy-rwnd]\n"
            << "  pcli check --config FILE [--log-level LEVEL] [--self-check]\n"
            << "      [--netstack-pool SIZE] [--netstack-conn SIZE]\n"
            << "  pcli probe --config FILE\n"
            << "  pcli route --config FILE [--ip A.B.C.D] [--domain NAME] [--port N] [--src A.B.C.D]\n"
            << "             [--sport N] [--network tcp|udp] [--protocol tls|http|quic|dns] [--explain]\n"
            << "             [--inbound-listen IPv4:PORT] (mixed_extra bound outbound trial)\n"
            << "  pcli sub --in FILE [--out FILE]\n"
            << "  pcli convert --in FILE [--to pcli|singbox] [--out FILE] [--compact]\n"
            << "  pcli srs-list --in FILE.srs\n"
            << "  pcli geogen --from-dat FILE --list NAME -o FILE\n"
            << "  pcli geogen --from-mmdb FILE --cc CC -o FILE\n"
            << "  pcli dns NAME\n"
            << "  pcli debug [--addr 127.0.0.1:19099] [--interval 1] [--count 0] [--json]\n";
}

int CmdVersion() {
  std::cout << pcli::kVersionString << '\n';
  return 0;
}

int CmdProtocols() {
  const std::vector<std::string> types =
      pcli::outbound::Registry::Instance().BuiltTypes();
  if (types.empty()) {
    std::cout << "(none)\n";
    return 0;
  }
  for (std::size_t i = 0; i < types.size(); ++i) {
    std::cout << types[i] << '\n';
  }
#if defined(PCLI_HAS_CLASH_API)
  std::cout << "clash_api\n";
#endif
#if defined(PCLI_HAS_V2RAY_API)
  std::cout << "v2ray_api\n";
#endif
  return 0;
}

bool TakeSizeFlag(const std::vector<std::string>& args, const std::string& key,
                  std::uint32_t* out) {
  for (std::size_t i = 1; i < args.size(); ++i) {
    if (args[i] != key) {
      continue;
    }
    if (out == 0 || i + 1 >= args.size() || !pcli::stack::netstack::ParseByteSize(args[i + 1], out)) {
      std::cerr << key << " must be a size like 8m or 256k\n";
      return false;
    }
    return true;
  }
  return true;
}

bool FlagsFit(std::uint32_t pool, std::uint32_t conn) {
  if (pool == 0 && conn == 0) {
    return true;
  }
  pcli::stack::netstack::PoolBudget budget;
  if (!pcli::stack::netstack::FitBudget(pool, conn, &budget)) {
    std::cerr << pcli::stack::netstack::BudgetRangeText() << "\n";
    return false;
  }
  return true;
}

void PrintCliBudget(std::uint32_t pool, std::uint32_t conn) {
  pcli::stack::netstack::PoolBudget budget;
  if (!pcli::stack::netstack::FitBudget(pool, conn, &budget)) {
    return;
  }
  char pool_text[16];
  char conn_text[16];
  pcli::stack::netstack::FormatByteSize(budget.pool_bytes, pool_text, sizeof(pool_text));
  pcli::stack::netstack::FormatByteSize(budget.conn_bytes, conn_text, sizeof(conn_text));
  std::cout << "cli pool=" << pool_text << " conn=" << conn_text << "\n";
}

std::string Opt(const std::vector<std::string>& args, const std::string& key) {
  for (std::size_t i = 1; i < args.size(); ++i) {
    if (args[i] == key && i + 1 < args.size()) {
      return args[i + 1];
    }
  }
  return std::string();
}

bool HasFlag(const std::vector<std::string>& args, const std::string& key) {
  for (std::size_t i = 1; i < args.size(); ++i) {
    if (args[i] == key) {
      return true;
    }
  }
  return false;
}

bool TakeLogLevel(const std::vector<std::string>& args) {
  std::string val = Opt(args, "--log-level");
  if (val.empty()) {
    val = Opt(args, "-l");
  }
  if (val.empty()) {
    return true;
  }
  pcli::log::Level lvl;
  if (!pcli::log::ParseLevel(val, &lvl)) {
    std::cerr << "log level must be debug, info, warn, or error\n";
    return false;
  }
  pcli::log::SetCliLevel(lvl);
  return true;
}

void PrintDecision(const std::string& label, const pcli::route::Decision& decision) {
  std::cout << label << " -> " << decision.outbound << " " << decision.type
            << (decision.allow ? " allow" : " reject");
  if (!decision.domain.empty()) {
    std::cout << " " << decision.domain;
  }
  std::cout << "\n";
}

/// --explain：再打一行命中的规则和经过的组，例如 `rule 7 RuleSet rs-netflix via=group-x`、`rule final`。
void PrintExplain(const pcli::route::Table& table, const pcli::route::Decision& decision) {
  std::cout << "rule ";
  pcli::route::RuleInfo info;
  if (decision.rule == pcli::route::Table::kRuleFinal) {
    std::cout << "final";
  } else if (decision.rule == pcli::route::Table::kRuleGlobal) {
    std::cout << "global";
  } else if (decision.rule == pcli::route::Table::kRuleDirect) {
    std::cout << "direct-mode";
  } else if (decision.rule >= 0 && table.RuleAt(static_cast<std::size_t>(decision.rule), &info)) {
    std::cout << decision.rule << " " << info.type << " " << (info.payload.empty() ? "-" : info.payload);
  } else {
    std::cout << "?";
  }
  std::cout << " via=" << (decision.via.empty() ? "-" : decision.via) << "\n";
}

int CmdProbe(const std::vector<std::string>& args) {
  const std::string path = Opt(args, "--config");
  if (path.empty()) {
    std::cerr << "probe needs --config\n";
    return 2;
  }
  pcli::route::Table table;
  if (!table.LoadFile(path, true)) {
    return 1;
  }
  int ms = 0;
  if (!pcli::stack::ProbeGenerate204(table, &ms)) {
    std::cerr << "probe failed\n";
    return 1;
  }
  std::cout << "ms=" << ms << std::endl;
  return 0;
}

int CmdCheck(const std::vector<std::string>& args) {
  const std::string path = Opt(args, "--config");
  if (path.empty()) {
    std::cerr << "check needs --config\n";
    return 2;
  }
  std::uint32_t pool = 0;
  std::uint32_t conn = 0;
  if (!TakeSizeFlag(args, "--netstack-pool", &pool) ||
      !TakeSizeFlag(args, "--netstack-conn", &conn) || !FlagsFit(pool, conn)) {
    return 2;
  }
  pcli::route::Table table;
  if (!table.LoadFile(path)) {
    return 1;
  }
  if (pool != 0 || conn != 0) {
    const std::uint32_t use_pool = pool != 0 ? pool : table.NetstackPool();
    const std::uint32_t use_conn = conn != 0 ? conn : table.NetstackConn();
    if (!FlagsFit(use_pool, use_conn)) {
      return 1;
    }
    PrintCliBudget(use_pool, use_conn);
  }
#if defined(PCLI_HAS_HY2MESH)
  if (HasFlag(args, "--self-check")) {
    pcli::route::OutboundInfo info;
    for (std::size_t i = 0; i < table.OutboundCount(); ++i) {
      if (table.OutboundAt(i, &info) && info.type == "hysteria2mesh") {
        if (!pcli::hy2m::FullSelfCheck()) {
          return 1;
        }
        break;
      }
    }
  }
#endif
  return 0;
}

/// pcli route 的 --port / --src / --sport / --network / --protocol（规则条件）。失败返回 false。
bool RouteFlowArgs(const std::vector<std::string>& args, pcli::route::FlowInfo* flow) {
  const std::string port = Opt(args, "--port");
  const std::string src = Opt(args, "--src");
  const std::string sport = Opt(args, "--sport");
  const std::string net = Opt(args, "--network");
  const std::string proto = Opt(args, "--protocol");
  flow->dst_port = static_cast<std::uint16_t>(std::atoi(port.c_str()));
  flow->src_port = static_cast<std::uint16_t>(std::atoi(sport.c_str()));
  if (!src.empty()) {
    in_addr a;
    if (inet_pton(AF_INET, src.c_str(), &a) != 1) {
      std::cerr << "bad --src\n";
      return false;
    }
    flow->src_be = a.s_addr;
  }
  if (net == "tcp") {
    flow->network = pcli::route::kFlowNetTcp;
  } else if (net == "udp") {
    flow->network = pcli::route::kFlowNetUdp;
  } else if (!net.empty()) {
    std::cerr << "--network must be tcp or udp\n";
    return false;
  }
  if (proto == "tls") {
    flow->protocol = pcli::route::kFlowProtoTls;
  } else if (proto == "http") {
    flow->protocol = pcli::route::kFlowProtoHttp;
  } else if (proto == "quic") {
    flow->protocol = pcli::route::kFlowProtoQuic;
  } else if (proto == "dns") {
    flow->protocol = pcli::route::kFlowProtoDns;
  } else if (!proto.empty()) {
    std::cerr << "--protocol must be tls, http, quic or dns\n";
    return false;
  }
  return true;
}

int CmdRoute(const std::vector<std::string>& args) {
  const std::string path = Opt(args, "--config");
  if (path.empty()) {
    std::cerr << "route needs --config\n";
    return 2;
  }
  pcli::route::Table table;
  if (!table.LoadFile(path, true)) {
    return 1;
  }
  const std::string ip = Opt(args, "--ip");
  const std::string domain = Opt(args, "--domain");
  pcli::route::FlowInfo flow;
  if (!RouteFlowArgs(args, &flow)) {
    return 2;
  }
  const std::string inbound = Opt(args, "--inbound-listen");
  bool inbound_requested = false;
  for (std::size_t i = 0; i < args.size(); ++i) {
    inbound_requested = inbound_requested || args[i] == "--inbound-listen";
  }
  if (inbound_requested) {
    if (inbound.empty() || (ip.empty() && domain.empty())) {
      std::cerr << "inbound trial needs --inbound-listen and --ip or --domain\n";
      return 2;
    }
    if (!ip.empty()) {
      in_addr addr;
      if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
        std::cerr << "bad ip\n";
        return 2;
      }
    }
    const std::size_t colon = inbound.rfind(':');
    unsigned inbound_port = 0;
    if (colon == std::string::npos || colon == 0 || colon + 1 == inbound.size()) {
      std::cerr << "bad --inbound-listen\n";
      return 2;
    }
    for (std::size_t i = colon + 1; i < inbound.size(); ++i) {
      if (inbound[i] < '0' || inbound[i] > '9' ||
          inbound_port > (65535u - static_cast<unsigned>(inbound[i] - '0')) / 10u) {
        std::cerr << "bad inbound port\n";
        return 2;
      }
      inbound_port = inbound_port * 10u + static_cast<unsigned>(inbound[i] - '0');
    }
    if (inbound_port == 0) {
      std::cerr << "bad inbound port\n";
      return 2;
    }
    const std::vector<pcli::route::Table::MixedExtra>& extras = table.MixedExtras();
    for (std::size_t i = 0; i < extras.size(); ++i) {
      if (extras[i].port != static_cast<int>(inbound_port) ||
          inbound.compare(0, colon, extras[i].host) != 0) {
        continue;
      }
      if (extras[i].outbound.empty()) {
        std::cerr << "inbound trial requires a bound outbound\n";
        return 2;
      }
      // This is the same decision path used by a forced mixed listener.
      const pcli::route::Decision d = table.DecideOutbound(extras[i].outbound, domain);
      std::cout << "inbound " << inbound << "\n";
      PrintDecision(ip.empty() ? domain : ip, d);
      PrintExplain(table, d);
      return 0;
    }
    std::cerr << "inbound listener not found\n";
    return 2;
  }
  bool explain = false;
  for (std::size_t i = 0; i < args.size(); ++i) {
    explain = explain || args[i] == "--explain";
  }
  if (!domain.empty() && ip.empty()) {
    const pcli::route::Decision d = table.DecideDomain(domain, flow);
    PrintDecision(domain, d);
    if (explain) {
      PrintExplain(table, d);
    }
    if (!d.rule_hit && table.UnknownDomainMode() != pcli::route::kUnknownProxy) {
      std::cout << "unknown_domain " << pcli::route::UnknownDomainName(table.UnknownDomainMode())
                << "\n";
    }
    if (table.HasDnsRules()) {
      const pcli::route::DnsChoice c = table.DecideDns(domain);
      std::cout << "dns " << domain << " -> " << c.server << (c.hit ? " hit" : " final");
      if (!c.check_sets.empty()) {
        std::cout << " answer_ip=";
        for (std::size_t i = 0; i < c.check_sets.size(); ++i) {
          std::cout << (i == 0 ? "" : ",") << c.check_sets[i];
        }
        std::cout << " else=" << c.fallback;
      }
      std::cout << "\n";
    }
    return 0;
  }
  if (ip.empty()) {
    std::cerr << "route needs --ip or --domain\n";
    return 2;
  }
  in_addr addr;
  if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
    std::cerr << "bad ip\n";
    return 2;
  }
  if (!domain.empty()) {
    table.Learn(addr.s_addr, domain);
  }
  const pcli::route::Decision d = table.Decide(addr.s_addr, flow);
  PrintDecision(ip, d);
  if (explain) {
    PrintExplain(table, d);
  }
  return 0;
}

/// pcli srs-list --in FILE.srs：列出 sing-box 规则集里 pcli 认得的条目，一行一条。
/// `domain X`（精确）、`domain_suffix X`（含 X 本身）、`domain_keyword X`、`ip_cidr A.B.C.D/N`。
/// 插件用它把规则集的域名转成 dnsmasq nftset。
int CmdSrsList(const std::vector<std::string>& args) {
  const std::string path = Opt(args, "--in");
  if (path.empty()) {
    std::cerr << "srs-list needs --in FILE.srs\n";
    return 2;
  }
  std::ifstream in(path.c_str(), std::ios::binary);
  if (!in) {
    std::cerr << "srs-list: open failed: " << path << "\n";
    return 1;
  }
  const std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  const std::uint8_t* data = reinterpret_cast<const std::uint8_t*>(raw.data());
  pcli::route::SrsContent content;
  pcli::route::SetRuleSetKeepV6(true);  // 列表工具总是显示 v6 段。
  if (!pcli::route::LooksLikeSrs(data, raw.size()) ||
      !pcli::route::ParseSrs(data, raw.size(), &content)) {
    std::cerr << "srs-list: not a valid .srs: " << path << "\n";
    return 1;
  }
  std::vector<std::string> keys;
  for (std::size_t i = 0; i < content.domain_sets.size(); ++i) {
    content.domain_sets[i].Keys(&keys);
  }
  for (std::size_t i = 0; i < keys.size(); ++i) {
    const std::string& k = keys[i];
    if (k[0] == '+') {
      std::cout << "domain_suffix " << k.substr(1) << "\n";
    } else if (k[0] == '.') {
      std::cout << "domain_suffix " << k.substr(1) << "\n";
    } else {
      std::cout << "domain " << k << "\n";
    }
  }
  for (std::size_t i = 0; i < content.keywords.size(); ++i) {
    std::cout << "domain_keyword " << content.keywords[i] << "\n";
  }
  pcli::route::MergeIpRanges6(&content.ranges6);
  for (std::size_t i = 0; i < content.ranges6.size(); ++i) {
    char a[INET6_ADDRSTRLEN] = {0};
    char b[INET6_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET6, content.ranges6[i].start, a, sizeof(a));
    inet_ntop(AF_INET6, content.ranges6[i].end, b, sizeof(b));
    std::cout << "ip_range6 " << a << "-" << b << "\n";
  }
  pcli::route::MergeIpRanges(&content.ranges);
  for (std::size_t i = 0; i < content.ranges.size(); ++i) {
    // 区间拆成 CIDR：每步取起点对齐、又不越过终点的最大块。
    std::uint64_t start = content.ranges[i].start;
    const std::uint64_t end = content.ranges[i].end;
    while (start <= end) {
      int bits = 32;
      while (bits > 0) {
        const std::uint64_t size = static_cast<std::uint64_t>(1) << (33 - bits);
        if ((start & (size - 1)) != 0 || start + size - 1 > end) {
          break;
        }
        --bits;
      }
      std::cout << "ip_cidr " << ((start >> 24) & 255) << "." << ((start >> 16) & 255) << "."
                << ((start >> 8) & 255) << "." << (start & 255) << "/" << bits << "\n";
      start += static_cast<std::uint64_t>(1) << (32 - bits);
    }
  }
  std::cerr << "srs-list: domains=" << keys.size() << " keywords=" << content.keywords.size()
            << " cidr_ranges=" << content.ranges.size()
            << " skipped_rules=" << content.skipped_rules
            << " skipped_items=" << content.skipped_items << "\n";
  return 0;
}

/// pcli convert --in FILE [--to pcli|singbox] [--out FILE] [--compact]：sing-box ↔ pcli 原生格式。
/// 告警打到 stderr；--compact 输出一行无空白的 JSON（插件脚本 grep 用）。
int CmdConvert(const std::vector<std::string>& args) {
  const std::string path = Opt(args, "--in");
  const std::string to = Opt(args, "--to").empty() ? "pcli" : Opt(args, "--to");
  if (path.empty() || (to != "pcli" && to != "singbox")) {
    std::cerr << "convert needs --in FILE [--to pcli|singbox] [--out FILE]\n";
    return 2;
  }
  std::ifstream in(path.c_str());
  if (!in) {
    std::cerr << "convert: open failed: " << path << "\n";
    return 1;
  }
  std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  pcli::json::Json native;
  std::vector<std::string> warns;
  bool is_singbox = false;
  if (!pcli::route::singbox::ParseAny(text, &native, &warns, &is_singbox)) {
    for (std::size_t i = 0; i < warns.size(); ++i) {
      std::cerr << "warn: " << warns[i] << "\n";
    }
    std::cerr << "convert: config json invalid\n";
    return 1;
  }
  pcli::json::Json result = native;
  if (to == "singbox") {
    // wg_conf 是插件目录里的 wg-quick 文件，sing-box 要内联的密钥。
    const std::size_t slash = path.rfind('/');
    pcli::route::singbox::InlineWgConf(&native, slash == std::string::npos ? std::string(".")
                                                                           : path.substr(0, slash),
                                       &warns);
  }
  if (to == "singbox" && !pcli::route::singbox::ToSingbox(native, &result, &warns)) {
    std::cerr << "convert: to singbox failed\n";
    return 1;
  }
  for (std::size_t i = 0; i < warns.size(); ++i) {
    std::cerr << "warn: " << warns[i] << "\n";
  }
  bool compact = false;
  for (std::size_t i = 0; i < args.size(); ++i) {
    compact = compact || args[i] == "--compact";
  }
  const std::string body = compact ? pcli::route::singbox::DumpCompact(result)
                                   : pcli::route::singbox::Dump(result);
  const std::string out_path = Opt(args, "--out");
  if (out_path.empty()) {
    std::cout << body;
    return 0;
  }
  std::ofstream out(out_path.c_str(), std::ios::binary | std::ios::trunc);
  if (!out || !(out << body)) {
    std::cerr << "convert: write failed: " << out_path << "\n";
    return 1;
  }
  return 0;
}

int CmdSub(const std::vector<std::string>& args) {
  const std::string path = Opt(args, "--in");
  if (path.empty()) {
    std::cerr << "sub needs --in\n";
    return 2;
  }
  std::string json;
  pcli::sub::Stats stats;
  if (!pcli::sub::ImportFile(path, &json, &stats)) {
    return 1;
  }
  const std::string out = Opt(args, "--out");
  if (out.empty()) {
    std::cout << json;
    return 0;
  }
  std::ofstream file(out.c_str());
  if (!file) {
    std::cerr << "sub out open failed\n";
    return 1;
  }
  file << json;
  return 0;
}

int CmdDns(const std::vector<std::string>& args) {
  if (args.size() < 2) {
    std::cerr << "dns needs a name\n";
    return 2;
  }
  std::vector<std::string> addrs;
  if (!pcli::route::ResolveV4(args[1], &addrs)) {
    std::cerr << "resolve failed\n";
    return 1;
  }
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    std::cout << addrs[i] << "\n";
  }
  return 0;
}

std::string DevName(const std::vector<std::string>& args) {
  std::string name = "pcli0";
  for (std::size_t i = 1; i < args.size(); ++i) {
    if (args[i] == "--dev" && i + 1 < args.size()) {
      name = args[i + 1];
      ++i;
    }
  }
  return name;
}

int OpenTun(const std::string& name, pcli::tun::Device* out, bool offload) {
  pcli::tun::OpenOpts opts;
  opts.name = name;
  opts.offload = offload;
  pcli::Result<pcli::tun::Device> opened = pcli::tun::Device::Open(opts);
  if (!opened.Ok()) {
    std::cerr << "open tun failed: " << opened.Error().message() << '\n';
    return 1;
  }
  *out = opened.Take();
  return 0;
}

/// netstack / mini_userspace 栈：读 --netstack-* 后跑到退出。
int RunTunStack(pcli::tun::Device* device, const std::string& config,
                pcli::stack::StackKind kind, const std::vector<std::string>& args) {
  pcli::stack::netstack::RunOpt run;
  if (!TakeSizeFlag(args, "--netstack-pool", &run.pool_bytes) ||
      !TakeSizeFlag(args, "--netstack-conn", &run.conn_bytes) ||
      !FlagsFit(run.pool_bytes, run.conn_bytes)) {
    return 2;
  }
  for (std::size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--netstack-busy-rwnd") {
      run.busy_rwnd = 1;
    }
  }
  if (kind == pcli::stack::kStackNetstack) {
    return pcli::stack::netstack::Run(device, config, run);
  }
  return pcli::stack::RunTcpDirect(device, config);
}

/// 原地重启后新进程靠这个环境变量知道 TUN 是上一个进程留下的持久网卡。
const char kReattachEnv[] = "PCLI_TUN_REATTACH";

/// clash_api /restart：栈已正常退出。把 TUN 设成持久（pcli0 连同 start.sh 配的地址、
/// 表 2022 路由都不消失），关掉其余 fd，再 execv 自己：pid 不变，重读配置文件。
int ReexecSelf(pcli::tun::Device* device, char** argv) {
  if (!device->SetPersist(true)) {
    std::cerr << "restart: TUNSETPERSIST failed, exit instead\n";
    return 1;
  }
  ::setenv(kReattachEnv, "1", 1);
  std::vector<int> fds;
  DIR* dir = ::opendir("/proc/self/fd");
  if (dir != 0) {
    const int self = ::dirfd(dir);
    for (dirent* e = ::readdir(dir); e != 0; e = ::readdir(dir)) {
      const int fd = std::atoi(e->d_name);
      if (fd > 2 && fd != self) {
        fds.push_back(fd);
      }
    }
    ::closedir(dir);
  }
  for (std::size_t i = 0; i < fds.size(); ++i) {
    ::close(fds[i]);
  }
  // 二进制被换掉后 /proc/self/exe 指向已删除的旧文件（"... (deleted)"）：按原路径执行新文件，
  // 这样「换二进制 + 面板重启内核」就能升级。路径不在了才退回 /proc/self/exe。
  char exe[4096];
  const ssize_t n = ::readlink("/proc/self/exe", exe, sizeof(exe) - 1);
  std::string path = n > 0 ? std::string(exe, static_cast<std::size_t>(n)) : std::string();
  const std::string deleted = " (deleted)";
  if (path.size() > deleted.size() &&
      path.compare(path.size() - deleted.size(), deleted.size(), deleted) == 0) {
    path.erase(path.size() - deleted.size());
  }
  if (path.empty() || ::access(path.c_str(), X_OK) != 0) {
    path = "/proc/self/exe";
  }
  PCLI_LOG_INFO << "restart: exec " << path;
  ::execv(path.c_str(), argv);
  std::cerr << "restart: execv failed errno=" << errno << "\n";
  return 1;
}

int RunTun(const std::string& name, bool reply_ping) {
  pcli::tun::Device device;
  if (OpenTun(name, &device, false) != 0) {
    return 1;
  }
  std::cout << "tun ready name=" << device.Name() << " fd=" << device.NativeFd()
            << (reply_ping ? " mode=ping\n" : " mode=dump\n");
  unsigned char buffer[2048];
  while (!g_stop) {
    pcli::Result<std::size_t> n = device.Read(buffer, sizeof(buffer));
    if (!n.Ok()) {
      if (g_stop) {
        break;
      }
      std::cerr << "read failed: " << n.Error().message() << '\n';
      return 1;
    }
    if (n.Value() == 0) {
      continue;
    }
    pcli::net::Flow flow;
    if (!pcli::net::ParseIPv4(buffer, n.Value(), &flow)) {
      std::cout << "pkt bytes=" << n.Value() << " non-ipv4\n";
      continue;
    }
    std::cout << pcli::net::L4Name(flow.l4) << ' ' << flow.src_ip << ':'
              << flow.src_port << " -> " << flow.dst_ip << ':' << flow.dst_port
              << " bytes=" << n.Value() << '\n';
    if (reply_ping && pcli::net::TurnEchoRequestIntoReply(buffer, n.Value())) {
      device.Write(buffer, n.Value());
    }
  }
  return 0;
}


bool LoadConfigJson(const std::string& path, pcli::json::Json* root) {
  if (path.empty() || root == 0) {
    return false;
  }
  std::ifstream in(path.c_str());
  if (!in) {
    return false;
  }
  std::string text;
  std::string line;
  while (std::getline(in, line)) {
    text.append(line);
    text.push_back('\n');
  }
  std::vector<std::string> warns;
  bool is_singbox = false;
  return pcli::route::singbox::ParseAny(text, root, &warns, &is_singbox);
}

#if defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
bool ConfigHasOutboundType(const std::string& path, const char* type) {
  pcli::json::Json root;
  if (!LoadConfigJson(path, &root)) {
    return false;
  }
  const pcli::json::Json* outbounds = root.Get("outbounds");
  if (outbounds == 0 || outbounds->type != pcli::json::Json::kArray) {
    return false;
  }
  for (std::size_t i = 0; i < outbounds->arr.size(); ++i) {
    const pcli::json::Json* t = outbounds->arr[i].Get("type");
    if (t != 0 && t->type == pcli::json::Json::kString && t->text == type) {
      return true;
    }
  }
  return false;
}
#endif

/// 只读 inbound.stack，避免为分发整表加载两遍（sing-box 格式先翻译）。缺省 mini_userspace；读失败返回空。
std::string PeekInboundStack(const std::string& path) {
  pcli::json::Json root;
  if (!LoadConfigJson(path, &root)) {
    return std::string();
  }
  const pcli::json::Json* inbound = root.Get("inbound");
  const pcli::json::Json* stack = inbound != 0 ? inbound->Get("stack") : 0;
  if (stack == 0 || stack->type != pcli::json::Json::kString) {
    return "mini_userspace";
  }
  return stack->text;
}


bool ParseIntOpt(const std::vector<std::string>& args, const std::string& key,
                 int def, int* out) {
  const std::string v = Opt(args, key);
  if (v.empty()) {
    *out = def;
    return true;
  }
  int n = 0;
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i] < '0' || v[i] > '9') {
      std::cerr << key << " must be a non-negative integer\n";
      return false;
    }
    n = n * 10 + (v[i] - '0');
    if (n > 86400 * 365) {
      std::cerr << key << " too large\n";
      return false;
    }
  }
  *out = n;
  return true;
}

std::uint64_t DebugU64(const std::string& text) {
  if (text.empty() || text == "?") {
    return 0;
  }
  return static_cast<std::uint64_t>(std::strtoull(text.c_str(), 0, 10));
}

std::string DebugRate(const std::string& now, const std::string& prev, int interval) {
  if (interval <= 0 || prev.empty() || prev == "?") {
    return "-";
  }
  const std::uint64_t a = DebugU64(now);
  const std::uint64_t b = DebugU64(prev);
  if (a < b) {
    return "-";
  }
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%llu",
                static_cast<unsigned long long>((a - b) / static_cast<std::uint64_t>(interval)));
  return std::string(buf);
}

void PrintDebugHuman(const std::string& line, const std::string& prev, int interval) {
  auto field = [](const std::string& src, const char* key) -> std::string {
    const std::string needle = std::string("\"") + key + "\":";
    const std::size_t p = src.find(needle);
    if (p == std::string::npos) {
      return "?";
    }
    std::size_t i = p + needle.size();
    if (i < src.size() && src[i] == '"') {
      ++i;
      std::size_t j = i;
      while (j < src.size() && src[j] != '"') {
        ++j;
      }
      return src.substr(i, j - i);
    }
    std::size_t j = i;
    while (j < src.size() && src[j] != ',' && src[j] != '}' && src[j] != ' ') {
      ++j;
    }
    return src.substr(i, j - i);
  };
  auto section = [](const std::string& src, const char* key) -> std::string {
    const std::string needle = std::string("\"") + key + "\":{";
    const std::size_t p = src.find(needle);
    if (p == std::string::npos) {
      return std::string();
    }
    std::size_t i = p + needle.size() - 1;
    int depth = 0;
    for (std::size_t j = i; j < src.size(); ++j) {
      if (src[j] == '{') {
        ++depth;
      } else if (src[j] == '}') {
        --depth;
        if (depth == 0) {
          return src.substr(i, j - i + 1);
        }
      }
    }
    return std::string();
  };
  const std::string poll = section(line, "poll");
  const std::string wait = section(line, "wait");
  const std::string tcp = section(line, "tcp");
  const std::string udp = section(line, "udp");
  const std::string hy2 = section(line, "hy2");
  const std::string wire = section(line, "wire");
  const std::string tun = section(line, "tun");
  const std::string busy = section(line, "busy");
  const std::string ptcp = section(prev, "tcp");
  const std::string pudp = section(prev, "udp");
  const std::string phy2 = section(prev, "hy2");
  std::cout << "stack=" << field(line, "stack") << " workers=" << field(line, "workers")
            << " uptime_s=" << field(line, "uptime_s") << " ts_ms=" << field(line, "ts_ms")
            << "\n"
            << "  poll scope=" << field(poll, "scope")
            << " last_wait_ms=" << field(poll, "last_wait_ms")
            << " last_slept_ms=" << field(poll, "last_slept_ms")
            << " wait0=" << field(poll, "wait0") << " loops=" << field(poll, "loops")
            << " wakes=" << field(poll, "wakes")
            << " short_wake=" << field(poll, "short_wake")
            << " pfds=" << field(poll, "pfds") << "\n"
            << "      sw_tun=" << field(poll, "sw_tun")
            << " sw_wake=" << field(poll, "sw_wake")
            << " sw_out=" << field(poll, "sw_out")
            << " sw_host=" << field(poll, "sw_host")
            << " sw_udp=" << field(poll, "sw_udp") << "\n"
            << "      sw_icmp=" << field(poll, "sw_icmp")
            << " sw_dns=" << field(poll, "sw_dns")
            << " sw_watch=" << field(poll, "sw_watch")
            << " sw_dbg=" << field(poll, "sw_dbg")
            << " sw_other=" << field(poll, "sw_other") << "\n"
            << "      (poll.loops=stack worker; wire.drives=wire worker loops)\n"
            << "  wait src=" << field(wait, "src")
            << " netstack_ms=" << field(wait, "netstack_ms")
            << " hy2_ms=" << field(wait, "hy2_ms")
            << " wire_ms=" << field(wait, "wire_ms") << "\n"
            << "      wait0_netstack=" << field(wait, "wait0_netstack")
            << " wait0_hy2=" << field(wait, "wait0_hy2")
            << " wait0_kick=" << field(wait, "wait0_kick") << "\n"
            << "  tcp flows=" << field(tcp, "flows") << " est=" << field(tcp, "est")
            << " timewait=" << field(tcp, "timewait")
            << " closing=" << field(tcp, "closing")
            << " other=" << field(tcp, "other")
            << " dialing=" << field(tcp, "dialing") << "\n"
            << "      bytes_up=" << field(tcp, "bytes_up")
            << " (+" << DebugRate(field(tcp, "bytes_up"), field(ptcp, "bytes_up"), interval)
            << "/s) bytes_down=" << field(tcp, "bytes_down")
            << " (+" << DebugRate(field(tcp, "bytes_down"), field(ptcp, "bytes_down"), interval)
            << "/s)\n"
            << "      rwnd=" << field(tcp, "rwnd") << " snd_wnd=" << field(tcp, "snd_wnd")
            << " cwnd=" << field(tcp, "cwnd") << " inflight=" << field(tcp, "inflight")
            << " unsent=" << field(tcp, "unsent") << " hold=" << field(tcp, "hold") << "\n"
            << "      srtt_us=" << field(tcp, "srtt_us")
            << " rttvar_us=" << field(tcp, "rttvar_us")
            << " retrans=" << field(tcp, "retrans")
            << " sample_n=" << field(tcp, "sample_n") << "\n"
            << "      sample_up=" << field(tcp, "sample_up")
            << " sample_down=" << field(tcp, "sample_down")
            << " (busiest EST by 1s down delta)\n"
            << "  udp flows=" << field(udp, "flows")
            << " tunnel=" << field(udp, "tunnel")
            << " idle_ms=" << field(udp, "idle_ms")
            << " reap_age_ms=" << field(udp, "reap_age_ms") << "\n"
            << "      bytes_up=" << field(udp, "bytes_up")
            << " (+" << DebugRate(field(udp, "bytes_up"), field(pudp, "bytes_up"), interval)
            << "/s) bytes_down=" << field(udp, "bytes_down")
            << " (+" << DebugRate(field(udp, "bytes_down"), field(pudp, "bytes_down"), interval)
            << "/s)\n"
            << "  hy2 sessions=" << field(hy2, "sessions")
            << " streams=" << field(hy2, "streams")
            << " live=" << field(hy2, "live")
            << " orphan=" << field(hy2, "orphan")
            << " failed=" << field(hy2, "failed")
            << " held=" << field(hy2, "held") << "\n"
            << "      fin_local=" << field(hy2, "fin_local")
            << " fin_peer=" << field(hy2, "fin_peer")
            << " open=" << field(hy2, "open")
            << " udp=" << field(hy2, "udp")
            << " app_unsent=" << field(hy2, "app_unsent")
            << " rx_pending=" << field(hy2, "rx_pending") << "\n"
            << "      drives=" << field(hy2, "drives")
            << " wait0=" << field(hy2, "wait0")
            << " bytes_up=" << field(hy2, "bytes_up")
            << " (+" << DebugRate(field(hy2, "bytes_up"), field(phy2, "bytes_up"), interval)
            << "/s) bytes_down=" << field(hy2, "bytes_down")
            << " (+" << DebugRate(field(hy2, "bytes_down"), field(phy2, "bytes_down"), interval)
            << "/s)\n"
            << "      rtt_us=" << field(hy2, "rtt_us")
            << " rttvar_us=" << field(hy2, "rttvar_us")
            << " min_rtt_us=" << field(hy2, "min_rtt_us")
            << " cwnd=" << field(hy2, "cwnd")
            << " bif=" << field(hy2, "bytes_in_flight") << "\n"
            << "      loss_pkts=" << field(hy2, "loss_pkts")
            << " max_data_left=" << field(hy2, "max_data_left")
            << " stream_credit_min=" << field(hy2, "stream_credit_min") << "\n"
            << "      credit_zero=" << field(hy2, "credit_zero")
            << " max_stream_data_n=" << field(hy2, "max_stream_data_n")
            << " max_stream_data_age_ms=" << field(hy2, "max_stream_data_age_ms")
            << "\n"
            << "      sc_min id=" << field(hy2, "sc_id")
            << " credit=" << field(hy2, "sc_credit")
            << " up=" << field(hy2, "sc_up")
            << " down=" << field(hy2, "sc_down")
            << " blocked=" << field(hy2, "sc_blocked")
            << " fin_l=" << field(hy2, "sc_fin_local")
            << " fin_p=" << field(hy2, "sc_fin_peer") << "\n"
            << "      busy_down id=" << field(hy2, "bd_id")
            << " credit=" << field(hy2, "bd_credit")
            << " up=" << field(hy2, "bd_up")
            << " down=" << field(hy2, "bd_down")
            << " blocked=" << field(hy2, "bd_blocked")
            << " fin_l=" << field(hy2, "bd_fin_local")
            << " fin_p=" << field(hy2, "bd_fin_peer") << "\n"
            << "      tx_blocked=" << field(hy2, "tx_blocked")
            << " pace_wait=" << field(hy2, "pace_wait")
            << " crypto_wait=" << field(hy2, "crypto_wait") << "\n"
            << "  wire alive=" << field(wire, "alive")
            << " q_depth=" << field(wire, "q_depth")
            << " q_max=" << field(wire, "q_max")
            << " blocked_ms=" << field(wire, "blocked_ms")
            << " slots=" << field(wire, "slots") << "\n"
            << "      drives=" << field(wire, "drives")
            << " kick_stack=" << field(wire, "kick_stack") << "\n"
            << "  tun read_eagain=" << field(tun, "read_eagain")
            << " write_eagain=" << field(tun, "write_eagain")
            << " rx_pkts=" << field(tun, "rx_pkts")
            << " empty_polin=" << field(tun, "empty_polin") << "\n"
            << "  busy streak_wait0=" << field(busy, "streak_wait0")
            << " max_streak_wait0=" << field(busy, "max_streak_wait0") << "\n";
}


int CmdDebug(const std::vector<std::string>& args) {
  std::string addr = Opt(args, "--addr");
  if (addr.empty()) {
    addr = "127.0.0.1:19099";
  }
  std::string norm;
  if (!pcli::stack::ParseDebugListen(addr, &norm) || norm.empty()) {
    return 2;
  }
  int interval = 1;
  int count = 0;
  if (!ParseIntOpt(args, "--interval", 1, &interval) ||
      !ParseIntOpt(args, "--count", 0, &count)) {
    return 2;
  }
  if (interval < 1) {
    interval = 1;
  }
  const bool as_json = HasFlag(args, "--json");
  std::string prev_line;
  const std::size_t colon = norm.rfind(':');
  const std::string host = norm.substr(0, colon);
  const int port = std::atoi(norm.substr(colon + 1).c_str());
  int done = 0;
  while (!g_stop && (count == 0 || done < count)) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      std::cerr << "debug: socket failed errno=" << errno << "\n";
      if (count == 1) {
        return 1;
      }
      ::sleep(static_cast<unsigned>(interval));
      continue;
    }
    sockaddr_in dst;
    std::memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &dst.sin_addr) != 1 ||
        ::connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) != 0) {
      std::cerr << "debug: connect " << norm << " failed errno=" << errno
                << "\n";
      ::close(fd);
      ++done;
      if (count == 1) {
        return 1;
      }
      if (count == 0 || done < count) {
        ::sleep(static_cast<unsigned>(interval));
      }
      continue;
    }
    std::string line;
    char buf[8192];
    while (true) {
      const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        break;
      }
      if (n == 0) {
        break;
      }
      line.append(buf, static_cast<std::size_t>(n));
      if (line.find('\n') != std::string::npos) {
        break;
      }
      // 多 lane / 多会话的 32 路径诊断可能超过 64 KiB。
      if (line.size() > (16u << 20)) {
        break;
      }
    }
    ::close(fd);
    const std::size_t nl = line.find('\n');
    if (nl != std::string::npos) {
      line.resize(nl);
    }
    if (line.empty()) {
      std::cerr << "debug: empty reply from " << norm << "\n";
    } else if (as_json) {
      std::cout << line << "\n";
    } else {
      PrintDebugHuman(line + "\n", prev_line, interval);
    }
    prev_line = line;
    ++done;
    if (count == 0 || done < count) {
      if (g_stop) {
        break;
      }
      ::sleep(static_cast<unsigned>(interval));
    }
  }
  return 0;
}

bool NeedsStartupSelfCheck(const std::string& cmd) {
  return cmd == "mixed" || cmd == "tun-direct" || cmd == "check" ||
         cmd == "probe" || cmd == "self-check";
}

bool RunStartupSelfChecks(bool check_hy2m, bool full_hy2m, bool check_hy2ml = false,
                          bool check_tcpmesh = false) {
  (void)check_hy2m;
  (void)full_hy2m;
  (void)check_hy2ml;
  (void)check_tcpmesh;
#if defined(PCLI_HAS_QUIC)
  if (!pcli::quic::SelfCheck() || !pcli::h3::SelfCheck()) {
    return false;
  }
#endif
#if defined(PCLI_HAS_MPQUIC)
  if (!pcli::mpq::SelfCheck()) {
    return false;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (full_hy2m) {
    if (!pcli::hy2m::FullSelfCheck()) {
      return false;
    }
  } else if (check_hy2m) {
    if (!pcli::hy2m::SelfCheck()) {
      return false;
    }
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (full_hy2m || check_hy2ml) {
    if (!pcli::hy2ml::SelfCheck()) {
      std::cerr << "hy2meshlite self-check failed\n";
      return false;
    }
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (full_hy2m || check_tcpmesh) {
    if (!pcli::tcpmesh::SelfCheck()) {
      std::cerr << "tcpmesh self-check failed\n";
      return false;
    }
  }
#endif
#if defined(PCLI_HAS_WIREGUARD)
  if (!pcli::protocol::wg::SelfCheck()) {
    std::cerr << "wireguard self-check failed\n";
    return false;
  }
#endif
  if (!pcli::stack::netstack::SelfCheck()) {
    std::cerr << "netstack self-check failed\n";
    return false;
  }
  if (!pcli::stack::wgnat::SelfCheck()) {
    return false;
  }
  if (!pcli::stack::UdpNatSelfCheck()) {
    std::cerr << "udp nat self-check failed\n";
    return false;
  }
  if (!pcli::stack::WireSelfCheck()) {
    std::cerr << "wire self-check failed\n";
    return false;
  }
#if defined(PCLI_HAS_XHTTP)
  if (!pcli::xhttp::SelfCheck()) {
    return false;
  }
#endif
#if defined(PCLI_HAS_V2RAY_API)
  if (!pcli::hpack::SelfCheck()) {
    std::cerr << "hpack self-check failed\n";
    return false;
  }
#endif
  if (!pcli::stack::DebugHub::SelfCheck()) {
    std::cerr << "debug-hub self-check failed\n";
    return false;
  }
  if (!pcli::stack::EgressWatchCheck()) {
    std::cerr << "egress watch self-check failed\n";
    return false;
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc >= 2) {
    const std::string a1 = argv[1];
    if (a1 == "version" || a1 == "-v" || a1 == "--version") {
      return CmdVersion();
    }
    if (a1 == "help" || a1 == "-h" || a1 == "--help") {
      PrintUsage();
      return 0;
    }
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::signal(SIGHUP, OnHupSignal);
  // 热重载判定为「只能重启」时由后台线程调，走原有的原地 execv。
  pcli::route::Table::SetRestartHook(&pcli::stack::RequestRestart);
  std::vector<std::string> args;
  for (int i = 1; i < argc; ++i) {
    args.push_back(argv[i]);
  }
  if (args.empty()) {
    PrintUsage();
    return 2;
  }
  if (!TakeLogLevel(args)) {
    return 2;
  }
  if (args[0] == "version" || args[0] == "-v" || args[0] == "--version") {
    return CmdVersion();
  }
  if (args[0] == "protocols") {
    return CmdProtocols();
  }
  if (args[0] == "self-check") {
    if (!RunStartupSelfChecks(true, true)) {
      return 1;
    }
    std::cout << "self-check ok\n";
    return 0;
  }
  if (NeedsStartupSelfCheck(args[0])) {
    bool check_hy2m = false;
    bool check_hy2ml = false;
    bool check_tcpmesh = false;
#if defined(PCLI_HAS_HY2MESH)
    check_hy2m = ConfigHasOutboundType(Opt(args, "--config"), "hysteria2mesh");
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    check_hy2ml = ConfigHasOutboundType(Opt(args, "--config"), "hy2meshlite");
#endif
#if defined(PCLI_HAS_TCPMESH)
    check_tcpmesh = ConfigHasOutboundType(Opt(args, "--config"), "tcpmesh");
#endif
    if (!RunStartupSelfChecks(check_hy2m, false, check_hy2ml, check_tcpmesh)) {
      return 1;
    }
  }
#if defined(PCLI_HAS_MPQUIC)
  if (args[0] == "mpq-bench") {
    // pcli mpq-bench [--len 1400] [--iters 20000]：本机 AEAD 每包耗时，估 MPQUIC 外层加密开销。
    const std::string len = Opt(args, "--len");
    const std::string iters = Opt(args, "--iters");
    return pcli::mpq::CryptoBench(len.empty() ? 1400 : std::strtoul(len.c_str(), 0, 10),
                                  iters.empty() ? 20000 : std::atoi(iters.c_str()));
  }
#endif
  if (args[0] == "tun-dump") {
    return RunTun(DevName(args), false);
  }
  if (args[0] == "tun-ping") {
    return RunTun(DevName(args), true);
  }
#if defined(__linux__)
  if (args[0] == "mixed") {
    const std::string config = Opt(args, "--config");
    if (config.empty()) {
      std::cerr << "mixed needs --config\n";
      return 2;
    }
    pcli::stack::MemTuneInit();
    return pcli::stack::RunMixed(config, "mixed");
  }
#endif
  if (args[0] == "tun-direct") {
    pcli::stack::MemTuneInit();
    const std::string config = Opt(args, "--config");
    pcli::stack::StackKind kind = pcli::stack::kStackMiniUserspace;
    if (!config.empty()) {
      const std::string stack_text = PeekInboundStack(config);
      if (stack_text.empty()) {
        std::cerr << "config open/parse failed for inbound.stack\n";
        return 1;
      }
      if (!pcli::stack::ParseStackKind(stack_text, &kind)) {
        std::cerr << "inbound.stack unknown: " << stack_text << "\n";
        return 1;
      }
    }
    pcli::tun::Device device;
    const bool offload = kind == pcli::stack::kStackNetstack;
    if (OpenTun(DevName(args), &device, offload) != 0) {
      return 1;
    }
    if (std::getenv(kReattachEnv) != 0) {
      // 接回上一个进程留下的持久网卡后撤掉持久，正常退出时照旧删掉网卡。
      device.SetPersist(false);
      ::unsetenv(kReattachEnv);
      PCLI_LOG_INFO << "restart: reattached " << device.Name();
    }
    int rc = 0;
    if (kind == pcli::stack::kStackSystem) {
      rc = pcli::stack::RunStackSystem(&device, config);
    } else {
      rc = RunTunStack(&device, config, kind, args);
    }
    if (pcli::stack::RestartRequested()) {
      return ReexecSelf(&device, argv);
    }
    return rc;
  }
  if (args[0] == "check") {
    return CmdCheck(args);
  }
  if (args[0] == "probe") {
    return CmdProbe(args);
  }
  if (args[0] == "route") {
    return CmdRoute(args);
  }
  if (args[0] == "dns") {
    return CmdDns(args);
  }
  if (args[0] == "sub") {
    return CmdSub(args);
  }
  if (args[0] == "convert") {
    return CmdConvert(args);
  }
  if (args[0] == "srs-list") {
    return CmdSrsList(args);
  }
  if (args[0] == "geogen") {
    return pcli::route::GeogenMain(args);
  }
  if (args[0] == "debug") {
    return CmdDebug(args);
  }
  PrintUsage();
  return 2;
}
