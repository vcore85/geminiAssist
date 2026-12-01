#include <arpa/inet.h>
#include <signal.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "pcli/log.hpp"
#include "pcli/net/hy2m.hpp"
#if defined(PCLI_HAS_HY2MESHLITE)
#include "pcli/net/hy2m_lite.hpp"
#endif
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif
#include "pcli/version.hpp"

namespace {

void Usage() {
  std::cerr << "usage: pcli-hy2d --mode hub --listen IP:PORT[-PORT] --cert FILE --key FILE --token-file FILE\n"
               "                  [--cc bbr|cubic|reno|brutal] [--up-mbps N] [--alpn h3|pcli-hy2m/1, default h3]\n"
               "                  [--relay-up IPv4]... [--relay-down IPv4]... (hub-only; both required)\n"
               "                  [--relay-adapt 0|1] (default 0; hub Brutal explicit budgets)\n"
               "                  [--relay-down-mbps IPv4=N]... (1..1000000; explicit roles and cc=brutal)\n"
               "                  [--relay-advertise SOURCE_IP=PUBLIC_IP]... (hub-only; IPv4 unicast literals)\n"
               "                  [--relay-down-cap-mbps IPv4=N]... (experimental, default off; non-brutal;\n"
               "                   caps each client connection's pacing via that relay IP)\n"
               "                  [--stripe-scheduler legacy|eat] (hub-only; default legacy)\n"
               "                  (roles/rates use source IP; advertised addresses do not merge budgets)\n"
               "                  (brutal requires --up-mbps unless every down relay has a node rate)\n"
               "                  [--mp-suspect 0|1] [--mp-reinject 0|1] [--mp-dup 0|1] (hub-only; default 0/1/0)\n"
               "                  [--mp-suspect-rtt-pct N] [--mp-suspect-min-ms N] [--mp-recover-acks N]\n"
               "                  [--mp-recover-hold-ms N] [--mp-dup-srtt-pct N] [--mp-dup-min-ms N]\n"
               "                  [--mp-dup-max-ms N] [--mp-dup-budget-pct N] [--mp-dup-burst-kb N]\n"
               "                  [--mp-quality 0|1] [--mp-q-window-ms N] [--mp-q-min-samples N]\n"
               "                  [--mp-q-loss-pml N] [--mp-q-rtt-pct N] [--mp-q-bw-pct N]\n"
               "                  [--mp-q-isolate-ms N] [--mp-q-recover-ms N] [--mp-q-probe-pct N]\n"
               "                  (experimental; see docs/mpquic-opt.md)\n"
               "                  [--mp-path-recv-live 0|1] [--mp-path-keepalive-ms N] [--mp-path-keepalive-fails N]\n"
               "                  (path liveness; default 1/10000/3, keepalive 0 = off)\n"
               "                  [--workers 1..16, default 1] [--log-level debug|info|warn|error]\n"
               "       pcli-hy2d --mode relay --listen IP:PORT[-PORT] --hub IP:PORT --token-file FILE\n"
               "                  [--public-map LISTEN=START-END]... (DNAT aliases; hello 带给 hub)\n"
               "                  [--bind-public 0|1] (default 0; 1=无防火墙时把公网口也 bind，仅自检/实验室)\n"
               "                  [--client-pace-mbps N] (default 0=off; per-listen-socket SO_MAX_PACING_RATE for fq)\n"
               "                  [--workers 1..16, default 1] [--obfs-file FILE] [--log-level debug|info|warn|error]\n"
               "       pcli-hy2d --mode lite-hub --listen IP:PORT --token-file FILE\n"
               "                  [--relay-up IPv4]... [--relay-down IPv4]... [--relay-advertise SOURCE_IP=PUBLIC_IP]...\n"
               "                  [--fec 0|1, default 1] [--workers 1..16, default 1] [--log-level debug|info|warn|error]\n"
               "       pcli-hy2d --mode lite-relay --listen IP:PORT[-PORT] --hub IP:PORT --token-file FILE\n"
               "                  [--public-map LISTEN=START-END]... [--client-pace-mbps N]\n"
               "                  [--workers 1..16, default 1] [--log-level debug|info|warn|error]\n"
               "       pcli-hy2d --mode tcp-hub --config FILE\n"
               "                  [--workers 1..16] [--log-level debug|info|warn|error]\n"
               "       pcli-hy2d --mode tcp-relay --listen IP:PORT --relay-id N --hub IP:PORT\n"
               "                  --relay-secret-file FILE --fallback-dest HOST:PORT\n"
               "                  [--hub-fwd-tls-pin HEX] [--workers 1..16, default 1] [--log-level debug|info|warn|error]\n";
}

bool ReadLine(const std::string& path, std::string* out, std::size_t min_n, std::size_t max_n) {
  std::ifstream in(path.c_str());
  if (!in) {
    return false;
  }
  std::getline(in, *out);
  while (!out->empty() && (out->back() == '\r' || out->back() == ' ')) {
    out->pop_back();
  }
  return out->size() >= min_n && out->size() <= max_n;
}

bool ReadToken(const std::string& path, std::string* out) { return ReadLine(path, out, 1, 255); }

bool ReadObfs(const std::string& path, std::string* out) { return ReadLine(path, out, 4, 255); }

bool ParseMbps(const std::string& v, std::uint64_t* bps) {
  if (v.empty() || v.size() > 7) {
    return false;
  }
  std::uint64_t n = 0;
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i] < '0' || v[i] > '9') {
      return false;
    }
    n = n * 10u + static_cast<std::uint64_t>(v[i] - '0');
    if (n > 1000000ull) {
      return false;
    }
  }
  if (n == 0) {
    return false;
  }
  *bps = n * 1000000ull / 8ull;
  return true;
}

bool ParseCc(const std::string& v) {
  return v == "bbr" || v == "cubic" || v == "reno" || v == "brutal";
}

bool ParseWorkers(const std::string& text, int* workers) {
  if (text.empty() || text.size() > 2) {
    return false;
  }
  int n = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    n = n * 10 + text[i] - '0';
  }
  if (n < 1 || n > 16) {
    return false;
  }
  *workers = n;
  return true;
}

bool ParsePort(const std::string& text, int* port) {
  if (text.empty() || text.size() > 5) {
    return false;
  }
  int value = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    value = value * 10 + (text[i] - '0');
  }
  if (value < 1 || value > 65535) {
    return false;
  }
  *port = value;
  return true;
}

bool ParseAddr(const std::string& v, std::uint32_t* ip_be, std::vector<std::uint16_t>* ports) {
  const std::size_t colon = v.rfind(':');
  in_addr ip;
  if (colon == std::string::npos || ::inet_pton(AF_INET, v.substr(0, colon).c_str(), &ip) != 1) {
    return false;
  }
  *ip_be = ip.s_addr;
  const std::string text = v.substr(colon + 1);
  const std::size_t dash = text.find('-');
  int a = 0;
  int b = 0;
  if (dash == std::string::npos) {
    if (!ParsePort(text, &a)) {
      return false;
    }
    b = a;
  } else {
    if (!ParsePort(text.substr(0, dash), &a) || !ParsePort(text.substr(dash + 1), &b)) {
      return false;
    }
  }
  if (b < a || b - a + 1 > pcli::hy2m::kMaxListen) {
    return false;
  }
  ports->clear();
  for (int p = a; p <= b; ++p) {
    ports->push_back(static_cast<std::uint16_t>(p));
  }
  return !ports->empty();
}
/// 角色表只接受 IPv4 字面量；重复选项追加，不解析域名。
bool ParseRelayRole(const std::string& v, std::vector<std::uint32_t>* ips) {
  in_addr ip;
  if (::inet_pton(AF_INET, v.c_str(), &ip) != 1) {
    return false;
  }
  ips->push_back(ip.s_addr);
  return true;
}

bool ParseRelayDownMbps(const std::string& v, std::vector<pcli::hy2m::RelayDownRate>* rates) {
  const std::size_t equal = v.find('=');
  in_addr ip;
  std::uint64_t bps = 0;
  if (equal == std::string::npos ||
      ::inet_pton(AF_INET, v.substr(0, equal).c_str(), &ip) != 1 ||
      !ParseMbps(v.substr(equal + 1), &bps)) {
    return false;
  }
  for (const auto& rate : *rates) {
    if (rate.ip_be == ip.s_addr) {
      return false;
    }
  }
  pcli::hy2m::RelayDownRate rate;
  rate.ip_be = ip.s_addr;
  rate.bps = bps;
  rates->push_back(rate);
  return true;
}

bool ParseRelayAdvertise(const std::string& v, std::vector<pcli::hy2m::RelayAdvertise>* mappings) {
  const std::size_t equal = v.find('=');
  in_addr source;
  in_addr public_ip;
  if (equal == std::string::npos ||
      ::inet_pton(AF_INET, v.substr(0, equal).c_str(), &source) != 1 ||
      ::inet_pton(AF_INET, v.substr(equal + 1).c_str(), &public_ip) != 1) {
    return false;
  }
  for (const std::uint32_t ip : {source.s_addr, public_ip.s_addr}) {
    const std::uint32_t host = ntohl(ip);
    if (host == 0 || host == 0xffffffffu || (host & 0xf0000000u) == 0xe0000000u) {
      return false;
    }
  }
  for (const auto& mapping : *mappings) {
    if (mapping.source_be == source.s_addr) {
      return false;
    }
  }
  pcli::hy2m::RelayAdvertise mapping;
  mapping.source_be = source.s_addr;
  mapping.public_be = public_ip.s_addr;
  mappings->push_back(mapping);
  return true;
}
bool CheckNodeRates(const pcli::hy2m::HubCfg& cfg) {
  if (cfg.relay_adapt && (cfg.cc != "brutal" || cfg.relay_down_rates.empty())) {
    std::cerr << "pcli-hy2d: --relay-adapt needs cc=brutal and explicit node budgets\n";
    return false;
  }
  if (cfg.relay_down_rates.empty()) {
    return true;
  }
  if (cfg.relay_up.empty() || cfg.relay_down.empty() || cfg.cc != "brutal") {
    std::cerr << "pcli-hy2d: --relay-down-mbps needs --relay-up, --relay-down and cc=brutal\n";
    return false;
  }
  for (const auto& rate : cfg.relay_down_rates) {
    if (std::find(cfg.relay_down.begin(), cfg.relay_down.end(), rate.ip_be) == cfg.relay_down.end()) {
      std::cerr << "pcli-hy2d: --relay-down-mbps IP must be allowed by --relay-down\n";
      return false;
    }
  }
  for (const std::uint32_t ip : cfg.relay_down) {
    bool found = false;
    for (const auto& rate : cfg.relay_down_rates) {
      found = found || rate.ip_be == ip;
    }
    if (!found) {
      std::cerr << "pcli-hy2d: --relay-down-mbps is required for every --relay-down IP\n";
      return false;
    }
  }
  return true;
}



bool ParseListen(const std::string& v, pcli::hy2m::HubCfg* cfg) {
  if (!ParseAddr(v, &cfg->listen_be, &cfg->ports)) {
    return false;
  }
  cfg->port = cfg->ports[0];
  return true;
}

/// LISTEN=START-END 或 LISTEN=START:N（N=1..100）。
bool ParsePublicMap(const std::string& v, std::vector<pcli::hy2m::PubRange>* out) {
  if (out == 0 || v.empty()) {
    return false;
  }
  const std::size_t eq = v.find('=');
  if (eq == std::string::npos || eq == 0) {
    return false;
  }
  unsigned listen = 0;
  for (std::size_t i = 0; i < eq; ++i) {
    if (v[i] < '0' || v[i] > '9') {
      return false;
    }
    listen = listen * 10u + static_cast<unsigned>(v[i] - '0');
    if (listen > 65535u) {
      return false;
    }
  }
  if (listen == 0) {
    return false;
  }
  const std::string range = v.substr(eq + 1);
  const std::size_t dash = range.find('-');
  const std::size_t colon = range.find(':');
  unsigned start = 0;
  unsigned end_or_n = 0;
  std::size_t sep = std::string::npos;
  char kind = 0;
  if (dash != std::string::npos) {
    sep = dash;
    kind = '-';
  } else if (colon != std::string::npos) {
    sep = colon;
    kind = ':';
  } else {
    return false;
  }
  for (std::size_t i = 0; i < sep; ++i) {
    if (range[i] < '0' || range[i] > '9') {
      return false;
    }
    start = start * 10u + static_cast<unsigned>(range[i] - '0');
    if (start > 65535u) {
      return false;
    }
  }
  for (std::size_t i = sep + 1; i < range.size(); ++i) {
    if (range[i] < '0' || range[i] > '9') {
      return false;
    }
    end_or_n = end_or_n * 10u + static_cast<unsigned>(range[i] - '0');
    if (end_or_n > 65535u) {
      return false;
    }
  }
  if (start == 0 || end_or_n == 0) {
    return false;
  }
  pcli::hy2m::PubRange r;
  r.listen = static_cast<std::uint16_t>(listen);
  r.pub_start = static_cast<std::uint16_t>(start);
  if (kind == '-') {
    if (end_or_n < start || end_or_n - start + 1u > 100u) {
      return false;
    }
    r.pub_n = static_cast<std::uint8_t>(end_or_n - start + 1u);
  } else {
    if (end_or_n < 1u || end_or_n > 100u || start + end_or_n - 1u > 65535u) {
      return false;
    }
    r.pub_n = static_cast<std::uint8_t>(end_or_n);
  }
  for (std::size_t i = 0; i < out->size(); ++i) {
    if ((*out)[i].listen == r.listen) {
      return false;
    }
  }
  out->push_back(r);
  return true;
}

bool ParseRelayListen(const std::string& v, pcli::hy2m::RelayCfg* cfg) {
  if (!ParseAddr(v, &cfg->listen_be, &cfg->ports)) {
    return false;
  }
  cfg->port = cfg->ports[0];
  return true;
}

bool ParseHubAddr(const std::string& v, pcli::hy2m::RelayCfg* cfg) {
  std::vector<std::uint16_t> ports;
  if (!ParseAddr(v, &cfg->hub_be, &ports) || ports.size() != 1) {
    return false;
  }
  cfg->hub_port = ports[0];
  return true;
}

/// hub 下行实验调优项（`--mp-*`）。返回 false 表示不是这类选项；*ok 报告取值是否合法。
bool ParseHubTuning(const std::string& k, const std::string& v, pcli::hy2m::HubCfg* cfg,
                    bool* ok, bool* seen) {
  if (k.compare(0, 5, "--mp-") != 0) {
    return false;
  }
  std::string key = k.substr(5);
  std::replace(key.begin(), key.end(), '-', '_');
  *ok = pcli::hy2m::MpSet(&cfg->mp, key, v) == 1;
  *seen = true;
  return true;
}

#if defined(PCLI_HAS_TCPMESH)
bool ParseTcpHostPort(const std::string& v, std::string* host_out, std::uint16_t* port_out) {
  if (v.empty() || host_out == nullptr || port_out == nullptr) {
    return false;
  }
  std::string host;
  std::string port_text;
  if (v[0] == '[') {
    const std::size_t rb = v.find(']');
    if (rb == std::string::npos || rb + 2 > v.size() || v[rb + 1] != ':') {
      return false;
    }
    host = v.substr(1, rb - 1);
    port_text = v.substr(rb + 2);
  } else {
    const std::size_t colon = v.rfind(':');
    if (colon == std::string::npos || v.find(':') != colon) {
      return false;
    }
    host = v.substr(0, colon);
    port_text = v.substr(colon + 1);
  }
  int port = 0;
  if (host.empty() || !ParsePort(port_text, &port)) {
    return false;
  }
  *host_out = host;
  *port_out = static_cast<std::uint16_t>(port);
  return true;
}

bool ParseRelayId(const std::string& v, std::uint16_t* id_out) {
  int val = 0;
  if (!ParsePort(v, &val) || id_out == nullptr) {
    return false;
  }
  *id_out = static_cast<std::uint16_t>(val);
  return true;
}
#endif

}  // namespace

int RunHub(const pcli::hy2m::HubCfg& cfg, int workers) {
  pcli::hy2m::Hub hub;
  if (!hub.Start(cfg)) {
    std::cerr << "pcli-hy2d: start failed\n";
    return 1;
  }
  const std::vector<std::uint16_t> ports = hub.ListenPorts();
  PCLI_LOG_INFO << "pcli-hy2d " << pcli::kVersionString << " mode=hub ports=" << ports.size()
                << " port=" << hub.ListenPort() << " io=asio workers=" << workers
                << " alpn=" << (cfg.alpn.empty() ? "h3" : cfg.alpn)
                << (cfg.cc == "brutal" ? " cc=brutal" : "");
  return hub.Run(workers) ? 0 : 1;
}

int RunRelay(const pcli::hy2m::RelayCfg& cfg, int workers) {
  pcli::hy2m::Relay relay;
  if (!relay.Start(cfg)) {
    std::cerr << "pcli-hy2d: start failed\n";
    return 1;
  }
  const std::vector<std::uint16_t> ports = relay.ListenPorts();
  PCLI_LOG_INFO << "pcli-hy2d " << pcli::kVersionString << " mode=relay ports=" << ports.size()
                << " port=" << relay.ListenPort() << " io=asio workers=" << workers
                << (cfg.obfs.empty() ? "" : " obfs=salamander");
  return relay.Run(workers) ? 0 : 1;
}

#if defined(PCLI_HAS_HY2MESHLITE)
int RunLiteHub(const pcli::hy2ml::LiteHubCfg& cfg, int workers) {
  pcli::hy2ml::LiteHub hub;
  if (!hub.Start(cfg)) {
    std::cerr << "pcli-hy2d: lite-hub start failed\n";
    return 1;
  }
  PCLI_LOG_INFO << "pcli-hy2d " << pcli::kVersionString << " mode=lite-hub port=" << hub.ListenPort()
                << " workers=" << workers << " fec=" << (cfg.fec_auto ? 1 : 0);
  return hub.Run(workers) ? 0 : 1;
}

int RunLiteRelay(const pcli::hy2ml::LiteRelayCfg& cfg, int workers) {
  pcli::hy2ml::LiteRelay relay;
  if (!relay.Start(cfg)) {
    std::cerr << "pcli-hy2d: lite-relay start failed\n";
    return 1;
  }
  PCLI_LOG_INFO << "pcli-hy2d " << pcli::kVersionString << " mode=lite-relay ports=" << cfg.ports.size()
                << " port=" << relay.ListenPort() << " workers=" << workers;
  return relay.Run(workers) ? 0 : 1;
}
#endif

#if defined(PCLI_HAS_TCPMESH)
int RunTcpHub(const pcli::tcpmesh::TcpHubCfg& cfg, int workers) {
  pcli::tcpmesh::TcpHub hub;
  if (!hub.Start(cfg)) {
    std::cerr << "pcli-hy2d: tcp-hub start failed\n";
    return 1;
  }
  PCLI_LOG_INFO << "pcli-hy2d " << pcli::kVersionString << " mode=tcp-hub port=" << hub.ListenPort()
                << " workers=" << workers << " fwd_tls=" << (cfg.fwd_tls_enabled ? 1 : 0)
                << " relays=" << cfg.relays.size();
  return hub.Run(workers) ? 0 : 1;
}

int RunTcpRelay(const pcli::tcpmesh::TcpRelayCfg& cfg, int workers) {
  pcli::tcpmesh::TcpRelay relay;
  if (!relay.Start(cfg)) {
    std::cerr << "pcli-hy2d: tcp-relay start failed\n";
    return 1;
  }
  PCLI_LOG_INFO << "pcli-hy2d " << pcli::kVersionString << " mode=tcp-relay relay_id=" << cfg.relay_id
                << " port=" << relay.ListenPort() << " workers=" << workers
                << " fwd_tls=" << (cfg.hub_fwd_tls ? 1 : 0);
  return relay.Run(workers) ? 0 : 1;
}
#endif

int main(int argc, char** argv) {
  pcli::hy2m::HubCfg hub_cfg;
  pcli::hy2m::RelayCfg relay_cfg;
  std::string mode;
  std::string token_file;
  std::string obfs_file;
  int workers = 1;
  bool workers_set = false;
  bool hub_tuning = false;
  bool lite_fec = true;
  bool lite_fec_set = false;
  std::string raw_listen;
  std::string raw_hub;
  bool legacy_listen_ok = true;
  bool legacy_hub_ok = true;
#if defined(PCLI_HAS_TCPMESH)
  std::string tcp_config_file;
  std::string tcp_relay_secret_file;
  pcli::tcpmesh::TcpRelayCfg tcp_relay_cfg;
  bool tcp_listen_ok = false;
  bool tcp_hub_ok = false;
  bool tcp_relay_id_set = false;
  bool tcp_fallback_set = false;
  bool tcp_pin_set = false;
#endif
  for (int i = 1; i < argc; ++i) {
    const std::string k = argv[i];
    if (i + 1 >= argc) {
      Usage();
      return 2;
    }
    const std::string v = argv[++i];
    bool ok = true;
    if (k == "--mode") {
      mode = v;
    } else if (k == "--listen") {
      raw_listen = v;
      legacy_listen_ok = ParseListen(v, &hub_cfg) && ParseRelayListen(v, &relay_cfg);
#if defined(PCLI_HAS_TCPMESH)
      tcp_listen_ok = ParseTcpHostPort(v, &tcp_relay_cfg.listen_ip, &tcp_relay_cfg.listen_port);
      ok = legacy_listen_ok || tcp_listen_ok;
#else
      ok = legacy_listen_ok;
#endif
    } else if (k == "--hub") {
      raw_hub = v;
      legacy_hub_ok = ParseHubAddr(v, &relay_cfg);
#if defined(PCLI_HAS_TCPMESH)
      tcp_hub_ok = ParseTcpHostPort(v, &tcp_relay_cfg.hub_ip, &tcp_relay_cfg.hub_port);
      ok = legacy_hub_ok || tcp_hub_ok;
#else
      ok = legacy_hub_ok;
#endif
    } else if (k == "--relay-up") {
      ok = ParseRelayRole(v, &hub_cfg.relay_up);
    } else if (k == "--relay-down") {
      ok = ParseRelayRole(v, &hub_cfg.relay_down);
    } else if (k == "--relay-adapt") {
      ok = v == "0" || v == "1";
      hub_cfg.relay_adapt = v == "1";
    } else if (k == "--relay-down-mbps") {
      ok = ParseRelayDownMbps(v, &hub_cfg.relay_down_rates);
    } else if (k == "--relay-down-cap-mbps") {
      ok = ParseRelayDownMbps(v, &hub_cfg.relay_down_caps);
    } else if (k == "--relay-advertise") {
      ok = ParseRelayAdvertise(v, &hub_cfg.relay_advertise);
    } else if (k == "--stripe-scheduler") {
      ok = v == "legacy" || v == "eat";
      hub_cfg.stripe_scheduler = v;
    } else if (k == "--cert") {
      hub_cfg.cert_file = v;
    } else if (k == "--key") {
      hub_cfg.key_file = v;
    } else if (k == "--token-file") {
      token_file = v;
    } else if (k == "--obfs-file") {
      obfs_file = v;
    } else if (k == "--public-map") {
      ok = ParsePublicMap(v, &relay_cfg.pub_map);
    } else if (k == "--bind-public") {
      ok = v == "0" || v == "1";
      relay_cfg.bind_pubs = v == "1";
    } else if (k == "--client-pace-mbps") {
      if (v == "0") {
        relay_cfg.client_pace_bps = 0;
      } else {
        ok = ParseMbps(v, &relay_cfg.client_pace_bps);
      }
    } else if (k == "--alpn") {
      ok = pcli::hy2m::OkAlpn(v) && !v.empty();
      hub_cfg.alpn = v;
    } else if (k == "--up-mbps") {
      ok = ParseMbps(v, &hub_cfg.tx_bps);
    } else if (k == "--cc") {
      ok = ParseCc(v);
      hub_cfg.cc = v;
    } else if (k == "--fec") {
      ok = v == "0" || v == "1";
      lite_fec = v == "1";
      lite_fec_set = true;
    } else if (k == "--workers") {
      ok = ParseWorkers(v, &workers);
      workers_set = true;
    } else if (k == "--log-level") {
      pcli::log::Level lv;
      ok = pcli::log::ParseLevel(v, &lv);
      if (ok) {
        pcli::log::SetCliLevel(lv);
      }
#if defined(PCLI_HAS_TCPMESH)
    } else if (k == "--config") {
      tcp_config_file = v;
      ok = !v.empty();
    } else if (k == "--relay-id") {
      ok = ParseRelayId(v, &tcp_relay_cfg.relay_id);
      tcp_relay_id_set = true;
    } else if (k == "--relay-secret-file") {
      tcp_relay_secret_file = v;
      ok = !v.empty();
    } else if (k == "--fallback-dest") {
      ok = ParseTcpHostPort(v, &tcp_relay_cfg.fallback_host, &tcp_relay_cfg.fallback_port);
      tcp_fallback_set = true;
    } else if (k == "--hub-fwd-tls-pin") {
      tcp_relay_cfg.hub_fwd_tls = true;
      tcp_relay_cfg.hub_fwd_tls_pin_hex = v;
      tcp_pin_set = true;
      ok = !v.empty();
#endif
    } else if (ParseHubTuning(k, v, &hub_cfg, &ok, &hub_tuning)) {
      // 范围在全部选项读完后统一检查。
    } else {
      ok = false;
    }
    if (!ok) {
      std::cerr << "pcli-hy2d: bad " << k << "\n";
      Usage();
      return 2;
    }
  }
  const bool is_hub = (mode == "hub");
  const bool is_relay = (mode == "relay");
  const bool is_lite_hub = (mode == "lite-hub");
  const bool is_lite_relay = (mode == "lite-relay");
  const bool is_tcp_hub = (mode == "tcp-hub");
  const bool is_tcp_relay = (mode == "tcp-relay");
  if (is_tcp_hub || is_tcp_relay) {
#if defined(PCLI_HAS_TCPMESH)
    if (!token_file.empty() || !obfs_file.empty() || hub_tuning || lite_fec_set) {
      std::cerr << "pcli-hy2d: incompatible options for tcp-hub/tcp-relay\n";
      return 2;
    }
    ::signal(SIGPIPE, SIG_IGN);
    if (is_tcp_hub) {
      if (tcp_config_file.empty() || !raw_listen.empty() || !raw_hub.empty() ||
          tcp_relay_id_set || !tcp_relay_secret_file.empty() ||
          tcp_fallback_set || tcp_pin_set) {
        Usage();
        return 2;
      }
      pcli::tcpmesh::TcpHubCfg tcfg;
      std::string err;
      if (!pcli::tcpmesh::LoadTcpHubConfigFile(tcp_config_file, &tcfg, &err)) {
        std::cerr << "pcli-hy2d: bad tcp-hub config: " << err << "\n";
        return 2;
      }
      if (workers_set) {
        tcfg.workers = workers;
      }
      return RunTcpHub(tcfg, tcfg.workers);
    }
    if (!tcp_config_file.empty() || !tcp_listen_ok || !tcp_hub_ok ||
        !tcp_relay_id_set || tcp_relay_secret_file.empty() || !tcp_fallback_set) {
      Usage();
      return 2;
    }
    if (!ReadToken(tcp_relay_secret_file, &tcp_relay_cfg.relay_secret)) {
      std::cerr << "pcli-hy2d: cannot read relay secret file (1..255 bytes, first line)\n";
      return 1;
    }
    tcp_relay_cfg.workers = workers;
    return RunTcpRelay(tcp_relay_cfg, workers);
#else
    (void)workers_set;
    std::cerr << "pcli-hy2d: tcpmesh not built; cmake -DPCLI_ENABLE_TCPMESH=ON\n";
    return 2;
#endif
  }
  (void)workers_set;
  if (!raw_listen.empty() && !legacy_listen_ok) {
    std::cerr << "pcli-hy2d: bad --listen\n";
    Usage();
    return 2;
  }
  if (!raw_hub.empty() && !legacy_hub_ok) {
    std::cerr << "pcli-hy2d: bad --hub\n";
    Usage();
    return 2;
  }
#if defined(PCLI_HAS_TCPMESH)
  if (!tcp_config_file.empty() || tcp_relay_id_set || !tcp_relay_secret_file.empty() ||
      tcp_fallback_set || tcp_pin_set) {
    std::cerr << "pcli-hy2d: --config / --relay-id / --relay-secret-file / "
                 "--fallback-dest / --hub-fwd-tls-pin are tcp-hub/tcp-relay-only\n";
    return 2;
  }
#endif
  if (token_file.empty() || (!is_hub && !is_relay && !is_lite_hub && !is_lite_relay)) {
    Usage();
    return 2;
  }
  if (lite_fec_set && !is_lite_hub) {
    std::cerr << "pcli-hy2d: --fec is lite-hub-only\n";
    return 2;
  }
  if (is_hub &&
      (hub_cfg.port == 0 || hub_cfg.cert_file.empty() || hub_cfg.key_file.empty())) {
    Usage();
    return 2;
  }
  if (is_lite_hub && hub_cfg.port == 0) {
    Usage();
    return 2;
  }
  if ((is_relay || is_lite_relay) && (relay_cfg.port == 0 || relay_cfg.hub_port == 0)) {
    Usage();
    return 2;
  }
  if (is_hub && hub_cfg.cc == "brutal" && hub_cfg.tx_bps == 0 &&
      hub_cfg.relay_down_rates.empty()) {
    std::cerr << "pcli-hy2d: cc=brutal needs --up-mbps or --relay-down-mbps for every down relay\n";
    return 2;
  }
  if (is_hub && hub_cfg.cc == "brutal" && !hub_cfg.relay_down_caps.empty()) {
    std::cerr << "pcli-hy2d: --relay-down-cap-mbps is for bbr/cubic/reno; brutal uses --relay-down-mbps\n";
    return 2;
  }
  if (!is_hub && !hub_cfg.relay_down_caps.empty()) {
    std::cerr << "pcli-hy2d: --relay-down-cap-mbps is hub-only\n";
    return 2;
  }
  if (!is_relay && !obfs_file.empty()) {
    std::cerr << "pcli-hy2d: --obfs-file is relay-only\n";
    return 2;
  }
  if ((!is_hub && !is_lite_hub) &&
      (!hub_cfg.relay_up.empty() || !hub_cfg.relay_down.empty() || !hub_cfg.relay_advertise.empty())) {
    std::cerr << "pcli-hy2d: --relay-up / --relay-down / --relay-advertise are hub-only\n";
    return 2;
  }
  if (!is_hub && (!hub_cfg.stripe_scheduler.empty() ||
                  hub_cfg.relay_adapt || !hub_cfg.relay_down_rates.empty())) {
    std::cerr << "pcli-hy2d: --relay-down-mbps / --relay-adapt / --stripe-scheduler are hub-only\n";
    return 2;
  }
  if ((!is_relay && !is_lite_relay) &&
      (!relay_cfg.pub_map.empty() || relay_cfg.client_pace_bps != 0)) {
    std::cerr << "pcli-hy2d: --public-map / --client-pace-mbps are relay-only\n";
    return 2;
  }
  if (!is_relay && relay_cfg.bind_pubs) {
    std::cerr << "pcli-hy2d: --bind-public is relay-only\n";
    return 2;
  }
  if (is_hub && hub_cfg.relay_up.empty() != hub_cfg.relay_down.empty()) {
    std::cerr << "pcli-hy2d: --relay-up and --relay-down must both be supplied\n";
    return 2;
  }
  if (is_hub && !CheckNodeRates(hub_cfg)) {
    return 2;
  }
  std::string why;
  if (hub_tuning && (!is_hub || !pcli::hy2m::MpCfgCheck(hub_cfg.mp, &why))) {
    std::cerr << "pcli-hy2d: " << (!is_hub ? "--mp-* options are hub-only" : why) << "\n";
    return 2;
  }
  std::string token;
  if (!ReadToken(token_file, &token)) {
    std::cerr << "pcli-hy2d: cannot read token file (1..255 bytes, first line)\n";
    return 1;
  }
  if (!obfs_file.empty() && !ReadObfs(obfs_file, &relay_cfg.obfs)) {
    std::cerr << "pcli-hy2d: cannot read obfs file (4..255 bytes, first line)\n";
    return 1;
  }
  ::signal(SIGPIPE, SIG_IGN);
  if (is_hub) {
    hub_cfg.token = token;
    return RunHub(hub_cfg, workers);
  }
  if (is_relay) {
    relay_cfg.token = token;
    return RunRelay(relay_cfg, workers);
  }
#if defined(PCLI_HAS_HY2MESHLITE)
  if (is_lite_hub) {
    pcli::hy2ml::LiteHubCfg lcfg;
    lcfg.listen_be = hub_cfg.listen_be;
    lcfg.port = hub_cfg.port;
    lcfg.token = token;
    lcfg.relay_up = hub_cfg.relay_up;
    lcfg.relay_down = hub_cfg.relay_down;
    lcfg.relay_advertise = hub_cfg.relay_advertise;
    lcfg.fec_auto = lite_fec;
    return RunLiteHub(lcfg, workers);
  }
  pcli::hy2ml::LiteRelayCfg lrcfg;
  lrcfg.listen_be = relay_cfg.listen_be;
  lrcfg.port = relay_cfg.port;
  lrcfg.ports = relay_cfg.ports;
  lrcfg.hub_be = relay_cfg.hub_be;
  lrcfg.hub_port = relay_cfg.hub_port;
  lrcfg.token = token;
  lrcfg.pub_map = relay_cfg.pub_map;
  lrcfg.client_pace_bps = relay_cfg.client_pace_bps;
  return RunLiteRelay(lrcfg, workers);
#else
  std::cerr << "pcli-hy2d: hy2meshlite not built; cmake -DPCLI_ENABLE_HY2MESHLITE=ON\n";
  return 2;
#endif
}
