#include "pcli/stack/probe.hpp"

#include "pcli/route/table.hpp"

#include <poll.h>
#include <sys/time.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>

#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif

namespace pcli {
namespace stack {
namespace {

const int kProbeMs = 8000;
const char kReq[] =
    "GET /generate_204 HTTP/1.1\r\n"
    "Host: www.gstatic.com\r\n"
    "User-Agent: pcli\r\n"
    "Connection: close\r\n"
    "\r\n";

std::int64_t NowMs() {
  timeval tv;
  std::memset(&tv, 0, sizeof(tv));
  ::gettimeofday(&tv, 0);
  return static_cast<std::int64_t>(tv.tv_sec) * 1000 +
         static_cast<std::int64_t>(tv.tv_usec) / 1000;
}

bool HttpOk(const std::string& resp) {
  const std::size_t at = resp.find("HTTP/1.");
  if (at == std::string::npos || resp.size() < at + 10) {
    return false;
  }
  const char code = resp[at + 9];
  return code == '2' || code == '3';
}

void NoteMiss(const std::string& resp) {
  std::cerr << "probe http missing";
  if (!resp.empty()) {
    std::cerr << " n=" << resp.size() << " head=";
    const std::size_t n = resp.size() < 48 ? resp.size() : 48;
    for (std::size_t i = 0; i < n; ++i) {
      const unsigned char c = static_cast<unsigned char>(resp[i]);
      if (c >= 32 && c < 127) {
        std::cerr << static_cast<char>(c);
      } else {
        std::cerr << '.';
      }
    }
  }
  std::cerr << "\n";
}

/// 默认路由网卡，避开回环和 TUN，避免探测包再进 pcli0。
std::string WanEgress() {
  std::ifstream in("/proc/net/route");
  if (!in) {
    return std::string();
  }
  std::string line;
  if (!std::getline(in, line)) {
    return std::string();
  }
  std::string best;
  unsigned long best_metric = 0xfffffffful;
  while (std::getline(in, line)) {
    std::string col[8];
    std::size_t n = 0;
    std::size_t i = 0;
    while (n < 8 && i < line.size()) {
      while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
        ++i;
      }
      if (i >= line.size()) {
        break;
      }
      const std::size_t begin = i;
      while (i < line.size() && line[i] != ' ' && line[i] != '\t') {
        ++i;
      }
      col[n++] = line.substr(begin, i - begin);
    }
    if (n < 8 || col[1] != "00000000" || col[7] != "00000000") {
      continue;
    }
    if (col[0] == "lo" || col[0] == "pcli0" || col[0] == "singtun0") {
      continue;
    }
    const unsigned long metric = std::strtoul(col[6].c_str(), 0, 16);
    if (best.empty() || metric < best_metric) {
      best_metric = metric;
      best = col[0];
    }
  }
  return best;
}

template <typename Link>
int DriveHttp(Link* link) {
  const std::int64_t t0 = NowMs();
  const std::int64_t deadline = t0 + kProbeMs;
  std::string req(kReq);
  std::string resp;
  while (NowMs() < deadline) {
    int ms = link->WaitMs();
    if (ms < 0) {
      NoteMiss(resp);
      return -1;
    }
    if (ms > 20) {
      ms = 20;
    }
    const int left = static_cast<int>(deadline - NowMs());
    if (left < ms) {
      ms = left < 0 ? 0 : left;
    }
    pollfd p;
    std::memset(&p, 0, sizeof(p));
    p.fd = link->Fd();
    p.events = POLLIN;
    if (link->WantWrite()) {
      p.events = static_cast<short>(p.events | POLLOUT);
    }
    if (link->Fd() < 0) {
      NoteMiss(resp);
      return -1;
    }
    if (::poll(&p, 1, ms) < 0 && errno != EINTR) {
      NoteMiss(resp);
      return -1;
    }
    // 请求写完就结束写会让服务端在回 204 之前关掉流，检查就失败。
    const int drv = link->Drive();
    if (link->Ready() && !req.empty()) {
      const int n = link->Write(reinterpret_cast<const std::uint8_t*>(req.data()), req.size());
      if (n > 0) {
        req.erase(0, static_cast<std::size_t>(n));
      }
    }
    unsigned char buf[512];
    for (;;) {
      const int n = link->Read(buf, sizeof(buf));
      if (n <= 0) {
        break;
      }
      resp.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
    }
    if (HttpOk(resp)) {
      const int took = static_cast<int>(NowMs() - t0);
      return took > 0 ? took : 1;
    }
    if (drv < 0 || (req.empty() && link->PeerFin())) {
      NoteMiss(resp);
      return -1;
    }
  }
  NoteMiss(resp);
  return -1;
}

#if defined(PCLI_HAS_HYSTERIA2)
int ProbeHy2(const route::Proxy& proxy, const std::string& egress) {
  hy2::Cfg cfg;
  cfg.auth = proxy.password;
  cfg.obfs_password = proxy.obfs_password;
  cfg.mpq = proxy.mpq;
  cfg.mpq_upstream = proxy.mpq_upstream;
  cfg.rx_bps = proxy.rx_bps;
  cfg.tx_bps = proxy.tx_bps;
  cfg.cc = proxy.cc;
  cfg.sni = proxy.sni;
  cfg.ca_file = proxy.ca_file;
  cfg.insecure = proxy.insecure;
  cfg.egress = egress;
  cfg.server_be = proxy.server_be;
  cfg.port = proxy.port;
  cfg.conns = proxy.conns;
  cfg.ports = proxy.ports;
  cfg.hop_ports = proxy.hop_ports;
  cfg.hop_s = proxy.hop_s;
  cfg.hop_relay = proxy.hop_relay;
  hy2::Link link;
  if (!link.Open(cfg) || !link.SetTcp("www.gstatic.com", 80)) {
    return -1;
  }
  return DriveHttp(&link);
}
#endif

#if defined(PCLI_HAS_TUIC)
int ProbeTuic(const route::Proxy& proxy, const std::string& egress) {
  tuic::Cfg cfg;
  cfg.uuid = proxy.uuid;
  cfg.mpq = proxy.mpq;
  cfg.mpq_upstream = proxy.mpq_upstream;
  cfg.password = proxy.password;
  cfg.sni = proxy.sni;
  cfg.ca_file = proxy.ca_file;
  cfg.alpn = proxy.alpn;
  cfg.insecure = proxy.insecure;
  cfg.egress = egress;
  cfg.server_be = proxy.server_be;
  cfg.port = proxy.port;
  cfg.udp_mode = (proxy.method == "quic") ? 1 : 0;
  cfg.conns = proxy.conns;
  cfg.ports = proxy.ports;
  tuic::Link link;
  if (!link.Open(cfg) || !link.SetTcp("www.gstatic.com", 80)) {
    return -1;
  }
  return DriveHttp(&link);
}
#endif

}  // namespace

bool ProbeGenerate204(const route::Table& table, int* latency_ms) {
  if (latency_ms == 0) {
    return false;
  }
  const route::Decision decision = table.DecideDomain("www.gstatic.com");
  route::Proxy proxy;
  if (!decision.allow || !table.FindProxy(decision.outbound, &proxy)) {
    std::cerr << "probe no proxy\n";
    return false;
  }
  const std::string egress = WanEgress();
  int ms = -1;
  if (proxy.type == "hysteria2") {
#if defined(PCLI_HAS_HYSTERIA2)
    ms = ProbeHy2(proxy, egress);
#else
    std::cerr << "probe hysteria2 not built\n";
#endif
  } else if (proxy.type == "tuic") {
#if defined(PCLI_HAS_TUIC)
    ms = ProbeTuic(proxy, egress);
#else
    std::cerr << "probe tuic not built\n";
#endif
  } else {
    std::cerr << "probe unsupported " << proxy.type << "\n";
  }
  proxy.password.clear();
  proxy.obfs_password.clear();
  proxy.uuid.clear();
  if (ms <= 0) {
    return false;
  }
  *latency_ms = ms;
  return true;
}

}  // namespace stack
}  // namespace pcli
