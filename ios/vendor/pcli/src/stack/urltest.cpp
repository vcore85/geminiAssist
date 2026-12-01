#include "pcli/stack/urltest.hpp"
#include "pcli/log.hpp"
#include "pcli/stack/outbound_tcp.hpp"
#if defined(PCLI_HAS_XHTTP)
#include "pcli/stack/xhttp_pool.hpp"
#endif
#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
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
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif
#include "pcli/stack/stop.hpp"
#if !defined(_WIN32) && !defined(PCLI_GEMINI_MIXED)
#include "pcli/stack/wg_hub.hpp"
#endif

#if defined(PCLI_HAS_TROJAN) || defined(PCLI_HAS_VLESS) || defined(PCLI_HAS_VMESS) || \
    defined(PCLI_HAS_ANYTLS) || defined(PCLI_HAS_TRUSTTUNNEL) || defined(PCLI_HAS_TLS_CLIENT)
#include "pcli/net/tls.hpp"
#define PCLI_URLTEST_TLS 1
#endif
#if defined(PCLI_HAS_TROJAN)
#include "pcli/protocol/trojan.hpp"
#endif
#if defined(PCLI_HAS_VLESS)
#include "pcli/protocol/vless.hpp"
#endif
#if defined(PCLI_HAS_VMESS)
#include "pcli/protocol/vmess.hpp"
#endif
#if defined(PCLI_HAS_SS2022)
#include "pcli/protocol/ss2022.hpp"
#endif
#if defined(PCLI_HAS_SOCKS5)
#include "pcli/protocol/socks5.hpp"
#endif
#if defined(PCLI_HAS_HTTP)
#include "pcli/protocol/http.hpp"
#endif

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <memory>

#include <cstdlib>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <vector>

namespace pcli {
namespace stack {
namespace {

const int kProbeTimeoutMs = 5000;
/// 本线程探测超时。urltest 线程用 kProbeTimeoutMs；API 测速按请求改。
thread_local int g_probe_ms = kProbeTimeoutMs;
const int kMaxProbeBytes = 4096;
#if defined(PCLI_HAS_HYSTERIA2)
thread_local hy2::Pool* g_probe_hy2_pool = 0;
#endif
#if defined(PCLI_HAS_HY2MESH)
thread_local hy2m::Pool* g_probe_hy2m_pool = 0;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
thread_local hy2ml::Pool* g_probe_hy2ml_pool = 0;
#endif
#if defined(PCLI_HAS_TCPMESH)
thread_local tcpmesh::Pool* g_probe_tcpmesh_pool = 0;
#endif
#if defined(PCLI_HAS_TUIC)
thread_local tuic::Pool* g_probe_tuic_pool = 0;
#endif

ThreadHandle g_thread;
std::mutex g_mu;
std::condition_variable g_cv;
route::Table* g_table = 0;
bool g_running = false;
bool g_started = false;
std::string g_egress;

std::int64_t NowMs() {
#if defined(_WIN32)
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
#else
  timeval tv;
  std::memset(&tv, 0, sizeof(tv));
  ::gettimeofday(&tv, 0);
  return static_cast<std::int64_t>(tv.tv_sec) * 1000 +
         static_cast<std::int64_t>(tv.tv_usec) / 1000;
#endif
}

#if !defined(_WIN32) && !defined(PCLI_GEMINI_MIXED)
void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

bool WaitFd(int fd, bool write, int timeout_ms) {
  pollfd p;
  std::memset(&p, 0, sizeof(p));
  p.fd = fd;
  p.events = write ? POLLOUT : POLLIN;
  const int rc = ::poll(&p, 1, timeout_ms);
  return rc > 0 && (p.revents & (write ? POLLOUT : POLLIN)) != 0;
}

int ConnectBe(std::uint32_t be, std::uint16_t port, int timeout_ms) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  SetNonBlock(fd);
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = be;
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (rc == 0) {
    return fd;
  }
  if (errno != EINPROGRESS) {
    ::close(fd);
    return -1;
  }
  if (!WaitFd(fd, true, timeout_ms)) {
    ::close(fd);
    return -1;
  }
  int err = 0;
  socklen_t len = sizeof(err);
  if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

bool ResolveHost(const std::string& host, std::uint32_t* be) {
  if (be == 0 || host.empty()) {
    return false;
  }
  in_addr a;
  if (::inet_pton(AF_INET, host.c_str(), &a) == 1) {
    *be = a.s_addr;
    return true;
  }
  addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = 0;
  if (::getaddrinfo(host.c_str(), 0, &hints, &res) != 0 || res == 0) {
    return false;
  }
  const sockaddr_in* sin = reinterpret_cast<sockaddr_in*>(res->ai_addr);
  *be = sin->sin_addr.s_addr;
  ::freeaddrinfo(res);
  return true;
}

#if defined(PCLI_URLTEST_TLS)
typedef tls::Session* TlsPtr;
#else
typedef void* TlsPtr;
#endif

bool WriteAll(int fd, const std::uint8_t* data, std::size_t n, int timeout_ms, TlsPtr tls) {
  std::size_t off = 0;
  const std::int64_t deadline = NowMs() + timeout_ms;
  while (off < n) {
    const int left = static_cast<int>(deadline - NowMs());
    if (left <= 0) {
      return false;
    }
#if defined(PCLI_URLTEST_TLS)
    if (tls != 0) {
      const int w = tls->Write(data + off, n - off);
      if (w > 0) {
        off += static_cast<std::size_t>(w);
        continue;
      }
      if (w == -1) {
        if (!WaitFd(fd, tls->WantWrite(), left)) {
          return false;
        }
        continue;
      }
      return false;
    }
#else
    (void)tls;
#endif
    if (!WaitFd(fd, true, left)) {
      return false;
    }
    const ssize_t w = ::send(fd, data + off, n - off, MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      return false;
    }
    if (w == 0) {
      return false;
    }
    off += static_cast<std::size_t>(w);
  }
  return true;
}

int ReadSome(int fd, std::uint8_t* buf, std::size_t n, int timeout_ms, TlsPtr tls) {
  const std::int64_t deadline = NowMs() + timeout_ms;
  while (true) {
    const int left = static_cast<int>(deadline - NowMs());
    if (left <= 0) {
      return -1;
    }
#if defined(PCLI_URLTEST_TLS)
    if (tls != 0) {
      const int r = tls->Read(buf, n);
      if (r > 0 || r == 0) {
        return r;
      }
      if (r == -1) {
        if (!WaitFd(fd, tls->WantWrite(), left)) {
          return -1;
        }
        continue;
      }
      return -1;
    }
#else
    (void)tls;
#endif
    if (!WaitFd(fd, false, left)) {
      return -1;
    }
    const ssize_t r = ::recv(fd, buf, n, 0);
    if (r < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      return -1;
    }
    return static_cast<int>(r);
  }
}

#if defined(PCLI_URLTEST_TLS)
bool TlsReady(int fd, tls::Session* sess, const route::Proxy& proxy, int timeout_ms) {
  tls::Opts opts;
  opts.verify = !proxy.insecure;
  opts.sni = proxy.sni;
  opts.ca_file = proxy.ca_file;
  opts.reality_public_key = proxy.reality_pbk;
  opts.reality_short_id = proxy.reality_sid;
  opts.reality_fingerprint = proxy.reality_fp;
  if (!sess->Open(fd, opts)) {
    return false;
  }
  const std::int64_t deadline = NowMs() + timeout_ms;
  while (true) {
    const int left = static_cast<int>(deadline - NowMs());
    if (left <= 0) {
      return false;
    }
    const int hs = sess->Handshake();
    if (hs == 1) {
      return true;
    }
    if (hs == -2) {
      return false;
    }
    if (!WaitFd(fd, sess->WantWrite(), left)) {
      return false;
    }
  }
}
#endif
#endif

std::string BuildGet(const route::UrltestGroup& g) {
  std::string req = "GET ";
  req += g.url_path;
  req += " HTTP/1.1\r\nHost: ";
  req += g.url_host;
  const bool hide_port = g.url_port == 80 || (g.probe_tls && g.url_port == 443);
  if (!hide_port) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u", static_cast<unsigned>(g.url_port));
    req += ":";
    req += buf;
  }
  req += "\r\nConnection: close\r\nUser-Agent: pcli-urltest\r\n\r\n";
  return req;
}

bool HasStatusLine(const std::string& buf) {
  const std::size_t line = buf.find("\r\n");
  if (line == std::string::npos || line < 12) {
    return false;
  }
  return buf.compare(0, 5, "HTTP/") == 0;
}

#if !defined(_WIN32) && !defined(PCLI_GEMINI_MIXED)
bool ReadUntilStatus(int fd, TlsPtr tls, int timeout_ms, std::string* out) {
  std::uint8_t tmp[512];
  const std::int64_t deadline = NowMs() + timeout_ms;
  while (out->size() < static_cast<std::size_t>(kMaxProbeBytes)) {
    if (HasStatusLine(*out)) {
      return true;
    }
    const int left = static_cast<int>(deadline - NowMs());
    if (left <= 0) {
      return false;
    }
    const int n = ReadSome(fd, tmp, sizeof(tmp), left, tls);
    if (n <= 0) {
      return HasStatusLine(*out);
    }
    out->append(reinterpret_cast<char*>(tmp), static_cast<std::size_t>(n));
  }
  return HasStatusLine(*out);
}

int MeasureDirect(const route::UrltestGroup& g) {
  std::uint32_t be = 0;
  if (!ResolveHost(g.url_host, &be)) {
    return -1;
  }
  const std::int64_t t0 = NowMs();
  const int fd = ConnectBe(be, g.url_port, g_probe_ms);
  if (fd < 0) {
    return -1;
  }
  TlsPtr tls = 0;
#if defined(PCLI_URLTEST_TLS)
  tls::Session sess;
  if (g.probe_tls) {
    route::Proxy p;
    p.sni = g.url_host;
    p.insecure = false;
    if (!TlsReady(fd, &sess, p, g_probe_ms)) {
      ::close(fd);
      return -1;
    }
    tls = &sess;
  }
#else
  if (g.probe_tls) {
    ::close(fd);
    return -1;
  }
#endif
  const std::string req = BuildGet(g);
  if (!WriteAll(fd, reinterpret_cast<const std::uint8_t*>(req.data()), req.size(),
                g_probe_ms, tls)) {
    ::close(fd);
    return -1;
  }
  std::string resp;
  const bool ok = ReadUntilStatus(fd, tls, g_probe_ms, &resp);
  ::close(fd);
  if (!ok) {
    return -1;
  }
  return static_cast<int>(NowMs() - t0);
}

/// wireguard 成员：pin 拨号经 TUN 进隧道，测真实 HTTP 往返。
int MeasureWg(const std::string& member, const route::UrltestGroup& g) {
  std::uint32_t be = 0;
  if (!ResolveHost(g.url_host, &be)) {
    return -1;
  }
  const std::int64_t t0 = NowMs();
  const int fd = WgConnectTcp(member, be, g.url_port);
  if (fd < 0) {
    return -1;
  }
  int err = 0;
  socklen_t len = sizeof(err);
  if (!WaitFd(fd, true, g_probe_ms) ||
      ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
    ::close(fd);
    return -1;
  }
  TlsPtr tls = 0;
#if defined(PCLI_URLTEST_TLS)
  tls::Session sess;
  if (g.probe_tls) {
    route::Proxy p;
    p.sni = g.url_host;
    p.insecure = false;
    if (!TlsReady(fd, &sess, p, g_probe_ms)) {
      ::close(fd);
      return -1;
    }
    tls = &sess;
  }
#else
  if (g.probe_tls) {
    ::close(fd);
    return -1;
  }
#endif
  const std::string req = BuildGet(g);
  std::string resp;
  const bool ok = WriteAll(fd, reinterpret_cast<const std::uint8_t*>(req.data()), req.size(),
                           g_probe_ms, tls) &&
                  ReadUntilStatus(fd, tls, g_probe_ms, &resp);
  ::close(fd);
  return ok ? static_cast<int>(NowMs() - t0) : -1;
}

bool IsWgMember(const route::Table* table, const std::string& member) {
  for (std::size_t i = 0; i < table->WgCount(); ++i) {
    if (table->WgAt(i)->name == member) {
      return true;
    }
  }
  return false;
}

int MeasureTcpRtt(const route::Proxy& proxy) {
  const std::int64_t t0 = NowMs();
  const int fd = ConnectBe(proxy.server_be, proxy.port, g_probe_ms);
  if (fd < 0) {
    return -1;
  }
  ::close(fd);
  return static_cast<int>(NowMs() - t0);
}

#if defined(PCLI_HAS_SOCKS5)
int MeasureSocks(const route::Proxy& proxy, const route::UrltestGroup& g) {
  const std::int64_t t0 = NowMs();
  const int fd = ConnectBe(proxy.server_be, proxy.port, g_probe_ms);
  if (fd < 0) {
    return -1;
  }
  protocol::Socks5 client;
  protocol::SocksCfg cfg;
  cfg.user = proxy.username;
  cfg.pass = proxy.password;
  protocol::SocksAddr addr;
  addr.domain = g.url_host;
  addr.port = g.url_port;
  std::vector<std::uint8_t> pending;
  if (!client.Start(cfg, addr, &pending)) {
    ::close(fd);
    return -1;
  }
  std::uint8_t tmp[512];
  std::string resp;
  const std::int64_t deadline = NowMs() + g_probe_ms;
  while (!client.HeaderDone()) {
    if (!pending.empty()) {
      if (!WriteAll(fd, &pending[0], pending.size(), g_probe_ms, 0)) {
        ::close(fd);
        return -1;
      }
      pending.clear();
    }
    const int left = static_cast<int>(deadline - NowMs());
    if (left <= 0) {
      ::close(fd);
      return -1;
    }
    const int n = ReadSome(fd, tmp, sizeof(tmp), left, 0);
    if (n <= 0) {
      ::close(fd);
      return -1;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    const int fr = client.Feed(tmp, static_cast<std::size_t>(n), &pieces);
    if (fr < 0) {
      ::close(fd);
      return -1;
    }
    client.TakeTx(&pending);
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      if (!pieces[i].empty()) {
        resp.append(reinterpret_cast<char*>(&pieces[i][0]), pieces[i].size());
      }
    }
  }
  const std::string req = BuildGet(g);
  std::vector<std::uint8_t> sealed;
  if (!client.Seal(reinterpret_cast<const std::uint8_t*>(req.data()), req.size(), &sealed) ||
      sealed.empty()) {
    ::close(fd);
    return -1;
  }
  if (!WriteAll(fd, &sealed[0], sealed.size(), g_probe_ms, 0)) {
    ::close(fd);
    return -1;
  }
  while (!HasStatusLine(resp)) {
    const int left = static_cast<int>(deadline - NowMs());
    if (left <= 0) {
      ::close(fd);
      return -1;
    }
    const int n = ReadSome(fd, tmp, sizeof(tmp), left, 0);
    if (n <= 0) {
      ::close(fd);
      return -1;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (client.Feed(tmp, static_cast<std::size_t>(n), &pieces) < 0) {
      ::close(fd);
      return -1;
    }
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      if (!pieces[i].empty()) {
        resp.append(reinterpret_cast<char*>(&pieces[i][0]), pieces[i].size());
      }
    }
  }
  ::close(fd);
  return static_cast<int>(NowMs() - t0);
}
#endif

#if defined(PCLI_HAS_HTTP)
int MeasureHttp(const route::Proxy& proxy, const route::UrltestGroup& g) {
  const std::int64_t t0 = NowMs();
  const int fd = ConnectBe(proxy.server_be, proxy.port, g_probe_ms);
  if (fd < 0) {
    return -1;
  }
  protocol::Http client;
  protocol::HttpCfg cfg;
  cfg.user = proxy.username;
  cfg.pass = proxy.password;
  protocol::HttpAddr addr;
  addr.domain = g.url_host;
  addr.port = g.url_port;
  std::vector<std::uint8_t> pending;
  if (!client.Start(cfg, addr, &pending) || pending.empty()) {
    ::close(fd);
    return -1;
  }
  if (!WriteAll(fd, &pending[0], pending.size(), g_probe_ms, 0)) {
    ::close(fd);
    return -1;
  }
  std::uint8_t tmp[512];
  std::string tunnel;
  const std::int64_t deadline = NowMs() + g_probe_ms;
  while (!client.HeaderDone()) {
    const int left = static_cast<int>(deadline - NowMs());
    if (left <= 0) {
      ::close(fd);
      return -1;
    }
    const int n = ReadSome(fd, tmp, sizeof(tmp), left, 0);
    if (n <= 0) {
      ::close(fd);
      return -1;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (client.Feed(tmp, static_cast<std::size_t>(n), &pieces) < 0) {
      ::close(fd);
      return -1;
    }
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      if (!pieces[i].empty()) {
        tunnel.append(reinterpret_cast<char*>(&pieces[i][0]), pieces[i].size());
      }
    }
  }
  const std::string req = BuildGet(g);
  std::vector<std::uint8_t> sealed;
  if (!client.Seal(reinterpret_cast<const std::uint8_t*>(req.data()), req.size(), &sealed) ||
      sealed.empty()) {
    ::close(fd);
    return -1;
  }
  if (!WriteAll(fd, &sealed[0], sealed.size(), g_probe_ms, 0)) {
    ::close(fd);
    return -1;
  }
  std::string resp = tunnel;
  while (!HasStatusLine(resp)) {
    const int left = static_cast<int>(deadline - NowMs());
    if (left <= 0) {
      ::close(fd);
      return -1;
    }
    const int n = ReadSome(fd, tmp, sizeof(tmp), left, 0);
    if (n <= 0) {
      ::close(fd);
      return -1;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (client.Feed(tmp, static_cast<std::size_t>(n), &pieces) < 0) {
      ::close(fd);
      return -1;
    }
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      if (!pieces[i].empty()) {
        resp.append(reinterpret_cast<char*>(&pieces[i][0]), pieces[i].size());
      }
    }
  }
  ::close(fd);
  return static_cast<int>(NowMs() - t0);
}
#endif

int MeasureHeaderProxy(const route::Proxy& proxy, const route::UrltestGroup& g,
                       const std::vector<std::uint8_t>& header) {
  const std::int64_t t0 = NowMs();
  const int fd = ConnectBe(proxy.server_be, proxy.port, g_probe_ms);
  if (fd < 0) {
    return -1;
  }
  TlsPtr tls = 0;
#if defined(PCLI_URLTEST_TLS)
  tls::Session sess;
  if (proxy.tls) {
    if (!TlsReady(fd, &sess, proxy, g_probe_ms)) {
      ::close(fd);
      return -1;
    }
    tls = &sess;
  }
#else
  if (proxy.tls) {
    ::close(fd);
    return -1;
  }
#endif
  std::vector<std::uint8_t> wire = header;
  const std::string req = BuildGet(g);
  wire.insert(wire.end(), req.begin(), req.end());
  if (wire.empty() || !WriteAll(fd, &wire[0], wire.size(), g_probe_ms, tls)) {
    ::close(fd);
    return -1;
  }
  std::string resp;
  const bool ok = ReadUntilStatus(fd, tls, g_probe_ms, &resp);
  ::close(fd);
  if (!ok && resp.empty()) {
    return -1;
  }
  return static_cast<int>(NowMs() - t0);
}

int MeasureOutbound(route::Table* table, const std::string& member,
                    const route::UrltestGroup& g, const std::string& egress, bool unified);

int ProbeOne(route::Table* table, const route::UrltestGroup& g, const std::string& member) {
  route::Proxy proxy;
  if (IsWgMember(table, member)) {
    return MeasureWg(member, g);
  }
  if (!table->FindOutboundProxy(member, &proxy)) {
    return MeasureDirect(g);
  }
  if (proxy.type == "hy2meshlite" || proxy.type == "tcpmesh" ||
      (g.probe_tls && (proxy.type == "vmess" || proxy.type == "ss2022"))) {
    std::string egress;
    { std::lock_guard<std::mutex> lock(g_mu); egress = g_egress; }
    return MeasureOutbound(table, member, g, egress, table->Api().unified_delay);
  }
  if (!proxy.network.empty() && proxy.network != "tcp") {
    PCLI_LOG_DEBUG << "urltest " << g.name << " " << member
                   << " transport=" << proxy.network << " tcp-rtt-only";
    return MeasureTcpRtt(proxy);
  }
  if (proxy.type == "socks5") {
#if defined(PCLI_HAS_SOCKS5)
    return MeasureSocks(proxy, g);
#else
    return -1;
#endif
  }
  if (proxy.type == "http") {
#if defined(PCLI_HAS_HTTP)
    return MeasureHttp(proxy, g);
#else
    return -1;
#endif
  }
  if (proxy.type == "trojan") {
#if defined(PCLI_HAS_TROJAN)
    protocol::TrojanAddr addr;
    addr.domain = g.url_host;
    addr.port = g.url_port;
    std::vector<std::uint8_t> hdr;
    if (!protocol::TrojanHeader(proxy.password, addr, &hdr)) {
      return -1;
    }
    return MeasureHeaderProxy(proxy, g, hdr);
#else
    return -1;
#endif
  }
  if (proxy.type == "vless") {
#if defined(PCLI_HAS_VLESS)
    protocol::VlessAddr addr;
    addr.domain = g.url_host;
    addr.port = g.url_port;
    std::vector<std::uint8_t> hdr;
    if (!protocol::VlessHeader(proxy.password, addr, &hdr)) {
      return -1;
    }
    return MeasureHeaderProxy(proxy, g, hdr);
#else
    return -1;
#endif
  }
  if (proxy.type == "vmess") {
#if defined(PCLI_HAS_VMESS)
    protocol::Vmess client;
    protocol::VmessAddr addr;
    addr.domain = g.url_host;
    addr.port = g.url_port;
    addr.cmd = 0x01;
    std::vector<std::uint8_t> hdr;
    if (!client.Start(proxy.password, addr, &hdr)) {
      return -1;
    }
    const std::string req = BuildGet(g);
    std::vector<std::uint8_t> sealed;
    if (!client.Seal(reinterpret_cast<const std::uint8_t*>(req.data()), req.size(),
                     &sealed)) {
      return -1;
    }
    hdr.insert(hdr.end(), sealed.begin(), sealed.end());
    const std::int64_t t0 = NowMs();
    const int fd = ConnectBe(proxy.server_be, proxy.port, g_probe_ms);
    if (fd < 0) {
      return -1;
    }
    TlsPtr tls = 0;
#if defined(PCLI_URLTEST_TLS)
    tls::Session sess;
    if (proxy.tls) {
      if (!TlsReady(fd, &sess, proxy, g_probe_ms)) {
        ::close(fd);
        return -1;
      }
      tls = &sess;
    }
#else
    if (proxy.tls) {
      ::close(fd);
      return -1;
    }
#endif
    if (hdr.empty() || !WriteAll(fd, &hdr[0], hdr.size(), g_probe_ms, tls)) {
      ::close(fd);
      return -1;
    }
    std::uint8_t tmp[256];
    const int n = ReadSome(fd, tmp, sizeof(tmp), g_probe_ms, tls);
    ::close(fd);
    if (n <= 0) {
      return -1;
    }
    return static_cast<int>(NowMs() - t0);
#else
    return -1;
#endif
  }
  if (proxy.type == "ss2022") {
#if defined(PCLI_HAS_SS2022)
    protocol::Ss2022 client;
    protocol::SsAddr addr;
    addr.domain = g.url_host;
    addr.port = g.url_port;
    std::vector<std::uint8_t> hdr;
    if (!client.Start(proxy.method, proxy.password, addr, &hdr)) {
      return -1;
    }
    const std::string req = BuildGet(g);
    std::vector<std::uint8_t> sealed;
    if (!client.Seal(reinterpret_cast<const std::uint8_t*>(req.data()), req.size(),
                     &sealed)) {
      return -1;
    }
    hdr.insert(hdr.end(), sealed.begin(), sealed.end());
    const std::int64_t t0 = NowMs();
    const int fd = ConnectBe(proxy.server_be, proxy.port, g_probe_ms);
    if (fd < 0) {
      return -1;
    }
    if (hdr.empty() || !WriteAll(fd, &hdr[0], hdr.size(), g_probe_ms, 0)) {
      ::close(fd);
      return -1;
    }
    std::uint8_t tmp[256];
    const int n = ReadSome(fd, tmp, sizeof(tmp), g_probe_ms, 0);
    ::close(fd);
    if (n <= 0) {
      return -1;
    }
    return static_cast<int>(NowMs() - t0);
#else
    return -1;
#endif
  }
  PCLI_LOG_DEBUG << "urltest " << g.name << " " << member << " type=" << proxy.type
                 << " tcp-rtt-only";
  return MeasureTcpRtt(proxy);
}
#else
int MeasureOutbound(route::Table* table, const std::string& member,
                    const route::UrltestGroup& group, const std::string& egress,
                    bool unified);

int ProbeOne(route::Table* table, const route::UrltestGroup& group,
             const std::string& member) {
  std::string egress;
  {
    std::lock_guard<std::mutex> lock(g_mu);
    egress = g_egress;
  }
  return MeasureOutbound(table, member, group, egress, table->Api().unified_delay);
}
#endif

struct ObsJob {
  route::Table* table;
  std::string url;
  int timeout_ms;
  std::vector<std::string> tags;
  std::vector<int> ms;
  std::size_t next;
};

void* ObsWorker(void* arg) {
  ObsJob* job = static_cast<ObsJob*>(arg);
  for (;;) {
    g_mu.lock();
    const bool stop = !g_running;
    const std::size_t i = job->next;
    if (!stop && i < job->tags.size()) {
      job->next = i + 1;
    }
    g_mu.unlock();
    if (stop || i >= job->tags.size()) {
      return 0;
    }
    std::string egress;
    {
      std::lock_guard<std::mutex> lock(g_mu);
      egress = g_egress;
    }
    job->ms[i] = ProbeDelay(job->table, job->tags[i], job->url, job->timeout_ms, egress);
  }
}

void RunObservatory(route::Table* table) {
  if (table == 0 || !table->HasObservatory()) {
    return;
  }
  const route::ObservatoryConfig& o = table->Observatory();
  const std::vector<std::string> tags = table->ObservatorySubjects();
  const int timeout = o.timeout_ms > 0 ? o.timeout_ms : kProbeTimeoutMs;
  std::vector<int> ms(tags.size(), -1);
  if (o.enable_concurrency && tags.size() > 1) {
    ObsJob job;
    job.table = table;
    job.url = o.probe_url;
    job.timeout_ms = timeout;
    job.tags = tags;
    job.ms.assign(tags.size(), -1);
    job.next = 0;
    ThreadHandle extra;
    const bool spawned = SpawnThread(&extra, ObsWorker, &job) == 0;
    ObsWorker(&job);
    if (spawned) {
      JoinThread(&extra);
    }
    ms.swap(job.ms);
  } else {
    for (std::size_t i = 0; i < tags.size(); ++i) {
      g_mu.lock();
      const bool stop = !g_running;
      g_mu.unlock();
      if (stop) {
        return;
      }
      std::string egress;
      {
        std::lock_guard<std::mutex> lock(g_mu);
        egress = g_egress;
      }
      ms[i] = ProbeDelay(table, tags[i], o.probe_url, timeout, egress);
    }
  }
  std::vector<route::ObserveStatus> st;
  int alive = 0;
  for (std::size_t i = 0; i < tags.size(); ++i) {
    route::ObserveStatus s;
    s.tag = tags[i];
    s.delay_ms = ms[i];
    s.alive = s.delay_ms >= 0;
    if (s.alive) {
      ++alive;
    }
    table->RecordDelay(tags[i], s.delay_ms);
    st.push_back(s);
    PCLI_LOG_DEBUG << "observatory " << s.tag << " ms=" << s.delay_ms;
  }
  table->SetObserveStatus(st);
  PCLI_LOG_INFO << "observatory alive=" << alive << "/" << tags.size()
                << (o.burst ? " burst" : "");
}

void RunGroup(route::Table* table, const route::UrltestGroup& g) {
  std::vector<int> ms(g.members.size(), -1);
  for (std::size_t i = 0; i < g.members.size(); ++i) {
    g_mu.lock();
    const bool stop = !g_running;
    g_mu.unlock();
    if (stop) {
      return;
    }
    ms[i] = ProbeOne(table, g, g.members[i]);
    table->RecordDelay(g.members[i], ms[i]);
  }
  const std::size_t next = UrltestPick(ms, g.winner, g.tolerance_ms);
  if (next < g.members.size()) {
    table->SetUrltestWinnerMember(g.name, g.members[next]);
  }
  const int picked = (next < ms.size()) ? ms[next] : -1;
  const std::string winner_name = (next < g.members.size()) ? g.members[next] : "";
  PCLI_LOG_INFO << "urltest " << g.name << " pick=" << winner_name << " ms="
                << picked;
}

void* ThreadMain(void*) {
  while (true) {
    g_mu.lock();
    route::Table* table = g_table;
    const bool run = g_running;
    g_mu.unlock();
    if (!run || table == 0) {
      break;
    }
    int sleep_sec = 300;
    if (table->HasObservatory() && table->Observatory().interval_sec > 0) {
      sleep_sec = table->Observatory().interval_sec;
    }
    // 热重载：每个组拿住所在快照再探测；配置一换（epoch 变）就提前醒来跑新一轮。
    const std::uint32_t epoch = table->ConfigEpoch();
    const std::size_t n = table->UrltestCount();
    for (std::size_t i = 0; i < n; ++i) {
      const route::UrltestGroup* g = 0;
      const std::shared_ptr<const void> pin = table->PinUrltest(i, &g);
      if (g == 0) {
        continue;
      }
      // selector / balancer 不在这里探测（observatory 单独跑）。
      if (g->interval_sec <= 0) {
        continue;
      }
      if (g->interval_sec < sleep_sec) {
        sleep_sec = g->interval_sec;
      }
      RunGroup(table, *g);
    }
    RunObservatory(table);
    std::unique_lock<std::mutex> lock(g_mu);
    for (int s = 0; s < sleep_sec && g_running && table->ConfigEpoch() == epoch; ++s) {
      g_cv.wait_for(lock, std::chrono::seconds(1), []() { return !g_running; });
    }
  }
  return 0;
}

void SelfCheck() {
  std::vector<int> a;
  a.push_back(100);
  a.push_back(80);
  a.push_back(-1);
  if (UrltestPick(a, 0, 50) != 0) {
    std::cerr << "urltest self-check sticky failed\n";
    return;
  }
  if (UrltestPick(a, 0, 10) != 1) {
    std::cerr << "urltest self-check switch failed\n";
    return;
  }
  std::string host;
  std::uint16_t port = 0;
  std::string path;
  if (!UrltestParseUrl("http://www.gstatic.com/generate_204", &host, &port, &path) ||
      host != "www.gstatic.com" || port != 80 || path != "/generate_204") {
    std::cerr << "urltest self-check url failed\n";
    return;
  }
  bool https = false;
  if (!UrltestParseUrl("https://www.gstatic.com/generate_204", &host, &port, &path, &https) ||
      !https || port != 443 || host != "www.gstatic.com") {
    std::cerr << "urltest self-check https parse failed\n";
    return;
  }
  std::vector<int> d;
  d.push_back(80);
  d.push_back(40);
  d.push_back(-1);
  if (route::Table::BalancerSelect(d, true, route::kBalLeastPing, 0, 3) != 1) {
    std::cerr << "balancer self-check leastPing failed\n";
    return;
  }
  if (route::Table::BalancerSelect(d, true, route::kBalRoundRobin, 0, 3) != 0) {
    std::cerr << "balancer self-check roundRobin skip-dead failed\n";
    return;
  }
  std::vector<int> all_dead;
  all_dead.push_back(-1);
  all_dead.push_back(-1);
  if (route::Table::BalancerSelect(all_dead, true, route::kBalLeastPing, 0, 2) != 2) {
    std::cerr << "balancer self-check fallback index failed\n";
    return;
  }
  std::vector<route::LoadNode> ln(2);
  ln[0].idx = 0;
  ln[0].delay_ms = 80;
  ln[0].avg_ms = 80;
  ln[0].deviation_ms = 40;
  ln[0].count_all = 4;
  ln[0].count_fail = 0;
  ln[1].idx = 1;
  ln[1].delay_ms = 50;
  ln[1].avg_ms = 50;
  ln[1].deviation_ms = 10;
  ln[1].count_all = 4;
  ln[1].count_fail = 0;
  route::LeastLoadSettings cfg;
  cfg.expected = 1;
  if (route::Table::LeastLoadSelect(ln, cfg, 0) != 1) {
    std::cerr << "balancer self-check leastLoad failed\n";
    return;
  }
  ln[1].count_fail = 4;
  ln[1].count_all = 4;
  if (route::Table::LeastLoadSelect(ln, cfg, 0) != 0) {
    std::cerr << "balancer self-check leastLoad skip-dead failed\n";
  }
}

struct SelfCheckOnce {
  SelfCheckOnce() { SelfCheck(); }
} g_selfcheck;

}  // namespace

std::size_t UrltestPick(const std::vector<int>& latencies, std::size_t cur,
                        int tolerance_ms) {
  if (latencies.empty()) {
    return 0;
  }
  std::size_t best = latencies.size();
  for (std::size_t i = 0; i < latencies.size(); ++i) {
    if (latencies[i] < 0) {
      continue;
    }
    if (best >= latencies.size() || latencies[i] < latencies[best]) {
      best = i;
    }
  }
  if (best >= latencies.size()) {
    return cur < latencies.size() ? cur : 0;
  }
  if (cur < latencies.size() && latencies[cur] >= 0) {
    if (latencies[cur] <= latencies[best] + tolerance_ms) {
      return cur;
    }
  }
  return best;
}

namespace {

#if defined(PCLI_URLTEST_TLS)
int FlushInner(OutboundTcp* out, tls::Session* sess, std::string* pending) {
  std::uint8_t buf[2048];
  for (;;) {
    const int n = sess->PullCipher(buf, sizeof(buf));
    if (n == 0) {
      break;
    }
    if (n < 0) {
      return -1;
    }
    pending->append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
  }
  while (!pending->empty()) {
    const int w = out->WriteApp(reinterpret_cast<const std::uint8_t*>(pending->data()),
                                pending->size());
    if (w < 0) {
      return -1;
    }
    if (w == 0) {
      return 0;
    }
    pending->erase(0, static_cast<std::size_t>(w));
  }
  return 1;
}

int PullInner(OutboundTcp* out, tls::Session* sess) {
  std::uint8_t buf[2048];
  for (;;) {
    const int n = out->ReadApp(buf, sizeof(buf));
    if (n == -1) {
      return 1;
    }
    if (n <= 0) {
      return -1;
    }
    if (sess->PushCipher(buf, static_cast<std::size_t>(n)) != n) {
      return -1;
    }
  }
}

#endif

bool WaitOut(OutboundTcp* out, int wait_ms) {
#if defined(PCLI_GEMINI_MIXED)
  if (StopRequested()) return false;
#endif
  net::PollFd p;
  out->FillPoll(&p);
  std::vector<net::PollFd> pfds;
  if (p.fd != net::kInvalidSocket) {
    pfds.push_back(p);
  }
#if defined(PCLI_HAS_XHTTP)
  XhttpPool* pool = XhttpPool::Current();
  if (pool != 0) {
    pool->AppendPoll(&pfds);
    const int xw = pool->WaitMs();
    wait_ms = xw >= 0 && xw < wait_ms ? xw : wait_ms;
  }
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  if (g_probe_hy2_pool != 0) {
    g_probe_hy2_pool->AppendPoll(&pfds);
    const int hw = g_probe_hy2_pool->WaitMs();
    wait_ms = hw >= 0 && hw < wait_ms ? hw : wait_ms;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (g_probe_tuic_pool != 0) {
    g_probe_tuic_pool->AppendPoll(&pfds);
    const int tw = g_probe_tuic_pool->WaitMs();
    wait_ms = tw >= 0 && tw < wait_ms ? tw : wait_ms;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (g_probe_hy2m_pool != 0) {
    g_probe_hy2m_pool->AppendPoll(&pfds);
    const int mw = g_probe_hy2m_pool->WaitMs();
    wait_ms = mw >= 0 && mw < wait_ms ? mw : wait_ms;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (g_probe_hy2ml_pool != 0) {
    g_probe_hy2ml_pool->AppendPoll(&pfds);
    const int mlw = g_probe_hy2ml_pool->NextWaitMs();
    wait_ms = mlw >= 0 && mlw < wait_ms ? mlw : wait_ms;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (g_probe_tcpmesh_pool != 0) {
    g_probe_tcpmesh_pool->AppendPoll(&pfds);
    const int tmw = g_probe_tcpmesh_pool->NextWaitMs();
    wait_ms = tmw >= 0 && tmw < wait_ms ? tmw : wait_ms;
  }
#endif
  if (wait_ms < 0) {
    wait_ms = 50;
  }
  const int rc = net::Poll(pfds.empty() ? 0 : &pfds[0], pfds.size(), wait_ms);
  if (rc < 0 && !net::SocketInterrupted(net::LastSocketError())) {
    return false;
  }
#if defined(PCLI_HAS_XHTTP)
  if (pool != 0) {
    pool->DriveAll();
  }
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  if (g_probe_hy2_pool != 0) {
    g_probe_hy2_pool->DriveAll(&pfds);
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (g_probe_tuic_pool != 0) {
    g_probe_tuic_pool->DriveAll(&pfds);
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (g_probe_hy2m_pool != 0) g_probe_hy2m_pool->DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (g_probe_hy2ml_pool != 0) {
    g_probe_hy2ml_pool->Poll(pfds);
    g_probe_hy2ml_pool->Tick();
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (g_probe_tcpmesh_pool != 0) {
    g_probe_tcpmesh_pool->Poll(pfds);
    g_probe_tcpmesh_pool->Tick();
  }
#endif
  if (p.fd != net::kInvalidSocket && !pfds.empty()) {
    p.revents = pfds[0].revents;
  }
  out->Drive(p);
  return true;
}

#if defined(PCLI_URLTEST_TLS)

/// unified：第一次请求 keep-alive 读完整个应答，同一条内层 TLS 再发一次，重新计时只报第二次；
/// 连接不能复用或第二次失败时报第一次（和明文 MeasureOutbound 一致）。
int InnerHttpsGet(OutboundTcp* out, const route::UrltestGroup& g, std::int64_t t0,
                  std::int64_t deadline, bool unified) {
  tls::Session sess;
  tls::Opts opts;
  opts.verify = true;
  opts.sni = g.url_host;
  opts.alpn = "http/1.1";
  if (!sess.OpenMem(opts)) {
    return -1;
  }
  std::string pending;
  while (NowMs() < deadline) {
    if (out->Dead()) {
      return -1;
    }
    if (PullInner(out, &sess) < 0) {
      return -1;
    }
    const int hs = sess.Handshake();
    const int fl = FlushInner(out, &sess, &pending);
    if (fl < 0) {
      return -1;
    }
    if (hs == 1 && fl == 1) {
      break;
    }
    if (hs < 0) {
      return -1;
    }
    const std::int64_t left = deadline - NowMs();
    if (!WaitOut(out, static_cast<int>(left < 50 ? left : 50))) return -1;
  }
  if (NowMs() >= deadline) {
    return -1;
  }
  const std::string close_req = BuildGet(g);
  std::string req = close_req;
  if (unified) {
    req.replace(req.find("Connection: close"), 17, "Connection: keep-alive");
  }
  int first_ms = -1;
  std::size_t sent = 0;
  std::string resp;
  std::uint8_t buf[2048];
  while (NowMs() < deadline) {
    // PullInner 在对端先发完应答再关连接时会先 PushCipher 再碰到 EOF 返回 -1；
    // 仍要把已喂进 TLS 的明文读出来，否则 unified 关（Connection: close）必超时。
    const int pulled = out->Dead() ? -1 : PullInner(out, &sess);
    if (pulled >= 0) {
      while (sent < req.size()) {
        const int w = sess.Write(reinterpret_cast<const std::uint8_t*>(req.data()) + sent,
                                 req.size() - sent);
        if (w < 0) {
          return first_ms;
        }
        if (w == 0) {
          break;
        }
        sent += static_cast<std::size_t>(w);
      }
      if (FlushInner(out, &sess, &pending) < 0) {
        return first_ms;
      }
    }
    bool again = false;
    for (;;) {
      const int n = sess.Read(buf, sizeof(buf));
      if (n <= 0) {
        break;
      }
      resp.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
      if (!HasStatusLine(resp)) {
        continue;
      }
      const int ms = static_cast<int>(NowMs() - t0);
      if (!unified || first_ms >= 0) {
        return ms;
      }
      const int done = HttpKeepAliveDone(resp);
      if (done < 0) {
        return ms;
      }
      if (done == 0) {
        continue;
      }
      // 第一次收完：同一条内层 TLS 发第二次，重新计时。
      first_ms = ms;
      req = close_req;
      sent = 0;
      resp.clear();
      t0 = NowMs();
      again = true;
      break;
    }
    if (again) {
      continue;
    }
    if (pulled < 0) {
      return first_ms;
    }
    const std::int64_t left = deadline - NowMs();
    if (!WaitOut(out, static_cast<int>(left < 50 ? left : 50))) break;
  }
  return first_ms;
}
#endif

#if defined(PCLI_GEMINI_MIXED)
bool ResolveProbeIpv4(const std::string& host, std::uint32_t* address) {
  std::vector<std::string> addrs;
  return route::ResolveV4(host, &addrs) &&
         ::inet_pton(AF_INET, addrs[0].c_str(), address) == 1;
}
#elif defined(_WIN32)
bool ResolveProbeIpv4(const std::string& host, std::uint32_t* address) {
  addrinfo hints = {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* result = 0;
  if (::getaddrinfo(host.c_str(), 0, &hints, &result) != 0 || result == 0) {
    return false;
  }
  *address = reinterpret_cast<const sockaddr_in*>(result->ai_addr)->sin_addr.s_addr;
  ::freeaddrinfo(result);
  return true;
}
#endif

/// 经真实出站（OutboundTcp，同 mixed / netstack 的拨号）发一次 GET，读到状态行为止。
/// REALITY / Vision / ws / grpc / xhttp 都走各自的握手，不像 ProbeOne 只会明文 TLS。
/// unified：第一次请求 keep-alive 读完整个应答，同一条连接再发一次，只报第二次的耗时；
/// 连接不能复用或第二次失败时报第一次。
int MeasureOutbound(route::Table* table, const std::string& member, const route::UrltestGroup& g,
                    const std::string& egress, bool unified) {
  const route::Decision d = table->DecideOutbound(member, g.url_host);
  if (!d.allow) {
    return -1;
  }
#if defined(PCLI_HAS_XHTTP)
  // 测速线程没有栈循环：xhttp 用一个只给这次探测的池（新连接，和别的协议一样算握手）。
  XhttpPool xpool;
  XhttpPool* const prev_pool = XhttpPool::Current();
  XhttpPool::SetCurrent(&xpool);
  struct RestorePool {
    XhttpPool* prev;
    ~RestorePool() { XhttpPool::SetCurrent(prev); }
  } restore = {prev_pool};
  (void)restore;
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  std::unique_ptr<hy2::Pool> hy2_pool;
  hy2::Pool* const prev_hy2 = g_probe_hy2_pool;
  struct RestoreHy2 {
    hy2::Pool* prev;
    ~RestoreHy2() { g_probe_hy2_pool = prev; }
  } restore_hy2 = {prev_hy2};
  (void)restore_hy2;
  if (d.type == "hysteria2") {
    hy2_pool.reset(new hy2::Pool());
    if (!egress.empty()) {
      hy2_pool->SetEgress(egress);
    }
    g_probe_hy2_pool = hy2_pool.get();
  }
#endif
#if defined(PCLI_HAS_TUIC)
  std::unique_ptr<tuic::Pool> tuic_pool;
  tuic::Pool* const prev_tuic = g_probe_tuic_pool;
  struct RestoreTuic {
    tuic::Pool* prev;
    ~RestoreTuic() { g_probe_tuic_pool = prev; }
  } restore_tuic = {prev_tuic};
  (void)restore_tuic;
  if (d.type == "tuic") {
    tuic_pool.reset(new tuic::Pool());
    if (!egress.empty()) {
      tuic_pool->SetEgress(egress);
    }
    g_probe_tuic_pool = tuic_pool.get();
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  std::unique_ptr<hy2m::Pool> hy2m_pool;
  hy2m::Pool* const prev_hy2m = g_probe_hy2m_pool;
  struct RestoreHy2m {
    hy2m::Pool* prev;
    ~RestoreHy2m() { g_probe_hy2m_pool = prev; }
  } restore_hy2m = {prev_hy2m};
  (void)restore_hy2m;
  if (d.type == "hysteria2mesh") {
    hy2m_pool.reset(new hy2m::Pool());
    if (!egress.empty()) hy2m_pool->SetEgress(egress);
    g_probe_hy2m_pool = hy2m_pool.get();
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  std::unique_ptr<hy2ml::Pool> hy2ml_pool;
  hy2ml::Pool* const prev_hy2ml = g_probe_hy2ml_pool;
  struct RestoreHy2ml {
    hy2ml::Pool* prev;
    ~RestoreHy2ml() { g_probe_hy2ml_pool = prev; }
  } restore_hy2ml = {prev_hy2ml};
  (void)restore_hy2ml;
  if (d.type == "hy2meshlite") {
    hy2ml_pool.reset(new hy2ml::Pool());
    g_probe_hy2ml_pool = hy2ml_pool.get();
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  std::unique_ptr<tcpmesh::Pool> tcpmesh_pool;
  tcpmesh::Pool* const prev_tcpmesh = g_probe_tcpmesh_pool;
  struct RestoreTcpMesh {
    tcpmesh::Pool* prev;
    ~RestoreTcpMesh() { g_probe_tcpmesh_pool = prev; }
  } restore_tcpmesh = {prev_tcpmesh};
  (void)restore_tcpmesh;
  if (d.type == "tcpmesh") {
    tcpmesh_pool.reset(new tcpmesh::Pool());
    g_probe_tcpmesh_pool = tcpmesh_pool.get();
  }
#endif
  OutboundTcp out;
  out.SetEgress(egress);
#if defined(PCLI_HAS_HY2MESH)
  if (hy2m_pool) out.SetHy2mPool(hy2m_pool.get());
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (hy2ml_pool) out.SetHy2mlPool(hy2ml_pool.get());
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (tcpmesh_pool) out.SetTcpMeshPool(tcpmesh_pool.get());
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  if (hy2_pool) {
    out.SetHy2Pool(hy2_pool.get());
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (tuic_pool) {
    out.SetTuicPool(tuic_pool.get());
  }
#endif
  std::int64_t t0 = NowMs();
  const std::int64_t deadline = t0 + g_probe_ms;
  std::uint32_t dest_be = 0;
#if defined(_WIN32) || defined(PCLI_GEMINI_MIXED)
  if (d.type == "direct" &&
      !ResolveProbeIpv4(g.url_host, &dest_be)) {
    return -1;
  }
#endif
  if (!out.Start(table, d, dest_be, g.url_port, g.url_host)) {
    return -1;
  }
  if (g.probe_tls) {
#if defined(PCLI_URLTEST_TLS)
    return InnerHttpsGet(&out, g, t0, deadline, unified);
#else
    return -1;
#endif
  }
  const std::string close_req = BuildGet(g);
  std::string req = close_req;
  if (unified) {
    req.replace(req.find("Connection: close"), 17, "Connection: keep-alive");
  }
  int first_ms = -1;
  std::size_t sent = 0;
  std::string resp;
  std::uint8_t buf[2048];
  for (;;) {
    if (out.Dead()) {
      return first_ms;
    }
    if (out.Ready()) {
      while (sent < req.size()) {
        const int w = out.WriteApp(reinterpret_cast<const std::uint8_t*>(req.data()) + sent,
                                   req.size() - sent);
        if (w < 0) {
          return first_ms;
        }
        if (w == 0) {
          break;
        }
        sent += static_cast<std::size_t>(w);
      }
      for (;;) {
        const int n = out.ReadApp(buf, sizeof(buf));
        if (n > 0) {
          resp.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
          if (!HasStatusLine(resp)) {
            continue;
          }
          const int ms = static_cast<int>(NowMs() - t0);
          if (!unified || first_ms >= 0) {
            return ms;
          }
          const int done = HttpKeepAliveDone(resp);
          if (done < 0) {
            return ms;
          }
          if (done == 0) {
            continue;
          }
          // 第一次收完：同一条连接发第二次，重新计时。
          first_ms = ms;
          req = close_req;
          sent = 0;
          resp.clear();
          t0 = NowMs();
          break;
        }
        if (n == 0 || n == -2) {
          return first_ms;
        }
        break;
      }
      if (first_ms >= 0 && sent == 0) {
        continue;
      }
    }
    const std::int64_t left = deadline - NowMs();
    if (left <= 0) {
      return first_ms;
    }
    const int wait = out.WantRead() ? 0 : static_cast<int>(left < 50 ? left : 50);
    if (!WaitOut(&out, wait)) {
      return first_ms;
    }
  }
}

}  // namespace

/// 一条 HTTP 应答是否收完、连接能否复用。1 收完可复用，0 还要数据，-1 不能复用
/// （Connection: close、chunked、没有长度）。只给统一延迟用。
int HttpKeepAliveDone(const std::string& resp) {
  const std::size_t end = resp.find("\r\n\r\n");
  if (end == std::string::npos) {
    return resp.size() > 16384 ? -1 : 0;
  }
  std::string head = resp.substr(0, end);
  for (std::size_t i = 0; i < head.size(); ++i) {
    if (head[i] >= 'A' && head[i] <= 'Z') {
      head[i] = static_cast<char>(head[i] - 'A' + 'a');
    }
  }
  if (head.find("\r\nconnection: close") != std::string::npos ||
      head.find("\r\ntransfer-encoding:") != std::string::npos) {
    return -1;
  }
  const std::size_t sp = head.find(' ');
  const int code = sp == std::string::npos ? 0 : std::atoi(head.c_str() + sp + 1);
  std::size_t body = 0;
  const std::size_t cl = head.find("\r\ncontent-length:");
  if (cl != std::string::npos) {
    body = static_cast<std::size_t>(std::strtoul(head.c_str() + cl + 17, 0, 10));
  } else if (code != 204 && code != 304 && (code < 100 || code >= 200)) {
    return -1;
  }
  return resp.size() >= end + 4 + body ? 1 : 0;
}

int ProbeDelay(route::Table* table, const std::string& member, const std::string& url,
               int timeout_ms, const std::string& egress) {
  if (table == 0) {
    return -1;
  }
  route::UrltestGroup g;
  g.name = "api";
  g.url = url;
  if (!UrltestParseUrl(url, &g.url_host, &g.url_port, &g.url_path, &g.probe_tls)) {
    return -1;
  }
  g_probe_ms = timeout_ms > 0 ? timeout_ms : kProbeTimeoutMs;
  int ms = -1;
#if defined(_WIN32) || defined(PCLI_GEMINI_MIXED)
  ms = MeasureOutbound(table, member, g, egress, table->Api().unified_delay);
#else
  route::Proxy proxy;
  if (IsWgMember(table, member) || !table->FindOutboundProxy(member, &proxy)) {
    // wireguard / direct：原探测器就是真实路径。reject 由调用方先挡掉。
    ms = ProbeOne(table, g, member);
  } else {
    ms = MeasureOutbound(table, member, g, egress, table->Api().unified_delay);
  }
#endif
  g_probe_ms = kProbeTimeoutMs;
  // 本机回环可能不到 1ms；0 在面板里表示失败。
  return ms == 0 ? 1 : ms;
}

bool UrltestParseUrl(const std::string& url, std::string* host, std::uint16_t* port,
                     std::string* path, bool* tls) {
  if (host == 0 || port == 0 || path == 0) {
    return false;
  }
  bool https = false;
  std::string rest;
  if (url.size() >= 8 && url.compare(0, 8, "https://") == 0) {
    https = true;
    rest = url.substr(8);
  } else {
    const std::string prefix = "http://";
    if (url.size() < prefix.size() || url.compare(0, prefix.size(), prefix) != 0) {
      return false;
    }
    rest = url.substr(prefix.size());
  }
  std::string hp;
  std::string pth;
  const std::size_t slash = rest.find('/');
  if (slash == std::string::npos) {
    hp = rest;
    pth = "/";
  } else {
    hp = rest.substr(0, slash);
    pth = rest.substr(slash);
    if (pth.empty()) {
      pth = "/";
    }
  }
  if (hp.empty()) {
    return false;
  }
  std::string h = hp;
  std::uint16_t prt = https ? 443 : 80;
  const std::size_t colon = hp.rfind(':');
  if (colon != std::string::npos) {
    h = hp.substr(0, colon);
    const std::string ps = hp.substr(colon + 1);
    if (h.empty() || ps.empty()) {
      return false;
    }
    unsigned value = 0;
    for (std::size_t i = 0; i < ps.size(); ++i) {
      if (ps[i] < '0' || ps[i] > '9') {
        return false;
      }
      value = value * 10u + static_cast<unsigned>(ps[i] - '0');
      if (value > 65535u) {
        return false;
      }
    }
    if (value == 0) {
      return false;
    }
    prt = static_cast<std::uint16_t>(value);
  }
  *host = h;
  *port = prt;
  *path = pth;
  if (tls != 0) {
    *tls = https;
  }
  return true;
}

void StartUrltestProbes(route::Table* table) {
  if (table == 0) {
    return;
  }
  bool need = table->HasObservatory();
  const std::size_t n = table->UrltestCount();
  for (std::size_t i = 0; i < n && !need; ++i) {
    const route::UrltestGroup* g = table->UrltestAt(i);
    if (g != 0 && g->interval_sec > 0) {
      need = true;
    }
  }
  if (!need) {
    return;
  }
  g_mu.lock();
  if (g_started) {
    const bool table_changed = (g_table != table);
    g_table = table;
    g_running = true;
    if (table_changed) {
      g_cv.notify_all();
    }
    g_mu.unlock();
    return;
  }
  g_table = table;
  g_running = true;
  g_started = true;
  g_mu.unlock();
  if (SpawnThread(&g_thread, ThreadMain, 0) != 0) {
    g_mu.lock();
    g_started = false;
    g_running = false;
    g_table = 0;
    g_mu.unlock();
    PCLI_LOG_ERROR << "urltest thread failed";
  }
}

void StopUrltestProbes() {
  g_mu.lock();
  const bool started = g_started;
  g_running = false;
  g_table = 0;
  g_mu.unlock();
  if (started) {
    g_cv.notify_all();
    JoinThread(&g_thread);
    g_mu.lock();
    g_started = false;
    g_mu.unlock();
  }
}
void SetUrltestEgress(const std::string& egress) {
  std::lock_guard<std::mutex> lock(g_mu);
  g_egress = egress;
}


}  // namespace stack
}  // namespace pcli
