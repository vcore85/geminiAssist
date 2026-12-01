#include "pcli/stack/stack_system.hpp"
#include "pcli/stack/api_hub.hpp"
#include "pcli/stack/conn_track.hpp"
#include "pcli/stack/flow.hpp"
#include "pcli/log.hpp"
#include <algorithm>
#include <sstream>
#include "pcli/net/packet.hpp"
#include "pcli/net/sniff.hpp"
#include "pcli/result.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/dns_inbound.hpp"
#include "pcli/stack/egress.hpp"
#include "pcli/stack/hot_converge.hpp"
#include "pcli/stack/outbound_tcp.hpp"
#if defined(PCLI_HAS_XHTTP)
#include "pcli/stack/xhttp_pool.hpp"
#endif
#include "pcli/stack/icmp_direct.hpp"
#include "pcli/stack/udp_direct.hpp"
#include "pcli/stack/debug_hub.hpp"
#include "pcli/stack/mem_tune.hpp"
#include "pcli/stack/check_hub.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/wg_hub.hpp"
#include "pcli/stack/stop.hpp"
#include "pcli/stack/urltest.hpp"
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

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <new>
#include <map>
#include <string>
#include <vector>

namespace pcli {
namespace stack {
namespace {

const unsigned kFin = 0x01u;
const unsigned kSyn = 0x02u;
const unsigned kRst = 0x04u;
const unsigned kAck = 0x10u;
/// Cap bytes queued toward LAN sock before pausing hy2/outbound ReadApp.
const std::size_t kToLocalCap = 256u * 1024u;
/// Keep NAT after relay close so kernel FIN/RST/tail can SNAT; then reap.
const std::int64_t kNatOrphanMs = 5000;

struct ClientKey {
  std::uint32_t src;
  std::uint16_t sport;
  bool operator<(const ClientKey& o) const {
    if (src != o.src) {
      return src < o.src;
    }
    return sport < o.sport;
  }
};

struct NatEntry {
  std::uint32_t dst;
  std::uint16_t dport;
  std::int64_t last_ms;
  NatEntry() : dst(0), dport(0), last_ms(0) {}
};

enum RelayStage {
  kRelaySniff = 0,  // accepted; buffering client for SNI/Host before Decide
  kRelayDial = 1    // OutboundTcp started; pump when Ready
};

struct Relay {
  int local_fd;
  OutboundTcp* out;
  std::uint32_t client_be;
  std::uint16_t client_port;
  std::uint32_t dest_be;
  std::uint16_t dest_port;
  int stage;
  std::int64_t sniff_start_ms;
  /// 嗅探认出的协议（规则 protocol 条件用）。
  net::SniffProto sniff_proto;
  bool local_eof;
  bool remote_eof;
  /// 已对本地 sock / 出站发过半关。EOF 只先记下，缓冲抽空后才半关。
  bool local_shut;
  bool remote_shut;
  bool dead;
  std::vector<std::uint8_t> sniff_buf;   // client bytes before dial
  std::vector<std::uint8_t> to_remote;   // sniff/early bytes waiting for Ready
  std::vector<std::uint8_t> to_local;    // from outbound early/read waiting for local
  /// API 连接登记（API 没开时为 0）。CloseRelay 里关。
  ConnEntry* track;
  Relay()
      : local_fd(-1),
        out(0),
        client_be(0),
        client_port(0),
        dest_be(0),
        dest_port(0),
        stage(kRelayDial),
        sniff_start_ms(0),
        sniff_proto(net::kSniffNone),
        local_eof(false),
        remote_eof(false),
        local_shut(false),
        remote_shut(false),
        dead(false),
        track(0) {}
};

std::int64_t NowMs() {
  timeval tv;
  std::memset(&tv, 0, sizeof(tv));
  ::gettimeofday(&tv, 0);
  return static_cast<std::int64_t>(tv.tv_sec) * 1000 +
         static_cast<std::int64_t>(tv.tv_usec) / 1000;
}

void WriteU16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v);
}

bool TunIpv4(const std::string& name, std::uint32_t* be) {
  if (be == 0 || name.empty() || name.size() >= IFNAMSIZ) {
    return false;
  }
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    return false;
  }
  ifreq ifr;
  std::memset(&ifr, 0, sizeof(ifr));
  std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
  if (::ioctl(fd, SIOCGIFADDR, &ifr) < 0) {
    ::close(fd);
    return false;
  }
  const sockaddr_in* sin = reinterpret_cast<const sockaddr_in*>(&ifr.ifr_addr);
  *be = sin->sin_addr.s_addr;
  ::close(fd);
  return *be != 0;
}

int OpenListener(std::uint32_t tun_be, std::uint16_t* port_out) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  const int on = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  SetNonBlock(fd);
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = tun_be;
  addr.sin_port = 0;
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  if (::listen(fd, 128) != 0) {
    ::close(fd);
    return -1;
  }
  socklen_t len = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
    ::close(fd);
    return -1;
  }
  *port_out = ntohs(addr.sin_port);
  return fd;
}

bool LooksTcp(const std::uint8_t* frame, std::size_t length) {
  if (frame == 0 || length < 40) {
    return false;
  }
  if ((frame[0] >> 4) != 4 || frame[9] != 6) {
    return false;
  }
  const unsigned frag =
      (static_cast<unsigned>(frame[6]) << 8) | static_cast<unsigned>(frame[7]);
  if ((frag & 0x3fffu) != 0) {
    return false;
  }
  const std::size_t iph = (frame[0] & 0x0Fu) * 4u;
  return iph >= 20 && length >= iph + 20;
}

void WriteTun(tun::Device* device, const std::uint8_t* pkt, std::size_t total) {
  for (int attempt = 0; attempt < 20; ++attempt) {
    Result<std::size_t> n = device->Write(pkt, total);
    if (n.Ok()) {
      return;
    }
    const int err = n.Error().value();
    if (err != EAGAIN && err != EWOULDBLOCK) {
      return;
    }
    pollfd waitp;
    waitp.fd = device->NativeFd();
    waitp.events = POLLOUT;
    waitp.revents = 0;
    ::poll(&waitp, 1, 20);
  }
}

std::uint16_t ReadU16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

/// RFC 1624 增量校验和更新（O(1) 替换 32 位 IP 与可选 16 位端口）。
std::uint16_t IncCsum32(std::uint16_t old_csum, const std::uint8_t* old_ip,
                        const std::uint8_t* new_ip) {
  std::uint32_t sum = (~static_cast<std::uint32_t>(old_csum)) & 0xFFFFu;
  sum += (~static_cast<std::uint32_t>(ReadU16(old_ip))) & 0xFFFFu;
  sum += (~static_cast<std::uint32_t>(ReadU16(old_ip + 2))) & 0xFFFFu;
  sum += ReadU16(new_ip);
  sum += ReadU16(new_ip + 2);
  while (sum >> 16) {
    sum = (sum & 0xFFFFu) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum);
}

std::uint16_t IncCsum16(std::uint16_t old_csum, std::uint16_t old_val,
                        std::uint16_t new_val) {
  std::uint32_t sum = (~static_cast<std::uint32_t>(old_csum)) & 0xFFFFu;
  sum += (~static_cast<std::uint32_t>(old_val)) & 0xFFFFu;
  sum += new_val;
  while (sum >> 16) {
    sum = (sum & 0xFFFFu) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum);
}

bool RewriteDnat(std::uint8_t* frame, std::size_t length, std::uint32_t tun_be,
                 std::uint16_t listen_port) {
  if (!LooksTcp(frame, length)) {
    return false;
  }
  const std::size_t iph = (frame[0] & 0x0Fu) * 4u;
  const std::size_t ip_total =
      (static_cast<unsigned>(frame[2]) << 8) | static_cast<unsigned>(frame[3]);
  if (ip_total < iph + 20 || ip_total > length) {
    return false;
  }
  std::uint8_t* tcp = frame + iph;
  std::uint8_t old_ip[4];
  std::memcpy(old_ip, frame + 16, 4);
  std::uint8_t new_ip[4];
  std::memcpy(new_ip, &tun_be, 4);
  const std::uint16_t old_port = ReadU16(tcp + 2);
  std::memcpy(frame + 16, new_ip, 4);
  WriteU16(tcp + 2, listen_port);
  WriteU16(frame + 10, IncCsum32(ReadU16(frame + 10), old_ip, new_ip));
  std::uint16_t tc = IncCsum32(ReadU16(tcp + 16), old_ip, new_ip);
  tc = IncCsum16(tc, old_port, listen_port);
  WriteU16(tcp + 16, tc);
  return true;
}

bool RewriteSnat(std::uint8_t* frame, std::size_t length, std::uint32_t orig_dst,
                 std::uint16_t orig_dport) {
  if (!LooksTcp(frame, length)) {
    return false;
  }
  const std::size_t iph = (frame[0] & 0x0Fu) * 4u;
  const std::size_t ip_total =
      (static_cast<unsigned>(frame[2]) << 8) | static_cast<unsigned>(frame[3]);
  if (ip_total < iph + 20 || ip_total > length) {
    return false;
  }
  std::uint8_t* tcp = frame + iph;
  std::uint8_t old_ip[4];
  std::memcpy(old_ip, frame + 12, 4);
  std::uint8_t new_ip[4];
  std::memcpy(new_ip, &orig_dst, 4);
  const std::uint16_t old_port = ReadU16(tcp + 0);
  std::memcpy(frame + 12, new_ip, 4);
  WriteU16(tcp + 0, orig_dport);
  WriteU16(frame + 10, IncCsum32(ReadU16(frame + 10), old_ip, new_ip));
  std::uint16_t tc = IncCsum32(ReadU16(tcp + 16), old_ip, new_ip);
  tc = IncCsum16(tc, old_port, orig_dport);
  WriteU16(tcp + 16, tc);
  return true;
}

void CloseRelay(Relay* r) {
  if (r == 0) {
    return;
  }
  if (r->local_fd >= 0) {
    ::close(r->local_fd);
    r->local_fd = -1;
  }
  delete r->out;
  r->out = 0;
  r->dead = true;
  TrackClose(r->track);
  r->track = 0;
}

void CleanupSystemExit(std::vector<Relay>* relays, CheckHub* chk, DebugHub* dbg,
                       int listen_fd) {
  if (relays != 0) {
    for (std::size_t i = 0; i < relays->size(); ++i) {
      if (!(*relays)[i].dead) {
        CloseRelay(&(*relays)[i]);
      }
    }
    relays->clear();
  }
  DnsInbound::SetCurrent(0);
#if defined(PCLI_HAS_XHTTP)
  XhttpPool::SetCurrent(0);
#endif
  if (chk != 0) {
    chk->ClearPools();
  }
  if (dbg != 0) {
    dbg->Stop();
  }
  if (listen_fd >= 0) {
    ::close(listen_fd);
  }
}

bool FlushLocal(Relay* r) {
  if (r == 0 || r->local_fd < 0) {
    return false;
  }
  while (!r->to_local.empty()) {
    const ssize_t n =
        ::send(r->local_fd, &r->to_local[0], r->to_local.size(), MSG_NOSIGNAL);
    if (n > 0) {
      r->to_local.erase(r->to_local.begin(),
                        r->to_local.begin() + static_cast<std::ptrdiff_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return true;
    }
    return false;
  }
  // 出站已 EOF：等 to_local 写完再给本地 FIN，否则尾部数据在 SHUT_WR 后 EPIPE 丢掉。
  if (r->remote_eof && !r->local_shut) {
    ::shutdown(r->local_fd, SHUT_WR);
    r->local_shut = true;
  }
  return true;
}

bool FlushRemote(Relay* r) {
  if (r == 0 || r->out == 0 || !r->out->Ready()) {
    return true;
  }
  while (!r->to_remote.empty()) {
    const int w = r->out->WriteApp(&r->to_remote[0], r->to_remote.size());
    if (w < 0) {
      return false;
    }
    if (w == 0) {
      return true;
    }
    const std::size_t wrote = static_cast<std::size_t>(w);
    if (wrote >= r->to_remote.size()) {
      r->to_remote.clear();
    } else {
      r->to_remote.erase(r->to_remote.begin(),
                         r->to_remote.begin() + static_cast<std::ptrdiff_t>(wrote));
    }
  }
  if (r->local_eof && !r->remote_shut && r->to_remote.empty()) {
    r->out->ShutdownWrite();
    r->remote_shut = true;
  }
  return true;
}

bool DialRelay(Relay* r, route::Table* rules, const route::Decision& decision,
               const std::string& egress
#if defined(PCLI_HAS_HYSTERIA2)
               ,
               hy2::Pool* hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
               ,
               hy2m::Pool* hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
               ,
               hy2ml::Pool* hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
               ,
               tcpmesh::Pool* tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
               ,
               tuic::Pool* tuic_pool
#endif
               ) {
  if (r == 0) {
    return false;
  }
  OutboundTcp* out = new (std::nothrow) OutboundTcp();
  if (out == 0) {
    return false;
  }
  out->SetEgress(egress);
#if defined(PCLI_HAS_HYSTERIA2)
  out->SetHy2Pool(hy2_pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
  out->SetHy2mPool(hy2m_pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  out->SetHy2mlPool(hy2ml_pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
  out->SetTcpMeshPool(tcpmesh_pool);
#endif
#if defined(PCLI_HAS_TUIC)
  out->SetTuicPool(tuic_pool);
#endif
  const std::string host =
      decision.domain.empty() ? std::string() : decision.domain;
  out->SetLan(r->client_be, r->client_port);
  if (!out->Start(rules, decision, r->dest_be, r->dest_port, host)) {
    PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(r->client_be) << ":" << r->client_port
                              << " -> " << net::Dotted4(r->dest_be) << ":" << r->dest_port
                              << " dial failed via=" << decision.type
                              << (host.empty() ? "" : " host=" + host);
    delete out;
    return false;
  }
  r->out = out;
  r->stage = kRelayDial;
  if (r->track == 0) {
    ConnMeta meta;
    meta.src_be = r->client_be;
    meta.src_port = r->client_port;
    meta.dst_be = r->dest_be;
    meta.dst_port = r->dest_port;
    meta.host = host;
    meta.decision = &decision;
    r->track = TrackOpen(meta);
  }
  TrackUp(r->track, r->sniff_buf.size());
  if (!r->sniff_buf.empty()) {
    r->to_remote.insert(r->to_remote.end(), r->sniff_buf.begin(), r->sniff_buf.end());
    r->sniff_buf.clear();
  }
  PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(r->client_be) << ":" << r->client_port
                            << " -> " << net::Dotted4(r->dest_be) << ":" << r->dest_port
                            << " via " << out->ViaTag()
                            << (host.empty() ? "" : " host=" + host);
  return true;
}

bool FinishSniff(Relay* r, route::Table* rules, const std::string& sniff_domain,
                 const std::string& egress
#if defined(PCLI_HAS_HYSTERIA2)
                 ,
                 hy2::Pool* hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
                 ,
                 hy2m::Pool* hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
                 ,
                 hy2ml::Pool* hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
                 ,
                 tcpmesh::Pool* tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
                 ,
                 tuic::Pool* tuic_pool
#endif
                 ) {
  if (r == 0 || r->stage != kRelaySniff) {
    return false;
  }
  route::Decision decision;
  if (rules != 0) {
    const route::FlowInfo flow =
        TcpFlow(r->client_be, r->client_port, r->dest_port, r->sniff_proto);
    if (!sniff_domain.empty() && rules->SniffEnabled()) {
      decision = rules->DecideSniff(r->dest_be, sniff_domain,
                                    rules->SniffOverrideDestination(), flow);
    } else {
      decision = rules->DecideDest(r->dest_be, flow);
    }
  } else {
    decision.allow = true;
    decision.type = "direct";
    decision.outbound = "direct";
    decision.domain = sniff_domain;
  }
  if (!decision.allow || decision.type == "reject") {
    const std::string& log_host = decision.domain.empty() ? sniff_domain : decision.domain;
    PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(r->client_be) << ":" << r->client_port
                              << " -> " << net::Dotted4(r->dest_be) << ":" << r->dest_port
                              << " reject"
                              << (log_host.empty() ? "" : " host=" + log_host);
    return false;
  }
  return DialRelay(r, rules, decision, egress
#if defined(PCLI_HAS_HYSTERIA2)
                   ,
                   hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
                   ,
                   hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
                   ,
                   hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
                   ,
                   tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
                   ,
                   tuic_pool
#endif
  );
}

bool FeedSniff(Relay* r, route::Table* rules, const std::string& egress
#if defined(PCLI_HAS_HYSTERIA2)
               ,
               hy2::Pool* hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
               ,
               hy2m::Pool* hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
               ,
               hy2ml::Pool* hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
               ,
               tcpmesh::Pool* tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
               ,
               tuic::Pool* tuic_pool
#endif
               ) {
  if (r == 0 || r->stage != kRelaySniff || r->local_fd < 0) {
    return true;
  }
  const std::size_t room =
      2048u > r->sniff_buf.size() ? 2048u - r->sniff_buf.size() : 0u;
  if (room == 0u) {
    return FinishSniff(r, rules, std::string(), egress
#if defined(PCLI_HAS_HYSTERIA2)
                       ,
                       hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
                       ,
                       hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
                       ,
                       hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
                       ,
                       tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
                       ,
                       tuic_pool
#endif
    );
  }
  unsigned char buf[2048];
  const ssize_t n = ::recv(r->local_fd, buf, room, 0);
  if (n > 0) {
    r->sniff_buf.insert(r->sniff_buf.end(), buf, buf + n);
  } else if (n == 0) {
    // Client closed before we dialed — still try Decide with what we have.
    return FinishSniff(r, rules, std::string(), egress
#if defined(PCLI_HAS_HYSTERIA2)
                       ,
                       hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
                       ,
                       hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
                       ,
                       hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
                       ,
                       tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
                       ,
                       tuic_pool
#endif
    );
  } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
    return false;
  }

  net::SniffHit hit;
  const net::SniffStatus stt = net::TrySniff(
      r->sniff_buf.empty() ? 0 : &r->sniff_buf[0], r->sniff_buf.size(), &hit);
  const bool limit = r->sniff_buf.size() >= 2048;
  const bool timed = (NowMs() - r->sniff_start_ms) >= 200;
  if (stt == net::kSniffFound) {
    if (hit.proto == net::kSniffHttp) {
      PCLI_LOG_DEBUG << "sniff http host=" << hit.domain;
    } else if (hit.proto == net::kSniffTls) {
      PCLI_LOG_DEBUG << "sniff tls sni=" << hit.domain;
    }
    r->sniff_proto = hit.proto;
    return FinishSniff(r, rules, hit.domain, egress
#if defined(PCLI_HAS_HYSTERIA2)
                       ,
                       hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
                       ,
                       hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
                       ,
                       hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
                       ,
                       tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
                       ,
                       tuic_pool
#endif
    );
  }
  if (stt == net::kSniffGiveUp || limit || timed) {
    return FinishSniff(r, rules, std::string(), egress
#if defined(PCLI_HAS_HYSTERIA2)
                       ,
                       hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
                       ,
                       hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
                       ,
                       hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
                       ,
                       tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
                       ,
                       tuic_pool
#endif
    );
  }
  return true;
}

bool PumpLocalToOut(Relay* r) {
  if (r == 0 || r->out == 0 || r->local_eof) {
    return true;
  }
  if (!r->out->Ready()) {
    return true;
  }
  if (!FlushRemote(r)) {
    return false;
  }
  if (!r->to_remote.empty()) {
    return true;
  }
  unsigned char buf[65536];
  for (int i = 0; i < 16; ++i) {
    const ssize_t n = ::recv(r->local_fd, buf, sizeof(buf), 0);
    if (n > 0) {
      TrackUp(r->track, static_cast<std::size_t>(n));
      const int w = r->out->WriteApp(buf, static_cast<std::size_t>(n));
      if (w < 0) {
        return false;
      }
      if (static_cast<ssize_t>(w) < n) {
        // Not ready / backpressure / partial write — keep remaining bytes for FlushRemote.
        r->to_remote.insert(r->to_remote.end(), buf + w, buf + n);
        return true;
      }
      continue;
    }
    if (n == 0) {
      r->local_eof = true;
      return FlushRemote(r);
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return true;
    }
    return false;
  }
  return true;
}

bool PumpOutToLocal(Relay* r) {
  if (r == 0 || r->out == 0 || r->remote_eof) {
    return true;
  }
  if (!FlushLocal(r)) {
    return false;
  }
  if (!r->out->Ready()) {
    return true;
  }
  // Drain several chunks per tick so hy2 WaitMs need not be 0 for throughput.
  // Cap to_local so hy2 CreditAppRx backpressure can pause the sender.
  unsigned char buf[65536];
  for (int i = 0; i < 64; ++i) {
    if (r->to_local.size() >= kToLocalCap) {
      return true;
    }
    const int n = r->out->ReadApp(buf, std::min(sizeof(buf), kToLocalCap - r->to_local.size()));
    if (n > 0) {
      TrackDown(r->track, static_cast<std::size_t>(n));
      if (r->to_local.empty()) {
        const ssize_t w = ::send(r->local_fd, buf, static_cast<std::size_t>(n), MSG_NOSIGNAL);
        if (w == n) {
          continue;
        }
        if (w > 0) {
          r->to_local.insert(r->to_local.end(), buf + w, buf + n);
          return true;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
          r->to_local.insert(r->to_local.end(), buf, buf + n);
          return true;
        }
        return false;
      }
      r->to_local.insert(r->to_local.end(), buf, buf + n);
      if (!FlushLocal(r)) {
        return false;
      }
      continue;
    }
    if (n == 0) {
      r->remote_eof = true;
      return FlushLocal(r);
    }
    if (n == -1) {
      return true;
    }
    return false;
  }
  return true;
}

}  // namespace

int RunStackSystem(tun::Device* device, const std::string& config_path) {
  if (device == 0 || !device->IsOpen()) {
    return 1;
  }
  SetNonBlock(device->NativeFd());

  route::Table table;
  route::Table* rules = 0;
  if (!config_path.empty()) {
    if (!table.LoadFile(config_path) || !table.PrepareChains()) {
      return 1;
    }
    rules = &table;
  }
  const int max_conn = rules != 0 ? rules->MaxConn() : 512;
  const int max_udp = rules != 0 ? rules->MaxUdp() : 512;

  std::uint32_t tun_be = 0;
  if (!TunIpv4(device->Name(), &tun_be)) {
    PCLI_LOG_ERROR << "stack=system needs IPv4 on " << device->Name()
                   << " (e.g. ip addr add 10.8.0.2/24 dev " << device->Name() << ")";
    return 1;
  }
  std::uint16_t listen_port = 0;
  const int listen_fd = OpenListener(tun_be, &listen_port);
  if (listen_fd < 0 || listen_port == 0) {
    PCLI_LOG_ERROR << "stack=system listen on TUN addr failed";
    return 1;
  }

  std::string egress = FindEgress(device->Name());
  EgressWatch watch;
  watch.Open(device->Name());
  RelaxRpFilter(egress);

#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Pool hy2_pool;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Pool hy2m_pool;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::Pool hy2ml_pool;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::Pool tcpmesh_pool;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Pool tuic_pool;
#endif
#if defined(PCLI_HAS_XHTTP)
  XhttpPool xhttp_pool;
  XhttpPool::SetCurrent(&xhttp_pool);
#endif

  UdpDirect udp;
  IcmpDirect icmp;
  udp.SetEgress(egress);
  udp.SetRoute(rules);
  udp.SetMaxFlows(max_udp);
  if (rules != 0) {
    udp.SetIdleMs(rules->UdpTimeoutSec() * 1000);
  }
#if defined(PCLI_HAS_HYSTERIA2)
  udp.SetHy2Pool(&hy2_pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
  udp.SetHy2mPool(&hy2m_pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  udp.SetHy2mlPool(&hy2ml_pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
  udp.SetTcpMeshPool(&tcpmesh_pool);
#endif
#if defined(PCLI_HAS_TUIC)
  udp.SetTuicPool(&tuic_pool);
#endif
  icmp.SetEgress(egress);
  icmp.SetRoute(rules);
  icmp.SetMaxEcho(max_udp);
  WgHub wg;
  {
    WgHubOpt wo;
    wo.device = device;
    wo.egress = egress;
    wo.skip_src_be = tun_be;
    wo.skip_sport = listen_port;
    if (!wg.Open(rules, wo)) {
      PCLI_LOG_ERROR << "wireguard open failed";
      ::close(listen_fd);
      return 1;
    }
  }
  if (rules != 0) {
    StartUrltestProbes(rules);
  }
  DnsInbound dns_in;
  dns_in.SetMaxPending(max_udp);
  if (rules != 0) {
    if (!dns_in.Open(*rules)) {
      ::close(listen_fd);
      return 1;
    }
  }
  DnsInbound::SetCurrent(&dns_in);

  std::map<ClientKey, NatEntry> nat;
  std::vector<Relay> relays;

  std::cout.setf(std::ios::unitbuf);
  PCLI_LOG_INFO << "stack-system on " << device->Name() << " addr=" << net::Dotted4(tun_be)
                << " listen=" << listen_port << " egress="
                << (egress.empty() ? std::string("(none)") : egress)
                << " max_conn=" << max_conn << " max_udp=" << max_udp;
  PCLI_LOG_INFO << "stack-system note: DNAT to TUN-local; same-netns hairpin may fail "
                   "(return path bypasses TUN). Prefer gateway/LAN clients or "
                   "mini_userspace for host /32 curl.";
  std::ostringstream snote;
  snote << "stack-system note: LAN SYN-ACK must re-enter TUN for SNAT — "
           "need ip rule from " << net::Dotted4(tun_be)
        << " lookup 2022 with pref < 800 (else to-LAN/main wins, accept never "
           "fires).";
  PCLI_LOG_INFO << snote.str();
  if (egress.empty()) {
    PCLI_LOG_WARN << "no egress iface; host route via tun will blackhole";
  }

  DebugHub& dbg = DebugHub::Instance();
  dbg.SetStackMeta("system", rules != 0 ? rules->Workers() : 1);
  if (rules != 0 && !rules->DebugListen().empty()) {
    if (!dbg.Start(rules->DebugListen())) {
      ::close(listen_fd);
      return 1;
    }
  }
  CheckHub& chk = CheckHub::Instance();
  if (rules != 0) {
    if (!chk.Start(rules)) {
      ::close(listen_fd);
      return 1;
    }
  }
  chk.SetEgress(egress);
#if defined(PCLI_HAS_HYSTERIA2)
  chk.SetHy2Pool(&hy2_pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
  chk.SetHy2mPool(&hy2m_pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  chk.SetHy2mlPool(&hy2ml_pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
  chk.SetTcpMeshPool(&tcpmesh_pool);
#endif
#if defined(PCLI_HAS_TUIC)
  chk.SetTuicPool(&tuic_pool);
#endif
  MixedInbound mixed;
  if (!mixed.Open(rules)) {
    ::close(listen_fd);
    return 1;
  }
  mixed.SetEgress(egress);
#if defined(PCLI_HAS_HYSTERIA2)
  mixed.SetHy2Pool(&hy2_pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
  mixed.SetHy2mPool(&hy2m_pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  mixed.SetHy2mlPool(&hy2ml_pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
  mixed.SetTcpMeshPool(&tcpmesh_pool);
#endif
#if defined(PCLI_HAS_TUIC)
  mixed.SetTuicPool(&tuic_pool);
#endif
  ApiHub& api = ApiHub::Instance();
  {
    ApiStackInfo info;
    info.stack = "system";
    info.tun = device->Name();
    info.workers = rules != 0 ? rules->Workers() : 1;
    info.mixed_port = rules != 0 ? rules->MixedListenPort() : 0;
    info.mixed_host = rules != 0 ? rules->MixedListenHost() : std::string();
    info.dns = &dns_in;
    api.Start(rules, info);
  }
  std::uint32_t cfg_epoch = rules != 0 ? rules->ConfigEpoch() : 0u;
  std::uint64_t hy2_wait0_hits = 0;
  unsigned char buffer[2048];
  while (true) {
    std::vector<pollfd> pfds;
    pollfd tunp;
    tunp.fd = device->NativeFd();
    tunp.events = POLLIN;
    tunp.revents = 0;
    pfds.push_back(tunp);

    pollfd lisp;
    lisp.fd = listen_fd;
    lisp.events = POLLIN;
    lisp.revents = 0;
    pfds.push_back(lisp);

    const std::size_t relay_base = pfds.size();
    for (std::size_t i = 0; i < relays.size(); ++i) {
      Relay& r = relays[i];
      pollfd a;
      a.fd = r.local_fd;
      a.events = 0;
      a.revents = 0;
      if (r.stage == kRelaySniff) {
        a.events = static_cast<short>(a.events | POLLIN);
      } else if (!r.local_eof && r.out != 0 && r.out->Ready() && r.to_remote.empty()
#if defined(PCLI_HAS_HY2MESHLITE)
                 && (r.out->ViaTag() != "hy2meshlite" || r.out->CanWriteApp())
#endif
#if defined(PCLI_HAS_TCPMESH)
                 && (r.out->ViaTag() != "tcpmesh" || r.out->CanWriteApp())
#endif
      ) {
        a.events = static_cast<short>(a.events | POLLIN);
      }
      if (!r.to_local.empty()) {
        a.events = static_cast<short>(a.events | POLLOUT);
      }
      if (a.events == 0) {
        a.fd = -1;
      }
      pfds.push_back(a);

      pollfd b;
      b.fd = -1;
      b.events = 0;
      b.revents = 0;
      if (r.out != 0) {
        r.out->FillPoll(&b);
        if (r.out->Ready() && (r.to_local.size() >= kToLocalCap || r.remote_eof)) {
          b.events = static_cast<short>(b.events & ~POLLIN);
        }
      }
      pfds.push_back(b);
    }

    udp.AppendPoll(&pfds);
    icmp.AppendPoll(&pfds);
#if defined(PCLI_HAS_HYSTERIA2)
    hy2_pool.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m_pool.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml_pool.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh_pool.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_TUIC)
    tuic_pool.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp_pool.AppendPoll(&pfds);
#endif
    dns_in.FillPoll(&pfds);
    AppendWatch(watch, &pfds);
    dbg.FillPoll(&pfds);
    chk.FillPoll(&pfds);
    mixed.FillPoll(&pfds);
    wg.FillPoll(&pfds);
    api.FillPoll(&pfds);

    int wait_ms = wg.WaitMs();
    const int mixed_wait = mixed.WaitMs();
    if (mixed_wait >= 0 && (wait_ms < 0 || mixed_wait < wait_ms)) {
      wait_ms = mixed_wait;
    }
    const std::int64_t now_wait = NowMs();
    for (std::size_t i = 0; i < relays.size(); ++i) {
      if (relays[i].dead) {
        continue;
      }
      if (relays[i].stage == kRelaySniff) {
        const std::int64_t elapsed = now_wait - relays[i].sniff_start_ms;
        const int rem = elapsed >= 200 ? 0 : static_cast<int>(200 - elapsed);
        if (wait_ms < 0 || rem < wait_ms) {
          wait_ms = rem;
        }
        continue;
      }
      const Relay& relay = relays[i];
      if (relay.out != 0 && relay.out->NeedsDnsPump() && (wait_ms < 0 || wait_ms > 5)) {
        wait_ms = 5;  // 等真实 A：短睡，不空转
      }
#if defined(PCLI_HAS_HY2MESHLITE)
      if (relay.out != 0 && relay.out->ViaTag() == "hy2meshlite" &&
          (relay.out->Dead() || relay.out->NeedsQuicPump() ||
           (!relay.remote_eof && relay.to_local.size() < kToLocalCap && relay.out->WantRead()) ||
           (!relay.to_remote.empty() && relay.out->CanWriteApp()))) {
        wait_ms = 0;
        break;
      }
#endif
#if defined(PCLI_HAS_TCPMESH)
      if (relay.out != 0 && relay.out->ViaTag() == "tcpmesh" &&
          (relay.out->Dead() || relay.out->NeedsQuicPump() ||
           (!relay.remote_eof && relay.to_local.size() < kToLocalCap && relay.out->WantRead()) ||
           (!relay.to_remote.empty() && relay.out->CanWriteApp()))) {
        wait_ms = 0;
        break;
      }
#endif
    }
    api.ClampWait(&wait_ms);
    {
      const int dw = dns_in.WaitMs();
      if (dw >= 0 && (wait_ms < 0 || dw < wait_ms)) {
        wait_ms = dw;
      }
    }
    int hy_w = -1;
#if defined(PCLI_HAS_HYSTERIA2)
    {
      const int w = hy2_pool.WaitMs();
      hy_w = w;
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    {
      const int w = hy2m_pool.WaitMs();
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    {
      const int w = hy2ml_pool.NextWaitMs();
      if (w >= 0 && (wait_ms < 0 || w < wait_ms)) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    {
      const int w = tcpmesh_pool.NextWaitMs();
      if (w >= 0 && (wait_ms < 0 || w < wait_ms)) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_TUIC)
    {
      const int w = tuic_pool.WaitMs();
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_XHTTP)
    {
      const int w = xhttp_pool.WaitMs();
      if (w >= 0 && (wait_ms < 0 || w < wait_ms)) {
        wait_ms = w;
      }
    }
#endif
    {
      const char* src = "default";
      if (wait_ms == 0 && hy_w == 0) {
        src = "hy2";
      } else if (hy_w >= 0 && wait_ms == hy_w) {
        src = "hy2";
      } else {
        src = "netstack";
      }
      dbg.NoteWaitBreak(-1, hy_w, -1, wait_ms, src);
    }
        // Optional hot-path breadcrumb: wait_ms=0 for many turns means a spinner.
    {
      static int zero_wait_streak = 0;
      if (wait_ms == 0) {
        if (++zero_wait_streak == 10000) {
          PCLI_LOG_WARN << "stack-system warn: poll wait_ms=0 hot path relays="
                        << relays.size() << " nat=" << nat.size();
        }
      } else {
        zero_wait_streak = 0;
      }
    }
    const int pr = ::poll(&pfds[0], static_cast<nfds_t>(pfds.size()), wait_ms);
    // 先存 errno：后面的 rule_set 重载会做文件 I/O、写日志，把 EINTR 冲掉，
    // 收到 SIGHUP 就被当成 poll 失败退出（面板「更新 GEO」/ update_resources.sh 会触发）。
    const int poll_errno = pr < 0 ? errno : 0;
    dbg.NotePoll(wait_ms, static_cast<int>(pfds.size()), pr);
    if (StopRequested()) {
      CleanupSystemExit(&relays, &chk, &dbg, listen_fd);
      return 0;
    }
    if (ConsumeReload()) {
      if (rules != 0) {
        rules->StartHotReload(true);  // SIGHUP（LuCI）：配置为准
      }
    }
    if (ConvergeConfig(rules, &cfg_epoch,
#if defined(PCLI_HAS_HYSTERIA2)
                       &hy2_pool,
#else
                       0,
#endif
#if defined(PCLI_HAS_TUIC)
                       &tuic_pool,
#else
                       0,
#endif
#if defined(PCLI_HAS_XHTTP)
                       &xhttp_pool)) {
#else
                       0)) {
#endif
      if (rules != 0) {
        StartUrltestProbes(rules);
      }
    }
    if (pr < 0) {
      if (poll_errno == EINTR) {
        continue;
      }
      PCLI_LOG_ERROR << "stack-system poll failed errno=" << poll_errno;
      CleanupSystemExit(&relays, &chk, &dbg, listen_fd);
      return 1;
    }
    dbg.Drive(pfds);
    api.Drive(pfds);
    MemTrimTick();
    chk.Drive(pfds);
    {
      int est = 0;
      int dialing = 0;
      for (std::size_t i = 0; i < relays.size(); ++i) {
        if (relays[i].dead) {
          continue;
        }
        if (relays[i].stage == kRelayDial && relays[i].out != 0 &&
            relays[i].out->Ready()) {
          ++est;
        } else {
          ++dialing;
        }
      }
      dbg.SetTcp(static_cast<int>(relays.size()), est, dialing, 0, 0);
      {
        std::uint64_t udp_up = 0;
        std::uint64_t udp_down = 0;
        udp.FillBytes(&udp_up, &udp_down);
        dbg.SetUdp(udp.FlowCount(), udp_up, udp_down);
        dbg.SetWg(wg.StatsJson());
      }
      dbg.SetUdpExtra(0, 0, -1);
      dbg.SetWire(false, 0, 0);
#if defined(PCLI_HAS_HYSTERIA2)
      const int hw = hy2_pool.WaitMs();
      if (hw == 0) {
        ++hy2_wait0_hits;
      }
      {
        hy2::StreamStats hs;
        hy2_pool.FillStreamStats(&hs);
        dbg.SetHy2(hy2_pool.SessionCount(), hs.live, hy2_pool.RxPendingCount(),
                   hy2_pool.DriveCount(), hy2_wait0_hits);
        dbg.SetHy2Stats(hs.live, hs.orphan, hs.failed, hs.held, hs.fin_local,
                        hs.fin_peer, hs.open, hs.udp, hs.app_unsent);
        dbg.SetHy2Buf(hs.rx_live, hs.rx_cap, hs.tx_live);
        hy2::ConnSnap cs;
        hy2_pool.FillConnSnap(&cs);
        DebugHub::Hy2ConnView hv;
        hv.bytes_up = cs.bytes_up;
        hv.bytes_down = cs.bytes_down;
        hv.rtt_us = cs.rtt_us;
        hv.rttvar_us = cs.rttvar_us;
        hv.min_rtt_us = cs.min_rtt_us;
        hv.cwnd = cs.cwnd;
        hv.bytes_in_flight = cs.bytes_in_flight;
        hv.loss_pkts = cs.loss_pkts;
        hv.max_data_left = cs.max_data_left;
        hv.stream_credit_min = cs.stream_credit_min;
        hv.credit_min_stream.id = cs.credit_min_stream.id;
        hv.credit_min_stream.credit = cs.credit_min_stream.credit;
        hv.credit_min_stream.bytes_up = cs.credit_min_stream.bytes_up;
        hv.credit_min_stream.bytes_down = cs.credit_min_stream.bytes_down;
        hv.credit_min_stream.blocked = cs.credit_min_stream.blocked;
        hv.credit_min_stream.fin_local = cs.credit_min_stream.fin_local;
        hv.credit_min_stream.fin_peer = cs.credit_min_stream.fin_peer;
        hv.busy_down_stream.id = cs.busy_down_stream.id;
        hv.busy_down_stream.credit = cs.busy_down_stream.credit;
        hv.busy_down_stream.bytes_up = cs.busy_down_stream.bytes_up;
        hv.busy_down_stream.bytes_down = cs.busy_down_stream.bytes_down;
        hv.busy_down_stream.blocked = cs.busy_down_stream.blocked;
        hv.busy_down_stream.fin_local = cs.busy_down_stream.fin_local;
        hv.busy_down_stream.fin_peer = cs.busy_down_stream.fin_peer;
        hv.credit_zero = cs.credit_zero;
        hv.max_stream_data_n = cs.max_stream_data_n;
        hv.max_stream_data_age_ms = cs.max_stream_data_age_ms;
        hv.tx_blocked = cs.tx_blocked;
        hv.pace_wait = cs.pace_wait;
        hv.crypto_wait = cs.crypto_wait;
        hv.dg_tx = cs.dg_tx;
        hv.dg_drop = cs.dg_drop;
        hv.dg_lost = cs.dg_lost;
        hv.dg_rx = cs.dg_rx;
        hv.dg_rx_drop = cs.dg_rx_drop;
        hv.dg_tx_frag = cs.dg_tx_frag;
        hv.dg_rx_frag = cs.dg_rx_frag;
        dbg.SetHy2Conn(hv);
        dbg.SetHy2ConnsJson(hy2_pool.ConnsJson());
#if defined(PCLI_HAS_TUIC)
        dbg.SetTuicConnsJson(tuic_pool.ConnsJson());
#endif
      }
#endif
#if defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
      if (dbg.Hy2mSnapshotDue()) {
#if defined(PCLI_HAS_HY2MESH)
        dbg.SetHy2mJson(hy2m_pool.SessionsJson());
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
        dbg.SetHy2mlJson(hy2ml_pool.SessionsJson());
#endif
#if defined(PCLI_HAS_TCPMESH)
        dbg.SetTcpMeshJson(tcpmesh_pool.SessionsJson());
#endif
      }
#endif
    }

    if (watch.Poll()) {
      LogEgressChange(watch);
      egress = watch.Iface();
      RelaxRpFilter(egress);
#if defined(PCLI_HAS_HYSTERIA2)
      hy2_pool.SetEgress(egress);
      hy2_pool.Migrate(watch.LocalBe());
#endif
#if defined(PCLI_HAS_HY2MESH)
      hy2m_pool.SetEgress(egress);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
      hy2ml_pool.RetireAll();
#endif
#if defined(PCLI_HAS_TCPMESH)
      tcpmesh_pool.RetireAll();
#endif
#if defined(PCLI_HAS_TUIC)
      tuic_pool.SetEgress(egress);
      tuic_pool.Migrate(watch.LocalBe());
#endif
      chk.SetEgress(egress);
#if defined(PCLI_HAS_XHTTP)
      xhttp_pool.RetireAll();
#endif
      udp.SetEgress(egress);
      udp.DropAll();
      icmp.SetEgress(egress);
      icmp.DropAll();
      {
        std::vector<Relay> keep;
        for (std::size_t i = 0; i < relays.size(); ++i) {
          const std::string* tag = 0;
          if (relays[i].out != 0) {
            tag = &relays[i].out->ViaTag();
          }
          if (tag != 0 && (*tag == "hysteria2" || *tag == "tuic" ||
                           *tag == "hysteria2mesh" || *tag == "hy2meshlite" ||
                           *tag == "tcpmesh")) {
            keep.push_back(relays[i]);
            continue;
          }
          ClientKey ck;
          ck.src = relays[i].client_be;
          ck.sport = relays[i].client_port;
          nat.erase(ck);
          CloseRelay(&relays[i]);
        }
        relays.swap(keep);
      }
      mixed.DropNonQuic();
      mixed.SetEgress(egress);
      wg.SetEgress(egress);
    }

    if (pfds[0].revents & POLLIN) {
      for (int drain = 0; drain < 64; ++drain) {
        Result<std::size_t> n = device->Read(buffer, sizeof(buffer));
        if (!n.Ok()) {
          break;
        }
        if (n.Value() == 0) {
          break;
        }
        const std::size_t length = n.Value();
        if (wg.Active() && wg.Divert(buffer, length)) {
          continue;
        }
        if (LooksTcp(buffer, length)) {
          const std::size_t iph = (buffer[0] & 0x0Fu) * 4u;
          std::uint32_t src = 0;
          std::uint32_t dst = 0;
          std::memcpy(&src, buffer + 12, 4);
          std::memcpy(&dst, buffer + 16, 4);
          const std::uint8_t* tcp = buffer + iph;
          const std::uint16_t sport =
              static_cast<std::uint16_t>((tcp[0] << 8) | tcp[1]);
          const std::uint16_t dport =
              static_cast<std::uint16_t>((tcp[2] << 8) | tcp[3]);
          const unsigned flags = tcp[13];

          // Kernel reply leaving via TUN: SNAT back to original destination.
          if (src == tun_be && sport == listen_port) {
            ClientKey ck;
            ck.src = dst;
            ck.sport = dport;
            std::map<ClientKey, NatEntry>::iterator it = nat.find(ck);
            if (it != nat.end()) {
              it->second.last_ms = NowMs();
              if (RewriteSnat(buffer, length, it->second.dst, it->second.dport)) {
                const std::size_t ip_total =
                    (static_cast<unsigned>(buffer[2]) << 8) |
                    static_cast<unsigned>(buffer[3]);
                WriteTun(device, buffer, ip_total);
                if ((flags & kSyn) != 0 || (flags & kFin) != 0 ||
                    (flags & kRst) != 0) {
                  PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(dst) << ":" << dport
                                            << " <- " << net::Dotted4(it->second.dst) << ":"
                                            << it->second.dport << " snat flags=0x"
                                            << log::Hex(flags);
                }
              } else {
                PCLI_LOG_WARN << "sys-tcp snat rewrite failed "
                              << net::Dotted4(dst) << ":" << dport;
              }
            } else {
              // Fallback: relay still alive (or just closed this tick) holds dest.
              bool fixed = false;
              for (std::size_t ri = 0; ri < relays.size(); ++ri) {
                const Relay& rr = relays[ri];
                if (rr.client_be != dst || rr.client_port != dport ||
                    rr.dest_be == 0 || rr.dest_port == 0) {
                  continue;
                }
                NatEntry ent;
                ent.dst = rr.dest_be;
                ent.dport = rr.dest_port;
                ent.last_ms = NowMs();
                nat[ck] = ent;
                if (RewriteSnat(buffer, length, ent.dst, ent.dport)) {
                  const std::size_t ip_total =
                      (static_cast<unsigned>(buffer[2]) << 8) |
                      static_cast<unsigned>(buffer[3]);
                  WriteTun(device, buffer, ip_total);
                  fixed = true;
                }
                break;
              }
              if (!fixed) {
                // Rate-limit: kernel RST/FIN storms after close must not spam.
                static std::int64_t snat_miss_last_ms = 0;
                static int snat_miss_suppressed = 0;
                const std::int64_t now_miss = NowMs();
                if (snat_miss_last_ms == 0 || now_miss - snat_miss_last_ms >= 1000) {
                  PCLI_LOG_WARN << "sys-tcp snat miss (no nat) "
                                << net::Dotted4(src) << ":" << sport << " -> "
                                << net::Dotted4(dst) << ":" << dport << " flags=0x"
                                << log::Hex(flags)
                                << (snat_miss_suppressed > 0 ? " (+" + std::to_string(snat_miss_suppressed) + " suppressed)" : "");
                  snat_miss_last_ms = now_miss;
                  snat_miss_suppressed = 0;
                } else {
                  ++snat_miss_suppressed;
                }
              }
            }
            continue;
          }

          // Toward remote (or already mapped): DNAT to local listener.
          if (dst != tun_be || dport != listen_port) {
            ClientKey ck;
            ck.src = src;
            ck.sport = sport;
            std::map<ClientKey, NatEntry>::iterator it = nat.find(ck);
            if ((flags & kSyn) != 0 && (flags & kAck) == 0) {
              // Pure SYN: create or replace (port reuse after close).
              if (static_cast<int>(relays.size()) >= max_conn) {
                continue;
              }
              if (it == nat.end() && static_cast<int>(nat.size()) >= max_conn) {
                // Drop oldest orphan NAT so Ookla bursts can proceed.
                std::map<ClientKey, NatEntry>::iterator victim = nat.end();
                for (std::map<ClientKey, NatEntry>::iterator jt = nat.begin();
                     jt != nat.end(); ++jt) {
                  bool live = false;
                  for (std::size_t ri = 0; ri < relays.size(); ++ri) {
                    if (!relays[ri].dead && relays[ri].client_be == jt->first.src &&
                        relays[ri].client_port == jt->first.sport) {
                      live = true;
                      break;
                    }
                  }
                  if (live) {
                    continue;
                  }
                  if (victim == nat.end() ||
                      jt->second.last_ms < victim->second.last_ms) {
                    victim = jt;
                  }
                }
                if (victim == nat.end()) {
                  continue;
                }
                nat.erase(victim);
                it = nat.find(ck);
              }
              NatEntry ent;
              ent.dst = dst;
              ent.dport = dport;
              ent.last_ms = NowMs();
              nat[ck] = ent;
              PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(src) << ":" << sport << " -> "
                                        << net::Dotted4(dst) << ":" << dport << " dnat";
            } else if (it == nat.end()) {
              continue;
            } else {
              it->second.last_ms = NowMs();
            }
            if (RewriteDnat(buffer, length, tun_be, listen_port)) {
              const std::size_t ip_total =
                  (static_cast<unsigned>(buffer[2]) << 8) |
                  static_cast<unsigned>(buffer[3]);
              WriteTun(device, buffer, ip_total);
            }
            continue;
          }
          continue;
        }
        if (udp.OnFrame(device, buffer, length)) {
          continue;
        }
        if (icmp.OnFrame(device, buffer, length)) {
          continue;
        }
      }
    }

    // Only Drive/pump relays that had pollfds this round. Accepts below are
    // appended after poll and must wait for the next iteration.
    const std::size_t n_polled = relays.size();

    if (pfds[1].revents & POLLIN) {
      while (static_cast<int>(relays.size()) < max_conn) {
        sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        const int lfd =
            ::accept(listen_fd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (lfd < 0) {
          if (errno != EAGAIN && errno != EWOULDBLOCK) {
            PCLI_LOG_WARN << "sys-tcp accept failed errno=" << errno;
          }
          break;
        }
        SetNonBlock(lfd);
        ClientKey ck;
        ck.src = peer.sin_addr.s_addr;
        ck.sport = ntohs(peer.sin_port);
        std::map<ClientKey, NatEntry>::iterator it = nat.find(ck);
        if (it == nat.end()) {
          PCLI_LOG_WARN << "sys-tcp accept without nat "
                        << net::Dotted4(ck.src) << ":" << ck.sport;
          ::close(lfd);
          continue;
        }
        const std::uint32_t dest_be = it->second.dst;
        const std::uint16_t dest_port = it->second.dport;
        PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(ck.src) << ":" << ck.sport
                                  << " -> " << net::Dotted4(dest_be) << ":" << dest_port
                                  << " accept";

        Relay rel;
        rel.local_fd = lfd;
        rel.client_be = ck.src;
        rel.client_port = ck.sport;
        rel.dest_be = dest_be;
        rel.dest_port = dest_port;

        const bool want_sniff = rules != 0 && rules->SniffEnabled();
        if (want_sniff) {
          rel.stage = kRelaySniff;
          rel.sniff_start_ms = NowMs();
          relays.push_back(rel);
          PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(ck.src) << ":" << ck.sport
                                    << " -> " << net::Dotted4(dest_be) << ":" << dest_port
                                    << " sniff";
          continue;
        }

        route::Decision decision;
        if (rules != 0) {
          decision = rules->DecideDest(dest_be, TcpFlow(ck.src, ck.sport, dest_port, net::kSniffNone));
        } else {
          decision.allow = true;
          decision.type = "direct";
          decision.outbound = "direct";
        }
        if (!decision.allow || decision.type == "reject") {
          PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(ck.src) << ":" << ck.sport
                                    << " -> " << net::Dotted4(dest_be) << ":" << dest_port
                                    << " reject";
          ::close(lfd);
          // Keep NAT briefly so kernel FIN/RST toward LAN can SNAT.
          it->second.last_ms = NowMs();
          continue;
        }
        if (!DialRelay(&rel, rules, decision, egress
#if defined(PCLI_HAS_HYSTERIA2)
                       ,
                       &hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
                       ,
                       &hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
                       ,
                       &hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
                       ,
                       &tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
                       ,
                       &tuic_pool
#endif
                       )) {
          ::close(lfd);
          // Keep NAT briefly so kernel FIN/RST toward LAN can SNAT.
          it->second.last_ms = NowMs();
          continue;
        }
        relays.push_back(rel);
      }
    }

#if defined(PCLI_HAS_HYSTERIA2)
    hy2_pool.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m_pool.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml_pool.Poll(pfds);
    hy2ml_pool.Tick();
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh_pool.Poll(pfds);
    tcpmesh_pool.Tick();
#endif
#if defined(PCLI_HAS_TUIC)
    tuic_pool.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp_pool.DriveAll();
#endif
    for (std::size_t i = 0; i < n_polled; ++i) {
      Relay& r = relays[i];
      if (r.dead) {
        continue;
      }
      if (TrackKilled(r.track)) {
        PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(r.client_be) << ":" << r.client_port
                       << " -> " << net::Dotted4(r.dest_be) << ":" << r.dest_port
                       << " api close";
        CloseRelay(&r);
        continue;
      }
      const pollfd& a = pfds[relay_base + i * 2];
      const pollfd& b = pfds[relay_base + i * 2 + 1];

      if (r.stage == kRelaySniff) {
        if ((a.revents & (POLLIN | POLLHUP | POLLERR)) != 0 ||
            (NowMs() - r.sniff_start_ms) >= 200) {
          if (!FeedSniff(&r, rules, egress
#if defined(PCLI_HAS_HYSTERIA2)
                         ,
                         &hy2_pool
#endif
#if defined(PCLI_HAS_HY2MESH)
                         ,
                         &hy2m_pool
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
                         ,
                         &hy2ml_pool
#endif
#if defined(PCLI_HAS_TCPMESH)
                         ,
                         &tcpmesh_pool
#endif
#if defined(PCLI_HAS_TUIC)
                         ,
                         &tuic_pool
#endif
                         )) {
            CloseRelay(&r);
          }
        }
        continue;
      }

      if (r.out == 0) {
        continue;
      }
      r.out->Drive(b);
      if (r.out->Dead()) {
        PCLI_LOG_DEBUG << "sys-tcp " << net::Dotted4(r.client_be) << ":" << r.client_port
                                  << " -> " << net::Dotted4(r.dest_be) << ":" << r.dest_port
                                  << " outbound dead via=" << r.out->ViaTag();
        CloseRelay(&r);
        continue;
      }
      if (r.out->Ready() && (!r.to_remote.empty() || (r.local_eof && !r.remote_shut))) {
        if (!FlushRemote(&r)) {
          CloseRelay(&r);
          continue;
        }
      }
      if ((a.revents & (POLLOUT | POLLERR)) != 0 || !r.to_local.empty()) {
        if (!FlushLocal(&r)) {
          CloseRelay(&r);
          continue;
        }
      }
      if ((a.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
        if (!PumpLocalToOut(&r)) {
          CloseRelay(&r);
          continue;
        }
      }
      // Ready alone used to pump every tick (busy with wait_ms=0). Quic has no
      // per-stream POLLIN; use WantRead (buffered rx / peer FIN) instead.
      if ((b.revents & (POLLIN | POLLHUP | POLLERR | POLLOUT)) != 0 ||
          r.out->WantRead()) {
        if (!PumpOutToLocal(&r)) {
          CloseRelay(&r);
          continue;
        }
      }
      if (r.remote_shut && r.remote_eof && r.to_local.empty() &&
          r.out->CanReleaseAfterHalfClose()) {
        CloseRelay(&r);
      }
    }
    mixed.Dispatch(pfds);
#if defined(PCLI_HAS_HYSTERIA2)
    hy2_pool.DriveAll(0, false);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m_pool.DriveAll(0, false);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml_pool.Tick();
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh_pool.Tick();
#endif
#if defined(PCLI_HAS_TUIC)
    tuic_pool.DriveAll(0, false);
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp_pool.DriveAll();
#endif
    chk.Tick();

    udp.Dispatch(device, pfds);
    udp.Reap();
    icmp.Dispatch(device, pfds);
    icmp.Reap();
    wg.Dispatch(pfds);
    dns_in.Dispatch(rules, pfds);

    // Drop dead relays. Keep NAT so post-close FIN/RST/tail from the kernel
    // can still SNAT; orphan entries are reaped below.
    {
      std::vector<Relay> keep;
      for (std::size_t i = 0; i < relays.size(); ++i) {
        if (!relays[i].dead) {
          keep.push_back(relays[i]);
        } else {
          ClientKey ck;
          ck.src = relays[i].client_be;
          ck.sport = relays[i].client_port;
          std::map<ClientKey, NatEntry>::iterator nit = nat.find(ck);
          if (nit != nat.end()) {
            nit->second.last_ms = NowMs();
          }
        }
      }
      relays.swap(keep);
    }
    const std::int64_t now = NowMs();
    for (std::map<ClientKey, NatEntry>::iterator it = nat.begin(); it != nat.end();) {
      bool live = false;
      for (std::size_t i = 0; i < relays.size(); ++i) {
        if (!relays[i].dead && relays[i].client_be == it->first.src &&
            relays[i].client_port == it->first.sport) {
          live = true;
          break;
        }
      }
      // Live relays: keep NAT for the whole relay lifetime.
      // Orphans: short grace for kernel teardown SNAT, then drop.
      if (live) {
        ++it;
        continue;
      }
      if (now - it->second.last_ms > kNatOrphanMs) {
        std::map<ClientKey, NatEntry>::iterator dead = it;
        ++it;
        nat.erase(dead);
      } else {
        ++it;
      }
    }
  }
}

}  // namespace stack
}  // namespace pcli
