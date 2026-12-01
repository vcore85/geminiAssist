#include "pcli/stack/udp_direct.hpp"
#include "pcli/stack/v6_edge.hpp"
#if !defined(_WIN32)
#include "pcli/stack/dns_inbound.hpp"
#include "pcli/stack/fake_ip_direct.hpp"
#else
#include "pcli/windows/fake_dns.hpp"
#endif
#include "pcli/log.hpp"
#include "pcli/stack/conn_track.hpp"
#include <sstream>
#if !defined(_WIN32)
#include "pcli/stack/wire.hpp"
#endif
#include "pcli/stack/udp_tunnel.hpp"
#include "pcli/net/packet.hpp"
#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif
#if defined(PCLI_HAS_SS2022)
#include "pcli/stack/ss_udp.hpp"
#endif
#if defined(PCLI_HAS_SOCKS5)
#include "pcli/stack/socks_udp.hpp"
#endif

#include <new>

#if defined(_WIN32)
#include <chrono>
#else
#include <sys/time.h>
#endif

#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>

namespace pcli {
namespace stack {
// egress.hpp 的 IPv6 直连入口。
int OpenUdp6(const std::uint8_t* dst, std::uint16_t port);
namespace {

const std::size_t kMaxPayload = 1472;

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


struct Shot {
  net::Socket fd;
  bool linked;
  std::uint32_t dst;
  std::uint16_t dport;
  const std::uint8_t* data;
  std::size_t n;
};

bool SendShot(const Shot& shot) {
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(shot.dport);
  addr.sin_addr.s_addr = shot.dst;
  const std::uint8_t* data = shot.data;
  std::size_t length = shot.n;
  if (length == 0) {
    data = reinterpret_cast<const std::uint8_t*>("");
  }
  for (int attempt = 0; attempt < 8 && length > 0; ++attempt) {
    int n = 0;
    if (shot.linked) {
      n = net::Send(shot.fd, data, length);
    } else {
#if defined(_WIN32)
      n = ::sendto(shot.fd, reinterpret_cast<const char*>(data), static_cast<int>(length), 0,
                   reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
#else
      n = static_cast<int>(::sendto(shot.fd, data, length, MSG_NOSIGNAL,
                                  reinterpret_cast<sockaddr*>(&addr), sizeof(addr)));
#endif
    }
    if (n > 0) {
      data += n;
      length -= static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && net::SocketWouldBlock(net::LastSocketError())) {
      // 单 owner 栈线程不阻塞等待 UDP 发送队列，保持尽力投递。
      return false;
    }
    return false;
  }
  if (shot.n == 0) {
    if (shot.linked) {
      return net::Send(shot.fd, "", 0) >= 0;
    }
#if defined(_WIN32)
    return ::sendto(shot.fd, "", 0, 0, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) >= 0;
#else
    return ::sendto(shot.fd, "", 0, MSG_NOSIGNAL,
                    reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) >= 0;
#endif
  }
  return length == 0;
}

bool LooksUdp(const std::uint8_t* frame, std::size_t length) {
  if (frame == 0 || length < 20) {
    return false;
  }
  if ((frame[0] >> 4) != 4) {
    return false;
  }
  return frame[9] == 17;
}

}  // namespace

UdpDirect::Flow::Flow()
    : fd(net::kInvalidSocket), linked(false), dns_hijack(false), filt(kUdpNatAddrPort), last_ms(0), dead(false)
      , real_be(0)
{}

UdpDirect::PendingDirect::PendingDirect() : dns_job(0), start_ms(0) {}

UdpDirect::UdpDirect()
    : route_(0),
#if !defined(_WIN32)
      wire_(0),
#endif
      max_flows_(512),
      idle_ms_(15000),
      bytes_up_(0),
      bytes_down_(0)
      ,
      tunnel_(new (std::nothrow) UdpTunnel)
#if defined(PCLI_HAS_SS2022)
      ,
      ss_(new (std::nothrow) SsUdpRelay)
#endif
#if defined(PCLI_HAS_SOCKS5)
      ,
      socks_(new (std::nothrow) SocksUdpRelay)
#endif
{
}

UdpDirect::~UdpDirect() {
#if !defined(_WIN32)
  DnsInbound* dns = DnsInbound::Current();
#endif
  for (std::map<UdpNatKey, PendingDirect>::iterator it = pending_.begin(); it != pending_.end();
       ++it) {
    if (it->second.dns_job > 0) {
#if defined(_WIN32)
      windows::CancelRealA(it->second.dns_job);
#else
      if (dns != 0) dns->CancelReal(it->second.dns_job);
#endif
    }
  }
  pending_.clear();
  for (std::map<UdpNatKey, Flow>::iterator it = flows_.begin(); it != flows_.end(); ++it) {
    if (it->second.fd != net::kInvalidSocket) {
      net::CloseSocket(it->second.fd);
      it->second.fd = net::kInvalidSocket;
    }
  }
  delete tunnel_;
  tunnel_ = 0;
#if defined(PCLI_HAS_SS2022)
  delete ss_;
  ss_ = 0;
#endif
#if defined(PCLI_HAS_SOCKS5)
  delete socks_;
  socks_ = 0;
#endif
}

void UdpDirect::SetMaxFlows(int n) {
  if (n > 0) {
    max_flows_ = n;
  }
  if (tunnel_ != 0) {
    tunnel_->SetMaxFlows(max_flows_);
  }
#if defined(PCLI_HAS_SS2022)
  if (ss_ != 0) {
    ss_->SetMaxFlows(max_flows_);
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (socks_ != 0) {
    socks_->SetMaxFlows(max_flows_);
  }
#endif
}

void UdpDirect::SetIdleMs(int ms) {
  if (ms <= 0) {
    return;
  }
  idle_ms_ = ms;
  if (tunnel_ != 0) {
    tunnel_->SetIdleMs(idle_ms_);
  }
#if defined(PCLI_HAS_SS2022)
  if (ss_ != 0) {
    ss_->SetIdleMs(idle_ms_);
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (socks_ != 0) {
    socks_->SetIdleMs(idle_ms_);
  }
#endif
}

void UdpDirect::SetEgress(const std::string& egress) {
  egress_ = egress;
  if (tunnel_ != 0) {
    tunnel_->SetEgress(egress);
  }
#if defined(PCLI_HAS_SS2022)
  if (ss_ != 0) {
    ss_->SetEgress(egress);
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (socks_ != 0) {
    socks_->SetEgress(egress);
  }
#endif
}

#if defined(PCLI_HAS_HYSTERIA2)
void UdpDirect::SetHy2Pool(hy2::Pool* pool) {
  if (tunnel_ != 0) {
    tunnel_->SetHy2Pool(pool);
  }
}
#endif

#if defined(PCLI_HAS_HY2MESH)
void UdpDirect::SetHy2mPool(hy2m::Pool* pool) {
  if (tunnel_ != 0) {
    tunnel_->SetHy2mPool(pool);
  }
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
void UdpDirect::SetHy2mlPool(hy2ml::Pool* pool) {
  if (tunnel_ != 0) {
    tunnel_->SetHy2mlPool(pool);
  }
}
#endif

#if defined(PCLI_HAS_TCPMESH)
void UdpDirect::SetTcpMeshPool(tcpmesh::Pool* pool) {
  if (tunnel_ != 0) {
    tunnel_->SetTcpMeshPool(pool);
  }
}
#endif

#if defined(PCLI_HAS_TUIC)
void UdpDirect::SetTuicPool(tuic::Pool* pool) {
  if (tunnel_ != 0) {
    tunnel_->SetTuicPool(pool);
  }
}
#endif

#if !defined(_WIN32)
void UdpDirect::SetWire(Wire* wire) { wire_ = wire; }
#endif

void UdpDirect::SetRoute(route::Table* table) {
  route_ = table;
  if (tunnel_ != 0) {
    tunnel_->SetRoute(table);
  }
#if defined(PCLI_HAS_SS2022)
  if (ss_ != 0) {
    ss_->SetRoute(table);
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (socks_ != 0) {
    socks_->SetRoute(table);
  }
#endif
}

net::Socket UdpDirect::OpenSocket(bool link, std::uint32_t dst, std::uint16_t dport) const {
  const net::Socket fd = net::CreateSocket(AF_INET, SOCK_DGRAM);
  if (fd == net::kInvalidSocket) {
    return net::kInvalidSocket;
  }
#if defined(_WIN32)
  if (!net::BindSocketEgress(fd, egress_)) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
#else
  if (!egress_.empty()) {
    const int rc = ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, egress_.c_str(),
                                static_cast<socklen_t>(egress_.size() + 1));
    if (rc != 0) {
      static int warned = 0;
      if (warned == 0) {
        warned = 1;
        PCLI_LOG_WARN << "udp bind dev " << egress_ << " failed errno=" << errno;
      }
    }
  }
#endif
  if (!link) {
    return fd;
  }
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(dport);
  addr.sin_addr.s_addr = dst;
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (rc != 0 && !net::SocketConnectPending(net::LastSocketError())) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  return fd;
}

void UdpDirect::NoteDirect(Flow* flow, const UdpTuple& tup) {
  if (flow == 0) {
    return;
  }
  UdpPeer peer;
  peer.addr = tup.dst;
  peer.port = tup.dport;
  if (!flow->seen.Note(peer)) {
    return;
  }
  PCLI_LOG_DEBUG << "udp " << net::Dotted4(tup.src) << ":" << tup.sport << " -> "
                 << net::Dotted4(tup.dst) << ":" << tup.dport << " via direct";
}

#if defined(__ANDROID__)
bool UdpDirect::HijackDns(const UdpTuple& tup, const std::uint8_t* data, std::size_t n, int dns_port) {
  const UdpNatKey key = UdpNatKeyOf(kUdpNatAddrPort, tup);
  std::map<UdpNatKey, Flow>::iterator it = flows_.find(key);
  if (it != flows_.end() && !it->second.dns_hijack) {
    net::CloseSocket(it->second.fd);
    flows_.erase(it);
    it = flows_.end();
  }
  if (it == flows_.end()) {
    if (static_cast<int>(flows_.size()) >= max_flows_) return true;
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return true;
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<std::uint16_t>(dns_port));
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
      net::CloseSocket(fd);
      return true;
    }
    Flow flow;
    flow.key = key;
    flow.fd = fd;
    flow.linked = true;
    flow.dns_hijack = true;
    flow.filt = kUdpNatAddrPort;
    flow.last_ms = NowMs();
    NoteDirect(&flow, tup);
    it = flows_.insert(std::make_pair(key, flow)).first;
  }
  Flow& flow = it->second;
  flow.last_ms = NowMs();
  Shot shot = {flow.fd, true, 0, 0, data, n};
  if (!SendShot(shot)) flow.dead = true;
  return true;
}
#endif

bool UdpDirect::HoldFakeDirect(const UdpTuple& tup, const std::uint8_t* data, std::size_t n,
                               const std::string& host) {
  const UdpNatMode mode = kUdpNatAddrPort;
  const UdpNatKey key = UdpNatKeyOf(mode, tup);
  std::map<UdpNatKey, PendingDirect>::iterator it = pending_.find(key);
#if defined(_WIN32)
  if (it != pending_.end() && it->second.host != host) {
    windows::CancelRealA(it->second.dns_job);
    pending_.erase(it);
    it = pending_.end();
  }
#endif
  if (it != pending_.end()) {
    if (it->second.hold.size() < 8 && (data != 0 || n == 0)) {
      it->second.hold.push_back(n == 0 ? std::vector<std::uint8_t>() :
                                std::vector<std::uint8_t>(data, data + n));
    }
    it->second.start_ms = NowMs();
    return true;
  }
#if defined(_WIN32)
  const int job = windows::AskRealA(route_, host);
#else
  DnsInbound* dns = DnsInbound::Current();
  const int job = dns != 0 ? dns->AskRealA(route_, host) : -1;
#endif
  if (job < 0) {
    PCLI_LOG_DEBUG << "udp drop fake-ip resolve host=" << host;
    return true;
  }
  PendingDirect p;
  p.tup = tup;
  p.host = host;
  p.dns_job = job;
  p.start_ms = NowMs();
  if (data != 0 || n == 0) {
    p.hold.push_back(n == 0 ? std::vector<std::uint8_t>() :
                     std::vector<std::uint8_t>(data, data + n));
  }
  pending_[key] = p;
  PCLI_LOG_DEBUG << "udp resolve host=" << host << " fake=" << net::Dotted4(tup.dst);
  return true;
}

void UdpDirect::DriveResolves() {
  std::vector<UdpNatKey> done;
  for (std::map<UdpNatKey, PendingDirect>::iterator it = pending_.begin(); it != pending_.end();
       ++it) {
    std::uint32_t be = 0;
#if defined(_WIN32)
    const int st = windows::TakeRealA(it->second.dns_job, &be);
#else
    DnsInbound* dns = DnsInbound::Current();
    const int st = dns != 0 ? dns->TakeReal(it->second.dns_job, &be) : -1;
#endif
    if (st == 0) {
      continue;
    }
    it->second.dns_job = 0;
    const PendingDirect p = it->second;
    done.push_back(it->first);
#if defined(_WIN32)
    if (st < 0 || be == 0 || (ntohl(be) & 0xfffe0000u) == 0xc6120000u ||
        (route_ != 0 && route_->IsFakeIp(be))) {
#else
    if (st < 0 || be == 0 || (!DirectV6Slot(be) && DirectMustNotDial(route_, be))) {
#endif
      PCLI_LOG_DEBUG << "udp drop fake-ip no real A host=" << p.host;
      continue;
    }
    for (std::size_t i = 0; i < p.hold.size(); ++i) {
      const std::vector<std::uint8_t>& pkt = p.hold[i];
      DirectSend(p.tup, pkt.empty() ? 0 : &pkt[0], pkt.size(), p.host, be);
    }
  }
  for (std::size_t i = 0; i < done.size(); ++i) {
    pending_.erase(done[i]);
  }
}

bool UdpDirect::DirectSend(const UdpTuple& tup, const std::uint8_t* data, std::size_t n,
                          const std::string& host, std::uint32_t resolved) {
  // 三期 v6 直连与 Fake-IP 直连：强制按 (src, sport, dst, dport) 建键，防止 endpoint_independent 串流。
  std::uint8_t a6[16];
  const bool v6 = V6Edge::RealV6(tup.dst, a6);
  const bool fake = (ntohl(tup.dst) & 0xfffe0000u) == 0xc6120000u ||
                    (route_ != 0 && route_->IsFakeIp(tup.dst));
  const UdpNatMode mode = (v6 || fake) ? kUdpNatAddrPort : UdpMapMode(route_);
  const UdpNatKey key = UdpNatKeyOf(mode, tup);
  std::map<UdpNatKey, Flow>::iterator it = flows_.find(key);
  std::uint32_t dial = resolved != 0 ? resolved : tup.dst;
#if defined(_WIN32)
  if (fake && !v6) {
    std::string mapped;
    if (route_ == 0 || !route_->FindFakeDomain(tup.dst, &mapped) || mapped.empty() ||
        (resolved != 0 && mapped != host)) {
      return true;
    }
    if (it != flows_.end() && it->second.real_host != mapped) {
      net::CloseSocket(it->second.fd);
      flows_.erase(it);
      it = flows_.end();
    }
    if (resolved == 0) {
      if (it != flows_.end() && it->second.real_be != 0) {
        dial = it->second.real_be;
      } else {
        return HoldFakeDirect(tup, data, n, mapped);
      }
    }
  }
  if (!v6 && (dial == 0 || (ntohl(dial) & 0xfffe0000u) == 0xc6120000u ||
      (route_ != 0 && route_->IsFakeIp(dial)))) return true;
#else
  if (it != flows_.end() && it->second.real_be != 0) {
    dial = it->second.real_be;
  } else if (!v6 && resolved == 0) {
    const DirectFix fix = PlanDirectDial(route_, tup.dst, host);
    if (fix.kind == kDirectReject) {
      PCLI_LOG_DEBUG << "udp drop unmapped fake-ip dest=" << net::Dotted4(tup.dst);
      return true;
    }
    if (fix.kind == kDirectResolve) {
      return HoldFakeDirect(tup, data, n, fix.host);
    }
    dial = fix.be;
  }
  if (!v6 && DirectMustNotDial(route_, dial)) {
    PCLI_LOG_DEBUG << "udp drop fake-ip dest=" << net::Dotted4(dial);
    return true;
  }
#endif
  if (it == flows_.end()) {
    if (static_cast<int>(flows_.size()) >= max_flows_) {
      return true;
    }
    const bool link = mode == kUdpNatAddrPort;
    const net::Socket fd = v6 ? OpenUdp6(a6, tup.dport) : OpenSocket(link, dial, tup.dport);
    if (v6 && fd != net::kInvalidSocket) {
      const V6Edge* e = V6Edge::Current();
      if (e != 0 && e->Rules() != 0) {
        e->Rules()->NoteV6Direct();
      }
    }
    if (fd == net::kInvalidSocket) {
      return true;
    }
    Shot shot;
    shot.fd = fd;
    shot.linked = link;
    shot.dst = dial;
    shot.dport = tup.dport;
    shot.data = data;
    shot.n = n;
    if (!SendShot(shot)) {
      net::CloseSocket(fd);
      return true;
    }
    Flow flow;
    flow.key = key;
    flow.fd = fd;
    flow.linked = link;
    flow.filt = UdpFiltMode(route_);
    flow.last_ms = NowMs();
#if defined(_WIN32)
    flow.real_be = fake ? dial : 0;
    if (fake && route_ != 0) {
      route_->FindFakeDomain(tup.dst, &flow.real_host);
    }
#else
    flow.real_be = (!v6 && dial != tup.dst) ? dial : 0;
#endif
    NoteDirect(&flow, tup);
    flows_[key] = flow;
    return true;
  }
  Flow& flow = it->second;
  flow.last_ms = NowMs();
#if !defined(_WIN32)
  if (!v6 && flow.real_be == 0 && dial != tup.dst) {
    flow.real_be = dial;
  }
#endif
  Shot shot;
  shot.fd = flow.fd;
  shot.linked = flow.linked;
  shot.dst = dial;
  shot.dport = tup.dport;
  shot.data = data;
  shot.n = n;
  if (!SendShot(shot)) {
    flow.dead = true;
    return true;
  }
  NoteDirect(&flow, tup);
  return true;
}

UdpDirect::Flow* UdpDirect::FindFd(net::Socket fd) {
  for (std::map<UdpNatKey, Flow>::iterator it = flows_.begin(); it != flows_.end(); ++it) {
    if (it->second.fd == fd) {
      return &it->second;
    }
  }
  return 0;
}

void UdpDirect::DropDead() {
  std::vector<UdpNatKey> drop;
  for (std::map<UdpNatKey, Flow>::iterator it = flows_.begin(); it != flows_.end(); ++it) {
    if (it->second.dead) {
      drop.push_back(it->first);
    }
  }
  for (std::size_t i = 0; i < drop.size(); ++i) {
    std::map<UdpNatKey, Flow>::iterator it = flows_.find(drop[i]);
    if (it == flows_.end()) {
      continue;
    }
    if (it->second.fd != net::kInvalidSocket) {
      net::CloseSocket(it->second.fd);
    }
    flows_.erase(it);
  }
}

bool UdpDirect::OnFrame(tun::Device* device, const std::uint8_t* frame, std::size_t length) {
#if defined(_WIN32)
  (void)device;  // Windows 不在数据面拦截 DNS，回包统一由 Dispatch 写回。
#endif
  if (!LooksUdp(frame, length)) {
    return false;
  }
  const unsigned frag =
      (static_cast<unsigned>(frame[6]) << 8) | static_cast<unsigned>(frame[7]);
  if ((frag & 0x3fffu) != 0) {
    return true;
  }
  const std::size_t iph = (frame[0] & 0x0fu) * 4u;
  if (iph < 20 || length < iph + 8) {
    return true;
  }
  const std::size_t ip_total =
      (static_cast<unsigned>(frame[2]) << 8) | static_cast<unsigned>(frame[3]);
  if (ip_total < iph + 8 || ip_total > length) {
    return true;
  }
  const std::uint8_t* udp = frame + iph;
  const std::size_t udp_len =
      (static_cast<unsigned>(udp[4]) << 8) | static_cast<unsigned>(udp[5]);
  if (udp_len < 8 || iph + udp_len > ip_total) {
    return true;
  }
  UdpTuple key;
  std::memcpy(&key.src, frame + 12, 4);
  std::memcpy(&key.dst, frame + 16, 4);
  key.sport = static_cast<std::uint16_t>((udp[0] << 8) | udp[1]);
  key.dport = static_cast<std::uint16_t>((udp[2] << 8) | udp[3]);
  const std::uint8_t* payload = udp + 8;
  const std::size_t payload_len = udp_len - 8;
  if (payload_len > kMaxPayload) {
    static std::atomic<std::int64_t> drop_log_ms(0);
    if (log::AllowRate(&drop_log_ms, NowMs(), 1000)) {
      PCLI_LOG_WARN << "udp drop large " << payload_len;
    }
    return true;
  }
  bytes_up_ += payload_len;
#if !defined(_WIN32)
  if (key.dport == 53 && route_ != 0 && route_->Mode() == route::kDnsSystem) {
    std::vector<std::uint8_t> ans;
    route::DnsMsg query;
    query.data = payload;
    query.size = payload_len;
    if (route::SystemAnswer(query, &ans, route_) && !ans.empty()) {
      UdpPath path;
      path.lan = key.src;
      path.peer = key.dst;
      path.lan_port = key.sport;
      path.peer_port = key.dport;
      path.data = &ans[0];
      path.n = ans.size();
      if (WriteUdp4(device, path)) {
        bytes_down_ += ans.size();
      }
      PCLI_LOG_DEBUG << "dns system " << net::Dotted4(key.src) << ":" << key.sport << " -> "
                     << net::Dotted4(key.dst) << ":" << key.dport;
      return true;
    }
  }
#endif
#if defined(__ANDROID__)
  if (key.dport == 53 && route_ != 0 && route_->DnsListenPort() > 0) {
    return HijackDns(key, payload, payload_len, route_->DnsListenPort());
  }
#endif
  if (route_ != 0) {
    route::FlowInfo flow;
    if (route_->HasFlowRules()) {
      flow = UdpFlow(key.src, key.sport, key.dport, payload, payload_len);
      flow.protocol = protos_.Note(key.src, key.dst, key.sport, key.dport, flow.protocol);
    }
    const route::Decision decision = route_->DecideDest(key.dst, flow);
#if defined(_WIN32)
    const bool fake = (ntohl(key.dst) & 0xfffe0000u) == 0xc6120000u ||
                      route_->IsFakeIp(key.dst);
    std::string mapped;
    if (fake && (!route_->FindFakeDomain(key.dst, &mapped) || mapped.empty())) return true;
#endif
#if defined(_WIN32)
    if (!decision.allow || decision.type == "reject") return true;
#endif
    if (decision.allow && decision.type != "wireguard" && decision.type != "http") {
      ConnMeta meta;
      meta.udp = true;
      meta.src_be = key.src;
      meta.src_port = key.sport;
      meta.dst_be = key.dst;
      meta.dst_port = key.dport;
      meta.host = decision.domain;
      meta.decision = &decision;
      TrackUdpUp(meta, payload_len);
    }
    if (decision.type == "trojan" || decision.type == "vless" || decision.type == "vmess" ||
        decision.type == "hysteria2" || decision.type == "hysteria2mesh" ||
        decision.type == "hy2meshlite" || decision.type == "tcpmesh" ||
        decision.type == "tuic" ||
        decision.type == "anytls" || decision.type == "trusttunnel") {
#if defined(_WIN32)
      if (decision.type == "hysteria2"
#if defined(PCLI_HAS_HY2MESH)
          || decision.type == "hysteria2mesh"
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
          || decision.type == "hy2meshlite"
#endif
#if defined(PCLI_HAS_TCPMESH)
          || decision.type == "tcpmesh"
#endif
      ) {
#endif
      UdpGram gram;
      gram.src = key.src;
      gram.dst = key.dst;
      gram.sport = key.sport;
      gram.dport = key.dport;
#if defined(_WIN32)
      gram.domain = fake ? mapped : decision.domain;
#else
      gram.domain = decision.domain;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
      if (decision.type == "hy2meshlite") {
        gram.domain.clear();
        if (route_->IsFakeIp(key.dst) &&
            (!route_->FindFakeDomain(key.dst, &gram.domain) || gram.domain.empty())) {
          return true;
        }
      }
#endif
#if defined(PCLI_HAS_TCPMESH)
      if (decision.type == "tcpmesh") {
        gram.domain.clear();
        if (route_->IsFakeIp(key.dst) &&
            (!route_->FindFakeDomain(key.dst, &gram.domain) || gram.domain.empty())) {
          return true;
        }
      }
#endif
      if (payload_len > 0) {
        gram.payload.assign(payload, payload + payload_len);
      }
#if !defined(_WIN32)
      if (wire_ != 0) {
        wire_->PostUdp(gram, decision);
        return true;
      }
#endif
      if (tunnel_ != 0 && tunnel_->Handle(gram, decision)) {
        return true;
      }
#if defined(_WIN32)
      }
#endif
      PCLI_LOG_WARN << "udp rejected " << net::Dotted4(key.src) << ":" << key.sport << " -> "
                     << net::Dotted4(key.dst) << ":" << key.dport << " " << decision.type
                     << " not supported";
      return true;
    }
    if (decision.type == "ss2022") {
#if defined(_WIN32)
      if (fake) {
        PCLI_LOG_WARN << "udp rejected fake-ip over ss2022: unsupported on Windows";
        return true;
      }
#endif
#if defined(PCLI_HAS_SS2022)
      UdpGram gram;
      gram.src = key.src;
      gram.dst = key.dst;
      gram.sport = key.sport;
      gram.dport = key.dport;
      gram.domain = decision.domain;
      if (payload_len > 0) {
        gram.payload.assign(payload, payload + payload_len);
      }
      if (ss_ != 0 && ss_->Handle(gram, decision)) {
        return true;
      }
#endif
      PCLI_LOG_WARN << "udp rejected " << net::Dotted4(key.src) << ":" << key.sport << " -> "
                     << net::Dotted4(key.dst) << ":" << key.dport << " ss2022 not supported";
      return true;
    }
    if (decision.type == "socks5") {
      UdpGram gram;
      gram.src = key.src;
      gram.dst = key.dst;
      gram.sport = key.sport;
      gram.dport = key.dport;
#if defined(_WIN32)
      gram.domain = fake ? mapped : decision.domain;
#else
      gram.domain = decision.domain;
#endif
      if (payload_len > 0) {
        gram.payload.assign(payload, payload + payload_len);
      }
#if defined(PCLI_HAS_SOCKS5)
      if (socks_ != 0 && socks_->Handle(gram, decision)) {
        return true;
      }
#endif
      PCLI_LOG_WARN << "udp rejected " << net::Dotted4(key.src) << ":" << key.sport << " -> "
                     << net::Dotted4(key.dst) << ":" << key.dport << " socks5 not supported";
      return true;
    }
    if (decision.type == "http") {
      PCLI_LOG_WARN << "udp rejected " << net::Dotted4(key.src) << ":" << key.sport << " -> "
                     << net::Dotted4(key.dst) << ":" << key.dport << " http not supported";
      return true;
    }
    if (decision.type == "wireguard") {
      // 正常已在 TUN 入口被 WgHub 分走；到这里说明 wg 未启用或判定刚变化，丢弃不直连泄漏。
      return true;
    }
    if (!decision.allow) {
      PCLI_LOG_DEBUG << "udp " << net::Dotted4(key.src) << ":" << key.sport << " -> "
                     << (decision.domain.empty() ? net::Dotted4(key.dst) : decision.domain)
                     << ":" << key.dport << " reject " << decision.outbound;
      return true;
    }
#if defined(_WIN32)
    if (!decision.type.empty() && decision.type != "direct" &&
        decision.outbound != "direct") {
      PCLI_LOG_WARN << "udp rejected unsupported outbound type " << decision.type;
      return true;
    }
#endif
    return DirectSend(key, payload, payload_len, decision.domain);
  }

  return DirectSend(key, payload, payload_len, std::string());
}

void UdpDirect::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (pfds == 0) {
    return;
  }
  for (std::map<UdpNatKey, Flow>::const_iterator it = flows_.begin(); it != flows_.end();
       ++it) {
    if (it->second.fd == net::kInvalidSocket || it->second.dead) {
      continue;
    }
    net::PollFd p;
    p.fd = it->second.fd;
    p.events = POLLIN;
    p.revents = 0;
    pfds->push_back(p);
  }
  if (wire_ == 0 && tunnel_ != 0) {
    tunnel_->AppendPoll(pfds);
  }
#if defined(PCLI_HAS_SS2022)
  if (ss_ != 0) {
    ss_->AppendPoll(pfds);
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (socks_ != 0) {
    socks_->AppendPoll(pfds);
  }
#endif
}

void UdpDirect::Dispatch(tun::Device* device, const std::vector<net::PollFd>& pfds) {
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if ((pfds[i].revents & (POLLIN | POLLERR | POLLHUP)) == 0) {
      continue;
    }
    Flow* flow = FindFd(pfds[i].fd);
    if (flow == 0 || flow->fd == net::kInvalidSocket || flow->dead) {
      continue;
    }
    unsigned char data[2048];
    // 必须排空到 EAGAIN：UDP 残留 POLLIN 会让栈 poll 短唤醒空转。
    for (;;) {
      sockaddr_in6 from6;
      std::memset(&from6, 0, sizeof(from6));
      sockaddr_in& from = *reinterpret_cast<sockaddr_in*>(&from6);
      net::SockLen from_len = sizeof(from6);
#if defined(_WIN32)
      const int n = ::recvfrom(flow->fd, reinterpret_cast<char*>(data), sizeof(data), 0,
                               reinterpret_cast<sockaddr*>(&from6), &from_len);
#else
      const int n = static_cast<int>(::recvfrom(flow->fd, data, sizeof(data), 0,
                                   reinterpret_cast<sockaddr*>(&from6), &from_len));
#endif
      if (n < 0) {
        const int error = net::LastSocketError();
        if (net::SocketInterrupted(error)) {
          continue;
        }
        if (net::SocketWouldBlock(error)) {
          break;
        }
        flow->dead = true;
        break;
      }
      UdpPeer peer;
      if (n > 0 && from6.sin6_family == AF_INET6 && flow->linked) {
        // v6 直连流：回包按栈里的 v4 槽位地址写回（V6Edge 出 TUN 时再翻回 v6）。
        peer.addr = flow->key.dst;
        peer.port = ntohs(from6.sin6_port);
      } else
      if (n == 0 || from.sin_family != AF_INET) {
        continue;
      } else {
        peer.addr = from.sin_addr.s_addr;
        peer.port = ntohs(from.sin_port);
      }
      if (flow->real_be != 0 && peer.addr == flow->real_be &&
          peer.port == flow->key.dport) {
        peer.addr = flow->key.dst;
      }
      if (flow->dns_hijack) {
        peer.addr = flow->key.dst;
        peer.port = flow->key.dport;
      }
      if (!flow->seen.Allow(flow->filt, peer)) {
        continue;
      }
#if !defined(_WIN32)
      if (peer.port == 53 && route_ != 0) {
        route::LearnResponse(data, static_cast<std::size_t>(n), route_);
      }
#endif
      UdpPath path;
      path.lan = flow->key.src;
      path.lan_port = flow->key.sport;
      path.peer = peer.addr;
      path.peer_port = peer.port;
      path.data = data;
      path.n = static_cast<std::size_t>(n);
      if (!WriteUdp4(device, path)) {
        PCLI_LOG_WARN << "udp reply drop " << n;
        continue;
      }
      bytes_down_ += static_cast<std::uint64_t>(n);
      flow->last_ms = NowMs();
    }
  }
  DropDead();
  if (wire_ == 0 && tunnel_ != 0) {
    tunnel_->Dispatch(device, pfds);
  }
#if defined(PCLI_HAS_SS2022)
  if (ss_ != 0) {
    ss_->Dispatch(device, pfds);
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (socks_ != 0) {
    socks_->Dispatch(device, pfds);
  }
#endif
}

void UdpDirect::DropAll() {
#if !defined(_WIN32)
  DnsInbound* dns = DnsInbound::Current();
#endif
  for (std::map<UdpNatKey, PendingDirect>::iterator it = pending_.begin(); it != pending_.end();
       ++it) {
    if (it->second.dns_job > 0) {
#if defined(_WIN32)
      windows::CancelRealA(it->second.dns_job);
#else
      if (dns != 0) dns->CancelReal(it->second.dns_job);
#endif
    }
  }
  pending_.clear();
  for (std::map<UdpNatKey, Flow>::iterator it = flows_.begin(); it != flows_.end(); ++it) {
    it->second.dead = true;
  }
  DropDead();
  // 只从出口变化进来。直连和不能迁移的 UDP 拆掉；hy2/tuic 留给 Pool::Migrate。
  if (wire_ == 0 && tunnel_ != 0) {
    tunnel_->DropNonQuic();
  }
#if defined(PCLI_HAS_SS2022)
  if (ss_ != 0) {
    ss_->DropAll();
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (socks_ != 0) {
    socks_->DropAll();
  }
#endif
}

void UdpDirect::Reap() {
  DriveResolves();
  TrackUdpReap(idle_ms_);
  const std::int64_t now = NowMs();
  for (std::map<UdpNatKey, Flow>::iterator it = flows_.begin(); it != flows_.end(); ++it) {
    if (now - it->second.last_ms > idle_ms_) {
      it->second.dead = true;
    }
  }
  DropDead();
  if (wire_ == 0 && tunnel_ != 0) {
    tunnel_->Reap();
  }
#if defined(PCLI_HAS_SS2022)
  if (ss_ != 0) {
    ss_->Reap();
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (socks_ != 0) {
    socks_->Reap();
  }
#endif
}

void UdpDirect::FillBytes(std::uint64_t* up, std::uint64_t* down) const {
  if (up != 0) {
    *up = bytes_up_;
  }
  if (down != 0) {
    *down = bytes_down_;
    // 含隧道（hy2/tuic/…）回包。
    *down += UdpTunnelBytesDown();
  }
}

int UdpDirect::FlowCount() const {
  return static_cast<int>(flows_.size());
}

#if defined(PCLI_HAS_HYSTERIA2)
int UdpDirect::Hy2WaitMs() const {
  return tunnel_ == 0 ? -1 : tunnel_->Hy2WaitMs();
}
#endif
#if defined(PCLI_HAS_TUIC)
int UdpDirect::TuicWaitMs() const {
  return tunnel_ == 0 ? -1 : tunnel_->TuicWaitMs();
}
#endif

}  // namespace stack
}  // namespace pcli
