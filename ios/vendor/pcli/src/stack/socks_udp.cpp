#include "pcli/stack/socks_udp.hpp"

#include "pcli/log.hpp"
#include "pcli/net/packet.hpp"
#include "pcli/protocol/socks5.hpp"
#include "pcli/stack/udp_nat.hpp"

#if defined(_WIN32)
#include <chrono>
#else
#include <sys/time.h>
#endif

#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <map>
#include <new>
#include <string>
#include <vector>

namespace pcli {
namespace stack {
namespace {

const int kMaxQueue = 8;


struct Key {
  UdpNatKey nat;
  std::string via;
  std::string fake_host;
  bool operator<(const Key& o) const {
    if (nat < o.nat) {
      return true;
    }
    if (o.nat < nat) {
      return false;
    }
    if (via != o.via) return via < o.via;
    return fake_host < o.fake_host;
  }
};

struct Flow {
  Key key;
  net::Socket tcp;
  net::Socket udp;
  int phase;
  bool auth;
  bool dead;
  bool logged;
  UdpNatMode filt;
  std::uint32_t server_be;
  std::uint16_t server_port;
  std::uint32_t show_dst;
  std::uint16_t show_port;
  std::int64_t last_ms;
  std::string user;
  std::string pass;
  std::string show_host;
  std::vector<std::uint8_t> inbound;
  std::vector<std::uint8_t> tx;
  std::vector<UdpGram> queued;
  UdpSeen seen;
  const route::Table* table;
  Flow()
      : tcp(net::kInvalidSocket),
        udp(net::kInvalidSocket),
        phase(0),
        auth(false),
        dead(false),
        logged(false),
        filt(kUdpNatAddrPort),
        server_be(0),
        server_port(0),
        show_dst(0),
        show_port(0),
        last_ms(0),
        table(0) {}
};

void LogGram(const UdpGram& gram, const std::string& event) {
  PCLI_LOG_DEBUG << "udp " << net::Dotted4(gram.src) << ":" << gram.sport << " -> "
                        << (gram.domain.empty() ? net::Dotted4(gram.dst) : gram.domain) << ":" << gram.dport
                        << (event.empty() ? "" : " " + event);
}

void LogShow(const Flow& flow, const std::string& event) {
  PCLI_LOG_DEBUG << "udp " << net::Dotted4(flow.key.nat.src) << ":" << flow.key.nat.sport << " -> "
                        << (flow.show_host.empty() ? net::Dotted4(flow.show_dst) : flow.show_host) << ":"
                        << flow.show_port
                        << (event.empty() ? "" : " " + event);
}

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

void Wipe(std::string* text) {
  if (text == 0) {
    return;
  }
  for (std::size_t i = 0; i < text->size(); ++i) {
    (*text)[i] = '\0';
  }
  text->clear();
}

#if !defined(_WIN32)
void BindDev(int fd, const std::string& egress) {
  if (fd < 0 || egress.empty()) {
    return;
  }
  net::BindSocketEgress(fd, egress);
}
#endif

net::Socket DialTcp(std::uint32_t be, std::uint16_t port, const std::string& egress) {
#if defined(_WIN32)
  return net::ConnectIpv4(be, port, egress);
#else
  const net::Socket fd = net::CreateSocket(AF_INET, SOCK_STREAM);
  if (fd == net::kInvalidSocket) {
    return net::kInvalidSocket;
  }
  BindDev(fd, (ntohl(be) >> 24) == 127 ? std::string() : egress);
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = be;
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 &&
      !net::SocketConnectPending(net::LastSocketError())) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  return fd;
#endif
}

bool SendSome(net::Socket fd, std::vector<std::uint8_t>* tx) {
  while (tx != 0 && !tx->empty()) {
    const int n = net::Send(fd, &(*tx)[0], tx->size());
    if (n > 0) {
      tx->erase(tx->begin(), tx->begin() + n);
      continue;
    }
    if (n < 0 && net::SocketWouldBlock(net::LastSocketError())) {
      return true;
    }
    return false;
  }
  return true;
}

bool SendUdp(Flow* flow, const UdpGram& gram) {
  protocol::SocksAddr addr;
  addr.be_addr = gram.dst;
  addr.port = gram.dport;
  addr.domain = gram.domain;
  protocol::SocksPkt pkt;
  pkt.data = gram.payload.empty() ? 0 : &gram.payload[0];
  pkt.n = gram.payload.size();
  std::vector<std::uint8_t> out;
  if (!protocol::SocksSealUdp(addr, pkt, &out) || out.empty()) {
    return false;
  }
  if (!SendSome(flow->udp, &out)) {
    return false;
  }
  if (!out.empty()) {
    return false;
  }
  UdpPeer peer;
  peer.addr = gram.dst;
  peer.port = gram.dport;
  peer.domain = gram.domain;
  const bool fresh = flow->seen.Note(peer);
  if (!flow->logged || fresh) {
    LogGram(gram, "via socks5");
    flow->logged = true;
  }
  flow->last_ms = NowMs();
  return true;
}

void Enqueue(Flow* flow, const UdpGram& gram) {
  if (static_cast<int>(flow->queued.size()) >= kMaxQueue) {
    flow->queued.erase(flow->queued.begin());
  }
  flow->queued.push_back(gram);
  flow->last_ms = NowMs();
}

bool OpenUdp(Flow* flow, std::uint32_t be, std::uint16_t port, const std::string& egress) {
  if (be == 0) {
    be = flow->server_be;
  }
  if (be == 0 || port == 0) {
    return false;
  }
#if defined(_WIN32)
  if ((ntohl(be) & 0xfffe0000u) == 0xc6120000u ||
      (flow->table != 0 && flow->table->IsFakeIp(be))) return false;
#endif
  const net::Socket fd = net::CreateSocket(AF_INET, SOCK_DGRAM);
  if (fd == net::kInvalidSocket) {
    return false;
  }
#if defined(_WIN32)
  if ((ntohl(be) >> 24) != 127 && !net::BindSocketEgress(fd, egress)) {
    net::CloseSocket(fd);
    return false;
  }
#else
  BindDev(fd, (ntohl(be) >> 24) == 127 ? std::string() : egress);
#endif
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = be;
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 &&
      !net::SocketConnectPending(net::LastSocketError())) {
    net::CloseSocket(fd);
    return false;
  }
  flow->udp = fd;
  flow->phase = 4;
  for (std::size_t i = 0; i < flow->queued.size(); ++i) {
    if (!SendUdp(flow, flow->queued[i])) {
      return false;
    }
  }
  flow->queued.clear();
  LogShow(*flow, "socks5 ok");
  return true;
}

bool OnControl(Flow* flow, const std::string& egress) {
  const std::uint8_t* raw = flow->inbound.empty() ? 0 : &flow->inbound[0];
  const std::size_t n = flow->inbound.size();
  if (flow->phase == 1) {
    std::uint8_t method = 0;
    const int rc = protocol::SocksMethod(raw, n, &method);
    if (rc == 0) {
      return true;
    }
    if (rc < 0) {
      return false;
    }
    flow->inbound.erase(flow->inbound.begin(), flow->inbound.begin() + 2);
    protocol::SocksCfg cfg;
    cfg.user = flow->user;
    cfg.pass = flow->pass;
    if (flow->auth) {
      if (method != 0x02 || !protocol::SocksAuth(cfg, &flow->tx)) {
        return false;
      }
      Wipe(&flow->pass);
      flow->phase = 2;
      return true;
    }
    if (method != 0x00 || !protocol::SocksAssociate(&flow->tx)) {
      return false;
    }
    flow->phase = 3;
    return true;
  }
  if (flow->phase == 2) {
    const int rc = protocol::SocksAuthOk(raw, n);
    if (rc == 0) {
      return true;
    }
    if (rc < 0 || !protocol::SocksAssociate(&flow->tx)) {
      return false;
    }
    flow->inbound.erase(flow->inbound.begin(), flow->inbound.begin() + 2);
    flow->phase = 3;
    return true;
  }
  if (flow->phase == 3) {
    protocol::SocksBind bind;
    const int rc = protocol::SocksReply(raw, n, &bind);
    if (rc == 0) {
      return true;
    }
    if (rc < 0) {
      return false;
    }
    flow->inbound.erase(flow->inbound.begin(),
                        flow->inbound.begin() + static_cast<std::ptrdiff_t>(bind.used));
    return OpenUdp(flow, bind.be, bind.port, egress);
  }
  return true;
}

bool ReadTcp(Flow* flow, const std::string& egress) {
  unsigned char buf[512];
  const int n = net::Recv(flow->tcp, buf, sizeof(buf));
  if (n < 0) {
    return net::SocketWouldBlock(net::LastSocketError());
  }
  if (n == 0) {
    return false;
  }
  flow->inbound.insert(flow->inbound.end(), buf, buf + n);
  while (!flow->inbound.empty() && flow->tx.empty() && flow->phase > 0 && flow->phase < 4) {
    const std::size_t before = flow->inbound.size();
    const int phase = flow->phase;
    if (!OnControl(flow, egress)) {
      return false;
    }
    if (flow->inbound.size() == before && flow->phase == phase) {
      break;
    }
  }
  return true;
}

Key MakeKey(UdpNatMode mode, const UdpGram& gram, const std::string& via) {
  UdpTuple tup;
  tup.src = gram.src;
  tup.dst = gram.dst;
  tup.sport = gram.sport;
  tup.dport = gram.dport;
  Key key;
  key.nat = UdpNatKeyOf(mode, tup);
  key.via = via;
  return key;
}

}  // namespace

struct SocksUdpRelay::Impl {
  std::string egress;
  route::Table* route;
  int max_flows;
  int idle_ms;
  std::map<Key, Flow> flows;
  Impl() : route(0), max_flows(512), idle_ms(15000) {}
};

SocksUdpRelay::SocksUdpRelay() : impl_(new (std::nothrow) Impl) {}

SocksUdpRelay::~SocksUdpRelay() {
  if (impl_ == 0) {
    return;
  }
  for (std::map<Key, Flow>::iterator it = impl_->flows.begin(); it != impl_->flows.end();
       ++it) {
    if (it->second.tcp != net::kInvalidSocket) {
      net::CloseSocket(it->second.tcp);
    }
    if (it->second.udp != net::kInvalidSocket) {
      net::CloseSocket(it->second.udp);
    }
  }
  delete impl_;
  impl_ = 0;
}

void SocksUdpRelay::SetMaxFlows(int n) {
  if (impl_ != 0 && n > 0) {
    impl_->max_flows = n;
  }
}

void SocksUdpRelay::SetIdleMs(int ms) {
  if (impl_ != 0 && ms > 0) {
    impl_->idle_ms = ms;
  }
}

void SocksUdpRelay::SetEgress(const std::string& egress) {
  if (impl_ != 0) {
    impl_->egress = egress;
  }
}

void SocksUdpRelay::SetRoute(route::Table* table) {
  if (impl_ != 0) {
    impl_->route = table;
  }
}

bool SocksUdpRelay::Handle(const UdpGram& gram, const route::Decision& decision) {
  if (impl_ == 0 || decision.type != "socks5" || impl_->route == 0) {
    return false;
  }
#if defined(_WIN32)
  const bool fake = (ntohl(gram.dst) & 0xfffe0000u) == 0xc6120000u ||
                    impl_->route->IsFakeIp(gram.dst);
  Key key = MakeKey(fake ? kUdpNatAddrPort : UdpMapMode(impl_->route),
                    gram, decision.outbound);
  if (fake) key.fake_host = gram.domain;
#else
  const Key key = MakeKey(UdpMapMode(impl_->route), gram, decision.outbound);
#endif
  std::map<Key, Flow>::iterator it = impl_->flows.find(key);
  if (it == impl_->flows.end()) {
    if (static_cast<int>(impl_->flows.size()) >= impl_->max_flows) {
      LogGram(gram, "socks5 full");
      return true;
    }
    route::Proxy proxy;
    if (!impl_->route->FindProxy(decision.outbound, &proxy)) {
      LogGram(gram, "socks5 dial failed");
      return true;
    }
#if defined(_WIN32)
    if ((ntohl(proxy.server_be) & 0xfffe0000u) == 0xc6120000u ||
        impl_->route->IsFakeIp(proxy.server_be)) {
      Wipe(&proxy.password);
      return true;
    }
#endif
    if ((ntohl(proxy.server_be) >> 24) == 127 &&
        !impl_->route->DetourChain(decision.outbound).empty()) {
      // UDP ASSOCIATE 回的中继地址是对端真实地址，绕不过本机中转口，不放行（防泄漏）。
      LogGram(gram, "socks5 udp over detour chain not supported");
      return true;
    }
    Flow flow;
    flow.key = key;
#if defined(_WIN32)
    flow.table = impl_->route;
#endif
    flow.filt = UdpFiltMode(impl_->route);
    flow.show_dst = gram.dst;
    flow.show_port = gram.dport;
    flow.show_host = gram.domain;
    flow.server_be = proxy.server_be;
    flow.server_port = proxy.port;
    flow.user = proxy.username;
    flow.pass = proxy.password;
    flow.auth = !proxy.username.empty();
    flow.last_ms = NowMs();
    flow.tcp = DialTcp(proxy.server_be, proxy.port, impl_->egress);
    Wipe(&proxy.password);
    if (flow.tcp == net::kInvalidSocket) {
      Wipe(&flow.pass);
      LogGram(gram, "socks5 dial failed");
      return true;
    }
    Enqueue(&flow, gram);
    impl_->flows[key] = flow;
    return true;
  }
  if (it->second.phase == 4) {
    if (!SendUdp(&it->second, gram)) {
      it->second.dead = true;
    }
    return true;
  }
  Enqueue(&it->second, gram);
  return true;
}

void SocksUdpRelay::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (pfds == 0 || impl_ == 0) {
    return;
  }
  for (std::map<Key, Flow>::const_iterator it = impl_->flows.begin(); it != impl_->flows.end();
       ++it) {
    const Flow& flow = it->second;
    if (flow.dead) {
      continue;
    }
    if (flow.tcp != net::kInvalidSocket) {
      net::PollFd p;
      p.fd = flow.tcp;
      short ev = 0;
      if (flow.phase == 0 || !flow.tx.empty()) {
        ev = static_cast<short>(ev | POLLOUT);
      }
      if (flow.phase >= 1 && flow.phase < 4 && flow.tx.empty()) {
        ev = static_cast<short>(ev | POLLIN);
      }
      p.events = ev;
      p.revents = 0;
      if (ev != 0) {
        pfds->push_back(p);
      }
    }
    if (flow.udp != net::kInvalidSocket && flow.phase == 4) {
      net::PollFd p;
      p.fd = flow.udp;
      p.events = POLLIN;
      p.revents = 0;
      pfds->push_back(p);
    }
  }
}

void SocksUdpRelay::Dispatch(tun::Device* device, const std::vector<net::PollFd>& pfds) {
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    Flow* flow = 0;
    bool tcp = false;
    for (std::map<Key, Flow>::iterator it = impl_->flows.begin(); it != impl_->flows.end();
         ++it) {
      if (it->second.tcp == pfds[i].fd) {
        flow = &it->second;
        tcp = true;
        break;
      }
      if (it->second.udp == pfds[i].fd) {
        flow = &it->second;
        break;
      }
    }
    if (flow == 0 || flow->dead) {
      continue;
    }
    if (tcp && flow->phase == 0 && (pfds[i].revents & POLLOUT) != 0) {
      int err = 0;
      net::SockLen len = sizeof(err);
      if (net::GetSocketOption(flow->tcp, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
        flow->dead = true;
        continue;
      }
      protocol::SocksCfg cfg;
      cfg.user = flow->user;
      cfg.pass = flow->pass;
      if (!protocol::SocksGreeting(cfg, &flow->tx)) {
        flow->dead = true;
        continue;
      }
      flow->phase = 1;
    }
    if (tcp && !flow->tx.empty() && (pfds[i].revents & POLLOUT) != 0) {
      if (!SendSome(flow->tcp, &flow->tx)) {
        flow->dead = true;
        continue;
      }
    }
    if (tcp && flow->tx.empty() && (pfds[i].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
      if (!ReadTcp(flow, impl_->egress)) {
        flow->dead = true;
      }
    }
    if (!tcp && (pfds[i].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
      unsigned char data[2048];
      for (;;) {
        const int n = net::Recv(flow->udp, data, sizeof(data));
        if (n < 0) {
          const int error = net::LastSocketError();
          if (net::SocketInterrupted(error)) {
            continue;
          }
          if (!net::SocketWouldBlock(error)) {
            flow->dead = true;
          }
          break;
        }
        protocol::SocksUdpMsg msg;
        if (protocol::SocksReadUdp(data, static_cast<std::size_t>(n), &msg) < 0) {
          static std::atomic<std::int64_t> drop_log_ms(0);
          if (pcli::log::AllowRate(&drop_log_ms, NowMs(), 1000)) {
            PCLI_LOG_WARN << "socks5 udp drop";
          }
          continue;
        }
        UdpPeer reply;
        reply.addr = msg.from.be_addr;
        reply.port = msg.from.port;
        reply.domain = msg.from.domain;
#if defined(_WIN32)
        if (((ntohl(flow->show_dst) & 0xfffe0000u) == 0xc6120000u ||
             (impl_->route != 0 && impl_->route->IsFakeIp(flow->show_dst))) &&
            reply.port == flow->show_port) {
          reply.addr = flow->show_dst;
          reply.domain = flow->show_host;
        }
#endif
        if (!flow->seen.Allow(flow->filt, reply)) {
          continue;
        }
        std::uint32_t ip = reply.addr;
        if (ip == 0) {
          ip = flow->seen.IpFor(reply);
        }
        if (ip == 0 || reply.port == 0 || msg.payload.empty()) {
          continue;
        }
#if !defined(_WIN32)
        if (reply.port == 53 && impl_->route != 0) {
          route::LearnResponse(&msg.payload[0], msg.payload.size(), impl_->route);
        }
#endif
        UdpPath path;
        path.lan = flow->key.nat.src;
        path.lan_port = flow->key.nat.sport;
        path.peer = ip;
        path.peer_port = reply.port;
        path.data = &msg.payload[0];
        path.n = msg.payload.size();
        WriteUdp4(device, path);
        flow->last_ms = NowMs();
      }
    }
  }
}

void SocksUdpRelay::DropAll() {
  if (impl_ == 0) {
    return;
  }
  for (std::map<Key, Flow>::iterator it = impl_->flows.begin(); it != impl_->flows.end();
       ++it) {
    Wipe(&it->second.pass);
    if (it->second.tcp != net::kInvalidSocket) {
      net::CloseSocket(it->second.tcp);
    }
    if (it->second.udp != net::kInvalidSocket) {
      net::CloseSocket(it->second.udp);
    }
  }
  impl_->flows.clear();
}

void SocksUdpRelay::Reap() {
  if (impl_ == 0) {
    return;
  }
  const std::int64_t now = NowMs();
  std::vector<Key> drop;
  for (std::map<Key, Flow>::iterator it = impl_->flows.begin(); it != impl_->flows.end();
       ++it) {
    if (it->second.dead || now - it->second.last_ms > impl_->idle_ms) {
      drop.push_back(it->first);
    }
  }
  for (std::size_t i = 0; i < drop.size(); ++i) {
    std::map<Key, Flow>::iterator it = impl_->flows.find(drop[i]);
    if (it == impl_->flows.end()) {
      continue;
    }
    Wipe(&it->second.pass);
    if (it->second.tcp != net::kInvalidSocket) {
      net::CloseSocket(it->second.tcp);
    }
    if (it->second.udp != net::kInvalidSocket) {
      net::CloseSocket(it->second.udp);
    }
    impl_->flows.erase(it);
  }
}

}  // namespace stack
}  // namespace pcli
