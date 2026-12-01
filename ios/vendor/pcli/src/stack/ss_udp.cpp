#include "pcli/stack/ss_udp.hpp"

#include "pcli/log.hpp"
#include "pcli/net/packet.hpp"
#include "pcli/protocol/ss2022.hpp"
#include "pcli/stack/udp_nat.hpp"
#include "pcli/net/socket.hpp"
#if defined(_WIN32)
#include <chrono>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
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

struct Key {
  UdpNatKey nat;
  std::string via;
  bool operator<(const Key& o) const {
    if (nat < o.nat) {
      return true;
    }
    if (o.nat < nat) {
      return false;
    }
    return via < o.via;
  }
};

struct Flow {
  Key key;
  net::Socket fd;
  protocol::SsUdp* box;
  UdpNatMode filt;
  std::int64_t last_ms;
  bool dead;
  bool logged;
  UdpSeen seen;
  Flow() : fd(net::kInvalidSocket), box(0), filt(kUdpNatAddrPort), last_ms(0), dead(false), logged(false) {}
};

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

void LogGram(const UdpGram& gram, const std::string& event) {
  PCLI_LOG_DEBUG << "udp " << net::Dotted4(gram.src) << ":" << gram.sport << " -> "
                        << (gram.domain.empty() ? net::Dotted4(gram.dst) : gram.domain) << ":" << gram.dport
                        << (event.empty() ? "" : " " + event);
}

#if !defined(_WIN32)
void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}
#endif

void Wipe(std::string* text) {
  if (text == 0) {
    return;
  }
  for (std::size_t i = 0; i < text->size(); ++i) {
    (*text)[i] = '\0';
  }
  text->clear();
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

net::Socket DialProxy(const route::Proxy& proxy, const std::string& egress) {
  const net::Socket fd = net::CreateSocket(AF_INET, SOCK_DGRAM, 0);
  if (fd == net::kInvalidSocket) {
    return net::kInvalidSocket;
  }
  if (!egress.empty() && (ntohl(proxy.server_be) >> 24) != 127) {
    net::BindSocketEgress(fd, egress);
  }
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(proxy.port);
  addr.sin_addr.s_addr = proxy.server_be;
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 &&
      !net::SocketConnectPending(net::LastSocketError())) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  return fd;
}

bool SendAll(net::Socket fd, const std::uint8_t* data, std::size_t length) {
  std::size_t off = 0;
  for (int attempt = 0; attempt < 8 && off < length; ++attempt) {
    const int n = net::Send(fd, data + off, length - off);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    const int err = net::LastSocketError();
    if (n < 0 && (net::SocketWouldBlock(err) || net::SocketInterrupted(err))) {
      net::PollFd waitp;
      waitp.fd = fd;
      waitp.events = POLLOUT;
      waitp.revents = 0;
      net::Poll(&waitp, 1, 20);
      continue;
    }
    return false;
  }
  return off == length;
}


bool PushGram(Flow* flow, const UdpGram& gram) {
  protocol::SsAddr addr;
  addr.be_addr = gram.dst;
  addr.port = gram.dport;
  addr.domain = gram.domain;
  std::vector<std::uint8_t> out;
  const std::uint8_t* raw = gram.payload.empty() ? 0 : &gram.payload[0];
  if (flow->box == 0 || !flow->box->Seal(addr, raw, gram.payload.size(), &out)) {
    return false;
  }
  if (!SendAll(flow->fd, &out[0], out.size())) {
    return false;
  }
  UdpPeer peer;
  peer.addr = gram.dst;
  peer.port = gram.dport;
  peer.domain = gram.domain;
  const bool fresh = flow->seen.Note(peer);
  if (!flow->logged || fresh) {
    LogGram(gram, "via ss2022");
    flow->logged = true;
  }
  flow->last_ms = NowMs();
  return true;
}

}  // namespace

struct SsUdpRelay::Impl {
  std::string egress;
  route::Table* route;
  int max_flows;
  int idle_ms;
  std::map<Key, Flow> flows;
  Impl() : route(0), max_flows(512), idle_ms(15000) {}
};

SsUdpRelay::SsUdpRelay() : impl_(new (std::nothrow) Impl) {}

SsUdpRelay::~SsUdpRelay() {
  if (impl_ == 0) {
    return;
  }
  for (std::map<Key, Flow>::iterator it = impl_->flows.begin(); it != impl_->flows.end();
       ++it) {
    delete it->second.box;
    if (it->second.fd >= 0) {
      net::CloseSocket(it->second.fd);
    }
  }
  delete impl_;
  impl_ = 0;
}

void SsUdpRelay::SetMaxFlows(int n) {
  if (impl_ != 0 && n > 0) {
    impl_->max_flows = n;
  }
}

void SsUdpRelay::SetIdleMs(int ms) {
  if (impl_ != 0 && ms > 0) {
    impl_->idle_ms = ms;
  }
}

void SsUdpRelay::SetEgress(const std::string& egress) {
  if (impl_ != 0) {
    impl_->egress = egress;
  }
}

void SsUdpRelay::SetRoute(route::Table* table) {
  if (impl_ != 0) {
    impl_->route = table;
  }
}

bool SsUdpRelay::Handle(const UdpGram& gram, const route::Decision& decision) {
  if (impl_ == 0 || decision.type != "ss2022" || impl_->route == 0) {
    return false;
  }
  const Key key = MakeKey(UdpMapMode(impl_->route), gram, decision.outbound);
  std::map<Key, Flow>::iterator it = impl_->flows.find(key);
  if (it == impl_->flows.end()) {
    if (static_cast<int>(impl_->flows.size()) >= impl_->max_flows) {
      LogGram(gram, "ss2022 full");
      return true;
    }
    route::Proxy proxy;
    if (!impl_->route->FindProxy(decision.outbound, &proxy)) {
      LogGram(gram, "ss2022 dial failed");
      return true;
    }
#if defined(_WIN32)
    if ((ntohl(proxy.server_be) & 0xfffe0000u) == 0xc6120000u ||
        impl_->route->IsFakeIp(proxy.server_be)) {
      Wipe(&proxy.password);
      PCLI_LOG_WARN << "udp ss2022 rejected fake-ip proxy endpoint";
      return true;
    }
#endif
    Flow flow;
    flow.key = key;
    flow.filt = UdpFiltMode(impl_->route);
    flow.fd = DialProxy(proxy, impl_->egress);
    flow.box = new (std::nothrow) protocol::SsUdp();
    flow.last_ms = NowMs();
    const bool opened = flow.fd != net::kInvalidSocket && flow.box != 0 && flow.box->Init(proxy.method, proxy.password);
    Wipe(&proxy.password);
    if (!opened) {
      delete flow.box;
      if (flow.fd != net::kInvalidSocket) {
        net::CloseSocket(flow.fd);
      }
      LogGram(gram, "ss2022 dial failed");
      return true;
    }
    impl_->flows[key] = flow;
    it = impl_->flows.find(key);
  }
  if (!PushGram(&it->second, gram)) {
    it->second.dead = true;
  }
  return true;
}

void SsUdpRelay::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (pfds == 0 || impl_ == 0) {
    return;
  }
  for (std::map<Key, Flow>::const_iterator it = impl_->flows.begin(); it != impl_->flows.end();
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
}

void SsUdpRelay::Dispatch(tun::Device* device, const std::vector<net::PollFd>& pfds) {
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if ((pfds[i].revents & (POLLIN | POLLERR | POLLHUP)) == 0) {
      continue;
    }
    Flow* flow = 0;
    for (std::map<Key, Flow>::iterator it = impl_->flows.begin(); it != impl_->flows.end();
         ++it) {
      if (it->second.fd == pfds[i].fd) {
        flow = &it->second;
        break;
      }
    }
    if (flow == 0 || flow->dead || flow->box == 0) {
      continue;
    }
    unsigned char data[2048];
    for (;;) {
      const int n = net::Recv(flow->fd, data, sizeof(data));
      if (n < 0) {
        const int err = net::LastSocketError();
        if (net::SocketInterrupted(err)) {
          continue;
        }
        if (!net::SocketWouldBlock(err)) {
          flow->dead = true;
        }
        break;
      }
      if (n == 0) {
        continue;
      }
      std::vector<std::uint8_t> payload;
      if (flow->box->Open(data, static_cast<std::size_t>(n), &payload) < 0) {
        static std::atomic<std::int64_t> drop_log_ms(0);
        if (pcli::log::AllowRate(&drop_log_ms, NowMs(), 1000)) {
          PCLI_LOG_WARN << "ss2022 udp drop";
        }
        continue;
      }
      const protocol::SsAddr from = flow->box->Peer();
      UdpPeer reply;
      reply.addr = from.be_addr;
      reply.port = from.port;
      reply.domain = from.domain;
      if (!flow->seen.Allow(flow->filt, reply)) {
        continue;
      }
      std::uint32_t ip = reply.addr;
      if (ip == 0) {
        ip = flow->seen.IpFor(reply);
      }
      if (ip == 0 || reply.port == 0 || payload.empty()) {
        continue;
      }
      if (reply.port == 53 && impl_->route != 0) {
        route::LearnResponse(&payload[0], payload.size(), impl_->route);
      }
      UdpPath path;
      path.lan = flow->key.nat.src;
      path.lan_port = flow->key.nat.sport;
      path.peer = ip;
      path.peer_port = reply.port;
      path.data = &payload[0];
      path.n = payload.size();
      WriteUdp4(device, path);
      flow->last_ms = NowMs();
    }
  }
}

void SsUdpRelay::DropAll() {
  if (impl_ == 0) {
    return;
  }
  for (std::map<Key, Flow>::iterator it = impl_->flows.begin(); it != impl_->flows.end();
       ++it) {
    delete it->second.box;
    if (it->second.fd != net::kInvalidSocket) {
      net::CloseSocket(it->second.fd);
    }
  }
  impl_->flows.clear();
}

void SsUdpRelay::Reap() {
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
    delete it->second.box;
    if (it->second.fd != net::kInvalidSocket) {
      net::CloseSocket(it->second.fd);
    }
    impl_->flows.erase(it);
  }
}

}  // namespace stack
}  // namespace pcli
