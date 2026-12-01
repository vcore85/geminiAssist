#include "pcli/stack/dns_inbound.hpp"
#include "pcli/log.hpp"
#include "pcli/net/packet.hpp"
#include "pcli/stack/fake_ip_direct.hpp"
#include "pcli/stack/wire.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <vector>

namespace pcli {
namespace stack {
namespace {

/// answer_ip：server 这么久没回、fallback 已经回了，就用 fallback。
const std::int64_t kCheckWaitMs = 1000;
const std::int64_t kTcpIdleMs = 10000;
const std::size_t kMaxTcpClients = 32;
const std::size_t kMaxTcpBuf = 70000;

std::int64_t NowMs() {
  timespec ts;
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

std::atomic<std::uint64_t> g_v6_blocked(0);
std::atomic<std::uint64_t> g_v6_hidden(0);
std::atomic<DnsInbound*> g_dns_in(0);

bool IsDirect(const route::Decision& d) {
  return d.type == "direct" || d.outbound == "direct";
}

void AddPoll(std::vector<pollfd>* pfds, int fd, short events) {
  pollfd p;
  std::memset(&p, 0, sizeof(p));
  p.fd = fd;
  p.events = events;
  pfds->push_back(p);
}

std::uint32_t FirstIntersect(const std::vector<std::uint32_t>& a,
                             const std::vector<std::uint32_t>& b) {
  for (std::size_t i = 0; i < a.size(); ++i) {
    for (std::size_t j = 0; j < b.size(); ++j) {
      if (a[i] == b[j]) {
        return a[i];
      }
    }
  }
  return 0;
}

}  // namespace

DnsPick::DnsPick() : unknown_dual(false), unknown_single(false) {}

DnsInbound::Query::Query()
    : tcp(-1), qtype(0), unknown_dual(false), unknown_single(false), job_main(-1), job_fb(-1),
      main_state(0), fb_done(false), done(false), started(0), real_id(0) {
  std::memset(&client, 0, sizeof(client));
}

DnsInbound::DnsInbound()
    : listen_fd_(-1), tcp_fd_(-1), wake_fd_(-1), max_pending_(512), next_tcp_(1), next_api_(1),
      next_real_(1), wire_(0) {
  wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
}

DnsInbound::~DnsInbound() {
  if (Current() == this) {
    SetCurrent(0);
  }
  CloseAll();
  if (wake_fd_ >= 0) {
    ::close(wake_fd_);
    wake_fd_ = -1;
  }
}

DnsInbound* DnsInbound::Current() { return g_dns_in.load(std::memory_order_acquire); }

void DnsInbound::SetCurrent(DnsInbound* in) { g_dns_in.store(in, std::memory_order_release); }

void DnsInbound::CloseAll() {
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  if (tcp_fd_ >= 0) {
    ::close(tcp_fd_);
    tcp_fd_ = -1;
  }
  for (std::size_t i = 0; i < tcp_.size(); ++i) {
    ::close(tcp_[i]->fd);
  }
  tcp_.clear();
  queries_.clear();
}

std::uint64_t DnsInbound::V6Blocked() { return g_v6_blocked.load(std::memory_order_relaxed); }
std::uint64_t DnsInbound::V6Hidden() { return g_v6_hidden.load(std::memory_order_relaxed); }

bool DnsInbound::TryBlockV6(route::Table* route, const std::uint8_t* msg, std::size_t length,
                            const sockaddr_in& client, int tcp, const std::string& qname) {
  if (route == 0 || (route->DnsIpv6() && !route->Ipv6Path()) || route::IsDnsCanary(qname)) {
    return false;
  }
  const unsigned qt = route::QueryType(msg, length);
  if (qt != 28 && qt != 64 && qt != 65) {
    return false;
  }
  std::vector<std::uint8_t> wire;
  if (qt == 28 && route->Ipv6Path() && route->ShouldFakeIp(qname)) {
    // IPv6 二期：代理域名的 AAAA 回 Fake-IP v6（与 A 同一个 198.18 槽位，低 32 位相同）。
    const route::Decision d = route->DecideDomain(qname);
    const std::uint32_t ip = (d.allow && d.type != "reject") ? route->AllocFakeIp(qname) : 0;
    std::uint8_t a6[16];
    if (ip != 0) {
      route->FakeIp6Of(ip, a6);
    }
    if (ip != 0 && route::WriteFakeAaaa(msg, length, a6, route->FakeIpTtl(), &wire)) {
      route->Learn(ip, qname);
      SendReply(client, tcp, &wire[0], wire.size());
      PCLI_LOG_DEBUG << "dns-in a=" << qname << " type=28 via=fake-ip6";
      return true;
    }
  }
  // 三期：直连域名有 v6 出口时 AAAA 照常问上游（回真实地址，pcli 经 AF_INET6 直连）；
  // 没有 v6 默认路由时仍回空，客户端用 IPv4 直连。
  if (qt == 28 && route->RealAaaaAllowed(qname)) {
    PCLI_LOG_DEBUG << "dns-in a=" << qname << " type=28 via=real-aaaa";
    return false;
  }
  if (!route::WriteNodata(msg, length, &wire)) {
    return false;
  }
  g_v6_blocked.fetch_add(1, std::memory_order_relaxed);
  SendReply(client, tcp, &wire[0], wire.size());
  PCLI_LOG_DEBUG << "dns-in a=" << qname << " type=" << qt << " via=ipv6-off-nodata";
  return true;
}

void DnsInbound::SetMaxPending(int n) {
  if (n > 0) {
    max_pending_ = n;
  }
}

bool DnsInbound::OpenTcp(const sockaddr_in& addr) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return false;
  }
  const int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(fd, 16) != 0) {
    ::close(fd);
    return false;
  }
  SetNonBlock(fd);
  tcp_fd_ = fd;
  return true;
}

bool DnsInbound::Open(const route::Table& table) {
  CloseAll();
  client_.Reset(table);
  if (table.DnsListenPort() <= 0) {
    return true;
  }
  in_addr host;
  if (inet_pton(AF_INET, table.DnsListenHost().c_str(), &host) != 1) {
    PCLI_LOG_ERROR << "dns-in bad listen host";
    return false;
  }
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    PCLI_LOG_ERROR << "dns-in socket failed";
    return false;
  }
  const int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr = host;
  addr.sin_port = htons(static_cast<std::uint16_t>(table.DnsListenPort()));
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    PCLI_LOG_ERROR << "dns-in bind " << table.DnsListenHost() << ":"
                                  << table.DnsListenPort() << " failed";
    ::close(fd);
    return false;
  }
  SetNonBlock(fd);
  listen_fd_ = fd;
  // TCP 绑不上不致命：UDP 照常，截断的应答由客户端自己处理。
  const bool tcp = OpenTcp(addr);
  if (!tcp) {
    PCLI_LOG_WARN << "dns-in tcp bind " << table.DnsListenHost() << ":"
                  << table.DnsListenPort() << " failed, udp only";
  }
  const std::vector<route::DnsServer>& servers = table.DnsServers();
  for (std::size_t i = 0; i < servers.size(); ++i) {
    std::string list;
    for (std::size_t a = 0; a < servers[i].addrs.size(); ++a) {
      list += (a == 0 ? "" : ",") + servers[i].addrs[a].text;
    }
    PCLI_LOG_INFO << "dns-in server " << servers[i].tag << "=" << list;
  }
  PCLI_LOG_INFO << "dns-in listen=" << table.DnsListenHost() << ":"
                << table.DnsListenPort() << (tcp ? " udp+tcp" : " udp");
  if (table.FakeIpEnabled()) {
    PCLI_LOG_INFO << "dns-in fake_ip=" << table.FakeIpRangeText()
                  << " ttl=" << table.FakeIpTtl();
  }
  return true;
}

int DnsInbound::Fd() const { return listen_fd_; }

void DnsInbound::FillPoll(std::vector<pollfd>* pfds) {
  if (pfds == 0) {
    return;
  }
  if (wake_fd_ >= 0) {
    AddPoll(pfds, wake_fd_, POLLIN);
  }
  if (listen_fd_ >= 0) {
    AddPoll(pfds, listen_fd_, POLLIN);
  }
  if (tcp_fd_ >= 0 && tcp_.size() < kMaxTcpClients) {
    AddPoll(pfds, tcp_fd_, POLLIN);
  }
  for (std::size_t i = 0; i < tcp_.size(); ++i) {
    const TcpClient* c = tcp_[i].get();
    short ev = c->eof ? 0 : POLLIN;
    if (!c->out.empty()) {
      ev = static_cast<short>(ev | POLLOUT);
    }
    AddPoll(pfds, c->fd, ev);
  }
  client_.FillPoll(pfds);
}

int DnsInbound::WaitMs() const {
  if (!api_done_.empty()) {
    return 0;
  }
  {
    std::lock_guard<std::mutex> lock(real_mu_);
    if (!real_asks_.empty() || !real_cancel_.empty() || (wire_ == 0 && !real_done_.empty())) {
      return 0;
    }
  }
  int best = client_.WaitMs();
  const std::int64_t now = NowMs();
  for (std::size_t i = 0; i < queries_.size(); ++i) {
    const Query* q = queries_[i].get();
    if (q->done) {
      continue;
    }
    const bool need_check_timer =
        q->unknown_dual || (!q->check_sets.empty() && q->job_main >= 0 && q->fb_done && q->fb.ok);
    if (!need_check_timer) {
      continue;
    }
    const std::int64_t left = std::max<std::int64_t>(0, q->started + kCheckWaitMs - now);
    if (best < 0 || left < best) {
      best = static_cast<int>(left);
    }
  }
  for (std::size_t i = 0; i < tcp_.size(); ++i) {
    const std::int64_t left = std::max<std::int64_t>(0, tcp_[i]->last + kTcpIdleMs - now);
    if (best < 0 || left < best) {
      best = static_cast<int>(left);
    }
  }
  return best;
}

DnsInbound::TcpClient* DnsInbound::FindTcp(int id) {
  for (std::size_t i = 0; i < tcp_.size(); ++i) {
    if (tcp_[i]->id == id) {
      return tcp_[i].get();
    }
  }
  return 0;
}

void DnsInbound::OnQuery(route::Table* route) {
  std::uint8_t buf[4096];
  // 排空 listen：只读一包会让 POLLIN 残留短唤醒。
  for (;;) {
    sockaddr_in client;
    socklen_t clen = sizeof(client);
    const ssize_t n = ::recvfrom(listen_fd_, buf, sizeof(buf), 0,
                                 reinterpret_cast<sockaddr*>(&client), &clen);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return;
    }
    if (n >= 12) {
      HandleQuery(route, buf, static_cast<std::size_t>(n), client, -1);
    }
  }
}

void DnsInbound::SendReply(const sockaddr_in& client, int tcp, const std::uint8_t* msg,
                           std::size_t length) {
  if (msg == 0 || length == 0) {
    return;
  }
  if (tcp <= -2) {
    ApiDns a;
    a.id = -1 - tcp;
    a.ok = true;
    a.msg.assign(msg, msg + length);
    api_done_.push_back(a);
    return;
  }
  if (tcp < 0) {
    if (listen_fd_ >= 0) {
      ::sendto(listen_fd_, msg, length, 0, reinterpret_cast<const sockaddr*>(&client),
               sizeof(client));
    }
    return;
  }
  TcpClient* c = FindTcp(tcp);
  if (c == 0) {
    return;
  }
  c->out.push_back(static_cast<std::uint8_t>(length >> 8));
  c->out.push_back(static_cast<std::uint8_t>(length & 0xff));
  c->out.insert(c->out.end(), msg, msg + length);
  FlushTcp(c);
}

bool DnsInbound::TryLocalReply(route::Table* route, const std::uint8_t* msg, std::size_t length,
                               const sockaddr_in& client, int tcp) {
  if (route == 0 || msg == 0 || length < 12) {
    return false;
  }
  std::string qname;
  if (!route::ParseQueryName(msg, length, &qname)) {
    return false;
  }
  std::vector<std::uint8_t> wire;
  if (route::IsDnsCanary(qname)) {
    if (!route::WriteNxdomain(msg, length, &wire)) {
      return false;
    }
    SendReply(client, tcp, &wire[0], wire.size());
    PCLI_LOG_DEBUG << "dns-in a=" << qname << " via=canary-nx";
    return true;
  }
  if (!route->FakeIpEnabled()) {
    return false;
  }
  const route::Decision d = route->DecideDomain(qname);
  if (!d.allow || d.type == "reject" || d.type == "missing") {
    if (!route::WriteNxdomain(msg, length, &wire)) {
      return false;
    }
    SendReply(client, tcp, &wire[0], wire.size());
    PCLI_LOG_DEBUG << "dns-in a=" << qname << " via=reject";
    return true;
  }
  if (!route->ShouldFakeIp(qname)) {
    return false;
  }
  const unsigned qt = route::QueryType(msg, length);
  if (qt != 1) {
    if (!route::WriteNodata(msg, length, &wire)) {
      return false;
    }
    SendReply(client, tcp, &wire[0], wire.size());
    PCLI_LOG_DEBUG << "dns-in a=" << qname << " via=fake-ip-nodata";
    return true;
  }
  const std::uint32_t ip = route->AllocFakeIp(qname);
  if (ip == 0 || !route::WriteFakeA(msg, length, ip, route->FakeIpTtl(), &wire)) {
    return false;
  }
  route->Learn(ip, qname);
  SendReply(client, tcp, &wire[0], wire.size());
  PCLI_LOG_DEBUG << "dns-in a=" << qname << " via=fake-ip";
  return true;
}

void DnsInbound::PickUpstream(const route::Table* route, const std::string& qname, unsigned qtype,
                           DnsPick* out) {
  out->server = "china";
  out->fallback.clear();
  out->check_sets.clear();
  out->unknown_dual = false;
  out->unknown_single = false;
  if (route != 0 && route->IsOutboundHost(qname)) {
    out->server = "china";
  } else if (route != 0 && route->HasDnsRules()) {
    const route::DnsChoice c = route->DecideDns(qname);
    out->server = c.server.empty() ? std::string("remote") : c.server;
    if (route->FakeIpEnabled() && !c.hit) {
      out->server = "remote";
    }
    if (!c.check_sets.empty()) {
      // 只对 A 查询看应答；AAAA 等直接用回退的上游（与没有这条规则时一样）。
      if (qtype == 1) {
        out->check_sets = c.check_sets;
        out->fallback = c.fallback;
      } else {
        out->server = c.fallback;
      }
    }
  } else if (route != 0) {
    const route::Decision d = route->DecideDomain(qname);
    if (d.rule_hit && !IsDirect(d)) {
      out->server = "remote";
    } else if (route->FakeIpEnabled() && !d.rule_hit) {
      out->server = "remote";
    }
  }
  if (route == 0 || !route->IsUnknownDomain(qname)) {
    return;
  }
  const int m = route->UnknownDomainMode();
  if (m == route::kUnknownProxy) {
    return;
  }
  out->check_sets.clear();
  out->fallback.clear();
  out->unknown_dual = false;
  out->unknown_single = false;
  if (m == route::kUnknownResolveChina) {
    out->server = "china";
    out->unknown_single = true;
  } else if (m == route::kUnknownResolveRemote) {
    out->server = "remote";
    out->unknown_single = true;
  } else if (m == route::kUnknownBothPreferChina) {
    out->server = "china";
    out->fallback = "remote";
    out->unknown_dual = true;
  } else if (m == route::kUnknownBothPreferRemote) {
    out->server = "remote";
    out->fallback = "china";
    out->unknown_dual = true;
  }
  if (out->unknown_dual && out->server == out->fallback) {
    out->unknown_dual = false;
    out->unknown_single = true;
    out->fallback.clear();
  }
}

void DnsInbound::HandleQuery(route::Table* route, const std::uint8_t* msg, std::size_t length,
                             const sockaddr_in& client, int tcp) {
  std::string qname;
  if (!route::ParseQueryName(msg, length, &qname)) {
    return;
  }
  if (TryBlockV6(route, msg, length, client, tcp, qname)) {
    return;
  }
  if (TryLocalReply(route, msg, length, client, tcp)) {
    return;
  }
  if (static_cast<int>(queries_.size()) >= max_pending_) {
    PCLI_LOG_WARN << "dns-in too many pending, drop q=" << qname;
    return;
  }
  std::unique_ptr<Query> q(new Query);
  q->client = client;
  q->tcp = tcp;
  q->qname = qname;
  q->started = NowMs();
  q->qtype = route::QueryType(msg, length);
  q->wire.assign(msg, msg + length);
  DnsPick pick;
  PickUpstream(route, qname, q->qtype, &pick);
  q->server = pick.server;
  q->fallback = pick.fallback;
  q->check_sets = pick.check_sets;
  q->unknown_dual = pick.unknown_dual;
  q->unknown_single = pick.unknown_single;
  q->job_main = client_.Submit(q->server, msg, length, tcp != -1);
  if (!q->check_sets.empty() || q->unknown_dual) {
    q->job_fb = client_.Submit(q->fallback, msg, length, tcp != -1);
  }
  if (q->job_main < 0 && q->job_fb < 0) {
    PCLI_LOG_WARN << "dns-in upstream send failed q=" << qname;
    if (q->unknown_single || q->unknown_dual) {
      if (tcp >= 0) {
        TcpClient* c = FindTcp(tcp);
        if (c != 0) {
          ++c->inflight;
        }
      }
      ReplyUnknownFail(route, q.get());
    }
    return;
  }
  if (q->job_main < 0) {
    q->main_state = 1;
  }
  PCLI_LOG_DEBUG << "dns-in q=" << qname << " via=" << q->server
                 << (q->check_sets.empty() ? "" : " check fallback=") << q->fallback
                 << (q->unknown_dual ? " unknown-dual" : "")
                 << (tcp >= 0 ? " tcp" : "");
  if (tcp >= 0) {
    TcpClient* c = FindTcp(tcp);
    if (c != 0) {
      ++c->inflight;
    }
  }
  queries_.push_back(std::move(q));
}

void DnsInbound::OnAccept() {
  for (;;) {
    const int fd = ::accept(tcp_fd_, 0, 0);
    if (fd < 0) {
      return;
    }
    if (tcp_.size() >= kMaxTcpClients) {
      ::close(fd);
      continue;
    }
    SetNonBlock(fd);
    std::unique_ptr<TcpClient> c(new TcpClient);
    c->id = next_tcp_++;
    c->fd = fd;
    c->last = NowMs();
    c->inflight = 0;
    c->eof = false;
    tcp_.push_back(std::move(c));
  }
}

void DnsInbound::FlushTcp(TcpClient* c) {
  while (!c->out.empty()) {
    const ssize_t n = ::send(c->fd, &c->out[0], c->out.size(), MSG_NOSIGNAL);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
      return;
    }
    if (n <= 0) {
      c->out.clear();
      c->eof = true;
      return;
    }
    c->out.erase(c->out.begin(), c->out.begin() + n);
    c->last = NowMs();
  }
}

void DnsInbound::OnTcpClient(route::Table* route, TcpClient* c, short revents) {
  if (revents & POLLOUT) {
    FlushTcp(c);
  }
  if ((revents & (POLLIN | POLLHUP | POLLERR)) == 0 || c->eof) {
    return;
  }
  std::uint8_t buf[4096];
  for (;;) {
    const ssize_t n = ::recv(c->fd, buf, sizeof(buf), 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
      break;
    }
    if (n <= 0 || c->in.size() + static_cast<std::size_t>(n) > kMaxTcpBuf) {
      c->eof = true;
      break;
    }
    c->in.insert(c->in.end(), buf, buf + n);
  }
  c->last = NowMs();
  const int id = c->id;
  sockaddr_in none;
  std::memset(&none, 0, sizeof(none));
  while (c->in.size() >= 2) {
    const std::size_t len = (static_cast<std::size_t>(c->in[0]) << 8) | c->in[1];
    if (c->in.size() < 2 + len) {
      break;
    }
    const std::vector<std::uint8_t> msg(c->in.begin() + 2,
                                        c->in.begin() + 2 + static_cast<std::ptrdiff_t>(len));
    c->in.erase(c->in.begin(), c->in.begin() + 2 + static_cast<std::ptrdiff_t>(len));
    if (msg.size() >= 12) {
      HandleQuery(route, &msg[0], msg.size(), none, id);
    }
  }
}

bool DnsInbound::AnswerInSets(route::Table* route, const DnsAnswer& a, const Query& q) const {
  std::vector<std::uint32_t> addrs;
  if (route == 0 || a.msg.empty() || !route::CollectA(&a.msg[0], a.msg.size(), 0, &addrs) ||
      addrs.empty()) {
    return false;
  }
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    bool in = false;
    for (std::size_t t = 0; t < q.check_sets.size() && !in; ++t) {
      in = route->MatchIp(q.check_sets[t], addrs[i]);
    }
    if (!in) {
      return false;
    }
  }
  return true;
}

void DnsInbound::OnAnswer(route::Table* route, DnsAnswer* a) {
  if (a == 0) {
    return;
  }
  Query* q = 0;
  for (std::size_t i = 0; i < queries_.size() && q == 0; ++i) {
    Query* cur = queries_[i].get();
    if (!cur->done && (cur->job_main == a->job || cur->job_fb == a->job)) {
      q = cur;
    }
  }
  if (q == 0) {
    return;
  }
  if (q->job_main == a->job) {
    q->job_main = -1;
    q->main = *a;
    if (q->unknown_dual) {
      if (q->fb_done || q->job_fb < 0) {
        SettleUnknown(route, q);
      }
      return;
    }
    if (q->check_sets.empty()) {
      if (a->ok) {
        Reply(route, q, &q->main, q->server);
      } else if (q->unknown_single) {
        ReplyUnknownFail(route, q);
      } else {
        Drop(q);
      }
      return;
    }
    if (a->ok && AnswerInSets(route, *a, *q)) {
      client_.Cancel(q->job_fb);
      q->job_fb = -1;
      Reply(route, q, &q->main, q->server + "(answer-in-set)");
      return;
    }
    q->main_state = 1;
  } else {
    q->job_fb = -1;
    q->fb = *a;
    q->fb_done = true;
    if (q->unknown_dual) {
      if (q->job_main < 0) {
        SettleUnknown(route, q);
      }
      return;
    }
  }
  if (q->main_state == 1 && (q->fb_done || q->job_fb < 0)) {
    Settle(route, q);
  }
}

void DnsInbound::Settle(route::Table* route, Query* q) {
  if (q->fb_done && q->fb.ok) {
    client_.Cancel(q->job_main);
    q->job_main = -1;
    Reply(route, q, &q->fb, q->fallback + "(answer-not-in-set)");
  } else if (q->main.ok) {
    Reply(route, q, &q->main, q->server + "(fallback failed)");
  } else {
    Drop(q);
  }
}

void DnsInbound::SettleUnknown(route::Table* route, Query* q) {
  if (q->done) {
    return;
  }
  const bool main_ok = q->main.ok && !q->main.msg.empty();
  const bool fb_ok = q->fb_done && q->fb.ok && !q->fb.msg.empty();
  const bool main_done = q->job_main < 0;
  const bool fb_done = q->fb_done || q->job_fb < 0;
  const bool timed = (NowMs() - q->started) >= kCheckWaitMs;
  if ((!main_done && !timed) || (!fb_done && !timed)) {
    return;
  }
  client_.Cancel(q->job_main);
  client_.Cancel(q->job_fb);
  q->job_main = -1;
  q->job_fb = -1;
  if (!main_ok && !fb_ok) {
    ReplyUnknownFail(route, q);
    return;
  }
  if (main_ok && !fb_ok) {
    Reply(route, q, &q->main, q->server + "(peer failed)");
    return;
  }
  if (!main_ok && fb_ok) {
    Reply(route, q, &q->fb, q->fallback + "(peer failed)");
    return;
  }
  std::vector<std::uint32_t> ma;
  std::vector<std::uint32_t> fa;
  route::CollectA(&q->main.msg[0], q->main.msg.size(), 0, &ma);
  route::CollectA(&q->fb.msg[0], q->fb.msg.size(), 0, &fa);
  const std::uint32_t hit = FirstIntersect(ma, fa);
  std::string via;
  if (hit != 0) {
    route::PatchARecords(&q->main.msg, hit, 60);
    via = "unknown-agree";
  } else {
    via = q->server + "(prefer)";
  }
  Reply(route, q, &q->main, via);
}

void DnsInbound::ReplyUnknownFail(route::Table* route, Query* q) {
  if (q->real_id > 0) {
    Drop(q);
    return;
  }
  if (route != 0 && route->FakeIpEnabled() && q->qtype == 1 && q->wire.size() >= 12 &&
      !route->ForceRealIp(q->qname)) {
    const route::Decision dd = route->DecideDomain(q->qname);
    if (dd.allow && dd.type != "direct" && dd.type != "reject" && dd.type != "missing") {
      const std::uint32_t ip = route->AllocFakeIp(q->qname);
      std::vector<std::uint8_t> wire;
      if (ip != 0 &&
          route::WriteFakeA(&q->wire[0], q->wire.size(), ip, route->FakeIpTtl(), &wire)) {
        route->Learn(ip, q->qname);
        q->done = true;
        if (q->tcp >= 0) {
          TcpClient* c = FindTcp(q->tcp);
          if (c != 0) {
            --c->inflight;
          }
        }
        SendReply(q->client, q->tcp, &wire[0], wire.size());
        PCLI_LOG_DEBUG << "dns-in a=" << q->qname << " via=unknown-fail-fake-ip";
        return;
      }
    }
  }
  Drop(q);
}


bool DnsInbound::RewriteFake(route::Table* route, Query* q, DnsAnswer* a) {
  if (route == 0 || q == 0 || a == 0 || !a->ok || !route->FakeIpEnabled() || a->msg.size() < 12) {
    return false;
  }
  if (route->IsOutboundHost(q->qname) || route->ForceRealIp(q->qname)) {
    return false;
  }
  const route::Decision dd = route->DecideDomain(q->qname);
  if (dd.rule_hit && IsDirect(dd)) {
    return false;
  }

  std::vector<std::uint32_t> addrs;
  if (!route::CollectA(&a->msg[0], a->msg.size(), 0, &addrs) || addrs.empty()) {
    return false;
  }
  bool proxy_ip = false;
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    if (route->IsFakeIp(addrs[i])) {
      continue;
    }
    const route::Decision d = route->Decide(addrs[i]);
    if (d.allow && d.type != "direct" && d.type != "reject") {
      proxy_ip = true;
    }
  }
  if (!proxy_ip) {
    return false;
  }
  const std::uint32_t fake = route->AllocFakeIp(q->qname);
  if (fake == 0 || !route::PatchARecords(&a->msg, fake, route->FakeIpTtl())) {
    return false;
  }
  const std::uint32_t real = PickRealA(route, addrs);
  if (real != 0) {
    route->RememberHostIp(q->qname, real);
  }
  return true;
}

void DnsInbound::Reply(route::Table* route, Query* q, DnsAnswer* a, const std::string& via) {
  q->done = true;
  if (q->real_id > 0) {
    FinishReal(route, q, a);
    return;
  }
  std::string how = via;
  if (a != 0 && RewriteFake(route, q, a)) {
    how += "+fake-ip";
  }
  const bool real6 = route != 0 && a != 0 && !a->msg.empty() && route->Ipv6Path() &&
                     route::QueryType(&a->msg[0], a->msg.size()) == 28 &&
                     route->RealAaaaAllowed(q->qname);
  if (real6) {
    // 三期：直连域名的真实 AAAA 放行，并记下 v6 地址 → 域名（连接时按域名判规则）。
    std::vector<std::string> got;
    route::CollectAaaaRecords(a->msg, &got);
    for (std::size_t i = 0; i < got.size(); ++i) {
      route->RememberDirectV6(reinterpret_cast<const std::uint8_t*>(got[i].data()), q->qname);
    }
    how += "+real-aaaa";
  } else if (route != 0 && a != 0 && !a->msg.empty() &&
             (!route->DnsIpv6() || route->Ipv6Path())) {
    const unsigned hid = route::HideAaaaRecords(&a->msg);
    if (hid > 0) {
      g_v6_hidden.fetch_add(hid, std::memory_order_relaxed);
      how += "+hide-aaaa";
    }
  }
  if (route != 0 && a != 0 && !a->msg.empty()) {
    route::LearnResponse(&a->msg[0], a->msg.size(), route);
  }
  PCLI_LOG_DEBUG << "dns-in a=" << q->qname << " via=" << how
                 << " up=" << (a != 0 ? a->upstream : std::string());
  if (q->tcp >= 0) {
    TcpClient* c = FindTcp(q->tcp);
    if (c != 0) {
      --c->inflight;
    }
  }
  if (a == 0 || a->msg.empty()) {
    if (q->tcp <= -2) {
      ApiDns fail;
      fail.id = -1 - q->tcp;
      fail.ok = false;
      api_done_.push_back(fail);
    }
    return;
  }
  SendReply(q->client, q->tcp, &a->msg[0], a->msg.size());
}

void DnsInbound::Drop(Query* q) {
  q->done = true;
  client_.Cancel(q->job_main);
  client_.Cancel(q->job_fb);
  if (q->real_id > 0) {
    FinishReal(0, q, 0);
    return;
  }
  PCLI_LOG_DEBUG << "dns-in q=" << q->qname << " no answer";
  if (q->tcp <= -2) {
    ApiDns fail;
    fail.id = -1 - q->tcp;
    fail.ok = false;
    api_done_.push_back(fail);
  }
  TcpClient* c = q->tcp >= 0 ? FindTcp(q->tcp) : 0;
  if (c != 0) {
    --c->inflight;
  }
}

void DnsInbound::Timers(route::Table* route) {
  const std::int64_t now = NowMs();
  for (std::size_t i = 0; i < queries_.size(); ++i) {
    Query* q = queries_[i].get();
    if (!q->done && q->unknown_dual && now - q->started >= kCheckWaitMs) {
      SettleUnknown(route, q);
    }
    if (!q->done && !q->check_sets.empty() && q->job_main >= 0 && q->fb_done && q->fb.ok &&
        now - q->started >= kCheckWaitMs) {
      q->main_state = 1;
      Settle(route, q);
    }
    if (!q->done && q->job_main < 0 && q->job_fb < 0 && !q->fb_done) {
      Drop(q);
    }
  }
  queries_.erase(std::remove_if(queries_.begin(), queries_.end(),
                                [](const std::unique_ptr<Query>& q) { return q->done; }),
                 queries_.end());
  std::size_t i = 0;
  while (i < tcp_.size()) {
    TcpClient* c = tcp_[i].get();
    const bool idle = c->inflight <= 0 && c->out.empty();
    const bool expired = now - c->last >= kTcpIdleMs;
    if (expired || (idle && c->eof)) {
      ::close(c->fd);
      tcp_.erase(tcp_.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
}

void DnsInbound::Dispatch(route::Table* route, const std::vector<pollfd>& pfds) {
  client_.SetRoute(route);
  if (wake_fd_ >= 0) {
    std::uint64_t n = 0;
    while (::read(wake_fd_, &n, sizeof(n)) > 0) {
    }
  }
  DrainRealAsks(route);
  PurgeCancel();
  if (listen_fd_ >= 0) {
    for (std::size_t i = 0; i < pfds.size(); ++i) {
      if (pfds[i].revents == 0 || pfds[i].fd < 0) {
        continue;
      }
      if (pfds[i].fd == listen_fd_) {
        OnQuery(route);
      } else if (pfds[i].fd == tcp_fd_) {
        OnAccept();
      } else {
        for (std::size_t t = 0; t < tcp_.size(); ++t) {
          if (tcp_[t]->fd == pfds[i].fd) {
            OnTcpClient(route, tcp_[t].get(), pfds[i].revents);
            break;
          }
        }
      }
    }
  }
  client_.Drive(pfds);
  DnsAnswer a;
  while (client_.Take(&a)) {
    OnAnswer(route, &a);
  }
  Timers(route);
}

int DnsInbound::Ask(route::Table* route, const std::string& name, unsigned qtype) {
  std::vector<std::uint8_t> wire;
  if (!route::WriteQuery(name, qtype, &wire) || wire.size() < 12) {
    return -1;
  }
  const int id = next_api_++;
  if (next_api_ <= 0) {
    next_api_ = 1;
  }
  sockaddr_in none;
  std::memset(&none, 0, sizeof(none));
  const int tcp = -1 - id;
  const std::size_t before = queries_.size();
  const std::size_t done_n = api_done_.size();
  HandleQuery(route, &wire[0], wire.size(), none, tcp);
  if (api_done_.size() > done_n) {
    return id;
  }
  if (queries_.size() > before) {
    return id;
  }
  return -1;
}

bool DnsInbound::TakeApi(ApiDns* out) {
  if (out == 0 || api_done_.empty()) {
    return false;
  }
  *out = api_done_.front();
  api_done_.pop_front();
  return true;
}

int DnsInbound::AskRealA(route::Table* route, const std::string& name) {
  (void)route;
  if (name.empty()) {
    return -1;
  }
  int id = 0;
  {
    std::lock_guard<std::mutex> lock(real_mu_);
    id = next_real_++;
    if (next_real_ <= 0) {
      next_real_ = 1;
    }
    RealAsk a;
    a.id = id;
    a.name = name;
    real_asks_.push_back(a);
  }
  if (wake_fd_ >= 0) {
    const std::uint64_t one = 1;
    const ssize_t w = ::write(wake_fd_, &one, sizeof(one));
    (void)w;
  }
  return id;
}

int DnsInbound::TakeReal(int id, std::uint32_t* be) {
  if (id <= 0) {
    return -1;
  }
  std::lock_guard<std::mutex> lock(real_mu_);
  if (real_cancel_.erase(id) > 0) {
    real_done_.erase(id);
    return -1;
  }
  const std::map<int, std::uint32_t>::iterator it = real_done_.find(id);
  if (it == real_done_.end()) {
    return 0;
  }
  if (be != 0) {
    *be = it->second;
  }
  real_done_.erase(it);
  return 1;
}

void DnsInbound::CancelReal(int id) {
  if (id <= 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(real_mu_);
  for (std::size_t i = 0; i < real_asks_.size(); ++i) {
    if (real_asks_[i].id == id) {
      real_asks_.erase(real_asks_.begin() + static_cast<std::ptrdiff_t>(i));
      break;
    }
  }
  real_done_.erase(id);
  real_cancel_.insert(id);
}

void DnsInbound::DrainRealAsks(route::Table* route) {
  std::vector<RealAsk> asks;
  {
    std::lock_guard<std::mutex> lock(real_mu_);
    asks.swap(real_asks_);
  }
  for (std::size_t i = 0; i < asks.size(); ++i) {
    bool skip = false;
    {
      std::lock_guard<std::mutex> lock(real_mu_);
      skip = real_cancel_.erase(asks[i].id) > 0;
    }
    if (skip) {
      continue;
    }
    StartReal(route, asks[i].id, asks[i].name);
  }
}

void DnsInbound::PurgeCancel() {
  std::set<int> dead;
  {
    std::lock_guard<std::mutex> lock(real_mu_);
    dead = real_cancel_;
  }
  if (dead.empty()) {
    return;
  }
  for (std::size_t i = 0; i < queries_.size(); ++i) {
    Query* q = queries_[i].get();
    if (q == 0 || q->done || q->real_id <= 0) {
      continue;
    }
    if (dead.find(q->real_id) == dead.end()) {
      continue;
    }
    q->real_id = 0;
    Drop(q);
  }
  {
    std::lock_guard<std::mutex> lock(real_mu_);
    for (std::set<int>::const_iterator it = dead.begin(); it != dead.end(); ++it) {
      bool inflight = false;
      for (std::size_t i = 0; i < queries_.size(); ++i) {
        const Query* q = queries_[i].get();
        if (q != 0 && !q->done && q->real_id == *it) {
          inflight = true;
          break;
        }
      }
      if (!inflight) {
        real_cancel_.erase(*it);
        real_done_.erase(*it);
      }
    }
  }
}

void DnsInbound::StartReal(route::Table* route, int id, const std::string& name) {
  std::vector<std::uint8_t> wire;
  if (!route::WriteQuery(name, 1, &wire) || wire.size() < 12) {
    std::lock_guard<std::mutex> lock(real_mu_);
    real_done_[id] = 0;
    return;
  }
  if (static_cast<int>(queries_.size()) >= max_pending_) {
    PCLI_LOG_WARN << "dns-in real-a too many pending q=" << name;
    std::lock_guard<std::mutex> lock(real_mu_);
    real_done_[id] = 0;
    return;
  }
  std::unique_ptr<Query> q(new Query);
  q->real_id = id;
  q->qname = name;
  q->qtype = 1;
  q->wire = wire;
  q->started = NowMs();
  DnsPick pick;
  PickUpstream(route, name, 1, &pick);
  q->server = pick.server;
  q->fallback = pick.fallback;
  q->check_sets = pick.check_sets;
  q->unknown_dual = pick.unknown_dual;
  q->job_main = client_.Submit(q->server, &wire[0], wire.size(), false);
  if (!q->check_sets.empty() || q->unknown_dual) {
    q->job_fb = client_.Submit(q->fallback, &wire[0], wire.size(), false);
  }
  if (q->job_main < 0 && q->job_fb < 0) {
    PCLI_LOG_WARN << "dns-in real-a send failed q=" << name;
    std::lock_guard<std::mutex> lock(real_mu_);
    real_done_[id] = 0;
    return;
  }
  if (q->job_main < 0) {
    q->main_state = 1;
  }
  bool skip = false;
  {
    std::lock_guard<std::mutex> lock(real_mu_);
    skip = real_cancel_.count(id) != 0;
    if (skip) {
      real_done_.erase(id);
    }
  }
  if (skip) {
    client_.Cancel(q->job_main);
    client_.Cancel(q->job_fb);
    return;
  }
  PCLI_LOG_DEBUG << "dns-in real-a q=" << name << " via=" << q->server;
  queries_.push_back(std::move(q));
}

void DnsInbound::FinishReal(route::Table* route, Query* q, DnsAnswer* a) {
  std::uint32_t be = 0;
  if (a != 0 && a->ok && !a->msg.empty()) {
    std::vector<std::uint32_t> addrs;
    if (route::CollectA(&a->msg[0], a->msg.size(), 0, &addrs)) {
      be = PickRealA(route, addrs);
    }
    if (be != 0 && route != 0) {
      route->RememberHostIp(q->qname, be);
      route::LearnResponse(&a->msg[0], a->msg.size(), route);
    }
  }
  {
    std::lock_guard<std::mutex> lock(real_mu_);
    if (real_cancel_.count(q->real_id) != 0) {
      return;
    }
    real_done_[q->real_id] = be;
  }
  if (wire_ != 0) {
    wire_->KickWire();
  }
  PCLI_LOG_DEBUG << "dns-in real-a=" << q->qname << " ip=" << net::Dotted4(be)
                 << (be == 0 ? " fail" : "");
}

}  // namespace stack
}  // namespace pcli
