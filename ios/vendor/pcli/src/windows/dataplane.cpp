#include "pcli/windows/tun_runtime.hpp"
#include "pcli/windows/network.hpp"
#include "pcli/windows/fake_dns.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/netstack/host.hpp"
#include "pcli/stack/netstack/cong.hpp"
#include "pcli/stack/netstack/wire.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/udp_direct.hpp"
#include "pcli/stack/v6_edge.hpp"
#include "pcli/stack/outbound_tcp.hpp"
#include "pcli/stack/fake_ip_direct.hpp"
#include "wait.hpp"
#include "dataplane.hpp"
#include "reload.hpp"
#include "win_dns_upstream.hpp"
#if defined(PCLI_HAS_TLS_CLIENT)
#include "pcli/net/tls.hpp"
#endif
#include <algorithm>
#include <climits>
#include <chrono>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <vector>

namespace pcli {
namespace hy2 { class Pool; }
namespace hy2m { class Pool; }
namespace tuic { class Pool; }
namespace windows {
class DnsService {
 public:
  ~DnsService();
  bool Open(route::Table* table, const std::string& egress,
            hy2::Pool* hy2 = nullptr, hy2m::Pool* hy2m = nullptr, tuic::Pool* tuic = nullptr);
  void FillPoll(std::vector<net::PollFd>* fds);
  void Drive(const std::vector<net::PollFd>& fds);
  int WaitMs() const;
  int Ask(route::Table* table, const std::vector<std::uint8_t>& wire, bool real);
  int Take(int id, std::vector<std::uint8_t>* answer);
  void Cancel(int id);
  bool IsFake(std::uint32_t ip) const { return table_->IsFakeIp(ip); }
  int NewId();
 private:
  enum UpstreamState {
    kIdle = 0,
    kUdp,
    kTcpConnect,
    kTlsHandshake,
    kStreamWrite,
    kStreamRead
  };
  struct Client {
    net::Socket fd = net::kInvalidSocket;
    int id = 0;
    std::uint64_t last = 0;
    std::vector<std::uint8_t> in, out;
  };
  struct Query {
    int id = 0, client = 0;
    bool real = false, done = false, fallback = false;
    net::Socket fd = net::kInvalidSocket;
    sockaddr_in peer = {};
    std::string name, server, fallback_server;
    std::vector<std::string> sets;
    std::vector<std::uint8_t> wire, answer, main_answer;
    std::size_t address = 0;
    std::size_t selected_address = 0;
    std::uint64_t expires = 0;
    route::DnsUpstream up;
    UpstreamState state = kIdle;
    std::vector<std::uint8_t> out;
    std::size_t out_off = 0;
    std::vector<std::uint8_t> in;
    bool retry_tcp = false;
#if defined(PCLI_HAS_TLS_CLIENT)
    std::unique_ptr<tls::Session> tls;
#endif
    std::unique_ptr<stack::OutboundTcp> tunnel;
    std::string detour;
    std::vector<std::uint8_t> cipher_out;
  };
  bool Start(Query* q);
  void Submit(Query q);
  void Finish(Query* q, std::vector<std::uint8_t> answer);
  void Reply(const Query& q);
  void HandleAnswer(Query* q, std::vector<std::uint8_t> answer);
  void NextFallback(Query* q);
  void CloseQuery(Query* q);
  bool StepConnect(Query* q, short revents);
  bool StepHandshake(Query* q);
  bool StepWrite(Query* q);
  bool StepRead(Query* q);
  bool PullTunnel(Query* q);
  bool FlushCipher(Query* q);
  route::Table* table_ = nullptr;
  std::string egress_;
  hy2::Pool* hy2_ = nullptr;
  hy2m::Pool* hy2m_ = nullptr;
  tuic::Pool* tuic_ = nullptr;
  net::Socket udp_ = net::kInvalidSocket, tcp_ = net::kInvalidSocket;
  std::vector<Client> clients_;
  std::map<int, Query> queries_;
  std::map<std::string, std::pair<std::size_t, std::uint64_t>> preferred_;
  int next_client_ = 1;
};
namespace {
DnsService* active_dns = nullptr;
int next_dns_id = 1;
std::uint64_t DnsNow() { return GetTickCount64(); }
void AddDnsPoll(std::vector<net::PollFd>* fds, net::Socket fd, short events) {
  if (fd == net::kInvalidSocket) return;
  net::PollFd p = {}; p.fd = fd; p.events = events; fds->push_back(p);
}
short DnsEvents(const std::vector<net::PollFd>& fds, net::Socket fd) {
  for (const auto& p : fds) if (p.fd == fd) return p.revents;
  return 0;
}
}  // namespace

DnsService::~DnsService() {
  if (active_dns == this) active_dns = nullptr;
  for (auto& p : queries_) CloseQuery(&p.second);
  for (auto& c : clients_) net::CloseSocket(c.fd);
  if (udp_ != net::kInvalidSocket) net::CloseSocket(udp_);
  if (tcp_ != net::kInvalidSocket) net::CloseSocket(tcp_);
}

bool DnsService::Open(route::Table* table, const std::string& egress,
                      hy2::Pool* hy2, hy2m::Pool* hy2m, tuic::Pool* tuic) {
  table_ = table; egress_ = egress; hy2_ = hy2; hy2m_ = hy2m; tuic_ = tuic;
  if (table->DnsListenPort() <= 0) return true;
  if (egress.empty() || active_dns != nullptr) return false;
  sockaddr_in addr = {}; addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<unsigned short>(table->DnsListenPort()));
  if (InetPtonA(AF_INET, table->DnsListenHost().c_str(), &addr.sin_addr) != 1) return false;
  if (ntohl(addr.sin_addr.s_addr) != 0x7f000001u) {
    std::cerr << "Windows DNS listener must bind 127.0.0.1\n";
    return false;
  }
  for (const auto& server : table->DnsServers()) {
    if (!server.detour.empty()) {
      const route::Decision d = table->DecideOutbound(server.detour, "");
      if (!d.allow || d.type == "reject" || d.type == "missing") {
        std::cerr << "Windows DNS: detour " << server.detour << " not usable on server " << server.tag << "\n";
        return false;
      }
    }
    for (const auto& up : server.addrs) {
      if ((ntohl(up.ip) >> 24) == 127 || up.ip == 0) {
        std::cerr << "Windows DNS requires non-loopback literal upstreams\n";
        return false;
      }
#if !defined(PCLI_HAS_TLS_CLIENT)
      if (up.kind == route::DnsUpstream::kTls || up.kind == route::DnsUpstream::kHttps) {
        std::cerr << "Windows DNS requires a TLS build for tls/https upstream " << up.text << "\n";
        return false;
      }
#endif
    }
  }
  udp_ = net::CreateSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  tcp_ = net::CreateSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (udp_ == net::kInvalidSocket || tcp_ == net::kInvalidSocket) return false;
  int exclusive = 1;
  if (net::SetSocketOption(udp_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, &exclusive, sizeof(exclusive)) != 0 ||
      net::SetSocketOption(tcp_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, &exclusive, sizeof(exclusive)) != 0 ||
      bind(udp_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      bind(tcp_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(tcp_, 32) != 0) {
    std::cerr << "Windows DNS listener bind failed WSA=" << net::LastSocketError() << "\n";
    return false;
  }
  active_dns = this;
  return true;
}

void DnsService::CloseQuery(Query* q) {
  if (q->tunnel) {
    q->tunnel.reset();
  } else if (q->fd != net::kInvalidSocket) {
    net::CloseSocket(q->fd);
  }
  q->fd = net::kInvalidSocket;
#if defined(PCLI_HAS_TLS_CLIENT)
  q->tls.reset();
#endif
  q->out.clear();
  q->out_off = 0;
  q->in.clear();
  q->cipher_out.clear();
  q->state = kIdle;
}

bool DnsService::Start(Query* q) {
  CloseQuery(q);
  const std::string& target_tag = q->fallback ? q->fallback_server : q->server;
  const route::DnsServer* server = table_->FindDnsServer(target_tag);
  if (!server && q->fallback) server = table_->FindDnsServer(q->server);
  if (!server) server = table_->FindDnsServer("remote");
  if (!server) server = table_->FindDnsServer("china");
  if (!server || server->addrs.empty()) return false;

  q->detour = server->detour;
  route::Decision detour_decision;
  bool use_detour = false;
  if (!q->detour.empty()) {
    detour_decision = table_->DecideOutbound(q->detour, "");
    if (!detour_decision.allow || detour_decision.type == "reject" || detour_decision.type == "missing") {
      return false;
    }
    if (detour_decision.type != "direct") {
      use_detour = true;
    }
  }

  std::vector<std::size_t> order;
  auto pref_it = preferred_.find(target_tag);
  if (pref_it != preferred_.end() && pref_it->second.first < server->addrs.size() &&
      DnsNow() - pref_it->second.second < 300000) {
    order.push_back(pref_it->second.first);
    for (std::size_t i = 0; i < server->addrs.size(); ++i) {
      if (i != pref_it->second.first) order.push_back(i);
    }
  } else {
    for (std::size_t i = 0; i < server->addrs.size(); ++i) order.push_back(i);
  }

  while (q->address < order.size()) {
    const std::size_t cur_idx = order[q->address++];
    q->selected_address = cur_idx;
    route::DnsUpstream up = server->addrs[cur_idx];
    if ((q->retry_tcp || use_detour) && up.kind == route::DnsUpstream::kUdp) {
      up.kind = route::DnsUpstream::kTcp;
    }

    if (use_detour) {
      std::unique_ptr<stack::OutboundTcp> tunnel(new stack::OutboundTcp());
      tunnel->SetEgress(egress_);
#if defined(PCLI_HAS_HYSTERIA2)
      if (hy2_ != nullptr) tunnel->SetHy2Pool(hy2_);
#endif
#if defined(PCLI_HAS_HY2MESH)
      if (hy2m_ != nullptr) tunnel->SetHy2mPool(hy2m_);
#endif
#if defined(PCLI_HAS_TUIC)
      if (tuic_ != nullptr) tunnel->SetTuicPool(tuic_);
#endif
      if (!tunnel->Start(table_, detour_decision, up.ip, up.port, std::string()) || tunnel->Dead()) {
        continue;
      }
      q->fd = tunnel->Fd();
      q->tunnel = std::move(tunnel);
      q->up = up;
      q->out.clear();
      if (up.kind == route::DnsUpstream::kHttps) {
        const std::string host = up.name.empty() ? up.ip_text : up.name;
        const std::string head = "POST " + up.path + " HTTP/1.1\r\nHost: " + host +
                                 "\r\nContent-Type: application/dns-message\r\n"
                                 "Accept: application/dns-message\r\n"
                                 "Content-Length: " + std::to_string(q->wire.size()) +
                                 "\r\nConnection: close\r\n\r\n";
        q->out.assign(head.begin(), head.end());
        q->out.insert(q->out.end(), q->wire.begin(), q->wire.end());
      } else {
        q->out.push_back(static_cast<std::uint8_t>(q->wire.size() >> 8));
        q->out.push_back(static_cast<std::uint8_t>(q->wire.size() & 0xff));
        q->out.insert(q->out.end(), q->wire.begin(), q->wire.end());
      }
      q->out_off = 0;
      q->in.clear();
      q->cipher_out.clear();
      q->state = kTcpConnect;
      q->expires = DnsNow() + 5000;
      return true;
    }

    if (up.kind == route::DnsUpstream::kUdp) {
      net::Socket fd = net::CreateSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
      if (fd == net::kInvalidSocket) continue;
      sockaddr_in addr = {}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = up.ip;
      addr.sin_port = htons(up.port);
      if (!net::BindSocketEgress(fd, egress_) ||
          connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
          net::Send(fd, q->wire.data(), q->wire.size()) != static_cast<int>(q->wire.size())) {
        net::CloseSocket(fd); continue;
      }
      q->fd = fd; q->up = up; q->state = kUdp; q->expires = DnsNow() + 1500;
      return true;
    }

    if (up.kind == route::DnsUpstream::kTcp) {
      net::Socket fd = net::ConnectIpv4(up.ip, up.port, egress_);
      if (fd == net::kInvalidSocket) continue;
      q->fd = fd; q->up = up;
      q->out.clear();
      q->out.push_back(static_cast<std::uint8_t>(q->wire.size() >> 8));
      q->out.push_back(static_cast<std::uint8_t>(q->wire.size() & 0xff));
      q->out.insert(q->out.end(), q->wire.begin(), q->wire.end());
      q->out_off = 0; q->in.clear();
      q->state = kTcpConnect; q->expires = DnsNow() + 2500;
      return true;
    }

#if defined(PCLI_HAS_TLS_CLIENT)
    if (up.kind == route::DnsUpstream::kTls) {
      net::Socket fd = net::ConnectIpv4(up.ip, up.port, egress_);
      if (fd == net::kInvalidSocket) continue;
      q->fd = fd; q->up = up;
      q->out.clear();
      q->out.push_back(static_cast<std::uint8_t>(q->wire.size() >> 8));
      q->out.push_back(static_cast<std::uint8_t>(q->wire.size() & 0xff));
      q->out.insert(q->out.end(), q->wire.begin(), q->wire.end());
      q->out_off = 0; q->in.clear();
      q->state = kTcpConnect; q->expires = DnsNow() + 3000;
      return true;
    }

    if (up.kind == route::DnsUpstream::kHttps) {
      net::Socket fd = net::ConnectIpv4(up.ip, up.port, egress_);
      if (fd == net::kInvalidSocket) continue;
      q->fd = fd; q->up = up;
      const std::string host = up.name.empty() ? up.ip_text : up.name;
      const std::string head = "POST " + up.path + " HTTP/1.1\r\nHost: " + host +
                               "\r\nContent-Type: application/dns-message\r\n"
                               "Accept: application/dns-message\r\n"
                               "Content-Length: " + std::to_string(q->wire.size()) +
                               "\r\nConnection: close\r\n\r\n";
      q->out.assign(head.begin(), head.end());
      q->out.insert(q->out.end(), q->wire.begin(), q->wire.end());
      q->out_off = 0; q->in.clear();
      q->state = kTcpConnect; q->expires = DnsNow() + 3000;
      return true;
    }
#else
    std::cerr << "Windows DNS: " << route::DnsKindName(up.kind) << "://" << up.ip_text
              << " skipped (TLS client not compiled)\n";
    continue;
#endif
  }
  return false;
}

bool DnsService::StepConnect(Query* q, short revents) {
  if (q->tunnel) {
    net::PollFd pfd = {};
    pfd.fd = q->fd;
    pfd.events = static_cast<short>(POLLIN | POLLOUT);
    pfd.revents = revents;
    q->tunnel->Drive(pfd);
    if (q->tunnel->Dead()) {
      return false;
    }
    q->fd = q->tunnel->Fd();
    if (!q->tunnel->Ready()) {
      return true;
    }
  } else {
    int err = 0;
    net::SockLen len = sizeof(err);
    if (net::GetSocketOption(q->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
      return false;
    }
  }
  if (q->up.kind == route::DnsUpstream::kTcp) {
    q->state = kStreamWrite;
    return StepWrite(q);
  }
#if defined(PCLI_HAS_TLS_CLIENT)
  if (q->up.kind == route::DnsUpstream::kTls || q->up.kind == route::DnsUpstream::kHttps) {
    q->tls.reset(new tls::Session());
    tls::Opts opts;
    opts.verify = true;
    opts.ca_file = table_->DnsCaFile();
    opts.sni = q->up.name;
    if (opts.sni.empty()) opts.verify_ip = q->up.ip_text;
    opts.alpn = (q->up.kind == route::DnsUpstream::kHttps) ? "http/1.1" : "dot";
    if (q->tunnel) {
      if (!q->tls->OpenMem(opts)) {
        return false;
      }
    } else {
      if (!q->tls->Open(q->fd, opts)) {
        return false;
      }
    }
    q->state = kTlsHandshake;
    return StepHandshake(q);
  }
#endif
  return false;
}

bool DnsService::PullTunnel(Query* q) {
#if defined(PCLI_HAS_TLS_CLIENT)
  if (!q->tls || !q->tls->Mem() || !q->tunnel) return true;
  std::uint8_t buf[4096];
  bool received = false;
  for (;;) {
    int n = q->tunnel->ReadApp(buf, sizeof(buf));
    if (n == -1) return true;
    if (n == 0) return received;
    if (n < 0) return false;
    int pushed = q->tls->PushCipher(buf, static_cast<std::size_t>(n));
    if (pushed != n) return false;
    received = true;
  }
#else
  (void)q;
  return true;
#endif
}

bool DnsService::FlushCipher(Query* q) {
#if defined(PCLI_HAS_TLS_CLIENT)
  if (!q->tls || !q->tls->Mem() || !q->tunnel) return true;
  std::uint8_t buf[2048];
  for (;;) {
    int n = q->tls->PullCipher(buf, sizeof(buf));
    if (n == 0) break;
    if (n < 0) return false;
    q->cipher_out.insert(q->cipher_out.end(), buf, buf + n);
  }
  while (!q->cipher_out.empty()) {
    int w = q->tunnel->WriteApp(q->cipher_out.data(), q->cipher_out.size());
    if (w == 0) return true;
    if (w < 0) return false;
    q->cipher_out.erase(q->cipher_out.begin(), q->cipher_out.begin() + w);
  }
  return true;
#else
  (void)q;
  return true;
#endif
}

bool DnsService::StepHandshake(Query* q) {
#if defined(PCLI_HAS_TLS_CLIENT)
  if (!q->tls) return false;
  if (q->tls->Mem() && !PullTunnel(q)) return false;
  int rc = q->tls->Handshake();
  if (q->tls->Mem() && !FlushCipher(q)) return false;
  if (rc == 1) {
    q->state = kStreamWrite;
    return StepWrite(q);
  }
  if (rc == 0) return true;
  return false;
#else
  (void)q;
  return false;
#endif
}

bool DnsService::StepWrite(Query* q) {
#if defined(PCLI_HAS_TLS_CLIENT)
  if (q->tls) {
    while (q->out_off < q->out.size()) {
      const std::uint8_t* p = q->out.data() + q->out_off;
      const std::size_t left = q->out.size() - q->out_off;
      int sent = q->tls->Write(p, left);
      if (sent == -1) {
        return !q->tls->Mem() || FlushCipher(q);
      }
      if (sent <= 0) return false;
      q->out_off += static_cast<std::size_t>(sent);
      if (q->tls->Mem() && !FlushCipher(q)) return false;
    }
    if (q->tls->Mem() && !FlushCipher(q)) return false;
    q->out.clear();
    q->out_off = 0;
    q->state = kStreamRead;
    return StepRead(q);
  }
#endif
  while (q->out_off < q->out.size()) {
    const std::uint8_t* p = q->out.data() + q->out_off;
    const std::size_t left = q->out.size() - q->out_off;
    int sent = 0;
    if (q->tunnel) {
      sent = q->tunnel->WriteApp(p, left);
      if (sent == 0) return true;
      if (sent < 0) return false;
    } else {
      sent = net::Send(q->fd, p, left);
      if (sent < 0 && net::SocketWouldBlock(net::LastSocketError())) return true;
      if (sent <= 0) return false;
    }
    q->out_off += static_cast<std::size_t>(sent);
  }
  if (q->out_off >= q->out.size()) {
    q->out.clear();
    q->out_off = 0;
    q->state = kStreamRead;
    return StepRead(q);
  }
  return true;
}

bool DnsService::StepRead(Query* q) {
#if defined(PCLI_HAS_TLS_CLIENT)
  if (q->tls && q->tls->Mem() && !PullTunnel(q)) return false;
#endif
  for (int iter = 0; iter < 16; ++iter) {
    std::uint8_t buf[4096];
    int got = 0;
#if defined(PCLI_HAS_TLS_CLIENT)
    if (q->tls) {
      got = q->tls->Read(buf, sizeof(buf));
      if (got > 0) {
        q->in.insert(q->in.end(), buf, buf + got);
        continue;
      }
      if (got == -1) {
        if (q->tls->Mem() && !FlushCipher(q)) return false;
        break;
      }
      if (!q->in.empty() && got == 0) break;
      return false;
    }
#endif
    if (q->tunnel) {
      got = q->tunnel->ReadApp(buf, sizeof(buf));
      if (got > 0) {
        q->in.insert(q->in.end(), buf, buf + got);
        continue;
      }
      if (got == -1) break;
      if (got == 0 && !q->in.empty()) break;
      return false;
    }
    got = net::Recv(q->fd, buf, sizeof(buf));
    if (got > 0) {
      q->in.insert(q->in.end(), buf, buf + got);
    } else if (got == -1 || (got < 0 && net::SocketWouldBlock(net::LastSocketError()))) {
      break;
    } else {
      if (q->in.empty()) return false;
      break;
    }
  }

  if (q->up.kind == route::DnsUpstream::kHttps) {
    std::vector<std::uint8_t> body;
    bool keep = false;
    int rc = win_dns::ParseHttp(q->in, &body, &keep);
    if (rc == 1) {
      std::string name;
      if (body.size() >= 12 && (body[2] & 0x80) &&
          body[0] == q->wire[0] && body[1] == q->wire[1] &&
          route::ParseQueryName(body.data(), body.size(), &name) &&
          _stricmp(name.c_str(), q->name.c_str()) == 0 &&
          route::QueryType(body.data(), body.size()) == route::QueryType(q->wire.data(), q->wire.size())) {
        HandleAnswer(q, std::move(body));
        return true;
      }
      return false;
    }
    if (rc == -1) return false;
    return true;
  }

  if (q->in.size() >= 2) {
    const std::size_t msg_len = (static_cast<std::size_t>(q->in[0]) << 8) | q->in[1];
    if (msg_len < 12 || msg_len > win_dns::kMaxStream) return false;
    if (q->in.size() >= 2 + msg_len) {
      const std::uint8_t* p = q->in.data() + 2;
      std::string name;
      if ((p[2] & 0x80) && p[0] == q->wire[0] && p[1] == q->wire[1] &&
          route::ParseQueryName(p, msg_len, &name) &&
          _stricmp(name.c_str(), q->name.c_str()) == 0 &&
          route::QueryType(p, msg_len) == route::QueryType(q->wire.data(), q->wire.size())) {
        std::vector<std::uint8_t> answer(p, p + msg_len);
        HandleAnswer(q, std::move(answer));
        return true;
      }
      return false;
    }
  }
  return true;
}

void DnsService::NextFallback(Query* q) {
  if (!q->fallback) {
    std::string fb = q->fallback_server;
    if (fb.empty() && !q->sets.empty()) fb = "remote";
    if (fb.empty()) fb = (q->server == "china") ? "remote" : "china";
    if (!fb.empty() && fb != q->server) {
      q->fallback = true;
      q->fallback_server = fb;
      q->address = 0;
      q->retry_tcp = false;
      if (Start(q)) return;
    }
  }
  Finish(q, std::move(q->main_answer));
}
void DnsService::Reply(const Query& q) {
  if (q.answer.empty()) return;
  if (q.client == 0) {
    sendto(udp_, reinterpret_cast<const char*>(q.answer.data()), static_cast<int>(q.answer.size()), 0,
           reinterpret_cast<const sockaddr*>(&q.peer), sizeof(q.peer));
  } else {
    for (auto& c : clients_) if (c.id == q.client) {
      c.out.push_back(static_cast<std::uint8_t>(q.answer.size() >> 8));
      c.out.push_back(static_cast<std::uint8_t>(q.answer.size()));
      c.out.insert(c.out.end(), q.answer.begin(), q.answer.end());
      break;
    }
  }
}
void DnsService::Finish(Query* q, std::vector<std::uint8_t> answer) {
  if (answer.empty() && q->client >= 0 &&
      route::WriteNodata(q->wire.data(), q->wire.size(), &answer)) {
    answer[3] = static_cast<std::uint8_t>((answer[3] & 0xf0u) | 2u);
  }
  CloseQuery(q);
  if (!answer.empty()) {
    const bool real6 = table_->Ipv6Path() &&
                       route::QueryType(q->wire.data(), q->wire.size()) == 28 &&
                       table_->RealAaaaAllowed(q->name);
    if (real6) {
      std::vector<std::string> got;
      route::CollectAaaaRecords(answer, &got);
      for (std::size_t i = 0; i < got.size(); ++i) {
        table_->RememberDirectV6(reinterpret_cast<const std::uint8_t*>(got[i].data()), q->name);
      }
    } else {
      route::HideAaaaRecords(&answer);
    }
    if (q->real) {
      std::vector<std::uint32_t> ips;
      if (route::CollectA(answer.data(), answer.size(), nullptr, &ips)) {
        for (auto ip : ips) if (ip && !table_->IsFakeIp(ip)) {
          table_->RememberHostIp(q->name, ip);
          break;
        }
      }
    }
    route::LearnResponse(answer.data(), answer.size(), table_);
    if (!q->real && table_->FakeIpEnabled() && !table_->ForceRealIp(q->name) &&
        table_->IsUnknownDomain(q->name)) {

      std::vector<std::uint32_t> ips;
      if (route::CollectA(answer.data(), answer.size(), nullptr, &ips)) {
        bool proxy = false;
        for (auto ip : ips) {
          const auto d = table_->Decide(ip);
          if (d.allow && d.type != "direct" && d.type != "reject") proxy = true;
        }
        if (proxy) {
          const auto fake = table_->AllocFakeIp(q->name);
          if (fake && route::PatchARecords(&answer, fake, table_->FakeIpTtl())) {
            for (auto ip : ips) table_->RememberHostIp(q->name, ip);
            table_->Learn(fake, q->name);
          }
        }
      }
    }
  }
  q->answer = std::move(answer); q->done = true;
  if (q->client >= 0) Reply(*q);
}
void DnsService::HandleAnswer(Query* q, std::vector<std::uint8_t> answer) {
  if (!q->fallback && !q->sets.empty()) {
    std::vector<std::uint32_t> ips;
    bool match = route::CollectA(answer.data(), answer.size(), nullptr, &ips) && !ips.empty();
    for (auto ip : ips) {
      bool found = false;
      for (const auto& set : q->sets) if (table_->MatchIp(set, ip)) { found = true; break; }
      if (!found) { match = false; break; }
    }
    if (!match) {
      q->main_answer = std::move(answer); q->fallback = true; q->address = 0; q->retry_tcp = false;
      if (Start(q)) return;
      Finish(q, std::move(q->main_answer)); return;
    }
  }
  preferred_[q->fallback ? q->fallback_server : q->server] = {
      q->selected_address, DnsNow()};
  Finish(q, std::move(answer));
}
void DnsService::Submit(Query q) {
  if (queries_.size() >= 512 || q.wire.size() < 12 || (q.wire[2] & 0x80u) != 0 ||
      q.wire[4] != 0 || q.wire[5] != 1 || route::QueryType(q.wire.data(), q.wire.size()) == 0 ||
      !route::ParseQueryName(q.wire.data(), q.wire.size(), &q.name)) {
    if (q.client < 0) { q.done = true; queries_.emplace(q.id, std::move(q)); }
    else Finish(&q, {});
    return;
  }
  const unsigned qt = route::QueryType(q.wire.data(), q.wire.size());
  std::vector<std::uint8_t> local;
  const auto decision = table_->DecideDomain(q.name);
  const auto choice = table_->DecideDns(q.name);
  if (route::IsDnsCanary(q.name) || choice.reject ||
      (!q.real && table_->FakeIpEnabled() &&
       (!decision.allow || decision.type == "reject" || decision.type == "missing"))) {
    route::WriteNxdomain(q.wire.data(), q.wire.size(), &local);
  } else if (!q.real && table_->FakeIpEnabled() && table_->ShouldFakeIp(q.name)) {
    if (qt == 1) {
      const auto ip = table_->AllocFakeIp(q.name);
      if (ip && route::WriteFakeA(q.wire.data(), q.wire.size(), ip, table_->FakeIpTtl(), &local))
        table_->Learn(ip, q.name);
      if (local.empty()) {
        Finish(&q, {});
        if (q.client < 0) queries_.emplace(q.id, std::move(q));
        return;
      }
    } else if (qt == 28 && table_->Ipv6Path()) {
      const auto ip = (decision.allow && decision.type != "reject") ? table_->AllocFakeIp(q.name) : 0;
      std::uint8_t a6[16];
      if (ip != 0) {
        table_->FakeIp6Of(ip, a6);
      }
      if (ip != 0 && route::WriteFakeAaaa(q.wire.data(), q.wire.size(), a6, table_->FakeIpTtl(), &local)) {
        table_->Learn(ip, q.name);
      }
      if (local.empty()) {
        Finish(&q, {});
        if (q.client < 0) queries_.emplace(q.id, std::move(q));
        return;
      }
    } else route::WriteNodata(q.wire.data(), q.wire.size(), &local);
  } else if (qt == 28) {
    if (!table_->RealAaaaAllowed(q.name)) {
      route::WriteNodata(q.wire.data(), q.wire.size(), &local);
    }
  } else if (qt == 64 || qt == 65) {
    route::WriteNodata(q.wire.data(), q.wire.size(), &local);
  }
  if (!local.empty()) {
    q.answer = std::move(local); q.done = true;
    if (q.client >= 0) Reply(q); else queries_.emplace(q.id, std::move(q));
    return;
  }
  q.server = "china";
  if (!table_->IsOutboundHost(q.name)) {
    if (table_->HasDnsRules()) {
      q.server = choice.server.empty() ? "remote" : choice.server;
      if (table_->FakeIpEnabled() && !choice.hit) {
        q.server = table_->DnsFinal().empty() ? "remote" : table_->DnsFinal();
      }
      if (!choice.check_sets.empty()) {
        if (qt == 1) {
          q.sets = choice.check_sets;
          q.fallback_server = choice.fallback.empty() ?
              (table_->DnsFinal().empty() ? "remote" : table_->DnsFinal()) : choice.fallback;
        } else {
          q.server = choice.fallback.empty() ?
              (table_->DnsFinal().empty() ? "remote" : table_->DnsFinal()) : choice.fallback;
        }
      }
    } else if ((decision.rule_hit && decision.type != "direct") ||
               (table_->FakeIpEnabled() && !decision.rule_hit)) {
      q.server = table_->DnsFinal().empty() ? "remote" : table_->DnsFinal();
    } else {
      q.server = table_->DnsFinal().empty() ? "china" : table_->DnsFinal();
    }
    if (table_->IsUnknownDomain(q.name)) {
      if (table_->UnknownDomainMode() == route::kUnknownResolveChina) q.server = "china";
      if (table_->UnknownDomainMode() == route::kUnknownResolveRemote) q.server = "remote";
    }
  }
  if (!Start(&q)) {
    Finish(&q, {});
    if (q.client < 0) queries_.emplace(q.id, std::move(q));
    return;
  }
  queries_.emplace(q.id, std::move(q));
}
int DnsService::NewId() {
  int id;
  do {
    if (next_dns_id == INT_MAX) next_dns_id = 1;
    id = next_dns_id++;
  } while (queries_.count(id));
  return id;
}
int DnsService::Ask(route::Table* table, const std::vector<std::uint8_t>& wire, bool real) {
  if (table != table_ || udp_ == net::kInvalidSocket || queries_.size() >= 512) return -1;
  int id = NewId();
  Query q; q.id = id; q.client = -1; q.real = real; q.wire = wire; Submit(std::move(q));
  return id;
}
int DnsService::Take(int id, std::vector<std::uint8_t>* answer) {
  auto it = queries_.find(id);
  if (it == queries_.end() || it->second.client >= 0 || answer == nullptr) return -1;
  if (!it->second.done) return 0;
  *answer = std::move(it->second.answer); queries_.erase(it); return 1;
}
void DnsService::Cancel(int id) {
  auto it = queries_.find(id);
  if (it != queries_.end() && it->second.client < 0) { CloseQuery(&it->second); queries_.erase(it); }
}
void DnsService::FillPoll(std::vector<net::PollFd>* fds) {
  AddDnsPoll(fds, udp_, POLLIN); AddDnsPoll(fds, tcp_, POLLIN);
  for (const auto& c : clients_) AddDnsPoll(fds, c.fd, static_cast<short>(POLLIN | (c.out.empty() ? 0 : POLLOUT)));
  for (const auto& p : queries_) {
    const Query& q = p.second;
    if (q.done) continue;
    if (q.tunnel) {
      net::PollFd pfd = {};
      q.tunnel->FillPoll(&pfd);
      if (pfd.fd != net::kInvalidSocket) {
        if (q.state == kStreamWrite || !q.cipher_out.empty()) {
          pfd.events = static_cast<short>(pfd.events | POLLOUT);
        }
        fds->push_back(pfd);
      }
      continue;
    }
    if (q.fd == net::kInvalidSocket) continue;
    switch (q.state) {
      case kUdp:
        AddDnsPoll(fds, q.fd, POLLIN); break;
      case kTcpConnect:
        AddDnsPoll(fds, q.fd, POLLOUT); break;
      case kTlsHandshake:
#if defined(PCLI_HAS_TLS_CLIENT)
        AddDnsPoll(fds, q.fd, (q.tls && q.tls->WantWrite()) ? POLLOUT : POLLIN);
#endif
        break;
      case kStreamWrite:
        AddDnsPoll(fds, q.fd, POLLOUT); break;
      case kStreamRead:
#if defined(PCLI_HAS_TLS_CLIENT)
        if (q.tls && q.tls->WantWrite()) AddDnsPoll(fds, q.fd, POLLOUT);
        else AddDnsPoll(fds, q.fd, POLLIN);
#else
        AddDnsPoll(fds, q.fd, POLLIN);
#endif
        break;
      default: break;
    }
  }
}
void DnsService::Drive(const std::vector<net::PollFd>& fds) {
  if (udp_ == net::kInvalidSocket) return;
  if (DnsEvents(fds, udp_) & POLLIN) for (int n = 0; n < 64; ++n) {
    std::uint8_t buf[4096]; sockaddr_in peer = {}; int len = sizeof(peer);
    int got = recvfrom(udp_, reinterpret_cast<char*>(buf), sizeof(buf), 0, reinterpret_cast<sockaddr*>(&peer), &len);
    if (got < 0) break;
    Query q; q.id = NewId(); q.peer = peer; q.wire.assign(buf, buf + got); Submit(std::move(q));
  }
  if (DnsEvents(fds, tcp_) & POLLIN) for (int n = 0; n < 32 && clients_.size() < 128; ++n) {
    net::Socket fd = net::AcceptSocket(tcp_, nullptr, nullptr);
    if (fd == net::kInvalidSocket) break;
    Client c; c.fd = fd; c.id = next_client_++; c.last = DnsNow(); clients_.push_back(std::move(c));
  }
  for (auto it = clients_.begin(); it != clients_.end();) {
    auto& c = *it; const short ev = DnsEvents(fds, c.fd); bool dead = (ev & (POLLERR | POLLHUP | POLLNVAL)) != 0;
    if (ev & POLLIN) {
      char buf[4096]; int got = net::Recv(c.fd, buf, sizeof(buf));
      if (got > 0) { c.in.insert(c.in.end(), buf, buf + got); c.last = DnsNow(); }
      else if (got == 0 || !net::SocketWouldBlock(net::LastSocketError())) dead = true;
      while (c.in.size() >= 2) {
        std::size_t size = (static_cast<std::size_t>(c.in[0]) << 8) | c.in[1];
        if (size < 12) { dead = true; break; }
        if (c.in.size() < size + 2) break;
        Query q; q.id = NewId(); q.client = c.id; q.wire.assign(c.in.begin() + 2, c.in.begin() + 2 + size);
        c.in.erase(c.in.begin(), c.in.begin() + 2 + size); Submit(std::move(q));
      }
    }
    if ((ev & POLLOUT) && !c.out.empty()) {
      int sent = net::Send(c.fd, c.out.data(), c.out.size());
      if (sent > 0) { c.out.erase(c.out.begin(), c.out.begin() + sent); c.last = DnsNow(); }
      else if (sent < 0 && !net::SocketWouldBlock(net::LastSocketError())) dead = true;
    }
    if (c.in.size() > 65537 || c.out.size() > 262144 || DnsNow() - c.last > 30000) dead = true;
    if (dead) {
      for (auto q = queries_.begin(); q != queries_.end();) {
        if (q->second.client == c.id) { CloseQuery(&q->second); q = queries_.erase(q); }
        else ++q;
      }
      net::CloseSocket(c.fd); it = clients_.erase(it);
    } else ++it;
  }
  for (auto it = queries_.begin(); it != queries_.end();) {
    Query& q = it->second;
    if (q.done) {
      if (q.client >= 0) it = queries_.erase(it); else ++it;
      continue;
    }
    const short ev = (q.fd != net::kInvalidSocket) ? DnsEvents(fds, q.fd) : 0;
    bool failed = false;
    if (q.tunnel) {
      net::PollFd pfd = {};
      pfd.fd = q.fd;
      pfd.events = static_cast<short>(POLLIN | POLLOUT);
      pfd.revents = ev;
      q.tunnel->Drive(pfd);
      if (q.tunnel->Dead()) {
        failed = true;
      }
      q.fd = q.tunnel->Fd();
    } else if (q.state != kUdp && (ev & (POLLERR | POLLHUP | POLLNVAL))) {
      failed = true;
    }
    if (!failed) {
      switch (q.state) {
        case kUdp: {
          if (ev & POLLIN) {
            std::uint8_t buf[65535]; int got = net::Recv(q.fd, buf, sizeof(buf));
            std::string name;
            if (got >= 12 && (buf[2] & 0x80) && buf[0] == q.wire[0] && buf[1] == q.wire[1] &&
                route::ParseQueryName(buf, got, &name) && _stricmp(name.c_str(), q.name.c_str()) == 0 &&
                route::QueryType(buf, got) == route::QueryType(q.wire.data(), q.wire.size())) {
              if (route::IsTruncated(buf, got)) {
                q.retry_tcp = true;
                if (q.address > 0) --q.address;
                if (!Start(&q)) failed = true;
              } else {
                HandleAnswer(&q, std::vector<std::uint8_t>(buf, buf + got));
              }
            }
          }
          break;
        }
        case kTcpConnect: {
          if (q.tunnel) {
            if (q.tunnel->Ready()) {
              if (!StepConnect(&q, ev)) failed = true;
            }
          } else if (ev & (POLLOUT | POLLERR)) {
            if (!StepConnect(&q, ev)) failed = true;
          }
          break;
        }
        case kTlsHandshake: {
          if (ev != 0 || (q.tunnel && q.tunnel->WantRead())) {
            if (!StepHandshake(&q)) failed = true;
          }
          break;
        }
        case kStreamWrite: {
          if ((ev & POLLOUT) || (q.tunnel && q.tunnel->CanWriteApp())) {
            if (!StepWrite(&q)) failed = true;
          }
          break;
        }
        case kStreamRead: {
          bool need_read = (ev & POLLIN) != 0;
#if defined(PCLI_HAS_TLS_CLIENT)
          if (q.tls && q.tls->Pending()) need_read = true;
#endif
          if (q.tunnel && q.tunnel->WantRead()) need_read = true;
          if (need_read) {
            if (!StepRead(&q)) failed = true;
          }
          break;
        }
        default: break;
      }
    }
    if (failed || (!q.done && DnsNow() >= q.expires)) {
      if (!Start(&q)) NextFallback(&q);
    }
    if (q.done && q.client >= 0) it = queries_.erase(it); else ++it;
  }
}
int DnsService::WaitMs() const {
  const std::uint64_t now = DnsNow();
  int min_wait = -1;
  for (const auto& p : queries_) {
    const Query& q = p.second;
    if (q.done) continue;
#if defined(PCLI_HAS_TLS_CLIENT)
    if (q.tls && q.tls->Pending()) return 0;
#endif
    if (q.tunnel && q.tunnel->WantRead()) return 0;
    int wait = 0;
    if (q.expires > now) wait = static_cast<int>(q.expires - now);
    if (min_wait < 0 || wait < min_wait) min_wait = wait;
  }
  return min_wait;
}
int AskDns(route::Table* table, const std::vector<std::uint8_t>& query) {
  return active_dns ? active_dns->Ask(table, query, false) : -1;
}
int TakeDns(int id, std::vector<std::uint8_t>* answer) {
  return active_dns ? active_dns->Take(id, answer) : -1;
}
void CancelDns(int id) { if (active_dns) active_dns->Cancel(id); }
int AskRealA(route::Table* table, const std::string& name) {
  std::vector<std::uint8_t> query;
  return active_dns && route::WriteQuery(name, 1, &query) ? active_dns->Ask(table, query, true) : -1;
}
int TakeRealA(int id, std::uint32_t* address) {
  if (!address) return -1;
  std::vector<std::uint8_t> answer;
  const int result = active_dns ? active_dns->Take(id, &answer) : -1;
  if (result == 1) {
    *address = 0; std::vector<std::uint32_t> ips;
    if (!answer.empty() && route::CollectA(answer.data(), answer.size(), nullptr, &ips))
      for (auto ip : ips) if (ip && !active_dns->IsFake(ip)) { *address = ip; break; }
  }
  return result;
}
void CancelRealA(int id) { CancelDns(id); }
namespace {
std::uint64_t MonoUs() {
  return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count());
}

bool Flush(stack::netstack::Host* host, tun::Device* device, bool* blocked) {
  *blocked = false;
  const std::uint8_t* data = nullptr;
  std::size_t size = 0;
  for (unsigned i = 0; i < 64 && host->Front(&data, &size); ++i) {
    const Result<std::size_t> sent = device->Write(data, size);
    if (!sent.Ok()) {
      if (sent.Error() == std::errc::resource_unavailable_try_again) {
        *blocked = true;
        return true;
      }
      std::cerr << "TUN write failed: " << sent.Error().message() << "\n";
      return false;
    }
    if (sent.Value() != size) {
      std::cerr << "TUN short packet write\n";
      return false;
    }
    host->PopFront();
  }
  if (host->Front(&data, &size)) *blocked = true;
  return true;
}

bool AcceptDestination(const std::uint8_t* destination, const DataPlaneOptions& options,
                       route::Table* table) {
  std::uint32_t destination_be;
  std::memcpy(&destination_be, destination, sizeof(destination_be));
  if (table->FakeIpEnabled() && table->IsFakeIp(destination_be)) return true;
  if (!options.auto_route) return destination_be == options.target_be;
  // 排除非单播、TUN/测试网段和现有接口前缀导出的定向广播。
  if (destination[0] == 0 || destination[0] == 127 || destination[0] >= 224 ||
      (destination[0] == 198 && (destination[1] & 0xfe) == 18) ||
      destination_be == options.local_be) return false;
  return std::find(options.broadcasts_be.begin(), options.broadcasts_be.end(),
                   destination_be) == options.broadcasts_be.end();
}
// CPE icmp_direct sends echo out the physical egress and writes the reply
// back into TUN. Windows previously dropped protocol 1, so ping to a public
// IP captured by auto-route never returned. Echo is not carried by proxy
// outbounds; reject/fake-ip still drop.
class EchoDirect {
 public:
  ~EchoDirect() { Close(); }
  void OnFrame(tun::Device* device, route::Table* table, const std::string& egress,
               const std::uint8_t* frame, std::size_t length) {
    if (length < 28 || (frame[0] >> 4) != 4 || frame[9] != 1) return;
    if ((frame[6] & 0x3fu) != 0 || frame[7] != 0) return;
    const std::size_t iph = (frame[0] & 0x0fu) * 4u;
    const std::size_t tot =
        (static_cast<std::size_t>(frame[2]) << 8) | static_cast<std::size_t>(frame[3]);
    if (iph < 20 || tot < iph + 8 || tot > length) return;
    const std::uint8_t* icmp = frame + iph;
    const std::size_t icmp_n = tot - iph;
    if (icmp[0] != 8 || icmp_n > kMax) return;
    std::uint32_t src = 0;
    std::uint32_t dst = 0;
    std::memcpy(&src, frame + 12, 4);
    std::memcpy(&dst, frame + 16, 4);
    if (table != nullptr) {
      const route::Decision d = table->DecideDest(dst);
      if (!d.allow || d.type != "direct") return;
    }
    if (stack::DirectMustNotDial(table, dst)) return;
    if (!Ensure(egress)) return;
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = dst;
    if (sendto(fd_, reinterpret_cast<const char*>(icmp), static_cast<int>(icmp_n), 0,
               reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != static_cast<int>(icmp_n)) {
      if (!send_failed_) {
        send_failed_ = true;
        std::cerr << "icmp echo send failed error=" << net::LastSocketError() << "\n";
      }
      return;
    }
    if (pending_.size() >= 64) pending_.erase(pending_.begin());
    Echo echo;
    echo.client = src;
    echo.dest = dst;
    echo.id = static_cast<std::uint16_t>((icmp[4] << 8) | icmp[5]);
    echo.seq = static_cast<std::uint16_t>((icmp[6] << 8) | icmp[7]);
    echo.at = GetTickCount64();
    pending_.push_back(echo);
    (void)device;
  }
  void FillPoll(std::vector<net::PollFd>* fds) {
    if (fd_ == net::kInvalidSocket || pending_.empty()) return;
    net::PollFd fd = {};
    fd.fd = fd_;
    fd.events = POLLIN;
    fds->push_back(fd);
  }
  void Dispatch(tun::Device* device, const std::vector<net::PollFd>& fds) {
    if (fd_ == net::kInvalidSocket) return;
    bool ready = false;
    for (std::size_t i = 0; i < fds.size(); ++i) {
      if (fds[i].fd == fd_ && (fds[i].revents & (POLLIN | POLLERR)) != 0) ready = true;
    }
    if (!ready) return;
    for (;;) {
      std::uint8_t buf[2048];
      sockaddr_in from = {};
      int from_len = sizeof(from);
      const int got = recvfrom(fd_, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                               reinterpret_cast<sockaddr*>(&from), &from_len);
      if (got < 0) break;
      if (got < 8) continue;
      const std::uint8_t* icmp = buf;
      int icmp_n = got;
      if ((buf[0] >> 4) == 4 && got >= 28 && buf[9] == 1) {
        const int iph = (buf[0] & 0x0f) * 4;
        if (iph >= 20 && got >= iph + 8) {
          icmp = buf + iph;
          icmp_n = got - iph;
        }
      }
      if (icmp[0] != 0 || icmp_n < 8) continue;
      const std::uint16_t id = static_cast<std::uint16_t>((icmp[4] << 8) | icmp[5]);
      const std::uint16_t seq = static_cast<std::uint16_t>((icmp[6] << 8) | icmp[7]);
      const Echo* echo = nullptr;
      for (std::size_t i = pending_.size(); i > 0; --i) {
        if (pending_[i - 1].dest == from.sin_addr.s_addr &&
            pending_[i - 1].id == id && pending_[i - 1].seq == seq) {
          echo = &pending_[i - 1];
          break;
        }
      }
      if (echo == nullptr) continue;
      WriteReply(device, *echo, icmp, static_cast<std::size_t>(icmp_n));
      const std::uint32_t drop_dest = echo->dest;
      const std::uint16_t drop_id = echo->id;
      const std::uint16_t drop_seq = echo->seq;
      pending_.erase(std::remove_if(pending_.begin(), pending_.end(),
                                    [&](const Echo& item) {
                                      return item.dest == drop_dest && item.id == drop_id &&
                                             item.seq == drop_seq;
                                    }),
                     pending_.end());
    }
  }
  void Reap() {
    const ULONGLONG now = GetTickCount64();
    pending_.erase(std::remove_if(pending_.begin(), pending_.end(),
                                  [&](const Echo& item) { return now - item.at > 10000; }),
                   pending_.end());
  }

 private:
  struct Echo {
    std::uint32_t client;
    std::uint32_t dest;
    std::uint16_t id;
    std::uint16_t seq;
    ULONGLONG at;
  };
  enum { kMax = 1472 };
  bool Ensure(const std::string& egress) {
    if (fd_ != net::kInvalidSocket) return true;
    if (failed_) return false;
    const net::Socket fd = net::CreateSocket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd == net::kInvalidSocket || !net::BindSocketEgress(fd, egress)) {
      if (fd != net::kInvalidSocket) net::CloseSocket(fd);
      failed_ = true;
      std::cerr << "icmp echo socket failed error=" << net::LastSocketError()
                << "; public ping unavailable\n";
      return false;
    }
    fd_ = fd;
    std::cout << "icmp echo direct egress=" << egress << "\n";
    return true;
  }
  void Close() {
    if (fd_ != net::kInvalidSocket) net::CloseSocket(fd_);
    fd_ = net::kInvalidSocket;
  }
  static void WriteU16(std::uint8_t* p, std::uint16_t value) {
    p[0] = static_cast<std::uint8_t>(value >> 8);
    p[1] = static_cast<std::uint8_t>(value);
  }
  static std::uint16_t Csum(const std::uint8_t* p, std::size_t n) {
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i + 1 < n; i += 2)
      sum += (static_cast<std::uint32_t>(p[i]) << 8) | p[i + 1];
    if ((n & 1u) != 0) sum += static_cast<std::uint32_t>(p[n - 1]) << 8;
    while ((sum >> 16) != 0) sum = (sum & 0xffffu) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum);
  }
  static void WriteReply(tun::Device* device, const Echo& echo, const std::uint8_t* icmp,
                         std::size_t n) {
    if (device == nullptr || n < 8 || n > kMax) return;
    std::uint8_t pkt[20 + kMax];
    std::memset(pkt, 0, 20 + n);
    pkt[0] = 0x45;
    pkt[8] = 64;
    pkt[9] = 1;
    WriteU16(pkt + 2, static_cast<std::uint16_t>(20 + n));
    std::memcpy(pkt + 12, &echo.dest, 4);
    std::memcpy(pkt + 16, &echo.client, 4);
    WriteU16(pkt + 10, Csum(pkt, 20));
    std::memcpy(pkt + 20, icmp, n);
    pkt[24] = static_cast<std::uint8_t>(echo.id >> 8);
    pkt[25] = static_cast<std::uint8_t>(echo.id);
    pkt[26] = static_cast<std::uint8_t>(echo.seq >> 8);
    pkt[27] = static_cast<std::uint8_t>(echo.seq);
    pkt[22] = 0;
    pkt[23] = 0;
    WriteU16(pkt + 22, Csum(pkt + 20, n));
    (void)device->Write(pkt, 20 + n);
  }
  net::Socket fd_ = net::kInvalidSocket;
  bool failed_ = false;
  bool send_failed_ = false;
  std::vector<Echo> pending_;
};

bool Drain(tun::Device* device, stack::netstack::Host* host, stack::UdpDirect* udp,
           stack::WgHub* wg, EchoDirect* icmp, const DataPlaneOptions& options,
           route::Table* table, bool* more) {
  if (more != nullptr) *more = false;
  std::uint8_t frame[65535];
  for (unsigned i = 0; i < 64; ++i) {
    const Result<std::size_t> read = device->Read(frame, sizeof(frame));
    if (!read.Ok()) {
      if (read.Error() == std::errc::resource_unavailable_try_again) return true;
      std::cerr << "TUN read failed: " << read.Error().message() << "\n";
      return false;
    }
    if (read.Value() < 20 || (frame[0] >> 4) != 4) continue;
    if (wg != nullptr && wg->Active() && wg->Divert(frame, read.Value())) continue;
    if (!AcceptDestination(frame + 16, options, table)) continue;
    if (frame[9] == 1) {
      if (icmp != nullptr) icmp->OnFrame(device, table, options.egress, frame, read.Value());
      continue;
    }
    if (frame[9] == 6) host->Input(frame, read.Value());
    else if (frame[9] == 17) udp->OnFrame(device, frame, read.Value());
  }
  if (more != nullptr) *more = true;
  return true;
}

stack::netstack::HostOpt HostOptions(route::Table* table, const std::string& egress) {
  stack::netstack::HostOpt opt;
  opt.rules = table;
  opt.egress = egress;
  opt.max_conn = table->MaxConn();
  const int mtu = table->InboundMtu() == 0 ? 1500 : table->InboundMtu();
  opt.mss = std::max(536, mtu - 40);
  opt.pool_bytes = table->NetstackPool();
  opt.conn_bytes = table->NetstackConn();
  opt.busy_rwnd = table->NetstackBusyRwnd();
  if (table->TcpCongestion() == "reno") opt.cong = stack::netstack::kCongReno;
  if (table->TcpCongestion() == "bbr") opt.cong = stack::netstack::kCongBbr;
  return opt;
}

int NetworkStatus(tun::Device* device, const DataPlaneOptions& options) {
  if (options.network_monitor == nullptr) return 0;
  const DWORD state = WaitForSingleObject(options.network_monitor->Event(), 0);
  if (state == WAIT_TIMEOUT) return 0;
  if (state != WAIT_OBJECT_0) {
    std::cerr << "network notification wait failed error=" << GetLastError() << "\n";
    return 1;
  }
  bool changed = false;
  const DWORD error = options.network_monitor->Check(
      *options.egress_request, *options.egress_state, device->NativeLuid(), true, &changed);
  if (error != NO_ERROR) {
    std::cerr << "network snapshot query failed error=" << error << "\n";
    return 1;
  }
  return changed ? kDataPlaneNetworkChanged : 0;
}
}  // namespace
DataPlane::DataPlane() = default;
DataPlane::~DataPlane() = default;


bool DataPlane::Open(route::Table* table, const DataPlaneOptions& options) {
  if (options.auto_route ? (options.target_be != 0 || options.local_be == 0) :
                          options.target_be == 0) {
    std::cerr << "Windows TUN needs either one explicit IPv4 target or auto-route with a local IPv4 address\n";
    return false;
  }
  if ((options.network_monitor != nullptr &&
       (!options.auto_route || options.egress_request == nullptr || options.egress_state == nullptr)) ||
      (options.network_monitor == nullptr &&
       (options.egress_request != nullptr || options.egress_state != nullptr))) {
    std::cerr << "network monitor needs an auto-route egress snapshot\n";
    return false;
  }
  table_ = table;
  options_ = options;
  if (!host_.Open(HostOptions(table, options.egress))) {
    std::cerr << "netstack open failed\n";
    return false;
  }
  host_.AttachUdp(&udp_);
  host_.BindMixed(&mixed_);
  udp_.SetRoute(table);
  udp_.SetEgress(options.egress);
  udp_.SetMaxFlows(table->MaxUdp());
  udp_.SetIdleMs(table->UdpTimeoutSec() * 1000);
  mixed_.SetEgress(options.egress);
  dns_.reset(new DnsService());
  if (!mixed_.Open(table) || !wait_.Ok() ||
      !dns_->Open(table, options.egress,
#if defined(PCLI_HAS_HYSTERIA2)
                  host_.Hy2Pool(),
#else
                  nullptr,
#endif
#if defined(PCLI_HAS_HY2MESH)
                  host_.Hy2mPool(),
#else
                  nullptr,
#endif
#if defined(PCLI_HAS_TUIC)
                  host_.TuicPool()
#else
                  nullptr
#endif
                 )) {
    return false;
  }
  if (options.device != nullptr) {
    stack::WgHubOpt wo;
    wo.device = options.device;
    wo.egress = options.egress;
    wo.skip_src_be = options.local_be;
    if (!wg_.Open(table, wo)) {
      std::cerr << "wireguard open failed\n";
      return false;
    }
  }
  return true;
}

int DataPlane::Run(tun::Device* device, HANDLE stop, ReloadControl* reload) {
  stack::V6EdgeGuard v6_edge(device, table_);
  const DataPlaneOptions& options = options_;
  stack::netstack::Host& host = host_;
  stack::UdpDirect& udp = udp_;
  stack::MixedInbound& mixed = mixed_;
  NetworkWait& wait = wait_;
  stack::WgHub& wg = wg_;
  if (!wg.Active() && table_ != nullptr && table_->WgCount() > 0) {
    stack::WgHubOpt wo;
    wo.device = device;
    wo.egress = options.egress;
    wo.skip_src_be = options.local_be;
    if (!wg.Open(table_, wo)) {
      std::cerr << "wireguard open failed\n";
      return 1;
    }
  }
  const std::uint64_t start_ms = GetTickCount64();
  if (options.deadline_ms != 0 && start_ms >= options.deadline_ms) return 0;
  const std::uint64_t started = MonoUs();
  const std::uint64_t deadline = options.deadline_ms != 0 ?
      started + (options.deadline_ms - start_ms) * 1000 :
      options.timeout_seconds == 0 ? 0 :
      started + static_cast<std::uint64_t>(options.timeout_seconds) * 1000000;
  std::vector<net::PollFd> sockets;
  EchoDirect icmp;
  std::cout << "netstack ready device=" << device->Name() << " egress=" << options.egress
            << " workers=1 gso=off\n";
  int result = 0;
  while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
    if (stack::StopRequested()) break;
    if (reload != nullptr && reload->Poll()) { result = kDataPlaneReload; break; }
    if (options.dns_guard != nullptr &&
        WaitForSingleObject(options.dns_guard, 0) != WAIT_TIMEOUT) {
      std::cerr << "DNS guard exited unexpectedly; stopping TUN before DNS recovery\n";
      return 1;
    }
    const std::uint64_t now = MonoUs();
    if (deadline != 0 && now >= deadline) break;
    host.SetNowUs(now);
    result = NetworkStatus(device, options);
    if (result != 0) break;
    bool more = false;
    if (!Drain(device, &host, &udp, &wg, &icmp, options, table_, &more)) return 1;
    host.Tick();
    udp.Reap();
    icmp.Reap();
    bool blocked = false;
    if (!Flush(&host, device, &blocked)) return 1;
    sockets.clear();
    host.Collect(&sockets);
    const std::size_t host_count = sockets.size();
    udp.AppendPoll(&sockets);
    icmp.FillPoll(&sockets);
    mixed.FillPoll(&sockets);
    dns_->FillPoll(&sockets);
    if (wg.Active()) wg.FillPoll(&sockets);
    if (reload != nullptr) reload->Api().FillPoll(&sockets);
    if (reload != nullptr) FillOwnerWake(&sockets);
    if (device->NativeFd() != net::kInvalidSocket) {
      net::PollFd input = {};
      input.fd = device->NativeFd();
      input.events = POLLIN;
      sockets.push_back(input);
    }
    int timeout = more ? 0 : (blocked ? 1 : 200);
    const int host_wait = host.WaitMs();
    const int mixed_wait = mixed.WaitMs();
    if (host_wait >= 0) timeout = std::min(timeout, host_wait);
    if (mixed_wait >= 0) timeout = std::min(timeout, mixed_wait);
    if (dns_ != nullptr) {
      const int dns_wait = dns_->WaitMs();
      if (dns_wait >= 0) timeout = std::min(timeout, dns_wait);
    }
    if (wg.Active()) {
      const int wg_wait = wg.WaitMs();
      if (wg_wait >= 0) timeout = std::min(timeout, wg_wait);
    }
    if (reload != nullptr) reload->Api().ClampWait(&timeout);
    if (deadline != 0) {
      const std::uint64_t current = MonoUs();
      if (current >= deadline) break;
      timeout = std::min(timeout, static_cast<int>((deadline - current + 999) / 1000));
    }
    if (!wait.Wait(&sockets, device->NativeReadEvent(), stop, static_cast<DWORD>(timeout),
                   options.network_monitor == nullptr ? nullptr : options.network_monitor->Event())) {
      std::cerr << "Windows network wait failed Win32=" << GetLastError()
                << " WSA=" << net::LastSocketError() << "\n";
      return 1;
    }
    if (reload != nullptr) stack::DrainStopWake();
    if (WaitForSingleObject(stop, 0) == WAIT_OBJECT_0) break;
    result = NetworkStatus(device, options);
    if (result != 0) break;
    host.SetNowUs(MonoUs());
    host.Drive(host_count == 0 ? nullptr : &sockets[0], host_count);
    udp.Dispatch(device, sockets);
    icmp.Dispatch(device, sockets);
    mixed.Dispatch(sockets);
    dns_->Drive(sockets);
    if (wg.Active()) wg.Dispatch(sockets);
    if (reload != nullptr) reload->Api().Drive(sockets);
  }
  stack::netstack::Host::TcpSnap tcp;
  host.FillTcpSnap(&tcp);
  std::uint64_t udp_up = 0;
  std::uint64_t udp_down = 0;
  udp.FillBytes(&udp_up, &udp_down);
  std::cout << "netstack bytes tcp_up=" << tcp.bytes_up << " tcp_down=" << tcp.bytes_down
            << " udp_up=" << udp_up << " udp_down=" << udp_down << "\n";
  mixed.DropAll();
  udp.DropAll();
  if (wg.Active()) wg.Close();
  std::cout << "netstack stopped\n";
  return result;
}

int RunDataPlane(tun::Device* device, route::Table* table,
                 const DataPlaneOptions& options, HANDLE stop) {
  DataPlaneOptions opt = options;
  opt.device = device;
  DataPlane plane;
  return plane.Open(table, opt) ? plane.Run(device, stop, nullptr) : 1;
}

}  // namespace windows
}  // namespace pcli
