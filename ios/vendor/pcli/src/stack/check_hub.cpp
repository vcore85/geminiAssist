#include "pcli/stack/check_hub.hpp"
#include "pcli/log.hpp"
#include "pcli/stack/urltest.hpp"

#if !defined(_WIN32)
#include <sys/time.h>
#endif

#include <chrono>

#include <cstdio>
#include <cstring>
#include <iostream>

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

bool HttpOk(const std::string& resp) {
  const std::size_t at = resp.find("HTTP/1.");
  if (at == std::string::npos || resp.size() < at + 10) {
    return false;
  }
  const char code = resp[at + 9];
  return code == '2' || code == '3';
}

void SetNonBlock(net::Socket fd) {
  net::SetSocketNonBlocking(fd);
}

void SendAll(net::Socket fd, const std::string& line) {
  const char* p = line.c_str();
  std::size_t left = line.size();
  while (left > 0) {
    const int n = net::Send(fd, p, left);
    if (n < 0) {
      if (net::SocketInterrupted(net::LastSocketError())) {
        continue;
      }
      break;
    }
    if (n == 0) {
      break;
    }
    p += n;
    left -= static_cast<std::size_t>(n);
  }
}

}  // namespace

CheckHub& CheckHub::Instance() {
  static CheckHub hub;
  return hub;
}

CheckHub::CheckHub()
    : listen_fd_(net::kInvalidSocket),
      table_(0),
      busy_(0),
      pending_fd_(net::kInvalidSocket),
      wait_fd_(net::kInvalidSocket),
      api_wait_fd_(net::kInvalidSocket),
      pending_api_(false),
#if defined(PCLI_HAS_HYSTERIA2)
      hy2_(0),
      hy2_link_(0),
#endif
#if defined(PCLI_HAS_HY2MESH)
      hy2m_(0),
      hy2m_link_(0),
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
      hy2ml_(0),
      hy2ml_link_(0),
#endif
#if defined(PCLI_HAS_TCPMESH)
      tcpmesh_(0),
      tcpmesh_link_(0),
#endif
#if defined(PCLI_HAS_TUIC)
      tuic_(0),
      tuic_link_(0),
#endif
      client_fd_(net::kInvalidSocket),
      kind_(0),
      t0_ms_(0),
      unified_(false),
      first_ms_(-1),
      deadline_ms_(0),
      accept_ms_(0) {
}

CheckHub::~CheckHub() { Stop(); }

bool CheckHub::Active() const { return ListenFd() != net::kInvalidSocket; }

net::Socket CheckHub::ListenFd() const {
  std::lock_guard<std::mutex> lock(mu_);
  return listen_fd_;
}

void CheckHub::SetEgress(const std::string& egress) {
  std::lock_guard<std::mutex> lock(mu_);
  egress_ = egress;
}

#if defined(PCLI_HAS_HYSTERIA2)
void CheckHub::SetHy2Pool(hy2::Pool* pool) {
  std::lock_guard<std::mutex> lock(mu_);
  hy2_ = pool;
}
#endif
#if defined(PCLI_HAS_HY2MESH)
void CheckHub::SetHy2mPool(hy2m::Pool* pool) {
  std::lock_guard<std::mutex> lock(mu_);
  hy2m_ = pool;
}
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
void CheckHub::SetHy2mlPool(hy2ml::Pool* pool) {
  std::lock_guard<std::mutex> lock(mu_);
  hy2ml_ = pool;
}
#endif
#if defined(PCLI_HAS_TCPMESH)
void CheckHub::SetTcpMeshPool(tcpmesh::Pool* pool) {
  std::lock_guard<std::mutex> lock(mu_);
  tcpmesh_ = pool;
}
#endif
#if defined(PCLI_HAS_TUIC)
void CheckHub::SetTuicPool(tuic::Pool* pool) {
  std::lock_guard<std::mutex> lock(mu_);
  tuic_ = pool;
}
#endif

void CheckHub::ReplyClose(net::Socket fd, const char* reason) {
  if (fd == net::kInvalidSocket) {
    return;
  }
  ProbeTarget unused;
  TakeTarget(fd, &unused);
  char buf[64];
  std::snprintf(buf, sizeof(buf), "fail=%s\n", reason != 0 ? reason : "err");
  SendAll(fd, buf);
  net::CloseSocket(fd);
}

void CheckHub::ReapStalePending() {
  // 持锁清理尚未开流的请求，避免超时后仍占探测槽。
  if (pending_fd_ == net::kInvalidSocket || accept_ms_ <= 0) {
    return;
  }
  if (NowMs() < accept_ms_ + kProbeMs) {
    return;
  }
  ReplyClose(pending_fd_, "timeout");
  pending_fd_ = net::kInvalidSocket;
  if (kind_ == 0 && client_fd_ == net::kInvalidSocket) {
    busy_ = 0;
    accept_ms_ = 0;
    PromoteWait();
  }
}

void CheckHub::PromoteWait() {
  if (busy_ != 0) {
    return;
  }
  // WebUI 的候先走，面板测速其后；两边各有一槽，互不顶替。
  if (wait_fd_ != net::kInvalidSocket) {
    pending_fd_ = wait_fd_;
    wait_fd_ = net::kInvalidSocket;
    pending_api_ = false;
  } else if (api_wait_fd_ != net::kInvalidSocket) {
    pending_fd_ = api_wait_fd_;
    api_wait_fd_ = net::kInvalidSocket;
    pending_api_ = true;
  } else {
    return;
  }
  busy_ = 1;
  accept_ms_ = NowMs();
}

void CheckHub::ClearPools() {
  std::lock_guard<std::mutex> lock(mu_);
  Abort("reset");
  ReplyClose(pending_fd_, "reset");
  pending_fd_ = net::kInvalidSocket;
  ReplyClose(wait_fd_, "reset");
  wait_fd_ = net::kInvalidSocket;
  ReplyClose(api_wait_fd_, "reset");
  api_wait_fd_ = net::kInvalidSocket;
  busy_ = 0;
  accept_ms_ = 0;
#if defined(PCLI_HAS_HYSTERIA2)
  hy2_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml_ = 0;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh_ = 0;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic_ = 0;
#endif
  egress_.clear();
}

bool CheckHub::WantsTick() const {
  std::lock_guard<std::mutex> lock(mu_);
  return pending_fd_ != net::kInvalidSocket || wait_fd_ != net::kInvalidSocket ||
         api_wait_fd_ != net::kInvalidSocket || kind_ != 0;
}

bool CheckHub::BindListen() {
  // 重绑 listen：清 pending/在测，但保留 table_（Stop 会清零，曾导致恒 no-table）。
  Abort("rebind");
  ReplyClose(pending_fd_, "rebind");
  pending_fd_ = net::kInvalidSocket;
  ReplyClose(wait_fd_, "rebind");
  wait_fd_ = net::kInvalidSocket;
  ReplyClose(api_wait_fd_, "rebind");
  api_wait_fd_ = net::kInvalidSocket;
  if (listen_fd_ != net::kInvalidSocket) {
    net::CloseSocket(listen_fd_);
    listen_fd_ = net::kInvalidSocket;
  }
  busy_ = 0;
  accept_ms_ = 0;
  const net::Socket fd = net::CreateSocket(AF_INET, SOCK_STREAM);
  if (fd == net::kInvalidSocket) {
    PCLI_LOG_ERROR << "check-hub socket failed error=" << net::LastSocketError();
    return false;
  }
  const int on = 1;
  net::SetSocketOption(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<std::uint16_t>(kPort));
  if (::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
    net::CloseSocket(fd);
    return false;
  }
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    PCLI_LOG_ERROR << "check-hub bind 127.0.0.1:" << kPort << " error=" << net::LastSocketError();
    net::CloseSocket(fd);
    return false;
  }
  if (::listen(fd, 4) != 0) {
    PCLI_LOG_ERROR << "check-hub listen failed error=" << net::LastSocketError();
    net::CloseSocket(fd);
    return false;
  }
  SetNonBlock(fd);
  listen_fd_ = fd;
  PCLI_LOG_INFO << "check-hub listen=127.0.0.1:" << kPort << " pool-probe";
  return true;
}

bool CheckHub::Start(route::Table* table) {
  if (table == 0) {
    Stop();
    return true;
  }
  std::lock_guard<std::mutex> lock(mu_);
  // 先绑 listen 再挂表。BindListen 不再经 Stop 清 table_；顺序仍防回归。
  if (!BindListen()) {
    return false;
  }
  table_ = table;
  return true;
}

void CheckHub::Stop() {
  std::lock_guard<std::mutex> lock(mu_);
  Abort("stop");
  ReplyClose(pending_fd_, "stop");
  pending_fd_ = net::kInvalidSocket;
  ReplyClose(wait_fd_, "stop");
  wait_fd_ = net::kInvalidSocket;
  ReplyClose(api_wait_fd_, "stop");
  api_wait_fd_ = net::kInvalidSocket;
  if (listen_fd_ != net::kInvalidSocket) {
    net::CloseSocket(listen_fd_);
    listen_fd_ = net::kInvalidSocket;
  }
  table_ = 0;
  busy_ = 0;
  accept_ms_ = 0;
}

void CheckHub::FillPoll(std::vector<net::PollFd>* pfds) {
  std::lock_guard<std::mutex> lock(mu_);
  if (pfds == 0 || listen_fd_ == net::kInvalidSocket) {
    return;
  }
  net::PollFd p;
  p.fd = listen_fd_;
  p.events = POLLIN;
  p.revents = 0;
  pfds->push_back(p);
}

bool CheckHub::AcceptOnce() {
  if (listen_fd_ == net::kInvalidSocket) {
    return false;
  }
  const net::Socket cfd = net::AcceptSocket(listen_fd_, 0, 0);
  if (cfd == net::kInvalidSocket) {
    return false;
  }
  SetNonBlock(cfd);
  Enqueue(cfd, false);
  return true;
}

bool CheckHub::TakeTarget(net::Socket fd, ProbeTarget* out) {
  std::map<net::Socket, ProbeTarget>::iterator it = targets_.find(fd);
  if (it == targets_.end()) {
    return false;
  }
  *out = it->second;
  targets_.erase(it);
  return true;
}

void CheckHub::Submit(net::Socket fd, const ProbeTarget& target) {
  if (fd == net::kInvalidSocket) {
    return;
  }
  SetNonBlock(fd);
  std::lock_guard<std::mutex> lock(mu_);
  if (listen_fd_ == net::kInvalidSocket) {
    ReplyClose(fd, "no-hub");
    return;
  }
  targets_[fd] = target;
  Enqueue(fd, true);
}

void CheckHub::Enqueue(net::Socket cfd, bool api) {
  ReapStalePending();
  if (table_ == 0) {
    ReplyClose(cfd, "no-table");
    return;
  }
  if (busy_ == 0) {
    busy_ = 1;
    pending_fd_ = cfd;
    pending_api_ = api;
    accept_ms_ = NowMs();
    return;
  }
  if (api) {
    if (api_wait_fd_ != net::kInvalidSocket) {
      ReplyClose(api_wait_fd_, "replaced");
    }
    api_wait_fd_ = cfd;
    return;
  }
  // busy_ = 上一探测仍占用单飞槽（pending 或 in-flight），非 wire 调度失败。
  if (pending_fd_ != net::kInvalidSocket && !pending_api_ && kind_ == 0 &&
      client_fd_ == net::kInvalidSocket) {
    // 尚未 OpenTcp：最新 UI 点击替换。
    ReplyClose(pending_fd_, "replaced");
    pending_fd_ = cfd;
    accept_ms_ = NowMs();
    return;
  }
  // 在测（或 pending 是面板测速）：入一等候队（已有候则替换），Finish 后升 pending；不立即 fail=busy。
  if (wait_fd_ != net::kInvalidSocket) {
    ReplyClose(wait_fd_, "replaced");
    wait_fd_ = net::kInvalidSocket;
  }
  wait_fd_ = cfd;
}

void CheckHub::Drive(const std::vector<net::PollFd>& pfds) {
  std::lock_guard<std::mutex> lock(mu_);
  if (listen_fd_ == net::kInvalidSocket) {
    return;
  }
  ReapStalePending();
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if (pfds[i].fd == listen_fd_ && (pfds[i].revents & POLLIN) != 0) {
      for (int n = 0; n < 8; ++n) {
        if (!AcceptOnce()) {
          break;
        }
      }
      return;
    }
  }
}

void CheckHub::Finish(const std::string& line) {
#if defined(PCLI_HAS_HYSTERIA2)
  delete hy2_link_;
  hy2_link_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESH)
  delete hy2m_link_;
  hy2m_link_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  delete hy2ml_link_;
  hy2ml_link_ = 0;
#endif
#if defined(PCLI_HAS_TCPMESH)
  delete tcpmesh_link_;
  tcpmesh_link_ = 0;
#endif
#if defined(PCLI_HAS_TUIC)
  delete tuic_link_;
  tuic_link_ = 0;
#endif
  kind_ = 0;
  req_.clear();
  resp_.clear();
  if (client_fd_ != net::kInvalidSocket) {
    ProbeTarget unused;
    TakeTarget(client_fd_, &unused);
    SendAll(client_fd_, line);
    net::CloseSocket(client_fd_);
    client_fd_ = net::kInvalidSocket;
  }
  busy_ = 0;
  accept_ms_ = 0;
  PromoteWait();
}

void CheckHub::Abort(const char* reason) {
  if (kind_ == 0 && client_fd_ == net::kInvalidSocket) {
#if defined(PCLI_HAS_HYSTERIA2)
    delete hy2_link_;
    hy2_link_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESH)
    delete hy2m_link_;
    hy2m_link_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    delete hy2ml_link_;
    hy2ml_link_ = 0;
#endif
#if defined(PCLI_HAS_TCPMESH)
    delete tcpmesh_link_;
    tcpmesh_link_ = 0;
#endif
#if defined(PCLI_HAS_TUIC)
    delete tuic_link_;
    tuic_link_ = 0;
#endif
    return;
  }
  char buf[64];
  std::snprintf(buf, sizeof(buf), "fail=%s\n", reason != 0 ? reason : "err");
  std::string msg(buf);
  if (!msg.empty() && msg.back() == '\n') {
    msg.pop_back();
  }
  PCLI_LOG_DEBUG << "check-hub " << msg;
  Finish(buf);
}

bool CheckHub::StartJob() {
  if (pending_fd_ == net::kInvalidSocket || table_ == 0) {
    return false;
  }
  client_fd_ = pending_fd_;
  pending_fd_ = net::kInvalidSocket;
  ProbeTarget target;
  const bool api = TakeTarget(client_fd_, &target);
  if (!api) {
    target.host = "www.gstatic.com";
    target.path = "/generate_204";
  }
  route::Proxy proxy;
  bool found = false;
  if (api && !target.outbound.empty()) {
    found = table_->FindOutboundProxy(target.outbound, &proxy);
  } else {
    const route::Decision decision = table_->DecideDomain(target.host);
    found = decision.allow && table_->FindProxy(decision.outbound, &proxy);
  }
  if (!found) {
    proxy.password.clear();
    proxy.obfs_password.clear();
    proxy.uuid.clear();
    Abort("no-proxy");
    return false;
  }
  t0_ms_ = NowMs();
  deadline_ms_ = t0_ms_ + (target.timeout_ms > 0 ? target.timeout_ms : kProbeMs);
  req_ = api ? "GET " + target.path + " HTTP/1.1\r\nHost: " + target.host +
                   "\r\nUser-Agent: pcli\r\nConnection: close\r\n\r\n"
             : std::string(kReq);
  resp_.clear();
  kind_ = 0;
  unified_ = api && table_->Api().unified_delay;
  first_ms_ = -1;
  second_req_ = req_;
  if (unified_) {
    req_.replace(req_.find("Connection: close"), 17, "Connection: keep-alive");
  }
  return StartProxy(proxy, target);
}

bool CheckHub::StartProxy(route::Proxy& proxy, const ProbeTarget& target) {

  if (proxy.type == "hysteria2") {
#if defined(PCLI_HAS_HYSTERIA2)
    if (hy2_ == 0) {
      Abort("no-pool");
      return false;
    }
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
    cfg.egress = egress_;
    cfg.server_be = proxy.server_be;
    cfg.port = proxy.port;
    cfg.conns = proxy.conns;
    cfg.ports = proxy.ports;
    cfg.hop_ports = proxy.hop_ports;
    cfg.hop_s = proxy.hop_s;
    cfg.hop_relay = proxy.hop_relay;
    hy2_link_ = hy2_->OpenTcp(cfg, target.host, target.port);
    proxy.password.clear();
    proxy.obfs_password.clear();
    cfg.auth.clear();
    cfg.obfs_password.clear();
    if (hy2_link_ == 0) {
      Abort("dial");
      return false;
    }
    kind_ = 1;
    return true;
#else
    Abort("hy2-off");
    return false;
#endif
  }
  if (proxy.type == "tuic") {
#if defined(PCLI_HAS_TUIC)
    if (tuic_ == 0) {
      Abort("no-pool");
      return false;
    }
    tuic::Cfg cfg;
    cfg.uuid = proxy.uuid;
    cfg.mpq = proxy.mpq;
    cfg.mpq_upstream = proxy.mpq_upstream;
    cfg.password = proxy.password;
    cfg.sni = proxy.sni;
    cfg.ca_file = proxy.ca_file;
    cfg.alpn = proxy.alpn;
    cfg.insecure = proxy.insecure;
    cfg.egress = egress_;
    cfg.server_be = proxy.server_be;
    cfg.port = proxy.port;
    cfg.udp_mode = (proxy.method == "quic") ? 1 : 0;
    cfg.conns = proxy.conns;
    cfg.ports = proxy.ports;
    tuic_link_ = tuic_->OpenTcp(cfg, target.host, target.port);
    proxy.password.clear();
    proxy.uuid.clear();
    cfg.password.clear();
    cfg.uuid.clear();
    if (tuic_link_ == 0) {
      Abort("dial");
      return false;
    }
    kind_ = 2;
    return true;
#else
    Abort("tuic-off");
    return false;
#endif
  }
  return StartMeshProxy(proxy, target);
}

bool CheckHub::StartMeshProxy(route::Proxy& proxy, const ProbeTarget& target) {
  if (proxy.type == "hysteria2mesh") {
#if defined(PCLI_HAS_HY2MESH)
    if (hy2m_ == 0) {
      Abort("no-pool");
      return false;
    }
    hy2m::Cfg cfg;
    cfg.auth = proxy.password;
    cfg.obfs = proxy.obfs_password;
    cfg.alpn = proxy.alpn;
    cfg.cc = proxy.cc;
    cfg.rx_bps = proxy.rx_bps;
    cfg.tx_bps = proxy.tx_bps;
    cfg.sni = proxy.sni;
    cfg.ca_file = proxy.ca_file;
    cfg.insecure = proxy.insecure;
    cfg.egress = egress_;
    cfg.server_be = proxy.server_be;
    cfg.port = proxy.port;
    cfg.ports = proxy.ports;
    cfg.paths = proxy.paths;
    cfg.paths_up = proxy.paths_up;
    cfg.paths_down = proxy.paths_down;
    cfg.flow_paths = proxy.flow_paths;
    cfg.transport_mode = proxy.transport_mode;
    cfg.relay_ports = proxy.relay_ports;
    cfg.sessions = proxy.hy2m_sessions;
    cfg.mp = proxy.mesh_mp;
    cfg.hop_us = proxy.hop_s > 0 ? static_cast<std::uint64_t>(proxy.hop_s) * 1000000ull : 0;
    for (std::size_t i = 0; i < proxy.mesh_up.size(); ++i) {
      hy2m::Dest d;
      d.ip_be = proxy.mesh_up[i].ip_be;
      d.port = proxy.mesh_up[i].port;
      cfg.up.push_back(d);
    }
    for (std::size_t i = 0; i < proxy.mesh_down.size(); ++i) {
      hy2m::Dest d;
      d.ip_be = proxy.mesh_down[i].ip_be;
      d.port = proxy.mesh_down[i].port;
      cfg.down.push_back(d);
    }
    hy2m_link_ = hy2m_->OpenTcp(cfg, target.host, target.port);
    proxy.password.clear();
    proxy.obfs_password.clear();
    cfg.auth.clear();
    cfg.obfs.clear();
    if (hy2m_link_ == 0) {
      Abort("dial");
      return false;
    }
    kind_ = 3;
    return true;
#else
    Abort("hy2m-off");
    return false;
#endif
  }
  if (proxy.type == "hy2meshlite") {
#if defined(PCLI_HAS_HY2MESHLITE)
    if (hy2ml_ == 0) {
      Abort("no-pool");
      return false;
    }
    hy2ml::Cfg cfg;
    cfg.auth = proxy.password;
    cfg.egress = egress_;
    cfg.server_be = proxy.server_be;
    cfg.port = proxy.port;
    cfg.paths = proxy.paths;
    cfg.paths_up = proxy.paths_up;
    cfg.paths_down = proxy.paths_down;
    cfg.sessions = proxy.hy2m_sessions;
    cfg.hop_us = proxy.hop_s > 0 ? static_cast<std::uint64_t>(proxy.hop_s) * 1000000ull : 0;
    cfg.fec_auto = proxy.mesh_fec;
    for (std::size_t i = 0; i < proxy.mesh_up.size(); ++i) {
      hy2ml::Dest d;
      d.ip_be = proxy.mesh_up[i].ip_be;
      d.port = proxy.mesh_up[i].port;
      cfg.up.push_back(d);
    }
    for (std::size_t i = 0; i < proxy.mesh_down.size(); ++i) {
      hy2ml::Dest d;
      d.ip_be = proxy.mesh_down[i].ip_be;
      d.port = proxy.mesh_down[i].port;
      cfg.down.push_back(d);
    }
    hy2ml_link_ = hy2ml_->OpenTcp(cfg, target.host, target.port);
    proxy.password.clear();
    cfg.auth.clear();
    if (hy2ml_link_ == 0) {
      Abort("dial");
      return false;
    }
    kind_ = 4;
    return true;
#else
    Abort("hy2ml-off");
    return false;
#endif
  }
  if (proxy.type == "tcpmesh") {
#if defined(PCLI_HAS_TCPMESH)
    if (tcpmesh_ == 0) {
      Abort("no-pool");
      return false;
    }
    tcpmesh::ClientCfg cfg = proxy.tcpmesh_cfg;
    if (cfg.egress.empty()) {
      cfg.egress = egress_;
    }
    tcpmesh_link_ = tcpmesh_->OpenTcp(cfg, target.host, target.port);
    proxy.tcpmesh_cfg.auth.clear();
    cfg.auth.clear();
    if (tcpmesh_link_ == 0) {
      Abort("dial");
      return false;
    }
    kind_ = 5;
    return true;
#else
    Abort("tcpmesh-off");
    return false;
#endif
  }
  proxy.password.clear();
  proxy.obfs_password.clear();
  proxy.uuid.clear();
#if defined(PCLI_HAS_TCPMESH)
  proxy.tcpmesh_cfg.auth.clear();
#endif
  Abort("unsupported");
  return false;
}

void CheckHub::FinishMs(int took) {
  char line[64];
  std::snprintf(line, sizeof(line), "ms=%d\n", took <= 0 ? 1 : took);
  Finish(line);
}

bool CheckHub::ProbeAnswered() {
  if (!HttpOk(resp_)) {
    return false;
  }
  const int took = static_cast<int>(NowMs() - t0_ms_);
  if (unified_ && first_ms_ < 0) {
    const int done = HttpKeepAliveDone(resp_);
    if (done == 0) {
      return false;
    }
    if (done > 0) {
      first_ms_ = took <= 0 ? 1 : took;
      req_ = second_req_;
      resp_.clear();
      t0_ms_ = NowMs();
      return false;
    }
  }
  FinishMs(took);
  return true;
}

void CheckHub::StepJob() {
  if (kind_ == 0) {
    return;
  }
  if (NowMs() >= deadline_ms_) {
    if (first_ms_ > 0) {
      FinishMs(first_ms_);
    } else {
      Abort("timeout");
    }
    return;
  }

#if defined(PCLI_HAS_HYSTERIA2)
  if (kind_ == 1 && hy2_link_ != 0) {
    if (hy2_link_->Failed()) {
      Abort("dead");
      return;
    }
    if (hy2_link_->Ready() && !req_.empty()) {
      const int n = hy2_link_->Write(
          reinterpret_cast<const std::uint8_t*>(req_.data()), req_.size());
      if (n > 0) {
        req_.erase(0, static_cast<std::size_t>(n));
      }
    }
    unsigned char buf[512];
    for (;;) {
      const int n = hy2_link_->Read(buf, sizeof(buf));
      if (n <= 0) {
        break;
      }
      resp_.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
    }
    if (ProbeAnswered()) {
      return;
    }
    if (req_.empty() && hy2_link_->PeerFin()) {
      if (first_ms_ > 0) {
        FinishMs(first_ms_);
      } else {
        Abort("http");
      }
      return;
    }
    return;
  }
#endif

#if defined(PCLI_HAS_HY2MESH)
  if (kind_ == 3 && hy2m_link_ != 0) {
    if (hy2m_link_->Failed()) {
      Abort("dead");
      return;
    }
    if (hy2m_link_->Ready() && !req_.empty()) {
      const int n = hy2m_link_->Write(
          reinterpret_cast<const std::uint8_t*>(req_.data()), req_.size());
      if (n > 0) {
        req_.erase(0, static_cast<std::size_t>(n));
      }
    }
    unsigned char buf[512];
    for (;;) {
      const int n = hy2m_link_->Read(buf, sizeof(buf));
      if (n <= 0) {
        break;
      }
      resp_.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
    }
    if (ProbeAnswered()) {
      return;
    }
    if (req_.empty() && hy2m_link_->PeerFin()) {
      if (first_ms_ > 0) {
        FinishMs(first_ms_);
      } else {
        Abort("http");
      }
      return;
    }
    return;
  }
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
  if (kind_ == 4 && hy2ml_link_ != 0) {
    if (hy2ml_link_->Failed()) {
      Abort("dead");
      return;
    }
    if (hy2ml_link_->Ready() && !req_.empty()) {
      const int n = hy2ml_link_->Write(
          reinterpret_cast<const std::uint8_t*>(req_.data()), req_.size());
      if (n > 0) {
        req_.erase(0, static_cast<std::size_t>(n));
      }
    }
    unsigned char buf[512];
    for (;;) {
      const int n = hy2ml_link_->Read(buf, sizeof(buf));
      if (n <= 0) {
        break;
      }
      resp_.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
    }
    if (ProbeAnswered()) {
      return;
    }
    if (req_.empty() && hy2ml_link_->PeerFin()) {
      if (first_ms_ > 0) {
        FinishMs(first_ms_);
      } else {
        Abort("http");
      }
      return;
    }
    return;
  }
#endif

#if defined(PCLI_HAS_TCPMESH)
  if (kind_ == 5 && tcpmesh_link_ != 0) {
    if (tcpmesh_link_->Failed()) {
      Abort("dead");
      return;
    }
    if (tcpmesh_link_->Ready() && !req_.empty()) {
      const int n = tcpmesh_link_->Write(
          reinterpret_cast<const std::uint8_t*>(req_.data()), req_.size());
      if (n > 0) {
        req_.erase(0, static_cast<std::size_t>(n));
      }
    }
    unsigned char buf[512];
    for (;;) {
      const int n = tcpmesh_link_->Read(buf, sizeof(buf));
      if (n <= 0) {
        break;
      }
      resp_.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
    }
    if (ProbeAnswered()) {
      return;
    }
    if (req_.empty() && tcpmesh_link_->PeerFin()) {
      if (first_ms_ > 0) {
        FinishMs(first_ms_);
      } else {
        Abort("http");
      }
      return;
    }
    return;
  }
#endif

#if defined(PCLI_HAS_TUIC)
  if (kind_ == 2 && tuic_link_ != 0) {
    if (tuic_link_->Failed()) {
      Abort("dead");
      return;
    }
    if (tuic_link_->Ready() && !req_.empty()) {
      const int n = tuic_link_->Write(
          reinterpret_cast<const std::uint8_t*>(req_.data()), req_.size());
      if (n > 0) {
        req_.erase(0, static_cast<std::size_t>(n));
      }
    }
    unsigned char buf[512];
    for (;;) {
      const int n = tuic_link_->Read(buf, sizeof(buf));
      if (n <= 0) {
        break;
      }
      resp_.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
    }
    if (ProbeAnswered()) {
      return;
    }
    if (req_.empty() && tuic_link_->PeerFin()) {
      if (first_ms_ > 0) {
        FinishMs(first_ms_);
      } else {
        Abort("http");
      }
      return;
    }
    return;
  }
#endif

  Abort("err");
}

void CheckHub::Tick() {
  std::lock_guard<std::mutex> lock(mu_);
  ReapStalePending();
  if (kind_ == 0 && pending_fd_ != net::kInvalidSocket) {
    StartJob();
  }
  if (kind_ != 0) {
    StepJob();
  }
}

}  // namespace stack
}  // namespace pcli
