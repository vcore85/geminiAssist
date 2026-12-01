#include "pcli/route/table.hpp"
#include "pcli/stack/netstack/host.hpp"
#include "pcli/stack/netstack/engine.hpp"
#include "pcli/stack/netstack/wire.hpp"
#include "test_peer.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

int Fail(const char* what) {
  std::cerr << "netstack sim " << what << "\n";
  return 1;
}

std::uint64_t MonoUs() {
  timespec ts;
  ts.tv_sec = 0;
  ts.tv_nsec = 0;
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec) / 1000ull;
}

void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

pcli::stack::netstack::testpeer::Peer MakePeer(std::uint16_t port, std::uint16_t mss) {
  pcli::stack::netstack::testpeer::Peer peer;
  peer.src_be = pcli::stack::netstack::testpeer::MemAddr(10, 0, 0, 2);
  peer.dst_be = pcli::stack::netstack::testpeer::MemAddr(127, 0, 0, 1);
  peer.sport = 41000;
  peer.dport = port;
  peer.mss = mss;
  peer.wscale = 0;
  peer.wnd = 65535;
  peer.snd_nxt = 1000;
  return peer;
}

struct TakeArg {
  const std::vector<std::uint8_t>* pkt;
  pcli::stack::netstack::testpeer::Taken* got;
  std::vector<std::uint8_t>* reply;
};

bool Take2(pcli::stack::netstack::testpeer::Peer* peer, TakeArg* arg) {
  pcli::stack::netstack::testpeer::TakeIo io;
  io.frame = arg->pkt->empty() ? 0 : &(*arg->pkt)[0];
  io.len = arg->pkt->size();
  io.info = arg->got;
  io.reply = arg->reply;
  return pcli::stack::netstack::testpeer::PeerTake(peer, &io);
}

bool Shake(pcli::stack::netstack::Host* host, pcli::stack::netstack::testpeer::Peer* peer) {
  std::vector<std::uint8_t> pkt;
  if (!pcli::stack::netstack::testpeer::PeerSyn(peer, &pkt)) {
    return false;
  }
  host->Input(&pkt[0], pkt.size());
  if (!host->Pop(&pkt)) {
    return false;
  }
  pcli::stack::netstack::testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  TakeArg arg;
  arg.pkt = &pkt;
  arg.got = &got;
  arg.reply = &ack;
  if (!Take2(peer, &arg) || !got.syn || ack.empty()) {
    return false;
  }
  host->Input(&ack[0], ack.size());
  return true;
}

int Listen(std::uint16_t* port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  const int on = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(fd, 16) != 0) {
    ::close(fd);
    return -1;
  }
  socklen_t len = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
    ::close(fd);
    return -1;
  }
  SetNonBlock(fd);
  *port = ntohs(addr.sin_port);
  return fd;
}

struct Origin {
  int listen_fd;
  int fd;
  std::vector<std::uint8_t> got;
  std::vector<std::uint8_t> pending;
  bool shut;
  Origin() : listen_fd(-1), fd(-1), shut(false) {}
};

void AcceptOne(int listen_fd, int* fd) {
  if (*fd >= 0 || listen_fd < 0) {
    return;
  }
  const int got = ::accept(listen_fd, 0, 0);
  if (got < 0) {
    return;
  }
  const int on = 1;
  ::setsockopt(got, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  SetNonBlock(got);
  *fd = got;
}

int ReadFd(int fd, std::vector<std::uint8_t>* buf) {
  if (fd < 0) {
    return 0;
  }
  std::uint8_t tmp[2048];
  const ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
  if (n > 0) {
    buf->insert(buf->end(), tmp, tmp + n);
    return 1;
  }
  if (n == 0) {
    return -1;
  }
  return 0;
}

void WriteFd(int fd, std::vector<std::uint8_t>* buf) {
  if (fd < 0 || buf->empty()) {
    return;
  }
  const ssize_t n = ::send(fd, &(*buf)[0], buf->size(), MSG_NOSIGNAL);
  if (n > 0) {
    buf->erase(buf->begin(), buf->begin() + n);
  }
}

bool HasHeader(const std::vector<std::uint8_t>& buf) {
  const char* mark = "\r\n\r\n";
  if (buf.size() < 4) {
    return false;
  }
  const std::string text(buf.begin(), buf.end());
  return text.find(mark) != std::string::npos;
}

void DriveOrigin(Origin* origin) {
  AcceptOne(origin->listen_fd, &origin->fd);
  ReadFd(origin->fd, &origin->got);
  if (origin->pending.empty() && !origin->shut && HasHeader(origin->got)) {
    const char* resp =
        "HTTP/1.0 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    origin->pending.assign(resp, resp + std::strlen(resp));
  }
  WriteFd(origin->fd, &origin->pending);
  if (!origin->shut && origin->pending.empty() && HasHeader(origin->got)) {
    ::shutdown(origin->fd, SHUT_WR);
    origin->shut = true;
  }
}

struct Socks {
  int listen_fd;
  int fd;
  int up;
  int stage;
  std::vector<std::uint8_t> inbuf;
  std::vector<std::uint8_t> to_up;
  std::vector<std::uint8_t> to_down;
  bool up_eof;
  bool shut;
  Socks() : listen_fd(-1), fd(-1), up(-1), stage(0), up_eof(false), shut(false) {}
};

bool SocksGreet(Socks* socks) {
  if (socks->inbuf.size() < 3) {
    return true;
  }
  if (socks->inbuf[0] != 5 || socks->inbuf[1] != 1 || socks->inbuf[2] != 0) {
    return false;
  }
  const std::uint8_t reply[2] = {5, 0};
  socks->to_down.insert(socks->to_down.end(), reply, reply + 2);
  socks->inbuf.erase(socks->inbuf.begin(), socks->inbuf.begin() + 3);
  socks->stage = 1;
  return true;
}

bool SocksReq(Socks* socks) {
  if (socks->inbuf.size() < 10) {
    return true;
  }
  if (socks->inbuf[0] != 5 || socks->inbuf[1] != 1 || socks->inbuf[3] != 1) {
    return false;
  }
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  std::memcpy(&addr.sin_addr.s_addr, &socks->inbuf[4], 4);
  addr.sin_port = htons(static_cast<std::uint16_t>((socks->inbuf[8] << 8) | socks->inbuf[9]));
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return false;
  }
  const int on = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  SetNonBlock(fd);
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (rc != 0 && errno != EINPROGRESS) {
    ::close(fd);
    return false;
  }
  socks->up = fd;
  const std::uint8_t reply[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
  socks->to_down.insert(socks->to_down.end(), reply, reply + 10);
  if (socks->inbuf.size() > 10) {
    socks->to_up.insert(socks->to_up.end(), socks->inbuf.begin() + 10, socks->inbuf.end());
  }
  socks->inbuf.clear();
  socks->stage = 2;
  return true;
}

bool DriveSocks(Socks* socks) {
  if (socks->listen_fd < 0) {
    return true;
  }
  AcceptOne(socks->listen_fd, &socks->fd);
  ReadFd(socks->fd, &socks->inbuf);
  if (socks->stage == 0 && !SocksGreet(socks)) {
    return false;
  }
  if (socks->stage == 1 && !SocksReq(socks)) {
    return false;
  }
  if (socks->stage == 2) {
    if (!socks->inbuf.empty()) {
      socks->to_up.insert(socks->to_up.end(), socks->inbuf.begin(), socks->inbuf.end());
      socks->inbuf.clear();
    }
    if (!socks->up_eof && ReadFd(socks->up, &socks->to_down) < 0) {
      socks->up_eof = true;
    }
    WriteFd(socks->up, &socks->to_up);
  }
  WriteFd(socks->fd, &socks->to_down);
  if (socks->up_eof && socks->to_down.empty() && !socks->shut && socks->fd >= 0) {
    ::shutdown(socks->fd, SHUT_WR);
    socks->shut = true;
  }
  return true;
}

void CloseSocks(Socks* socks) {
  if (socks->fd >= 0) {
    ::close(socks->fd);
  }
  if (socks->up >= 0) {
    ::close(socks->up);
  }
  if (socks->listen_fd >= 0) {
    ::close(socks->listen_fd);
  }
}

struct LoopIn {
  pcli::stack::netstack::Host* host;
  pcli::stack::netstack::testpeer::Peer* peer;
  Origin* origin;
  Socks* socks;
  bool sent;
  const char* req;
};

bool PumpPeer(LoopIn* in) {
  std::vector<std::uint8_t> pkt;
  while (in->host->Pop(&pkt)) {
    pcli::stack::netstack::testpeer::Taken got;
    std::vector<std::uint8_t> reply;
    TakeArg arg;
    arg.pkt = &pkt;
    arg.got = &got;
    arg.reply = &reply;
    if (!Take2(in->peer, &arg)) {
      return false;
    }
    if (!reply.empty()) {
      in->host->Input(&reply[0], reply.size());
    }
  }
  if (!in->sent && in->peer->saw_syn && in->req != 0) {
    pcli::stack::netstack::testpeer::Chunk chunk;
    chunk.data = reinterpret_cast<const std::uint8_t*>(in->req);
    chunk.len = std::strlen(in->req);
    std::vector<std::uint8_t> seg;
    if (!pcli::stack::netstack::testpeer::PeerSend(in->peer, chunk, &seg)) {
      return false;
    }
    in->host->Input(&seg[0], seg.size());
    in->sent = true;
  }
  return true;
}

int RunHttp(LoopIn* in) {
  const std::uint64_t start = MonoUs();
  in->host->SetNowUs(start);
  if (!Shake(in->host, in->peer)) {
    return Fail("shake");
  }
  while (MonoUs() - start < 3000000ull) {
    in->host->SetNowUs(MonoUs());
    in->host->Tick();
    if (!PumpPeer(in)) {
      return Fail("peer");
    }
    std::vector<pollfd> pfds;
    in->host->Collect(&pfds);
    if (in->origin->listen_fd >= 0) {
      pollfd p;
      std::memset(&p, 0, sizeof(p));
      p.fd = in->origin->listen_fd;
      p.events = POLLIN;
      pfds.push_back(p);
    }
    if (in->origin->fd >= 0) {
      pollfd p;
      std::memset(&p, 0, sizeof(p));
      p.fd = in->origin->fd;
      p.events = POLLIN;
      if (!in->origin->pending.empty()) {
        p.events = static_cast<short>(p.events | POLLOUT);
      }
      pfds.push_back(p);
    }
    if (in->socks != 0 && in->socks->listen_fd >= 0) {
      pollfd p;
      std::memset(&p, 0, sizeof(p));
      p.fd = in->socks->listen_fd;
      p.events = POLLIN;
      pfds.push_back(p);
    }
    int wait = in->host->WaitMs();
    if (wait > 50) {
      wait = 50;
    }
    if (::poll(pfds.empty() ? 0 : &pfds[0], static_cast<nfds_t>(pfds.size()), wait) < 0 &&
        errno != EINTR) {
      return Fail("poll");
    }
    const std::size_t n = pfds.size();
    in->host->Drive(n == 0 ? 0 : &pfds[0], n);
    DriveOrigin(in->origin);
    if (in->socks != 0 && !DriveSocks(in->socks)) {
      return Fail("socks");
    }
    if (!PumpPeer(in)) {
      return Fail("peer");
    }
    const std::string body(in->peer->got.begin(), in->peer->got.end());
    if (body.find("hello") != std::string::npos && in->peer->saw_fin) {
      return 0;
    }
  }
  std::cerr << "netstack sim http timeout peer=" << in->peer->got.size()
            << " fin=" << (in->peer->saw_fin ? 1 : 0) << " origin=" << in->origin->got.size()
            << "\n";
  return 1;
}

int LossCase() {
  pcli::stack::netstack::Host host;
  pcli::stack::netstack::HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 4;
  if (!host.Open(opt)) {
    return Fail("loss open");
  }
  host.SetNowUs(0);
  pcli::stack::netstack::testpeer::Peer peer = MakePeer(80, 1000);
  if (!Shake(&host, &peer)) {
    return Fail("loss shake");
  }
  std::vector<std::uint8_t> payload(100000);
  for (std::size_t i = 0; i < payload.size(); ++i) {
    payload[i] = static_cast<std::uint8_t>(i & 0xffu);
  }
  pcli::stack::netstack::FlowKey key;
  key.client_be = peer.src_be;
  key.client_port = peer.sport;
  key.dest_be = peer.dst_be;
  key.dest_port = peer.dport;
  pcli::stack::netstack::ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host.TestPush(key, bytes) != static_cast<int>(payload.size())) {
    return Fail("loss push");
  }
  int payload_n = 0;
  bool dropped = false;
  std::uint64_t now = 0;
  for (int step = 0; step < 100000; ++step) {
    host.SetNowUs(now);
    host.Tick();
    bool progress = false;
    std::vector<std::uint8_t> pkt;
    while (host.Pop(&pkt)) {
      progress = true;
      pcli::stack::netstack::ParsedTcp parsed;
      if (!pcli::stack::netstack::ParseTcp(&pkt[0], pkt.size(), &parsed)) {
        return Fail("loss parse");
      }
      if (parsed.seg.len > 0) {
        payload_n += 1;
        if (!dropped && payload_n == 10) {
          dropped = true;
          continue;
        }
      }
      pcli::stack::netstack::testpeer::Taken got;
      std::vector<std::uint8_t> reply;
      TakeArg arg;
      arg.pkt = &pkt;
      arg.got = &got;
      arg.reply = &reply;
      if (!Take2(&peer, &arg)) {
        return Fail("loss take");
      }
      if (!reply.empty()) {
        host.Input(&reply[0], reply.size());
      }
    }
    if (peer.got.size() == payload.size()) {
      for (std::size_t i = 0; i < payload.size(); ++i) {
        if (peer.got[i] != payload[i]) {
          return Fail("loss bytes");
        }
      }
      if (!dropped) {
        return Fail("loss did not drop");
      }
      return 0;
    }
    if (!progress) {
      now += 1000000ull;
      if (now > 30000000ull) {
        return Fail("loss timeout");
      }
    }
  }
  return Fail("loss steps");
}

int HttpCase(bool proxy) {
  std::uint16_t origin_port = 0;
  std::uint16_t socks_port = 0;
  Origin origin;
  origin.listen_fd = Listen(&origin_port);
  if (origin.listen_fd < 0) {
    return Fail("listen origin");
  }
  Socks socks;
  pcli::route::Table table;
  pcli::stack::netstack::Host host;
  pcli::stack::netstack::HostOpt opt;
  opt.mss = 1460;
  opt.max_conn = 4;
  if (proxy) {
    socks.listen_fd = Listen(&socks_port);
    if (socks.listen_fd < 0) {
      ::close(origin.listen_fd);
      return Fail("listen socks");
    }
    const std::string path = "/tmp/pcli-netstack-sim.json";
    std::ofstream out(path.c_str());
    out << "{\n  \"outbounds\": [\n"
        << "    { \"name\": \"direct\", \"type\": \"direct\" },\n"
        << "    { \"name\": \"proxy\", \"type\": \"socks5\", \"server\": \"127.0.0.1\", \"port\": "
        << socks_port << " }\n  ],\n  \"route\": { \"final\": \"proxy\" }\n}\n";
    out.close();
    if (!table.LoadFile(path)) {
      CloseSocks(&socks);
      ::close(origin.listen_fd);
      return Fail("config");
    }
    ::unlink(path.c_str());
    opt.rules = &table;
  }
  if (!host.Open(opt)) {
    CloseSocks(&socks);
    ::close(origin.listen_fd);
    return Fail("open");
  }
  pcli::stack::netstack::testpeer::Peer peer = MakePeer(origin_port, 1460);
  LoopIn loop;
  loop.host = &host;
  loop.peer = &peer;
  loop.origin = &origin;
  loop.socks = proxy ? &socks : 0;
  loop.sent = false;
  loop.req = "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
  const int rc = RunHttp(&loop);
  if (origin.fd >= 0) {
    ::close(origin.fd);
  }
  ::close(origin.listen_fd);
  CloseSocks(&socks);
  return rc;
}

}  // namespace

int SniffCase() {
  const std::string path = "/tmp/pcli-netstack-sniff.json";
  std::ofstream file(path.c_str());
  file << "{\n"
       << "  \"outbounds\": [\n"
       << "    { \"name\": \"direct\", \"type\": \"direct\" },\n"
       << "    { \"name\": \"block\", \"type\": \"reject\" }\n"
       << "  ],\n"
       << "  \"route\": { \"final\": \"block\" },\n"
       << "  \"sniff\": true\n"
       << "}\n";
  file.close();
  pcli::route::Table table;
  if (!table.LoadFile(path)) {
    ::unlink(path.c_str());
    return Fail("sniff config");
  }
  ::unlink(path.c_str());
  pcli::stack::netstack::Host host;
  pcli::stack::netstack::HostOpt opt;
  opt.mss = 1460;
  opt.max_conn = 4;
  opt.rules = &table;
  if (!host.Open(opt)) {
    return Fail("sniff open");
  }
  host.SetNowUs(MonoUs());
  pcli::stack::netstack::testpeer::Peer peer = MakePeer(80, 1460);
  if (!Shake(&host, &peer)) {
    return Fail("sniff shake");
  }
  const char* req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
  pcli::stack::netstack::testpeer::Chunk chunk;
  chunk.data = reinterpret_cast<const std::uint8_t*>(req);
  chunk.len = std::strlen(req);
  std::vector<std::uint8_t> seg;
  if (!pcli::stack::netstack::testpeer::PeerSend(&peer, chunk, &seg)) {
    return Fail("sniff send");
  }
  host.Input(&seg[0], seg.size());
  const std::uint64_t start = MonoUs();
  while (MonoUs() - start < 1000000ull) {
    host.SetNowUs(MonoUs());
    host.Tick();
    std::vector<std::uint8_t> pkt;
    while (host.Pop(&pkt)) {
      pcli::stack::netstack::testpeer::Taken got;
      TakeArg arg;
      arg.pkt = &pkt;
      arg.got = &got;
      arg.reply = 0;
      if (!Take2(&peer, &arg)) {
        return Fail("sniff parse");
      }
      if (got.rst || peer.saw_rst) {
        return 0;
      }
    }
    ::poll(0, 0, 20);
  }
  return Fail("sniff timeout");
}

int main() {
  if (!pcli::stack::netstack::SelfCheck()) return 1;
  if (LossCase() != 0) {
    return 1;
  }
  if (HttpCase(false) != 0) {
    return 1;
  }
  if (HttpCase(true) != 0) {
    return 1;
  }
  if (SniffCase() != 0) {
    return 1;
  }
  std::cout << "netstack sim ok\n";
  return 0;
}
