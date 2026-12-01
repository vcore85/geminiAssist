#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "relay.hpp"

extern "C" {
#include "pcli_patch.h"
}

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>

#include "../net/mpq_quic.hpp"

extern "C" {
#include "picoquic_internal.h"
}
#include "pcli/log.hpp"
#include "pcli/net/mpq.hpp"

namespace pcli {
namespace relay {

namespace {

const int kBurst = 64;
/// 听口 recvmmsg 一批最多这么多。单端口四路径共用 fd，vlen 保持小；32 会灌满重排和 echo。
const int kRecvMmsg = 8;
/// 上游（hy2/tuic 服务端）下行一次能涌来上百个包；默认约 200KB 的接收缓冲只装得下 ~90 个 1200 字节包。
const int kChanBurst = 256;
const int kChanSockBuf = 1024 * 1024;
const std::uint64_t kAuthUs = 10000000;
const std::uint64_t kCloseDelayUs = 200000;

bool SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

/// 先试 SO_*BUFFORCE（root 可越过 rmem_max），不行再普通设置。
void SetSockBuf(int fd, int bytes) {
  if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bytes, sizeof(bytes)) != 0) {
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes));
  }
  if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &bytes, sizeof(bytes)) != 0) {
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes));
  }
}

bool SameToken(const std::string& a, const std::string& b) {
  unsigned char diff = static_cast<unsigned char>(a.size() != b.size());
  const std::size_t n = a.size() < b.size() ? a.size() : b.size();
  for (std::size_t i = 0; i < n; ++i) {
    diff |= static_cast<unsigned char>(a[i] ^ b[i]);
  }
  return diff == 0 && !b.empty();
}

/// 混淆开着时解出来的包先筛一遍再交给 picoquic：长头必须是 QUIC v1，短头的目的 CID
/// 必须属于在用连接。没有口令的探测解出来是随机字节，筛掉就一个包都不回
/// （picoquic 自己会对未知版本回版本协商、对未知 CID 回无状态重置）。
bool LooksQuic(picoquic_quic_t* q, const std::uint8_t* p, std::size_t n) {
  if (n < 7) {
    return false;
  }
  if ((p[0] & 0x80) != 0) {
    const std::uint32_t ver = (static_cast<std::uint32_t>(p[1]) << 24) |
                              (static_cast<std::uint32_t>(p[2]) << 16) |
                              (static_cast<std::uint32_t>(p[3]) << 8) | p[4];
    return (p[0] & 0x40) != 0 && ver == PICOQUIC_V1_VERSION;
  }
  const std::uint8_t len = q->local_cnxid_length;
  picoquic_connection_id_t cid;
  if (len == 0 || n < 1u + len || picoquic_parse_connection_id(p + 1, len, &cid) != len) {
    return false;
  }
  return picoquic_cnx_by_id(q, cid, 0) != 0;
}

std::string PeerText(const sockaddr_in& a) {
  char ip[INET_ADDRSTRLEN];
  ::inet_ntop(AF_INET, &a.sin_addr, ip, sizeof(ip));
  return std::string(ip) + ":" + std::to_string(ntohs(a.sin_port));
}

}  // namespace

Cfg::Cfg()
    : listen_be(0), reorder_us(100000), queue(2048), max_conns(64), max_chans(64), chan_idle_s(180) {}

struct RConn;

/// 一个通道：一个已 connect 的上游 UDP 套接字。
struct RChan : public mpq::Reorder::Sink {
  RConn* conn;
  std::uint16_t id;
  int fd;
  std::uint32_t seq_tx;
  std::uint64_t last_us;
  mpq::Reorder order;
  RChan(RConn* c, std::uint16_t i, std::uint32_t reorder_us)
      : conn(c), id(i), fd(-1), seq_tx(0), last_us(0), order(reorder_us) {}
  ~RChan() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  void Deliver(const std::uint8_t* data, std::size_t n);
};

/// 一条客户端 MPQUIC 连接（RChan::Deliver 在 ServerImpl 之后定义）。
struct RConn {
  ServerImpl* srv;
  picoquic_cnx_t* cnx;
  bool authed;
  bool dead;
  std::uint64_t t_open;
  std::uint64_t close_at;
  std::string ctl_in;
  std::string peer;
  std::map<std::uint16_t, RChan*> chans;
  mpq::DgQueue dg_out;
  mpq::PathGate gate;
  RConn(ServerImpl* s, picoquic_cnx_t* c, int qcap)
      : srv(s), cnx(c), authed(false), dead(false), t_open(0), close_at(0), dg_out(qcap) {}
  ~RConn() {
    for (std::map<std::uint16_t, RChan*>::iterator it = chans.begin(); it != chans.end(); ++it) {
      delete it->second;
    }
  }
};

struct LSock {
  int fd;
  std::uint16_t port;
  /// 网络序，ReadSock / SendPkt 热路径不再 htons。
  std::uint16_t port_be;
};

struct ServerImpl {
  Cfg cfg;
  std::uint64_t clock;
  /// Drive 轮内 Tick 只 +1，入口用墙钟追上。
  bool drive_tick;
  picoquic_quic_t* quic;
  std::vector<LSock> socks;
  std::map<picoquic_cnx_t*, RConn*> conns;
  std::vector<RConn*> graveyard;
  Stats stats;
  std::uint64_t next_dump;
  /// 分段耗时（ns）：同 mpq::Prof，另有上游套接字收发。
  std::uint64_t ns_rx_sys, ns_rx_quic, ns_tx_quic, ns_tx_sys, ns_up_rx, ns_up_tx, ns_drive;
  ServerImpl()
      : clock(0), drive_tick(false), quic(0), next_dump(0), ns_rx_sys(0), ns_rx_quic(0),
        ns_tx_quic(0), ns_tx_sys(0), ns_up_rx(0), ns_up_tx(0), ns_drive(0) {}
  void DumpPaths();

  void Tick() {
    // Drive 入口用墙钟追上（poll 睡醒）。同一轮包间只 +1：
    // last_sent_time 必须严格递增，否则 sort_available_paths 的 <
    // 会反复挑第一条 cwin 还够的路径。
    if (drive_tick) {
      ++clock;
      return;
    }
    const std::uint64_t now = mpq::NowUs();
    clock = now > clock ? now : clock + 1;
  }
  void DriveEnter() {
    drive_tick = false;
    Tick();
    drive_tick = true;
  }
  void DriveLeave() { drive_tick = false; }
  bool Listen();
  void ReadSock(const LSock& ls);
  void ReadUpstreams(RConn* c);
  void Flush();
  bool SendPkt(const std::uint8_t* data, std::size_t n, const sockaddr_storage& to,
               const sockaddr_storage& from);
  void SendCtl(RConn* c, std::uint8_t type, const std::string& body);
  void OnCtl(RConn* c, const mpq::CtlMsg& m);
  void OnAuth(RConn* c, const std::string& body);
  void OnOpen(RConn* c, const std::string& body);
  void CloseChan(RConn* c, std::uint16_t id, bool notify);
  void ReportBad(RConn* c);
  void Reap();
};

void RChan::Deliver(const std::uint8_t* data, std::size_t n) {
  if (n > 0) {
    ::send(fd, data, n, MSG_DONTWAIT);
  }
}

namespace {

int ConnCb(picoquic_cnx_t* cnx, std::uint64_t stream_id, std::uint8_t* bytes, std::size_t length,
           picoquic_call_back_event_t ev, void* ctx, void*) {
  RConn* c = static_cast<RConn*>(ctx);
  if (c == 0 || c->cnx != cnx) {
    return 0;
  }
  ServerImpl* s = c->srv;
  switch (ev) {
    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin:
      if (stream_id == 0 && !c->dead) {
        c->ctl_in.append(reinterpret_cast<const char*>(bytes), length);
        for (;;) {
          mpq::CtlMsg m;
          const int r = mpq::TakeCtl(&c->ctl_in, &m);
          if (r < 0) {
            picoquic_close(cnx, mpq::kCodeProto);
            break;
          }
          if (r == 0) {
            break;
          }
          s->OnCtl(c, m);
        }
      }
      break;
    case picoquic_callback_datagram: {
      std::uint16_t chan = 0;
      std::uint32_t seq = 0;
      if (!c->authed || !mpq::GetDgHdr(bytes, length, &chan, &seq)) {
        break;
      }
      std::map<std::uint16_t, RChan*>::iterator it = c->chans.find(chan);
      if (it == c->chans.end()) {
        break;
      }
      ++s->stats.dg_up;
      it->second->last_us = s->clock;
      mpq::Reorder::Pkt p;
      p.seq = seq;
      p.path = stream_id;
      p.data = bytes + mpq::kDgHdr;
      p.len = length - mpq::kDgHdr;
      it->second->order.Push(p, s->clock, it->second);
      break;
    }
    case picoquic_callback_prepare_datagram:
      c->dg_out.Prepare(bytes, length, s->clock);
      break;
    case picoquic_callback_close:
    case picoquic_callback_application_close:
    case picoquic_callback_stateless_reset:
      // picoquic 在回调之后删 cnx；RConn 留到 Reap 再删。
      c->dead = true;
      c->cnx = 0;
      s->conns.erase(cnx);
      s->graveyard.push_back(c);
      break;
    default:
      break;
  }
  return 0;
}

/// 新连接的第一个回调：建 RConn，换成连接级回调。
int AcceptCb(picoquic_cnx_t* cnx, std::uint64_t stream_id, std::uint8_t* bytes,
             std::size_t length, picoquic_call_back_event_t ev, void* ctx, void* sctx) {
  ServerImpl* s = static_cast<ServerImpl*>(ctx);
  if (s == 0 || cnx == 0) {
    return 0;
  }
  if (ev == picoquic_callback_close || ev == picoquic_callback_application_close ||
      ev == picoquic_callback_stateless_reset) {
    return 0;
  }
  if (static_cast<int>(s->conns.size()) >= s->cfg.max_conns) {
    picoquic_close(cnx, mpq::kCodeLimit);
    return 0;
  }
  RConn* c = new RConn(s, cnx, s->cfg.queue);
  c->t_open = s->clock;
  sockaddr* peer = 0;
  picoquic_get_peer_addr(cnx, &peer);
  if (peer != 0 && peer->sa_family == AF_INET) {
    c->peer = PeerText(*reinterpret_cast<sockaddr_in*>(peer));
  }
  s->conns[cnx] = c;
  ++s->stats.conns;
  picoquic_set_callback(cnx, ConnCb, c);
  return ConnCb(cnx, stream_id, bytes, length, ev, c, sctx);
}

}  // namespace

bool ServerImpl::Listen() {
  for (std::size_t i = 0; i < cfg.ports.size(); ++i) {
    LSock ls;
    ls.port = cfg.ports[i];
    ls.port_be = htons(ls.port);
    ls.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (ls.fd < 0 || !SetNonBlock(ls.fd)) {
      return false;
    }
    socks.push_back(ls);
    const int one = 1;
    ::setsockopt(ls.fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
    SetSockBuf(ls.fd, 4 * 1024 * 1024);
    sockaddr_in a;
    std::memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = ls.port_be;
    a.sin_addr.s_addr = cfg.listen_be;
    if (::bind(ls.fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
      PCLI_LOG_ERROR << "relay bind port=" << ls.port << " errno=" << errno;
      return false;
    }
  }
  return true;
}

/// POLLIN 之后 recvmmsg(vlen=8, MSG_DONTWAIT, timeout=NULL)。EAGAIN 停这一口。
/// 4.14 不会在第一包后自动加 MSG_DONTWAIT（只有 MSG_WAITFORONE 才会），flags 必须自带。
void ServerImpl::ReadSock(const LSock& ls) {
  std::uint8_t bufs[kRecvMmsg][PICOQUIC_MAX_PACKET_SIZE + mpq::kObfsSalt];
  mmsghdr msgs[kRecvMmsg];
  iovec iovs[kRecvMmsg];
  sockaddr_in froms[kRecvMmsg];
  char cbufs[kRecvMmsg][CMSG_SPACE(sizeof(in_pktinfo))];
  int got = 0;
  while (got < kBurst && quic != 0) {
    std::memset(msgs, 0, sizeof(msgs));
    for (int j = 0; j < kRecvMmsg; ++j) {
      iovs[j].iov_base = bufs[j];
      iovs[j].iov_len = sizeof(bufs[j]);
      msgs[j].msg_hdr.msg_name = &froms[j];
      msgs[j].msg_hdr.msg_namelen = sizeof(froms[j]);
      msgs[j].msg_hdr.msg_iov = &iovs[j];
      msgs[j].msg_hdr.msg_iovlen = 1;
      msgs[j].msg_hdr.msg_control = cbufs[j];
      msgs[j].msg_hdr.msg_controllen = sizeof(cbufs[j]);
    }
    const int n = ::recvmmsg(ls.fd, msgs, kRecvMmsg, MSG_DONTWAIT, 0);
    if (n <= 0) {
      return;
    }
    got += n;
    for (int j = 0; j < n && quic != 0; ++j) {
      sockaddr_in to;
      std::memset(&to, 0, sizeof(to));
      to.sin_family = AF_INET;
      to.sin_port = ls.port_be;
      to.sin_addr.s_addr = cfg.listen_be;
      msghdr* mh = &msgs[j].msg_hdr;
      for (cmsghdr* cm = CMSG_FIRSTHDR(mh); cm != 0; cm = CMSG_NXTHDR(mh, cm)) {
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO) {
          const in_pktinfo* pi = reinterpret_cast<const in_pktinfo*>(CMSG_DATA(cm));
          to.sin_addr = pi->ipi_addr;
        }
      }
      std::uint8_t* pkt = bufs[j];
      std::size_t pkt_n = static_cast<std::size_t>(msgs[j].msg_len);
      if (!cfg.obfs.empty()) {
        pkt_n = mpq::ObfsUnwrap(cfg.obfs, bufs[j], pkt_n);
        pkt = bufs[j] + mpq::kObfsSalt;
        if (pkt_n == 0 || !LooksQuic(quic, pkt, pkt_n)) {
          ++stats.obfs_drop;
          continue;
        }
      }
      Tick();
      picoquic_cnx_t* first = 0;
      picoquic_incoming_packet_ex(quic, pkt, pkt_n, reinterpret_cast<sockaddr*>(&froms[j]),
                                  reinterpret_cast<sockaddr*>(&to), 0, 0, &first, clock);
    }
    if (n < kRecvMmsg) {
      return;
    }
  }
}

bool ServerImpl::SendPkt(const std::uint8_t* data, std::size_t n, const sockaddr_storage& to,
                         const sockaddr_storage& from) {
  const sockaddr_in* f = reinterpret_cast<const sockaddr_in*>(&from);
  int fd = socks.empty() ? -1 : socks[0].fd;
  for (std::size_t i = 0; i < socks.size(); ++i) {
    if (socks[i].port_be == f->sin_port) {
      fd = socks[i].fd;
      break;
    }
  }
  if (fd < 0) {
    return true;
  }
  std::uint8_t wire[PICOQUIC_MAX_PACKET_SIZE + mpq::kObfsSalt];
  if (!cfg.obfs.empty()) {
    n = mpq::ObfsWrap(cfg.obfs, data, n, wire, sizeof(wire));
    data = wire;
    if (n == 0) {
      return true;
    }
  }
  iovec iov;
  iov.iov_base = const_cast<std::uint8_t*>(data);
  iov.iov_len = n;
  msghdr mh;
  std::memset(&mh, 0, sizeof(mh));
  mh.msg_name = const_cast<sockaddr_storage*>(&to);
  mh.msg_namelen = sizeof(sockaddr_in);
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  char cbuf[CMSG_SPACE(sizeof(in_pktinfo))];
  if (cfg.listen_be == 0 && f->sin_family == AF_INET && f->sin_addr.s_addr != 0) {
    std::memset(cbuf, 0, sizeof(cbuf));
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    cmsghdr* cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = IPPROTO_IP;
    cm->cmsg_type = IP_PKTINFO;
    cm->cmsg_len = CMSG_LEN(sizeof(in_pktinfo));
    in_pktinfo* pi = reinterpret_cast<in_pktinfo*>(CMSG_DATA(cm));
    pi->ipi_spec_dst = f->sin_addr;
  }
  const ssize_t w = ::sendmsg(fd, &mh, MSG_DONTWAIT);
  return !(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

void ServerImpl::Flush() {
  // 单包准备：避免 picoquic 一次在同一条 path_x 上连打 4 包导致跨路径分流失衡。
  std::uint8_t buf[PICOQUIC_MAX_PACKET_SIZE];
  for (int k = 0; k < 1024 && quic != 0; ++k) {
    std::size_t len = 0;
    sockaddr_storage to;
    sockaddr_storage from;
    int if_index = 0;
    picoquic_connection_id_t log_cid;
    picoquic_cnx_t* last = 0;
    Tick();
    const int prc = picoquic_prepare_next_packet_ex(quic, clock, buf, sizeof(buf), &len, &to,
                                                    &from, &if_index, &log_cid, &last, 0);
    if (prc != 0 || len == 0) {
      return;
    }
    if (!SendPkt(buf, len, to, from)) {
      return;  // 内核缓冲满，像丢包一样交给 QUIC 重传
    }
  }
}

void ServerImpl::SendCtl(RConn* c, std::uint8_t type, const std::string& body) {
  std::string out;
  if (c->cnx == 0 || !mpq::PutCtl(type, body, &out)) {
    return;
  }
  picoquic_add_to_stream(c->cnx, 0, reinterpret_cast<const std::uint8_t*>(out.data()), out.size(),
                         0);
}

void ServerImpl::OnAuth(RConn* c, const std::string& body) {
  if (c->authed) {
    return;
  }
  const bool ok = !body.empty() && static_cast<std::uint8_t>(body[0]) == mpq::kVersion &&
                  SameToken(body.substr(1), cfg.token);
  if (!ok) {
    ++stats.auth_fail;
    PCLI_LOG_WARN << "relay auth fail peer=" << c->peer;
    SendCtl(c, mpq::kCtlErr, std::string(1, static_cast<char>(mpq::kCodeBadAuth)));
    c->close_at = clock + kCloseDelayUs;
    return;
  }
  c->authed = true;
  ++stats.auth_ok;
  PCLI_LOG_INFO << "relay auth ok peer=" << c->peer;
  SendCtl(c, mpq::kCtlOk, std::string());
}

void ServerImpl::OnOpen(RConn* c, const std::string& body) {
  std::uint16_t id = 0;
  if (!mpq::ChanOf(body, &id)) {
    return;
  }
  const std::string name = body.substr(2);
  const Upstream* up = 0;
  for (std::size_t i = 0; i < cfg.ups.size(); ++i) {
    if (cfg.ups[i].name == name) {
      up = &cfg.ups[i];
    }
  }
  std::string fail = mpq::ChanBytes(id);
  if (up == 0 || c->chans.count(id) != 0 ||
      static_cast<int>(c->chans.size()) >= cfg.max_chans) {
    fail.push_back(static_cast<char>(up == 0 ? mpq::kCodeNoUpstream : mpq::kCodeLimit));
    SendCtl(c, mpq::kCtlOpenFail, fail);
    return;
  }
  RChan* ch = new RChan(c, id, cfg.reorder_us);
  ch->fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (ch->fd >= 0) {
    SetSockBuf(ch->fd, kChanSockBuf);
  }
  if (ch->fd < 0 || !SetNonBlock(ch->fd) ||
      ::connect(ch->fd, reinterpret_cast<const sockaddr*>(&up->addr), sizeof(up->addr)) != 0) {
    delete ch;
    fail.push_back(static_cast<char>(mpq::kCodeLimit));
    SendCtl(c, mpq::kCtlOpenFail, fail);
    return;
  }
  ch->last_us = clock;
  c->chans[id] = ch;
  ++stats.chans;
  PCLI_LOG_DEBUG << "relay chan " << id << " -> " << name << " peer=" << c->peer;
  SendCtl(c, mpq::kCtlOpened, mpq::ChanBytes(id));
}

void ServerImpl::OnCtl(RConn* c, const mpq::CtlMsg& m) {
  if (m.type == mpq::kCtlAuth) {
    OnAuth(c, m.body);
    return;
  }
  if (!c->authed) {
    return;
  }
  std::uint16_t id = 0;
  if (m.type == mpq::kCtlOpen) {
    OnOpen(c, m.body);
  } else if (m.type == mpq::kCtlClose && mpq::ChanOf(m.body, &id)) {
    CloseChan(c, id, false);
  }
}

void ServerImpl::CloseChan(RConn* c, std::uint16_t id, bool notify) {
  std::map<std::uint16_t, RChan*>::iterator it = c->chans.find(id);
  if (it == c->chans.end()) {
    return;
  }
  delete it->second;
  c->chans.erase(it);
  if (notify) {
    SendCtl(c, mpq::kCtlClose, mpq::ChanBytes(id));
  }
}

void ServerImpl::ReadUpstreams(RConn* c) {
  std::uint8_t buf[mpq::kDgHdr + 2048];
  std::vector<std::uint16_t> idle;
  bool queued = false;
  const std::uint64_t idle_us = static_cast<std::uint64_t>(cfg.chan_idle_s) * 1000000ull;
  const std::uint64_t t0 = mpq::NowNs();
  for (std::map<std::uint16_t, RChan*>::iterator it = c->chans.begin(); it != c->chans.end();
       ++it) {
    RChan* ch = it->second;
    ch->order.Expire(clock, ch);
    for (int k = 0; k < kChanBurst; ++k) {
      const ssize_t n = ::recv(ch->fd, buf + mpq::kDgHdr, sizeof(buf) - mpq::kDgHdr, MSG_DONTWAIT);
      if (n < 0) {
        break;
      }
      ch->last_us = clock;
      if (static_cast<std::size_t>(n) > mpq::Channel::kMaxInner) {
        ++stats.dg_drop;
        continue;
      }
      mpq::PutDgHdr(buf, ch->id, ch->seq_tx++);
      if (!c->dg_out.Push(buf, mpq::kDgHdr + static_cast<std::size_t>(n))) {
        ++stats.dg_drop;
        continue;
      }
      queued = true;
    }
    if (clock > ch->last_us + idle_us) {
      idle.push_back(ch->id);
    }
  }
  for (std::size_t i = 0; i < idle.size(); ++i) {
    CloseChan(c, idle[i], true);
  }
  if (queued && c->cnx != 0) {
    picoquic_mark_datagram_ready(c->cnx, 1);
  }
  ns_up_rx += mpq::NowNs() - t0;
}

/// 闸门反复摘的路径：发 PATH_BAD（本端端口）让客户端换端口，计数清零。
void ServerImpl::ReportBad(RConn* c) {
  if (!c->authed || c->cnx == 0) {
    return;
  }
  for (int i = 0; i < c->cnx->nb_paths; ++i) {
    const std::uint64_t id = c->cnx->path[i]->unique_path_id;
    sockaddr_storage local;
    if (!c->gate.Chronic(id) || picoquic_get_path_addr(c->cnx, id, 1, &local) != 0) {
      continue;
    }
    c->gate.Forgive(id);
    ++stats.path_bad;
    const int why = c->gate.Why(id);
    PCLI_LOG_INFO << "relay path bad id=" << id << " port="
                  << ntohs(reinterpret_cast<sockaddr_in*>(&local)->sin_port) << " peer=" << c->peer
                  << ((why & 1) ? " slow" : "") << ((why & 2) ? " rtt" : "")
                  << ((why & 4) ? " stall" : "");
    std::string body(4, '\0');
    for (int k = 0; k < 4; ++k) {
      body[static_cast<std::size_t>(k)] = static_cast<char>((id >> (24 - 8 * k)) & 0xff);
    }
    SendCtl(c, mpq::kCtlPathBad, body);
  }
}

void ServerImpl::Reap() {
  for (std::map<picoquic_cnx_t*, RConn*>::iterator it = conns.begin(); it != conns.end(); ++it) {
    RConn* c = it->second;
    const bool auth_late = !c->authed && clock > c->t_open + kAuthUs;
    if ((c->close_at != 0 && clock >= c->close_at) || auth_late) {
      picoquic_close(c->cnx, mpq::kCodeBadAuth);
      c->close_at = 0;
      c->t_open = ~0ull / 2;
    }
  }
  for (std::size_t i = 0; i < graveyard.size(); ++i) {
    stats.dg_down += graveyard[i]->dg_out.sent();
    stats.dg_drop += graveyard[i]->dg_out.dropped();
    PCLI_LOG_INFO << "relay conn closed peer=" << graveyard[i]->peer;
    delete graveyard[i];
  }
  graveyard.clear();
}

/// debug 级别每 2s 打一次各连接各路径的发送字节、cwnd、RTT、丢包，看下行怎么分路径。
void ServerImpl::DumpPaths() {
  if (!log::ShouldLog(log::kDebug) || clock < next_dump) {
    return;
  }
  next_dump = clock + 2000000;
  std::uint64_t dg_down = stats.dg_down;
  std::uint64_t dg_drop = stats.dg_drop;
  for (std::map<picoquic_cnx_t*, RConn*>::iterator it = conns.begin(); it != conns.end(); ++it) {
    dg_down += it->second->dg_out.sent();
    dg_drop += it->second->dg_out.dropped();
  }
  PCLI_LOG_DEBUG << "relay prof ms drive=" << ns_drive / 1000000 << " rx_sys=" << ns_rx_sys / 1000000
                 << " rx_quic=" << ns_rx_quic / 1000000 << " tx_quic=" << ns_tx_quic / 1000000
                 << " tx_sys=" << ns_tx_sys / 1000000 << " up_rx=" << ns_up_rx / 1000000
                 << " up_tx=" << ns_up_tx / 1000000 << " dg_up=" << stats.dg_up
                 << " dg_down=" << dg_down << " dg_drop=" << dg_drop
                 << " path_bad=" << stats.path_bad << " obfs_drop=" << stats.obfs_drop
                 << " bw_reject=" << pcli_bw_reject.count
                 << " pace_clamp=" << pcli_bw_reject.pacing_clamped;
  if (pcli_bw_reject.count != 0) {
    PCLI_LOG_DEBUG << "relay bw_reject last delivered=" << pcli_bw_reject.delivered
                   << " interval_us=" << pcli_bw_reject.interval_us
                   << " sample=" << pcli_bw_reject.sample;
  }
  for (std::map<picoquic_cnx_t*, RConn*>::iterator it = conns.begin(); it != conns.end(); ++it) {
    picoquic_cnx_t* cnx = it->first;
    log::LogLine line(log::kDebug);
    line << "relay paths peer=" << it->second->peer << " q=" << it->second->dg_out.Size()
         << " stuck_drop=" << it->second->dg_out.dropped()
         << " gates=" << it->second->gate.gate_count();
    for (int i = 0; i < cnx->nb_paths; ++i) {
      picoquic_path_quality_t q;
      if (picoquic_get_path_quality(cnx, cnx->path[i]->unique_path_id, &q) != 0) {
        continue;
      }
      sockaddr_storage addr;
      std::uint16_t port = 0;
      std::uint16_t src = 0;
      if (picoquic_get_path_addr(cnx, cnx->path[i]->unique_path_id, 1, &addr) == 0) {
        port = ntohs(reinterpret_cast<sockaddr_in*>(&addr)->sin_port);
      }
      if (picoquic_get_path_addr(cnx, cnx->path[i]->unique_path_id, 2, &addr) == 0) {
        src = ntohs(reinterpret_cast<sockaddr_in*>(&addr)->sin_port);
      }
      // 端口/客户端源端口：单端口模式各路径本端端口相同，靠源端口区分。
      line << " [" << port << "/" << src << " tx=" << q.bytes_sent << " cwnd=" << q.cwin << " rtt=" << q.rtt
           << " lost=" << q.lost << " pace=" << q.pacing_rate << " mtu=" << cnx->path[i]->send_mtu
           << (it->second->gate.Gated(cnx->path[i]->unique_path_id) ? " GATED" : "") << "]";
    }
  }
}

Server::Server() : impl_(new ServerImpl()) {}

Server::~Server() {
  ServerImpl* s = impl_;
  if (s->quic != 0) {
    s->Tick();
    picoquic_free(s->quic);
  }
  for (std::map<picoquic_cnx_t*, RConn*>::iterator it = s->conns.begin(); it != s->conns.end();
       ++it) {
    delete it->second;
  }
  for (std::size_t i = 0; i < s->graveyard.size(); ++i) {
    delete s->graveyard[i];
  }
  for (std::size_t i = 0; i < s->socks.size(); ++i) {
    ::close(s->socks[i].fd);
  }
  delete s;
}

bool Server::Start(const Cfg& cfg) {
  ServerImpl* s = impl_;
  s->cfg = cfg;
  if (cfg.ports.empty() || cfg.token.empty() || cfg.ups.empty()) {
    return false;
  }
  s->Tick();
  if (!s->Listen()) {
    return false;
  }
  mpq::QuicOpt opt;
  opt.server = true;
  opt.cert_file = cfg.cert_file;
  opt.key_file = cfg.key_file;
  opt.paths = mpq::kMaxPaths;
  opt.clock = &s->clock;
  opt.cb = AcceptCb;
  opt.cb_ctx = s;
  opt.cc = cfg.cc;
  opt.wire_extra = cfg.obfs.empty() ? 0 : static_cast<int>(mpq::kObfsSalt);
  opt.alpn = mpq::AlpnOrDefault(cfg.alpn);
  s->quic = mpq::NewQuic(opt);
  if (s->quic == 0) {
    PCLI_LOG_ERROR << "relay quic context failed (cert/key?)";
    return false;
  }
  return true;
}

void Server::AppendPoll(std::vector<pollfd>* pfds) const {
  const ServerImpl* s = impl_;
  for (std::size_t i = 0; i < s->socks.size(); ++i) {
    pollfd p;
    p.fd = s->socks[i].fd;
    p.events = POLLIN;
    p.revents = 0;
    pfds->push_back(p);
  }
  for (std::map<picoquic_cnx_t*, RConn*>::const_iterator it = s->conns.begin();
       it != s->conns.end(); ++it) {
    for (std::map<std::uint16_t, RChan*>::const_iterator ci = it->second->chans.begin();
         ci != it->second->chans.end(); ++ci) {
      pollfd p;
      p.fd = ci->second->fd;
      p.events = POLLIN;
      p.revents = 0;
      pfds->push_back(p);
    }
  }
}

void Server::Drive(const std::vector<pollfd>* pfds) {
  ServerImpl* s = impl_;
  if (s->quic == 0) {
    return;
  }
  const std::uint64_t d0 = mpq::NowNs();
  s->DriveEnter();
  // 监听套接字在 AppendPoll 的最前面；端口多时只读有数据的。
  const std::uint64_t r0 = mpq::NowNs();
  for (std::size_t i = 0; i < s->socks.size(); ++i) {
    if (pfds == 0 || i >= pfds->size() || (*pfds)[i].fd != s->socks[i].fd ||
        ((*pfds)[i].revents & POLLIN) != 0) {
      s->ReadSock(s->socks[i]);
    }
  }
  s->ns_rx_sys += mpq::NowNs() - r0;
  for (std::map<picoquic_cnx_t*, RConn*>::iterator it = s->conns.begin(); it != s->conns.end();
       ++it) {
    if (!it->second->dead) {
      it->second->gate.Run(it->second->cnx, s->clock);
      s->ReportBad(it->second);
      s->ReadUpstreams(it->second);
    }
  }
  s->Reap();
  const std::uint64_t f0 = mpq::NowNs();
  s->Flush();
  s->ns_tx_quic += mpq::NowNs() - f0;
  s->DriveLeave();
  s->ns_drive += mpq::NowNs() - d0;
  s->DumpPaths();
}

int Server::WaitMs() const {
  const ServerImpl* s = impl_;
  if (s->quic == 0) {
    return 1000;
  }
  const std::uint64_t wall = mpq::NowUs();
  const std::uint64_t now = wall > s->clock ? wall : s->clock;
  std::int64_t us = picoquic_get_next_wake_delay(s->quic, now, 1000000);
  for (std::map<picoquic_cnx_t*, RConn*>::const_iterator it = s->conns.begin();
       it != s->conns.end(); ++it) {
    for (std::map<std::uint16_t, RChan*>::const_iterator ci = it->second->chans.begin();
         ci != it->second->chans.end(); ++ci) {
      const std::int64_t w = ci->second->order.WaitUs(now);
      if (w >= 0 && w < us) {
        us = w;
      }
    }
  }
  return us <= 0 ? 0 : static_cast<int>((us + 999) / 1000);
}

Stats Server::stats() const {
  Stats out = impl_->stats;
  for (std::map<picoquic_cnx_t*, RConn*>::const_iterator it = impl_->conns.begin();
       it != impl_->conns.end(); ++it) {
    out.dg_down += it->second->dg_out.sent();
    out.dg_drop += it->second->dg_out.dropped();
  }
  return out;
}
int Server::ConnCount() const { return static_cast<int>(impl_->conns.size()); }

bool ParsePorts(const std::string& text, std::vector<std::uint16_t>* out) {
  out->clear();
  std::size_t pos = 0;
  while (pos <= text.size()) {
    std::size_t comma = text.find(',', pos);
    if (comma == std::string::npos) {
      comma = text.size();
    }
    const std::string item = text.substr(pos, comma - pos);
    const std::size_t dash = item.find('-');
    char* end = 0;
    const long a = std::strtol(item.c_str(), &end, 10);
    long b = a;
    if (dash != std::string::npos) {
      b = std::strtol(item.c_str() + dash + 1, &end, 10);
    }
    if (item.empty() || end == 0 || *end != '\0' || a <= 0 || b < a || b > 65535) {
      return false;
    }
    for (long p = a; p <= b; ++p) {
      if (static_cast<int>(out->size()) >= mpq::kMaxPorts) {
        return false;
      }
      out->push_back(static_cast<std::uint16_t>(p));
    }
    pos = comma + 1;
  }
  return !out->empty();
}

}  // namespace relay
}  // namespace pcli
