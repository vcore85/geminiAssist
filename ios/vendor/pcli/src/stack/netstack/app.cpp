#include "internal.hpp"

#include "pcli/net/packet.hpp"
#if !defined(_WIN32)
#include "pcli/stack/wire.hpp"
#endif
#include "pcli/net/sniff.hpp"
#include "pcli/stack/flow.hpp"
#include "pcli/log.hpp"
#include "pcli/route/table.hpp"

#include <cstring>
#include <iostream>
#include <new>

namespace pcli {
namespace stack {
namespace netstack {
namespace detail {

/// 这次还能放进发送缓冲、且不吃掉组帧预留的字节数。
std::uint32_t SendFit(const Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0 || pcb->buf.Size() >= pcb->pool->conn_cap) {
    return 0;
  }
  const int spare = pcb->pool->free_n - pcb->pool->tx_hold - pcb->pool->admit;
  std::uint32_t blocks = 0;
  if (spare > 0) {
    blocks = static_cast<std::uint32_t>(spare);
  }
  std::uint32_t fit = pcb->buf.TailRoom(pcb->pool) + blocks * kBlockBytes;
  const std::uint32_t cap = pcb->pool->conn_cap - pcb->buf.Size();
  if (fit > cap) {
    fit = cap;
  }
  return fit;
}

std::uint32_t ReadAhead(const Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0) {
    return 0;
  }
  std::uint32_t ahead = pcb->cwnd;
  if (ahead > pcb->pool->conn_cap) {
    ahead = pcb->pool->conn_cap;
  }
  ahead *= 2u;
  if (ahead < kReadAheadBytes) {
    ahead = kReadAheadBytes;
  }
  if (ahead > pcb->pool->conn_cap) {
    ahead = pcb->pool->conn_cap;
  }
  return ahead;
}

std::uint32_t DownFit(const Pcb* pcb, bool* floor) {
  if (floor != 0) {
    *floor = false;
  }
  const std::uint32_t fit = SendFit(pcb);
  if (fit > 0 || pcb == 0 || pcb->pool == 0 || pcb->buf.Size() >= kDownFloorBytes) {
    return fit;
  }
  // 普通额度为 0：多半是大量连接的接收预留把池压到了预留线下。
  // 允许动用入场预留（组帧预留不动），每连接保底 kDownFloorBytes，避免下行全停。
  const int spare = pcb->pool->free_n - pcb->pool->tx_hold;
  if (spare <= 0) {
    return 0;
  }
  std::uint32_t f = static_cast<std::uint32_t>(spare) * kBlockBytes;
  const std::uint32_t cap = kDownFloorBytes - pcb->buf.Size();
  if (f > cap) {
    f = cap;
  }
  if (floor != 0) {
    *floor = true;
  }
  return f;
}

bool CanPullRemote(const Pcb* pcb) {
  if (pcb == 0 || pcb->pool == 0 || pcb->remote_eof || !pcb->syn_ok) {
    return false;
  }
  if (pcb->buf.Size() >= ReadAhead(pcb)) {
    return false;
  }
  return DownFit(pcb, 0) > 0;
}

namespace {

void MaybeShutdown(Host::Impl* host, Pcb* pcb) {
  if (pcb->shutdown_sent || !pcb->fin_rcvd || !pcb->hold.Empty()) {
    return;
  }
#if !defined(_WIN32)
  if (pcb->pipe != 0) {
    pcb->pipe->ShutdownUp();
    pcb->pipe->KickOwner();
    pcb->shutdown_sent = true;
    return;
  }
#else
  (void)host;
#endif
  if (pcb->out == 0) {
    return;
  }
  pcb->out->ShutdownWrite();
  pcb->shutdown_sent = true;
}

/// 两个方向都 EOF 且上行已排空才释放出站；客户端 FIN 只是半关闭。
/// 下行已在本地发送缓冲时可先释放 Link，不必等 TCP TIME-WAIT。
void MaybeReleaseOutbound(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || !pcb->fin_rcvd || !pcb->hold.Empty()) {
    return;
  }
  if (!pcb->shutdown_sent || !pcb->remote_eof) {
    return;
  }
  if (pcb->out != 0 && !pcb->out->CanReleaseAfterHalfClose()) {
    return;
  }
  bool attached = pcb->out != 0;
#if !defined(_WIN32)
  if (pcb->pipe != 0) {
    if (!pcb->pipe->UpFinDone() || pcb->pipe->DownSize() != 0) {
      return;
    }
    attached = true;
  }
#endif
  if (!attached) {
    return;
  }
  DetachOutbound(pcb);
}

#if !defined(_WIN32)
void FlushPipe(Host::Impl* host, Pcb* pcb) {
  if (!pcb->pipe->Ready()) {
    return;
  }
  Recycle back = HoldRecycle(pcb);
  bool kicked = false;
  for (int guard = 0; guard < 64; ++guard) {
    if (pcb->hold.Empty() || pcb->state == kFree) {
      break;
    }
    std::uint32_t room = 0;
    std::uint8_t* dst = pcb->pipe->WriteUpSpan(&room);
    if (dst == 0 || room == 0) {
      break;
    }
    const std::uint32_t avail = pcb->hold.Size();
    const std::uint32_t n = avail < room ? avail : room;
    Dest out_dst;
    out_dst.p = dst;
    out_dst.n = n;
    pcb->hold.CopyTo(pcb->pool, 0, out_dst);
    pcb->pipe->CommitUp(n);
    pcb->hold.Drop(pcb->pool, n, &back);
    NoteDrained(pcb, n);
    if (host != 0) {
      host->bytes_up += n;
      pcb->bytes_up += n;
    }
    TrackUp(pcb->track, n);
    kicked = true;
  }
  if (kicked) {
    pcb->pipe->KickOwner();
  }
  if (pcb->state != kFree && WireWnd(host, pcb, false) > pcb->last_wnd) {
    pcb->ack_due = true;
  }
}

void PullPipe(Host::Impl* host, Pcb* pcb) {
  if (pcb->pipe->Dead()) {
    Kill(host, pcb, "outbound dead");
    return;
  }
  if (pcb->pipe->DownSize() == 0) {
    if (pcb->pipe->DownEof()) {
      pcb->remote_eof = true;
    }
    return;
  }
  if (!CanPullRemote(pcb)) {
    return;
  }
  bool kicked = false;
  for (int i = 0; i < 32; ++i) {
    const std::uint32_t ahead = ReadAhead(pcb);
    if (pcb->buf.Size() >= ahead) {
      break;
    }
    bool floor = false;
    std::uint32_t fit = DownFit(pcb, &floor);
    const std::uint32_t room_left = ahead - pcb->buf.Size();
    if (fit > room_left) {
      fit = room_left;
    }
    if (fit == 0) {
      break;
    }
    std::uint32_t avail = 0;
    const std::uint8_t* p = pcb->pipe->PeekDownSpan(&avail);
    if (p != 0 && avail > 0) {
      const std::uint32_t n = avail < fit ? avail : fit;
      const std::uint32_t put = floor ? pcb->buf.AppendAdmit(pcb->pool, p, n)
                                      : pcb->buf.Append(pcb->pool, p, n);
      if (put > 0) {
        pcb->pipe->DropDown(put);
        host->bytes_down += put;
        pcb->bytes_down += put;
        TrackDown(pcb->track, put);
        kicked = true;
      }
      if (put < n) {
        break;
      }
      if (pcb->pipe->DownSize() == 0 && pcb->pipe->DownEof()) {
        pcb->remote_eof = true;
        break;
      }
      continue;
    }
    if (pcb->pipe->DownEof()) {
      pcb->remote_eof = true;
    }
    break;
  }
  if (kicked) {
    pcb->pipe->KickOwner();
  }
}
#endif

void FlushHold(Host::Impl* host, Pcb* pcb) {
  if (host->test_app || !pcb->decided || pcb->hold.Empty()) {
    return;
  }
#if !defined(_WIN32)
  if (pcb->pipe != 0) {
    FlushPipe(host, pcb);
    return;
  }
#endif
  if (pcb->out == 0) {
    return;
  }
  if (!pcb->out->Ready()) {
    return;
  }
  Recycle back = HoldRecycle(pcb);
  const bool plain = pcb->out->IsPlainDirect();
  for (int guard = 0; guard < 1024; ++guard) {
    if (pcb->hold.Empty() || pcb->state == kFree) {
      break;
    }
    int wrote = 0;
    std::uint32_t max_drop = 0;
    if (plain) {
      SendSlab slab;
      pcb->hold.CollectSend(pcb->pool, 0, pcb->hold.Size(), &slab);
      if (slab.count == 0 || slab.total == 0) {
        break;
      }
      max_drop = slab.total;
      wrote = pcb->out->WriteAppVec(slab.ptrs, slab.lens, slab.count);
    } else {
      const std::uint8_t* p = 0;
      std::uint32_t n = 0;
      pcb->hold.Head(pcb->pool, &p, &n);
      if (p == 0 || n == 0) {
        break;
      }
      max_drop = n;
      wrote = pcb->out->WriteApp(p, n);
    }
    if (wrote < 0) {
      Kill(host, pcb, "outbound dead");
      return;
    }
    if (wrote == 0) {
      break;
    }
    std::uint32_t drop = static_cast<std::uint32_t>(wrote);
    if (drop > max_drop) {
      drop = max_drop;
    }
    pcb->hold.Drop(pcb->pool, drop, &back);
    NoteDrained(pcb, drop);
    host->bytes_up += drop;
    pcb->bytes_up += drop;
    TrackUp(pcb->track, drop);
  }
  if (pcb->state != kFree && WireWnd(host, pcb, false) > pcb->last_wnd) {
    pcb->ack_due = true;
  }
}

void PullRemote(Host::Impl* host, Pcb* pcb) {
  if (host->test_app || pcb->remote_eof || !pcb->syn_ok) {
    return;
  }
#if !defined(_WIN32)
  if (pcb->pipe != 0) {
    PullPipe(host, pcb);
    return;
  }
#endif
  if (pcb->out == 0) {
    return;
  }
  if (pcb->out->Dead()) {
    Kill(host, pcb, "outbound dead");
    return;
  }
  if (!pcb->out->Ready() && !pcb->out->WantRead()) {
    return;
  }
  if (!CanPullRemote(pcb)) {
    return;
  }
  const bool plain = pcb->out->IsPlainDirect();
  if (plain) {
    for (int i = 0; i < 32; ++i) {
      const std::uint32_t ahead = ReadAhead(pcb);
      if (pcb->buf.Size() >= ahead) {
        return;
      }
      bool floor = false;
      std::uint32_t fit = DownFit(pcb, &floor);
      const std::uint32_t room_left = ahead - pcb->buf.Size();
      if (fit > room_left) {
        fit = room_left;
      }
      if (fit == 0) {
        return;
      }
      ReadSlab slab;
      pcb->buf.PrepareRead(pcb->pool, fit, floor, &slab);
      if (slab.count == 0) {
        return;
      }
      const int got = pcb->out->ReadAppVec(slab.ptrs, slab.lens, slab.count);
      if (got > 0) {
        const std::uint32_t n = static_cast<std::uint32_t>(got);
        pcb->buf.CommitRead(pcb->pool, slab, n);
        host->bytes_down += n;
        pcb->bytes_down += n;
        TrackDown(pcb->track, n);
        continue;
      }
      pcb->buf.CommitRead(pcb->pool, slab, 0);
      if (got == 0) {
        pcb->remote_eof = true;
        return;
      }
      if (got == -2) {
        Kill(host, pcb, "outbound dead");
      }
      return;
    }
    return;
  }
  std::uint8_t tmp[32768];
  for (int i = 0; i < 32; ++i) {
    const std::uint32_t ahead = ReadAhead(pcb);
    if (pcb->buf.Size() >= ahead) {
      return;
    }
    bool floor = false;
    std::uint32_t fit = DownFit(pcb, &floor);
    const std::uint32_t room_left = ahead - pcb->buf.Size();
    if (fit > room_left) {
      fit = room_left;
    }
    if (fit == 0) {
      return;
    }
    std::size_t room = fit;
    if (room > sizeof(tmp)) {
      room = sizeof(tmp);
    }
    const int got = pcb->out->ReadApp(tmp, room);
    if (got > 0) {
      const std::uint32_t n = static_cast<std::uint32_t>(got);
      const std::uint32_t put = floor ? pcb->buf.AppendAdmit(pcb->pool, tmp, n)
                                      : pcb->buf.Append(pcb->pool, tmp, n);
      if (put > 0) {
        host->bytes_down += put;
        pcb->bytes_down += put;
        TrackDown(pcb->track, put);
      }
      if (put < n) {
        break;
      }
      continue;
    }
    if (got == 0) {
      pcb->remote_eof = true;
      return;
    }
    if (got == -2) {
      Kill(host, pcb, "outbound dead");
    }
    return;
  }
}

void MaybeSniff(Host::Impl* host, Pcb* pcb) {
  if (!pcb->sniff_on || pcb->decided || pcb->state == kFree) {
    return;
  }
  net::SniffHit hit;
  std::uint8_t raw[2048];
  const std::uint8_t* data = 0;
  std::size_t n = pcb->hold.Size();
  if (n > 2048u) {
    n = 2048u;
  }
  if (n != 0) {
    const std::uint8_t* head = 0;
    std::uint32_t head_n = 0;
    pcb->hold.Head(pcb->pool, &head, &head_n);
    if (head != 0 && head_n >= n) {
      data = head;
    } else {
      Dest dst;
      dst.p = raw;
      dst.n = static_cast<std::uint32_t>(n);
      pcb->hold.CopyTo(pcb->pool, 0, dst);
      data = raw;
    }
  }
  const net::SniffStatus st = net::TrySniff(data, n, &hit);
  const bool limit = pcb->hold.Size() >= 2048u;
  const bool timed = host->now_us >= pcb->sniff_us;
  if (st == net::kSniffFound) {
    if (!host->test_app && hit.proto == net::kSniffHttp) {
      PCLI_LOG_DEBUG << "sniff http host=" << hit.domain;
    } else if (!host->test_app && hit.proto == net::kSniffTls) {
      PCLI_LOG_DEBUG << "sniff tls sni=" << hit.domain;
    }
    pcb->sniff_proto = hit.proto;
    Dial(host, pcb, hit.domain);
    return;
  }
  if (st == net::kSniffGiveUp || limit || timed || pcb->fin_rcvd) {
    Dial(host, pcb, std::string());
  }
}

route::Decision Pick(Host::Impl* host, Pcb* pcb, const std::string& domain) {
  route::Decision decision;
  if (host->rules == 0) {
    decision.allow = true;
    decision.type = "direct";
    decision.outbound = "direct";
    decision.domain = domain;
    return decision;
  }
  const route::FlowInfo flow = TcpFlow(pcb->their_be, pcb->their_port, pcb->our_port,
                                       static_cast<net::SniffProto>(pcb->sniff_proto));
  if (!domain.empty() && host->rules->SniffEnabled()) {
    decision = host->rules->DecideSniff(pcb->our_be, domain,
                                        host->rules->SniffOverrideDestination(), flow);
  } else {
    decision = host->rules->DecideDest(pcb->our_be, flow);
  }
  return decision;
}

}  // namespace

void Dial(Host::Impl* host, Pcb* pcb, const std::string& domain) {
  if (host == 0 || pcb == 0 || pcb->state == kFree) {
    return;
  }
  pcb->sniff_on = false;
  pcb->decided = true;
  if (pcb->out != 0) {
    return;
  }
#if !defined(_WIN32)
  if (pcb->pipe != 0) {
    return;
  }
#endif
  if (!domain.empty()) {
    pcb->domain = domain;
  }
  if (host->test_app) {
    return;
  }
  const route::Decision decision = Pick(host, pcb, domain);
  if (pcb->domain.empty()) {
    pcb->domain = decision.domain;
  }
  if (!decision.allow || decision.type == "reject") {
    LogFlow(host, pcb, "reject");
    Kill(host, pcb, "");
    return;
  }
  if (pcb->track == 0) {
    ConnMeta meta;
    meta.src_be = pcb->their_be;
    meta.src_port = pcb->their_port;
    meta.dst_be = pcb->our_be;
    meta.dst_port = pcb->our_port;
    meta.host = pcb->domain;
    meta.decision = &decision;
    pcb->track = TrackOpen(meta);
  }
#if !defined(_WIN32)
  if (host->wire != 0 && decision.type != "direct") {
    FlowPipe* pipe = host->wire->OpenTcp(decision, pcb->our_be, pcb->our_port, pcb->their_be,
                                         pcb->their_port);
    if (pipe == 0) {
      LogFlow(host, pcb, "dial failed");
      Kill(host, pcb, "");
      return;
    }
    pcb->pipe = pipe;
    std::string ev = std::string("via ") + decision.outbound;
    if (!pcb->domain.empty()) {
      ev += " host=" + pcb->domain;
    }
    LogFlow(host, pcb, ev);
    return;
  }
#endif
  OutboundTcp* out = new (std::nothrow) OutboundTcp();
  if (out == 0) {
    Kill(host, pcb, "dial failed");
    return;
  }
  out->SetEgress(host->egress);
#if defined(PCLI_HAS_HYSTERIA2)
  out->SetHy2Pool(&host->hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
  out->SetHy2mPool(&host->hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  out->SetHy2mlPool(&host->hy2ml);
#endif
#if defined(PCLI_HAS_TCPMESH)
  out->SetTcpMeshPool(&host->tcpmesh);
#endif
#if defined(PCLI_HAS_TUIC)
  out->SetTuicPool(&host->tuic);
#endif
  out->SetLan(pcb->their_be, pcb->their_port);
  if (!out->Start(host->rules, decision, pcb->our_be, pcb->our_port, decision.domain)) {
    delete out;
    LogFlow(host, pcb, "dial failed");
    Kill(host, pcb, "");
    return;
  }
  pcb->out = out;
  std::string ev = std::string("via ") + out->ViaTag();
  if (!pcb->domain.empty()) {
    ev += " host=" + pcb->domain;
  }
  LogFlow(host, pcb, ev);
}

void Pump(Host::Impl* host, Pcb* pcb) {
  if (host == 0 || pcb == 0 || pcb->state == kFree || pcb->state == kTimeWait) {
    return;
  }
#if !defined(_WIN32)
  if (pcb->pipe != 0 && pcb->pipe->Dead()) {
    Kill(host, pcb, "outbound dead");
    return;
  }
#endif
  if (pcb->out != 0 && pcb->out->Dead()) {
    Kill(host, pcb, "outbound dead");
    return;
  }
  if (pcb->out != 0 && (pcb->out->NeedsQuicPump() || pcb->out->NeedsDnsPump())) {
    net::PollFd dummy;
    std::memset(&dummy, 0, sizeof(dummy));
    pcb->out->Drive(dummy);
    if (pcb->out->Dead()) {
      Kill(host, pcb, "outbound dead");
      return;
    }
  }
  MaybeSniff(host, pcb);
  if (pcb->state == kFree) {
    return;
  }
  FlushHold(host, pcb);
  if (pcb->state == kFree) {
    return;
  }
  MaybeShutdown(host, pcb);
  MaybeReleaseOutbound(host, pcb);
  if (pcb->out == 0 && pcb->fin_rcvd && pcb->fin_acked &&
#if !defined(_WIN32)
      pcb->pipe == 0 &&
#endif
      (pcb->state == kClosing || pcb->state == kLastAck)) {
    if (pcb->ack_due) {
      EmitAck(host, pcb);
    }
    pcb->state = kTimeWait;
    pcb->tw_us = host->now_us + kTimeWaitUs;
    pcb->timer_us = 0;
    return;
  }
  if (pcb->state == kFree) {
    return;
  }
  PullRemote(host, pcb);
  if (pcb->state == kFree) {
    return;
  }
  Transmit(host, pcb);
  if (!host->in_batch && pcb->ack_due && pcb->state != kFree && pcb->state != kTimeWait) {
    EmitAck(host, pcb);
  }
}

void PumpAll(Host::Impl* host) {
  if (host == 0 || host->pcb == 0) {
    return;
  }
#if !defined(_WIN32)
  if (host->wire != 0) {
    host->wire->ReapDying();
  }
#endif
  const int limit = host->max_pcb_index;
  for (int i = 0; i <= limit; ++i) {
    if (host->pcb[i].state != kFree) {
      Pump(host, &host->pcb[i]);
    }
  }
}

int PullTest(Host::Impl* host, const FlowKey& key, ByteSpan* buf) {
  if (host == 0 || !host->test_app || buf == 0 || buf->data == 0) {
    return -1;
  }
  Pcb* pcb = Find(host, key);
  if (pcb == 0) {
    return -1;
  }
  if (pcb->hold.Empty()) {
    return pcb->fin_rcvd ? 0 : -1;
  }
  if (buf->len == 0) {
    return -1;
  }
  std::uint32_t n = pcb->hold.Size();
  if (buf->len < n) {
    n = static_cast<std::uint32_t>(buf->len);
  }
  Dest dst;
  dst.p = buf->data;
  dst.n = n;
  pcb->hold.CopyTo(pcb->pool, 0, dst);
  Recycle back = HoldRecycle(pcb);
  pcb->hold.Drop(pcb->pool, n, &back);
  NoteDrained(pcb, n);
  if (WireWnd(host, pcb, false) > pcb->last_wnd) {
    EmitAck(host, pcb);
  }
  return static_cast<int>(n);
}

int PushTest(Host::Impl* host, const FlowKey& key, const ConstBytes& buf) {
  if (host == 0 || !host->test_app || buf.data == 0 || buf.len == 0) {
    return -1;
  }
  Pcb* pcb = Find(host, key);
  if (pcb == 0 || !pcb->syn_ok || pcb->remote_eof) {
    return -1;
  }
  const std::uint32_t fit = SendFit(pcb);
  if (fit == 0) {
    return 0;
  }
  std::uint32_t n = static_cast<std::uint32_t>(buf.len);
  if (n > fit) {
    n = fit;
  }
  const std::uint32_t stored = pcb->buf.Append(pcb->pool, buf.data, n);
  if (stored == 0) {
    return 0;
  }
  host->bytes_down += stored;
  pcb->bytes_down += stored;
  Transmit(host, pcb);
  return static_cast<int>(stored);
}

void ShutdownTest(Host::Impl* host, const FlowKey& key) {
  if (host == 0 || !host->test_app) {
    return;
  }
  Pcb* pcb = Find(host, key);
  if (pcb == 0 || pcb->state == kFree) {
    return;
  }
  pcb->remote_eof = true;
  Transmit(host, pcb);
}

}  // namespace detail
}  // namespace netstack
}  // namespace stack
}  // namespace pcli
