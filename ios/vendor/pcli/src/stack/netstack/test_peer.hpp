#pragma once

// 自检和 netstack_sim 里的最小 TCP 对端。不进设备热路径。

#include "pcli/stack/netstack/wire.hpp"

#include <cstring>
#include <vector>

namespace pcli {
namespace stack {
namespace netstack {
namespace testpeer {

struct Hole {
  std::uint32_t seq;
  std::vector<std::uint8_t> data;
  bool fin;
  Hole() : seq(0), fin(false) {}
};

struct Peer {
  std::uint32_t src_be;
  std::uint32_t dst_be;
  std::uint16_t sport;
  std::uint16_t dport;
  std::uint16_t mss;
  int wscale;
  std::uint16_t wnd;
  std::uint32_t snd_nxt;
  std::uint32_t rcv_nxt;
  bool saw_syn;
  bool saw_fin;
  bool saw_rst;
  bool sack;
  bool ts;
  std::uint32_t ts_val;
  std::vector<std::uint8_t> got;
  std::vector<Hole> ooo;
  Peer()
      : src_be(0),
        dst_be(0),
        sport(0),
        dport(0),
        mss(1000),
        wscale(0),
        wnd(65535),
        snd_nxt(1000),
        rcv_nxt(0),
        saw_syn(false),
        saw_fin(false),
        saw_rst(false),
        sack(false),
        ts(false),
        ts_val(0) {}
};

struct Taken {
  bool ok;
  bool syn;
  bool fin;
  bool rst;
  std::uint8_t flags;
  std::uint32_t seq;
  std::uint32_t ack;
  std::uint16_t wnd;
  std::uint16_t mss;
  int wscale;
  std::size_t len;
  Taken()
      : ok(false),
        syn(false),
        fin(false),
        rst(false),
        flags(0),
        seq(0),
        ack(0),
        wnd(0),
        mss(0),
        wscale(-1),
        len(0) {}
};

inline std::uint32_t MemAddr(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
  const std::uint8_t raw[4] = {a, b, c, d};
  std::uint32_t be = 0;
  std::memcpy(&be, raw, 4);
  return be;
}

inline bool Write(const TcpSeg& seg, std::vector<std::uint8_t>* out) {
  if (out == 0) {
    return false;
  }
  out->assign(65536, 0);
  BuiltTcp built;
  built.data = &(*out)[0];
  built.cap = out->size();
  if (!WriteTcp(seg, &built)) {
    out->clear();
    return false;
  }
  out->resize(built.size);
  return true;
}

inline void Fill(const Peer& peer, TcpSeg* seg) {
  seg->src_be = peer.src_be;
  seg->dst_be = peer.dst_be;
  seg->sport = peer.sport;
  seg->dport = peer.dport;
  seg->wnd = peer.wnd;
  seg->ack = peer.rcv_nxt;
}

inline bool PeerSyn(Peer* peer, std::vector<std::uint8_t>* out) {
  TcpSeg seg;
  Fill(*peer, &seg);
  seg.seq = peer->snd_nxt;
  seg.flags = kTcpSyn;
  seg.mss = peer->mss;
  seg.wscale = peer->wscale;
  seg.sack_perm = peer->sack;
  if (peer->ts) {
    seg.ts_ok = true;
    seg.ts_val = peer->ts_val;
    seg.ts_ecr = 0;
  }
  peer->snd_nxt += 1u;
  return Write(seg, out);
}

struct Chunk {
  std::uint32_t seq;
  const std::uint8_t* data;
  std::size_t len;
  bool fin;
  Chunk() : seq(0), data(0), len(0), fin(false) {}
};

inline bool PeerBytes(Peer* peer, const Chunk& chunk, std::vector<std::uint8_t>* out) {
  TcpSeg seg;
  Fill(*peer, &seg);
  seg.seq = chunk.seq;
  seg.flags = kTcpAck;
  if (chunk.len != 0) {
    seg.flags = static_cast<std::uint8_t>(seg.flags | kTcpPsh);
  }
  if (chunk.fin) {
    seg.flags = static_cast<std::uint8_t>(seg.flags | kTcpFin);
  }
  seg.payload = chunk.len == 0 ? 0 : chunk.data;
  seg.len = chunk.len;
  return Write(seg, out);
}

inline bool PeerSend(Peer* peer, const Chunk& chunk, std::vector<std::uint8_t>* out) {
  Chunk at = chunk;
  at.seq = peer->snd_nxt;
  if (!PeerBytes(peer, at, out)) {
    return false;
  }
  peer->snd_nxt += static_cast<std::uint32_t>(chunk.len);
  if (chunk.fin) {
    peer->snd_nxt += 1u;
  }
  return true;
}

inline bool PeerAck(Peer* peer, std::vector<std::uint8_t>* out) {
  Chunk chunk;
  chunk.seq = peer->snd_nxt;
  return PeerBytes(peer, chunk, out);
}

inline void PullPeer(Peer* peer) {
  for (int guard = 0; guard < 64; ++guard) {
    bool moved = false;
    for (std::size_t i = 0; i < peer->ooo.size(); ++i) {
      Hole& hole = peer->ooo[i];
      const std::uint32_t end = hole.seq + static_cast<std::uint32_t>(hole.data.size());
      if (hole.seq != peer->rcv_nxt &&
          !(hole.seq < peer->rcv_nxt && end > peer->rcv_nxt)) {
        continue;
      }
      std::uint32_t skip = 0;
      if (hole.seq < peer->rcv_nxt) {
        skip = peer->rcv_nxt - hole.seq;
      }
      if (skip < hole.data.size()) {
        peer->got.insert(peer->got.end(), hole.data.begin() + static_cast<std::ptrdiff_t>(skip),
                         hole.data.end());
        peer->rcv_nxt += static_cast<std::uint32_t>(hole.data.size() - skip);
      }
      if (hole.fin) {
        peer->saw_fin = true;
        peer->rcv_nxt += 1u;
      }
      peer->ooo.erase(peer->ooo.begin() + static_cast<std::ptrdiff_t>(i));
      moved = true;
      break;
    }
    if (!moved) {
      return;
    }
  }
}

inline void Keep(Peer* peer, const Chunk& chunk) {
  if (chunk.seq == peer->rcv_nxt) {
    if (chunk.len != 0 && chunk.data != 0) {
      peer->got.insert(peer->got.end(), chunk.data, chunk.data + chunk.len);
      peer->rcv_nxt += static_cast<std::uint32_t>(chunk.len);
    }
    if (chunk.fin) {
      peer->saw_fin = true;
      peer->rcv_nxt += 1u;
    }
    PullPeer(peer);
    return;
  }
  if (chunk.seq < peer->rcv_nxt) {
    return;
  }
  Hole hole;
  hole.seq = chunk.seq;
  hole.fin = chunk.fin;
  if (chunk.len != 0 && chunk.data != 0) {
    hole.data.assign(chunk.data, chunk.data + chunk.len);
  }
  peer->ooo.push_back(hole);
}

struct TakeIo {
  const std::uint8_t* frame;
  std::size_t len;
  Taken* info;
  std::vector<std::uint8_t>* reply;
  TakeIo() : frame(0), len(0), info(0), reply(0) {}
};

inline bool PeerTake(Peer* peer, TakeIo* io) {
  if (io == 0 || io->info == 0) {
    return false;
  }
  Taken* info = io->info;
  *info = Taken();
  ParsedTcp parsed;
  if (!ParseTcp(io->frame, io->len, &parsed)) {
    return false;
  }
  info->ok = true;
  info->flags = parsed.seg.flags;
  info->syn = (parsed.seg.flags & kTcpSyn) != 0;
  info->fin = (parsed.seg.flags & kTcpFin) != 0;
  info->rst = (parsed.seg.flags & kTcpRst) != 0;
  info->seq = parsed.seg.seq;
  info->ack = parsed.seg.ack;
  info->wnd = parsed.seg.wnd;
  info->mss = parsed.seg.mss;
  info->wscale = parsed.seg.wscale;
  info->len = parsed.seg.len;
  if (info->rst) {
    peer->saw_rst = true;
    return true;
  }
  if (info->syn) {
    peer->saw_syn = true;
    peer->rcv_nxt = parsed.seg.seq + 1u;
  }
  if (info->len != 0 || info->fin) {
    Chunk chunk;
    chunk.seq = parsed.seg.seq;
    chunk.data = parsed.seg.payload;
    chunk.len = parsed.seg.len;
    chunk.fin = info->fin;
    Keep(peer, chunk);
  }
  if (io->reply != 0 && (info->syn || info->fin || info->len != 0)) {
    return PeerAck(peer, io->reply);
  }
  return true;
}

}  // namespace testpeer
}  // namespace netstack
}  // namespace stack
}  // namespace pcli
