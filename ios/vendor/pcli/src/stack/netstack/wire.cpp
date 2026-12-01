#include "pcli/stack/netstack/wire.hpp"

#include "pcli/stack/netstack/csum.hpp"

#include <cstring>
#include <vector>

namespace pcli {
namespace stack {
namespace netstack {
namespace {

std::uint16_t Read16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

std::uint32_t Read32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}

void Write16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v & 0xffu);
}

void Write32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
  p[3] = static_cast<std::uint8_t>(v & 0xffu);
}

std::uint32_t LoadAddr(const std::uint8_t* p) {
  std::uint32_t be = 0;
  std::memcpy(&be, p, 4);
  return be;
}

void StoreAddr(std::uint8_t* p, std::uint32_t be) { std::memcpy(p, &be, 4); }

struct SumIn {
  std::uint32_t src_be;
  std::uint32_t dst_be;
  const std::uint8_t* tcp;
  std::size_t len;
};

bool TcpSumOk(const SumIn& in) {
  if (in.tcp == 0 || in.len < 20) {
    return false;
  }
  const unsigned got =
      (static_cast<unsigned>(in.tcp[16]) << 8) | static_cast<unsigned>(in.tcp[17]);
  TcpCsum csum;
  csum.src_be = in.src_be;
  csum.dst_be = in.dst_be;
  csum.tcp = in.tcp;
  csum.len = in.len;
  return TcpChecksum(csum) == got;
}

void WriteTs(std::uint8_t* p, std::uint32_t val, std::uint32_t ecr) {
  Write32(p, val);
  Write32(p + 4, ecr);
}

void ReadOpts(const std::uint8_t* tcp, std::size_t hdr, TcpSeg* seg) {
  if (seg == 0) {
    return;
  }
  seg->mss = 0;
  seg->wscale = -1;
  seg->sack_perm = false;
  seg->ts_ok = false;
  seg->sack_n = 0;
  std::size_t i = 20;
  while (i < hdr) {
    const unsigned kind = tcp[i];
    if (kind == 0) {
      return;
    }
    if (kind == 1) {
      ++i;
      continue;
    }
    if (i + 1 >= hdr) {
      return;
    }
    const unsigned len = tcp[i + 1];
    if (len < 2 || i + len > hdr) {
      return;
    }
    if (kind == 2 && len == 4) {
      seg->mss = Read16(tcp + i + 2);
    } else if (kind == 3 && len == 3) {
      int shift = tcp[i + 2];
      if (shift > 14) {
        shift = 14;
      }
      seg->wscale = shift;
    } else if (kind == 4 && len == 2) {
      seg->sack_perm = true;
    } else if (kind == 8 && len == 10) {
      seg->ts_ok = true;
      seg->ts_val = Read32(tcp + i + 2);
      seg->ts_ecr = Read32(tcp + i + 6);
    } else if (kind == 5 && len >= 10 && ((len - 2) % 8u) == 0) {
      int blocks = static_cast<int>((len - 2) / 8u);
      if (blocks > 4) {
        blocks = 4;
      }
      for (int b = 0; b < blocks; ++b) {
        seg->sack_l[b] = Read32(tcp + i + 2 + static_cast<std::size_t>(b) * 8u);
        seg->sack_r[b] = Read32(tcp + i + 6 + static_cast<std::size_t>(b) * 8u);
      }
      seg->sack_n = blocks;
    }
    i += len;
  }
}

std::size_t FillSyn(const TcpSeg& seg, std::uint8_t* opts) {
  std::size_t n = 0;
  if (seg.mss != 0) {
    opts[n++] = 2;
    opts[n++] = 4;
    opts[n++] = static_cast<std::uint8_t>(seg.mss >> 8);
    opts[n++] = static_cast<std::uint8_t>(seg.mss & 0xffu);
  }
  if (seg.sack_perm) {
    opts[n++] = 4;
    opts[n++] = 2;
  }
  if (seg.wscale >= 0) {
    opts[n++] = 3;
    opts[n++] = 3;
    int shift = seg.wscale;
    if (shift > 14) {
      shift = 14;
    }
    opts[n++] = static_cast<std::uint8_t>(shift);
  }
  if (seg.ts_ok) {
    while ((n % 4u) != 0) {
      opts[n++] = 1;
    }
    opts[n++] = 8;
    opts[n++] = 10;
    WriteTs(opts + n, seg.ts_val, seg.ts_ecr);
    n += 8;
  }
  while ((n % 4u) != 0) {
    opts[n++] = 0;
  }
  return n;
}

std::size_t FillData(const TcpSeg& seg, std::uint8_t* opts) {
  std::size_t n = 0;
  if (seg.ts_ok) {
    opts[n++] = 1;
    opts[n++] = 1;
    opts[n++] = 8;
    opts[n++] = 10;
    WriteTs(opts + n, seg.ts_val, seg.ts_ecr);
    n += 8;
  }
  int blocks = seg.sack_n;
  if (blocks > 4) {
    blocks = 4;
  }
  const int fit = (40 - static_cast<int>(n) - 2) / 8;
  if (blocks > fit) {
    blocks = fit;
  }
  if (blocks > 0) {
    opts[n++] = 5;
    opts[n++] = static_cast<std::uint8_t>(2 + 8 * blocks);
    for (int b = 0; b < blocks; ++b) {
      Write32(opts + n, seg.sack_l[b]);
      n += 4;
      Write32(opts + n, seg.sack_r[b]);
      n += 4;
    }
  }
  while ((n % 4u) != 0) {
    opts[n++] = 0;
  }
  return n;
}

std::size_t FillOpts(const TcpSeg& seg, std::uint8_t* opts) {
  if ((seg.flags & kTcpSyn) != 0) {
    return FillSyn(seg, opts);
  }
  if (!seg.ts_ok && seg.sack_n <= 0) {
    return 0;
  }
  return FillData(seg, opts);
}

}  // namespace

TcpSeg::TcpSeg()
    : src_be(0),
      dst_be(0),
      sport(0),
      dport(0),
      seq(0),
      ack(0),
      wnd(0),
      mss(0),
      ip_id(0),
      wscale(-1),
      flags(0),
      sack_perm(false),
      ts_ok(false),
      ts_val(0),
      ts_ecr(0),
      sack_n(0),
      payload(0),
      len(0) {
  sack_l[0] = sack_l[1] = sack_l[2] = sack_l[3] = 0;
  sack_r[0] = sack_r[1] = sack_r[2] = sack_r[3] = 0;
}

ParsedTcp::ParsedTcp() : ok(false) {}

BuiltTcp::BuiltTcp() : data(0), cap(0), size(0) {}

bool ParseTcp(const std::uint8_t* frame, std::size_t n, ParsedTcp* out) {
  return ParseTcp(frame, n, out, false);
}

bool ParseTcp(const std::uint8_t* frame, std::size_t n, ParsedTcp* out, bool skip_csum) {
  if (out == 0) {
    return false;
  }
  out->ok = false;
  out->seg = TcpSeg();
  if (frame == 0 || n < 40 || frame[0] != 0x45 || frame[9] != 6) {
    return false;
  }
  if ((static_cast<unsigned>(frame[6] & 0x3f) | frame[7]) != 0) {
    return false;
  }
  if (!skip_csum && !ChecksumOk(frame, 20)) {
    return false;
  }
  const std::size_t total = Read16(frame + 2);
  if (total < 40 || total > n) {
    return false;
  }
  const std::size_t tcp_len = total - 20;
  const std::size_t hdr = (static_cast<unsigned>(frame[32]) >> 4) * 4u;
  if (hdr < 20 || hdr > tcp_len) {
    return false;
  }
  const std::uint32_t src = LoadAddr(frame + 12);
  const std::uint32_t dst = LoadAddr(frame + 16);
  if (!skip_csum) {
    SumIn sum;
    sum.src_be = src;
    sum.dst_be = dst;
    sum.tcp = frame + 20;
    sum.len = tcp_len;
    if (!TcpSumOk(sum)) {
      return false;
    }
  }
  TcpSeg seg;
  seg.src_be = src;
  seg.dst_be = dst;
  seg.sport = Read16(frame + 20);
  seg.dport = Read16(frame + 22);
  seg.seq = Read32(frame + 24);
  seg.ack = Read32(frame + 28);
  seg.flags = frame[33];
  seg.wnd = Read16(frame + 34);
  seg.ip_id = Read16(frame + 4);
  ReadOpts(frame + 20, hdr, &seg);
  seg.len = tcp_len - hdr;
  seg.payload = seg.len == 0 ? 0 : frame + 20 + hdr;
  out->seg = seg;
  out->ok = true;
  return true;
}

bool WriteTcpHeader(const TcpSeg& seg, bool partial_csum, BuiltTcp* out) {
  if (out == 0 || out->data == 0) {
    return false;
  }
  std::uint8_t opts[40];
  const std::size_t opt_n = FillOpts(seg, opts);
  const std::size_t hdr_len = 40 + opt_n;
  const std::size_t tcp_len = 20 + opt_n + seg.len;
  const std::size_t total = 20 + tcp_len;
  if (hdr_len > out->cap || total > 65535u) {
    return false;
  }
  std::uint8_t* ip = out->data;
  ip[0] = 0x45;
  ip[1] = 0;
  Write16(ip + 2, static_cast<std::uint16_t>(total));
  Write16(ip + 4, seg.ip_id);
  ip[6] = 0x40;
  ip[7] = 0;
  ip[8] = 64;
  ip[9] = 6;
  ip[10] = 0;
  ip[11] = 0;
  StoreAddr(ip + 12, seg.src_be);
  StoreAddr(ip + 16, seg.dst_be);
  Write16(ip + 10, IpChecksum(ip, 20));

  std::uint8_t* tcp = ip + 20;
  Write16(tcp, seg.sport);
  Write16(tcp + 2, seg.dport);
  Write32(tcp + 4, seg.seq);
  Write32(tcp + 8, seg.ack);
  tcp[12] = static_cast<std::uint8_t>(((20 + opt_n) / 4u) << 4);
  tcp[13] = seg.flags;
  Write16(tcp + 14, seg.wnd);
  tcp[16] = 0;
  tcp[17] = 0;
  tcp[18] = 0;
  tcp[19] = 0;
  if (opt_n != 0) {
    std::memcpy(tcp + 20, opts, opt_n);
  }
  if (partial_csum) {
    std::uint32_t sum = 0;
    sum += (static_cast<std::uint32_t>(ip[12]) << 8) | ip[13];
    sum += (static_cast<std::uint32_t>(ip[14]) << 8) | ip[15];
    sum += (static_cast<std::uint32_t>(ip[16]) << 8) | ip[17];
    sum += (static_cast<std::uint32_t>(ip[18]) << 8) | ip[19];
    sum += 6u;
    sum += static_cast<std::uint32_t>(tcp_len);
    while ((sum >> 16) != 0) {
      sum = (sum & 0xffffu) + (sum >> 16);
    }
    Write16(tcp + 16, static_cast<std::uint16_t>(sum));
  } else if (seg.len == 0) {
    TcpCsum csum;
    csum.src_be = seg.src_be;
    csum.dst_be = seg.dst_be;
    csum.tcp = tcp;
    csum.len = tcp_len;
    Write16(tcp + 16, TcpChecksum(csum));
  }
  out->size = hdr_len;
  return true;
}

bool WriteTcp(const TcpSeg& seg, BuiltTcp* out) {
  if (out == 0 || out->data == 0) {
    return false;
  }
  std::uint8_t opts[40];
  const std::size_t opt_n = FillOpts(seg, opts);
  if (seg.len > 0 && seg.payload == 0) {
    return false;
  }
  const std::size_t tcp_len = 20 + opt_n + seg.len;
  const std::size_t total = 20 + tcp_len;
  if (total > out->cap || total > 65535u) {
    return false;
  }
  std::uint8_t* ip = out->data;
  ip[0] = 0x45;
  ip[1] = 0;
  Write16(ip + 2, static_cast<std::uint16_t>(total));
  Write16(ip + 4, seg.ip_id);
  ip[6] = 0x40;
  ip[7] = 0;
  ip[8] = 64;
  ip[9] = 6;
  ip[10] = 0;
  ip[11] = 0;
  StoreAddr(ip + 12, seg.src_be);
  StoreAddr(ip + 16, seg.dst_be);
  Write16(ip + 10, IpChecksum(ip, 20));

  std::uint8_t* tcp = ip + 20;
  Write16(tcp, seg.sport);
  Write16(tcp + 2, seg.dport);
  Write32(tcp + 4, seg.seq);
  Write32(tcp + 8, seg.ack);
  tcp[12] = static_cast<std::uint8_t>(((20 + opt_n) / 4u) << 4);
  tcp[13] = seg.flags;
  Write16(tcp + 14, seg.wnd);
  tcp[16] = 0;
  tcp[17] = 0;
  tcp[18] = 0;
  tcp[19] = 0;
  if (opt_n != 0) {
    std::memcpy(tcp + 20, opts, opt_n);
  }
  if (seg.len != 0) {
    std::memcpy(tcp + 20 + opt_n, seg.payload, seg.len);
  }
  TcpCsum csum;
  csum.src_be = seg.src_be;
  csum.dst_be = seg.dst_be;
  csum.tcp = tcp;
  csum.len = tcp_len;
  Write16(tcp + 16, TcpChecksum(csum));
  out->size = total;
  return true;
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
