#include "pcli/protocol/tuic.hpp"
#include "pcli/net/ip6.hpp"

#include "pcli/outbound/registry.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>

namespace pcli {
namespace protocol {
namespace {

int HexNibble(char ch) {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return ch - 'a' + 10;
  }
  if (ch >= 'A' && ch <= 'F') {
    return ch - 'A' + 10;
  }
  return -1;
}

void PutU16(std::vector<std::uint8_t>* out, std::uint16_t v) {
  out->push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
  out->push_back(static_cast<std::uint8_t>(v & 0xff));
}

bool TakeU16(const std::uint8_t* p, std::size_t n, std::size_t* i, std::uint16_t* v) {
  if (*i + 2 > n) {
    return false;
  }
  *v = static_cast<std::uint16_t>((p[*i] << 8) | p[*i + 1]);
  *i += 2;
  return true;
}

bool HostOk(const std::string& host) {
  if (host.empty() || host.size() > 255) {
    return false;
  }
  for (std::size_t i = 0; i < host.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(host[i]);
    if (ch <= 32 || ch >= 127) {
      return false;
    }
  }
  return true;
}

bool SelfCheck() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  std::uint8_t uuid[16];
  if (!TuicParseUuid("00000000-0000-0000-0000-000000000000", uuid)) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  for (int i = 0; i < 16; ++i) {
    if (uuid[i] != 0) {
      state = -1;
      std::cerr << "tuic self-check failed\n";
      return false;
    }
  }
  std::uint8_t token[32];
  std::memset(token, 0xab, sizeof(token));
  std::vector<std::uint8_t> auth;
  if (!TuicEncodeAuth(uuid, token, &auth) || auth.size() != 50 || auth[0] != kTuicVer ||
      auth[1] != kTuicAuth) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  TuicTarget ipv4;
  ipv4.be_addr = 0x01010101u;  // 1.1.1.1 LE on LE host? Use octets.
  {
    const std::uint8_t raw[4] = {1, 1, 1, 1};
    std::memcpy(&ipv4.be_addr, raw, 4);
  }
  ipv4.port = 80;
  std::vector<std::uint8_t> conn;
  if (!TuicEncodeConnect(ipv4, &conn) || conn.size() < 3 || conn[0] != kTuicVer ||
      conn[1] != kTuicConnect || conn[2] != kTuicAddrIpv4) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  TuicTarget back;
  const std::size_t used = TuicTakeAddr(&conn[2], conn.size() - 2, &back);
  if (used == 0 || back.port != 80 || back.be_addr != ipv4.be_addr) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  TuicTarget dom;
  dom.domain = "example.com";
  dom.port = 443;
  std::vector<std::uint8_t> dconn;
  if (!TuicEncodeConnect(dom, &dconn) || dconn[2] != kTuicAddrDomain) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  const std::uint8_t payload[] = {'h', 'i'};
  TuicPktHdr hdr;
  hdr.assoc_id = 1;
  hdr.pkt_id = 7;
  hdr.frag_total = 1;
  hdr.frag_id = 0;
  hdr.size = 2;
  hdr.addr = ipv4;
  std::vector<std::uint8_t> pkt;
  if (!TuicEncodePacket(hdr, payload, 2, &pkt)) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  TuicPktHdr got;
  const std::uint8_t* pl = 0;
  std::size_t total = 0;
  if (!TuicDecodePacket(&pkt[0], pkt.size(), &got, &pl, &total) || got.assoc_id != 1 ||
      got.pkt_id != 7 || got.size != 2 || total != pkt.size() || pl == 0 ||
      std::memcmp(pl, payload, 2) != 0) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  std::vector<std::uint8_t> hb;
  if (!TuicEncodeHeartbeat(&hb) || hb.size() != 2 || hb[0] != kTuicVer || hb[1] != kTuicHeartbeat) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  std::vector<std::uint8_t> diss;
  // Dissociate 固定 4 字节：VER TYPE assoc_id（大端）。0x1234 必须是 12 34，不能是小端。
  if (!TuicEncodeDissociate(0x1234, &diss) || diss.size() != 4 || diss[0] != kTuicVer ||
      diss[1] != kTuicDissociate || diss[2] != 0x12 || diss[3] != 0x34) {
    state = -1;
    std::cerr << "tuic self-check failed\n";
    return false;
  }
  state = 1;
  return true;
}

struct Boot {
  Boot() { SelfCheck(); }
};

Boot g_boot;

}  // namespace

const outbound::AutoReg kTuicReg("tuic");


bool TuicParseUuid(const std::string& text, std::uint8_t out[16]) {
  if (out == 0) {
    return false;
  }
  std::string hex;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '-') {
      continue;
    }
    if (HexNibble(text[i]) < 0) {
      return false;
    }
    hex.push_back(text[i]);
  }
  if (hex.size() != 32) {
    return false;
  }
  for (std::size_t i = 0; i < 16; ++i) {
    const int hi = HexNibble(hex[i * 2]);
    const int lo = HexNibble(hex[i * 2 + 1]);
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return true;
}

bool TuicPutAddr(const TuicTarget& addr, std::vector<std::uint8_t>* out) {
  if (out == 0) {
    return false;
  }
  if (net::IsV6Literal(addr.domain)) {
    if (addr.port == 0) {
      return false;
    }
    net::PutV6Addr(addr.domain, static_cast<std::uint8_t>(kTuicAddrIpv6), out);
    PutU16(out, addr.port);
    return true;
  }
  if (!addr.domain.empty()) {
    if (!HostOk(addr.domain)) {
      return false;
    }
    out->push_back(static_cast<std::uint8_t>(kTuicAddrDomain));
    out->push_back(static_cast<std::uint8_t>(addr.domain.size()));
    out->insert(out->end(), addr.domain.begin(), addr.domain.end());
    PutU16(out, addr.port);
    return true;
  }
  if (addr.be_addr == 0 || addr.port == 0) {
    return false;
  }
  out->push_back(static_cast<std::uint8_t>(kTuicAddrIpv4));
  const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&addr.be_addr);
  out->insert(out->end(), raw, raw + 4);
  PutU16(out, addr.port);
  return true;
}

std::size_t TuicTakeAddr(const std::uint8_t* p, std::size_t n, TuicTarget* addr) {
  if (p == 0 || addr == 0 || n < 1) {
    return 0;
  }
  addr->be_addr = 0;
  addr->port = 0;
  addr->domain.clear();
  const std::uint8_t type = p[0];
  std::size_t i = 1;
  if (type == kTuicAddrNone) {
    return 1;
  }
  if (type == kTuicAddrIpv4) {
    if (i + 4 + 2 > n) {
      return 0;
    }
    std::memcpy(&addr->be_addr, p + i, 4);
    i += 4;
    if (!TakeU16(p, n, &i, &addr->port)) {
      return 0;
    }
    return i;
  }
  if (type == kTuicAddrDomain) {
    if (i >= n) {
      return 0;
    }
    const std::uint8_t len = p[i++];
    if (len == 0 || i + len + 2 > n) {
      return 0;
    }
    addr->domain.assign(reinterpret_cast<const char*>(p + i), reinterpret_cast<const char*>(p + i) + len);
    i += len;
    if (!TakeU16(p, n, &i, &addr->port) || !HostOk(addr->domain)) {
      return 0;
    }
    return i;
  }
  return 0;
}

bool TuicEncodeAuth(const std::uint8_t uuid[16], const std::uint8_t token[32],
                    std::vector<std::uint8_t>* out) {
  if (uuid == 0 || token == 0 || out == 0) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<std::uint8_t>(kTuicVer));
  out->push_back(static_cast<std::uint8_t>(kTuicAuth));
  out->insert(out->end(), uuid, uuid + 16);
  out->insert(out->end(), token, token + 32);
  return true;
}

bool TuicEncodeConnect(const TuicTarget& addr, std::vector<std::uint8_t>* out) {
  if (out == 0) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<std::uint8_t>(kTuicVer));
  out->push_back(static_cast<std::uint8_t>(kTuicConnect));
  return TuicPutAddr(addr, out);
}

bool TuicEncodePacket(const TuicPktHdr& hdr, const std::uint8_t* payload, std::size_t n,
                      std::vector<std::uint8_t>* out) {
  if (out == 0 || (n > 0 && payload == 0) || n != hdr.size) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<std::uint8_t>(kTuicVer));
  out->push_back(static_cast<std::uint8_t>(kTuicPacket));
  PutU16(out, hdr.assoc_id);
  PutU16(out, hdr.pkt_id);
  out->push_back(hdr.frag_total);
  out->push_back(hdr.frag_id);
  PutU16(out, hdr.size);
  if (hdr.frag_id == 0) {
    if (!TuicPutAddr(hdr.addr, out)) {
      return false;
    }
  } else {
    out->push_back(static_cast<std::uint8_t>(kTuicAddrNone));
  }
  if (n > 0) {
    out->insert(out->end(), payload, payload + n);
  }
  return true;
}

bool TuicDecodePacket(const std::uint8_t* p, std::size_t n, TuicPktHdr* hdr,
                      const std::uint8_t** payload, std::size_t* used) {
  if (p == 0 || hdr == 0 || payload == 0 || used == 0 || n < 10) {
    return false;
  }
  if (p[0] != kTuicVer || p[1] != kTuicPacket) {
    return false;
  }
  std::size_t i = 2;
  if (!TakeU16(p, n, &i, &hdr->assoc_id) || !TakeU16(p, n, &i, &hdr->pkt_id)) {
    return false;
  }
  if (i + 2 > n) {
    return false;
  }
  hdr->frag_total = p[i++];
  hdr->frag_id = p[i++];
  if (!TakeU16(p, n, &i, &hdr->size)) {
    return false;
  }
  const std::size_t addr_n = TuicTakeAddr(p + i, n - i, &hdr->addr);
  if (addr_n == 0) {
    return false;
  }
  i += addr_n;
  if (i + hdr->size > n) {
    return false;
  }
  *payload = p + i;
  *used = i + hdr->size;
  return true;
}

bool TuicEncodeHeartbeat(std::vector<std::uint8_t>* out) {
  if (out == 0) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<std::uint8_t>(kTuicVer));
  out->push_back(static_cast<std::uint8_t>(kTuicHeartbeat));
  return true;
}

bool TuicEncodeDissociate(std::uint16_t assoc_id, std::vector<std::uint8_t>* out) {
  if (out == 0) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<std::uint8_t>(kTuicVer));
  out->push_back(static_cast<std::uint8_t>(kTuicDissociate));
  PutU16(out, assoc_id);
  return true;
}

bool TuicCodecOk() { return SelfCheck(); }

}  // namespace protocol
}  // namespace pcli
