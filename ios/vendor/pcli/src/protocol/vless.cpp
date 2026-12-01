#include "pcli/protocol/vless.hpp"

#include "pcli/outbound/registry.hpp"
#include "pcli/net/ip6.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cstring>
#include <iostream>
#include <mutex>

#if defined(PCLI_HAS_VLESS)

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

bool ParseUuid(const std::string& text, std::uint8_t out[16]) {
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

bool Matches(const std::vector<std::uint8_t>& got, const std::uint8_t* expect,
             std::size_t n) {
  if (got.size() != n) {
    return false;
  }
  return std::memcmp(&got[0], expect, n) == 0;
}

bool AppendPortAddr(const XudpAddr& addr, std::vector<std::uint8_t>* out) {
  if (addr.port == 0) {
    return false;
  }
  const bool v6 = net::IsV6Literal(addr.domain);
  const bool domain = !v6 && HostOk(addr.domain);
  if (!v6 && !domain && addr.be_addr == 0) {
    return false;
  }
  out->push_back(static_cast<std::uint8_t>(addr.port >> 8));
  out->push_back(static_cast<std::uint8_t>(addr.port));
  if (v6) {
    return net::PutV6Addr(addr.domain, 0x03, out);
  }
  if (domain) {
    out->push_back(0x02);
    out->push_back(static_cast<std::uint8_t>(addr.domain.size()));
    out->insert(out->end(), addr.domain.begin(), addr.domain.end());
    return true;
  }
  out->push_back(0x01);
  const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&addr.be_addr);
  out->insert(out->end(), raw, raw + 4);
  return true;
}

bool ParsePortAddr(const std::uint8_t* p, std::size_t n, XudpAddr* out) {
  if (n < 3) {
    return false;
  }
  out->be_addr = 0;
  out->domain.clear();
  out->port = static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
  const std::uint8_t atyp = p[2];
  if (atyp == 0x01) {
    if (n < 7) {
      return false;
    }
    std::memcpy(&out->be_addr, p + 3, 4);
    return true;
  }
  if (atyp == 0x02) {
    if (n < 4) {
      return false;
    }
    const std::size_t dlen = p[3];
    if (dlen == 0 || n < 4 + dlen) {
      return false;
    }
    out->domain.assign(reinterpret_cast<const char*>(p + 4), dlen);
    return true;
  }
  if (atyp == 0x03) {
    if (n < 19) {
      return false;
    }
    out->domain = net::V6Text(p + 3);
    return !out->domain.empty();
  }
  return false;
}

bool SelfCheckXudp() {
  const std::uint8_t raw[4] = {1, 2, 3, 4};
  const std::uint8_t gid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  const std::uint8_t hi[2] = {'h', 'i'};
  XudpFrameIn in;
  in.is_new = true;
  std::memcpy(&in.addr.be_addr, raw, 4);
  in.addr.port = 53;
  in.payload = hi;
  in.payload_n = 2;
  in.global_id = gid;
  std::vector<std::uint8_t> wire;
  if (!VlessXudpFrame(in, &wire) || wire.size() != 26) {
    return false;
  }
  if (wire[0] != 0x00 || wire[1] != 20 || wire[2] != 0 || wire[3] != 0 ||
      wire[4] != kXudpStatusNew || wire[5] != kXudpOptData || wire[6] != 0x02) {
    return false;
  }
  XudpPacket pkt;
  if (VlessXudpDecode(&wire[0], wire.size(), &pkt) != 26 || pkt.status != kXudpStatusNew ||
      !pkt.has_addr || pkt.addr.be_addr != in.addr.be_addr || pkt.addr.port != 53 ||
      pkt.payload.size() != 2 || pkt.payload[0] != 'h' || pkt.payload[1] != 'i') {
    return false;
  }
  if (VlessXudpDecode(&wire[0], wire.size() - 1, &pkt) != 0) {
    return false;
  }
  XudpFrameIn keep;
  keep.is_new = false;
  keep.addr.domain = "a.b";
  keep.addr.port = 443;
  keep.payload = hi;
  keep.payload_n = 2;
  if (!VlessXudpFrame(keep, &wire) || wire.size() != 18) {
    return false;
  }
  if (VlessXudpDecode(&wire[0], wire.size(), &pkt) != 18 || pkt.status != kXudpStatusKeep ||
      !pkt.has_addr || pkt.addr.domain != "a.b" || pkt.addr.port != 443) {
    return false;
  }
  return true;
}

bool SelfCheck() {
  VlessAddr addr;
  addr.port = 80;
  const std::uint8_t raw[4] = {1, 2, 3, 4};
  std::memcpy(&addr.be_addr, raw, 4);
  std::vector<std::uint8_t> got;
  if (!VlessHeader("00000000-0000-0000-0000-000000000000", addr, &got)) {
    return false;
  }
  const std::uint8_t expect[26] = {0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                   0x00, 0x01, 0x00, 0x50, 0x01, 1, 2, 3, 4};
  if (!Matches(got, expect, 26)) {
    return false;
  }
  VlessAddr mux;
  mux.cmd = kVlessCmdMux;
  mux.flow = kVlessFlowVisionUdp443;
  if (!VlessHeader("00000000-0000-0000-0000-000000000000", mux, &got)) {
    return false;
  }
  if (got.size() != 1 + 16 + 1 + 18 + 1 || got[got.size() - 1] != kVlessCmdMux) {
    return false;
  }
  std::vector<std::uint8_t> payload(300, 0xab);
  if (!VlessUdpFrame(payload, &got)) {
    return false;
  }
  // 300 = 0x012c
  return got.size() == 302 && got[0] == 0x01 && got[1] == 0x2c && got[2] == 0xab &&
         got[301] == 0xab && SelfCheckXudp();
}

bool Ready() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  state = 1;
  if (!SelfCheck()) {
    state = -1;
    std::cerr << "vless self-check failed\n";
    return false;
  }
  return true;
}

}  // namespace

bool VlessIsVisionFlow(const std::string& flow) {
  return flow == kVlessFlowVision || flow == kVlessFlowVisionUdp443;
}

bool VlessUuid(const std::string& text, std::uint8_t out[16]) { return ParseUuid(text, out); }

bool VlessHeader(const std::string& uuid, const VlessAddr& addr,
                 std::vector<std::uint8_t>* out) {
  if (out == 0 || !Ready()) {
    return false;
  }
  const std::uint8_t cmd = addr.cmd == 0 ? kVlessCmdTcp : addr.cmd;
  if (cmd != kVlessCmdTcp && cmd != kVlessCmdUdp && cmd != kVlessCmdMux) {
    return false;
  }
  std::uint8_t id[16];
  if (!ParseUuid(uuid, id)) {
    return false;
  }
  XudpAddr dst;
  dst.be_addr = addr.be_addr;
  dst.port = addr.port;
  dst.domain = addr.domain;
  std::vector<std::uint8_t> addr_wire;
  if (cmd != kVlessCmdMux && !AppendPortAddr(dst, &addr_wire)) {
    return false;
  }
  out->clear();
  out->push_back(0x00);
  out->insert(out->end(), id, id + 16);
  if (!addr.flow.empty()) {
    if (!VlessIsVisionFlow(addr.flow)) {
      return false;
    }
    // Addons{Flow=1}：tag 0x0a、长度、字符串；线上统一编码为 xtls-rprx-vision（剥掉 -udp443）。
    const std::size_t flow_n = sizeof(kVlessFlowVision) - 1;
    out->push_back(static_cast<std::uint8_t>(flow_n + 2));
    out->push_back(0x0a);
    out->push_back(static_cast<std::uint8_t>(flow_n));
    out->insert(out->end(), kVlessFlowVision, kVlessFlowVision + flow_n);
  } else {
    out->push_back(0x00);
  }
  out->push_back(cmd);
  if (cmd != kVlessCmdMux) {
    out->insert(out->end(), addr_wire.begin(), addr_wire.end());
  }
  return true;
}

bool VlessUdpFrame(const std::vector<std::uint8_t>& payload, std::vector<std::uint8_t>* out) {
  if (out == 0 || payload.size() > 0xffffu) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<std::uint8_t>(payload.size() >> 8));
  out->push_back(static_cast<std::uint8_t>(payload.size()));
  out->insert(out->end(), payload.begin(), payload.end());
  return true;
}

bool VlessXudpGlobalId(std::uint32_t src_be, std::uint16_t sport, std::uint8_t out[8]) {
  if (out == 0) {
    return false;
  }
  static std::mutex mu;
  static bool init = false;
  static std::uint8_t key[32];
  std::uint8_t buf[38];
  {
    std::lock_guard<std::mutex> lock(mu);
    if (!init) {
      if (RAND_bytes(key, static_cast<int>(sizeof(key))) != 1) {
        std::memset(key, 0x5a, sizeof(key));
      }
      init = true;
    }
    std::memcpy(buf, key, 32);
  }
  std::memcpy(buf + 32, &src_be, 4);
  buf[36] = static_cast<std::uint8_t>(sport >> 8);
  buf[37] = static_cast<std::uint8_t>(sport);
  std::uint8_t dig[32];
  unsigned dlen = 0;
  if (EVP_Digest(buf, sizeof(buf), dig, &dlen, EVP_sha256(), 0) != 1 || dlen < 8) {
    return false;
  }
  std::memcpy(out, dig, 8);
  return true;
}

bool VlessXudpFrame(const XudpFrameIn& in, std::vector<std::uint8_t>* out) {
  if (out == 0 || in.payload_n > 0xffffu || (in.payload_n > 0 && in.payload == 0)) {
    return false;
  }
  std::vector<std::uint8_t> addr_wire;
  const bool has_addr = AppendPortAddr(in.addr, &addr_wire);
  if (in.is_new && !has_addr) {
    return false;
  }
  const bool with_gid = in.is_new && in.global_id != 0;
  const std::size_t meta_len = 4 + (has_addr ? 1 + addr_wire.size() : 0) + (with_gid ? 8 : 0);
  if (meta_len > 0xffffu) {
    return false;
  }
  out->clear();
  out->reserve(2 + meta_len + 2 + in.payload_n);
  out->push_back(static_cast<std::uint8_t>(meta_len >> 8));
  out->push_back(static_cast<std::uint8_t>(meta_len));
  out->push_back(0x00);  // session_id=0 (XUDP 约定，Vision 服务端以此区分 XUDP)
  out->push_back(0x00);
  out->push_back(in.is_new ? kXudpStatusNew : kXudpStatusKeep);
  out->push_back(kXudpOptData);
  if (has_addr) {
    out->push_back(0x02);  // NetworkUDP
    out->insert(out->end(), addr_wire.begin(), addr_wire.end());
  }
  if (with_gid) {
    out->insert(out->end(), in.global_id, in.global_id + 8);
  }
  out->push_back(static_cast<std::uint8_t>(in.payload_n >> 8));
  out->push_back(static_cast<std::uint8_t>(in.payload_n));
  if (in.payload_n > 0) {
    out->insert(out->end(), in.payload, in.payload + in.payload_n);
  }
  return true;
}

int VlessXudpDecode(const std::uint8_t* data, std::size_t n, XudpPacket* pkt) {
  if (pkt == 0 || (data == 0 && n > 0)) {
    return -1;
  }
  if (n < 2) {
    return 0;
  }
  const std::size_t meta_len = (static_cast<std::size_t>(data[0]) << 8) | data[1];
  if (meta_len < 4) {
    return -1;
  }
  if (n < 2 + meta_len) {
    return 0;
  }
  const std::uint8_t* meta = data + 2;
  const std::uint8_t status = meta[2];
  const std::uint8_t option = meta[3];
  if (status < kXudpStatusNew || status > kXudpStatusKeepAlive) {
    return -1;
  }
  std::size_t total = 2 + meta_len;
  std::size_t plen = 0;
  if ((option & kXudpOptData) != 0) {
    if (n < total + 2) {
      return 0;
    }
    plen = (static_cast<std::size_t>(data[total]) << 8) | data[total + 1];
    total += 2;
    if (n < total + plen) {
      return 0;
    }
  }
  pkt->status = status;
  pkt->option = option;
  pkt->has_addr = false;
  pkt->addr = XudpAddr();
  pkt->payload.clear();
  if (meta_len > 4) {
    const std::uint8_t net_type = meta[4];
    if (net_type == 0x02) {
      if (!ParsePortAddr(meta + 5, meta_len - 5, &pkt->addr)) {
        return -1;
      }
      pkt->has_addr = true;
    } else if (net_type != 0x01) {
      return -1;
    }
  }
  if ((option & kXudpOptData) != 0 && plen > 0) {
    pkt->payload.assign(data + total, data + total + plen);
  }
  return static_cast<int>(total + plen);
}

namespace {

struct Boot {
  Boot() { Ready(); }
};

const outbound::AutoReg kVlessReg("vless");
const Boot kVlessBoot;

}  // namespace
}  // namespace protocol
}  // namespace pcli

#endif
