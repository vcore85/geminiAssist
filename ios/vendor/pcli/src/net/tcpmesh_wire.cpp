#include "net/tcpmesh_wire.hpp"

#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <cstring>

namespace pcli {
namespace tcpmesh {

namespace {

const std::size_t kSubflowBindBodyLen = 56;
const std::size_t kSubflowBindOkBodyLen = 17;
const std::size_t kSubflowAckBodyLen = 20;
const std::size_t kStreamOpenOkBodyLen = 5;
const std::size_t kStreamWinBodyLen = 16;

const char kSubflowBindMacLabel[20] = {
    'p', 'c', 'l', 'i', '-', 't', 'c', 'p', 'm', 'e',
    's', 'h', '-', 'v', '1', '-', 'b', 'i', 'n', 'd'
};
const char kHmtfMacLabel[7] = {'h', 'm', 't', 'f', '-', 'v', '1'};
const std::uint8_t kHmtfMagic[4] = {'H', 'M', 'T', 'F'};

inline void WriteBe16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
  p[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

inline void WriteBe32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
  p[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

inline void WriteBe64(std::uint8_t* p, std::uint64_t v) {
  WriteBe32(p, static_cast<std::uint32_t>(v >> 32));
  WriteBe32(p + 4, static_cast<std::uint32_t>(v & 0xFFFFFFFFu));
}

inline std::uint16_t ReadBe16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                    static_cast<std::uint16_t>(p[1]));
}

inline std::uint32_t ReadBe24(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 16) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         static_cast<std::uint32_t>(p[2]);
}

inline std::uint32_t ReadBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

inline std::uint64_t ReadBe64(const std::uint8_t* p) {
  return (static_cast<std::uint64_t>(ReadBe32(p)) << 32) |
         static_cast<std::uint64_t>(ReadBe32(p + 4));
}

inline std::uint64_t AbsDiff64(std::uint64_t a, std::uint64_t b) {
  return (a >= b) ? (a - b) : (b - a);
}

bool IsValidRole(std::uint8_t role) {
  return role == kRoleUp || role == kRoleDown || role == kRoleBidir;
}

bool IsValidRstCode(std::uint8_t code) {
  return code >= kRstPeerRst && code <= kRstTombstoneFull;
}

bool IsPrintableAsciiHost(const char* s, std::size_t n) {
  if (n == 0 || n > 255) return false;
  for (std::size_t i = 0; i < n; ++i) {
    unsigned char ch = static_cast<unsigned char>(s[i]);
    if (ch < 0x21u || ch > 0x7Eu) return false;
  }
  return true;
}

bool IsValidTlsVersion(std::uint16_t ver) {
  return ver >= 0x0300u && ver <= 0x0304u;
}

bool ComputeSha256(const std::uint8_t* data, std::size_t len,
                   std::uint8_t out[32]) {
  unsigned int out_len = 0;
  if (EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) != 1) {
    return false;
  }
  return out_len == 32;
}

bool ComputeHmacSha256(const std::string& key, const std::uint8_t* msg,
                       std::size_t msg_len, std::uint8_t out[32]) {
  if (key.empty() || msg == NULL || out == NULL) return false;
  unsigned int out_len = 0;
  if (HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
           msg, msg_len, out, &out_len) == NULL) {
    return false;
  }
  return out_len == 32;
}

bool AppendPaddingBytes(std::uint16_t pad_len, std::vector<std::uint8_t>* out) {
  std::size_t old_sz = out->size();
  out->resize(old_sz + pad_len + 2u);
  if (pad_len > 0) {
    if (RAND_bytes(&(*out)[old_sz], static_cast<int>(pad_len)) != 1) {
      return false;
    }
  }
  WriteBe16(&(*out)[old_sz + pad_len], pad_len);
  return true;
}

bool BeginFrame(const FrameHeader& hdr, std::vector<std::uint8_t>* out) {
  if (out == NULL || !ValidateFrameHeader(hdr)) return false;
  out->clear();
  out->resize(kFrameHeaderLen);
  EncodeFrameHeader(hdr, &(*out)[0]);
  return true;
}

bool CheckDecodeCommon(const FrameHeader& hdr, std::uint8_t expect_type,
                       const std::uint8_t* payload, std::size_t payload_len) {
  if (hdr.type != expect_type) return false;
  if (!ValidateFrameHeader(hdr)) return false;
  if (payload_len != hdr.payload_len) return false;
  if (payload_len > 0 && payload == NULL) return false;
  return true;
}

bool ParseSniExtension(const std::uint8_t* ext, std::size_t elen,
                       std::string* sni_out, bool* has_sni_out) {
  if (elen < 5u) return false;
  std::uint16_t list_len = ReadBe16(ext);
  if (static_cast<std::size_t>(list_len) + 2u != elen || list_len < 3u) {
    return false;
  }
  std::size_t pos = 2u;
  std::size_t end = 2u + list_len;
  bool found_host = false;
  while (pos < end) {
    if (pos + 3u > end) return false;
    std::uint8_t name_type = ext[pos];
    std::uint16_t name_len = ReadBe16(ext + pos + 1u);
    pos += 3u;
    if (pos + name_len > end) return false;
    if (name_type == 0u) {
      if (found_host || name_len == 0u || name_len > 255u) return false;
      std::string lowered;
      lowered.reserve(name_len);
      for (std::uint16_t i = 0; i < name_len; ++i) {
        unsigned char ch = ext[pos + i];
        if (ch < 0x21u || ch > 0x7Eu) return false;
        if (ch >= 'A' && ch <= 'Z') {
          lowered.push_back(static_cast<char>(ch - 'A' + 'a'));
        } else {
          lowered.push_back(static_cast<char>(ch));
        }
      }
      while (!lowered.empty() && lowered[lowered.size() - 1u] == '.') {
        lowered.erase(lowered.size() - 1u);
      }
      if (lowered.empty()) return false;
      *sni_out = lowered;
      *has_sni_out = true;
      found_host = true;
    }
    pos += name_len;
  }
  return true;
}

}  // namespace

// ======================== 帧头与分配前上限校验 ========================

bool IsValidFrameType(std::uint8_t type) {
  switch (type) {
    case kFrameSubflowBind:
    case kFrameSubflowBindOk:
    case kFrameSubflowDrain:
    case kFrameSubflowPing:
    case kFrameSubflowPong:
    case kFrameSubflowAck:
    case kFrameStreamOpen:
    case kFrameStreamOpenOk:
    case kFrameStreamChunk:
    case kFrameStreamFin:
    case kFrameStreamFinAck:
    case kFrameStreamRst:
    case kFrameStreamWin:
    case kFrameStreamRstAck:
    case kFrameUdpDg:
      return true;
    default:
      return false;
  }
}

std::uint32_t MaxPadLen(std::uint8_t type) {
  switch (type) {
    case kFrameSubflowBind:
    case kFrameSubflowBindOk:
      return kMaxPadBind;
    case kFrameStreamChunk:
      return kMaxPadChunk;
    default:
      return 0;
  }
}

std::uint32_t MinBodyLen(std::uint8_t type) {
  switch (type) {
    case kFrameSubflowBind:
      return kSubflowBindBodyLen;
    case kFrameSubflowBindOk:
      return kSubflowBindOkBodyLen;
    case kFrameSubflowDrain:
      return 1;
    case kFrameSubflowPing:
    case kFrameSubflowPong:
      return 8;
    case kFrameSubflowAck:
      return kSubflowAckBodyLen;
    case kFrameStreamOpen:
      return 10;  // flags_mode(1) + min AddrPort(5) + init_win(4)
    case kFrameStreamOpenOk:
      return kStreamOpenOkBodyLen;
    case kFrameStreamChunk:
      return 8;   // offset(8) + data(0..)
    case kFrameStreamFin:
    case kFrameStreamFinAck:
      return 8;
    case kFrameStreamRst:
    case kFrameStreamRstAck:
      return 1;
    case kFrameStreamWin:
      return kStreamWinBodyLen;
    case kFrameUdpDg:
      return 7;   // sid(2) + min AddrPort(5) + payload(0..)
    default:
      return 0;
  }
}

std::uint32_t MaxPayloadLen(std::uint8_t type, std::uint8_t flags) {
  switch (type) {
    case kFrameSubflowBind:
    case kFrameSubflowBindOk:
      return kMaxPayloadBind;
    case kFrameSubflowDrain:
    case kFrameSubflowPing:
    case kFrameSubflowPong:
    case kFrameSubflowAck:
    case kFrameStreamOpenOk:
    case kFrameStreamFin:
    case kFrameStreamFinAck:
    case kFrameStreamRst:
    case kFrameStreamWin:
    case kFrameStreamRstAck:
      return kMaxPayloadCtrl;
    case kFrameStreamOpen:
      return kMaxPayloadOpen;
    case kFrameStreamChunk:
      return ((flags & kFlagPadded) != 0) ? kMaxPayloadChunkPadded
                                          : kMaxPayloadChunkUnpadded;
    case kFrameUdpDg:
      return kMaxPayloadUdpDg;
    default:
      return 0;
  }
}

void EncodeFrameHeader(const FrameHeader& hdr,
                       std::uint8_t out[kFrameHeaderLen]) {
  out[0] = hdr.type;
  out[1] = hdr.flags;
  WriteBe32(out + 2, hdr.stream_id);
  WriteBe32(out + 6, hdr.payload_len);
}

void DecodeFrameHeader(const std::uint8_t in[kFrameHeaderLen],
                       FrameHeader* out) {
  out->type = in[0];
  out->flags = in[1];
  out->stream_id = ReadBe32(in + 2);
  out->payload_len = ReadBe32(in + 6);
}

bool ValidateFrameHeader(const FrameHeader& hdr) {
  if (!IsValidFrameType(hdr.type)) return false;
  if ((hdr.flags & static_cast<std::uint8_t>(~kFlagKnownMask)) != 0) {
    return false;
  }
  const bool padded = (hdr.flags & kFlagPadded) != 0;
  if (padded && MaxPadLen(hdr.type) == 0) return false;
  if (hdr.type == kFrameSubflowBind && !padded) return false;
  if ((hdr.flags & kFlagReqAckSnapshot) != 0 &&
      hdr.type != kFrameSubflowPing) {
    return false;
  }
  if ((hdr.flags & kFlagFin) != 0 && hdr.type != kFrameStreamChunk) {
    return false;
  }
  const std::uint32_t max_len = MaxPayloadLen(hdr.type, hdr.flags);
  const std::uint32_t min_len = MinBodyLen(hdr.type) + (padded ? 2u : 0u);
  if (hdr.payload_len < min_len || hdr.payload_len > max_len) return false;
  if (hdr.payload_len > kMaxFramePayload) return false;
  return true;
}

bool StripPadding(std::uint8_t type, std::uint8_t flags,
                  const std::uint8_t* payload, std::size_t payload_len,
                  std::size_t* body_len_out) {
  if (payload == NULL || body_len_out == NULL || !IsValidFrameType(type)) {
    return false;
  }
  const std::uint32_t min_body = MinBodyLen(type);
  const std::uint32_t max_len = MaxPayloadLen(type, flags);
  const bool padded = (flags & kFlagPadded) != 0;
  if (!padded) {
    if (type == kFrameSubflowBind) return false;
    if (payload_len < min_body || payload_len > max_len) return false;
    *body_len_out = payload_len;
    return true;
  }
  const std::uint32_t max_pad = MaxPadLen(type);
  if (max_pad == 0) return false;
  if (payload_len < static_cast<std::size_t>(min_body) + 2u ||
      payload_len > max_len) {
    return false;
  }
  const std::uint16_t pad_len = ReadBe16(payload + payload_len - 2u);
  if (pad_len > max_pad) return false;
  if (payload_len <
      static_cast<std::size_t>(min_body) + 2u + static_cast<std::size_t>(pad_len)) {
    return false;
  }
  *body_len_out = payload_len - 2u - static_cast<std::size_t>(pad_len);
  return true;
}

// ======================== 统一 AddrPort 编解码 ========================

std::size_t EncodedAddrPortLen(const AddrPort& addr) {
  if (addr.type == kAddrIpv4) return 7u;
  if (addr.type == kAddrIpv6) return 19u;
  if (addr.type == kAddrDomain) {
    if (!IsPrintableAsciiHost(addr.domain.data(), addr.domain.size())) return 0;
    return 4u + addr.domain.size();
  }
  return 0;
}

std::size_t WriteAddrPort(std::uint8_t* buf, std::size_t cap,
                          const AddrPort& addr) {
  const std::size_t need = EncodedAddrPortLen(addr);
  if (buf == NULL || need == 0 || cap < need) return 0;
  buf[0] = static_cast<std::uint8_t>(addr.type);
  if (addr.type == kAddrIpv4) {
    std::memcpy(buf + 1, addr.ip, 4);
    WriteBe16(buf + 5, addr.port);
    return 7u;
  }
  if (addr.type == kAddrIpv6) {
    std::memcpy(buf + 1, addr.ip, 16);
    WriteBe16(buf + 17, addr.port);
    return 19u;
  }
  buf[1] = static_cast<std::uint8_t>(addr.domain.size());
  std::memcpy(buf + 2, addr.domain.data(), addr.domain.size());
  WriteBe16(buf + 2 + addr.domain.size(), addr.port);
  return need;
}

bool EncodeAddrPort(const AddrPort& addr, std::vector<std::uint8_t>* out) {
  if (out == NULL) return false;
  const std::size_t need = EncodedAddrPortLen(addr);
  if (need == 0) return false;
  const std::size_t off = out->size();
  out->resize(off + need);
  return WriteAddrPort(&(*out)[off], need, addr) == need;
}

bool DecodeAddrPort(const std::uint8_t* data, std::size_t len,
                    AddrPort* out, std::size_t* consumed_out) {
  if (data == NULL || len == 0 || out == NULL) return false;
  AddrPort tmp;
  std::size_t consumed = 0;
  const std::uint8_t atype = data[0];
  if (atype == kAddrIpv4) {
    if (len < 7u) return false;
    tmp.type = kAddrIpv4;
    std::memcpy(tmp.ip, data + 1, 4);
    tmp.port = ReadBe16(data + 5);
    consumed = 7u;
  } else if (atype == kAddrIpv6) {
    if (len < 19u) return false;
    tmp.type = kAddrIpv6;
    std::memcpy(tmp.ip, data + 1, 16);
    tmp.port = ReadBe16(data + 17);
    consumed = 19u;
  } else if (atype == kAddrDomain) {
    if (len < 2u) return false;
    const std::size_t dlen = data[1];
    if (dlen == 0u || len < 4u + dlen) return false;
    const char* dom = reinterpret_cast<const char*>(data + 2);
    if (!IsPrintableAsciiHost(dom, dlen)) return false;
    tmp.type = kAddrDomain;
    tmp.domain.assign(dom, dlen);
    tmp.port = ReadBe16(data + 2u + dlen);
    consumed = 4u + dlen;
  } else {
    return false;
  }
  *out = tmp;
  if (consumed_out != NULL) *consumed_out = consumed;
  return true;
}

bool MakeAddrPortFromHost(const std::string& host, std::uint16_t port,
                          AddrPort* out) {
  if (out == NULL || host.empty()) return false;
  AddrPort tmp;
  tmp.port = port;
  struct in_addr in4;
  if (inet_pton(AF_INET, host.c_str(), &in4) == 1) {
    tmp.type = kAddrIpv4;
    std::memcpy(tmp.ip, &in4.s_addr, 4);
    *out = tmp;
    return true;
  }
  struct in6_addr in6;
  if (inet_pton(AF_INET6, host.c_str(), &in6) == 1) {
    tmp.type = kAddrIpv6;
    std::memcpy(tmp.ip, &in6.s6_addr, 16);
    *out = tmp;
    return true;
  }
  if (!IsPrintableAsciiHost(host.data(), host.size())) return false;
  tmp.type = kAddrDomain;
  tmp.domain = host;
  *out = tmp;
  return true;
}

std::string AddrPortHostString(const AddrPort& addr) {
  char buf[INET6_ADDRSTRLEN];
  if (addr.type == kAddrIpv4) {
    if (inet_ntop(AF_INET, addr.ip, buf, sizeof(buf)) != NULL) {
      return std::string(buf);
    }
    return std::string();
  }
  if (addr.type == kAddrIpv6) {
    if (inet_ntop(AF_INET6, addr.ip, buf, sizeof(buf)) != NULL) {
      return std::string(buf);
    }
    return std::string();
  }
  if (addr.type == kAddrDomain) return addr.domain;
  return std::string();
}

// ======================== SUBFLOW_BIND 认证与帧编解码 ========================

bool ComputeSubflowBindMac(const SubflowBindFrame& f,
                           const std::string& session_psk,
                           const std::uint8_t exporter_binding[kBindExporterLen],
                           std::uint8_t mac_out[16]) {
  if (session_psk.empty() || exporter_binding == NULL || mac_out == NULL) {
    return false;
  }
  std::uint8_t mac_input[92];
  std::size_t off = 0;
  std::memcpy(mac_input + off, kSubflowBindMacLabel, 20);
  off += 20;
  WriteBe64(mac_input + off, f.session_id);
  off += 8;
  WriteBe32(mac_input + off, f.subflow_id);
  off += 4;
  mac_input[off++] = f.role;
  mac_input[off++] = f.relay_group;
  WriteBe16(mac_input + off, f.flags_bind);
  off += 2;
  WriteBe64(mac_input + off, f.ts_sec);
  off += 8;
  std::memcpy(mac_input + off, f.nonce, 16);
  off += 16;
  std::memcpy(mac_input + off, exporter_binding, kBindExporterLen);
  off += kBindExporterLen;

  std::uint8_t full_mac[32];
  if (!ComputeHmacSha256(session_psk, mac_input, off, full_mac)) {
    return false;
  }
  std::memcpy(mac_out, full_mac, 16);
  OPENSSL_cleanse(full_mac, sizeof(full_mac));
  OPENSSL_cleanse(mac_input, sizeof(mac_input));
  return true;
}

bool VerifySubflowBind(const SubflowBindFrame& f,
                       const std::string& session_psk,
                       const std::uint8_t exporter_binding[kBindExporterLen],
                       std::uint64_t now_sec) {
  if (!IsValidRole(f.role)) return false;
  if (AbsDiff64(now_sec, f.ts_sec) > kSubflowBindMaxSkewSec) return false;
  std::uint8_t expected[16];
  if (!ComputeSubflowBindMac(f, session_psk, exporter_binding, expected)) {
    return false;
  }
  const int eq = CRYPTO_memcmp(expected, f.mac, 16);
  OPENSSL_cleanse(expected, sizeof(expected));
  return eq == 0;
}

bool EncodeSubflowBind(const SubflowBindFrame& f, std::uint16_t pad_len,
                       std::vector<std::uint8_t>* out) {
  if (!IsValidRole(f.role) || pad_len > kMaxPadBind) return false;
  FrameHeader hdr;
  hdr.type = kFrameSubflowBind;
  hdr.flags = kFlagPadded;
  hdr.stream_id = 0;
  hdr.payload_len = static_cast<std::uint32_t>(kSubflowBindBodyLen + pad_len + 2u);
  if (!BeginFrame(hdr, out)) return false;

  const std::size_t off = out->size();
  out->resize(off + kSubflowBindBodyLen);
  std::uint8_t* p = &(*out)[off];
  WriteBe64(p, f.session_id);
  WriteBe32(p + 8, f.subflow_id);
  p[12] = f.role;
  p[13] = f.relay_group;
  WriteBe16(p + 14, f.flags_bind);
  WriteBe64(p + 16, f.ts_sec);
  std::memcpy(p + 24, f.nonce, 16);
  std::memcpy(p + 40, f.mac, 16);
  return AppendPaddingBytes(pad_len, out);
}

bool DecodeSubflowBind(const FrameHeader& hdr, const std::uint8_t* payload,
                       std::size_t payload_len, SubflowBindFrame* out) {
  if (out == NULL || !CheckDecodeCommon(hdr, kFrameSubflowBind, payload, payload_len)) {
    return false;
  }
  std::size_t body_len = 0;
  if (!StripPadding(hdr.type, hdr.flags, payload, payload_len, &body_len)) {
    return false;
  }
  if (body_len != kSubflowBindBodyLen) return false;
  SubflowBindFrame tmp;
  tmp.session_id = ReadBe64(payload);
  tmp.subflow_id = ReadBe32(payload + 8);
  tmp.role = payload[12];
  tmp.relay_group = payload[13];
  tmp.flags_bind = ReadBe16(payload + 14);
  tmp.ts_sec = ReadBe64(payload + 16);
  std::memcpy(tmp.nonce, payload + 24, 16);
  std::memcpy(tmp.mac, payload + 40, 16);
  if (!IsValidRole(tmp.role)) return false;
  *out = tmp;
  return true;
}

bool EncodeSubflowBindOk(const SubflowBindOkFrame& f, bool padded,
                         std::uint16_t pad_len, std::vector<std::uint8_t>* out) {
  if (f.status == 0 &&
      (f.max_chunk < kMinMaxChunk || f.max_chunk > kMaxChunkSize)) {
    return false;
  }
  if (f.status != 0 && f.max_chunk != 0 &&
      (f.max_chunk < kMinMaxChunk || f.max_chunk > kMaxChunkSize)) {
    return false;
  }
  if (padded && pad_len > kMaxPadBind) return false;
  if (!padded && pad_len != 0) return false;
  FrameHeader hdr;
  hdr.type = kFrameSubflowBindOk;
  hdr.flags = padded ? kFlagPadded : 0;
  hdr.stream_id = 0;
  hdr.payload_len = static_cast<std::uint32_t>(
      kSubflowBindOkBodyLen + (padded ? (pad_len + 2u) : 0u));
  if (!BeginFrame(hdr, out)) return false;

  const std::size_t off = out->size();
  out->resize(off + kSubflowBindOkBodyLen);
  std::uint8_t* p = &(*out)[off];
  WriteBe64(p, f.session_id);
  WriteBe32(p + 8, f.subflow_id);
  p[12] = f.status;
  WriteBe32(p + 13, f.max_chunk);
  if (padded && !AppendPaddingBytes(pad_len, out)) return false;
  return true;
}

bool DecodeSubflowBindOk(const FrameHeader& hdr, const std::uint8_t* payload,
                         std::size_t payload_len, SubflowBindOkFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameSubflowBindOk, payload, payload_len)) {
    return false;
  }
  std::size_t body_len = 0;
  if (!StripPadding(hdr.type, hdr.flags, payload, payload_len, &body_len)) {
    return false;
  }
  if (body_len != kSubflowBindOkBodyLen) return false;
  SubflowBindOkFrame tmp;
  tmp.session_id = ReadBe64(payload);
  tmp.subflow_id = ReadBe32(payload + 8);
  tmp.status = payload[12];
  tmp.max_chunk = ReadBe32(payload + 13);
  if (tmp.status == 0 &&
      (tmp.max_chunk < kMinMaxChunk || tmp.max_chunk > kMaxChunkSize)) {
    return false;
  }
  if (tmp.status != 0 && tmp.max_chunk != 0 &&
      (tmp.max_chunk < kMinMaxChunk || tmp.max_chunk > kMaxChunkSize)) {
    return false;
  }
  *out = tmp;
  return true;
}

bool EncodeSubflowDrain(std::uint8_t reason, std::vector<std::uint8_t>* out) {
  FrameHeader hdr;
  hdr.type = kFrameSubflowDrain;
  hdr.payload_len = 1;
  if (!BeginFrame(hdr, out)) return false;
  out->push_back(reason);
  return true;
}

bool DecodeSubflowDrain(const FrameHeader& hdr, const std::uint8_t* payload,
                        std::size_t payload_len, SubflowDrainFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameSubflowDrain, payload, payload_len)) {
    return false;
  }
  if (payload_len != 1u) return false;
  out->reason = payload[0];
  return true;
}

bool EncodeSubflowPing(std::uint64_t tx_us, bool req_ack_snapshot,
                       std::vector<std::uint8_t>* out) {
  FrameHeader hdr;
  hdr.type = kFrameSubflowPing;
  hdr.flags = req_ack_snapshot ? kFlagReqAckSnapshot : 0;
  hdr.payload_len = 8;
  if (!BeginFrame(hdr, out)) return false;
  const std::size_t off = out->size();
  out->resize(off + 8u);
  WriteBe64(&(*out)[off], tx_us);
  return true;
}

bool DecodeSubflowPing(const FrameHeader& hdr, const std::uint8_t* payload,
                       std::size_t payload_len, SubflowPingFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameSubflowPing, payload, payload_len)) {
    return false;
  }
  if (payload_len != 8u) return false;
  out->tx_us = ReadBe64(payload);
  out->req_ack_snapshot = (hdr.flags & kFlagReqAckSnapshot) != 0;
  return true;
}

bool EncodeSubflowPong(std::uint64_t tx_us, std::vector<std::uint8_t>* out) {
  FrameHeader hdr;
  hdr.type = kFrameSubflowPong;
  hdr.payload_len = 8;
  if (!BeginFrame(hdr, out)) return false;
  const std::size_t off = out->size();
  out->resize(off + 8u);
  WriteBe64(&(*out)[off], tx_us);
  return true;
}

bool DecodeSubflowPong(const FrameHeader& hdr, const std::uint8_t* payload,
                       std::size_t payload_len, std::uint64_t* tx_us_out) {
  if (tx_us_out == NULL ||
      !CheckDecodeCommon(hdr, kFrameSubflowPong, payload, payload_len)) {
    return false;
  }
  if (payload_len != 8u) return false;
  *tx_us_out = ReadBe64(payload);
  return true;
}

bool EncodeSubflowAck(const SubflowAckFrame& f, std::vector<std::uint8_t>* out) {
  FrameHeader hdr;
  hdr.type = kFrameSubflowAck;
  hdr.payload_len = kSubflowAckBodyLen;
  if (!BeginFrame(hdr, out)) return false;
  const std::size_t off = out->size();
  out->resize(off + kSubflowAckBodyLen);
  std::uint8_t* p = &(*out)[off];
  WriteBe32(p, f.acked_subflow_id);
  WriteBe64(p + 4, f.rx_bytes);
  WriteBe64(p + 12, f.rx_rate_bps);
  return true;
}

bool DecodeSubflowAck(const FrameHeader& hdr, const std::uint8_t* payload,
                      std::size_t payload_len, SubflowAckFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameSubflowAck, payload, payload_len)) {
    return false;
  }
  if (payload_len != kSubflowAckBodyLen) return false;
  out->acked_subflow_id = ReadBe32(payload);
  out->rx_bytes = ReadBe64(payload + 4);
  out->rx_rate_bps = ReadBe64(payload + 12);
  return true;
}

bool EncodeStreamOpen(const StreamOpenFrame& f, std::vector<std::uint8_t>* out) {
  const std::size_t addr_len = EncodedAddrPortLen(f.target);
  if (addr_len == 0) return false;
  const std::size_t total_payload = 1u + addr_len + 4u;
  FrameHeader hdr;
  hdr.type = kFrameStreamOpen;
  hdr.stream_id = f.stream_id;
  hdr.payload_len = static_cast<std::uint32_t>(total_payload);
  if (!BeginFrame(hdr, out)) return false;
  out->push_back(f.flags_mode);
  if (!EncodeAddrPort(f.target, out)) return false;
  const std::size_t off = out->size();
  out->resize(off + 4u);
  WriteBe32(&(*out)[off], f.init_win);
  return true;
}

bool DecodeStreamOpen(const FrameHeader& hdr, const std::uint8_t* payload,
                      std::size_t payload_len, StreamOpenFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameStreamOpen, payload, payload_len)) {
    return false;
  }
  if (payload_len < 10u) return false;
  StreamOpenFrame tmp;
  tmp.stream_id = hdr.stream_id;
  tmp.flags_mode = payload[0];
  std::size_t consumed = 0;
  if (!DecodeAddrPort(payload + 1u, payload_len - 5u, &tmp.target, &consumed)) {
    return false;
  }
  // 严格禁止 init_win 之后出现任何多余尾字节。
  if (1u + consumed + 4u != payload_len) return false;
  tmp.init_win = ReadBe32(payload + 1u + consumed);
  *out = tmp;
  return true;
}

bool EncodeStreamOpenOk(const StreamOpenOkFrame& f,
                        std::vector<std::uint8_t>* out) {
  FrameHeader hdr;
  hdr.type = kFrameStreamOpenOk;
  hdr.stream_id = f.stream_id;
  hdr.payload_len = kStreamOpenOkBodyLen;
  if (!BeginFrame(hdr, out)) return false;
  const std::size_t off = out->size();
  out->resize(off + kStreamOpenOkBodyLen);
  (*out)[off] = f.status;
  WriteBe32(&(*out)[off + 1u], f.init_win);
  return true;
}

bool DecodeStreamOpenOk(const FrameHeader& hdr, const std::uint8_t* payload,
                        std::size_t payload_len, StreamOpenOkFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameStreamOpenOk, payload, payload_len)) {
    return false;
  }
  if (payload_len != kStreamOpenOkBodyLen) return false;
  out->stream_id = hdr.stream_id;
  out->status = payload[0];
  out->init_win = ReadBe32(payload + 1u);
  return true;
}

bool EncodeStreamChunk(const StreamChunkFrame& f, bool padded,
                       std::uint16_t pad_len, std::vector<std::uint8_t>* out) {
  if (f.data_len > kMaxChunkSize) return false;
  if (f.data_len > 0 && f.data == NULL) return false;
  if (padded && pad_len > kMaxPadChunk) return false;
  if (!padded && pad_len != 0) return false;

  FrameHeader hdr;
  hdr.type = kFrameStreamChunk;
  hdr.flags = 0;
  if (padded) hdr.flags = static_cast<std::uint8_t>(hdr.flags | kFlagPadded);
  if (f.fin) hdr.flags = static_cast<std::uint8_t>(hdr.flags | kFlagFin);
  if (f.reinject) hdr.flags = static_cast<std::uint8_t>(hdr.flags | kFlagReinject);
  hdr.stream_id = f.stream_id;
  hdr.payload_len = static_cast<std::uint32_t>(
      8u + f.data_len + (padded ? (pad_len + 2u) : 0u));
  if (!BeginFrame(hdr, out)) return false;

  const std::size_t off = out->size();
  out->resize(off + 8u + f.data_len);
  WriteBe64(&(*out)[off], f.offset);
  if (f.data_len > 0) {
    std::memcpy(&(*out)[off + 8u], f.data, f.data_len);
  }
  if (padded && !AppendPaddingBytes(pad_len, out)) return false;
  return true;
}

bool DecodeStreamChunk(const FrameHeader& hdr, const std::uint8_t* payload,
                       std::size_t payload_len, StreamChunkFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameStreamChunk, payload, payload_len)) {
    return false;
  }
  std::size_t body_len = 0;
  if (!StripPadding(hdr.type, hdr.flags, payload, payload_len, &body_len)) {
    return false;
  }
  if (body_len < 8u || body_len - 8u > kMaxChunkSize) return false;
  out->stream_id = hdr.stream_id;
  out->offset = ReadBe64(payload);
  out->data_len = body_len - 8u;
  out->data = (out->data_len > 0) ? (payload + 8u) : NULL;
  out->fin = (hdr.flags & kFlagFin) != 0;
  out->reinject = (hdr.flags & kFlagReinject) != 0;
  return true;
}

bool EncodeStreamFin(const StreamFinFrame& f, std::vector<std::uint8_t>* out) {
  FrameHeader hdr;
  hdr.type = kFrameStreamFin;
  hdr.stream_id = f.stream_id;
  hdr.payload_len = 8;
  if (!BeginFrame(hdr, out)) return false;
  const std::size_t off = out->size();
  out->resize(off + 8u);
  WriteBe64(&(*out)[off], f.final_offset);
  return true;
}

bool DecodeStreamFin(const FrameHeader& hdr, const std::uint8_t* payload,
                     std::size_t payload_len, StreamFinFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameStreamFin, payload, payload_len)) {
    return false;
  }
  if (payload_len != 8u) return false;
  out->stream_id = hdr.stream_id;
  out->final_offset = ReadBe64(payload);
  return true;
}

bool EncodeStreamFinAck(const StreamFinFrame& f,
                        std::vector<std::uint8_t>* out) {
  FrameHeader hdr;
  hdr.type = kFrameStreamFinAck;
  hdr.stream_id = f.stream_id;
  hdr.payload_len = 8;
  if (!BeginFrame(hdr, out)) return false;
  const std::size_t off = out->size();
  out->resize(off + 8u);
  WriteBe64(&(*out)[off], f.final_offset);
  return true;
}

bool DecodeStreamFinAck(const FrameHeader& hdr, const std::uint8_t* payload,
                        std::size_t payload_len, StreamFinFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameStreamFinAck, payload, payload_len)) {
    return false;
  }
  if (payload_len != 8u) return false;
  out->stream_id = hdr.stream_id;
  out->final_offset = ReadBe64(payload);
  return true;
}

bool EncodeStreamRst(const StreamRstFrame& f, std::vector<std::uint8_t>* out) {
  if (!IsValidRstCode(f.code)) return false;
  FrameHeader hdr;
  hdr.type = kFrameStreamRst;
  hdr.stream_id = f.stream_id;
  hdr.payload_len = 1;
  if (!BeginFrame(hdr, out)) return false;
  out->push_back(f.code);
  return true;
}

bool DecodeStreamRst(const FrameHeader& hdr, const std::uint8_t* payload,
                     std::size_t payload_len, StreamRstFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameStreamRst, payload, payload_len)) {
    return false;
  }
  if (payload_len != 1u || !IsValidRstCode(payload[0])) return false;
  out->stream_id = hdr.stream_id;
  out->code = payload[0];
  return true;
}

bool EncodeStreamRstAck(const StreamRstFrame& f,
                        std::vector<std::uint8_t>* out) {
  if (!IsValidRstCode(f.code)) return false;
  FrameHeader hdr;
  hdr.type = kFrameStreamRstAck;
  hdr.stream_id = f.stream_id;
  hdr.payload_len = 1;
  if (!BeginFrame(hdr, out)) return false;
  out->push_back(f.code);
  return true;
}

bool DecodeStreamRstAck(const FrameHeader& hdr, const std::uint8_t* payload,
                        std::size_t payload_len, StreamRstFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameStreamRstAck, payload, payload_len)) {
    return false;
  }
  if (payload_len != 1u || !IsValidRstCode(payload[0])) return false;
  out->stream_id = hdr.stream_id;
  out->code = payload[0];
  return true;
}

bool EncodeStreamWin(const StreamWinFrame& f, std::vector<std::uint8_t>* out) {
  FrameHeader hdr;
  hdr.type = kFrameStreamWin;
  hdr.stream_id = f.stream_id;
  hdr.payload_len = kStreamWinBodyLen;
  if (!BeginFrame(hdr, out)) return false;
  const std::size_t off = out->size();
  out->resize(off + kStreamWinBodyLen);
  WriteBe64(&(*out)[off], f.max_offset);
  WriteBe64(&(*out)[off + 8u], f.rcv_next_offset);
  return true;
}

bool DecodeStreamWin(const FrameHeader& hdr, const std::uint8_t* payload,
                     std::size_t payload_len, StreamWinFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameStreamWin, payload, payload_len)) {
    return false;
  }
  if (payload_len != kStreamWinBodyLen) return false;
  out->stream_id = hdr.stream_id;
  out->max_offset = ReadBe64(payload);
  out->rcv_next_offset = ReadBe64(payload + 8u);
  return true;
}

bool ValidateStreamWin(const StreamWinFrame& f,
                       std::uint64_t local_tx_sent_offset) {
  return f.rcv_next_offset <= f.max_offset &&
         f.rcv_next_offset <= local_tx_sent_offset;
}

bool EncodeUdpDg(const UdpDgFrame& f, std::vector<std::uint8_t>* out) {
  if (f.payload_len > 0 && f.payload == NULL) return false;
  const std::size_t addr_len = EncodedAddrPortLen(f.target);
  if (addr_len == 0) return false;
  const std::size_t total_payload = 2u + addr_len + f.payload_len;
  if (total_payload > kMaxPayloadUdpDg) return false;

  FrameHeader hdr;
  hdr.type = kFrameUdpDg;
  hdr.stream_id = 0;
  hdr.payload_len = static_cast<std::uint32_t>(total_payload);
  if (!BeginFrame(hdr, out)) return false;

  const std::size_t sid_off = out->size();
  out->resize(sid_off + 2u);
  WriteBe16(&(*out)[sid_off], f.sid);
  if (!EncodeAddrPort(f.target, out)) return false;
  if (f.payload_len > 0) {
    const std::size_t data_off = out->size();
    out->resize(data_off + f.payload_len);
    std::memcpy(&(*out)[data_off], f.payload, f.payload_len);
  }
  return true;
}

bool DecodeUdpDg(const FrameHeader& hdr, const std::uint8_t* payload,
                 std::size_t payload_len, UdpDgFrame* out) {
  if (out == NULL ||
      !CheckDecodeCommon(hdr, kFrameUdpDg, payload, payload_len)) {
    return false;
  }
  if (payload_len < 7u) return false;
  UdpDgFrame tmp;
  tmp.sid = ReadBe16(payload);
  std::size_t consumed = 0;
  if (!DecodeAddrPort(payload + 2u, payload_len - 2u, &tmp.target, &consumed)) {
    return false;
  }
  const std::size_t body_off = 2u + consumed;
  tmp.payload_len = payload_len - body_off;
  tmp.payload = (tmp.payload_len > 0) ? (payload + body_off) : NULL;
  *out = tmp;
  return true;
}

// ======================== pcli-tfwd/1 (HMTF) 与第 0 层鉴权 ========================

std::size_t HmtfReplayCache::KeyHash::operator()(const Key& k) const {
  std::uint64_t h = 14695981039346656037ULL;
  h ^= static_cast<std::uint64_t>(k.relay_id & 0xFFu);
  h *= 1099511628211ULL;
  h ^= static_cast<std::uint64_t>((k.relay_id >> 8) & 0xFFu);
  h *= 1099511628211ULL;
  for (std::size_t i = 0; i < 16; ++i) {
    h ^= static_cast<std::uint64_t>(k.nonce[i]);
    h *= 1099511628211ULL;
  }
  return static_cast<std::size_t>(h);
}

HmtfReplayCache::HmtfReplayCache(std::size_t max_entries, std::uint64_t ttl_sec)
    : max_entries_(max_entries > 0 ? max_entries : 1u),
      ttl_sec_(ttl_sec) {}

void HmtfReplayCache::Prune(std::uint64_t now_sec) {
  while (!fifo_.empty()) {
    const Entry& front = fifo_.front();
    if (now_sec >= front.insert_sec && (now_sec - front.insert_sec) > ttl_sec_) {
      seen_.erase(front.key);
      fifo_.pop_front();
    } else {
      break;
    }
  }
}

void HmtfReplayCache::Clear() {
  fifo_.clear();
  seen_.clear();
}

bool HmtfReplayCache::CheckAndInsert(std::uint16_t relay_id,
                                     const std::uint8_t nonce[16],
                                     std::uint64_t now_sec) {
  if (nonce == NULL) return false;
  Prune(now_sec);
  Key key;
  key.relay_id = relay_id;
  std::memcpy(key.nonce, nonce, 16);
  if (seen_.find(key) != seen_.end()) return false;
  while (seen_.size() >= max_entries_ && !fifo_.empty()) {
    seen_.erase(fifo_.front().key);
    fifo_.pop_front();
  }
  Entry e;
  e.key = key;
  e.insert_sec = now_sec;
  seen_.insert(key);
  fifo_.push_back(e);
  return true;
}

bool ComputeHmtfMac(const HmtfHeader& h, const std::string& relay_secret,
                    std::uint8_t mac_out[32]) {
  if (relay_secret.empty() || mac_out == NULL) return false;
  if (h.client_af != 4u && h.client_af != 6u) return false;
  if (h.client_hello == NULL || h.client_hello_len == 0u ||
      h.client_hello_len > kHmtfMaxClientHello) {
    return false;
  }
  std::uint8_t ch_hash[32];
  if (!ComputeSha256(h.client_hello, h.client_hello_len, ch_hash)) {
    return false;
  }
  std::uint8_t mac_input[84];  // IPv4: 72B, IPv6: 84B
  std::size_t off = 0;
  std::memcpy(mac_input + off, kHmtfMacLabel, 7);
  off += 7;
  WriteBe16(mac_input + off, h.relay_id);
  off += 2;
  WriteBe64(mac_input + off, h.ts_sec);
  off += 8;
  std::memcpy(mac_input + off, h.nonce, 16);
  off += 16;
  mac_input[off++] = h.client_af;
  const std::size_t ip_len = (h.client_af == 4u) ? 4u : 16u;
  std::memcpy(mac_input + off, h.client_ip, ip_len);
  off += ip_len;
  WriteBe16(mac_input + off, h.client_port);
  off += 2;
  std::memcpy(mac_input + off, ch_hash, 32);
  off += 32;

  const bool ok = ComputeHmacSha256(relay_secret, mac_input, off, mac_out);
  OPENSSL_cleanse(ch_hash, sizeof(ch_hash));
  OPENSSL_cleanse(mac_input, sizeof(mac_input));
  return ok;
}

bool EncodeHmtf(const HmtfHeader& h, const std::string& relay_secret,
                std::vector<std::uint8_t>* out) {
  if (out == NULL || h.ver != 1u) return false;
  std::uint8_t mac[32];
  if (!ComputeHmtfMac(h, relay_secret, mac)) return false;

  const std::size_t ip_len = (h.client_af == 4u) ? 4u : 16u;
  const std::size_t fixed_len = 65u + ip_len + 4u;
  out->clear();
  out->resize(fixed_len + h.client_hello_len);
  std::uint8_t* p = &(*out)[0];
  std::memcpy(p, kHmtfMagic, 4);
  p[4] = h.ver;
  p[5] = h.flags;
  WriteBe16(p + 6, h.relay_id);
  WriteBe64(p + 8, h.ts_sec);
  std::memcpy(p + 16, h.nonce, 16);
  std::memcpy(p + 32, mac, 32);
  p[64] = h.client_af;
  std::memcpy(p + 65, h.client_ip, ip_len);
  WriteBe16(p + 65 + ip_len, h.client_port);
  WriteBe16(p + 67 + ip_len, h.client_hello_len);
  std::memcpy(p + fixed_len, h.client_hello, h.client_hello_len);
  OPENSSL_cleanse(mac, sizeof(mac));
  return true;
}

ParseStatus DecodeHmtf(const std::uint8_t* data, std::size_t len,
                       HmtfHeader* out, std::size_t* consumed_out) {
  if (out == NULL) return kInvalid;
  if (len == 0) return kNeedMore;
  if (data == NULL) return kInvalid;

  const std::size_t magic_chk = (len < 4u) ? len : 4u;
  if (std::memcmp(data, kHmtfMagic, magic_chk) != 0) return kInvalid;
  if (len < 5u) return kNeedMore;
  if (data[4] != 1u) return kInvalid;
  if (len < 65u) return kNeedMore;

  const std::uint8_t af = data[64];
  if (af != 4u && af != 6u) return kInvalid;
  const std::size_t ip_len = (af == 4u) ? 4u : 16u;
  const std::size_t fixed_len = 65u + ip_len + 4u;
  if (len < fixed_len) return kNeedMore;

  const std::uint16_t ch_len = ReadBe16(data + 67u + ip_len);
  if (ch_len == 0u || ch_len > kHmtfMaxClientHello) return kInvalid;
  const std::size_t total_len = fixed_len + ch_len;
  if (len < total_len) return kNeedMore;

  HmtfHeader tmp;
  tmp.ver = data[4];
  tmp.flags = data[5];
  tmp.relay_id = ReadBe16(data + 6);
  tmp.ts_sec = ReadBe64(data + 8);
  std::memcpy(tmp.nonce, data + 16, 16);
  std::memcpy(tmp.mac, data + 32, 32);
  tmp.client_af = af;
  std::memcpy(tmp.client_ip, data + 65, ip_len);
  tmp.client_port = ReadBe16(data + 65u + ip_len);
  tmp.client_hello = data + fixed_len;
  tmp.client_hello_len = ch_len;
  *out = tmp;
  if (consumed_out != NULL) *consumed_out = total_len;
  return kComplete;
}

bool VerifyHmtfAuth(const HmtfHeader& h, const std::string& relay_secret,
                    std::uint64_t now_sec, HmtfReplayCache* replay_cache) {
  if (replay_cache == NULL || h.ver != 1u) return false;
  if (AbsDiff64(now_sec, h.ts_sec) > kHmtfMaxSkewSec) return false;
  std::uint8_t expected[32];
  if (!ComputeHmtfMac(h, relay_secret, expected)) return false;
  const int eq = CRYPTO_memcmp(expected, h.mac, 32);
  OPENSSL_cleanse(expected, sizeof(expected));
  if (eq != 0) return false;
  return replay_cache->CheckAndInsert(h.relay_id, h.nonce, now_sec);
}

// ======================== TLS ClientHello 首包解析 ========================

ParseStatus ParseTlsClientHello(const std::uint8_t* data, std::size_t len,
                                TlsClientHelloInfo* info) {
  if (info == NULL) return kInvalid;
  *info = TlsClientHelloInfo();
  if (len == 0) return kNeedMore;
  if (data == NULL) return kInvalid;
  if (data[0] != 0x16u) return kInvalid;
  if (len >= 2u && data[1] != 0x03u) return kInvalid;
  if (len >= 3u && data[2] > 0x04u) return kInvalid;
  if (len < 5u) return kNeedMore;

  const std::uint16_t rec_ver = ReadBe16(data + 1);
  if (!IsValidTlsVersion(rec_ver)) return kInvalid;
  const std::uint16_t rec_len = ReadBe16(data + 3);
  const std::size_t total_len = 5u + static_cast<std::size_t>(rec_len);
  if (rec_len < 4u || total_len > kHmtfMaxClientHello) return kInvalid;

  if (len >= 6u && data[5] != 0x01u) return kInvalid;
  if (len >= 9u) {
    const std::uint32_t hs_len = ReadBe24(data + 6);
    if (hs_len + 4u != rec_len) return kInvalid;
  }
  if (len < total_len) return kNeedMore;

  const std::uint8_t* hs = data + 5u;
  if (hs[0] != 0x01u) return kInvalid;
  const std::uint32_t hs_len = ReadBe24(hs + 1u);
  if (hs_len + 4u != rec_len || hs_len < 38u) return kInvalid;

  const std::uint8_t* body = hs + 4u;
  const std::uint16_t client_ver = ReadBe16(body);
  if (!IsValidTlsVersion(client_ver)) return kInvalid;

  std::size_t off = 34u;  // legacy_version(2) + random(32)
  const std::uint8_t sid_len = body[off];
  if (sid_len > 32u || off + 1u + sid_len + 2u > hs_len) return kInvalid;
  off += 1u + sid_len;

  const std::uint16_t cipher_len = ReadBe16(body + off);
  if (cipher_len < 2u || (cipher_len & 1u) != 0u ||
      off + 2u + cipher_len + 1u > hs_len) {
    return kInvalid;
  }
  off += 2u + cipher_len;

  const std::uint8_t comp_len = body[off];
  if (comp_len < 1u || off + 1u + comp_len > hs_len) return kInvalid;
  off += 1u + comp_len;

  info->record_version = rec_ver;
  info->client_version = client_ver;
  info->record_len = total_len;

  if (off == hs_len) return kComplete;
  if (off + 2u > hs_len) return kInvalid;
  const std::uint16_t ext_total = ReadBe16(body + off);
  off += 2u;
  if (off + ext_total != hs_len) return kInvalid;

  const std::uint8_t* ext = body + off;
  const std::uint8_t* ext_end = ext + ext_total;
  bool seen_sni_ext = false;
  while (ext < ext_end) {
    if (ext + 4u > ext_end) return kInvalid;
    const std::uint16_t etype = ReadBe16(ext);
    const std::uint16_t elen = ReadBe16(ext + 2u);
    ext += 4u;
    if (ext + elen > ext_end) return kInvalid;
    if (etype == 0x0000u) {
      if (seen_sni_ext) return kInvalid;
      seen_sni_ext = true;
      if (!ParseSniExtension(ext, elen, &info->sni, &info->has_sni)) {
        return kInvalid;
      }
    }
    ext += elen;
  }
  return kComplete;
}

}  // namespace tcpmesh
}  // namespace pcli
