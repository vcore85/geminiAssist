#include "pcli/net/sniff.hpp"

#include <cstring>
#include <iostream>

namespace pcli {
namespace net {
namespace {

std::string LowerHost(const std::string& in) {
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(in[i]);
    if (ch >= 'A' && ch <= 'Z') {
      out.push_back(static_cast<char>(ch - 'A' + 'a'));
    } else {
      out.push_back(static_cast<char>(ch));
    }
  }
  while (!out.empty() && out[out.size() - 1] == '.') {
    out.erase(out.size() - 1);
  }
  return out;
}

bool HostCharOk(unsigned char ch) {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
         (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_';
}

int MatchHttpMethod(const std::uint8_t* data, std::size_t len) {
  static const char* kMethods[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
                                   "OPTIONS ", "CONNECT ", "PATCH ", "TRACE "};
  bool prefix = false;
  for (std::size_t m = 0; m < sizeof(kMethods) / sizeof(kMethods[0]); ++m) {
    const std::size_t n = std::char_traits<char>::length(kMethods[m]);
    if (len >= n) {
      if (std::memcmp(data, kMethods[m], n) == 0) {
        return 1;
      }
    } else if (std::memcmp(data, kMethods[m], len) == 0) {
      prefix = true;
    }
  }
  return prefix ? 0 : -1;
}

SniffStatus ParseHttp(const std::uint8_t* data, std::size_t len, SniffHit* out) {
  const int mm = MatchHttpMethod(data, len);
  if (mm < 0) {
    return kSniffGiveUp;
  }
  if (mm == 0) {
    return kSniffNeedMore;
  }
  std::size_t i = 0;
  while (i + 1 < len) {
    if (data[i] == '\r' && data[i + 1] == '\n') {
      i += 2;
      break;
    }
    ++i;
  }
  if (i + 1 >= len) {
    return kSniffNeedMore;
  }
  while (i < len) {
    if (i + 1 < len && data[i] == '\r' && data[i + 1] == '\n') {
      return kSniffGiveUp;
    }
    std::size_t line = i;
    while (line + 1 < len && !(data[line] == '\r' && data[line + 1] == '\n')) {
      ++line;
    }
    if (line + 1 >= len) {
      return kSniffNeedMore;
    }
    const std::size_t line_len = line - i;
    if (line_len >= 5) {
      bool host = true;
      const char* tag = "host:";
      for (std::size_t k = 0; k < 5; ++k) {
        const unsigned char a = data[i + k];
        const unsigned char b = static_cast<unsigned char>(tag[k]);
        const unsigned char la = (a >= 'A' && a <= 'Z') ? static_cast<unsigned char>(a - 'A' + 'a') : a;
        if (la != b) {
          host = false;
          break;
        }
      }
      if (host) {
        std::size_t v = i + 5;
        while (v < line && (data[v] == ' ' || data[v] == '\t')) {
          ++v;
        }
        std::size_t end = line;
        while (end > v && (data[end - 1] == ' ' || data[end - 1] == '\t')) {
          --end;
        }
        std::size_t colon = end;
        for (std::size_t p = v; p < end; ++p) {
          if (data[p] == ':') {
            colon = p;
            break;
          }
        }
        if (colon < end) {
          end = colon;
        }
        if (end <= v || end - v > 253) {
          return kSniffGiveUp;
        }
        std::string host_raw;
        host_raw.reserve(end - v);
        for (std::size_t p = v; p < end; ++p) {
          if (!HostCharOk(data[p])) {
            return kSniffGiveUp;
          }
          host_raw.push_back(static_cast<char>(data[p]));
        }
        out->proto = kSniffHttp;
        out->domain = LowerHost(host_raw);
        if (out->domain.empty()) {
          return kSniffGiveUp;
        }
        return kSniffFound;
      }
    }
    i = line + 2;
  }
  return kSniffNeedMore;
}

std::uint16_t Be16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

std::uint32_t Be24(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 16) |
         (static_cast<std::uint32_t>(p[1]) << 8) | p[2];
}

SniffStatus ParseTls(const std::uint8_t* data, std::size_t len, SniffHit* out) {
  if (len < 5) {
    return kSniffNeedMore;
  }
  if (data[0] != 0x16) {
    return kSniffGiveUp;
  }
  if (data[1] != 0x03) {
    return kSniffGiveUp;
  }
  const std::uint16_t rec_len = Be16(data + 3);
  if (rec_len < 4) {
    return kSniffGiveUp;
  }
  if (len < 5u + rec_len) {
    return kSniffNeedMore;
  }
  const std::uint8_t* hs = data + 5;
  if (hs[0] != 0x01) {
    return kSniffGiveUp;
  }
  const std::uint32_t hs_len = Be24(hs + 1);
  if (hs_len + 4 > rec_len) {
    return kSniffGiveUp;
  }
  const std::uint8_t* body = hs + 4;
  if (hs_len < 35u) {
    return kSniffGiveUp;
  }
  std::size_t off = 34;  // version(2) + random(32)
  const std::uint8_t session_len = body[off];
  off += 1u + session_len;
  if (off + 2u > hs_len) {
    return kSniffGiveUp;
  }
  const std::uint16_t cipher_len = Be16(body + off);
  off += 2u + cipher_len;
  if (off + 1u > hs_len) {
    return kSniffGiveUp;
  }
  const std::uint8_t comp_len = body[off];
  off += 1u + comp_len;
  if (off == hs_len) {
    return kSniffGiveUp;  // no extensions
  }
  if (off + 2u > hs_len) {
    return kSniffGiveUp;
  }
  const std::uint16_t ext_total = Be16(body + off);
  off += 2;
  if (off + ext_total > hs_len) {
    return kSniffGiveUp;
  }
  const std::uint8_t* ext = body + off;
  const std::uint8_t* ext_end = ext + ext_total;
  while (ext + 4 <= ext_end) {
    const std::uint16_t etype = Be16(ext);
    const std::uint16_t elen = Be16(ext + 2);
    ext += 4;
    if (ext + elen > ext_end) {
      return kSniffGiveUp;
    }
    if (etype == 0x0000) {
      if (elen < 5) {
        return kSniffGiveUp;
      }
      const std::uint16_t list_len = Be16(ext);
      if (list_len + 2 > elen || list_len < 3) {
        return kSniffGiveUp;
      }
      const std::uint8_t name_type = ext[2];
      const std::uint16_t name_len = Be16(ext + 3);
      if (name_type != 0 || name_len == 0 || 5u + name_len > elen) {
        return kSniffGiveUp;
      }
      if (name_len > 253) {
        return kSniffGiveUp;
      }
      std::string host_raw;
      host_raw.reserve(name_len);
      for (std::uint16_t p = 0; p < name_len; ++p) {
        if (!HostCharOk(ext[5 + p])) {
          return kSniffGiveUp;
        }
        host_raw.push_back(static_cast<char>(ext[5 + p]));
      }
      out->proto = kSniffTls;
      out->domain = LowerHost(host_raw);
      if (out->domain.empty()) {
        return kSniffGiveUp;
      }
      return kSniffFound;
    }
    ext += elen;
  }
  return kSniffGiveUp;
}

}  // namespace

SniffStatus TrySniff(const std::uint8_t* data, std::size_t len, SniffHit* out) {
  if (out == 0) {
    return kSniffGiveUp;
  }
  out->proto = kSniffNone;
  out->domain.clear();
  if (data == 0 || len == 0) {
    return kSniffNeedMore;
  }
  if (data[0] == 0x16) {
    return ParseTls(data, len, out);
  }
  if ((data[0] >= 'A' && data[0] <= 'Z') || (data[0] >= 'a' && data[0] <= 'z')) {
    return ParseHttp(data, len, out);
  }
  return kSniffGiveUp;
}

namespace {

bool HttpCase() {
  const char* req =
      "GET / HTTP/1.1\r\n"
      "User-Agent: pcli\r\n"
      "Host: WWW.Example.COM\r\n"
      "\r\n";
  SniffHit hit;
  const SniffStatus st =
      TrySniff(reinterpret_cast<const std::uint8_t*>(req), std::strlen(req), &hit);
  return st == kSniffFound && hit.proto == kSniffHttp && hit.domain == "www.example.com";
}

bool HttpNeedMore() {
  const char* req = "GET / HTTP/1.1\r\nHo";
  SniffHit hit;
  const SniffStatus st =
      TrySniff(reinterpret_cast<const std::uint8_t*>(req), std::strlen(req), &hit);
  return st == kSniffNeedMore;
}

// Minimal ClientHello with SNI=example.com (host_name).
bool TlsCase() {
  // body=63, hs_len=63, record_len=67 (4+63)
  static const std::uint8_t kHello2[] = {
      0x16, 0x03, 0x01, 0x00, 0x43,  // record len = 67
      0x01, 0x00, 0x00, 0x3f,        // hs len = 63
      0x03, 0x03,
      0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
      21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
      0x00,
      0x00, 0x02, 0x00, 0x2f,
      0x01, 0x00,
      0x00, 0x14,  // extensions total = 20
      0x00, 0x00,  // SNI
      0x00, 0x10,  // ext data len = 16
      0x00, 0x0e,  // list len = 14
      0x00,        // host_name
      0x00, 0x0b,  // name len = 11
      'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
  SniffHit hit;
  const SniffStatus st = TrySniff(kHello2, sizeof(kHello2), &hit);
  return st == kSniffFound && hit.proto == kSniffTls && hit.domain == "example.com";
}

bool TlsNeedMore() {
  static const std::uint8_t kPartial[] = {0x16, 0x03, 0x01, 0x00, 0x40, 0x01};
  SniffHit hit;
  return TrySniff(kPartial, sizeof(kPartial), &hit) == kSniffNeedMore;
}

bool UdpCase() {
  std::uint8_t quic[1200];
  std::memset(quic, 0, sizeof(quic));
  quic[0] = 0xc3;
  quic[4] = 0x01;
  std::uint8_t dns[29] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01};
  return SniffUdp(quic, sizeof(quic), 443) == kSniffQuic &&
         SniffUdp(quic, 1000, 443) == kSniffNone && SniffUdp(dns, sizeof(dns), 53) == kSniffDns &&
         SniffUdp(dns, sizeof(dns), 5353) == kSniffNone;
}

}  // namespace

SniffProto SniffUdp(const std::uint8_t* data, std::size_t len, std::uint16_t dst_port) {
  if (data == 0) {
    return kSniffNone;
  }
  // QUIC Initial：长包头 + 固定位，客户端 Initial 至少补到 1200 字节（RFC 9000 §14.1）。
  if (len >= 1200 && (data[0] & 0xc0) == 0xc0) {
    const std::uint32_t ver = (static_cast<std::uint32_t>(data[1]) << 24) |
                              (static_cast<std::uint32_t>(data[2]) << 16) |
                              (static_cast<std::uint32_t>(data[3]) << 8) | data[4];
    const unsigned type = (data[0] >> 4) & 0x03;
    if ((ver == 0x00000001u && type == 0) || (ver == 0x6b3343cfu && type == 1) ||
        (ver == 0xff00001du && type == 0)) {
      return kSniffQuic;
    }
  }
  // DNS 查询：QR=0、标准查询、至少一个问题。
  if (dst_port == 53 && len >= 12 && (data[2] & 0x80) == 0 && ((data[2] >> 3) & 0x0f) == 0 &&
      ((data[4] << 8) | data[5]) >= 1) {
    return kSniffDns;
  }
  return kSniffNone;
}

bool SniffSelfCheck() {
  if (!HttpCase() || !HttpNeedMore() || !TlsCase() || !TlsNeedMore() || !UdpCase()) {
    std::cerr << "sniff self-check failed\n";
    return false;
  }
  return true;
}

namespace {
struct Boot {
  Boot() { SniffSelfCheck(); }
} g_boot;
}  // namespace

}  // namespace net
}  // namespace pcli
