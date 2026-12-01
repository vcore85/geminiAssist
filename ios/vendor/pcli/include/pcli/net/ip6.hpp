#pragma once

#include "pcli/net/socket.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace pcli {
namespace net {

/// IPv6 字面量（可带方括号）解析成 16 字节。不是 v6 字面量返回 false。
/// IPv6 二期：Fake-IP 把 v6 目的地址当成"域名"字符串交给出站，各协议编码时用它认出来按 v6 地址类型写。
inline bool ParseV6Literal(const std::string& text, std::uint8_t out[16]) {
  if (text.size() < 2 || text.size() > 47 || text.find(':') == std::string::npos) {
    return false;
  }
  std::string s = text;
  if (s[0] == '[' && s[s.size() - 1] == ']') {
    s = s.substr(1, s.size() - 2);
  }
  in6_addr a;
  if (::inet_pton(AF_INET6, s.c_str(), &a) != 1) {
    return false;
  }
  std::memcpy(out, &a, 16);
  return true;
}

inline bool IsV6Literal(const std::string& text) {
  std::uint8_t tmp[16];
  return ParseV6Literal(text, tmp);
}

/// 写成 v6 地址类型：先写 atyp，再写 16 字节。text 不是 v6 字面量时什么都不写、返回 false。
inline bool PutV6Addr(const std::string& text, std::uint8_t atyp, std::vector<std::uint8_t>* out) {
  std::uint8_t raw[16];
  if (out == 0 || !ParseV6Literal(text, raw)) {
    return false;
  }
  out->push_back(atyp);
  out->insert(out->end(), raw, raw + 16);
  return true;
}

/// host:port；v6 字面量加方括号（HTTP CONNECT / Hysteria2 / TrustTunnel 的 authority）。
inline std::string JoinHostPort(const std::string& host, std::uint16_t port) {
  char buf[8];
  std::snprintf(buf, sizeof(buf), "%u", static_cast<unsigned>(port));
  std::string h = host;
  if (h.find(':') != std::string::npos && !(h.size() > 1 && h[0] == '[')) {
    h = "[" + h + "]";
  }
  return h + ":" + buf;
}

/// 16 字节 v6 转文本。
inline std::string V6Text(const std::uint8_t raw[16]) {
  char buf[INET6_ADDRSTRLEN];
  if (::inet_ntop(AF_INET6, raw, buf, sizeof(buf)) == 0) {
    return std::string();
  }
  return buf;
}

/// 解析 IPv6 CIDR（如 "fdfe:dcba:9876::1/126" 或 "fc00::/18"）。
inline bool ParseCidr6(const std::string& text, std::uint8_t out[16], int* prefix) {
  const std::size_t slash = text.find('/');
  if (slash == std::string::npos || !ParseV6Literal(text.substr(0, slash), out)) {
    return false;
  }
  *prefix = std::atoi(text.c_str() + slash + 1);
  return *prefix > 0 && *prefix <= 128;
}

}  // namespace net
}  // namespace pcli
