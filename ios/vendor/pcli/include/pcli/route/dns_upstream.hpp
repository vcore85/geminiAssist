#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace route {

/// 一个 DNS 上游地址。只收 IPv4 字面量（不做 bootstrap）。
/// 写法：IP[:53]、udp://IP[:53]、tcp://IP[:53]、tls://IP[:853][#SNI]、
/// https://IP[:443][/path][#Host]。
struct DnsUpstream {
  enum Kind { kUdp = 0, kTcp = 1, kTls = 2, kHttps = 3 };
  Kind kind;
  /// 网络序 IPv4。
  std::uint32_t ip;
  std::uint16_t port;
  std::string ip_text;
  /// tls 的 SNI / https 的 Host；空时按 IP SAN 校验证书。
  std::string name;
  /// https 的路径，默认 /dns-query。
  std::string path;
  /// 原文，日志用。
  std::string text;
  DnsUpstream();
};

/// dns.servers 的一项：tag + 依次对冲的地址（最多 4 个）。
struct DnsServer {
  std::string tag;
  std::vector<DnsUpstream> addrs;
  /// 经此出站/组发查询（TCP/TLS/HTTPS）。空则直连。UDP 地址加载时升为 tcp://。
  std::string detour;
};

/// 解析一个上游地址。失败时 err 写原因。
bool ParseDnsUpstream(const std::string& text, DnsUpstream* out, std::string* err);

/// 上游种类名（udp / tcp / tls / https）。
const char* DnsKindName(DnsUpstream::Kind kind);

}  // namespace route
}  // namespace pcli
