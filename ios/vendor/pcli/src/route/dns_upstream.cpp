#include "pcli/route/dns_upstream.hpp"

#include "pcli/net/socket.hpp"

namespace pcli {
namespace route {
namespace {

bool ParsePort(const std::string& text, std::uint16_t* port) {
  if (text.empty() || text.size() > 5) {
    return false;
  }
  unsigned v = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    v = v * 10u + static_cast<unsigned>(text[i] - '0');
  }
  if (v == 0 || v > 65535u) {
    return false;
  }
  *port = static_cast<std::uint16_t>(v);
  return true;
}

bool ValidName(const std::string& name) {
  if (name.empty() || name.size() > 253) {
    return false;
  }
  for (std::size_t i = 0; i < name.size(); ++i) {
    const char c = name[i];
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

}  // namespace

DnsUpstream::DnsUpstream() : kind(kUdp), ip(0), port(53) {}

const char* DnsKindName(DnsUpstream::Kind kind) {
  switch (kind) {
    case DnsUpstream::kTcp:
      return "tcp";
    case DnsUpstream::kTls:
      return "tls";
    case DnsUpstream::kHttps:
      return "https";
    default:
      return "udp";
  }
}

bool ParseDnsUpstream(const std::string& text, DnsUpstream* out, std::string* err) {
  if (out == 0 || err == 0) {
    return false;
  }
  DnsUpstream up;
  up.text = text;
  std::string rest = text;
  const std::size_t scheme = rest.find("://");
  if (scheme != std::string::npos) {
    const std::string s = rest.substr(0, scheme);
    rest = rest.substr(scheme + 3);
    if (s == "udp") {
      up.kind = DnsUpstream::kUdp;
    } else if (s == "tcp") {
      up.kind = DnsUpstream::kTcp;
    } else if (s == "tls") {
      up.kind = DnsUpstream::kTls;
      up.port = 853;
    } else if (s == "https") {
      up.kind = DnsUpstream::kHttps;
      up.port = 443;
      up.path = "/dns-query";
    } else {
      *err = "unsupported scheme " + s + " (udp / tcp / tls / https)";
      return false;
    }
  }
  const std::size_t hash = rest.find('#');
  if (hash != std::string::npos) {
    up.name = rest.substr(hash + 1);
    rest = rest.substr(0, hash);
    if (up.kind != DnsUpstream::kTls && up.kind != DnsUpstream::kHttps) {
      *err = "#name only for tls:// and https://";
      return false;
    }
    if (!ValidName(up.name)) {
      *err = "bad #name";
      return false;
    }
  }
  const std::size_t slash = rest.find('/');
  if (slash != std::string::npos) {
    if (up.kind != DnsUpstream::kHttps) {
      *err = "path only for https://";
      return false;
    }
    up.path = rest.substr(slash);
    rest = rest.substr(0, slash);
  }
  const std::size_t colon = rest.find(':');
  if (colon != std::string::npos) {
    if (!ParsePort(rest.substr(colon + 1), &up.port)) {
      *err = "bad port";
      return false;
    }
    rest = rest.substr(0, colon);
  }
  in_addr a;
  if (inet_pton(AF_INET, rest.c_str(), &a) != 1) {
    *err = "host must be an IPv4 address (no hostname, no bootstrap)";
    return false;
  }
  up.ip = a.s_addr;
  up.ip_text = rest;
  *out = up;
  return true;
}

}  // namespace route
}  // namespace pcli
