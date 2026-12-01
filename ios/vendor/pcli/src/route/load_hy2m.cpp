#include "pcli/route/table.hpp"

#include "pcli/log.hpp"
#include "pcli/net/hy2m.hpp"
#include "pcli/net/mpq.hpp"

#include "pcli/net/socket.hpp"
#include <cstdint>
#include <cstdlib>
#include <cstring>
#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netdb.h>
#endif

#include <fstream>
#include <iostream>

namespace pcli {
namespace route {
namespace {

bool ParseHy2mPorts(const std::string& text, std::vector<std::uint16_t>* out) {
  out->clear();
  if (text.empty()) {
    return true;
  }
  std::size_t i = 0;
  while (i < text.size()) {
    while (i < text.size() && (text[i] == ' ' || text[i] == ',')) {
      ++i;
    }
    if (i >= text.size()) {
      break;
    }
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    unsigned lo = 0;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
      lo = lo * 10u + static_cast<unsigned>(text[i] - '0');
      if (lo > 65535u) {
        return false;
      }
      ++i;
    }
    unsigned hi = lo;
    if (i < text.size() && text[i] == '-') {
      ++i;
      if (i >= text.size() || text[i] < '0' || text[i] > '9') {
        return false;
      }
      hi = 0;
      while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
        hi = hi * 10u + static_cast<unsigned>(text[i] - '0');
        if (hi > 65535u) {
          return false;
        }
        ++i;
      }
    }
    if (lo == 0 || hi == 0 || lo > hi) {
      return false;
    }
    for (unsigned p = lo; p <= hi; ++p) {
      if (static_cast<int>(out->size()) >= hy2m::kMaxCfgDests) {
        return false;
      }
      out->push_back(static_cast<std::uint16_t>(p));
    }
  }
  return !out->empty();
}

bool ResolveV4(const std::string& host, std::uint32_t* be) {
  in_addr addr;
  if (::inet_pton(AF_INET, host.c_str(), &addr) == 1) {
    *be = addr.s_addr;
    return addr.s_addr != 0;
  }
  addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* res = 0;
  if (::getaddrinfo(host.c_str(), 0, &hints, &res) != 0 || res == 0) {
    return false;
  }
  const sockaddr_in* sa = reinterpret_cast<const sockaddr_in*>(res->ai_addr);
  *be = sa->sin_addr.s_addr;
  ::freeaddrinfo(res);
  return *be != 0;
}

bool ParseHy2mHop(const std::string& text, std::vector<MeshHop>* out) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 >= text.size()) {
    return false;
  }
  const std::string host = text.substr(0, colon);
  const std::string ports = text.substr(colon + 1);
  std::vector<std::uint16_t> ps;
  if (!ParseHy2mPorts(ports, &ps) || ps.empty() || static_cast<int>(ps.size()) > hy2m::kMaxNport) {
    return false;
  }
  std::uint32_t ip = 0;
  if (!ResolveV4(host, &ip)) {
    return false;
  }
  for (std::size_t i = 0; i < ps.size(); ++i) {
    if (static_cast<int>(out->size()) >= hy2m::kMaxCfgDests) {
      return false;
    }
    MeshHop h;
    h.ip_be = ip;
    h.port = ps[i];
    out->push_back(h);
  }
  return true;
}

bool ParseHy2mHops(const std::vector<std::string>& text, std::vector<MeshHop>* out) {
  out->clear();
  if (text.empty()) {
    return true;
  }
  if (static_cast<int>(text.size()) > hy2m::kMaxHops) {
    return false;
  }
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (!ParseHy2mHop(text[i], out)) {
      return false;
    }
  }
  return !out->empty();
}

bool ParseHy2mInt(const std::string& text, int lo, int hi, int empty_val, int* out) {
  if (text.empty()) {
    *out = empty_val;
    return true;
  }
  char* end = 0;
  const long n = std::strtol(text.c_str(), &end, 10);
  if (end == 0 || *end != '\0' || n < lo || n > hi) {
    return false;
  }
  *out = static_cast<int>(n);
  return true;
}

#if defined(PCLI_HAS_HY2MESH)
bool ParseHy2mPaths(const std::string& text, int* out) {
  return ParseHy2mInt(text, 1, hy2m::kMaxActive, 4, out);
}

bool ParseMbps(const std::string& text, std::uint64_t* bps) {
  *bps = 0;
  if (text.empty() || text == "0") {
    return true;
  }
  std::size_t i = 0;
  while (i < text.size() && text[i] == ' ') {
    ++i;
  }
  if (i >= text.size() || text[i] < '0' || text[i] > '9') {
    return false;
  }
  std::uint64_t n = 0;
  while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
    n = n * 10u + static_cast<std::uint64_t>(text[i] - '0');
    if (n > 1000000ull) {
      return false;
    }
    ++i;
  }
  while (i < text.size() && text[i] == ' ') {
    ++i;
  }
  if (i < text.size() && text.compare(i, std::string::npos, "mbps") != 0 &&
      text.compare(i, std::string::npos, "Mbps") != 0) {
    return false;
  }
  *bps = n * 1000000ull / 8ull;
  return true;
}
#endif

bool ParseHy2mPort(const std::string& text, int* port) {
  *port = 0;
  if (text.empty()) {
    return true;
  }
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    *port = *port * 10 + (text[i] - '0');
    if (*port > 65535) {
      return false;
    }
  }
  return *port > 0;
}

#if defined(PCLI_HAS_HY2MESH)
bool ApplyHy2mExtras(const OutboundDraft& draft, Proxy* ob, std::uint64_t* tx_bps) {
  if (!draft.cc.empty() && draft.cc != "bbr" && draft.cc != "cubic" && draft.cc != "reno" &&
      draft.cc != "brutal") {
    std::cerr << "hysteria2mesh cc must be bbr|cubic|reno|brutal\n";
    return false;
  }
  if (!ParseMbps(draft.down_mbps, &ob->rx_bps)) {
    std::cerr << "hysteria2mesh bad down_mbps\n";
    return false;
  }
  if (!ParseMbps(draft.up_mbps, tx_bps)) {
    std::cerr << "hysteria2mesh bad up_mbps\n";
    return false;
  }
  if (draft.cc == "brutal" && *tx_bps == 0) {
    std::cerr << "hysteria2mesh cc=brutal needs up_mbps\n";
    return false;
  }
  std::string obfs_type = draft.obfs_type;
  for (std::size_t i = 0; i < obfs_type.size(); ++i) {
    if (obfs_type[i] >= 'A' && obfs_type[i] <= 'Z') {
      obfs_type[i] = static_cast<char>(obfs_type[i] - 'A' + 'a');
    }
  }
  if (obfs_type.empty() && draft.obfs_password.empty()) {
    ob->obfs_type.clear();
    ob->obfs_password.clear();
  } else if (obfs_type != "salamander") {
    std::cerr << "hysteria2mesh obfs type unsupported\n";
    return false;
  } else if (draft.obfs_password.size() < mpq::kObfsMin ||
             draft.obfs_password.size() > mpq::kObfsMax) {
    std::cerr << "hysteria2mesh obfs password must be 4..255\n";
    return false;
  } else {
    ob->obfs_type = "salamander";
    ob->obfs_password = draft.obfs_password;
  }
  if (!hy2m::OkAlpn(draft.alpn)) {
    std::cerr << "hysteria2mesh alpn must be h3 or pcli-hy2m/1\n";
    return false;
  }
  return true;
}
#endif

}  // namespace

#if defined(PCLI_HAS_HY2MESH)
bool FinishHy2m(const OutboundDraft& draft, Proxy* ob) {
  if (draft.password.empty()) {
    std::cerr << "hysteria2mesh server/port/password missing\n";
    return false;
  }
  if (draft.password.size() > 512) {
    std::cerr << "hysteria2mesh password too long\n";
    return false;
  }
  if (!draft.detour.empty()) {
    std::cerr << "hysteria2mesh detour not supported\n";
    return false;
  }
  if (draft.has_mpq) {
    std::cerr << "hysteria2mesh cannot use mpquic\n";
    return false;
  }
  std::uint64_t tx_bps = 0;
  if (!ApplyHy2mExtras(draft, ob, &tx_bps)) {
    return false;
  }
  if (!draft.mesh_down.empty() && draft.mesh_up.empty()) {
    std::cerr << "hysteria2mesh down needs up\n";
    return false;
  }
  if (!ParseHy2mHops(draft.mesh_up, &ob->mesh_up)) {
    if (!draft.mesh_up.empty()) {
      std::cerr << "hysteria2mesh bad up\n";
      return false;
    }
  }
  if (!ParseHy2mHops(draft.mesh_down, &ob->mesh_down)) {
    if (!draft.mesh_down.empty()) {
      std::cerr << "hysteria2mesh bad down\n";
      return false;
    }
  }
  if (ob->mesh_down.empty()) {
    ob->mesh_down = ob->mesh_up;
  }
  int port = 0;
  if (!ParseHy2mPort(draft.port_text, &port)) {
    std::cerr << "hysteria2mesh bad port\n";
    return false;
  }
  in_addr addr;
  std::memset(&addr, 0, sizeof(addr));
  if (!draft.server.empty() && ::inet_pton(AF_INET, draft.server.c_str(), &addr) != 1) {
    std::cerr << "hysteria2mesh server must be IPv4\n";
    return false;
  }
  if (ob->mesh_up.empty() && (addr.s_addr == 0 || port <= 0)) {
    std::cerr << "hysteria2mesh server/port/password missing\n";
    return false;
  }
  if (!ParseHy2mPorts(draft.ports_text, &ob->ports)) {
    std::cerr << "hysteria2mesh bad ports\n";
    return false;
  }
  if (!ParseHy2mPaths(draft.paths_text, &ob->paths)) {
    std::cerr << "hysteria2mesh paths must be 1.." << hy2m::kMaxActive << "\n";
    return false;
  }
  if (!ParseHy2mInt(draft.paths_up_text, 0, hy2m::kMaxActive, 0, &ob->paths_up) ||
      !ParseHy2mInt(draft.paths_down_text, 0, hy2m::kMaxActive, 0, &ob->paths_down)) {
    std::cerr << "hysteria2mesh paths_up/paths_down must be 0.." << hy2m::kMaxActive << "\n";
    return false;
  }
  if (ob->paths_up + ob->paths_down > hy2m::kMaxActive) {
    std::cerr << "hysteria2mesh paths_up+paths_down must be <=" << hy2m::kMaxActive << "\n";
    return false;
  }
  if (ob->paths_up > 0 && ob->paths_down == 0) {
    if (!draft.paths_text.empty()) {
      if (ob->paths <= ob->paths_up) {
        std::cerr << "hysteria2mesh paths_up+paths_down must be <= paths\n";
        return false;
      }
      ob->paths_down = ob->paths - ob->paths_up;
    } else if (ob->paths_up * 2 <= hy2m::kMaxActive) {
      ob->paths_down = ob->paths_up;
      ob->paths = ob->paths_up * 2;
    } else if (ob->paths_up < hy2m::kMaxActive) {
      ob->paths_down = hy2m::kMaxActive - ob->paths_up;
      ob->paths = hy2m::kMaxActive;
    } else {
      std::cerr << "hysteria2mesh paths_up+paths_down must be <=" << hy2m::kMaxActive << "\n";
      return false;
    }
  } else if (ob->paths_down > 0 && ob->paths_up == 0) {
    if (!draft.paths_text.empty()) {
      if (ob->paths <= ob->paths_down) {
        std::cerr << "hysteria2mesh paths_up+paths_down must be <= paths\n";
        return false;
      }
      ob->paths_up = ob->paths - ob->paths_down;
    } else if (ob->paths_down * 2 <= hy2m::kMaxActive) {
      ob->paths_up = ob->paths_down;
      ob->paths = ob->paths_down * 2;
    } else if (ob->paths_down < hy2m::kMaxActive) {
      ob->paths_up = hy2m::kMaxActive - ob->paths_down;
      ob->paths = hy2m::kMaxActive;
    } else {
      std::cerr << "hysteria2mesh paths_up+paths_down must be <=" << hy2m::kMaxActive << "\n";
      return false;
    }
  }
  if (ob->paths_up + ob->paths_down > ob->paths && ob->paths_up + ob->paths_down > 0) {
    if (draft.paths_text.empty()) {
      ob->paths = ob->paths_up + ob->paths_down;
    } else {
      std::cerr << "hysteria2mesh paths_up+paths_down must be <= paths\n";
      return false;
    }
  }
  if (!ParseHy2mInt(draft.flow_paths_text, 1, hy2m::kMaxFlowPaths, 0, &ob->flow_paths)) {
    std::cerr << "hysteria2mesh flow_paths must be 1.." << hy2m::kMaxFlowPaths << "\n";
    return false;
  }
  ob->transport_mode = draft.transport_mode.empty() ? "flow-path" : draft.transport_mode;
  if (ob->transport_mode != "flow-path" && ob->transport_mode != "relay-stripe") {
    std::cerr << "hysteria2mesh transport_mode must be flow-path or relay-stripe\n";
    return false;
  }
  if (ob->transport_mode == "relay-stripe" && ob->mesh_up.empty()) {
    std::cerr << "hysteria2mesh relay-stripe needs up relay\n";
    return false;
  }
  if (!ParseHy2mInt(draft.relay_ports_text, 1, hy2m::kMaxRelayPorts, 1, &ob->relay_ports)) {
    std::cerr << "hysteria2mesh relay_ports must be 1.." << hy2m::kMaxRelayPorts << "\n";
    return false;
  }
  if (!ParseHy2mInt(draft.sessions_text, 1, 8, 1, &ob->hy2m_sessions)) {
    std::cerr << "hysteria2mesh sessions must be 1..8\n";
    return false;
  }
  if (!ParseHy2mInt(draft.hop_s_text, 0, 3600, 0, &ob->hop_s)) {
    std::cerr << "hysteria2mesh hop_s must be 0..3600\n";
    return false;
  }
  std::string why;
  if (!hy2m::MpCfgCheck(draft.mesh_mp, &why)) {
    std::cerr << "hysteria2mesh mp." << why << "\n";
    return false;
  }
  ob->mesh_mp = draft.mesh_mp;
  ob->type = "hysteria2mesh";
  if (ob->mesh_up.empty()) {
    ob->server_be = addr.s_addr;
    ob->port = static_cast<std::uint16_t>(port);
  } else {
    ob->server_be = ob->mesh_up[0].ip_be;
    ob->port = ob->mesh_up[0].port;
  }
  ob->password = draft.password;
  ob->sni = draft.sni;
  ob->ca_file = draft.ca_file;
  ob->insecure = draft.insecure;
  ob->tls = true;
  ob->cc = draft.cc.empty() ? "bbr" : draft.cc;
  ob->tx_bps = tx_bps;
  ob->alpn = draft.alpn;
  if (!ob->obfs_password.empty() && ob->mesh_up.empty()) {
    std::cerr << "hysteria2mesh obfs needs up\n";
    return false;
  }
  if (!ob->insecure && ob->sni.empty()) {
    std::cerr << "hysteria2mesh tls needs sni\n";
    return false;
  }
  if (!ob->ca_file.empty()) {
    std::ifstream probe(ob->ca_file.c_str());
    if (!probe) {
      std::cerr << "hysteria2mesh ca open failed\n";
      return false;
    }
  }
  return true;
}

#endif

#if defined(PCLI_HAS_HY2MESHLITE)
bool FinishHy2mLite(const OutboundDraft& draft, Proxy* ob) {
  if (draft.password.empty()) {
    std::cerr << "hy2meshlite password missing\n";
    return false;
  }
  if (draft.password.size() > 255) {
    std::cerr << "hy2meshlite password too long (max 255)\n";
    return false;
  }
  if (!draft.detour.empty()) {
    std::cerr << "hy2meshlite detour not supported\n";
    return false;
  }
  if (draft.has_mpq) {
    std::cerr << "hy2meshlite cannot use mpquic\n";
    return false;
  }
  if (!draft.mesh_down.empty() && draft.mesh_up.empty()) {
    std::cerr << "hy2meshlite down needs up\n";
    return false;
  }
  if (!ParseHy2mHops(draft.mesh_up, &ob->mesh_up)) {
    if (!draft.mesh_up.empty()) {
      std::cerr << "hy2meshlite bad up\n";
      return false;
    }
  }
  if (!ParseHy2mHops(draft.mesh_down, &ob->mesh_down)) {
    if (!draft.mesh_down.empty()) {
      std::cerr << "hy2meshlite bad down\n";
      return false;
    }
  }
  if (ob->mesh_down.empty()) {
    ob->mesh_down = ob->mesh_up;
  }
  int port = 0;
  if (!ParseHy2mPort(draft.port_text, &port)) {
    std::cerr << "hy2meshlite bad port\n";
    return false;
  }
  in_addr addr;
  std::memset(&addr, 0, sizeof(addr));
  if (!draft.server.empty() && ::inet_pton(AF_INET, draft.server.c_str(), &addr) != 1) {
    std::cerr << "hy2meshlite server must be IPv4\n";
    return false;
  }
  if (ob->mesh_up.empty() && (addr.s_addr == 0 || port <= 0)) {
    std::cerr << "hy2meshlite server/port or up relays required\n";
    return false;
  }
  if (!ParseHy2mInt(draft.paths_text, 1, 32, 8, &ob->paths)) {
    std::cerr << "hy2meshlite paths must be 1..32\n";
    return false;
  }
  if (!ParseHy2mInt(draft.paths_up_text, 0, 32, 0, &ob->paths_up) ||
      !ParseHy2mInt(draft.paths_down_text, 0, 32, 0, &ob->paths_down)) {
    std::cerr << "hy2meshlite paths_up/paths_down must be 0..32\n";
    return false;
  }
  if (ob->paths_up + ob->paths_down > 32) {
    std::cerr << "hy2meshlite paths_up+paths_down must be <= 32\n";
    return false;
  }
  if (!ParseHy2mInt(draft.sessions_text, 1, 8, 1, &ob->hy2m_sessions)) {
    std::cerr << "hy2meshlite sessions must be 1..8\n";
    return false;
  }
  if (!ParseHy2mInt(draft.hop_s_text, 0, 3600, 30, &ob->hop_s)) {
    std::cerr << "hy2meshlite hop_s must be 0..3600\n";
    return false;
  }
  ob->type = "hy2meshlite";
  if (ob->mesh_up.empty()) {
    ob->server_be = addr.s_addr;
    ob->port = static_cast<std::uint16_t>(port);
  } else {
    ob->server_be = ob->mesh_up[0].ip_be;
    ob->port = ob->mesh_up[0].port;
  }
  ob->password = draft.password;
  ob->mesh_fec = draft.mesh_fec;
  ob->tls = false;
  return true;
}
#endif

}  // namespace route
}  // namespace pcli
