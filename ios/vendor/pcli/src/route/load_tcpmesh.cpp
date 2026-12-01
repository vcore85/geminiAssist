#include "pcli/route/table.hpp"

#if defined(PCLI_HAS_TCPMESH)

#include "pcli/net/reality.hpp"
#include "pcli/net/socket.hpp"
#include "pcli/net/tls_fp.hpp"

#include <cstdint>
#include <cstring>
#include <iostream>
#include <sstream>

namespace pcli {
namespace route {
namespace {

constexpr std::size_t kMaxTcpMeshRelays = 16;

bool HasWhitespace(const std::string& text) {
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      return true;
    }
  }
  return false;
}

bool ParseOptionalBounded(const std::string& text, unsigned lo, unsigned hi, int def_val,
                          int* out) {
  if (out == 0) {
    return false;
  }
  if (text.empty()) {
    *out = def_val;
    return true;
  }
  return ParseBoundedUint(text, lo, hi, out);
}

bool ParseHostPort(const std::string& addr, std::string* host, std::uint16_t* port) {
  if (addr.empty() || host == 0 || port == 0) {
    return false;
  }
  std::string h;
  std::string p_text;
  if (addr[0] == '[') {
    const std::size_t close = addr.find(']');
    if (close == std::string::npos || close <= 1 || close + 2 >= addr.size() ||
        addr[close + 1] != ':') {
      return false;
    }
    h = addr.substr(1, close - 1);
    p_text = addr.substr(close + 2);
    in6_addr a6;
    if (::inet_pton(AF_INET6, h.c_str(), &a6) != 1) {
      return false;
    }
  } else {
    const std::size_t first = addr.find(':');
    const std::size_t last = addr.rfind(':');
    if (first == std::string::npos || first != last || first == 0 || first + 1 >= addr.size()) {
      return false;
    }
    h = addr.substr(0, first);
    p_text = addr.substr(first + 1);
    if (HasWhitespace(h)) {
      return false;
    }
  }
  int p = 0;
  if (!ParseBoundedUint(p_text, 1u, 65535u, &p)) {
    return false;
  }
  *host = h;
  *port = static_cast<std::uint16_t>(p);
  return true;
}

bool ParseRelayEndpoint(const TcpMeshRelayDraft& d, std::size_t idx, tcpmesh::RelayEndpoint* ep) {
  if (ep == 0) {
    return false;
  }
  *ep = tcpmesh::RelayEndpoint();
  if (!d.tag.empty()) {
    ep->tag = d.tag;
  } else {
    std::ostringstream os;
    os << "r" << (idx + 1);
    ep->tag = os.str();
  }
  if (!ParseHostPort(d.addr, &ep->host, &ep->port)) {
    std::cerr << "tcpmesh relays[" << idx << "] bad addr (need host:port or [ipv6]:port)\n";
    return false;
  }
  if (d.role.empty() || d.role == "both") {
    ep->role = tcpmesh::kRoleBidir;
  } else if (d.role == "up") {
    ep->role = tcpmesh::kRoleUp;
  } else if (d.role == "down") {
    ep->role = tcpmesh::kRoleDown;
  } else {
    std::cerr << "tcpmesh relays[" << idx << "] role must be up, down or both\n";
    return false;
  }
  if (d.sni.empty() || HasWhitespace(d.sni)) {
    std::cerr << "tcpmesh relays[" << idx << "] sni required\n";
    return false;
  }
  ep->sni = d.sni;
  const int def_up = (ep->role == tcpmesh::kRoleDown) ? 0 : 1;
  const int def_down = (ep->role == tcpmesh::kRoleUp) ? 0 : 1;
  if (d.has_subflows_up) {
    if (!ParseBoundedUint(d.subflows_up_text, 0u, 16u, &ep->subflows_up)) {
      std::cerr << "tcpmesh relays[" << idx << "] subflows_up must be 0..16\n";
      return false;
    }
  } else {
    ep->subflows_up = def_up;
  }
  if (d.has_subflows_down) {
    if (!ParseBoundedUint(d.subflows_down_text, 0u, 16u, &ep->subflows_down)) {
      std::cerr << "tcpmesh relays[" << idx << "] subflows_down must be 0..16\n";
      return false;
    }
  } else {
    ep->subflows_down = def_down;
  }
  if (d.has_relay_group) {
    int grp = 0;
    if (!ParseBoundedUint(d.relay_group_text, 1u, 255u, &grp)) {
      std::cerr << "tcpmesh relays[" << idx << "] relay_group must be 1..255\n";
      return false;
    }
    ep->relay_group = static_cast<std::uint8_t>(grp);
  } else {
    ep->relay_group = static_cast<std::uint8_t>(idx + 1);
  }
  return true;
}

bool ValidateTcpMeshScalars(const OutboundDraft& draft, tcpmesh::ClientCfg* cfg) {
  if (!ParseOptionalBounded(draft.sessions_text, 1u, 8u, 1, &cfg->sessions)) {
    std::cerr << "tcpmesh sessions must be 1..8\n";
    return false;
  }
  cfg->stripe = draft.tcpmesh_stripe.empty() ? std::string("auto") : draft.tcpmesh_stripe;
  if (cfg->stripe != "auto" && cfg->stripe != "off" && cfg->stripe != "force") {
    std::cerr << "tcpmesh stripe must be auto, off or force\n";
    return false;
  }
  cfg->failover_up = draft.tcpmesh_failover_up;
  if (!ParseOptionalBounded(draft.tcpmesh_stream_win_mb_text, 1u, 64u, 16, &cfg->stream_win_mb)) {
    std::cerr << "tcpmesh stream_win_mb must be 1..64\n";
    return false;
  }
  if (!ParseOptionalBounded(draft.tcpmesh_session_mem_mb_text, 4u, 256u, 48,
                            &cfg->session_mem_mb)) {
    std::cerr << "tcpmesh session_mem_mb must be 4..256\n";
    return false;
  }
  cfg->lazy_scale = draft.tcpmesh_lazy_scale;
  if (!ParseOptionalBounded(draft.tcpmesh_rotate_s_text, 0u, 86400u, 1200, &cfg->rotate_s)) {
    std::cerr << "tcpmesh rotate_s must be 0..86400\n";
    return false;
  }
  return true;
}

}  // namespace

bool FinishTcpMesh(const OutboundDraft& draft, Proxy* ob) {
  if (ob == 0) {
    return false;
  }
  const std::string& auth = !draft.tcpmesh_auth.empty() ? draft.tcpmesh_auth : draft.password;
  if (auth.empty()) {
    std::cerr << "tcpmesh auth missing\n";
    return false;
  }
  if (auth.size() > 255) {
    std::cerr << "tcpmesh auth must be 1..255 bytes\n";
    return false;
  }
  if (!draft.detour.empty()) {
    std::cerr << "tcpmesh detour not supported\n";
    return false;
  }
  if (draft.has_mpq) {
    std::cerr << "tcpmesh cannot use mpquic\n";
    return false;
  }
  tcpmesh::ClientCfg cfg;
  cfg.auth = auth;
  cfg.egress = draft.tcpmesh_egress;
  cfg.alpn = draft.alpn;
  const std::string fp_in =
      !draft.tcpmesh_fingerprint.empty() ? draft.tcpmesh_fingerprint : draft.reality_fingerprint;
  if (!fp_in.empty()) {
    std::string norm;
    if (!tlsfp::Normalize(fp_in, &norm)) {
      std::cerr << "tcpmesh fingerprint '" << fp_in << "' not supported (" << tlsfp::KnownNames()
                << ")\n";
      return false;
    }
    cfg.fingerprint = norm;
  }
  if (!draft.has_reality || draft.reality_public_key.empty()) {
    std::cerr << "tcpmesh reality.public_key missing\n";
    return false;
  }
  if (!reality::DecodePublicKey(draft.reality_public_key, &cfg.reality_public_key) ||
      cfg.reality_public_key.size() != 32) {
    std::cerr << "tcpmesh reality.public_key must be 32 bytes base64url\n";
    return false;
  }
  if (!reality::DecodeShortId(draft.reality_short_id, &cfg.reality_short_id)) {
    std::cerr << "tcpmesh reality.short_id must be 0-16 hex digits, even length\n";
    return false;
  }
  if (draft.tcpmesh_relays.empty()) {
    std::cerr << "tcpmesh relays missing\n";
    return false;
  }
  if (draft.tcpmesh_relays.size() > kMaxTcpMeshRelays) {
    std::cerr << "tcpmesh relays max " << kMaxTcpMeshRelays << "\n";
    return false;
  }
  bool has_up = false;
  cfg.relays.reserve(draft.tcpmesh_relays.size());
  for (std::size_t i = 0; i < draft.tcpmesh_relays.size(); ++i) {
    tcpmesh::RelayEndpoint ep;
    if (!ParseRelayEndpoint(draft.tcpmesh_relays[i], i, &ep)) {
      return false;
    }
    if (ep.role == tcpmesh::kRoleUp || ep.role == tcpmesh::kRoleBidir) {
      has_up = true;
    }
    cfg.relays.push_back(ep);
  }
  if (!has_up) {
    std::cerr << "tcpmesh requires at least one relay with role up or both\n";
    return false;
  }
  if (!ValidateTcpMeshScalars(draft, &cfg)) {
    return false;
  }
  ob->type = "tcpmesh";
  ob->tcpmesh_cfg = cfg;
  ob->password = cfg.auth;
  ob->alpn = cfg.alpn;
  ob->reality_pbk = cfg.reality_public_key;
  ob->reality_sid = cfg.reality_short_id;
  ob->reality_fp = cfg.fingerprint;
  ob->tls = true;
  ob->sni = cfg.relays[0].sni;
  ob->port = cfg.relays[0].port;
  ob->server_be = 0;
  in_addr addr;
  std::memset(&addr, 0, sizeof(addr));
  if (::inet_pton(AF_INET, cfg.relays[0].host.c_str(), &addr) == 1) {
    ob->server_be = addr.s_addr;
  }
  return true;
}

}  // namespace route
}  // namespace pcli

#endif  // defined(PCLI_HAS_TCPMESH)
