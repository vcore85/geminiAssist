#include "pcli/config_diagnostics.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/net/hop.hpp"
#include "pcli/route/table.hpp"
#if defined(PCLI_GEMINI_MIXED)
#include "profile.hpp"
#include <fcntl.h>
#else
#include "pcli/route/singbox.hpp"
#endif
#if defined(PCLI_HAS_XHTTP)
#include "pcli/net/xhttp.hpp"
#endif
#include "pcli/json.hpp"
#include "pcli/log.hpp"
#if !defined(_WIN32) && !defined(PCLI_GEMINI_MIXED)
#include "pcli/stack/debug_hub.hpp"
#endif
#include "pcli/stack/netstack/budget.hpp"
#include "pcli/version.hpp"
#include <sstream>
#if defined(PCLI_HAS_VLESS)
#include "pcli/protocol/vless.hpp"
#endif
#if defined(PCLI_HAS_SS2022)
#include "pcli/protocol/ss2022.hpp"
#if defined(PCLI_HAS_REALITY)
#include "pcli/net/reality.hpp"
#endif
#endif
#if defined(PCLI_HAS_REALITY)
#include "pcli/net/reality_kex.hpp"
#include "pcli/net/tls_fp.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
namespace pcli {
namespace route {
bool FinishHy2m(const OutboundDraft& draft, Proxy* ob);
}
}  // namespace pcli
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
namespace pcli {
namespace route {
bool FinishHy2mLite(const OutboundDraft& draft, Proxy* ob);
}
}  // namespace pcli
#endif
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif

#include "pcli/net/socket.hpp"
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <cstdlib>
#include <cstdio>
#include <limits>
#include <cstring>
#include <fstream>
#include <iostream>
#include <thread>
#include <utility>

namespace pcli {
namespace route {
namespace {

bool AbsolutePath(const std::string& path) {
  if (path.empty()) {
    return false;
  }
#ifdef _WIN32
  return path[0] == '/' || path[0] == '\\' ||
         (path.size() >= 3 && path[1] == ':' && (path[2] == '/' || path[2] == '\\'));
#else
  return path[0] == '/';
#endif
}

thread_local bool g_load_quiet = false;

struct LoadQuietGuard {
  explicit LoadQuietGuard(bool quiet) : previous(g_load_quiet) { g_load_quiet = quiet; }
  ~LoadQuietGuard() { g_load_quiet = previous; }
  bool previous;
};

using json::Json;
using json::Parser;

std::string NeedString(const Json& obj, const char* key) {
  const Json* v = obj.Get(key);
  if (v == 0 || (v->type != Json::kString && v->type != Json::kNumber)) {
    return std::string();
  }
  return v->text;
}

bool ParseCidr(const std::string& text, std::uint32_t* network, int* prefix) {
  const std::size_t slash = text.find('/');
  if (slash == std::string::npos || text.find(':') != std::string::npos) {
    return false;
  }
  const std::string ip = text.substr(0, slash);
  const std::string bits = text.substr(slash + 1);
  if (bits.empty() || bits.size() > 2) {
    return false;
  }
  int pref = 0;
  for (std::size_t i = 0; i < bits.size(); ++i) {
    if (bits[i] < '0' || bits[i] > '9') {
      return false;
    }
    pref = pref * 10 + (bits[i] - '0');
  }
  if (pref > 32) {
    return false;
  }
  in_addr addr;
  if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
    return false;
  }
  *prefix = pref;
  *network = ntohl(addr.s_addr);
  return true;
}

#if defined(PCLI_HAS_TROJAN) || defined(PCLI_HAS_VLESS) || defined(PCLI_HAS_VMESS) || defined(PCLI_HAS_TUIC) || \
    defined(PCLI_HAS_SS2022) || defined(PCLI_HAS_SOCKS5) || defined(PCLI_HAS_HYSTERIA2) || \
    defined(PCLI_HAS_ANYTLS) || defined(PCLI_HAS_TRUSTTUNNEL) || defined(PCLI_HAS_HTTP)
#if defined(PCLI_HAS_TROJAN) || defined(PCLI_HAS_VLESS) || defined(PCLI_HAS_VMESS) || \
    defined(PCLI_HAS_TUIC) || defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_ANYTLS) || \
    defined(PCLI_HAS_TRUSTTUNNEL)
bool ParseIpv4(const std::string& text, std::uint32_t* be) {
  in_addr addr;
  if (inet_pton(AF_INET, text.c_str(), &addr) != 1) {
    return false;
  }
  *be = addr.s_addr;
  return true;
}
#endif

bool ParsePort(const std::string& text, std::uint16_t* port) {
  if (text.empty() || text.size() > 5) {
    return false;
  }
  unsigned value = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    value = value * 10u + static_cast<unsigned>(text[i] - '0');
  }
  if (value == 0 || value > 65535u) {
    return false;
  }
  *port = static_cast<std::uint16_t>(value);
  return true;
}

#if defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_TUIC)
bool ParseConns(const std::string& text, int* n) {
  if (n == 0) {
    return false;
  }
  if (text.empty()) {
    *n = 1;
    return true;
  }
  int value = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    value = value * 10 + (text[i] - '0');
    if (value > 8) {
      return false;
    }
  }
  if (value < 1 || value > 8) {
    return false;
  }
  *n = value;
  return true;
}

bool ParsePortsList(const std::string& text, std::vector<std::uint16_t>* out,
                    std::size_t max_ports = 256) {
  if (out == 0) {
    return false;
  }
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
    if (lo == 0 || hi == 0 || lo > 65535u || hi > 65535u || lo > hi) {
      return false;
    }
    for (unsigned p = lo; p <= hi; ++p) {
      if (out->size() >= max_ports) {
        return false;
      }
      out->push_back(static_cast<std::uint16_t>(p));
    }
  }
  return !out->empty();
}

bool ApplyPool(const OutboundDraft& draft, Proxy* ob, const char* who) {
  if (ob == 0 || who == 0) {
    return false;
  }
  ob->conns = 1;
  ob->ports.clear();
  if (!ParseConns(draft.conns_text, &ob->conns)) {
    PCLI_CONFIG_ERR << who << " conns must be 1..8\n";
    return false;
  }
  if (!draft.ports_text.empty() && !ParsePortsList(draft.ports_text, &ob->ports, 256)) {
    PCLI_CONFIG_ERR << who << " bad ports\n";
    return false;
  }
  return true;
}
#endif
#endif

#if defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_TUIC)
/// `mpquic` 对象：中继地址缺省用出站 server；sni/ca/insecure 缺省继承出站。
/// 开了隧道时内层只开一条 QUIC（conns=1，不用 ports）。在 ApplyPool 之后调用。
bool ApplyMpq(const OutboundDraft& draft, Proxy* ob, const char* who) {
  ob->mpq = mpq::TunnelCfg();
  ob->mpq_upstream.clear();
  if (!draft.has_mpq) {
    return true;
  }
#if !defined(PCLI_HAS_MPQUIC)
  PCLI_CONFIG_ERR << who << " mpquic not built; cmake -DPCLI_ENABLE_MPQUIC=ON\n";
  return false;
#else
  if (ob->conns > 1 || !ob->ports.empty()) {
    PCLI_CONFIG_ERR << who << " mpquic cannot be combined with conns/ports\n";
    return false;
  }
  std::vector<std::uint16_t> ports;
  if (draft.mpq_ports.empty() ||
      !ParsePortsList(draft.mpq_ports, &ports, static_cast<std::size_t>(mpq::kMaxPorts))) {
    PCLI_CONFIG_ERR << who << " mpquic ports must be 1.." << mpq::kMaxPorts << " ports\n";
    return false;
  }
  if (draft.mpq_token.empty() || draft.mpq_token.size() > 255) {
    PCLI_CONFIG_ERR << who << " mpquic token must be 1..255 bytes\n";
    return false;
  }
  const std::string server = draft.mpq_server.empty() ? draft.server : draft.mpq_server;
  mpq::TunnelCfg tc;
  if (!ParseIpv4(server, &tc.server_be)) {
    std::vector<std::string> addrs;
    if (!ResolveV4(server, &addrs) || addrs.empty() || !ParseIpv4(addrs[0], &tc.server_be)) {
      PCLI_CONFIG_ERR << who << " mpquic server resolve failed\n";
      return false;
    }
  }
  tc.ports = ports;
  tc.token = draft.mpq_token;
  tc.insecure = draft.mpq_insecure_set ? draft.mpq_insecure : ob->insecure;
  tc.sni = draft.mpq_sni.empty() ? ob->sni : draft.mpq_sni;
  tc.ca_file = draft.mpq_ca.empty() ? ob->ca_file : draft.mpq_ca;
  if (!tc.insecure && tc.sni.empty()) {
    PCLI_CONFIG_ERR << who << " mpquic needs sni\n";
    return false;
  }
  if (!tc.ca_file.empty() && !std::ifstream(tc.ca_file.c_str())) {
    PCLI_CONFIG_ERR << who << " mpquic ca open failed\n";
    return false;
  }
  if (!draft.mpq_reorder_ms.empty()) {
    int ms = 0;
    for (std::size_t i = 0; i < draft.mpq_reorder_ms.size(); ++i) {
      const char c = draft.mpq_reorder_ms[i];
      if (c < '0' || c > '9' || ms > 1000) {
        ms = 1001;
        break;
      }
      ms = ms * 10 + (c - '0');
    }
    if (ms > 1000 || draft.mpq_reorder_ms.size() > 4) {
      PCLI_CONFIG_ERR << who << " mpquic reorder_ms must be 0..1000\n";
      return false;
    }
    tc.reorder_us = static_cast<std::uint32_t>(ms) * 1000u;
  }
  if (!draft.mpq_paths.empty()) {
    const int n = std::atoi(draft.mpq_paths.c_str());
    if (draft.mpq_paths.size() > 2 || n < 1 || n > mpq::kMaxActive ||
        draft.mpq_paths.find_first_not_of("0123456789") != std::string::npos) {
      PCLI_CONFIG_ERR << who << " mpquic paths must be 1.." << mpq::kMaxActive << "\n";
      return false;
    }
    tc.paths = n;
  }
  if (!draft.mpq_cc.empty() && draft.mpq_cc != "bbr" && draft.mpq_cc != "bbr1" &&
      draft.mpq_cc != "cubic" && draft.mpq_cc != "newreno") {
    PCLI_CONFIG_ERR << who << " mpquic cc must be bbr|bbr1|cubic|newreno\n";
    return false;
  }
  tc.cc = draft.mpq_cc;
  if (!mpq::OkAlpn(draft.mpq_alpn)) {
    PCLI_CONFIG_ERR << who << " mpquic alpn must be h3 or pcli-mpq/1\n";
    return false;
  }
  tc.alpn = draft.mpq_alpn;
  if (!draft.mpq_obfs_type.empty() || !draft.mpq_obfs_password.empty()) {
    if (draft.mpq_obfs_type != "salamander" || draft.mpq_obfs_password.size() < mpq::kObfsMin ||
        draft.mpq_obfs_password.size() > mpq::kObfsMax) {
      PCLI_CONFIG_ERR << who << " mpquic obfs needs type salamander and a 4..255 byte password\n";
      return false;
    }
    tc.obfs = draft.mpq_obfs_password;
  }
  if (draft.mpq_down == "single") {
    tc.down_single = true;
  } else if (!draft.mpq_down.empty() && draft.mpq_down != "all") {
    PCLI_CONFIG_ERR << who << " mpquic down must be all|single\n";
    return false;
  }
  ob->mpq = tc;
  ob->mpq_upstream = draft.mpq_upstream.empty() ? std::string(who == std::string("tuic") ? "tuic" : "hy2")
                                                : draft.mpq_upstream;
  if (ob->mpq_upstream.size() > 255) {
    PCLI_CONFIG_ERR << who << " mpquic upstream too long\n";
    return false;
  }
  return true;
#endif
}
#endif

bool TakeBool(const Json& obj, const char* key, bool* out) {
  const Json* v = obj.Get(key);
  if (v == 0) {
    return true;
  }
  if (v->type != Json::kBool || out == 0) {
    PCLI_CONFIG_ERR << key << " must be bool\n";
    return false;
  }
  *out = v->flag;
  return true;
}

bool ParseDurationSec(const std::string& text, int* out) {
  if (out == 0 || text.empty()) {
    return false;
  }
  int mul = 1;
  std::string body = text;
  const char tail = body[body.size() - 1];
  if (tail == 'm' || tail == 'M') {
    mul = 60;
    body.erase(body.size() - 1);
  } else if (tail == 's' || tail == 'S') {
    body.erase(body.size() - 1);
  }
  int seconds = 0;
  if (!ParseBoundedUint(body, 1, 86400u, &seconds)) {
    return false;
  }
  if (seconds > 86400 / mul) {
    return false;
  }
  *out = seconds * mul;
  return *out > 0;
}

bool ParseOneOf(const std::string& text, const char* a, const char* b, const char* c) {
  return text == a || text == b || text == c;
}

bool ReadByteField(const Json& obj, const char* key, std::uint32_t* out) {
  if (out == 0 || key == 0) {
    return false;
  }
  const Json* node = obj.Get(key);
  if (node == 0) {
    return true;
  }
  if ((node->type != Json::kString && node->type != Json::kNumber) ||
      !stack::netstack::ParseByteSize(node->text, out)) {
    PCLI_CONFIG_ERR << "inbound." << key << " must be a size like 8m or 256k\n";
    return false;
  }
  return true;
}

void WriteSize(std::ostream& out, std::uint32_t n) {
  char text[16];
  stack::netstack::FormatByteSize(n, text, sizeof(text));
  out << text;
}

}  // namespace

/// 读字符串或字符串数组（空串跳过）；定义在本文件后部。
std::vector<std::string> ReadStringList(const Json& node);
bool ParseDurationSec(const std::string& text, int def, int* out);
bool ParseDurationMs(const std::string& text, int def, int* out);
bool ParseRatio(const std::string& text, float* out);

namespace {

/// wireguard 专有字段（sing-box 风格命名；local_address 可为数组，取首个 IPv4）。
bool ParseWgDraft(const Json& item, OutboundDraft* draft) {
  draft->private_key = NeedString(item, "private_key");
  draft->peer_public_key = NeedString(item, "peer_public_key");
  draft->pre_shared_key = NeedString(item, "pre_shared_key");
  draft->keepalive_text = NeedString(item, "persistent_keepalive");
  draft->mtu_text = NeedString(item, "mtu");
  draft->wg_conf = NeedString(item, "wg_conf");
  const Json* local = item.Get("local_address");
  if (local != 0) {
    const std::vector<std::string> list = ReadStringList(*local);
    for (std::size_t i = 0; i < list.size() && draft->local_address.empty(); ++i) {
      if (list[i].find(':') == std::string::npos) {
        draft->local_address = list[i];
      }
    }
  }
  const Json* allowed = item.Get("allowed_ips");
  if (allowed != 0) {
    draft->allowed_ips = ReadStringList(*allowed);
  }
  return TakeBool(item, "route_allowed_ips", &draft->route_allowed_ips);
}

/// hysteria2mesh `mp` 对象：键见 hy2m::MpSet；布尔键用 JSON 布尔，其余用非负整数。
bool ParseHy2mMp(const Json& item, OutboundDraft* draft) {
  const Json* mp = item.Get("mp");
  if (mp == 0) {
    return true;
  }
  if (mp->type != Json::kObject) {
    PCLI_CONFIG_ERR << "hysteria2mesh mp must be object\n";
    return false;
  }
  for (std::size_t i = 0; i < mp->obj.size(); ++i) {
    const Json& v = mp->obj[i].second;
    std::string text;
    if (v.type == Json::kBool) {
      text = v.flag ? "1" : "0";
    } else if (v.type == Json::kNumber || v.type == Json::kString) {
      text = v.text;
    }
    const int rc = hy2m::MpSet(&draft->mesh_mp, mp->obj[i].first, text);
    if (rc != 1) {
      PCLI_CONFIG_ERR << "hysteria2mesh mp." << mp->obj[i].first << (rc == 0 ? " unknown" : " bad value")
                << "\n";
      return false;
    }
  }
  return true;
}

bool ParseHy2mDraft(const Json& item, OutboundDraft* draft) {
  const bool is_lite = (draft->type == "hy2meshlite");
  if (draft->type != "hysteria2mesh" && !is_lite) {
    return true;
  }
  if (!is_lite && !ParseHy2mMp(item, draft)) {
    return false;
  }
  const Json* up = item.Get("up");
  if (up != 0) {
    if (up->type != Json::kArray && up->type != Json::kString) {
      PCLI_CONFIG_ERR << draft->type << " up must be string array\n";
      return false;
    }
    draft->mesh_up = ReadStringList(*up);
  }
  const Json* down = item.Get("down");
  if (down != 0) {
    if (down->type != Json::kArray && down->type != Json::kString) {
      PCLI_CONFIG_ERR << draft->type << " down must be string array\n";
      return false;
    }
    draft->mesh_down = ReadStringList(*down);
  }
  draft->paths_up_text = NeedString(item, "paths_up");
  draft->paths_down_text = NeedString(item, "paths_down");
  draft->sessions_text = NeedString(item, "sessions");
  const Json* sessions = item.Get("sessions");
  if (sessions != 0 &&
      ((sessions->type != Json::kNumber && sessions->type != Json::kString) ||
       sessions->text.empty())) {
    PCLI_CONFIG_ERR << draft->type << " sessions must be 1..8\n";
    return false;
  }
  draft->hop_s_text = NeedString(item, "hop_s");
  if (is_lite) {
    const Json* fec = item.Get("fec");
    if (fec != 0) {
      if (fec->type != Json::kBool) {
        PCLI_CONFIG_ERR << "hy2meshlite fec must be boolean\n";
        return false;
      }
      draft->mesh_fec = fec->flag;
    }
    return true;
  }
  draft->flow_paths_text = NeedString(item, "flow_paths");
  const Json* mode = item.Get("transport_mode");
  if (mode != 0 && mode->type != Json::kString) {
    PCLI_CONFIG_ERR << "hysteria2mesh transport_mode must be flow-path or relay-stripe\n";
    return false;
  }
  draft->transport_mode = NeedString(item, "transport_mode");
  const Json* relay_ports = item.Get("relay_ports");
  if (relay_ports != 0 &&
      ((relay_ports->type != Json::kNumber && relay_ports->type != Json::kString) ||
       relay_ports->text.empty())) {
    PCLI_CONFIG_ERR << "hysteria2mesh relay_ports must be 1..4\n";
    return false;
  }
  draft->relay_ports_text = NeedString(item, "relay_ports");
  return true;
}

#if defined(PCLI_HAS_TCPMESH)
bool TakeTcpMeshNumText(const Json& obj, const char* key, const char* err, std::string* out,
                        bool* seen) {
  const Json* v = obj.Get(key);
  if (v == 0) {
    return true;
  }
  if ((v->type != Json::kNumber && v->type != Json::kString) || v->text.empty()) {
    PCLI_CONFIG_ERR << err << "\n";
    return false;
  }
  *out = v->text;
  if (seen != 0) {
    *seen = true;
  }
  return true;
}

bool ParseTcpMeshRelay(const Json& r, std::size_t idx, TcpMeshRelayDraft* out) {
  if (r.type != Json::kObject) {
    PCLI_CONFIG_ERR << "tcpmesh relays[" << idx << "] must be object\n";
    return false;
  }
  const Json* tag = r.Get("tag");
  if (tag != 0 && tag->type != Json::kString) {
    PCLI_CONFIG_ERR << "tcpmesh relays[" << idx << "] tag must be string\n";
    return false;
  }
  const Json* addr = r.Get("addr");
  if (addr != 0 && addr->type != Json::kString) {
    PCLI_CONFIG_ERR << "tcpmesh relays[" << idx << "] addr must be string\n";
    return false;
  }
  const Json* role = r.Get("role");
  if (role != 0 && role->type != Json::kString) {
    PCLI_CONFIG_ERR << "tcpmesh relays[" << idx << "] role must be string\n";
    return false;
  }
  const Json* sni = r.Get("sni");
  if (sni != 0 && sni->type != Json::kString) {
    PCLI_CONFIG_ERR << "tcpmesh relays[" << idx << "] sni must be string\n";
    return false;
  }
  out->tag = tag != 0 ? tag->text : std::string();
  out->addr = addr != 0 ? addr->text : std::string();
  out->role = role != 0 ? role->text : std::string();
  out->sni = sni != 0 ? sni->text : std::string();
  if (!TakeTcpMeshNumText(r, "subflows_up", "tcpmesh subflows_up must be 0..16",
                          &out->subflows_up_text, &out->has_subflows_up)) {
    return false;
  }
  if (!TakeTcpMeshNumText(r, "subflows_down", "tcpmesh subflows_down must be 0..16",
                          &out->subflows_down_text, &out->has_subflows_down)) {
    return false;
  }
  if (!TakeTcpMeshNumText(r, "relay_group", "tcpmesh relay_group must be 1..255",
                          &out->relay_group_text, &out->has_relay_group)) {
    return false;
  }
  return true;
}

bool ParseTcpMeshDraft(const Json& item, OutboundDraft* draft) {
  if (draft->type != "tcpmesh") {
    return true;
  }
  const Json* auth = item.Get("auth");
  if (auth != 0) {
    if (auth->type != Json::kString) {
      PCLI_CONFIG_ERR << "tcpmesh auth must be string\n";
      return false;
    }
    draft->tcpmesh_auth = auth->text;
  }
  const Json* egress = item.Get("egress");
  if (egress != 0) {
    if (egress->type != Json::kString) {
      PCLI_CONFIG_ERR << "tcpmesh egress must be string\n";
      return false;
    }
    draft->tcpmesh_egress = egress->text;
  }
  const Json* fp = item.Get("fingerprint");
  if (fp != 0) {
    if (fp->type != Json::kString) {
      PCLI_CONFIG_ERR << "tcpmesh fingerprint must be string\n";
      return false;
    }
    draft->tcpmesh_fingerprint = fp->text;
  }
  if (!TakeTcpMeshNumText(item, "sessions", "tcpmesh sessions must be 1..8",
                          &draft->sessions_text, 0)) {
    return false;
  }
  const Json* stripe = item.Get("stripe");
  if (stripe != 0) {
    if (stripe->type != Json::kString) {
      PCLI_CONFIG_ERR << "tcpmesh stripe must be string\n";
      return false;
    }
    draft->tcpmesh_stripe = stripe->text;
  }
  if (!TakeBool(item, "failover_up", &draft->tcpmesh_failover_up) ||
      !TakeBool(item, "lazy_scale", &draft->tcpmesh_lazy_scale)) {
    return false;
  }
  if (!TakeTcpMeshNumText(item, "stream_win_mb", "tcpmesh stream_win_mb must be 1..64",
                          &draft->tcpmesh_stream_win_mb_text, 0) ||
      !TakeTcpMeshNumText(item, "session_mem_mb", "tcpmesh session_mem_mb must be 4..256",
                          &draft->tcpmesh_session_mem_mb_text, 0) ||
      !TakeTcpMeshNumText(item, "rotate_s", "tcpmesh rotate_s must be 0..86400",
                          &draft->tcpmesh_rotate_s_text, 0)) {
    return false;
  }
  const Json* relays = item.Get("relays");
  if (relays != 0) {
    if (relays->type != Json::kArray) {
      PCLI_CONFIG_ERR << "tcpmesh relays must be array\n";
      return false;
    }
    draft->tcpmesh_relays.clear();
    for (std::size_t i = 0; i < relays->arr.size(); ++i) {
      TcpMeshRelayDraft rd;
      if (!ParseTcpMeshRelay(relays->arr[i], i, &rd)) {
        return false;
      }
      draft->tcpmesh_relays.push_back(rd);
    }
  }
  return true;
}
#else
bool ParseTcpMeshDraft(const Json&, OutboundDraft*) { return true; }
#endif

/// reality.fingerprint 之外的写法：sing-box 的 `utls.fingerprint`（本仓 tls 是布尔，utls 放在出站上），
/// clash 的 `client-fingerprint`，以及 `client_fingerprint`。
std::string ClientFingerprint(const Json& item) {
  const Json* utls = item.Get("utls");
  if (utls != 0 && utls->type == Json::kObject) {
    bool enabled = true;
    const Json* on = utls->Get("enabled");
    if (on != 0 && on->type == Json::kBool) {
      enabled = on->flag;
    }
    const std::string fp = NeedString(*utls, "fingerprint");
    if (enabled && !fp.empty()) {
      return fp;
    }
  }
  const std::string fp = NeedString(item, "client-fingerprint");
  return fp.empty() ? NeedString(item, "client_fingerprint") : fp;
}

/// vless 的 `reality` 对象（sing-box 风格 public_key / short_id，也认 Xray 的 publicKey / shortId）。
bool ParseRealityDraft(const Json& item, OutboundDraft* draft) {
  const Json* real = item.Get("reality");
  if (real == 0) {
    return true;
  }
  if (real->type != Json::kObject) {
    PCLI_CONFIG_ERR << "reality must be object\n";
    return false;
  }
  bool enabled = true;
  if (!TakeBool(*real, "enabled", &enabled)) {
    return false;
  }
  if (!enabled) {
    return true;
  }
  if (draft->type != "vless" && draft->type != "tcpmesh") {
    PCLI_CONFIG_ERR << "reality only supported on vless and tcpmesh\n";
    return false;
  }
  draft->has_reality = true;
  draft->reality_public_key = NeedString(*real, "public_key");
  if (draft->reality_public_key.empty()) {
    draft->reality_public_key = NeedString(*real, "publicKey");
  }
  draft->reality_short_id = NeedString(*real, "short_id");
  if (draft->reality_short_id.empty()) {
    draft->reality_short_id = NeedString(*real, "shortId");
  }
  draft->reality_fingerprint = NeedString(*real, "fingerprint");
  if (draft->reality_fingerprint.empty()) {
    draft->reality_fingerprint = ClientFingerprint(item);
  }
  return true;
}

bool ParseDraft(const Json& item, OutboundDraft* draft) {
  if (item.type != Json::kObject || draft == 0) {
    PCLI_CONFIG_ERR << "outbound not object\n";
    return false;
  }
  draft->name = NeedString(item, "name");
  draft->type = NeedString(item, "type");
  if (draft->name.empty() && draft->type == "tcpmesh") {
    draft->name = NeedString(item, "tag");
  }
  draft->server = NeedString(item, "server");
  draft->port_text = NeedString(item, "port");
  draft->uuid = NeedString(item, "uuid");
  draft->password = NeedString(item, "password");
  if (draft->password.empty() && draft->type != "tuic") {
    draft->password = draft->uuid;
  }
  draft->alpn = NeedString(item, "alpn");
  draft->detour = NeedString(item, "detour");
  draft->network = NeedString(item, "network");
  if (draft->network.empty()) {
    draft->network = NeedString(item, "transport");
  }
  draft->path = NeedString(item, "path");
  draft->host = NeedString(item, "host");
  draft->sni = NeedString(item, "sni");
  draft->ca_file = NeedString(item, "ca");
  const Json* flow = item.Get("flow");
  if (flow != 0) {
    if (flow->type != Json::kString) {
      PCLI_CONFIG_ERR << "flow must be string\n";
      return false;
    }
    draft->flow = flow->text;
  }
  draft->packet_encoding = NeedString(item, "packet_encoding");
  if (draft->packet_encoding.empty()) {
    draft->packet_encoding = NeedString(item, "packetEncoding");
  }
  draft->security = NeedString(item, "security");
  if (!ParseRealityDraft(item, draft)) {
    return false;
  }
  draft->alter_id = NeedString(item, "alterId");
  draft->method = NeedString(item, "method");
  if (draft->method.empty()) {
    draft->method = NeedString(item, "udp_relay_mode");
  }
  draft->username = NeedString(item, "username");
  if (draft->alter_id.empty()) {
    draft->alter_id = NeedString(item, "alterID");
  }
  draft->url = NeedString(item, "url");
  draft->interval_text = NeedString(item, "interval");
  draft->tolerance_text = NeedString(item, "tolerance");
  draft->default_tag = NeedString(item, "default");
  draft->fallback = NeedString(item, "fallback");
  if (draft->fallback.empty()) {
    draft->fallback = NeedString(item, "fallbackTag");
  }
  const Json* st = item.Get("strategy");
  if (st != 0) {
    if (st->type == Json::kString || st->type == Json::kNumber) {
      draft->strategy_text = st->text;
    } else if (st->type == Json::kObject) {
      draft->strategy_text = NeedString(*st, "type");
      const Json* set = st->Get("settings");
      if (set == 0) {
        set = st;
      }
      if (set->type == Json::kObject) {
        const Json* exp = set->Get("expected");
        if (exp != 0) {
          draft->load_expected = std::atoi(NeedString(*set, "expected").c_str());
        }
        std::string maxrtt = NeedString(*set, "maxRTT");
        if (maxrtt.empty()) {
          maxrtt = NeedString(*set, "max_rtt");
        }
        if (!maxrtt.empty() && !ParseDurationMs(maxrtt, 0, &draft->load_max_rtt_ms)) {
          PCLI_CONFIG_ERR << "balancer maxRTT bad\n";
          return false;
        }
        std::string tol = NeedString(*set, "tolerance");
        if (!tol.empty()) {
          draft->load_tolerance_text = tol;
        }
        const Json* bl = set->Get("baselines");
        if (bl != 0) {
          if (bl->type != Json::kArray) {
            PCLI_CONFIG_ERR << "balancer baselines must be array\n";
            return false;
          }
          for (std::size_t i = 0; i < bl->arr.size(); ++i) {
            int ms = 0;
            const std::string t = bl->arr[i].type == Json::kString || bl->arr[i].type == Json::kNumber
                                      ? bl->arr[i].text
                                      : std::string();
            if (!ParseDurationMs(t, 0, &ms)) {
              PCLI_CONFIG_ERR << "balancer baseline bad\n";
              return false;
            }
            draft->load_baselines_ms.push_back(ms);
          }
        }
      }
    } else {
      PCLI_CONFIG_ERR << "strategy must be string or object\n";
      return false;
    }
  }
  if (draft->type == "balancer") {
    const Json* sel = item.Get("selector");
    if (sel != 0) {
      if (sel->type != Json::kArray && sel->type != Json::kString) {
        PCLI_CONFIG_ERR << "balancer selector must be string array\n";
        return false;
      }
      draft->prefixes = ReadStringList(*sel);
    }
  }
  draft->xhttp_mode = NeedString(item, "mode");
  const Json* extra = item.Get("extra");
  if (extra != 0 && extra->type != Json::kNull) {
    draft->xhttp_extra = std::make_shared<Json>(*extra);
  }
  const Json* members = item.Get("outbounds");
  if (members != 0) {
    if (members->type != Json::kArray) {
      PCLI_CONFIG_ERR << "group outbounds must be array\n";
      return false;
    }
    draft->members.clear();
    for (std::size_t i = 0; i < members->arr.size(); ++i) {
      const Json& m = members->arr[i];
      if (m.type != Json::kString || m.text.empty()) {
        PCLI_CONFIG_ERR << "group member must be non-empty string\n";
        return false;
      }
      draft->members.push_back(m.text);
    }
  }
  const Json* obfs = item.Get("obfs");
  if (obfs != 0) {
    if (obfs->type != Json::kObject) {
      PCLI_CONFIG_ERR << "obfs must be object\n";
      return false;
    }
    draft->obfs_type = NeedString(*obfs, "type");
    draft->obfs_password = NeedString(*obfs, "password");
  }
  draft->down_mbps = NeedString(item, "down_mbps");
  draft->up_mbps = NeedString(item, "up_mbps");
  draft->cc = NeedString(item, "cc");
  draft->conns_text = NeedString(item, "conns");
  draft->ports_text = NeedString(item, "ports");
  if (draft->type == "hysteria2") {
    const Json* ports = item.Get("hop_ports");
    const Json* seconds = item.Get("hop_s");
    if ((ports && (ports->type != Json::kString || ports->text.empty())) ||
        (seconds && ((seconds->type != Json::kNumber && seconds->type != Json::kString) ||
                     seconds->text.empty()))) {
      PCLI_CONFIG_ERR << "hysteria2 invalid hop configuration\n";
      return false;
    }
    draft->hop_ports_text = NeedString(item, "hop_ports");
    draft->hop_s_text = NeedString(item, "hop_s");
  }
  draft->paths_text = NeedString(item, "paths");
  const Json* mpq = item.Get("mpquic");
  if (mpq != 0) {
    if (mpq->type != Json::kObject) {
      PCLI_CONFIG_ERR << "mpquic must be object\n";
      return false;
    }
    draft->has_mpq = true;
    draft->mpq_server = NeedString(*mpq, "server");
    draft->mpq_ports = NeedString(*mpq, "ports");
    draft->mpq_sni = NeedString(*mpq, "sni");
    draft->mpq_ca = NeedString(*mpq, "ca");
    draft->mpq_token = NeedString(*mpq, "token");
    draft->mpq_upstream = NeedString(*mpq, "upstream");
    draft->mpq_reorder_ms = NeedString(*mpq, "reorder_ms");
    draft->mpq_down = NeedString(*mpq, "down");
    draft->mpq_paths = NeedString(*mpq, "paths");
    draft->mpq_cc = NeedString(*mpq, "cc");
    draft->mpq_alpn = NeedString(*mpq, "alpn");
    const Json* mo = mpq->Get("obfs");
    if (mo != 0 && mo->type != Json::kObject) {
      PCLI_CONFIG_ERR << "mpquic obfs must be object\n";
      return false;
    }
    if (mo != 0) {
      draft->mpq_obfs_type = NeedString(*mo, "type");
      draft->mpq_obfs_password = NeedString(*mo, "password");
    }
    draft->mpq_insecure_set = mpq->Get("insecure") != 0;
    if (!TakeBool(*mpq, "insecure", &draft->mpq_insecure)) {
      return false;
    }
  }
  if (!TakeBool(item, "tls", &draft->tls) || !TakeBool(item, "insecure", &draft->insecure)) {
    return false;
  }
  if (draft->type == "wireguard" && !ParseWgDraft(item, draft)) {
    return false;
  }
  if (!ParseHy2mDraft(item, draft)) {
    return false;
  }
  return ParseTcpMeshDraft(item, draft);
}

void Wipe(std::string* text) {
  if (text == 0) {
    return;
  }
  for (std::size_t i = 0; i < text->size(); ++i) {
    (*text)[i] = '\0';
  }
  text->clear();
}

}  // namespace

namespace {

/// @brief 读 route.block_quic（其次顶层 block_quic）。
/// @return false 表示类型错误；未配置时 *out 不变。
bool ReadBlockQuic(const Json* route, const Json& root, bool* out) {
  const Json* node = 0;
  if (route != 0 && route->type == Json::kObject) {
    node = route->Get("block_quic");
  }
  if (node == 0) {
    node = root.Get("block_quic");
  }
  if (node == 0) {
    return true;
  }
  if (node->type != Json::kBool) {
    PCLI_CONFIG_ERR << "block_quic must be bool\n";
    return false;
  }
  *out = node->flag;
  return true;
}

/// API 监听：省略主机时 Windows 仅环回；Linux 保留既有 ":PORT" 通配语义。
bool ParseApiListen(const Json& node, const char* what, std::string* out) {
  if (node.type != Json::kString && node.type != Json::kNumber) {
    PCLI_CONFIG_ERR << what << " must be string\n";
    return false;
  }
  if (node.text.empty()) {
    out->clear();
    return true;
  }
  std::string host = "127.0.0.1";
  std::string port = node.text;
  const std::size_t colon = node.text.rfind(':');
  if (colon != std::string::npos) {
    host = node.text.substr(0, colon);
    port = node.text.substr(colon + 1);
    if (host.empty()) {
#ifdef _WIN32
      host = "127.0.0.1";
#else
      host = "0.0.0.0";
#endif
    }
  }
  in_addr a;
  int p = 0;
  if (inet_pton(AF_INET, host.c_str(), &a) != 1 || !ParseBoundedUint(port, 1, 65535u, &p)) {
    PCLI_CONFIG_ERR << what << " must be IPv4:PORT\n";
    return false;
  }
  *out = host + ":" + port;
  return true;
}

/// 代理接口连接上限：严格十进制整数，缺省保留原硬上限 64。
bool ParseMixedMaxConn(const Json& inbound, const char* key, const char* what, int* out) {
  const Json* value = inbound.Get(key);
  if (value == 0) {
    return true;
  }
  if ((value->type != Json::kNumber && value->type != Json::kString) ||
      !ParseBoundedUint(value->text, 1u, 65535u, out)) {
    PCLI_CONFIG_ERR << what << " must be 1..65535\n";
    return false;
  }
  return true;
}

/// inbound.mixed_extra：[{listen:"IPv4:PORT" | port:N, outbound:"名字", max_conn:N}]。
/// 只写 port 时绑 \p default_host（主 mixed 入站的地址）。outbound 名字在加载末尾再校验。
bool ParseMixedExtra(const Json& inbound, const std::string& default_host,
                     std::vector<Table::MixedExtra>* out) {
  const Json* arr = inbound.Get("mixed_extra");
  if (arr == 0) {
    return true;
  }
  if (arr->type != Json::kArray) {
    PCLI_CONFIG_ERR << "inbound.mixed_extra must be array\n";
    return false;
  }
  for (std::size_t i = 0; i < arr->arr.size(); ++i) {
    const Json& item = arr->arr[i];
    Table::MixedExtra e;
    e.host = default_host;
    e.port = -1;
    const Json* listen = item.type == Json::kObject ? item.Get("listen") : 0;
    const Json* port = item.type == Json::kObject ? item.Get("port") : 0;
    if (item.type != Json::kObject || (listen == 0) == (port == 0)) {
      PCLI_CONFIG_ERR << "inbound.mixed_extra[" << i << "] needs exactly one of listen / port\n";
      return false;
    }
    if (listen != 0) {
      const std::size_t colon = listen->text.rfind(':');
      in_addr a;
      if (listen->type != Json::kString || colon == std::string::npos ||
          inet_pton(AF_INET, listen->text.substr(0, colon).c_str(), &a) != 1 ||
          !ParseBoundedUint(listen->text.substr(colon + 1), 1, 65535u, &e.port)) {
        PCLI_CONFIG_ERR << "inbound.mixed_extra listen must be IPv4:PORT\n";
        return false;
      }
      e.host = listen->text.substr(0, colon);
    } else if ((port->type != Json::kString && port->type != Json::kNumber) ||
               !ParseBoundedUint(port->text, 1, 65535u, &e.port)) {
      PCLI_CONFIG_ERR << "inbound.mixed_extra port must be 1..65535\n";
      return false;
    }
    const Json* ob = item.Get("outbound");
    if (ob != 0) {
      if (ob->type != Json::kString) {
        PCLI_CONFIG_ERR << "inbound.mixed_extra outbound must be string\n";
        return false;
      }
      e.outbound = ob->text;
    }
    if (!ParseMixedMaxConn(item, "max_conn", "inbound.mixed_extra max_conn", &e.max_conn)) {
      return false;
    }
    for (std::size_t k = 0; k < out->size(); ++k) {
      if ((*out)[k].port == e.port && (*out)[k].host == e.host) {
        PCLI_CONFIG_ERR << "inbound.mixed_extra duplicate " << e.host << ":" << e.port << "\n";
        return false;
      }
    }
    out->push_back(e);
  }
  return true;
}

bool IsLoopbackListen(const std::string& listen) {
  return listen.compare(0, 4, "127.") == 0;
}

bool ReadStrField(const Json& obj, const char* key, const char* what, std::string* out) {
  const Json* v = obj.Get(key);
  if (v == 0) {
    return true;
  }
  if (v->type != Json::kString) {
    PCLI_CONFIG_ERR << what << " must be string\n";
    return false;
  }
  *out = v->text;
  return true;
}

#ifdef _WIN32
/// 配置文件路径统一使用 UTF-8，与 rule_set / Windows API 文件路径保持一致。
bool WideWindowsPath(const std::string& path, std::wstring* wide) {
  const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, nullptr, 0);
  if (count <= 1 || path.find('\0') != std::string::npos) return false;
  wide->assign(static_cast<std::size_t>(count), L'\0');
  return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, &(*wide)[0], count) == count;
}

bool ReadWindowsConfig(const std::string& path, std::string* text) {
  std::wstring wide;
  if (!WideWindowsPath(path, &wide)) return false;
  FILE* file = _wfopen(wide.c_str(), L"rb");
  if (file == nullptr) return false;
  char buffer[4096];
  for (;;) {
    const std::size_t size = std::fread(buffer, 1, sizeof(buffer), file);
    text->append(buffer, size);
    if (size != sizeof(buffer)) break;
  }
  const bool ok = std::ferror(file) == 0;
  std::fclose(file);
  return ok;
}

bool WindowsText(const Json& node, const char* key, std::string* out, bool empty = false) {
  const Json* value = node.Get(key);
  if (value == nullptr) return true;
  if (value->type != Json::kString || (!empty && value->text.empty()) ||
      value->text.find('\0') != std::string::npos) {
    PCLI_CONFIG_ERR << "inbound.windows." << key << " must be " << (empty ? "a string" : "a nonempty string") << "\n";
    return false;
  }
  *out = value->text;
  return true;
}

bool WindowsIndex(const Json& node, WindowsTunConfig* out) {
  const Json* value = node.Get("egress_index");
  if (value == nullptr) return true;
  if (value->type != Json::kString && value->type != Json::kNumber) return false;
  if (value->text.empty()) return value->type == Json::kString;
  std::uint32_t index = 0;
  for (const char c : value->text) {
    if (c < '0' || c > '9' || index > ((std::numeric_limits<std::uint32_t>::max)() -
        static_cast<std::uint32_t>(c - '0')) / 10u) return false;
    index = index * 10u + static_cast<std::uint32_t>(c - '0');
  }
  if (index == 0) return false;
  out->egress_index = std::to_string(index);
  return true;
}

/// 与出站/规则使用同一棵 JSON 树，避免重载中第二次读文件得到另一版接管参数。
bool ParseWindowsTun(const Json* inbound, WindowsTunConfig* out) {
  *out = WindowsTunConfig();
  const Json* node = inbound == nullptr ? nullptr : inbound->Get("windows");
  if (node == nullptr) return true;
  if (node->type != Json::kObject) {
    PCLI_CONFIG_ERR << "inbound.windows must be object\n";
    return false;
  }
  const char* keys[] = {"tun", "address", "auto_route", "target", "egress_index", "egress_guid", "dns_server"};
  for (std::size_t i = 0; i < node->obj.size(); ++i) {
    bool known = false;
    for (const char* key : keys) if (node->obj[i].first == key) known = true;
    for (std::size_t j = 0; j < i; ++j) if (node->obj[j].first == node->obj[i].first) known = false;
    if (!known) {
      PCLI_CONFIG_ERR << "unknown or duplicate inbound.windows field: " << node->obj[i].first << "\n";
      return false;
    }
  }
  const Json* automatic = node->Get("auto_route");
  if (automatic != nullptr) {
    if (automatic->type != Json::kBool) {
      PCLI_CONFIG_ERR << "inbound.windows.auto_route must be bool\n";
      return false;
    }
    out->auto_route = automatic->flag;
  }
  if (!WindowsText(*node, "tun", &out->tun) || !WindowsText(*node, "address", &out->address) ||
      !WindowsText(*node, "target", &out->target, true) ||
      !WindowsText(*node, "egress_guid", &out->egress_guid, true) ||
      !WindowsText(*node, "dns_server", &out->dns_server, true) || !WindowsIndex(*node, out)) {
    PCLI_CONFIG_ERR << "invalid inbound.windows settings\n";
    return false;
  }
  if (out->auto_route && !out->target.empty()) {
    PCLI_CONFIG_ERR << "inbound.windows auto_route and target are mutually exclusive\n";
    return false;
  }
  if (node->Get("egress_index") != nullptr && node->Get("egress_guid") != nullptr) {
    PCLI_CONFIG_ERR << "inbound.windows egress_index and egress_guid are mutually exclusive\n";
    return false;
  }
  if (node->Get("tun") != nullptr) out->fields |= WindowsTunConfig::kTun;
  if (node->Get("address") != nullptr) out->fields |= WindowsTunConfig::kAddress;
  if (automatic != nullptr || node->Get("target") != nullptr) out->fields |= WindowsTunConfig::kMode;
  if (node->Get("egress_index") != nullptr || node->Get("egress_guid") != nullptr)
    out->fields |= WindowsTunConfig::kEgress;
  if (node->Get("dns_server") != nullptr) out->fields |= WindowsTunConfig::kDns;
  return true;
}
#endif

bool ParseClashApi(const Json& node, ApiConfig* api) {
  if (node.type != Json::kObject) {
    PCLI_CONFIG_ERR << "experimental.clash_api must be object\n";
    return false;
  }
  const Json* ctl = node.Get("external_controller");
  if (ctl != 0 &&
      !ParseApiListen(*ctl, "clash_api.external_controller", &api->clash_listen)) {
    return false;
  }
  if (!ReadStrField(node, "secret", "clash_api.secret", &api->secret) ||
      !ReadStrField(node, "default_mode", "clash_api.default_mode", &api->default_mode) ||
      !ReadStrField(node, "external_ui", "clash_api.external_ui", &api->external_ui) ||
      !ReadStrField(node, "external_ui_download_url", "clash_api.external_ui_download_url",
                    &api->external_ui_download_url) ||
      !ReadStrField(node, "geo_update_command", "clash_api.geo_update_command",
                    &api->geo_update_command) ||
      !ReadStrField(node, "route_explain_command", "clash_api.route_explain_command",
                    &api->route_explain_command)) {
    return false;
  }
  std::string& mode = api->default_mode;
  for (std::size_t i = 0; i < mode.size(); ++i) {
    if (mode[i] >= 'A' && mode[i] <= 'Z') {
      mode[i] = static_cast<char>(mode[i] - 'A' + 'a');
    }
  }
  if (mode.empty()) {
    mode = "rule";
  }
  if (mode != "rule" && mode != "global" && mode != "direct") {
    PCLI_CONFIG_ERR << "clash_api.default_mode must be rule, global or direct\n";
    return false;
  }
  const Json* origin = node.Get("access_control_allow_origin");
  if (origin != 0) {
    api->allow_origin = ReadStringList(*origin);
  }
  const Json* pna = node.Get("access_control_allow_private_network");
  if (pna != 0) {
    if (pna->type != Json::kBool) {
      PCLI_CONFIG_ERR << "clash_api.access_control_allow_private_network must be bool\n";
      return false;
    }
    api->allow_private_network = pna->flag;
  }
  const Json* unified = node.Get("unified_delay");
  if (unified != 0) {
    if (unified->type != Json::kBool) {
      PCLI_CONFIG_ERR << "clash_api.unified_delay must be bool\n";
      return false;
    }
    api->unified_delay = unified->flag;
  }
  if (!api->external_ui_download_url.empty() && api->external_ui.empty()) {
    PCLI_CONFIG_ERR << "clash_api.external_ui_download_url needs external_ui\n";
    return false;
  }
  return true;
}

bool ParseV2rayApi(const Json& node, ApiConfig* api) {
  if (node.type != Json::kObject) {
    PCLI_CONFIG_ERR << "experimental.v2ray_api must be object\n";
    return false;
  }
  const Json* listen = node.Get("listen");
  if (listen != 0 && !ParseApiListen(*listen, "v2ray_api.listen", &api->v2ray_listen)) {
    return false;
  }
  const Json* stats = node.Get("stats");
  if (stats == 0) {
    return true;
  }
  if (stats->type != Json::kObject) {
    PCLI_CONFIG_ERR << "v2ray_api.stats must be object\n";
    return false;
  }
  const Json* en = stats->Get("enabled");
  if (en != 0) {
    if (en->type != Json::kBool) {
      PCLI_CONFIG_ERR << "v2ray_api.stats.enabled must be bool\n";
      return false;
    }
    api->stats = en->flag;
  }
  const Json* ins = stats->Get("inbounds");
  if (ins != 0) {
    api->stats_inbounds = ReadStringList(*ins);
  }
  const Json* outs = stats->Get("outbounds");
  if (outs != 0) {
    api->stats_outbounds = ReadStringList(*outs);
  }
  return true;
}

/// experimental.clash_api / v2ray_api。没编进来的 API 只告警。
bool ParseExperimental(const Json& root, ApiConfig* api) {
  *api = ApiConfig();
  const Json* exp = root.Get("experimental");
  if (exp == 0) {
    return true;
  }
  if (exp->type != Json::kObject) {
    PCLI_CONFIG_ERR << "experimental must be object\n";
    return false;
  }
  const Json* clash = exp->Get("clash_api");
  if (clash != 0 && !ParseClashApi(*clash, api)) {
    return false;
  }
  const Json* v2 = exp->Get("v2ray_api");
  if (v2 != 0 && !ParseV2rayApi(*v2, api)) {
    return false;
  }
#ifdef _WIN32
  if (v2 != 0) {
    PCLI_CONFIG_ERR << "v2ray_api is not built for Windows\n";
    return false;
  }
#if !defined(PCLI_HAS_CLASH_API)
  if (clash != 0) {
    PCLI_CONFIG_ERR << "experimental management APIs are not built for Windows W2\n";
    return false;
  }
#endif
#endif
#if !defined(PCLI_HAS_CLASH_API)
  if (!api->clash_listen.empty()) {
    if (!g_load_quiet) {
      PCLI_LOG_WARN << "clash_api not built (cmake -DPCLI_ENABLE_CLASH_API=ON); ignored";
    }
    api->clash_listen.clear();
  }
#endif
#if !defined(PCLI_HAS_V2RAY_API)
  if (!api->v2ray_listen.empty()) {
    if (!g_load_quiet) {
      PCLI_LOG_WARN << "v2ray_api not built (cmake -DPCLI_ENABLE_V2RAY_API=ON); ignored";
    }
    api->v2ray_listen.clear();
  }
#endif
  if (g_load_quiet) {
    return true;
  }
  if (!api->clash_listen.empty() && !IsLoopbackListen(api->clash_listen) &&
      api->secret.empty()) {
    PCLI_LOG_WARN << "clash_api " << api->clash_listen
                  << " is not loopback and has no secret; anyone on the LAN can control pcli";
  }
  if (!api->v2ray_listen.empty() && !IsLoopbackListen(api->v2ray_listen)) {
    PCLI_LOG_WARN << "v2ray_api " << api->v2ray_listen
                  << " is not loopback; gRPC stats have no authentication";
  }
  return true;
}

/// 端口号 1..65535（数字或数字串）。
bool ReadPortNumber(const std::string& text, std::uint16_t* out) {
  if (text.empty() || text.size() > 5) {
    return false;
  }
  unsigned v = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    v = v * 10 + static_cast<unsigned>(text[i] - '0');
  }
  if (v == 0 || v > 65535) {
    return false;
  }
  *out = static_cast<std::uint16_t>(v);
  return true;
}

/// sing-box 的 port（443 或 [443, 8443]）与 port_range（"1000:2000" / ":3000" / "1000:"）。
bool ReadPortSpec(const Json& item, const char* key, bool range, std::vector<PortRange>* out) {
  const Json* v = item.Get(key);
  if (v == 0) {
    return true;
  }
  std::vector<std::string> items;
  if (v->type == Json::kNumber || v->type == Json::kString) {
    items.push_back(v->text);
  } else if (v->type == Json::kArray) {
    for (std::size_t i = 0; i < v->arr.size(); ++i) {
      items.push_back(v->arr[i].text);
    }
  }
  if (items.empty()) {
    PCLI_CONFIG_ERR << "rule " << key << " must be number, string or array\n";
    return false;
  }
  for (std::size_t i = 0; i < items.size(); ++i) {
    PortRange r;
    r.lo = 1;
    r.hi = 65535;
    const std::size_t colon = items[i].find(':');
    bool ok = false;
    if (!range) {
      ok = ReadPortNumber(items[i], &r.lo);
      r.hi = r.lo;
    } else if (colon != std::string::npos) {
      const std::string a = items[i].substr(0, colon);
      const std::string b = items[i].substr(colon + 1);
      ok = (a.empty() || ReadPortNumber(a, &r.lo)) && (b.empty() || ReadPortNumber(b, &r.hi)) &&
           r.lo <= r.hi;
    }
    if (!ok) {
      PCLI_CONFIG_ERR << "rule " << key << " bad value: " << items[i] << "\n";
      return false;
    }
    out->push_back(r);
  }
  return true;
}

/// source_ip_cidr（IPv4，裸 IP 当 /32）与 source_ip_is_private。
bool ReadSourceCidrs(const Json& item, std::vector<CidrV4>* out, std::vector<IpRange6>* out6) {
  const Json* v = item.Get("source_ip_cidr");
  if (v != 0) {
    const std::vector<std::string> list = ReadStringList(*v);
    if (list.empty()) {
      PCLI_CONFIG_ERR << "rule source_ip_cidr empty\n";
      return false;
    }
    for (std::size_t i = 0; i < list.size(); ++i) {
      std::string text = list[i];
      IpRange6 r6;
      if (ParseIpv6Cidr(text, &r6)) {
        // IPv6 三期：v6 源网段（裸地址当 /128）。
        out6->push_back(r6);
        continue;
      }
      if (text.find('/') == std::string::npos) {
        text += "/32";
      }
      CidrV4 c;
      if (!ParseCidr(text, &c.network, &c.prefix)) {
        PCLI_CONFIG_ERR << "rule source_ip_cidr bad: " << list[i] << "\n";
        return false;
      }
      out->push_back(c);
    }
  }
  const Json* priv = item.Get("source_ip_is_private");
  if (priv != 0 && priv->type == Json::kBool && priv->flag) {
    static const char* const kPrivate[] = {"10.0.0.0/8",     "172.16.0.0/12", "192.168.0.0/16",
                                           "127.0.0.0/8",    "169.254.0.0/16", "100.64.0.0/10"};
    for (std::size_t i = 0; i < sizeof(kPrivate) / sizeof(kPrivate[0]); ++i) {
      CidrV4 c;
      ParseCidr(kPrivate[i], &c.network, &c.prefix);
      out->push_back(c);
    }
    static const char* const kPrivate6[] = {"fc00::/7", "fe80::/10", "::1/128"};
    for (std::size_t i = 0; i < sizeof(kPrivate6) / sizeof(kPrivate6[0]); ++i) {
      IpRange6 r6;
      ParseIpv6Cidr(kPrivate6[i], &r6);
      out6->push_back(r6);
    }
  }
  return true;
}

/// network（"tcp" / "udp" / 数组）与 protocol（tls / http / quic / dns）。
bool ReadNetProto(const Json& item, RuleCond* cond) {
  const Json* net = item.Get("network");
  if (net != 0) {
    const std::vector<std::string> list = ReadStringList(*net);
    int mask = 0;
    for (std::size_t i = 0; i < list.size(); ++i) {
      if (list[i] == "tcp") {
        mask |= 1;
      } else if (list[i] == "udp") {
        mask |= 2;
      } else {
        PCLI_CONFIG_ERR << "rule network must be tcp or udp: " << list[i] << "\n";
        return false;
      }
    }
    cond->network = mask == 1 ? kFlowNetTcp : (mask == 2 ? kFlowNetUdp : kFlowNetAny);
  }
  const Json* proto = item.Get("protocol");
  if (proto != 0) {
    const std::vector<std::string> list = ReadStringList(*proto);
    for (std::size_t i = 0; i < list.size(); ++i) {
      if (list[i] == "tls") {
        cond->protocols |= kFlowProtoTls;
      } else if (list[i] == "http") {
        cond->protocols |= kFlowProtoHttp;
      } else if (list[i] == "quic") {
        cond->protocols |= kFlowProtoQuic;
      } else if (list[i] == "dns") {
        cond->protocols |= kFlowProtoDns;
      } else {
        PCLI_CONFIG_ERR << "rule protocol unsupported (tls/http/quic/dns): " << list[i] << "\n";
        return false;
      }
    }
  }
  return true;
}

/// 规则上同 sing-box 的条件键，全部"且"在目的匹配器之后。
bool ParseRuleCond(const Json& item, RuleCond* cond) {
  return ReadPortSpec(item, "port", false, &cond->ports) &&
         ReadPortSpec(item, "port_range", true, &cond->ports) &&
         ReadPortSpec(item, "source_port", false, &cond->src_ports) &&
         ReadPortSpec(item, "source_port_range", true, &cond->src_ports) &&
         ReadSourceCidrs(item, &cond->src_cidrs, &cond->src_cidrs6) && ReadNetProto(item, cond);
}

}  // namespace

bool Table::PushRule(const std::string& kind, const std::string& value,
                     const std::string& outbound, const RuleCond& cond) {
  Route& R_ = Cur();
  if (FindOutbound(outbound) == 0) {
    PCLI_CONFIG_ERR << "rule outbound unknown: " << outbound << "\n";
    return false;
  }
  Rule rule;
  rule.value = value;
  rule.outbound = outbound;
  if (kind == "IP-CIDR" && rule.value.find(':') != std::string::npos) {
    // IPv6 二期：v6 CIDR 只对 v6 字面量目的生效。
    rule.kind = kCidr6;
    const std::size_t slash = rule.value.find('/');
    const std::string ip = rule.value.substr(0, slash);
    int pfx = 128;
    if (slash != std::string::npos && !ParseBoundedUint(rule.value.substr(slash + 1), 0, 128, &pfx)) {
      PCLI_CONFIG_ERR << "bad cidr " << rule.value << "\n";
      return false;
    }
    if (!net::ParseV6Literal(ip, rule.net6)) {
      PCLI_CONFIG_ERR << "bad cidr " << rule.value << "\n";
      return false;
    }
    rule.prefix = pfx;
  } else if (kind == "IP-CIDR") {
    rule.kind = kCidr;
    if (!ParseCidr(rule.value, &rule.network, &rule.prefix)) {
      PCLI_CONFIG_ERR << "bad cidr " << rule.value << "\n";
      return false;
    }
  } else if (kind == "DOMAIN") {
    rule.kind = kDomain;
  } else if (kind == "DOMAIN-SUFFIX") {
    rule.kind = kSuffix;
  } else if (kind == "MATCH") {
    rule.kind = kMatch;
  } else {
    PCLI_CONFIG_ERR << "bad rule type " << kind << "\n";
    return false;
  }
  if (rule.kind != kMatch && rule.kind != kCidr && rule.value.empty()) {
    PCLI_CONFIG_ERR << "rule value missing\n";
    return false;
  }
  if (rule.kind == kDomain || rule.kind == kSuffix) {
    for (std::size_t c = 0; c < rule.value.size(); ++c) {
      if (rule.value[c] >= 'A' && rule.value[c] <= 'Z') {
        rule.value[c] = static_cast<char>(rule.value[c] - 'A' + 'a');
      }
    }
    while (!rule.value.empty() && rule.value[rule.value.size() - 1] == '.') {
      rule.value.erase(rule.value.size() - 1);
    }
    if (rule.kind == kSuffix && !rule.value.empty() && rule.value[0] == '.') {
      rule.value.erase(0, 1);
    }
  }
  rule.cond = cond;
  R_.flow_rules_ = R_.flow_rules_ || !cond.Empty();
  R_.rules_.push_back(rule);
  return true;
}


bool NetworkOk(const OutboundDraft& draft, const char* what) {
  std::string net = draft.network;
  for (std::size_t i = 0; i < net.size(); ++i) {
    if (net[i] >= 'A' && net[i] <= 'Z') {
      net[i] = static_cast<char>(net[i] - 'A' + 'a');
    }
  }
  if (net.empty() || net == "tcp") {
    return true;
  }
#if defined(PCLI_HAS_WS)
  if (net == "ws" || net == "websocket") {
    const std::string path = draft.path.empty() ? std::string("/") : draft.path;
    if (path.empty() || path[0] != '/' || path.size() > 512) {
      PCLI_CONFIG_ERR << what << " bad ws path\n";
      return false;
    }
    return true;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (net == "grpc" || net == "gun") {
    const std::string svc = draft.path.empty() ? std::string("GunService") : draft.path;
    if (svc.empty() || svc.size() > 128) {
      PCLI_CONFIG_ERR << what << " bad grpc service\n";
      return false;
    }
    for (std::size_t i = 0; i < svc.size(); ++i) {
      const unsigned char ch = static_cast<unsigned char>(svc[i]);
      const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-' ||
                      ch == '/';
      if (!ok) {
        PCLI_CONFIG_ERR << what << " bad grpc service\n";
        return false;
      }
    }
    return true;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (net == "xhttp") {
    const std::string path = draft.path.empty() ? std::string("/") : draft.path;
    if (path.empty() || path[0] != '/' || path.size() > 512) {
      PCLI_CONFIG_ERR << what << " bad xhttp path\n";
      return false;
    }
    return true;
  }
#endif
  PCLI_CONFIG_ERR << what << " network not supported\n";
  return false;
}

#if defined(PCLI_HAS_TROJAN) || defined(PCLI_HAS_VLESS) || defined(PCLI_HAS_VMESS) || defined(PCLI_HAS_TUIC)
bool UuidOk(const std::string& text) {
  std::string hex;
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char ch = text[i];
    if (ch == '-') {
      continue;
    }
    const bool digit = ch >= '0' && ch <= '9';
    const bool lower = ch >= 'a' && ch <= 'f';
    const bool upper = ch >= 'A' && ch <= 'F';
    if (!digit && !lower && !upper) {
      return false;
    }
    hex.push_back(ch);
  }
  return hex.size() == 32;
}
#endif

namespace {
/// IPv6 三期：加载时的节点服务端解析策略与 v6 候选（LoadFile 开头清，结尾挪进 Table）。
thread_local ServerStrategy g_server_strategy = kPreferIpv4;
thread_local std::vector<std::pair<std::uint32_t, std::vector<sockaddr_storage> > > g_v6_pending;
}  // namespace

/// 节点服务端：v4 字面量 / 域名（按 dns.server_strategy）/ v6 字面量。走 v6 时 *be 是占位。
bool ResolveProxyServer(const std::string& server, std::uint32_t* be) {
  std::vector<sockaddr_storage> addrs;
  if (!ResolveServerAddrs(server, g_server_strategy, be, &addrs)) {
    return false;
  }
  if (!addrs.empty()) {
    g_v6_pending.push_back(std::make_pair(*be, addrs));
  }
  return true;
}

#if defined(PCLI_HAS_TROJAN) || defined(PCLI_HAS_VLESS) || defined(PCLI_HAS_VMESS) || defined(PCLI_HAS_TUIC)
bool FinishProxy(const OutboundDraft& draft, Proxy* ob, const char* what) {
  if (!NetworkOk(draft, what)) {
    return false;
  }
  const bool as_uuid = std::strcmp(what, "trojan") != 0;
  if (draft.server.empty() || draft.port_text.empty() || draft.password.empty()) {
    PCLI_CONFIG_ERR << what << (as_uuid ? " server/port/uuid missing\n" : " server/port/password missing\n");
    return false;
  }
  if (!as_uuid && draft.password.size() > 256) {
    PCLI_CONFIG_ERR << "trojan password too long\n";
    return false;
  }
  if (as_uuid && !UuidOk(draft.password)) {
    PCLI_CONFIG_ERR << what << " bad uuid\n";
    return false;
  }
  if (!ParsePort(draft.port_text, &ob->port)) {
    PCLI_CONFIG_ERR << what << " bad port\n";
    return false;
  }
  if (!ResolveProxyServer(draft.server, &ob->server_be)) {
      PCLI_CONFIG_ERR << what << " server resolve failed\n";
      return false;
  }
  ob->password = draft.password;
  ob->tls = draft.tls;
  ob->insecure = draft.insecure;
  ob->sni = draft.sni;
  ob->ca_file = draft.ca_file;
  {
    std::string net = draft.network;
    for (std::size_t i = 0; i < net.size(); ++i) {
      if (net[i] >= 'A' && net[i] <= 'Z') {
        net[i] = static_cast<char>(net[i] - 'A' + 'a');
      }
    }
    if (net == "websocket") {
      net = "ws";
    }
    if (net == "gun") {
      net = "grpc";
    }
    ob->network = net.empty() ? std::string("tcp") : net;
  }
  if (ob->network == "grpc") {
    ob->path = draft.path.empty() ? std::string("GunService") : draft.path;
  } else {
    ob->path = draft.path.empty() ? std::string("/") : draft.path;
  }
  ob->host = draft.host;
  if (ob->host.empty()) {
    ob->host = ob->sni;
  }
  if (ob->host.empty()) {
    ob->host = draft.server;
  }
#if defined(PCLI_HAS_XHTTP)
  if (ob->network == "xhttp" && !LoadXhttp(draft, ob)) {
    return false;
  }
#endif
  if (ob->sni.empty()) {
    std::uint32_t ignore = 0;
    if (!ParseIpv4(draft.server, &ignore) && !net::IsV6Literal(draft.server)) {
      ob->sni = draft.server;
    }
  }
  if (ob->tls && !ob->insecure && ob->sni.empty()) {
    PCLI_CONFIG_ERR << what << " tls needs sni\n";
    return false;
  }
  if (!ob->ca_file.empty()) {
    std::ifstream probe(ob->ca_file.c_str());
    if (!probe) {
      PCLI_CONFIG_ERR << what << " ca open failed\n";
      return false;
    }
  }
  return true;
}

#if defined(PCLI_HAS_REALITY)
/// 规范化指纹名。不认的名字（Xray 的 android 等）告警后用 picotls 原样 ClientHello，不让整份配置失败。
void RealityFingerprint(const std::string& name, Proxy* link) {
  if (!tlsfp::Normalize(name, &link->reality_fp)) {
    PCLI_CONFIG_ERR << "warning: vless reality fingerprint '" << name << "' not supported (" << tlsfp::KnownNames()
              << "); using none\n";
    link->reality_fp.clear();
    return;
  }
  if (link->reality_fp == "firefox" && reality::FingerprintKex("firefox") == 0) {
    PCLI_CONFIG_ERR << "warning: vless reality fingerprint firefox needs OpenSSL 3; using none\n";
    link->reality_fp.clear();
  }
}
#endif

/// 解码 REALITY 公钥和 short id，并强制 TLS。没有 `reality` 对象时直接通过。
bool FinishReality(const OutboundDraft& draft, Proxy* link) {
  if (!draft.has_reality) {
    return true;
  }
#if !defined(PCLI_HAS_REALITY)
  (void)link;
  PCLI_CONFIG_ERR << "reality not built; cmake -DPCLI_ENABLE_REALITY=ON\n";
  return false;
#else
  if (link->network != "tcp" && link->network != "grpc" && link->network != "xhttp") {
    PCLI_CONFIG_ERR << "vless reality supports network tcp, grpc or xhttp\n";
    return false;
  }
  if (!reality::DecodePublicKey(draft.reality_public_key, &link->reality_pbk)) {
    PCLI_CONFIG_ERR << "vless reality public_key must be 32 bytes base64url (xray x25519 output)\n";
    return false;
  }
  if (!reality::DecodeShortId(draft.reality_short_id, &link->reality_sid)) {
    PCLI_CONFIG_ERR << "vless reality short_id must be 0-16 hex digits, even length\n";
    return false;
  }
  if (link->sni.empty()) {
    PCLI_CONFIG_ERR << "vless reality needs sni (one of the server's serverNames)\n";
    return false;
  }
  RealityFingerprint(draft.reality_fingerprint, link);
  link->tls = true;
  return true;
#endif
}

#if defined(PCLI_HAS_VMESS)
bool VmessDraftOk(const OutboundDraft& draft) {
  if (!draft.flow.empty()) {
    PCLI_CONFIG_ERR << "vmess flow not supported\n";
    return false;
  }
  if (!draft.alter_id.empty() && draft.alter_id != "0") {
    PCLI_CONFIG_ERR << "vmess alterId not supported\n";
    return false;
  }
  std::string sec = draft.security;
  for (std::size_t i = 0; i < sec.size(); ++i) {
    if (sec[i] >= 'A' && sec[i] <= 'Z') {
      sec[i] = static_cast<char>(sec[i] - 'A' + 'a');
    }
  }
  if (!sec.empty() && sec != "auto" && sec != "aes-128-gcm") {
    PCLI_CONFIG_ERR << "vmess security not supported\n";
    return false;
  }
  return true;
}
#endif
#endif

#if defined(PCLI_HAS_SS2022)
std::string LowerText(const std::string& in) {
  std::string out = in;
  for (std::size_t i = 0; i < out.size(); ++i) {
    if (out[i] >= 'A' && out[i] <= 'Z') {
      out[i] = static_cast<char>(out[i] - 'A' + 'a');
    }
  }
  return out;
}

bool SsMethodOk(const std::string& method) {
  return method == "2022-blake3-aes-128-gcm" || method == "2022-blake3-aes-256-gcm" ||
         method == "2022-blake3-chacha20-poly1305";
}

bool FinishSs(const OutboundDraft& draft, Proxy* ob) {
  if (draft.tls) {
    PCLI_CONFIG_ERR << "ss2022 tls not supported\n";
    return false;
  }
  if (!draft.flow.empty()) {
    PCLI_CONFIG_ERR << "ss2022 flow not supported\n";
    return false;
  }
  if (draft.server.empty() || draft.port_text.empty() || draft.password.empty()) {
    PCLI_CONFIG_ERR << "ss2022 server/port/password missing\n";
    return false;
  }
  const std::string method = LowerText(draft.method);
  if (!SsMethodOk(method)) {
    PCLI_CONFIG_ERR << "ss2022 method not supported\n";
    return false;
  }
  if (draft.password.find(':') != std::string::npos) {
    PCLI_CONFIG_ERR << "ss2022 identity not supported\n";
    return false;
  }
  if (!protocol::SsConfigOk(method, draft.password)) {
    PCLI_CONFIG_ERR << "ss2022 bad key\n";
    return false;
  }
  if (!ParsePort(draft.port_text, &ob->port)) {
    PCLI_CONFIG_ERR << "ss2022 bad port\n";
    return false;
  }
  if (!ResolveProxyServer(draft.server, &ob->server_be)) {
      PCLI_CONFIG_ERR << "ss2022 server resolve failed\n";
      return false;
  }
  ob->password = draft.password;
  ob->method = method;
  ob->tls = false;
  ob->insecure = false;
  return true;
}
#endif

#if defined(PCLI_HAS_SOCKS5)
bool FinishSocks(const OutboundDraft& draft, Proxy* ob) {
  if (draft.tls) {
    PCLI_CONFIG_ERR << "socks5 tls not supported\n";
    return false;
  }
  if (!draft.flow.empty()) {
    PCLI_CONFIG_ERR << "socks5 flow not supported\n";
    return false;
  }
  if (draft.server.empty() || draft.port_text.empty()) {
    PCLI_CONFIG_ERR << "socks5 server/port missing\n";
    return false;
  }
  if (draft.username.empty() && !draft.password.empty()) {
    PCLI_CONFIG_ERR << "socks5 password needs username\n";
    return false;
  }
  if (draft.username.size() > 255 || draft.password.size() > 255) {
    PCLI_CONFIG_ERR << "socks5 user too long\n";
    return false;
  }
  if (!ParsePort(draft.port_text, &ob->port)) {
    PCLI_CONFIG_ERR << "socks5 bad port\n";
    return false;
  }
  if (!ResolveProxyServer(draft.server, &ob->server_be)) {
      PCLI_CONFIG_ERR << "socks5 server resolve failed\n";
      return false;
  }
  ob->username = draft.username;
  ob->password = draft.password;
  ob->tls = false;
  return true;
}
#endif

#if defined(PCLI_HAS_HTTP)
bool HttpToken(const std::string& s) {
  if (s.empty() || s.size() > 255) {
    return false;
  }
  for (std::size_t i = 0; i < s.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c <= 0x20 || c >= 0x7f) {
      return false;
    }
  }
  return true;
}

bool FinishHttp(const OutboundDraft& draft, Proxy* ob) {
  if (draft.tls) {
    PCLI_CONFIG_ERR << "http tls not supported\n";
    return false;
  }
  if (!draft.flow.empty()) {
    PCLI_CONFIG_ERR << "http flow not supported\n";
    return false;
  }
  if (draft.server.empty() || draft.port_text.empty()) {
    PCLI_CONFIG_ERR << "http server/port missing\n";
    return false;
  }
  if (draft.username.empty() && !draft.password.empty()) {
    PCLI_CONFIG_ERR << "http password needs username\n";
    return false;
  }
  if (!draft.username.empty() && !HttpToken(draft.username)) {
    PCLI_CONFIG_ERR << "http user invalid\n";
    return false;
  }
  if (!draft.password.empty() && !HttpToken(draft.password)) {
    PCLI_CONFIG_ERR << "http user invalid\n";
    return false;
  }
  if (!ParsePort(draft.port_text, &ob->port)) {
    PCLI_CONFIG_ERR << "http bad port\n";
    return false;
  }
  if (!ResolveProxyServer(draft.server, &ob->server_be)) {
      PCLI_CONFIG_ERR << "http server resolve failed\n";
      return false;
  }
  ob->username = draft.username;
  ob->password = draft.password;
  ob->tls = false;
  return true;
}
#endif

#if defined(PCLI_HAS_HYSTERIA2)
bool ApplyMbps(const std::string& text, const char* what, std::uint64_t* bps) {
  if (bps == 0 || what == 0) {
    return false;
  }
  *bps = 0;
  if (text.empty() || text == "0") {
    return true;
  }
  std::size_t i = 0;
  while (i < text.size() && text[i] == ' ') {
    ++i;
  }
  if (i >= text.size() || text[i] < '0' || text[i] > '9') {
    PCLI_CONFIG_ERR << "hysteria2 bad " << what << "\n";
    return false;
  }
  std::uint64_t n = 0;
  while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
    n = n * 10u + static_cast<std::uint64_t>(text[i] - '0');
    if (n > 1000000ull) {
      PCLI_CONFIG_ERR << "hysteria2 bad " << what << "\n";
      return false;
    }
    ++i;
  }
  while (i < text.size() && text[i] == ' ') {
    ++i;
  }
  if (i < text.size() && text.compare(i, std::string::npos, "mbps") != 0 &&
      text.compare(i, std::string::npos, "Mbps") != 0) {
    PCLI_CONFIG_ERR << "hysteria2 bad " << what << "\n";
    return false;
  }
  *bps = n * 1000000ull / 8ull;
  return true;
}

bool FinishHy2(const OutboundDraft& draft, Proxy* ob) {
  if (draft.server.empty() || draft.port_text.empty() || draft.password.empty()) {
    PCLI_CONFIG_ERR << "hysteria2 server/port/password missing\n";
    return false;
  }
  if (draft.password.size() > 512) {
    PCLI_CONFIG_ERR << "hysteria2 password too long\n";
    return false;
  }
  if (!ParsePort(draft.port_text, &ob->port)) {
    PCLI_CONFIG_ERR << "hysteria2 bad port\n";
    return false;
  }
  if (!ResolveProxyServer(draft.server, &ob->server_be)) {
      PCLI_CONFIG_ERR << "hysteria2 server resolve failed\n";
      return false;
  }
  ob->password = draft.password;
  ob->tls = true;
  ob->insecure = draft.insecure;
  ob->sni = draft.sni;
  ob->ca_file = draft.ca_file;
  if (ob->sni.empty()) {
    std::uint32_t ignore = 0;
    if (!ParseIpv4(draft.server, &ignore) && !net::IsV6Literal(draft.server)) {
      ob->sni = draft.server;
    }
  }
  if (!ob->insecure && ob->sni.empty()) {
    PCLI_CONFIG_ERR << "hysteria2 tls needs sni\n";
    return false;
  }
  if (!ob->ca_file.empty()) {
    std::ifstream probe(ob->ca_file.c_str());
    if (!probe) {
      PCLI_CONFIG_ERR << "hysteria2 ca open failed\n";
      return false;
    }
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
    PCLI_CONFIG_ERR << "hysteria2 obfs type unsupported\n";
    return false;
  } else if (draft.obfs_password.size() < 4) {
    PCLI_CONFIG_ERR << "hysteria2 obfs password too short\n";
    return false;
  } else if (draft.obfs_password.size() > 512) {
    PCLI_CONFIG_ERR << "hysteria2 obfs password too long\n";
    return false;
  } else {
    ob->obfs_type = "salamander";
    ob->obfs_password = draft.obfs_password;
  }
  if (!ApplyMbps(draft.down_mbps, "down_mbps", &ob->rx_bps) ||
      !ApplyMbps(draft.up_mbps, "up_mbps", &ob->tx_bps)) {
    return false;
  }
  if (!draft.cc.empty() && draft.cc != "bbr" && draft.cc != "cubic" && draft.cc != "reno" &&
      draft.cc != "brutal") {
    PCLI_CONFIG_ERR << "hysteria2 cc must be bbr|cubic|reno|brutal: " << draft.cc << "\n";
    return false;
  }
  if (draft.cc == "brutal" && ob->tx_bps == 0) {
    PCLI_CONFIG_ERR << "hysteria2 cc=brutal needs up_mbps\n";
    return false;
  }
  ob->cc = draft.cc;
  ob->hop_s = 30;
  if ((!draft.hop_ports_text.empty() &&
       !net::ParseHopPorts(draft.hop_ports_text, &ob->hop_ports)) ||
      (!draft.hop_s_text.empty() && !net::ParseHopSeconds(draft.hop_s_text, &ob->hop_s))) {
    PCLI_CONFIG_ERR << "hysteria2 invalid hop configuration\n";
    return false;
  }
  if (!ApplyPool(draft, ob, "hysteria2") || !ApplyMpq(draft, ob, "hysteria2")) {
    return false;
  }
  if (!net::HopMpqCompatible(ob->hop_ports, ob->mpq.enabled())) {
    PCLI_CONFIG_ERR << "hysteria2 hop_ports cannot use mpquic: fixed whitelist upstream cannot specify hopping ports\n";
    return false;
  }
  return true;
}
#endif


#if defined(PCLI_HAS_TUIC)
bool FinishTuic(const OutboundDraft& draft, Proxy* ob) {
  if (draft.server.empty() || draft.port_text.empty() || draft.uuid.empty() ||
      draft.password.empty()) {
    PCLI_CONFIG_ERR << "tuic server/port/uuid/password missing\n";
    return false;
  }
  if (!UuidOk(draft.uuid)) {
    PCLI_CONFIG_ERR << "tuic bad uuid\n";
    return false;
  }
  if (draft.password.size() > 512) {
    PCLI_CONFIG_ERR << "tuic password too long\n";
    return false;
  }
  if (!draft.flow.empty()) {
    PCLI_CONFIG_ERR << "tuic flow not supported\n";
    return false;
  }
  if (!ParsePort(draft.port_text, &ob->port)) {
    PCLI_CONFIG_ERR << "tuic bad port\n";
    return false;
  }
  if (!ResolveProxyServer(draft.server, &ob->server_be)) {
      PCLI_CONFIG_ERR << "tuic server resolve failed\n";
      return false;
  }
  std::string mode = draft.method;
  if (mode.empty()) {
    mode = "native";
  }
  for (std::size_t i = 0; i < mode.size(); ++i) {
    if (mode[i] >= 'A' && mode[i] <= 'Z') {
      mode[i] = static_cast<char>(mode[i] - 'A' + 'a');
    }
  }
  if (mode != "native" && mode != "quic") {
    PCLI_CONFIG_ERR << "tuic udp_relay_mode must be native or quic\n";
    return false;
  }
  ob->uuid = draft.uuid;
  ob->password = draft.password;
  ob->method = mode;
  ob->alpn = draft.alpn.empty() ? std::string("tuic") : draft.alpn;
  if (ob->alpn.size() > 32) {
    PCLI_CONFIG_ERR << "tuic alpn too long\n";
    return false;
  }
  ob->tls = true;
  ob->insecure = draft.insecure;
  ob->sni = draft.sni;
  ob->ca_file = draft.ca_file;
  if (ob->sni.empty()) {
    std::uint32_t ignore = 0;
    if (!ParseIpv4(draft.server, &ignore) && !net::IsV6Literal(draft.server)) {
      ob->sni = draft.server;
    }
  }
  if (!ob->insecure && ob->sni.empty()) {
    PCLI_CONFIG_ERR << "tuic tls needs sni\n";
    return false;
  }
  if (!ob->ca_file.empty()) {
    std::ifstream probe(ob->ca_file.c_str());
    if (!probe) {
      PCLI_CONFIG_ERR << "tuic ca open failed\n";
      return false;
    }
  }
  if (!ApplyPool(draft, ob, "tuic") || !ApplyMpq(draft, ob, "tuic")) {
    return false;
  }
  return true;
}
#endif


#if defined(PCLI_HAS_ANYTLS)
bool FinishAnytls(const OutboundDraft& draft, Proxy* ob) {
  if (draft.server.empty() || draft.port_text.empty() || draft.password.empty()) {
    PCLI_CONFIG_ERR << "anytls server/port/password missing\n";
    return false;
  }
  if (draft.password.size() > 512) {
    PCLI_CONFIG_ERR << "anytls password too long\n";
    return false;
  }
  if (!ParsePort(draft.port_text, &ob->port)) {
    PCLI_CONFIG_ERR << "anytls bad port\n";
    return false;
  }
  if (!ResolveProxyServer(draft.server, &ob->server_be)) {
      PCLI_CONFIG_ERR << "anytls server resolve failed\n";
      return false;
  }
  ob->password = draft.password;
  ob->tls = true;
  ob->insecure = draft.insecure;
  ob->sni = draft.sni;
  ob->ca_file = draft.ca_file;
  if (ob->sni.empty()) {
    std::uint32_t ignore = 0;
    if (!ParseIpv4(draft.server, &ignore) && !net::IsV6Literal(draft.server)) {
      ob->sni = draft.server;
    }
  }
  if (!ob->insecure && ob->sni.empty()) {
    PCLI_CONFIG_ERR << "anytls tls needs sni\n";
    return false;
  }
  if (!ob->ca_file.empty()) {
    std::ifstream probe(ob->ca_file.c_str());
    if (!probe) {
      PCLI_CONFIG_ERR << "anytls ca open failed\n";
      return false;
    }
  }
  return true;
}
#endif


#if defined(PCLI_HAS_TRUSTTUNNEL)
bool FinishTrustTunnel(const OutboundDraft& draft, Proxy* ob) {
  if (draft.server.empty() || draft.port_text.empty() || draft.username.empty() ||
      draft.password.empty()) {
    PCLI_CONFIG_ERR << "trusttunnel server/port/username/password missing\n";
    return false;
  }
  if (draft.password.size() > 256 || draft.username.size() > 128) {
    PCLI_CONFIG_ERR << "trusttunnel credentials too long\n";
    return false;
  }
  if (!ParsePort(draft.port_text, &ob->port)) {
    PCLI_CONFIG_ERR << "trusttunnel bad port\n";
    return false;
  }
  if (!ResolveProxyServer(draft.server, &ob->server_be)) {
      PCLI_CONFIG_ERR << "trusttunnel server resolve failed\n";
      return false;
  }
  ob->username = draft.username;
  ob->password = draft.password;
  ob->tls = true;
  ob->insecure = draft.insecure;
  ob->sni = draft.sni;
  ob->ca_file = draft.ca_file;
  if (ob->sni.empty()) {
    std::uint32_t ignore = 0;
    if (!ParseIpv4(draft.server, &ignore) && !net::IsV6Literal(draft.server)) {
      ob->sni = draft.server;
    }
  }
  if (!ob->insecure && ob->sni.empty()) {
    PCLI_CONFIG_ERR << "trusttunnel tls needs sni\n";
    return false;
  }
  if (!ob->ca_file.empty()) {
    std::ifstream probe(ob->ca_file.c_str());
    if (!probe) {
      PCLI_CONFIG_ERR << "trusttunnel ca open failed\n";
      return false;
    }
  }
  return true;
}
#endif


bool ParseDurationSec(const std::string& text, int def, int* out) {
  if (out == 0) {
    return false;
  }
  if (text.empty()) {
    *out = def;
    return true;
  }
  std::string body = text;
  int mul = 1;
  if (!body.empty()) {
    const char u = body[body.size() - 1];
    if (u == 's' || u == 'S') {
      body.erase(body.size() - 1);
    } else if (u == 'm' || u == 'M') {
      mul = 60;
      body.erase(body.size() - 1);
    } else if (u == 'h' || u == 'H') {
      mul = 3600;
      body.erase(body.size() - 1);
    }
  }
  if (body.empty() || body.size() > 9) {
    return false;
  }
  int value = 0;
  for (std::size_t i = 0; i < body.size(); ++i) {
    if (body[i] < '0' || body[i] > '9') {
      return false;
    }
    value = value * 10 + (body[i] - '0');
  }
  if (value <= 0) {
    return false;
  }
  const long long sec = static_cast<long long>(value) * mul;
  if (sec > 86400 * 7) {
    return false;
  }
  *out = static_cast<int>(sec);
  return true;
}

bool ParseIntervalSec(const std::string& text, int* out) { return ParseDurationSec(text, 300, out); }

int ParseBalancerStrategy(const std::string& text) {
  std::string t = text;
  for (std::size_t i = 0; i < t.size(); ++i) {
    if (t[i] >= 'A' && t[i] <= 'Z') {
      t[i] = static_cast<char>(t[i] - 'A' + 'a');
    }
  }
  if (t.empty() || t == "random") {
    return kBalRandom;
  }
  if (t == "roundrobin" || t == "round_robin") {
    return kBalRoundRobin;
  }
  if (t == "leastping" || t == "least_ping") {
    return kBalLeastPing;
  }
  if (t == "leastload" || t == "least_load") {
    return kBalLeastLoad;
  }
  return kBalNone;
}

bool ParseDurationMs(const std::string& text, int def, int* out) {
  if (out == 0) {
    return false;
  }
  if (text.empty()) {
    *out = def;
    return true;
  }
  if (text.size() >= 2 && (text[text.size() - 1] == 's' || text[text.size() - 1] == 'S') &&
      (text[text.size() - 2] == 'm' || text[text.size() - 2] == 'M')) {
    std::string body = text.substr(0, text.size() - 2);
    if (body.empty() || body.size() > 9) {
      return false;
    }
    int value = 0;
    for (std::size_t i = 0; i < body.size(); ++i) {
      if (body[i] < '0' || body[i] > '9') {
        return false;
      }
      value = value * 10 + (body[i] - '0');
    }
    if (value <= 0) {
      return false;
    }
    *out = value;
    return true;
  }
  int sec = 0;
  if (!ParseDurationSec(text, 0, &sec) || sec <= 0) {
    return false;
  }
  if (sec > 86400) {
    return false;
  }
  *out = sec * 1000;
  return true;
}

bool ParseRatio(const std::string& text, float* out) {
  if (out == 0) {
    return false;
  }
  if (text.empty()) {
    *out = 0;
    return true;
  }
  std::string body = text;
  bool pct = false;
  if (!body.empty() && body[body.size() - 1] == '%') {
    pct = true;
    body.erase(body.size() - 1);
  }
  if (body.empty()) {
    return false;
  }
  unsigned whole = 0;
  unsigned frac = 0;
  unsigned frac_div = 1;
  bool dot = false;
  for (std::size_t i = 0; i < body.size(); ++i) {
    if (body[i] == '.' && !dot) {
      dot = true;
      continue;
    }
    if (body[i] < '0' || body[i] > '9') {
      return false;
    }
    if (!dot) {
      whole = whole * 10u + static_cast<unsigned>(body[i] - '0');
    } else if (frac_div < 1000000u) {
      frac = frac * 10u + static_cast<unsigned>(body[i] - '0');
      frac_div *= 10u;
    }
  }
  float v = static_cast<float>(whole) + static_cast<float>(frac) / static_cast<float>(frac_div);
  if (pct || (!dot && v >= 1.0f)) {
    v = v / 100.0f;
  }
  if (v < 0 || v > 1.0f) {
    return false;
  }
  *out = v;
  return true;
}

bool ParseToleranceMs(const std::string& text, int* out) {
  if (out == 0) {
    return false;
  }
  if (text.empty()) {
    *out = 50;
    return true;
  }
  if (text.size() > 9) {
    return false;
  }
  int value = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    value = value * 10 + (text[i] - '0');
  }
  *out = value;
  return true;
}

bool ParseProbeUrl(const std::string& url, std::string* host, std::uint16_t* port,
                   std::string* path, bool https_ok, bool* tls) {
  if (host == 0 || port == 0 || path == 0) {
    return false;
  }
  bool https = false;
  std::string rest;
  if (url.size() >= 8 && url.compare(0, 8, "https://") == 0) {
    if (!https_ok) {
      PCLI_CONFIG_ERR << "urltest url must be http (not https)\n";
      return false;
    }
    https = true;
    rest = url.substr(8);
  } else {
    const std::string prefix = "http://";
    if (url.size() < prefix.size() || url.compare(0, prefix.size(), prefix) != 0) {
      PCLI_CONFIG_ERR << "urltest url must start with http://\n";
      return false;
    }
    rest = url.substr(prefix.size());
  }
  if (rest.empty()) {
    PCLI_CONFIG_ERR << "urltest url host missing\n";
    return false;
  }
  std::string hp;
  std::string pth;
  const std::size_t slash = rest.find('/');
  if (slash == std::string::npos) {
    hp = rest;
    pth = "/";
  } else {
    hp = rest.substr(0, slash);
    pth = rest.substr(slash);
    if (pth.empty()) {
      pth = "/";
    }
  }
  if (hp.empty()) {
    PCLI_CONFIG_ERR << "urltest url host missing\n";
    return false;
  }
  std::string h = hp;
  std::uint16_t prt = https ? 443 : 80;
  const std::size_t colon = hp.rfind(':');
  if (colon != std::string::npos) {
    h = hp.substr(0, colon);
    const std::string ps = hp.substr(colon + 1);
    if (h.empty() || ps.empty() || ps.size() > 5) {
      PCLI_CONFIG_ERR << "urltest url bad host:port\n";
      return false;
    }
    unsigned value = 0;
    for (std::size_t i = 0; i < ps.size(); ++i) {
      if (ps[i] < '0' || ps[i] > '9') {
        PCLI_CONFIG_ERR << "urltest url bad port\n";
        return false;
      }
      value = value * 10u + static_cast<unsigned>(ps[i] - '0');
    }
    if (value == 0 || value > 65535u) {
      PCLI_CONFIG_ERR << "urltest url bad port\n";
      return false;
    }
    prt = static_cast<std::uint16_t>(value);
  }
  *host = h;
  *port = prt;
  *path = pth;
  if (tls != 0) {
    *tls = https;
  }
  return true;
}

bool Table::CommitOutbound(const OutboundDraft& draft) {
  Route& R_ = Cur();
  if (draft.name.empty() || draft.type.empty()) {
    PCLI_CONFIG_ERR << "outbound name/type missing\n";
    return false;
  }
  if (draft.name == GlobalName()) {
    PCLI_CONFIG_ERR << "outbound name reserved: " << draft.name << "\n";
    return false;
  }
  if (FindOutbound(draft.name) != 0) {
    PCLI_CONFIG_ERR << "outbound name duplicate: " << draft.name << "\n";
    return false;
  }
  Outbound ob;
  ob.name = draft.name;
  ob.type = draft.type;
  NoteOutboundHost(draft.server);
  if (ob.type == "direct" || ob.type == "reject") {
    R_.outbounds_.push_back(ob);
    return true;
  }
  if (ob.type == "wireguard") {
    return CommitWireguard(draft);
  }
  if (ob.type == "urltest") {
    UrltestGroup g;
    g.name = draft.name;
    g.members = draft.members;
    if (g.members.empty()) {
      PCLI_CONFIG_ERR << "urltest outbounds empty\n";
      return false;
    }
    if (g.members.size() > 8) {
      PCLI_CONFIG_ERR << "urltest outbounds max 8\n";
      return false;
    }
    if (!ParseIntervalSec(draft.interval_text, &g.interval_sec)) {
      PCLI_CONFIG_ERR << "urltest bad interval\n";
      return false;
    }
    if (!ParseToleranceMs(draft.tolerance_text, &g.tolerance_ms)) {
      PCLI_CONFIG_ERR << "urltest bad tolerance\n";
      return false;
    }
    g.url = draft.url.empty() ? std::string("http://www.gstatic.com/generate_204")
                              : draft.url;
    if (!ParseProbeUrl(g.url, &g.url_host, &g.url_port, &g.url_path, true, &g.probe_tls)) {
      return false;
    }
    g.winner = 0;
    R_.urltests_.push_back(g);
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "urltest " << g.name << " members=" << g.members.size()
                    << " interval=" << g.interval_sec << "s tolerance=" << g.tolerance_ms
                    << "ms";
    }
    return true;
  }
  if (ob.type == "selector") {
    UrltestGroup g;
    g.name = draft.name;
    g.members = draft.members;
    if (g.members.empty()) {
      PCLI_CONFIG_ERR << "selector outbounds empty\n";
      return false;
    }
    // selector 不探测，成员上限比 urltest 宽（订阅节点手选）。
    if (g.members.size() > 128) {
      PCLI_CONFIG_ERR << "selector outbounds max 128\n";
      return false;
    }
    g.selector = true;
    g.interval_sec = 0;
    g.tolerance_ms = 0;
    g.url.clear();
    g.url_host.clear();
    g.url_path.clear();
    g.url_port = 0;
    g.winner = 0;
    if (!draft.default_tag.empty()) {
      for (std::size_t i = 0; i < g.members.size(); ++i) {
        if (g.members[i] == draft.default_tag) {
          g.winner = i;
          break;
        }
      }
    }
    R_.urltests_.push_back(g);
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "selector " << g.name << " default=" << g.members[g.winner]
                    << " members=" << g.members.size();
    }
    return true;
  }
  if (ob.type == "balancer") {
    UrltestGroup g;
    g.name = draft.name;
    g.members = draft.members;
    g.prefixes = draft.prefixes;
    g.fallback = draft.fallback;
    g.strategy = ParseBalancerStrategy(draft.strategy_text);
    if (g.strategy == kBalNone) {
      PCLI_CONFIG_ERR << "balancer strategy must be random, roundRobin, leastPing or leastLoad\n";
      return false;
    }
    g.load_expected = draft.load_expected;
    g.load_max_rtt_ms = draft.load_max_rtt_ms;
    g.load_baselines_ms = draft.load_baselines_ms;
    if (!draft.load_tolerance_text.empty() &&
        !ParseRatio(draft.load_tolerance_text, &g.load_tolerance)) {
      PCLI_CONFIG_ERR << "balancer tolerance bad\n";
      return false;
    }
    if (g.members.empty() && g.prefixes.empty()) {
      PCLI_CONFIG_ERR << "balancer outbounds empty\n";
      return false;
    }
    if (g.members.size() > 32) {
      PCLI_CONFIG_ERR << "balancer outbounds max 32\n";
      return false;
    }
    g.selector = false;
    g.interval_sec = 0;
    g.tolerance_ms = 0;
    g.url.clear();
    g.winner = 0;
    R_.urltests_.push_back(g);
    R_.outbounds_.push_back(ob);
    return true;
  }
  if (ob.type == "trojan") {
#if !defined(PCLI_HAS_TROJAN)
    PCLI_CONFIG_ERR << "trojan not built; cmake -DPCLI_ENABLE_TROJAN=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishProxy(draft, &link, "trojan")) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.sni = link.sni;
    ob.ca_file = link.ca_file;
    ob.tls = link.tls;
    ob.insecure = link.insecure;
    ob.network = link.network;
    ob.path = link.path;
    ob.host = link.host;
    ob.xhttp_mode = link.xhttp_mode;
    ob.xhttp_opts = link.xhttp_opts;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      log::LogLine line(log::kInfo);
      line << "trojan " << ob.name << " port=" << ob.port
           << (ob.tls ? " tls=on" : " tls=off");
      if (ob.tls) {
        line << (ob.insecure ? " verify=off" : " verify=on");
      }
      if (ob.network == "ws") {
        line << " ws";
      }
      if (ob.network == "grpc") {
        line << " grpc";
      }
      if (ob.network == "xhttp") {
        line << " xhttp=" << ob.xhttp_mode;
      }
    }
    return true;
#endif
  }
  if (ob.type == "vless") {
#if !defined(PCLI_HAS_VLESS)
    PCLI_CONFIG_ERR << "vless not built; cmake -DPCLI_ENABLE_VLESS=ON\n";
    return false;
#else
    if (!draft.flow.empty() && !protocol::VlessIsVisionFlow(draft.flow)) {
      PCLI_CONFIG_ERR << "vless flow '" << draft.flow << "' not supported (only "
                << protocol::kVlessFlowVision << " or " << protocol::kVlessFlowVisionUdp443
                << ")\n";
      return false;
    }
    if (!draft.packet_encoding.empty() && draft.packet_encoding != "xudp") {
      PCLI_CONFIG_ERR << "vless packet_encoding '" << draft.packet_encoding
                << "' not supported (only xudp)\n";
      return false;
    }
    Proxy link;
    if (!FinishProxy(draft, &link, "vless") || !FinishReality(draft, &link)) {
      return false;
    }
    // 与 Xray 一致：Vision 只跑在 TCP 传输 + TLS/REALITY 上（外层 TLS 1.3 在握手后再查）。
    if (!draft.flow.empty() && (!link.tls || (!link.network.empty() && link.network != "tcp"))) {
      PCLI_CONFIG_ERR << "vless flow " << draft.flow << " needs tls or reality over tcp\n";
      return false;
    }
    link.flow = draft.flow;
    link.packet_encoding = draft.packet_encoding;
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.flow = link.flow;
    ob.packet_encoding = link.packet_encoding;
    ob.sni = link.sni;
    ob.ca_file = link.ca_file;
    ob.reality_pbk = link.reality_pbk;
    ob.reality_sid = link.reality_sid;
    ob.reality_fp = link.reality_fp;
    ob.tls = link.tls;
    ob.insecure = link.insecure;
    ob.network = link.network;
    ob.path = link.path;
    ob.host = link.host;
    ob.xhttp_mode = link.xhttp_mode;
    ob.xhttp_opts = link.xhttp_opts;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      log::LogLine line(log::kInfo);
      line << "vless " << ob.name << " port=" << ob.port
           << (ob.tls ? " tls=on" : " tls=off");
      if (!ob.reality_pbk.empty()) {
        line << " reality";
      } else if (ob.tls) {
        line << (ob.insecure ? " verify=off" : " verify=on");
      }
      if (ob.network == "ws") {
        line << " ws";
      }
      if (ob.network == "grpc") {
        line << " grpc";
      }
      if (ob.network == "xhttp") {
        line << " xhttp=" << ob.xhttp_mode;
      }
      if (!ob.flow.empty()) {
        line << " flow=" << ob.flow;
      }
      if (!ob.packet_encoding.empty()) {
        line << " packet_encoding=" << ob.packet_encoding;
      }
      if (!ob.reality_fp.empty()) {
        line << " fp=" << ob.reality_fp;
      }
    }
    return true;
#endif
  }
  if (ob.type == "vmess") {
#if !defined(PCLI_HAS_VMESS)
    PCLI_CONFIG_ERR << "vmess not built; cmake -DPCLI_ENABLE_VMESS=ON\n";
    return false;
#else
    if (!VmessDraftOk(draft)) {
      return false;
    }
    Proxy link;
    if (!FinishProxy(draft, &link, "vmess")) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.sni = link.sni;
    ob.ca_file = link.ca_file;
    ob.tls = link.tls;
    ob.insecure = link.insecure;
    ob.network = link.network;
    ob.path = link.path;
    ob.host = link.host;
    ob.xhttp_mode = link.xhttp_mode;
    ob.xhttp_opts = link.xhttp_opts;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      log::LogLine line(log::kInfo);
      line << "vmess " << ob.name << " port=" << ob.port
           << (ob.tls ? " tls=on" : " tls=off");
      if (ob.tls) {
        line << (ob.insecure ? " verify=off" : " verify=on");
      }
      if (ob.network == "ws") {
        line << " ws";
      }
      if (ob.network == "grpc") {
        line << " grpc";
      }
      if (ob.network == "xhttp") {
        line << " xhttp=" << ob.xhttp_mode;
      }
    }
    return true;
#endif
  }
  if (ob.type == "ss2022") {
#if !defined(PCLI_HAS_SS2022)
    PCLI_CONFIG_ERR << "ss2022 not built; cmake -DPCLI_ENABLE_SS2022=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishSs(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.method = link.method;
    ob.tls = false;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "ss2022 " << ob.name << " port=" << ob.port;
    }
    return true;
#endif
  }
  if (ob.type == "socks5") {
#if !defined(PCLI_HAS_SOCKS5)
    PCLI_CONFIG_ERR << "socks5 not built; cmake -DPCLI_ENABLE_SOCKS5=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishSocks(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.username = link.username;
    ob.password = link.password;
    ob.tls = false;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "socks5 " << ob.name << " port=" << ob.port
                    << (ob.username.empty() ? " auth=off" : " auth=on");
    }
    return true;
#endif
  }
  if (ob.type == "http") {
#if !defined(PCLI_HAS_HTTP)
    PCLI_CONFIG_ERR << "http not built; cmake -DPCLI_ENABLE_HTTP=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishHttp(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.username = link.username;
    ob.password = link.password;
    ob.tls = false;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "http " << ob.name << " port=" << ob.port
                    << (ob.username.empty() ? " auth=off" : " auth=on");
    }
    return true;
#endif
  }
  if (ob.type == "hysteria2mesh") {
#if !defined(PCLI_HAS_HY2MESH)
    PCLI_CONFIG_ERR << "hysteria2mesh not built; cmake -DPCLI_ENABLE_HY2MESH=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishHy2m(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.sni = link.sni;
    ob.ca_file = link.ca_file;
    ob.tls = true;
    ob.insecure = link.insecure;
    ob.cc = link.cc;
    ob.rx_bps = link.rx_bps;
    ob.tx_bps = link.tx_bps;
    ob.alpn = link.alpn;
    ob.obfs_type = link.obfs_type;
    ob.obfs_password = link.obfs_password;
    ob.ports = link.ports;
    ob.paths = link.paths;
    ob.paths_up = link.paths_up;
    ob.paths_down = link.paths_down;
    ob.flow_paths = link.flow_paths;
    ob.transport_mode = link.transport_mode;
    ob.relay_ports = link.relay_ports;
    ob.hy2m_sessions = link.hy2m_sessions;
    ob.hop_s = link.hop_s;
    ob.mesh_up = link.mesh_up;
    ob.mesh_down = link.mesh_down;
    ob.mesh_mp = link.mesh_mp;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "hysteria2mesh " << ob.name << " port=" << ob.port
                    << (ob.insecure ? " verify=off" : " verify=on")
                    << " paths=" << ob.paths
                    << (ob.mesh_up.empty() ? "" : " via=relay")
                    << (ob.obfs_type.empty() ? "" : " obfs=salamander")
                    << " alpn=" << (ob.alpn.empty() ? "h3" : ob.alpn)
                    << (ob.cc == "brutal" ? " cc=brutal" : "");
    }
    return true;
#endif
  }
  if (ob.type == "hy2meshlite") {
#if !defined(PCLI_HAS_HY2MESHLITE)
    PCLI_CONFIG_ERR << "hy2meshlite not built; cmake -DPCLI_ENABLE_HY2MESHLITE=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishHy2mLite(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.tls = false;
    ob.paths = link.paths;
    ob.paths_up = link.paths_up;
    ob.paths_down = link.paths_down;
    ob.hy2m_sessions = link.hy2m_sessions;
    ob.hop_s = link.hop_s;
    ob.mesh_up = link.mesh_up;
    ob.mesh_down = link.mesh_down;
    ob.mesh_fec = link.mesh_fec;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "hy2meshlite " << ob.name << " port=" << ob.port
                    << " paths=" << ob.paths << " sessions=" << ob.hy2m_sessions
                    << " hop_s=" << ob.hop_s << " fec=" << (ob.mesh_fec ? 1 : 0)
                    << (ob.mesh_up.empty() ? "" : " via=relay");
    }
    return true;
#endif
  }
  if (ob.type == "tcpmesh") {
#if !defined(PCLI_HAS_TCPMESH)
    PCLI_CONFIG_ERR << "tcpmesh not built; cmake -DPCLI_ENABLE_TCPMESH=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishTcpMesh(draft, &link)) {
      return false;
    }
    if (!tcpmesh::SelfCheck()) {
      PCLI_CONFIG_ERR << "tcpmesh self-check failed\n";
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.alpn = link.alpn;
    ob.sni = link.sni;
    ob.reality_pbk = link.reality_pbk;
    ob.reality_sid = link.reality_sid;
    ob.reality_fp = link.reality_fp;
    ob.tls = true;
    ob.tcpmesh_cfg = link.tcpmesh_cfg;
    for (std::size_t k = 0; k < ob.tcpmesh_cfg.relays.size(); ++k) {
      NoteOutboundHost(ob.tcpmesh_cfg.relays[k].host);
    }
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "tcpmesh " << ob.name
                    << " relays=" << ob.tcpmesh_cfg.relays.size()
                    << " sessions=" << ob.tcpmesh_cfg.sessions
                    << " stripe=" << ob.tcpmesh_cfg.stripe
                    << (ob.tcpmesh_cfg.fingerprint.empty() ? "" : " fp=")
                    << ob.tcpmesh_cfg.fingerprint;
    }
    return true;
#endif
  }
  if (ob.type == "hysteria2") {
#if !defined(PCLI_HAS_HYSTERIA2)
    PCLI_CONFIG_ERR << "hysteria2 not built; cmake -DPCLI_ENABLE_HYSTERIA2=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishHy2(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.sni = link.sni;
    ob.ca_file = link.ca_file;
    ob.obfs_type = link.obfs_type;
    ob.obfs_password = link.obfs_password;
    ob.rx_bps = link.rx_bps;
    ob.tx_bps = link.tx_bps;
    ob.cc = link.cc;
    ob.conns = link.conns;
    ob.ports = link.ports;
    ob.hop_ports = link.hop_ports;
    ob.hop_s = link.hop_s;
    ob.mpq = link.mpq;
    ob.mpq_upstream = link.mpq_upstream;
    ob.tls = true;
    ob.insecure = link.insecure;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      log::LogLine line(log::kInfo);
      line << "hysteria2 " << ob.name << " port=" << ob.port
           << (ob.insecure ? " verify=off" : " verify=on");
      if (!ob.obfs_type.empty()) {
        line << " obfs=" << ob.obfs_type;
      }
      if (ob.rx_bps != 0) {
        line << " cc-rx=" << ob.rx_bps;
      }
      if (ob.tx_bps != 0) {
        line << " cc-tx=" << ob.tx_bps;
      }
      if (!ob.cc.empty()) {
        line << " cc=" << ob.cc;
      }
      if (ob.conns > 1) {
        line << " conns=" << ob.conns;
      }
      if (ob.mpq.enabled()) {
        line << " mpquic=" << ob.mpq.ActivePaths() << "/" << static_cast<int>(ob.mpq.ports.size())
             << " upstream=" << ob.mpq_upstream
             << (ob.mpq.insecure ? " mpq-verify=off" : " mpq-verify=on")
             << (ob.mpq.down_single ? " mpq-down=single" : "")
             << (ob.mpq.cc.empty() ? "" : " mpq-cc=") << ob.mpq.cc
             << (ob.mpq.obfs.empty() ? "" : " mpq-obfs=salamander")
             << " mpq-alpn=" << (ob.mpq.alpn.empty() ? "h3" : ob.mpq.alpn);
      }
    }
    return true;
#endif
  }
  if (ob.type == "tuic") {
#if !defined(PCLI_HAS_TUIC)
    PCLI_CONFIG_ERR << "tuic not built; cmake -DPCLI_ENABLE_TUIC=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishTuic(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.uuid = link.uuid;
    ob.method = link.method;
    ob.alpn = link.alpn;
    ob.sni = link.sni;
    ob.ca_file = link.ca_file;
    ob.conns = link.conns;
    ob.ports = link.ports;
    ob.mpq = link.mpq;
    ob.mpq_upstream = link.mpq_upstream;
    ob.tls = true;
    ob.insecure = link.insecure;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      log::LogLine line(log::kInfo);
      line << "tuic " << ob.name << " port=" << ob.port
           << (ob.insecure ? " verify=off" : " verify=on");
      if (ob.conns > 1) {
        line << " conns=" << ob.conns;
      }
      if (ob.mpq.enabled()) {
        line << " mpquic=" << ob.mpq.ActivePaths() << "/" << static_cast<int>(ob.mpq.ports.size())
             << " upstream=" << ob.mpq_upstream
             << (ob.mpq.insecure ? " mpq-verify=off" : " mpq-verify=on")
             << (ob.mpq.down_single ? " mpq-down=single" : "")
             << (ob.mpq.cc.empty() ? "" : " mpq-cc=") << ob.mpq.cc
             << (ob.mpq.obfs.empty() ? "" : " mpq-obfs=salamander")
             << " mpq-alpn=" << (ob.mpq.alpn.empty() ? "h3" : ob.mpq.alpn);
      }
    }
    return true;
#endif
  }
  if (ob.type == "anytls") {
#if !defined(PCLI_HAS_ANYTLS)
    PCLI_CONFIG_ERR << "anytls not built; cmake -DPCLI_ENABLE_ANYTLS=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishAnytls(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.password = link.password;
    ob.sni = link.sni;
    ob.ca_file = link.ca_file;
    ob.tls = true;
    ob.insecure = link.insecure;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "anytls " << ob.name << " port=" << ob.port
                    << (ob.insecure ? " verify=off" : " verify=on");
    }
    return true;
#endif
  }
  if (ob.type == "trusttunnel") {
#if !defined(PCLI_HAS_TRUSTTUNNEL)
    PCLI_CONFIG_ERR << "trusttunnel not built; cmake -DPCLI_ENABLE_TRUSTTUNNEL=ON\n";
    return false;
#else
    Proxy link;
    if (!FinishTrustTunnel(draft, &link)) {
      return false;
    }
    ob.server_be = link.server_be;
    ob.port = link.port;
    ob.username = link.username;
    ob.password = link.password;
    ob.sni = link.sni;
    ob.ca_file = link.ca_file;
    ob.tls = true;
    ob.insecure = link.insecure;
    R_.outbounds_.push_back(ob);
    if (!g_load_quiet) {
      PCLI_LOG_INFO << "trusttunnel " << ob.name << " port=" << ob.port
                    << (ob.insecure ? " verify=off" : " verify=on");
    }
    return true;
#endif
  }
#ifdef _WIN32
  PCLI_CONFIG_ERR << "outbound " << ob.name << " type " << ob.type << " not built for Windows W2\n";
  return false;
#else
  PCLI_CONFIG_ERR << "outbound " << ob.name << " type " << ob.type
            << " not built, treated as reject\n";
  ob.type = "reject";
  R_.outbounds_.push_back(ob);
  return true;
#endif
}

bool Table::ExpandBalancerMembers() {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.urltests_.size(); ++i) {
    UrltestGroup& g = R_.urltests_[i];
    if (g.strategy == kBalNone) {
      continue;
    }
    if (g.prefixes.empty()) {
      if (!g_load_quiet) {
        const char* st = g.strategy == kBalLeastPing
                             ? "leastPing"
                             : (g.strategy == kBalLeastLoad
                                    ? "leastLoad"
                                    : (g.strategy == kBalRoundRobin ? "roundRobin" : "random"));
        PCLI_LOG_INFO << "balancer " << g.name << " strategy=" << st
                      << " members=" << g.members.size();
      }
      continue;
    }
    for (std::size_t o = 0; o < R_.outbounds_.size(); ++o) {
      const Outbound& ob = R_.outbounds_[o];
      if (ob.type == "urltest" || ob.type == "selector" || ob.type == "balancer" ||
          ob.type == "reject") {
        continue;
      }
      bool hit = false;
      for (std::size_t p = 0; p < g.prefixes.size(); ++p) {
        const std::string& pref = g.prefixes[p];
        if (!pref.empty() && ob.name.size() >= pref.size() &&
            ob.name.compare(0, pref.size(), pref) == 0) {
          hit = true;
          break;
        }
      }
      if (!hit) {
        continue;
      }
      bool have = false;
      for (std::size_t m = 0; m < g.members.size(); ++m) {
        if (g.members[m] == ob.name) {
          have = true;
          break;
        }
      }
      if (!have) {
        g.members.push_back(ob.name);
      }
    }
    if (g.members.size() > 32) {
      PCLI_CONFIG_ERR << "balancer " << g.name << " outbounds max 32\n";
      return false;
    }
    if (!g_load_quiet && g.strategy != kBalNone) {
      const char* st = g.strategy == kBalLeastPing
                           ? "leastPing"
                           : (g.strategy == kBalLeastLoad
                                  ? "leastLoad"
                                  : (g.strategy == kBalRoundRobin ? "roundRobin" : "random"));
      PCLI_LOG_INFO << "balancer " << g.name << " strategy=" << st
                    << " members=" << g.members.size();
    }
  }
  return true;
}

bool Table::LoadObservatory(const Json& root) {
  observatory_ = ObservatoryConfig();
  obs_status_.clear();
  burst_rings_.clear();
  obs_ready_ = false;
  const Json* burst = root.Get("burstObservatory");
  if (burst == 0) {
    burst = root.Get("burst_observatory");
  }
  const Json* node = root.Get("observatory");
  if (node != 0) {
    if (node->type != Json::kObject) {
      PCLI_CONFIG_ERR << "observatory must be object\n";
      return false;
    }
    const Json* sel = node->Get("subjectSelector");
    if (sel == 0) {
      sel = node->Get("subject_selector");
    }
    if (sel != 0) {
      if (sel->type != Json::kArray && sel->type != Json::kString) {
        PCLI_CONFIG_ERR << "observatory subjectSelector must be string array\n";
        return false;
      }
      observatory_.subject_selector = ReadStringList(*sel);
    }
    std::string url = NeedString(*node, "probeUrl");
    if (url.empty()) {
      url = NeedString(*node, "probe_url");
    }
    observatory_.probe_url = url;
    std::string iv = NeedString(*node, "probeInterval");
    if (iv.empty()) {
      iv = NeedString(*node, "probe_interval");
    }
    if (!ParseDurationSec(iv, 600, &observatory_.interval_sec)) {
      PCLI_CONFIG_ERR << "observatory bad probeInterval\n";
      return false;
    }
    if (!TakeBool(*node, "enableConcurrency", &observatory_.enable_concurrency)) {
      return false;
    }
    if (!TakeBool(*node, "enable_concurrency", &observatory_.enable_concurrency)) {
      return false;
    }
  }
  if (burst != 0) {
    if (burst->type != Json::kObject) {
      PCLI_CONFIG_ERR << "burstObservatory must be object\n";
      return false;
    }
    observatory_.burst = true;
    observatory_.sampling = 10;
    observatory_.timeout_ms = 5000;
    const Json* sel = burst->Get("subjectSelector");
    if (sel == 0) {
      sel = burst->Get("subject_selector");
    }
    if (sel != 0) {
      if (sel->type != Json::kArray && sel->type != Json::kString) {
        PCLI_CONFIG_ERR << "burstObservatory subjectSelector must be string array\n";
        return false;
      }
      const std::vector<std::string> extra = ReadStringList(*sel);
      for (std::size_t i = 0; i < extra.size(); ++i) {
        bool have = false;
        for (std::size_t j = 0; j < observatory_.subject_selector.size(); ++j) {
          if (observatory_.subject_selector[j] == extra[i]) {
            have = true;
            break;
          }
        }
        if (!have) {
          observatory_.subject_selector.push_back(extra[i]);
        }
      }
    }
    const Json* ping = burst->Get("pingConfig");
    if (ping == 0) {
      ping = burst->Get("ping_config");
    }
    if (ping != 0) {
      if (ping->type != Json::kObject) {
        PCLI_CONFIG_ERR << "burstObservatory pingConfig must be object\n";
        return false;
      }
      std::string dest = NeedString(*ping, "destination");
      if (!dest.empty()) {
        observatory_.probe_url = dest;
      }
      std::string iv = NeedString(*ping, "interval");
      if (!iv.empty()) {
        if (!ParseDurationSec(iv, 60, &observatory_.interval_sec)) {
          PCLI_CONFIG_ERR << "burstObservatory bad interval\n";
          return false;
        }
      } else if (node == 0) {
        observatory_.interval_sec = 60;
      }
      if (observatory_.interval_sec < 10) {
        observatory_.interval_sec = 10;
      }
      const Json* samp = ping->Get("sampling");
      if (samp != 0) {
        const int n = std::atoi(samp->text.c_str());
        if (n < 1 || n > 32) {
          PCLI_CONFIG_ERR << "burstObservatory sampling 1..32\n";
          return false;
        }
        observatory_.sampling = n;
      }
      std::string to = NeedString(*ping, "timeout");
      if (!to.empty() && !ParseDurationMs(to, 5000, &observatory_.timeout_ms)) {
        PCLI_CONFIG_ERR << "burstObservatory bad timeout\n";
        return false;
      }
    } else if (node == 0) {
      observatory_.interval_sec = 60;
    }
  }
  if (observatory_.probe_url.empty()) {
    observatory_.probe_url = observatory_.burst
                                 ? std::string("https://connectivitycheck.gstatic.com/generate_204")
                                 : std::string("http://www.gstatic.com/generate_204");
  }
  if (!observatory_.subject_selector.empty() &&
      !ParseProbeUrl(observatory_.probe_url, &observatory_.url_host, &observatory_.url_port,
                     &observatory_.url_path, true, &observatory_.probe_tls)) {
    return false;
  }
  if (observatory_.subject_selector.empty()) {
    if ((node != 0 || burst != 0) && !g_load_quiet) {
      PCLI_LOG_WARN << "observatory subjectSelector empty, disabled";
    }
    observatory_ = ObservatoryConfig();
    return true;
  }
  if (!g_load_quiet) {
    PCLI_LOG_INFO << "observatory subjects=" << ObservatorySubjects().size()
                  << " interval=" << observatory_.interval_sec << "s"
                  << (observatory_.enable_concurrency ? " concurrent/2" : " serial")
                  << (observatory_.probe_tls ? " https" : " http")
                  << (observatory_.burst ? " burst" : "");
  }
  return true;
}

bool Table::ValidateUrltests() {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.urltests_.size(); ++i) {
    UrltestGroup& g = R_.urltests_[i];
    const char* kind = g.selector ? "selector" : (g.strategy != kBalNone ? "balancer" : "urltest");
    if (g.members.empty()) {
      PCLI_CONFIG_ERR << kind << " " << g.name << " outbounds empty\n";
      return false;
    }
    if (g.strategy == kBalLeastPing && !HasObservatory()) {
      PCLI_CONFIG_ERR << "balancer " << g.name << " leastPing needs observatory\n";
      return false;
    }
    if (g.strategy == kBalLeastLoad && !HasBurst()) {
      PCLI_CONFIG_ERR << "balancer " << g.name << " leastLoad needs burstObservatory\n";
      return false;
    }
    if (!g.fallback.empty()) {
      const Outbound* fb = FindOutbound(g.fallback);
      if (fb == 0) {
        PCLI_CONFIG_ERR << "balancer " << g.name << " unknown fallback: " << g.fallback << "\n";
        return false;
      }
      if (fb->type == "urltest" || fb->type == "selector" || fb->type == "balancer" ||
          fb->type == "reject") {
        PCLI_CONFIG_ERR << "balancer " << g.name << " fallback " << g.fallback << " (" << fb->type
                  << ") forbidden\n";
        return false;
      }
    }
    bool has_proxy = false;
    for (std::size_t m = 0; m < g.members.size(); ++m) {
      const Outbound* mem = FindOutbound(g.members[m]);
      if (mem == 0) {
        PCLI_CONFIG_ERR << kind << " " << g.name << " unknown member: " << g.members[m]
                  << "\n";
        return false;
      }
      // selector 里可以放 urltest / balancer（sing-box 常见的 "proxy" 选 "auto"），只嵌这一层。
      const bool nested_ok =
          g.selector && (mem->type == "urltest" || mem->type == "balancer");
      if ((mem->type == "urltest" || mem->type == "selector" || mem->type == "balancer") &&
          !nested_ok) {
        PCLI_CONFIG_ERR << kind << " " << g.name << " nested " << mem->type << " forbidden\n";
        return false;
      }
      if (mem->type == "reject") {
        PCLI_CONFIG_ERR << kind << " " << g.name << " reject member forbidden\n";
        return false;
      }
      if (mem->type != "direct") {
        has_proxy = true;
      }
    }
    if (!has_proxy) {
      PCLI_CONFIG_ERR << kind << " " << g.name << " needs a non-direct member\n";
      return false;
    }
  }
  return true;
}

bool Table::ValidateDnsDetours() {
  Route& R_ = Cur();
  for (std::size_t i = 0; i < R_.dns_servers_.size(); ++i) {
    DnsServer& srv = R_.dns_servers_[i];
    if (srv.detour.empty()) {
      continue;
    }
    if (FindOutbound(srv.detour) == 0 && FindUrltest(srv.detour) == 0 &&
        srv.detour != GlobalName()) {
      PCLI_CONFIG_ERR << "dns server " << srv.tag << " detour " << srv.detour << " unknown\n";
      return false;
    }
    const Decision d = FromOutbound(srv.detour, std::string());
    if (!d.allow || d.type == "reject" || d.type == "missing") {
      PCLI_CONFIG_ERR << "dns server " << srv.tag << " detour " << srv.detour << " not usable\n";
      return false;
    }
    for (std::size_t a = 0; a < srv.addrs.size(); ++a) {
      DnsUpstream& up = srv.addrs[a];
      if (up.kind != DnsUpstream::kUdp) {
        continue;
      }
      up.kind = DnsUpstream::kTcp;
      if (up.port == 0) {
        up.port = 53;
      }
      up.text = std::string("tcp://") + up.ip_text + ":" + std::to_string(up.port);
    }
  }
  return true;
}

std::string SiblingRuleSetPath(const std::string& path) {
  const std::size_t n = path.size();
  if (n >= 4 && path.compare(n - 4, 4, ".srs") == 0) {
    return path.substr(0, n - 4) + ".cache";
  }
  if (n >= 6 && path.compare(n - 6, 6, ".cache") == 0) {
    return path.substr(0, n - 6) + ".srs";
  }
  return std::string();
}

std::string DirnameOf(const std::string& path) {
#ifdef _WIN32
  const std::size_t slash = path.find_last_of("/\\");
#else
  const std::size_t slash = path.find_last_of('/');
#endif
  if (slash == std::string::npos) {
    return std::string(".");
  }
  if (slash == 0) {
    return std::string("/");
  }
  return path.substr(0, slash);
}

std::vector<std::string> ReadStringList(const Json& node) {
  std::vector<std::string> out;
  if (node.type == Json::kString) {
    if (!node.text.empty()) {
      out.push_back(node.text);
    }
    return out;
  }
  if (node.type != Json::kArray) {
    return out;
  }
  for (std::size_t i = 0; i < node.arr.size(); ++i) {
    const Json& it = node.arr[i];
    if (it.type == Json::kString && !it.text.empty()) {
      out.push_back(it.text);
    }
  }
  return out;
}

bool CommitCacheSet(RuleSetStore* out, const RuleSet& rs, CacheLoad st,
                    const std::string& full, const RuleSetStore* previous) {
  const std::string& tag = rs.Tag();
  if (st == kCacheOk) {
    return out->Add(rs);
  }
  if (st == kCacheSrsNeedZlib) {
    return false;
  }
  if (previous != 0) {
    const RuleSet* old = previous->Find(tag);
    if (old != 0) {
      PCLI_CONFIG_ERR << "rule_set keep previous: " << tag << " path=" << full << "\n";
      return out->Add(*old);
    }
    PCLI_CONFIG_ERR << "rule_set reload failed: " << tag << " path=" << full << "\n";
    return false;
  }
#ifdef _WIN32
  PCLI_CONFIG_ERR << "rule_set cache missing/invalid: " << tag << " path=" << full << "\n";
  return false;
#else
  PCLI_CONFIG_ERR << "rule_set cache missing/empty: " << tag << " path=" << full
            << " (continue with empty)\n";
  return out->Add(rs);
#endif
}

namespace {
std::uint64_t HashJson(const Json& j, std::uint64_t h);
}  // namespace

bool ParseRuleSets(const Json& root, const std::string& config_dir,
                   RuleSetStore* out, const RuleSetStore* previous) {
  if (out == 0) {
    return false;
  }
  const Json* rule_set = root.Get("rule_set");
  if (rule_set == 0) {
    const Json* route = root.Get("route");
    if (route != 0 && route->type == Json::kObject) {
      rule_set = route->Get("rule_set");
    }
  }
  if (rule_set == 0) {
    return true;
  }
  if (rule_set->type != Json::kArray) {
    PCLI_CONFIG_ERR << "rule_set not array\n";
    return false;
  }
  for (std::size_t i = 0; i < rule_set->arr.size(); ++i) {
    const Json& item = rule_set->arr[i];
    if (item.type != Json::kObject) {
      PCLI_CONFIG_ERR << "rule_set entry not object\n";
      return false;
    }
    const std::string tag = NeedString(item, "tag");
    const std::string typ = NeedString(item, "type");
    if (tag.empty()) {
      PCLI_CONFIG_ERR << "rule_set tag missing\n";
      return false;
    }
    RuleSet rs;
    rs.SetTag(tag);
    {
      // 来源没变（同一文件同大小同 mtime，或 inline 原文相同）就共用旧的：热重载不翻倍占内存。
      std::string key;
      if (typ == "inline") {
        key = "i:" + std::to_string(HashJson(item, 1469598103934665603ull));
      } else {
        std::string rel = NeedString(item, "path");
        if (rel.empty() && typ == "remote") {
          rel = "resources/" + tag + ".srs";
        }
        std::string full = rel;
        if (!AbsolutePath(full) && !config_dir.empty()) {
          full = config_dir + "/" + full;
        }
#ifdef _WIN32
        std::wstring wide_full;
        WIN32_FILE_ATTRIBUTE_DATA sb;
        if (WideWindowsPath(full, &wide_full) &&
            ::GetFileAttributesExW(wide_full.c_str(), GetFileExInfoStandard, &sb)) {
          key = "f:" + full + ":" + std::to_string(sb.nFileSizeHigh) + ":" +
                std::to_string(sb.nFileSizeLow) + ":" +
                std::to_string(sb.ftLastWriteTime.dwHighDateTime) + ":" +
                std::to_string(sb.ftLastWriteTime.dwLowDateTime);
        }
#else
        struct stat sb;
        if (!full.empty() && ::stat(full.c_str(), &sb) == 0) {
#if defined(__APPLE__)
          const auto modified = sb.st_mtimespec;
#else
          const auto modified = sb.st_mtim;
#endif
          key = "f:" + full + ":" + std::to_string(static_cast<long long>(sb.st_size)) + ":" +
                std::to_string(static_cast<long long>(modified.tv_sec)) + "." +
                std::to_string(static_cast<long long>(modified.tv_nsec));
        }
#endif
      }
      if (!key.empty() && previous != 0) {
        std::shared_ptr<const RuleSet> keep = previous->GetShared(tag);
        if (keep && keep->SourceKey() == key) {
          if (!out->Share(keep)) {
            return false;
          }
          continue;
        }
      }
      rs.SetSourceKey(key);
    }
    if (typ == "local_cache" || typ == "remote" || typ.empty()) {
      std::string rel = NeedString(item, "path");
      if (rel.empty() && typ == "remote") {
        rel = "resources/" + tag + ".srs";
      }
      if (rel.empty()) {
        PCLI_CONFIG_ERR << "rule_set path missing: " << tag << "\n";
        return false;
      }
      std::string full = rel;
      if (!AbsolutePath(full) && !config_dir.empty()) {
        full = config_dir + "/" + full;
      }
      CacheLoad st = rs.LoadCacheFile(full);
      std::string used = full;
      if (st != kCacheOk) {
        if (previous != 0) {
          std::shared_ptr<const RuleSet> keep = previous->GetShared(tag);
          if (keep) {
            PCLI_CONFIG_ERR << "rule_set " << tag << " keep previous (skip re-parse)\n";
            if (!out->Share(keep)) {
              return false;
            }
            const RuleSet* stored = out->Find(tag);
            if (stored != 0 && !g_load_quiet) {
              PCLI_LOG_INFO << "rule_set " << tag << " domain=" << stored->DomainCount()
                            << " suffix=" << stored->SuffixCount()
                            << " cidr=" << stored->CidrCount() << " cidr6=" << stored->Cidr6Count();
            }
            continue;
          }
        }
        const std::string alt = SiblingRuleSetPath(full);
        if (!alt.empty()) {
          const CacheLoad st2 = rs.LoadCacheFile(alt);
          if (st2 == kCacheOk) {
            st = st2;
            used = alt;
            PCLI_CONFIG_ERR << "rule_set " << tag << " fallback " << alt << "\n";
          }
        }
      }
      if (!CommitCacheSet(out, rs, st, used, previous)) {
        return false;
      }
    } else if (typ == "inline") {
      const Json* inline_rules = item.Get("rules");
      if (inline_rules == 0 || inline_rules->type != Json::kArray) {
        PCLI_CONFIG_ERR << "inline rule_set rules missing: " << tag << "\n";
        return false;
      }
      for (std::size_t r = 0; r < inline_rules->arr.size(); ++r) {
        const Json& ir = inline_rules->arr[r];
        if (ir.type != Json::kObject) {
          continue;
        }
        const std::string ik = NeedString(ir, "type");
        const std::string iv = NeedString(ir, "value");
        if (!rs.AddRule(ik, iv)) {
          PCLI_CONFIG_ERR << "inline rule bad: " << tag << " " << ik << "\n";
          return false;
        }
      }
      if (!out->Add(rs)) {
        return false;
      }
    } else {
      PCLI_CONFIG_ERR << "rule_set type unsupported: " << typ << "\n";
      return false;
    }
    const RuleSet* stored = out->Find(tag);
    if (stored != 0 && !g_load_quiet) {
      PCLI_LOG_INFO << "rule_set " << tag << " domain=" << stored->DomainCount()
                    << " suffix=" << stored->SuffixCount()
                    << " keyword=" << stored->KeywordCount()
                    << " cidr=" << stored->CidrCount() << " cidr6=" << stored->Cidr6Count();
    }
  }
  return true;
}

namespace {

/// 解析配置文本；是 sing-box 客户端格式就先翻译成 pcli 原生树。log 为真时打翻译告警。
std::uint64_t HashStr(const std::string& s, std::uint64_t h) {
  for (std::size_t i = 0; i < s.size(); ++i) {
    h ^= static_cast<unsigned char>(s[i]);
    h *= 1099511628211ull;
  }
  h ^= 0xff;
  h *= 1099511628211ull;
  return h;
}

/// 配置原文的哈希（热重载判断节点 / 组 / 其余配置改没改）。对象按出现顺序。
std::uint64_t HashJson(const Json& j, std::uint64_t h) {
  h = HashStr(std::string(1, static_cast<char>('0' + j.type)), h);
  switch (j.type) {
    case Json::kBool:
      return HashStr(j.flag ? "t" : "f", h);
    case Json::kString:
    case Json::kNumber:
      return HashStr(j.text, h);
    case Json::kArray:
      for (std::size_t i = 0; i < j.arr.size(); ++i) {
        h = HashJson(j.arr[i], h);
      }
      return HashStr("]", h);
    case Json::kObject:
      for (std::size_t i = 0; i < j.obj.size(); ++i) {
        h = HashJson(j.obj[i].second, HashStr(j.obj[i].first, h));
      }
      return HashStr("}", h);
    default:
      return h;
  }
}

bool ParseConfig(const std::string& text, Json* root, bool log) {
#if defined(PCLI_GEMINI_MIXED)
  (void)log;
  Parser parser(text);
  if (!parser.Parse(root)) return false;
  ga::profile_error = ga::Validate(*root);
  return ga::profile_error == nullptr;
#else
  std::vector<std::string> warns;
  bool is_singbox = false;
  if (!singbox::ParseAny(text, root, &warns, &is_singbox)) {
    for (std::size_t i = 0; i < warns.size(); ++i) {
      PCLI_CONFIG_ERR << "sing-box config: " << warns[i] << "\n";
    }
    return false;
  }
#ifdef _WIN32
  if (!warns.empty()) {
    for (std::size_t i = 0; i < warns.size(); ++i) {
      PCLI_CONFIG_ERR << "sing-box config is not supported by Windows: " << warns[i] << "\n";
    }
    return false;
  }
  const Json* dns = root->Get("dns");
  const Json* fake = dns != 0 && dns->type == Json::kObject ? dns->Get("fake_ip") : 0;
  if (dns != 0 && dns->type == Json::kObject &&
      !(fake != 0 && fake->type == Json::kBool && fake->flag) &&
      (dns->Get("china") != 0 || dns->Get("remote") != 0 || dns->Get("servers") != 0 ||
       dns->Get("final") != 0 || dns->Get("ca_file") != 0)) {
    PCLI_CONFIG_ERR << "Windows has no DNS inbound/upstream engine; mixed uses system hostname resolution\n";
    return false;
  }
#endif
  if (log && is_singbox) {
    for (std::size_t i = 0; i < warns.size(); ++i) {
      PCLI_LOG_WARN << "sing-box config: " << warns[i];
    }
    PCLI_LOG_INFO << "config format=sing-box warns=" << warns.size();
  }
  return true;
#endif
}

}  // namespace

bool Table::LoadDnsServers(const Json& dns) {
  Route& R_ = Cur();
  // 旧写法：dns.china / dns.remote 为单个地址或地址列表。dns.servers 里同名的优先。
  const char* const legacy[] = {"china", "remote"};
  std::vector<DnsServer> parsed;
  for (std::size_t k = 0; k < 2; ++k) {
    const Json* node = dns.Get(legacy[k]);
    if (node == 0) {
      continue;
    }
    DnsServer srv;
    srv.tag = legacy[k];
    const std::vector<std::string> list = ReadStringList(*node);
    for (std::size_t i = 0; i < list.size(); ++i) {
      DnsUpstream up;
      std::string err;
      if (!ParseDnsUpstream(list[i], &up, &err)) {
        PCLI_CONFIG_ERR << "dns." << legacy[k] << " " << list[i] << ": " << err << "\n";
        return false;
      }
      srv.addrs.push_back(up);
    }
    if (srv.addrs.empty()) {
      PCLI_CONFIG_ERR << "dns." << legacy[k] << " empty\n";
      return false;
    }
    parsed.push_back(srv);
  }
  const Json* servers = dns.Get("servers");
  if (servers != 0 && servers->type != Json::kArray) {
    PCLI_CONFIG_ERR << "dns.servers not array\n";
    return false;
  }
  for (std::size_t i = 0; servers != 0 && i < servers->arr.size(); ++i) {
    const Json& item = servers->arr[i];
    DnsServer srv;
    srv.tag = item.type == Json::kObject ? NeedString(item, "tag") : std::string();
    const Json* addr = item.type == Json::kObject ? item.Get("address") : 0;
    if (srv.tag.empty() || addr == 0) {
      PCLI_CONFIG_ERR << "dns.servers[" << i << "] needs tag and address\n";
      return false;
    }
    const std::vector<std::string> list = ReadStringList(*addr);
    for (std::size_t a = 0; a < list.size(); ++a) {
      DnsUpstream up;
      std::string err;
      if (!ParseDnsUpstream(list[a], &up, &err)) {
        PCLI_CONFIG_ERR << "dns.servers " << srv.tag << " " << list[a] << ": " << err << "\n";
        return false;
      }
      srv.addrs.push_back(up);
    }
    if (srv.addrs.empty()) {
      PCLI_CONFIG_ERR << "dns.servers " << srv.tag << " address empty\n";
      return false;
    }
    const Json* det = item.Get("detour");
    if (det != 0) {
      if (det->type != Json::kString) {
        PCLI_CONFIG_ERR << "dns.servers " << srv.tag << " detour must be string\n";
        return false;
      }
      srv.detour = det->text;
    }
    for (std::size_t p = 0; p < parsed.size(); ++p) {
      if (parsed[p].tag == srv.tag) {
        parsed.erase(parsed.begin() + static_cast<std::ptrdiff_t>(p));
        break;
      }
    }
    for (std::size_t p = 0; p < R_.dns_servers_.size(); ++p) {
      if (R_.dns_servers_[p].tag == srv.tag) {
        PCLI_CONFIG_ERR << "dns.servers duplicate tag " << srv.tag << "\n";
        return false;
      }
    }
    R_.dns_servers_.push_back(srv);
  }
  R_.dns_servers_.insert(R_.dns_servers_.begin(), parsed.begin(), parsed.end());
  for (std::size_t i = 0; i < R_.dns_servers_.size(); ++i) {
    DnsServer& srv = R_.dns_servers_[i];
    if (srv.addrs.size() > 4) {
      PCLI_CONFIG_ERR << "dns server " << srv.tag << " has more than 4 addresses\n";
      return false;
    }
#if !defined(PCLI_HAS_TLS_CLIENT)
    for (std::size_t a = 0; a < srv.addrs.size(); ++a) {
      if (srv.addrs[a].kind == DnsUpstream::kTls || srv.addrs[a].kind == DnsUpstream::kHttps) {
        PCLI_CONFIG_ERR << "dns " << srv.addrs[a].text << ": tls/https need a TLS build\n";
        return false;
      }
    }
#endif
  }
  const std::string ca = NeedString(dns, "ca_file");
  dns_ca_file_ = ca.empty() ? std::string() : ResolvePath(ca);
  return true;
}

void Table::EnsureDnsDefaults() {
  Route& R_ = Cur();
  const char* const tags[] = {"china", "remote"};
  const char* const defs[] = {"223.5.5.5", "8.8.8.8"};
  for (std::size_t k = 0; k < 2; ++k) {
    if (FindDnsServer(tags[k]) != 0) {
      continue;
    }
    DnsServer srv;
    srv.tag = tags[k];
    DnsUpstream up;
    std::string err;
    ParseDnsUpstream(defs[k], &up, &err);
    srv.addrs.push_back(up);
    R_.dns_servers_.push_back(srv);
  }
  china_dns_ = FindDnsServer("china")->addrs[0].text;
  remote_dns_ = FindDnsServer("remote")->addrs[0].text;
}

int Table::LoadDnsRule(const Json& item, DnsRule* out) {
  DnsRule& dr = *out;
  const Json* logical = item.Get("logical");
  const Json* type_j = item.Get("type");
  if ((logical != 0 && logical->type == Json::kString) ||
      (type_j != 0 && type_j->type == Json::kString && type_j->text == "logical")) {
    // and(查询名条件..., rule_set + match_on:answer_ip) → kAnswerCheck；其他组合占位跳过。
    std::string mode = logical != 0 && logical->type == Json::kString ? logical->text : "";
    if (mode.empty() || mode == "logical") {
      mode = NeedString(item, "mode");
    }
    const Json* subs = item.Get("rules");
    bool ok = mode == "and" && subs != 0 && subs->type == Json::kArray;
    for (std::size_t i = 0; ok && i < subs->arr.size(); ++i) {
      const Json& sub = subs->arr[i];
      if (sub.type != Json::kObject) {
        ok = false;
      } else if (NeedString(sub, "match_on") == "answer_ip") {
        const Json* rs = sub.Get("rule_set");
        ok = rs != 0 && dr.check_sets.empty();
        if (ok) {
          dr.check_sets = ReadStringList(*rs);
          ok = !dr.check_sets.empty();
        }
      } else {
        DnsRule cond;
        ok = LoadDnsRule(sub, &cond) == 1 &&
             (cond.kind == DnsRule::kDomain || cond.kind == DnsRule::kRuleSet);
        if (ok) {
          dr.pre.push_back(cond);
        }
      }
    }
    dr.server = NeedString(item, "server");
    if (!ok || dr.check_sets.empty()) {
      PCLI_CONFIG_ERR << "dns.rule logical ignored (only and + rule_set match_on answer_ip)\n";
      dr.kind = DnsRule::kLogicalSkip;
      dr.pre.clear();
      dr.check_sets.clear();
      return 1;
    }
    dr.kind = DnsRule::kAnswerCheck;
    return 1;
  }
  const Json* qtr = item.Get("query_type_reject");
  if (qtr == 0) {
    qtr = item.Get("query_type");
  }
  const Json* action = item.Get("action");
  if (qtr != 0 && action != 0 && action->type == Json::kString && action->text == "reject") {
    dr.kind = DnsRule::kRejectQt;
    return 1;
  }
  if (qtr != 0 && item.Get("server") == 0 && item.Get("rule_set") == 0) {
    dr.kind = DnsRule::kRejectQt;
    return 1;
  }
  dr.server = NeedString(item, "server");
  const Json* inv = item.Get("invert");
  if (inv != 0 && inv->type == Json::kBool) {
    dr.invert = inv->flag;
  }
  const Json* dom = item.Get("domain");
  if (dom != 0) {
    dr.kind = DnsRule::kDomain;
    dr.domains = ReadStringList(*dom);
    for (std::size_t d = 0; d < dr.domains.size(); ++d) {
      for (std::size_t c = 0; c < dr.domains[d].size(); ++c) {
        if (dr.domains[d][c] >= 'A' && dr.domains[d][c] <= 'Z') {
          dr.domains[d][c] = static_cast<char>(dr.domains[d][c] - 'A' + 'a');
        }
      }
    }
    return 1;
  }
  const Json* rs = item.Get("rule_set");
  if (rs != 0) {
    dr.kind = DnsRule::kRuleSet;
    dr.rule_sets = ReadStringList(*rs);
    if (dr.rule_sets.empty()) {
      PCLI_CONFIG_ERR << "dns.rule rule_set empty\n";
      return -1;
    }
    return 1;
  }
  PCLI_CONFIG_ERR << "dns.rule ignored (unsupported shape)\n";
  return 0;
}

bool Table::LoadFile(const std::string& path, bool quiet) {
  Route& R_ = Cur();
  LoadQuietGuard quiet_guard(quiet);
#if defined(PCLI_GEMINI_MIXED)
  // One open/read followed by strict validation of this exact JSON, not a
  // separate preflight whose result could apply to another file.
  const int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return false;
  struct CloseInput { int fd; ~CloseInput() { ::close(fd); } } close{fd};
  struct stat st = {};
  const std::size_t limit = 4 * 1024 * 1024;
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      static_cast<std::uint64_t>(st.st_size) > limit) return false;
  std::string text;
  text.reserve(static_cast<std::size_t>(st.st_size));
  char buf[8192];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n == 0) break;
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 || static_cast<std::size_t>(n) > limit - text.size()) return false;
    text.append(buf, static_cast<std::size_t>(n));
  }
#elif defined(_WIN32)
  std::string text;
  if (!ReadWindowsConfig(path, &text)) {
    PCLI_CONFIG_ERR << "config open/read failed: " << path << "\n";
    return false;
  }
#else
  std::ifstream in(path.c_str());
  if (!in) {
    PCLI_CONFIG_ERR << "config open failed: " << path << "\n";
    return false;
  }
  std::string text;
  std::string line;
  while (std::getline(in, line)) {
    text.append(line);
    text.push_back('\n');
  }
#endif
  Json root;
  if (!ParseConfig(text, &root, !g_load_quiet)) {
    PCLI_CONFIG_ERR << "config json invalid\n";
    return false;
  }
  R_.ob_sig_.clear();
  R_.sel_sig_.clear();
  {
    std::uint64_t h = 1469598103934665603ull;
    for (std::size_t i = 0; i < root.obj.size(); ++i) {
      if (root.obj[i].first == "outbounds" || root.obj[i].first == "log" ||
          root.obj[i].first == "log_level") {
        continue;
      }
      h = HashJson(root.obj[i].second, HashStr(root.obj[i].first, h));
    }
    R_.rest_sig_ = h;
  }
  R_.outbounds_.clear();
  R_.wgs_.clear();
  R_.urltests_.clear();
  observatory_ = ObservatoryConfig();
  obs_status_.clear();
  burst_rings_.clear();
  obs_ready_ = false;
  R_.rules_.clear();
  R_.dns_rules_.clear();
  std::atomic_store(&rule_sets_, std::make_shared<const RuleSetStore>());
  R_.final_.clear();
  R_.dns_final_.clear();
  R_.unknown_domain_ = kUnknownProxy;
  R_.fake_ip_filter_mode_ = kFakeIpFilterBlacklist;
  R_.fake_ip_filter_.clear();

  R_.config_path_ = path;
  R_.config_dir_ = DirnameOf(path);
  config_dir_ = R_.config_dir_;
  mode_ = kDnsForward;
  dns_listen_port_ = -1;
  dns_ipv6_ = false;
  fake6_ok_ = false;
  server_strategy_ = kPreferIpv4;
  g_server_strategy = kPreferIpv4;
  g_v6_pending.clear();
  v6servers_.clear();
  dns_listen_host_ = "0.0.0.0";
  china_dns_ = "223.5.5.5";
  remote_dns_ = "8.8.8.8";
  R_.dns_servers_.clear();
  dns_ca_file_.clear();
  fake_ip_.Reset();
  R_.outbound_hosts_.clear();
  sniff_ = false;
  sniff_override_ = true;
  inbound_stack_ = "mini_userspace";
  inet6_address_ = "fdfe:dcba:9876::1/126";
  max_conn_ = 512;
  max_udp_ = 512;
  inbound_mtu_ = 0;
  tcp_congestion_ = "cubic";
  multi_queue_ = false;
  udp_timeout_sec_ = 300;
  udp_mapping_ = "endpoint_independent";
  udp_filtering_ = "endpoint_independent";
  udp_nat_max_ = 4096;
  netstack_pool_ = 0;
  netstack_conn_ = 0;
  netstack_busy_rwnd_ = false;
  workers_ = 1;
  debug_listen_.clear();
  mixed_listen_host_ = "127.0.0.1";
  mixed_listen_port_ = -1;
  mixed_max_conn_ = kDefaultMixedMaxConn;
  mixed_select_outbound_ = false;
  mixed_extra_.clear();
  R_.log_level_ = "info";
  const Json* log_node = root.Get("log");
  const Json* log_lvl = root.Get("log_level");
  std::string parsed_level_str;
  if (log_node != 0) {
    if (log_node->type == Json::kObject) {
      const Json* lvl = log_node->Get("level");
      if (lvl != 0) {
        if (lvl->type != Json::kString) {
          PCLI_CONFIG_ERR << "log.level must be string\n";
          return false;
        }
        parsed_level_str = lvl->text;
      }
    } else if (log_node->type == Json::kString) {
      parsed_level_str = log_node->text;
    } else {
      PCLI_CONFIG_ERR << "log must be object or string\n";
      return false;
    }
  } else if (log_lvl != 0) {
    if (log_lvl->type != Json::kString) {
      PCLI_CONFIG_ERR << "log_level must be string\n";
      return false;
    }
    parsed_level_str = log_lvl->text;
  }
  if (!parsed_level_str.empty()) {
    log::Level parsed_lvl;
    if (!log::ParseLevel(parsed_level_str, &parsed_lvl)) {
      PCLI_CONFIG_ERR << "log.level must be debug, info, warn, or error\n";
      return false;
    }
    R_.log_level_ = parsed_level_str;
  }
  const Json* inbound = root.Get("inbound");
#ifdef _WIN32
  if (!ParseWindowsTun(inbound, &windows_tun_)) return false;
#endif
  if (inbound != 0) {
    if (inbound->type != Json::kObject) {
      PCLI_CONFIG_ERR << "inbound must be object\n";
      return false;
    }
    const Json* stack = inbound->Get("stack");
    if (stack != 0) {
      if (stack->type != Json::kString) {
        PCLI_CONFIG_ERR << "inbound.stack must be string\n";
        return false;
      }
      if (stack->text != "mini_userspace" && stack->text != "system" &&
          stack->text != "netstack") {
        PCLI_CONFIG_ERR << "inbound.stack must be mini_userspace, system, or netstack\n";
        return false;
      }
      inbound_stack_ = stack->text;
    }
    const Json* in6 = inbound->Get("inet6_address");
    if (in6 != 0) {
      // IPv6 二期：pcli0 的 v6 地址（同 sing-box tun inet6_address），只在 v6 通路开时配。
      const std::size_t slash = in6->type == Json::kString ? in6->text.find('/') : std::string::npos;
      std::uint8_t tmp[16];
      int pfx = 0;
      if (slash == std::string::npos || !net::ParseV6Literal(in6->text.substr(0, slash), tmp) ||
          !ParseBoundedUint(in6->text.substr(slash + 1), 64, 128, &pfx)) {
        PCLI_CONFIG_ERR << "inbound.inet6_address must be IPv6 CIDR /64../128\n";
        return false;
      }
      inet6_address_ = in6->text;
    }
    const Json* max_conn = inbound->Get("max_conn");
    if (max_conn != 0) {
      if (max_conn->type != Json::kNumber && max_conn->type != Json::kString) {
        PCLI_CONFIG_ERR << "inbound.max_conn must be number\n";
        return false;
      }
      unsigned v = 0;
      const std::string& pt = max_conn->text;
      if (pt.empty()) {
        PCLI_CONFIG_ERR << "inbound.max_conn must be number\n";
        return false;
      }
      for (std::size_t i = 0; i < pt.size(); ++i) {
        if (pt[i] < '0' || pt[i] > '9') {
          PCLI_CONFIG_ERR << "inbound.max_conn must be number\n";
          return false;
        }
        v = v * 10u + static_cast<unsigned>(pt[i] - '0');
        if (v > 65535u) {
          PCLI_CONFIG_ERR << "inbound.max_conn too large\n";
          return false;
        }
      }
      if (v == 0) {
        PCLI_CONFIG_ERR << "inbound.max_conn must be > 0\n";
        return false;
      }
      max_conn_ = static_cast<int>(v);
    }
    const Json* max_udp = inbound->Get("max_udp");
    if (max_udp != 0) {
      if (max_udp->type != Json::kNumber && max_udp->type != Json::kString) {
        PCLI_CONFIG_ERR << "inbound.max_udp must be number\n";
        return false;
      }
      unsigned v = 0;
      const std::string& pt = max_udp->text;
      if (pt.empty()) {
        PCLI_CONFIG_ERR << "inbound.max_udp must be number\n";
        return false;
      }
      for (std::size_t i = 0; i < pt.size(); ++i) {
        if (pt[i] < '0' || pt[i] > '9') {
          PCLI_CONFIG_ERR << "inbound.max_udp must be number\n";
          return false;
        }
        v = v * 10u + static_cast<unsigned>(pt[i] - '0');
        if (v > 65535u) {
          PCLI_CONFIG_ERR << "inbound.max_udp too large\n";
          return false;
        }
      }
      if (v == 0) {
        PCLI_CONFIG_ERR << "inbound.max_udp must be > 0\n";
        return false;
      }
      max_udp_ = static_cast<int>(v);
    }
    const Json* mtu = inbound->Get("mtu");
    if (mtu != 0) {
      if ((mtu->type != Json::kNumber && mtu->type != Json::kString) ||
          !ParseBoundedUint(mtu->text, 0, 65535u, &inbound_mtu_) ||
          (inbound_mtu_ != 0 && inbound_mtu_ < 576)) {
        PCLI_CONFIG_ERR << "inbound.mtu must be 0 or 576..65535\n";
        return false;
      }
    }
    const Json* cong = inbound->Get("tcp_congestion");
    if (cong != 0) {
      if (cong->type != Json::kString ||
          !ParseOneOf(cong->text, "cubic", "reno", "bbr")) {
        PCLI_CONFIG_ERR << "inbound.tcp_congestion must be cubic, reno, or bbr\n";
        return false;
      }
      tcp_congestion_ = cong->text;
    }
    if (!TakeBool(*inbound, "multi_queue", &multi_queue_)) {
      return false;
    }
    const Json* udp_to = inbound->Get("udp_timeout");
    if (udp_to != 0) {
      if ((udp_to->type != Json::kString && udp_to->type != Json::kNumber) ||
          !ParseDurationSec(udp_to->text, &udp_timeout_sec_)) {
        PCLI_CONFIG_ERR << "inbound.udp_timeout must be seconds or a 5m/300s duration\n";
        return false;
      }
    }
    const Json* udp_map = inbound->Get("udp_mapping");
    if (udp_map != 0) {
      if (udp_map->type != Json::kString ||
          !ParseOneOf(udp_map->text, "endpoint_independent", "address_dependent",
                      "address_and_port_dependent")) {
        PCLI_CONFIG_ERR << "inbound.udp_mapping is invalid\n";
        return false;
      }
      udp_mapping_ = udp_map->text;
    }
    const Json* udp_filt = inbound->Get("udp_filtering");
    if (udp_filt != 0) {
      if (udp_filt->type != Json::kString ||
          !ParseOneOf(udp_filt->text, "endpoint_independent", "address_dependent",
                      "address_and_port_dependent")) {
        PCLI_CONFIG_ERR << "inbound.udp_filtering is invalid\n";
        return false;
      }
      udp_filtering_ = udp_filt->text;
    }
    const Json* nat_max = inbound->Get("udp_nat_max");
    if (nat_max != 0) {
      if ((nat_max->type != Json::kNumber && nat_max->type != Json::kString) ||
          !ParseBoundedUint(nat_max->text, 1, 65535u, &udp_nat_max_)) {
        PCLI_CONFIG_ERR << "inbound.udp_nat_max must be 1..65535\n";
        return false;
      }
    }
    if (nat_max == 0 && max_udp_ > static_cast<int>(udp_nat_max_)) {
      udp_nat_max_ = static_cast<std::uint32_t>(max_udp_);
    }
    if (!ReadByteField(*inbound, "netstack_pool", &netstack_pool_) ||
        !ReadByteField(*inbound, "netstack_conn", &netstack_conn_)) {
      return false;
    }
    const Json* busy = inbound->Get("netstack_busy_rwnd");
    if (busy != 0) {
      if (busy->type != Json::kBool) {
        PCLI_CONFIG_ERR << "inbound.netstack_busy_rwnd must be bool\n";
        return false;
      }
      netstack_busy_rwnd_ = busy->flag;
    }
    const Json* workers = inbound->Get("workers");
    if (workers != 0) {
      if ((workers->type != Json::kNumber && workers->type != Json::kString) ||
          !ParseBoundedUint(workers->text, 1u, 16u, &workers_)) {
        PCLI_CONFIG_ERR << "inbound.workers must be 1..16\n";
        return false;
      }
      // 线线程比核多只会互相抢核：超过 2 时按在线 CPU 数收（双核/单核仍允许 2，行为同旧版）。
#ifdef _WIN32
      long ncpu_l = static_cast<long>(std::thread::hardware_concurrency());
#else
      long ncpu_l = ::sysconf(_SC_NPROCESSORS_ONLN);
#endif
      // 测试用：PCLI_TEST_NCPU 假装在线 CPU 数，cli_test 在多核宿主上也能测到收核。
      const char* fake_ncpu = std::getenv("PCLI_TEST_NCPU");
      if (fake_ncpu != 0 && *fake_ncpu != 0) {
        ncpu_l = std::atol(fake_ncpu);
      }
      const int ncpu = ncpu_l > 0 ? static_cast<int>(ncpu_l) : 1;
      if (workers_ > 2 && workers_ > ncpu) {
        const int want = workers_;
        workers_ = ncpu > 2 ? ncpu : 2;
        PCLI_CONFIG_ERR << "inbound.workers=" << want << " clamped to " << workers_
                  << " (online cpus=" << ncpu << ")\n";
      }
    }
    const Json* dbg = inbound->Get("debug_listen");
    if (dbg != 0) {
      if (dbg->type != Json::kString && dbg->type != Json::kNumber) {
        PCLI_CONFIG_ERR << "inbound.debug_listen must be string\n";
        return false;
      }
#if defined(PCLI_GEMINI_MIXED)
      return false;
#elif defined(_WIN32)
      if (!dbg->text.empty()) {
        PCLI_CONFIG_ERR << "inbound.debug_listen is not built for Windows W2\n";
        return false;
      }
#else
      if (!stack::ParseDebugListen(dbg->text, &debug_listen_)) {
        return false;
      }
#endif
    }
    const Json* mixed = inbound->Get("mixed_listen");
    const Json* mixed_p = inbound->Get("mixed_listen_port");
    if (mixed != 0 && mixed_p != 0) {
      PCLI_CONFIG_ERR << "inbound.mixed_listen and inbound.mixed_listen_port conflict\n";
      return false;
    }
    if (mixed != 0) {
      const std::size_t colon = mixed->text.rfind(':');
      in_addr ma;
      if (mixed->type != Json::kString || colon == std::string::npos ||
          inet_pton(AF_INET, mixed->text.substr(0, colon).c_str(), &ma) != 1 ||
          !ParseBoundedUint(mixed->text.substr(colon + 1), 1, 65535u,
                            &mixed_listen_port_)) {
        PCLI_CONFIG_ERR << "inbound.mixed_listen must be IPv4:PORT\n";
        return false;
      }
      mixed_listen_host_ = mixed->text.substr(0, colon);
    } else if (mixed_p != 0) {
      if ((mixed_p->type != Json::kString && mixed_p->type != Json::kNumber) ||
          !ParseBoundedUint(mixed_p->text, 1, 65535u, &mixed_listen_port_)) {
        PCLI_CONFIG_ERR << "inbound.mixed_listen_port must be 1..65535\n";
        return false;
      }
    }
    if (!ParseMixedMaxConn(*inbound, "mixed_max_conn", "inbound.mixed_max_conn",
                           &mixed_max_conn_)) {
      return false;
    }
    if (!TakeBool(*inbound, "mixed_select_outbound", &mixed_select_outbound_)) {
      return false;
    }
    if (!ParseMixedExtra(*inbound, mixed_listen_host_, &mixed_extra_)) {
      return false;
    }
    stack::netstack::PoolBudget budget;
    if (!stack::netstack::FitBudget(netstack_pool_, netstack_conn_, &budget)) {
      PCLI_CONFIG_ERR << stack::netstack::BudgetRangeText() << "\n";
      return false;
    }
    // type / name / address：纪录片字段，供 WebUI；此处不强制校验。
  }
  const Json* dns = root.Get("dns");
  if (dns != 0 && dns->type == Json::kObject) {
    const Json* mode = dns->Get("mode");
    if (mode != 0 && mode->type == Json::kString) {
      if (mode->text == "system") {
        mode_ = kDnsSystem;
      } else if (mode->text != "forward") {
        PCLI_CONFIG_ERR << "dns.mode must be forward or system\n";
        return false;
      }
    }
    bool fake = false;
    if (!TakeBool(*dns, "fake_ip", &fake)) {
      return false;
    }
    if (!TakeBool(*dns, "ipv6", &dns_ipv6_)) {
      return false;
    }
    {
      const Json* ud = dns->Get("unknown_domain");
      if (ud != 0) {
        if (ud->type != Json::kString || !ParseUnknownDomain(ud->text, &R_.unknown_domain_)) {
          PCLI_CONFIG_ERR << "dns.unknown_domain must be proxy, resolve_china, resolve_remote, "
                       "resolve_both_prefer_china or resolve_both_prefer_remote\n";
          return false;
        }
      }
    }
    {
      const Json* fm = dns->Get("fake_ip_filter_mode");
      if (fm != 0) {
        if (fm->type != Json::kString ||
            !ParseFakeIpFilterMode(fm->text, &R_.fake_ip_filter_mode_)) {
          PCLI_CONFIG_ERR << "dns.fake_ip_filter_mode must be blacklist or whitelist\n";
          return false;
        }
      }
      const Json* ff = dns->Get("fake_ip_filter");
      if (ff != 0) {
        if (ff->type != Json::kArray) {
          PCLI_CONFIG_ERR << "dns.fake_ip_filter must be array of strings\n";
          return false;
        }
        for (std::size_t i = 0; i < ff->arr.size(); ++i) {
          const Json& item = ff->arr[i];
          if (item.type != Json::kString) {
            PCLI_CONFIG_ERR << "dns.fake_ip_filter entry must be string\n";
            return false;
          }
          FakeIpFilterEntry ent;
          if (!ParseFakeIpFilterItem(item.text, &ent)) {
            PCLI_CONFIG_ERR << "dns.fake_ip_filter bad entry: " << item.text << "\n";
            return false;
          }
          R_.fake_ip_filter_.push_back(ent);
        }
      }
    }

    {
      // IPv6 三期：节点服务端（域名 / v6 字面量）怎么解析，同 sing-box domain_strategy。
      const Json* ss = dns->Get("server_strategy");
      if (ss != 0 && (ss->type != Json::kString || !ParseServerStrategy(ss->text, &server_strategy_))) {
        PCLI_CONFIG_ERR << "dns.server_strategy must be prefer_ipv4, prefer_ipv6, ipv4_only or ipv6_only\n";
        return false;
      }
      g_server_strategy = server_strategy_;
    }
    {
      // IPv6 二期：v6 Fake-IP 段（同 sing-box inet6_range），前 96 位有效。
      std::string r6 = "fc00::/18";
      const Json* rng6 = dns->Get("fake_ip_range6");
      if (rng6 != 0) {
        if (rng6->type != Json::kString || rng6->text.empty()) {
          PCLI_CONFIG_ERR << "dns.fake_ip_range6 must be IPv6 CIDR\n";
          return false;
        }
        r6 = rng6->text;
      }
      const std::size_t slash = r6.find('/');
      int pfx = 0;
      std::uint8_t net6[16];
      if (slash == std::string::npos || !ParseBoundedUint(r6.substr(slash + 1), 8, 96, &pfx) ||
          !net::ParseV6Literal(r6.substr(0, slash), net6)) {
        PCLI_CONFIG_ERR << "dns.fake_ip_range6 invalid (IPv6 /8../96)\n";
        return false;
      }
      std::memcpy(fake6_net_, net6, 12);
      std::memset(fake6_net_ + 12, 0, 4);
      fake6_text_ = r6;
      fake6_ok_ = true;
    }
    if (fake) {
      std::string range = "198.18.0.0/15";
      const Json* rng = dns->Get("fake_ip_range");
      if (rng != 0) {
        if (rng->type != Json::kString || rng->text.empty()) {
          PCLI_CONFIG_ERR << "dns.fake_ip_range must be IPv4 CIDR\n";
          return false;
        }
        range = rng->text;
      }
      int ttl = 60;
      const Json* ttl_n = dns->Get("fake_ip_ttl");
      if (ttl_n != 0) {
        if ((ttl_n->type != Json::kString && ttl_n->type != Json::kNumber) ||
            !ParseBoundedUint(ttl_n->text, 1, 86400u, &ttl)) {
          PCLI_CONFIG_ERR << "dns.fake_ip_ttl must be 1..86400\n";
          return false;
        }
      }
      if (!fake_ip_.Configure(range, static_cast<unsigned>(ttl))) {
        PCLI_CONFIG_ERR << "dns.fake_ip_range invalid (IPv4 /8../24)\n";
        return false;
      }
    }
    if (!LoadDnsServers(*dns)) {
      return false;
    }
    bool have_listen = false;
    const Json* listen = dns->Get("listen");
    if (listen != 0) {
      if (listen->type != Json::kString) {
        PCLI_CONFIG_ERR << "dns.listen must be IP:PORT\n";
        return false;
      }
      const std::string& ls = listen->text;
      const std::size_t colon = ls.rfind(':');
      if (colon == std::string::npos || colon == 0 || colon + 1 >= ls.size()) {
        PCLI_CONFIG_ERR << "dns.listen must be IP:PORT\n";
        return false;
      }
      const std::string host = ls.substr(0, colon);
      const std::string port_text = ls.substr(colon + 1);
      in_addr ha;
      if (inet_pton(AF_INET, host.c_str(), &ha) != 1) {
        PCLI_CONFIG_ERR << "dns.listen host must be dotted IPv4\n";
        return false;
      }
      unsigned port = 0;
      for (std::size_t i = 0; i < port_text.size(); ++i) {
        if (port_text[i] < '0' || port_text[i] > '9') {
          PCLI_CONFIG_ERR << "dns.listen port invalid\n";
          return false;
        }
        port = port * 10u + static_cast<unsigned>(port_text[i] - '0');
        if (port > 65535u) {
          PCLI_CONFIG_ERR << "dns.listen port invalid\n";
          return false;
        }
      }
      if (port == 0 || port_text.empty()) {
        PCLI_CONFIG_ERR << "dns.listen port invalid\n";
        return false;
      }
      dns_listen_host_ = host;
      dns_listen_port_ = static_cast<int>(port);
      have_listen = true;
    }
    const Json* listen_port = dns->Get("listen_port");
    if (listen_port != 0) {
      if (have_listen) {
        PCLI_CONFIG_ERR << "dns.listen and dns.listen_port conflict\n";
        return false;
      }
      if (listen_port->type != Json::kNumber && listen_port->type != Json::kString) {
        PCLI_CONFIG_ERR << "dns.listen_port must be number\n";
        return false;
      }
      unsigned port = 0;
      const std::string& pt = listen_port->text;
      if (pt.empty()) {
        PCLI_CONFIG_ERR << "dns.listen_port must be number\n";
        return false;
      }
      for (std::size_t i = 0; i < pt.size(); ++i) {
        if (pt[i] < '0' || pt[i] > '9') {
          PCLI_CONFIG_ERR << "dns.listen_port must be number\n";
          return false;
        }
        port = port * 10u + static_cast<unsigned>(pt[i] - '0');
        if (port > 65535u) {
          PCLI_CONFIG_ERR << "dns.listen_port must be number\n";
          return false;
        }
      }
      if (port == 0) {
        PCLI_CONFIG_ERR << "dns.listen_port must be number\n";
        return false;
      }
      dns_listen_host_ = "0.0.0.0";
      dns_listen_port_ = static_cast<int>(port);
    }
    const Json* dns_final = dns->Get("final");
    if (dns_final != 0) {
      if (dns_final->type != Json::kString) {
        PCLI_CONFIG_ERR << "dns.final must be string\n";
        return false;
      }
      R_.dns_final_ = dns_final->text;
    }
    const Json* dns_rules = dns->Get("rules");
    if (dns_rules != 0) {
      if (dns_rules->type != Json::kArray) {
        PCLI_CONFIG_ERR << "dns.rules not array\n";
        return false;
      }
      for (std::size_t i = 0; i < dns_rules->arr.size(); ++i) {
        const Json& item = dns_rules->arr[i];
        if (item.type != Json::kObject) {
          PCLI_CONFIG_ERR << "dns.rule not object\n";
          return false;
        }
        DnsRule dr;
        const int got = LoadDnsRule(item, &dr);
        if (got < 0) {
          return false;
        }
        if (got == 0) {
          continue;
        }
        if (!dr.server.empty() && FindDnsServer(dr.server) == 0 && dr.server != "china" &&
            dr.server != "remote" && dr.server != "china-dns" &&
            dr.server != "node-dns" && dr.server != "system-dns" && dr.server != "default-dns" &&
            dr.server != "main" && dr.server != "main-dns") {
          PCLI_CONFIG_ERR << "dns.rule server " << dr.server << " not in dns.servers, using remote\n";
        }
        R_.dns_rules_.push_back(dr);
      }
    }
  }
  EnsureDnsDefaults();
  const Json* outs = root.Get("outbounds");
  if (outs == 0 || outs->type != Json::kArray || outs->arr.empty()) {
    PCLI_CONFIG_ERR << "outbounds missing\n";
    return false;
  }
  for (std::size_t i = 0; i < outs->arr.size(); ++i) {
    OutboundDraft draft;
    if (!ParseDraft(outs->arr[i], &draft)) {
      return false;
    }
    R_.ob_sig_.push_back(std::make_pair(draft.name, HashJson(outs->arr[i], 1469598103934665603ull)));
    {
      const Json* ty = outs->arr[i].Get("type");
      if (ty != 0 && ty->type == Json::kString && ty->text == "selector" &&
          outs->arr[i].type == Json::kObject) {
        Json rest = outs->arr[i];
        for (std::size_t k = 0; k < rest.obj.size();) {
          if (rest.obj[k].first == "outbounds") {
            rest.obj.erase(rest.obj.begin() + static_cast<std::ptrdiff_t>(k));
            continue;
          }
          ++k;
        }
        R_.sel_sig_.push_back(std::make_pair(draft.name, HashJson(rest, 1469598103934665603ull)));
      }
    }
    bool ok = CommitOutbound(draft);
    if (ok && !draft.detour.empty()) {
      ok = false;
      for (std::size_t k = R_.outbounds_.size(); k > 0; --k) {
        if (R_.outbounds_[k - 1].name == draft.name) {
          R_.outbounds_[k - 1].detour = draft.detour;
          ok = true;
          break;
        }
      }
      if (!ok) {
        PCLI_CONFIG_ERR << "outbound " << draft.name << ": detour not allowed on type " << draft.type
                  << "\n";
      }
    }
    Wipe(&draft.password);
    Wipe(&draft.obfs_password);
    Wipe(&draft.mpq_token);
    Wipe(&draft.mpq_obfs_password);
    Wipe(&draft.private_key);
    Wipe(&draft.pre_shared_key);
#if defined(PCLI_HAS_TCPMESH)
    Wipe(&draft.tcpmesh_auth);
    Wipe(&draft.tcpmesh_cfg.auth);
#endif
    if (!ok) {
      return false;
    }
  }
  if (!LoadObservatory(root)) {
    return false;
  }
  if (!ExpandBalancerMembers()) {
    return false;
  }
  if (!ValidateUrltests()) {
    return false;
  }
  if (!ValidateDetours()) {
    return false;
  }
  if (!ValidateDnsDetours()) {
    return false;
  }
  const Json* route = root.Get("route");
  if (route != 0 && route->type == Json::kObject) {
    R_.final_ = NeedString(*route, "final");
  }
  if (R_.final_.empty()) {
    R_.final_ = R_.outbounds_[0].name;
  }
  // sniff：优先 route 下，其次顶层。支持 bool 或 {enabled, override_destination}。
  {
    const Json* sniff_node = 0;
    if (route != 0 && route->type == Json::kObject) {
      sniff_node = route->Get("sniff");
    }
    if (sniff_node == 0) {
      sniff_node = root.Get("sniff");
    }
    bool sniff_set = false;
    bool override_set = false;
    if (sniff_node != 0) {
      if (sniff_node->type == Json::kBool) {
        sniff_ = sniff_node->flag;
        sniff_set = true;
      } else if (sniff_node->type == Json::kObject) {
        const Json* en = sniff_node->Get("enabled");
        if (en != 0) {
          if (en->type != Json::kBool) {
            PCLI_CONFIG_ERR << "sniff.enabled must be bool\n";
            return false;
          }
          sniff_ = en->flag;
          sniff_set = true;
        } else {
          sniff_ = true;
          sniff_set = true;
        }
        const Json* od = sniff_node->Get("override_destination");
        if (od != 0) {
          if (od->type != Json::kBool) {
            PCLI_CONFIG_ERR << "sniff.override_destination must be bool\n";
            return false;
          }
          sniff_override_ = od->flag;
          override_set = true;
        }
      } else {
        PCLI_CONFIG_ERR << "sniff must be bool or object\n";
        return false;
      }
    }
    const Json* ov = 0;
    if (route != 0 && route->type == Json::kObject) {
      ov = route->Get("sniff_override_destination");
    }
    if (ov == 0) {
      ov = root.Get("sniff_override_destination");
    }
    if (ov != 0) {
      if (ov->type != Json::kBool) {
        PCLI_CONFIG_ERR << "sniff_override_destination must be bool\n";
        return false;
      }
      sniff_override_ = ov->flag;
      override_set = true;
    }
    if (sniff_set && !override_set) {
      sniff_override_ = sniff_;
    }
    (void)sniff_set;
  }
  if (!ReadBlockQuic(route, root, &block_quic_)) {
    return false;
  }
  if (FindOutbound(R_.final_) == 0) {
    PCLI_CONFIG_ERR << "route.final unknown: " << R_.final_ << "\n";
    return false;
  }
  for (std::size_t i = 0; i < mixed_extra_.size(); ++i) {
    if (!mixed_extra_[i].outbound.empty() && FindOutbound(mixed_extra_[i].outbound) == 0) {
      PCLI_CONFIG_ERR << "inbound.mixed_extra outbound unknown: " << mixed_extra_[i].outbound << "\n";
      return false;
    }
  }
  if (!ParseExperimental(root, &api_)) {
    return false;
  }
  api_.work_dir = R_.config_dir_;
  // 相对的 external_ui 按配置文件所在目录解析（同 rule_set 的 path、sing-box 的工作目录）。
  if (!api_.external_ui.empty() && !AbsolutePath(api_.external_ui) && !R_.config_dir_.empty()) {
    std::string rel = api_.external_ui;
    if (rel.compare(0, 2, "./") == 0) {
      rel = rel.substr(2);
    }
    api_.external_ui = R_.config_dir_ + "/" + rel;
  }
  for (std::size_t i = 0; i < R_.outbounds_.size(); ++i) {
    if (R_.outbounds_[i].name == R_.final_) {
      R_.global_ = i;
      break;
    }
  }
  clash_mode_.store(api_.default_mode == "global"
                        ? kModeGlobal
                        : (api_.default_mode == "direct" ? kModeDirect : kModeRule),
                    std::memory_order_relaxed);
  SetRuleSetKeepV6(dns_ipv6_);
  std::shared_ptr<RuleSetStore> sets = std::make_shared<RuleSetStore>();
  if (!ParseRuleSets(root, R_.config_dir_, sets.get(), reuse_sets_.get())) {
    return false;
  }
  std::atomic_store(&rule_sets_, std::const_pointer_cast<const RuleSetStore>(sets));
  // Bind dns.rules rule_set tags (warn if missing).
  for (std::size_t i = 0; i < R_.dns_rules_.size(); ++i) {
    if (R_.dns_rules_[i].kind != DnsRule::kRuleSet) {
      continue;
    }
    for (std::size_t t = 0; t < R_.dns_rules_[i].rule_sets.size(); ++t) {
      if (sets->Find(R_.dns_rules_[i].rule_sets[t]) == 0) {
        PCLI_CONFIG_ERR << "dns.rules references missing rule_set: "
                  << R_.dns_rules_[i].rule_sets[t] << "\n";
      }
    }
  }
  for (std::size_t i = 0; i < R_.fake_ip_filter_.size(); ++i) {
    if (R_.fake_ip_filter_[i].kind != FakeIpFilterEntry::kRuleSet) {
      continue;
    }
    if (sets->Find(R_.fake_ip_filter_[i].value) == 0) {
      PCLI_CONFIG_ERR << "dns.fake_ip_filter references missing rule_set: "
                << R_.fake_ip_filter_[i].value << "\n";
      return false;
    }
  }

  const Json* rules = root.Get("rules");
  if (rules != 0) {
    if (rules->type != Json::kArray) {
      PCLI_CONFIG_ERR << "rules not array\n";
      return false;
    }
    for (std::size_t i = 0; i < rules->arr.size(); ++i) {
      const Json& item = rules->arr[i];
      if (item.type != Json::kObject) {
        PCLI_CONFIG_ERR << "rule not object\n";
        return false;
      }
      RuleCond cond;
      if (!ParseRuleCond(item, &cond)) {
        return false;
      }
      const Json* rs = item.Get("rule_set");
      if (rs != 0) {
        if (!PushRuleSetRule(ReadStringList(*rs), NeedString(item, "outbound"), cond)) {
          return false;
        }
        continue;
      }
      std::string type = NeedString(item, "type");
      if (type.empty() && !cond.Empty()) {
        // 只有条件、没有目的匹配器：同 sing-box 只写 port / network 的规则。
        type = "MATCH";
      }
      if (!PushRule(type, NeedString(item, "value"), NeedString(item, "outbound"), cond)) {
        return false;
      }
    }
  }
  PrependWgRules();
  v6servers_.swap(g_v6_pending);
  g_v6_pending.clear();
  ComputeSpecialSig();
  loaded_ = true;
  if (!quiet) {
    log::Level level;
    if (log::ParseLevel(R_.log_level_, &level)) log::SetConfigLevel(level);
  }
  std::ostringstream banner;
  banner << "pcli " << kVersionString
         << " config rules=" << R_.rules_.size() << " rule_sets=" << RuleSetCount()
         << " dns_rules=" << R_.dns_rules_.size() << " final=" << R_.final_ << " dns="
         << (mode_ == kDnsSystem ? "system" : (fake_ip_.Enabled() ? "fakeip" : "forward"))
         << " stack=" << inbound_stack_ << " max_conn=" << max_conn_
         << " max_udp=" << max_udp_ << " workers=" << workers_;
  if (R_.unknown_domain_ != kUnknownProxy) {
    banner << " unknown_domain=" << UnknownDomainName(R_.unknown_domain_);
  }
  if (!R_.fake_ip_filter_.empty() ||
      R_.fake_ip_filter_mode_ != kFakeIpFilterBlacklist) {
    banner << " fake_ip_filter=" << R_.fake_ip_filter_.size()
           << " mode=" << FakeIpFilterModeName(R_.fake_ip_filter_mode_);
  }

  if (!debug_listen_.empty()) {
    banner << " debug_listen=" << debug_listen_;
  }
  if (mixed_listen_port_ > 0) {
    banner << " mixed_listen=" << mixed_listen_host_ << ":" << mixed_listen_port_;
    if (mixed_select_outbound_) {
      banner << " mixed_select_outbound=on";
    }
  }
  if (!mixed_extra_.empty()) {
    banner << " mixed_extra=" << mixed_extra_.size();
  }
  if (!api_.clash_listen.empty()) {
    banner << " clash_api=" << api_.clash_listen << " mode=" << api_.default_mode;
  }
  if (!api_.v2ray_listen.empty()) {
    banner << " v2ray_api=" << api_.v2ray_listen;
  }
  if (server_strategy_ != kPreferIpv4 || !v6servers_.empty()) {
    banner << " server_strategy=" << ServerStrategyName(server_strategy_)
           << " v6_servers=" << v6servers_.size();
  }
  if (inbound_stack_ == "netstack") {
    stack::netstack::PoolBudget budget;
    stack::netstack::FitBudget(netstack_pool_, netstack_conn_, &budget);
    banner << " cong=" << tcp_congestion_ << " mtu=" << inbound_mtu_
           << " multi_queue=" << (multi_queue_ ? "on" : "off")
           << " udp_timeout=" << udp_timeout_sec_ << "s"
           << " udp_mapping=" << udp_mapping_ << " udp_filtering=" << udp_filtering_
           << " udp_nat_max=" << udp_nat_max_ << " pool=";
    WriteSize(banner, budget.pool_bytes);
    banner << " conn=";
    WriteSize(banner, budget.conn_bytes);
    banner << " busy_rwnd=" << (netstack_busy_rwnd_ ? "on" : "off");
  }
  if (HasObservatory()) {
    banner << " observatory=" << observatory_.interval_sec << "s";
  }
  if (dns_listen_port_ > 0) {
    banner << " listen=" << dns_listen_host_ << ":" << dns_listen_port_;
  }
  if (block_quic_) {
    banner << " block_quic=on";
  }
  if (sniff_) {
    banner << " sniff=on"
           << (sniff_override_ ? " override=on" : " override=off");
  } else {
    banner << " sniff=off";
  }
  if (!g_load_quiet) {
    PCLI_LOG_INFO << banner.str();
  }
  return true;
}

#ifndef _WIN32
bool Table::ReloadRuleSets(const std::string& path) {
  Route& R_ = Cur();
  const std::string target = path.empty() ? R_.config_path_ : path;
  if (target.empty()) {
    PCLI_CONFIG_ERR << "ReloadRuleSets failed: no config path\n";
    return false;
  }
  std::ifstream in(target.c_str());
  if (!in) {
    PCLI_CONFIG_ERR << "ReloadRuleSets failed to open config: " << target << "\n";
    return false;
  }
  std::string text;
  std::string line;
  while (std::getline(in, line)) {
    text.append(line);
    text.push_back('\n');
  }
  Json root;
  if (!ParseConfig(text, &root, false)) {
    PCLI_CONFIG_ERR << "ReloadRuleSets config json invalid\n";
    return false;
  }
  const std::string target_dir = DirnameOf(target);
  std::shared_ptr<const RuleSetStore> prev = std::atomic_load(&rule_sets_);
  SetRuleSetKeepV6(dns_ipv6_);
  std::shared_ptr<RuleSetStore> sets = std::make_shared<RuleSetStore>();
  if (!ParseRuleSets(root, target_dir, sets.get(), prev.get())) {
    PCLI_CONFIG_ERR << "ReloadRuleSets ParseRuleSets failed (keep previous)\n";
    return false;
  }
  for (std::size_t i = 0; i < R_.dns_rules_.size(); ++i) {
    if (R_.dns_rules_[i].kind != DnsRule::kRuleSet) {
      continue;
    }
    for (std::size_t t = 0; t < R_.dns_rules_[i].rule_sets.size(); ++t) {
      if (sets->Find(R_.dns_rules_[i].rule_sets[t]) == 0) {
        PCLI_CONFIG_ERR << "dns.rules references missing rule_set: "
                  << R_.dns_rules_[i].rule_sets[t] << " (keep previous)\n";
        return false;
      }
    }
  }
  for (std::size_t i = 0; i < R_.fake_ip_filter_.size(); ++i) {
    if (R_.fake_ip_filter_[i].kind != FakeIpFilterEntry::kRuleSet) {
      continue;
    }
    if (sets->Find(R_.fake_ip_filter_[i].value) == 0) {
      PCLI_CONFIG_ERR << "dns.fake_ip_filter references missing rule_set: "
                << R_.fake_ip_filter_[i].value << " (keep previous)\n";
      return false;
    }
  }

  for (std::size_t i = 0; i < R_.rules_.size(); ++i) {
    if (R_.rules_[i].kind != kRuleSet) {
      continue;
    }
    for (std::size_t t = 0; t < R_.rules_[i].rule_sets.size(); ++t) {
      if (sets->Find(R_.rules_[i].rule_sets[t]) == 0) {
        PCLI_CONFIG_ERR << "rules references missing rule_set: "
                  << R_.rules_[i].rule_sets[t] << " (keep previous)\n";
        return false;
      }
    }
  }
  generation_.fetch_add(1, std::memory_order_seq_cst);
  std::atomic_store(&rule_sets_, std::const_pointer_cast<const RuleSetStore>(sets));
  if (target != R_.config_path_ || target_dir != R_.config_dir_) {
    std::lock_guard<std::mutex> lk(snap_mu_);
    std::shared_ptr<Route> next_snap = std::make_shared<Route>(*own_);
    next_snap->config_path_ = target;
    next_snap->config_dir_ = target_dir;
    RetireCurrentSnapshot();
    own_ = next_snap;
    cur_.store(own_.get(), std::memory_order_release);
  }
  PCLI_LOG_INFO << "rule_sets reloaded (" << sets->Size()
                << " sets, rules/dns/outbounds unchanged)";
  return true;
}

#endif
bool ParseBoundedUint(const std::string& text, unsigned lo, unsigned hi, int* out) {
  if (out == 0 || text.empty() || text.size() > 10) {
    return false;
  }
  unsigned value = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    value = value * 10u + static_cast<unsigned>(text[i] - '0');
    if (value > hi) {
      return false;
    }
  }
  if (value < lo) {
    return false;
  }
  *out = static_cast<int>(value);
  return true;
}

}  // namespace route
}  // namespace pcli
