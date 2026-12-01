#include "pcli/sub/import.hpp"

#include "pcli/json.hpp"
#include "pcli/net/hy2m.hpp"

#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace pcli {
namespace sub {
namespace {

struct Node {
  std::string name;
  std::string kind;
  std::string server;
  std::string password;
  /// socks5 用户名；空表示无认证。其它协议不用。
  std::string username;
  std::string sni;
  /// vless REALITY：pbk（base64url 公钥）与 sid（十六进制 short id）原文。pbk 空表示普通 TLS。
  std::string reality_pbk;
  std::string reality_sid;
  /// vless REALITY 链接的 fp 原文。认不认由加载时的 tlsfp::Normalize 决定（不认的告警后回落为不带指纹）。
  std::string reality_fp;
  /// vless flow：空或 xtls-rprx-vision。
  std::string flow;
  /// 传输：空为 tcp，或 xhttp。
  std::string network;
  /// xhttp 的 path / host / mode，extra 是链接里的 Xray xhttpSettings JSON 原文。
  std::string path;
  std::string host;
  std::string mode;
  std::string extra;
  /// TLS ALPN 原文（逗号分隔），xhttp 写 h3 走 HTTP/3。
  std::string alpn;
  /// hysteria2mesh：up/down 原文（逗号分隔 `IP:PORT`）。
  std::string mesh_up;
  std::string mesh_down;
  std::string obfs_type;
  std::string obfs_password;
  std::string cc;
  std::string up_mbps;
  int paths;
  int paths_up;
  int paths_down;
  int flow_paths;
  std::string transport_mode;
  int relay_ports;
  int hop_s;
  int port;
  bool tls;
  bool insecure;
  Node()
      : paths(0),
        paths_up(0),
        paths_down(0),
        flow_paths(0),
        transport_mode("flow-path"),
        relay_ports(1),
        hop_s(0),
        port(0),
        tls(true),
        insecure(false) {}
};

int HexVal(char ch) {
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

bool PctDecode(const std::string& in, std::string* out) {
  out->clear();
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] != '%') {
      out->push_back(in[i]);
      continue;
    }
    if (i + 2 >= in.size()) {
      return false;
    }
    const int hi = HexVal(in[i + 1]);
    const int lo = HexVal(in[i + 2]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out->push_back(static_cast<char>((hi << 4) | lo));
    i += 2;
  }
  return true;
}

int B64Val(char ch) {
  if (ch >= 'A' && ch <= 'Z') {
    return ch - 'A';
  }
  if (ch >= 'a' && ch <= 'z') {
    return ch - 'a' + 26;
  }
  if (ch >= '0' && ch <= '9') {
    return ch - '0' + 52;
  }
  if (ch == '+' || ch == '-') {
    return 62;
  }
  if (ch == '/' || ch == '_') {
    return 63;
  }
  return -1;
}

bool DecodeB64(const std::string& in, std::string* out) {
  std::string raw;
  for (std::size_t i = 0; i < in.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(in[i]);
    if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
      continue;
    }
    raw.push_back(static_cast<char>(ch));
  }
  if (raw.empty() || raw.size() % 4 == 1) {
    return false;
  }
  out->clear();
  for (std::size_t i = 0; i < raw.size(); i += 4) {
    const int a = B64Val(raw[i]);
    const int b = (i + 1 < raw.size() && raw[i + 1] != '=') ? B64Val(raw[i + 1]) : 0;
    const int c = (i + 2 < raw.size() && raw[i + 2] != '=') ? B64Val(raw[i + 2]) : 0;
    const int d = (i + 3 < raw.size() && raw[i + 3] != '=') ? B64Val(raw[i + 3]) : 0;
    if (a < 0 || (i + 1 < raw.size() && raw[i + 1] != '=' && b < 0)) {
      return false;
    }
    if (i + 2 < raw.size() && raw[i + 2] != '=' && c < 0) {
      return false;
    }
    if (i + 3 < raw.size() && raw[i + 3] != '=' && d < 0) {
      return false;
    }
    out->push_back(static_cast<char>((a << 2) | (b >> 4)));
    if (i + 2 >= raw.size() || raw[i + 2] == '=') {
      break;
    }
    out->push_back(static_cast<char>(((b & 0x0f) << 4) | (c >> 2)));
    if (i + 3 >= raw.size() || raw[i + 3] == '=') {
      break;
    }
    out->push_back(static_cast<char>(((c & 0x03) << 6) | d));
  }
  return true;
}

std::string Trim(const std::string& in) {
  std::size_t begin = 0;
  while (begin < in.size()) {
    const unsigned char ch = static_cast<unsigned char>(in[begin]);
    if (ch != ' ' && ch != '\t' && ch != '\r') {
      break;
    }
    ++begin;
  }
  std::size_t end = in.size();
  while (end > begin) {
    const unsigned char ch = static_cast<unsigned char>(in[end - 1]);
    if (ch != ' ' && ch != '\t' && ch != '\r') {
      break;
    }
    --end;
  }
  return in.substr(begin, end - begin);
}

bool LooksIpv4(const std::string& host) {
  int dots = 0;
  int group = 0;
  int digits = 0;
  for (std::size_t i = 0; i < host.size(); ++i) {
    if (host[i] == '.') {
      if (digits == 0 || group > 255) {
        return false;
      }
      ++dots;
      group = 0;
      digits = 0;
      continue;
    }
    if (host[i] < '0' || host[i] > '9' || digits == 3) {
      return false;
    }
    group = group * 10 + (host[i] - '0');
    ++digits;
  }
  return digits > 0 && group <= 255 && dots == 3;
}

bool NameFiltered(const std::string& name) {
  const char* words[] = {"重置", "到期", "过期", "剩余", "套餐"};
  for (int i = 0; i < 5; ++i) {
    if (name.find(words[i]) != std::string::npos) {
      return true;
    }
  }
  return false;
}

std::string UniqueName(const std::vector<Node>& nodes, const std::string& base) {
  std::string name = base.empty() ? "node" : base;
  if (name.size() > 64) {
    name.resize(64);
  }
  std::string candidate = name;
  int n = 2;
  for (;;) {
    bool used = false;
    for (std::size_t i = 0; i < nodes.size(); ++i) {
      if (nodes[i].name == candidate) {
        used = true;
        break;
      }
    }
    if (!used) {
      return candidate;
    }
    candidate = name + "-" + std::to_string(n);
    ++n;
    if (n > 1000) {
      return candidate;
    }
  }
}

bool QueryFlag(const std::string& query, const char* key) {
  std::size_t i = 0;
  const std::string needle = std::string(key) + "=";
  while (i < query.size()) {
    std::size_t amp = query.find('&', i);
    if (amp == std::string::npos) {
      amp = query.size();
    }
    const std::string part = query.substr(i, amp - i);
    if (part.compare(0, needle.size(), needle) == 0) {
      std::string value;
      if (!PctDecode(part.substr(needle.size()), &value)) {
        return false;
      }
      return value == "1" || value == "true" || value == "yes";
    }
    i = amp + 1;
  }
  return false;
}

std::string QueryValue(const std::string& query, const char* key) {
  std::size_t i = 0;
  const std::string needle = std::string(key) + "=";
  while (i < query.size()) {
    std::size_t amp = query.find('&', i);
    if (amp == std::string::npos) {
      amp = query.size();
    }
    const std::string part = query.substr(i, amp - i);
    if (part.compare(0, needle.size(), needle) == 0) {
      std::string value;
      if (!PctDecode(part.substr(needle.size()), &value)) {
        return std::string();
      }
      return value;
    }
    i = amp + 1;
  }
  return std::string();
}

bool MeshQueryValue(const std::string& query, const char* key, std::string* value,
                    bool* present) {
  *present = false;
  std::size_t i = 0;
  const std::string name(key);
  while (i < query.size()) {
    const std::size_t amp = query.find('&', i);
    const std::size_t end = amp == std::string::npos ? query.size() : amp;
    const std::string part = query.substr(i, end - i);
    if (part == name || part.compare(0, name.size() + 1, name + "=") == 0) {
      if (*present || part == name || !PctDecode(part.substr(name.size() + 1), value)) {
        return false;
      }
      *present = true;
    }
    i = end + 1;
  }
  return true;
}

std::string LowerCopy(const std::string& in);

/**
 * @brief 读链接的传输。tcp / raw / 不写都收；xhttp（splithttp 同义）编了 XHTTP 时收，
 * 带上 path / host / mode / extra。extra 必须是 JSON 对象。其余传输跳过。
 * @return 收下返回 true。
 */
bool TakeTransport(const std::string& query, Node* node) {
  const std::string type = LowerCopy(QueryValue(query, "type"));
  if (type.empty() || type == "tcp" || type == "raw") {
    return true;
  }
#if defined(PCLI_HAS_XHTTP)
  if (type != "xhttp" && type != "splithttp") {
    return false;
  }
  node->network = "xhttp";
  node->path = QueryValue(query, "path");
  node->host = QueryValue(query, "host");
  node->mode = QueryValue(query, "mode");
  node->extra = QueryValue(query, "extra");
  if (!node->extra.empty()) {
    json::Json obj;
    json::Parser parser(node->extra);
    if (!parser.Parse(&obj) || obj.type != json::Json::kObject) {
      return false;
    }
  }
  return true;
#else
  (void)node;
  return false;
#endif
}

bool TakePort(const std::string& text, int* port) {
  if (text.empty() || text.size() > 5) {
    return false;
  }
  int value = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    value = value * 10 + (text[i] - '0');
  }
  if (value < 1 || value > 65535) {
    return false;
  }
  *port = value;
  return true;
}

struct UriIn {
  std::string line;
  const char* kind;
  /// vless：跳过 xtls-rprx-vision 以外的 flow，保留 Vision。
  bool skip_flow;
  bool skip_reality;
  bool skip_encryption;
  UriIn() : kind("trojan"), skip_flow(false), skip_reality(true), skip_encryption(false) {}
};

std::string LowerCopy(const std::string& in) {
  std::string out = in;
  for (std::size_t i = 0; i < out.size(); ++i) {
    if (out[i] >= 'A' && out[i] <= 'Z') {
      out[i] = static_cast<char>(out[i] - 'A' + 'a');
    }
  }
  return out;
}

bool ParseUri(const UriIn& in, std::vector<Node>* nodes, Stats* stats) {
  const std::size_t scheme = in.line.find("://");
  if (scheme == std::string::npos || in.kind == 0) {
    ++stats->skipped;
    return false;
  }
  const std::string rest = in.line.substr(scheme + 3);
  const std::size_t hash = rest.find('#');
  const std::string before = hash == std::string::npos ? rest : rest.substr(0, hash);
  std::string fragment = hash == std::string::npos ? std::string() : rest.substr(hash + 1);
  std::string name;
  if (!PctDecode(fragment, &name)) {
    ++stats->skipped;
    return false;
  }
  const std::size_t qpos = before.find('?');
  const std::string userhost = qpos == std::string::npos ? before : before.substr(0, qpos);
  const std::string query = qpos == std::string::npos ? std::string() : before.substr(qpos + 1);
  Node node;
  if (!TakeTransport(query, &node)) {
    ++stats->skipped;
    return false;
  }
  const std::string security = LowerCopy(QueryValue(query, "security"));
  // 只有 vless 带 flow；认 xtls-rprx-vision 与 xtls-rprx-vision-udp443，且必须有 TLS/REALITY。其它协议照旧忽略 flow。
  const std::string flow = in.skip_flow ? LowerCopy(QueryValue(query, "flow")) : std::string();
  if (!flow.empty() &&
      ((flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443") || security == "none")) {
    ++stats->skipped;
    return false;
  }
  // REALITY 必须有 pbk；只有 vless 认。
  if (security == "reality" && (in.skip_reality || QueryValue(query, "pbk").empty())) {
    ++stats->skipped;
    return false;
  }
  const std::string encryption = LowerCopy(QueryValue(query, "encryption"));
  if (in.skip_encryption && !encryption.empty() && encryption != "none") {
    ++stats->skipped;
    return false;
  }
  const std::size_t at = userhost.rfind('@');
  if (at == std::string::npos || at == 0) {
    ++stats->skipped;
    return false;
  }
  std::string password;
  std::string hostport;
  if (!PctDecode(userhost.substr(0, at), &password) ||
      !PctDecode(userhost.substr(at + 1), &hostport)) {
    ++stats->skipped;
    return false;
  }
  if (password.empty() || password.size() > 256 || hostport.empty() || hostport[0] == '[') {
    ++stats->skipped;
    return false;
  }
  const std::size_t colon = hostport.rfind(':');
  if (colon == std::string::npos || colon == 0) {
    ++stats->skipped;
    return false;
  }
  node.kind = in.kind;
  node.server = hostport.substr(0, colon);
  if (!TakePort(hostport.substr(colon + 1), &node.port) || node.server.empty()) {
    ++stats->skipped;
    return false;
  }
  node.password = password;
  node.sni = QueryValue(query, "sni");
  if (node.sni.empty()) {
    node.sni = QueryValue(query, "peer");
  }
  node.flow = flow;
  node.alpn = QueryValue(query, "alpn");
  node.insecure = QueryFlag(query, "allowInsecure") || QueryFlag(query, "allow_insecure") ||
                  QueryFlag(query, "insecure");
  node.tls = security != "none";
  if (security == "reality") {
    node.reality_pbk = QueryValue(query, "pbk");
    node.reality_sid = QueryValue(query, "sid");
    node.reality_fp = QueryValue(query, "fp");
    node.insecure = false;
    if (node.sni.empty()) {
      ++stats->skipped;  // serverNames 不能猜
      return false;
    }
  }
  if (NameFiltered(name)) {
    ++stats->filtered;
    return false;
  }
  if (node.tls && !node.insecure && node.sni.empty() && LooksIpv4(node.server)) {
    ++stats->skipped;
    return false;
  }
  node.name = UniqueName(*nodes, name);
  nodes->push_back(node);
  ++stats->added;
  std::cerr << "sub " << node.name << " port=" << node.port
            << (node.tls ? " tls=on" : " tls=off");
  if (!node.reality_pbk.empty()) {
    std::cerr << " reality";
  } else if (node.tls) {
    std::cerr << (node.insecure ? " verify=off" : " verify=on");
  }
  if (!node.network.empty()) {
    std::cerr << " network=" << node.network;
  }
  std::cerr << "\n";
  return true;
}

void SplitCsv(const std::string& in, std::vector<std::string>* out) {
  out->clear();
  std::size_t i = 0;
  while (i < in.size()) {
    while (i < in.size() && (in[i] == ' ' || in[i] == ',')) {
      ++i;
    }
    if (i >= in.size()) {
      break;
    }
    std::size_t j = i;
    while (j < in.size() && in[j] != ',') {
      ++j;
    }
    std::string item = in.substr(i, j - i);
    while (!item.empty() && item.back() == ' ') {
      item.pop_back();
    }
    if (!item.empty()) {
      out->push_back(item);
    }
    i = j;
  }
}

bool ParseHy2mUri(const std::string& line, std::vector<Node>* nodes, Stats* stats) {
  const std::size_t scheme = line.find("://");
  if (scheme == std::string::npos) {
    ++stats->skipped;
    return false;
  }
  const std::string rest = line.substr(scheme + 3);
  const std::size_t hash = rest.find('#');
  const std::string before = hash == std::string::npos ? rest : rest.substr(0, hash);
  std::string fragment = hash == std::string::npos ? std::string() : rest.substr(hash + 1);
  std::string name;
  if (!PctDecode(fragment, &name)) {
    ++stats->skipped;
    return false;
  }
  const std::size_t qpos = before.find('?');
  const std::string userhost = qpos == std::string::npos ? before : before.substr(0, qpos);
  const std::string query = qpos == std::string::npos ? std::string() : before.substr(qpos + 1);
  const std::size_t at = userhost.rfind('@');
  if (at == std::string::npos || at == 0) {
    ++stats->skipped;
    return false;
  }
  std::string password;
  std::string hostport;
  if (!PctDecode(userhost.substr(0, at), &password) ||
      !PctDecode(userhost.substr(at + 1), &hostport)) {
    ++stats->skipped;
    return false;
  }
  if (password.empty() || password.size() > 512 || hostport.empty() || hostport[0] == '[') {
    ++stats->skipped;
    return false;
  }
  while (!hostport.empty() && hostport.back() == '/') {
    hostport.pop_back();
  }
  const std::size_t colon = hostport.rfind(':');
  if (colon == std::string::npos || colon == 0) {
    ++stats->skipped;
    return false;
  }
  Node node;
  node.kind = "hysteria2mesh";
  node.server = hostport.substr(0, colon);
  if (!TakePort(hostport.substr(colon + 1), &node.port) || node.server.empty()) {
    ++stats->skipped;
    return false;
  }
  node.password = password;
  node.sni = QueryValue(query, "sni");
  node.alpn = QueryValue(query, "alpn");
  node.insecure = QueryFlag(query, "insecure") || QueryFlag(query, "allowInsecure");
  node.tls = true;
  node.mesh_up = QueryValue(query, "up");
  node.mesh_down = QueryValue(query, "down");
  const std::string obfs = LowerCopy(QueryValue(query, "obfs"));
  node.obfs_password = QueryValue(query, "obfs-password");
  if (obfs == "salamander" || !node.obfs_password.empty()) {
    node.obfs_type = "salamander";
    if (node.mesh_up.empty()) {
      node.mesh_up = node.server + ":" + std::to_string(node.port);
    }
  }
  node.cc = LowerCopy(QueryValue(query, "cc"));
  node.up_mbps = QueryValue(query, "upmbps");
  if (node.up_mbps.empty()) {
    node.up_mbps = QueryValue(query, "up_mbps");
  }
  const std::string paths = QueryValue(query, "paths");
  if (!paths.empty()) {
    int n = 0;
    if (!TakePort(paths, &n) || n < 1 || n > 32) {
      ++stats->skipped;
      return false;
    }
    node.paths = n;
  }
  std::string pu = QueryValue(query, "pathsup");
  if (pu.empty()) {
    pu = QueryValue(query, "paths_up");
  }
  if (!pu.empty()) {
    int n = 0;
    if (!TakePort(pu, &n) || n < 1 || n > 32) {
      ++stats->skipped;
      return false;
    }
    node.paths_up = n;
  }
  std::string pd = QueryValue(query, "pathsdown");
  if (pd.empty()) {
    pd = QueryValue(query, "paths_down");
  }
  if (!pd.empty()) {
    int n = 0;
    if (!TakePort(pd, &n) || n < 1 || n > 32) {
      ++stats->skipped;
      return false;
    }
    node.paths_down = n;
  }
  if (node.paths_up + node.paths_down > 32 ||
      (node.paths > 0 && node.paths_up + node.paths_down > node.paths)) {
    ++stats->skipped;
    return false;
  }
  std::string fp = QueryValue(query, "flowpaths");
  if (fp.empty()) {
    fp = QueryValue(query, "flow_paths");
  }
  if (!fp.empty()) {
    int n = 0;
    if (!TakePort(fp, &n) || n < 1 || n > hy2m::kMaxFlowPaths) {
      ++stats->skipped;
      return false;
    }
    node.flow_paths = n;
  }
  std::string mode;
  bool has_mode = false;
  std::string relay_ports;
  bool has_relay_ports = false;
  if (!MeshQueryValue(query, "transport_mode", &mode, &has_mode) ||
      !MeshQueryValue(query, "relay_ports", &relay_ports, &has_relay_ports)) {
    ++stats->skipped;
    return false;
  }
  if (has_mode && !mode.empty()) {
    if (mode != "flow-path" && mode != "relay-stripe") {
      ++stats->skipped;
      return false;
    }
    node.transport_mode = mode;
  }
  if (has_relay_ports &&
      (!TakePort(relay_ports, &node.relay_ports) || node.relay_ports < 1 ||
       node.relay_ports > hy2m::kMaxRelayPorts)) {
    ++stats->skipped;
    return false;
  }
  std::string hs = QueryValue(query, "hops");
  if (hs.empty()) {
    hs = QueryValue(query, "hop_s");
  }
  if (!hs.empty()) {
    int n = 0;
    if (hs == "0") {
      node.hop_s = 0;
    } else if (!TakePort(hs, &n) || n < 1 || n > 3600) {
      ++stats->skipped;
      return false;
    } else {
      node.hop_s = n;
    }
  }
  if (node.transport_mode == "relay-stripe" && node.mesh_up.empty()) {
    ++stats->skipped;
    return false;
  }
  if (NameFiltered(name)) {
    ++stats->filtered;
    return false;
  }
  if (!node.insecure && node.sni.empty() && LooksIpv4(node.server)) {
    ++stats->skipped;
    return false;
  }
  node.name = UniqueName(*nodes, name);
  nodes->push_back(node);
  ++stats->added;
  std::cerr << "sub " << node.name << " port=" << node.port << " tls=on"
            << (node.insecure ? " verify=off" : " verify=on");
  if (!node.mesh_up.empty() || !node.mesh_down.empty()) {
    std::cerr << " via=relay";
  }
  std::cerr << "\n";
  return true;
}

/**
 * @brief 解析 socks5 / socks5h / socks 分享链接。
 * 形如 `socks5://[user[:pass]@]host:port[#name]`；无用户名表示无认证。
 * 口令可含冒号（只按 userinfo 里第一个冒号切开）。不写 TLS，不解析传输。
 */
bool ParseSocksUri(const std::string& line, std::vector<Node>* nodes, Stats* stats) {
  const std::size_t scheme = line.find("://");
  if (scheme == std::string::npos) {
    ++stats->skipped;
    return false;
  }
  const std::string rest = line.substr(scheme + 3);
  const std::size_t hash = rest.find('#');
  const std::string before = hash == std::string::npos ? rest : rest.substr(0, hash);
  std::string fragment = hash == std::string::npos ? std::string() : rest.substr(hash + 1);
  std::string name;
  if (!PctDecode(fragment, &name)) {
    ++stats->skipped;
    return false;
  }
  // 查询串忽略；socks 出站不认 TLS / 传输参数。
  const std::size_t qpos = before.find('?');
  std::string userhost = qpos == std::string::npos ? before : before.substr(0, qpos);
  while (!userhost.empty() && userhost.back() == '/') {
    userhost.pop_back();
  }
  if (userhost.empty() || userhost[0] == '[') {
    ++stats->skipped;
    return false;
  }
  std::string username;
  std::string password;
  std::string hostport;
  const std::size_t at = userhost.rfind('@');
  if (at == std::string::npos) {
    if (!PctDecode(userhost, &hostport)) {
      ++stats->skipped;
      return false;
    }
  } else {
    const std::string userinfo = userhost.substr(0, at);
    if (!PctDecode(userhost.substr(at + 1), &hostport)) {
      ++stats->skipped;
      return false;
    }
    if (hostport.empty() || hostport[0] == '[') {
      ++stats->skipped;
      return false;
    }
    // 先按第一个冒号切开，再各自百分号解码（口令里的 %3A 才是冒号）。
    const std::size_t colon = userinfo.find(':');
    if (colon == std::string::npos) {
      if (!PctDecode(userinfo, &username)) {
        ++stats->skipped;
        return false;
      }
    } else if (!PctDecode(userinfo.substr(0, colon), &username) ||
               !PctDecode(userinfo.substr(colon + 1), &password)) {
      ++stats->skipped;
      return false;
    }
  }
  if (username.empty() && !password.empty()) {
    ++stats->skipped;  // 有口令必须有用户名
    return false;
  }
  if (username.size() > 255 || password.size() > 255) {
    ++stats->skipped;
    return false;
  }
  const std::size_t colon = hostport.rfind(':');
  if (colon == std::string::npos || colon == 0) {
    ++stats->skipped;
    return false;
  }
  Node node;
  node.kind = "socks5";
  node.server = hostport.substr(0, colon);
  if (!TakePort(hostport.substr(colon + 1), &node.port) || node.server.empty()) {
    ++stats->skipped;
    return false;
  }
  node.username = username;
  node.password = password;
  node.tls = false;
  node.insecure = false;
  if (NameFiltered(name)) {
    ++stats->filtered;
    return false;
  }
  node.name = UniqueName(*nodes, name);
  nodes->push_back(node);
  ++stats->added;
  std::cerr << "sub " << node.name << " port=" << node.port << " tls=off"
            << (node.username.empty() ? " auth=off" : " auth=on") << "\n";
  return true;
}

bool StartsWith(const std::string& line, const char* prefix) {
  for (std::size_t i = 0; prefix[i] != '\0'; ++i) {
    if (i >= line.size()) {
      return false;
    }
    char ch = line[i];
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
    if (ch != prefix[i]) {
      return false;
    }
  }
  return true;
}

void HandleLine(const std::string& raw, std::vector<Node>* nodes, Stats* stats) {
  const std::string line = Trim(raw);
  if (line.empty() || line[0] == '#') {
    return;
  }
  UriIn in;
  in.line = line;
  if (StartsWith(line, "trojan://")) {
    in.kind = "trojan";
    ParseUri(in, nodes, stats);
    return;
  }
  if (StartsWith(line, "vless://")) {
    in.kind = "vless";
    in.skip_flow = true;
#if defined(PCLI_HAS_REALITY)
    in.skip_reality = false;
#endif
    in.skip_encryption = true;
    ParseUri(in, nodes, stats);
    return;
  }
  if (StartsWith(line, "hysteria2mesh://") || StartsWith(line, "hy2m://")) {
    ParseHy2mUri(line, nodes, stats);
    return;
  }
  if (StartsWith(line, "socks5://") || StartsWith(line, "socks5h://") ||
      StartsWith(line, "socks://")) {
    ParseSocksUri(line, nodes, stats);
    return;
  }
  if (line.find("://") != std::string::npos) {
    ++stats->skipped;
  }
}

std::string Prepare(const std::string& body) {
  std::string text = body;
  if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xef &&
      static_cast<unsigned char>(text[1]) == 0xbb &&
      static_cast<unsigned char>(text[2]) == 0xbf) {
    text.erase(0, 3);
  }
  if (text.find("://") != std::string::npos) {
    return text;
  }
  std::string decoded;
  if (!DecodeB64(text, &decoded) || decoded.find("://") == std::string::npos) {
    return std::string();
  }
  return decoded;
}

void AppendEscaped(std::string* out, const std::string& text) {
  out->push_back('"');
  for (std::size_t i = 0; i < text.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(text[i]);
    if (ch == '"' || ch == '\\') {
      out->push_back('\\');
      out->push_back(static_cast<char>(ch));
      continue;
    }
    if (ch == '\n') {
      out->append("\\n");
      continue;
    }
    if (ch < 0x20) {
      continue;
    }
    out->push_back(static_cast<char>(ch));
  }
  out->push_back('"');
}

/// xhttp 的 network / path / host / mode / extra。extra 原样作为 JSON 字符串写出，加载时再解析。
void AppendTransport(std::string* out, const Node& node) {
  if (node.network.empty()) {
    return;
  }
  out->append(", \"network\": ");
  AppendEscaped(out, node.network);
  const char* keys[] = {"path", "host", "mode", "extra"};
  const std::string* vals[] = {&node.path, &node.host, &node.mode, &node.extra};
  for (int i = 0; i < 4; ++i) {
    if (!vals[i]->empty()) {
      out->append(", \"");
      out->append(keys[i]);
      out->append("\": ");
      AppendEscaped(out, *vals[i]);
    }
  }
}

void AppendNode(std::string* out, const Node& node) {
  out->append("    { \"name\": ");
  AppendEscaped(out, node.name);
  out->append(", \"type\": ");
  AppendEscaped(out, node.kind.empty() ? std::string("trojan") : node.kind);
  out->append(", \"server\": ");
  AppendEscaped(out, node.server);
  out->append(", \"port\": ");
  out->append(std::to_string(node.port));
  if (node.kind == "socks5") {
    if (!node.username.empty()) {
      out->append(", \"username\": ");
      AppendEscaped(out, node.username);
      out->append(", \"password\": ");
      AppendEscaped(out, node.password);
    }
    out->append(", \"tls\": false");
    out->append(" }");
    return;
  }
  if (node.kind == "vless") {
    out->append(", \"uuid\": ");
  } else {
    out->append(", \"password\": ");
  }
  AppendEscaped(out, node.password);
  if (!node.flow.empty()) {
    out->append(", \"flow\": ");
    AppendEscaped(out, node.flow);
  }
  out->append(", \"tls\": ");
  out->append(node.tls ? "true" : "false");
  if (node.tls && node.insecure) {
    out->append(", \"insecure\": true");
  }
  if (!node.sni.empty()) {
    out->append(", \"sni\": ");
    AppendEscaped(out, node.sni);
  }
  if (!node.reality_pbk.empty()) {
    out->append(", \"reality\": { \"public_key\": ");
    AppendEscaped(out, node.reality_pbk);
    out->append(", \"short_id\": ");
    AppendEscaped(out, node.reality_sid);
    if (!node.reality_fp.empty()) {
      out->append(", \"fingerprint\": ");
      AppendEscaped(out, node.reality_fp);
    }
    out->append(" }");
  }
  if (node.tls && !node.alpn.empty()) {
    out->append(", \"alpn\": ");
    AppendEscaped(out, node.alpn);
  }
  if (!node.mesh_up.empty()) {
    std::vector<std::string> hops;
    SplitCsv(node.mesh_up, &hops);
    out->append(", \"up\": [");
    for (std::size_t i = 0; i < hops.size(); ++i) {
      if (i != 0) {
        out->append(", ");
      }
      AppendEscaped(out, hops[i]);
    }
    out->append("]");
  }
  if (!node.mesh_down.empty()) {
    std::vector<std::string> hops;
    SplitCsv(node.mesh_down, &hops);
    out->append(", \"down\": [");
    for (std::size_t i = 0; i < hops.size(); ++i) {
      if (i != 0) {
        out->append(", ");
      }
      AppendEscaped(out, hops[i]);
    }
    out->append("]");
  }
  if (node.obfs_type == "salamander" && !node.obfs_password.empty()) {
    out->append(", \"obfs\": { \"type\": \"salamander\", \"password\": ");
    AppendEscaped(out, node.obfs_password);
    out->append(" }");
  }
  if (!node.cc.empty()) {
    out->append(", \"cc\": ");
    AppendEscaped(out, node.cc);
  }
  if (!node.up_mbps.empty()) {
    out->append(", \"up_mbps\": ");
    AppendEscaped(out, node.up_mbps);
  }
  if (node.paths > 0) {
    out->append(", \"paths\": ");
    out->append(std::to_string(node.paths));
  }
  if (node.paths_up > 0) {
    out->append(", \"paths_up\": ");
    out->append(std::to_string(node.paths_up));
  }
  if (node.paths_down > 0) {
    out->append(", \"paths_down\": ");
    out->append(std::to_string(node.paths_down));
  }
  if (node.flow_paths > 0) {
    out->append(", \"flow_paths\": ");
    out->append(std::to_string(node.flow_paths));
  }
  if (node.kind == "hysteria2mesh") {
    out->append(", \"transport_mode\": ");
    AppendEscaped(out, node.transport_mode);
    out->append(", \"relay_ports\": ");
    out->append(std::to_string(node.relay_ports));
  }
  if (node.hop_s > 0) {
    out->append(", \"hop_s\": ");
    out->append(std::to_string(node.hop_s));
  }
  AppendTransport(out, node);
  out->append(" }");
}

bool WriteConfig(const std::vector<Node>& nodes, std::string* json) {
  if (nodes.empty()) {
    return false;
  }
  std::string out;
  out.append("{\n  \"dns\": { \"mode\": \"forward\" },\n  \"outbounds\": [\n");
  out.append("    { \"name\": \"direct\", \"type\": \"direct\" },\n");
  out.append("    { \"name\": \"block\", \"type\": \"reject\" },\n");
  for (std::size_t i = 0; i < nodes.size(); ++i) {
    AppendNode(&out, nodes[i]);
    out.append(",\n");
  }
  if (!out.empty() && out[out.size() - 2] == ',') {
    out.erase(out.size() - 2, 1);
  }
  out.append("  ],\n  \"route\": { \"final\": ");
  AppendEscaped(&out, nodes[0].name);
  out.append(" },\n  \"rules\": [\n");
  out.append("    { \"type\": \"IP-CIDR\", \"value\": \"127.0.0.0/8\", \"outbound\": \"direct\" },\n");
  out.append("    { \"type\": \"IP-CIDR\", \"value\": \"10.0.0.0/8\", \"outbound\": \"direct\" },\n");
  out.append("    { \"type\": \"IP-CIDR\", \"value\": \"172.16.0.0/12\", \"outbound\": \"direct\" },\n");
  out.append("    { \"type\": \"IP-CIDR\", \"value\": \"192.168.0.0/16\", \"outbound\": \"direct\" }\n");
  out.append("  ]\n}\n");
  *json = out;
  return true;
}

bool Collect(const std::string& body, std::vector<Node>* nodes, Stats* stats) {
  const std::string text = Prepare(body);
  if (text.empty()) {
    return false;
  }
  std::size_t i = 0;
  while (i < text.size()) {
    std::size_t nl = text.find('\n', i);
    if (nl == std::string::npos) {
      nl = text.size();
    }
    HandleLine(text.substr(i, nl - i), nodes, stats);
    if (nodes->size() >= 64) {
      if (nl + 1 < text.size()) {
        std::cerr << "sub cap 64\n";
      }
      break;
    }
    i = nl + 1;
  }
  return !nodes->empty();
}

}  // namespace

Stats::Stats() : added(0), skipped(0), filtered(0) {}

bool ImportFile(const std::string& path, std::string* json, Stats* stats) {
  if (json == 0 || stats == 0 || path.empty()) {
    return false;
  }
  *stats = Stats();
  std::ifstream in(path.c_str());
  if (!in) {
    std::cerr << "sub open failed\n";
    return false;
  }
  std::string body;
  std::string line;
  while (std::getline(in, line)) {
    body.append(line);
    body.push_back('\n');
  }
  std::vector<Node> nodes;
  if (!Collect(body, &nodes, stats)) {
    std::cerr << "sub no node\n";
    std::cerr << "sub nodes=0 skipped=" << stats->skipped << " filtered=" << stats->filtered
              << "\n";
    return false;
  }
  std::cerr << "sub nodes=" << stats->added << " skipped=" << stats->skipped
            << " filtered=" << stats->filtered << "\n";
  return WriteConfig(nodes, json);
}

}  // namespace sub
}  // namespace pcli
