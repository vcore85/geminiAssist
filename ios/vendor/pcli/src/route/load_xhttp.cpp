/**
 * @file load_xhttp.cpp
 * @brief xhttp 出站的 `extra`（Xray xhttpSettings JSON）和 downloadSettings：解析、按 Xray
 *        SplitHTTPConfig.Build() 校验并补缺省值（v26.10.21）。
 */
#include "pcli/route/table.hpp"

#include "pcli/json.hpp"
#include "pcli/net/xhttp.hpp"
#include "pcli/net/xhttp_opts.hpp"

#if defined(PCLI_HAS_REALITY)
#include "pcli/net/reality.hpp"
#include "pcli/net/tls_fp.hpp"
#endif

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#else
#include <arpa/inet.h>
#endif

#include <algorithm>
#include <cstdlib>
#include <iostream>

namespace pcli {
namespace route {
namespace {

using json::Json;

std::string Lower(std::string text) {
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] >= 'A' && text[i] <= 'Z') {
      text[i] = static_cast<char>(text[i] - 'A' + 'a');
    }
  }
  return text;
}

/// 字符串字段；类型不对时报错。没写返回空。
bool Str(const Json& o, const char* key, std::string* out) {
  const Json* v = o.Get(key);
  if (v == 0 || v->type == Json::kNull) {
    return true;
  }
  if (v->type != Json::kString && v->type != Json::kNumber) {
    std::cerr << "xhttp " << key << " must be string\n";
    return false;
  }
  *out = v->text;
  return true;
}

bool Bool(const Json& o, const char* key, bool* out) {
  const Json* v = o.Get(key);
  if (v == 0 || v->type == Json::kNull) {
    return true;
  }
  if (v->type != Json::kBool) {
    std::cerr << "xhttp " << key << " must be bool\n";
    return false;
  }
  *out = v->flag;
  return true;
}

bool ToInt32(const std::string& text, std::int32_t* out) {
  if (text.empty() || text.size() > 10 || text.find_first_not_of("0123456789") != std::string::npos) {
    return false;
  }
  const long long v = std::atoll(text.c_str());
  if (v > 0x7fffffffLL) {
    return false;
  }
  *out = static_cast<std::int32_t>(v);
  return true;
}

/// Xray Int32Range：数字、"a" 或 "a-b"（from > to 时对调）。
bool RangeField(const Json& o, const char* key, xhttp::Range* out) {
  const Json* v = o.Get(key);
  if (v == 0 || v->type == Json::kNull) {
    return true;
  }
  bool ok = v->type == Json::kNumber || v->type == Json::kString;
  xhttp::Range r;
  if (ok) {
    const std::string& t = v->text;
    const std::size_t dash = t.find('-', 1);
    if (dash == std::string::npos) {
      ok = ToInt32(t, &r.from);
      r.to = r.from;
    } else {
      ok = ToInt32(t.substr(0, dash), &r.from) && ToInt32(t.substr(dash + 1), &r.to);
    }
  }
  if (!ok) {
    std::cerr << "xhttp " << key << " must be a non-negative number or \"from-to\"\n";
    return false;
  }
  if (r.from > r.to) {
    std::swap(r.from, r.to);
  }
  *out = r;
  return true;
}

bool OneOf(const std::string& v, const char* const* names) {
  for (; *names != 0; ++names) {
    if (v == *names) {
      return true;
    }
  }
  return false;
}

/// placement 字段：空用缺省，不在表里报错。
bool Placement(const Json& o, const char* key, const char* def, const char* const* names,
               std::string* out) {
  std::string v;
  if (!Str(o, key, &v)) {
    return false;
  }
  if (v.empty()) {
    v = def;
  }
  if (!OneOf(v, names)) {
    std::cerr << "xhttp unsupported " << key << ": " << v << "\n";
    return false;
  }
  *out = v;
  return true;
}

bool ParseHeaders(const Json& o, xhttp::Settings* s) {
  const Json* h = o.Get("headers");
  if (h == 0 || h->type == Json::kNull) {
    return true;
  }
  if (h->type != Json::kObject) {
    std::cerr << "xhttp headers must be object\n";
    return false;
  }
  for (std::size_t i = 0; i < h->obj.size(); ++i) {
    const std::string& name = h->obj[i].first;
    const Json& value = h->obj[i].second;
    if (Lower(name) == "host") {
      std::cerr << "xhttp \"headers\" can't contain \"host\"\n";
      return false;
    }
    if (value.type != Json::kString || name.empty()) {
      std::cerr << "xhttp header " << name << " must be string\n";
      return false;
    }
    s->headers.push_back(std::make_pair(name, value.text));
  }
  return true;
}

bool ParsePadding(const Json& o, xhttp::Settings* s) {
  static const char* const kPlace[] = {"cookie", "header", "query", "queryInHeader", 0};
  static const char* const kMethod[] = {"repeat-x", "tokenish", 0};
  xhttp::Range bytes;
  if (!RangeField(o, "xPaddingBytes", &bytes) || !Bool(o, "xPaddingObfsMode", &s->padding_obfs) ||
      !Str(o, "xPaddingKey", &s->padding_key) || !Str(o, "xPaddingHeader", &s->padding_header) ||
      !Placement(o, "xPaddingPlacement", "queryInHeader", kPlace, &s->padding_placement) ||
      !Placement(o, "xPaddingMethod", "repeat-x", kMethod, &s->padding_method)) {
    return false;
  }
  if (o.Get("xPaddingBytes") != 0 && (bytes.from > 0 || bytes.to > 0)) {
    if (bytes.from <= 0) {
      std::cerr << "xhttp xPaddingBytes cannot be disabled\n";
      return false;
    }
    s->padding_bytes = bytes;
  }
  if (s->padding_key.empty()) {
    s->padding_key = "x_padding";
  }
  if (s->padding_header.empty()) {
    s->padding_header = "X-Padding";
  }
  return true;
}

/// session / seq 的 key 缺省（同 Xray：cookie / query 用小写下划线，header 用 X- 头）。
void DefaultKey(const std::string& placement, const char* low, const char* head, std::string* key) {
  if (placement == "path" || !key->empty()) {
    return;
  }
  *key = placement == "header" ? head : low;
}

bool ParseSession(const Json& o, xhttp::Settings* s) {
  static const char* const kPlace[] = {"path", "cookie", "header", "query", 0};
  if (!Placement(o, "sessionIDPlacement", "path", kPlace, &s->session_placement) ||
      !Placement(o, "seqPlacement", "path", kPlace, &s->seq_placement) ||
      !Str(o, "sessionIDKey", &s->session_key) || !Str(o, "seqKey", &s->seq_key) ||
      !Str(o, "sessionIDTable", &s->session_table) ||
      !RangeField(o, "sessionIDLength", &s->session_length)) {
    return false;
  }
  DefaultKey(s->session_placement, "x_session", "X-Session", &s->session_key);
  DefaultKey(s->seq_placement, "x_seq", "X-Seq", &s->seq_key);
  if (s->session_table.empty()) {
    return true;
  }
  static const char* const kTables[][2] = {
      {"ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
      {"Alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
      {"BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
      {"Base62", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
      {"HEX", "0123456789ABCDEF"},
      {"alphabet", "abcdefghijklmnopqrstuvwxyz"},
      {"base36", "0123456789abcdefghijklmnopqrstuvwxyz"},
      {"hex", "0123456789abcdef"},
      {"number", "0123456789"}};
  for (std::size_t i = 0; i < sizeof(kTables) / sizeof(kTables[0]); ++i) {
    if (s->session_table == kTables[i][0]) {
      s->session_table = kTables[i][1];
      break;
    }
  }
  // 组合数 sum(len^k), k ∈ [from, to] 不少于 2^31（同 Xray roomSize）。
  double room = 0;
  for (std::int32_t k = s->session_length.from; k <= s->session_length.to && room < 4e9; ++k) {
    double term = 1;
    for (std::int32_t j = 0; j < k && term < 4e9; ++j) {
      term *= static_cast<double>(s->session_table.size());
    }
    room += term;
  }
  if (room < 2147483648.0) {
    std::cerr << "xhttp sessionIDTable or sessionIDLength is too small\n";
    return false;
  }
  if (s->session_length.from <= 0) {
    std::cerr << "xhttp sessionIDLength.from must be greater than 0\n";
    return false;
  }
  for (std::size_t i = 0; i < s->session_table.size(); ++i) {
    if (static_cast<unsigned char>(s->session_table[i]) >= 0x80) {
      std::cerr << "xhttp sessionIDTable must contain only ASCII characters\n";
      return false;
    }
  }
  return true;
}

bool ParseUplink(const Json& o, const std::string& mode, xhttp::Settings* s) {
  static const char* const kPlace[] = {"auto", "body", "cookie", "header", 0};
  std::string method;
  std::string key;
  if (!Placement(o, "uplinkDataPlacement", "auto", kPlace, &s->data_placement) ||
      !Str(o, "uplinkDataKey", &key) || !RangeField(o, "uplinkChunkSize", &s->chunk_size) ||
      !Str(o, "uplinkHTTPMethod", &method)) {
    return false;
  }
  // 同 Xray：按配置里写的 mode 原文判断（auto 不算 packet-up）。
  if ((s->data_placement == "cookie" || s->data_placement == "header") && mode != "packet-up") {
    std::cerr << "xhttp uplinkDataPlacement can be " << s->data_placement << " only in packet-up mode\n";
    return false;
  }
  if (!method.empty()) {
    s->uplink_method.clear();
    for (std::size_t i = 0; i < method.size(); ++i) {
      const char c = method[i];
      s->uplink_method.push_back(c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c);
    }
  }
  if (s->uplink_method == "GET" && mode != "packet-up") {
    std::cerr << "xhttp uplinkHTTPMethod can be GET only in packet-up mode\n";
    return false;
  }
  if (key.empty() && s->data_placement != "body") {
    key = s->data_placement == "cookie" ? "x_data" : "X-Data";
  }
  s->data_key = key;
  return true;
}

/// 写了且非 0 的 range 覆盖缺省；下限必须 > 0。
bool RangeOverride(const Json& o, const char* key, xhttp::Range* out) {
  xhttp::Range r;
  if (!RangeField(o, key, &r)) {
    return false;
  }
  if (r.to == 0) {
    return true;
  }
  if (r.from <= 0) {
    std::cerr << "xhttp " << key << " from must be greater than 0\n";
    return false;
  }
  *out = r;
  return true;
}

bool ParseXmux(const Json& o, xhttp::Settings* s) {
  const Json* x = o.Get("xmux");
  if (x == 0 || x->type == Json::kNull) {
    return true;
  }
  if (x->type != Json::kObject) {
    std::cerr << "xhttp xmux must be object\n";
    return false;
  }
  xhttp::Xmux m;
  std::string keep;
  if (!RangeField(*x, "maxConcurrency", &m.max_concurrency) ||
      !RangeField(*x, "maxConnections", &m.max_connections) ||
      !RangeField(*x, "cMaxReuseTimes", &m.c_max_reuse_times) ||
      !RangeField(*x, "hMaxRequestTimes", &m.h_max_request_times) ||
      !RangeField(*x, "hMaxReusableSecs", &m.h_max_reusable_secs) ||
      !Str(*x, "hKeepAlivePeriod", &keep)) {
    return false;
  }
  if (!keep.empty()) {
    char* end = 0;
    m.keep_alive_secs = std::strtoll(keep.c_str(), &end, 10);
    if (end == 0 || *end != '\0') {
      std::cerr << "xhttp xmux hKeepAlivePeriod must be integer seconds\n";
      return false;
    }
  }
  if (m.max_connections.to > 0 && m.max_concurrency.to > 0) {
    std::cerr << "xhttp xmux maxConnections cannot be specified together with maxConcurrency\n";
    return false;
  }
  const bool empty = m.max_concurrency.to == 0 && m.max_connections.to == 0 &&
                     m.c_max_reuse_times.to == 0 && m.h_max_request_times.to == 0 &&
                     m.h_max_reusable_secs.to == 0 && m.keep_alive_secs == 0;
  if (!empty) {
    s->xmux = m;  // 写了任一项：其余按 0（不限），同 Xray
  }
  return true;
}

/// pcli 扩展 `ipPool`：对象 {addresses, parallel, hopSecs, probeMs}，或直接一个地址数组。
/// 只收 IPv4 字面量（不在这里解析域名）。
bool ParseIpPool(const Json& o, xhttp::Settings* s) {
  const Json* p = o.Get("ipPool");
  if (p == 0 || p->type == Json::kNull) {
    return true;
  }
  const Json* list = p;
  if (p->type == Json::kObject) {
    list = p->Get("addresses");
    xhttp::Range par;
    xhttp::Range hop;
    xhttp::Range probe;
    xhttp::Range tries;
    xhttp::Range draining;
    xhttp::Range drain;
    if (!RangeField(*p, "parallel", &par) || !RangeField(*p, "hopSecs", &hop) ||
        !RangeField(*p, "probeMs", &probe) || !RangeField(*p, "probeTries", &tries) || !RangeField(*p, "maxDraining", &draining) ||
        !RangeField(*p, "drainSecs", &drain)) {
      return false;
    }
    if (tries.to > 0) {
      s->ip_pool.probe_tries = tries.to > 5 ? 5 : tries.to;
    }
    bool aff = true;
    if (!Bool(*p, "affinity", &aff)) {
      return false;
    }
    s->ip_pool.affinity = aff;
    s->ip_pool.max_draining = draining.to;
    s->ip_pool.drain_secs = drain.to;
    s->ip_pool.parallel = par.to;
    s->ip_pool.hop_secs = hop.to;
    if (probe.to > 0) {
      s->ip_pool.probe_ms = probe.to < 200 ? 200 : (probe.to > 10000 ? 10000 : probe.to);
    }
  }
  if (list == 0 || list->type != Json::kArray || list->arr.empty()) {
    std::cerr << "xhttp ipPool needs a non-empty address array\n";
    return false;
  }
  for (std::size_t i = 0; i < list->arr.size(); ++i) {
    in_addr a;
    if (list->arr[i].type != Json::kString ||
        inet_pton(AF_INET, list->arr[i].text.c_str(), &a) != 1) {
      std::cerr << "xhttp ipPool address must be an IPv4 literal\n";
      return false;
    }
    std::vector<std::uint32_t>& v = s->ip_pool.addrs_be;
    if (std::find(v.begin(), v.end(), a.s_addr) == v.end()) {
      v.push_back(a.s_addr);
    }
  }
  return true;
}

/// path 拆成路径和查询；会话号或序号放路径时补尾 '/'（同 Xray GetNormalizedPath）。
void NormalizePath(const std::string& raw, xhttp::Settings* s) {
  const std::size_t q = raw.find('?');
  std::string path = raw.substr(0, q);
  s->query = q == std::string::npos ? std::string() : raw.substr(q + 1);
  if (path.empty() || path[0] != '/') {
    path = "/" + path;
  }
  if ((s->session_placement == "path" || s->seq_placement == "path") && path[path.size() - 1] != '/') {
    path += "/";
  }
  s->path = path;
}

bool ParseDownload(const Json& d, xhttp::Opts* opts);

/// 除 host / path / mode 之外的 xhttpSettings 字段。allow_download 为假时不许再带 downloadSettings。
bool ParseFields(const Json& o, const std::string& mode, bool allow_download, xhttp::Opts* opts,
                 xhttp::Settings* s) {
  if (o.type != Json::kObject) {
    std::cerr << "xhttp extra must be object\n";
    return false;
  }
  if (!ParseHeaders(o, s) || !ParsePadding(o, s) || !ParseSession(o, s) || !ParseUplink(o, mode, s) ||
      !Bool(o, "noGRPCHeader", &s->no_grpc_header) ||
      !RangeOverride(o, "scMaxEachPostBytes", &s->max_each_post) ||
      !RangeOverride(o, "scMinPostsIntervalMs", &s->min_post_interval_ms) || !ParseXmux(o, s) ||
      !ParseIpPool(o, s)) {
    return false;
  }
  const Json* down = o.Get("downloadSettings");
  if (down == 0 || down->type == Json::kNull) {
    return true;
  }
  if (!allow_download) {
    std::cerr << "xhttp downloadSettings can't be nested\n";
    return false;
  }
  if (mode == "stream-one") {
    std::cerr << "xhttp can not use \"downloadSettings\" in \"stream-one\" mode\n";
    return false;
  }
  return ParseDownload(*down, opts);
}

/// `extra` 可以是对象，也可以是分享链接里那样的 JSON 字符串。
bool ExtraObject(const Json* extra, Json* holder, const Json** out) {
  *out = 0;
  if (extra == 0 || extra->type == Json::kNull) {
    return true;
  }
  if (extra->type == Json::kObject) {
    *out = extra;
    return true;
  }
  if (extra->type == Json::kString) {
    if (extra->text.empty()) {
      return true;
    }
    json::Parser parser(extra->text);
    if (parser.Parse(holder) && holder->type == Json::kObject) {
      *out = holder;
      return true;
    }
  }
  std::cerr << "xhttp extra must be a JSON object\n";
  return false;
}

std::string JoinAlpn(const Json* alpn) {
  std::string out;
  if (alpn == 0) {
    return out;
  }
  if (alpn->type == Json::kString) {
    return alpn->text;
  }
  for (std::size_t i = 0; alpn->type == Json::kArray && i < alpn->arr.size(); ++i) {
    if (alpn->arr[i].type == Json::kString) {
      out += (out.empty() ? "" : ",") + alpn->arr[i].text;
    }
  }
  return out;
}

bool DownloadTls(const Json& d, const std::string& security, xhttp::Endpoint* ep) {
  const Json* t = d.Get("tlsSettings");
  if (security == "tls" && t != 0 && t->type == Json::kObject) {
    ep->tls = true;
    ep->alpn = JoinAlpn(t->Get("alpn"));
    return Str(*t, "serverName", &ep->sni) && Bool(*t, "allowInsecure", &ep->insecure);
  }
  if (security == "tls") {
    ep->tls = true;
    return true;
  }
  if (security != "reality") {
    return true;
  }
#if !defined(PCLI_HAS_REALITY)
  std::cerr << "xhttp downloadSettings reality not built; cmake -DPCLI_ENABLE_REALITY=ON\n";
  return false;
#else
  const Json* r = d.Get("realitySettings");
  std::string pbk;
  std::string sid;
  std::string fp;
  if (r == 0 || r->type != Json::kObject || !Str(*r, "serverName", &ep->sni) ||
      !Str(*r, "publicKey", &pbk) || !Str(*r, "shortId", &sid) || !Str(*r, "fingerprint", &fp)) {
    std::cerr << "xhttp downloadSettings reality needs realitySettings\n";
    return false;
  }
  if (pbk.empty() && !Str(*r, "password", &pbk)) {
    return false;
  }
  if (!reality::DecodePublicKey(pbk, &ep->reality_pbk) || !reality::DecodeShortId(sid, &ep->reality_sid) ||
      ep->sni.empty()) {
    std::cerr << "xhttp downloadSettings reality publicKey / shortId / serverName invalid\n";
    return false;
  }
  if (!fp.empty() && !tlsfp::Normalize(fp, &ep->reality_fp)) {
    std::cerr << "warning: xhttp downloadSettings reality fingerprint '" << fp << "' not supported; using none\n";
    ep->reality_fp.clear();
  }
  ep->tls = true;
  return true;
#endif
}

bool DownloadAddress(const Json& d, xhttp::Endpoint* ep) {
  std::string addr;
  std::string port;
  if (!Str(d, "address", &addr) || !Str(d, "port", &port)) {
    return false;
  }
  int port_num = 0;
  if (addr.empty() || !ParseBoundedUint(port, 1, 65535, &port_num)) {
    std::cerr << "xhttp downloadSettings needs address and port\n";
    return false;
  }
  ep->port = static_cast<std::uint16_t>(port_num);
  in_addr a;
  if (inet_pton(AF_INET, addr.c_str(), &a) == 1) {
    ep->server_be = a.s_addr;
    return true;
  }
  std::vector<std::string> addrs;
  if (!ResolveV4(addr, &addrs) || addrs.empty() || inet_pton(AF_INET, addrs[0].c_str(), &a) != 1) {
    std::cerr << "xhttp downloadSettings address resolve failed\n";
    return false;
  }
  ep->server_be = a.s_addr;
  if (ep->sni.empty()) {
    ep->sni = addr;
  }
  return true;
}

/// downloadSettings：一份完整的 streamSettings（network 必须是 xhttp）。
bool ParseDownload(const Json& d, xhttp::Opts* opts) {
  if (d.type != Json::kObject) {
    std::cerr << "xhttp downloadSettings must be object\n";
    return false;
  }
  std::string network;
  std::string security;
  if (!Str(d, "network", &network) || !Str(d, "security", &security)) {
    return false;
  }
  network = Lower(network);
  security = Lower(security);
  if (network != "xhttp" && network != "splithttp") {
    std::cerr << "xhttp downloadSettings network must be xhttp\n";
    return false;
  }
  if (!security.empty() && security != "none" && security != "tls" && security != "reality") {
    std::cerr << "xhttp downloadSettings security must be none, tls or reality\n";
    return false;
  }
  xhttp::Endpoint& ep = opts->down_ep;
  std::string addr;
  Str(d, "address", &addr);
  if (!DownloadTls(d, security, &ep) || !DownloadAddress(d, &ep)) {
    return false;
  }
  if (Lower(ep.alpn) == "h3") {
#if !defined(PCLI_HAS_H3)
    std::cerr << "xhttp downloadSettings h3 needs QUIC; cmake -DPCLI_ENABLE_QUIC=ON\n";
    return false;
#else
    if (!ep.tls || security == "reality") {
      std::cerr << "xhttp downloadSettings h3 needs tls (not reality)\n";
      return false;
    }
    ep.alpn = "h3";
#endif
  }
  const Json* xs = d.Get("xhttpSettings");
  if (xs == 0) {
    xs = d.Get("splithttpSettings");
  }
  Json empty;
  empty.type = Json::kObject;
  const Json& x = xs != 0 && xs->type == Json::kObject ? *xs : empty;
  std::string host;
  std::string path;
  std::string mode;
  Json holder;
  const Json* extra = 0;
  if (!Str(x, "host", &host) || !Str(x, "path", &path) || !Str(x, "mode", &mode) ||
      !ExtraObject(x.Get("extra"), &holder, &extra)) {
    return false;
  }
  xhttp::Settings& s = opts->down;
  if (!ParseFields(extra != 0 ? *extra : x, mode.empty() ? std::string("auto") : mode, false, opts, &s)) {
    return false;
  }
  // Host 优先级：host > serverName > address（同 Xray dialer）。
  s.host = !host.empty() ? host : (!ep.sni.empty() ? ep.sni : addr);
  NormalizePath(path, &s);
  opts->has_download = true;
  return true;
}

}  // namespace

bool LoadXhttp(const OutboundDraft& draft, Proxy* ob) {
  std::string mode = draft.xhttp_mode.empty() ? std::string("auto") : draft.xhttp_mode;
  static const char* const kModes[] = {"auto", "packet-up", "stream-up", "stream-one", 0};
  if (!OneOf(mode, kModes)) {
    std::cerr << "xhttp mode must be auto, stream-one, stream-up or packet-up\n";
    return false;
  }
  Json holder;
  const Json* extra = 0;
  if (!ExtraObject(draft.xhttp_extra.get(), &holder, &extra)) {
    return false;
  }
  std::shared_ptr<xhttp::Opts> opts = std::make_shared<xhttp::Opts>();
  // 同 Xray：ALPN 恰好为 h3 才走 HTTP/3，REALITY 不行。
  if (Lower(draft.alpn) == "h3") {
#if !defined(PCLI_HAS_H3)
    std::cerr << "xhttp h3 needs QUIC; cmake -DPCLI_ENABLE_QUIC=ON\n";
    return false;
#else
    if (draft.has_reality || !ob->tls) {
      std::cerr << "xhttp h3 needs tls (not reality)\n";
      return false;
    }
    opts->up_h3 = true;
#endif
  }
  Json empty;
  empty.type = Json::kObject;
  if (!ParseFields(extra != 0 ? *extra : empty, mode, true, opts.get(), &opts->up)) {
    return false;
  }
  if (mode == "auto") {
    // 同 Xray：REALITY 用 stream-one（有 downloadSettings 时 stream-up），其余 packet-up。
    mode = draft.has_reality ? (opts->has_download ? "stream-up" : "stream-one") : "packet-up";
  }
  opts->up.host = ob->host;
  NormalizePath(ob->path, &opts->up);
  ob->xhttp_mode = mode;
  ob->xhttp_opts = opts;
  return true;
}

}  // namespace route
}  // namespace pcli
