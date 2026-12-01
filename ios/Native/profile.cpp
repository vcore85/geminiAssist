#include "profile.hpp"
#include "pcli/json.hpp"

#include <initializer_list>
#include <set>
#include <map>
#include <functional>
#include <vector>
#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace ga {
thread_local const char* profile_error = nullptr;
thread_local bool checking = false;
std::string ca_file;
std::string proxy_username;
std::string proxy_password;

bool Authenticate(const std::string& username, const std::string& password) {
  return !proxy_password.empty() && username.size() == proxy_username.size() && password.size() == proxy_password.size() &&
         CRYPTO_memcmp(username.data(), proxy_username.data(), username.size()) == 0 &&
         CRYPTO_memcmp(password.data(), proxy_password.data(), password.size()) == 0;
}
bool AuthenticateBasic(const std::string& encoded) {
  if (encoded.empty() || encoded.size() > 512 || encoded.size() % 4) return false;
  std::vector<unsigned char> decoded(encoded.size());
  int size = EVP_DecodeBlock(decoded.data(), reinterpret_cast<const unsigned char*>(encoded.data()), static_cast<int>(encoded.size()));
  if (size < 0) return false;
  if (encoded.back() == '=') --size;
  if (encoded.size() > 1 && encoded[encoded.size() - 2] == '=') --size;
  if (size < 0) return false;
  const std::string value(reinterpret_cast<const char*>(decoded.data()), static_cast<std::size_t>(size));
  const auto separator = value.find(':');
  return separator != std::string::npos && Authenticate(value.substr(0, separator), value.substr(separator + 1));
}

namespace {
using pcli::json::Json;
using Keys = std::initializer_list<const char*>;

bool IsOne(const std::string& v, Keys keys) {
  for (const char* k : keys) if (v == k) return true;
  return false;
}

bool Fields(const Json& item, Keys keys) {
  if (item.type != Json::kObject) return false;
  for (const auto& field : item.obj) if (!IsOne(field.first, keys)) return false;
  return true;
}

bool WellFormed(const Json& v) {
  if (v.type == Json::kString && v.text.find('\0') != std::string::npos) return false;
  if (v.type == Json::kObject) {
    std::set<std::string> seen;
    for (const auto& field : v.obj) {
      if (field.first.find('\0') != std::string::npos ||
          !seen.insert(field.first).second || !WellFormed(field.second)) return false;
    }
  } else if (v.type == Json::kArray) {
    for (const auto& item : v.arr) if (!WellFormed(item)) return false;
  }
  return true;
}

const char* ValidateOutbound(const Json& item) {
  const Json* t = item.Get("type");
  if (!t || t->type != Json::kString) return "Missing outbound type";
  if (item.Get("reality")) return "REALITY is unsupported by the iOS core";
  if (item.Get("detour")) return "Detour chains are unsupported by this iOS port";
  if (item.Get("utls") || item.Get("fingerprint") || item.Get("client-fingerprint") ||
      item.Get("client_fingerprint")) return "TLS fingerprint overrides are unsupported";
  if (const Json* insecure = item.Get("insecure")) {
    if (insecure->type != Json::kBool || insecure->flag) return "Insecure TLS is not permitted";
  }
  const auto& type = t->text;
  bool valid = false;
  if (IsOne(type, {"direct", "reject"})) {
    valid = Fields(item, {"name", "type"});
  } else if (IsOne(type, {"socks5", "http", "ss2022"})) {
    valid = Fields(item, {"name", "type", "server", "port", "username", "password",
                          "network", "transport", "detour", "tls", "insecure", "method"});
    if (type != "ss2022" && item.Get("method")) valid = false;
    if (type == "ss2022" && item.Get("username")) valid = false;
  } else if (IsOne(type, {"vless", "vmess", "trojan", "anytls"})) {
    valid = Fields(item, {"name", "type", "server", "port", "uuid", "password", "alpn", "detour",
                          "network", "transport", "path", "host", "sni", "tls", "insecure",
                          "flow", "packet_encoding", "packetEncoding", "security", "alterId", "alterID"});
    if (type != "vless" && (item.Get("packet_encoding") || item.Get("packetEncoding"))) valid = false;
    if (type != "vmess" && (item.Get("security") || item.Get("alterId") || item.Get("alterID"))) valid = false;
    if (type != "vless" && item.Get("flow")) valid = false;
    const Json* tls = item.Get("tls");
    if (type == "trojan" && (!tls || tls->type != Json::kBool || !tls->flag))
      return "Trojan requires verified TLS (tls: true)";
    if (type == "anytls" && tls && (tls->type != Json::kBool || !tls->flag))
      return "AnyTLS requires verified TLS";
    if ((type == "trojan" || type == "anytls") && item.Get("uuid")) valid = false;
    if ((type == "vmess" || type == "vless") && item.Get("password")) valid = false;
  } else if (IsOne(type, {"urltest", "selector", "balancer"})) {
    valid = Fields(item, {"name", "type", "outbounds", "url", "interval", "tolerance",
                          "default", "fallback", "fallbackTag", "strategy", "selector", "extra"});
  } else {
    return "Unsupported outbound protocol (check native capabilities)";
  }
  if (!valid) return "Unknown or unsupported outbound option";
  if ((item.Get("network") && item.Get("transport")) ||
      (item.Get("packet_encoding") && item.Get("packetEncoding")) ||
      (item.Get("alterId") && item.Get("alterID"))) return "Conflicting outbound options";
  const Json* wire = item.Get("network");
  if (!wire) wire = item.Get("transport");
  if (wire && (wire->type != Json::kString || !IsOne(wire->text, {"tcp", "ws", "grpc"})))
    return "Unsupported outbound transport (only TCP, WS and gRPC)";
  if (wire && wire->text != "tcp" && !IsOne(type, {"vless", "vmess", "trojan"}))
    return "WS and gRPC require VLESS, VMess or Trojan";
  const Json* tls = item.Get("tls");
  if (tls && tls->type != Json::kBool) return "TLS must be a boolean";
  const bool has_tls = (tls && tls->flag) || type == "anytls";
  if (item.Get("sni") && !has_tls) return "SNI requires TLS";
  if (const Json* alpn = item.Get("alpn")) {
    if (!has_tls || !wire || alpn->type != Json::kString ||
        !((wire->text == "grpc" && alpn->text == "h2") ||
          (wire->text == "ws" && alpn->text == "http/1.1")))
      return "Custom ALPN is unsupported by this transport";
  }
  for (const char* key : {"name", "server", "uuid", "password", "username", "alpn", "detour",
                          "path", "host", "sni", "flow", "packet_encoding", "packetEncoding", "security", "method"}) {
    const Json* field = item.Get(key);
    if (field && (field->type != Json::kString || field->text.find_first_of("\r\n") != std::string::npos))
      return "Invalid outbound field";
  }
  if (item.Get("host") && (!wire || wire->text != "ws")) return "WS host requires WS transport";
  if (item.Get("path") && (!wire || wire->text == "tcp")) return "Transport path requires WS or gRPC";
  return nullptr;
}
}  // namespace

const char* Validate(const Json& root) {
  if (!WellFormed(root)) return "Invalid or duplicate JSON field";
  if (!Fields(root, {"inbound", "outbounds", "route", "dns", "log", "gemini_auth"}))
    return "Unsupported root option: rules, rule files and external resources are not supported on iOS";
  const Json* auth = root.Get("gemini_auth");
  if (!auth || !Fields(*auth, {"username", "password"})) return "Instance authentication is required";
  const Json* username = auth->Get("username");
  const Json* password = auth->Get("password");
  if (!username || !password || username->type != Json::kString || password->type != Json::kString ||
      username->text.empty() || username->text.size() > 64 || password->text.size() < 32 || password->text.size() > 128 ||
      username->text.find_first_of(":\r\n") != std::string::npos || password->text.find_first_of("\r\n") != std::string::npos)
    return "Invalid instance authentication";
  const Json* in = root.Get("inbound");
  if (!in || !Fields(*in, {"mixed_listen", "mixed_max_conn", "mixed_select_outbound"}))
    return "Only a loopback Mixed inbound is supported";
  const Json* listen = in->Get("mixed_listen");
  if (!listen || listen->type != Json::kString || listen->text.compare(0, 10, "127.0.0.1:") != 0)
    return "Mixed must listen on 127.0.0.1";
  if (const Json* select = in->Get("mixed_select_outbound"))
    if (select->type != Json::kBool || select->flag) return "Inbound outbound selection is disabled on iOS";
  if (const Json* log = root.Get("log")) {
    if (!Fields(*log, {"level"})) return "Only an inline log level is supported";
    const Json* level = log->Get("level");
    if (level && (level->type != Json::kString || !IsOne(level->text, {"error", "warn", "info", "debug", "silent", "none"})))
      return "Invalid log level";
  }
  if (const Json* dns = root.Get("dns")) {
    if (!Fields(*dns, {"mode"})) return "Only system DNS is supported";
    if (const Json* mode = dns->Get("mode"))
      if (mode->type != Json::kString || mode->text != "system") return "Only system DNS is supported";
  }
  const Json* route = root.Get("route");
  if (!route || !Fields(*route, {"final"})) return "An explicit route.final is required; rules are unsupported";
  const Json* final = route->Get("final");
  if (!final || final->type != Json::kString || final->text.empty()) return "route.final must be a nonempty outbound name";
  const Json* outs = root.Get("outbounds");
  if (!outs || outs->type != Json::kArray || outs->arr.empty() || outs->arr.size() > 256)
    return "Configuration requires 1–256 outbounds";
  std::map<std::string, const Json*> names;
  for (const auto& item : outs->arr) {
    if (const char* error = ValidateOutbound(item)) return error;
    const Json* name = item.Get("name");
    if (!name || name->type != Json::kString || name->text.empty() || name->text.size() > 128 || !names.emplace(name->text, &item).second)
      return "Outbound names must be nonempty and unique";
  }
  if (!names.count(final->text)) return "route.final references an unknown outbound";
  std::map<std::string, std::vector<std::string>> edges;
  for (const auto& pair : names) {
    const Json& item = *pair.second;
    if (const Json* detour = item.Get("detour")) {
      if (detour->type != Json::kString || !names.count(detour->text)) return "Unknown detour outbound";
      edges[pair.first].push_back(detour->text);
    }
    const std::string type = item.Get("type")->text;
    if (IsOne(type, {"selector", "urltest", "balancer"})) {
      const Json* members = item.Get("outbounds");
      if (!members || members->type != Json::kArray || members->arr.empty() || members->arr.size() > 256)
        return "Groups require an explicit nonempty outbound list";
      std::set<std::string> selected;
      for (const auto& member : members->arr) {
        if (member.type != Json::kString || !names.count(member.text) || !selected.insert(member.text).second)
          return "Group references unknown or duplicate outbound";
        edges[pair.first].push_back(member.text);
      }
      for (const char* key : {"default", "fallback", "fallbackTag"}) {
        if (const Json* value = item.Get(key))
          if (value->type != Json::kString || !selected.count(value->text)) return "Group default/fallback must name a member";
      }
    }
  }
  std::map<std::string, int> color;
  std::function<bool(const std::string&)> visit = [&](const std::string& name) {
    if (color[name] == 1) return false;
    if (color[name] == 2) return true;
    color[name] = 1;
    for (const auto& next : edges[name]) if (!visit(next)) return false;
    color[name] = 2;
    return true;
  };
  for (const auto& pair : names) if (!visit(pair.first)) return "Cyclic outbound graph";
  if (!checking) { proxy_username = username->text; proxy_password = password->text; }
  return nullptr;
}
}  // namespace ga
