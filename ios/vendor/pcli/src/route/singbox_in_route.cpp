// sing-box route（rules / rule_set / final）→ pcli 顶层 rules 与 route。
#include "singbox_in.hpp"

#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace singbox {
namespace in {

using namespace util;

namespace {

/// 原样带到每条展开规则上的条件键（pcli 规则与 sing-box 同名同语法）。
const char* const kCondKeys[] = {"port",        "port_range",        "source_ip_cidr",
                                 "source_port", "source_port_range", "source_ip_is_private",
                                 "network"};

/// 有这些键的规则 pcli 无法等价表达，整条跳过。
const char* const kSkipKeys[] = {"process_name", "process_path",    "process_path_regex",
                                 "package_name", "user",            "user_id",
                                 "auth_user",    "wifi_ssid",       "wifi_bssid",
                                 "network_type", "network_is_expensive", "network_is_constrained",
                                 "rule_set_ip_cidr_match_source", "ip_version", "query_type",
                                 "client",       "source_geoip",    "outbound"};

/// 去掉后只剩部分目的值的键（值丢弃，其余照常）。
const char* const kDropKeys[] = {"domain_keyword", "domain_regex", "geosite", "geoip"};

std::string RejectTag(InCtx* c) {
  if (c->reject_tag.empty()) {
    c->reject_tag = "pcli-reject";
    c->outbounds.arr.push_back(RejectOut(c->reject_tag));
  }
  return c->reject_tag;
}

/// 拷条件键；protocol 只留 pcli 认的。返回 false 表示整条要跳过（已 warn）。
bool CopyConds(const Json& rule, Json* base, InCtx* c, const std::string& label) {
  for (std::size_t i = 0; i < sizeof(kCondKeys) / sizeof(kCondKeys[0]); ++i) {
    const Json* v = rule.Get(kCondKeys[i]);
    if (v == 0) {
      continue;
    }
    if (std::string(kCondKeys[i]) == "source_ip_cidr") {
      std::vector<std::string> keep;
      const std::vector<std::string> all = List(rule, kCondKeys[i]);
      for (std::size_t k = 0; k < all.size(); ++k) {
        // IPv6 三期：v6 源网段照收（pcli 按 v6 客户端原地址匹配）。
        if (IsCidr4(all[k]) || all[k].find(':') != std::string::npos) {
          keep.push_back(all[k]);
        }
      }
      if (keep.empty()) {
        Warn(c, label + ": source_ip_cidr has no usable CIDR, rule skipped");
        return false;
      }
      Put(base, kCondKeys[i], StrArr(keep));
      continue;
    }
    Put(base, kCondKeys[i], *v);
  }
  const std::vector<std::string> protos = List(rule, "protocol");
  std::vector<std::string> keep;
  for (std::size_t i = 0; i < protos.size(); ++i) {
    if (protos[i] == "tls" || protos[i] == "http" || protos[i] == "quic" || protos[i] == "dns") {
      keep.push_back(protos[i]);
    }
  }
  if (!protos.empty() && keep.empty()) {
    Warn(c, label + ": protocol " + protos[0] + " not supported (tls/http/quic/dns), rule skipped");
    return false;
  }
  if (!keep.empty()) {
    Put(base, "protocol", StrArr(keep));
  }
  return true;
}

void PushRule(const Json& base, const std::string& type, const std::string& value, InCtx* c) {
  Json r = base;
  Put(&r, "type", Str(type));
  if (!value.empty()) {
    Put(&r, "value", Str(value));
  }
  c->rules.arr.push_back(r);
}

/// 目的匹配器逐值展开（同一条里是"或"）；全被丢掉时整条跳过，不能变成全匹配。
void ExpandRule(const Json& rule, const Json& base, InCtx* c, const std::string& label) {
  std::size_t dest = 0;
  std::size_t emitted = 0;
  const std::vector<std::string> domains = List(rule, "domain");
  for (std::size_t i = 0; i < domains.size(); ++i, ++dest, ++emitted) {
    PushRule(base, "DOMAIN", domains[i], c);
  }
  const std::vector<std::string> suffixes = List(rule, "domain_suffix");
  for (std::size_t i = 0; i < suffixes.size(); ++i, ++dest, ++emitted) {
    PushRule(base, "DOMAIN-SUFFIX", suffixes[i], c);
  }
  std::vector<std::string> cidrs = List(rule, "ip_cidr");
  if (Flag(rule, "ip_is_private", false)) {
    for (std::size_t i = 0; i < sizeof(kPrivate4) / sizeof(kPrivate4[0]); ++i) {
      cidrs.push_back(kPrivate4[i]);
    }
  }
  for (std::size_t i = 0; i < cidrs.size(); ++i, ++dest) {
    if (!IsCidr4(cidrs[i])) {
      continue;
    }
    PushRule(base, "IP-CIDR", cidrs[i].find('/') == std::string::npos ? cidrs[i] + "/32" : cidrs[i],
             c);
    ++emitted;
  }
  const std::vector<std::string> sets = List(rule, "rule_set");
  if (!sets.empty()) {
    Json r = base;
    Put(&r, "rule_set", StrArr(sets));
    c->rules.arr.push_back(r);
    ++dest;
    ++emitted;
  }
  for (std::size_t i = 0; i < sizeof(kDropKeys) / sizeof(kDropKeys[0]); ++i) {
    if (rule.Get(kDropKeys[i]) != 0) {
      Warn(c, label + ": " + kDropKeys[i] + " not supported, values dropped");
      ++dest;
    }
  }
  if (dest == 0) {
    PushRule(base, "MATCH", std::string(), c);
  } else if (emitted == 0) {
    Warn(c, label + ": nothing pcli can match is left, rule skipped");
  }
}

/// hijack-dns：入站是 direct 时把它的监听地址给 dns.listen。
void HijackDns(const Json& rule, InCtx* c, const std::string& label) {
  const std::vector<std::string> ins = List(rule, "inbound");
  for (std::size_t i = 0; i < ins.size(); ++i) {
    for (std::size_t k = 0; k < c->direct_in.size(); ++k) {
      if (c->direct_in[k].first == ins[i] && !c->direct_in[k].second.empty()) {
        Put(&c->dns, "listen", Str(c->direct_in[k].second));
        return;
      }
    }
  }
  Warn(c, label + ": hijack-dns only maps a direct inbound to dns.listen; TUN DNS is not hijacked");
}

void MapRule(const Json& rule, InCtx* c, std::size_t idx) {
  const std::string label = "route.rules[" + std::to_string(idx) + "]";
  std::string action = Text(rule, "action");
  std::string outbound = Text(rule, "outbound");
  if (action.empty()) {
    action = Contains(c->dns_outs, outbound) ? "hijack-dns" : "route";
  }
  if (Text(rule, "type") == "logical" || Flag(rule, "invert", false)) {
    Warn(c, label + ": logical / invert rules not supported, skipped");
    return;
  }
  if (action == "hijack-dns") {
    HijackDns(rule, c, label);
    return;
  }
  if (action == "sniff") {
    // sing-box 的 sniff 动作只拿嗅探出的域名来匹配规则，不改写目的地址。
    Put(&c->route, "sniff", Bool(true));
    if (c->route.Get("sniff_override_destination") == 0) {
      Put(&c->route, "sniff_override_destination", Bool(false));
    }
    return;
  }
  if (rule.Get("clash_mode") != 0) {
    // pcli 的 clash 模式在规则之前判断，不需要这类规则。
    return;
  }
  if (action == "reject") {
    outbound = RejectTag(c);
  } else if (action != "route") {
    Warn(c, label + ": action " + action + " not supported, skipped");
    return;
  }
  for (std::size_t i = 0; i < sizeof(kSkipKeys) / sizeof(kSkipKeys[0]); ++i) {
    if (rule.Get(kSkipKeys[i]) != 0 && std::string(kSkipKeys[i]) != "outbound") {
      Warn(c, label + ": " + kSkipKeys[i] + " not supported, rule skipped");
      return;
    }
  }
  if (rule.Get("inbound") != 0) {
    Warn(c, label + ": inbound condition ignored (applies to all inbounds)");
  }
  Json base = Obj();
  Put(&base, "outbound", Str(outbound));
  if (!CopyConds(rule, &base, c, label)) {
    return;
  }
  ExpandRule(rule, base, c, label);
}

Json InlineRuleSet(const Json& item, InCtx* c, const std::string& tag) {
  Json o = Obj();
  Put(&o, "type", Str("inline"));
  Put(&o, "tag", Str(tag));
  Json rules = Arr();
  const Json* list = item.Get("rules");
  for (std::size_t i = 0; list != 0 && list->type == Json::kArray && i < list->arr.size(); ++i) {
    const Json& r = list->arr[i];
    const char* const keys[] = {"domain", "domain_suffix", "domain_keyword", "ip_cidr"};
    for (int k = 0; k < 4; ++k) {
      const std::vector<std::string> v = List(r, keys[k]);
      for (std::size_t j = 0; j < v.size(); ++j) {
        if (k == 3 && !IsCidr4(v[j])) {
          continue;
        }
        Json e = Obj();
        Put(&e, "type", Str(keys[k]));
        Put(&e, "value", Str(v[j]));
        rules.arr.push_back(e);
      }
    }
    if (r.Get("domain_regex") != 0 || r.Get("port") != 0) {
      Warn(c, "rule_set " + tag + ": only domain / domain_suffix / domain_keyword / ip_cidr are kept");
    }
  }
  Put(&o, "rules", rules);
  return o;
}

void MapRuleSets(const Json& route, InCtx* c) {
  const Json* sets = route.Get("rule_set");
  if (sets == 0 || sets->type != Json::kArray) {
    return;
  }
  Json out = Arr();
  for (std::size_t i = 0; i < sets->arr.size(); ++i) {
    const Json& item = sets->arr[i];
    const std::string tag = Text(item, "tag");
    const std::string type = Text(item, "type");
    if (type == "inline") {
      out.arr.push_back(InlineRuleSet(item, c, tag));
      continue;
    }
    if (Text(item, "format") == "source") {
      Warn(c, "rule_set " + tag + ": source (JSON) format not readable by pcli; needs a .srs");
    }
    std::string path = Text(item, "path");
    if (type == "remote" && path.empty()) {
      path = "resources/" + tag + ".srs";
      if (!c->warned_url) {
        c->warned_url = true;
        Warn(c, "remote rule_set url is not downloaded by pcli; files are read from "
                "resources/<tag>.srs (WebUI updates them)");
      }
    }
    Json o = Obj();
    Put(&o, "type", Str("remote"));
    Put(&o, "tag", Str(tag));
    PutStr(&o, "path", path);
    out.arr.push_back(o);
  }
  Put(&c->route, "rule_set", out);
}

}  // namespace

void MapRoute(const Json& in, InCtx* c) {
  const Json* route = in.Get("route");
  if (route == 0 || route->type != Json::kObject) {
    return;
  }
  PutStr(&c->route, "final", Text(*route, "final"));
  MapRuleSets(*route, c);
  const Json* rules = route->Get("rules");
  for (std::size_t i = 0; rules != 0 && rules->type == Json::kArray && i < rules->arr.size();
       ++i) {
    MapRule(rules->arr[i], c, i);
  }
  if (route->Get("find_process") != 0 && Flag(*route, "find_process", false)) {
    Warn(c, "route.find_process ignored");
  }
}

}  // namespace in
}  // namespace singbox
}  // namespace route
}  // namespace pcli
