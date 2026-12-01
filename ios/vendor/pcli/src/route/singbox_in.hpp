#pragma once

// sing-box → pcli 翻译的内部声明（只给 singbox_in*.cpp 用）。

#include "singbox_util.hpp"

#include <string>
#include <utility>
#include <vector>

namespace pcli {
namespace route {
namespace singbox {
namespace in {

using json::Json;

/// 和 table 的 source_ip_is_private 同一张表。
extern const char* const kPrivate4[6];

struct InCtx {
  std::vector<std::string>* warns;
  Json inbound;
  Json route;
  Json dns;
  Json rules;
  Json outbounds;
  /// direct 类型入站（DNS 入口候选）：tag 和 "IP:PORT"。
  std::vector<std::pair<std::string, std::string> > direct_in;
  /// type=dns 的旧式出站 tag（规则指向它等于 hijack-dns）。
  std::vector<std::string> dns_outs;
  std::string reject_tag;
  bool warned_url;
  InCtx()
      : warns(0), inbound(util::Obj()), route(util::Obj()), dns(util::Obj()), rules(util::Arr()),
        outbounds(util::Arr()), warned_url(false) {}
};

inline void Warn(InCtx* c, const std::string& m) { c->warns->push_back(m); }

bool Contains(const std::vector<std::string>& v, const std::string& s);
Json RejectOut(const std::string& tag);

void MapLog(const Json& in, Json* out);
void MapInbounds(const Json& in, InCtx* c);
void MapOutbounds(const Json& in, InCtx* c);
/// route.final / rule_set / rules → c->route / c->rules（会用到 MapInbounds 记下的 direct 入站）。
void MapRoute(const Json& in, InCtx* c);
/// dns.servers / rules / final → c->dns（china / remote 两个 IPv4 上游）。
void MapDns(const Json& in, InCtx* c);
/// experimental.clash_api / v2ray_api 原样带过去。
void MapExperimental(const Json& in, Json* out, InCtx* c);

}  // namespace in
}  // namespace singbox
}  // namespace route
}  // namespace pcli
