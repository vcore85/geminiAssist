// sing-box 兼容入口：识别、sing-box → pcli 的总装、JSON 输出。
#include "pcli/route/singbox.hpp"

#include "singbox_in.hpp"

#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace singbox {

using json::Json;
using namespace util;

bool LooksLikeSingbox(const Json& root) {
  if (root.type != Json::kObject) {
    return false;
  }
  const Json* ins = root.Get("inbounds");
  const Json* eps = root.Get("endpoints");
  if ((ins != 0 && ins->type == Json::kArray) || (eps != 0 && eps->type == Json::kArray)) {
    return true;
  }
  const Json* route = root.Get("route");
  if (route != 0 && route->type == Json::kObject && route->Get("rules") != 0) {
    return true;
  }
  const Json* obs = root.Get("outbounds");
  for (std::size_t i = 0; obs != 0 && obs->type == Json::kArray && i < obs->arr.size(); ++i) {
    if (obs->arr[i].Get("tag") != 0 && obs->arr[i].Get("name") == 0 &&
        Text(obs->arr[i], "type") != "tcpmesh") {
      return true;
    }
  }
  return false;
}

bool ToPcli(const Json& in, Json* out, std::vector<std::string>* warns) {
  if (in.type != Json::kObject || out == 0 || warns == 0) {
    return false;
  }
  const Json* obs = in.Get("outbounds");
  if (obs != 0 && obs->type != Json::kArray) {
    warns->push_back("outbounds must be an array");
    return false;
  }
  in::InCtx c;
  c.warns = warns;
  *out = Obj();
  in::MapLog(in, out);
  in::MapInbounds(in, &c);
  in::MapOutbounds(in, &c);
  in::MapRoute(in, &c);
  in::MapDns(in, &c);
  // 原生 inbound（pcli 专有调优：workers、netstack_* 等）与 inbounds 并存时键优先。
  const Json* native = in.Get("inbound");
  if (native != 0 && native->type == Json::kObject) {
    for (std::size_t i = 0; i < native->obj.size(); ++i) {
      Put(&c.inbound, native->obj[i].first, native->obj[i].second);
    }
  }
  if (!c.inbound.obj.empty()) {
    Put(out, "inbound", c.inbound);
  }
  if (!c.dns.obj.empty()) {
    Put(out, "dns", c.dns);
  }
  Put(out, "outbounds", c.outbounds);
  if (!c.route.obj.empty()) {
    Put(out, "route", c.route);
  }
  if (!c.rules.arr.empty()) {
    Put(out, "rules", c.rules);
  }
  in::MapExperimental(in, out, &c);
  const Json* observatory = in.Get("observatory");
  if (observatory != 0 && observatory->type == Json::kObject) {
    Put(out, "observatory", *observatory);
  }
  const Json* burst = in.Get("burstObservatory");
  if (burst == 0) {
    burst = in.Get("burst_observatory");
  }
  if (burst != 0 && burst->type == Json::kObject) {
    Put(out, "burstObservatory", *burst);
  }
  return true;
}

bool ParseAny(const std::string& text, Json* root, std::vector<std::string>* warns,
              bool* is_singbox) {
  Json raw;
  json::Parser parser(text);
  if (!parser.Parse(&raw) || raw.type != Json::kObject) {
    return false;
  }
  *is_singbox = LooksLikeSingbox(raw);
  if (!*is_singbox) {
    *root = raw;
    return true;
  }
  return ToPcli(raw, root, warns);
}

namespace {

void DumpTo(const Json& v, int depth, std::string* out) {
  const std::string pad(static_cast<std::size_t>(depth + 1) * 2, ' ');
  const std::string end_pad(static_cast<std::size_t>(depth) * 2, ' ');
  switch (v.type) {
    case Json::kNull:
      *out += "null";
      return;
    case Json::kBool:
      *out += v.flag ? "true" : "false";
      return;
    case Json::kNumber:
      *out += v.text;
      return;
    case Json::kString:
      json::AppendQuoted(out, v.text);
      return;
    case Json::kArray:
      if (v.arr.empty()) {
        *out += "[]";
        return;
      }
      *out += "[\n";
      for (std::size_t i = 0; i < v.arr.size(); ++i) {
        *out += pad;
        DumpTo(v.arr[i], depth + 1, out);
        *out += i + 1 < v.arr.size() ? ",\n" : "\n";
      }
      *out += end_pad + "]";
      return;
    case Json::kObject:
      if (v.obj.empty()) {
        *out += "{}";
        return;
      }
      *out += "{\n";
      for (std::size_t i = 0; i < v.obj.size(); ++i) {
        *out += pad;
        json::AppendQuoted(out, v.obj[i].first);
        *out += ": ";
        DumpTo(v.obj[i].second, depth + 1, out);
        *out += i + 1 < v.obj.size() ? ",\n" : "\n";
      }
      *out += end_pad + "}";
      return;
  }
}

void CompactTo(const Json& v, std::string* out) {
  switch (v.type) {
    case Json::kNull:
      *out += "null";
      return;
    case Json::kBool:
      *out += v.flag ? "true" : "false";
      return;
    case Json::kNumber:
      *out += v.text;
      return;
    case Json::kString:
      json::AppendQuoted(out, v.text);
      return;
    case Json::kArray:
      *out += "[";
      for (std::size_t i = 0; i < v.arr.size(); ++i) {
        *out += i == 0 ? "" : ",";
        CompactTo(v.arr[i], out);
      }
      *out += "]";
      return;
    case Json::kObject:
      *out += "{";
      for (std::size_t i = 0; i < v.obj.size(); ++i) {
        *out += i == 0 ? "" : ",";
        json::AppendQuoted(out, v.obj[i].first);
        *out += ":";
        CompactTo(v.obj[i].second, out);
      }
      *out += "}";
      return;
  }
}

}  // namespace

std::string DumpCompact(const Json& v) {
  std::string out;
  CompactTo(v, &out);
  out += "\n";
  return out;
}

std::string Dump(const Json& v) {
  std::string out;
  DumpTo(v, 0, &out);
  out += "\n";
  return out;
}

}  // namespace singbox
}  // namespace route
}  // namespace pcli
