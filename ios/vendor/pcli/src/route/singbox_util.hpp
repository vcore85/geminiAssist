#pragma once

// sing-box ↔ pcli 翻译共用的 JSON 树小工具（只给 singbox_*.cpp 用）。

#include "pcli/json.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace singbox {
namespace util {

using json::Json;

inline Json Str(const std::string& s) {
  Json j;
  j.type = Json::kString;
  j.text = s;
  return j;
}

inline Json Num(long long v) {
  Json j;
  j.type = Json::kNumber;
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%lld", v);
  j.text = buf;
  return j;
}

/// 数字原文照抄（解析器只认非负整数，text 就是十进制）。
inline Json NumText(const std::string& text) {
  Json j;
  j.type = Json::kNumber;
  j.text = text;
  return j;
}

inline Json Bool(bool v) {
  Json j;
  j.type = Json::kBool;
  j.flag = v;
  return j;
}

inline Json Obj() {
  Json j;
  j.type = Json::kObject;
  return j;
}

inline Json Arr() {
  Json j;
  j.type = Json::kArray;
  return j;
}

/// 设键（已有则替换）。
inline void Put(Json* o, const std::string& k, const Json& v) {
  for (std::size_t i = 0; i < o->obj.size(); ++i) {
    if (o->obj[i].first == k) {
      o->obj[i].second = v;
      return;
    }
  }
  o->obj.push_back(std::make_pair(k, v));
}

inline void PutStr(Json* o, const std::string& k, const std::string& v) {
  if (!v.empty()) {
    Put(o, k, Str(v));
  }
}

inline void Erase(Json* o, const std::string& k) {
  for (std::size_t i = 0; i < o->obj.size(); ++i) {
    if (o->obj[i].first == k) {
      o->obj.erase(o->obj.begin() + static_cast<std::ptrdiff_t>(i));
      return;
    }
  }
}

/// 字符串或数字的原文；其它类型返回空。
inline std::string Text(const Json& o, const std::string& k) {
  const Json* v = o.Get(k);
  if (v == 0 || (v->type != Json::kString && v->type != Json::kNumber)) {
    return std::string();
  }
  return v->text;
}

inline bool Flag(const Json& o, const std::string& k, bool def) {
  const Json* v = o.Get(k);
  return v != 0 && v->type == Json::kBool ? v->flag : def;
}

/// 字符串 / 数字，或它们的数组。
inline std::vector<std::string> List(const Json& o, const std::string& k) {
  std::vector<std::string> out;
  const Json* v = o.Get(k);
  if (v == 0) {
    return out;
  }
  if (v->type == Json::kString || v->type == Json::kNumber) {
    out.push_back(v->text);
  } else if (v->type == Json::kArray) {
    for (std::size_t i = 0; i < v->arr.size(); ++i) {
      if (v->arr[i].type == Json::kString || v->arr[i].type == Json::kNumber) {
        out.push_back(v->arr[i].text);
      }
    }
  }
  return out;
}

inline Json StrArr(const std::vector<std::string>& v) {
  Json a = Arr();
  for (std::size_t i = 0; i < v.size(); ++i) {
    a.arr.push_back(Str(v[i]));
  }
  return a;
}

inline bool IsIpv4(const std::string& s) {
  int dots = 0;
  int digits = 0;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '.') {
      if (digits == 0) {
        return false;
      }
      ++dots;
      digits = 0;
    } else if (s[i] >= '0' && s[i] <= '9' && digits < 3) {
      ++digits;
    } else {
      return false;
    }
  }
  return dots == 3 && digits > 0;
}

/// "a.b.c.d" 或 "a.b.c.d/n"（IPv4）。
inline bool IsCidr4(const std::string& s) {
  const std::size_t slash = s.find('/');
  return IsIpv4(slash == std::string::npos ? s : s.substr(0, slash));
}

}  // namespace util
}  // namespace singbox
}  // namespace route
}  // namespace pcli
