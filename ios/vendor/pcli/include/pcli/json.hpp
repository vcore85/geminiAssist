#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace pcli {
namespace json {

/// 手写 JSON 值。数字只认整数（可带负号），原文放在 text。
struct Json {
  enum Type { kNull = 0, kBool = 1, kString = 2, kArray = 3, kObject = 4, kNumber = 5 };
  Type type;
  bool flag;
  std::string text;
  std::vector<Json> arr;
  std::vector<std::pair<std::string, Json> > obj;
  Json() : type(kNull), flag(false) {}

  const Json* Get(const std::string& key) const {
    for (std::size_t i = 0; i < obj.size(); ++i) {
      if (obj[i].first == key) {
        return &obj[i].second;
      }
    }
    return 0;
  }
};

/// 深度上限 16。不认小数和 \\u 转义（配置文件用不到）。
class Parser {
 public:
  explicit Parser(const std::string& text) : text_(text), i_(0), depth_(0), ok_(true) {}

  bool Parse(Json* out);

 private:
  void Skip();
  bool Value(Json* out);
  bool Literal(const char* word);
  bool Number(Json* out);
  bool Bool(Json* out);
  bool String(std::string* out);
  bool Object(Json* out);
  bool Array(Json* out);

  std::string text_;
  std::size_t i_;
  int depth_;
  bool ok_;
};

/// 把 s 作为 JSON 字符串（含两端引号）追加到 out。控制字符转 \\u00XX。
void AppendQuoted(std::string* out, const std::string& s);

/// 顺序写 JSON：自动补逗号。调用方保证 Begin/End 成对。
class Writer {
 public:
  Writer() : first_(true) {}

  void BeginObject() { Sep(); out_.push_back('{'); first_ = true; }
  void EndObject() { out_.push_back('}'); first_ = false; }
  void BeginArray() { Sep(); out_.push_back('['); first_ = true; }
  void EndArray() { out_.push_back(']'); first_ = false; }
  /// 写键名；下一次值不再补逗号。
  void Key(const std::string& k);
  void Str(const std::string& v) { Sep(); AppendQuoted(&out_, v); }
  void Int(std::int64_t v);
  void Uint(std::uint64_t v);
  void Bool(bool v) { Sep(); out_ += v ? "true" : "false"; }
  void Null() { Sep(); out_ += "null"; }
  /// 已经是合法 JSON 的片段。
  void Raw(const std::string& v) { Sep(); out_ += v; }

  const std::string& Out() const { return out_; }
  std::string Take() { std::string s; s.swap(out_); first_ = true; return s; }

 private:
  void Sep() {
    if (!first_) {
      out_.push_back(',');
    }
    first_ = false;
  }

  std::string out_;
  bool first_;
};

}  // namespace json
}  // namespace pcli
