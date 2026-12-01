#include "pcli/json.hpp"

#include <cstdio>
#include <string>

namespace pcli {
namespace json {

bool Parser::Parse(Json* out) {
  Skip();
  if (!Value(out) || !ok_) {
    return false;
  }
  Skip();
  return i_ == text_.size();
}

void Parser::Skip() {
  while (i_ < text_.size()) {
    const char ch = text_[i_];
    if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') {
      break;
    }
    ++i_;
  }
}

bool Parser::Value(Json* out) {
  if (depth_ > 16 || i_ >= text_.size()) {
    ok_ = false;
    return false;
  }
  const char ch = text_[i_];
  if (ch == '{') {
    return Object(out);
  }
  if (ch == '[') {
    return Array(out);
  }
  if (ch == '"') {
    return String(&out->text) && (out->type = Json::kString, true);
  }
  if (ch == 't' || ch == 'f') {
    return Bool(out);
  }
  if (ch == 'n') {
    return Literal("null") && (out->type = Json::kNull, true);
  }
  if ((ch >= '0' && ch <= '9') || ch == '-') {
    return Number(out);
  }
  ok_ = false;
  return false;
}

bool Parser::Literal(const char* word) {
  const std::size_t n = std::char_traits<char>::length(word);
  if (text_.compare(i_, n, word) != 0) {
    ok_ = false;
    return false;
  }
  i_ += n;
  if (i_ < text_.size()) {
    const char next = text_[i_];
    if ((next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') ||
        (next >= '0' && next <= '9')) {
      ok_ = false;
      return false;
    }
  }
  return true;
}

bool Parser::Number(Json* out) {
  const std::size_t start = i_;
  if (text_[i_] == '-') {
    ++i_;  // 负整数（如 xmux.hKeepAlivePeriod: -1）；原文带 '-'，按无符号解析的字段自然报错
  }
  const std::size_t digits = i_;
  while (i_ < text_.size()) {
    const char ch = text_[i_];
    if (ch < '0' || ch > '9') {
      break;
    }
    ++i_;
  }
  if (i_ == digits) {
    ok_ = false;
    return false;
  }
  if (i_ < text_.size()) {
    const char next = text_[i_];
    if (next == '.' || next == 'e' || next == 'E') {
      ok_ = false;
      return false;
    }
  }
  out->type = Json::kNumber;
  out->text = text_.substr(start, i_ - start);
  return true;
}

bool Parser::Bool(Json* out) {
  if (Literal("true")) {
    out->type = Json::kBool;
    out->flag = true;
    return true;
  }
  ok_ = true;
  if (Literal("false")) {
    out->type = Json::kBool;
    out->flag = false;
    return true;
  }
  return false;
}

bool Parser::String(std::string* out) {
  if (i_ >= text_.size() || text_[i_] != '"') {
    ok_ = false;
    return false;
  }
  ++i_;
  out->clear();
  while (i_ < text_.size()) {
    const char ch = text_[i_++];
    if (ch == '"') {
      return true;
    }
    if (ch != '\\') {
      out->push_back(ch);
      continue;
    }
    if (i_ >= text_.size()) {
      ok_ = false;
      return false;
    }
    const char esc = text_[i_++];
    if (esc == '"' || esc == '\\' || esc == '/') {
      out->push_back(esc);
    } else if (esc == 'n') {
      out->push_back('\n');
    } else if (esc == 'r') {
      out->push_back('\r');
    } else if (esc == 't') {
      out->push_back('\t');
    } else if (esc == 'b') {
      out->push_back('\b');
    } else if (esc == 'f') {
      out->push_back('\f');
    } else if (esc == 'u') {
      if (i_ + 4 > text_.size()) {
        ok_ = false;
        return false;
      }
      unsigned cp = 0;
      for (int k = 0; k < 4; ++k) {
        const char h = text_[i_++];
        unsigned v = 0;
        if (h >= '0' && h <= '9') {
          v = static_cast<unsigned>(h - '0');
        } else if (h >= 'a' && h <= 'f') {
          v = static_cast<unsigned>(h - 'a' + 10);
        } else if (h >= 'A' && h <= 'F') {
          v = static_cast<unsigned>(h - 'A' + 10);
        } else {
          ok_ = false;
          return false;
        }
        cp = (cp << 4) | v;
      }
      if (cp < 0x80u) {
        out->push_back(static_cast<char>(cp));
      } else if (cp < 0x800u) {
        out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
      } else {
        out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
      }
    } else {
      ok_ = false;
      return false;
    }
  }
  ok_ = false;
  return false;
}

bool Parser::Object(Json* out) {
  ++depth_;
  ++i_;
  out->type = Json::kObject;
  Skip();
  if (i_ < text_.size() && text_[i_] == '}') {
    ++i_;
    --depth_;
    return true;
  }
  while (ok_ && i_ < text_.size()) {
    std::string key;
    Json child;
    if (!String(&key)) {
      return false;
    }
    Skip();
    if (i_ >= text_.size() || text_[i_] != ':') {
      ok_ = false;
      return false;
    }
    ++i_;
    Skip();
    if (!Value(&child)) {
      return false;
    }
    out->obj.push_back(std::make_pair(key, child));
    Skip();
    if (i_ < text_.size() && text_[i_] == ',') {
      ++i_;
      Skip();
      continue;
    }
    if (i_ < text_.size() && text_[i_] == '}') {
      ++i_;
      --depth_;
      return true;
    }
    ok_ = false;
    return false;
  }
  return false;
}

bool Parser::Array(Json* out) {
  ++depth_;
  ++i_;
  out->type = Json::kArray;
  Skip();
  if (i_ < text_.size() && text_[i_] == ']') {
    ++i_;
    --depth_;
    return true;
  }
  while (ok_ && i_ < text_.size()) {
    Json child;
    if (!Value(&child)) {
      return false;
    }
    out->arr.push_back(child);
    Skip();
    if (i_ < text_.size() && text_[i_] == ',') {
      ++i_;
      Skip();
      continue;
    }
    if (i_ < text_.size() && text_[i_] == ']') {
      ++i_;
      --depth_;
      return true;
    }
    ok_ = false;
    return false;
  }
  return false;
}

void AppendQuoted(std::string* out, const std::string& s) {
  out->push_back('"');
  for (std::size_t i = 0; i < s.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(s[i]);
    if (ch == '"' || ch == '\\') {
      out->push_back('\\');
      out->push_back(static_cast<char>(ch));
    } else if (ch == '\n') {
      *out += "\\n";
    } else if (ch == '\r') {
      *out += "\\r";
    } else if (ch == '\t') {
      *out += "\\t";
    } else if (ch < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
      *out += buf;
    } else {
      out->push_back(static_cast<char>(ch));
    }
  }
  out->push_back('"');
}

void Writer::Key(const std::string& k) {
  Sep();
  AppendQuoted(&out_, k);
  out_.push_back(':');
  first_ = true;
}

void Writer::Int(std::int64_t v) {
  Sep();
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v));
  out_ += buf;
}

void Writer::Uint(std::uint64_t v) {
  Sep();
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(v));
  out_ += buf;
}

}  // namespace json
}  // namespace pcli
