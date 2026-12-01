#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

namespace pcli {
namespace windows {
namespace win_dns {

constexpr std::size_t kMaxStream = 70000;

inline bool HeaderHas(const std::string& head, const char* name, const char* value) {
  const std::string needle = "\r\n" + std::string(name) + ":";
  const std::size_t at = head.find(needle);
  if (at == std::string::npos) {
    return false;
  }
  const std::size_t eol = head.find("\r\n", at + 2);
  return head.substr(at, eol == std::string::npos ? std::string::npos : eol - at).find(value) !=
         std::string::npos;
}

inline int DecodeChunked(const std::vector<std::uint8_t>& in, std::size_t pos,
                         std::vector<std::uint8_t>* body) {
  body->clear();
  for (;;) {
    std::size_t eol = pos;
    while (eol + 1 < in.size() && !(in[eol] == '\r' && in[eol + 1] == '\n')) {
      ++eol;
    }
    if (eol + 1 >= in.size()) {
      return 0;
    }
    const std::string line(in.begin() + static_cast<std::ptrdiff_t>(pos),
                           in.begin() + static_cast<std::ptrdiff_t>(eol));
    char* end = nullptr;
    const unsigned long size = std::strtoul(line.c_str(), &end, 16);
    if (end == line.c_str() || size > kMaxStream) {
      return -1;
    }
    if (size == 0) {
      return 1;
    }
    const std::size_t data = eol + 2;
    if (data + size + 2 > in.size()) {
      return 0;
    }
    body->insert(body->end(), in.begin() + static_cast<std::ptrdiff_t>(data),
                 in.begin() + static_cast<std::ptrdiff_t>(data + size));
    pos = data + size + 2;
  }
}

/// DoH 应答（HTTP/1.1）。1 完整，0 还要数据，-1 错误（非 200、没有长度）。
inline int ParseHttp(const std::vector<std::uint8_t>& in, std::vector<std::uint8_t>* body, bool* keep) {
  const char sep[] = "\r\n\r\n";
  const std::vector<std::uint8_t>::const_iterator it =
      std::search(in.begin(), in.end(), sep, sep + 4);
  if (it == in.end()) {
    return in.size() > 16384 ? -1 : 0;
  }
  std::string head(in.begin(), it);
  for (std::size_t i = 0; i < head.size(); ++i) {
    if (head[i] >= 'A' && head[i] <= 'Z') {
      head[i] = static_cast<char>(head[i] - 'A' + 'a');
    }
  }
  const std::size_t sp = head.find(' ');
  if (head.compare(0, 5, "http/") != 0 || sp == std::string::npos ||
      std::atoi(head.c_str() + sp + 1) != 200) {
    return -1;
  }
  *keep = head.compare(0, 8, "http/1.1") == 0 || HeaderHas(head, "connection", "keep-alive");
  if (HeaderHas(head, "connection", "close")) {
    *keep = false;
  }
  const std::size_t off = static_cast<std::size_t>(it - in.begin()) + 4;
  if (HeaderHas(head, "transfer-encoding", "chunked")) {
    return DecodeChunked(in, off, body);
  }
  const std::size_t cl = head.find("\r\ncontent-length:");
  if (cl == std::string::npos) {
    return -1;
  }
  const unsigned long len = std::strtoul(head.c_str() + cl + 17, nullptr, 10);
  if (len > kMaxStream) {
    return -1;
  }
  if (in.size() < off + len) {
    return 0;
  }
  body->assign(in.begin() + static_cast<std::ptrdiff_t>(off),
               in.begin() + static_cast<std::ptrdiff_t>(off + len));
  return 1;
}

}  // namespace win_dns
}  // namespace windows
}  // namespace pcli
