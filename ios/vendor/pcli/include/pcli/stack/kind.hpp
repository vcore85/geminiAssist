#pragma once

#include <string>

namespace pcli {
namespace stack {

/// TUN 网关可选协议栈。由 inbound.stack 选择。
enum StackKind {
  kStackMiniUserspace = 0,
  kStackSystem = 1,
  /// 用户态 TCP/IP 端点。SYN 在本进程终结。
  kStackNetstack = 2
};

/// 解析 inbound.stack 文本。未知名字返回 false。
inline bool ParseStackKind(const std::string& text, StackKind* out) {
  if (out == 0) {
    return false;
  }
  if (text.empty() || text == "mini_userspace") {
    *out = kStackMiniUserspace;
    return true;
  }
  if (text == "system") {
    *out = kStackSystem;
    return true;
  }
  if (text == "netstack") {
    *out = kStackNetstack;
    return true;
  }
  return false;
}

inline const char* StackKindName(StackKind kind) {
  if (kind == kStackSystem) {
    return "system";
  }
  if (kind == kStackNetstack) {
    return "netstack";
  }
  return "mini_userspace";
}

}  // namespace stack
}  // namespace pcli
