#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace tlsfp {

/// 规范化指纹名，名单只在这里维护。空 / "none" 得到空串（不改 picotls 的 ClientHello）；chrome、edge、qq、360
/// 得到 "chrome"；firefox 得到 "firefox"；safari、ios 得到 "safari"；random、randomized、randomizednoalpn 在三者里
/// 随机挑一个（每次调用各自随机，配置加载时调一次，整个进程用同一个，同 Xray）。大小写不敏感。
/// 其余名字（android 等）返回 false，由调用方决定告警后回落。
bool Normalize(const std::string& name, std::string* out);

/// 认得的名字，给告警 / 报错信息用。
const char* KnownNames();

/// X25519MLKEM768 公钥：ML-KEM-768 封装公钥 1184 字节 + X25519 32 字节。
const std::size_t kHybridShareLen = 1184 + 32;

/// P-256 公钥：未压缩点 65 字节。
const std::size_t kP256ShareLen = 65;

/// 从 picotls 编出的 ClientHello 里取出要沿用的字段。
struct HelloParts {
  /// 32 字节 client random。
  std::string random;
  /// legacy_session_id，REALITY 下是 32 字节。
  std::string session_id;
  /// server_name 扩展的内容（含列表长度），空表示没带。
  std::string sni;
  /// ALPN 扩展的内容（含列表长度），空表示没带。
  std::string alpn;
  /// 单独的 X25519 key share 公钥，32 字节。
  std::string x25519;
  /// X25519MLKEM768 key share 公钥，kHybridShareLen 字节；空则指纹不带 ML-KEM。
  std::string mlkem;
  /// P-256 key share 公钥，kP256ShareLen 字节。firefox 必须有（私钥在 FingerprintKex 的上下文里）。
  std::string p256;
};

/// 解析含 4 字节握手头的 ClientHello。格式不对返回 false。
/// X25519 / P-256 / X25519MLKEM768 key share 有则填进 parts，没有则对应字段为空。
bool ParseHello(const std::uint8_t* ch, std::size_t len, HelloParts* out);

/// 按 Normalize 之后的名字生成整条 ClientHello 握手消息（含 4 字节握手头）。
/// 布局照 uTLS v1.6.7 的 HelloChrome_120 / HelloFirefox_120 / HelloSafari_16_0：套件、扩展顺序、GREASE、
/// 假 ECH（GREASE ECH）；chrome / safari 按 BoringSSL 规则补 padding。parts.mlkem 为 kHybridShareLen 时：
/// chrome 是 GREASE + hybrid + X25519（同 HelloChrome_131），firefox 是 hybrid + X25519 + P-256（同 Firefox 132 起）；
/// safari 忽略 mlkem（Safari 16 不带）。firefox 缺 parts.p256 时失败。
bool BuildHello(const std::string& preset, const HelloParts& parts, std::string* out);

}  // namespace tlsfp
}  // namespace pcli
