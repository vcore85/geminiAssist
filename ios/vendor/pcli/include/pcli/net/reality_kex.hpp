#pragma once

#include "pcli/net/tls_fp.hpp"

#include <picotls.h>

#include <string>

namespace pcli {
namespace reality {

/// REALITY 浏览器指纹（PLAN.md F1）用的 picotls key exchange。ClientHello 里浏览器一次带几把 key share，
/// picotls 只有一个上下文，所以把它们放进同一个上下文：可选 X25519MLKEM768（ML-KEM 封装公钥 1184 字节 + X25519 A）、
/// 单独的 X25519 B、可选 P-256 C，三把互不复用。算法 id 是第一把的组，其余组写在 `pcli_alt_ids`（picotls 补丁 3），
/// 服务端选哪个都交给同一个 on_exchange，按长度分辨（1120 hybrid / 32 X25519 B / 65 P-256 C）。
/// REALITY 认证用 B（Xray 有单独 X25519 share 时优先用它）。
///
/// - chrome：有 ML-KEM 时 hybrid + X25519；没有返回 0（用 picotls 原生 X25519）。
/// - firefox：有 ML-KEM 时 hybrid + X25519 + P-256，没有时 X25519 + P-256。OpenSSL < 3 返回 0。
/// - safari：返回 0（Safari 16 不带 ML-KEM）。
ptls_key_exchange_algorithm_t* FingerprintKex(const std::string& preset);

/// key share 上下文是 FingerprintKex 建的时，把各把公钥填进 parts（x25519 = B，mlkem / p256 没有则清空）。
bool FingerprintShares(ptls_key_exchange_context_t* ctx, tlsfp::HelloParts* parts);

/// 运行时探测 ML-KEM-768 能不能用（裁剪的 OpenSSL 可能编进了 3.5 头文件却没有算法）。结果缓存，线程安全。
bool HybridAvailable();

}  // namespace reality
}  // namespace pcli
