#pragma once

// hy2m 客户端 / hub 共用：把 MpCfg 装进 picoquic 连接，并输出 pcli_mp 计数。
#include "pcli/net/hy2m_mp.hpp"

#include <string>

extern "C" {
#include "picoquic_internal.h"
}

namespace pcli {
namespace hy2m {

/// 设置本连接的 pcli_mp 参数；suspect、dup、路径保活都关时 picoquic 发送路径不做任何额外工作。
void ApplyMp(picoquic_cnx_t* cnx, const MpCfg& cfg);
/// 追加 `,"mp":{...}` 连接级计数（debug JSON）。
void AppendMpJson(const picoquic_cnx_t* cnx, std::string* out);
/// 路径被删时的原因与空闲时长（在 path_deleted 回调内调用，路径仍在 cnx->path[]）。
std::string PathGoneLine(const picoquic_cnx_t* cnx, std::uint64_t unique_id, std::uint64_t now);
/// 路径速率由我方限速器决定（cc=brutal 按预算发，或设了 pacing 上限）：此时带宽估计反映的是
/// 限速值而非线路容量，端口质量不能据此判“带宽低”，也不能拿它当参照带宽。
bool PathRateLimited(const picoquic_cnx_t* cnx, const picoquic_path_t* path);
/// 一行可读计数（hub debug 日志）。
std::string MpLine(const picoquic_cnx_t* cnx);

}  // namespace hy2m
}  // namespace pcli
