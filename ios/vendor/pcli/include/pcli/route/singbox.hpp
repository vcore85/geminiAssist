#pragma once

#include "pcli/json.hpp"

#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace singbox {

/// sing-box 客户端配置的特征：有 inbounds / endpoints 数组，出站用 tag，或有 route.rules。
/// pcli 原生配置没有这些键。
bool LooksLikeSingbox(const json::Json& root);

/// sing-box 客户端配置 → pcli 原生配置（JSON 树）。pcli 没有的功能逐条写进 warns 后忽略，
/// 结构错误（如 outbounds 不是数组）才返回 false。顶层原生 `inbound` 对象可并存，键优先。
bool ToPcli(const json::Json& in, json::Json* out, std::vector<std::string>* warns);

/// pcli 原生配置 → sing-box 客户端配置。pcli 专有调优（workers、netstack_*、mpquic、conns 等）
/// 写进 warns 后不输出。
bool ToSingbox(const json::Json& in, json::Json* out, std::vector<std::string>* warns);

/// 解析配置文本；是 sing-box 客户端格式就翻译成 pcli 原生树（*is_singbox 置真，告警进 warns）。
/// 解析失败或翻译遇到结构错误返回 false。
bool ParseAny(const std::string& text, json::Json* root, std::vector<std::string>* warns,
              bool* is_singbox);

/// 原生配置里用 wg_conf（wg-quick 文件）的 wireguard 出站：把文件内容读成内联键，去掉 wg_conf。
/// 相对路径按 config_dir 解析。读不到的写进 warns，出站保持原样。
void InlineWgConf(json::Json* config, const std::string& config_dir,
                  std::vector<std::string>* warns);

/// 两格缩进的 JSON 文本（convert 输出用）。
std::string Dump(const json::Json& v);
/// 一行、无空白的 JSON（给只会 grep '"key":"value"' 的 shell 脚本用）。
std::string DumpCompact(const json::Json& v);

}  // namespace singbox
}  // namespace route
}  // namespace pcli
