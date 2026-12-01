#pragma once

#include <string>

namespace pcli {
namespace sub {

/// 从本地订阅正文导入时的计数。不包含口令。
struct Stats {
  int added;
  int skipped;
  int filtered;
  Stats();
};

/// 读本地订阅文件（明文 URI 或 base64），写成现有 JSON 配置。
/// 不访问网络。没有可用节点（trojan / vless / hy2m / socks5）时失败。口令只出现在 json 里。
bool ImportFile(const std::string& path, std::string* json, Stats* stats);

}  // namespace sub
}  // namespace pcli
