#pragma once

namespace pcli {
namespace route {
class Table;
}

namespace stack {

/// 经 route.final 的具体出站访问 http://www.gstatic.com/generate_204。
/// 只测 hysteria2 / tuic。成功时写入从拨号到 HTTP 状态行的毫秒数。
bool ProbeGenerate204(const route::Table& table, int* latency_ms);

}  // namespace stack
}  // namespace pcli
