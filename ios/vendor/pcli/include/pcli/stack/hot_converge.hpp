#pragma once

#include <cstdint>

namespace pcli {
namespace route {
class Table;
}  // namespace route
namespace hy2 {
class Pool;
}  // namespace hy2
namespace hy2m {
class Pool;
}  // namespace hy2m
namespace tuic {
class Pool;
}  // namespace tuic
namespace stack {

class XhttpPool;

/// 传给 ConvergeConfig 的各协议连接池指针（字段均可为空）。
struct ConvergePools {
  hy2::Pool* hy2;
  hy2m::Pool* hy2m;
  tuic::Pool* tuic;
  XhttpPool* xhttp;
  ConvergePools() : hy2(0), hy2m(0), tuic(0), xhttp(0) {}
};

/// 热重载后各数据线程在自己的 poll 循环里调：配置换了（ConfigEpoch 变）就按新节点表
/// 清理本线程的 QUIC 池（删掉的节点流跑完再拆），hot 时让 XHTTP 旧连接不再接新流。
/// 参数可为空。返回真表示这一轮看到了新配置。
bool ConvergeConfig(const route::Table* table, std::uint32_t* seen, const ConvergePools& pools);

/// 兼容旧 5 参数签名，转发到 ConvergePools 版本（不带 hy2m）。
bool ConvergeConfig(const route::Table* table, std::uint32_t* seen, hy2::Pool* hy,
                    tuic::Pool* tu, XhttpPool* xp);

}  // namespace stack
}  // namespace pcli
