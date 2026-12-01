#pragma once

#include <cstdint>
#include <string>

namespace pcli {
namespace net {

/// IPv6 三期：本机有没有可用的 v6 默认路由（读 /proc/net/ipv6_route；排除 lo、TUN 和 reject 路由）。
/// 结果缓存 1 秒；MarkV6RouteDirty() 让下次立刻重读（netlink 收到 v6 地址 / 路由变化时调）。
bool V6EgressUp();
/// 有默认路由时返回网卡名；没有返回空。avoid 是 TUN 名（缺省 pcli0）。
std::string V6EgressIface();
void SetV6EgressAvoid(const std::string& tun);
void MarkV6RouteDirty();
/// v6 出口变化的代数：v6 默认路由网卡 / 有无变了就加一（v6 节点中转据此拆 v6 套接字）。
std::uint64_t V6EgressGen();
/// 测试用：-1 照常读 /proc；0 当作没有 v6 出口；1 当作有（网卡名 "test6"）。
void SetV6EgressForTest(int mode);

}  // namespace net
}  // namespace pcli
