#pragma once

#include "pcli/route/table.hpp"

namespace pcli {
namespace stack {

/// 为 Table 里的 urltest 组和 observatory 启动探测线程。可重复调用；无组则空操作。
/// observatory enableConcurrency 时最多 2 条探测线程。探测走具体出站拨号。
void StartUrltestProbes(route::Table* table);

/// 停止并唤醒探测线程，等待当前探测结束；必须先于 table 销毁。
void StopUrltestProbes();
/// 设置探测出口（Windows TUN 下绑定物理网卡，避免回环进 TUN 假设备）。
void SetUrltestEgress(const std::string& egress);

/// 粘滞选优：latencies[i] < 0 表示失败。返回新 winner 下标。
std::size_t UrltestPick(const std::vector<int>& latencies, std::size_t cur,
                        int tolerance_ms);

/// API / observatory 测速：阻塞地经具体出站 member 测一次 url。
/// https 在隧道上再叠 tls::OpenMem（同数据面 DoT）。egress 为空时不绑网卡。
/// 返回毫秒，失败 -1。Windows 对 HY2/TUIC 使用隔离的探测连接池。
int ProbeDelay(route::Table* table, const std::string& member, const std::string& url,
               int timeout_ms, const std::string& egress);

/// 解析探测 URL（http 或 https）。供自检。
/// HTTP 应答是否收完、连接能否复用（统一延迟用）。1 收完可复用，0 还要数据，
/// -1 不能复用（Connection: close、chunked、没有长度）。
int HttpKeepAliveDone(const std::string& resp);

bool UrltestParseUrl(const std::string& url, std::string* host, std::uint16_t* port,
                     std::string* path, bool* tls = 0);

}  // namespace stack
}  // namespace pcli
