#pragma once

#include "pcli/route/table.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace stack {

/// RFC 2544 / Clash Fake-IP 网段 198.18.0.0/15。direct 出站任何时候都不能拨这里。
bool DirectFakeRange(std::uint32_t be_addr);

/// dest 落在 198.18.0.0/15，或当前 Fake-IP 池的 CIDR 里。
bool DirectMustNotDial(const route::Table* table, std::uint32_t be_addr);

/// 栈里的 dest 是 v6 字面量槽位：直连应走 AF_INET6，不要当 IPv4 Fake-IP 拦。
bool DirectV6Slot(std::uint32_t be_addr);

/// 应答 A 里第一个可直连的真实地址；没有则 0。
std::uint32_t PickRealA(const route::Table* table, const std::vector<std::uint32_t>& addrs);

/// dest 是 Fake-IP 时：有域名则解析，没有则拒绝。v6 字面量槽位仍按原 dest 拨（ConnectStream 走 AF_INET6）。
enum DirectFixKind {
  kDirectDial = 0,
  kDirectReject = 1,
  kDirectResolve = 2
};

struct DirectFix {
  DirectFixKind kind;
  std::uint32_t be;
  std::string host;
  DirectFix();
};

/// dest_be 是客户端看到的目的；host 来自 Fake-IP 反查或 sniff。
DirectFix PlanDirectDial(route::Table* table, std::uint32_t dest_be, const std::string& host);

}  // namespace stack
}  // namespace pcli
