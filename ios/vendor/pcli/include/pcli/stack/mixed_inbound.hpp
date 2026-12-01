#pragma once

#include "pcli/route/table.hpp"

#include "pcli/net/socket.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace hy2 {
class Pool;
}
namespace hy2m {
class Pool;
}
namespace hy2ml {
class Pool;
}
namespace tcpmesh {
class Pool;
}
namespace tuic {
class Pool;
}
namespace stack {

/// 本机 SOCKS5 / HTTP 混合代理入站（inbound.mixed_listen / mixed_listen_port）。
/// 另可有 inbound.mixed_extra 的额外监听口，每口可绑定固定出站或组。
/// 普通监听口各自按 mixed_max_conn / mixed_extra[].max_conn 限制连接数，默认 64；
/// 从接入到真正关闭（含握手、拨号与 linger）均占额度，满额时立即关闭新连接。
/// 链式内部中转口另共享 512 条额度，不占普通监听口的额度。
///
/// SOCKS5 CONNECT / UDP ASSOCIATE（无认证或 RFC 1929 用户名选出站）、HTTP CONNECT、明文 HTTP 转发。
/// 按 route 规则选出站，TCP 经 OutboundTcp 拨号，UDP ASSOCIATE 经直连或代理 UDP 隧道转发。
/// 直连且只有域名时先在解析线程上 getaddrinfo，不阻塞数据线程；控制 TCP 决定 UDP 关联生命周期。
///
/// 线程：整个对象只在持有 hy2/tuic Pool 的线程上跑。
/// workers=1 是栈线程（三种栈都一样）；workers=2 是线线程（Wire）。
/// 栈线程在 workers=2 时不开这个入站。每轮顺序：
/// FillPoll → poll → Pool::DriveAll → Dispatch → Pool::DriveAll。
class MixedInbound {
 public:
  MixedInbound();
  ~MixedInbound();

  /// 未配置 mixed 监听时返回 true 且不开端口。table 须在整个生命周期内有效。
  bool Open(route::Table* table);
  bool Active() const;

  void SetEgress(const std::string& egress);
  void SetHy2Pool(hy2::Pool* pool);
  void SetHy2mPool(hy2m::Pool* pool);
  void SetHy2mlPool(hy2ml::Pool* pool);
  void SetTcpMeshPool(tcpmesh::Pool* pool);
  void SetTuicPool(tuic::Pool* pool);

  /// 追加本轮的 pollfd，并记下起点。Dispatch 必须拿同一个数组。
  void FillPoll(std::vector<net::PollFd>* pfds);
  void Dispatch(const std::vector<net::PollFd>& pfds);
  /// 有缓冲要立刻搬运时返回 0，否则 -1（握手超时靠调用方 1s 上限的 poll）。
  int WaitMs() const;
  /// 关掉所有客户端。析构和线程退出时调用。
  void DropAll();
  /// 出口变化：ViaTag 为 hysteria2/tuic 的留下，其余关掉。
  void DropNonQuic();
  int ClientCount() const;

 private:
  struct Impl;
  Impl* impl_;
  MixedInbound(const MixedInbound&);
  MixedInbound& operator=(const MixedInbound&);
};

/// Run mixed/DNS/API listeners without opening a TUN or changing host routes.
int RunMixed(const std::string& config, const char* label);

}  // namespace stack
}  // namespace pcli
