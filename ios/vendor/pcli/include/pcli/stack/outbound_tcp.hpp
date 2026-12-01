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

/// 出站 TCP：按 Decision 拨号并完成协议握手，之后提供应用层读写。
/// 供 stack_system 复用；与 tcp_direct 迷你栈共享协议语义，不含 TUN PCB。
class OutboundTcp {
 public:
  OutboundTcp();
  ~OutboundTcp();

  void SetEgress(const std::string& egress);
  /// 局域网五元组源，hy2/TUIC 连接池哈希用。
  void SetLan(std::uint32_t src_be, std::uint16_t sport);
#if defined(PCLI_HAS_HYSTERIA2)
  void SetHy2Pool(hy2::Pool* pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
  void SetHy2mPool(hy2m::Pool* pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  void SetHy2mlPool(hy2ml::Pool* pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
  void SetTcpMeshPool(tcpmesh::Pool* pool);
#endif
#if defined(PCLI_HAS_TUIC)
  void SetTuicPool(tuic::Pool* pool);
#endif

  /// 按 decision 拨向 dest。reject / 找不到出站返回 false。
  bool Start(route::Table* table, const route::Decision& decision,
             std::uint32_t dest_be, std::uint16_t dest_port,
             const std::string& domain);

  bool Dead() const;
  bool Ready() const;
  /// hy2/tuic 不进 FillPoll。握手看 Ready，Ready 之后冲 pending；都不在这里 DriveSession。
  bool NeedsQuicPump() const;
  /// Fake-IP 直连正在异步解析真实 A，fd 还没有。
  bool NeedsDnsPump() const;
  /// True when ReadApp may return data or EOF without a socket POLLIN.
  bool WantRead() const;
  /// hy2/tuic 发送队列已满或非 QUIC 出站待发缓冲达上限时为假，避免空转抽上行环。
  bool CanWriteApp() const;
  /// 纯明文直连 TCP 且已就绪（无 TLS/代理/QUIC 封装，可走零拷贝分散读写）。
  bool IsPlainDirect() const;
  const std::string& ViaTag() const;

  net::Socket Fd() const;
  void FillPoll(net::PollFd* p) const;
  void Drive(const net::PollFd& p);

  /// 应用层写（客户端→远端）。正数已排队/写出，-1 失败，0 需稍后。
  int WriteApp(const std::uint8_t* data, std::size_t n);
  /// 应用层读（远端→客户端）。正数字节，0 对端半关/EOF，-1 稍后，-2 失败。
  int ReadApp(std::uint8_t* buf, std::size_t n);
  /// 纯直连分散写（零中间拷贝）。正数为写出字节，0 需稍后，-1 失败。
  int WriteAppVec(const std::uint8_t* const* bufs, const std::size_t* lens, int count);
  /// 纯直连分散读（零中间拷贝）。正数为读入字节，0 对端 EOF，-1 稍后，-2 失败。
  int ReadAppVec(std::uint8_t* const* bufs, const std::size_t* lens, int count);

  void ShutdownWrite();
  /// 双向 EOF 后，Lite 出站须等上行数据移入可靠发送队列再释放。
  bool CanReleaseAfterHalfClose() const;

 private:
  OutboundTcp(const OutboundTcp&);
  OutboundTcp& operator=(const OutboundTcp&);

  struct OutTcpState* state_;
};

}  // namespace stack
}  // namespace pcli
