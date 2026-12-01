#pragma once

#include "pcli/route/table.hpp"
#include "pcli/stack/udp_tunnel.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace tun {
class Device;
}
namespace hy2 {
struct StreamStats;
struct ConnSnap;
}
namespace stack {

class Wire;

/// 栈线程和线线程之间的一条明文流。
/// 上下行各 32KB，拨号时一次分配。热路径只移动下标，不再向系统要内存。
/// 线线程独占这条流上的 OutboundTcp / SSL / QUIC。栈线程只碰这两个环。
class FlowPipe {
 public:
  FlowPipe();
  ~FlowPipe();

  /// 栈线程：客户端明文进上行环。返回写入字节，0 表示环满。
  int PushUp(const std::uint8_t* data, std::size_t n);
  /// 栈线程：取下行明文。0 表示这一轮没有字节。
  int PullDown(std::uint8_t* data, std::size_t n);
  const std::uint8_t* PeekDownSpan(std::uint32_t* n) const;
  void DropDown(std::uint32_t n);
  std::uint32_t DownSize() const;
  void ShutdownUp();
  /// 栈线程：连接拆了。线线程放开 OutboundTcp 后把管道标成空闲。
  void Abandon();
  void KickOwner();
  bool Ready() const;
  bool Dead() const;
  bool DownEof() const;
  /// owner 已确认双向半关和出站发送完成；栈线程还须排空下行环再正常拆流。
  bool UpFinDone() const;
  bool Idle() const;

  /// 线线程读上行，确认写出后再 DropUp。
  int PeekUp(std::uint8_t* data, std::uint32_t n);
  const std::uint8_t* PeekUpSpan(std::uint32_t* n) const;
  void DropUp(std::uint32_t n);
  std::uint32_t UpSize() const;
  std::uint32_t UpFree() const;
  std::uint8_t* WriteUpSpan(std::uint32_t* n);
  void CommitUp(std::uint32_t n);
  std::uint32_t DownFree() const;
  int PushDown(const std::uint8_t* data, std::uint32_t n);
  std::uint8_t* WriteDownSpan(std::uint32_t* n);
  void CommitDown(std::uint32_t n);
  void MarkReady();
  void MarkDead();
  void MarkDownEof();
  void MarkUpFinDone();
  void MarkIdle();
  bool Stop() const;
  bool ShutUp() const;

  route::Decision decision;
  std::uint32_t dest_be;
  std::uint16_t dest_port;
  std::uint32_t src_be;
  std::uint16_t src_port;
  std::string domain;
  std::string egress;

 private:
  friend class Wire;
  struct Rings;
  bool Init(Wire* owner);

  Rings* rings_;
  Wire* owner_;
  int lane_;
  FlowPipe(const FlowPipe&);
  FlowPipe& operator=(const FlowPipe&);
};

/// 线线程的启动参数。rules 在加载后只读。
struct WireOpt {
  route::Table* rules;
  tun::Device* device;
  std::string egress;
  int max_udp;
  int idle_ms;
  /// 线线程个数 = workers-1。1 就是原来的 workers=2。
  int lanes;
  WireOpt();
};

/// 代理数据线程（线线程）。workers=N 时开 N-1 个，跑代理握手、TLS 和出站 QUIC。
/// 栈线程钉在 CPU0，第 i 个线线程钉 CPU(i+1)%ncpu。每个线线程各有一套 hy2/tuic/XHTTP 池，
/// 代理 TCP 按五元组哈希、代理 UDP 按客户端 src:sport 哈希固定到一个线线程。
/// 缺省不启动，workers=1 时调用方走原来的单线程循环。
class Wire {
 public:
  Wire();
  ~Wire();

  bool Start(const WireOpt& opt);
  void Stop();
  bool Running() const;
  /// 线线程个数。
  int Lanes() const;
  /// 待处理 TCP 命令 + UDP 投递队列深度（栈线程可读）。
  int QueueDepth() const;
  /// 线线程 poll 循环累计次数。
  std::uint64_t DriveCount() const;
#if defined(PCLI_HAS_HYSTERIA2)
  int Hy2Sessions() const;
  int Hy2Streams() const;
  int Hy2RxPending() const;
  std::uint64_t Hy2DriveCount() const;
  void FillHy2Stats(hy2::StreamStats* out) const;
  void FillHy2ConnSnap(hy2::ConnSnap* out) const;
  std::string Hy2ConnsJson() const;
#endif
#if defined(PCLI_HAS_TUIC)
  std::string TuicConnsJson() const;
#endif
#if defined(PCLI_HAS_HY2MESH)
  /// 请求 owner lanes 更新，返回最近已发布快照；首次发布前为 []。
  std::string Hy2mSessionsJson() const;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  /// 返回已发布的 Lite 快照；缓存过期时合并 owner 更新请求。
  std::string Hy2mlSessionsJson() const;
#endif
#if defined(PCLI_HAS_TCPMESH)
  /// 返回已发布的 TCPMesh 快照；缓存过期时合并 owner 更新请求。
  std::string TcpMeshSessionsJson() const;
#endif
  /// 线线程当前 TCP slot 数（含半关闭未摘）。
  int SlotCount() const;
  /// KickStack 累计次数（含未 Arm 时只记 flag 的唤醒）。
  std::uint64_t KickStackCount() const;
  /// 线线程 UdpTunnel 会话数 / idle_ms / 距上次 Reap。
  int TunnelSessions() const;
  int TunnelIdleMs() const;
  int TunnelLastReapAgeMs() const;
  /// 线线程上次 NextWait 拆解（netstack 侧读；-1=未知）。
  void FillWaitBreak(int* hy2_ms, int* wire_ms) const;

  /// 栈线程。失败返回 0，调用方按拨号失败处理。
  FlowPipe* OpenTcp(const route::Decision& decision, std::uint32_t dest_be,
                    std::uint16_t dest_port, std::uint32_t src_be = 0,
                    std::uint16_t src_port = 0);
  /// 栈线程。代理 UDP 交给线线程上的那条 QUIC。队列满返回 false。
  bool PostUdp(const UdpGram& gram, const route::Decision& decision);

  int StackFd() const;
  /// poll 前调用。线线程若这时有下行，会写 eventfd。
  void Arm();
  void Disarm();
  void DrainStack();
  /// 线线程在栈线程 Arm 之前 KickStack 时记下的唤醒。Arm 之后、poll 之前取走。
  bool TakeStackKick();
  /// Arm 之后调用：取 kick flag，若 eventfd 已可读则排空。任一为真则不要睡。
  bool ConsumeWake();
  void KickWire();
  /// 回收已经空闲的管道。只在栈线程调用。
  void ReapDying();

 private:
  friend class FlowPipe;
  void NoteDying(FlowPipe* pipe);
  void KickLane(int lane);

  struct Impl;
  struct Lane;
  Impl* impl_;
  Wire(const Wire&);
  Wire& operator=(const Wire&);
};

/// 流到线线程的哈希。同一组参数永远落在同一个线线程；lanes<=1 返回 0。
int WireLaneFor(std::uint32_t a_be, std::uint16_t a_port, std::uint32_t b_be, std::uint16_t b_port,
                int lanes);
/// 在线 CPU 数（sysconf），至少 1。
int WireCpuCount();

/// 环的顺序、写满和 eventfd 唤醒。失败时不写日志。
bool WireSelfCheck();

}  // namespace stack
}  // namespace pcli
