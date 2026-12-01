#pragma once

#include "pcli/net/socket.hpp"
#include "pcli/tun/device.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace hy2 {
class Pool;
struct StreamStats;
struct ConnSnap;
}
namespace hy2m { class Pool; }
namespace hy2ml { class Pool; }
namespace tcpmesh { class Pool; }
namespace tuic { class Pool; }
namespace route {
class Table;
}
namespace stack {
class UdpDirect;
class MixedInbound;
class Wire;
namespace netstack {

struct ParsedTcp;
/// Host::Open 的参数。mss 为 0 时按 1460。
struct HostOpt {
  int max_conn;
  int mss;
  /// 为真时不拨出站，字节留给 TestPull / TestPush。
  bool test_app;
  /// kCongCubic、kCongReno 或 kCongBbr。
  int cong;
  /// 为真时把连续数据段合成一条 GSO，上限 64000 字节 / 64 段。
  bool gso;
  route::Table* rules;
  std::string egress;
  /// 0 用默认 8MB。命令行 --netstack-pool 和 inbound.netstack_pool 都能设。
  std::uint32_t pool_bytes;
  /// 0 用默认 256KB。接收和发送各自的上限（池复用语义不变）。
  std::uint32_t conn_bytes;
  /// 忙流自适应大接收窗（默认关）。最多 kBusyMaxFlows 条提到 1MB。
  bool busy_rwnd;
  HostOpt();
};

/// 局域网客户端到原始目的的四元组。
struct FlowKey {
  std::uint32_t client_be;
  std::uint16_t client_port;
  std::uint32_t dest_be;
  std::uint16_t dest_port;
  FlowKey();
};

/// 可写字节块。
struct ByteSpan {
  std::uint8_t* data;
  std::size_t len;
  ByteSpan();
};

/// 只读字节块。
struct ConstBytes {
  const std::uint8_t* data;
  std::size_t len;
  ConstBytes();
};

/// 用户态 TCP 端点。一条连接一个 PCB，预分配 max_conn 个槽。
/// 默认拥塞是 CUBIC，可选 Reno 或 BBRv1。SACK、时间戳、RACK-TLP、PRR 和 pacing 都在这条路径上。
class Host {
 public:
  Host();
  ~Host();

  bool Open(const HostOpt& opt);
  void SetNowUs(std::uint64_t now_us);
  std::uint64_t NowUs() const;

  /// 喂进一帧 IPv4。应答留在队列里。
  void Input(const std::uint8_t* frame, std::size_t n);
  /// 传入已解析的 TCP 段，避免二次校验和计算。
  void InputParsed(const ParsedTcp& parsed);
  /// 批量读 TUN 前后调用：合并同一批连续按序包的纯 ACK，减少写 TUN 次数。
  void BeginBatch();
  void EndBatch();
  /// 重传、保活、嗅探超时、TIME-WAIT 和自适应 rwnd 采样。
  void Tick();

  /// TUN 零拷贝直写回调：返回 1 已写出，0 EAGAIN（转入 outq），-1 设备错误。
  typedef int (*TxSinkFn)(void* ctx, const tun::TcpVecReq& req);
  /// 绑定直写回调；csum_offload 为真时启用伪首部部分和（跳过全量 TCP 校验和）。
  void SetTxSink(TxSinkFn fn, void* ctx, bool csum_offload);
  void ResetTxBlocked();
  bool TxFailed() const;

  bool Front(const std::uint8_t** data, std::size_t* n) const;
  /// 队头是否带 TUN GSO。0 表示普通 IP 包。
  std::uint16_t FrontGso() const;
  /// 队头 TCP 校验和是否仅为伪首部部分和（需 offload 写出）。
  bool FrontPartialCsum() const;
  void PopFront();
  bool Pop(std::vector<std::uint8_t>* pkt);

  /// 下一轮 poll 最多睡多少毫秒。
  int WaitMs() const;
  /// 把出站和 QUIC 池的 fd 追加到 pfds。随后 Drive 必须拿到这一段。
  void Collect(std::vector<net::PollFd>* pfds);
  void Drive(const net::PollFd* pfds, std::size_t n);
  /// UDP 与 TCP 共用这一条 Hy2/TUIC 连接池。
  void AttachUdp(UdpDirect* udp);
  /// mixed 入站用本 Host 的 hy2/tuic Pool。
  void BindMixed(MixedInbound* mixed);
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Pool* Hy2Pool();
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Pool* Hy2mPool();
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::Pool* Hy2mlPool();
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::Pool* TcpMeshPool();
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Pool* TuicPool();
#endif
#if !defined(_WIN32)
  // Linux runtime integrations
  /// workers=2 时，代理出站改到线线程。空指针保持单线程。
  void UseWire(Wire* wire);
  /// 出口变了：非 hysteria2/tuic 的 PCB 发 RST。
  /// 没有线线程时先 SetEgress，再按网络序本机 IPv4 Migrate。
  void ApplyEgress(const std::string& iface, std::uint32_t local_be);
  /// workers=1：把本 Host 的 hy2/tuic Pool 交给 check-hub；workers=2 时由 Wire 绑定。
  void BindCheckHub(const std::string& egress);
  /// 池线程侧推进 check-hub 探测（Drive 之后）。
  void TickCheckHub();
#endif

  /// test_app：取客户端已按序交付的字节。0 表示 FIN 后已取空，-1 暂无。
  int TestPull(const FlowKey& key, ByteSpan* buf);
  /// test_app：当作远端写入，排进发往客户端的缓冲。0 表示发送缓冲满。
  int TestPush(const FlowKey& key, const ConstBytes& buf);
  /// test_app：发送缓冲是否还能从出站再读。
  bool TestCanPull(const FlowKey& key) const;
  void TestShutdown(const FlowKey& key);
  int Live() const;
  /// PCB 状态桶：est / timewait / closing(半关族) / other。
  void FillTcpBuckets(int* est, int* timewait, int* closing, int* other) const;
  /// 应用泵累计字节 + 最忙下行 EST 样本（窗口/飞行/RTT）+ 重传次数。
  struct TcpSnap {
    std::uint64_t bytes_up;
    std::uint64_t bytes_down;
    std::uint64_t retrans;
    std::uint64_t sample_up;    ///< 采样流自己的 bytes_up
    std::uint64_t sample_down;  ///< 采样流近 1s 下行增量（选忙依据）
    std::uint32_t rwnd;
    std::uint32_t snd_wnd;
    std::uint32_t cwnd;
    std::uint32_t inflight;
    std::uint32_t unsent;
    std::uint32_t hold;
    std::uint32_t srtt_us;
    std::uint32_t rttvar_us;
    int sample_n;
    TcpSnap();
  };
  void FillTcpSnap(TcpSnap* out) const;
  /// 固定块池占用（KB）：总量、空闲、各连接 send buf / 上行 hold / 接收预留 / 乱序。
  struct PoolSnap {
    std::uint32_t pool_kb;
    std::uint32_t free_kb;
    std::uint32_t reserve_kb;  ///< tx_hold + admit 预留（下行拉取不可用）
    std::uint32_t buf_kb;
    std::uint32_t hold_kb;
    std::uint32_t spare_kb;
    std::uint32_t ooo_kb;
    PoolSnap();
  };
  void FillPoolSnap(PoolSnap* out) const;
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
  std::string Hy2mSessionsJson() const;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  std::string Hy2mlSessionsJson() const;
#endif
#if defined(PCLI_HAS_TCPMESH)
  std::string TcpMeshSessionsJson() const;
#endif

  /// 实现体。只在 netstack 内部使用。
  struct Impl;

 private:
  Host(const Host&);
  Host& operator=(const Host&);
  Impl* impl_;
};

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
