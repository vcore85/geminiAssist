#pragma once

#include "pcli/route/table.hpp"

#include "pcli/net/socket.hpp"

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
#include "pcli/net/hy2m_lite.hpp"
#endif
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif

namespace pcli {
namespace stack {

/// 本机 Google 连通检查口（对齐 sing-box mixed:5378 用途）。
/// 固定 127.0.0.1:5378；accept 后经*当前运行中* hy2/tuic/hy2m Pool 开流测
/// generate_204（与浏览同一条 QUIC），回 `ms=<n>` 或 `fail=<reason>`。
/// 禁止冷拨号独立握手（会与已有会话抢连接 / 线程不安全）。
/// 仅在 tun-direct 运行时监听，App 未启动则端口关闭。
///
/// `fail=no-table`：listen 已开但路由表指针空（曾因 Start 先写 table_、
/// BindListen→Stop 再清零，accept 恒失败）。`fail=busy` 仅表示上一探测
/// 仍占单飞槽（pending/in-flight），不是 workers=2 调度失败。单飞 +
/// 一等候队；新 UI 点击替换未开测 pending / 候位；超时排空避免永挂。
/// API 测速目标（clash_api /proxies/:name/delay 的 hy2 / TUIC / hy2m 成员）。
struct ProbeTarget {
  /// 具体出站名；空表示按路由（同 :5378）。
  std::string outbound;
  std::string host;
  std::uint16_t port;
  std::string path;
  int timeout_ms;
  ProbeTarget() : port(80), path("/"), timeout_ms(0) {}
};

class CheckHub {
 public:
  static CheckHub& Instance();

  static const int kPort = 5378;

  /// table 须在整个 tun-direct 生命周期内有效。空 table 关闭。
  bool Start(route::Table* table);
  void Stop();
  bool Active() const;
  net::Socket ListenFd() const;

  /// 由拥有 Pool 的线程绑定（workers=1 栈线程 / workers=2 线线程）。
  void SetEgress(const std::string& egress);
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
  void ClearPools();

  /// 池线程：推进待测/在测 job。须在同一线程 Pool::DriveAll 之后调用。
  void Tick();
  /// accept 后有待测或在测；workers=2 时栈线程据此 KickWire。
  bool WantsTick() const;

  void FillPoll(std::vector<net::PollFd>* pfds);
  void Drive(const std::vector<net::PollFd>& pfds);

  /// 栈线程：把 fd（socketpair 的一端）当成一次 :5378 接入，按 target 测。
  /// 结果同 :5378（"ms=N" / "fail=原因"）写回 fd 后关闭。没开 check-hub 时立刻 fail。
  void Submit(net::Socket fd, const ProbeTarget& target);

 private:
  CheckHub();
  ~CheckHub();
  CheckHub(const CheckHub&);
  CheckHub& operator=(const CheckHub&);

  bool BindListen();
  bool AcceptOnce();
  /// api=true 是 Submit 来的面板测速：不顶掉 WebUI 的，也不被 WebUI 顶掉，排在 api_wait_fd_。
  void Enqueue(net::Socket cfd, bool api);
  /// 取出并删掉 fd 的 API 目标；没有返回 false。
  bool TakeTarget(net::Socket fd, ProbeTarget* out);
  void Finish(const std::string& line);
  void Abort(const char* reason);
  /// 应答到了就回结果（返回 true）。统一延迟的第一轮收完后在同一条流上发第二次、重新计时。
  bool ProbeAnswered();
  void FinishMs(int took);
  bool StartJob();
  bool StartProxy(route::Proxy& proxy, const ProbeTarget& target);
  bool StartMeshProxy(route::Proxy& proxy, const ProbeTarget& target);
  void StepJob();
  void ReplyClose(net::Socket fd, const char* reason);
  void ReapStalePending();
  void PromoteWait();

  /// 栈线程可接收请求；池线程独占探测流。所有共享状态在此锁下读写。
  mutable std::mutex mu_;
  net::Socket listen_fd_;
  route::Table* table_;
  int busy_;
  net::Socket pending_fd_;
  net::Socket wait_fd_;  ///< 在测时最多一候；Finish 后升为 pending
  net::Socket api_wait_fd_;  ///< 面板测速的候（ClashApi 串行提交，最多一条）
  bool pending_api_;          ///< pending_fd_ 是面板测速
  std::string egress_;
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Pool* hy2_;
  hy2::Link* hy2_link_;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Pool* hy2m_;
  hy2m::Link* hy2m_link_;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::Pool* hy2ml_;
  hy2ml::TcpStream* hy2ml_link_;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::Pool* tcpmesh_;
  tcpmesh::TcpStream* tcpmesh_link_;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Pool* tuic_;
  tuic::Link* tuic_link_;
#endif
  net::Socket client_fd_;
  int kind_;  ///< 0=none 1=hy2 2=tuic 3=hy2m
  std::string req_;
  std::string resp_;
  std::int64_t t0_ms_;
  /// 统一延迟（面板测速且 clash_api.unified_delay）：second_req_ 是第二次的请求，
  /// first_ms_ 是第一次的耗时（第二次失败时报它）。
  bool unified_;
  int first_ms_;
  std::string second_req_;
  std::int64_t deadline_ms_;
  std::int64_t accept_ms_;  ///< pending/候接受时刻，排空用
  /// API 提交的目标，按 fd 存（栈线程写、池线程取，受 mu_ 保护）。
  std::map<net::Socket, ProbeTarget> targets_;
};

}  // namespace stack
}  // namespace pcli
