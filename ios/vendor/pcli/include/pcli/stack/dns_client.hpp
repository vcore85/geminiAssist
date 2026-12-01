#pragma once

#include "pcli/route/dns_upstream.hpp"
#include "pcli/route/table.hpp"

#include <poll.h>

#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace pcli {
namespace stack {

class Wire;

/// 一次上游查询的结果。msg 的 ID 已改回 Submit 时报文里的 ID。
struct DnsAnswer {
  int job;
  bool ok;
  std::vector<std::uint8_t> msg;
  /// 胜出的上游原文（日志用）。
  std::string upstream;
  DnsAnswer() : job(0), ok(false) {}
};

/// 向 dns.servers 里的一个 server 发 DNS 查询。单线程，跟随所在栈的 poll 循环。
/// - 多地址对冲：先发给上次成功的地址，500ms 没回或出错再发下一个，先到的胜出。
/// - udp 每个查询一个已 connect 的套接字；tcp / tls / https 用长连接池
///   （每个地址最多 4 条，每条同时一个查询，空闲 60 秒关，满 100 个查询重建）。
/// - 每个查询总超时 3 秒。
class DnsClient {
 public:
  DnsClient();
  ~DnsClient();

  /// 复制 dns.servers / ca_file，关掉所有连接和查询。
  void Reset(const route::Table& table);
  /// Dispatch 时把当前表交给 detour 拨号（OutboundTcp）。
  void SetRoute(route::Table* table) { route_ = table; }
  /// workers=2 时 detour 走线线程的 OpenTcp，用那边的 XHTTP / hy2 池。
  void SetWire(Wire* wire) { wire_ = wire; }
  /// 发查询，返回 job（>0），失败 -1。tcp_retry：UDP 应答截断时用 TCP 向同一地址重查。
  int Submit(const std::string& tag, const std::uint8_t* msg, std::size_t length, bool tcp_retry);
  void Cancel(int job);
  void FillPoll(std::vector<pollfd>* pfds);
  /// 处理就绪的 fd 和定时器（对冲、超时、空闲连接）。
  void Drive(const std::vector<pollfd>& pfds);
  /// 下一个定时器的毫秒数，没有为 -1。
  int WaitMs() const;
  bool Take(DnsAnswer* out);
  std::size_t Jobs() const { return jobs_.size(); }

 private:
  struct Job;
  struct Leg;
  struct Conn;
  struct PollRef {
    int kind;  // 0 = udp leg，1 = conn
    int id;
  };

  Job* FindJob(int id);
  Leg* FindLeg(int id);
  Conn* FindConn(int id);
  const route::DnsServer* Server(const std::string& tag) const;
  bool StartNext(Job* job);
  bool StartLeg(Job* job, const route::DnsUpstream& up, int addr_index);
  bool StartUdpLeg(Leg* leg, const std::vector<std::uint8_t>& wire);
  void AttachStream(Leg* leg);
  Conn* OpenConn(const route::DnsUpstream& up, const std::string& detour);
  void BeginRequest(Conn* c, Leg* leg);
  void StepConn(Conn* c, short revents);
  bool StepConnect(Conn* c, short revents);
  bool StepHandshake(Conn* c);
  bool StepWrite(Conn* c);
  bool StepRead(Conn* c);
  bool ConnReady(Conn* c);
  void ReleaseFd(Conn* c);
  void CloseConn(Conn* c);
  int StreamWrite(Conn* c, const std::uint8_t* p, std::size_t n);
  int StreamRead(Conn* c, std::uint8_t* buf, std::size_t n);
  bool FlushCipher(Conn* c);
  bool PullTunnel(Conn* c);
  bool AfterConnect(Conn* c);
  void PumpDetour();
  void OnUdpLeg(Leg* leg);
  bool LegAnswer(Leg* leg, const std::uint8_t* msg, std::size_t length);
  void LegFailed(Leg* leg);
  void FinishJob(Job* job, bool ok, const std::vector<std::uint8_t>& msg, const std::string& up);
  void DropLegs(int job);
  void Timers();
  void Sweep();

  std::vector<route::DnsServer> servers_;
  std::string ca_file_;
  route::Table* route_;
  /// 热重载：servers_ 取自哪个配置版本；变了就在 Submit 时重取。
  std::uint32_t servers_epoch_ = 0;
  Wire* wire_;
  std::vector<std::unique_ptr<Job> > jobs_;
  std::vector<std::unique_ptr<Leg> > legs_;
  std::vector<std::unique_ptr<Conn> > conns_;
  std::deque<DnsAnswer> done_;
  /// tag → 上次胜出的地址下标和时间（5 分钟后回到第一个地址）。
  std::map<std::string, std::pair<int, std::int64_t> > preferred_;
  std::map<int, PollRef> polled_;
  int next_id_;
  std::uint32_t rng_;
};

}  // namespace stack
}  // namespace pcli
