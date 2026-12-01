#pragma once

#include "pcli/route/table.hpp"
#include "pcli/stack/dns_client.hpp"
#include "pcli/stack/api_dns.hpp"

#include <netinet/in.h>
#include <poll.h>

#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace pcli {
namespace stack {

class Wire;


/// PickUpstream 的输出。unknown_dual 为真时同时查 server 与 fallback（未知域名 4/5），
/// unknown_single 为真时表示单上游未知域名解析（resolve_china / resolve_remote），失败可回退 Fake-IP。
struct DnsPick {
  std::string server;
  std::string fallback;
  std::vector<std::string> check_sets;
  bool unknown_dual;
  bool unknown_single;
  DnsPick();
};

/// 本机 DNS 入站（UDP + TCP，同一个 listen 地址）：按 dns.rules 选 dns.servers 里的上游，
/// 学习应答 A 记录。answer_ip 规则同时查 server 和 fallback，server 的 A 记录全在
/// 规则集里才用。打开 dns.fake_ip 时代理名本地合成 198.18、不查上游。
/// dns.unknown_domain 非 proxy 时，未命中域名规则的名字先查真实 DNS，再按 IP 选路。
/// 无 listen 配置时 Open 成功且不占 fd。
class DnsInbound {
 public:
  DnsInbound();
  ~DnsInbound();

  bool Open(const route::Table& table);
  int Fd() const;
  void SetMaxPending(int n);
  /// 本线程（栈线程）上的 DnsInbound；direct 反查 Fake-IP 用。没开时为空。
  static DnsInbound* Current();
  static void SetCurrent(DnsInbound* in);
  /// 按 dns.rules 问 A，不合成 Fake-IP。返回 id（≥1），失败 -1。可从其它线程调。
  int AskRealA(route::Table* route, const std::string& name);
  /// 1 完成（*be 为真实地址，失败为 0），0 还在查，-1 没有这个 id。
  int TakeReal(int id, std::uint32_t* be);
  void CancelReal(int id);
  /// dns.ipv6=false 时的累计计数（进程内全部 DnsInbound 合计），给调试 JSON。
  static std::uint64_t V6Blocked();
  static std::uint64_t V6Hidden();
  /// workers=2 时 detour 走线线程。
  void SetWire(Wire* wire) {
    wire_ = wire;
    client_.SetWire(wire);
  }
  void FillPoll(std::vector<pollfd>* pfds);
  void Dispatch(route::Table* route, const std::vector<pollfd>& pfds);
  /// 下一个定时器（对冲、回退、超时）的毫秒数；没有为 -1。
  int WaitMs() const;
  /// 面板查询：走同一套 Fake-IP / detour。成功返回 id（≥1），失败 -1。
  int Ask(route::Table* route, const std::string& name, unsigned qtype);
  bool TakeApi(ApiDns* out);
  /// 按 dns.rules / 规则 / dns.unknown_domain 选上游（HandleQuery 与路由分析共用）。
  /// qtype 只影响 answer_ip 规则。
  static void PickUpstream(const route::Table* route, const std::string& qname, unsigned qtype,
                           DnsPick* out);

 private:
  struct Query {
    sockaddr_in client;
    /// TCP 客户端 id；UDP 查询为 -1。
    int tcp;
    std::string qname;
    std::string server;
    std::string fallback;
    std::vector<std::string> check_sets;
    /// 原始查询报文（未知域名双查失败回退 Fake-IP 时要回同一 ID）。
    std::vector<std::uint8_t> wire;
    unsigned qtype;
    bool unknown_dual;
    bool unknown_single;
    int job_main;
    int job_fb;
    /// 0 等待，1 不可用（出错或不是规则集里的 IP）。
    int main_state;
    bool fb_done;
    bool done;
    DnsAnswer main;
    DnsAnswer fb;
    std::int64_t started;
    /// >0：AskRealA 的 id，应答不回客户端。
    int real_id;
    Query();
  };
  struct TcpClient {
    int id;
    int fd;
    std::vector<std::uint8_t> in;
    std::vector<std::uint8_t> out;
    std::int64_t last;
    int inflight;
    bool eof;
  };

  void CloseAll();
  bool OpenTcp(const sockaddr_in& addr);
  bool TryLocalReply(route::Table* route, const std::uint8_t* msg, std::size_t length,
                     const sockaddr_in& client, int tcp);
  void SendReply(const sockaddr_in& client, int tcp, const std::uint8_t* msg, std::size_t length);
  void OnQuery(route::Table* route);
  void HandleQuery(route::Table* route, const std::uint8_t* msg, std::size_t length,
                   const sockaddr_in& client, int tcp);
  void OnAccept();
  void OnTcpClient(route::Table* route, TcpClient* c, short revents);
  void FlushTcp(TcpClient* c);
  void OnAnswer(route::Table* route, DnsAnswer* a);
  bool AnswerInSets(route::Table* route, const DnsAnswer& a, const Query& q) const;
  void Settle(route::Table* route, Query* q);
  void SettleUnknown(route::Table* route, Query* q);
  void ReplyUnknownFail(route::Table* route, Query* q);
  /// dns.ipv6=false 时对 AAAA(28)/SVCB(64)/HTTPS(65) 本地回 NODATA。已回则返回 true。
  bool TryBlockV6(route::Table* route, const std::uint8_t* msg, std::size_t length,
                  const sockaddr_in& client, int tcp, const std::string& qname);
  void Reply(route::Table* route, Query* q, DnsAnswer* a, const std::string& via);
  bool RewriteFake(route::Table* route, Query* q, DnsAnswer* a);
  void Drop(Query* q);
  void Timers(route::Table* route);
  TcpClient* FindTcp(int id);
  void DrainRealAsks(route::Table* route);
  void StartReal(route::Table* route, int id, const std::string& name);
  void FinishReal(route::Table* route, Query* q, DnsAnswer* a);
  void PurgeCancel();

  int listen_fd_;
  int tcp_fd_;
  int wake_fd_;
  DnsClient client_;
  std::vector<std::unique_ptr<Query> > queries_;
  std::vector<std::unique_ptr<TcpClient> > tcp_;
  std::deque<ApiDns> api_done_;
  struct RealAsk {
    int id;
    std::string name;
  };
  mutable std::mutex real_mu_;
  std::vector<RealAsk> real_asks_;
  std::map<int, std::uint32_t> real_done_;
  std::set<int> real_cancel_;
  int max_pending_;
  int next_tcp_;
  int next_api_;
  int next_real_;
  Wire* wire_;
};

}  // namespace stack
}  // namespace pcli
