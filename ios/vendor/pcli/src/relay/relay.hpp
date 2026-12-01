#pragma once

#include <netinet/in.h>
#include <poll.h>

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace relay {

/// 白名单上游：客户端只能按名字选，不能指定任意地址。
struct Upstream {
  std::string name;
  sockaddr_in addr;
};

/// pcli-relay 参数。token 是口令，不写日志。
struct Cfg {
  /// 监听 IPv4，网络序；0 表示 0.0.0.0（收发用 IP_PKTINFO）。
  std::uint32_t listen_be;
  /// 每个端口一个监听套接字，一个端口对应客户端一条路径。
  std::vector<std::uint16_t> ports;
  std::vector<Upstream> ups;
  std::string cert_file;
  std::string key_file;
  std::string token;
  std::uint32_t reorder_us;
  /// 外层拥塞控制名（mpq::CcAlgo）；空串是 bbr。
  std::string cc;
  /// 每条客户端连接的下行数据报队列上限（包）。外层发不动时超出的丢掉。
  int queue;
  int max_conns;
  int max_chans;
  /// 通道上游无收发多久关掉，秒。
  int chan_idle_s;
  /// 外层混淆口令（mpq::ObfsWrap），空为不混淆。开了以后解不出 QUIC 的包一律不回。不写日志。
  std::string obfs;
  /// ClientHello ALPN；空 = h3。填 `pcli-mpq/1` 接旧客户端。
  std::string alpn;
  Cfg();
};

struct Stats {
  std::uint64_t conns;
  std::uint64_t auth_ok;
  std::uint64_t auth_fail;
  std::uint64_t chans;
  std::uint64_t dg_up;    ///< 客户端 → 上游
  std::uint64_t dg_down;  ///< 上游 → 客户端（已关连接；在用连接的另算）
  std::uint64_t dg_drop;  ///< 下行队列满或队头装不下超时（同上）
  std::uint64_t path_bad;  ///< 发出的 PATH_BAD
  std::uint64_t obfs_drop;  ///< 混淆开着时解出来不像 QUIC、没回包就丢的（探测或错口令）
  Stats()
      : conns(0), auth_ok(0), auth_fail(0), chans(0), dg_up(0), dg_down(0), dg_drop(0),
        path_bad(0), obfs_drop(0) {}
};

struct ServerImpl;

/// MPQUIC 中继服务端：picoquic 服务端 + 每通道一个上游 UDP 套接字。单线程。
class Server {
 public:
  Server();
  ~Server();
  bool Start(const Cfg& cfg);
  void AppendPoll(std::vector<pollfd>* pfds) const;
  /// pfds 是上一次 AppendPoll 填的、poll 过的数组：只读有 POLLIN 的监听套接字。0 表示全读。
  void Drive(const std::vector<pollfd>* pfds);
  int WaitMs() const;
  /// 累计统计，含在用连接。
  Stats stats() const;
  int ConnCount() const;

 private:
  ServerImpl* impl_;
  Server(const Server&);
  Server& operator=(const Server&);
};

/// "a,b-c" 端口表。空、0、超过 kMaxPorts 条返回 false。
bool ParsePorts(const std::string& text, std::vector<std::uint16_t>* out);

}  // namespace relay
}  // namespace pcli
