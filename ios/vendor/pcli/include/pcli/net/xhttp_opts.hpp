#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace pcli {
namespace xhttp {

/// Xray 的 Int32Range：数字或 "a-b"。to 为 0 表示没写。
struct Range {
  std::int32_t from;
  std::int32_t to;
  Range() : from(0), to(0) {}
  Range(std::int32_t a, std::int32_t b) : from(a), to(b) {}
  bool Set() const { return to > 0; }
  /// [from, to] 里随机取一个；没写为 0。
  std::int32_t Pick() const;
};

/// xhttpSettings.xmux（同 Xray）。全没写时按 Xray 缺省：maxConnections 3、
/// hMaxRequestTimes 600-900、hMaxReusableSecs 1800-3000。
struct Xmux {
  Range max_concurrency;
  Range max_connections;
  Range c_max_reuse_times;
  Range h_max_request_times;
  Range h_max_reusable_secs;
  /// 秒；0 用缺省，负数关保活。
  std::int64_t keep_alive_secs;
  Xmux() : keep_alive_secs(0) {}
};

/// pcli 扩展 `ipPool`：同一端的一组 CDN IP。每条新连接从池里挑一个先探测过可用的 IP，
/// 同时最多用 parallel 个不同 IP；hop_secs > 0 时定期换一批 IP（旧连接跑完即关）。
struct IpPool {
  /// 网络序 IPv4，已去重。
  std::vector<std::uint32_t> addrs_be;
  /// 同时使用的不同 IP 数；0 用 maxConnections。
  std::int32_t parallel;
  /// 换 IP 的周期（秒）；0 不换。
  std::int32_t hop_secs;
  /// 探测超时（毫秒）。
  std::int32_t probe_ms;
  /// 每个地址最多探测几轮（只重试没通的）；丢包线路上首个 SYN 丢了要一秒多才重传。
  std::int32_t probe_tries;
  /// 排空中（已换走但还有流在跑）的连接上限；到顶就推迟跳跃。0 用 parallel × 2。
  std::int32_t max_draining;
  /// 排空超过这么久强制关（会打断剩下的流）；0 永不强制。
  std::int32_t drain_secs;
  /// 同一客户端源 IP 访问同一域名固定走同一个池内 IP（一致性哈希）；关了就按"当前连接最少"选。
  bool affinity;
  IpPool()
      : parallel(0), hop_secs(0), probe_ms(1500), probe_tries(2), max_draining(0), drain_secs(0),
        affinity(true) {}
  bool Enabled() const { return !addrs_be.empty(); }
};

/// 一份 xhttpSettings（上行和 downloadSettings 各一份），已按 Xray Build() 补好缺省值。
struct Settings {
  std::string host;
  /// 规范化后的路径（以 '/' 开头；session / seq 放在路径里时以 '/' 结尾）。
  std::string path;
  /// path 里 '?' 后面的原文。
  std::string query;
  std::vector<std::pair<std::string, std::string> > headers;
  Range padding_bytes;
  bool padding_obfs;
  std::string padding_key;
  std::string padding_header;
  /// queryInHeader / header / cookie / query
  std::string padding_placement;
  /// repeat-x / tokenish
  std::string padding_method;
  std::string uplink_method;
  /// path / header / cookie / query
  std::string session_placement;
  std::string session_key;
  std::string seq_placement;
  std::string seq_key;
  /// auto / body / header / cookie
  std::string data_placement;
  std::string data_key;
  Range chunk_size;
  bool no_grpc_header;
  Range max_each_post;
  Range min_post_interval_ms;
  /// 会话号字符表（已展开预置名）；空用 UUID。
  std::string session_table;
  Range session_length;
  Xmux xmux;
  IpPool ip_pool;
  Settings();
};

/// downloadSettings 的拨号部分。
struct Endpoint {
  std::uint32_t server_be;
  std::uint16_t port;
  bool tls;
  bool insecure;
  std::string sni;
  std::string alpn;
  std::string ca_file;
  std::string reality_pbk;
  std::string reality_sid;
  std::string reality_fp;
  Endpoint() : server_be(0), port(0), tls(false), insecure(false) {}
};

/// 一个 xhttp 出站的全部传输参数。
struct Opts {
  Settings up;
  /// 上行（出站本身）走 HTTP/3：TLS ALPN 恰好为 h3。
  bool up_h3;
  bool has_download;
  Endpoint down_ep;
  Settings down;
  Opts() : up_h3(false), has_download(false) {}
};

typedef std::shared_ptr<const Opts> OptsPtr;

}  // namespace xhttp
}  // namespace pcli
