#pragma once

#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcli {
namespace reality {

/// REALITY 服务端受理判定结果。
enum AcceptResult {
  kAccepted = 0,
  kFallback = 1,
  kError = 2
};

/// 解码 base64url（无填充或带填充）32 字节 X25519 私钥。
bool DecodePrivateKey(const std::string& text, std::uint8_t out[32]);

/// 由 32 字节 X25519 私钥推导 32 字节 X25519 公钥。
bool DerivePublicKey(const std::uint8_t priv[32], std::uint8_t pub[32]);

/// 240 秒滑动防重放缓存，按 32 字节加密后的 legacy_session_id 去重，限制最大条目防内存 DoS。
class ReplayCache {
 public:
  explicit ReplayCache(std::uint32_t window_sec = 240, std::size_t max_entries = 65536);

  /// 未在时间窗内出现时写入并返回 true；命中重放返回 false。
  bool CheckAndInsert(const std::uint8_t session_id[32], std::uint64_t now_sec);
  /// 返回当前缓存条目数。
  std::size_t Size() const;
  /// 清空全部缓存条目。
  void Clear();

 private:
  ReplayCache(const ReplayCache&);
  ReplayCache& operator=(const ReplayCache&);

  void EvictExpiredLocked(std::uint64_t now_sec);

  std::uint32_t window_sec_;
  std::size_t max_entries_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, std::uint64_t> seen_;
  std::deque<std::pair<std::uint64_t, std::string> > order_;
};

/// REALITY 服务端配置。
struct ServerOpts {
  /// 服务端 X25519 私钥原文（32 字节）。
  std::uint8_t private_key[32];
  /// 允许的 short_id 列表（每项 0..8 字节原文，比较时右侧补 0 至 8 字节）。
  std::vector<std::string> short_ids;
  /// 允许的 SNI 列表（精确小写匹配；非空时缺失或未命中均回落）。
  std::vector<std::string> allowed_snis;
  /// 客户端时间戳最大允许偏差（秒，默认 120）。
  std::uint32_t max_time_diff_sec;
  /// 可选证书长度对齐目标（字节，0 表示不额外填充）。
  std::size_t target_cert_pad_len;
  /// 可选 240 秒滑动防重放缓存（可为空）。
  ReplayCache* replay_cache;

  ServerOpts();
};

/// ClientHello 第 1 层预检通过后的认证上下文。
struct InspectInfo {
  std::uint8_t auth_key[32];
  std::uint8_t short_id[8];
  std::uint32_t timestamp;
  std::string sni;

  InspectInfo();
};

/// 第 1 层握手前 ClientHello 预检（不向套接字写入任何字节）。
/// now_sec 为 0 时使用当前系统 Unix 秒；测试可注入固定时间戳。
AcceptResult InspectClientHello(const ServerOpts& opts, const std::uint8_t* data, std::size_t len,
                                InspectInfo* out, std::uint64_t now_sec = 0);

/// 从目标站服务端首包原始 TLS 记录估算证书段长度（用于 dest 握手长度对齐）。
bool EstimateCertLengthFromServerFlight(const std::uint8_t* data, std::size_t len, std::size_t* out_len);

/// 探测目标站（probe_dest）TLS 1.3 握手证书段长度（毫秒超时，非阻塞实现）。
bool ProbeDestCertLength(const std::string& host, std::uint16_t port, int timeout_ms, std::size_t* out_len);

/// 基于仓内 picotls + 静态 OpenSSL 3.5.8 的 REALITY TLS 1.3 服务端连接。
/// 仅编入 pcli-hy2d，支持 X25519MLKEM768 与 X25519，并始终启用 RFC 8446 Exporter。
class ServerConn {
 public:
  ServerConn();
  ~ServerConn();

  /// 用已捕获的原始 ClientHello 开启服务端 REALITY 握手。
  /// 返回 kFallback / kError 时绝不向 fd 写入任何字节。
  AcceptResult Open(net::Socket fd, const ServerOpts& opts, const std::uint8_t* initial_ch,
                    std::size_t initial_ch_len, std::uint64_t now_sec = 0);
  /// 1 完成，0 继续等，-2 失败。
  int Handshake();
  /// 正数为字节，0 为对端关闭，-1 为稍后重试，-2 为失败。
  int Read(std::uint8_t* buf, std::size_t n);
  int Write(const std::uint8_t* data, std::size_t n);
  /// 发送 TLS close_notify 告警并尽量刷出。
  void Shutdown();
  bool WantWrite() const;
  bool Pending() const;
  /// 导出 RFC 8446 Exporter 密钥（握手完成后可用）。
  bool ExportSecret(const char* label, std::uint8_t* out, std::size_t out_len) const;
  /// 返回实际协商的密钥交换组 ID（0x001d X25519、0x11ec X25519MLKEM768 等；未协商返回 0）。
  std::uint16_t NegotiatedGroupId() const;

  /// 实现细节，仅 reality_server.cpp 内部回调使用。
  struct Impl;

 private:
  ServerConn(const ServerConn&);
  ServerConn& operator=(const ServerConn&);
  int ImplicitHandshake();

  Impl* impl_;
};

}  // namespace reality
}  // namespace pcli
