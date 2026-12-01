#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "pcli/net/h2conn.hpp"
#include "pcli/net/xhttp_opts.hpp"

namespace pcli {
namespace xhttp {

/// 请求种类（同 Xray client.go / dialer.go）。
enum ReqKind {
  /// stream-one：一条双向流，不带会话号。
  kReqStreamOne = 0,
  /// stream-up / packet-up 的下行 GET。
  kReqDownload = 1,
  /// stream-up 的长上行流。
  kReqStreamUp = 2,
  /// packet-up 的一条上行包。
  kReqPacket = 3
};

struct ReqIn {
  ReqKind kind;
  /// https / http
  bool tls;
  /// :authority（Settings::host 已按 host > SNI > 地址补好）。
  std::string authority;
  std::string session;
  std::uint64_t seq;
  /// packet-up 的数据；放在 header / cookie 时编进头，放 body 时只写 content-length。
  const std::uint8_t* payload;
  std::size_t payload_len;
  ReqIn() : kind(kReqStreamOne), tls(false), seq(0), payload(0), payload_len(0) {}
};

/// 按 Xray 的 FillStreamRequest / FillPacketRequest 生成请求（方法、路径和查询、头、padding、
/// 会话号 / 序号放置、浏览器缺省头）。h2 和 h3 共用。返回 packet 的正文要不要另发（放 body 时为真）。
bool BuildRequest(const Settings& s, const ReqIn& in, h2::Request* out);

/// 按 sessionIDTable / sessionIDLength 生成会话号，没配用随机 UUID。
std::string NewSessionId(const Settings& s);

/// padding 值（repeat-x 或 tokenish）。
std::string MakePadding(const std::string& method, std::size_t length);

bool ReqSelfCheck();

}  // namespace xhttp
}  // namespace pcli
