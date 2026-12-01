#pragma once

#include <string>

namespace pcli {
namespace xhttp {

/// 上行模式（同 Xray 的 xhttpSettings.mode）。连接和请求在 stack::XhttpPool / XhttpStream。
enum Mode {
  /// 单条 POST 双向流（REALITY 时 auto 选它）。
  kStreamOne = 0,
  /// 下行 GET + 一条长 POST 上行流。
  kStreamUp = 1,
  /// 下行 GET + 每批一条 POST（auto 在非 REALITY 时选它，能过 CDN）。
  kPacketUp = 2
};

const char* ModeName(Mode mode);
/// 出站里已解析的名字（stream-one / stream-up / packet-up）转回 Mode；空或不认识按 stream-one。
Mode ModeOf(const std::string& name);

/// 请求生成和 HTTP/2 客户端的自检。
bool SelfCheck();

}  // namespace xhttp
}  // namespace pcli
