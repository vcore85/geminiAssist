// XHTTP 模式名。连接池和代理流在 stack/xhttp_pool.cpp，请求生成在 xhttp_req.cpp。
#include "pcli/net/xhttp.hpp"

#include <iostream>

#include "pcli/net/h2conn.hpp"
#include "pcli/net/xhttp_req.hpp"

namespace pcli {
namespace xhttp {

const char* ModeName(Mode mode) {
  switch (mode) {
    case kStreamUp:
      return "stream-up";
    case kPacketUp:
      return "packet-up";
    default:
      return "stream-one";
  }
}

Mode ModeOf(const std::string& name) {
  if (name == "stream-up") {
    return kStreamUp;
  }
  if (name == "packet-up") {
    return kPacketUp;
  }
  return kStreamOne;
}

bool SelfCheck() {
  if (!ReqSelfCheck() || !h2::Conn::SelfCheck() || ModeOf(ModeName(kPacketUp)) != kPacketUp) {
    std::cerr << "xhttp self-check failed\n";
    return false;
  }
  return true;
}

}  // namespace xhttp
}  // namespace pcli
