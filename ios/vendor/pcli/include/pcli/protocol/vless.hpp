#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// XTLS Vision 的 flow 名。
const char kVlessFlowVision[] = "xtls-rprx-vision";
/// Xray 扩展 Vision flow：放行 UDP/443，线上 Addons.Flow 仍编码为 xtls-rprx-vision。
const char kVlessFlowVisionUdp443[] = "xtls-rprx-vision-udp443";

const std::uint8_t kVlessCmdTcp = 0x01;
const std::uint8_t kVlessCmdUdp = 0x02;
const std::uint8_t kVlessCmdMux = 0x03;

const std::uint8_t kXudpStatusNew = 0x01;
const std::uint8_t kXudpStatusKeep = 0x02;
const std::uint8_t kXudpStatusEnd = 0x03;
const std::uint8_t kXudpStatusKeepAlive = 0x04;
const std::uint8_t kXudpOptData = 0x01;
const std::uint8_t kXudpOptError = 0x02;

/// flow 是否为 Vision（xtls-rprx-vision 或 xtls-rprx-vision-udp443）。
bool VlessIsVisionFlow(const std::string& flow);

/// VLESS 请求目标。domain 非空时用域名（或 IPv6 字面量）地址，否则用 IPv4。
/// cmd 为 0x01（TCP）、0x02（UDP）或 0x03（Mux/XUDP，不带端口和地址）。
/// flow 为空或 Vision flow（线上统一编码为 xtls-rprx-vision）。
struct VlessAddr {
  std::uint32_t be_addr;
  std::uint16_t port;
  std::uint8_t cmd;
  std::string domain;
  std::string flow;
  VlessAddr() : be_addr(0), port(0), cmd(kVlessCmdTcp) {}
};

/// XUDP 帧内的目标 / 来源地址。
struct XudpAddr {
  std::uint32_t be_addr;
  std::uint16_t port;
  std::string domain;
  XudpAddr() : be_addr(0), port(0) {}
};

/// XUDP 编码输入。is_new 为真发 StatusNew（0x01），否则发 StatusKeep（0x02）。
/// global_id 非空且 is_new 为真时附带 8 字节 GlobalID（Xray full-cone 映射，sing-box 兼容忽略）。
struct XudpFrameIn {
  bool is_new;
  XudpAddr addr;
  const std::uint8_t* payload;
  std::size_t payload_n;
  const std::uint8_t* global_id;
  XudpFrameIn() : is_new(false), payload(0), payload_n(0), global_id(0) {}
};

/// XUDP 解码出的单个帧。
struct XudpPacket {
  std::uint8_t status;
  std::uint8_t option;
  bool has_addr;
  XudpAddr addr;
  std::vector<std::uint8_t> payload;
  XudpPacket() : status(0), option(0), has_addr(false) {}
};

/// 生成请求头。uuid 是 8-4-4-4-12 或 32 位十六进制。
/// flow 为空时 addon 长度为 0；为 Vision flow 时 addon 是 protobuf `Addons{Flow="xtls-rprx-vision"}`。
bool VlessHeader(const std::string& uuid, const VlessAddr& addr,
                 std::vector<std::uint8_t>* out);

/// 解析 UUID 文本到 16 字节。
bool VlessUuid(const std::string& text, std::uint8_t out[16]);

/// VLESS UDP 帧（普通 cmd=0x02 的明文 packet encoding）：目的地址只在请求头出现一次，
/// 之后两个方向每包都是 [长度 2 字节大端][payload]。
bool VlessUdpFrame(const std::vector<std::uint8_t>& payload, std::vector<std::uint8_t>* out);

/// 生成 XUDP 8 字节 GlobalID（按进程随机键 + 源 IP/端口派生，供 Xray full-cone NAT 使用）。
bool VlessXudpGlobalId(std::uint32_t src_be, std::uint16_t sport, std::uint8_t out[8]);

/// 编码一帧 XUDP（Xray / sing-box 互通格式，session_id=0，PortThenAddress）。
bool VlessXudpFrame(const XudpFrameIn& in, std::vector<std::uint8_t>* out);

/// 从流缓冲开头解码一帧 XUDP。返回消耗字节数（>0），0 表示数据不足，-1 表示畸形帧。
int VlessXudpDecode(const std::uint8_t* data, std::size_t n, XudpPacket* pkt);

}  // namespace protocol
}  // namespace pcli
