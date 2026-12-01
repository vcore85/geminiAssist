#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// 一条 HTTP/3 头。名字小写。
struct Hy2Hdr {
  std::string name;
  std::string value;
};

/// QUIC 变长整数。失败时不改 *v。
bool Hy2PutVarint(std::vector<std::uint8_t>* out, std::uint64_t v);
bool Hy2TakeVarint(const std::uint8_t* p, std::size_t n, std::size_t* i, std::uint64_t* v);

/// 认证请求头（伪头在前，交给 HTTP/3 层编码）。padding 取区间下界。
/// rx 是 Hysteria-CC-RX 的十进制字节/秒。空串按 0。
bool Hy2AuthHeaders(const std::string& auth, const std::string& rx, std::vector<Hy2Hdr>* hdrs);

const std::uint64_t kHy2CmdTcp = 0x401;
const std::uint64_t kHy2CmdUdpStream = 0x403;

/// TCP 请求：0x401、地址、padding。地址形如 host:port。
bool Hy2EncodeTcpRequest(const std::string& addr, std::vector<std::uint8_t>* out);
/// UDP-over-Stream 请求：0x403、地址、padding。地址形如 host:port。
bool Hy2EncodeUdpStreamRequest(const std::string& addr, std::vector<std::uint8_t>* out);
/// 通用流式请求编码（cmd = 0x401 或 0x403）。
bool Hy2EncodeStreamRequest(std::uint64_t cmd, const std::string& addr, std::vector<std::uint8_t>* out);
/// 解 TCP 请求。1 成功，0 还不够，-1 坏包。
int Hy2DecodeTcpRequest(const std::uint8_t* p, std::size_t n, std::string* addr, std::size_t* used);
/// 解通用流式请求（返回 cmd = 0x401 或 0x403）。1 成功，0 还不够，-1 坏包。
int Hy2DecodeStreamRequest(const std::uint8_t* p, std::size_t n, std::uint64_t* cmd,
                           std::string* addr, std::size_t* used);
/// TCP 响应（status 0 成功）。padding 可空。
bool Hy2EncodeTcpResponse(int status, std::vector<std::uint8_t>* out);

/// TCP 响应。返回 1 且 status==0 表示成功，-1 表示错误或坏包，0 表示还不够。
struct Hy2TcpResp {
  int status;
  std::size_t used;
  Hy2TcpResp() : status(-1), used(0) {}
};
int Hy2DecodeTcpResponse(const std::uint8_t* p, std::size_t n, Hy2TcpResp* out);

/// UDP 数据报。单片时 frag=0 且 count=1。
struct Hy2Udp {
  std::uint32_t sid;
  std::uint16_t pid;
  std::uint8_t frag;
  std::uint8_t count;
  std::string addr;
  std::vector<std::uint8_t> data;
  Hy2Udp() : sid(0), pid(0), frag(0), count(0) {}
};
bool Hy2EncodeUdp(const Hy2Udp& msg, std::vector<std::uint8_t>* out);
std::size_t Hy2EncodeUdpHdr(std::uint32_t sid, std::uint16_t pid, std::uint8_t frag,
                            std::uint8_t count, const std::string& addr,
                            std::uint8_t* out, std::size_t cap);
bool Hy2DecodeUdp(const std::uint8_t* p, std::size_t n, Hy2Udp* msg, bool need_addr = true);

/// Salamander：PSK 最短 4 字节。包格式 [8 字节 salt][XOR 载荷]。
/// out 至少 n+8。成功写入 *out_n。
bool Hy2SalamanderWrap(const std::string& psk, const std::uint8_t* in, std::size_t n,
                       std::uint8_t* out, std::size_t out_cap, std::size_t* out_n);
/// 解包。包长 ≤8 或失败返回 false（调用方丢弃）。
bool Hy2SalamanderUnwrap(const std::string& psk, const std::uint8_t* in, std::size_t n,
                         std::uint8_t* out, std::size_t out_cap, std::size_t* out_n);

/// 启动自检。失败时调用方应拒绝拨号。
bool Hy2CodecOk();

}  // namespace protocol
}  // namespace pcli
