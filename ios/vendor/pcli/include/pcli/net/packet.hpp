#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace net {

enum L4 {
  kL4Unknown = 0,
  kL4Icmp = 1,
  kL4Tcp = 6,
  kL4Udp = 17
};

struct Flow {
  std::string src_ip;
  std::string dst_ip;
  std::uint16_t src_port;
  std::uint16_t dst_port;
  L4 l4;
  bool tcp_syn;
  bool tcp_ack;
  std::size_t payload_bytes;
  std::size_t header_len;
  Flow()
      : src_port(0),
        dst_port(0),
        l4(kL4Unknown),
        tcp_syn(false),
        tcp_ack(false),
        payload_bytes(0),
        header_len(0) {}
};

bool ParseIPv4(const std::uint8_t* frame, std::size_t length, Flow* out);
const char* L4Name(L4 proto);
/// IPv4 网络序转点分十进制。失败返回 "?"。
std::string Dotted4(std::uint32_t be);

}  // namespace net
}  // namespace pcli
