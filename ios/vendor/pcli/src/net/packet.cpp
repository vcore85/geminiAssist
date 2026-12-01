#include "pcli/net/packet.hpp"

#include "pcli/net/socket.hpp"

#include <cstring>

namespace pcli {
namespace net {
namespace {

std::uint16_t ReadU16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) |
                                    static_cast<unsigned>(p[1]));
}

}  // namespace

std::string Dotted4(std::uint32_t be) {
  char buf[INET_ADDRSTRLEN];
  in_addr addr;
  addr.s_addr = be;
  if (inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == 0) {
    return "?";
  }
  return std::string(buf);
}

const char* L4Name(L4 proto) {
  if (proto == kL4Tcp) {
    return "tcp";
  }
  if (proto == kL4Udp) {
    return "udp";
  }
  if (proto == kL4Icmp) {
    return "icmp";
  }
  return "other";
}

bool ParseIPv4(const std::uint8_t* frame, std::size_t length, Flow* out) {
  if (frame == 0 || out == 0 || length < 20) {
    return false;
  }
  const unsigned version = static_cast<unsigned>(frame[0]) >> 4;
  if (version != 4) {
    return false;
  }
  const unsigned ihl = static_cast<unsigned>(frame[0]) & 0x0u;
  const std::size_t header_len = (static_cast<unsigned>(frame[0]) & 0x0Fu) * 4u;
  (void)ihl;
  if (header_len < 20 || length < header_len) {
    return false;
  }
  const std::size_t tot = ReadU16(frame + 2);
  if (tot < header_len || tot > length) {
    return false;
  }
  Flow flow;
  std::uint32_t src = 0;
  std::uint32_t dst = 0;
  std::memcpy(&src, frame + 12, 4);
  std::memcpy(&dst, frame + 16, 4);
  flow.src_ip = Dotted4(src);
  flow.dst_ip = Dotted4(dst);
  flow.payload_bytes = tot - header_len;
  flow.header_len = header_len;
  const std::uint8_t proto = frame[9];
  const std::uint8_t* l4 = frame + header_len;
  const std::size_t l4_len = tot - header_len;
  const bool non_first_frag = (frame[6] & 0x1fu) != 0 || frame[7] != 0;
  if (proto == 6) {
    flow.l4 = kL4Tcp;
    if (!non_first_frag && l4_len >= 14) {
      flow.src_port = ReadU16(l4);
      flow.dst_port = ReadU16(l4 + 2);
      const unsigned flags = static_cast<unsigned>(l4[13]);
      flow.tcp_syn = (flags & 0x02u) != 0;
      flow.tcp_ack = (flags & 0x10u) != 0;
    }
  } else if (proto == 17) {
    flow.l4 = kL4Udp;
    if (!non_first_frag && l4_len >= 4) {
      flow.src_port = ReadU16(l4);
      flow.dst_port = ReadU16(l4 + 2);
    }
  } else if (proto == 1) {
    flow.l4 = kL4Icmp;
  } else {
    flow.l4 = kL4Unknown;
  }
  *out = flow;
  return true;
}

}  // namespace net
}  // namespace pcli
