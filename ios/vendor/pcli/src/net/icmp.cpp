#include "pcli/net/icmp.hpp"

#include <cstring>

namespace pcli {
namespace net {
namespace {

std::uint16_t Checksum(const std::uint8_t* data, std::size_t length) {
  std::uint32_t sum = 0;
  std::size_t i = 0;
  for (; i + 1 < length; i += 2) {
    sum += static_cast<std::uint32_t>(data[i]) << 8;
    sum += data[i + 1];
  }
  if (i < length) {
    sum += static_cast<std::uint32_t>(data[i]) << 8;
  }
  while (sum >> 16) {
    sum = (sum & 0xFFFFu) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum);
}

}  // namespace

bool TurnEchoRequestIntoReply(std::uint8_t* frame, std::size_t length) {
  if (frame == 0 || length < 28) {
    return false;
  }
  if ((static_cast<unsigned>(frame[0]) >> 4) != 4) {
    return false;
  }
  const std::size_t header_len = (static_cast<unsigned>(frame[0]) & 0x0Fu) * 4u;
  if (header_len < 20 || length < header_len + 8) {
    return false;
  }
  const std::size_t tot =
      (static_cast<std::size_t>(frame[2]) << 8) | static_cast<std::size_t>(frame[3]);
  if (tot < header_len + 8 || tot > length) {
    return false;
  }
  if ((frame[6] & 0x3fu) != 0 || frame[7] != 0) {
    return false;
  }
  if (frame[9] != 1) {
    return false;
  }
  std::uint8_t* icmp = frame + header_len;
  if (icmp[0] != 8 || icmp[1] != 0) {
    return false;
  }
  std::uint8_t src[4];
  std::uint8_t dst[4];
  std::memcpy(src, frame + 12, 4);
  std::memcpy(dst, frame + 16, 4);
  std::memcpy(frame + 12, dst, 4);
  std::memcpy(frame + 16, src, 4);
  frame[8] = 64;
  icmp[0] = 0;
  icmp[2] = 0;
  icmp[3] = 0;
  const std::uint16_t sum = Checksum(icmp, tot - header_len);
  icmp[2] = static_cast<std::uint8_t>(sum >> 8);
  icmp[3] = static_cast<std::uint8_t>(sum & 0xFFu);
  frame[10] = 0;
  frame[11] = 0;
  const std::uint16_t ip_sum = Checksum(frame, header_len);
  frame[10] = static_cast<std::uint8_t>(ip_sum >> 8);
  frame[11] = static_cast<std::uint8_t>(ip_sum & 0xFFu);
  return true;
}

}  // namespace net
}  // namespace pcli
