#include "pcli/stack/netstack/csum.hpp"

#include <cstring>

namespace pcli {
namespace stack {
namespace netstack {
namespace {

std::uint32_t AddBytes(const std::uint8_t* data, std::size_t len, std::uint32_t sum) {
  if (data == 0) {
    return sum;
  }
  while (len >= 8) {
    sum += (static_cast<std::uint32_t>(data[0]) << 8) | data[1];
    sum += (static_cast<std::uint32_t>(data[2]) << 8) | data[3];
    sum += (static_cast<std::uint32_t>(data[4]) << 8) | data[5];
    sum += (static_cast<std::uint32_t>(data[6]) << 8) | data[7];
    data += 8;
    len -= 8;
  }
  while (len > 1) {
    sum += (static_cast<std::uint32_t>(data[0]) << 8) | data[1];
    data += 2;
    len -= 2;
  }
  if (len == 1) {
    sum += static_cast<std::uint32_t>(data[0]) << 8;
  }
  return sum;
}

std::uint16_t Fold(std::uint32_t sum) {
  while ((sum >> 16) != 0) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum);
}

void AddAddr(std::uint32_t be, std::uint32_t* sum) {
  std::uint8_t raw[4];
  std::memcpy(raw, &be, 4);
  *sum = AddBytes(raw, 4, *sum);
}

}  // namespace

std::uint16_t IpChecksum(const std::uint8_t* header, std::size_t len) {
  if (header == 0 || len < 20) {
    return 0;
  }
  return Fold(AddBytes(header, len, 0));
}

std::uint16_t TcpChecksum(const TcpCsum& in) {
  if (in.tcp == 0) {
    return 0;
  }
  std::uint32_t sum = 0;
  AddAddr(in.src_be, &sum);
  AddAddr(in.dst_be, &sum);
  sum += 6u;
  sum += static_cast<std::uint32_t>(in.len);
  sum = AddBytes(in.tcp, in.len, sum);
  if (in.len >= 18) {
    const std::uint32_t existing =
        (static_cast<std::uint32_t>(in.tcp[16]) << 8) | in.tcp[17];
    while ((sum >> 16) != 0) {
      sum = (sum & 0xffffu) + (sum >> 16);
    }
    sum += 0xffffu - existing;
  }
  return Fold(sum);
}

bool ChecksumOk(const std::uint8_t* data, std::size_t len) {
  std::uint32_t sum = AddBytes(data, len, 0);
  while ((sum >> 16) != 0) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return sum == 0xffffu;
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
