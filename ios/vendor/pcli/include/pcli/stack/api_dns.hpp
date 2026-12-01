#pragma once

#include <cstdint>
#include <vector>

namespace pcli {
namespace stack {

// Wire-format result shared by DNS inbound and the existing API serializer.
struct ApiDns {
  int id;
  bool ok;
  std::vector<std::uint8_t> msg;
  ApiDns() : id(0), ok(false) {}
};

}  // namespace stack
}  // namespace pcli
