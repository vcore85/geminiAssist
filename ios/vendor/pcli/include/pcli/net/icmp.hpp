#pragma once

#include <cstddef>
#include <cstdint>

namespace pcli {
namespace net {

/// 若 frame 是 IPv4 ICMP echo request，就地改成 echo reply。
/// 返回 false 表示不是可回的 ping。
bool TurnEchoRequestIntoReply(std::uint8_t* frame, std::size_t length);

}  // namespace net
}  // namespace pcli
