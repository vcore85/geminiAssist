#pragma once

#include <cstdint>

namespace pcli {
namespace stack {
namespace netstack {

/// RFC 6298 的重传定时。没有采样时 RTO 为 1 秒。
/// 有采样时下限 200ms（与 Linux TCP_RTO_MIN 相同），避免局域网握手把
/// RTO 采到几毫秒，在对端延迟 ACK 之前连重传 6 次后 RST。
struct RtoState {
  std::uint32_t srtt_us;
  std::uint32_t rttvar_us;
  std::uint32_t rto_us;
  int backoff;
  RtoState() : srtt_us(0), rttvar_us(0), rto_us(1000000u), backoff(0) {}
};

/// 恢复成尚未采样的初值。
void RtoInit(RtoState* state);

/// 记一次 RTT 采样（微秒）。采样为 0 则忽略。
void RtoNoteSample(RtoState* state, std::uint32_t rtt_us);

/// 超时一次：RTO 翻倍，上限 60 秒，backoff 加一，最多记到 6。
void RtoOnTimeout(RtoState* state);

/// 同一段已经超时 6 次。
bool RtoGiveUp(const RtoState* state);

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
