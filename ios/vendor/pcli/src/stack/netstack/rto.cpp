#include "pcli/stack/netstack/rto.hpp"

namespace pcli {
namespace stack {
namespace netstack {
namespace {

const std::uint32_t kRtoInitUs = 1000000u;
const std::uint32_t kRtoMinUs = 200000u;
const std::uint32_t kRtoCapUs = 60000000u;
const std::uint32_t kGranularityUs = 1000u;

std::uint32_t ClampRto(std::uint32_t rto_us) {
  if (rto_us < kRtoMinUs) {
    return kRtoMinUs;
  }
  if (rto_us > kRtoCapUs) {
    return kRtoCapUs;
  }
  return rto_us;
}

}  // namespace

void RtoInit(RtoState* state) {
  if (state == 0) {
    return;
  }
  state->srtt_us = 0;
  state->rttvar_us = 0;
  state->rto_us = kRtoInitUs;
  state->backoff = 0;
}

void RtoNoteSample(RtoState* state, std::uint32_t rtt_us) {
  if (state == 0 || rtt_us == 0) {
    return;
  }
  if (state->srtt_us == 0) {
    state->srtt_us = rtt_us;
    state->rttvar_us = rtt_us / 2u;
  } else {
    const std::uint32_t delta =
        state->srtt_us > rtt_us ? state->srtt_us - rtt_us : rtt_us - state->srtt_us;
    state->rttvar_us = (3u * state->rttvar_us + delta) / 4u;
    state->srtt_us = (7u * state->srtt_us + rtt_us) / 8u;
  }
  std::uint32_t var = state->rttvar_us * 4u;
  if (var < kGranularityUs) {
    var = kGranularityUs;
  }
  state->rto_us = ClampRto(state->srtt_us + var);
  state->backoff = 0;
}

void RtoOnTimeout(RtoState* state) {
  if (state == 0) {
    return;
  }
  if (state->backoff < 6) {
    state->backoff += 1;
  }
  if (state->rto_us > kRtoCapUs / 2u) {
    state->rto_us = kRtoCapUs;
    return;
  }
  state->rto_us = ClampRto(state->rto_us * 2u);
}

bool RtoGiveUp(const RtoState* state) { return state != 0 && state->backoff >= 6; }

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
