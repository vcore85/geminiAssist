#pragma once

#include <iostream>

#if defined(PCLI_GEMINI_MIXED)
namespace pcli {
namespace config_diagnostics {
// Config fields can contain credentials even in places intended for labels.
// Discard diagnostics locally, without redirecting the host app's streams.
struct Sink {
  template <typename T> Sink operator<<(const T&) const { return {}; }
};
}  // namespace config_diagnostics
}  // namespace pcli
#define PCLI_CONFIG_ERR ::pcli::config_diagnostics::Sink{}
#define PCLI_CONFIG_OUT ::pcli::config_diagnostics::Sink{}
#else
#define PCLI_CONFIG_ERR std::cerr
#define PCLI_CONFIG_OUT std::cout
#endif
