#include "pcli/error.hpp"

namespace pcli {
namespace {

class PcliCategory final : public std::error_category {
 public:
  const char* name() const noexcept override { return "pcli"; }

  std::string message(int code) const override {
    switch (static_cast<Errc>(code)) {
      case Errc::Ok:
        return "ok";
      case Errc::InvalidArgument:
        return "invalid argument";
      case Errc::NotSupported:
        return "not supported on this platform";
      case Errc::PermissionDenied:
        return "permission denied (need CAP_NET_ADMIN)";
      case Errc::DeviceBusy:
        return "device busy";
      case Errc::IoFailure:
        return "io failure";
      case Errc::ProtocolNotBuilt:
        return "protocol not built into this binary";
      case Errc::ProtocolUnknown:
        return "unknown protocol";
      case Errc::PacketTruncated:
        return "packet truncated";
      default:
        return "unknown error";
    }
  }
};

}  // namespace

const std::error_category& ErrorCategory() {
  static PcliCategory cat;
  return cat;
}

std::error_code MakeError(Errc code) {
  return {static_cast<int>(code), ErrorCategory()};
}

}  // namespace pcli
