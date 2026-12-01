#pragma once

#include <string>
#include <system_error>
#include <type_traits>

namespace pcli {

/// 项目级错误码。
enum class Errc {
  Ok = 0,
  InvalidArgument = 1,
  NotSupported = 2,
  PermissionDenied = 3,
  DeviceBusy = 4,
  IoFailure = 5,
  ProtocolNotBuilt = 6,
  ProtocolUnknown = 7,
  PacketTruncated = 8,
};

const std::error_category& ErrorCategory();
std::error_code MakeError(Errc code);

}  // namespace pcli

namespace std {

template <>
struct is_error_code_enum<pcli::Errc> : true_type {};

}  // namespace std
