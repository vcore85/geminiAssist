#pragma once

#include <system_error>
#include <utility>

namespace pcli {

/// GCC 7 / C++14 可用的结果类，替代 std::expected。
template <typename T>
class Result {
 public:
  Result() : ec_() {}
  Result(T value) : value_(std::move(value)), ec_() {}
  explicit Result(std::error_code ec) : ec_(ec) {}

  bool Ok() const { return !ec_; }
  std::error_code Error() const { return ec_; }
  T& Value() { return value_; }
  const T& Value() const { return value_; }
  T Take() { return std::move(value_); }

 private:
  T value_;
  std::error_code ec_;
};

}  // namespace pcli
