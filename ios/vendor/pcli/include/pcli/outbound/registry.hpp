#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace pcli {
namespace outbound {

struct Profile {
  std::string type;
  std::string name;
  std::string server;
  std::uint16_t port;
  Profile() : port(0) {}
};

class Registry {
 public:
  static Registry& Instance();
  void Add(const std::string& type);
  bool Contains(const std::string& type) const;
  std::vector<std::string> BuiltTypes() const;

 private:
  std::vector<std::string> types_;
};

struct AutoReg {
  explicit AutoReg(const std::string& type);
};

}  // namespace outbound
}  // namespace pcli
