#include "pcli/outbound/registry.hpp"

namespace pcli {
namespace outbound {

Registry& Registry::Instance() {
  static Registry registry;
  return registry;
}

void Registry::Add(const std::string& type) { types_.push_back(type); }

bool Registry::Contains(const std::string& type) const {
  for (std::size_t i = 0; i < types_.size(); ++i) {
    if (types_[i] == type) {
      return true;
    }
  }
  return false;
}

std::vector<std::string> Registry::BuiltTypes() const { return types_; }

AutoReg::AutoReg(const std::string& type) { Registry::Instance().Add(type); }

}  // namespace outbound
}  // namespace pcli
