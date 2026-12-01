#pragma once
#include "pcli/net/socket.hpp"
#include <string>
#include <vector>

namespace ga {
// System resolver, with cancellable polling on Darwin. Returns at most four
// addresses per family. No background work survives cancellation.
bool Resolve(const std::string& host, int family, std::vector<sockaddr_storage>* answers);
}
