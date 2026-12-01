#include "resolve.hpp"
#include "pcli/stack/stop.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <netdb.h>
#if defined(__APPLE__)
#include <dns_sd.h>
#endif

namespace ga {
namespace {
#if defined(__APPLE__)
struct Reply {
  sockaddr_storage addresses[4] = {};
  std::size_t count = 0;
  bool complete = false;
};
void DNSSD_API Resolved(DNSServiceRef, DNSServiceFlags flags, uint32_t,
                        DNSServiceErrorType error, const char*, const sockaddr* address,
                        uint32_t, void* context) {
  auto& reply = *static_cast<Reply*>(context);
  if (error == kDNSServiceErr_NoError && address && (flags & kDNSServiceFlagsAdd) &&
      reply.count < 4 && (address->sa_family == AF_INET || address->sa_family == AF_INET6)) {
    const auto n = address->sa_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    std::memcpy(&reply.addresses[reply.count++], address, n);
  }
  reply.complete = error != kDNSServiceErr_NoError || !(flags & kDNSServiceFlagsMoreComing);
}
struct CloseResolver {
  DNSServiceRef ref;
  ~CloseResolver() { DNSServiceRefDeallocate(ref); }
};
#endif
}  // namespace

bool Resolve(const std::string& host, int family, std::vector<sockaddr_storage>* answers) {
  answers->clear();
  if (pcli::stack::StopRequested() || host.empty()) return false;
  // Handle numeric endpoints without entering DNS-SD, including localhost.
  sockaddr_storage literal = {};
  if (family == AF_INET) {
    auto* out = reinterpret_cast<sockaddr_in*>(&literal);
    out->sin_family = AF_INET;
#if defined(__APPLE__)
    out->sin_len = sizeof(*out);
#endif
    if (host == "localhost") {
      out->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      answers->push_back(literal);
      return true;
    }
    if (::inet_pton(AF_INET, host.c_str(), &out->sin_addr) == 1) {
      answers->push_back(literal);
      return true;
    }
  } else if (family == AF_INET6) {
    auto* out = reinterpret_cast<sockaddr_in6*>(&literal);
    out->sin6_family = AF_INET6;
#if defined(__APPLE__)
    out->sin6_len = sizeof(*out);
#endif
    if (host == "localhost") {
      out->sin6_addr = in6addr_loopback;
      answers->push_back(literal);
      return true;
    }
    if (::inet_pton(AF_INET6, host.c_str(), &out->sin6_addr) == 1) {
      answers->push_back(literal);
      return true;
    }
  } else {
    return false;
  }

#if defined(__APPLE__)
  Reply reply;
  DNSServiceRef ref = nullptr;
  const auto protocol = family == AF_INET ? kDNSServiceProtocol_IPv4 : kDNSServiceProtocol_IPv6;
  if (DNSServiceGetAddrInfo(&ref, 0, 0, protocol, host.c_str(), Resolved, &reply) != kDNSServiceErr_NoError)
    return false;
  CloseResolver close{ref};
  pcli::net::PollFd fd = {};
  fd.fd = DNSServiceRefSockFD(ref);
  if (fd.fd < 0) return false;
  fd.events = POLLIN;
  using Clock = std::chrono::steady_clock;
  const auto deadline = Clock::now() + std::chrono::seconds(4);
  while (!reply.complete && !pcli::stack::StopRequested() && Clock::now() < deadline) {
    const int rc = pcli::net::Poll(&fd, 1, 100);
    if (rc < 0 && errno == EINTR) continue;
    if (rc < 0) break;
    if (rc == 0) continue;
    if (!(fd.revents & POLLIN) || DNSServiceProcessResult(ref) != kDNSServiceErr_NoError) break;
  }
  if (!pcli::stack::StopRequested()) answers->assign(reply.addresses, reply.addresses + reply.count);
#else
  // Linux smoke uses libc's system resolver; its own timeout applies.
  addrinfo hints = {};
  hints.ai_family = family;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* raw = nullptr;
  if (::getaddrinfo(host.c_str(), nullptr, &hints, &raw) != 0) return false;
  std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> result(raw, ::freeaddrinfo);
  for (auto* item = raw; item && answers->size() < 4; item = item->ai_next) {
    if (item->ai_family != family || !item->ai_addr || item->ai_addrlen > sizeof(sockaddr_storage)) continue;
    sockaddr_storage address = {};
    std::memcpy(&address, item->ai_addr, item->ai_addrlen);
    answers->push_back(address);
  }
#endif
  return !answers->empty();
}
}  // namespace ga
