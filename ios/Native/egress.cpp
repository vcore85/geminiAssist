// App-local sockets have no TUN to bypass. Let the OS route them normally.
#include "pcli/stack/egress.hpp"
#include "pcli/net/socket.hpp"
#include "pcli/stack/v6_edge.hpp"
#include <netinet/tcp.h>

#include <cerrno>
#include <cstring>

namespace pcli { namespace stack {
namespace {
int OpenV6(int type, const std::uint8_t* addr, std::uint16_t port) {
  const int fd = net::CreateSocket(AF_INET6, type);
  if (fd < 0 || addr == nullptr) return fd;
  if (type == SOCK_STREAM) {
    const int on = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  }
  sockaddr_in6 to = {};
#if defined(__APPLE__)
  to.sin6_len = sizeof(to);
#endif
  to.sin6_family = AF_INET6;
  to.sin6_port = htons(port);
  std::memcpy(&to.sin6_addr, addr, 16);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&to), sizeof(to)) == 0) return fd;
  const int error = errno;
  if (type == SOCK_STREAM && net::SocketConnectPending(error)) return fd;
  net::CloseSocket(fd);
  errno = error;
  return -1;
}
}  // namespace

int ConnectStream6(const std::uint8_t addr[16], std::uint16_t port) {
  return OpenV6(SOCK_STREAM, addr, port);
}
int OpenUdp6(const std::uint8_t* dst, std::uint16_t port) {
  return OpenV6(SOCK_DGRAM, dst, port);
}
int DialRealV6(std::uint32_t be, std::uint16_t port) {
  std::uint8_t addr[16];
  return V6Edge::RealV6(be, addr) ? ConnectStream6(addr, port) : -2;
}
net::Socket ConnectStream(std::uint32_t be, std::uint16_t port, const std::string& egress) {
  const int v6 = DialRealV6(be, port);
  return v6 != -2 ? v6 : net::ConnectIpv4(be, port, egress);
}
} }  // namespace pcli::stack
