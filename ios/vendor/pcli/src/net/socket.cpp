#include "pcli/net/socket.hpp"

#if defined(_WIN32)
#include "pcli/windows/network.hpp"
#include <windows.h>
#include <iphlpapi.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstring>
#include <limits>

namespace pcli {
namespace net {
namespace {

#if defined(__ANDROID__)
std::atomic<bool (*)(int)> g_protect_hook(nullptr);
#endif

void RestoreSocketError(int error) {
#if defined(_WIN32)
  ::WSASetLastError(error);
#else
  errno = error;
#endif
}

Socket FailedSocket(Socket socket) {
  const int error = LastSocketError();
  CloseSocket(socket);
  RestoreSocketError(error);
  return kInvalidSocket;
}

#if defined(__APPLE__)
bool SetCloseOnExec(int fd) {
  return ::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}

bool ConfigureDarwinSocket(Socket fd) {
  const int on = 1;
  return SetCloseOnExec(fd) && SetSocketNonBlocking(fd) &&
         ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) == 0;
}
#endif

int TransferSize(std::size_t size) {
  return size > static_cast<std::size_t>(INT_MAX) ? INT_MAX : static_cast<int>(size);
}

}  // namespace

#if defined(__ANDROID__)
void SetSocketProtectHook(bool (*fn)(int)) {
  g_protect_hook.store(fn, std::memory_order_release);
}
bool ProtectSocket(Socket fd) {
  bool (*hook)(int) = g_protect_hook.load(std::memory_order_acquire);
  return hook == nullptr || hook(fd);
}
#endif

Socket CreateSocket(int family, int type, int protocol) {
#if defined(_WIN32)
  const Socket socket = ::WSASocketW(family, type, protocol, 0, 0,
                                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
  if (socket != kInvalidSocket && !SetSocketNonBlocking(socket)) {
    return FailedSocket(socket);
  }
  return socket;
#elif defined(__APPLE__)
  const Socket fd = ::socket(family, type, protocol);
  return fd != kInvalidSocket && !ConfigureDarwinSocket(fd) ? FailedSocket(fd) : fd;
#else
  const Socket fd = ::socket(family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, protocol);
#if defined(__ANDROID__)
  if (fd != kInvalidSocket && (family == AF_INET || family == AF_INET6)) {
    if (!ProtectSocket(fd)) {
      CloseSocket(fd);
      errno = EPERM;
      return kInvalidSocket;
    }
  }
#endif
  return fd;
#endif
}

bool SetSocketNonBlocking(Socket socket) {
#if defined(_WIN32)
  u_long enabled = 1;
  return ::ioctlsocket(socket, FIONBIO, &enabled) == 0;
#else
  const int flags = ::fcntl(socket, F_GETFL, 0);
  return flags >= 0 && ::fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}
Socket AcceptSocket(Socket listener, sockaddr* peer, SockLen* length) {
#if defined(_WIN32)
  const Socket socket = ::accept(listener, peer, length);
  if (socket == kInvalidSocket) {
    return kInvalidSocket;
  }
  if (!::SetHandleInformation(reinterpret_cast<HANDLE>(socket), HANDLE_FLAG_INHERIT, 0)) {
    // SetHandleInformation 返回 Win32 错误，而非 WSA 错误。
    const DWORD error = ::GetLastError();
    CloseSocket(socket);
    ::WSASetLastError(error == ERROR_INVALID_HANDLE ? WSAENOTSOCK : WSAEACCES);
    return kInvalidSocket;
  }
  if (!SetSocketNonBlocking(socket)) {
    return FailedSocket(socket);
  }
  return socket;
#elif defined(__APPLE__)
  const Socket fd = ::accept(listener, peer, length);
  return fd != kInvalidSocket && !ConfigureDarwinSocket(fd) ? FailedSocket(fd) : fd;
#else
  return ::accept4(listener, peer, length, SOCK_NONBLOCK | SOCK_CLOEXEC);
#endif
}


void CloseSocket(Socket socket) {
  if (socket == kInvalidSocket) {
    return;
  }
#if defined(_WIN32)
  ::closesocket(socket);
#else
  ::close(socket);
#endif
}

int LastSocketError() {
#if defined(_WIN32)
  return ::WSAGetLastError();
#else
  return errno;
#endif
}

bool SocketWouldBlock(int error) {
#if defined(_WIN32)
  return error == WSAEWOULDBLOCK;
#else
  return error == EAGAIN || error == EWOULDBLOCK;
#endif
}

bool SocketInterrupted(int error) {
#if defined(_WIN32)
  return error == WSAEINTR;
#else
  return error == EINTR;
#endif
}

bool SocketConnectPending(int error) {
#if defined(_WIN32)
  return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS || error == WSAEALREADY;
#else
  return error == EINPROGRESS || error == EALREADY || SocketWouldBlock(error);
#endif
}

int Send(Socket socket, const void* data, std::size_t size) {
#if defined(_WIN32) || defined(__APPLE__)
  return static_cast<int>(::send(socket, static_cast<const char*>(data), TransferSize(size), 0));
#else
  return static_cast<int>(::send(socket, data, TransferSize(size), MSG_NOSIGNAL));
#endif
}

int Recv(Socket socket, void* data, std::size_t size) {
#if defined(_WIN32)
  return ::recv(socket, static_cast<char*>(data), TransferSize(size), 0);
#else
  return static_cast<int>(::recv(socket, data, TransferSize(size), 0));
#endif
}

int GetSocketOption(Socket socket, int level, int option, void* value, SockLen* size) {
#if defined(_WIN32)
  return ::getsockopt(socket, level, option, static_cast<char*>(value), size);
#else
  return ::getsockopt(socket, level, option, value, size);
#endif
}

int SetSocketOption(Socket socket, int level, int option, const void* value, SockLen size) {
#if defined(_WIN32)
  return ::setsockopt(socket, level, option, static_cast<const char*>(value), size);
#else
  return ::setsockopt(socket, level, option, value, size);
#endif
}

int ShutdownWrite(Socket socket) {
#if defined(_WIN32)
  return ::shutdown(socket, SD_SEND);
#else
  return ::shutdown(socket, SHUT_WR);
#endif
}

int Poll(PollFd* sockets, std::size_t count, int timeout_ms) {
#if defined(_WIN32)
  if (count > static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())) {
    ::WSASetLastError(WSAEINVAL);
    return -1;
  }
  bool has_socket = false;
  for (std::size_t i = 0; i < count; ++i) {
    sockets[i].revents = 0;
    if (sockets[i].fd != kInvalidSocket) {
      has_socket = true;
    }
  }
  // WSAPoll 不接受空集合或全无效集合；poll 则允许仅等待超时。
  if (!has_socket) {
    ::Sleep(timeout_ms < 0 ? INFINITE : static_cast<DWORD>(timeout_ms));
    return 0;
  }
  return ::WSAPoll(sockets, static_cast<ULONG>(count), timeout_ms);
#else
  if (count > static_cast<std::size_t>((std::numeric_limits<nfds_t>::max)())) {
    errno = EINVAL;
    return -1;
  }
  return ::poll(sockets, static_cast<nfds_t>(count), timeout_ms);
#endif
}

bool BindSocketEgress(Socket socket, const std::string& egress) {
  if (egress.empty()) {
    return true;
  }
#if defined(PCLI_GEMINI_MIXED)
  (void)socket;
  errno = ENOTSUP;  // use default routing; named/bound egress is not in the app profile
  return false;
#elif defined(__ANDROID__)
  (void)socket;
  return true;
#elif defined(_WIN32)
  ULONG index = 0;
  for (std::size_t i = 0; i < egress.size(); ++i) {
    const char c = egress[i];
    if (c < '0' || c > '9' ||
        index > ((std::numeric_limits<ULONG>::max)() - static_cast<ULONG>(c - '0')) / 10) {
      ::WSASetLastError(WSAEINVAL);
      return false;
    }
    index = index * 10 + static_cast<ULONG>(c - '0');
  }
  MIB_IF_ROW2 row = {};
  row.InterfaceIndex = index;
  if (index == 0 || GetIfEntry2(&row) != NO_ERROR || row.OperStatus != IfOperStatusUp ||
      !pcli::windows::EligibleEgressInterface(row, true)) {
    ::WSASetLastError(WSAEADDRNOTAVAIL);
    return false;
  }
  WSAPROTOCOL_INFOW protocol = {};
  SockLen protocol_size = sizeof(protocol);
  if (GetSocketOption(socket, SOL_SOCKET, SO_PROTOCOL_INFOW, &protocol, &protocol_size) != 0)
    return false;
  if (protocol.iAddressFamily == AF_INET6) {
    MIB_IPINTERFACE_ROW ipv6 = {};
    InitializeIpInterfaceEntry(&ipv6);
    ipv6.Family = AF_INET6;
    ipv6.InterfaceLuid = row.InterfaceLuid;
    const DWORD result = GetIpInterfaceEntry(&ipv6);
    if (result != NO_ERROR || ipv6.InterfaceIndex == 0) {
      ::WSASetLastError(WSAEADDRNOTAVAIL);
      return false;
    }
    // IPV6_UNICAST_IF takes the IPv6 interface index in host byte order.
    const DWORD ipv6_index = ipv6.InterfaceIndex;
    return SetSocketOption(socket, IPPROTO_IPV6, IPV6_UNICAST_IF,
                           &ipv6_index, sizeof(ipv6_index)) == 0;
  }
  if (protocol.iAddressFamily != AF_INET) {
    ::WSASetLastError(WSAEAFNOSUPPORT);
    return false;
  }
  // IP_UNICAST_IF uses a network-byte-order interface index.
  const DWORD interface_be = htonl(index);
  return SetSocketOption(socket, IPPROTO_IP, IP_UNICAST_IF,
                         &interface_be, sizeof(interface_be)) == 0;
#else
  return SetSocketOption(socket, SOL_SOCKET, SO_BINDTODEVICE,
                         egress.c_str(), static_cast<SockLen>(egress.size() + 1)) == 0;
#endif
}

Socket ConnectIpv4(std::uint32_t address_be, std::uint16_t port,
                   const std::string& egress) {
  const Socket socket = CreateSocket(AF_INET, SOCK_STREAM);
  if (socket == kInvalidSocket) {
    return kInvalidSocket;
  }
#if defined(_WIN32)
  // 固定的 loopback 对端不可能命中 W3 的受限目标路由，绑物理接口反而不可达。
  const bool bind_egress = (ntohl(address_be) >> 24) != 127;
#else
  const bool bind_egress = true;
#endif
  if (bind_egress && !BindSocketEgress(socket, egress)) {
    return FailedSocket(socket);
  }
  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = address_be;
  address.sin_port = htons(port);
  if (::connect(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 &&
      !SocketConnectPending(LastSocketError())) {
    return FailedSocket(socket);
  }
  return socket;
}

SocketRuntime::SocketRuntime() : error_(0) {
#if defined(_WIN32)
  WSADATA data = {};
  error_ = ::WSAStartup(MAKEWORD(2, 2), &data);
  if (error_ == 0 && data.wVersion != MAKEWORD(2, 2)) {
    ::WSACleanup();
    error_ = WSAVERNOTSUPPORTED;
  }
#endif
}

SocketRuntime::~SocketRuntime() {
#if defined(_WIN32)
  if (Ok()) {
    ::WSACleanup();
  }
#endif
}

bool SocketRuntime::Ok() const { return error_ == 0; }
int SocketRuntime::Error() const { return error_; }

SocketWake::SocketWake() : read_(kInvalidSocket), write_(kInvalidSocket) {}

SocketWake::~SocketWake() {
  CloseSocket(read_);
  CloseSocket(write_);
}

bool SocketWake::Open() {
  if (read_ != kInvalidSocket) {
    return true;
  }
#if defined(_WIN32)
  Socket receiver = CreateSocket(AF_INET, SOCK_DGRAM);
  if (receiver == kInvalidSocket) {
    return false;
  }
  Socket sender = CreateSocket(AF_INET, SOCK_DGRAM);
  if (sender == kInvalidSocket) {
    FailedSocket(receiver);
    return false;
  }
  sockaddr_in receive_address = {};
  receive_address.sin_family = AF_INET;
  receive_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sockaddr_in send_address = receive_address;
  SockLen receive_size = sizeof(receive_address);
  SockLen send_size = sizeof(send_address);
  if (::bind(receiver, reinterpret_cast<const sockaddr*>(&receive_address), receive_size) != 0 ||
      ::bind(sender, reinterpret_cast<const sockaddr*>(&send_address), send_size) != 0 ||
      ::getsockname(receiver, reinterpret_cast<sockaddr*>(&receive_address), &receive_size) != 0 ||
      ::getsockname(sender, reinterpret_cast<sockaddr*>(&send_address), &send_size) != 0 ||
      ::connect(sender, reinterpret_cast<const sockaddr*>(&receive_address), receive_size) != 0 ||
      ::connect(receiver, reinterpret_cast<const sockaddr*>(&send_address), send_size) != 0) {
    const int error = LastSocketError();
    CloseSocket(receiver);
    CloseSocket(sender);
    RestoreSocketError(error);
    return false;
  }
  read_ = receiver;
  write_ = sender;
#else
  int pipes[2];
#if defined(__APPLE__)
  if (::pipe(pipes) != 0) return false;
  if (!SetCloseOnExec(pipes[0]) || !SetCloseOnExec(pipes[1]) ||
      !SetSocketNonBlocking(pipes[0]) || !SetSocketNonBlocking(pipes[1])) {
    const int error = errno;
    CloseSocket(pipes[0]);
    CloseSocket(pipes[1]);
    errno = error;
    return false;
  }
#else
  if (::pipe2(pipes, O_NONBLOCK | O_CLOEXEC) != 0) return false;
#endif
  read_ = pipes[0];
  write_ = pipes[1];
#endif
  return true;
}

Socket SocketWake::Fd() const { return read_; }

bool SocketWake::Notify() {
  if (write_ == kInvalidSocket) {
    return false;
  }
  const char byte = 1;
  for (;;) {
#if defined(_WIN32)
    const int result = Send(write_, &byte, sizeof(byte));
#else
    const int result = static_cast<int>(::write(write_, &byte, sizeof(byte)));
#endif
    if (result > 0) {
      return true;
    }
    const int error = LastSocketError();
    if (result < 0 && SocketInterrupted(error)) {
      continue;
    }
    // 已满的 pipe/socket 已可读；先前的通知足以唤醒。
    return result < 0 && SocketWouldBlock(error);
  }
}

void SocketWake::Drain() {
  if (read_ == kInvalidSocket) {
    return;
  }
  char bytes[256];
  for (;;) {
#if defined(_WIN32)
    const int result = Recv(read_, bytes, sizeof(bytes));
#else
    const int result = static_cast<int>(::read(read_, bytes, sizeof(bytes)));
#endif
    if (result > 0) {
      continue;
    }
    if (result < 0 && SocketInterrupted(LastSocketError())) {
      continue;
    }
    return;
  }
}

}  // namespace net
}  // namespace pcli
