#pragma once

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#endif

#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace net {

#if defined(_WIN32)
using Socket = SOCKET;
using PollFd = WSAPOLLFD;
using SockLen = int;
constexpr Socket kInvalidSocket = INVALID_SOCKET;
#else
using Socket = int;
using PollFd = ::pollfd;
using SockLen = socklen_t;
constexpr Socket kInvalidSocket = -1;
#endif

/// 新建非阻塞且不可被子进程继承的 socket。
Socket CreateSocket(int family, int type, int protocol = 0);
#if defined(__ANDROID__)
/// Android VpnService.protect(fd) 钩子：CreateSocket 创建 AF_INET/AF_INET6 套接字后自动调用。
void SetSocketProtectHook(bool (*fn)(int));
bool ProtectSocket(Socket fd);
#endif
bool SetSocketNonBlocking(Socket socket);
/// 接收连接，并保证新 socket 非阻塞、不可继承；设置失败即关闭。
Socket AcceptSocket(Socket listener, sockaddr* peer, SockLen* length);
void CloseSocket(Socket socket);
int LastSocketError();
bool SocketWouldBlock(int error);
bool SocketInterrupted(int error);
bool SocketConnectPending(int error);
/// 保留原生 0/-1 语义，单次收发最多 INT_MAX 字节。
int Send(Socket socket, const void* data, std::size_t size);
int Recv(Socket socket, void* data, std::size_t size);
int GetSocketOption(Socket socket, int level, int option, void* value, SockLen* size);
int SetSocketOption(Socket socket, int level, int option, const void* value, SockLen size);
int ShutdownWrite(Socket socket);
int Poll(PollFd* sockets, std::size_t count, int timeout_ms);
/// Windows 出口为十进制物理接口索引，IPv6 套接字按接口 LUID 转换为 IPv6 索引；空值不绑卡。
/// Linux 使用原有 SO_BINDTODEVICE。
bool BindSocketEgress(Socket socket, const std::string& egress);
/// IPv4 为网络序、端口为主机序；指定出口时绑定失败即关闭，不回退默认路由。
Socket ConnectIpv4(std::uint32_t address_be, std::uint16_t port,
                   const std::string& egress = std::string());

class SocketRuntime {
 public:
  SocketRuntime();
  ~SocketRuntime();
  bool Ok() const;
  int Error() const;

 private:
  SocketRuntime(const SocketRuntime&) = delete;
  SocketRuntime& operator=(const SocketRuntime&) = delete;
  int error_;
};

/// 跨线程唤醒：Windows 用互相连接的回环 UDP，Linux 保持非阻塞 pipe。
/// Open 先于通知，析构晚于通知线程退出；只借出等待句柄。
class SocketWake {
 public:
  SocketWake();
  ~SocketWake();
  bool Open();
  Socket Fd() const;
  bool Notify();
  void Drain();

 private:
  SocketWake(const SocketWake&) = delete;
  SocketWake& operator=(const SocketWake&) = delete;
  Socket read_;
  Socket write_;
};

}  // namespace net
}  // namespace pcli
