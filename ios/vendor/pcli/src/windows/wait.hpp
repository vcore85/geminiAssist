#pragma once

#include "pcli/net/socket.hpp"
#include <windows.h>
#include <vector>

namespace pcli {
namespace windows {

/// 一条 owner 等待所有 socket 和原生事件，不为 TUN 桥接增加线程。
class NetworkWait {
 public:
  NetworkWait() : event_(WSACreateEvent()) {}
  ~NetworkWait() { if (event_ != WSA_INVALID_EVENT) WSACloseEvent(event_); }
  NetworkWait(const NetworkWait&) = delete;
  NetworkWait& operator=(const NetworkWait&) = delete;
  bool Ok() const { return event_ != WSA_INVALID_EVENT; }

  /// HANDLE 所有权仍在调用方；network 唤醒后由 owner 重查，不在回调里重建。
  bool Wait(std::vector<net::PollFd>* sockets, HANDLE tun, HANDLE stop,
            DWORD timeout, HANDLE network) {
    if (!Ok() || !ResetEvent(event_)) {
      return false;
    }
    for (std::size_t i = 0; i < sockets->size(); ++i) {
      const net::PollFd& fd = (*sockets)[i];
      if (fd.fd == net::kInvalidSocket) {
        continue;
      }
      long mask = FD_CLOSE;
      if ((fd.events & POLLIN) != 0) mask |= FD_READ | FD_ACCEPT;
      if ((fd.events & POLLOUT) != 0) mask |= FD_WRITE | FD_CONNECT;
      if (WSAEventSelect(fd.fd, event_, mask) != 0) {
        return false;
      }
    }
    // 多 socket 共用事件：注册期间发生的就绪由这次 poll 捕获，之后的新就绪触发事件。
    // 不用逐 socket WaitForMultipleObjects，避免 64 HANDLE 上限。
    int ready = net::Poll(sockets->empty() ? nullptr : &(*sockets)[0], sockets->size(), 0);
    if (ready < 0) {
      return false;
    }
    if (ready == 0) {
      HANDLE events[4] = {stop, event_, nullptr, nullptr};
      DWORD count = 2;
      if (network != nullptr) events[count++] = network;
      if (tun != nullptr) events[count++] = tun;
      if (WaitForMultipleObjects(count, events, FALSE, timeout) == WAIT_FAILED) {
        return false;
      }
      ready = net::Poll(sockets->empty() ? nullptr : &(*sockets)[0], sockets->size(), 0);
    }
    return ready >= 0;
  }

 private:
  WSAEVENT event_;
};

}  // namespace windows
}  // namespace pcli
