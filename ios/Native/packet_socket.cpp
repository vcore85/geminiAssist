// Mixed routes SOCKS UDP replies through a private AF_UNIX datagram pair.
// Implement only the adopted packet descriptor, never an OS TUN device.
#include "pcli/tun/device.hpp"
#include "pcli/net/socket.hpp"
#include <cerrno>

namespace pcli {
namespace tun {
Device::Device() : fd_(-1), offload_(false) {}
Device::Device(int fd, const std::string& name, bool offload)
    : fd_(fd), name_(name), offload_(offload) {}
Device Device::Adopt(int fd, const std::string& name) { return Device(fd, name, false); }
Device::Device(Device&& other) : Device() { *this = std::move(other); }
Device& Device::operator=(Device&& other) {
  if (this != &other) {
    CloseFd();
    fd_ = other.fd_;
    other.fd_ = -1;
    name_.swap(other.name_);
    hook_ = other.hook_;
    other.hook_ = nullptr;
  }
  return *this;
}
Device::~Device() { CloseFd(); }
void Device::CloseFd() { net::CloseSocket(fd_); fd_ = -1; }
int Device::NativeFd() const { return fd_; }
const std::string& Device::Name() const { return name_; }
bool Device::IsOpen() const { return fd_ >= 0; }
bool Device::Offload() const { return false; }

Result<std::size_t> Device::Write(const void* buffer, std::size_t length) {
  return WriteRaw(buffer, length);
}
Result<std::size_t> Device::WriteRaw(const void* buffer, std::size_t length) {
  int n;
  do { n = net::Send(fd_, buffer, length); } while (n < 0 && errno == EINTR);
  if (n < 0) return Result<std::size_t>(std::error_code(errno, std::system_category()));
  return Result<std::size_t>(static_cast<std::size_t>(n));
}
}  // namespace tun
}  // namespace pcli
