#include "pcli/tun/device.hpp"

#include "pcli/error.hpp"

namespace pcli {
namespace tun {

Device::Device() : fd_(-1), offload_(false) {}
Device Device::Adopt(int fd, const std::string& name) { return Device(fd, name, false); }

Device::Device(int fd, const std::string& name, bool offload)
    : fd_(fd), name_(name), offload_(offload) {}
Device::Device(Device&& other) : fd_(other.fd_), name_(), offload_(other.offload_) {
  name_.swap(other.name_);
  other.fd_ = -1;
  other.offload_ = false;
  hook_ = other.hook_;
  other.hook_ = nullptr;
}
Device& Device::operator=(Device&& other) {
  hook_ = other.hook_;
  other.hook_ = nullptr;
  fd_ = other.fd_;
  name_.swap(other.name_);
  offload_ = other.offload_;
  other.fd_ = -1;
  other.offload_ = false;
  return *this;
}
Device::~Device() {}
void Device::CloseFd() {}
int Device::NativeFd() const { return fd_; }
const std::string& Device::Name() const { return name_; }
bool Device::IsOpen() const { return false; }
bool Device::Offload() const { return false; }
bool Device::SetMtu(int) { return false; }
bool Device::SetPersist(bool) { return false; }

Result<Device> Device::Open(const OpenOpts&) {
  return Result<Device>(MakeError(Errc::NotSupported));
}
Result<std::size_t> Device::Read(void*, std::size_t) {
  return Result<std::size_t>(MakeError(Errc::NotSupported));
}
Result<std::size_t> Device::ReadPacket(void*, std::size_t, bool* csum_valid) {
  if (csum_valid != 0) {
    *csum_valid = false;
  }
  return Result<std::size_t>(MakeError(Errc::NotSupported));
}
Result<std::size_t> Device::Write(const void*, std::size_t) {
  return Result<std::size_t>(MakeError(Errc::NotSupported));
}
Result<std::size_t> Device::WriteRaw(const void*, std::size_t) {
  return Result<std::size_t>(MakeError(Errc::NotSupported));
}
Result<std::size_t> Device::WriteGso(const void*, std::size_t, std::uint16_t) {
  return Result<std::size_t>(MakeError(Errc::NotSupported));
}
Result<std::size_t> Device::WriteTcpOffload(const void*, std::size_t, std::uint16_t, bool) {
  return Result<std::size_t>(MakeError(Errc::NotSupported));
}
Result<std::size_t> Device::WriteUdpOffload(const void*, std::size_t) {
  return Result<std::size_t>(MakeError(Errc::NotSupported));
}
Result<std::size_t> Device::WriteTcpVec(const TcpVecReq&) {
  return Result<std::size_t>(MakeError(Errc::NotSupported));
}

}  // namespace tun
}  // namespace pcli
