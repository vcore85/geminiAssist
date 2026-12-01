#include "pcli/tun/device.hpp"

#include <iphlpapi.h>
#include <cstring>
#include <utility>

namespace pcli {
namespace tun {
namespace {
std::error_code SocketError() {
  const int error = net::LastSocketError();
  if (net::SocketWouldBlock(error)) {
    return std::make_error_code(std::errc::resource_unavailable_try_again);
  }
  return std::error_code(error, std::system_category());
}
}  // namespace

Device::Device() : fd_(net::kInvalidSocket), offload_(false) {}
Device::Device(net::Socket socket, const std::string& name, bool offload)
    : fd_(socket), name_(name), offload_(offload) {}
Device Device::Adopt(net::Socket socket, const std::string& name) {
  return Device(socket, name, false);
}
Device::Device(Device&& other)
    : wintun_(std::move(other.wintun_)), fd_(other.fd_),
      name_(std::move(other.name_)), offload_(false) {
  hook_ = other.hook_;
  other.hook_ = nullptr;
  other.fd_ = net::kInvalidSocket;
}
Device& Device::operator=(Device&& other) {
  if (this != &other) {
    CloseFd();
    wintun_ = std::move(other.wintun_);
    fd_ = other.fd_;
    name_ = std::move(other.name_);
    hook_ = other.hook_;
    other.fd_ = net::kInvalidSocket;
    other.hook_ = nullptr;
  }
  return *this;
}
Device::~Device() { CloseFd(); }
void Device::CloseFd() {
  net::CloseSocket(fd_);
  fd_ = net::kInvalidSocket;
  wintun_.Close();
}
net::Socket Device::NativeFd() const { return fd_; }
HANDLE Device::NativeReadEvent() const { return wintun_.ReadEvent(); }
NET_LUID Device::NativeLuid() const { return wintun_.Luid(); }
const std::string& Device::Name() const { return name_; }
bool Device::IsOpen() const { return wintun_.IsOpen() || fd_ != net::kInvalidSocket; }
bool Device::Offload() const { return false; }
bool Device::SetPersist(bool on) { return !on && IsOpen(); }

bool Device::SetMtu(int mtu) {
  if (!wintun_.IsOpen() || mtu < 576 || mtu > 65535) {
    return false;
  }
  MIB_IPINTERFACE_ROW row;
  InitializeIpInterfaceEntry(&row);
  row.Family = AF_INET;
  row.InterfaceLuid = wintun_.Luid();
  if (GetIpInterfaceEntry(&row) != NO_ERROR) {
    return false;
  }
  row.NlMtu = static_cast<ULONG>(mtu);
  row.SitePrefixLength = 0;
  if (SetIpInterfaceEntry(&row) != NO_ERROR) {
    return false;
  }
  MIB_IPINTERFACE_ROW row6;
  InitializeIpInterfaceEntry(&row6);
  row6.Family = AF_INET6;
  row6.InterfaceLuid = wintun_.Luid();
  if (GetIpInterfaceEntry(&row6) == NO_ERROR) {
    row6.NlMtu = static_cast<ULONG>((std::max)(1280, mtu));
    row6.SitePrefixLength = 0;
    SetIpInterfaceEntry(&row6);
  }
  return true;
}

Result<Device> Device::Open(const OpenOpts& opts) {
  if (opts.persist || opts.offload || opts.name.empty()) {
    return Result<Device>(std::make_error_code(std::errc::invalid_argument));
  }
  const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                      opts.name.c_str(), -1, nullptr, 0);
  if (size <= 1 || size > MAX_ADAPTER_NAME) {
    return Result<Device>(std::make_error_code(std::errc::invalid_argument));
  }
  std::wstring name(static_cast<std::size_t>(size), L'\0');
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, opts.name.c_str(), -1,
                          &name[0], size) != size) {
    return Result<Device>(std::error_code(GetLastError(), std::system_category()));
  }
  Result<Wintun> opened = Wintun::Open(name.c_str());
  if (!opened.Ok()) {
    return Result<Device>(opened.Error());
  }
  Device device;
  device.wintun_ = opened.Take();
  device.name_ = opts.name;
  return Result<Device>(std::move(device));
}

Result<std::size_t> Device::ReadOne(void* buffer, std::size_t length, bool,
                                    bool* csum_valid) {
  if (csum_valid != nullptr) {
    *csum_valid = false;
  }
  if (!IsOpen() || buffer == nullptr) {
    return Result<std::size_t>(std::make_error_code(std::errc::bad_file_descriptor));
  }
  if (fd_ != net::kInvalidSocket) {
    const int got = net::Recv(fd_, buffer, length);
    return got < 0 ? Result<std::size_t>(SocketError())
                   : Result<std::size_t>(static_cast<std::size_t>(got));
  }
  Result<WintunPacket> read = wintun_.Receive();
  if (!read.Ok()) {
    return Result<std::size_t>(read.Error());
  }
  WintunPacket packet = read.Take();
  if (packet.Size() > length) {
    return Result<std::size_t>(std::make_error_code(std::errc::message_size));
  }
  std::memcpy(buffer, packet.Data(), packet.Size());
  return Result<std::size_t>(static_cast<std::size_t>(packet.Size()));
}

Result<std::size_t> Device::Read(void* buffer, std::size_t length) {
  for (;;) {
    Result<std::size_t> read = ReadOne(buffer, length, false, nullptr);
    if (hook_ == nullptr || !read.Ok() || read.Value() == 0 ||
        (static_cast<const std::uint8_t*>(buffer)[0] >> 4) != 6) {
      return read;
    }
    const std::size_t size = hook_->Ingress(static_cast<std::uint8_t*>(buffer),
                                           read.Value(), length);
    if (size != 0) {
      return Result<std::size_t>(size);
    }
  }
}

Result<std::size_t> Device::WriteRaw(const void* buffer, std::size_t length) {
  if (!IsOpen() || buffer == nullptr) {
    return Result<std::size_t>(std::make_error_code(std::errc::bad_file_descriptor));
  }
  if (fd_ == net::kInvalidSocket) {
    return wintun_.Write(buffer, length);
  }
  const int sent = net::Send(fd_, buffer, length);
  return sent < 0 ? Result<std::size_t>(SocketError())
                  : Result<std::size_t>(static_cast<std::size_t>(sent));
}
Result<std::size_t> Device::Write(const void* buffer, std::size_t length) {
  // Windows W3 不安装 IPv6 钩子；若后来接入，复用同一 PacketHook 约定。
  if (hook_ != nullptr) {
    thread_local std::vector<std::uint8_t> converted;
    if (hook_->Egress(static_cast<const std::uint8_t*>(buffer), length, &converted)) {
      if (converted.empty()) {
        return Result<std::size_t>(length);
      }
      Result<std::size_t> sent = WriteRaw(&converted[0], converted.size());
      return sent.Ok() ? Result<std::size_t>(length) : sent;
    }
  }
  return WriteRaw(buffer, length);
}
Result<std::size_t> Device::ReadPacket(void* buffer, std::size_t length, bool* csum_valid) {
  if (csum_valid != 0) {
    *csum_valid = false;
  }
  return Read(buffer, length);
}

Result<std::size_t> Device::WriteGso(const void* packet, std::size_t length,
                                     std::uint16_t gso_size) {
  if (gso_size != 0) {
    return Result<std::size_t>(std::make_error_code(std::errc::operation_not_supported));
  }
  return Write(packet, length);
}

Result<std::size_t> Device::WriteTcpOffload(const void* ip, std::size_t length,
                                            std::uint16_t gso_size, bool) {
  return WriteGso(ip, length, gso_size);
}

Result<std::size_t> Device::WriteUdpOffload(const void* ip, std::size_t length) {
  return Write(ip, length);
}

Result<std::size_t> Device::WriteTcpVec(const TcpVecReq& req) {
  const std::error_code invalid = std::make_error_code(std::errc::invalid_argument);
  if (req.slices == nullptr || req.count <= 0 || req.total_len == 0) {
    return Result<std::size_t>(invalid);
  }
  if (req.partial_csum || req.gso_size != 0) {
    return Result<std::size_t>(std::make_error_code(std::errc::operation_not_supported));
  }
  thread_local std::vector<std::uint8_t> linear;
  linear.resize(req.total_len);
  std::size_t pos = 0;
  for (int i = 0; i < req.count; ++i) {
    const IoSlice& slice = req.slices[i];
    if (slice.len != 0) {
      if (slice.base == nullptr || slice.len > req.total_len - pos) {
        return Result<std::size_t>(invalid);
      }
      std::memcpy(&linear[pos], slice.base, slice.len);
      pos += slice.len;
    }
  }
  return pos == req.total_len ? Write(linear.data(), pos) : Result<std::size_t>(invalid);
}

}  // namespace tun
}  // namespace pcli
