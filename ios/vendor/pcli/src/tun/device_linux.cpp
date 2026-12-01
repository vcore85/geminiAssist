#include "pcli/tun/device.hpp"

#include "pcli/error.hpp"

#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
// linux/if.h 里的 ifreq 要用完整的 sockaddr，所以先包含 sys/socket.h。
#include <linux/if.h>
#include <linux/if_tun.h>

#include <cerrno>
#include <cstring>
#include <utility>

namespace pcli {
namespace tun {
namespace {

std::error_code FromErrno(int err) {
  if (err == EPERM || err == EACCES) {
    return MakeError(Errc::PermissionDenied);
  }
  if (err == EBUSY) {
    return MakeError(Errc::DeviceBusy);
  }
  return std::error_code(err, std::system_category());
}

void Put16(std::uint8_t* p, unsigned v) {
  p[0] = static_cast<std::uint8_t>(v & 0xffu);
  p[1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
}

struct HdrIn {
  const std::uint8_t* ip;
  std::size_t len;
  std::uint16_t gso;
  bool csum_offload;
  HdrIn() : ip(0), len(0), gso(0), csum_offload(false) {}
};

/// virtio_net_hdr.flags 的 VIRTIO_NET_HDR_F_NEEDS_CSUM 与 DATA_VALID。
const std::uint8_t kNeedsCsum = 1;
const std::uint8_t kDataValid = 2;

/// 读到 NEEDS_CSUM 时补完校验和。本机进程发往 TUN 的包，
/// 内核只在校验和字段里放伪首部和（TUN_F_CSUM），从 csum_start 起的部分要我们算。
/// 不补的话 netstack 校验 TCP 和失败，本机发起的 SYN 全被丢。
void FinishCsum(const std::uint8_t* hdr, std::uint8_t* pkt, std::size_t n) {
  if ((hdr[0] & kNeedsCsum) == 0) {
    return;
  }
  const std::size_t start = static_cast<std::size_t>(hdr[6] | (hdr[7] << 8));
  const std::size_t field = start + static_cast<std::size_t>(hdr[8] | (hdr[9] << 8));
  if (field + 2 > n) {
    return;
  }
  std::uint32_t sum = 0;
  std::size_t i = start;
  for (; i + 1 < n; i += 2) {
    sum += (static_cast<std::uint32_t>(pkt[i]) << 8) | pkt[i + 1];
  }
  if (i < n) {
    sum += static_cast<std::uint32_t>(pkt[i]) << 8;
  }
  while ((sum >> 16) != 0) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  std::uint32_t v = ~sum & 0xffffu;
  if (v == 0 && hdr[8] == 6 && hdr[9] == 0) {
    v = 0xffffu;
  }
  pkt[field] = static_cast<std::uint8_t>(v >> 8);
  pkt[field + 1] = static_cast<std::uint8_t>(v & 0xffu);
}

bool FillHdr(std::uint8_t* hdr, const HdrIn& in) {
  std::memset(hdr, 0, 10);
  if (in.gso == 0 && !in.csum_offload) {
    return true;
  }
  const std::uint8_t* ip = in.ip;
  const std::size_t len = in.len;
  if (ip == 0 || len < 40 || (ip[0] >> 4) != 4) {
    return false;
  }
  const unsigned ihl = (ip[0] & 0x0fu) * 4u;
  if (ihl < 20 || len < ihl + 20 || ip[9] != 6) {
    return false;
  }
  const unsigned tcp_hdr = ((ip[ihl + 12] >> 4) & 0x0fu) * 4u;
  const unsigned hdr_len = ihl + tcp_hdr;
  if (tcp_hdr < 20 || hdr_len > len) {
    return false;
  }
  hdr[0] = kNeedsCsum;
  hdr[1] = in.gso != 0 ? 1 : 0;  // VIRTIO_NET_HDR_GSO_TCPV4 or GSO_NONE
  Put16(hdr + 2, hdr_len);
  Put16(hdr + 4, in.gso);
  Put16(hdr + 6, ihl);
  Put16(hdr + 8, 16);
  return true;
}

void PartialSum(std::uint8_t* ip, std::size_t len) {
  const unsigned ihl = (ip[0] & 0x0fu) * 4u;
  if (len < ihl + 18) {
    return;
  }
  std::uint8_t* tcp = ip + ihl;
  tcp[16] = 0;
  tcp[17] = 0;
  std::uint32_t sum = 0;
  sum += (static_cast<std::uint32_t>(ip[12]) << 8) | ip[13];
  sum += (static_cast<std::uint32_t>(ip[14]) << 8) | ip[15];
  sum += (static_cast<std::uint32_t>(ip[16]) << 8) | ip[17];
  sum += (static_cast<std::uint32_t>(ip[18]) << 8) | ip[19];
  sum += 6u;
  sum += static_cast<std::uint32_t>(len - ihl);
  while (sum >> 16) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  const std::uint16_t csum = static_cast<std::uint16_t>(sum);
  tcp[16] = static_cast<std::uint8_t>(csum >> 8);
  tcp[17] = static_cast<std::uint8_t>(csum & 0xffu);
}

struct VecIn {
  std::uint8_t* ip;
  std::size_t length;
  std::uint16_t gso;
  bool csum_offload;
  bool has_partial;
  VecIn() : ip(0), length(0), gso(0), csum_offload(false), has_partial(false) {}
};

Result<std::size_t> WriteVec(int fd, const VecIn& in) {
  std::uint8_t hdr[10];
  HdrIn hdr_in;
  hdr_in.ip = in.ip;
  hdr_in.len = in.length;
  hdr_in.gso = in.gso;
  hdr_in.csum_offload = in.csum_offload;
  if (!FillHdr(hdr, hdr_in)) {
    return Result<std::size_t>(MakeError(Errc::InvalidArgument));
  }
  if ((in.gso != 0 || in.csum_offload) && !in.has_partial) {
    PartialSum(in.ip, in.length);
  }
  iovec iov[2];
  iov[0].iov_base = hdr;
  iov[0].iov_len = 10;
  iov[1].iov_base = in.ip;
  iov[1].iov_len = in.length;
  ssize_t n;
  do {
    n = ::writev(fd, iov, 2);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    return Result<std::size_t>(FromErrno(errno));
  }
  if (static_cast<std::size_t>(n) != in.length + 10) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  return Result<std::size_t>(in.length);
}

/// GSO 的 IPv6 TCP 超帧：virtio 头 TCPV6，伪首部部分和放进 TCP 校验和。
Result<std::size_t> WriteGso6(int fd, std::uint8_t* ip, std::size_t len, std::uint16_t gso) {
  if (len < 60 || (ip[0] >> 4) != 6 || ip[6] != 6) {
    return Result<std::size_t>(MakeError(Errc::InvalidArgument));
  }
  std::uint8_t* tcp = ip + 40;
  const unsigned tcp_hdr = ((tcp[12] >> 4) & 0x0fu) * 4u;
  if (tcp_hdr < 20 || 40 + tcp_hdr > len) {
    return Result<std::size_t>(MakeError(Errc::InvalidArgument));
  }
  std::uint8_t hdr[10];
  std::memset(hdr, 0, sizeof(hdr));
  hdr[0] = 1;
  hdr[1] = 4;
  Put16(hdr + 2, 40 + tcp_hdr);
  Put16(hdr + 4, gso);
  Put16(hdr + 6, 40);
  Put16(hdr + 8, 16);
  std::uint32_t sum = 0;
  for (int i = 8; i < 40; i += 2) {
    sum += (static_cast<std::uint32_t>(ip[i]) << 8) | ip[i + 1];
  }
  sum += 6u;
  sum += static_cast<std::uint32_t>(len - 40);
  while (sum >> 16) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  const std::uint16_t csum = static_cast<std::uint16_t>(sum);
  tcp[16] = static_cast<std::uint8_t>(csum >> 8);
  tcp[17] = static_cast<std::uint8_t>(csum & 0xffu);
  iovec iov[2];
  iov[0].iov_base = hdr;
  iov[0].iov_len = 10;
  iov[1].iov_base = ip;
  iov[1].iov_len = len;
  ssize_t n;
  do {
    n = ::writev(fd, iov, 2);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    return Result<std::size_t>(FromErrno(errno));
  }
  if (static_cast<std::size_t>(n) != len + 10) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  return Result<std::size_t>(len);
}

bool ArmOffload(int fd) {
  int sz = 10;
  if (::ioctl(fd, TUNSETVNETHDRSZ, &sz) < 0) {
    return false;
  }
  unsigned int bits = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
  if (::ioctl(fd, TUNSETOFFLOAD, bits) == 0) {
    return true;
  }
  bits = TUN_F_CSUM | TUN_F_TSO4;
  return ::ioctl(fd, TUNSETOFFLOAD, bits) == 0;
}

struct OpenedFd {
  int fd;
  std::string name;
  std::error_code ec;
  OpenedFd() : fd(-1) {}
};

OpenedFd OpenFlags(const OpenOpts& opts, short flags, bool offload) {
  OpenedFd out;
  out.fd = ::open("/dev/net/tun", O_RDWR);
  if (out.fd < 0) {
    out.ec = FromErrno(errno);
    return out;
  }
  ifreq ifr;
  std::memset(&ifr, 0, sizeof(ifr));
  ifr.ifr_flags = flags;
  std::strncpy(ifr.ifr_name, opts.name.c_str(), IFNAMSIZ - 1);
  if (::ioctl(out.fd, TUNSETIFF, &ifr) < 0) {
    out.ec = FromErrno(errno);
    ::close(out.fd);
    out.fd = -1;
    return out;
  }
  if (offload && !ArmOffload(out.fd)) {
    out.ec = FromErrno(errno);
    ::close(out.fd);
    out.fd = -1;
    return out;
  }
  out.name = ifr.ifr_name;
  return out;
}

}  // namespace

Device::Device() : fd_(-1), offload_(false) {}

Device Device::Adopt(int fd, const std::string& name) { return Device(fd, name, false); }

Device::Device(int fd, const std::string& name, bool offload)
    : fd_(fd), name_(name), offload_(offload) {}

Device::Device(Device&& other) : fd_(other.fd_), name_(), offload_(other.offload_) {
  hook_ = other.hook_;
  other.hook_ = nullptr;
  name_.swap(other.name_);
  other.fd_ = -1;
  other.offload_ = false;
}

Device& Device::operator=(Device&& other) {
  if (this == &other) {
    return *this;
  }
  CloseFd();
  fd_ = other.fd_;
  name_.swap(other.name_);
  offload_ = other.offload_;
  hook_ = other.hook_;
  other.hook_ = nullptr;
  other.fd_ = -1;
  other.offload_ = false;
  return *this;
}

Device::~Device() { CloseFd(); }

void Device::CloseFd() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

int Device::NativeFd() const { return fd_; }

const std::string& Device::Name() const { return name_; }

bool Device::IsOpen() const { return fd_ >= 0; }

bool Device::Offload() const { return offload_; }

bool Device::SetPersist(bool on) {
  if (fd_ < 0) {
    return false;
  }
  return ::ioctl(fd_, TUNSETPERSIST, on ? 1 : 0) == 0;
}

bool Device::SetMtu(int mtu) {
  if (fd_ < 0 || name_.empty() || mtu < 576 || mtu > 65535) {
    return false;
  }
  const int sock = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) {
    return false;
  }
  ifreq ifr;
  std::memset(&ifr, 0, sizeof(ifr));
  std::strncpy(ifr.ifr_name, name_.c_str(), IFNAMSIZ - 1);
  ifr.ifr_mtu = mtu;
  const int rc = ::ioctl(sock, SIOCSIFMTU, &ifr);
  ::close(sock);
  return rc == 0;
}

Result<Device> Device::Open(const OpenOpts& opts) {
  if (opts.name.empty() || opts.name.size() >= IFNAMSIZ) {
    return Result<Device>(MakeError(Errc::InvalidArgument));
  }
  if (opts.offload) {
    const short flags = static_cast<short>(IFF_TUN | IFF_NO_PI | IFF_VNET_HDR);
    OpenedFd opened = OpenFlags(opts, flags, true);
    if (opened.fd >= 0) {
      return Result<Device>(Device(opened.fd, opened.name, true));
    }
  }
  OpenedFd plain = OpenFlags(opts, static_cast<short>(IFF_TUN | IFF_NO_PI), false);
  if (plain.fd < 0) {
    return Result<Device>(plain.ec);
  }
  return Result<Device>(Device(plain.fd, plain.name, false));
}

namespace {
thread_local std::vector<std::uint8_t> t_v6buf;
}  // namespace

Result<std::size_t> Device::Read(void* buffer, std::size_t length) {
  for (;;) {
    Result<std::size_t> r = ReadOne(buffer, length, false, 0);
    if (hook_ == nullptr || !r.Ok() || r.Value() == 0) {
      return r;
    }
    std::uint8_t* p = static_cast<std::uint8_t*>(buffer);
    if ((p[0] >> 4) != 6) {
      return r;
    }
    const std::size_t m = hook_->Ingress(p, r.Value(), length);
    if (m != 0) {
      return Result<std::size_t>(m);
    }
  }
}

Result<std::size_t> Device::ReadPacket(void* buffer, std::size_t length, bool* csum_valid) {
  if (csum_valid != 0) {
    *csum_valid = false;
  }
  for (;;) {
    bool valid = false;
    Result<std::size_t> r = ReadOne(buffer, length, true, &valid);
    if (hook_ == nullptr || !r.Ok() || r.Value() == 0) {
      if (csum_valid != 0) {
        *csum_valid = valid;
      }
      return r;
    }
    std::uint8_t* p = static_cast<std::uint8_t*>(buffer);
    if ((p[0] >> 4) != 6) {
      if (csum_valid != 0) {
        *csum_valid = valid;
      }
      return r;
    }
    const std::size_t m = hook_->Ingress(p, r.Value(), length);
    if (m != 0) {
      if (csum_valid != 0) {
        *csum_valid = false;
      }
      return Result<std::size_t>(m);
    }
  }
}

Result<std::size_t> Device::WriteRaw(const void* buffer, std::size_t length) {
  if (fd_ < 0 || buffer == 0) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  if (!offload_) {
    ssize_t n;
    do {
      n = ::write(fd_, buffer, length);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
      return Result<std::size_t>(FromErrno(errno));
    }
    return Result<std::size_t>(static_cast<std::size_t>(n));
  }
  VecIn in;
  in.ip = const_cast<std::uint8_t*>(static_cast<const std::uint8_t*>(buffer));
  in.length = length;
  return WriteVec(fd_, in);
}

Result<std::size_t> Device::ReadOne(void* buffer, std::size_t length, bool skip_tcp_csum,
                                    bool* csum_valid) {
  if (csum_valid != 0) {
    *csum_valid = false;
  }
  if (fd_ < 0 || buffer == 0) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  if (!offload_) {
    ssize_t n;
    do {
      n = ::read(fd_, buffer, length);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
      return Result<std::size_t>(FromErrno(errno));
    }
    return Result<std::size_t>(static_cast<std::size_t>(n));
  }
  std::uint8_t hdr[10];
  iovec iov[2];
  iov[0].iov_base = hdr;
  iov[0].iov_len = sizeof(hdr);
  iov[1].iov_base = buffer;
  iov[1].iov_len = length;
  ssize_t n;
  do {
    n = ::readv(fd_, iov, 2);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    return Result<std::size_t>(FromErrno(errno));
  }
  if (n < 10) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  const std::size_t pkt_len = static_cast<std::size_t>(n - 10);
  std::uint8_t* pkt = static_cast<std::uint8_t*>(buffer);
  const bool tcp4 = pkt_len >= 40 && (pkt[0] >> 4) == 4 && pkt[9] == 6;
  if (skip_tcp_csum && tcp4 && (hdr[0] & (kNeedsCsum | kDataValid)) != 0) {
    if (csum_valid != 0) {
      *csum_valid = true;
    }
    return Result<std::size_t>(pkt_len);
  }
  FinishCsum(hdr, pkt, pkt_len);
  return Result<std::size_t>(pkt_len);
}

Result<std::size_t> Device::Write(const void* buffer, std::size_t length) {
  if (fd_ < 0 || buffer == 0) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  if (hook_ != nullptr &&
      hook_->Egress(static_cast<const std::uint8_t*>(buffer), length, &t_v6buf)) {
    if (t_v6buf.empty()) {
      return Result<std::size_t>(length);
    }
    Result<std::size_t> w = WriteRaw(&t_v6buf[0], t_v6buf.size());
    return w.Ok() ? Result<std::size_t>(length) : w;
  }
  if (!offload_) {
    ssize_t n;
    do {
      n = ::write(fd_, buffer, length);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
      return Result<std::size_t>(FromErrno(errno));
    }
    return Result<std::size_t>(static_cast<std::size_t>(n));
  }
  VecIn in;
  in.ip = const_cast<std::uint8_t*>(static_cast<const std::uint8_t*>(buffer));
  in.length = length;
  return WriteVec(fd_, in);
}

Result<std::size_t> Device::WriteGso(const void* ip, std::size_t length, std::uint16_t gso_size) {
  return WriteTcpOffload(ip, length, gso_size, false);
}

Result<std::size_t> Device::WriteTcpOffload(const void* ip, std::size_t length,
                                            std::uint16_t gso_size, bool partial_csum) {
  if (!offload_ || (gso_size == 0 && !partial_csum)) {
    return Write(ip, length);
  }
  if (fd_ < 0 || ip == 0) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  if (hook_ != nullptr &&
      hook_->Egress(static_cast<const std::uint8_t*>(ip), length, &t_v6buf)) {
    if (t_v6buf.empty()) {
      return Result<std::size_t>(length);
    }
    Result<std::size_t> w = WriteGso6(fd_, &t_v6buf[0], t_v6buf.size(), gso_size);
    return w.Ok() ? Result<std::size_t>(length) : w;
  }
  VecIn in;
  in.ip = const_cast<std::uint8_t*>(static_cast<const std::uint8_t*>(ip));
  in.length = length;
  in.gso = gso_size;
  in.csum_offload = partial_csum || gso_size != 0;
  in.has_partial = partial_csum;
  return WriteVec(fd_, in);
}

Result<std::size_t> Device::WriteUdpOffload(const void* ip, std::size_t length) {
  if (!offload_ || hook_ != nullptr) {
    return Write(ip, length);
  }
  if (fd_ < 0 || ip == 0 || length < 28) {
    return Result<std::size_t>(MakeError(Errc::InvalidArgument));
  }
  const std::uint8_t* p = static_cast<const std::uint8_t*>(ip);
  const unsigned ihl = (p[0] & 0x0fu) * 4u;
  if ((p[0] >> 4) != 4 || ihl < 20 || p[9] != 17 || length < ihl + 8) {
    return Result<std::size_t>(MakeError(Errc::InvalidArgument));
  }
  std::uint8_t hdr[10];
  std::memset(hdr, 0, sizeof(hdr));
  hdr[0] = kNeedsCsum;
  hdr[1] = 0;  // VIRTIO_NET_HDR_GSO_NONE
  Put16(hdr + 2, ihl + 8);
  Put16(hdr + 6, ihl);
  Put16(hdr + 8, 6);  // UDP checksum offset
  iovec iov[2];
  iov[0].iov_base = hdr;
  iov[0].iov_len = sizeof(hdr);
  iov[1].iov_base = const_cast<void*>(ip);
  iov[1].iov_len = length;
  ssize_t n;
  do {
    n = ::writev(fd_, iov, 2);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    return Result<std::size_t>(FromErrno(errno));
  }
  if (static_cast<std::size_t>(n) != length + sizeof(hdr)) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  return Result<std::size_t>(length);
}

Result<std::size_t> Device::WriteTcpVec(const TcpVecReq& req) {
  if (fd_ < 0 || req.slices == 0 || req.count <= 0 || req.total_len < 40) {
    return Result<std::size_t>(MakeError(Errc::InvalidArgument));
  }
  if (hook_ != nullptr || req.count > 32) {
    thread_local std::vector<std::uint8_t> linear;
    linear.resize(req.total_len);
    std::size_t pos = 0;
    for (int i = 0; i < req.count; ++i) {
      if (req.slices[i].len > 0) {
        std::memcpy(&linear[pos], req.slices[i].base, req.slices[i].len);
        pos += req.slices[i].len;
      }
    }
    return WriteTcpOffload(&linear[0], req.total_len, req.gso_size, req.partial_csum);
  }
  iovec iov[34];
  int iov_n = 0;
  std::uint8_t hdr[10];
  std::size_t expect = req.total_len;
  if (offload_) {
    const std::uint8_t* ip = static_cast<const std::uint8_t*>(req.slices[0].base);
    HdrIn hdr_in;
    hdr_in.ip = ip;
    hdr_in.len = req.slices[0].len;
    hdr_in.gso = req.gso_size;
    hdr_in.csum_offload = req.partial_csum || req.gso_size != 0;
    if (!FillHdr(hdr, hdr_in)) {
      return Result<std::size_t>(MakeError(Errc::InvalidArgument));
    }
    iov[iov_n].iov_base = hdr;
    iov[iov_n].iov_len = 10;
    ++iov_n;
    expect += 10;
  }
  for (int i = 0; i < req.count; ++i) {
    if (req.slices[i].len == 0) {
      continue;
    }
    iov[iov_n].iov_base = const_cast<void*>(req.slices[i].base);
    iov[iov_n].iov_len = req.slices[i].len;
    ++iov_n;
  }
  ssize_t n;
  do {
    n = ::writev(fd_, iov, iov_n);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    return Result<std::size_t>(FromErrno(errno));
  }
  if (static_cast<std::size_t>(n) != expect) {
    return Result<std::size_t>(MakeError(Errc::IoFailure));
  }
  return Result<std::size_t>(req.total_len);
}

}  // namespace tun
}  // namespace pcli
