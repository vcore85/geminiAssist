#include "pcli/stack/icmp_direct.hpp"
#include "pcli/log.hpp"
#include "pcli/net/packet.hpp"
#include "pcli/stack/fake_ip_direct.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <iostream>

namespace pcli {
namespace stack {
namespace {

const std::int64_t kIdleMs = 10000;
const std::size_t kMaxIcmp = 1472;

std::int64_t NowMs() {
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 +
         static_cast<std::int64_t>(ts.tv_nsec) / 1000000;
}

std::uint16_t Csum(const std::uint8_t* data, std::size_t length) {
  std::uint32_t sum = 0;
  std::size_t i = 0;
  for (; i + 1 < length; i += 2) {
    sum += static_cast<std::uint32_t>(data[i]) << 8;
    sum += data[i + 1];
  }
  if (i < length) {
    sum += static_cast<std::uint32_t>(data[i]) << 8;
  }
  while (sum >> 16) {
    sum = (sum & 0xFFFFu) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum);
}

void WriteU16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v);
}

void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

void NoteIcmpDrop(const std::uint8_t* icmp, std::size_t n) {
  if (icmp == 0 || n < 2) {
    return;
  }
  // type 3 是 LAN 端口不可达 / 分片需要，YouTube QUIC 换端口时很常见。
  if (icmp[0] == 3) {
    return;
  }
  PCLI_LOG_DEBUG << "icmp type=" << static_cast<unsigned>(icmp[0])
                             << " code=" << static_cast<unsigned>(icmp[1]);
}

bool LooksIcmp(const std::uint8_t* frame, std::size_t length) {
  if (frame == 0 || length < 28) {
    return false;
  }
  if ((frame[0] >> 4) != 4 || frame[9] != 1) {
    return false;
  }
  if ((frame[6] & 0x3fu) != 0 || frame[7] != 0) {
    return false;
  }
  const std::size_t iph = (frame[0] & 0x0fu) * 4u;
  const std::size_t tot =
      (static_cast<std::size_t>(frame[2]) << 8) | static_cast<std::size_t>(frame[3]);
  return iph >= 20 && tot >= iph + 8 && tot <= length;
}

const std::uint8_t* IcmpBytes(const std::uint8_t* buf, std::size_t n, std::size_t* icmp_n) {
  if (n >= 20 && (buf[0] >> 4) == 4 && buf[9] == 1) {
    const std::size_t iph = (buf[0] & 0x0fu) * 4u;
    if (iph >= 20 && iph < n) {
      *icmp_n = n - iph;
      return buf + iph;
    }
  }
  *icmp_n = n;
  return buf;
}

}  // namespace

IcmpDirect::IcmpDirect() : route_(0), fd_(-1), failed_(false), max_echo_(512) {}

IcmpDirect::~IcmpDirect() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

void IcmpDirect::SetMaxEcho(int n) {
  if (n > 0) {
    max_echo_ = n;
  }
}

void IcmpDirect::SetEgress(const std::string& egress) { egress_ = egress; }

void IcmpDirect::SetRoute(route::Table* table) { route_ = table; }

bool IcmpDirect::EnsureSocket() {
  if (fd_ >= 0) {
    return true;
  }
  if (failed_) {
    return false;
  }
  fd_ = ::socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
  if (fd_ < 0) {
    failed_ = true;
    PCLI_LOG_WARN << "icmp socket failed errno=" << errno;
    return false;
  }
  SetNonBlock(fd_);
  if (!egress_.empty()) {
    const int rc = ::setsockopt(fd_, SOL_SOCKET, SO_BINDTODEVICE, egress_.c_str(),
                                static_cast<socklen_t>(egress_.size() + 1));
    if (rc != 0) {
      PCLI_LOG_WARN << "icmp bind dev " << egress_ << " failed errno=" << errno;
    }
  }
  return true;
}

bool IcmpDirect::SendEcho(const std::uint8_t* icmp, std::size_t n, std::uint32_t dest_be) {
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = dest_be;
  const ssize_t sent =
      ::sendto(fd_, icmp, n, MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  return sent == static_cast<ssize_t>(n);
}

bool IcmpDirect::WriteReply(tun::Device* device, const Echo& echo, const std::uint8_t* icmp,
                            std::size_t n) const {
  if (device == 0 || n > kMaxIcmp) {
    return false;
  }
  std::uint8_t pkt[1500];
  const std::size_t total = 20 + n;
  std::memset(pkt, 0, total);
  pkt[0] = 0x45;
  pkt[8] = 64;
  pkt[9] = 1;
  WriteU16(pkt + 2, static_cast<std::uint16_t>(total));
  std::memcpy(pkt + 12, &echo.dest, 4);
  std::memcpy(pkt + 16, &echo.client, 4);
  WriteU16(pkt + 10, Csum(pkt, 20));
  std::memcpy(pkt + 20, icmp, n);
  Result<std::size_t> wr = device->Write(pkt, total);
  return wr.Ok();
}

bool IcmpDirect::OnFrame(tun::Device* device, const std::uint8_t* frame, std::size_t length) {
  if (!LooksIcmp(frame, length)) {
    return false;
  }
  const std::size_t iph = (frame[0] & 0x0fu) * 4u;
  const std::size_t tot =
      (static_cast<std::size_t>(frame[2]) << 8) | static_cast<std::size_t>(frame[3]);
  const std::uint8_t* icmp = frame + iph;
  const std::size_t icmp_n = tot - iph;
  if (icmp[0] != 8) {
    NoteIcmpDrop(icmp, icmp_n);
    return true;
  }
  std::uint32_t src = 0;
  std::uint32_t dst = 0;
  std::memcpy(&src, frame + 12, 4);
  std::memcpy(&dst, frame + 16, 4);
  if (icmp_n > kMaxIcmp) {
    PCLI_LOG_WARN << "icmp echo too large " << net::Dotted4(src) << " -> " << net::Dotted4(dst);
    return true;
  }
  if (route_ != 0) {
    const route::Decision decision = route_->DecideDest(dst);
    if (!decision.allow) {
      PCLI_LOG_DEBUG << "icmp reject " << net::Dotted4(src) << " -> " << net::Dotted4(dst)
                                    << " " << decision.outbound;
      return true;
    }
    if (decision.type != "direct") {
      PCLI_LOG_DEBUG << "icmp " << net::Dotted4(src) << " -> " << net::Dotted4(dst) << " "
                             << decision.type << " not supported";
      return true;
    }
  }
  if (DirectMustNotDial(route_, dst)) {
    PCLI_LOG_DEBUG << "icmp drop fake-ip dest=" << net::Dotted4(dst);
    return true;
  }
  if (!EnsureSocket() || !SendEcho(icmp, icmp_n, dst)) {
    PCLI_LOG_WARN << "icmp send failed dest=" << net::Dotted4(dst);
    return true;
  }
  if (static_cast<int>(pending_.size()) >= max_echo_) {
    pending_.erase(pending_.begin());
  }
  Echo echo;
  echo.client = src;
  echo.dest = dst;
  echo.id = static_cast<std::uint16_t>((icmp[4] << 8) | icmp[5]);
  echo.seq = static_cast<std::uint16_t>((icmp[6] << 8) | icmp[7]);
  echo.last_ms = NowMs();
  pending_.push_back(echo);
  PCLI_LOG_DEBUG << "icmp echo " << net::Dotted4(src) << " -> " << net::Dotted4(dst);
  (void)device;
  return true;
}

int IcmpDirect::Fd() const { return fd_; }

void IcmpDirect::AppendPoll(std::vector<pollfd>* pfds) const {
  // 无 pending echo 时不挂 RAW：主机无关 ICMP 会 level-trigger 短唤醒空转。
  if (pfds == 0 || fd_ < 0 || pending_.empty()) {
    return;
  }
  pollfd p;
  p.fd = fd_;
  p.events = POLLIN;
  p.revents = 0;
  pfds->push_back(p);
}

void IcmpDirect::Dispatch(tun::Device* device, const std::vector<pollfd>& pfds) {
  if (fd_ < 0) {
    return;
  }
  bool ready = false;
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if (pfds[i].fd == fd_ && (pfds[i].revents & (POLLIN | POLLERR)) != 0) {
      ready = true;
    }
  }
  if (!ready) {
    return;
  }
  unsigned char buf[2048];
  // 必须排空到 EAGAIN：SOCK_RAW 上残留 POLLIN 会让栈 poll 短唤醒空转。
  for (;;) {
    sockaddr_in from;
    socklen_t from_len = sizeof(from);
    std::memset(&from, 0, sizeof(from));
    const ssize_t n =
        ::recvfrom(fd_, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &from_len);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return;
    }
    if (n < 8) {
      continue;
    }
    std::size_t icmp_n = 0;
    const std::uint8_t* icmp = IcmpBytes(buf, static_cast<std::size_t>(n), &icmp_n);
    if (icmp_n < 8 || icmp[0] != 0) {
      continue;
    }
    const std::uint16_t id = static_cast<std::uint16_t>((icmp[4] << 8) | icmp[5]);
    const std::uint16_t seq = static_cast<std::uint16_t>((icmp[6] << 8) | icmp[7]);
    for (std::size_t i = 0; i < pending_.size(); ++i) {
      Echo& echo = pending_[i];
      if (echo.dest != from.sin_addr.s_addr || echo.id != id || echo.seq != seq) {
        continue;
      }
      WriteReply(device, echo, icmp, icmp_n);
      pending_.erase(pending_.begin() + static_cast<std::ptrdiff_t>(i));
      break;
    }
  }
}

void IcmpDirect::DropAll() {
  pending_.clear();
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
    failed_ = false;
  }
}

void IcmpDirect::Reap() {
  const std::int64_t now = NowMs();
  std::vector<Echo> keep;
  for (std::size_t i = 0; i < pending_.size(); ++i) {
    if (now - pending_[i].last_ms <= kIdleMs) {
      keep.push_back(pending_[i]);
    }
  }
  pending_.swap(keep);
}

}  // namespace stack
}  // namespace pcli
