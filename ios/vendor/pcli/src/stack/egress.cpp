#if defined(_WIN32)

#include "pcli/stack/egress.hpp"
#include "pcli/windows/network.hpp"
#include "pcli/net/socket.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/net/route6.hpp"
#include "pcli/stack/v6_edge.hpp"
#include "pcli/log.hpp"
#include <atomic>
#include <ws2tcpip.h>

namespace pcli {
namespace stack {
namespace {
std::atomic<bool> g_watch_v6(false);
}

void SetEgressWatchV6(bool on) {
  g_watch_v6.store(on, std::memory_order_relaxed);
}

std::string FindEgress(const std::string& avoid) {
  // SelectEgress only selects physical IPv4 /0 routes, never our TUN /1 routes.
  windows::EgressRequest request;
  windows::EgressState state;
  if (windows::SelectEgress(request, &state, NET_LUID{}) != NO_ERROR) {
    return std::string();
  }
  const std::string index = std::to_string(state.index);
  return index == avoid ? std::string() : index;
}

int ConnectStream6(const std::uint8_t addr[16], std::uint16_t port) {
  const net::Socket s = net::CreateSocket(AF_INET6, SOCK_STREAM);
  if (s == net::kInvalidSocket) {
    return -1;
  }
  int one = 1;
  net::SetSocketOption(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  const bool is_loopback = (std::memcmp(addr, &in6addr_loopback, 16) == 0);
  const std::string egress = net::V6EgressIface();
  if (!is_loopback && !egress.empty() && !net::BindSocketEgress(s, egress)) {
    net::CloseSocket(s);
    return -1;
  }
  sockaddr_in6 a = {};
  a.sin6_family = AF_INET6;
  a.sin6_port = htons(port);
  std::memcpy(&a.sin6_addr, addr, 16);
  const int rc = ::connect(s, reinterpret_cast<const sockaddr*>(&a), sizeof(a));
  if (rc == 0 || net::SocketConnectPending(net::LastSocketError())) {
    return static_cast<int>(s);
  }
  net::CloseSocket(s);
  return -1;
}

int OpenUdp6(const std::uint8_t* dst, std::uint16_t port) {
  const net::Socket s = net::CreateSocket(AF_INET6, SOCK_DGRAM);
  if (s == net::kInvalidSocket) {
    return -1;
  }
  const bool is_loopback = (dst != nullptr && std::memcmp(dst, &in6addr_loopback, 16) == 0);
  const std::string egress = net::V6EgressIface();
  if (!is_loopback && !egress.empty() && !net::BindSocketEgress(s, egress)) {
    net::CloseSocket(s);
    return -1;
  }
  if (dst == nullptr) {
    return static_cast<int>(s);
  }
  sockaddr_in6 a = {};
  a.sin6_family = AF_INET6;
  a.sin6_port = htons(port);
  std::memcpy(&a.sin6_addr, dst, 16);
  if (::connect(s, reinterpret_cast<const sockaddr*>(&a), sizeof(a)) != 0) {
    net::CloseSocket(s);
    return -1;
  }
  return static_cast<int>(s);
}

int DialRealV6(std::uint32_t be_addr, std::uint16_t port) {
  std::uint8_t a6[16];
  if (!V6Edge::RealV6(be_addr, a6)) {
    return -2;
  }
  const V6Edge* e = V6Edge::Current();
  if (e != nullptr && e->Rules() != nullptr) {
    e->Rules()->NoteV6Direct();
  }
  PCLI_LOG_DEBUG << "direct v6 dial [" << net::V6Text(a6) << "]:" << port;
  return ConnectStream6(a6, port);
}

net::Socket ConnectStream(std::uint32_t be_addr, std::uint16_t port, const std::string& egress) {
  const int v6 = DialRealV6(be_addr, port);
  if (v6 != -2) {
    return static_cast<net::Socket>(v6);
  }
  return net::ConnectIpv4(be_addr, port, egress);
}
}  // namespace stack
}  // namespace pcli

#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/stack/egress.hpp"
#include "pcli/log.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/net/packet.hpp"
#include "pcli/net/route6.hpp"
#include "pcli/stack/v6_edge.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace pcli {
namespace stack {
namespace {

std::vector<std::string> SplitWs(const std::string& line) {
  std::vector<std::string> out;
  std::string cur;
  for (std::size_t i = 0; i < line.size(); ++i) {
    const char ch = line[i];
    if (ch == ' ' || ch == '\t') {
      if (!cur.empty()) {
        out.push_back(cur);
        cur.clear();
      }
    } else {
      cur.push_back(ch);
    }
  }
  if (!cur.empty()) {
    out.push_back(cur);
  }
  return out;
}

std::atomic<bool> g_watch_v6(false);

int OpenNetlink() {
  int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) {
    fd = ::socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) {
      return -1;
    }
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
      ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
  }
  sockaddr_nl sa;
  std::memset(&sa, 0, sizeof(sa));
  sa.nl_family = AF_NETLINK;
  sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE;
  if (g_watch_v6.load(std::memory_order_relaxed)) {
    // IPv6 三期：v6 地址 / 路由变化也叫醒（v6 默认路由探测缓存失效，v6 节点中转拆套接字）。
    sa.nl_groups |= RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE;
  }
  if (::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) {
    ::close(fd);
    return -1;
  }
  const int buf = 256 * 1024;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  return fd;
}

bool DrainNetlink(int fd) {
  if (fd < 0) {
    return false;
  }
  bool got = false;
  std::uint8_t buf[4096];
  for (;;) {
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n > 0) {
      got = true;
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      break;
    }
    if (n < 0 && errno == ENOBUFS) {
      got = true;
      continue;
    }
    break;
  }
  if (got) {
    net::MarkV6RouteDirty();
  }
  return got;
}

/// 展锐把蜂窝默认路由放在 fwmark 表 151，主表经常没有默认路由。
const int kCellularTable = 151;
/// WebUI 抄给节点套接字的表。151 还没就绪时用它。
const int kNodeTable = 189;

struct RoutePick {
  std::string iface;
  int rank;
  unsigned long metric;
  RoutePick() : rank(0x7fffffff), metric(0xfffffffful) {}
};

int RouteRank(int table) {
  if (table == kCellularTable) {
    return 0;
  }
  if (table == kNodeTable) {
    return 1;
  }
  return 2;
}

void NoteRoute(const nlmsghdr* nh, const std::string& avoid, RoutePick* pick) {
  if (nh == 0 || pick == 0 || nh->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg))) {
    return;
  }
  const rtmsg* rtm = static_cast<const rtmsg*>(NLMSG_DATA(nh));
  if (rtm->rtm_family != AF_INET || rtm->rtm_dst_len != 0 || rtm->rtm_type != RTN_UNICAST) {
    return;
  }
  if ((rtm->rtm_flags & RTM_F_CLONED) != 0) {
    return;
  }
  int table = rtm->rtm_table;
  int ifindex = 0;
  unsigned long metric = 0;
  int attrlen = static_cast<int>(nh->nlmsg_len) - NLMSG_LENGTH(sizeof(rtmsg));
  for (const rtattr* rta = static_cast<const rtattr*>(RTM_RTA(rtm)); RTA_OK(rta, attrlen);
       rta = RTA_NEXT(rta, attrlen)) {
    if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(int)) {
      std::memcpy(&ifindex, RTA_DATA(rta), sizeof(int));
    } else if (rta->rta_type == RTA_PRIORITY && RTA_PAYLOAD(rta) >= sizeof(std::uint32_t)) {
      std::uint32_t pri = 0;
      std::memcpy(&pri, RTA_DATA(rta), sizeof(pri));
      metric = pri;
    } else if (rta->rta_type == RTA_TABLE && RTA_PAYLOAD(rta) >= sizeof(std::uint32_t)) {
      std::uint32_t id = 0;
      std::memcpy(&id, RTA_DATA(rta), sizeof(id));
      table = static_cast<int>(id);
    }
  }
  if (ifindex <= 0 || table == RT_TABLE_LOCAL || table == RT_TABLE_UNSPEC) {
    return;
  }
  char name[IFNAMSIZ];
  if (::if_indextoname(static_cast<unsigned>(ifindex), name) == 0) {
    return;
  }
  if (avoid == name || std::strcmp(name, "lo") == 0) {
    return;
  }
  const int rank = RouteRank(table);
  if (!pick->iface.empty() &&
      (rank > pick->rank || (rank == pick->rank && metric >= pick->metric))) {
    return;
  }
  pick->rank = rank;
  pick->metric = metric;
  pick->iface = name;
}

bool SendTableDump(int fd, unsigned char table) {
  struct Req {
    nlmsghdr nh;
    rtmsg rtm;
  };
  Req req;
  std::memset(&req, 0, sizeof(req));
  req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
  req.nh.nlmsg_type = RTM_GETROUTE;
  req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  req.nh.nlmsg_seq = 1;
  req.rtm.rtm_family = AF_INET;
  req.rtm.rtm_table = table;
  const ssize_t n = ::send(fd, &req, req.nh.nlmsg_len, 0);
  return n == static_cast<ssize_t>(req.nh.nlmsg_len);
}

std::string RecvTableDefault(int fd, const std::string& avoid) {
  RoutePick pick;
  std::uint8_t buf[8192];
  bool done = false;
  while (!done) {
    pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    const int pr = ::poll(&pfd, 1, 200);
    if (pr <= 0) {
      break;
    }
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) {
      break;
    }
    int len = static_cast<int>(n);
    for (nlmsghdr* nh = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(nh, len);
         nh = NLMSG_NEXT(nh, len)) {
      if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
        done = true;
        break;
      }
      if (nh->nlmsg_type == RTM_NEWROUTE) {
        NoteRoute(nh, avoid, &pick);
      }
    }
  }
  return pick.iface;
}

/// 只 dump 这一张表。全表 dump 会扫到 table 190 上万条中国 IP，200ms 内容易扫不到 151。
std::string FindTableDefault(int table, const std::string& avoid) {
  if (table <= 0 || table > 255) {
    return std::string();
  }
  const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) {
    return std::string();
  }
  sockaddr_nl sa;
  std::memset(&sa, 0, sizeof(sa));
  sa.nl_family = AF_NETLINK;
  if (::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 ||
      !SendTableDump(fd, static_cast<unsigned char>(table))) {
    ::close(fd);
    return std::string();
  }
  const std::string iface = RecvTableDefault(fd, avoid);
  ::close(fd);
  return iface;
}

/// 主表没有默认路由时只看 151、189。不要 dump 全部策略表。
std::string FindPolicyDefault(const std::string& avoid) {
  const std::string cell = FindTableDefault(kCellularTable, avoid);
  if (!cell.empty()) {
    return cell;
  }
  return FindTableDefault(kNodeTable, avoid);
}

const char* kKnownWan[] = {"sipa_eth0", "sipa_eth1", 0};

/// 路由还没回来时：上次的出口，或展锐 WAN。只认已经有 IPv4 的。
std::string FallbackWan(const std::string& avoid, const std::string& held) {
  if (!held.empty() && held != avoid && IfaceIpv4(held) != 0) {
    return held;
  }
  for (int i = 0; kKnownWan[i] != 0; ++i) {
    if (avoid == kKnownWan[i]) {
      continue;
    }
    if (IfaceIpv4(kKnownWan[i]) != 0) {
      return kKnownWan[i];
    }
  }
  return std::string();
}

/// 地址暂时是 0 时仍盯着这张网卡，下一拍才能看到新 IP。
std::string PinWanName(const std::string& avoid, const std::string& held) {
  if (!held.empty() && held != avoid) {
    return held;
  }
  for (int i = 0; kKnownWan[i] != 0; ++i) {
    if (avoid == kKnownWan[i]) {
      continue;
    }
    if (::if_nametoindex(kKnownWan[i]) != 0) {
      return kKnownWan[i];
    }
  }
  return std::string();
}

}  // namespace

std::string FindEgress(const std::string& avoid) {
#if defined(__ANDROID__)
  // Android 使用 VpnService.protect(fd) 绕过 VPN 路由，不使用需 CAP_NET_RAW 的 SO_BINDTODEVICE。
  (void)avoid;
  return std::string();
#else
  std::ifstream in("/proc/net/route");
  if (!in) {
    return std::string();
  }
  std::string line;
  if (!std::getline(in, line)) {
    return std::string();
  }
  std::string best;
  unsigned long best_metric = 0xfffffffful;
  while (std::getline(in, line)) {
    const std::vector<std::string> col = SplitWs(line);
    if (col.size() < 8) {
      continue;
    }
    if (col[1] != "00000000" || col[7] != "00000000") {
      continue;
    }
    if (col[0] == avoid || col[0] == "lo") {
      continue;
    }
    const unsigned long metric = std::strtoul(col[6].c_str(), 0, 16);
    if (best.empty() || metric < best_metric) {
      best_metric = metric;
      best = col[0];
    }
  }
  if (!best.empty()) {
    return best;
  }
  return FindPolicyDefault(avoid);
#endif
}

std::uint32_t IfaceIpv4(const std::string& iface) {
  if (iface.empty() || iface.size() >= static_cast<std::size_t>(IFNAMSIZ)) {
    return 0;
  }
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    return 0;
  }
  ifreq ifr;
  std::memset(&ifr, 0, sizeof(ifr));
  std::memcpy(ifr.ifr_name, iface.c_str(), iface.size());
  const int rc = ::ioctl(fd, SIOCGIFADDR, &ifr);
  ::close(fd);
  if (rc != 0) {
    return 0;
  }
  const sockaddr_in* sin = reinterpret_cast<const sockaddr_in*>(&ifr.ifr_addr);
  return sin->sin_addr.s_addr;
}

void RelaxRpFilter(const std::string& iface) {
  const std::string paths[] = {
      std::string("/proc/sys/net/ipv4/conf/all/rp_filter"),
      iface.empty() ? std::string()
                    : std::string("/proc/sys/net/ipv4/conf/") + iface + "/rp_filter"};
  for (int i = 0; i < 2; ++i) {
    if (paths[i].empty()) {
      continue;
    }
    std::ifstream in(paths[i].c_str());
    if (!in) {
      continue;
    }
    int value = 0;
    in >> value;
    in.close();
    if (value != 1) {
      continue;
    }
    std::ofstream out(paths[i].c_str());
    if (out) {
      out << "2\n";
    }
  }
}

void SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

namespace {
void BindV6Egress(int fd) {
  const std::string dev = net::V6EgressIface();
  if (!dev.empty()) {
    ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev.c_str(),
                 static_cast<socklen_t>(dev.size() + 1));
  }
}
}  // namespace

void SetEgressWatchV6(bool on) { g_watch_v6.store(on, std::memory_order_relaxed); }

int ConnectStream6(const std::uint8_t addr[16], std::uint16_t port) {
  const int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
#if defined(__ANDROID__)
  if (std::memcmp(addr, &in6addr_loopback, 16) != 0 && !net::ProtectSocket(fd)) {
    ::close(fd); errno = EPERM; return -1;
  }
#endif
  SetNonBlock(fd);
  const int on = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  const bool loop = std::memcmp(addr, &in6addr_loopback, 16) == 0;
  if (!loop) {
    BindV6Egress(fd);
  }
  sockaddr_in6 a;
  std::memset(&a, 0, sizeof(a));
  a.sin6_family = AF_INET6;
  a.sin6_port = htons(port);
  std::memcpy(&a.sin6_addr, addr, 16);
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a));
  if (rc == 0 || errno == EINPROGRESS) {
    return fd;
  }
  ::close(fd);
  return -1;
}

int OpenUdp6(const std::uint8_t* dst, std::uint16_t port) {
  const int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
  if (fd < 0) {
    return -1;
  }
#if defined(__ANDROID__)
  if ((dst == 0 || std::memcmp(dst, &in6addr_loopback, 16) != 0) && !net::ProtectSocket(fd)) {
    ::close(fd); errno = EPERM; return -1;
  }
#endif
  SetNonBlock(fd);
  if (dst == 0 || std::memcmp(dst, &in6addr_loopback, 16) != 0) {
    BindV6Egress(fd);
  }
  if (dst == 0) {
    return fd;
  }
  sockaddr_in6 a;
  std::memset(&a, 0, sizeof(a));
  a.sin6_family = AF_INET6;
  a.sin6_port = htons(port);
  std::memcpy(&a.sin6_addr, dst, 16);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

int DialRealV6(std::uint32_t be_addr, std::uint16_t port) {
  std::uint8_t a6[16];
  if (!V6Edge::RealV6(be_addr, a6)) {
    return -2;
  }
  const V6Edge* e = V6Edge::Current();
  if (e != 0 && e->Rules() != 0) {
    e->Rules()->NoteV6Direct();
  }
  PCLI_LOG_DEBUG << "direct v6 dial [" << net::V6Text(a6) << "]:" << port;
  return ConnectStream6(a6, port);
}

net::Socket ConnectStream(std::uint32_t be_addr, std::uint16_t port, const std::string& egress) {
  {
    // 三期 v6 直连：栈里的目的是 v6 字面量的 Fake-IP 槽位时改拨 AF_INET6。
    const int v6 = DialRealV6(be_addr, port);
    if (v6 != -2) {
      return v6;
    }
  }
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
#if defined(__ANDROID__)
  if ((ntohl(be_addr) >> 24) != 127 && !net::ProtectSocket(fd)) {
    ::close(fd); errno = EPERM; return -1;
  }
#endif
  SetNonBlock(fd);
  const int on = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  // 链式中转口在 127.0.0.1：绑出口网卡就连不上回环。
  if (!egress.empty() && (ntohl(be_addr) >> 24) != 127) {
    const int rc = ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, egress.c_str(),
                                static_cast<socklen_t>(egress.size() + 1));
    if (rc != 0) {
      static int warned = 0;
      if (warned == 0) {
        warned = 1;
        PCLI_LOG_WARN << "bind dev " << egress << " failed errno=" << errno;
      }
    }
  }
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = be_addr;
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (rc == 0 || errno == EINPROGRESS) {
    return fd;
  }
  ::close(fd);
  return -1;
}

EgressWatch::EgressWatch() : fd_(-1), poll_i_(-1), primed_(false), local_be_(0), hold_probe_ns_(0) {}

EgressWatch::~EgressWatch() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

void EgressWatch::Open(const std::string& avoid) {
  avoid_ = avoid;
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  fd_ = OpenNetlink();
  primed_ = false;
  Refresh();
}

int EgressWatch::Fd() const { return fd_; }

const std::string& EgressWatch::Iface() const { return iface_; }

std::uint32_t EgressWatch::LocalBe() const { return local_be_; }

bool EgressWatch::HoldProbeDue() {
  if (!primed_ || local_be_ != 0) {
    return false;
  }
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return true;
  }
  const std::uint64_t now = static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ull +
                            static_cast<std::uint64_t>(ts.tv_nsec);
  // 蜂窝换 IP 大约 2s。1s 一探会多等一拍，200ms 能赶上。
  if (hold_probe_ns_ != 0 && now - hold_probe_ns_ < 200000000ull) {
    return false;
  }
  hold_probe_ns_ = now;
  return true;
}

bool EgressWatch::Refresh() {
  std::string iface = FindEgress(avoid_);
  if (iface.empty()) {
    iface = FallbackWan(avoid_, held_iface_);
  }
  std::uint32_t ip = IfaceIpv4(iface);
  if (ip == 0) {
    const std::string wan = FallbackWan(avoid_, held_iface_);
    if (!wan.empty()) {
      iface = wan;
      ip = IfaceIpv4(wan);
    }
  }
  if (ip == 0 && iface.empty()) {
    iface = PinWanName(avoid_, held_iface_);
    ip = IfaceIpv4(iface);
  }
  if (!iface.empty() && ip != 0) {
    held_iface_ = iface;
  }
  if (primed_ && iface == iface_ && ip == local_be_) {
    return false;
  }
  const bool had = primed_;
  iface_ = iface;
  local_be_ = ip;
  primed_ = true;
  return had;
}

bool EgressWatch::Poll(const std::vector<pollfd>* pfds) {
  bool want_read = fd_ >= 0;
  if (want_read && pfds != 0 && poll_i_ >= 0 && static_cast<std::size_t>(poll_i_) < pfds->size() &&
      (*pfds)[static_cast<std::size_t>(poll_i_)].fd == fd_) {
    want_read = ((*pfds)[static_cast<std::size_t>(poll_i_)].revents & (POLLIN | POLLERR | POLLHUP)) != 0;
  }
  const bool got = want_read && DrainNetlink(fd_);
  if (!got && !HoldProbeDue()) {
    return false;
  }
  return Refresh();
}

void AppendWatch(const EgressWatch& watch, std::vector<pollfd>* pfds) {
  watch.poll_i_ = -1;
  if (pfds == 0 || watch.Fd() < 0) {
    return;
  }
  pollfd p;
  p.fd = watch.Fd();
  p.events = POLLIN;
  p.revents = 0;
  watch.poll_i_ = static_cast<int>(pfds->size());
  pfds->push_back(p);
}

void LogEgressChange(const EgressWatch& watch) {
  const char* name = watch.Iface().empty() ? "(none)" : watch.Iface().c_str();
  PCLI_LOG_INFO << "egress change if=" << name << " ip=" << net::Dotted4(watch.LocalBe());
}

bool EgressWatchCheck() {
  EgressWatch watch;
  watch.Open("lo");
  if (watch.Poll()) {
    return false;
  }
  if (watch.Refresh()) {
    return false;
  }
  return true;
}

}  // namespace stack
}  // namespace pcli

#endif
