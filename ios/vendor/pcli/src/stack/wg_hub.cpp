/**
 * @file wg_hub.cpp
 * @brief wireguard 出站的栈入口与 pin 拨号（见 wg_hub.hpp）。
 */
#include "pcli/stack/wg_hub.hpp"

#if defined(PCLI_HAS_WIREGUARD)

#include "pcli/route/table.hpp"
#include "pcli/stack/wg_tunnel.hpp"
#include "pcli/tun/device.hpp"

#include "pcli/net/socket.hpp"

#if defined(_WIN32)
#include <windows.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <mutex>
#include <sstream>

namespace pcli {
namespace stack {
namespace {

/// 一次性 pin：本地端口 + 目的地址端口 → 出站名。第一包转成 NAT 映射后删除。
struct Pin {
  std::uint8_t proto;
  std::uint16_t sport;
  std::uint32_t dst_be;
  std::uint16_t dport;
  std::string outbound;
  std::int64_t born_ms;
};

std::mutex g_pin_mu;
std::vector<Pin> g_pins;
std::string g_tun_name;
#if defined(_WIN32)
NET_IFINDEX g_tun_ifindex = 0;
std::uint32_t g_tun_ip_be = 0;
#endif
std::atomic<int> g_pin_count(0);
std::atomic<int> g_hubs(0);

const std::size_t kPinMax = 256;
const std::int64_t kPinTtlMs = 15000;

std::int64_t MonoMs() {
#if defined(_WIN32)
  return static_cast<std::int64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
#else
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
#endif
}

void AddPin(const Pin& pin) {
  std::lock_guard<std::mutex> lock(g_pin_mu);
  const std::int64_t now = MonoMs();
  for (std::size_t i = 0; i < g_pins.size();) {
    if (now - g_pins[i].born_ms > kPinTtlMs || g_pins.size() >= kPinMax) {
      g_pins.erase(g_pins.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
  g_pins.push_back(pin);
  g_pin_count.store(static_cast<int>(g_pins.size()));
}

bool TakePin(const Pin& probe, std::string* outbound) {
  bool hit = false;
  std::lock_guard<std::mutex> lock(g_pin_mu);
  for (std::size_t i = 0; i < g_pins.size(); ++i) {
    const Pin& p = g_pins[i];
    if (p.proto == probe.proto && p.sport == probe.sport && p.dst_be == probe.dst_be &&
        p.dport == probe.dport) {
      *outbound = p.outbound;
      g_pins.erase(g_pins.begin() + static_cast<std::ptrdiff_t>(i));
      hit = true;
      break;
    }
  }
  g_pin_count.store(static_cast<int>(g_pins.size()));
  return hit;
}

std::string TunName() {
  std::lock_guard<std::mutex> lock(g_pin_mu);
  return g_tun_name;
}

/// 建 socket、绑 TUN、bind(0) 取端口、登记 pin、connect。want 给 proto/目的/出站，sport 由内核分配。
net::Socket PinnedSocket(const Pin& want) {
  const int type = want.proto == 6 ? SOCK_STREAM : SOCK_DGRAM;
  const std::uint32_t be_addr = want.dst_be;
  const std::uint16_t port = want.dport;
  std::string tun;
#if defined(_WIN32)
  NET_IFINDEX tun_ifindex = 0;
  std::uint32_t tun_ip = 0;
  {
    std::lock_guard<std::mutex> lock(g_pin_mu);
    tun = g_tun_name;
    tun_ifindex = g_tun_ifindex;
    tun_ip = g_tun_ip_be;
  }
  if (tun_ifindex == 0 || tun_ip == 0 || g_hubs.load() == 0) {
    return net::kInvalidSocket;
  }
  const net::Socket fd = net::CreateSocket(AF_INET, type);
  if (fd == net::kInvalidSocket) {
    return net::kInvalidSocket;
  }
  if (type == SOCK_STREAM) {
    const int on = 1;
    net::SetSocketOption(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  }
  const DWORD if_be = htonl(tun_ifindex);
  if (net::SetSocketOption(fd, IPPROTO_IP, IP_UNICAST_IF, &if_be, sizeof(if_be)) != 0) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  sockaddr_in local;
  std::memset(&local, 0, sizeof(local));
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = tun_ip;
  net::SockLen ll = sizeof(local);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0 ||
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &ll) != 0) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  Pin pin = want;
  pin.sport = ntohs(local.sin_port);
  pin.born_ms = MonoMs();
  AddPin(pin);
  sockaddr_in dst;
  std::memset(&dst, 0, sizeof(dst));
  dst.sin_family = AF_INET;
  dst.sin_port = htons(port);
  dst.sin_addr.s_addr = be_addr;
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
  if (rc != 0 && !net::SocketConnectPending(net::LastSocketError())) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  return fd;
#else
  tun = TunName();
  if (tun.empty() || g_hubs.load() == 0) {
    return -1;
  }
  const int fd = ::socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  if (type == SOCK_STREAM) {
    const int on = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  }
  sockaddr_in local;
  std::memset(&local, 0, sizeof(local));
  local.sin_family = AF_INET;
  socklen_t ll = sizeof(local);
  if (::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, tun.c_str(),
                   static_cast<socklen_t>(tun.size() + 1)) != 0 ||
      ::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0 ||
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &ll) != 0) {
    ::close(fd);
    return -1;
  }
  Pin pin = want;
  pin.sport = ntohs(local.sin_port);
  pin.born_ms = MonoMs();
  AddPin(pin);
  sockaddr_in dst;
  std::memset(&dst, 0, sizeof(dst));
  dst.sin_family = AF_INET;
  dst.sin_port = htons(port);
  dst.sin_addr.s_addr = be_addr;
  const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
  if (rc != 0 && errno != EINPROGRESS) {
    ::close(fd);
    return -1;
  }
  return fd;
#endif
}

}  // namespace

WgHubOpt::WgHubOpt() : device(0), skip_src_be(0), skip_sport(0) {}

WgHub::WgHub() : rules_(0) {
  for (std::size_t i = 0; i < sizeof(cache_) / sizeof(cache_[0]); ++i) {
    cache_[i].dst_be = 0;
    cache_[i].gen = 0;
    cache_[i].tunnel = -1;
    cache_[i].valid = false;
  }
}

void WgHub::Close() {
  if (!tunnels_.empty()) {
    g_hubs.fetch_sub(1);
  }
  for (std::size_t i = 0; i < tunnels_.size(); ++i) {
    delete tunnels_[i];
  }
  tunnels_.clear();
}

WgHub::~WgHub() {
  Close();
}

bool WgHub::Open(const route::Table* rules, const WgHubOpt& opt) {
  rules_ = rules;
  opt_ = opt;
  if (rules == 0 || rules->WgCount() == 0) {
    return true;
  }
  WgEnv env;
  env.device = opt.device;
  env.egress = opt.egress;
  env.udp_idle_ms = static_cast<std::int64_t>(rules->UdpTimeoutSec()) * 1000;
  for (std::size_t i = 0; i < rules->WgCount(); ++i) {
    WgTunnel* t = new WgTunnel();
    tunnels_.push_back(t);
    if (!t->Open(*rules->WgAt(i), env)) {
      for (std::size_t k = 0; k < tunnels_.size(); ++k) {
        delete tunnels_[k];
      }
      tunnels_.clear();
      return false;
    }
  }
  if (opt.device != 0) {
    std::lock_guard<std::mutex> lock(g_pin_mu);
    g_tun_name = opt.device->Name();
#if defined(_WIN32)
    NET_LUID luid = opt.device->NativeLuid();
    NET_IFINDEX if_index = 0;
    if (luid.Value != 0 && ConvertInterfaceLuidToIndex(&luid, &if_index) == NO_ERROR) {
      g_tun_ifindex = if_index;
    }
    g_tun_ip_be = opt.skip_src_be;
#endif
  }
  g_hubs.fetch_add(1);
  return true;
}

bool WgHub::Active() const { return !tunnels_.empty(); }

int WgHub::FindTunnel(const std::string& name) const {
  for (std::size_t i = 0; i < tunnels_.size(); ++i) {
    if (tunnels_[i]->Name() == name) {
      return static_cast<int>(i);
    }
  }
  return -1;
}

int WgHub::Lookup(std::uint32_t dst_be, const route::FlowInfo& flow) {
  const std::uint32_t gen = rules_->Generation();
  std::uint32_t h = dst_be ^ (dst_be >> 8) ^ (dst_be >> 16) ^ (dst_be >> 24);
  h ^= flow.src_be ^ (flow.src_be >> 16) ^ flow.src_port ^
       (static_cast<std::uint32_t>(flow.dst_port) * 131u) ^
       static_cast<std::uint32_t>(flow.protocol << 4);
  CacheSlot& slot = cache_[(h ^ (h >> 8)) & 0xff];
  const bool same = slot.dst_be == dst_be && slot.flow.src_be == flow.src_be &&
                    slot.flow.src_port == flow.src_port && slot.flow.dst_port == flow.dst_port &&
                    slot.flow.network == flow.network && slot.flow.protocol == flow.protocol;
  if (slot.valid && same && slot.gen == gen) {
    return slot.tunnel;
  }
  const route::Decision d = rules_->DecideDest(dst_be, flow);
  slot.dst_be = dst_be;
  slot.flow = flow;
  slot.gen = gen;
  slot.valid = true;
  slot.tunnel = d.type == "wireguard" ? FindTunnel(d.outbound) : -1;
  return slot.tunnel;
}

bool WgHub::Divert(std::uint8_t* pkt, std::size_t n) {
  if (tunnels_.empty() || n < 20 || (pkt[0] >> 4) != 4) {
    return false;
  }
  const std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0f) * 4u;
  const std::uint8_t proto = pkt[9];
  const bool first = (((pkt[6] << 8) | pkt[7]) & 0x1fff) == 0;
  const bool ports = first && (proto == 6 || proto == 17) && n >= ihl + 8;
  std::uint32_t src_be = 0;
  std::uint32_t dst_be = 0;
  std::memcpy(&src_be, pkt + 12, 4);
  std::memcpy(&dst_be, pkt + 16, 4);
  const std::uint16_t sport = ports ? static_cast<std::uint16_t>((pkt[ihl] << 8) | pkt[ihl + 1]) : 0;
  if (opt_.skip_sport != 0 && src_be == opt_.skip_src_be && sport == opt_.skip_sport) {
    return false;
  }
  route::FlowInfo flow;
  if (ports && rules_->HasFlowRules()) {
    // 有带端口 / 来源 / 协议条件的规则：按整条流选路（缓存也按整条流）。
    const std::uint16_t dport = static_cast<std::uint16_t>((pkt[ihl + 2] << 8) | pkt[ihl + 3]);
    if (proto == 17) {
      flow = UdpFlow(src_be, sport, dport, pkt + ihl + 8, n - ihl - 8);
      flow.protocol = protos_.Note(src_be, dst_be, sport, dport, flow.protocol);
    } else {
      flow = TcpFlow(src_be, sport, dport, net::kSniffNone);
    }
  }
  int idx = Lookup(dst_be, flow);
  bool pinned = false;
  const bool syn = proto != 6 || (ports && n >= ihl + 14 && (pkt[ihl + 13] & 0x12) == 0x02);
  if (idx >= 0 && proto == 6 && ports && !syn &&
      !tunnels_[static_cast<std::size_t>(idx)]->OwnsFlow(pkt, n, 0)) {
    // 流粘性：规则（selector/urltest 切换、DNS 学习）只对新 TCP 连接生效。
    // 非 SYN 且隧道没有映射 → 这是切换前就由栈/其它出站承载的连接，留给栈。
    idx = -1;
  } else if (idx < 0 && ports && g_pin_count.load(std::memory_order_relaxed) > 0) {
    Pin probe;
    probe.proto = proto;
    probe.sport = sport;
    probe.dst_be = dst_be;
    probe.dport = static_cast<std::uint16_t>((pkt[ihl + 2] << 8) | pkt[ihl + 3]);
    std::string name;
    if (syn && TakePin(probe, &name)) {
      idx = FindTunnel(name);
      pinned = idx >= 0;
    }
  }
  // 已在隧道里的流（pin，或切换前按规则进来的）继续走隧道，直到 NAT 回收。
  for (std::size_t i = 0; idx < 0 && i < tunnels_.size(); ++i) {
    if (tunnels_[i]->OwnsFlow(pkt, n, &pinned)) {
      idx = static_cast<int>(i);
    }
  }
  if (idx < 0) {
    return false;
  }
  tunnels_[static_cast<std::size_t>(idx)]->FromTun(pkt, n, pinned);
  return true;
}

void WgHub::FillPoll(std::vector<net::PollFd>* pfds) {
  for (std::size_t i = 0; i < tunnels_.size(); ++i) {
    if (tunnels_[i]->Fd() == net::kInvalidSocket) {
      continue;
    }
    net::PollFd p;
    p.fd = tunnels_[i]->Fd();
    p.events = POLLIN;
    p.revents = 0;
    pfds->push_back(p);
  }
}

void WgHub::Dispatch(const std::vector<net::PollFd>& pfds) {
  if (tunnels_.empty()) {
    return;
  }
  for (std::size_t t = 0; t < tunnels_.size(); ++t) {
    const net::Socket fd = tunnels_[t]->Fd();
    for (std::size_t i = pfds.size(); fd != net::kInvalidSocket && i > 0; --i) {
      if (pfds[i - 1].fd == fd) {
        if ((pfds[i - 1].revents & (POLLIN | POLLERR)) != 0) {
          tunnels_[t]->OnReadable();
        }
        break;
      }
    }
    tunnels_[t]->Tick(MonoMs());
  }
}

int WgHub::WaitMs() const {
  int w = 1000;
  for (std::size_t i = 0; i < tunnels_.size(); ++i) {
    const int t = tunnels_[i]->WaitMs();
    if (t < w) {
      w = t;
    }
  }
  return w;
}

void WgHub::SetEgress(const std::string& egress) {
  opt_.egress = egress;
  for (std::size_t i = 0; i < tunnels_.size(); ++i) {
    tunnels_[i]->SetEgress(egress);
  }
}

std::string WgHub::StatsLine() const {
  std::ostringstream os;
  for (std::size_t i = 0; i < tunnels_.size(); ++i) {
    const WgStats& s = tunnels_[i]->Stats();
    os << "wg " << tunnels_[i]->Name() << " hs=" << s.handshakes << " tx=" << s.tx_packets << "/"
       << s.tx_bytes << " rx=" << s.rx_packets << "/" << s.rx_bytes << " drop=" << s.dropped << "\n";
  }
  return os.str();
}

std::string WgHub::StatsJson() const {
  if (tunnels_.empty()) {
    return std::string();
  }
  std::ostringstream os;
  os << "\"wg\":[";
  for (std::size_t i = 0; i < tunnels_.size(); ++i) {
    const WgStats& s = tunnels_[i]->Stats();
    WgSnap v;
    tunnels_[i]->Snapshot(&v);
    os << (i == 0 ? "" : ",") << "{\"name\":\"" << v.name << "\",\"endpoint\":\"" << v.endpoint
       << "\",\"egress\":\"" << v.egress << "\",\"handshakes\":" << s.handshakes
       << ",\"init_tries\":" << v.init_tries << ",\"attempt_ms\":" << v.attempt_ms
       << ",\"last_hs_ms\":" << v.last_hs_ms << ",\"last_rx_ms\":" << v.last_rx_ms
       << ",\"last_data_ms\":" << v.last_data_ms << ",\"staged\":" << v.staged
       << ",\"init_sent\":" << s.init_sent << ",\"send_fail\":" << s.send_fail
       << ",\"last_errno\":" << s.last_errno << ",\"wire_rx\":" << s.wire_rx
       << ",\"resp_rx\":" << s.resp_rx << ",\"resp_bad\":" << s.resp_bad
       << ",\"cookie_rx\":" << s.cookie_rx << ",\"data_bad\":" << s.data_bad
       << ",\"gave_up\":" << s.gave_up << ",\"tx_pkts\":" << s.tx_packets
       << ",\"tx_bytes\":" << s.tx_bytes << ",\"rx_pkts\":" << s.rx_packets
       << ",\"rx_bytes\":" << s.rx_bytes << ",\"dropped\":" << s.dropped
       << ",\"wall_s\":" << static_cast<long long>(std::time(0)) << "}";
  }
  os << "]";
  return os.str();
}

namespace {

Pin WantPin(std::uint8_t proto, const std::string& outbound) {
  Pin p;
  p.proto = proto;
  p.sport = 0;
  p.dst_be = 0;
  p.dport = 0;
  p.outbound = outbound;
  p.born_ms = 0;
  return p;
}

}  // namespace

net::Socket WgConnectTcp(const std::string& outbound, std::uint32_t be_addr, std::uint16_t port) {
  Pin p = WantPin(6, outbound);
  p.dst_be = be_addr;
  p.dport = port;
  return PinnedSocket(p);
}

net::Socket WgConnectUdp(const std::string& outbound, std::uint32_t be_addr, std::uint16_t port) {
  Pin p = WantPin(17, outbound);
  p.dst_be = be_addr;
  p.dport = port;
  return PinnedSocket(p);
}

bool WgAvailable() { return g_hubs.load() > 0; }

}  // namespace stack
}  // namespace pcli

#else  // !PCLI_HAS_WIREGUARD：配置层已拒绝 wireguard 出站，这里只保留空实现。

namespace pcli {
namespace stack {

WgHubOpt::WgHubOpt() : device(0), skip_src_be(0), skip_sport(0) {}
WgHub::WgHub() : rules_(0) {}
WgHub::~WgHub() {}
void WgHub::Close() {}
bool WgHub::Open(const route::Table* rules, const WgHubOpt& opt) {
  rules_ = rules;
  opt_ = opt;
  return true;
}
bool WgHub::Active() const { return false; }
bool WgHub::Divert(std::uint8_t*, std::size_t) { return false; }
void WgHub::FillPoll(std::vector<net::PollFd>*) {}
void WgHub::Dispatch(const std::vector<net::PollFd>&) {}
int WgHub::WaitMs() const { return 1000; }
void WgHub::SetEgress(const std::string&) {}
std::string WgHub::StatsLine() const { return std::string(); }
std::string WgHub::StatsJson() const { return std::string(); }
net::Socket WgConnectTcp(const std::string&, std::uint32_t, std::uint16_t) { return net::kInvalidSocket; }
net::Socket WgConnectUdp(const std::string&, std::uint32_t, std::uint16_t) { return net::kInvalidSocket; }
bool WgAvailable() { return false; }

}  // namespace stack
}  // namespace pcli

#endif
