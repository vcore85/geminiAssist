/**
 * @file wg_tunnel.cpp
 * @brief 单 peer wireguard 隧道实现（见 wg_tunnel.hpp）。计时规则按白皮书第 6 节。
 */
#include "pcli/stack/wg_tunnel.hpp"
#include "pcli/log.hpp"
#include "pcli/tun/device.hpp"

#if defined(_WIN32)
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <errno.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <thread>

namespace pcli {
namespace stack {

namespace wg = protocol::wg;

/// 解析线程与隧道共享的状态。state：0 空闲，1 解析中，2 已完成。
struct WgResolveJob {
  std::string name;
  std::atomic<int> state;
  std::atomic<std::uint32_t> be;
  WgResolveJob() : state(0), be(0) {}
};

namespace {

const std::size_t kStageSlots = 64;
const std::size_t kStageSlot = 1600;
const std::size_t kIoCap = 65536 + 64;
const std::size_t kNatMax = 4096;
const std::uint64_t kRekeyAfterMessages = 1ull << 60;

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

/// 读持久化的时间戳下限（unix 纳秒）；没有文件或格式不对返回 0。
std::uint64_t LoadStamp(const std::string& path) {
  if (path.empty()) {
    return 0;
  }
  std::ifstream in(path.c_str());
  unsigned long long v = 0;
  if (!(in >> v)) {
    return 0;
  }
  return static_cast<std::uint64_t>(v);
}

/// 原子写（tmp + rename）；失败静默（只读文件系统时退化为纯墙钟）。
void SaveStamp(const std::string& path, std::uint64_t ns) {
  if (path.empty() || ns == 0) {
    return;
  }
  const std::string tmp = path + ".tmp";
  {
    std::ofstream out(tmp.c_str(), std::ios::trunc);
    out << static_cast<unsigned long long>(ns) << "\n";
    if (!out) {
      return;
    }
  }
#if defined(_WIN32)
  ::MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING);
#else
  ::rename(tmp.c_str(), path.c_str());
#endif
}

std::int64_t WallSec() {
#if defined(_WIN32)
  return static_cast<std::int64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
#else
  timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return static_cast<std::int64_t>(ts.tv_sec);
#endif
}


/// TAI64N 用墙钟：墙钟早于上次成功握手时，对端按重放丢弃 initiation 且不回包。
void WarnClock(const std::string& name) {
  const std::int64_t kSane = 1704067200;  // 2024-01-01
  if (WallSec() < kSane) {
    PCLI_LOG_WARN << "wg " << name << " wall clock looks unsynced (epoch " << WallSec()
                        << "); peer drops initiations whose TAI64N is older than the last one it saw";
  }
}

std::string Dotted(std::uint32_t be) {
  char buf[INET_ADDRSTRLEN];
  in_addr a;
  a.s_addr = be;
  inet_ntop(AF_INET, &a, buf, sizeof(buf));
  return buf;
}

}  // namespace

WgEnv::WgEnv()
    : device(0),
      rekey_after_ms(120000),
      reject_after_ms(180000),
      rekey_attempt_ms(90000),
      rekey_timeout_ms(5000),
      keepalive_ms(10000),
      udp_idle_ms(180000) {
  const char* hook = std::getenv("PCLI_WG_REKEY_SEC");
  if (hook != 0 && std::atoi(hook) > 0) {
    rekey_after_ms = static_cast<std::int64_t>(std::atoi(hook)) * 1000;
    reject_after_ms = rekey_after_ms + rekey_after_ms / 2 + 10000;
  }
}

WgStats::WgStats()
    : handshakes(0),
      tx_packets(0),
      rx_packets(0),
      tx_bytes(0),
      rx_bytes(0),
      dropped(0),
      init_sent(0),
      send_fail(0),
      wire_rx(0),
      resp_rx(0),
      resp_bad(0),
      cookie_rx(0),
      data_bad(0),
      gave_up(0),
      last_errno(0) {}

WgSnap::WgSnap()
    : init_tries(0), attempt_ms(-1), last_hs_ms(-1), last_rx_ms(-1), last_data_ms(-1), staged(0) {}

WgTunnel::WgTunnel()
    : cur_(-1),
      prev_(-1),
      next_(-1),
      fd_(net::kInvalidSocket),
      now_ms_(0),
      attempt_start_ms_(0),
      init_sent_ms_(0),
      jitter_ms_(0),
      init_tries_(0),
      last_sent_ms_(0),
      last_hs_ok_ms_(0),
      keepalive_due_ms_(0),
      unanswered_ms_(0),
      reap_ms_(0),
      resolve_ms_(0),
      last_rx_ms_(0),
      last_data_ms_(0),
      hostname_(false),
      stage_head_(0),
      stage_count_(0) {
  std::memset(&peer_, 0, sizeof(peer_));
}

WgTunnel::~WgTunnel() {
  if (fd_ != net::kInvalidSocket) {
    net::CloseSocket(fd_);
    fd_ = net::kInvalidSocket;
  }
  std::memset(&id_, 0, sizeof(id_));
}

const std::string& WgTunnel::Name() const { return cfg_.name; }

net::Socket WgTunnel::Fd() const { return fd_; }

const WgStats& WgTunnel::Stats() const { return stats_; }

void WgTunnel::Snapshot(WgSnap* out) const {
  const std::int64_t now = MonoMs();
  out->name = cfg_.name;
  out->endpoint = Dotted(peer_.sin_addr.s_addr) + ":" + std::to_string(ntohs(peer_.sin_port));
  out->egress = env_.egress;
  out->init_tries = attempt_start_ms_ != 0 ? init_tries_ : 0;
  out->attempt_ms = attempt_start_ms_ != 0 ? now - attempt_start_ms_ : -1;
  out->last_hs_ms = last_hs_ok_ms_ != 0 ? now - last_hs_ok_ms_ : -1;
  out->last_rx_ms = last_rx_ms_ != 0 ? now - last_rx_ms_ : -1;
  out->last_data_ms = last_data_ms_ != 0 ? now - last_data_ms_ : -1;
  out->staged = stage_count_;
}

bool WgTunnel::Open(const route::WgOutbound& cfg, const WgEnv& env) {
  cfg_ = cfg;
  env_ = env;
  now_ms_ = MonoMs();
  wg::IdentityKeys keys;
  const bool has_psk = !cfg.pre_shared_key.empty();
  keys.has_psk = has_psk;
  bool ok = wg::KeyFromBase64(cfg.private_key, &keys.priv) &&
            wg::KeyFromBase64(cfg.peer_public_key, &keys.peer_pub);
  ok = ok && (!keys.has_psk || wg::KeyFromBase64(cfg.pre_shared_key, &keys.psk));
  ok = ok && wg::MakeIdentity(keys, &id_);
  OPENSSL_cleanse(&keys, sizeof(keys));
  cfg_.private_key.assign(cfg_.private_key.size(), '\0');
  cfg_.pre_shared_key.assign(cfg_.pre_shared_key.size(), '\0');
  if (!ok) {
    PCLI_LOG_ERROR << "wg " << cfg.name << " key decode failed";
    return false;
  }
  in_addr probe;
  hostname_ = inet_pton(AF_INET, cfg.server.c_str(), &probe) != 1;
  peer_.sin_family = AF_INET;
  peer_.sin_port = htons(cfg.port);
  peer_.sin_addr.s_addr = cfg.server_be;
  nat_.Open(cfg.local_be, kNatMax);
  nat_.SetIdle(600000, env.udp_idle_ms, 30000);
  stage_buf_.assign(kStageSlots * kStageSlot, 0);
  stage_len_.assign(kStageSlots, 0);
  io_buf_.assign(kIoCap, 0);
  job_ = std::make_shared<WgResolveJob>();
  job_->name = cfg.server;
  // 只作下限、不加余量：墙钟正常时它总早于墙钟，不会发出超前时间戳（否则换回其它客户端
  // 或内联配置时，对端会丢弃按墙钟发的 initiation 直到墙钟追上）。
  hs_.stamp_ns = LoadStamp(cfg.stamp_file);
  if (!OpenSocket()) {
    return false;
  }
  PCLI_LOG_INFO << "wg " << cfg.name << " up endpoint=" << cfg.server << ":" << cfg.port
                << " local=" << Dotted(cfg.local_be) << " allowed=" << cfg.allowed.size()
                << " mtu=" << cfg.mtu << " keepalive=" << cfg.keepalive_sec
                << " psk=" << (has_psk ? "on" : "off") << " egress="
                << (env.egress.empty() ? std::string("(none)") : env.egress);
  WarnClock(cfg.name);
  if (cfg.keepalive_sec > 0) {
    StartHandshake();
  }
  return true;
}

bool WgTunnel::OpenSocket() {
  if (fd_ != net::kInvalidSocket) {
    net::CloseSocket(fd_);
    fd_ = net::kInvalidSocket;
  }
  fd_ = net::CreateSocket(AF_INET, SOCK_DGRAM);
  if (fd_ == net::kInvalidSocket) {
    PCLI_LOG_ERROR << "wg " << cfg_.name << " socket failed error=" << net::LastSocketError();
    return false;
  }
  if (!env_.egress.empty() && !net::BindSocketEgress(fd_, env_.egress)) {
    PCLI_LOG_ERROR << "wg " << cfg_.name << " bind dev " << env_.egress
                   << " failed error=" << net::LastSocketError();
    net::CloseSocket(fd_);
    fd_ = net::kInvalidSocket;
    return false;
  }
  const int buf = 1 << 20;
  net::SetSocketOption(fd_, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  net::SetSocketOption(fd_, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  return true;
}

void WgTunnel::SetEgress(const std::string& egress) {
  env_.egress = egress;
  OpenSocket();
  if (Usable() != 0) {
    SendKeepalive();
  }
}

std::uint32_t WgTunnel::NewIndex() {
  std::uint32_t v = 0;
  while (v == 0 || SlotOf(v) >= 0) {
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&v), sizeof(v)) != 1) {
      v = static_cast<std::uint32_t>(std::rand()) ^ static_cast<std::uint32_t>(now_ms_);
    }
  }
  return v;
}

int WgTunnel::SlotOf(std::uint32_t local_index) const {
  const int slots[3] = {cur_, prev_, next_};
  for (int i = 0; i < 3; ++i) {
    if (slots[i] >= 0 && kps_[slots[i]].live && kps_[slots[i]].local_index == local_index) {
      return slots[i];
    }
  }
  return -1;
}

int WgTunnel::FreeSlot() const {
  for (int i = 0; i < 3; ++i) {
    if (i != cur_ && i != prev_ && i != next_) {
      return i;
    }
  }
  return -1;
}

void WgTunnel::KillSlot(int* slot) {
  if (*slot >= 0) {
    wg::ClearKeypair(&kps_[*slot]);
    *slot = -1;
  }
}

wg::Keypair* WgTunnel::Usable() {
  if (cur_ < 0) {
    return 0;
  }
  wg::Keypair* kp = &kps_[cur_];
  if (!kp->live || now_ms_ - kp->born_ms >= env_.reject_after_ms) {
    return 0;
  }
  return kp;
}

bool WgTunnel::AllowedSrc(std::uint32_t src_be) const {
  const std::uint32_t host = ntohl(src_be);
  for (std::size_t i = 0; i < cfg_.allowed.size(); ++i) {
    const int pre = cfg_.allowed[i].prefix;
    const std::uint32_t mask = pre == 0 ? 0u : (0xffffffffu << (32 - pre));
    if ((host & mask) == cfg_.allowed[i].network) {
      return true;
    }
  }
  return false;
}

bool WgTunnel::SendWire(const std::uint8_t* p, std::size_t n) {
  if (fd_ == net::kInvalidSocket || peer_.sin_addr.s_addr == 0) {
    return false;
  }
#if defined(_WIN32)
  const int w = ::sendto(fd_, reinterpret_cast<const char*>(p), static_cast<int>(n), 0,
                         reinterpret_cast<const sockaddr*>(&peer_), sizeof(peer_));
  if (w != static_cast<int>(n)) {
    ++stats_.send_fail;
    stats_.last_errno = net::LastSocketError();
    return false;
  }
#else
  const ssize_t w = ::sendto(fd_, p, n, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&peer_),
                             sizeof(peer_));
  if (w != static_cast<ssize_t>(n)) {
    ++stats_.send_fail;
    stats_.last_errno = w < 0 ? errno : 0;
    return false;
  }
#endif
  return true;
}

bool WgTunnel::SealAndSend(wg::Keypair* kp, const std::uint8_t* p, std::size_t n) {
  std::uint8_t out[kStageSlot + 64];
  if (n > kStageSlot) {
    return false;
  }
  wg::Bytes in = {p, n};
  wg::Out o = {out, sizeof(out), 0};
  if (!wg::SealData(kp, in, &o) || !SendWire(out, o.n)) {
    ++stats_.dropped;
    return false;
  }
  last_sent_ms_ = now_ms_;
  keepalive_due_ms_ = 0;
  return true;
}

void WgTunnel::Stage(const std::uint8_t* p, std::size_t n) {
  if (n > kStageSlot) {
    ++stats_.dropped;
    return;
  }
  if (stage_count_ == kStageSlots) {
    stage_head_ = (stage_head_ + 1) % kStageSlots;
    --stage_count_;
    ++stats_.dropped;
  }
  const std::size_t slot = (stage_head_ + stage_count_) % kStageSlots;
  std::memcpy(&stage_buf_[slot * kStageSlot], p, n);
  stage_len_[slot] = static_cast<std::uint16_t>(n);
  ++stage_count_;
}

void WgTunnel::FlushStaged() {
  wg::Keypair* kp = Usable();
  while (kp != 0 && stage_count_ > 0) {
    const std::size_t slot = stage_head_;
    stage_head_ = (stage_head_ + 1) % kStageSlots;
    --stage_count_;
    SendInner(&stage_buf_[slot * kStageSlot], stage_len_[slot]);
  }
}

void WgTunnel::SendInner(const std::uint8_t* p, std::size_t n) {
  wg::Keypair* kp = Usable();
  if (kp == 0) {
    Stage(p, n);
    StartHandshake();
    return;
  }
  if (!SealAndSend(kp, p, n)) {
    return;
  }
  ++stats_.tx_packets;
  stats_.tx_bytes += n;
  if (unanswered_ms_ == 0) {
    unanswered_ms_ = now_ms_;
  }
  if ((kp->initiator && now_ms_ - kp->born_ms >= env_.rekey_after_ms) ||
      kp->send_counter >= kRekeyAfterMessages) {
    StartHandshake();
  }
}

void WgTunnel::SendKeepalive() {
  wg::Keypair* kp = Usable();
  if (kp != 0) {
    SealAndSend(kp, 0, 0);
  }
}

void WgTunnel::StartHandshake() {
  if (attempt_start_ms_ != 0) {
    return;
  }
  attempt_start_ms_ = now_ms_ == 0 ? 1 : now_ms_;
  init_tries_ = 0;
  SendInitiation();
}

void WgTunnel::SendInitiation() {
  init_sent_ms_ = now_ms_;
  jitter_ms_ = std::rand() % 334;
  ++init_tries_;
  if (hostname_ && (peer_.sin_addr.s_addr == 0 || init_tries_ >= 3)) {
    MaybeResolve(peer_.sin_addr.s_addr == 0);
  }
  if (peer_.sin_addr.s_addr == 0) {
    return;
  }
  std::uint8_t msg[wg::kInitLen];
  wg::Out o = {msg, sizeof(msg), 0};
  hs_.local_index = NewIndex();
  if (wg::CreateInitiation(id_, &hs_, &o)) {
    ++stats_.init_sent;
    if (!SendWire(msg, o.n) && init_tries_ == 1) {
      PCLI_LOG_WARN << "wg " << cfg_.name << " initiation send failed errno=" << stats_.last_errno
                          << " endpoint=" << Dotted(peer_.sin_addr.s_addr);
    }
  }
}

void WgTunnel::MaybeResolve(bool force) {
  if (job_->state.load() == 1) {
    return;
  }
  if (!force && resolve_ms_ != 0 && now_ms_ - resolve_ms_ < 10000) {
    return;
  }
  resolve_ms_ = now_ms_;
  job_->state.store(1);
  std::shared_ptr<WgResolveJob> job = job_;
  try {
    std::thread([job]() {
      std::vector<std::string> addrs;
      std::uint32_t be = 0;
      if (route::ResolveV4(job->name, &addrs) && !addrs.empty()) {
        in_addr a;
        if (inet_pton(AF_INET, addrs[0].c_str(), &a) == 1) {
          be = a.s_addr;
        }
      }
      job->be.store(be);
      job->state.store(2);
    }).detach();
  } catch (...) {
    job_->state.store(0);
    return;
  }
}
void WgTunnel::TakeResolved() {
  if (job_->state.load() != 2) {
    return;
  }
  const std::uint32_t be = job_->be.load();
  job_->state.store(0);
  if (be == 0) {
    PCLI_LOG_WARN << "wg " << cfg_.name << " endpoint resolve failed: " << cfg_.server;
    return;
  }
  if (be != peer_.sin_addr.s_addr) {
    PCLI_LOG_INFO << "wg " << cfg_.name << " endpoint " << cfg_.server << " -> " << Dotted(be);
    peer_.sin_addr.s_addr = be;
    if (attempt_start_ms_ != 0) {
      SendInitiation();
    }
  }
}

void WgTunnel::FromTun(std::uint8_t* pkt, std::size_t n, bool pinned) {
  now_ms_ = MonoMs();
  nat_.SetNow(now_ms_);
  const std::uint16_t mss = static_cast<std::uint16_t>(cfg_.mtu - 40);
  wgnat::ClampMss(pkt, n, mss);
  wgnat::Ip4 ip;
  if (!wgnat::ParseIp4(pkt, n, &ip) || !nat_.Outbound(pkt, ip.total, pinned)) {
    ++stats_.dropped;
    return;
  }
  const std::size_t mtu = static_cast<std::size_t>(cfg_.mtu);
  if (ip.total <= mtu) {
    SendInner(pkt, ip.total);
    return;
  }
  seg_.Clear();
  const wgnat::Pkt in = {pkt, ip.total};
  std::size_t count = wgnat::SegmentTcp(in, cfg_.mtu, &seg_);
  if (count == 0) {
    count = wgnat::FragmentIp(in, cfg_.mtu, &seg_);
  }
  if (count == 0) {
    // DF 置位（或无法分片）：回 ICMP 需要分片。源地址已 SNAT，先撤回再生成。
    std::uint8_t icmp[600];
    std::memcpy(pkt + 12, &ip.src_be, 4);
    wgnat::FixIpChecksum(pkt);
    const std::size_t len = wgnat::BuildFragNeeded(in, cfg_.mtu, icmp);
    if (len > 0 && env_.device != 0) {
      env_.device->Write(icmp, len);
    }
    ++stats_.dropped;
    return;
  }
  std::size_t off = 0;
  for (std::size_t i = 0; i < seg_.lens.size(); ++i) {
    SendInner(&seg_.buf[off], seg_.lens[i]);
    off += seg_.lens[i];
  }
}

bool WgTunnel::OwnsFlow(const std::uint8_t* pkt, std::size_t n, bool* pinned) const {
  return nat_.OwnsFlow(pkt, n, pinned);
}

void WgTunnel::OnReadable() {
  now_ms_ = MonoMs();
  nat_.SetNow(now_ms_);
  for (int i = 0; i < 256 && fd_ != net::kInvalidSocket; ++i) {
    sockaddr_in from;
#if defined(_WIN32)
    net::SockLen fl = sizeof(from);
    const int r = ::recvfrom(fd_, reinterpret_cast<char*>(&io_buf_[0]),
                             static_cast<int>(io_buf_.size()), 0,
                             reinterpret_cast<sockaddr*>(&from), &fl);
#else
    socklen_t fl = sizeof(from);
    const ssize_t r = ::recvfrom(fd_, &io_buf_[0], io_buf_.size(), MSG_DONTWAIT,
                                 reinterpret_cast<sockaddr*>(&from), &fl);
#endif
    if (r <= 0) {
      return;
    }
    const std::size_t n = static_cast<std::size_t>(r);
    ++stats_.wire_rx;
    last_rx_ms_ = now_ms_;
    if (n < 4) {
      continue;
    }
    const std::uint8_t type = io_buf_[0];
    bool authed = false;
    if (type == wg::kMsgData) {
      authed = OnData(&io_buf_[0], n);
      stats_.data_bad += authed ? 0 : 1;
      last_data_ms_ = authed ? now_ms_ : last_data_ms_;
    } else if (type == wg::kMsgResp && n == wg::kRespLen) {
      ++stats_.resp_rx;
      authed = OnResponse(&io_buf_[0], n);
      stats_.resp_bad += authed ? 0 : 1;
    } else if (type == wg::kMsgInit && n == wg::kInitLen) {
      OnInitiation(&io_buf_[0], n);
    } else if (type == wg::kMsgCookie && n == wg::kCookieLen) {
      wg::Bytes b = {&io_buf_[0], n};
      ++stats_.cookie_rx;
      wg::ConsumeCookie(id_, &hs_, b);
    }
    if (authed && (from.sin_addr.s_addr != peer_.sin_addr.s_addr || from.sin_port != peer_.sin_port)) {
      peer_ = from;
    }
  }
}

void WgTunnel::OnInitiation(const std::uint8_t* p, std::size_t n) {
  wg::Bytes b = {p, n};
  if (!wg::ConsumeInitiation(id_, &rhs_, b)) {
    return;
  }
  rhs_.local_index = NewIndex();
  std::uint8_t msg[wg::kRespLen];
  wg::Out o = {msg, sizeof(msg), 0};
  if (!wg::CreateResponse(id_, &rhs_, &o)) {
    return;
  }
  KillSlot(&next_);
  const int slot = FreeSlot();
  if (slot < 0) {
    return;
  }
  kps_[slot].initiator = false;
  if (!wg::DeriveKeypair(&rhs_, &kps_[slot], now_ms_)) {
    return;
  }
  next_ = slot;
  SendWire(msg, o.n);
  PCLI_LOG_INFO << "wg " << cfg_.name << " responder handshake";
}

bool WgTunnel::OnResponse(const std::uint8_t* p, std::size_t n) {
  if (hs_.state != wg::Handshake::kInitSent) {
    return false;
  }
  wg::Bytes b = {p, n};
  if (!wg::ConsumeResponse(id_, &hs_, b)) {
    return false;
  }
  KillSlot(&next_);
  KillSlot(&prev_);
  const int slot = FreeSlot();
  kps_[slot].initiator = true;
  if (!wg::DeriveKeypair(&hs_, &kps_[slot], now_ms_)) {
    return false;
  }
  prev_ = cur_;
  cur_ = slot;
  const int tries = init_tries_;
  const std::int64_t took = attempt_start_ms_ != 0 ? now_ms_ - attempt_start_ms_ : 0;
  attempt_start_ms_ = 0;
  init_tries_ = 0;
  last_hs_ok_ms_ = now_ms_;
  unanswered_ms_ = 0;
  ++stats_.handshakes;
  SaveStamp(cfg_.stamp_file, hs_.stamp_ns);
  PCLI_LOG_INFO << "wg " << cfg_.name << " handshake ok count=" << stats_.handshakes
                << " endpoint=" << Dotted(peer_.sin_addr.s_addr) << ":" << ntohs(peer_.sin_port)
                << " staged=" << stage_count_ << " tries=" << tries << " took_ms=" << took;
  if (stage_count_ > 0) {
    FlushStaged();
  } else {
    SendKeepalive();
  }
  return true;
}

bool WgTunnel::OnData(std::uint8_t* p, std::size_t n) {
  wg::Bytes b = {p, n};
  const int slot = SlotOf(wg::DataReceiver(b));
  if (slot < 0) {
    return false;
  }
  wg::Keypair* kp = &kps_[slot];
  if (now_ms_ - kp->born_ms >= env_.reject_after_ms) {
    return false;
  }
  wg::Out o = {p + wg::kDataHdr, n - wg::kDataHdr, 0};
  if (!wg::OpenData(kp, b, &o)) {
    return false;
  }
  if (slot == next_) {
    KillSlot(&prev_);
    prev_ = cur_;
    cur_ = next_;
    next_ = -1;
    last_hs_ok_ms_ = now_ms_;
    ++stats_.handshakes;
    PCLI_LOG_INFO << "wg " << cfg_.name << " handshake ok (responder) count=" << stats_.handshakes;
    FlushStaged();
  }
  unanswered_ms_ = 0;
  if (kp->initiator &&
      now_ms_ - kp->born_ms >= env_.reject_after_ms - env_.keepalive_ms - env_.rekey_timeout_ms) {
    StartHandshake();
  }
  if (o.n == 0) {
    return true;
  }
  if (keepalive_due_ms_ == 0) {
    keepalive_due_ms_ = now_ms_ + env_.keepalive_ms;
  }
  DeliverInner(p + wg::kDataHdr, o.n);
  return true;
}

void WgTunnel::DeliverInner(std::uint8_t* p, std::size_t n) {
  wgnat::Ip4 ip;
  if (!wgnat::ParseIp4(p, n, &ip) || !AllowedSrc(ip.src_be)) {
    ++stats_.dropped;
    return;
  }
  if (!nat_.Inbound(p, ip.total)) {
    ++stats_.dropped;
    return;
  }
  wgnat::ClampMss(p, ip.total, static_cast<std::uint16_t>(cfg_.mtu - 40));
  ++stats_.rx_packets;
  stats_.rx_bytes += ip.total;
  if (env_.device != 0) {
    env_.device->Write(p, ip.total);
  }
}

void WgTunnel::ExpireKeys() {
  if (last_hs_ok_ms_ != 0 && now_ms_ - last_hs_ok_ms_ >= env_.reject_after_ms * 3) {
    KillSlot(&cur_);
    KillSlot(&prev_);
    KillSlot(&next_);
    last_hs_ok_ms_ = 0;
    PCLI_LOG_INFO << "wg " << cfg_.name << " keys expired";
  }
}

void WgTunnel::TickHandshake() {
  if (attempt_start_ms_ == 0 || now_ms_ - init_sent_ms_ < env_.rekey_timeout_ms + jitter_ms_) {
    return;
  }
  if (now_ms_ - attempt_start_ms_ >= env_.rekey_attempt_ms) {
    ++stats_.gave_up;
    SaveStamp(cfg_.stamp_file, hs_.stamp_ns);
    PCLI_LOG_WARN << "wg " << cfg_.name << " handshake gave up after " << init_tries_
                  << " tries, dropped staged=" << stage_count_ << " endpoint="
                  << Dotted(peer_.sin_addr.s_addr) << ":" << ntohs(peer_.sin_port)
                  << " rx_age_ms=" << (last_rx_ms_ != 0 ? now_ms_ - last_rx_ms_ : -1)
                  << " resp=" << stats_.resp_rx << "/bad" << stats_.resp_bad
                  << " cookie=" << stats_.cookie_rx << " send_fail=" << stats_.send_fail
                  << " errno=" << stats_.last_errno << " wall=" << WallSec();
    WarnClock(cfg_.name);
    attempt_start_ms_ = 0;
    stats_.dropped += stage_count_;
    stage_count_ = 0;
    hs_.state = wg::Handshake::kNone;
    return;
  }
  SendInitiation();
}

void WgTunnel::TickKeepalive() {
  if (keepalive_due_ms_ != 0 && now_ms_ >= keepalive_due_ms_) {
    SendKeepalive();
    keepalive_due_ms_ = 0;
  }
  const std::int64_t persistent = static_cast<std::int64_t>(cfg_.keepalive_sec) * 1000;
  if (persistent > 0 && now_ms_ - last_sent_ms_ >= persistent) {
    if (Usable() != 0) {
      SendKeepalive();
    } else {
      StartHandshake();
    }
  }
  if (unanswered_ms_ != 0 &&
      now_ms_ - unanswered_ms_ >= env_.keepalive_ms + env_.rekey_timeout_ms) {
    unanswered_ms_ = 0;
    StartHandshake();
  }
}

void WgTunnel::Tick(std::int64_t now_ms) {
  now_ms_ = now_ms;
  TakeResolved();
  TickHandshake();
  TickKeepalive();
  ExpireKeys();
  if (now_ms - reap_ms_ >= 1000) {
    reap_ms_ = now_ms;
    nat_.Reap(now_ms);
  }
}

int WgTunnel::WaitMs() const {
  if (attempt_start_ms_ != 0 || job_->state.load() != 0) {
    return 200;
  }
  if (keepalive_due_ms_ != 0) {
    const std::int64_t left = keepalive_due_ms_ - now_ms_;
    // 到期由 Tick 发 keepalive。poll(0) 会在双核上钉住一核。
    if (left <= 0) {
      return 1;
    }
    return left > 1000 ? 1000 : static_cast<int>(left);
  }
  return 1000;
}

}  // namespace stack
}  // namespace pcli
