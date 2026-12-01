#include "pcli/stack/conn_track.hpp"

#include "pcli/route/table.hpp"

#if defined(_WIN32)
#include <chrono>
#else
#include <time.h>
#endif

#include <new>

namespace pcli {
namespace stack {
namespace {

std::int64_t WallMs() {
#if defined(_WIN32)
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
#else
  timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
#endif
}

void Drain(TrafficCounter* c, bool reset, std::uint64_t* up, std::uint64_t* down) {
  if (reset) {
    *up = c->up.exchange(0, std::memory_order_relaxed);
    *down = c->down.exchange(0, std::memory_order_relaxed);
  } else {
    *up = c->up.load(std::memory_order_relaxed);
    *down = c->down.load(std::memory_order_relaxed);
  }
}

}  // namespace

ConnTrack& ConnTrack::Instance() {
  static ConnTrack t;
  return t;
}

ConnTrack::ConnTrack()
    : enabled_(false), kill_gen_(0), next_id_(1), ob_(0), udp_reap_ms_(0), udp_kill_seen_(0) {}

void ConnTrack::Enable(const route::Table* table) {
  std::lock_guard<std::mutex> lock(mu_);
  if (enabled_.load(std::memory_order_relaxed) || table == 0) {
    return;
  }
  const std::size_t n = table->OutboundCount();
  for (std::size_t i = 0; i < n; ++i) {
    route::OutboundInfo info;
    if (table->OutboundAt(i, &info)) {
      ob_names_.push_back(info.name);
    }
  }
  // 进程级单例，跟进程同寿，不释放。
  ob_ = new TrafficCounter[ob_names_.size() + 1];
  enabled_.store(true, std::memory_order_release);
}

TrafficCounter* ConnTrack::FindOutbound(const std::string& name) {
  for (std::size_t i = 0; i < ob_names_.size(); ++i) {
    if (ob_names_[i] == name) {
      return &ob_[i];
    }
  }
  return &ob_[ob_names_.size()];
}

ConnEntry* ConnTrack::Open(const ConnMeta& meta) {
  ConnEntry* e = new (std::nothrow) ConnEntry();
  if (e == 0) {
    return 0;
  }
  e->start_ms = WallMs();
  e->meta = meta;
  e->meta.decision = 0;
  if (meta.decision != 0) {
    e->outbound = meta.decision->outbound;
    e->via = meta.decision->via;
    e->rule = meta.decision->rule;
  }
  e->in = &in_[meta.inbound < kInCount ? meta.inbound : kInTun];
  std::lock_guard<std::mutex> lock(mu_);
  e->ob = FindOutbound(e->outbound);
  e->id = next_id_++;
  e->slot = live_.size();
  live_.push_back(e);
  return e;
}

void ConnTrack::Close(ConnEntry* e) {
  {
    std::lock_guard<std::mutex> lock(mu_);
    const std::size_t s = e->slot;
    if (s < live_.size() && live_[s] == e) {
      live_[s] = live_.back();
      live_[s]->slot = s;
      live_.pop_back();
    }
  }
  delete e;
}

void ConnTrack::Snapshot(std::vector<ConnSnap>* out) const {
  out->clear();
  std::lock_guard<std::mutex> lock(mu_);
  out->reserve(live_.size());
  for (std::size_t i = 0; i < live_.size(); ++i) {
    const ConnEntry* e = live_[i];
    ConnSnap s;
    s.id = e->id;
    s.start_ms = e->start_ms;
    s.udp = e->meta.udp;
    s.inbound = e->meta.inbound;
    s.listen_be = e->meta.listen_be;
    s.listen_port = e->meta.listen_port;
    s.src_be = e->meta.src_be;
    s.src_port = e->meta.src_port;
    s.dst_be = e->meta.dst_be;
    s.dst_port = e->meta.dst_port;
    s.host = e->meta.host;
    s.outbound = e->outbound;
    s.via = e->via;
    s.rule = e->rule;
    s.up = e->up.load(std::memory_order_relaxed);
    s.down = e->down.load(std::memory_order_relaxed);
    out->push_back(s);
  }
}

bool ConnTrack::Kill(std::uint64_t id) {
  bool found = false;
  {
    std::lock_guard<std::mutex> lock(mu_);
    for (std::size_t i = 0; i < live_.size(); ++i) {
      if (id == 0 || live_[i]->id == id) {
        live_[i]->kill.store(true, std::memory_order_relaxed);
        found = true;
      }
    }
  }
  if (found) {
    kill_gen_.fetch_add(1, std::memory_order_relaxed);
  }
  return found;
}

namespace {

std::uint64_t PairKey(std::uint32_t be, std::uint16_t port) {
  return (static_cast<std::uint64_t>(be) << 16) | port;
}

}  // namespace

ConnTrack::UdpSess* ConnTrack::FindUdp(std::uint64_t lan, std::uint64_t peer) {
  UdpSess* any = 0;
  for (std::size_t i = 0; i < udp_.size(); ++i) {
    if (udp_[i].lan != lan) {
      continue;
    }
    if (udp_[i].peer == peer) {
      return &udp_[i];
    }
    if (any == 0) {
      any = &udp_[i];
    }
  }
  return any;
}

void ConnTrack::UdpUp(const ConnMeta& meta, std::size_t n) {
  const std::uint64_t lan = PairKey(meta.src_be, meta.src_port);
  const std::uint64_t peer = PairKey(meta.dst_be, meta.dst_port);
  std::lock_guard<std::mutex> lock(udp_mu_);
  UdpSess* s = FindUdp(lan, peer);
  if (s == 0 || s->peer != peer) {
    if (udp_.size() >= 8000) {
      return;
    }
    UdpSess fresh;
    fresh.e = Open(meta);
    if (fresh.e == 0) {
      return;
    }
    fresh.lan = lan;
    fresh.peer = peer;
    udp_.push_back(fresh);
    s = &udp_.back();
  }
  s->last_ms = WallMs();
  TrackUp(s->e, n);
}

void ConnTrack::UdpDown(std::uint32_t lan_be, std::uint16_t lan_port, std::uint32_t peer_be,
                        std::uint16_t peer_port, std::size_t n) {
  std::lock_guard<std::mutex> lock(udp_mu_);
  UdpSess* s = FindUdp(PairKey(lan_be, lan_port), PairKey(peer_be, peer_port));
  if (s != 0) {
    TrackDown(s->e, n);
  }
}

void ConnTrack::UdpReap(std::int64_t idle_ms) {
  const std::int64_t now = WallMs();
  const std::uint32_t gen = KillGen();
  std::lock_guard<std::mutex> lock(udp_mu_);
  // 每秒扫一次；API 关连接时立刻扫。
  if (now - udp_reap_ms_ < 1000 && gen == udp_kill_seen_) {
    return;
  }
  udp_reap_ms_ = now;
  udp_kill_seen_ = gen;
  for (std::size_t i = 0; i < udp_.size();) {
    if (now - udp_[i].last_ms > idle_ms || TrackKilled(udp_[i].e)) {
      Close(udp_[i].e);
      udp_[i] = udp_.back();
      udp_.pop_back();
      continue;
    }
    ++i;
  }
}

void ConnTrack::Outbounds(std::vector<OutboundTotal>* out, bool reset) {
  out->clear();
  if (!Enabled()) {
    return;
  }
  for (std::size_t i = 0; i < ob_names_.size(); ++i) {
    OutboundTotal t;
    t.name = ob_names_[i];
    Drain(&ob_[i], reset, &t.up, &t.down);
    out->push_back(t);
  }
}

void ConnTrack::Counters(std::vector<NamedCounter>* out) {
  static const char* const kNames[kInCount] = {"tun", "mixed"};
  out->clear();
  if (!Enabled()) {
    return;
  }
  for (int i = 0; i < kInCount; ++i) {
    NamedCounter c;
    c.inbound = true;
    c.tag = kNames[i];
    c.counter = &in_[i];
    out->push_back(c);
  }
  for (std::size_t i = 0; i < ob_names_.size(); ++i) {
    NamedCounter c;
    c.inbound = false;
    c.tag = ob_names_[i];
    c.counter = &ob_[i];
    out->push_back(c);
  }
}

void ConnTrack::Inbounds(std::vector<OutboundTotal>* out, bool reset) {
  static const char* const kNames[kInCount] = {"tun", "mixed"};
  out->clear();
  for (int i = 0; i < kInCount; ++i) {
    OutboundTotal t;
    t.name = kNames[i];
    Drain(&in_[i], reset, &t.up, &t.down);
    out->push_back(t);
  }
}

}  // namespace stack
}  // namespace pcli
