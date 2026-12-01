#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/net/hy2m.hpp"

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#if defined(__linux__) && !defined(__ANDROID__)
#include <pthread.h>
#endif

#include <cstddef>
#include <algorithm>
#include <array>
#include <atomic>
#include <climits>
#include <cstring>
#include <cstdlib>
#include <new>
#include <memory>
#include <mutex>
#include <vector>
#include <thread>

#include "mpq_quic.hpp"
#include "hy2m_io.hpp"
#include "pcli/log.hpp"

namespace pcli {
namespace hy2m {

const char kFwdMagic[5] = {'H', 'Y', '2', 'F', '\0'};

namespace {

void TuneFwdSocket(int fd) {
  if (fd < 0) return;
  int buf_size = 4 * 1024 * 1024;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));
#if defined(SO_BUSY_POLL)
  int busy = 50;
  ::setsockopt(fd, SOL_SOCKET, SO_BUSY_POLL, &busy, sizeof(busy));
#endif
}

void TuneClientPace(int fd, std::uint64_t pace_bps) {
  if (fd < 0 || pace_bps == 0) return;
#if defined(__linux__)
  const int kSoMaxPacingRate =
#if defined(SO_MAX_PACING_RATE)
      SO_MAX_PACING_RATE;
#else
      47;
#endif
  const std::uint64_t capped = pace_bps > 0xffffffffull ? 0xffffffffull : pace_bps;
  const unsigned int rate = static_cast<unsigned int>(capped);
  (void)::setsockopt(fd, SOL_SOCKET, kSoMaxPacingRate, &rate, sizeof(rate));
#else
  (void)pace_bps;
#endif
}

const int kBurst = 64;
const int kRecvMmsg = 32;
const std::size_t kGroBufferSize = 65536;
const int kUdpGro = 104;
const int kMaxSlots = 512;
const std::size_t kSlotHashCap = 1024;
const std::uint16_t kSlotEmpty = 0xffffu;
const std::uint64_t kIdleUs = 180000000;
const std::uint64_t kUnconfirmedIdleUs = 10000000;
const std::uint64_t kHelloUs = 1000000;

bool SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

void PutBe16(std::string* o, std::uint16_t v) {
  o->push_back(static_cast<char>((v >> 8) & 0xff));
  o->push_back(static_cast<char>(v & 0xff));
}

void PutBe32(std::string* o, std::uint32_t v) {
  o->push_back(static_cast<char>((v >> 24) & 0xff));
  o->push_back(static_cast<char>((v >> 16) & 0xff));
  o->push_back(static_cast<char>((v >> 8) & 0xff));
  o->push_back(static_cast<char>(v & 0xff));
}

std::uint16_t GetBe16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

std::uint32_t GetBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

bool SameAddr(const sockaddr_in& a, const sockaddr_in& b) {
  return a.sin_addr.s_addr == b.sin_addr.s_addr && a.sin_port == b.sin_port;
}

/// 混淆解开后只筛长头版本；短头 fixed bit 可按 QUIC greasing 协商为 0。
bool LooksQuicV1(const std::uint8_t* p, std::size_t n) {
  if (p == 0 || n < 5) {
    return false;
  }
  if ((p[0] & 0x80) == 0) {
    return true;
  }
  const std::uint32_t ver = (static_cast<std::uint32_t>(p[1]) << 24) |
                            (static_cast<std::uint32_t>(p[2]) << 16) |
                            (static_cast<std::uint32_t>(p[3]) << 8) | p[4];
  return ver == 1;
}

struct LSock {
  int fd;
  /// 实际 bind 的 UDP 口（可能是公网别名）。
  std::uint16_t port;
  std::uint16_t port_be;
  /// path_tag 高 16 位用的真实听口；无公网表时等于 port。
  std::uint16_t tag_port;
  void* owner;
  std::uint16_t next_id;
  /// 本秒 unbound 转发计数（限速）。
  std::uint32_t unbound_n;
  std::uint64_t unbound_sec;
  LSock()
      : fd(-1),
        port(0),
        port_be(0),
        tag_port(0),
        owner(0),
        next_id(1),
        unbound_n(0),
        unbound_sec(0) {}
};

struct Slot {
  std::uint16_t id;
  std::uint32_t tag;
  sockaddr_in peer;
  std::uint16_t listen_port;
  std::uint64_t last_us;
  std::uint64_t born_us;
  int fd;
  bool confirmed;
  Slot() : id(0), tag(0), listen_port(0), last_us(0), born_us(0), fd(-1), confirmed(false) {
    std::memset(&peer, 0, sizeof(peer));
  }
};

}  // namespace

bool PubRangeOk(const PubRange& r) {
  return r.listen != 0 && r.pub_start != 0 && r.pub_n >= 1 && r.pub_n <= kMaxNport &&
         static_cast<unsigned>(r.pub_start) + r.pub_n - 1u <= 65535u;
}

bool PutFwdHello(const std::string& token, const std::vector<std::uint16_t>& ports,
                 std::string* out) {
  return PutFwdHello(token, ports, std::vector<PubRange>(), out);
}

bool PutFwdHello(const std::string& token, const std::vector<std::uint16_t>& ports,
                 const std::vector<PubRange>& pubs, std::string* out) {
  if (out == 0 || token.empty() || token.size() > 255 || ports.empty() ||
      static_cast<int>(ports.size()) > kMaxListen ||
      static_cast<int>(pubs.size()) > kMaxListen) {
    return false;
  }
  for (std::size_t i = 0; i < pubs.size(); ++i) {
    if (!PubRangeOk(pubs[i])) {
      return false;
    }
  }
  out->assign(kFwdMagic, 4);
  out->push_back(static_cast<char>(kFwdVer));
  out->push_back(static_cast<char>(token.size()));
  out->append(token);
  out->push_back(static_cast<char>(ports.size()));
  for (std::size_t i = 0; i < ports.size(); ++i) {
    PutBe16(out, ports[i]);
  }
  if (!pubs.empty()) {
    out->push_back(static_cast<char>(pubs.size()));
    for (std::size_t i = 0; i < pubs.size(); ++i) {
      PutBe16(out, pubs[i].listen);
      PutBe16(out, pubs[i].pub_start);
      out->push_back(static_cast<char>(pubs[i].pub_n));
    }
  }
  return true;
}

int TakeFwdHello(const std::uint8_t* p, std::size_t n, std::string* token,
                 std::vector<std::uint16_t>* ports) {
  return TakeFwdHello(p, n, token, ports, 0);
}

int TakeFwdHello(const std::uint8_t* p, std::size_t n, std::string* token,
                 std::vector<std::uint16_t>* ports, std::vector<PubRange>* pubs) {
  if (p == 0 || n < 4 || std::memcmp(p, kFwdMagic, 4) != 0) {
    return 0;
  }
  if (n < 7 || p[4] != kFwdVer) {
    return -1;
  }
  const std::size_t tlen = p[5];
  if (tlen == 0 || n < 6 + tlen + 1) {
    return -1;
  }
  const std::size_t nport = p[6 + tlen];
  if (nport == 0 || nport > static_cast<std::size_t>(kMaxListen) ||
      n < 7 + tlen + nport * 2) {
    return -1;
  }
  if (token != 0) {
    token->assign(reinterpret_cast<const char*>(p + 6), tlen);
  }
  if (ports != 0) {
    ports->clear();
    const std::uint8_t* q = p + 7 + tlen;
    for (std::size_t i = 0; i < nport; ++i) {
      const std::uint16_t po = GetBe16(q + i * 2);
      if (po == 0) {
        return -1;
      }
      ports->push_back(po);
    }
  }
  if (pubs != 0) {
    pubs->clear();
    std::size_t off = 7 + tlen + nport * 2;
    if (off < n) {
      const std::size_t map_n = p[off];
      ++off;
      if (map_n == 0 || map_n > static_cast<std::size_t>(kMaxListen) ||
          n < off + map_n * 5) {
        return -1;
      }
      for (std::size_t i = 0; i < map_n; ++i) {
        PubRange r;
        r.listen = GetBe16(p + off);
        r.pub_start = GetBe16(p + off + 2);
        r.pub_n = p[off + 4];
        off += 5;
        if (!PubRangeOk(r)) {
          return -1;
        }
        pubs->push_back(r);
      }
    }
  }
  return 1;
}

bool PutFwdOk(std::string* out) {
  if (out == 0) {
    return false;
  }
  out->assign(kFwdMagic, 4);
  out->push_back(static_cast<char>(kFwdOk));
  return true;
}

bool IsFwdOk(const std::uint8_t* p, std::size_t n) {
  return p != 0 && n >= 5 && std::memcmp(p, kFwdMagic, 4) == 0 && p[4] == kFwdOk;
}

bool PutFwdFrame(std::uint8_t type, std::uint32_t tag, const std::uint8_t* p, std::size_t n,
                 std::string* out) {
  if (out == 0 || (type != kFwdData && type != kFwdKeep) || (n > 0 && p == 0)) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<char>(type));
  PutBe32(out, tag);
  if (n > 0) {
    out->append(reinterpret_cast<const char*>(p), n);
  }
  return true;
}

bool PutFwdUnbound(std::uint16_t listen, std::uint32_t peer_ip_be, std::uint16_t peer_port,
                   const std::uint8_t* p, std::size_t n, std::string* out) {
  if (out == 0 || listen == 0 || peer_ip_be == 0 || peer_port == 0 || p == 0 || n == 0 ||
      n > 2048) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<char>(kFwdUnbound));
  PutBe16(out, listen);
  out->append(reinterpret_cast<const char*>(&peer_ip_be), 4);
  PutBe16(out, peer_port);
  out->append(reinterpret_cast<const char*>(p), n);
  return true;
}

int TakeFwdUnbound(const std::uint8_t* p, std::size_t n, std::uint16_t* listen,
                   std::uint32_t* peer_ip_be, std::uint16_t* peer_port, const std::uint8_t** payload,
                   std::size_t* pn) {
  if (p == 0 || n == 0) {
    return -1;
  }
  if (p[0] != kFwdUnbound) {
    return 0;
  }
  if (n < 9) {
    return -1;
  }
  const std::uint16_t li = GetBe16(p + 1);
  std::uint32_t ip = 0;
  std::memcpy(&ip, p + 3, 4);
  const std::uint16_t po = GetBe16(p + 7);
  if (li == 0 || ip == 0 || po == 0 || n <= 9) {
    return -1;
  }
  if (listen != 0) {
    *listen = li;
  }
  if (peer_ip_be != 0) {
    *peer_ip_be = ip;
  }
  if (peer_port != 0) {
    *peer_port = po;
  }
  if (payload != 0) {
    *payload = p + 9;
  }
  if (pn != 0) {
    *pn = n - 9;
  }
  return 1;
}

bool PutFwdRebind(std::uint32_t tag, std::uint32_t peer_ip_be, std::uint16_t peer_port,
                  std::string* out) {
  if (out == 0 || tag == 0 || peer_ip_be == 0 || peer_port == 0) {
    return false;
  }
  out->clear();
  out->push_back(static_cast<char>(kFwdRebind));
  PutBe32(out, tag);
  out->append(reinterpret_cast<const char*>(&peer_ip_be), 4);
  PutBe16(out, peer_port);
  return true;
}

int TakeFwdRebind(const std::uint8_t* p, std::size_t n, std::uint32_t* tag,
                  std::uint32_t* peer_ip_be, std::uint16_t* peer_port) {
  if (p == 0 || n == 0) {
    return -1;
  }
  if (p[0] != kFwdRebind) {
    return 0;
  }
  if (n != 11) {
    return -1;
  }
  const std::uint32_t t = GetBe32(p + 1);
  std::uint32_t ip = 0;
  std::memcpy(&ip, p + 5, 4);
  const std::uint16_t po = GetBe16(p + 9);
  if (t == 0 || ip == 0 || po == 0) {
    return -1;
  }
  if (tag != 0) {
    *tag = t;
  }
  if (peer_ip_be != 0) {
    *peer_ip_be = ip;
  }
  if (peer_port != 0) {
    *peer_port = po;
  }
  return 1;
}

namespace {

bool HasU16(const std::uint16_t* used, int nused, std::uint16_t id) {
  if (used == 0) {
    return false;
  }
  for (int i = 0; i < nused; ++i) {
    if (used[i] == id) {
      return true;
    }
  }
  return false;
}

}  // namespace

std::uint16_t TakeU16(std::uint16_t* next, const std::uint16_t* used, int nused) {
  if (next == 0 || nused < 0) {
    return 0;
  }
  std::uint16_t id = *next;
  if (id == 0) {
    id = 1;
  }
  const std::uint16_t start = id;
  for (;;) {
    if (!HasU16(used, nused, id)) {
      std::uint16_t n = static_cast<std::uint16_t>(id + 1);
      *next = n == 0 ? 1 : n;
      return id;
    }
    ++id;
    if (id == 0) {
      id = 1;
    }
    if (id == start) {
      return 0;
    }
  }
}

int TakeFwdFrame(const std::uint8_t* p, std::size_t n, std::uint8_t* type, std::uint32_t* tag,
                 const std::uint8_t** payload, std::size_t* pn) {
  if (p == 0 || n == 0) {
    return -1;
  }
  if (p[0] != kFwdData && p[0] != kFwdKeep) {
    return 0;
  }
  if (n < 5) {
    return -1;
  }
  if (type != 0) {
    *type = p[0];
  }
  if (tag != 0) {
    *tag = GetBe32(p + 1);
  }
  if (payload != 0) {
    *payload = n > 5 ? p + 5 : 0;
  }
  if (pn != 0) {
    *pn = n > 5 ? n - 5 : 0;
  }
  return 1;
}

struct Relay::Impl {
  struct Worker;
  /// 单生产者（hub 收包 owner）、单消费者（监听口 owner）。
  /// 存储只在启动时分配，数据面不逐包分配。
  struct Packet {
    std::uint64_t received_us;
    std::uint32_t tag;
    std::uint32_t peer_ip;
    std::uint16_t peer_port;
    bool is_rebind;
    std::size_t size;
    std::uint8_t bytes[2048];
  };
  struct Inbox {
    static const unsigned kCapacity = 512;
    std::array<Packet, kCapacity> packets;
    std::atomic<unsigned> head;
    std::atomic<unsigned> tail;
    int fd;
    Inbox() : head(0), tail(0), fd(-1) {}
    ~Inbox() {
      if (fd >= 0) {
        ::close(fd);
      }
    }
    void Wake() {
      const std::uint64_t one = 1;
      ssize_t n;
      do {
        n = ::write(fd, &one, sizeof(one));
      } while (n < 0 && errno == EINTR);
    }
    bool Push(std::uint32_t tag, const std::uint8_t* p, std::size_t size,
              std::uint64_t now) {
      if (size > sizeof(packets[0].bytes)) {
        return false;
      }
      const unsigned h = head.load(std::memory_order_relaxed);
      if (h - tail.load(std::memory_order_acquire) == kCapacity) {
        return false;
      }
      Packet& packet = packets[h % kCapacity];
      packet.tag = tag;
      packet.peer_ip = 0;
      packet.peer_port = 0;
      packet.is_rebind = false;
      packet.size = size;
      packet.received_us = now;
      std::memcpy(packet.bytes, p, size);
      head.store(h + 1, std::memory_order_release);
      return true;
    }
    bool PushRebind(std::uint32_t tag, std::uint32_t peer_ip, std::uint16_t peer_port,
                    std::uint64_t now) {
      const unsigned h = head.load(std::memory_order_relaxed);
      if (h - tail.load(std::memory_order_acquire) == kCapacity) {
        return false;
      }
      Packet& packet = packets[h % kCapacity];
      packet.tag = tag;
      packet.peer_ip = peer_ip;
      packet.peer_port = peer_port;
      packet.is_rebind = true;
      packet.size = 0;
      packet.received_us = now;
      head.store(h + 1, std::memory_order_release);
      return true;
    }
  };
  struct PendingPeer {
    sockaddr_in peer;
    std::uint16_t listen;
    int fd;
    std::uint64_t us;
    PendingPeer() : listen(0), fd(-1), us(0) { std::memset(&peer, 0, sizeof(peer)); }
  };
  struct Worker {
    Impl* relay;
    int index;
    IoLoop loop;
    std::vector<LSock*> listeners;
    std::vector<Slot> slots;
    std::vector<PendingPeer> pending;
    std::unique_ptr<Inbox> inbox;
    std::uint64_t next_reap_us;
    std::uint64_t timer_due_us;
    std::uint64_t client_rx;
    std::uint64_t hub_tx;
    std::uint64_t hub_rx;
    std::uint64_t client_tx;
    std::uint64_t drops;
    std::uint64_t gro_aggregates;
    std::uint64_t gro_segments;
    bool rx_mmsg_off;
    bool tx_mmsg_off;
    int tx_batch_fd;
    int tx_batch_n;
    int tx_batch_fds[kBurst];
    std::uint8_t tx_batch_buf[kBurst][2048];
    std::uint8_t rx_batch_buf[kRecvMmsg][2048];
    std::size_t tx_batch_len[kBurst];
    sockaddr_in tx_batch_peer[kBurst];
    std::uint16_t slot_by_tag[kSlotHashCap];
    std::uint16_t slot_by_peer[kSlotHashCap];
    Worker(Impl* r, int i)
        : relay(r), index(i), next_reap_us(0), timer_due_us(0), client_rx(0), hub_tx(0),
          hub_rx(0), client_tx(0), drops(0), gro_aggregates(0), gro_segments(0),
          rx_mmsg_off(false), tx_mmsg_off(false), tx_batch_fd(-1), tx_batch_n(0) {
      slots.reserve(kMaxSlots);
      std::memset(slot_by_tag, 0xff, sizeof(slot_by_tag));
      std::memset(slot_by_peer, 0xff, sizeof(slot_by_peer));
    }
    ~Worker();
    bool Init();
    static std::size_t HashTag(std::uint32_t tag) {
      std::uint32_t x = tag;
      x ^= x >> 16;
      x *= 0x7feb352du;
      x ^= x >> 15;
      return static_cast<std::size_t>(x) & (kSlotHashCap - 1u);
    }
    static std::size_t HashPeer(std::uint16_t listen_port, const sockaddr_in& peer) {
      std::uint64_t k = (static_cast<std::uint64_t>(peer.sin_addr.s_addr) << 32) |
                        (static_cast<std::uint64_t>(listen_port) << 16) |
                        static_cast<std::uint64_t>(peer.sin_port);
      k ^= k >> 33;
      k *= 0xff51afd7ed558ccdull;
      k ^= k >> 33;
      return static_cast<std::size_t>(k) & (kSlotHashCap - 1u);
    }
    void RebuildSlotIndex() {
      std::memset(slot_by_tag, 0xff, sizeof(slot_by_tag));
      std::memset(slot_by_peer, 0xff, sizeof(slot_by_peer));
      for (std::size_t i = 0; i < slots.size(); ++i) {
        std::size_t h = HashTag(slots[i].tag);
        while (slot_by_tag[h] != kSlotEmpty) h = (h + 1u) & (kSlotHashCap - 1u);
        slot_by_tag[h] = static_cast<std::uint16_t>(i);
        std::size_t p = HashPeer(slots[i].listen_port, slots[i].peer);
        while (slot_by_peer[p] != kSlotEmpty) p = (p + 1u) & (kSlotHashCap - 1u);
        slot_by_peer[p] = static_cast<std::uint16_t>(i);
      }
    }
    Slot* FindSlotByTag(std::uint32_t tag) {
      std::size_t h = HashTag(tag);
      for (std::size_t step = 0; step < kSlotHashCap; ++step) {
        const std::uint16_t idx = slot_by_tag[h];
        if (idx == kSlotEmpty) return 0;
        if (slots[idx].tag == tag) return &slots[idx];
        h = (h + 1u) & (kSlotHashCap - 1u);
      }
      return 0;
    }
    Slot* FindSlotByPeer(std::uint16_t listen_port, const sockaddr_in& peer) {
      std::size_t p = HashPeer(listen_port, peer);
      for (std::size_t step = 0; step < kSlotHashCap; ++step) {
        const std::uint16_t idx = slot_by_peer[p];
        if (idx == kSlotEmpty) return 0;
        if (slots[idx].listen_port == listen_port && SameAddr(slots[idx].peer, peer)) {
          return &slots[idx];
        }
        p = (p + 1u) & (kSlotHashCap - 1u);
      }
      return 0;
    }
    void SendClientSpan(int fd, const int* indices, int count);
    Slot* Alloc(const sockaddr_in& peer, LSock& ls, std::uint64_t now);
    void NotePending(const sockaddr_in& peer, std::uint16_t listen, int fd, std::uint64_t now);
    int TakePendingFd(const sockaddr_in& peer, std::uint16_t listen, std::uint64_t now);
    void ApplyRebind(std::uint32_t tag, std::uint32_t peer_ip_be, std::uint16_t peer_port,
                     std::uint64_t now);
    void RecvClient(LSock& ls);
    void ProcessHubPacket(const std::uint8_t* buf, std::size_t pkt_len,
                          std::uint64_t now, std::uint64_t* woke_mask);
    int ProcessHubMessage(const std::uint8_t* buf, std::size_t len, msghdr* msg,
                          std::uint64_t now, std::uint64_t* woke_mask);
    void WakeMask(std::uint64_t woke_mask);
    void RecvHub();
    void FlushClientBatch();
    void Deliver(std::uint32_t tag, const std::uint8_t* p, std::size_t size,
                 std::uint64_t received_us);
    void DrainInbox();
    void Housekeep();
    std::uint64_t Deadline() const;
    void Schedule();
    void Run(bool signals);
    static void OnClient(void* context, short);
    static void OnHub(void* context, short);
    static void OnInbox(void* context, short);
    static void OnTimer(void* context, short);
  };
  RelayCfg cfg;
  std::vector<LSock> socks;
  int hub_fd;
  std::unique_ptr<std::uint8_t[]> gro_buffers;
  sockaddr_in hub_addr;
  std::atomic<bool> ready;
  std::atomic<std::uint64_t> last_send_us;
  std::uint64_t last_hub_us;
  std::uint64_t last_hello_us;
  std::string hello;
  std::uint16_t listen_port;
  std::atomic<unsigned> slot_count;
  std::array<Worker*, 65536> owners;
  std::vector<std::unique_ptr<Worker> > workers;
  // Stop 读取前先发布所有循环；Run 等待所有次级 owner 退出前，
  // 已发布循环的地址保持稳定。
  std::mutex lifecycle;
  std::atomic<bool> stop_requested;
  std::atomic<bool> running;
  bool runtime_used;
  Impl()
      : hub_fd(-1), ready(false), last_send_us(0), last_hub_us(0),
        last_hello_us(0), listen_port(0), slot_count(0), owners{},
        stop_requested(false), running(false), runtime_used(false) {
    std::memset(&hub_addr, 0, sizeof(hub_addr));
  }
  bool Listen();
  bool OpenHub();
  bool Prepare(int count);
  void SendHello(std::uint64_t now);
  void Sent(std::uint64_t now);
  void Stop();
};

bool Relay::Impl::Listen() {
  std::vector<std::uint16_t> want = cfg.ports;
  if (want.empty()) {
    want.push_back(cfg.port);
  }
  if (want.empty() || static_cast<int>(want.size()) > kMaxListen) {
    return false;
  }
  // hello / PathRole 仍用真实听口列表；公网别名另 bind（无防火墙自检）或靠 DNAT 打到听口。
  std::vector<std::uint16_t> real_ports = want;
  struct BindWant {
    std::uint16_t port;
    std::uint16_t tag_port;
  };
  std::vector<BindWant> binds;
  for (std::size_t i = 0; i < want.size(); ++i) {
    BindWant b;
    b.port = want[i];
    b.tag_port = want[i];
    binds.push_back(b);
  }
  for (std::size_t i = 0; i < cfg.pub_map.size(); ++i) {
    const PubRange& r = cfg.pub_map[i];
    if (!PubRangeOk(r)) {
      return false;
    }
    bool known = false;
    for (std::size_t j = 0; j < real_ports.size(); ++j) {
      if (real_ports[j] == r.listen) {
        known = true;
        break;
      }
    }
    if (!known) {
      return false;
    }
    if (!cfg.bind_pubs) {
      continue;
    }
    for (std::uint8_t k = 0; k < r.pub_n; ++k) {
      const std::uint16_t pub = static_cast<std::uint16_t>(r.pub_start + k);
      if (pub == r.listen) {
        continue;
      }
      bool seen = false;
      for (std::size_t j = 0; j < binds.size(); ++j) {
        if (binds[j].port == pub) {
          seen = true;
          break;
        }
      }
      if (seen) {
        continue;
      }
      if (static_cast<int>(binds.size()) >= kMaxListen * 2) {
        return false;
      }
      BindWant b;
      b.port = pub;
      b.tag_port = r.listen;
      binds.push_back(b);
    }
  }
  if (static_cast<int>(binds.size()) > kMaxListen * 2) {
    return false;
  }
  socks.reserve(binds.size());
  for (std::size_t i = 0; i < binds.size(); ++i) {
    LSock ls;
    ls.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (ls.fd < 0 || !SetNonBlock(ls.fd)) {
      if (ls.fd >= 0) {
        ::close(ls.fd);
      }
      return false;
    }
    TuneFwdSocket(ls.fd);
    TuneClientPace(ls.fd, cfg.client_pace_bps);
    sockaddr_in a;
    std::memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(binds[i].port);
    a.sin_addr.s_addr = cfg.listen_be;
    if (::bind(ls.fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
      ::close(ls.fd);
      return false;
    }
    socklen_t al = sizeof(a);
    if (::getsockname(ls.fd, reinterpret_cast<sockaddr*>(&a), &al) == 0) {
      ls.port = ntohs(a.sin_port);
    } else {
      ls.port = binds[i].port;
    }
    if (ls.port == 0) {
      ::close(ls.fd);
      return false;
    }
    ls.port_be = htons(ls.port);
    ls.tag_port = binds[i].tag_port != 0 ? binds[i].tag_port : ls.port;
    socks.push_back(ls);
  }
  // 前 real_ports.size() 个 bind 是真实听口；port=0（ephemeral）要回写成实际口，
  // hello / PathRole / ListenPort 都靠这份列表，不能留下 0。
  for (std::size_t i = 0; i < real_ports.size() && i < socks.size(); ++i) {
    if (real_ports[i] == 0) {
      real_ports[i] = socks[i].port;
    }
    if (socks[i].tag_port == 0) {
      socks[i].tag_port = socks[i].port;
    }
  }
  listen_port = real_ports[0];
  if (listen_port == 0) {
    return false;
  }
  cfg.port = listen_port;
  cfg.ports = real_ports;
  return true;
}

bool Relay::Impl::OpenHub() {
  if (cfg.hub_be == 0 || cfg.hub_port == 0 || cfg.token.empty()) {
    return false;
  }
  hub_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (hub_fd < 0 || !SetNonBlock(hub_fd)) {
    if (hub_fd >= 0) {
      ::close(hub_fd);
      hub_fd = -1;
    }
    return false;
  }
  TuneFwdSocket(hub_fd);
  gro_buffers.reset();
#if defined(__linux__)
  const char* offload = std::getenv("PCLI_HY2M_UDP_OFFLOAD");
  if (offload != 0 && std::strcmp(offload, "1") == 0) {
    std::unique_ptr<std::uint8_t[]> buffers(
        new (std::nothrow) std::uint8_t[kRecvMmsg * kGroBufferSize]);
    const int enabled = 1;
    if (buffers && ::setsockopt(hub_fd, IPPROTO_UDP, kUdpGro, &enabled, sizeof(enabled)) == 0) {
      gro_buffers = std::move(buffers);
    }
  }
#endif
  hub_addr.sin_family = AF_INET;
  hub_addr.sin_port = htons(cfg.hub_port);
  hub_addr.sin_addr.s_addr = cfg.hub_be;
  // 指定监听 IPv4 同时作为注册源，保证 hub 的节点身份与发布给客户端的地址一致。
  sockaddr_in source = {};
  source.sin_family = AF_INET;
  source.sin_addr.s_addr = cfg.listen_be;
  if ((cfg.listen_be != 0 &&
       ::bind(hub_fd, reinterpret_cast<sockaddr*>(&source), sizeof(source)) != 0) ||
      ::connect(hub_fd, reinterpret_cast<sockaddr*>(&hub_addr), sizeof(hub_addr)) != 0) {
    ::close(hub_fd);
    hub_fd = -1;
    return false;
  }
  return true;
}

void Relay::Impl::Sent(std::uint64_t now) {
  std::uint64_t previous = last_send_us.load(std::memory_order_relaxed);
  if (now < previous + 100000ull) {
    return;
  }
  while (previous < now &&
         !last_send_us.compare_exchange_weak(previous, now, std::memory_order_relaxed)) {}
}

void Relay::Impl::SendHello(std::uint64_t now) {
  ::send(hub_fd, hello.data(), hello.size(), MSG_DONTWAIT);
  last_hello_us = now;
  Sent(now);
}

Relay::Impl::Worker::~Worker() {
  // 包括初始化失败在内，销毁前所有 Run owner 都已停止。
  for (std::size_t i = 0; i < listeners.size(); ++i) {
    loop.Unwatch(listeners[i]->fd);
  }
  if (index == 0) {
    loop.Unwatch(relay->hub_fd);
  }
  if (inbox) {
    loop.Unwatch(inbox->fd);
  }
}

bool Relay::Impl::Worker::Init() {
  if (index != 0) {
    inbox.reset(new Inbox());
    inbox->fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (inbox->fd < 0 || !loop.Watch(inbox->fd, POLLIN, OnInbox, this)) {
      return false;
    }
  } else if (!loop.Watch(relay->hub_fd, POLLIN, OnHub, this)) {
    return false;
  }
  for (std::size_t i = 0; i < listeners.size(); ++i) {
    if (!loop.Watch(listeners[i]->fd, POLLIN, OnClient, listeners[i])) {
      return false;
    }
  }
  Schedule();
  return true;
}

bool Relay::Impl::Prepare(int count) {
  if (!workers.empty()) {
    return static_cast<int>(workers.size()) == count;
  }
  for (int i = 0; i < count; ++i) {
    workers.emplace_back(new Worker(this, i));
  }
  // 同一 tag_port（真实听口）的别名口必须落在同一 worker，槽表与 rebind 才一致。
  std::array<Worker*, 65536> by_tag{};
  int tag_n = 0;
  for (std::size_t i = 0; i < socks.size(); ++i) {
    const std::uint16_t tag = socks[i].tag_port != 0 ? socks[i].tag_port : socks[i].port;
    Worker* worker = by_tag[tag];
    if (worker == 0) {
      worker = workers[static_cast<std::size_t>(tag_n % count)].get();
      by_tag[tag] = worker;
      ++tag_n;
    }
    socks[i].owner = worker;
    worker->listeners.push_back(&socks[i]);
    owners[socks[i].port] = worker;
    owners[tag] = worker;
  }
  for (std::size_t i = 0; i < workers.size(); ++i) {
    if (!workers[i]->Init()) {
      workers.clear();
      owners.fill(0);
      return false;
    }
  }
  return true;
}

Slot* Relay::Impl::Worker::Alloc(const sockaddr_in& peer, LSock& ls, std::uint64_t now) {
  const std::uint16_t tag_port = ls.tag_port != 0 ? ls.tag_port : ls.port;
  if (Slot* existing = FindSlotByPeer(tag_port, peer)) {
    // 同对端改走别名口：更新发送 fd，不换 tag。
    existing->fd = ls.fd;
    return existing;
  }
  bool reserved = false;
  unsigned count = relay->slot_count.load(std::memory_order_relaxed);
  for (;;) {
    if (count >= static_cast<unsigned>(kMaxSlots)) {
      break;
    }
    if (relay->slot_count.compare_exchange_weak(count, count + 1,
                                                std::memory_order_relaxed)) {
      reserved = true;
      break;
    }
  }
  if (!reserved) {
    std::size_t victim = slots.size();
    for (std::size_t i = 0; i < slots.size(); ++i) {
      if (!slots[i].confirmed &&
          (victim == slots.size() || slots[i].last_us < slots[victim].last_us)) {
        victim = i;
      }
    }
    if (victim == slots.size()) {
      return 0;
    }
    slots[victim] = slots.back();
    slots.pop_back();
  }
  std::uint16_t used[kMaxSlots];
  int nused = 0;
  for (std::size_t i = 0; i < slots.size(); ++i) {
    if (slots[i].listen_port == tag_port) {
      used[nused++] = slots[i].id;
    }
  }
  // next_id 按 tag_port 共享：找到同 tag_port 的任一 LSock 的计数器。
  std::uint16_t* next = &ls.next_id;
  for (std::size_t i = 0; i < relay->socks.size(); ++i) {
    if (relay->socks[i].tag_port == tag_port) {
      next = &relay->socks[i].next_id;
      break;
    }
  }
  const std::uint16_t id = TakeU16(next, used, nused);
  if (id == 0) {
    relay->slot_count.fetch_sub(1, std::memory_order_relaxed);
    return 0;
  }
  Slot slot;
  slot.id = id;
  slot.tag = (static_cast<std::uint32_t>(tag_port) << 16) | id;
  slot.peer = peer;
  slot.listen_port = tag_port;
  slot.fd = ls.fd;
  slot.born_us = slot.last_us = now;
  slots.push_back(slot);
  RebuildSlotIndex();
  if (next_reap_us == 0 || now + kUnconfirmedIdleUs + 1 < next_reap_us) {
    next_reap_us = now + kUnconfirmedIdleUs + 1;
  }
  return &slots.back();
}

bool AllowUnbound(LSock& ls, std::uint64_t now) {
  const std::uint64_t sec = now / 1000000ull;
  if (ls.unbound_sec != sec) {
    ls.unbound_sec = sec;
    ls.unbound_n = 0;
  }
  // 每听口每秒最多 64 个未知源短头；防扫描打满 hub。
  if (ls.unbound_n >= 64) {
    return false;
  }
  ++ls.unbound_n;
  return true;
}

bool IsShortHeader(const std::uint8_t* p, std::size_t n) {
  return p != 0 && n >= 5 && (p[0] & 0x80) == 0;
}

void Relay::Impl::Worker::RecvClient(LSock& ls) {
  const std::uint16_t tag_port = ls.tag_port != 0 ? ls.tag_port : ls.port;
  const bool has_obfs = !relay->cfg.obfs.empty();
  const bool allow_rebind_check = !relay->cfg.pub_map.empty() || relay->cfg.bind_pubs;
  std::uint64_t last_sent_now = 0;
#if defined(__linux__)
  if (!rx_mmsg_off) {
    sockaddr_in froms[kRecvMmsg];
    mmsghdr rx_msgs[kRecvMmsg];
    iovec rx_iovs[kRecvMmsg];
    std::uint8_t tx_headers[kRecvMmsg][5];
    mmsghdr tx_msgs[kRecvMmsg];
    iovec tx_iovs[kRecvMmsg][2];
    std::memset(rx_msgs, 0, sizeof(rx_msgs));
    for (int j = 0; j < kRecvMmsg; ++j) {
      rx_iovs[j].iov_base = rx_batch_buf[j];
      rx_iovs[j].iov_len = sizeof(rx_batch_buf[j]);
      rx_msgs[j].msg_hdr.msg_name = &froms[j];
      rx_msgs[j].msg_hdr.msg_namelen = sizeof(froms[j]);
      rx_msgs[j].msg_hdr.msg_iov = &rx_iovs[j];
      rx_msgs[j].msg_hdr.msg_iovlen = 1;
      tx_headers[j][0] = kFwdData;
    }
    int got = 0;
    for (int attempts = 0; got < kBurst && attempts < kBurst; ++attempts) {
      const int want = kRecvMmsg < (kBurst - got) ? kRecvMmsg : (kBurst - got);
      for (int j = 0; j < want; ++j) {
        rx_msgs[j].msg_hdr.msg_namelen = sizeof(froms[j]);
        rx_msgs[j].msg_hdr.msg_flags = 0;
        rx_msgs[j].msg_len = 0;
      }
      const int n = ::recvmmsg(ls.fd, rx_msgs, static_cast<unsigned>(want), MSG_DONTWAIT, 0);
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && got == 0 && (errno == ENOSYS || errno == EINVAL)) {
        rx_mmsg_off = true;
        break;
      }
      if (n <= 0) break;
      const std::uint64_t now = mpq::NowUs();
      const bool ready_now = relay->ready.load(std::memory_order_acquire);
      int tx_n = 0;
      for (int j = 0; j < n; ++j) {
        ++got;
        ++client_rx;
        const std::size_t raw_n = rx_msgs[j].msg_len;
        if (raw_n == 0 || !ready_now) {
          ++drops;
          continue;
        }
        std::uint8_t* buf = rx_batch_buf[j];
        const std::uint8_t* pkt = buf;
        std::size_t pn = raw_n;
        if (has_obfs) {
          pn = mpq::ObfsUnwrap(relay->cfg.obfs, buf, pn);
          pkt = buf + mpq::kObfsSalt;
          if (pn == 0 || !LooksQuicV1(pkt, pn)) {
            ++drops;
            continue;
          }
        }
        const sockaddr_in& from = froms[j];
        Slot* matched = FindSlotByPeer(tag_port, from);
        if (matched != 0) {
          matched->fd = ls.fd;
        }
        if (matched == 0 && IsShortHeader(pkt, pn) && !slots.empty() && allow_rebind_check) {
          bool have_listen = false;
          for (std::size_t i = 0; i < slots.size(); ++i) {
            if (slots[i].listen_port == tag_port) {
              have_listen = true;
              break;
            }
          }
          if (have_listen && AllowUnbound(ls, now)) {
            std::string frame;
            if (PutFwdUnbound(tag_port, from.sin_addr.s_addr, ntohs(from.sin_port), pkt, pn,
                              &frame) &&
                ::send(relay->hub_fd, frame.data(), frame.size(), MSG_DONTWAIT) ==
                    static_cast<ssize_t>(frame.size())) {
              NotePending(from, tag_port, ls.fd, now);
              ++hub_tx;
              last_sent_now = now;
            } else {
              ++drops;
            }
            continue;
          }
        }
        Slot* slot = matched != 0 ? matched : Alloc(from, ls, now);
        if (slot == 0) {
          ++drops;
          continue;
        }
        slot->last_us = now;
        tx_headers[tx_n][1] = static_cast<std::uint8_t>(slot->tag >> 24);
        tx_headers[tx_n][2] = static_cast<std::uint8_t>(slot->tag >> 16);
        tx_headers[tx_n][3] = static_cast<std::uint8_t>(slot->tag >> 8);
        tx_headers[tx_n][4] = static_cast<std::uint8_t>(slot->tag);
        tx_iovs[tx_n][0].iov_base = tx_headers[tx_n];
        tx_iovs[tx_n][0].iov_len = 5;
        tx_iovs[tx_n][1].iov_base = const_cast<std::uint8_t*>(pkt);
        tx_iovs[tx_n][1].iov_len = pn;
        std::memset(&tx_msgs[tx_n], 0, sizeof(tx_msgs[tx_n]));
        tx_msgs[tx_n].msg_hdr.msg_iov = tx_iovs[tx_n];
        tx_msgs[tx_n].msg_hdr.msg_iovlen = 2;
        ++tx_n;
      }
      if (tx_n > 0) {
        int sent = 0;
        if (!tx_mmsg_off && tx_n > 1) {
          int r = -1;
          for (int attempt = 0; attempt < 4 && r < 0; ++attempt) {
#if defined(SYS_sendmmsg) && !defined(__GLIBC__)
            r = static_cast<int>(::syscall(SYS_sendmmsg, relay->hub_fd, tx_msgs,
                                           static_cast<unsigned>(tx_n), MSG_DONTWAIT));
#else
            r = ::sendmmsg(relay->hub_fd, tx_msgs, static_cast<unsigned>(tx_n), MSG_DONTWAIT);
#endif
            if (r >= 0 || errno != EINTR) break;
          }
          if (r > 0) {
            hub_tx += static_cast<std::uint64_t>(r);
            sent = r;
            last_sent_now = now;
          } else if (r < 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
            tx_mmsg_off = true;
          }
        }
        for (int j = sent; j < tx_n; ++j) {
          const ssize_t exp = static_cast<ssize_t>(5u + tx_iovs[j][1].iov_len);
          if (::sendmsg(relay->hub_fd, &tx_msgs[j].msg_hdr, MSG_DONTWAIT) == exp) {
            ++hub_tx;
            last_sent_now = now;
          } else {
            ++drops;
          }
        }
      }
      if (n < want) break;
    }
    if (!rx_mmsg_off) {
      if (last_sent_now != 0) {
        relay->Sent(last_sent_now);
      }
      Schedule();
      return;
    }
  }
#endif
  std::uint8_t buf[2048];
  std::uint8_t header[5] = {kFwdData, 0, 0, 0, 0};
  iovec iov[2];
  iov[0].iov_base = header;
  iov[0].iov_len = sizeof(header);
  msghdr mh;
  std::memset(&mh, 0, sizeof(mh));
  mh.msg_iov = iov;
  mh.msg_iovlen = 2;
  for (int k = 0; k < kBurst; ++k) {
    sockaddr_in from;
    std::memset(&from, 0, sizeof(from));
    socklen_t fl = sizeof(from);
    const ssize_t n =
        ::recvfrom(ls.fd, buf, sizeof(buf), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    ++client_rx;
    if (n == 0 || !relay->ready.load(std::memory_order_acquire)) {
      ++drops;
      continue;
    }
    const std::uint8_t* pkt = buf;
    std::size_t pn = static_cast<std::size_t>(n);
    if (has_obfs) {
      pn = mpq::ObfsUnwrap(relay->cfg.obfs, buf, pn);
      pkt = buf + mpq::kObfsSalt;
      if (pn == 0 || !LooksQuicV1(pkt, pn)) {
        ++drops;
        continue;
      }
    }
    const std::uint64_t now = mpq::NowUs();
    Slot* matched = FindSlotByPeer(tag_port, from);
    if (matched != 0) {
      matched->fd = ls.fd;
    }
    if (matched == 0 && IsShortHeader(pkt, pn) && !slots.empty() && allow_rebind_check) {
      bool have_listen = false;
      for (std::size_t i = 0; i < slots.size(); ++i) {
        if (slots[i].listen_port == tag_port) {
          have_listen = true;
          break;
        }
      }
      if (have_listen && AllowUnbound(ls, now)) {
        std::string frame;
        if (PutFwdUnbound(tag_port, from.sin_addr.s_addr, ntohs(from.sin_port), pkt, pn,
                          &frame) &&
            ::send(relay->hub_fd, frame.data(), frame.size(), MSG_DONTWAIT) ==
                static_cast<ssize_t>(frame.size())) {
          NotePending(from, tag_port, ls.fd, now);
          ++hub_tx;
          last_sent_now = now;
        } else {
          ++drops;
        }
        continue;
      }
    }
    Slot* slot = matched != 0 ? matched : Alloc(from, ls, now);
    if (slot == 0) {
      ++drops;
      continue;
    }
    slot->last_us = now;
    header[1] = static_cast<std::uint8_t>(slot->tag >> 24);
    header[2] = static_cast<std::uint8_t>(slot->tag >> 16);
    header[3] = static_cast<std::uint8_t>(slot->tag >> 8);
    header[4] = static_cast<std::uint8_t>(slot->tag);
    iov[1].iov_base = const_cast<std::uint8_t*>(pkt);
    iov[1].iov_len = pn;
    if (::sendmsg(relay->hub_fd, &mh, MSG_DONTWAIT) ==
        static_cast<ssize_t>(sizeof(header) + pn)) {
      ++hub_tx;
      last_sent_now = now;
    } else {
      ++drops;
    }
  }
  if (last_sent_now != 0) {
    relay->Sent(last_sent_now);
  }
  Schedule();
}

void Relay::Impl::Worker::NotePending(const sockaddr_in& peer, std::uint16_t listen, int fd,
                                      std::uint64_t now) {
  for (std::size_t i = 0; i < pending.size(); ++i) {
    if (pending[i].listen == listen && SameAddr(pending[i].peer, peer)) {
      pending[i].fd = fd;
      pending[i].us = now;
      return;
    }
  }
  if (pending.size() >= 64) {
    pending.erase(pending.begin());
  }
  PendingPeer p;
  p.peer = peer;
  p.listen = listen;
  p.fd = fd;
  p.us = now;
  pending.push_back(p);
}

int Relay::Impl::Worker::TakePendingFd(const sockaddr_in& peer, std::uint16_t listen,
                                       std::uint64_t now) {
  for (std::size_t i = 0; i < pending.size();) {
    if (now > pending[i].us + 5000000ull) {
      pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    if (pending[i].listen == listen && SameAddr(pending[i].peer, peer)) {
      const int fd = pending[i].fd;
      pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(i));
      return fd;
    }
    ++i;
  }
  return -1;
}

void Relay::Impl::Worker::ApplyRebind(std::uint32_t tag, std::uint32_t peer_ip_be,
                                      std::uint16_t peer_port, std::uint64_t now) {
  Slot* slot = FindSlotByTag(tag);
  if (slot == 0 || now < slot->born_us) {
    ++drops;
    return;
  }
  sockaddr_in peer;
  std::memset(&peer, 0, sizeof(peer));
  peer.sin_family = AF_INET;
  peer.sin_addr.s_addr = peer_ip_be;
  peer.sin_port = htons(peer_port);
  const int fd = TakePendingFd(peer, slot->listen_port, now);
  slot->peer = peer;
  if (fd >= 0) {
    slot->fd = fd;
  }
  slot->last_us = std::max(slot->last_us, now);
  RebuildSlotIndex();
}

void Relay::Impl::Worker::SendClientSpan(int fd, const int* indices, int count) {
  if (fd < 0 || count <= 0) return;
#if defined(__linux__)
  int sent = 0;
  if (!tx_mmsg_off && count > 1) {
    mmsghdr msgs[kBurst];
    iovec iovs[kBurst];
    std::memset(msgs, 0, static_cast<std::size_t>(count) * sizeof(mmsghdr));
    for (int i = 0; i < count; ++i) {
      const int idx = indices[i];
      iovs[i].iov_base = tx_batch_buf[idx];
      iovs[i].iov_len = tx_batch_len[idx];
      msgs[i].msg_hdr.msg_name = &tx_batch_peer[idx];
      msgs[i].msg_hdr.msg_namelen = sizeof(tx_batch_peer[idx]);
      msgs[i].msg_hdr.msg_iov = &iovs[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
    }
    int r = -1;
    for (int attempt = 0; attempt < 4 && r < 0; ++attempt) {
#if defined(SYS_sendmmsg) && !defined(__GLIBC__)
      r = static_cast<int>(
          ::syscall(SYS_sendmmsg, fd, msgs, static_cast<unsigned>(count), MSG_DONTWAIT));
#else
      r = ::sendmmsg(fd, msgs, static_cast<unsigned>(count), MSG_DONTWAIT);
#endif
      if (r >= 0 || errno != EINTR) break;
    }
    if (r == count) {
      client_tx += static_cast<std::uint64_t>(count);
      return;
    }
    if (r > 0) {
      client_tx += static_cast<std::uint64_t>(r);
      sent = r;
    } else if (r < 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
      tx_mmsg_off = true;
    }
  }
#else
  const int sent = 0;
#endif
  for (int i = sent; i < count; ++i) {
    const int idx = indices[i];
    if (::sendto(fd, tx_batch_buf[idx], tx_batch_len[idx], MSG_DONTWAIT,
                 reinterpret_cast<sockaddr*>(&tx_batch_peer[idx]),
                 sizeof(tx_batch_peer[idx])) == static_cast<ssize_t>(tx_batch_len[idx])) {
      ++client_tx;
    } else {
      ++drops;
    }
  }
}

void Relay::Impl::Worker::FlushClientBatch() {
  if (tx_batch_n <= 0) {
    tx_batch_n = 0;
    tx_batch_fd = -1;
    return;
  }
  const int count = tx_batch_n;
  const int uniform_fd = tx_batch_fd;
  tx_batch_n = 0;
  tx_batch_fd = -1;
  int indices[kBurst];
  if (uniform_fd >= 0) {
    for (int i = 0; i < count; ++i) indices[i] = i;
    SendClientSpan(uniform_fd, indices, count);
    return;
  }
  bool done[kBurst];
  std::memset(done, 0, static_cast<std::size_t>(count));
  for (int i = 0; i < count; ++i) {
    if (done[i]) continue;
    const int fd = tx_batch_fds[i];
    int span = 0;
    for (int j = i; j < count; ++j) {
      if (!done[j] && tx_batch_fds[j] == fd) {
        done[j] = true;
        indices[span++] = j;
      }
    }
    SendClientSpan(fd, indices, span);
  }
}

void Relay::Impl::Worker::Deliver(std::uint32_t tag, const std::uint8_t* p,
                                  std::size_t size, std::uint64_t received_us) {
  Slot* slot = FindSlotByTag(tag);
  // 16 位槽号过期复用后，旧排队应答不能命中新一代会话。
  // 接收时间必须晚于当前槽的建立时间。
  if (slot == 0 || received_us < slot->born_us) {
    ++drops;
    return;
  }
  slot->confirmed = true;
  slot->last_us = std::max(slot->last_us, received_us);
  if (tx_batch_n >= kBurst) {
    FlushClientBatch();
  }
  const int idx = tx_batch_n;
  std::size_t size_on_wire = size;
  if (!relay->cfg.obfs.empty()) {
    size_on_wire = mpq::ObfsWrap(relay->cfg.obfs, p, size, tx_batch_buf[idx],
                                 sizeof(tx_batch_buf[idx]));
  } else if (size <= sizeof(tx_batch_buf[idx])) {
    std::memcpy(tx_batch_buf[idx], p, size);
  } else {
    size_on_wire = 0;
  }
  if (size_on_wire == 0) {
    ++drops;
    return;
  }
  if (idx == 0) {
    tx_batch_fd = slot->fd;
  } else if (tx_batch_fd != slot->fd) {
    tx_batch_fd = -2;
  }
  tx_batch_fds[idx] = slot->fd;
  tx_batch_len[idx] = size_on_wire;
  tx_batch_peer[idx] = slot->peer;
  ++tx_batch_n;
}

void Relay::Impl::Worker::ProcessHubPacket(const std::uint8_t* buf, std::size_t pkt_len,
                                           std::uint64_t now, std::uint64_t* woke_mask) {
  if (IsFwdOk(buf, pkt_len)) {
    relay->last_hub_us = now;
    relay->ready.store(true, std::memory_order_release);
    return;
  }
  std::uint8_t type = 0;
  std::uint32_t tag = 0;
  const std::uint8_t* payload = 0;
  std::size_t pn = 0;
  std::uint32_t peer_ip = 0;
  std::uint16_t peer_port = 0;
  const int rb = TakeFwdRebind(buf, pkt_len, &tag, &peer_ip, &peer_port);
  if (rb == 1) {
    relay->last_hub_us = now;
    Worker* owner = relay->owners[tag >> 16];
    if (owner == this) {
      ApplyRebind(tag, peer_ip, peer_port, now);
    } else if (owner != 0 && owner->inbox) {
      if (!owner->inbox->PushRebind(tag, peer_ip, peer_port, now)) {
        ++drops;
      } else if (owner->index >= 0 && owner->index < 64) {
        *woke_mask |= (1ull << owner->index);
      }
    } else {
      ++drops;
    }
    return;
  }
  const int r = TakeFwdFrame(buf, pkt_len, &type, &tag, &payload, &pn);
  if (r == 1 && type == kFwdKeep) {
    relay->last_hub_us = now;
    return;
  }
  if (r != 1 || !relay->ready.load(std::memory_order_acquire) ||
      type != kFwdData || payload == 0 || pn == 0) {
    ++drops;
    return;
  }
  relay->last_hub_us = now;
  Worker* owner = relay->owners[tag >> 16];
  if (owner == this) {
    Deliver(tag, payload, pn, now);
  } else if (owner == 0 || !owner->inbox || !owner->inbox->Push(tag, payload, pn, now)) {
    ++drops;
  } else if (owner->index >= 0 && owner->index < 64) {
    *woke_mask |= (1ull << owner->index);
  }
}

int Relay::Impl::Worker::ProcessHubMessage(const std::uint8_t* buf, std::size_t len,
                                           msghdr* msg, std::uint64_t now,
                                           std::uint64_t* woke_mask) {
  if ((msg->msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 || len == 0) {
    ++hub_rx;
    ++drops;
    return 1;
  }
  int segment = 0;
  bool has_gro = false;
  for (cmsghdr* cmsg = CMSG_FIRSTHDR(msg); cmsg != 0; cmsg = CMSG_NXTHDR(msg, cmsg)) {
    if (cmsg->cmsg_level == IPPROTO_UDP && cmsg->cmsg_type == kUdpGro) {
      if (has_gro || cmsg->cmsg_len != CMSG_LEN(sizeof(segment))) {
        ++hub_rx;
        ++drops;
        return 1;
      }
      std::memcpy(&segment, CMSG_DATA(cmsg), sizeof(segment));
      has_gro = true;
    }
  }
  if ((!has_gro && len > 2048) ||
      (has_gro && (segment <= 0 || segment > 2048 ||
                   static_cast<std::size_t>(segment) > len))) {
    ++hub_rx;
    ++drops;
    return 1;
  }
  const std::size_t size = has_gro ? static_cast<std::size_t>(segment) : len;
  const int count = static_cast<int>((len + size - 1) / size);
  if (has_gro && count > 1) {
    ++gro_aggregates;
    gro_segments += count;
  }
  hub_rx += count;
  for (std::size_t offset = 0; offset < len; offset += size) {
    ProcessHubPacket(buf + offset, std::min(size, len - offset), now, woke_mask);
  }
  return count;
}

void Relay::Impl::Worker::WakeMask(std::uint64_t woke_mask) {
  if (woke_mask == 0) {
    return;
  }
  for (std::size_t i = 0; i < relay->workers.size() && i < 64; ++i) {
    if ((woke_mask & (1ull << i)) != 0 && relay->workers[i] && relay->workers[i]->inbox) {
      relay->workers[i]->inbox->Wake();
    }
  }
}

void Relay::Impl::Worker::RecvHub() {
  std::uint64_t woke_mask = 0;
#if defined(__linux__)
  if (!rx_mmsg_off) {
    union Control {
      cmsghdr align;
      char bytes[CMSG_SPACE(sizeof(int))];
    } controls[kRecvMmsg];
    mmsghdr msgs[kRecvMmsg];
    iovec iovs[kRecvMmsg];
    int got = 0;
    for (int attempts = 0; got < kBurst && attempts < kBurst; ++attempts) {
      std::memset(msgs, 0, sizeof(msgs));
      const int want = kRecvMmsg < (kBurst - got) ? kRecvMmsg : (kBurst - got);
      for (int j = 0; j < want; ++j) {
        iovs[j].iov_base = relay->gro_buffers ? relay->gro_buffers.get() + j * kGroBufferSize : rx_batch_buf[j];
        iovs[j].iov_len = relay->gro_buffers ? kGroBufferSize : sizeof(rx_batch_buf[j]);
        msgs[j].msg_hdr.msg_iov = &iovs[j];
        msgs[j].msg_hdr.msg_iovlen = 1;
        msgs[j].msg_hdr.msg_control = controls[j].bytes;
        msgs[j].msg_hdr.msg_controllen = sizeof(controls[j].bytes);
      }
      const int n = ::recvmmsg(relay->hub_fd, msgs, static_cast<unsigned>(want), MSG_DONTWAIT, 0);
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && got == 0 && (errno == ENOSYS || errno == EINVAL)) {
        rx_mmsg_off = true;
        break;
      }
      if (n <= 0) break;
      const std::uint64_t now = mpq::NowUs();
      for (int j = 0; j < n; ++j) {
        got += ProcessHubMessage(static_cast<const std::uint8_t*>(iovs[j].iov_base),
                                 msgs[j].msg_len, &msgs[j].msg_hdr, now, &woke_mask);
      }
      if (n < want) break;
    }
    if (!rx_mmsg_off) {
      FlushClientBatch();
      WakeMask(woke_mask);
      Schedule();
      return;
    }
  }
#endif
  std::uint8_t buf[2048];
  union Control {
    cmsghdr align;
    char bytes[CMSG_SPACE(sizeof(int))];
  } control;
  int got = 0;
  for (int attempts = 0; got < kBurst && attempts < kBurst; ++attempts) {
    iovec iov = {};
    iov.iov_base = relay->gro_buffers ? relay->gro_buffers.get() : buf;
    iov.iov_len = relay->gro_buffers ? kGroBufferSize : sizeof(buf);
    msghdr msg = {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.bytes;
    msg.msg_controllen = sizeof(control.bytes);
    const ssize_t n = ::recvmsg(relay->hub_fd, &msg, MSG_DONTWAIT);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    got += ProcessHubMessage(static_cast<const std::uint8_t*>(iov.iov_base),
                             static_cast<std::size_t>(n), &msg, mpq::NowUs(), &woke_mask);
  }
  FlushClientBatch();
  WakeMask(woke_mask);
  Schedule();
}

void Relay::Impl::Worker::DrainInbox() {
  std::uint64_t notifications;
  ssize_t n;
  do {
    n = ::read(inbox->fd, &notifications, sizeof(notifications));
  } while (n < 0 && errno == EINTR);
  unsigned t = inbox->tail.load(std::memory_order_relaxed);
  const unsigned h = inbox->head.load(std::memory_order_acquire);
  unsigned drained = 0;
  for (int k = 0; k < 128; ++k) {
    if (t == h) {
      break;
    }
    const Packet& packet = inbox->packets[t % Inbox::kCapacity];
    ++hub_rx;
    if (packet.is_rebind) {
      ApplyRebind(packet.tag, packet.peer_ip, packet.peer_port, packet.received_us);
    } else {
      Deliver(packet.tag, packet.bytes, packet.size, packet.received_us);
    }
    ++t;
    ++drained;
  }
  if (drained > 0) {
    inbox->tail.store(t, std::memory_order_release);
  }
  FlushClientBatch();
  if (t != inbox->head.load(std::memory_order_acquire)) {
    inbox->Wake();
  }
  Schedule();
}

std::uint64_t Relay::Impl::Worker::Deadline() const {
  std::uint64_t deadline = next_reap_us;
  if (index == 0) {
    const bool registered = relay->ready.load(std::memory_order_acquire);
    const std::uint64_t control = registered
        ? relay->last_hello_us + KeepUs()
        : relay->last_hello_us + kHelloUs;
    if (deadline == 0 || control < deadline) {
      deadline = control;
    }
    if (registered && relay->last_hub_us != 0) {
      const std::uint64_t expiry = relay->last_hub_us + kIdleUs + 1;
      deadline = std::min(deadline, expiry);
    }
  }
  return deadline;
}

void Relay::Impl::Worker::Schedule() {
  const std::uint64_t deadline = Deadline();
  if (deadline != 0) {
    if (timer_due_us == 0 || deadline < timer_due_us) {
      const std::uint64_t now = mpq::NowUs();
      timer_due_us = deadline;
      loop.Timer(deadline > now ? deadline - now : 0, OnTimer, this);
    }
  }
}

void Relay::Impl::Worker::Housekeep() {
  timer_due_us = 0;
  const std::uint64_t now = mpq::NowUs();
  if (next_reap_us != 0 && now >= next_reap_us) {
    next_reap_us = 0;
    bool removed = false;
    for (std::size_t i = 0; i < slots.size();) {
      const std::uint64_t idle_us = slots[i].confirmed ? kIdleUs : kUnconfirmedIdleUs;
      if (now > slots[i].last_us + idle_us) {
        slots[i] = slots.back();
        slots.pop_back();
        relay->slot_count.fetch_sub(1, std::memory_order_relaxed);
        removed = true;
      } else {
        const std::uint64_t expiry = slots[i].last_us + idle_us + 1;
        if (next_reap_us == 0 || expiry < next_reap_us) {
          next_reap_us = expiry;
        }
        ++i;
      }
    }
    if (removed) {
      RebuildSlotIndex();
    }
  }
  if (index == 0) {
    if (relay->ready.load(std::memory_order_acquire) && relay->last_hub_us != 0 &&
        now > relay->last_hub_us + kIdleUs) {
      relay->ready.store(false, std::memory_order_release);
      relay->last_hello_us = 0;
    }
    if (!relay->ready.load(std::memory_order_acquire)) {
      if (relay->last_hello_us == 0 || now >= relay->last_hello_us + kHelloUs) {
        relay->SendHello(now);
      }
    } else if (now >= relay->last_hello_us + KeepUs()) {
      // hub 重启会丢登记；持续数据及裸 QUIC reset 都不能推迟认证刷新。
      relay->SendHello(now);
    }
  }
  Schedule();
}

void Relay::Impl::Worker::OnClient(void* context, short) {
  LSock* ls = static_cast<LSock*>(context);
  static_cast<Worker*>(ls->owner)->RecvClient(*ls);
}

void Relay::Impl::Worker::OnHub(void* context, short) {
  static_cast<Worker*>(context)->RecvHub();
}

void Relay::Impl::Worker::OnInbox(void* context, short) {
  static_cast<Worker*>(context)->DrainInbox();
}

void Relay::Impl::Worker::OnTimer(void* context, short) {
  static_cast<Worker*>(context)->Housekeep();
}

void Relay::Impl::Worker::Run(bool signals) {
  PCLI_LOG_INFO << "hy2m relay worker=" << index << " start tid=" << ::syscall(SYS_gettid)
                << " listeners=" << listeners.size()
                << " client_rx=" << client_rx << " hub_tx=" << hub_tx
                << " hub_rx=" << hub_rx << " client_tx=" << client_tx << " drops=" << drops;
  loop.Run(signals);
  PCLI_LOG_INFO << "hy2m relay worker=" << index << " exit tid=" << ::syscall(SYS_gettid)
                << " client_rx=" << client_rx << " hub_tx=" << hub_tx
                << " hub_rx=" << hub_rx << " client_tx=" << client_tx << " drops=" << drops
                << " gro_aggregates=" << gro_aggregates << " gro_segments=" << gro_segments;
}

void Relay::Impl::Stop() {
  std::lock_guard<std::mutex> lock(lifecycle);
  stop_requested.store(true, std::memory_order_release);
  if (!workers.empty()) {
    workers[0]->loop.Stop();
  }
}

Relay::Relay() : impl_(new Relay::Impl()) {}

Relay::~Relay() {
  Relay::Impl* s = impl_;
  s->Stop();
  // Run 返回前已等待所有次级 owner 退出。
  s->workers.clear();
  if (s->hub_fd >= 0) {
    ::close(s->hub_fd);
  }
  for (std::size_t i = 0; i < s->socks.size(); ++i) {
    ::close(s->socks[i].fd);
  }
  delete s;
}

bool Relay::Start(const RelayCfg& cfg) {
  Relay::Impl* s = impl_;
  if (cfg.token.empty() || cfg.hub_be == 0 || cfg.hub_port == 0 ||
      s->hub_fd >= 0 || !s->socks.empty() || s->stop_requested.load()) {
    return false;
  }
  s->cfg = cfg;
  if (!s->Listen()) {
    return false;
  }
  if (!s->OpenHub()) {
    return false;
  }
  if (!PutFwdHello(s->cfg.token, s->cfg.ports, s->cfg.pub_map, &s->hello)) {
    return false;
  }
  s->SendHello(mpq::NowUs());
  return true;
}

bool Relay::Run(int workers) {
  Relay::Impl* s = impl_;
  {
    std::lock_guard<std::mutex> lock(s->lifecycle);
    if (workers < 1 || workers > 16 || s->hub_fd < 0 || s->runtime_used ||
        s->stop_requested.load(std::memory_order_acquire) || !s->Prepare(workers)) {
      return false;
    }
    s->runtime_used = true;
    s->running.store(true, std::memory_order_release);
  }
  std::vector<std::thread> threads;
  std::atomic<bool> worker_failed(false);
  bool success = true;
  try {
    threads.reserve(static_cast<std::size_t>(workers - 1));
    for (int i = 1; i < workers; ++i) {
      Impl::Worker* worker = s->workers[static_cast<std::size_t>(i)].get();
      threads.emplace_back([worker, s, &worker_failed]() {
#if defined(__linux__) && !defined(__ANDROID__)
          const unsigned int n_cores = std::thread::hardware_concurrency();
          if (n_cores > 1) {
            cpu_set_t cpuset;
            CPU_ZERO(&cpuset);
            CPU_SET(static_cast<size_t>(worker->index % n_cores), &cpuset);
            pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
          }
#endif
        try {
          worker->Run(false);
        } catch (...) {
          worker_failed.store(true, std::memory_order_release);
          s->Stop();
        }
      });
    }
#if defined(__linux__) && !defined(__ANDROID__)
    const unsigned int n_cores = std::thread::hardware_concurrency();
    if (n_cores > 1) {
      cpu_set_t cpuset;
      CPU_ZERO(&cpuset);
      CPU_SET(0, &cpuset);
      pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
    }
#endif
    s->workers[0]->Run(true);
  } catch (...) {
    success = false;
  }
  s->Stop();
  // 跨线程 Stop 只停止主循环；Run owner 再停止并等待次级循环，
  // 然后才允许回收 watcher、队列和借用的 fd。
  for (std::size_t i = 1; i < s->workers.size(); ++i) {
    s->workers[i]->loop.Stop();
  }
  for (std::size_t i = 0; i < threads.size(); ++i) {
    threads[i].join();
  }
  s->running.store(false, std::memory_order_release);
  return success && !worker_failed.load(std::memory_order_acquire);
}

void Relay::Stop() { impl_->Stop(); }

void Relay::AppendPoll(std::vector<net::PollFd>* pfds) const {
  const Relay::Impl* s = impl_;
  if (pfds == 0) {
    return;
  }
  for (std::size_t i = 0; i < s->socks.size(); ++i) {
    net::PollFd p;
    std::memset(&p, 0, sizeof(p));
    p.fd = s->socks[i].fd;
    p.events = POLLIN;
    pfds->push_back(p);
  }
  if (s->hub_fd >= 0) {
    net::PollFd p;
    std::memset(&p, 0, sizeof(p));
    p.fd = s->hub_fd;
    p.events = POLLIN;
    pfds->push_back(p);
  }
}

void Relay::Drive(const std::vector<net::PollFd>*) {
  Relay::Impl* s = impl_;
  if (s->hub_fd < 0 || s->running.load(std::memory_order_acquire) ||
      s->stop_requested.load(std::memory_order_acquire)) {
    return;
  }
  {
    std::lock_guard<std::mutex> lock(s->lifecycle);
    if (!s->Prepare(1)) {
      return;
    }
  }
  // 自检的外部 pump 推进同一套 fd 就绪回调，不保留旧协议运行路径。
  // 自检可能在两次 Drive 之间调整 KeepUs，因此重新核对期限。
  s->workers[0]->Schedule();
  s->workers[0]->loop.Poll();
}

int Relay::WaitMs() const {
  const Relay::Impl* s = impl_;
  std::uint64_t deadline;
  if (s->workers.empty()) {
    deadline = s->last_hello_us + kHelloUs;
  } else {
    deadline = s->workers[0]->Deadline();
  }
  const std::uint64_t now = mpq::NowUs();
  if (deadline <= now) {
    return 0;
  }
  const std::uint64_t ms = (deadline - now + 999) / 1000;
  return ms > static_cast<std::uint64_t>(INT_MAX) ? INT_MAX : static_cast<int>(ms);
}

std::uint16_t Relay::ListenPort() const { return impl_->listen_port; }

std::vector<std::uint16_t> Relay::ListenPorts() const { return impl_->cfg.ports; }

bool Relay::Ready() const { return impl_->ready.load(std::memory_order_acquire); }

}  // namespace hy2m
}  // namespace pcli

#endif
