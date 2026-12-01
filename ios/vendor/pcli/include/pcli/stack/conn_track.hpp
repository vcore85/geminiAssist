#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace pcli {
namespace route {
class Table;
struct Decision;
}  // namespace route

namespace stack {

/// 入站名，同 Xray 统计名里的 tag。
enum TrackInbound { kInTun = 0, kInMixed = 1, kInCount = 2 };

/// 开一条登记时的元数据。地址网络序，端口主机序。
struct ConnMeta {
  bool udp;
  TrackInbound inbound;
  /// 监听地址（网络序）和端口（主机序）；端口 0 表示无监听端点。
  std::uint32_t listen_be;
  std::uint16_t listen_port;
  std::uint32_t src_be;
  std::uint16_t src_port;
  std::uint32_t dst_be;
  std::uint16_t dst_port;
  /// 域名（嗅探 / DNS 学到 / mixed 请求里的），可空。
  std::string host;
  const route::Decision* decision;
  ConnMeta()
      : udp(false), inbound(kInTun), listen_be(0), listen_port(0), src_be(0), src_port(0),
        dst_be(0), dst_port(0), decision(0) {}
};

/// 一对累计计数（字节）。
struct TrafficCounter {
  std::atomic<std::uint64_t> up;
  std::atomic<std::uint64_t> down;
  TrafficCounter() : up(0), down(0) {}
};

/// 一条活连接。数据线程只碰 up/down/kill；其余字段开了就不变。
struct ConnEntry {
  std::uint64_t id;
  std::int64_t start_ms;  ///< Unix epoch 毫秒；Windows 也保持 64 位。
  ConnMeta meta;
  std::string outbound;
  std::string via;
  int rule;
  std::atomic<std::uint64_t> up;
  std::atomic<std::uint64_t> down;
  std::atomic<bool> kill;
  TrafficCounter* ob;
  TrafficCounter* in;
  /// ConnTrack 内部下标。
  std::size_t slot;
  ConnEntry() : id(0), start_ms(0), rule(-1), up(0), down(0), kill(false), ob(0), in(0),
                slot(0) {}
};

/// 给 API 用的一份快照。
struct ConnSnap {
  std::uint64_t id;
  std::int64_t start_ms;  ///< 与 ConnEntry 一致，不经过 long/time_t 窄化。
  bool udp;
  TrackInbound inbound;
  std::uint32_t listen_be;
  std::uint16_t listen_port;
  std::uint32_t src_be;
  std::uint16_t src_port;
  std::uint32_t dst_be;
  std::uint16_t dst_port;
  std::string host;
  std::string outbound;
  std::string via;
  int rule;
  std::uint64_t up;
  std::uint64_t down;
};

/// 一个具名计数器（v2ray 统计按名字读、按需清零）。指针在进程内一直有效。
struct NamedCounter {
  bool inbound;
  std::string tag;
  TrafficCounter* counter;
};

/// 按出站名累计的一行（v2ray 统计、/proxies 用）。
struct OutboundTotal {
  std::string name;
  std::uint64_t up;
  std::uint64_t down;
};

#if defined(PCLI_HAS_API_STATS)

/// 连接登记 + 流量计数。没 Enable 时 Open 返回 0，热路径只多一次判空。
/// 登记表用互斥锁（开 / 关 / 列举时）；字节计数是 relaxed 原子。
class ConnTrack {
 public:
  static ConnTrack& Instance();

  /// 按 table 的出站建计数器。API 启动时调用一次。
  void Enable(const route::Table* table);
  bool Enabled() const { return enabled_.load(std::memory_order_relaxed); }

  ConnEntry* Open(const ConnMeta& meta);
  void Close(ConnEntry* e);

  void Snapshot(std::vector<ConnSnap>* out) const;
  /// 置 kill 标记，返回是否找到。id==0 表示全部。
  bool Kill(std::uint64_t id);
  /// 每次 Kill 递增；各栈记住上次看到的值，变了才扫。
  std::uint32_t KillGen() const { return kill_gen_.load(std::memory_order_relaxed); }

  std::uint64_t TotalUp() const { return total_.up.load(std::memory_order_relaxed); }
  std::uint64_t TotalDown() const { return total_.down.load(std::memory_order_relaxed); }
  /// 按出站名（配置顺序）。reset 为真时读后清零。
  void Outbounds(std::vector<OutboundTotal>* out, bool reset);
  /// 入站 tun / mixed。
  void Inbounds(std::vector<OutboundTotal>* out, bool reset);
  /// 全部入站与出站计数器。没 Enable 时为空。
  void Counters(std::vector<NamedCounter>* out);

  /// UDP 没有连接：按 (LAN 源, 对端) 登记会话。上行在 TUN 入口，下行在 WriteUdp4。
  void UdpUp(const ConnMeta& meta, std::size_t n);
  void UdpDown(std::uint32_t lan_be, std::uint16_t lan_port, std::uint32_t peer_be,
               std::uint16_t peer_port, std::size_t n);
  /// 栈线程定时调：关掉空闲超过 idle_ms 或被 API 关掉的 UDP 会话。
  void UdpReap(std::int64_t idle_ms);

  TrafficCounter total_;

 private:
  ConnTrack();
  ConnTrack(const ConnTrack&);
  ConnTrack& operator=(const ConnTrack&);
  TrafficCounter* FindOutbound(const std::string& name);

  std::atomic<bool> enabled_;
  std::atomic<std::uint32_t> kill_gen_;
  std::uint64_t next_id_;
  mutable std::mutex mu_;
  std::vector<ConnEntry*> live_;
  std::vector<std::string> ob_names_;
  /// 定长（Enable 后不再增减），指针稳定。最后一个给配置里没有的名字（合成 direct）。
  TrafficCounter* ob_;
  TrafficCounter in_[kInCount];
  struct UdpSess {
    ConnEntry* e;
    std::uint64_t lan;
    std::uint64_t peer;
    std::int64_t last_ms;
  };
  UdpSess* FindUdp(std::uint64_t lan, std::uint64_t peer);
  std::mutex udp_mu_;
  std::vector<UdpSess> udp_;
  std::int64_t udp_reap_ms_;
  std::uint32_t udp_kill_seen_;
};

inline ConnEntry* TrackOpen(const ConnMeta& meta) {
  ConnTrack& t = ConnTrack::Instance();
  return t.Enabled() ? t.Open(meta) : 0;
}

inline void TrackClose(ConnEntry* e) {
  if (e != 0) {
    ConnTrack::Instance().Close(e);
  }
}

inline void TrackUp(ConnEntry* e, std::size_t n) {
  if (e == 0) {
    return;
  }
  e->up.fetch_add(n, std::memory_order_relaxed);
  e->ob->up.fetch_add(n, std::memory_order_relaxed);
  e->in->up.fetch_add(n, std::memory_order_relaxed);
  ConnTrack::Instance().total_.up.fetch_add(n, std::memory_order_relaxed);
}

inline void TrackDown(ConnEntry* e, std::size_t n) {
  if (e == 0) {
    return;
  }
  e->down.fetch_add(n, std::memory_order_relaxed);
  e->ob->down.fetch_add(n, std::memory_order_relaxed);
  e->in->down.fetch_add(n, std::memory_order_relaxed);
  ConnTrack::Instance().total_.down.fetch_add(n, std::memory_order_relaxed);
}

inline bool TrackKilled(const ConnEntry* e) {
  return e != 0 && e->kill.load(std::memory_order_relaxed);
}

inline std::uint32_t TrackKillGen() { return ConnTrack::Instance().KillGen(); }

inline void TrackUdpUp(const ConnMeta& meta, std::size_t n) {
  ConnTrack& t = ConnTrack::Instance();
  if (t.Enabled()) {
    t.UdpUp(meta, n);
  }
}

inline void TrackUdpDown(std::uint32_t lan_be, std::uint16_t lan_port, std::uint32_t peer_be,
                         std::uint16_t peer_port, std::size_t n) {
  ConnTrack& t = ConnTrack::Instance();
  if (t.Enabled()) {
    t.UdpDown(lan_be, lan_port, peer_be, peer_port, n);
  }
}

inline void TrackUdpReap(std::int64_t idle_ms) {
  ConnTrack& t = ConnTrack::Instance();
  if (t.Enabled()) {
    t.UdpReap(idle_ms);
  }
}

#else

inline ConnEntry* TrackOpen(const ConnMeta&) { return 0; }
inline void TrackClose(ConnEntry*) {}
inline void TrackUp(ConnEntry*, std::size_t) {}
inline void TrackDown(ConnEntry*, std::size_t) {}
inline bool TrackKilled(const ConnEntry*) { return false; }
inline std::uint32_t TrackKillGen() { return 0; }
inline void TrackUdpUp(const ConnMeta&, std::size_t) {}
inline void TrackUdpDown(std::uint32_t, std::uint16_t, std::uint32_t, std::uint16_t,
                         std::size_t) {}
inline void TrackUdpReap(std::int64_t) {}

#endif

/// 各栈的 kill 扫描门槛：KillGen 变了才走一遍连接表。
struct KillWatch {
  std::uint32_t seen;
  KillWatch() : seen(0) {}
  bool Changed() {
    const std::uint32_t g = TrackKillGen();
    if (g == seen) {
      return false;
    }
    seen = g;
    return true;
  }
};

}  // namespace stack
}  // namespace pcli
