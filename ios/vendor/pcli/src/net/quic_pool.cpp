#include "pcli/net/quic_pool.hpp"
#include "pcli/log.hpp"

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#include <new>

namespace pcli {
namespace quic {

PeerCfg::PeerCfg()
    : server_be(0),
      port(0),
      insecure(false),
      conns(1),
      hop_s(30),
      hop_relay(false),
      lan_src_be(0),
      lan_sport(0),
      slot(0) {}

namespace {

/// 除端口、出口网卡和 LAN 五元组外的公共字段。
bool SameCommon(const PeerCfg& a, const PeerCfg& b) {
  return a.server_be == b.server_be && a.sni == b.sni && a.ca_file == b.ca_file &&
         a.insecure == b.insecure && a.conns == b.conns && a.hop_ports == b.hop_ports &&
         a.hop_relay == b.hop_relay &&
         a.hop_s == b.hop_s && mpq::SameTunnel(a.mpq, b.mpq) &&
         a.mpq_upstream == b.mpq_upstream && a.SameProto(b);
}

}  // namespace

bool SameOutbound(const PeerCfg& a, const PeerCfg& b) {
  return a.port == b.port && a.egress == b.egress && SameCommon(a, b);
}

bool SameExceptEgress(const PeerCfg& a, const PeerCfg& b) {
  return a.port == b.port && SameCommon(a, b);
}

bool SameNode(const PeerCfg& a, const PeerCfg& b) {
  return a.egress == b.egress && a.ports == b.ports && SameCommon(a, b);
}

int ConnN(const PeerCfg& c) {
  if (c.conns <= 1) {
    return 1;
  }
  return c.conns > kMaxConns ? kMaxConns : c.conns;
}

std::uint16_t PortOf(const PeerCfg& c, int i) {
  if (c.ports.empty()) {
    return c.port;
  }
  return c.ports[static_cast<std::size_t>(i) % c.ports.size()];
}

std::uint32_t FlowHash(std::uint32_t src, std::uint16_t sport, std::uint32_t dst,
                       std::uint16_t dport) {
  std::uint32_t h = static_cast<std::uint32_t>(sport);
  h = h * 0x9e3779b1u + ntohl(dst);
  h = h * 0x9e3779b1u + static_cast<std::uint32_t>(dport);
  h = h * 0x9e3779b1u + ntohl(src);
  h ^= h >> 16;
  return h;
}

void ToSlot(PeerCfg* c, int i) {
  c->port = PortOf(*c, i);
  c->slot = i;
  c->lan_src_be = 0;
  c->lan_sport = 0;
}

void PoolSess::Teardown() {
  quic::Shutdown(&q);
  if (refs == 0) {
    FreeFlows();
  }
}

ngtcp2_tstamp PoolCore::idle_recycle_ns = 60 * NGTCP2_SECONDS;

/// 多连接节点：基础配置 + 每槽一条会话。
struct PoolNode {
  PeerCfg* base;
  PoolSess* slot[kMaxConns];
  int reconnects[kMaxConns];
  ngtcp2_tstamp extra_idle_ns;
  PoolNode() : base(0), extra_idle_ns(0) {
    for (int i = 0; i < kMaxConns; ++i) {
      slot[i] = 0;
      reconnects[i] = 0;
    }
  }
  ~PoolNode() { delete base; }

 private:
  PoolNode(const PoolNode&);
  PoolNode& operator=(const PoolNode&);
};

struct PoolImpl {
  PoolProto* proto;
  std::vector<PoolSess*> live;
  /// 开过的出站配置：DropAll / Migrate 之后 Warm 按它重拨。
  std::vector<PeerCfg*> kept;
  std::vector<PoolNode*> nodes;
#if defined(PCLI_HAS_MPQUIC)
  mpq::TunnelSet tunnels;
#endif
  std::uint64_t drives;
  /// 热重载后当前配置里的 (服务器, 端口)。不在里面的会话流跑完就拆，kept 不再重拨。
  std::vector<std::pair<std::uint32_t, std::uint16_t> > active;
  bool has_active;
  explicit PoolImpl(PoolProto* p) : proto(p), drives(0), has_active(false) {}
};

namespace {

std::uint32_t DestBe(const std::string& host) {
  in_addr addr;
  if (::inet_pton(AF_INET, host.c_str(), &addr) == 1) {
    return addr.s_addr;
  }
  return 0;
}

int LiveOn(const PoolSess* s) { return s == 0 || s->q.dead ? 0 : s->LiveFlows(); }

bool SlotReady(const PoolSess* s) { return s != 0 && s->Usable() && s->q.ready; }

bool SlotUsable(const PoolSess* s) { return s != 0 && s->Usable(); }

/// 释放一条会话：拆连接，没有 Link 引用时删掉。
void Release(PoolSess* s) {
  if (s == 0) {
    return;
  }
  s->Teardown();
  if (s->refs == 0) {
    delete s;
  }
}

void KeepCfg(PoolImpl* impl, const PeerCfg& cfg) {
  if (cfg.server_be == 0 || cfg.port == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl->kept.size(); ++i) {
    if (SameOutbound(*impl->kept[i], cfg)) {
      return;
    }
  }
  PeerCfg* c = cfg.Clone();
  if (c != 0) {
    impl->kept.push_back(c);
  }
}

/// SetEgress 之后同一出站可能出现两份，只留第一份。
void CompactKept(PoolImpl* impl) {
  std::size_t w = 0;
  for (std::size_t i = 0; i < impl->kept.size(); ++i) {
    bool dup = false;
    for (std::size_t j = 0; j < w; ++j) {
      if (SameOutbound(*impl->kept[j], *impl->kept[i])) {
        dup = true;
        break;
      }
    }
    if (dup) {
      delete impl->kept[i];
      continue;
    }
    impl->kept[w++] = impl->kept[i];
  }
  impl->kept.resize(w);
}

/// 开会话之前挂上池里的隧道（同出站同出口网卡共用一条）。隧道开不起来时不开会话。
bool AttachTunnel(PoolImpl* impl, const PeerCfg& cfg, mpq::Tunnel** tun) {
  *tun = 0;
  if (!cfg.mpq.enabled()) {
    return true;
  }
#if defined(PCLI_HAS_MPQUIC)
  *tun = impl->tunnels.For(cfg.mpq, cfg.egress);
#else
  (void)impl;
#endif
  return *tun != 0;
}

void DriveTunnels(PoolImpl* impl, const std::vector<net::PollFd>* pfds, bool recv) {
#if defined(PCLI_HAS_MPQUIC)
  impl->tunnels.Drive(pfds, recv);
#else
  (void)impl;
  (void)pfds;
  (void)recv;
#endif
}

void ReapTunnels(PoolImpl* impl) {
#if defined(PCLI_HAS_MPQUIC)
  impl->tunnels.Reap();
#else
  (void)impl;
#endif
}

/// 出口变了或 DropAll：隧道的套接字绑着旧地址，全部拆掉。还挂着的通道随之失败。
void DropTunnels(PoolImpl* impl) {
#if defined(PCLI_HAS_MPQUIC)
  impl->tunnels.Clear();
#else
  (void)impl;
#endif
}

void ForgetLive(PoolImpl* impl, PoolSess* s) {
  for (std::size_t i = 0; i < impl->live.size();) {
    if (impl->live[i] == s) {
      impl->live.erase(impl->live.begin() + static_cast<std::ptrdiff_t>(i));
    } else {
      ++i;
    }
  }
}

PoolNode* FindNode(PoolImpl* impl, const PeerCfg& cfg) {
  for (std::size_t i = 0; i < impl->nodes.size(); ++i) {
    PoolNode* n = impl->nodes[i];
    if (n != 0 && SameNode(*n->base, cfg)) {
      return n;
    }
  }
  PoolNode* n = new (std::nothrow) PoolNode();
  if (n == 0) {
    return 0;
  }
  n->base = cfg.Clone();
  if (n->base == 0) {
    delete n;
    return 0;
  }
  n->base->lan_src_be = 0;
  n->base->lan_sport = 0;
  n->base->slot = 0;
  impl->nodes.push_back(n);
  return n;
}

int NodeBusy(const PoolNode* node) {
  int n = 0;
  const int cn = ConnN(*node->base);
  for (int i = 0; i < cn; ++i) {
    n += LiveOn(node->slot[i]);
  }
  return n;
}

/// 会话所在的槽清空。dead 为真时记一次重连。
void UnslotSess(PoolImpl* impl, PoolSess* s, bool dead) {
  for (std::size_t ni = 0; ni < impl->nodes.size(); ++ni) {
    PoolNode* node = impl->nodes[ni];
    if (node == 0) {
      continue;
    }
    const int cn = ConnN(*node->base);
    for (int i = 0; i < cn; ++i) {
      if (node->slot[i] == s) {
        node->slot[i] = 0;
        if (dead) {
          ++node->reconnects[i];
        }
      }
    }
  }
}

PoolSess* OpenSlot(PoolImpl* impl, PoolNode* node, int i) {
  if (i < 0 || i >= kMaxConns) {
    return 0;
  }
  if (SlotUsable(node->slot[i])) {
    return node->slot[i];
  }
  if (node->slot[i] != 0 && node->slot[i]->q.dead) {
    node->slot[i] = 0;
  }
  mpq::Tunnel* tun = 0;
  if (!AttachTunnel(impl, *node->base, &tun)) {
    return 0;
  }
  PoolSess* s = impl->proto->Open(*node->base, i, tun);
  if (s == 0) {
    return 0;
  }
  s->slot = i;
  KeepCfg(impl, *node->base);
  node->slot[i] = s;
  impl->live.push_back(s);
  return s;
}

/// 多连接选槽：只有一条流时只用槽 0；有流了才按哈希开别的槽，没认证的槽先跳过。
PoolSess* TakeSlot(PoolImpl* impl, const PeerCfg& cfg, const std::string& host,
                   std::uint16_t dport) {
  PoolNode* node = FindNode(impl, cfg);
  if (node == 0) {
    return 0;
  }
  const int n = ConnN(*node->base);
  const std::uint32_t dst = DestBe(host);
  const int start = static_cast<int>(FlowHash(cfg.lan_src_be, cfg.lan_sport, dst, dport) %
                                     static_cast<std::uint32_t>(n));
  const bool can_extra = NodeBusy(node) >= 1;
  const int want = can_extra ? start : 0;
  if (SlotReady(node->slot[want])) {
    return node->slot[want];
  }
  if ((can_extra || want == 0) && node->slot[want] == 0 && node->reconnects[want] == 0) {
    PoolSess* opened = OpenSlot(impl, node, want);
    if (opened != 0) {
      return opened;
    }
  }
  for (int k = 0; k < n; ++k) {
    const int i = (start + k) % n;
    if (SlotReady(node->slot[i])) {
      return node->slot[i];
    }
  }
  if (SlotUsable(node->slot[want])) {
    return node->slot[want];
  }
  if (!can_extra) {
    return SlotUsable(node->slot[0]) ? node->slot[0] : OpenSlot(impl, node, 0);
  }
  for (int k = 0; k < n; ++k) {
    const int i = (start + k) % n;
    if (!SlotUsable(node->slot[i])) {
      PoolSess* s = OpenSlot(impl, node, i);
      if (s != 0) {
        return s;
      }
    }
  }
  return OpenSlot(impl, node, 0);
}

/// 多连接节点整体空闲超过 idle_recycle_ns：只留槽 0。
void RecycleIdle(PoolImpl* impl) {
  const ngtcp2_tstamp now = NowNs();
  for (std::size_t ni = 0; ni < impl->nodes.size(); ++ni) {
    PoolNode* node = impl->nodes[ni];
    if (node == 0 || ConnN(*node->base) <= 1) {
      continue;
    }
    if (NodeBusy(node) > 0) {
      node->extra_idle_ns = 0;
      continue;
    }
    if (node->extra_idle_ns == 0) {
      node->extra_idle_ns = now;
      continue;
    }
    if (now < node->extra_idle_ns + PoolCore::idle_recycle_ns) {
      continue;
    }
    const int cn = ConnN(*node->base);
    for (int i = 1; i < cn; ++i) {
      PoolSess* s = node->slot[i];
      if (s == 0 || s->refs != 0) {
        continue;
      }
      ForgetLive(impl, s);
      Release(s);
      node->slot[i] = 0;
    }
    node->extra_idle_ns = 0;
  }
}

/// 单连接：同出站复用一条可用会话，没有就新开。
PoolSess* TakeLive(PoolImpl* impl, const PeerCfg& cfg) {
  for (std::size_t i = 0; i < impl->live.size();) {
    PoolSess* s = impl->live[i];
    if (s == 0 || s->q.dead) {
      if (s != 0 && s->refs == 0) {
        Release(s);
      }
      impl->live.erase(impl->live.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    if (SameOutbound(s->Key(), cfg) && s->Usable()) {
      KeepCfg(impl, s->Key());
      return s;
    }
    ++i;
  }
  mpq::Tunnel* tun = 0;
  if (!AttachTunnel(impl, cfg, &tun)) {
    return 0;
  }
  PoolSess* s = impl->proto->Open(cfg, -1, tun);
  if (s == 0) {
    return 0;
  }
  KeepCfg(impl, s->Key());
  impl->live.push_back(s);
  return s;
}

/// 新出口名在 kept / node 上。SetEgress 不改 live 的 key.egress。
void NoteEgress(PoolImpl* impl, PoolSess* s) {
  for (std::size_t i = 0; i < impl->nodes.size(); ++i) {
    PoolNode* node = impl->nodes[i];
    if (node == 0) {
      continue;
    }
    const int cn = ConnN(*node->base);
    for (int k = 0; k < cn; ++k) {
      if (node->slot[k] == s) {
        s->Key().egress = node->base->egress;
        s->q.opts.egress = node->base->egress;
        return;
      }
    }
  }
  for (std::size_t i = 0; i < impl->kept.size(); ++i) {
    if (SameExceptEgress(*impl->kept[i], s->Key())) {
      s->Key().egress = impl->kept[i]->egress;
      s->q.opts.egress = impl->kept[i]->egress;
      return;
    }
  }
}

/// 从槽和 live 之外的地方摘掉并释放（调用方负责从 live 删）。
void ReleaseOne(PoolImpl* impl, PoolSess* s) {
  if (ConnN(s->Key()) <= 1) {
    KeepCfg(impl, s->Key());
  }
  UnslotSess(impl, s, false);
  Release(s);
}

/// Migrate 里处理一条会话。true 留下。
bool MigrateOne(PoolImpl* impl, PoolSess* s, std::uint32_t local_be, ngtcp2_tstamp now) {
  NoteEgress(impl, s);
  const char* tag = s->q.opts.tag != 0 ? s->q.opts.tag : "quic";
  // 换基站空窗太长时协商空闲已过。再 migrate 会立刻 timeout ERR_IDLE_CLOSE。
  if (s->q.addr_hold && HoldIdleDead(&s->q, now)) {
    PCLI_LOG_WARN << tag << " migrate skip idle hold_ms=" << MsSince(now, s->q.hold_ns);
    return false;
  }
  const int moved = quic::Migrate(&s->q, local_be);
  if (moved == 1) {
    return true;
  }
  // 刚从 0.0.0.0 回来，新地址上这一下绑不上。已握手的留着，等下一次地址。
  if (moved == 0 && s->q.addr_hold && s->q.hs_done) {
    PCLI_LOG_INFO << tag << " migrate skip";
    return true;
  }
  return false;
}

}  // namespace

PoolCore::PoolCore(PoolProto* proto) : impl_(new (std::nothrow) PoolImpl(proto)) {}

PoolCore::~PoolCore() {
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->live.size(); ++i) {
    PoolSess* s = impl_->live[i];
    if (s != 0) {
      s->refs = 0;
      Release(s);
    }
  }
  for (std::size_t i = 0; i < impl_->nodes.size(); ++i) {
    delete impl_->nodes[i];
  }
  for (std::size_t i = 0; i < impl_->kept.size(); ++i) {
    delete impl_->kept[i];
  }
  DropTunnels(impl_);
  delete impl_;
  impl_ = 0;
}

PoolSess* PoolCore::Pick(const PeerCfg& cfg, const std::string& host, std::uint16_t dport) {
  if (impl_ == 0) {
    return 0;
  }
  if (ConnN(cfg) <= 1) {
    return TakeLive(impl_, cfg);
  }
  return TakeSlot(impl_, cfg, host, dport);
}

namespace {

bool InActive(const PoolImpl* impl, const PeerCfg& c) {
  if (!impl->has_active) {
    return true;
  }
  for (std::size_t i = 0; i < impl->active.size(); ++i) {
    if (impl->active[i].first == c.server_be && impl->active[i].second == c.port) {
      return true;
    }
  }
  return false;
}

/// 热重载删掉 / 改掉的节点：没有流、没有 Link 引用的会话拆掉。
void ReleaseInactive(PoolImpl* impl) {
  if (!impl->has_active) {
    return;
  }
  for (std::size_t i = 0; i < impl->live.size();) {
    PoolSess* s = impl->live[i];
    if (s != 0 && !InActive(impl, s->Key()) && s->refs == 0 && LiveOn(s) == 0) {
      UnslotSess(impl, s, false);
      Release(s);
      impl->live.erase(impl->live.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
}

}  // namespace

void PoolCore::Prune(const std::vector<std::pair<std::uint32_t, std::uint16_t> >& active) {
  if (impl_ == 0) {
    return;
  }
  impl_->active = active;
  impl_->has_active = true;
  std::size_t w = 0;
  for (std::size_t i = 0; i < impl_->kept.size(); ++i) {
    if (!InActive(impl_, *impl_->kept[i])) {
      delete impl_->kept[i];
      continue;
    }
    impl_->kept[w++] = impl_->kept[i];
  }
  impl_->kept.resize(w);
  ReleaseInactive(impl_);
  for (std::size_t i = 0; i < impl_->nodes.size();) {
    PoolNode* node = impl_->nodes[i];
    bool empty = true;
    for (int k = 0; node != 0 && k < kMaxConns; ++k) {
      empty = empty && node->slot[k] == 0;
    }
    if (node != 0 && empty && !InActive(impl_, *node->base)) {
      delete node;
      impl_->nodes.erase(impl_->nodes.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
}

void PoolCore::DriveAll(const std::vector<net::PollFd>* pfds, bool recv) {
  if (impl_ == 0) {
    return;
  }
  ++impl_->drives;
  // 先收隧道的包分给通道，会话再读；会话写进通道的包在最后一次 Drive 里发出去。
  // recv=false（事件循环第二轮）时第一趟既不收包也还没有 DriveSess 新写入，跳过。
  if (recv) {
    DriveTunnels(impl_, pfds, true);
  }
  for (std::size_t i = 0; i < impl_->live.size();) {
    PoolSess* s = impl_->live[i];
    if (s == 0 || s->DriveSess() < 0) {
      if (s != 0) {
        UnslotSess(impl_, s, true);
        if (s->refs == 0) {
          Release(s);
        }
      }
      impl_->live.erase(impl_->live.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
  RecycleIdle(impl_);
  ReleaseInactive(impl_);
  DriveTunnels(impl_, 0, false);
  ReapTunnels(impl_);
}

void PoolCore::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (impl_ == 0 || pfds == 0) {
    return;
  }
#if defined(PCLI_HAS_MPQUIC)
  impl_->tunnels.AppendPoll(pfds);
#endif
  for (std::size_t i = 0; i < impl_->live.size(); ++i) {
    if (impl_->live[i] != 0) {
      quic::AppendPoll(&impl_->live[i]->q, pfds);
    }
  }
}

int PoolCore::WaitMs() const {
  if (impl_ == 0) {
    return -1;
  }
  int wait = -1;
  for (std::size_t i = 0; i < impl_->live.size(); ++i) {
    const int w = impl_->live[i] == 0 ? -1 : quic::WaitMs(&impl_->live[i]->q);
    if (w >= 0 && (wait < 0 || w < wait)) {
      wait = w;
    }
  }
#if defined(PCLI_HAS_MPQUIC)
  const int tw = impl_->tunnels.WaitMs();
  if (tw >= 0 && (wait < 0 || tw < wait)) {
    wait = tw;
  }
#endif
  return wait;
}

void PoolCore::SetEgress(const std::string& iface) {
  if (impl_ == 0) {
    return;
  }
  // conns=1 的会话只在 live 里，不在 node 槽上。不写这里的话换网卡仍绑着旧设备。
  for (std::size_t i = 0; i < impl_->live.size(); ++i) {
    if (impl_->live[i] != 0) {
      impl_->live[i]->Key().egress = iface;
      impl_->live[i]->q.opts.egress = iface;
    }
  }
  for (std::size_t i = 0; i < impl_->kept.size(); ++i) {
    impl_->kept[i]->egress = iface;
  }
  for (std::size_t i = 0; i < impl_->nodes.size(); ++i) {
    if (impl_->nodes[i] != 0) {
      impl_->nodes[i]->base->egress = iface;
    }
  }
  CompactKept(impl_);
}

void PoolCore::DropAll() {
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->nodes.size(); ++i) {
    PoolNode* node = impl_->nodes[i];
    if (node == 0) {
      continue;
    }
    KeepCfg(impl_, *node->base);
    for (int s = 0; s < kMaxConns; ++s) {
      node->slot[s] = 0;
    }
  }
  for (std::size_t i = 0; i < impl_->live.size(); ++i) {
    PoolSess* s = impl_->live[i];
    if (s == 0) {
      continue;
    }
    if (ConnN(s->Key()) <= 1) {
      KeepCfg(impl_, s->Key());
    }
    Release(s);
  }
  impl_->live.clear();
  DropTunnels(impl_);
}

void PoolCore::Warm() {
  if (impl_ == 0) {
    return;
  }
  // 拨号会往 kept 里补（去重后通常不补），按下标走，指针本身不失效。
  const std::size_t n = impl_->kept.size();
  for (std::size_t i = 0; i < n && i < impl_->kept.size(); ++i) {
    const PeerCfg& cfg = *impl_->kept[i];
    if (ConnN(cfg) > 1) {
      PoolNode* node = FindNode(impl_, cfg);
      if (node != 0) {
        OpenSlot(impl_, node, 0);
      }
    } else {
      TakeLive(impl_, cfg);
    }
  }
}

int PoolCore::Migrate(std::uint32_t local_be) {
  if (impl_ == 0) {
    return 0;
  }
  if (local_be == 0) {
    for (std::size_t i = 0; i < impl_->live.size(); ++i) {
      if (impl_->live[i] != 0) {
        EnterHold(&impl_->live[i]->q);
      }
    }
    return SessionCount();
  }
  int stay = 0;
  const ngtcp2_tstamp now = NowNs();
  for (std::size_t i = 0; i < impl_->live.size();) {
    PoolSess* s = impl_->live[i];
    if (s != 0 && MigrateOne(impl_, s, local_be, now)) {
      ++stay;
      ++i;
      continue;
    }
    if (s != 0) {
      ReleaseOne(impl_, s);
    }
    impl_->live.erase(impl_->live.begin() + static_cast<std::ptrdiff_t>(i));
  }
  // MPQUIC 隧道不迁移：它的套接字连着旧本地地址。走隧道的会话上面已经拆掉。
  DropTunnels(impl_);
  Warm();
  return stay;
}

int PoolCore::SessionCount() const {
  if (impl_ == 0) {
    return 0;
  }
  int n = 0;
  for (std::size_t i = 0; i < impl_->live.size(); ++i) {
    if (impl_->live[i] != 0 && !impl_->live[i]->q.dead) {
      ++n;
    }
  }
  return n;
}

std::uint64_t PoolCore::Drives() const { return impl_ == 0 ? 0 : impl_->drives; }

const std::vector<PoolSess*>& PoolCore::Live() const {
  static const std::vector<PoolSess*> kNone;
  return impl_ == 0 ? kNone : impl_->live;
}

void PoolCore::Slots(std::vector<SlotView>* out) const {
  out->clear();
  if (impl_ == 0) {
    return;
  }
  if (!impl_->nodes.empty()) {
    for (std::size_t ni = 0; ni < impl_->nodes.size(); ++ni) {
      const PoolNode* node = impl_->nodes[ni];
      if (node == 0) {
        continue;
      }
      const int cn = ConnN(*node->base);
      for (int i = 0; i < cn; ++i) {
        SlotView v;
        v.sess = node->slot[i];
        v.reconnects = node->reconnects[i];
        v.port = PortOf(*node->base, i);
        out->push_back(v);
      }
    }
    return;
  }
  for (std::size_t i = 0; i < impl_->live.size(); ++i) {
    if (impl_->live[i] == 0) {
      continue;
    }
    SlotView v;
    v.sess = impl_->live[i];
    v.reconnects = 0;
    v.port = impl_->live[i]->Key().port;
    out->push_back(v);
  }
}

}  // namespace quic
}  // namespace pcli
