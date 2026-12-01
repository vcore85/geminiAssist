#include "pcli/stack/udp_tunnel.hpp"
#include "pcli/log.hpp"
#include <sstream>
#include "pcli/stack/udp_nat.hpp"
#include "pcli/net/packet.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/stack/egress.hpp"

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <iostream>
#include <new>
#include <utility>
#include <vector>

#if defined(PCLI_HAS_TROJAN) || defined(PCLI_HAS_VLESS) || defined(PCLI_HAS_VMESS) ||     defined(PCLI_HAS_ANYTLS) || defined(PCLI_HAS_TRUSTTUNNEL)
#define PCLI_HAS_PROXY 1
#include "pcli/net/tls.hpp"
#endif
#if defined(PCLI_HAS_ANYTLS)
#include "pcli/net/anytls.hpp"
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
#include "pcli/net/trusttunnel.hpp"
#endif
#if defined(PCLI_HAS_TROJAN)
#include "pcli/protocol/trojan.hpp"
#endif
#if defined(PCLI_HAS_VLESS)
#include "pcli/protocol/vless.hpp"
#include "pcli/protocol/vision.hpp"
#endif
#if defined(PCLI_HAS_VMESS)
#include "pcli/protocol/vmess.hpp"
#endif
#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
#include "pcli/net/hy2m_lite.hpp"
#endif
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif
#if defined(PCLI_HAS_WS)
#include "pcli/net/ws.hpp"
#endif
#if defined(PCLI_HAS_GUN)
#include "pcli/net/gun.hpp"
#endif
#if defined(PCLI_HAS_XHTTP)
#include "pcli/net/xhttp.hpp"
#include "pcli/net/xhttp_opts.hpp"
#include "pcli/stack/xhttp_pool.hpp"
#endif

namespace pcli {
namespace stack {
namespace {

/// 隧道 UDP 回包写进 tun 的字节（wire 线程写、栈线程读 debug）。
std::atomic<std::uint64_t> g_tunnel_down(0);


const std::size_t kMaxPayload = 1472;

std::int64_t NowMs() {
#if defined(_WIN32)
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
#else
  timeval tv;
  std::memset(&tv, 0, sizeof(tv));
  ::gettimeofday(&tv, 0);
  return static_cast<std::int64_t>(tv.tv_sec) * 1000 +
         static_cast<std::int64_t>(tv.tv_usec) / 1000;
#endif
}

void Wipe(std::string* text) {
  if (text == 0) {
    return;
  }
  for (std::size_t i = 0; i < text->size(); ++i) {
    (*text)[i] = '\0';
  }
  text->clear();
}

}  // namespace

/// udp/443（QUIC）会话的空闲上限，毫秒。
const std::int64_t kQuicIdleMs = 60000;
/// TCP 类隧道（TLS / REALITY / WS 等）从建会话到能收发的上限，毫秒。服务端不回握手时
/// 会话一直挂着，局域网重发又不断刷新 last_ms，空闲回收永远轮不到它。
const std::int64_t kOpenTimeoutMs = 10000;

enum SessState { kConn = 0, kTls = 1, kReply = 2, kOpen = 3, kWs = 4, kGun = 5, kXhttp = 6, kAnytls = 7, kTrust = 8 };

struct Sess {
  std::uint32_t src;
  std::uint32_t dst;
  std::uint16_t sport;
  std::uint16_t dport;
  std::string kind;
  std::string domain;
  net::Socket fd;
  int state;
  bool dead;
  bool tls_on;
  bool tls_insecure;
  bool need_reply;
  /// VLESS 响应头：0 无/已剥完，1 等版本字节，2 等附加长度，3 跳附加字节。
  int vless_head;
  int vless_skip;
#if defined(PCLI_HAS_VLESS)
  /// VLESS 是否走 XUDP（Vision 必然开启，普通 VLESS 配 packet_encoding=xudp 时开启）。
  bool vless_xudp;
  /// XUDP 首包（StatusNew）是否已编码入队。
  bool vless_xudp_sent;
  /// VLESS XTLS Vision 填充状态机（仅 Vision flow 非空）。
  protocol::VisionCtx* vision;
  /// Vision 去填充后的 XUDP 下行流缓冲。
  std::vector<std::uint8_t> vless_rx;
#endif
  std::string sni;
  std::string ca;
  /// REALITY 公钥与 short id 原文；公钥为空表示普通 TLS。
  std::string reality_pbk;
  std::string reality_sid;
  std::string reality_fp;
#if defined(PCLI_HAS_WS)
  bool ws_on;
  bool ws_ready;
  std::string ws_path;
  std::string ws_host;
  ws::Session* ws;
#endif
#if defined(PCLI_HAS_GUN)
  bool gun_on;
  bool gun_ready;
  std::string gun_service;
  std::string gun_host;
  gun::Session* gun;
#endif
#if defined(PCLI_HAS_XHTTP)
  bool xhttp_on;
  bool xhttp_ready;
  /// 连接、TLS 和 HTTP/2 归本线程的 XhttpPool，fd 是流的 eventfd。
  XhttpDial xhttp_dial;
  XhttpStream* xhttp;
#endif
#if defined(PCLI_HAS_ANYTLS)
  bool anytls_on;
  bool anytls_ready;
  std::string anytls_pass;
  std::string anytls_host;
  std::uint16_t anytls_port;
  anytls::Session* anytls;
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  bool tt_on;
  bool tt_ready;
  std::string tt_user;
  std::string tt_pass;
  trusttunnel::Session* tt;
#endif
#if defined(PCLI_HAS_PROXY)
  tls::Session* tls;
#endif
#if defined(PCLI_HAS_VMESS)
  protocol::Vmess* vmess;
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Link* hy2;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Link* hy2m;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::UdpSession* hy2ml;
  /// 目的锁定：首包和后续等待同一 host:port，不另存每包地址。
  std::string lite_host;
  std::uint32_t lite_peer_be;
  std::chrono::steady_clock::time_point lite_open_until;
  std::vector<std::vector<std::uint8_t> > lite_pending;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::UdpSession* tcpmesh;
  /// 目的锁定：首包和后续等待同一 host:port，不另存每包地址。
  std::string tm_host;
  std::uint32_t tm_peer_be;
  std::chrono::steady_clock::time_point tm_open_until;
  std::vector<std::vector<std::uint8_t> > tm_pending;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Link* tuic;
#endif
  std::vector<std::uint8_t> pending;
  std::vector<std::uint8_t> inbound;
  std::int64_t last_ms;
  /// 建会话的时刻，只给 kOpenTimeoutMs 用。
  std::int64_t born_ms;
  UdpNatMode filt;
  std::string via;
  UdpSeen seen;
  Sess()
      : src(0),
        dst(0),
        sport(0),
        dport(0),
        fd(net::kInvalidSocket),
        state(kConn),
        dead(false),
        tls_on(false),
        tls_insecure(false),
        need_reply(false),
        vless_head(0),
        vless_skip(0),
#if defined(PCLI_HAS_VLESS)
        vless_xudp(false),
        vless_xudp_sent(false),
        vision(0),
#endif
        last_ms(0),
        born_ms(0),
        filt(kUdpNatAddrPort) {
#if defined(PCLI_HAS_WS)
    ws_on = false;
    ws_ready = false;
    ws = 0;
#endif
#if defined(PCLI_HAS_GUN)
    gun_on = false;
    gun_ready = false;
    gun = 0;
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp_on = false;
    xhttp_ready = false;
    xhttp = 0;
#endif
#if defined(PCLI_HAS_ANYTLS)
    anytls_on = false;
    anytls_ready = false;
    anytls_port = 0;
    anytls = 0;
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
    tt_on = false;
    tt_ready = false;
    tt = 0;
#endif
#if defined(PCLI_HAS_PROXY)
    tls = 0;
#endif
#if defined(PCLI_HAS_VMESS)
    vmess = 0;
#endif
#if defined(PCLI_HAS_HYSTERIA2)
    hy2 = 0;
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m = 0;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml = 0;
    lite_peer_be = 0;
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh = 0;
    tm_peer_be = 0;
#endif
#if defined(PCLI_HAS_TUIC)
    tuic = 0;
#endif
  }
};

std::string UdpHost(const Sess* s) {
  if (s != 0 && !s->domain.empty()) {
    return s->domain;
  }
  if (s == 0) {
    return "?";
  }
  return net::Dotted4(s->dst);
}

void LogUdp(const Sess* s, const std::string& event) {
  if (s == 0) {
    return;
  }
  if (event.empty()) {
    PCLI_LOG_DEBUG << "udp " << net::Dotted4(s->src) << ":" << s->sport << " -> "
                   << UdpHost(s) << ":" << s->dport;
  } else {
    PCLI_LOG_DEBUG << "udp " << net::Dotted4(s->src) << ":" << s->sport << " -> "
                   << UdpHost(s) << ":" << s->dport << " " << event;
  }
}

namespace {

bool DestLocked(const std::string& kind) {
  // VLESS 的目的只在请求头里（xray 不开 XUDP 时同样一条连接一个目的）
  return kind == "vmess" || kind == "vless" || kind == "hysteria2mesh" || kind == "hy2meshlite" ||
         kind == "tcpmesh" || kind == "tuic" || kind == "anytls" || kind == "trusttunnel";
}

struct Want {
  const UdpGram* gram;
  const std::string* kind;
  const std::string* via;
  int map_mode;
  Want() : gram(0), kind(0), via(0), map_mode(kUdpNatAddrPort) {}
};

bool SameFlow(const Sess& sess, const Want& want) {
  if (want.gram == 0 || want.kind == 0 || want.via == 0) {
    return false;
  }
  if (sess.kind != *want.kind || sess.via != *want.via) {
    return false;
  }
  if (sess.src != want.gram->src || sess.sport != want.gram->sport) {
    return false;
  }
  bool locked = DestLocked(sess.kind);
#if defined(PCLI_HAS_VLESS)
  if (sess.kind == "vless" && sess.vless_xudp) {
    locked = false;
  }
#endif
  if (locked && (sess.kind == "hy2meshlite" || sess.kind == "tcpmesh" ||
                 !want.gram->domain.empty()) &&
      sess.domain != want.gram->domain) {
    return false;
  }
  if (locked || want.map_mode == kUdpNatAddrPort) {
    return sess.dst == want.gram->dst && sess.dport == want.gram->dport;
  }
  if (want.map_mode == kUdpNatAddress) {
    return sess.dst == want.gram->dst;
  }
  return true;
}

net::Socket ConnectOut(std::uint32_t be_addr, std::uint16_t port, const std::string& egress) {
  return ConnectStream(be_addr, port, egress);
}

struct FrameIn {
  const UdpPeer* dest;
  const std::vector<std::uint8_t>* payload;
};

bool Encode(Sess* sess, const FrameIn& in, std::vector<std::uint8_t>* out) {
  if (in.dest == 0 || in.payload == 0) {
    return false;
  }
  const std::vector<std::uint8_t>& payload = *in.payload;
#if defined(PCLI_HAS_ANYTLS)
  if (sess->anytls_on) {
    out->assign(payload.begin(), payload.end());
    return true;
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (sess->tt_on) {
    out->assign(payload.begin(), payload.end());
    return true;
  }
#endif
#if defined(PCLI_HAS_VMESS)
  if (sess->vmess != 0) {
    return sess->vmess->Seal(&payload[0], payload.size(), out);
  }
#endif
#if defined(PCLI_HAS_TROJAN)
  if (sess->kind == "trojan") {
    protocol::TrojanAddr addr;
    addr.be_addr = in.dest->addr;
    addr.port = in.dest->port;
    addr.domain = in.dest->domain;
    return protocol::TrojanUdpFrame(addr, payload, out);
  }
#endif
#if defined(PCLI_HAS_VLESS)
  if (sess->kind == "vless") {
    if (!sess->vless_xudp) {
      return protocol::VlessUdpFrame(payload, out);
    }
    protocol::XudpFrameIn xin;
    xin.is_new = !sess->vless_xudp_sent;
    xin.addr.be_addr = in.dest->addr;
    xin.addr.port = in.dest->port;
    xin.addr.domain = in.dest->domain;
    xin.payload = payload.empty() ? 0 : &payload[0];
    xin.payload_n = payload.size();
    std::uint8_t gid[8];
    if (xin.is_new && protocol::VlessXudpGlobalId(sess->src, sess->sport, gid)) {
      xin.global_id = gid;
    }
    std::vector<std::uint8_t> raw;
    if (!protocol::VlessXudpFrame(xin, &raw)) {
      return false;
    }
    sess->vless_xudp_sent = true;
    if (sess->vision != 0 && sess->vision->TxPadding()) {
      protocol::VisionTx tx;
      if (!sess->vision->Pad(raw.empty() ? 0 : &raw[0], raw.size(), &tx)) {
        return false;
      }
      out->swap(tx.tls);
      if (!tx.raw.empty()) {
        out->insert(out->end(), tx.raw.begin(), tx.raw.end());
      }
      return true;
    }
    out->swap(raw);
    return true;
  }
#endif
  (void)sess;
  (void)payload;
  (void)out;
  return false;
}

bool BuildHeader(Sess* sess, const route::Proxy& proxy) {
#if defined(PCLI_HAS_TROJAN)
  if (sess->kind == "trojan") {
    protocol::TrojanAddr addr;
    addr.be_addr = sess->dst;
    addr.port = sess->dport;
    addr.cmd = 0x03;
    addr.domain = sess->domain;
    return protocol::TrojanHeader(proxy.password, addr, &sess->pending);
  }
#endif
#if defined(PCLI_HAS_VLESS)
  if (sess->kind == "vless") {
    // 与 Xray 一致：xtls-rprx-vision 拒绝 UDP/443（让 QUIC 退回 TCP+TLS）；
    // xtls-rprx-vision-udp443 放行 UDP/443。
    if (proxy.flow == protocol::kVlessFlowVision && sess->dport == 443) {
      return false;
    }
    const bool vision = protocol::VlessIsVisionFlow(proxy.flow);
    const bool use_xudp = vision || proxy.packet_encoding == "xudp";
    sess->vless_xudp = use_xudp;
    sess->vless_xudp_sent = false;
    protocol::VlessAddr addr;
    if (use_xudp) {
      // Xray / sing-box 标准：Vision UDP 必须走 cmd=0x03(Mux) + Addons{Flow="xtls-rprx-vision"} +
      // Vision 填充 + XUDP；普通 VLESS 配 packet_encoding=xudp 同样走 cmd=0x03 + XUDP。
      addr.cmd = protocol::kVlessCmdMux;
      addr.flow = proxy.flow;
    } else {
      addr.be_addr = sess->dst;
      addr.port = sess->dport;
      addr.cmd = protocol::kVlessCmdUdp;
      addr.domain = sess->domain;
    }
    if (vision) {
      sess->vision = new (std::nothrow) protocol::VisionCtx();
      if (sess->vision == 0 || !sess->vision->SetUuid(proxy.password)) {
        delete sess->vision;
        sess->vision = 0;
        return false;
      }
    }
    // 不等 00 00：xray / sing-box 要等目标回第一包才连同响应头一起发，先等就两边互等（同 TCP）。
    // 首包跟在请求头后面发出，响应头在 TakeVless 里剥。
    sess->vless_head = 1;
    sess->vless_skip = 0;
    return protocol::VlessHeader(proxy.password, addr, &sess->pending);
  }
#endif
#if defined(PCLI_HAS_VMESS)
  if (sess->kind == "vmess") {
    sess->vmess = new (std::nothrow) protocol::Vmess();
    if (sess->vmess == 0) {
      return false;
    }
    protocol::VmessAddr addr;
    addr.be_addr = sess->dst;
    addr.port = sess->dport;
    addr.cmd = 0x02;
    addr.domain = sess->domain;
    sess->need_reply = true;
    if (!sess->vmess->Start(proxy.password, addr, &sess->pending)) {
      delete sess->vmess;
      sess->vmess = 0;
      return false;
    }
    return true;
  }
#endif
  (void)sess;
  (void)proxy;
  return false;
}

bool WriteUdp(tun::Device* device, const Sess& sess, const std::uint8_t* data, std::size_t n) {
  UdpPath path;
  path.lan = sess.src;
  path.peer = sess.dst;
  path.lan_port = sess.sport;
  path.peer_port = sess.dport;
  path.data = data;
  path.n = n;
  if (!WriteUdp4(device, path)) {
    return false;
  }
  g_tunnel_down.fetch_add(n, std::memory_order_relaxed);
  return true;
}

struct ReplyBits {
  const std::uint8_t* addr;
  std::size_t addr_n;
  int domain_code;
  const std::uint8_t* data;
  std::size_t n;
};

bool DeliverReply(Sess* sess, tun::Device* device, const UdpPeer& reply,
                  const ReplyBits& bits) {
  if (!sess->seen.Allow(sess->filt, reply)) {
    return false;
  }
  std::uint32_t ip = reply.addr;
  if (ip == 0) {
    ip = sess->seen.IpFor(reply);
  }
  if (ip == 0 || reply.port == 0 || bits.n == 0) {
    return false;
  }
  UdpPath path;
  path.lan = sess->src;
  path.lan_port = sess->sport;
  path.peer = ip;
  path.peer_port = reply.port;
  path.data = bits.data;
  path.n = bits.n;
  if (!WriteUdp4(device, path)) {
    return false;
  }
  g_tunnel_down.fetch_add(bits.n, std::memory_order_relaxed);
  return true;
}

bool EmitReply(Sess* sess, tun::Device* device, const ReplyBits& bits) {
  if (sess == 0) {
    return false;
  }
  UdpAddrIn in;
  in.p = bits.addr;
  in.n = bits.addr_n;
  in.domain_code = bits.domain_code;
  UdpPeer reply;
  if (ParseUdpAddr(in, &reply) <= 0) {
    return false;
  }
  DeliverReply(sess, device, reply, bits);
  return true;
}

int AddrEnd(const std::uint8_t* p, std::size_t n) {
  if (n < 1) {
    return 0;
  }
  if (p[0] == 0x01) {
    return n >= 7 ? 7 : 0;
  }
  if (p[0] == 0x04) {
    return n >= 19 ? 19 : 0;
  }
  const std::uint8_t domain = 0x03;
  if (p[0] != domain || n < 2) {
    return p[0] == domain ? 0 : -1;
  }
  const std::size_t need = static_cast<std::size_t>(2 + p[1] + 2);
  if (n < need) {
    return 0;
  }
  return static_cast<int>(need);
}

bool TakeTrojan(Sess* sess, tun::Device* device) {
  while (!sess->inbound.empty()) {
    const int end = AddrEnd(&sess->inbound[0], sess->inbound.size());
    if (end == 0) {
      return true;
    }
    if (end < 0 || sess->inbound.size() < static_cast<std::size_t>(end) + 4) {
      if (end < 0) {
        sess->dead = true;
        return false;
      }
      return true;
    }
    const std::uint8_t* head = &sess->inbound[0] + end;
    if (head[2] != 0x0d || head[3] != 0x0a) {
      sess->dead = true;
      return false;
    }
    const std::size_t plen = (static_cast<std::size_t>(head[0]) << 8) | head[1];
    const std::size_t total = static_cast<std::size_t>(end) + 4 + plen;
    if (sess->inbound.size() < total) {
      return true;
    }
    ReplyBits bits;
    bits.addr = &sess->inbound[0];
    bits.addr_n = static_cast<std::size_t>(end);
    bits.domain_code = 3;
    bits.data = plen > 0 ? &sess->inbound[0] + end + 4 : 0;
    bits.n = plen;
    if (!EmitReply(sess, device, bits)) {
      sess->dead = true;
      return false;
    }
    sess->inbound.erase(sess->inbound.begin(),
                        sess->inbound.begin() + static_cast<std::ptrdiff_t>(total));
  }
  return true;
}

#if defined(PCLI_HAS_VLESS)
bool DrainVlessXudp(Sess* sess, tun::Device* device, std::vector<std::uint8_t>* buf) {
  std::size_t off = 0;
  while (off < buf->size()) {
    protocol::XudpPacket pkt;
    const int used = protocol::VlessXudpDecode(&(*buf)[off], buf->size() - off, &pkt);
    if (used < 0) {
      PCLI_LOG_WARN << "vless xudp bad frame";
      sess->dead = true;
      return false;
    }
    if (used == 0) {
      break;
    }
    off += static_cast<std::size_t>(used);
    if ((pkt.option & protocol::kXudpOptData) != 0 && !pkt.payload.empty() &&
        pkt.status != protocol::kXudpStatusKeepAlive) {
      if (pkt.has_addr) {
        UdpPeer reply;
        reply.addr = pkt.addr.be_addr;
        reply.port = pkt.addr.port;
        reply.domain = pkt.addr.domain;
        // 域名会话（如 Fake-IP）时 Xray 服务端可能回真实解析 IP；回写成本地看到的 Fake-IP。
        if (!sess->domain.empty() && sess->seen.Size() == 1 && reply.addr != 0 &&
            reply.addr != sess->dst && reply.port == sess->dport &&
            !sess->seen.Allow(kUdpNatAddress, reply)) {
          reply.addr = sess->dst;
        }
        ReplyBits bits = {};
        bits.data = &pkt.payload[0];
        bits.n = pkt.payload.size();
        DeliverReply(sess, device, reply, bits);
      } else {
        WriteUdp(device, *sess, &pkt.payload[0], pkt.payload.size());
      }
    }
    if (pkt.status == protocol::kXudpStatusEnd ||
        (pkt.option & protocol::kXudpOptError) != 0) {
      sess->dead = true;
      return false;
    }
  }
  if (off > 0) {
    buf->erase(buf->begin(), buf->begin() + static_cast<std::ptrdiff_t>(off));
  }
  return true;
}
#endif

bool TakeVless(Sess* sess, tun::Device* device) {
  const std::vector<std::uint8_t>& in = sess->inbound;
  std::size_t off = 0;
  while (sess->vless_head != 0 && off < in.size()) {
    const std::uint8_t b = in[off];
    off += 1;
    if (sess->vless_head == 1) {
      if (b != 0) {
        PCLI_LOG_WARN << "vless udp reply rejected";
        sess->dead = true;
        return false;
      }
      sess->vless_head = 2;
    } else if (sess->vless_head == 2) {
      sess->vless_skip = b;
      sess->vless_head = b == 0 ? 0 : 3;
    } else {
      sess->vless_skip -= 1;
      if (sess->vless_skip == 0) {
        sess->vless_head = 0;
      }
    }
    if (sess->vless_head == 0) {
      LogUdp(sess, "vless ok");
    }
  }
  if (sess->vless_head != 0) {
    sess->inbound.erase(sess->inbound.begin(),
                        sess->inbound.begin() + static_cast<std::ptrdiff_t>(off));
    return true;
  }
#if defined(PCLI_HAS_VLESS)
  if (sess->vision != 0) {
    if (off < in.size()) {
      const std::size_t left = in.size() - off;
      if (sess->vision->RxPadding()) {
        if (!sess->vision->Unpad(&in[off], left, &sess->vless_rx)) {
          PCLI_LOG_WARN << "vless vision: bad padding frame";
          sess->dead = true;
          return false;
        }
      } else {
        sess->vless_rx.insert(sess->vless_rx.end(),
                              in.begin() + static_cast<std::ptrdiff_t>(off), in.end());
      }
    }
    sess->inbound.clear();
    return DrainVlessXudp(sess, device, &sess->vless_rx);
  }
  if (sess->vless_xudp) {
    if (off > 0) {
      sess->inbound.erase(sess->inbound.begin(),
                          sess->inbound.begin() + static_cast<std::ptrdiff_t>(off));
    }
    return DrainVlessXudp(sess, device, &sess->inbound);
  }
#endif
  // 每包 [长度 2 字节大端][payload]，来源就是会话的目的
  while (sess->vless_head == 0 && in.size() - off >= 2) {
    const std::size_t plen = (static_cast<std::size_t>(in[off]) << 8) | in[off + 1];
    if (in.size() - off - 2 < plen) {
      break;
    }
    if (plen > 0) {
      WriteUdp(device, *sess, &in[off + 2], plen);
    }
    off += 2 + plen;
  }
  sess->inbound.erase(sess->inbound.begin(),
                      sess->inbound.begin() + static_cast<std::ptrdiff_t>(off));
  return true;
}

#if defined(PCLI_HAS_VMESS)
bool TakeVmess(Sess* sess, tun::Device* device) {
  if (sess->vmess == 0 || sess->inbound.empty()) {
    return sess->vmess != 0;
  }
  std::vector<std::vector<std::uint8_t> > pieces;
  const bool was = sess->vmess->HeaderDone();
  if (sess->vmess->Feed(&sess->inbound[0], sess->inbound.size(), &pieces) < 0) {
    if (!sess->vmess->HeaderDone()) {
      PCLI_LOG_WARN << "vmess udp reply failed";
    }
    sess->dead = true;
    return false;
  }
  sess->inbound.clear();
  if (!was && sess->vmess->HeaderDone()) {
    LogUdp(sess, "vmess ok");
  }
  for (std::size_t i = 0; i < pieces.size(); ++i) {
    if (!pieces[i].empty()) {
      WriteUdp(device, *sess, &pieces[i][0], pieces[i].size());
    }
  }
  if (sess->vmess->PeerFin()) {
    sess->dead = true;
    return false;
  }
  return true;
}
#endif

/// 拆一条会话的全部出站对象和套接字（定义在后面）。析构时也走它，传输对象不漏。
void CloseSess(Sess* sess);

}  // namespace

struct UdpTunnel::Impl {
  std::string egress;
  route::Table* route;
  int max_sess;
  /// 表满时 LRU 淘汰的累计会话数（debug）。
  std::uint64_t evicted;
  /// route.block_quic 丢掉的 UDP/443 包数。
  std::uint64_t quic_blocked;
  int idle_ms;
  std::int64_t last_reap_ms;
  std::vector<Sess> sess;
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Pool* hy2_pool;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Pool* hy2m_pool;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::Pool* hy2ml_pool;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::Pool* tcpmesh_pool;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Pool* tuic_pool;
#endif
  Impl()
      : route(0),
        max_sess(512),
        evicted(0),
        quic_blocked(0),
        idle_ms(15000),
        last_reap_ms(0)
#if defined(PCLI_HAS_HYSTERIA2)
        ,
        hy2_pool(0)
#endif
#if defined(PCLI_HAS_HY2MESH)
        ,
        hy2m_pool(0)
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
        ,
        hy2ml_pool(0)
#endif
#if defined(PCLI_HAS_TCPMESH)
        ,
        tcpmesh_pool(0)
#endif
#if defined(PCLI_HAS_TUIC)
        ,
        tuic_pool(0)
#endif
  {}
};

UdpTunnel::UdpTunnel() : impl_(new (std::nothrow) Impl) {}

UdpTunnel::~UdpTunnel() {
  if (impl_ == 0) {
    return;
  }
  // 以前这里只删 tls / vmess / hy2 / tuic，ws / gun / xhttp / anytls / trusttunnel 的会话对象在退出时漏掉。
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    CloseSess(&impl_->sess[i]);
  }
  delete impl_;
  impl_ = 0;
}

void UdpTunnel::SetMaxFlows(int n) {
  if (impl_ != 0 && n > 0) {
    impl_->max_sess = n;
  }
}

void UdpTunnel::SetIdleMs(int ms) {
  if (impl_ != 0 && ms > 0) {
    impl_->idle_ms = ms;
  }
}

void UdpTunnel::SetEgress(const std::string& egress) {
  if (impl_ != 0) {
    impl_->egress = egress;
  }
}

#if defined(PCLI_HAS_HYSTERIA2)
void UdpTunnel::SetHy2Pool(hy2::Pool* pool) {
  if (impl_ != 0) {
    impl_->hy2_pool = pool;
  }
}
#endif

#if defined(PCLI_HAS_HY2MESH)
void UdpTunnel::SetHy2mPool(hy2m::Pool* pool) {
  if (impl_ != 0) {
    impl_->hy2m_pool = pool;
  }
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
void UdpTunnel::SetHy2mlPool(hy2ml::Pool* pool) {
  if (impl_ != 0) {
    impl_->hy2ml_pool = pool;
  }
}
#endif

#if defined(PCLI_HAS_TCPMESH)
void UdpTunnel::SetTcpMeshPool(tcpmesh::Pool* pool) {
  if (impl_ != 0) {
    impl_->tcpmesh_pool = pool;
  }
}
#endif

#if defined(PCLI_HAS_TUIC)
void UdpTunnel::SetTuicPool(tuic::Pool* pool) {
  if (impl_ != 0) {
    impl_->tuic_pool = pool;
  }
}
#endif

void UdpTunnel::SetRoute(route::Table* table) {
  if (impl_ != 0) {
    impl_->route = table;
  }
}

namespace {

bool QueueFrame(Sess* sess, const UdpPeer& dest, const std::vector<std::uint8_t>& payload) {
  if (payload.empty()) {
    return true;
  }
  FrameIn in;
  in.dest = &dest;
  in.payload = &payload;
  std::vector<std::uint8_t> frame;
  if (!Encode(sess, in, &frame)) {
    return false;
  }
  // 首包和请求头一起发，不等响应头（xray 的 VMess / VLESS 都要等目标回包才发响应头）
  if (sess->pending.size() + frame.size() > 256u * 1024u) {
    return false;
  }
  sess->pending.insert(sess->pending.end(), frame.begin(), frame.end());
  return true;
}

Sess* FindSess(std::vector<Sess>* all, const Want& want) {
  if (all == 0) {
    return 0;
  }
  for (std::size_t i = 0; i < all->size(); ++i) {
    if (!(*all)[i].dead && SameFlow((*all)[i], want)) {
      return &(*all)[i];
    }
  }
  return 0;
}

void LogPeer(const Sess* sess, const UdpPeer& dest, const std::string& event) {
  if (sess == 0) {
    return;
  }
  if (event.empty()) {
    PCLI_LOG_DEBUG << "udp " << net::Dotted4(sess->src) << ":" << sess->sport << " -> "
                   << (dest.domain.empty() ? net::Dotted4(dest.addr) : dest.domain) << ":"
                   << dest.port;
  } else {
    PCLI_LOG_DEBUG << "udp " << net::Dotted4(sess->src) << ":" << sess->sport << " -> "
                   << (dest.domain.empty() ? net::Dotted4(dest.addr) : dest.domain) << ":"
                   << dest.port << " " << event;
  }
}

void FlushSess(Sess* sess);

#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
constexpr std::size_t kLitePendingGrams = 8;
constexpr int kLiteRecvBurst = 32;
using LiteClock = std::chrono::steady_clock;

bool ParseLiteIp(const std::string& host, std::uint32_t* addr) {
  in_addr v4;
  if (host.find('\0') != std::string::npos || ::inet_pton(AF_INET, host.c_str(), &v4) != 1) {
    return false;
  }
  *addr = v4.s_addr;
  return true;
}

bool LiteUnicast(std::uint32_t addr) {
  const std::uint32_t first = ntohl(addr) >> 24;
  return first != 0 && first < 224;
}

bool LiteHostOk(const std::string& host) {
  if (host.empty() || host.size() > 255) {
    return false;
  }
  for (unsigned char ch : host) {
    // 线格式没有 IPv6；拒绝带控制字符、分隔符或 NUL 的 host 传给 Hub 解析。
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
          (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_')) {
      return false;
    }
  }
  return true;
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
bool LitePayloadFits(const std::string& host, bool literal, std::size_t n) {
  // 与 Lite 引擎的入队限制一致：保留 12B FEC，另扣 UDP 帧头和地址。
  const std::size_t max_pt = hy2ml::kMaxWirePacket - hy2ml::kWireOverhead - 12;
  return host.size() <= 255 && n <= max_pt - (literal ? 10 : host.size() + 7);
}

bool LiteOpenExpired(const Sess& sess, LiteClock::time_point now) {
  return sess.state != kOpen && now >= sess.lite_open_until;
}

bool SendLite(Sess* sess, const std::vector<std::uint8_t>& payload) {
  return sess->hy2ml->Send(sess->lite_host, sess->dport,
                          payload.empty() ? 0 : payload.data(), payload.size());
}

template <typename Send>
bool OfferLite(Sess* sess, const std::vector<std::uint8_t>& payload, bool ready, Send send) {
  if (!LitePayloadFits(sess->lite_host, sess->lite_peer_be != 0, payload.size())) {
    return false;  // 永久丢弃：不能让超长包卡住 FIFO 队首。
  }
  if (sess->lite_pending.empty() && ready && send(payload)) {
    return true;
  }
  // Ready 后 Send 仍可能遇到引擎队列压力。由 Pool 的 I/O/定时器推进后再试，
  // 新数据不能插队；满了丢最新包，保留首包。每流最多约 11 KiB。
  if (sess->lite_pending.size() >= kLitePendingGrams) {
    return false;
  }
  sess->lite_pending.push_back(payload);
  return true;
}

void QueueLite(Sess* sess, const std::vector<std::uint8_t>& payload) {
  if (sess->hy2ml->Failed() ||
      (sess->state != kOpen && LiteOpenExpired(*sess, LiteClock::now()))) {
    CloseSess(sess);
    return;
  }
  if (OfferLite(sess, payload, sess->hy2ml->Ready(),
                [sess](const std::vector<std::uint8_t>& p) { return SendLite(sess, p); })) {
    sess->last_ms = NowMs();
  }
}

template <typename Send>
void FlushLite(Sess* sess, Send send) {
  std::size_t sent = 0;
  while (sent < sess->lite_pending.size() && send(sess->lite_pending[sent])) {
    ++sent;
  }
  if (sent != 0) {
    sess->lite_pending.erase(sess->lite_pending.begin(), sess->lite_pending.begin() + sent);
  }
}

bool LitePeerAllowed(const Sess& sess, const std::string& host, std::uint16_t port) {
  if (port == 0 || port != sess.dport) {
    return false;
  }
  std::uint32_t peer_be = 0;
  if (ParseLiteIp(host, &peer_be)) {
    // 域名的 DNS 在 Hub；由 Hub 核实来源是其已联系的解析地址。
    return LiteUnicast(peer_be) && (sess.lite_peer_be == 0 || sess.lite_peer_be == peer_be);
  }
  return sess.lite_peer_be == 0 && !host.empty() && host == sess.lite_host;
}

bool DeliverLiteReply(const Sess& sess, tun::Device* device, const std::string& host,
                     std::uint16_t port, const std::vector<std::uint8_t>& payload) {
  if (payload.size() > kMaxPayload || !LitePeerAllowed(sess, host, port)) {
    return false;
  }
  // 用 LAN 所请求的地址和端口回填，不向 LAN 泄露 Fake-IP 背后的解析地址。
  return WriteUdp(device, sess, payload.empty() ? 0 : payload.data(), payload.size());
}
#endif

#if defined(PCLI_HAS_TCPMESH)
bool TcpMeshPayloadFits(const std::string& host, std::size_t n) {
  return host.size() <= 255 && n <= kMaxPayload;
}

bool TcpMeshOpenExpired(const Sess& sess, LiteClock::time_point now) {
  return sess.state != kOpen && now >= sess.tm_open_until;
}

bool SendTcpMesh(Sess* sess, const std::vector<std::uint8_t>& payload) {
  return sess->tcpmesh->Send(sess->tm_host, sess->dport,
                             payload.empty() ? 0 : payload.data(), payload.size());
}

template <typename Send>
bool OfferTcpMesh(Sess* sess, const std::vector<std::uint8_t>& payload, bool ready, Send send) {
  if (!TcpMeshPayloadFits(sess->tm_host, payload.size())) {
    return false;  // 永久丢弃：不能让超长包卡住 FIFO 队首。
  }
  if (sess->tm_pending.empty() && ready && send(payload)) {
    return true;
  }
  if (sess->tm_pending.size() >= kLitePendingGrams) {
    return false;
  }
  sess->tm_pending.push_back(payload);
  return true;
}

void QueueTcpMesh(Sess* sess, const std::vector<std::uint8_t>& payload) {
  if (sess->tcpmesh->Failed() ||
      (sess->state != kOpen && TcpMeshOpenExpired(*sess, LiteClock::now()))) {
    CloseSess(sess);
    return;
  }
  if (OfferTcpMesh(sess, payload, sess->tcpmesh->Ready(),
                   [sess](const std::vector<std::uint8_t>& p) { return SendTcpMesh(sess, p); })) {
    sess->last_ms = NowMs();
  }
}

template <typename Send>
void FlushTcpMesh(Sess* sess, Send send) {
  std::size_t sent = 0;
  while (sent < sess->tm_pending.size() && send(sess->tm_pending[sent])) {
    ++sent;
  }
  if (sent != 0) {
    sess->tm_pending.erase(sess->tm_pending.begin(), sess->tm_pending.begin() + sent);
  }
}

bool TcpMeshPeerAllowed(const Sess& sess, const std::string& host, std::uint16_t port) {
  if (port == 0 || port != sess.dport) {
    return false;
  }
  std::uint32_t peer_be = 0;
  if (ParseLiteIp(host, &peer_be)) {
    // 域名的 DNS 在 Hub；由 Hub 核实来源是其已联系的解析地址。
    return LiteUnicast(peer_be) && (sess.tm_peer_be == 0 || sess.tm_peer_be == peer_be);
  }
  if (sess.tm_peer_be == 0 && !host.empty()) {
    if (host == sess.tm_host) {
      return true;
    }
    in6_addr v6;
    if (host.find('\0') == std::string::npos && ::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
      return true;
    }
  }
  return false;
}

bool DeliverTcpMeshReply(const Sess& sess, tun::Device* device, const std::string& host,
                         std::uint16_t port, const std::vector<std::uint8_t>& payload) {
  if (payload.size() > kMaxPayload || !TcpMeshPeerAllowed(sess, host, port)) {
    return false;
  }
  // 用 LAN 所请求的地址和端口回填，不向 LAN 泄露 Fake-IP 背后的解析地址。
  return WriteUdp(device, sess, payload.empty() ? 0 : payload.data(), payload.size());
}
#endif

bool SendExisting(Sess* sess, const UdpGram& gram, const UdpPeer& dest) {
  if (sess == 0) {
    return false;
  }
#if defined(PCLI_HAS_HY2MESHLITE)
  if (sess->hy2ml != 0) {
    QueueLite(sess, gram.payload);
    return true;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (sess->tcpmesh != 0) {
    QueueTcpMesh(sess, gram.payload);
    return true;
  }
#endif
  sess->last_ms = NowMs();
  if (sess->seen.Note(dest)) {
    std::string ev("via ");
    ev += sess->kind;
    LogPeer(sess, dest, ev);
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (sess->hy2 != 0) {
    if (!gram.payload.empty()) {
      const std::string host = dest.domain.empty() ? net::Dotted4(dest.addr) : dest.domain;
      sess->hy2->SendDatagram(&gram.payload[0], gram.payload.size(),
                              net::JoinHostPort(host, dest.port));
    }
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (sess->hy2m != 0) {
    if (!gram.payload.empty()) {
      sess->hy2m->SendDatagram(&gram.payload[0], gram.payload.size());
    }
    return true;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (sess->tuic != 0) {
    if (!gram.payload.empty()) {
      sess->tuic->SendDatagram(&gram.payload[0], gram.payload.size());
    }
    return true;
  }
#endif
  if (!QueueFrame(sess, dest, gram.payload)) {
    CloseSess(sess);
  }
#if defined(PCLI_HAS_XHTTP)
  // xhttp 的 fd 是 eventfd，只等 POLLIN，没有"可写"可等：排进来就立即写；
  // 写不动时流会在窗口放开后置位 eventfd，DriveSess 再 Flush。
  if (!sess->dead && sess->xhttp != 0 && sess->xhttp_ready) {
    FlushSess(sess);
  }
#endif
  return true;
}

void ArmSess(Sess* sess, const UdpPeer& dest, const route::Decision& decision,
             route::Table* table) {
  if (sess == 0) {
    return;
  }
  sess->filt = UdpFiltMode(table);
  sess->via = decision.outbound;
  sess->seen.Note(dest);
}

UdpPeer PeerOf(const UdpGram& gram, const route::Decision& decision) {
  UdpPeer dest;
  dest.addr = gram.dst;
  dest.port = gram.dport;
  // Lite / tcpmesh 的数值地址不许被规则使用的 DNS hint 改成另一个目的；Fake-IP 与 SOCKS
  // 域名由入站明确写入 gram.domain。
  if (decision.type == "hy2meshlite" || decision.type == "tcpmesh" || !gram.domain.empty()) {
    dest.domain = gram.domain;
  } else {
    dest.domain = decision.domain;
  }
  return dest;
}

void CloseSess(Sess* sess) {
#if defined(PCLI_HAS_WS)
  delete sess->ws;
  sess->ws = 0;
#endif
#if defined(PCLI_HAS_GUN)
  delete sess->gun;
  sess->gun = 0;
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess->xhttp != 0) {
    delete sess->xhttp;  // eventfd 归流关
    sess->xhttp = 0;
    sess->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  delete sess->anytls;
  sess->anytls = 0;
  Wipe(&sess->anytls_pass);
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  delete sess->tt;
  sess->tt = 0;
  Wipe(&sess->tt_pass);
#endif
#if defined(PCLI_HAS_PROXY)
  delete sess->tls;
  sess->tls = 0;
#endif
#if defined(PCLI_HAS_VLESS)
  delete sess->vision;
  sess->vision = 0;
#endif
#if defined(PCLI_HAS_VMESS)
  delete sess->vmess;
  sess->vmess = 0;
#endif
  // hy2/tuic 会话的 fd 是连接池共用的 UDP 套接字，不归会话关；别的会话自己 ConnectOut
  // 的 TCP 必须关。以前这里无条件置 -1，vless/trojan 等 UDP 会话每条漏一个套接字，
  // DNS 走 vless 时约 1000 次查询把进程的 1024 个描述符用光（CLOSE_WAIT 堆积）。
#if defined(PCLI_HAS_HYSTERIA2)
  if (sess->hy2 != 0) {
    delete sess->hy2;
    sess->hy2 = 0;
    sess->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (sess->hy2m != 0) {
    delete sess->hy2m;
    sess->hy2m = 0;
    sess->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (sess->hy2ml != 0) {
    delete sess->hy2ml;
    sess->hy2ml = 0;
    sess->lite_pending.clear();
    sess->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (sess->tcpmesh != 0) {
    delete sess->tcpmesh;
    sess->tcpmesh = 0;
    sess->tm_pending.clear();
    sess->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (sess->tuic != 0) {
    delete sess->tuic;
    sess->tuic = 0;
    sess->fd = net::kInvalidSocket;
  }
#endif
  if (sess->fd != net::kInvalidSocket) {
    net::CloseSocket(sess->fd);
    sess->fd = net::kInvalidSocket;
  }
  sess->dead = true;
}

/// 原地压掉 dead 会话。没有死项时什么都不做。
/// 以前每圈 Dispatch / Reap 都把整表 push_back 拷一遍（每条带十几个字符串、收发缓冲和
/// 最多 256 项的 UdpSeen），线线程一圈几百微秒，空转时吃满一核。
void DropDeadSess(std::vector<Sess>* all) {
  std::size_t w = 0;
  while (w < all->size() && !(*all)[w].dead) {
    ++w;
  }
  for (std::size_t i = w; i < all->size(); ++i) {
    if ((*all)[i].dead) {
      CloseSess(&(*all)[i]);
      continue;
    }
    std::swap((*all)[w], (*all)[i]);
    ++w;
  }
  if (w < all->size()) {
    all->erase(all->begin() + static_cast<std::ptrdiff_t>(w), all->end());
  }
}

/// 会话表满时腾位：先压掉死项，仍满就关掉最久没动静的一条（LRU）。
/// 以前满了直接丢新流：QUIC 每次换源端口，udp_timeout 300s 内很快攒到上限，
/// 之后新开的 YouTube/QUIC 流全被静默丢掉，只有重启才恢复。
/// 返回被淘汰的会话数（0 或 1）。
int MakeRoom(std::vector<Sess>* all, int max_sess) {
  if (all == 0 || static_cast<int>(all->size()) < max_sess) {
    return 0;
  }
  std::size_t w = 0;
  for (std::size_t i = 0; i < all->size(); ++i) {
    if ((*all)[i].dead) {
      CloseSess(&(*all)[i]);
      continue;
    }
    if (w != i) {
      (*all)[w] = (*all)[i];
    }
    ++w;
  }
  all->resize(w);
  if (static_cast<int>(all->size()) < max_sess || all->empty()) {
    return 0;
  }
  std::size_t old = 0;
  for (std::size_t i = 1; i < all->size(); ++i) {
    if ((*all)[i].last_ms < (*all)[old].last_ms) {
      old = i;
    }
  }
  CloseSess(&(*all)[old]);
  all->erase(all->begin() + static_cast<std::ptrdiff_t>(old));
  return 1;
}

int ReadSome(Sess* sess, std::uint8_t* buf, std::size_t n) {
#if defined(PCLI_HAS_ANYTLS)
  if (sess->anytls != 0 && sess->anytls_ready) {
    return sess->anytls->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (sess->tt != 0 && sess->tt_ready) {
    return sess->tt->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess->xhttp != 0 && sess->xhttp_ready) {
    return sess->xhttp->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (sess->gun != 0 && sess->gun_ready) {
    return sess->gun->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_WS)
  if (sess->ws != 0 && sess->ws_ready) {
    return sess->ws->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (sess->tls != 0) {
    return sess->tls->Read(buf, n);
  }
#endif
  const int got = net::Recv(sess->fd, buf, n);
  if (got > 0) {
    return got;
  }
  if (got == 0) {
    return 0;
  }
  const int err = net::LastSocketError();
  if (net::SocketWouldBlock(err) || net::SocketInterrupted(err)) {
    return -1;
  }
  return -2;
}

void FlushSess(Sess* sess) {
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (sess->tt != 0 && sess->tt_ready) {
    while (!sess->pending.empty()) {
      const int n = sess->tt->Write(&sess->pending[0], sess->pending.size());
      if (n > 0) {
        sess->pending.erase(sess->pending.begin(),
                            sess->pending.begin() + static_cast<std::ptrdiff_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      sess->dead = true;
      return;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (sess->anytls != 0 && sess->anytls_ready) {
    while (!sess->pending.empty()) {
      const int n = sess->anytls->Write(&sess->pending[0], sess->pending.size());
      if (n > 0) {
        sess->pending.erase(sess->pending.begin(),
                            sess->pending.begin() + static_cast<std::ptrdiff_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      sess->dead = true;
      return;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess->xhttp != 0 && sess->xhttp_ready) {
    while (!sess->pending.empty()) {
      const int n = sess->xhttp->Write(&sess->pending[0], sess->pending.size());
      if (n > 0) {
        sess->pending.erase(sess->pending.begin(),
                            sess->pending.begin() + static_cast<std::ptrdiff_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      sess->dead = true;
      return;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (sess->gun != 0 && sess->gun_ready) {
    while (!sess->pending.empty()) {
      const int n = sess->gun->Write(&sess->pending[0], sess->pending.size());
      if (n > 0) {
        sess->pending.erase(sess->pending.begin(),
                            sess->pending.begin() + static_cast<std::ptrdiff_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      sess->dead = true;
      return;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_WS)
  if (sess->ws != 0 && sess->ws_ready) {
    while (!sess->pending.empty()) {
      const int n = sess->ws->Write(&sess->pending[0], sess->pending.size());
      if (n > 0) {
        sess->pending.erase(sess->pending.begin(),
                            sess->pending.begin() + static_cast<std::ptrdiff_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      sess->dead = true;
      return;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (sess->gun_on && !sess->gun_ready) {
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess->xhttp_on && !sess->xhttp_ready) {
    return;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (sess->anytls_on && !sess->anytls_ready) {
    return;
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (sess->tt_on && !sess->tt_ready) {
    return;
  }
#endif
#if defined(PCLI_HAS_WS)
  if (sess->ws_on && !sess->ws_ready) {
    return;
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (sess->tls != 0) {
    while (!sess->pending.empty()) {
      const int n = sess->tls->Write(&sess->pending[0], sess->pending.size());
      if (n > 0) {
        sess->pending.erase(sess->pending.begin(),
                            sess->pending.begin() + static_cast<std::ptrdiff_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      sess->dead = true;
      return;
    }
    return;
  }
#endif
  while (sess->fd != net::kInvalidSocket && !sess->pending.empty()) {
    const int n = net::Send(sess->fd, &sess->pending[0], sess->pending.size());
    if (n > 0) {
      sess->pending.erase(sess->pending.begin(),
                          sess->pending.begin() + static_cast<std::ptrdiff_t>(n));
      continue;
    }
    const int err = net::LastSocketError();
    if (n < 0 && (net::SocketWouldBlock(err) || net::SocketInterrupted(err))) {
      return;
    }
    sess->dead = true;
    return;
  }
}

bool H2Buffered(const Sess* sess) {
#if defined(PCLI_HAS_GUN)
  if (sess->gun != 0 && sess->gun_ready && !sess->dead && sess->gun->Buffered()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess->xhttp != 0 && sess->xhttp_ready && !sess->dead && sess->xhttp->Buffered()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (sess->tls != 0 && !sess->dead && sess->tls->Pending()) {
    return true;
  }
#endif
  (void)sess;
  return false;
}

void PumpRead(Sess* sess, tun::Device* device) {
  unsigned char buf[2048];
  // gun / xhttp 缓冲里的字节不会再触发 POLLIN，见 tcp_direct 的 H2Buffered。
  for (int i = 0; i < 8 || H2Buffered(sess); ++i) {
    const int n = ReadSome(sess, buf, sizeof(buf));
    if (n == -1) {
      return;
    }
    if (n <= 0) {
      if (sess->vless_head != 0) {
        PCLI_LOG_WARN << "vless udp reply failed";  // 没给响应头就关了（UUID 不对等）
      }
      sess->dead = true;
      return;
    }
    sess->last_ms = NowMs();
#if defined(PCLI_HAS_ANYTLS)
    if (sess->anytls_on) {
      WriteUdp(device, *sess, buf, static_cast<std::size_t>(n));
      continue;
    }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
    if (sess->tt_on) {
      WriteUdp(device, *sess, buf, static_cast<std::size_t>(n));
      continue;
    }
#endif
    sess->inbound.insert(sess->inbound.end(), buf, buf + n);
#if defined(PCLI_HAS_VMESS)
    const bool ok = sess->vmess != 0
                        ? TakeVmess(sess, device)
                        : (sess->kind == "vless" ? TakeVless(sess, device)
                                                 : TakeTrojan(sess, device));
#else
    const bool ok = sess->kind == "vless" ? TakeVless(sess, device) : TakeTrojan(sess, device);
#endif
    if (!ok || sess->dead) {
      sess->dead = true;
      return;
    }
  }
}

#if defined(PCLI_HAS_PROXY)
bool AttachTls(Sess* sess) {
  sess->tls = new (std::nothrow) tls::Session();
  if (sess->tls == 0) {
    return false;
  }
  tls::Opts opt;
  opt.verify = !sess->tls_insecure;
  opt.sni = sess->sni;
  opt.reality_public_key = sess->reality_pbk;
  opt.reality_short_id = sess->reality_sid;
  opt.reality_fingerprint = sess->reality_fp;
  opt.ca_file = sess->ca;
#if defined(PCLI_GEMINI_MIXED) && defined(PCLI_HAS_WS)
  if (sess->ws_on) opt.alpn = "http/1.1";
#endif
#if defined(PCLI_HAS_GUN)
  if (sess->gun_on) {
    opt.alpn = "h2";
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (sess->tt_on) {
    opt.alpn = "h2";
  }
#endif
  return sess->tls->Open(sess->fd, opt);
}

void DriveTls(Sess* sess) {
  if (sess->tls == 0) {
    sess->dead = true;
    return;
  }
  if (!sess->tls_on) {
    return;
  }
  const int step = sess->tls->Handshake();
  if (step == 0) {
    return;
  }
  if (step < 0) {
    sess->dead = true;
    return;
  }
  LogUdp(sess, "tls ok");
#if defined(PCLI_HAS_VLESS)
  if (sess->vision != 0 && !sess->tls->Tls13()) {
    PCLI_LOG_WARN << "vless vision: outer tls is not 1.3";
    sess->dead = true;
    return;
  }
#endif
#if defined(PCLI_HAS_WS)
  if (sess->ws_on) {
    sess->state = kWs;
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (sess->gun_on) {
    sess->state = kGun;
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess->xhttp_on) {
    sess->state = kXhttp;
    return;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (sess->anytls_on) {
    sess->state = kAnytls;
    return;
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (sess->tt_on) {
    sess->state = kTrust;
    return;
  }
#endif
  sess->state = sess->need_reply ? kReply : kOpen;
  FlushSess(sess);
}
#endif

#if defined(PCLI_HAS_GUN)
bool AttachGun(Sess* sess) {
  if (sess->gun != 0) {
    return true;
  }
  sess->gun = new (std::nothrow) gun::Session();
  if (sess->gun == 0) {
    return false;
  }
  tls::Session* under = 0;
#if defined(PCLI_HAS_PROXY)
  under = sess->tls;
#endif
  if (!sess->gun->Open(sess->fd, under, sess->gun_service, sess->gun_host)) {
    delete sess->gun;
    sess->gun = 0;
    return false;
  }
  return true;
}

void DriveGun(Sess* sess) {
  if (sess->gun == 0 && !AttachGun(sess)) {
    sess->dead = true;
    return;
  }
  if (!sess->gun_ready) {
    const int step = sess->gun->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      sess->dead = true;
      return;
    }
    sess->gun_ready = true;
    LogUdp(sess, "grpc ok");
  }
  sess->state = sess->need_reply ? kReply : kOpen;
  FlushSess(sess);
}
#endif


#if defined(PCLI_HAS_XHTTP)
/// 在本线程的 XhttpPool 上开代理流；fd 换成它的 eventfd，直接进 kXhttp（TLS 在池里的连接上）。
bool OpenXhttp(Sess* sess) {
  XhttpPool* pool = XhttpPool::Current();
  sess->xhttp = new (std::nothrow) XhttpStream();
  if (pool == 0 || sess->xhttp == 0 || !sess->xhttp->Open(pool, sess->xhttp_dial)) {
    delete sess->xhttp;
    sess->xhttp = 0;
    return false;
  }
  sess->tls_on = false;
  sess->fd = sess->xhttp->Fd();
  sess->state = kXhttp;
  return true;
}

void DriveXhttp(Sess* sess) {
  if (sess->xhttp == 0) {
    sess->dead = true;
    return;
  }
  if (!sess->xhttp_ready) {
    const int step = sess->xhttp->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      sess->dead = true;
      return;
    }
    sess->xhttp_ready = true;
    LogUdp(sess, "xhttp ok");
  }
  sess->state = sess->need_reply ? kReply : kOpen;
  FlushSess(sess);
}
#endif



#if defined(PCLI_HAS_TRUSTTUNNEL)
bool AttachTrust(Sess* sess) {
  if (sess->tt != 0) return true;
  if (sess->tls == 0) return false;
  sess->tt = new (std::nothrow) trusttunnel::Session();
  if (sess->tt == 0) return false;
  if (!sess->tt->Open(sess->tls, sess->tt_user, sess->tt_pass, "", true, sess->src, sess->sport,
                      sess->dst, sess->dport)) {
    delete sess->tt;
    sess->tt = 0;
    return false;
  }
  Wipe(&sess->tt_pass);
  return true;
}

void DriveTrust(Sess* sess) {
  if (sess->tt == 0 && !AttachTrust(sess)) {
    sess->dead = true;
    return;
  }
  if (!sess->tt_ready) {
    const int step = sess->tt->Handshake();
    if (step == 0) return;
    if (step < 0) {
      sess->dead = true;
      return;
    }
    sess->tt_ready = true;
    LogUdp(sess, "trusttunnel ok");
  }
  sess->state = kOpen;
  FlushSess(sess);
}
#endif

#if defined(PCLI_HAS_ANYTLS)
bool AttachAnytls(Sess* sess) {
  if (sess->anytls != 0) {
    return true;
  }
  if (sess->tls == 0) {
    return false;
  }
  sess->anytls = new (std::nothrow) anytls::Session();
  if (sess->anytls == 0) {
    return false;
  }
  if (!sess->anytls->Open(sess->tls, sess->anytls_pass, sess->anytls_host, sess->anytls_port,
                          true)) {
    delete sess->anytls;
    sess->anytls = 0;
    return false;
  }
  Wipe(&sess->anytls_pass);
  return true;
}

void DriveAnytls(Sess* sess) {
  if (sess->anytls == 0 && !AttachAnytls(sess)) {
    sess->dead = true;
    return;
  }
  if (!sess->anytls_ready) {
    const int step = sess->anytls->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      sess->dead = true;
      return;
    }
    sess->anytls_ready = true;
    LogUdp(sess, "anytls ok");
  }
  sess->state = kOpen;
  FlushSess(sess);
}
#endif

#if defined(PCLI_HAS_WS)
bool AttachWs(Sess* sess) {
  if (sess->ws != 0) {
    return true;
  }
  sess->ws = new (std::nothrow) ws::Session();
  if (sess->ws == 0) {
    return false;
  }
  tls::Session* under = 0;
#if defined(PCLI_HAS_PROXY)
  under = sess->tls;
#endif
  if (!sess->ws->Open(sess->fd, under, sess->ws_path, sess->ws_host)) {
    delete sess->ws;
    sess->ws = 0;
    return false;
  }
  return true;
}

void DriveWs(Sess* sess) {
  if (sess->ws == 0 && !AttachWs(sess)) {
    sess->dead = true;
    return;
  }
  if (!sess->ws_ready) {
    const int step = sess->ws->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      sess->dead = true;
      return;
    }
    sess->ws_ready = true;
    LogUdp(sess, "ws ok");
  }
  sess->state = sess->need_reply ? kReply : kOpen;
  FlushSess(sess);
}
#endif

void OnConnected(Sess* sess) {
  int err = 0;
  net::SockLen len = sizeof(err);
  if (net::GetSocketOption(sess->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
    sess->dead = true;
    return;
  }
#if defined(PCLI_HAS_PROXY)
  if (sess->tls_on) {
    if (!AttachTls(sess)) {
      sess->dead = true;
      return;
    }
    sess->state = kTls;
    DriveTls(sess);
    return;
  }
#endif
#if defined(PCLI_HAS_WS)
  if (sess->ws_on) {
    sess->state = kWs;
    DriveWs(sess);
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (sess->gun_on) {
    sess->state = kGun;
    DriveGun(sess);
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess->xhttp_on) {
    sess->state = kXhttp;
    DriveXhttp(sess);
    return;
  }
#endif
  FlushSess(sess);
  if (sess->dead) {
    return;
  }
  if (!sess->pending.empty()) {
    return;
  }
  sess->state = sess->need_reply ? kReply : kOpen;
}

#if defined(PCLI_HAS_VMESS)
bool ReadVmessReply(Sess* sess, tun::Device* device) {
  if (!sess->pending.empty() || sess->vmess == 0) {
    return sess->vmess != 0;
  }
  std::uint8_t buf[2048];
  while (!sess->vmess->HeaderDone()) {
    const int n = ReadSome(sess, buf, sizeof(buf));
    if (n == -1) {
      return true;
    }
    if (n <= 0) {
      PCLI_LOG_WARN << "vmess udp reply failed";
      sess->dead = true;
      return false;
    }
    sess->inbound.insert(sess->inbound.end(), buf, buf + n);
    if (!TakeVmess(sess, device)) {
      return false;
    }
  }
  sess->need_reply = false;
  sess->state = kOpen;
  return !sess->dead;
}
#endif

#if defined(PCLI_HAS_HYSTERIA2)
/// HY2 逐包来源是 host:port，不解析 DNS；域名/v6 只回查本会话已联系的 IPv4 槽。
bool ParseHy2Peer(const std::string& addr, UdpPeer* peer) {
  const std::size_t colon = addr.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 == addr.size()) {
    return false;
  }
  unsigned port = 0;
  for (std::size_t i = colon + 1; i < addr.size(); ++i) {
    if (addr[i] < '0' || addr[i] > '9') {
      return false;
    }
    port = port * 10 + static_cast<unsigned>(addr[i] - '0');
    if (port > 65535) {
      return false;
    }
  }
  if (port == 0) {
    return false;
  }
  std::string host = addr.substr(0, colon);
  if (host[0] == '[') {
    if (!net::IsV6Literal(host)) {
      return false;
    }
    host = host.substr(1, host.size() - 2);
  } else {
    for (std::size_t i = 0; i < host.size(); ++i) {
      if (host[i] == ':' || host[i] == '[' || host[i] == ']' ||
          static_cast<unsigned char>(host[i]) <= 32) {
        return false;
      }
    }
  }
  in_addr ip;
  if (::inet_pton(AF_INET, host.c_str(), &ip) == 1) {
    peer->addr = ip.s_addr;
  } else {
    peer->domain = host;
  }
  peer->port = static_cast<std::uint16_t>(port);
  return true;
}

/// QUIC 推进只走 Pool::DriveAll。这里只把已入队的数据报写回 TUN。
/// 以前每条 UDP 会话都 Drive() 一次共享 QUIC，几百条流时把 poll 打成忙等。
void DriveHy2(Sess* sess, tun::Device* device) {
  if (sess->hy2 == 0 || sess->hy2->Failed()) {
    sess->dead = true;
    return;
  }
  if (!sess->hy2->Ready()) {
    return;
  }
  if (sess->state != kOpen) {
    sess->state = kOpen;
    LogUdp(sess, "hy2 ok");
  }
  unsigned char buf[1472];
  for (;;) {
    std::string addr;
    const int n = sess->hy2->RecvDatagram(buf, sizeof(buf), &addr);
    if (n == 0) {
      break;
    }
    if (n < 0) {
      continue;
    }
    UdpPeer reply;
    if (!ParseHy2Peer(addr, &reply)) {
      continue;
    }
    ReplyBits bits = {};
    bits.data = buf;
    bits.n = static_cast<std::size_t>(n);
    if (DeliverReply(sess, device, reply, bits)) {
      sess->last_ms = NowMs();
    }
  }
}
#endif

#if defined(PCLI_HAS_HY2MESH)
void DriveHy2m(Sess* sess, tun::Device* device) {
  if (sess->hy2m == 0 || sess->hy2m->Failed()) {
    sess->dead = true;
    return;
  }
  if (!sess->hy2m->Ready()) {
    return;
  }
  if (sess->state != kOpen) {
    sess->state = kOpen;
    LogUdp(sess, "hy2m ok");
  }
  unsigned char buf[1472];
  for (;;) {
    const int n = sess->hy2m->RecvDatagram(buf, sizeof(buf));
    if (n <= 0) {
      break;
    }
    WriteUdp(device, *sess, buf, static_cast<std::size_t>(n));
    sess->last_ms = NowMs();
  }
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
void DriveHy2ml(Sess* sess, tun::Device* device) {
  if (sess->hy2ml == 0 || sess->hy2ml->Failed()) {
    sess->dead = true;
    return;
  }
  if (sess->state != kOpen && LiteOpenExpired(*sess, LiteClock::now())) {
    LogUdp(sess, "hy2meshlite open timeout");
    sess->dead = true;
    return;
  }
  if (!sess->hy2ml->Ready()) {
    return;
  }
  if (sess->state != kOpen) {
    sess->state = kOpen;
    LogUdp(sess, "hy2ml ok");
  }
  FlushLite(sess, [sess](const std::vector<std::uint8_t>& p) { return SendLite(sess, p); });
  std::string rhost;
  std::uint16_t rport = 0;
  std::vector<std::uint8_t> payload;
  for (int i = 0; i < kLiteRecvBurst && sess->hy2ml->Recv(&rhost, &rport, &payload); ++i) {
    if (DeliverLiteReply(*sess, device, rhost, rport, payload)) {
      sess->last_ms = NowMs();
    }
  }
}
#endif

#if defined(PCLI_HAS_TCPMESH)
void DriveTcpMesh(Sess* sess, tun::Device* device) {
  if (sess->tcpmesh == 0 || sess->tcpmesh->Failed()) {
    sess->dead = true;
    return;
  }
  if (sess->state != kOpen && TcpMeshOpenExpired(*sess, LiteClock::now())) {
    LogUdp(sess, "tcpmesh open timeout");
    sess->dead = true;
    return;
  }
  if (!sess->tcpmesh->Ready()) {
    return;
  }
  if (sess->state != kOpen) {
    sess->state = kOpen;
    LogUdp(sess, "tcpmesh ok");
  }
  FlushTcpMesh(sess, [sess](const std::vector<std::uint8_t>& p) { return SendTcpMesh(sess, p); });
  std::string rhost;
  std::uint16_t rport = 0;
  std::vector<std::uint8_t> payload;
  for (int i = 0; i < kLiteRecvBurst && sess->tcpmesh->Recv(&rhost, &rport, &payload); ++i) {
    if (DeliverTcpMeshReply(*sess, device, rhost, rport, payload)) {
      sess->last_ms = NowMs();
    }
  }
}
#endif

#if defined(PCLI_HAS_TUIC)
/// 同 DriveHy2：共享 QUIC 只由 Pool::DriveAll 推进。
void DriveTuic(Sess* sess, tun::Device* device) {
  if (sess->tuic == 0 || sess->tuic->Failed()) {
    sess->dead = true;
    return;
  }
  if (!sess->tuic->Ready()) {
    return;
  }
  if (sess->state != kOpen) {
    sess->state = kOpen;
    LogUdp(sess, "tuic ok");
  }
  unsigned char buf[1472];
  for (int i = 0; i < 8; ++i) {
    const int n = sess->tuic->RecvDatagram(buf, sizeof(buf));
    if (n == 0) {
      break;
    }
    if (n < 0) {
      continue;
    }
    WriteUdp(device, *sess, buf, static_cast<std::size_t>(n));
    sess->last_ms = NowMs();
  }
}
#endif

void OnSess(Sess* sess, short rev, tun::Device* device) {
#if defined(PCLI_HAS_HYSTERIA2)
  if (sess->hy2 != 0) {
    DriveHy2(sess, device);
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (sess->hy2m != 0) {
    DriveHy2m(sess, device);
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (sess->tuic != 0) {
    DriveTuic(sess, device);
    return;
  }
#endif
  // last_ms 只在真有收发时刷新（SendExisting / PumpRead）。这里每个 poll 事件都刷，
  // 空转的会话会把自己永远留在表里。
  if (sess->state == kConn && (rev & POLLOUT) != 0) {
    OnConnected(sess);
  }
  if (sess->dead) {
    return;
  }
#if defined(PCLI_HAS_PROXY)
  if (sess->state == kTls && (rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
    DriveTls(sess);
  }
#endif
#if defined(PCLI_HAS_WS)
  if (sess->state == kWs && (rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
    DriveWs(sess);
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (sess->state == kGun && (rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
    DriveGun(sess);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess->state == kXhttp && (rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
    DriveXhttp(sess);
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (sess->state == kAnytls && (rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
    DriveAnytls(sess);
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (sess->state == kTrust && (rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
    DriveTrust(sess);
  }
#endif
  if (sess->dead) {
    return;
  }
  if (!sess->pending.empty() && sess->state != kConn && sess->state != kWs &&
      sess->state != kGun && sess->state != kXhttp && sess->state != kAnytls && sess->state != kTrust &&
      (rev & (POLLOUT | POLLIN)) != 0) {
    FlushSess(sess);
  }
#if defined(PCLI_HAS_VMESS)
  // 只有 VMess 还用 kReply（首包已发，等响应头解出来再收）
  if (sess->state == kReply && sess->vmess != 0 &&
      (rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
    ReadVmessReply(sess, device);
  }
#endif
  if (sess->state == kOpen && (rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
    PumpRead(sess, device);
  }
}

short SessEvents(const Sess& sess) {
#if defined(PCLI_HAS_HYSTERIA2)
  if (sess.hy2 != 0) {
    short ev = POLLIN;
    if (sess.hy2->WantWrite()) {
      ev = static_cast<short>(ev | POLLOUT);
    }
    return ev;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (sess.hy2m != 0) {
    return POLLIN;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (sess.tuic != 0) {
    short ev = POLLIN;
    if (sess.tuic->WantWrite()) {
      ev = static_cast<short>(ev | POLLOUT);
    }
    return ev;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess.xhttp != 0) {
    return POLLIN;  // eventfd 永远可写：握手推进、可读、发送窗口放开都会置位
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (sess.tt_on && sess.state == kTrust) {
    if (sess.tt != 0 && sess.tt->WantWrite()) {
      return POLLOUT;
    }
    return static_cast<short>(POLLIN | POLLOUT);
  }
  if (sess.tt != 0 && sess.tt_ready && sess.state != kConn) {
    if (!sess.pending.empty() || sess.tt->WantWrite()) {
      return POLLOUT;
    }
    return POLLIN;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (sess.anytls_on && sess.state == kAnytls) {
    if (sess.anytls != 0 && sess.anytls->WantWrite()) {
      return POLLOUT;
    }
    return static_cast<short>(POLLIN | POLLOUT);
  }
  if (sess.anytls != 0 && sess.anytls_ready && sess.state != kConn) {
    if (!sess.pending.empty() || sess.anytls->WantWrite()) {
      return POLLOUT;
    }
    return POLLIN;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (sess.gun_on && sess.state == kGun) {
    if (sess.gun != 0 && sess.gun->WantWrite()) {
      return POLLOUT;
    }
    return static_cast<short>(POLLIN | POLLOUT);
  }
  if (sess.gun != 0 && sess.gun_ready && sess.state != kConn) {
    if (sess.state == kReply) {
      return sess.gun->WantWrite() ? POLLOUT : POLLIN;
    }
    if (!sess.pending.empty() || sess.gun->WantWrite()) {
      return POLLOUT;
    }
    return POLLIN;
  }
#endif
#if defined(PCLI_HAS_WS)
  if (sess.ws_on && sess.state == kWs) {
    if (sess.ws != 0 && sess.ws->WantWrite()) {
      return POLLOUT;
    }
    return static_cast<short>(POLLIN | POLLOUT);
  }
  if (sess.ws != 0 && sess.ws_ready && sess.state != kConn) {
    if (sess.state == kReply) {
      return sess.ws->WantWrite() ? POLLOUT : POLLIN;
    }
    if (!sess.pending.empty() || sess.ws->WantWrite()) {
      return POLLOUT;
    }
    return POLLIN;
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (sess.tls != 0 && sess.state != kConn
#if defined(PCLI_HAS_ANYTLS)
      && !(sess.anytls_ready || sess.state == kAnytls)
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
      && !(sess.tt_ready || sess.state == kTrust)
#endif
  ) {
    // 握手中只看 TLS 自己要不要写。pending 里排着的数据报要等握手完才能发，
    // 这时挂 POLLOUT 会让已连上的 TCP 一直可写，服务端不回 ServerHello 就空转一核。
    if (sess.state == kTls || sess.state == kReply) {
      return sess.tls->WantWrite() ? POLLOUT : POLLIN;
    }
    if (!sess.pending.empty() || sess.tls->WantWrite()) {
      return POLLOUT;
    }
    return POLLIN;
  }
#endif
  short ev = 0;
  if (sess.state == kConn || !sess.pending.empty()) {
    ev = static_cast<short>(ev | POLLOUT);
  }
  if (sess.state == kOpen || sess.state == kReply) {
    ev = static_cast<short>(ev | POLLIN);
  }
  return ev;
}

}  // namespace

#if defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || \
    defined(PCLI_HAS_TCPMESH)
static std::string Hy2Host(const Sess& sess) {
  if (!sess.domain.empty()) {
    return sess.domain;
  }
  char ip[INET_ADDRSTRLEN];
  in_addr addr;
  addr.s_addr = sess.dst;
  if (::inet_ntop(AF_INET, &addr, ip, sizeof(ip)) == 0) {
    return std::string();
  }
  return std::string(ip);
}
#endif

#if defined(PCLI_HAS_HYSTERIA2)
bool OpenHy2(Sess* sess, const route::Proxy& proxy, const std::string& egress,
             hy2::Pool* pool) {
  const std::string host = Hy2Host(*sess);
  if (host.empty() || pool == 0) {
    return false;
  }
  hy2::Cfg cfg;
  cfg.auth = proxy.password;
  cfg.obfs_password = proxy.obfs_password;
  cfg.mpq = proxy.mpq;
  cfg.mpq_upstream = proxy.mpq_upstream;
  cfg.rx_bps = proxy.rx_bps;
  cfg.tx_bps = proxy.tx_bps;
  cfg.cc = proxy.cc;
  cfg.sni = proxy.sni;
  cfg.ca_file = proxy.ca_file;
  cfg.insecure = proxy.insecure;
  cfg.egress = egress;
  cfg.server_be = proxy.server_be;
  cfg.port = proxy.port;
  cfg.conns = proxy.conns;
  cfg.ports = proxy.ports;
  cfg.hop_ports = proxy.hop_ports;
  cfg.hop_s = proxy.hop_s;
  cfg.hop_relay = proxy.hop_relay;
  cfg.lan_src_be = sess->src;
  cfg.lan_sport = sess->sport;
  hy2::Link* link = pool->OpenUdp(cfg, host, sess->dport);
  Wipe(&cfg.auth);
  Wipe(&cfg.obfs_password);
  if (link == 0) {
    return false;
  }
  sess->hy2 = link;
  sess->fd = link->Fd();
  return sess->fd != net::kInvalidSocket;
}

bool StartHy2(Sess* sess, route::Proxy* proxy, const std::string& egress,
              const std::vector<std::uint8_t>& payload, hy2::Pool* pool) {
  if (!OpenHy2(sess, *proxy, egress, pool)) {
    Wipe(&proxy->password);
    Wipe(&proxy->obfs_password);
    CloseSess(sess);
    LogUdp(sess, "hysteria2 dial failed");
    return false;
  }
  Wipe(&proxy->password);
  Wipe(&proxy->obfs_password);
  if (!payload.empty() && sess->hy2->SendDatagram(&payload[0], payload.size()) < 0) {
    CloseSess(sess);
    LogUdp(sess, "hysteria2 dial failed");
    return false;
  }
  return true;
}
#endif

#if defined(PCLI_HAS_HY2MESH)
bool OpenHy2m(Sess* sess, const route::Proxy& proxy, const std::string& egress,
              hy2m::Pool* pool) {
  const std::string host = Hy2Host(*sess);
  if (host.empty() || pool == 0) {
    return false;
  }
  hy2m::Cfg cfg;
  cfg.auth = proxy.password;
  cfg.sni = proxy.sni;
  cfg.ca_file = proxy.ca_file;
  cfg.insecure = proxy.insecure;
  cfg.egress = egress;
  cfg.server_be = proxy.server_be;
  cfg.port = proxy.port;
  cfg.ports = proxy.ports;
  cfg.paths = proxy.paths;
  cfg.paths_up = proxy.paths_up;
  cfg.paths_down = proxy.paths_down;
  cfg.flow_paths = proxy.flow_paths;
  cfg.transport_mode = proxy.transport_mode;
  cfg.relay_ports = proxy.relay_ports;
  cfg.sessions = proxy.hy2m_sessions;
  cfg.mp = proxy.mesh_mp;
  cfg.hop_us = proxy.hop_s > 0 ? static_cast<std::uint64_t>(proxy.hop_s) * 1000000ull : 0;
  cfg.obfs = proxy.obfs_password;
  cfg.alpn = proxy.alpn;
  cfg.cc = proxy.cc;
  cfg.rx_bps = proxy.rx_bps;
  cfg.tx_bps = proxy.tx_bps;
  for (std::size_t i = 0; i < proxy.mesh_up.size(); ++i) {
    hy2m::Dest d;
    d.ip_be = proxy.mesh_up[i].ip_be;
    d.port = proxy.mesh_up[i].port;
    cfg.up.push_back(d);
  }
  for (std::size_t i = 0; i < proxy.mesh_down.size(); ++i) {
    hy2m::Dest d;
    d.ip_be = proxy.mesh_down[i].ip_be;
    d.port = proxy.mesh_down[i].port;
    cfg.down.push_back(d);
  }
  hy2m::Link* link = pool->OpenUdp(cfg, host, sess->dport);
  Wipe(&cfg.auth);
  Wipe(&cfg.obfs);
  if (link == 0) {
    return false;
  }
  sess->hy2m = link;
  sess->fd = link->Fd();
  return sess->fd != net::kInvalidSocket;
}

bool StartHy2m(Sess* sess, route::Proxy* proxy, const std::string& egress,
               const std::vector<std::uint8_t>& payload, hy2m::Pool* pool) {
  if (!OpenHy2m(sess, *proxy, egress, pool)) {
    Wipe(&proxy->password);
    CloseSess(sess);
    LogUdp(sess, "hysteria2mesh dial failed");
    return false;
  }
  Wipe(&proxy->password);
  Wipe(&proxy->obfs_password);
  if (!payload.empty() && sess->hy2m->SendDatagram(&payload[0], payload.size()) < 0) {
    CloseSess(sess);
    LogUdp(sess, "hysteria2mesh dial failed");
    return false;
  }
  return true;
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
bool StartHy2ml(Sess* sess, route::Proxy* proxy, const std::string& egress,
                const std::vector<std::uint8_t>& payload, hy2ml::Pool* pool) {
  if (pool == 0 || proxy->type != "hy2meshlite") {
    Wipe(&proxy->password);
    CloseSess(sess);
    LogUdp(sess, "hy2meshlite dial failed");
    return false;
  }
  hy2ml::Cfg cfg;
  cfg.auth = proxy->password;
  cfg.egress = egress;
  cfg.server_be = proxy->server_be;
  cfg.port = proxy->port;
  cfg.paths = proxy->paths;
  cfg.paths_up = proxy->paths_up;
  cfg.paths_down = proxy->paths_down;
  cfg.sessions = proxy->hy2m_sessions;
  cfg.hop_us = proxy->hop_s > 0 ? static_cast<std::uint64_t>(proxy->hop_s) * 1000000ull : 0;
  cfg.fec_auto = proxy->mesh_fec;
  for (std::size_t i = 0; i < proxy->mesh_up.size(); ++i) {
    hy2ml::Dest d;
    d.ip_be = proxy->mesh_up[i].ip_be;
    d.port = proxy->mesh_up[i].port;
    cfg.up.push_back(d);
  }
  for (std::size_t i = 0; i < proxy->mesh_down.size(); ++i) {
    hy2ml::Dest d;
    d.ip_be = proxy->mesh_down[i].ip_be;
    d.port = proxy->mesh_down[i].port;
    cfg.down.push_back(d);
  }
  hy2ml::UdpSession* us = pool->OpenUdp(cfg);
  Wipe(&proxy->password);
  Wipe(&cfg.auth);
  if (us == 0) {
    CloseSess(sess);
    LogUdp(sess, "hy2meshlite dial failed");
    return false;
  }
  sess->hy2ml = us;
  sess->lite_host = Hy2Host(*sess);
  ParseLiteIp(sess->lite_host, &sess->lite_peer_be);
  sess->lite_open_until = LiteClock::now() + std::chrono::milliseconds(kOpenTimeoutMs);
  QueueLite(sess, payload);
  return !sess->dead;
}
#endif

#if defined(PCLI_HAS_TCPMESH)
bool StartTcpMesh(Sess* sess, route::Proxy* proxy, const std::string& egress,
                  const std::vector<std::uint8_t>& payload, tcpmesh::Pool* pool) {
  if (pool == 0 || proxy->type != "tcpmesh") {
    Wipe(&proxy->tcpmesh_cfg.auth);
    CloseSess(sess);
    LogUdp(sess, "tcpmesh dial failed");
    return false;
  }
  tcpmesh::ClientCfg cfg = proxy->tcpmesh_cfg;
  if (cfg.egress.empty()) {
    cfg.egress = egress;
  }
  tcpmesh::UdpSession* us = pool->OpenUdp(cfg);
  Wipe(&proxy->tcpmesh_cfg.auth);
  Wipe(&cfg.auth);
  if (us == 0) {
    CloseSess(sess);
    LogUdp(sess, "tcpmesh dial failed");
    return false;
  }
  sess->tcpmesh = us;
  sess->tm_host = Hy2Host(*sess);
  ParseLiteIp(sess->tm_host, &sess->tm_peer_be);
  sess->tm_open_until = LiteClock::now() + std::chrono::milliseconds(kOpenTimeoutMs);
  QueueTcpMesh(sess, payload);
  return !sess->dead;
}
#endif

#if defined(PCLI_HAS_TUIC)
std::string TuicHost(const Sess& sess) {
  if (!sess.domain.empty()) {
    return sess.domain;
  }
  char ip[INET_ADDRSTRLEN];
  in_addr addr;
  addr.s_addr = sess.dst;
  if (::inet_ntop(AF_INET, &addr, ip, sizeof(ip)) == 0) {
    return std::string();
  }
  return std::string(ip);
}

bool OpenTuic(Sess* sess, const route::Proxy& proxy, const std::string& egress,
              tuic::Pool* pool) {
  const std::string host = TuicHost(*sess);
  if (host.empty() || pool == 0) {
    return false;
  }
  tuic::Cfg cfg;
  cfg.uuid = proxy.uuid;
  cfg.mpq = proxy.mpq;
  cfg.mpq_upstream = proxy.mpq_upstream;
  cfg.password = proxy.password;
  cfg.sni = proxy.sni;
  cfg.ca_file = proxy.ca_file;
  cfg.alpn = proxy.alpn;
  cfg.insecure = proxy.insecure;
  cfg.egress = egress;
  cfg.server_be = proxy.server_be;
  cfg.port = proxy.port;
  cfg.udp_mode = (proxy.method == "quic") ? 1 : 0;
  cfg.conns = proxy.conns;
  cfg.ports = proxy.ports;
  cfg.lan_src_be = sess->src;
  cfg.lan_sport = sess->sport;
  tuic::Link* link = pool->OpenUdp(cfg, host, sess->dport);
  Wipe(&cfg.password);
  Wipe(&cfg.uuid);
  if (link == 0) {
    return false;
  }
  sess->tuic = link;
  sess->fd = link->Fd();
  return sess->fd != net::kInvalidSocket;
}

bool StartTuic(Sess* sess, route::Proxy* proxy, const std::string& egress,
               const std::vector<std::uint8_t>& payload, tuic::Pool* pool) {
  if (!OpenTuic(sess, *proxy, egress, pool)) {
    Wipe(&proxy->password);
    Wipe(&proxy->uuid);
    CloseSess(sess);
    LogUdp(sess, "tuic dial failed");
    return false;
  }
  Wipe(&proxy->password);
  Wipe(&proxy->uuid);
  if (!payload.empty() && sess->tuic->SendDatagram(&payload[0], payload.size()) < 0) {
    CloseSess(sess);
    LogUdp(sess, "tuic dial failed");
    return false;
  }
  return true;
}
#endif

bool UdpTunnel::Handle(const UdpGram& gram, const route::Decision& decision) {
  if (impl_ == 0) {
    return false;
  }
  if (decision.type != "trojan" && decision.type != "vless" && decision.type != "vmess" &&
      decision.type != "hysteria2" && decision.type != "hysteria2mesh" &&
      decision.type != "hy2meshlite" && decision.type != "tcpmesh" &&
      decision.type != "tuic" &&
      decision.type != "anytls" && decision.type != "trusttunnel") {
    return false;
  }
#if !defined(PCLI_HAS_HYSTERIA2)
  if (decision.type == "hysteria2") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_HY2MESH)
  if (decision.type == "hysteria2mesh") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_HY2MESHLITE)
  if (decision.type == "hy2meshlite") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_TCPMESH)
  if (decision.type == "tcpmesh") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_TUIC)
  if (decision.type == "tuic") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_VMESS)
  if (decision.type == "vmess") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_TROJAN)
  if (decision.type == "trojan") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_VLESS)
  if (decision.type == "vless") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_ANYTLS)
  if (decision.type == "anytls") {
    return false;
  }
#endif
#if !defined(PCLI_HAS_TRUSTTUNNEL)
  if (decision.type == "trusttunnel") {
    return false;
  }
#endif
  if (gram.payload.size() > kMaxPayload || gram.dport == 0) {
    return true;
  }
  // QUIC 套进 hy2/tuic 数据报：外层丢包原样传给内层 QUIC，200ms RTT + 1.5% 丢包时
  // HTTP/3 只有 ~0.1MB/s（同条件 TCP 走流 3.3MB/s）。丢掉后浏览器回落 TCP。
  if (gram.dport == 443 && impl_->route != 0 && impl_->route->BlockQuic()) {
    ++impl_->quic_blocked;
    if (impl_->quic_blocked == 1 || impl_->quic_blocked % 10000 == 0) {
      PCLI_LOG_WARN << "udp/443 blocked (block_quic) n=" << impl_->quic_blocked;
    }
    return true;
  }
  const UdpPeer dest = PeerOf(gram, decision);
#if defined(PCLI_HAS_HY2MESHLITE)
  if (decision.type == "hy2meshlite" && !decision.allow) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (decision.type == "tcpmesh" && !decision.allow) {
    return true;
  }
#endif
  Want want;
  want.gram = &gram;
  want.kind = &decision.type;
  want.via = &decision.outbound;
  want.map_mode = UdpMapMode(impl_->route);
  Sess* found = FindSess(&impl_->sess, want);
  if (found != 0) {
    SendExisting(found, gram, dest);
    return true;
  }
#if defined(PCLI_HAS_HY2MESHLITE)
  if (decision.type == "hy2meshlite") {
    const std::string host = dest.domain.empty() ? net::Dotted4(dest.addr) : dest.domain;
    std::uint32_t ip = 0;
    const bool literal = ParseLiteIp(host, &ip);
    if (dest.addr == 0 || !LiteHostOk(host) || (literal && !LiteUnicast(ip)) ||
        !LitePayloadFits(host, literal, gram.payload.size()) ||
        (impl_->route != 0 && impl_->route->IsFakeIp(dest.addr) && dest.domain.empty())) {
      return true;
    }
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (decision.type == "tcpmesh") {
    const std::string host = dest.domain.empty() ? net::Dotted4(dest.addr) : dest.domain;
    std::uint32_t ip = 0;
    const bool literal = ParseLiteIp(host, &ip);
    if (dest.addr == 0 || !LiteHostOk(host) || (literal && !LiteUnicast(ip)) ||
        !TcpMeshPayloadFits(host, gram.payload.size()) ||
        (impl_->route != 0 && impl_->route->IsFakeIp(dest.addr) && dest.domain.empty())) {
      return true;
    }
  }
#endif
  if (MakeRoom(&impl_->sess, impl_->max_sess) > 0) {
    ++impl_->evicted;
    if (impl_->evicted == 1 || impl_->evicted % 1000 == 0) {
      PCLI_LOG_WARN << "udp tunnel full max=" << impl_->max_sess << " evicted=" << impl_->evicted
                    << " (lru)";
    }
  }
  route::Proxy proxy;
  if (impl_->route == 0 || !impl_->route->FindProxy(decision.outbound, &proxy)) {
    Sess tmp;
    tmp.src = gram.src;
    tmp.dst = gram.dst;
    tmp.sport = gram.sport;
    tmp.dport = gram.dport;
    tmp.domain = gram.domain.empty() ? decision.domain : gram.domain;
    LogUdp(&tmp, decision.type + " dial failed");
    return true;
  }
#if defined(_WIN32)
  if (decision.type == "hysteria2" &&
      ((ntohl(proxy.server_be) & 0xfffe0000u) == 0xc6120000u ||
       impl_->route->IsFakeIp(proxy.server_be))) {
    Wipe(&proxy.password);
    Wipe(&proxy.obfs_password);
    PCLI_LOG_WARN << "udp hysteria2 rejected fake-ip proxy endpoint";
    return true;
  }
#endif
  Sess sess;
  sess.src = gram.src;
  sess.dst = gram.dst;
  sess.sport = gram.sport;
  sess.dport = gram.dport;
  sess.kind = decision.type;
  sess.domain = dest.domain;
  sess.tls_on = proxy.tls;
  sess.tls_insecure = proxy.insecure;
  sess.sni = proxy.sni;
  sess.ca = proxy.ca_file;
  sess.reality_pbk = proxy.reality_pbk;
  sess.reality_sid = proxy.reality_sid;
  sess.reality_fp = proxy.reality_fp;
#if defined(PCLI_HAS_WS)
  sess.ws_on = proxy.network == "ws";
  sess.ws_path = proxy.path.empty() ? std::string("/") : proxy.path;
  sess.ws_host = proxy.host.empty() ? proxy.sni : proxy.host;
  if (sess.ws_host.empty()) {
    char ip[INET_ADDRSTRLEN];
    in_addr a;
    a.s_addr = proxy.server_be;
    if (::inet_ntop(AF_INET, &a, ip, sizeof(ip)) != 0) {
      sess.ws_host = ip;
    }
  }
#endif
#if defined(PCLI_HAS_GUN)
  sess.gun_on = proxy.network == "grpc";
  sess.gun_service = proxy.path.empty() ? std::string("GunService") : proxy.path;
  sess.gun_host = proxy.host.empty() ? proxy.sni : proxy.host;
  if (sess.gun_host.empty()) {
    char ip[INET_ADDRSTRLEN];
    in_addr a;
    a.s_addr = proxy.server_be;
    if (::inet_ntop(AF_INET, &a, ip, sizeof(ip)) != 0) {
      sess.gun_host = ip;
    }
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  sess.xhttp_on = proxy.network == "xhttp" && proxy.xhttp_opts;
  if (sess.xhttp_on) {
    XhttpEndpoint& ep = sess.xhttp_dial.up;
    ep.server_be = proxy.server_be;
    ep.port = proxy.port;
    ep.tls = proxy.tls;
    ep.insecure = proxy.insecure;
    ep.sni = proxy.sni;
    ep.ca_file = proxy.ca_file;
    ep.reality_pbk = proxy.reality_pbk;
    ep.reality_sid = proxy.reality_sid;
    ep.reality_fp = proxy.reality_fp;
    sess.xhttp_dial.egress = impl_->egress;
    sess.xhttp_dial.mode = xhttp::ModeOf(proxy.xhttp_mode);
    sess.xhttp_dial.opts = proxy.xhttp_opts;
    // ipPool 亲和：同一客户端源 IP 访问同一域名固定走同一个 CDN IP。
    sess.xhttp_dial.affinity = XhttpAffinityKey(sess.src, sess.domain, sess.dst);
  }
#endif
  sess.last_ms = NowMs();
  sess.born_ms = sess.last_ms;
  ArmSess(&sess, dest, decision, impl_->route);
#if defined(PCLI_HAS_HYSTERIA2)
  if (decision.type == "hysteria2") {
    if (!StartHy2(&sess, &proxy, impl_->egress, gram.payload, impl_->hy2_pool)) {
      return true;
    }
    impl_->sess.push_back(sess);
    LogUdp(&sess, "via hysteria2");
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (decision.type == "hysteria2mesh") {
    if (!StartHy2m(&sess, &proxy, impl_->egress, gram.payload, impl_->hy2m_pool)) {
      return true;
    }
    impl_->sess.push_back(sess);
    LogUdp(&sess, "via hysteria2mesh");
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (decision.type == "hy2meshlite") {
    if (!StartHy2ml(&sess, &proxy, impl_->egress, gram.payload, impl_->hy2ml_pool)) {
      return true;
    }
    LogUdp(&sess, "via hy2meshlite");
    impl_->sess.push_back(std::move(sess));
    return true;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (decision.type == "tcpmesh") {
    if (!StartTcpMesh(&sess, &proxy, impl_->egress, gram.payload, impl_->tcpmesh_pool)) {
      return true;
    }
    LogUdp(&sess, "via tcpmesh");
    impl_->sess.push_back(std::move(sess));
    return true;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (decision.type == "tuic") {
    if (!StartTuic(&sess, &proxy, impl_->egress, gram.payload, impl_->tuic_pool)) {
      return true;
    }
    impl_->sess.push_back(sess);
    LogUdp(&sess, "via tuic");
    return true;
  }
#endif

#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (decision.type == "trusttunnel") {
    sess.tt_on = true;
    sess.tls_on = true;
    sess.tt_user = proxy.username;
    sess.tt_pass = proxy.password;
    Wipe(&proxy.password);
    if (!QueueFrame(&sess, dest, gram.payload)) {
      CloseSess(&sess);
      LogUdp(&sess, "trusttunnel dial failed");
      return true;
    }
    sess.fd = ConnectOut(proxy.server_be, proxy.port, impl_->egress);
    if (sess.fd == net::kInvalidSocket) {
      CloseSess(&sess);
      LogUdp(&sess, "trusttunnel dial failed");
      return true;
    }
    impl_->sess.push_back(sess);
    LogUdp(&sess, "via trusttunnel");
    return true;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (decision.type == "anytls") {
    sess.anytls_on = true;
    sess.tls_on = true;
    sess.anytls_pass = proxy.password;
    if (!sess.domain.empty()) {
      sess.anytls_host = sess.domain;
    } else {
      char ip[INET_ADDRSTRLEN];
      in_addr a;
      a.s_addr = sess.dst;
      if (::inet_ntop(AF_INET, &a, ip, sizeof(ip)) == 0) {
        Wipe(&proxy.password);
        LogUdp(&sess, "anytls dial failed");
        return true;
      }
      sess.anytls_host = ip;
    }
    sess.anytls_port = sess.dport;
    Wipe(&proxy.password);
    if (!QueueFrame(&sess, dest, gram.payload)) {
      CloseSess(&sess);
      LogUdp(&sess, "anytls dial failed");
      return true;
    }
    sess.fd = ConnectOut(proxy.server_be, proxy.port, impl_->egress);
    if (sess.fd == net::kInvalidSocket) {
      CloseSess(&sess);
      LogUdp(&sess, "anytls dial failed");
      return true;
    }
    impl_->sess.push_back(sess);
    LogUdp(&sess, "via anytls");
    return true;
  }
#endif
  const bool header_ok = BuildHeader(&sess, proxy);
  Wipe(&proxy.password);
  if (!header_ok) {
    CloseSess(&sess);
    LogUdp(&sess, decision.type + " dial failed");
    return true;
  }
  if (!QueueFrame(&sess, dest, gram.payload)) {
    CloseSess(&sess);
    LogUdp(&sess, decision.type + " dial failed");
    return true;
  }
#if defined(PCLI_HAS_XHTTP)
  if (sess.xhttp_on) {
    if (!OpenXhttp(&sess)) {
      CloseSess(&sess);
      LogUdp(&sess, decision.type + " dial failed");
      return true;
    }
  } else
#endif
  sess.fd = ConnectOut(proxy.server_be, proxy.port, impl_->egress);
  if (sess.fd == net::kInvalidSocket) {
    CloseSess(&sess);
    LogUdp(&sess, decision.type + " dial failed");
    return true;
  }
  impl_->sess.push_back(sess);
  std::string ev("via ");
  ev += decision.type;
  if (sess.tls_on) {
    ev += " tls";
  }
#if defined(PCLI_HAS_WS)
  if (sess.ws_on) {
    ev += " ws";
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (sess.gun_on) {
    ev += " grpc";
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (sess.xhttp_on) {
    ev += " xhttp";
  }
#endif
  LogUdp(&sess, ev);
  return true;
}

void UdpTunnel::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (impl_ == 0 || pfds == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    const Sess& sess = impl_->sess[i];
    if (sess.fd == net::kInvalidSocket || sess.dead) {
      continue;
    }
    // hy2/tuic 的 UDP 套接字只由 Pool::AppendPoll 挂一次。每条会话再挂同一
    // fd 会把 poll 集撑到几百，且 UDP 套接字常可写时更易空转。
#if defined(PCLI_HAS_HYSTERIA2)
    if (sess.hy2 != 0) {
      continue;
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    if (sess.hy2m != 0) {
      continue;
    }
#endif
#if defined(PCLI_HAS_TUIC)
    if (sess.tuic != 0) {
      continue;
    }
#endif
    net::PollFd p;
    p.fd = sess.fd;
    p.events = SessEvents(sess);
    p.revents = 0;
    pfds->push_back(p);
  }
}

void UdpTunnel::Dispatch(tun::Device* device, const std::vector<net::PollFd>& pfds) {
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    Sess& sess = impl_->sess[i];
    if (sess.dead) {
      continue;
    }
#if defined(PCLI_HAS_HY2MESHLITE)
    if (sess.hy2ml != 0) {
      DriveHy2ml(&sess, device);
      if (sess.dead) {
        CloseSess(&sess);
      }
      continue;
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    if (sess.tcpmesh != 0) {
      DriveTcpMesh(&sess, device);
      if (sess.dead) {
        CloseSess(&sess);
      }
      continue;
    }
#endif
    if (sess.fd == net::kInvalidSocket) {
      continue;
    }
#if defined(PCLI_HAS_HYSTERIA2)
    if (sess.hy2 != 0) {
      DriveHy2(&sess, device);
      if (sess.dead) {
        CloseSess(&sess);
      }
      continue;
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    if (sess.hy2m != 0) {
      DriveHy2m(&sess, device);
      if (sess.dead) {
        CloseSess(&sess);
      }
      continue;
    }
#endif
#if defined(PCLI_HAS_TUIC)
    if (sess.tuic != 0) {
      DriveTuic(&sess, device);
      if (sess.dead) {
        CloseSess(&sess);
      }
      continue;
    }
#endif
    for (std::size_t p = 0; p < pfds.size(); ++p) {
      if (pfds[p].fd != sess.fd || pfds[p].revents == 0) {
        continue;
      }
      OnSess(&sess, pfds[p].revents, device);
    }
    if (sess.dead) {
      CloseSess(&sess);
    }
  }
  DropDeadSess(&impl_->sess);
}

void UdpTunnel::DropAll() {
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    CloseSess(&impl_->sess[i]);
  }
  impl_->sess.clear();
}

namespace {

bool QuicSess(const Sess& sess) {
#if defined(PCLI_HAS_HYSTERIA2)
  if (sess.hy2 != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (sess.hy2m != 0) {
    return true;
  }
#endif
  // Lite 目前没有迁移：WAN 变化必须关旧会话，不能保留旧出口句柄。
#if defined(PCLI_HAS_TUIC)
  if (sess.tuic != 0) {
    return true;
  }
#endif
  (void)sess;
  return false;
}

}  // namespace

void UdpTunnel::DropNonQuic() {
  if (impl_ == 0) {
    return;
  }
  std::vector<Sess> keep;
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    if (QuicSess(impl_->sess[i])) {
      keep.push_back(impl_->sess[i]);
      continue;
    }
    CloseSess(&impl_->sess[i]);
  }
  impl_->sess.swap(keep);
}

void UdpTunnel::Reap() {
  if (impl_ == 0) {
    return;
  }
  const std::int64_t now = NowMs();
  impl_->last_reap_ms = now;
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
  const auto lite_now = LiteClock::now();
#endif
  for (std::size_t i = 0; i < impl_->sess.size(); ++i) {
    if (impl_->sess[i].dead) {
      continue;
    }
#if defined(PCLI_HAS_HY2MESHLITE)
    if (impl_->sess[i].hy2ml != 0 && impl_->sess[i].state != kOpen) {
      Sess& sess = impl_->sess[i];
      if (sess.hy2ml->Failed()) {
        CloseSess(&sess);
      } else if (LiteOpenExpired(sess, lite_now)) {
        LogUdp(&sess, "hy2meshlite open timeout");
        CloseSess(&sess);
      }
      continue;  // 冷拨用绝对握手期限，不让数据包刷新或 UDP 空闲超时提前取消首包。
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    if (impl_->sess[i].tcpmesh != 0 && impl_->sess[i].state != kOpen) {
      Sess& sess = impl_->sess[i];
      if (sess.tcpmesh->Failed()) {
        CloseSess(&sess);
      } else if (TcpMeshOpenExpired(sess, lite_now)) {
        LogUdp(&sess, "tcpmesh open timeout");
        CloseSess(&sess);
      }
      continue;  // 冷拨用绝对握手期限，不让数据包刷新或 UDP 空闲超时提前取消首包。
    }
#endif
    // udp/443 多是 QUIC：浏览器 QUIC 空闲 30s 左右就关、换端口重连，按 udp_timeout（默认 300s）
    // 留着只会攒几百条死会话（hy2 服务端自己 60s 就回收），所以封顶 kQuicIdleMs。
    const std::int64_t idle = impl_->sess[i].dport == 443 && impl_->idle_ms > kQuicIdleMs
                                  ? kQuicIdleMs
                                  : impl_->idle_ms;
    if (now - impl_->sess[i].last_ms > idle) {
      CloseSess(&impl_->sess[i]);
      continue;
    }
    // hy2/tuic 的就绪由共享 QUIC 决定，不按这里计时。
    const int st = impl_->sess[i].state;
    if (st != kOpen && st != kReply && !QuicSess(impl_->sess[i]) &&
        now - impl_->sess[i].born_ms > kOpenTimeoutMs) {
      LogUdp(&impl_->sess[i], "open timeout");
      CloseSess(&impl_->sess[i]);
    }
  }
  // CloseSess 已 delete hy2/tuic Link（StreamCount 立刻降）。这里顺手压掉死项，
  // 避免等下一轮 Dispatch 才压缩，Hy2WaitMs 空扫几百个 dead。
  DropDeadSess(&impl_->sess);
}

int UdpTunnel::SessionCount() const {
  return impl_ == 0 ? 0 : static_cast<int>(impl_->sess.size());
}

int UdpTunnel::IdleMs() const {
  return impl_ == 0 ? 0 : impl_->idle_ms;
}

int UdpTunnel::LastReapAgeMs() const {
  if (impl_ == 0 || impl_->last_reap_ms <= 0) {
    return -1;
  }
  const std::int64_t age = NowMs() - impl_->last_reap_ms;
  return age < 0 ? 0 : static_cast<int>(age > 2147483647 ? 2147483647 : age);
}

int UdpTunnel::Hy2WaitMs() const {
  // 共享 QUIC 的 WaitMs 已由 Pool::WaitMs 计入。这里再按会话数扫几百次
  // Link::WaitMs（同一 Session）只会放大 AppUnsent/tx_more 的忙等，且浪费 CPU。
  (void)impl_;
  return -1;
}

int UdpTunnel::TuicWaitMs() const {
  (void)impl_;
  return -1;
}

std::uint64_t UdpTunnelBytesDown() { return g_tunnel_down.load(std::memory_order_relaxed); }

}  // namespace stack
}  // namespace pcli
