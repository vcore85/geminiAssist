#include "pcli/net/ip6.hpp"
#include "pcli/stack/outbound_tcp.hpp"

#include "pcli/log.hpp"
#include "pcli/net/packet.hpp"
#if !defined(PCLI_GEMINI_MIXED)
#include "pcli/stack/wg_hub.hpp"
#endif
#if !defined(_WIN32)
#if !defined(PCLI_GEMINI_MIXED)
#include "pcli/stack/dns_inbound.hpp"
#endif
#include "pcli/stack/egress.hpp"
#include "pcli/stack/fake_ip_direct.hpp"
#else
#include "pcli/windows/fake_dns.hpp"
#endif

#if defined(PCLI_HAS_TROJAN) || defined(PCLI_HAS_VLESS) || defined(PCLI_HAS_VMESS) || \
    defined(PCLI_HAS_ANYTLS) || defined(PCLI_HAS_TRUSTTUNNEL)
#define PCLI_HAS_PROXY 1
#include "pcli/net/tls.hpp"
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
#if defined(PCLI_HAS_SS2022)
#include "pcli/protocol/ss2022.hpp"
#endif
#if defined(PCLI_HAS_SOCKS5)
#include "pcli/protocol/socks5.hpp"
#endif
#if defined(PCLI_HAS_HTTP)
#include "pcli/protocol/http.hpp"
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
#if defined(PCLI_HAS_ANYTLS)
#include "pcli/net/anytls.hpp"
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
#include "pcli/net/trusttunnel.hpp"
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

#include "pcli/net/socket.hpp"
#if !defined(_WIN32)
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/uio.h>
#endif
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <new>
#include <vector>

namespace pcli {
namespace stack {
namespace {

const std::size_t kMaxPending = 262144u;

enum Phase {
  kPhaseConn = 0,
  kPhaseTls = 1,
  kPhaseReply = 2,
  kPhaseWs = 3,
  kPhaseGun = 4,
  kPhaseXhttp = 5,
  kPhaseAnytls = 6,
  kPhaseTrust = 7,
  kPhaseReady = 8
};

void Wipe(std::string* text) {
  if (text == 0) {
    return;
  }
  for (std::size_t i = 0; i < text->size(); ++i) {
    (*text)[i] = '\0';
  }
  text->clear();
}

std::string DottedOrDomain(std::uint32_t be, const std::string& domain) {
  if (!domain.empty()) {
    return domain;
  }
  char ip[INET_ADDRSTRLEN];
  in_addr a;
  a.s_addr = be;
  if (::inet_ntop(AF_INET, &a, ip, sizeof(ip)) == 0) {
    return std::string();
  }
  return std::string(ip);
}

/// 单调时钟毫秒，只用于拨号耗时诊断。
std::int64_t DialNowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch()).count();
}

}  // namespace

struct OutTcpState {
  std::string egress;
  std::string via_tag;
  std::string domain;
  std::uint32_t dest_be;
  std::uint16_t dest_port;
  std::uint32_t lan_src_be;
  std::uint16_t lan_sport;
  std::uint32_t via_be;
  std::uint16_t via_port;
  net::Socket fd;
  int dns_job;
  route::Table* table;
  int phase;
  bool dead;
  bool peer_eof;
  bool write_shutdown;
  bool shut_write_pending;
  /// 拨号诊断：Start 时刻、上次换阶段时刻（单调 ms）、卡住告警是否已打。
  std::int64_t dial_start_ms;
  std::int64_t dial_phase_ms;
  bool dial_stuck;
  std::vector<std::uint8_t> pending;
  std::vector<std::uint8_t> early;  // app bytes arrived during handshake
  /// VLESS 响应头：0 无/已剥完，1 等版本字节，2 等附加长度，3 跳附加字节。
  int vless_head;
  int vless_skip;
#if defined(PCLI_HAS_PROXY)
  bool tls_on;
  bool tls_ready;
  bool tls_insecure;
  std::string tls_sni;
  /// REALITY 公钥与 short id 原文；公钥为空表示普通 TLS。
  std::string tls_reality_pbk;
  std::string tls_reality_sid;
  std::string tls_reality_fp;
  std::string tls_ca;
  tls::Session* tls;
#endif
#if defined(PCLI_HAS_VLESS)
  /// XTLS Vision；flow 为空时是 0。
  protocol::VisionCtx* vision;
  /// 上行已绕过外层 TLS：cmd 2 帧经 TLS 发完后才置位。
  bool tls_splice_tx;
  /// 下行已绕过外层 TLS：收到 cmd 2 帧后置位。
  bool tls_splice_rx;
  /// cmd 2 帧还在 pending 里没经 TLS 发完时，后续上行字节先放这里，置 tls_splice_tx 后再直写。
  std::vector<std::uint8_t> splice_pending;
  /// ShutdownWrite 时还有上行字节没发完：发完再关（直连后关套接字写端，否则发 close_notify）。
  bool splice_shut_wait;
#endif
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
  /// 拨号参数；连接、TLS 和 HTTP/2 都归本线程的 XhttpPool，fd 是流的 eventfd。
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
  std::string tt_authority;
  trusttunnel::Session* tt;
#endif
#if defined(PCLI_HAS_VMESS)
  protocol::Vmess* vmess;
#endif
#if defined(PCLI_HAS_SS2022)
  protocol::Ss2022* ss;
#endif
#if defined(PCLI_HAS_SOCKS5)
  protocol::Socks5* socks;
#endif
#if defined(PCLI_HAS_HTTP)
  protocol::Http* http;
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Pool* hy2_pool;
  hy2::Link* hy2;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Pool* hy2m_pool;
  hy2m::Link* hy2m;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::Pool* hy2ml_pool;
  hy2ml::TcpStream* hy2ml;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::Pool* tcpmesh_pool;
  tcpmesh::TcpStream* tcpmesh;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Pool* tuic_pool;
  tuic::Link* tuic;
#endif

  OutTcpState()
      : dest_be(0),
        dest_port(0),
        lan_src_be(0),
        lan_sport(0),
        via_be(0),
        via_port(0),
        fd(net::kInvalidSocket),
        dns_job(0),
        table(0),
        phase(kPhaseConn),
        dead(false),
        peer_eof(false),
        write_shutdown(false),
        shut_write_pending(false),
        dial_start_ms(0),
        dial_phase_ms(0),
        dial_stuck(false),
        vless_head(0),
        vless_skip(0)
#if defined(PCLI_HAS_PROXY)
        ,
        tls_on(false),
        tls_ready(false),
        tls_insecure(false),
        tls(0)
#endif
#if defined(PCLI_HAS_VLESS)
        ,
        vision(0),
        tls_splice_tx(false),
        tls_splice_rx(false),
        splice_shut_wait(false)
#endif
#if defined(PCLI_HAS_WS)
        ,
        ws_on(false),
        ws_ready(false),
        ws(0)
#endif
#if defined(PCLI_HAS_GUN)
        ,
        gun_on(false),
        gun_ready(false),
        gun(0)
#endif
#if defined(PCLI_HAS_XHTTP)
        ,
        xhttp_on(false),
        xhttp_ready(false),
        xhttp(0)
#endif
#if defined(PCLI_HAS_ANYTLS)
        ,
        anytls_on(false),
        anytls_ready(false),
        anytls_port(0),
        anytls(0)
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
        ,
        tt_on(false),
        tt_ready(false),
        tt(0)
#endif
#if defined(PCLI_HAS_VMESS)
        ,
        vmess(0)
#endif
#if defined(PCLI_HAS_SS2022)
        ,
        ss(0)
#endif
#if defined(PCLI_HAS_SOCKS5)
        ,
        socks(0)
#endif
#if defined(PCLI_HAS_HTTP)
        ,
        http(0)
#endif
#if defined(PCLI_HAS_HYSTERIA2)
        ,
        hy2_pool(0),
        hy2(0)
#endif
#if defined(PCLI_HAS_HY2MESH)
        ,
        hy2m_pool(0),
        hy2m(0)
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
        ,
        hy2ml_pool(0),
        hy2ml(0)
#endif
#if defined(PCLI_HAS_TCPMESH)
        ,
        tcpmesh_pool(0),
        tcpmesh(0)
#endif
#if defined(PCLI_HAS_TUIC)
        ,
        tuic_pool(0),
        tuic(0)
#endif
  {
  }
};

OutboundTcp::OutboundTcp() : state_(new (std::nothrow) OutTcpState) {}

OutboundTcp::~OutboundTcp() {
  if (state_ == 0) {
    return;
  }
#if defined(PCLI_HAS_PROXY)
  delete state_->tls;
  state_->tls = 0;
#endif
#if defined(PCLI_HAS_VLESS)
  delete state_->vision;
  state_->vision = 0;
#endif
#if defined(PCLI_HAS_WS)
  delete state_->ws;
  state_->ws = 0;
#endif
#if defined(PCLI_HAS_GUN)
  delete state_->gun;
  state_->gun = 0;
#endif
#if defined(PCLI_HAS_XHTTP)
  if (state_->xhttp != 0) {
    delete state_->xhttp;  // eventfd 归流关
    state_->xhttp = 0;
    state_->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  delete state_->anytls;
  state_->anytls = 0;
  Wipe(&state_->anytls_pass);
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  delete state_->tt;
  state_->tt = 0;
  Wipe(&state_->tt_pass);
#endif
#if defined(PCLI_HAS_VMESS)
  delete state_->vmess;
  state_->vmess = 0;
#endif
#if defined(PCLI_HAS_SS2022)
  delete state_->ss;
  state_->ss = 0;
#endif
#if defined(PCLI_HAS_SOCKS5)
  delete state_->socks;
  state_->socks = 0;
#endif
#if defined(PCLI_HAS_HTTP)
  delete state_->http;
  state_->http = 0;
#endif
  // hy2/tuic 的 fd 是 Pool 共用的 UDP 套接字，不归这条流关。
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0) {
    delete state_->hy2;
    state_->hy2 = 0;
    state_->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0) {
    delete state_->hy2m;
    state_->hy2m = 0;
    state_->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0) {
    delete state_->hy2ml;
    state_->hy2ml = 0;
    state_->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0) {
    delete state_->tcpmesh;
    state_->tcpmesh = 0;
    state_->fd = net::kInvalidSocket;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0) {
    delete state_->tuic;
    state_->tuic = 0;
    state_->fd = net::kInvalidSocket;
  }
#endif
#if !defined(PCLI_GEMINI_MIXED)
  if (state_->dns_job > 0) {
#if defined(_WIN32)
    windows::CancelRealA(state_->dns_job);
#else
    DnsInbound* dns = DnsInbound::Current();
    if (dns != 0) {
      dns->CancelReal(state_->dns_job);
    }
#endif
    state_->dns_job = 0;
  }
#endif
  if (state_->fd != net::kInvalidSocket) {
    net::CloseSocket(state_->fd);
    state_->fd = net::kInvalidSocket;
  }
  delete state_;
  state_ = 0;
}

void OutboundTcp::SetEgress(const std::string& egress) {
  if (state_ != 0) {
    state_->egress = egress;
  }
}

void OutboundTcp::SetLan(std::uint32_t src_be, std::uint16_t sport) {
  if (state_ != 0) {
    state_->lan_src_be = src_be;
    state_->lan_sport = sport;
  }
}

#if defined(PCLI_HAS_HYSTERIA2)
void OutboundTcp::SetHy2Pool(hy2::Pool* pool) {
  if (state_ != 0) {
    state_->hy2_pool = pool;
  }
}
#endif

#if defined(PCLI_HAS_HY2MESH)
void OutboundTcp::SetHy2mPool(hy2m::Pool* pool) {
  if (state_ != 0) {
    state_->hy2m_pool = pool;
  }
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
void OutboundTcp::SetHy2mlPool(hy2ml::Pool* pool) {
  if (state_ != 0) {
    state_->hy2ml_pool = pool;
  }
}
#endif

#if defined(PCLI_HAS_TCPMESH)
void OutboundTcp::SetTcpMeshPool(tcpmesh::Pool* pool) {
  if (state_ != 0) {
    state_->tcpmesh_pool = pool;
  }
}
#endif

#if defined(PCLI_HAS_TUIC)
void OutboundTcp::SetTuicPool(tuic::Pool* pool) {
  if (state_ != 0) {
    state_->tuic_pool = pool;
  }
}
#endif

bool OutboundTcp::Dead() const {
  if (state_ == 0 || state_->dead) {
    return true;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0 && state_->hy2->Failed()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0 && state_->hy2m->Failed()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0 && state_->hy2ml->Failed()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0 && state_->tcpmesh->Failed()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0 && state_->tuic->Failed()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (state_->xhttp != 0 && state_->xhttp->Failed()) {
    return true;
  }
#endif
  return false;
}

bool OutboundTcp::NeedsDnsPump() const {
  return state_ != 0 && !state_->dead && state_->dns_job > 0;
}

bool OutboundTcp::NeedsQuicPump() const {
  if (state_ == 0 || state_->dead) {
    return false;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0) {
    return state_->phase != kPhaseReady || !state_->pending.empty() || state_->hy2->Failed();
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0) {
    return state_->phase != kPhaseReady || !state_->pending.empty() || state_->hy2m->Failed();
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0) {
    // 握手靠共享池的 socket 和时钟；只有状态实际变化才需要推进本流。
    return (state_->phase != kPhaseReady && state_->hy2ml->Ready()) ||
           state_->hy2ml->Failed();
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0) {
    return (state_->phase != kPhaseReady && state_->tcpmesh->Ready()) ||
           state_->tcpmesh->Failed();
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0) {
    return state_->phase != kPhaseReady || !state_->pending.empty() || state_->tuic->Failed();
  }
#endif
  return false;
}

bool OutboundTcp::Ready() const {
  return state_ != 0 && !state_->dead && state_->phase == kPhaseReady;
}

bool OutboundTcp::CanWriteApp() const {
  if (state_ == 0 || state_->dead || state_->phase != kPhaseReady) {
    return false;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0) {
    return state_->pending.empty() && state_->hy2->CanWrite();
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0) {
    return state_->pending.empty() && state_->hy2m->CanWrite();
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0) {
    return !state_->write_shutdown && !state_->hy2ml->Failed() &&
           state_->pending.empty() && state_->hy2ml->TxPending() < 1048576u;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0) {
    return !state_->write_shutdown && !state_->tcpmesh->Failed() &&
           state_->pending.empty() && state_->tcpmesh->TxPending() < 1048576u;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0) {
    return state_->pending.empty() && state_->tuic->CanWrite();
  }
#endif
  return state_->pending.size() < kMaxPending;
}

bool OutboundTcp::CanReleaseAfterHalfClose() const {
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_ != 0 && state_->hy2ml != 0) {
    // 仅在调用方已 ShutdownWrite 且已读到 EOF 时使用。此后池接管已组包数据和 FIN 的重传。
    return !state_->shut_write_pending && state_->pending.empty() &&
           state_->hy2ml->TxPending() == 0;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_ != 0 && state_->tcpmesh != 0) {
    return !state_->shut_write_pending && state_->pending.empty() &&
           state_->tcpmesh->TxPending() == 0;
  }
#endif
  return true;
}

bool OutboundTcp::WantRead() const {
  if (state_ == 0 || state_->dead || state_->phase != kPhaseReady) {
    return false;
  }
  if (!state_->early.empty() || state_->peer_eof) {
    return true;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0) {
    return state_->hy2->RxPending();
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0) {
    return state_->hy2m->RxPending();
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0) {
    return state_->hy2ml->RxAvail() > 0 || state_->hy2ml->PeerFin();
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0) {
    return state_->tcpmesh->RxAvail() > 0 || state_->tcpmesh->PeerFin();
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0) {
    return state_->tuic->RxPending();
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (state_->xhttp != 0) {
    return state_->xhttp->Buffered();
  }
#endif
  // Plain sockets / TLS: rely on POLLIN via FillPoll.
  return false;
}

namespace {
bool PlainDirectState(const OutTcpState* c);
}  // namespace

bool OutboundTcp::IsPlainDirect() const { return PlainDirectState(state_); }

const std::string& OutboundTcp::ViaTag() const {
  static const std::string kEmpty;
  return state_ == 0 ? kEmpty : state_->via_tag;
}

net::Socket OutboundTcp::Fd() const {
  return state_ == 0 ? net::kInvalidSocket : state_->fd;
}

namespace {

#if defined(PCLI_HAS_WS)
void ApplyWs(OutTcpState* c, const route::Proxy& proxy) {
  c->ws_on = proxy.network == "ws";
  c->ws_path = proxy.path.empty() ? std::string("/") : proxy.path;
  c->ws_host = proxy.host.empty() ? proxy.sni : proxy.host;
  if (c->ws_host.empty()) {
    char ip[INET_ADDRSTRLEN];
    in_addr a;
    a.s_addr = proxy.server_be;
    if (::inet_ntop(AF_INET, &a, ip, sizeof(ip)) != 0) {
      c->ws_host = ip;
    }
  }
}
#endif

#if defined(PCLI_HAS_GUN)
void ApplyGun(OutTcpState* c, const route::Proxy& proxy) {
  c->gun_on = proxy.network == "grpc";
  c->gun_service = proxy.path.empty() ? std::string("GunService") : proxy.path;
  c->gun_host = proxy.host.empty() ? proxy.sni : proxy.host;
  if (c->gun_host.empty()) {
    char ip[INET_ADDRSTRLEN];
    in_addr a;
    a.s_addr = proxy.server_be;
    if (::inet_ntop(AF_INET, &a, ip, sizeof(ip)) != 0) {
      c->gun_host = ip;
    }
  }
}
#endif

#if defined(PCLI_HAS_XHTTP)
void ApplyXhttp(OutTcpState* c, const route::Proxy& proxy) {
  c->xhttp_on = proxy.network == "xhttp" && proxy.xhttp_opts;
  if (!c->xhttp_on) {
    return;
  }
  XhttpEndpoint& ep = c->xhttp_dial.up;
  ep.server_be = proxy.server_be;
  ep.port = proxy.port;
  ep.tls = proxy.tls;
  ep.insecure = proxy.insecure;
  ep.sni = proxy.sni;
  ep.ca_file = proxy.ca_file;
  ep.reality_pbk = proxy.reality_pbk;
  ep.reality_sid = proxy.reality_sid;
  ep.reality_fp = proxy.reality_fp;
  c->xhttp_dial.egress = c->egress;
  c->xhttp_dial.mode = xhttp::ModeOf(proxy.xhttp_mode);
  c->xhttp_dial.opts = proxy.xhttp_opts;
#if defined(PCLI_HAS_PROXY)
  c->tls_on = false;  // TLS 在池里的连接上
#endif
}

/// 在本线程的 XhttpPool 上开一条代理流，fd 换成它的 eventfd。
bool StartXhttp(OutTcpState* c) {
  XhttpPool* pool = XhttpPool::Current();
  // ipPool 亲和：同一客户端源 IP 访问同一域名固定走同一个 CDN IP。
  c->xhttp_dial.affinity = XhttpAffinityKey(c->lan_src_be, c->domain, c->dest_be);
  c->xhttp = new (std::nothrow) XhttpStream();
  if (pool == 0 || c->xhttp == 0 || !c->xhttp->Open(pool, c->xhttp_dial)) {
    if (pool == 0) {
      PCLI_LOG_WARN << "xhttp: no connection pool on this thread";
    }
    delete c->xhttp;
    c->xhttp = 0;
    return false;
  }
  c->fd = c->xhttp->Fd();
  c->phase = kPhaseXhttp;
  return true;
}
#endif

void MarkReady(OutTcpState* c) {
  c->phase = kPhaseReady;
}

#if defined(PCLI_HAS_PROXY)
/// 上行已绕过外层 TLS（XTLS Vision 直连）。
bool SpliceTx(const OutTcpState* c) {
#if defined(PCLI_HAS_VLESS)
  return c->tls_splice_tx;
#else
  (void)c;
  return false;
#endif
}

/// 下行已绕过外层 TLS（XTLS Vision 直连）。
bool SpliceRx(const OutTcpState* c) {
#if defined(PCLI_HAS_VLESS)
  return c->tls_splice_rx;
#else
  (void)c;
  return false;
#endif
}
#endif

int RawWrite(OutTcpState* c, const std::uint8_t* data, std::size_t n) {
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2 != 0) {
    // Link::Write returns 0 for backpressure / not-ready — same as EAGAIN, not EOF/error.
    const int w = c->hy2->Write(data, n);
    return w == 0 ? -1 : w;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m != 0) {
    const int w = c->hy2m->Write(data, n);
    return w == 0 ? -1 : w;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml != 0) {
    const int w = c->hy2ml->Write(data, n);
    return w == 0 ? -1 : w;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh != 0) {
    const int w = c->tcpmesh->Write(data, n);
    return w == 0 ? -1 : w;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic != 0) {
    const int w = c->tuic->Write(data, n);
    return w == 0 ? -1 : w;
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt != 0 && c->tt_ready) {
    return c->tt->Write(data, n);
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls != 0 && c->anytls_ready) {
    return c->anytls->Write(data, n);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp != 0 && c->xhttp_ready) {
    return c->xhttp->Write(data, n);
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun != 0 && c->gun_ready) {
    return c->gun->Write(data, n);
  }
#endif
#if defined(PCLI_HAS_WS)
  if (c->ws != 0 && c->ws_ready) {
    return c->ws->Write(data, n);
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (c->tls != 0 && c->tls_ready && !SpliceTx(c)) {
    return c->tls->Write(data, n);
  }
#endif
  if (c->fd == net::kInvalidSocket) {
    return -2;
  }
  const int w = net::Send(c->fd, data, n);
  if (w > 0) {
    return static_cast<int>(w);
  }
  const int error = w < 0 ? net::LastSocketError() : 0;
  if (w < 0 && (net::SocketWouldBlock(error) || net::SocketInterrupted(error))) {
    return -1;
  }
  return -2;
}

int RawRead(OutTcpState* c, std::uint8_t* buf, std::size_t n) {
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2 != 0) {
    // Link::Read returns 0 when the stream has no bytes yet (not EOF). Match
    // tcp_direct OnHy2: only PeerFin is EOF; otherwise EAGAIN (-1).
    const int r = c->hy2->Read(buf, n);
    if (r > 0) {
      return r;
    }
    if (r < 0) {
      return -2;
    }
    return c->hy2->PeerFin() ? 0 : -1;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m != 0) {
    const int r = c->hy2m->Read(buf, n);
    if (r > 0) {
      return r;
    }
    if (r < 0) {
      return -2;
    }
    return c->hy2m->PeerFin() ? 0 : -1;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml != 0) {
    const int r = c->hy2ml->Read(buf, n);
    if (r > 0) {
      return r;
    }
    if (r < 0) {
      return -2;
    }
    return c->hy2ml->PeerFin() ? 0 : -1;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh != 0) {
    const int r = c->tcpmesh->Read(buf, n);
    if (r > 0) {
      return r;
    }
    if (r < 0) {
      return -2;
    }
    return c->tcpmesh->PeerFin() ? 0 : -1;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic != 0) {
    const int r = c->tuic->Read(buf, n);
    if (r > 0) {
      return r;
    }
    if (r < 0) {
      return -2;
    }
    return c->tuic->PeerFin() ? 0 : -1;
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt != 0 && c->tt_ready) {
    return c->tt->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls != 0 && c->anytls_ready) {
    return c->anytls->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp != 0 && c->xhttp_ready) {
    return c->xhttp->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun != 0 && c->gun_ready) {
    return c->gun->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_WS)
  if (c->ws != 0 && c->ws_ready) {
    return c->ws->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (c->tls != 0 && c->tls_ready && !SpliceRx(c)) {
    return c->tls->Read(buf, n);
  }
#endif
  if (c->fd == net::kInvalidSocket) {
    return -2;
  }
  const int r = net::Recv(c->fd, buf, n);
  if (r > 0) {
    return static_cast<int>(r);
  }
  if (r == 0) {
    return 0;
  }
  const int error = net::LastSocketError();
  if (net::SocketWouldBlock(error) || net::SocketInterrupted(error)) {
    return -1;
  }
  return -2;
}

/// pending 已经全部经外层 TLS 发完、上一帧是 Vision cmd 2 时，切到直写套接字，
/// 并把等着的字节移进 pending。还有字节要发返回 true。
bool StartSpliceTx(OutTcpState* c) {
#if defined(PCLI_HAS_VLESS)
  if (c->vision == 0 || c->tls_splice_tx || !c->vision->TxDirect() || !c->pending.empty()) {
    return false;
  }
  // tls::Session::Write 只在密文全部写进套接字后才报告成功，pending 空即外层 TLS 已发完。
  c->tls_splice_tx = true;
  c->pending.swap(c->splice_pending);
  PCLI_LOG_DEBUG << "vless vision: tx direct";
  return !c->pending.empty();
#else
  (void)c;
  return false;
#endif
}

/// Vision 连接上延后的写端关闭。
void FinishSpliceShut(OutTcpState* c) {
#if defined(PCLI_HAS_VLESS)
  if (!c->splice_shut_wait || !c->pending.empty() || !c->splice_pending.empty()) {
    return;
  }
  c->splice_shut_wait = false;
  if (c->tls != 0 && !c->tls_splice_tx) {
    c->tls->Shutdown();
  } else if (c->fd != net::kInvalidSocket) {
    net::ShutdownWrite(c->fd);
  }
#else
  (void)c;
#endif
}

void DoShutdownWrite(OutTcpState* c) {
  if (c == 0 || c->dead) {
    return;
  }
#if defined(PCLI_HAS_WS)
  if (c->ws != 0) {
    c->ws->Shutdown();
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun != 0) {
    c->gun->Shutdown();
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp != 0) {
    c->xhttp->Shutdown();
    return;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls != 0) {
    c->anytls->Shutdown();
    return;
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt != 0) {
    c->tt->Shutdown();
    return;
  }
#endif
#if defined(PCLI_HAS_VLESS)
  if (c->vision != 0) {
    c->splice_shut_wait = true;
    FinishSpliceShut(c);
    return;
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (c->tls != 0) {
    c->tls->Shutdown();
    return;
  }
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2 != 0) {
    c->hy2->ShutdownWrite();
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m != 0) {
    c->hy2m->ShutdownWrite();
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml != 0) {
    if (!c->hy2ml->Ready()) {
      c->shut_write_pending = true;
    } else {
      c->hy2ml->HalfClose();
    }
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh != 0) {
    if (!c->tcpmesh->Ready()) {
      c->shut_write_pending = true;
    } else {
      c->tcpmesh->HalfClose();
    }
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic != 0) {
    c->tuic->ShutdownWrite();
    return;
  }
#endif
  if (c->fd != net::kInvalidSocket) {
    net::ShutdownWrite(c->fd);
  }
}

/// 判断是否为纯明文直连 TCP（已就绪且无任何代理/TLS/传输封装）。
bool PlainDirectState(const OutTcpState* c) {
  if (c == 0 || c->dead || c->phase != kPhaseReady || c->fd == net::kInvalidSocket ||
      c->vless_head != 0) {
    return false;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2 != 0) return false;
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m != 0) return false;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml != 0) return false;
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh != 0) return false;
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic != 0) return false;
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt != 0) return false;
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls != 0) return false;
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp != 0) return false;
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun != 0) return false;
#endif
#if defined(PCLI_HAS_WS)
  if (c->ws != 0) return false;
#endif
#if defined(PCLI_HAS_PROXY)
  if (c->tls != 0) return false;
#endif
#if defined(PCLI_HAS_VLESS)
  if (c->vision != 0) return false;
#endif
#if defined(PCLI_HAS_VMESS)
  if (c->vmess != 0) return false;
#endif
#if defined(PCLI_HAS_SS2022)
  if (c->ss != 0) return false;
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (c->socks != 0) return false;
#endif
#if defined(PCLI_HAS_HTTP)
  if (c->http != 0) return false;
#endif
  return true;
}

void FlushPending(OutTcpState* c) {
  do {
    while (!c->pending.empty()) {
      const int n = RawWrite(c, &c->pending[0], c->pending.size());
      if (n > 0) {
        c->pending.erase(c->pending.begin(),
                         c->pending.begin() + static_cast<std::ptrdiff_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      c->dead = true;
      return;
    }
  } while (StartSpliceTx(c));
  FinishSpliceShut(c);
  if (c->pending.empty() && c->shut_write_pending) {
    c->shut_write_pending = false;
    DoShutdownWrite(c);
  }
}

#if defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH) || defined(PCLI_HAS_TUIC)
int WriteQuic(OutTcpState* c, const std::uint8_t* data, std::size_t n) {
  FlushPending(c);
  if (c->dead) {
    return -1;
  }
  if (!c->pending.empty()) {
    return 0;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2 != 0) {
    const int w = c->hy2->Write(data, n);
    if (w < 0) {
      c->dead = true;
      return -1;
    }
    return w;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m != 0) {
    const int w = c->hy2m->Write(data, n);
    if (w < 0) {
      c->dead = true;
      return -1;
    }
    return w;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml != 0) {
    const int w = c->hy2ml->Write(data, n);
    if (w < 0) {
      c->dead = true;
      return -1;
    }
    return w;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh != 0) {
    const int w = c->tcpmesh->Write(data, n);
    if (w < 0) {
      c->dead = true;
      return -1;
    }
    return w;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic != 0) {
    const int w = c->tuic->Write(data, n);
    if (w < 0) {
      c->dead = true;
      return -1;
    }
    return w;
  }
#endif
  return 0;
}
#endif

bool WantWrite(const OutTcpState* c) {
#if defined(PCLI_HAS_PROXY)
  if (c->tls != 0 && c->tls_ready && !SpliceTx(c) && c->tls->WantWrite()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_VLESS)
  if (!c->splice_pending.empty()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2 != 0 && c->hy2->WantWrite()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m != 0 && c->hy2m->WantWrite()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml != 0 && c->hy2ml->TxPending() > 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh != 0 && c->tcpmesh->TxPending() > 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic != 0 && c->tuic->WantWrite()) {
    return true;
  }
#endif
  return !c->pending.empty();
}

void QueueEarly(OutTcpState* c, const std::uint8_t* data, std::size_t n) {
  if (data == 0 || n == 0) {
    return;
  }
  c->early.insert(c->early.end(), data, data + n);
}

void NotePiecesEarly(OutTcpState* c,
                     const std::vector<std::vector<std::uint8_t> >& pieces) {
  for (std::size_t i = 0; i < pieces.size(); ++i) {
    if (!pieces[i].empty()) {
      QueueEarly(c, &pieces[i][0], pieces[i].size());
    }
  }
}

#if defined(PCLI_HAS_PROXY)
bool AttachTls(OutTcpState* c) {
  if (c->tls != 0) {
    return true;
  }
  c->tls = new (std::nothrow) tls::Session();
  if (c->tls == 0) {
    return false;
  }
  tls::Opts opt;
  opt.verify = !c->tls_insecure;
  opt.sni = c->tls_sni;
  opt.reality_public_key = c->tls_reality_pbk;
  opt.reality_short_id = c->tls_reality_sid;
  opt.reality_fingerprint = c->tls_reality_fp;
  opt.ca_file = c->tls_ca;
#if defined(PCLI_GEMINI_MIXED) && defined(PCLI_HAS_WS)
  if (c->ws_on) opt.alpn = "http/1.1";
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt_on) {
    opt.alpn = "h2";
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_on) {
    opt.alpn = "h2";
  }
#endif
  if (!c->tls->Open(c->fd, opt)) {
    delete c->tls;
    c->tls = 0;
    return false;
  }
  return true;
}
#endif

// 剥掉回程开头的 VLESS 响应头（版本 0、附加长度、附加），*off 前移到正文。
// xray 把这个头缓冲到目标回第一段数据才发，所以不能等它再放行（见 PLAN M7）。
bool StripVlessHead(OutTcpState* c, const std::uint8_t* data, std::size_t n,
                    std::size_t* off) {
  while (c->vless_head != 0 && *off < n) {
    const std::uint8_t b = data[*off];
    *off += 1;
    if (c->vless_head == 1) {
      if (b != 0) {
        PCLI_LOG_WARN << "vless reply rejected";
        c->dead = true;
        return false;
      }
      c->vless_head = 2;
    } else if (c->vless_head == 2) {
      c->vless_skip = b;
      c->vless_head = b == 0 ? 0 : 3;
    } else {
      c->vless_skip -= 1;
      if (c->vless_skip == 0) {
        c->vless_head = 0;
      }
    }
  }
  return true;
}

#if defined(PCLI_HAS_SOCKS5)
bool TakeSocks(OutTcpState* c) {
  std::uint8_t buf[2048];
  while (c->socks != 0 && !c->socks->HeaderDone()) {
    FlushPending(c);
    if (c->dead) {
      return false;
    }
    if (!c->pending.empty()) {
      return true;
    }
    const int r = RawRead(c, buf, sizeof(buf));
    if (r == -1) {
      return true;
    }
    if (r <= 0) {
      c->dead = true;
      return false;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (c->socks->Feed(buf, static_cast<std::size_t>(r), &pieces) < 0) {
      c->dead = true;
      return false;
    }
    NotePiecesEarly(c, pieces);
    std::vector<std::uint8_t> tx;
    if (c->socks->TakeTx(&tx)) {
      c->pending.insert(c->pending.end(), tx.begin(), tx.end());
      FlushPending(c);
    }
  }
  MarkReady(c);
  return true;
}
#endif

#if defined(PCLI_HAS_HTTP)
bool TakeHttp(OutTcpState* c) {
  std::uint8_t buf[2048];
  while (c->http != 0 && !c->http->HeaderDone()) {
    FlushPending(c);
    if (c->dead) {
      return false;
    }
    if (!c->pending.empty()) {
      return true;
    }
    const int r = RawRead(c, buf, sizeof(buf));
    if (r == -1) {
      return true;
    }
    if (r <= 0) {
      c->dead = true;
      return false;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (c->http->Feed(buf, static_cast<std::size_t>(r), &pieces) < 0) {
      c->dead = true;
      return false;
    }
    NotePiecesEarly(c, pieces);
  }
  MarkReady(c);
  return true;
}
#endif

void DriveHandshake(OutTcpState* c) {
  if (c->dead) {
    return;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2 != 0) {
    if (c->hy2->Failed()) {
      c->dead = true;
      return;
    }
    if (c->hy2->Ready() && c->phase == kPhaseConn) {
      MarkReady(c);
    }
    FlushPending(c);
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m != 0) {
    if (c->hy2m->Failed()) {
      c->dead = true;
      return;
    }
    if (c->hy2m->Ready() && c->phase == kPhaseConn) {
      MarkReady(c);
    }
    FlushPending(c);
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml != 0) {
    if (c->hy2ml->Failed()) {
      c->dead = true;
      return;
    }
    if (c->hy2ml->Ready() && c->phase == kPhaseConn) {
      MarkReady(c);
    }
    FlushPending(c);
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh != 0) {
    if (c->tcpmesh->Failed()) {
      c->dead = true;
      return;
    }
    if (c->tcpmesh->Ready() && c->phase == kPhaseConn) {
      MarkReady(c);
    }
    FlushPending(c);
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic != 0) {
    if (c->tuic->Failed()) {
      c->dead = true;
      return;
    }
    if (c->tuic->Ready() && c->phase == kPhaseConn) {
      MarkReady(c);
    }
    FlushPending(c);
    return;
  }
#endif

  if (c->phase == kPhaseConn) {
    int err = 0;
    net::SockLen len = sizeof(err);
    if (net::GetSocketOption(c->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
      c->dead = true;
      return;
    }
#if defined(PCLI_HAS_PROXY)
    if (c->tls_on) {
      c->phase = kPhaseTls;
    } else
#endif
#if defined(PCLI_HAS_WS)
        if (c->ws_on) {
      c->phase = kPhaseWs;
    } else
#endif
#if defined(PCLI_HAS_GUN)
        if (c->gun_on) {
      // 明文 h2c：和 TLS 之后一样进 gun，不能把协议头直接写到 TCP 上
      c->phase = kPhaseGun;
    } else
#endif
#if defined(PCLI_HAS_XHTTP)
        if (c->xhttp_on) {
      c->phase = kPhaseXhttp;  // 明文 h2c，同上
    } else
#endif
#if defined(PCLI_HAS_SOCKS5)
        if (c->socks != 0) {
      c->phase = kPhaseReply;
    } else
#endif
#if defined(PCLI_HAS_HTTP)
        if (c->http != 0) {
      c->phase = kPhaseReply;
    } else
#endif
#if defined(PCLI_HAS_SS2022)
        if (c->ss != 0) {
      FlushPending(c);
      if (!c->dead) {
        MarkReady(c);
      }
      return;
    } else
#endif
    {
      FlushPending(c);
      if (c->dead) {
        return;
      }
      MarkReady(c);
      return;
    }
  }

#if defined(PCLI_HAS_PROXY)
  if (c->phase == kPhaseTls) {
    if (!AttachTls(c)) {
      c->dead = true;
      return;
    }
    if (!c->tls_ready) {
      const int step = c->tls->Handshake();
      if (step == 0) {
        return;
      }
      if (step < 0) {
        c->dead = true;
        return;
      }
      c->tls_ready = true;
#if defined(PCLI_HAS_VLESS)
      if (c->vision != 0 && !c->tls->Tls13()) {
        // 与 Xray 一致：Vision 要求外层是 TLS 1.3。
        PCLI_LOG_WARN << "vless vision: outer tls is not 1.3";
        c->dead = true;
        return;
      }
#endif
    }
#if defined(PCLI_HAS_WS)
    if (c->ws_on) {
      c->phase = kPhaseWs;
    } else
#endif
#if defined(PCLI_HAS_GUN)
        if (c->gun_on) {
      c->phase = kPhaseGun;
    } else
#endif
#if defined(PCLI_HAS_XHTTP)
        if (c->xhttp_on) {
      c->phase = kPhaseXhttp;
    } else
#endif
#if defined(PCLI_HAS_ANYTLS)
        if (c->anytls_on) {
      c->phase = kPhaseAnytls;
    } else
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
        if (c->tt_on) {
      c->phase = kPhaseTrust;
    } else
#endif
    {
      FlushPending(c);
      if (c->dead) {
        return;
      }
      if (!c->pending.empty()) {
        return;
      }
#if defined(PCLI_HAS_SOCKS5)
      if (c->socks != 0) {
        c->phase = kPhaseReply;
      } else
#endif
#if defined(PCLI_HAS_HTTP)
          if (c->http != 0) {
        c->phase = kPhaseReply;
      } else
#endif
      {
        MarkReady(c);
        return;
      }
    }
  }
#endif

#if defined(PCLI_HAS_WS)
  if (c->phase == kPhaseWs) {
    if (c->ws == 0) {
      c->ws = new (std::nothrow) ws::Session();
      if (c->ws == 0) {
        c->dead = true;
        return;
      }
      tls::Session* under = 0;
#if defined(PCLI_HAS_PROXY)
      under = c->tls;
#endif
      if (!c->ws->Open(c->fd, under, c->ws_path, c->ws_host)) {
        c->dead = true;
        return;
      }
    }
    if (!c->ws_ready) {
      const int step = c->ws->Handshake();
      if (step == 0) {
        return;
      }
      if (step < 0) {
        c->dead = true;
        return;
      }
      c->ws_ready = true;
    }
    FlushPending(c);
    if (c->dead || !c->pending.empty()) {
      return;
    }
    MarkReady(c);
  }
#endif

#if defined(PCLI_HAS_GUN)
  if (c->phase == kPhaseGun) {
    if (c->gun == 0) {
      c->gun = new (std::nothrow) gun::Session();
      if (c->gun == 0) {
        c->dead = true;
        return;
      }
      tls::Session* under = 0;
#if defined(PCLI_HAS_PROXY)
      under = c->tls;
#endif
      if (!c->gun->Open(c->fd, under, c->gun_service, c->gun_host)) {
        c->dead = true;
        return;
      }
    }
    if (!c->gun_ready) {
      const int step = c->gun->Handshake();
      if (step == 0) {
        return;
      }
      if (step < 0) {
        c->dead = true;
        return;
      }
      c->gun_ready = true;
    }
    FlushPending(c);
    if (c->dead || !c->pending.empty()) {
      return;
    }
    MarkReady(c);
  }
#endif

#if defined(PCLI_HAS_XHTTP)
  if (c->phase == kPhaseXhttp) {
    if (c->xhttp == 0) {
      c->dead = true;
      return;
    }
    if (!c->xhttp_ready) {
      const int step = c->xhttp->Handshake();
      if (step == 0) {
        return;
      }
      if (step < 0) {
        c->dead = true;
        return;
      }
      c->xhttp_ready = true;
    }
    FlushPending(c);
    if (c->dead || !c->pending.empty()) {
      return;
    }
    MarkReady(c);
  }
#endif

#if defined(PCLI_HAS_ANYTLS)
  if (c->phase == kPhaseAnytls) {
    if (c->anytls == 0) {
      c->anytls = new (std::nothrow) anytls::Session();
      if (c->anytls == 0) {
        c->dead = true;
        return;
      }
      if (!c->anytls->Open(c->tls, c->anytls_pass, c->anytls_host, c->anytls_port,
                           false)) {
        c->dead = true;
        return;
      }
    }
    if (!c->anytls_ready) {
      const int step = c->anytls->Handshake();
      if (step == 0) {
        return;
      }
      if (step < 0) {
        c->dead = true;
        return;
      }
      c->anytls_ready = true;
    }
    MarkReady(c);
  }
#endif

#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->phase == kPhaseTrust) {
    if (c->tt == 0) {
      c->tt = new (std::nothrow) trusttunnel::Session();
      if (c->tt == 0) {
        c->dead = true;
        return;
      }
      if (!c->tt->Open(c->tls, c->tt_user, c->tt_pass, c->tt_authority, false, 0, 0, 0, 0)) {
        c->dead = true;
        return;
      }
    }
    if (!c->tt_ready) {
      const int step = c->tt->Handshake();
      if (step == 0) {
        return;
      }
      if (step < 0) {
        c->dead = true;
        return;
      }
      c->tt_ready = true;
    }
    MarkReady(c);
  }
#endif

  if (c->phase == kPhaseReply) {
    FlushPending(c);
    if (c->dead || !c->pending.empty()) {
      return;
    }
#if defined(PCLI_HAS_SOCKS5)
    if (c->socks != 0) {
      TakeSocks(c);
      return;
    }
#endif
#if defined(PCLI_HAS_HTTP)
    if (c->http != 0) {
      TakeHttp(c);
      return;
    }
#endif
    MarkReady(c);
  }
}

bool PlanProxy(OutTcpState* c, route::Table* table,
               const route::Decision& decision) {
  route::Proxy proxy;
  if (table == 0 || !table->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  c->via_be = proxy.server_be;
  c->via_port = proxy.port;
  c->via_tag = decision.type;
#if defined(PCLI_HAS_PROXY)
  c->tls_on = proxy.tls;
  c->tls_insecure = proxy.insecure;
  c->tls_sni = proxy.sni;
  c->tls_reality_pbk = proxy.reality_pbk;
  c->tls_reality_sid = proxy.reality_sid;
  c->tls_reality_fp = proxy.reality_fp;
  c->tls_ca = proxy.ca_file;
#endif
#if defined(PCLI_HAS_WS)
  ApplyWs(c, proxy);
#endif
#if defined(PCLI_HAS_GUN)
  ApplyGun(c, proxy);
#endif
#if defined(PCLI_HAS_XHTTP)
  ApplyXhttp(c, proxy);
#endif

  if (decision.type == "trojan") {
#if !defined(PCLI_HAS_TROJAN)
    Wipe(&proxy.password);
    return false;
#else
    protocol::TrojanAddr addr;
    addr.be_addr = c->dest_be;
    addr.port = c->dest_port;
    addr.domain = decision.domain.empty() ? c->domain : decision.domain;
    const bool ok = protocol::TrojanHeader(proxy.password, addr, &c->pending);
    Wipe(&proxy.password);
    return ok;
#endif
  }
  if (decision.type == "vless") {
#if !defined(PCLI_HAS_VLESS)
    Wipe(&proxy.password);
    return false;
#else
    protocol::VlessAddr addr;
    addr.be_addr = c->dest_be;
    addr.port = c->dest_port;
    addr.domain = decision.domain.empty() ? c->domain : decision.domain;
    addr.flow = proxy.flow;
    bool ok = protocol::VlessHeader(proxy.password, addr, &c->pending);
    if (ok && protocol::VlessIsVisionFlow(proxy.flow)) {
      c->vision = new (std::nothrow) protocol::VisionCtx();
      ok = c->vision != 0 && c->vision->SetUuid(proxy.password);
    }
    Wipe(&proxy.password);
    if (!ok) {
      return false;
    }
    c->vless_head = 1;
    c->vless_skip = 0;
    return true;
#endif
  }
  if (decision.type == "vmess") {
#if !defined(PCLI_HAS_VMESS)
    Wipe(&proxy.password);
    return false;
#else
    c->vmess = new (std::nothrow) protocol::Vmess();
    if (c->vmess == 0) {
      Wipe(&proxy.password);
      return false;
    }
    protocol::VmessAddr addr;
    addr.be_addr = c->dest_be;
    addr.port = c->dest_port;
    addr.cmd = 0x01;
    addr.domain = decision.domain.empty() ? c->domain : decision.domain;
    const bool ok = c->vmess->Start(proxy.password, addr, &c->pending);
    Wipe(&proxy.password);
    if (!ok) {
      delete c->vmess;
      c->vmess = 0;
      return false;
    }
    return true;
#endif
  }
  if (decision.type == "ss2022") {
#if !defined(PCLI_HAS_SS2022)
    Wipe(&proxy.password);
    return false;
#else
    c->ss = new (std::nothrow) protocol::Ss2022();
    if (c->ss == 0) {
      Wipe(&proxy.password);
      return false;
    }
    protocol::SsAddr addr;
    addr.be_addr = c->dest_be;
    addr.port = c->dest_port;
    addr.domain = decision.domain.empty() ? c->domain : decision.domain;
    const bool ok =
        c->ss->Start(proxy.method, proxy.password, addr, &c->pending);
    Wipe(&proxy.password);
    if (!ok) {
      delete c->ss;
      c->ss = 0;
      return false;
    }
    return true;
#endif
  }
  if (decision.type == "socks5") {
#if !defined(PCLI_HAS_SOCKS5)
    Wipe(&proxy.password);
    return false;
#else
    c->socks = new (std::nothrow) protocol::Socks5();
    if (c->socks == 0) {
      Wipe(&proxy.password);
      return false;
    }
    protocol::SocksCfg cfg;
    cfg.user = proxy.username;
    cfg.pass = proxy.password;
    protocol::SocksAddr addr;
    addr.be_addr = c->dest_be;
    addr.port = c->dest_port;
    addr.domain = decision.domain.empty() ? c->domain : decision.domain;
    const bool ok = c->socks->Start(cfg, addr, &c->pending);
    Wipe(&proxy.password);
    Wipe(&cfg.pass);
    if (!ok) {
      delete c->socks;
      c->socks = 0;
      return false;
    }
    return true;
#endif
  }
  if (decision.type == "http") {
#if !defined(PCLI_HAS_HTTP)
    Wipe(&proxy.password);
    return false;
#else
    c->http = new (std::nothrow) protocol::Http();
    if (c->http == 0) {
      Wipe(&proxy.password);
      return false;
    }
    protocol::HttpCfg cfg;
    cfg.user = proxy.username;
    cfg.pass = proxy.password;
    protocol::HttpAddr addr;
    addr.be_addr = c->dest_be;
    addr.port = c->dest_port;
    addr.domain = decision.domain.empty() ? c->domain : decision.domain;
    const bool ok = c->http->Start(cfg, addr, &c->pending);
    Wipe(&proxy.password);
    Wipe(&cfg.pass);
    if (!ok) {
      delete c->http;
      c->http = 0;
      return false;
    }
    return true;
#endif
  }
  if (decision.type == "hysteria2") {
#if !defined(PCLI_HAS_HYSTERIA2)
    Wipe(&proxy.password);
    Wipe(&proxy.obfs_password);
    return false;
#else
    if (c->hy2_pool == 0) {
      Wipe(&proxy.password);
      Wipe(&proxy.obfs_password);
      return false;
    }
    const std::string host = DottedOrDomain(c->dest_be, decision.domain.empty()
                                                            ? c->domain
                                                            : decision.domain);
    if (host.empty()) {
      Wipe(&proxy.password);
      Wipe(&proxy.obfs_password);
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
    cfg.egress = c->egress;
    cfg.server_be = proxy.server_be;
    cfg.port = proxy.port;
    cfg.conns = proxy.conns;
    cfg.ports = proxy.ports;
    cfg.hop_ports = proxy.hop_ports;
    cfg.hop_s = proxy.hop_s;
    cfg.hop_relay = proxy.hop_relay;
    cfg.lan_src_be = c->lan_src_be;
    cfg.lan_sport = c->lan_sport;
    c->hy2 = c->hy2_pool->OpenTcp(cfg, host, c->dest_port);
    Wipe(&proxy.password);
    Wipe(&proxy.obfs_password);
    Wipe(&cfg.auth);
    Wipe(&cfg.obfs_password);
    if (c->hy2 == 0) {
      return false;
    }
    c->fd = c->hy2->Fd();
    return true;
#endif
  }
  if (decision.type == "hysteria2mesh") {
#if !defined(PCLI_HAS_HY2MESH)
    Wipe(&proxy.password);
    return false;
#else
    if (c->hy2m_pool == 0) {
      Wipe(&proxy.password);
      return false;
    }
    const std::string host = DottedOrDomain(c->dest_be, decision.domain.empty()
                                                            ? c->domain
                                                            : decision.domain);
    if (host.empty()) {
      Wipe(&proxy.password);
      return false;
    }
    hy2m::Cfg cfg;
    cfg.auth = proxy.password;
    cfg.sni = proxy.sni;
    cfg.ca_file = proxy.ca_file;
    cfg.insecure = proxy.insecure;
    cfg.egress = c->egress;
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
    c->hy2m = c->hy2m_pool->OpenTcp(cfg, host, c->dest_port);
    Wipe(&proxy.password);
    Wipe(&proxy.obfs_password);
    Wipe(&cfg.auth);
    Wipe(&cfg.obfs);
    if (c->hy2m == 0) {
      return false;
    }
    c->fd = c->hy2m->Fd();
    return true;
#endif
  }
  if (decision.type == "hy2meshlite") {
#if !defined(PCLI_HAS_HY2MESHLITE)
    Wipe(&proxy.password);
    return false;
#else
    if (c->hy2ml_pool == 0) {
      Wipe(&proxy.password);
      return false;
    }
    const std::string host = DottedOrDomain(c->dest_be, decision.domain.empty()
                                                            ? c->domain
                                                            : decision.domain);
    if (host.empty()) {
      Wipe(&proxy.password);
      return false;
    }
    hy2ml::Cfg cfg;
    cfg.auth = proxy.password;
    cfg.egress = c->egress;
    cfg.server_be = proxy.server_be;
    cfg.port = proxy.port;
    cfg.paths = proxy.paths;
    cfg.paths_up = proxy.paths_up;
    cfg.paths_down = proxy.paths_down;
    cfg.sessions = proxy.hy2m_sessions;
    cfg.hop_us = proxy.hop_s > 0 ? static_cast<std::uint64_t>(proxy.hop_s) * 1000000ull : 0;
    cfg.fec_auto = proxy.mesh_fec;
    for (std::size_t i = 0; i < proxy.mesh_up.size(); ++i) {
      hy2ml::Dest d;
      d.ip_be = proxy.mesh_up[i].ip_be;
      d.port = proxy.mesh_up[i].port;
      cfg.up.push_back(d);
    }
    for (std::size_t i = 0; i < proxy.mesh_down.size(); ++i) {
      hy2ml::Dest d;
      d.ip_be = proxy.mesh_down[i].ip_be;
      d.port = proxy.mesh_down[i].port;
      cfg.down.push_back(d);
    }
    c->hy2ml = c->hy2ml_pool->OpenTcp(cfg, host, c->dest_port);
    Wipe(&proxy.password);
    Wipe(&cfg.auth);
    if (c->hy2ml == 0) {
      return false;
    }
    c->fd = net::kInvalidSocket;
    return true;
#endif
  }
  if (decision.type == "tcpmesh") {
#if !defined(PCLI_HAS_TCPMESH)
    Wipe(&proxy.password);
    return false;
#else
    if (c->tcpmesh_pool == 0) {
      Wipe(&proxy.password);
      Wipe(&proxy.tcpmesh_cfg.auth);
      return false;
    }
    const std::string host = DottedOrDomain(c->dest_be, decision.domain.empty()
                                                            ? c->domain
                                                            : decision.domain);
    if (host.empty()) {
      Wipe(&proxy.password);
      Wipe(&proxy.tcpmesh_cfg.auth);
      return false;
    }
    tcpmesh::ClientCfg cfg = proxy.tcpmesh_cfg;
    if (cfg.egress.empty()) {
      cfg.egress = c->egress;
    }
    c->tcpmesh = c->tcpmesh_pool->OpenTcp(cfg, host, c->dest_port);
    Wipe(&proxy.password);
    Wipe(&proxy.tcpmesh_cfg.auth);
    Wipe(&cfg.auth);
    if (c->tcpmesh == 0) {
      return false;
    }
    c->fd = net::kInvalidSocket;
    return true;
#endif
  }
  if (decision.type == "tuic") {
#if !defined(PCLI_HAS_TUIC)
    Wipe(&proxy.password);
    return false;
#else
    if (c->tuic_pool == 0) {
      Wipe(&proxy.password);
      return false;
    }
    const std::string host = DottedOrDomain(c->dest_be, decision.domain.empty()
                                                            ? c->domain
                                                            : decision.domain);
    if (host.empty()) {
      Wipe(&proxy.password);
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
    cfg.egress = c->egress;
    cfg.server_be = proxy.server_be;
    cfg.port = proxy.port;
    cfg.udp_mode = (proxy.method == "quic") ? 1 : 0;
    cfg.conns = proxy.conns;
    cfg.ports = proxy.ports;
    cfg.lan_src_be = c->lan_src_be;
    cfg.lan_sport = c->lan_sport;
    c->tuic = c->tuic_pool->OpenTcp(cfg, host, c->dest_port);
    Wipe(&proxy.password);
    Wipe(&proxy.uuid);
    Wipe(&cfg.password);
    Wipe(&cfg.uuid);
    if (c->tuic == 0) {
      return false;
    }
    c->fd = c->tuic->Fd();
    return true;
#endif
  }
  if (decision.type == "anytls") {
#if !defined(PCLI_HAS_ANYTLS)
    Wipe(&proxy.password);
    return false;
#else
    const std::string host = DottedOrDomain(c->dest_be, decision.domain.empty()
                                                            ? c->domain
                                                            : decision.domain);
    if (host.empty() || proxy.password.empty()) {
      Wipe(&proxy.password);
      return false;
    }
    c->tls_on = true;
    c->anytls_on = true;
    c->anytls_pass = proxy.password;
    c->anytls_host = host;
    c->anytls_port = c->dest_port;
    Wipe(&proxy.password);
    return true;
#endif
  }
  if (decision.type == "trusttunnel") {
#if !defined(PCLI_HAS_TRUSTTUNNEL)
    Wipe(&proxy.password);
    return false;
#else
    const std::string host = DottedOrDomain(c->dest_be, decision.domain.empty()
                                                            ? c->domain
                                                            : decision.domain);
    if (host.empty() || proxy.username.empty() || proxy.password.empty()) {
      Wipe(&proxy.password);
      return false;
    }
    char portbuf[16];
    std::snprintf(portbuf, sizeof(portbuf), "%u",
                  static_cast<unsigned>(c->dest_port));
    c->tls_on = true;
    c->tt_on = true;
    c->tt_user = proxy.username;
    c->tt_pass = proxy.password;
    c->tt_authority = net::JoinHostPort(host, c->dest_port);
    (void)portbuf;
    Wipe(&proxy.password);
    return true;
#endif
  }
  Wipe(&proxy.password);
  return false;
}

bool ConnectDirect(OutTcpState* c) {
#if defined(_WIN32)
  if ((ntohl(c->via_be) & 0xfffe0000u) == 0xc6120000u ||
      (c->table != 0 && c->table->IsFakeIp(c->via_be))) {
    PCLI_LOG_WARN << "direct refused fake-ip dest=" << DottedOrDomain(c->via_be, "");
    return false;
  }
  c->fd = net::ConnectIpv4(c->via_be, c->via_port, c->egress);
#else
  if (!DirectV6Slot(c->via_be) && DirectMustNotDial(c->table, c->via_be)) {
    PCLI_LOG_WARN << "direct refused fake-ip dest=" << net::Dotted4(c->via_be)
                  << (c->domain.empty() ? "" : " host=" + c->domain);
    return false;
  }
  c->fd = ConnectStream(c->via_be, c->via_port, c->egress);
#endif
  return c->fd != net::kInvalidSocket;
}

}  // namespace

namespace {

const std::int64_t kDialStuckMs = 2000;

/// 拨号超过 kDialStuckMs 还没就绪：打一次内核 TCP 状态，分辨 SYN 丢了
/// （state=2 SYN_SENT、retransmits>0）还是 TCP 通了但 TLS / REALITY 卡住（state=1）。
void LogDialStuck(OutTcpState* c) {
  c->dial_stuck = true;
#if defined(__linux__) && !defined(PCLI_GEMINI_MIXED)
  tcp_info ti;
  socklen_t len = sizeof(ti);
  std::memset(&ti, 0, sizeof(ti));
  const bool ok = c->fd >= 0 && ::getsockopt(c->fd, IPPROTO_TCP, TCP_INFO, &ti, &len) == 0;
#endif
  PCLI_LOG_WARN << "dial stuck via=" << c->via_tag << " host=" << c->domain << " phase="
                << c->phase << " after_ms=" << (DialNowMs() - c->dial_start_ms)
#if defined(__linux__) && !defined(PCLI_GEMINI_MIXED)
                << (ok ? " tcp_state=" : " tcp_info=unavailable")
                << (ok ? std::to_string(static_cast<int>(ti.tcpi_state)) : std::string())
                << (ok ? " retrans=" + std::to_string(static_cast<int>(ti.tcpi_retransmits)) +
                             " backoff=" + std::to_string(static_cast<int>(ti.tcpi_backoff)) +
                             " rto_us=" + std::to_string(ti.tcpi_rto)
                       : std::string());
#else
                << " tcp_info=unavailable";
#endif
}

}  // namespace

bool OutboundTcp::Start(route::Table* table, const route::Decision& decision,
                        std::uint32_t dest_be, std::uint16_t dest_port,
                        const std::string& domain) {
  if (state_ == 0) {
    return false;
  }
  OutTcpState* c = state_;
  c->dest_be = dest_be;
  c->dest_port = dest_port;
  c->domain = domain.empty() ? decision.domain : domain;
  c->via_be = dest_be;
  c->via_port = dest_port;
  c->via_tag = "direct";
  c->table = table;
  c->phase = kPhaseConn;
  c->dead = false;
  c->dial_start_ms = DialNowMs();
  c->dial_phase_ms = c->dial_start_ms;
  c->dial_stuck = false;

#if defined(_WIN32)
  const bool fake = (ntohl(dest_be) & 0xfffe0000u) == 0xc6120000u ||
                    (table != 0 && table->IsFakeIp(dest_be));
  if (fake) {
    std::string mapped;
    if (table == 0 || !table->FindFakeDomain(dest_be, &mapped) || mapped.empty()) {
      c->dead = true;
      return false;
    }
    c->domain = mapped;
  }
#endif

  if (!decision.allow || decision.type == "reject") {
    return false;
  }

  if (decision.type == "wireguard") {
#if defined(PCLI_GEMINI_MIXED)
    c->dead = true;
    return false;
#else
    // wg 出站：内核 TCP 绑 TUN + pin，SYN 回到 TUN 由 WgHub 送进隧道；之后同 direct 透传。
    c->via_tag = "wireguard";
    c->fd = dest_be != 0 ? WgConnectTcp(decision.outbound, dest_be, dest_port) : net::kInvalidSocket;
    c->dead = c->fd == net::kInvalidSocket;
    return !c->dead;
#endif
  }
  // An outbound's display name is never a routing protocol.
  const bool is_direct = decision.type == "direct";
  if (is_direct) {
#if defined(_WIN32)
    if (dest_be == 0) {
      c->dead = true;
      return false;
    }
    if (fake) {
      c->dns_job = windows::AskRealA(table, c->domain);
      if (c->dns_job < 1) {
        c->dead = true;
        return false;
      }
      c->via_be = 0;
      return true;
    }
#else
    const DirectFix fix = PlanDirectDial(table, dest_be, c->domain);
    if (fix.kind == kDirectReject) {
      PCLI_LOG_DEBUG << "direct reject unmapped fake-ip dest=" << net::Dotted4(dest_be);
      c->dead = true;
      return false;
    }
    if (fix.kind == kDirectResolve) {
#if defined(PCLI_GEMINI_MIXED)
      // Mixed resolves real direct hostname targets in its own Resolver.
      c->dead = true;
      return false;
#else
      DnsInbound* dns = DnsInbound::Current();
      const int job = dns != 0 ? dns->AskRealA(table, fix.host) : -1;
      if (job < 0) {
        PCLI_LOG_WARN << "direct fake-ip resolve failed host=" << fix.host;
        c->dead = true;
        return false;
      }
      c->domain = fix.host;
      c->dns_job = job;
      c->via_be = 0;
      PCLI_LOG_DEBUG << "direct resolve host=" << fix.host
                     << " fake=" << net::Dotted4(dest_be);
      return true;
#endif
    }
    c->via_be = fix.be;
    if (!fix.host.empty()) {
      c->domain = fix.host;
    }
#endif
  } else {
#if defined(_WIN32)
    route::Decision proxy_decision = decision;
    if (fake) {
      proxy_decision.domain = c->domain;
    }
    if (!PlanProxy(c, table, proxy_decision)) {
#else
    if (!PlanProxy(c, table, decision)) {
#endif
      c->dead = true;
      return false;
    }
  }

#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2 != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_on) {
    c->dead = !StartXhttp(c);
    return !c->dead;
  }
#endif

  if (!ConnectDirect(c)) {
    c->dead = true;
    return false;
  }
  return true;
}

void OutboundTcp::FillPoll(net::PollFd* p) const {
  if (p == 0 || state_ == 0) {
    return;
  }
  p->fd = state_->fd;
  p->events = 0;
  p->revents = 0;
  if (state_->fd == net::kInvalidSocket || state_->dead) {
    return;
  }
  // peer EOF 后套接字仍可读（level-trigger），再挂 POLLIN 会短唤醒空转。
  if (state_->peer_eof) {
#if defined(PCLI_HAS_XHTTP)
    if (state_->xhttp != 0) {
      p->events = state_->pending.empty() ? 0 : POLLIN;
      return;
    }
#endif
    if (!state_->pending.empty()) {
      p->events = static_cast<short>(p->events | POLLOUT);
    }
    return;
  }
  // hy2/tuic 的 UDP 只由 Pool::AppendPoll 登记一次。握手阶段也不能把
  // POLLOUT 挂到已 connect 的 UDP 上：套接字一直可写，poll 会空转一核。
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0) {
    p->fd = net::kInvalidSocket;
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0) {
    p->fd = net::kInvalidSocket;
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0) {
    p->fd = net::kInvalidSocket;
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0) {
    p->fd = net::kInvalidSocket;
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0) {
    p->fd = net::kInvalidSocket;
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (state_->xhttp != 0) {
    // eventfd 永远可写：只挂 POLLIN（握手推进、可读、发送窗口放开都会置位）。
    p->events = POLLIN;
    return;
  }
#endif
  if (state_->phase != kPhaseReady && !state_->dial_stuck && state_->dial_start_ms != 0 &&
      DialNowMs() - state_->dial_start_ms > kDialStuckMs) {
    LogDialStuck(state_);
  }
  p->events = static_cast<short>(p->events | POLLIN);
  if (state_->phase != kPhaseReady || WantWrite(state_)) {
    p->events = static_cast<short>(p->events | POLLOUT);
  }
}

void OutboundTcp::Drive(const net::PollFd& p) {
  if (state_ == 0 || state_->dead) {
    return;
  }
#if !defined(PCLI_GEMINI_MIXED)
  if (state_->dns_job > 0) {
    std::uint32_t be = 0;
#if defined(_WIN32)
    const int st = windows::TakeRealA(state_->dns_job, &be);
#else
    DnsInbound* dns = DnsInbound::Current();
    const int st = dns != 0 ? dns->TakeReal(state_->dns_job, &be) : -1;
#endif
    if (st == 0) {
      return;
    }
    state_->dns_job = 0;
#if defined(_WIN32)
    if (st < 0 || be == 0 || (ntohl(be) & 0xfffe0000u) == 0xc6120000u ||
        (state_->table != 0 && state_->table->IsFakeIp(be))) {
#else
    if (st < 0 || be == 0 ||
        (!DirectV6Slot(be) && DirectMustNotDial(state_->table, be))) {
#endif
      PCLI_LOG_WARN << "direct fake-ip no real A host=" << state_->domain;
      state_->dead = true;
      return;
    }
    state_->via_be = be;
    PCLI_LOG_DEBUG << "direct resolved host=" << state_->domain
                   << " dest=" << net::Dotted4(be);
    if (!ConnectDirect(state_)) {
      state_->dead = true;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  const bool is_hy2ml = (state_->hy2ml != 0);
#else
  const bool is_hy2ml = false;
#endif
#if defined(PCLI_HAS_TCPMESH)
  const bool is_tcpmesh = (state_->tcpmesh != 0);
#else
  const bool is_tcpmesh = false;
#endif
  if (state_->fd == net::kInvalidSocket && !is_hy2ml && !is_tcpmesh) {
    return;
  }
  if (state_->phase != kPhaseReady) {
    bool quic = false;
#if defined(PCLI_HAS_HYSTERIA2)
    if (state_->hy2 != 0) {
      quic = true;
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    if (state_->hy2m != 0) {
      quic = true;
    }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    if (state_->hy2ml != 0) {
      quic = true;
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    if (state_->tcpmesh != 0) {
      quic = true;
    }
#endif
#if defined(PCLI_HAS_TUIC)
    if (state_->tuic != 0) {
      quic = true;
    }
#endif
    // Match tcp_direct: only leave kPhaseConn on POLLOUT/ERR (connect done).
    // Never treat revents==0 as connect-ready — that raced EINPROGRESS and
    // broke TLS/proxy handshakes while china direct often won the race.
    if (!quic) {
      if (state_->phase == kPhaseConn) {
        if ((p.revents & (POLLOUT | POLLERR | POLLHUP)) == 0) {
          return;
        }
      } else if ((p.revents & (POLLIN | POLLOUT | POLLERR | POLLHUP)) == 0 &&
                 !WantWrite(state_)) {
        return;
      }
    }
    const int before = state_->phase;
    DriveHandshake(state_);
    if (!state_->dead && state_->phase != before) {
      const std::int64_t now = DialNowMs();
      PCLI_LOG_DEBUG << "dial via=" << state_->via_tag << " host=" << state_->domain
                     << " phase " << before << "->" << state_->phase << " +"
                     << (now - state_->dial_phase_ms) << "ms total "
                     << (now - state_->dial_start_ms) << "ms";
      state_->dial_phase_ms = now;
    }
    if (state_->dead) {
      char ip[INET_ADDRSTRLEN];
      in_addr a;
      a.s_addr = state_->dest_be;
      const char* dip = ::inet_ntop(AF_INET, &a, ip, sizeof(ip));
      PCLI_LOG_WARN << "outbound handshake failed via=" << state_->via_tag
                    << " dest=" << (dip != 0 ? dip : "?") << ":" << state_->dest_port
                    << " phase=" << before << "->" << state_->phase
                    << " after_ms=" << (DialNowMs() - state_->dial_start_ms)
                    << (state_->domain.empty() ? "" : " host=" + state_->domain);
    }
    return;
  }
  if ((p.revents & (POLLOUT | POLLIN)) != 0 && !state_->pending.empty()) {
    FlushPending(state_);
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0) {
    // Pool::DriveAll owns timer/packet progress. 这里只冲 pending。
    if (state_->hy2->Failed()) {
      state_->dead = true;
    } else {
      FlushPending(state_);
    }
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0) {
    if (state_->hy2m->Failed()) {
      state_->dead = true;
    } else {
      FlushPending(state_);
    }
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0) {
    if (state_->hy2ml->Failed()) {
      state_->dead = true;
    } else {
      FlushPending(state_);
    }
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0) {
    if (state_->tcpmesh->Failed()) {
      state_->dead = true;
    } else {
      FlushPending(state_);
    }
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0) {
    if (state_->tuic->Failed()) {
      state_->dead = true;
    } else {
      FlushPending(state_);
    }
    return;
  }
#endif
}

int OutboundTcp::WriteApp(const std::uint8_t* data, std::size_t n) {
  if (state_ == 0 || state_->dead || data == 0 || n == 0) {
    return -1;
  }
  if (state_->phase != kPhaseReady) {
    return 0;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0) {
    return WriteQuic(state_, data, n);
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0) {
    return WriteQuic(state_, data, n);
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0) {
    return WriteQuic(state_, data, n);
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0) {
    return WriteQuic(state_, data, n);
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0) {
    return WriteQuic(state_, data, n);
  }
#endif
  if (state_->pending.size() >= kMaxPending) {
    FlushPending(state_);
    if (state_->dead) {
      return -1;
    }
    if (state_->pending.size() >= kMaxPending) {
      return 0;
    }
  }
  std::vector<std::uint8_t> sealed;
  const std::uint8_t* out = data;
  std::size_t out_n = n;
#if defined(PCLI_HAS_VLESS)
  if (state_->vision != 0 && !state_->tls_splice_tx && state_->vision->TxDirect()) {
    // cmd 2 帧还没经外层 TLS 发完：之后的字节不能再进 TLS，也不能抢在它前面直写。
    state_->splice_pending.insert(state_->splice_pending.end(), data, data + n);
    FlushPending(state_);
    return state_->dead ? -1 : static_cast<int>(n);
  }
  if (state_->vision != 0 && state_->vision->TxPadding()) {
    protocol::VisionTx tx;
    if (!state_->vision->Pad(data, n, &tx)) {
      state_->dead = true;
      return -1;
    }
    // cmd 2 帧之后的半条记录等外层 TLS 发完再直写（StartSpliceTx）。
    state_->splice_pending.insert(state_->splice_pending.end(), tx.raw.begin(), tx.raw.end());
    sealed.swap(tx.tls);
    out = sealed.empty() ? 0 : &sealed[0];
    out_n = sealed.size();
  } else
#endif
#if defined(PCLI_HAS_VMESS)
  if (state_->vmess != 0) {
    if (!state_->vmess->Seal(data, n, &sealed)) {
      state_->dead = true;
      return -1;
    }
    out = sealed.empty() ? 0 : &sealed[0];
    out_n = sealed.size();
  } else
#endif
#if defined(PCLI_HAS_SS2022)
      if (state_->ss != 0) {
    if (!state_->ss->Seal(data, n, &sealed)) {
      state_->dead = true;
      return -1;
    }
    out = sealed.empty() ? 0 : &sealed[0];
    out_n = sealed.size();
  } else
#endif
#if defined(PCLI_HAS_SOCKS5)
      if (state_->socks != 0) {
    if (!state_->socks->Seal(data, n, &sealed)) {
      state_->dead = true;
      return -1;
    }
    out = sealed.empty() ? 0 : &sealed[0];
    out_n = sealed.size();
  } else
#endif
#if defined(PCLI_HAS_HTTP)
      if (state_->http != 0) {
    if (!state_->http->Seal(data, n, &sealed)) {
      state_->dead = true;
      return -1;
    }
    out = sealed.empty() ? 0 : &sealed[0];
    out_n = sealed.size();
  } else
#endif
  {
  }
  if (out_n == 0) {
    return static_cast<int>(n);
  }
  if (state_->pending.empty()) {
    const int wrote = RawWrite(state_, out, out_n);
    if (wrote == static_cast<int>(out_n)) {
      return static_cast<int>(n);
    }
    if (wrote > 0) {
      state_->pending.insert(state_->pending.end(), out + wrote, out + out_n);
      return static_cast<int>(n);
    }
    if (wrote == -1) {
      state_->pending.insert(state_->pending.end(), out, out + out_n);
      return static_cast<int>(n);
    }
    state_->dead = true;
    return -1;
  }
  state_->pending.insert(state_->pending.end(), out, out + out_n);
  FlushPending(state_);
  if (state_->dead) {
    return -1;
  }
  // hy2/tuic Write 只进流队列。DriveAll 在 Pump 之后再跑一轮，
  // 不要每条流每次 WriteApp 都 DriveSession 一遍共用 QUIC。
  return static_cast<int>(n);
}

int OutboundTcp::WriteAppVec(const std::uint8_t* const* bufs, const std::size_t* lens, int count) {
  if (state_ == 0 || state_->dead || bufs == 0 || lens == 0 || count <= 0) {
    return -1;
  }
  if (state_->phase != kPhaseReady) {
    return 0;
  }
#if !defined(_WIN32)
  if (PlainDirectState(state_) && state_->pending.empty()) {
    iovec iov[32];
    int n = count > 32 ? 32 : count;
    int iov_n = 0;
    for (int i = 0; i < n; ++i) {
      if (bufs[i] != 0 && lens[i] > 0) {
        iov[iov_n].iov_base = const_cast<std::uint8_t*>(bufs[i]);
        iov[iov_n].iov_len = lens[i];
        ++iov_n;
      }
    }
    if (iov_n == 0) {
      return 0;
    }
    msghdr msg;
    std::memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = static_cast<std::size_t>(iov_n);
    ssize_t w;
    do {
#if defined(__APPLE__)
      w = ::sendmsg(state_->fd, &msg, 0); // SO_NOSIGPIPE set at socket creation
#else
      w = ::sendmsg(state_->fd, &msg, MSG_NOSIGNAL);
#endif
    } while (w < 0 && errno == EINTR);
    if (w > 0) {
      return static_cast<int>(w);
    }
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return 0;
    }
    state_->dead = true;
    return -1;
  }
#endif
  return WriteApp(bufs[0], lens[0]);
}

int OutboundTcp::ReadAppVec(std::uint8_t* const* bufs, const std::size_t* lens, int count) {
  if (state_ == 0 || state_->dead || bufs == 0 || lens == 0 || count <= 0) {
    return -2;
  }
  if (!state_->early.empty() || state_->phase != kPhaseReady || state_->peer_eof) {
    return ReadApp(bufs[0], lens[0]);
  }
#if !defined(_WIN32)
  if (PlainDirectState(state_)) {
    iovec iov[32];
    int n = count > 32 ? 32 : count;
    int iov_n = 0;
    for (int i = 0; i < n; ++i) {
      if (bufs[i] != 0 && lens[i] > 0) {
        iov[iov_n].iov_base = bufs[i];
        iov[iov_n].iov_len = lens[i];
        ++iov_n;
      }
    }
    if (iov_n == 0) {
      return -1;
    }
    ssize_t r;
    do {
      r = ::readv(state_->fd, iov, iov_n);
    } while (r < 0 && errno == EINTR);
    if (r > 0) {
      return static_cast<int>(r);
    }
    if (r == 0) {
      state_->peer_eof = true;
      return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return -1;
    }
    state_->dead = true;
    return -2;
  }
#endif
  return ReadApp(bufs[0], lens[0]);
}

int OutboundTcp::ReadApp(std::uint8_t* buf, std::size_t n) {
  if (state_ == 0 || state_->dead || buf == 0 || n == 0) {
    return -2;
  }
  if (!state_->early.empty()) {
    const std::size_t take =
        state_->early.size() < n ? state_->early.size() : n;
    std::memcpy(buf, &state_->early[0], take);
    state_->early.erase(state_->early.begin(),
                       state_->early.begin() + static_cast<std::ptrdiff_t>(take));
    return static_cast<int>(take);
  }
  if (state_->phase != kPhaseReady) {
    return -1;
  }
  if (state_->peer_eof) {
    return 0;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (state_->hy2 != 0) {
    const int r = RawRead(state_, buf, n);
    if (r == 0) {
      state_->peer_eof = true;
    }
    return r;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (state_->hy2m != 0) {
    const int r = RawRead(state_, buf, n);
    if (r == 0) {
      state_->peer_eof = true;
    }
    return r;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (state_->hy2ml != 0) {
    const int r = RawRead(state_, buf, n);
    if (r == 0) {
      state_->peer_eof = true;
    }
    return r;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (state_->tcpmesh != 0) {
    const int r = RawRead(state_, buf, n);
    if (r == 0) {
      state_->peer_eof = true;
    }
    return r;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (state_->tuic != 0) {
    const int r = RawRead(state_, buf, n);
    if (r == 0) {
      state_->peer_eof = true;
    }
    return r;
  }
#endif
  if (PlainDirectState(state_)) {
    const int r = net::Recv(state_->fd, buf, n);
    if (r > 0) {
      return r;
    }
    if (r == 0) {
      state_->peer_eof = true;
      return 0;
    }
    const int err = net::LastSocketError();
    if (net::SocketWouldBlock(err) || net::SocketInterrupted(err)) {
      return -1;
    }
    state_->dead = true;
    return -2;
  }
  std::uint8_t raw[16384];
  const int r = RawRead(state_, raw, sizeof(raw));
  if (r == -1) {
    return -1;
  }
  if (r == 0 && state_->vless_head != 0) {
    PCLI_LOG_WARN << "vless reply failed";  // 没给响应头就关了（UUID 不对等）
    return -2;
  }
#if defined(PCLI_HAS_VMESS)
  if (r == 0 && state_->vmess != 0 && !state_->vmess->HeaderDone()) {
    PCLI_LOG_WARN << "vmess reply failed";
    return -2;
  }
#endif
  if (r == 0) {
    state_->peer_eof = true;
    return 0;
  }
  if (r < 0) {
    return -2;
  }
#if defined(PCLI_HAS_VMESS)
  if (state_->vmess != 0) {
    std::vector<std::vector<std::uint8_t> > pieces;
    if (state_->vmess->Feed(raw, static_cast<std::size_t>(r), &pieces) < 0) {
      return -2;
    }
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      state_->early.insert(state_->early.end(), pieces[i].begin(), pieces[i].end());
    }
    if (state_->vmess->PeerFin()) {
      state_->peer_eof = true;
    }
    if (state_->early.empty()) {
      return state_->peer_eof ? 0 : -1;
    }
    const std::size_t take =
        state_->early.size() < n ? state_->early.size() : n;
    std::memcpy(buf, &state_->early[0], take);
    state_->early.erase(state_->early.begin(),
                       state_->early.begin() + static_cast<std::ptrdiff_t>(take));
    return static_cast<int>(take);
  }
#endif
#if defined(PCLI_HAS_SS2022)
  if (state_->ss != 0) {
    std::vector<std::vector<std::uint8_t> > pieces;
    if (state_->ss->Feed(raw, static_cast<std::size_t>(r), &pieces) < 0) {
      return -2;
    }
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      state_->early.insert(state_->early.end(), pieces[i].begin(), pieces[i].end());
    }
    if (state_->early.empty()) {
      return -1;
    }
    const std::size_t take =
        state_->early.size() < n ? state_->early.size() : n;
    std::memcpy(buf, &state_->early[0], take);
    state_->early.erase(state_->early.begin(),
                       state_->early.begin() + static_cast<std::ptrdiff_t>(take));
    return static_cast<int>(take);
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (state_->socks != 0) {
    std::vector<std::vector<std::uint8_t> > pieces;
    if (state_->socks->Feed(raw, static_cast<std::size_t>(r), &pieces) < 0) {
      return -2;
    }
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      state_->early.insert(state_->early.end(), pieces[i].begin(), pieces[i].end());
    }
    if (state_->early.empty()) {
      return -1;
    }
    const std::size_t take =
        state_->early.size() < n ? state_->early.size() : n;
    std::memcpy(buf, &state_->early[0], take);
    state_->early.erase(state_->early.begin(),
                       state_->early.begin() + static_cast<std::ptrdiff_t>(take));
    return static_cast<int>(take);
  }
#endif
#if defined(PCLI_HAS_HTTP)
  if (state_->http != 0) {
    std::vector<std::vector<std::uint8_t> > pieces;
    if (state_->http->Feed(raw, static_cast<std::size_t>(r), &pieces) < 0) {
      return -2;
    }
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      state_->early.insert(state_->early.end(), pieces[i].begin(), pieces[i].end());
    }
    if (state_->early.empty()) {
      return -1;
    }
    const std::size_t take =
        state_->early.size() < n ? state_->early.size() : n;
    std::memcpy(buf, &state_->early[0], take);
    state_->early.erase(state_->early.begin(),
                       state_->early.begin() + static_cast<std::ptrdiff_t>(take));
    return static_cast<int>(take);
  }
#endif
  std::size_t off = 0;
  if (!StripVlessHead(state_, raw, static_cast<std::size_t>(r), &off)) {
    return -2;
  }
  if (off == static_cast<std::size_t>(r)) {
    return ReadApp(buf, n);  // 这一读只有响应头；剥完后 off < r，不会再递归
  }
  const std::size_t left = static_cast<std::size_t>(r) - off;
#if defined(PCLI_HAS_VLESS)
  if (state_->vision != 0 && state_->vision->RxPadding()) {
    // 走到这里时 early 一定是空的（ReadApp 开头先交 early）。
    if (!state_->vision->Unpad(raw + off, left, &state_->early)) {
      PCLI_LOG_WARN << "vless vision: bad padding frame";
      return -2;
    }
    if (state_->vision->RxDirect()) {
      // 顺序：帧后剩余字节（已在 early）→ TLS 里没取走的明文 → 已收未解密的字节，之后直读套接字。
      state_->tls_splice_rx = true;
      PCLI_LOG_DEBUG << "vless vision: rx direct";
      if (state_->tls != 0 && !state_->tls->TakeBuffered(&state_->early)) {
        return -2;
      }
    }
    // 这一段全是填充时 TLS 里可能还有已收的记录，不会再来 POLLIN：接着读到真正 EAGAIN。
    // 不为空时开头那段 early 分支直接交出。
    return ReadApp(buf, n);
  }
#endif
  const std::size_t take = left < n ? left : n;
  std::memcpy(buf, raw + off, take);
  if (take < left) {
    state_->early.insert(state_->early.end(), raw + off + take, raw + r);
  }
  return static_cast<int>(take);
}

void OutboundTcp::ShutdownWrite() {
  if (state_ == 0 || state_->write_shutdown) {
    return;
  }
  state_->write_shutdown = true;
#if defined(PCLI_HAS_VMESS)
  if (state_->vmess != 0) {
    std::vector<std::uint8_t> eof;
    if (state_->vmess->SealEof(&eof)) {
      state_->pending.insert(state_->pending.end(), eof.begin(), eof.end());
    }
  }
#endif
  if (!state_->pending.empty()) {
    FlushPending(state_);
    if (state_->dead) {
      return;
    }
    if (!state_->pending.empty()) {
      state_->shut_write_pending = true;
      return;
    }
  }
  DoShutdownWrite(state_);
}

}  // namespace stack
}  // namespace pcli
