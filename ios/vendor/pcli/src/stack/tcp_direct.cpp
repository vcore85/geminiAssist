#include "pcli/stack/v6_edge.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/route/table.hpp"
#include "pcli/log.hpp"
#include <sstream>
#include "pcli/stack/api_hub.hpp"
#include "pcli/stack/conn_track.hpp"
#include "pcli/stack/flow.hpp"
#include "pcli/stack/icmp_direct.hpp"
#include "pcli/stack/tcp_direct.hpp"
#include "pcli/stack/urltest.hpp"
#include "pcli/stack/wire.hpp"
#include "pcli/stack/udp_direct.hpp"
#include "pcli/stack/dns_inbound.hpp"
#include "pcli/stack/fake_ip_direct.hpp"
#include "pcli/stack/egress.hpp"
#include "pcli/stack/debug_hub.hpp"
#include "pcli/stack/mem_tune.hpp"
#include "pcli/stack/check_hub.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/wg_hub.hpp"
#include "pcli/stack/stop.hpp"
#include "pcli/stack/hot_converge.hpp"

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
#include "pcli/protocol/vision.hpp"
#include "pcli/protocol/vless.hpp"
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

#include "pcli/net/packet.hpp"
#include "pcli/net/sniff.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <new>
#include <string>
#include <vector>

namespace pcli {
namespace stack {
namespace {

const int kMss = 1200;
const std::size_t kSniffCap = 2048u;
const unsigned kFin = 0x01u;
const unsigned kSyn = 0x02u;
const unsigned kRst = 0x04u;
const unsigned kPsh = 0x08u;
const unsigned kAck = 0x10u;

enum ConnState {
  kConnecting = 0,
  kSynAck = 1,
  kEstablished = 2,
  kFinSent = 3,
  kTls = 4,
  kReply = 5,
  kWs = 6, kGun = 7, kXhttp = 8, kAnytls = 9, kTrust = 10
};

struct Key {
  std::uint32_t src;
  std::uint32_t dst;
  std::uint16_t sport;
  std::uint16_t dport;
  bool operator<(const Key& o) const {
    if (src != o.src) {
      return src < o.src;
    }
    if (dst != o.dst) {
      return dst < o.dst;
    }
    if (sport != o.sport) {
      return sport < o.sport;
    }
    return dport < o.dport;
  }
};

struct Conn {
  Key key;
  int fd_;
  FlowPipe* pipe_;
  ConnState state_;
  std::uint32_t isn_;
  std::uint32_t our_seq_;
  std::uint32_t their_seq_;
  std::int64_t last_ms_;
  std::int64_t last_tx_ms_;
  bool fin_sent_;
  bool fin_rcvd_;
  bool local_fin_pending_;
  bool dead_;
  std::vector<std::uint8_t> pending_;
  std::uint32_t via_be_;
  std::uint16_t via_port_;
  int dns_job_;
  /// 非空：判定为该 wireguard 出站（sniff/域名命中），用 pin 拨号经 TUN 进隧道。
  std::string wg_out_;
  int reply_need_;
  /// VLESS 响应头：0 无/已剥完，1 等版本字节，2 等附加长度，3 跳附加字节。
  int vless_head_;
  int vless_skip_;
  bool peer_fin_;
  std::vector<std::uint8_t> early_;
  bool sniff_pending_;
  bool local_open_;
  std::vector<std::uint8_t> sniff_buf_;
  std::int64_t sniff_start_ms_;
  std::string domain_;
  /// API 连接登记（API 没开时为 0）。CloseConn 里关。
  ConnEntry* track_;
#if defined(PCLI_HAS_PROXY)
  bool tls_on_;
  bool tls_ready_;
  bool tls_insecure_;
  std::string tls_sni_;
  /// REALITY 公钥与 short id 原文；公钥为空表示普通 TLS。
  std::string tls_reality_pbk_;
  std::string tls_reality_sid_;
  std::string tls_reality_fp_;
  std::string tls_ca_;
  tls::Session* tls_;
#endif
#if defined(PCLI_HAS_VLESS)
  /// XTLS Vision；flow 为空时是 0。和 tls_ 一样在 CloseConn 里释放。
  protocol::VisionCtx* vision_;
  /// 上行已绕过外层 TLS：cmd 2 帧经 TLS 发完后才置位。
  bool tls_splice_tx_;
  /// 下行已绕过外层 TLS：收到 cmd 2 帧后置位。
  bool tls_splice_rx_;
  /// cmd 2 帧还在 pending_ 里时，后续上行字节先放这里，置 tls_splice_tx_ 后再直写。
  std::vector<std::uint8_t> splice_pending_;
  /// 收到本地 FIN 时上行还没发完：发完再关写端。
  bool splice_shut_wait_;
#endif
#if defined(PCLI_HAS_WS)
  bool ws_on_;
  bool ws_ready_;
  std::string ws_path_;
  std::string ws_host_;
  ws::Session* ws_;
#endif
#if defined(PCLI_HAS_GUN)
  bool gun_on_;
  bool gun_ready_;
  std::string gun_service_;
  std::string gun_host_;
  gun::Session* gun_;
#endif
#if defined(PCLI_HAS_XHTTP)
  bool xhttp_on_;
  bool xhttp_ready_;
  /// 连接、TLS 和 HTTP/2 都归本线程的 XhttpPool，fd_ 是流的 eventfd。
  XhttpDial xhttp_dial_;
  XhttpStream* xhttp_;
#endif
#if defined(PCLI_HAS_ANYTLS)
  bool anytls_on_;
  bool anytls_ready_;
  bool anytls_udp_;
  std::string anytls_pass_;
  std::string anytls_host_;
  std::uint16_t anytls_port_;
  anytls::Session* anytls_;
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  bool tt_on_;
  bool tt_ready_;
  std::string tt_user_;
  std::string tt_pass_;
  std::string tt_authority_;
  trusttunnel::Session* tt_;
#endif
#if defined(PCLI_HAS_VMESS)
  protocol::Vmess* vmess_;
#endif
#if defined(PCLI_HAS_SS2022)
  protocol::Ss2022* ss_;
#endif
#if defined(PCLI_HAS_SOCKS5)
  protocol::Socks5* socks_;
#endif
#if defined(PCLI_HAS_HTTP)
  protocol::Http* http_;
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Link* hy2_;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Link* hy2m_;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::TcpStream* hy2ml_;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::TcpStream* tcpmesh_;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Link* tuic_;
#endif
  Conn()
      : fd_(-1),
        pipe_(0),
        state_(kConnecting),
        isn_(0),
        our_seq_(0),
        their_seq_(0),
        last_ms_(0),
        last_tx_ms_(0),
        fin_sent_(false),
        fin_rcvd_(false),
        local_fin_pending_(false),
        dead_(false),
        via_be_(0),
        via_port_(0),
        dns_job_(0),
        reply_need_(0),
        vless_head_(0),
        vless_skip_(0),
        peer_fin_(false),
        sniff_pending_(false),
        local_open_(false),
        sniff_start_ms_(0),
        track_(0)
#if defined(PCLI_HAS_PROXY)
        ,
        tls_on_(false),
        tls_ready_(false),
        tls_insecure_(false),
        tls_(0)
#endif
#if defined(PCLI_HAS_VLESS)
        ,
        vision_(0),
        tls_splice_tx_(false),
        tls_splice_rx_(false),
        splice_shut_wait_(false)
#endif
#if defined(PCLI_HAS_WS)
        ,
        ws_on_(false),
        ws_ready_(false),
        ws_(0)
#endif
#if defined(PCLI_HAS_GUN)
        ,
        gun_on_(false),
        gun_ready_(false),
        gun_(0)
#endif
#if defined(PCLI_HAS_XHTTP)
        ,
        xhttp_on_(false),
        xhttp_ready_(false),
        xhttp_(0)
#endif
#if defined(PCLI_HAS_ANYTLS)
        ,
        anytls_on_(false),
        anytls_ready_(false),
        anytls_udp_(false),
        anytls_port_(0),
        anytls_(0)
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
        ,
        tt_on_(false),
        tt_ready_(false),
        tt_(0)
#endif
#if defined(PCLI_HAS_VMESS)
        ,
        vmess_(0)
#endif
#if defined(PCLI_HAS_SS2022)
        ,
        ss_(0)
#endif
#if defined(PCLI_HAS_SOCKS5)
        ,
        socks_(0)
#endif
#if defined(PCLI_HAS_HTTP)
        ,
        http_(0)
#endif
#if defined(PCLI_HAS_HYSTERIA2)
        ,
        hy2_(0)
#endif
#if defined(PCLI_HAS_HY2MESH)
        ,
        hy2m_(0)
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
        ,
        hy2ml_(0)
#endif
#if defined(PCLI_HAS_TCPMESH)
        ,
        tcpmesh_(0)
#endif
#if defined(PCLI_HAS_TUIC)
        ,
        tuic_(0)
#endif
  {
  }
};

struct TcpIn {
  Key key;
  std::uint32_t seq;
  unsigned flags;
  const std::uint8_t* payload;
  std::size_t payload_len;
  TcpIn() : seq(0), flags(0), payload(0), payload_len(0) {}
};

struct TcpSeg {
  std::uint32_t seq;
  unsigned flags;
  const std::uint8_t* payload;
  std::size_t payload_len;
  TcpSeg() : seq(0), flags(0), payload(0), payload_len(0) {}
};

struct Stack {
  tun::Device* device;
  std::string egress;
  EgressWatch watch;
  std::map<Key, Conn> conns;
  route::Table* route;
  int max_conn;
  UdpDirect* udp;
  IcmpDirect* icmp;
  Wire* wire;
  MixedInbound* mixed;
  /// 有 wg 出站时非空：TUN 包先经它分流。
  WgHub* wg;
#if defined(PCLI_HAS_HYSTERIA2)
  hy2::Pool hy2_pool;
#endif
#if defined(PCLI_HAS_HY2MESH)
  hy2m::Pool hy2m_pool;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  hy2ml::Pool hy2ml_pool;
#endif
#if defined(PCLI_HAS_TCPMESH)
  tcpmesh::Pool tcpmesh_pool;
#endif
#if defined(PCLI_HAS_TUIC)
  tuic::Pool tuic_pool;
#endif
#if defined(PCLI_HAS_XHTTP)
  /// 栈线程上的 XHTTP 连接池（mini 代理流、workers=1 的 mixed、UDP 隧道共用）。
  XhttpPool xhttp_pool;
#endif
};

std::int64_t NowMs() {
  timeval tv;
  std::memset(&tv, 0, sizeof(tv));
  ::gettimeofday(&tv, 0);
  return static_cast<std::int64_t>(tv.tv_sec) * 1000 +
         static_cast<std::int64_t>(tv.tv_usec) / 1000;
}

std::string DestHost(const Conn* c) {
  if (c != 0 && !c->domain_.empty()) {
    return c->domain_;
  }
  if (c == 0) {
    return "?";
  }
  return net::Dotted4(c->key.dst);
}

void LogTcp(const Conn* c, const std::string& event) {
  if (c == 0) {
    return;
  }
  if (event.empty()) {
    PCLI_LOG_DEBUG << "tcp " << net::Dotted4(c->key.src) << ":" << c->key.sport << " -> "
                   << DestHost(c) << ":" << c->key.dport;
  } else {
    PCLI_LOG_DEBUG << "tcp " << net::Dotted4(c->key.src) << ":" << c->key.sport << " -> "
                   << DestHost(c) << ":" << c->key.dport << " " << event;
  }
}

std::uint32_t NextIsn() {
  static std::uint32_t seq = 1000;
  seq += 64000u;
  return seq;
}

std::uint16_t Csum(const std::uint8_t* data, std::size_t length, std::uint32_t extra) {
  std::uint32_t sum = extra;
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

std::uint32_t ReadU32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}

void WriteU16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v);
}

void WriteU32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>(v >> 16);
  p[2] = static_cast<std::uint8_t>(v >> 8);
  p[3] = static_cast<std::uint8_t>(v);
}

void PumpFromServer(Stack* st, Conn* c);
void FlushEarly(Stack* st, Conn* c);
void FlushPending(Conn* c);

/// 上行已绕过外层 TLS（XTLS Vision 直连）。
bool SpliceTx(const Conn* c) {
#if defined(PCLI_HAS_VLESS)
  return c->tls_splice_tx_;
#else
  (void)c;
  return false;
#endif
}

/// 下行已绕过外层 TLS（XTLS Vision 直连）。
bool SpliceRx(const Conn* c) {
#if defined(PCLI_HAS_VLESS)
  return c->tls_splice_rx_;
#else
  (void)c;
  return false;
#endif
}

#if defined(PCLI_HAS_PROXY)
/// 外层 TLS 有密文没写完。上行直连后不再看 TLS 的写状态。
bool TlsWantWrite(const Conn* c) { return c->tls_ != 0 && !SpliceTx(c) && c->tls_->WantWrite(); }
#endif

#if defined(PCLI_HAS_VLESS)
/// Vision 上行：填充阶段包帧进 pending_；cmd 2 帧还没经 TLS 发完时放 splice_pending_。
/// 返回 false 表示不归 Vision 管（不是 Vision 连接，或填充已结束），调用方照常排队。
bool VisionOut(Conn* c, const std::uint8_t* data, std::size_t n) {
  if (c->vision_ == 0 || c->tls_splice_tx_) {
    return false;
  }
  if (c->vision_->TxDirect()) {
    c->splice_pending_.insert(c->splice_pending_.end(), data, data + n);
    return true;
  }
  if (!c->vision_->TxPadding()) {
    return false;
  }
  protocol::VisionTx tx;
  if (!c->vision_->Pad(data, n, &tx)) {
    c->dead_ = true;
    return true;
  }
  c->pending_.insert(c->pending_.end(), tx.tls.begin(), tx.tls.end());
  // cmd 2 帧之后的半条记录等外层 TLS 发完再直写（StartSpliceTx）。
  c->splice_pending_.insert(c->splice_pending_.end(), tx.raw.begin(), tx.raw.end());
  return true;
}

/// Vision 下行：io 进来是 VLESS 正文，出去是内层字节。收到 cmd 2 时转直读，
/// 并把 TLS 里没取走的明文和已收的密文接在后面。坏帧返回 false。
bool VisionIn(Conn* c, std::vector<std::uint8_t>* io) {
  if (c->vision_ == 0 || !c->vision_->RxPadding()) {
    return true;
  }
  std::vector<std::uint8_t> out;
  if (!c->vision_->Unpad(io->empty() ? 0 : &(*io)[0], io->size(), &out)) {
    PCLI_LOG_WARN << "vless vision: bad padding frame";
    return false;
  }
  if (c->vision_->RxDirect()) {
    c->tls_splice_rx_ = true;
    PCLI_LOG_DEBUG << "vless vision: rx direct";
    if (c->tls_ != 0 && !c->tls_->TakeBuffered(&out)) {
      return false;
    }
  }
  io->swap(out);
  return true;
}
#endif

/// pending_ 已经全部经外层 TLS 发完、上一帧是 Vision cmd 2 时切到直写套接字。切了返回 true。
bool StartSpliceTx(Conn* c) {
#if defined(PCLI_HAS_VLESS)
  if (c->vision_ == 0 || c->tls_splice_tx_ || !c->vision_->TxDirect() || !c->pending_.empty()) {
    return false;
  }
  // tls::Session::Write 只在密文全部写进套接字后才报告成功，pending_ 空即外层 TLS 已发完。
  c->tls_splice_tx_ = true;
  c->pending_.swap(c->splice_pending_);
  PCLI_LOG_DEBUG << "vless vision: tx direct";
  return true;
#else
  (void)c;
  return false;
#endif
}

/// Vision 连接上延后的写端关闭：上行全部发完才关（没转直连时先发 close_notify）。
void FinishSpliceShut(Conn* c) {
#if defined(PCLI_HAS_VLESS)
  if (!c->splice_shut_wait_ || !c->pending_.empty() || !c->splice_pending_.empty()) {
    return;
  }
  c->splice_shut_wait_ = false;
  if (c->tls_ != 0 && !c->tls_splice_tx_) {
    c->tls_->Shutdown();
  }
  if (c->fd_ >= 0) {
    ::shutdown(c->fd_, SHUT_WR);
  }
#else
  (void)c;
#endif
}
bool RouteConn(Stack* st, Conn* c, const std::string& sniff_domain, net::SniffProto proto);

void CloseConn(Conn* c) {
  TrackClose(c->track_);
  c->track_ = 0;
  if (c->pipe_ != 0) {
    FlowPipe* held = c->pipe_;
    c->pipe_ = 0;
    if (held->Idle()) {
      delete held;
    } else {
      held->Abandon();
    }
  }
#if defined(PCLI_HAS_PROXY)
  if (c->tls_ != 0) {
    delete c->tls_;
    c->tls_ = 0;
  }
#endif
#if defined(PCLI_HAS_VLESS)
  delete c->vision_;
  c->vision_ = 0;
#endif
#if defined(PCLI_HAS_VMESS)
  delete c->vmess_;
  c->vmess_ = 0;
#endif
#if defined(PCLI_HAS_SS2022)
  delete c->ss_;
  c->ss_ = 0;
#endif
#if defined(PCLI_HAS_SOCKS5)
  delete c->socks_;
  c->socks_ = 0;
#endif
#if defined(PCLI_HAS_HTTP)
  delete c->http_;
  c->http_ = 0;
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2_ != 0) {
    delete c->hy2_;
    c->hy2_ = 0;
    c->fd_ = -1;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m_ != 0) {
    delete c->hy2m_;
    c->hy2m_ = 0;
    c->fd_ = -1;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0) {
    delete c->hy2ml_;
    c->hy2ml_ = 0;
    c->fd_ = -1;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0) {
    delete c->tcpmesh_;
    c->tcpmesh_ = 0;
    c->fd_ = -1;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic_ != 0) {
    delete c->tuic_;
    c->tuic_ = 0;
    c->fd_ = -1;
  }
#endif
#if defined(PCLI_HAS_WS)
  delete c->ws_;
  c->ws_ = 0;
#endif
#if defined(PCLI_HAS_GUN)
  delete c->gun_;
  c->gun_ = 0;
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_ != 0) {
    delete c->xhttp_;  // eventfd 归流关
    c->xhttp_ = 0;
    c->fd_ = -1;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  delete c->anytls_;
  c->anytls_ = 0;
  for (std::size_t i = 0; i < c->anytls_pass_.size(); ++i) {
    c->anytls_pass_[i] = '\0';
  }
  c->anytls_pass_.clear();
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  delete c->tt_;
  c->tt_ = 0;
  for (std::size_t i = 0; i < c->tt_pass_.size(); ++i) {
    c->tt_pass_[i] = '\0';
  }
  c->tt_pass_.clear();
  c->tt_user_.clear();
#endif
  if (c->dns_job_ > 0) {
    DnsInbound* dns = DnsInbound::Current();
    if (dns != 0) {
      dns->CancelReal(c->dns_job_);
    }
    c->dns_job_ = 0;
  }
  if (c->fd_ >= 0) {
    ::close(c->fd_);
    c->fd_ = -1;
  }
}

void WriteAll(tun::Device* device, const std::uint8_t* pkt, std::size_t total) {
  for (int attempt = 0; attempt < 20; ++attempt) {
    Result<std::size_t> n = device->Write(pkt, total);
    if (n.Ok()) {
      return;
    }
    const int err = n.Error().value();
    if (err != EAGAIN && err != EWOULDBLOCK) {
      return;
    }
    pollfd waitp;
    waitp.fd = device->NativeFd();
    waitp.events = POLLOUT;
    waitp.revents = 0;
    ::poll(&waitp, 1, 20);
  }
}

#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
bool UsesLite(const Conn& c) {
  return
#if defined(PCLI_HAS_HY2MESHLITE)
      c.hy2ml_ != 0 || (c.pipe_ != 0 && c.pipe_->decision.type == "hy2meshlite") ||
#endif
#if defined(PCLI_HAS_TCPMESH)
      c.tcpmesh_ != 0 || (c.pipe_ != 0 && c.pipe_->decision.type == "tcpmesh") ||
#endif
      false;
}

// 嗅探最多预收 2048 字节。为选路前已通告的 65535 字节窗口保留余量。
const std::size_t kLitePendingCap = 65535u + kSniffCap;

std::uint16_t LiteWindow(const Conn& c) {
  const std::size_t room = kLitePendingCap - c.pending_.size();
  return static_cast<std::uint16_t>(std::min<std::size_t>(65535u, room));
}
#endif

void SendTcp(Stack* st, const Conn& c, const TcpSeg& seg) {
  std::uint8_t pkt[1500];
  const std::size_t ip_len = 20;
  const std::size_t tcp_len = 20;
  if (seg.payload_len > 1400) {
    return;
  }
  const std::size_t total = ip_len + tcp_len + seg.payload_len;
  std::memset(pkt, 0, total);
  pkt[0] = 0x45;
  pkt[8] = 64;
  pkt[9] = 6;
  WriteU16(pkt + 2, static_cast<std::uint16_t>(total));
  std::memcpy(pkt + 12, &c.key.dst, 4);
  std::memcpy(pkt + 16, &c.key.src, 4);
  WriteU16(pkt + 10, Csum(pkt, ip_len, 0));

  std::uint8_t* tcp = pkt + ip_len;
  WriteU16(tcp + 0, c.key.dport);
  WriteU16(tcp + 2, c.key.sport);
  WriteU32(tcp + 4, seg.seq);
  WriteU32(tcp + 8, c.their_seq_);
  tcp[12] = 0x50;
  tcp[13] = static_cast<std::uint8_t>(seg.flags);
  std::uint16_t wnd = 65535;
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
  if (UsesLite(c)) {
    wnd = LiteWindow(c);
  }
#endif
  WriteU16(tcp + 14, wnd);
  if (seg.payload_len > 0 && seg.payload != 0) {
    std::memcpy(tcp + tcp_len, seg.payload, seg.payload_len);
  }
  std::uint32_t pseudo = 0;
  for (int i = 0; i < 8; i += 2) {
    pseudo += static_cast<std::uint32_t>(pkt[12 + i]) << 8;
    pseudo += pkt[13 + i];
  }
  pseudo += 6u;
  pseudo += static_cast<std::uint32_t>(tcp_len + seg.payload_len);
  WriteU16(tcp + 16, Csum(tcp, tcp_len + seg.payload_len, pseudo));
  WriteAll(st->device, pkt, total);
}

void SendAck(Stack* st, Conn* c) {
  TcpSeg seg;
  seg.seq = c->our_seq_;
  seg.flags = kAck;
  SendTcp(st, *c, seg);
}

void SendRst(Stack* st, Conn* c) {
  TcpSeg seg;
  seg.seq = c->our_seq_;
  seg.flags = kRst | kAck;
  SendTcp(st, *c, seg);
}

void SendSynAck(Stack* st, Conn* c) {
  TcpSeg seg;
  seg.seq = c->isn_;
  seg.flags = kSyn | kAck;
  SendTcp(st, *c, seg);
  c->our_seq_ = c->isn_ + 1;
  c->state_ = kSynAck;
  c->last_tx_ms_ = NowMs();
}

void SendData(Stack* st, Conn* c, const std::uint8_t* data, std::size_t n) {
  TcpSeg seg;
  seg.seq = c->our_seq_;
  seg.flags = kPsh | kAck;
  seg.payload = data;
  seg.payload_len = n;
  SendTcp(st, *c, seg);
  c->our_seq_ += static_cast<std::uint32_t>(n);
  TrackDown(c->track_, n);
}

void SendFin(Stack* st, Conn* c) {
  if (c->fin_sent_) {
    return;
  }
  TcpSeg seg;
  seg.seq = c->our_seq_;
  seg.flags = kFin | kAck;
  SendTcp(st, *c, seg);
  c->our_seq_ += 1;
  c->fin_sent_ = true;
  c->state_ = kFinSent;
}

bool ParseTcp(const std::uint8_t* frame, std::size_t length, TcpIn* in) {
  if (length < 40 || in == 0) {
    return false;
  }
  if ((frame[0] >> 4) != 4 || frame[9] != 6) {
    return false;
  }
  const unsigned frag =
      (static_cast<unsigned>(frame[6]) << 8) | static_cast<unsigned>(frame[7]);
  if ((frag & 0x3fffu) != 0) {
    return false;
  }
  const std::size_t iph = (frame[0] & 0x0Fu) * 4u;
  if (iph < 20 || length < iph + 20) {
    return false;
  }
  const std::size_t ip_total =
      (static_cast<unsigned>(frame[2]) << 8) | static_cast<unsigned>(frame[3]);
  if (ip_total < iph + 20 || ip_total > length) {
    return false;
  }
  length = ip_total;
  std::memcpy(&in->key.src, frame + 12, 4);
  std::memcpy(&in->key.dst, frame + 16, 4);
  const std::uint8_t* tcp = frame + iph;
  in->key.sport = static_cast<std::uint16_t>((tcp[0] << 8) | tcp[1]);
  in->key.dport = static_cast<std::uint16_t>((tcp[2] << 8) | tcp[3]);
  in->seq = ReadU32(tcp + 4);
  const std::size_t tcph = (static_cast<unsigned>(tcp[12]) >> 4) * 4u;
  if (tcph < 20 || length < iph + tcph) {
    return false;
  }
  in->flags = tcp[13];
  in->payload = tcp + tcph;
  in->payload_len = length - iph - tcph;
  return true;
}

int ConnectTo(std::uint32_t be_addr, std::uint16_t port, const std::string& egress);

/// direct 或 wireguard pin 拨号。
int DialConn(const Conn& c, const std::string& egress) {
  if (!c.wg_out_.empty()) {
    return WgConnectTcp(c.wg_out_, c.via_be_, c.via_port_);
  }
  if (!DirectV6Slot(c.via_be_) && DirectMustNotDial(0, c.via_be_)) {
    return -1;
  }
  return ConnectTo(c.via_be_, c.via_port_, egress);
}

int ConnectTo(std::uint32_t be_addr, std::uint16_t port, const std::string& egress) {
  {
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

void DoShutdownWrite(Conn* c) {
  if (c == 0 || c->dead_) {
    return;
  }
#if defined(PCLI_HAS_VLESS)
  if (c->vision_ != 0) {
    c->splice_shut_wait_ = true;
    FinishSpliceShut(c);
    if (c->fin_sent_) {
      c->dead_ = true;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_WS)
  if (c->ws_ != 0) {
    c->ws_->Shutdown();
  } else
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_ != 0) {
    c->gun_->Shutdown();
  } else
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt_ != 0) {
    c->tt_->Shutdown();
    if (c->fin_sent_) {
      c->dead_ = true;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls_ != 0) {
    c->anytls_->Shutdown();
    if (c->fin_sent_) {
      c->dead_ = true;
    }
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_ != 0) {
    c->xhttp_->Shutdown();
  } else
#endif
#if defined(PCLI_HAS_PROXY)
  if (c->tls_ != 0) {
    c->tls_->Shutdown();
  }
#endif
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2_ != 0) {
    c->hy2_->ShutdownWrite();
  } else
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m_ != 0) {
    c->hy2m_->ShutdownWrite();
  } else
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0) {
    c->hy2ml_->HalfClose();
  } else
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0) {
    c->tcpmesh_->HalfClose();
  } else
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic_ != 0) {
    c->tuic_->ShutdownWrite();
  } else
#endif
  if (c->fd_ >= 0) {
    ::shutdown(c->fd_, SHUT_WR);
  }
  if (c->fin_sent_) {
    c->dead_ = true;
  }
}

void FinishLocalFin(Conn* c) {
  if (c->dead_ || !c->local_fin_pending_ || !c->pending_.empty()) {
    return;
  }
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0 && !c->hy2ml_->Ready()) {
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0 && !c->tcpmesh_->Ready()) {
    return;
  }
#endif
  c->local_fin_pending_ = false;
  DoShutdownWrite(c);
}

void FlushPending(Conn* c) {
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2_ != 0) {
    while (!c->pending_.empty()) {
      const int n = c->hy2_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == 0) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m_ != 0) {
    while (!c->pending_.empty()) {
      const int n = c->hy2m_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == 0) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0) {
    while (!c->pending_.empty()) {
      const int n = c->hy2ml_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == 0) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0) {
    while (!c->pending_.empty()) {
      const int n = c->tcpmesh_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == 0) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic_ != 0) {
    while (!c->pending_.empty()) {
      const int n = c->tuic_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == 0) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt_ != 0 && c->tt_ready_) {
    while (c->fd_ >= 0 && !c->pending_.empty()) {
      const int n = c->tt_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls_ != 0 && c->anytls_ready_) {
    while (c->fd_ >= 0 && !c->pending_.empty()) {
      const int n = c->anytls_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_ != 0 && c->xhttp_ready_) {
    while (c->fd_ >= 0 && !c->pending_.empty()) {
      const int n = c->xhttp_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_ != 0 && c->gun_ready_) {
    while (c->fd_ >= 0 && !c->pending_.empty()) {
      const int n = c->gun_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_WS)
  if (c->ws_ != 0 && c->ws_ready_) {
    while (c->fd_ >= 0 && !c->pending_.empty()) {
      const int n = c->ws_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      c->dead_ = true;
      return;
    }
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (c->tls_ != 0 && !SpliceTx(c)) {
    while (c->fd_ >= 0 && !c->pending_.empty()) {
      const int n = c->tls_->Write(&c->pending_[0], c->pending_.size());
      if (n > 0) {
        c->pending_.erase(c->pending_.begin(),
                          c->pending_.begin() + static_cast<std::size_t>(n));
        continue;
      }
      if (n == -1) {
        return;
      }
      c->dead_ = true;
      return;
    }
    if (!StartSpliceTx(c)) {
      FinishSpliceShut(c);
      FinishLocalFin(c);
      return;
    }
    // 刚转直连：等着的字节走下面的直写。
  }
#endif
#if defined(PCLI_HAS_WS)
  if (c->ws_on_ && !c->ws_ready_) {
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_on_ && !c->gun_ready_) {
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_on_ && !c->xhttp_ready_) {
    return;
  }
#endif
  while (c->fd_ >= 0 && !c->pending_.empty()) {
    const ssize_t n =
        ::send(c->fd_, &c->pending_[0], c->pending_.size(), MSG_NOSIGNAL);
    if (n > 0) {
      c->pending_.erase(c->pending_.begin(),
                        c->pending_.begin() + static_cast<std::size_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return;
    }
    c->dead_ = true;
    return;
  }
  FinishSpliceShut(c);
  FinishLocalFin(c);
}

#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
void AcceptLitePayload(Stack* st, Conn* c, const TcpIn& in, std::int32_t diff) {
  const std::size_t skip = diff < 0 ? static_cast<std::size_t>(-static_cast<std::int64_t>(diff)) : 0;
  if (!c->fin_rcvd_ && diff <= 0 && skip < in.payload_len) {
    const std::size_t take = std::min<std::size_t>(in.payload_len - skip, LiteWindow(*c));
    if (take != 0) {
      const std::uint8_t* data = in.payload + skip;
      c->pending_.insert(c->pending_.end(), data, data + take);
      bool flush_now = false;
#if defined(PCLI_HAS_HY2MESHLITE)
      if (c->hy2ml_ != 0) {
        flush_now = true;
      }
#endif
#if defined(PCLI_HAS_TCPMESH)
      if (c->tcpmesh_ != 0) {
        flush_now = true;
      }
#endif
      if (flush_now) {
        FlushPending(c);
        if (c->dead_) {
          SendRst(st, c);
          return;
        }
      }
      c->their_seq_ += static_cast<std::uint32_t>(take);
      TrackUp(c->track_, take);
    }
  }
  // 只确认已入队的字节。零窗探测、重传及乱序都回当前累计 ACK。
  SendAck(st, c);
}
#endif

void AcceptPayload(Stack* st, Conn* c, const TcpIn& in) {
  if (in.payload_len == 0 || c->dead_) {
    return;
  }
  const std::int32_t diff = static_cast<std::int32_t>(in.seq - c->their_seq_);
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
  if (UsesLite(*c)) {
    AcceptLitePayload(st, c, in, diff);
    return;
  }
#endif
  if (diff != 0) {
    if (diff < 0) {
      SendAck(st, c);
    }
    return;
  }
  if (c->pipe_ != 0) {
    c->pending_.insert(c->pending_.end(), in.payload, in.payload + in.payload_len);
    c->their_seq_ += static_cast<std::uint32_t>(in.payload_len);
    TrackUp(c->track_, static_cast<std::size_t>(in.payload_len));
    SendAck(st, c);
    return;
  }
#if defined(PCLI_HAS_VLESS)
  if (VisionOut(c, in.payload, static_cast<std::size_t>(in.payload_len))) {
  } else
#endif
#if defined(PCLI_HAS_VMESS)
  if (c->vmess_ != 0) {
    std::vector<std::uint8_t> sealed;
    if (!c->vmess_->Seal(in.payload, static_cast<std::size_t>(in.payload_len), &sealed)) {
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->pending_.insert(c->pending_.end(), sealed.begin(), sealed.end());
  } else
#endif
#if defined(PCLI_HAS_SS2022)
  if (c->ss_ != 0) {
    std::vector<std::uint8_t> sealed;
    if (!c->ss_->Seal(in.payload, static_cast<std::size_t>(in.payload_len), &sealed)) {
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->pending_.insert(c->pending_.end(), sealed.begin(), sealed.end());
  } else
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (c->socks_ != 0) {
    std::vector<std::uint8_t> sealed;
    if (!c->socks_->Seal(in.payload, static_cast<std::size_t>(in.payload_len), &sealed)) {
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->pending_.insert(c->pending_.end(), sealed.begin(), sealed.end());
  } else
#endif
#if defined(PCLI_HAS_HTTP)
  if (c->http_ != 0) {
    std::vector<std::uint8_t> sealed;
    if (!c->http_->Seal(in.payload, static_cast<std::size_t>(in.payload_len), &sealed)) {
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->pending_.insert(c->pending_.end(), sealed.begin(), sealed.end());
  } else
#endif
  {
    c->pending_.insert(c->pending_.end(), in.payload, in.payload + in.payload_len);
  }
  FlushPending(c);
  if (c->dead_) {
    SendRst(st, c);
    return;
  }
  c->their_seq_ += static_cast<std::uint32_t>(in.payload_len);
  TrackUp(c->track_, static_cast<std::size_t>(in.payload_len));
  SendAck(st, c);
}

void AcceptFin(Stack* st, Conn* c, const TcpIn& in) {
  if (c->dead_) {
    return;
  }
  if (c->fin_rcvd_) {
    SendAck(st, c);
    return;
  }
  const std::uint32_t fin_seq =
      in.seq + static_cast<std::uint32_t>(in.payload_len);
  if (fin_seq != c->their_seq_) {
    return;
  }
  c->their_seq_ += 1;
  c->fin_rcvd_ = true;
  SendAck(st, c);
  if (c->pipe_ != 0) {
    if (!c->pending_.empty()) {
      c->local_fin_pending_ = true;
      return;
    }
    c->pipe_->ShutdownUp();
    if (st->wire != 0) {
      st->wire->KickWire();
    }
    // Lite 线线程尚需排空上行环、提交 FIN。现在 Abandon 会取消已确认的上行。
    if (c->fin_sent_
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
        && !UsesLite(*c)
#endif
    ) {
      c->dead_ = true;
    }
    return;
  }
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0) {
    c->local_fin_pending_ = true;
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0) {
    c->local_fin_pending_ = true;
    FinishLocalFin(c);
    return;
  }
#endif
#if defined(PCLI_HAS_VMESS)
  if (c->vmess_ != 0) {
    std::vector<std::uint8_t> eof;
    if (c->vmess_->SealEof(&eof)) {
      c->pending_.insert(c->pending_.end(), eof.begin(), eof.end());
      FlushPending(c);
      if (c->dead_) {
        return;
      }
    }
  }
#endif
  if (!c->pending_.empty()) {
    c->local_fin_pending_ = true;
    return;
  }
  DoShutdownWrite(c);
}

void LogReject(const Conn* c, const route::Decision& decision) {
  LogTcp(c, std::string("reject ") + decision.outbound);
}

#if defined(PCLI_HAS_PROXY) || defined(PCLI_HAS_SS2022) || defined(PCLI_HAS_SOCKS5) || \
    defined(PCLI_HAS_HTTP) || defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_HY2MESH) || \
    defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH) || defined(PCLI_HAS_TUIC) || \
    defined(PCLI_HAS_ANYTLS) || defined(PCLI_HAS_TRUSTTUNNEL)
void Wipe(std::string* text) {
  if (text == 0) {
    return;
  }
  for (std::size_t i = 0; i < text->size(); ++i) {
    (*text)[i] = '\0';
  }
  text->clear();
}
#endif


#if defined(PCLI_HAS_WS)
void SetWs(Conn* c, const route::Proxy& proxy) {
  c->ws_on_ = proxy.network == "ws";
  c->ws_path_ = proxy.path.empty() ? std::string("/") : proxy.path;
  c->ws_host_ = proxy.host.empty() ? proxy.sni : proxy.host;
  if (c->ws_host_.empty()) {
    // dotted server ip as last resort
    char ip[INET_ADDRSTRLEN];
    in_addr a;
    a.s_addr = proxy.server_be;
    if (::inet_ntop(AF_INET, &a, ip, sizeof(ip)) != 0) {
      c->ws_host_ = ip;
    }
  }
}
#endif

#if defined(PCLI_HAS_XHTTP)
void SetXhttp(Conn* c, const route::Proxy& proxy) {
  c->xhttp_on_ = proxy.network == "xhttp" && proxy.xhttp_opts;
  if (!c->xhttp_on_) {
    return;
  }
  XhttpEndpoint& ep = c->xhttp_dial_.up;
  ep.server_be = proxy.server_be;
  ep.port = proxy.port;
  ep.tls = proxy.tls;
  ep.insecure = proxy.insecure;
  ep.sni = proxy.sni;
  ep.ca_file = proxy.ca_file;
  ep.reality_pbk = proxy.reality_pbk;
  ep.reality_sid = proxy.reality_sid;
  ep.reality_fp = proxy.reality_fp;
  c->xhttp_dial_.mode = xhttp::ModeOf(proxy.xhttp_mode);
  c->xhttp_dial_.opts = proxy.xhttp_opts;
}

/// 在本线程的 XhttpPool 上开代理流；fd_ 换成它的 eventfd，直接进 kXhttp（TLS 在池里的连接上）。
bool DialXhttp(Stack* st, Conn* c) {
  XhttpPool* pool = XhttpPool::Current();
  c->tls_on_ = false;
  c->xhttp_dial_.egress = st->egress;
  // ipPool 亲和：同一客户端源 IP 访问同一域名固定走同一个 CDN IP。
  c->xhttp_dial_.affinity = XhttpAffinityKey(c->key.src, c->domain_, c->key.dst);
  c->xhttp_ = new (std::nothrow) XhttpStream();
  if (pool == 0 || c->xhttp_ == 0 || !c->xhttp_->Open(pool, c->xhttp_dial_)) {
    delete c->xhttp_;
    c->xhttp_ = 0;
    return false;
  }
  c->fd_ = c->xhttp_->Fd();
  c->state_ = kXhttp;
  c->last_ms_ = NowMs();
  return true;
}
#endif

#if defined(PCLI_HAS_GUN)
void SetGun(Conn* c, const route::Proxy& proxy) {
  c->gun_on_ = proxy.network == "grpc";
  c->gun_service_ = proxy.path.empty() ? std::string("GunService") : proxy.path;
  c->gun_host_ = proxy.host.empty() ? proxy.sni : proxy.host;
  if (c->gun_host_.empty()) {
    char ip[INET_ADDRSTRLEN];
    in_addr a;
    a.s_addr = proxy.server_be;
    if (::inet_ntop(AF_INET, &a, ip, sizeof(ip)) != 0) {
      c->gun_host_ = ip;
    }
  }
}
#endif

bool UseTrojan(Stack* st, Conn* c, const route::Decision& decision) {
#if !defined(PCLI_HAS_TROJAN)
  (void)st;
  (void)c;
  (void)decision;
  return false;
#else
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  protocol::TrojanAddr addr;
  addr.be_addr = c->key.dst;
  addr.port = c->key.dport;
  addr.domain = decision.domain;
  const bool ok = protocol::TrojanHeader(proxy.password, addr, &c->pending_);
  Wipe(&proxy.password);
  if (!ok) {
    return false;
  }
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  c->tls_on_ = proxy.tls;
#if defined(PCLI_HAS_WS)
  SetWs(c, proxy);
#endif
#if defined(PCLI_HAS_GUN)
  SetGun(c, proxy);
#endif
#if defined(PCLI_HAS_XHTTP)
  SetXhttp(c, proxy);
#endif
  c->tls_insecure_ = proxy.insecure;
  c->tls_sni_ = proxy.sni;
  c->tls_reality_pbk_ = proxy.reality_pbk;
  c->tls_reality_sid_ = proxy.reality_sid;
  c->tls_reality_fp_ = proxy.reality_fp;
  c->tls_ca_ = proxy.ca_file;
  std::string ev("via trojan");
  if (c->tls_on_) {
    ev += " tls";
  }
#if defined(PCLI_HAS_WS)
  if (c->ws_on_) {
    ev += " ws";
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_on_) {
    ev += " grpc";
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_on_) {
    ev += " xhttp";
  }
#endif
  LogTcp(c, ev);
  return true;
#endif
}

#if defined(PCLI_HAS_VLESS)
bool UseVless(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  protocol::VlessAddr addr;
  addr.be_addr = c->key.dst;
  addr.port = c->key.dport;
  addr.domain = decision.domain;
  addr.flow = proxy.flow;
  bool ok = protocol::VlessHeader(proxy.password, addr, &c->pending_);
  if (ok && protocol::VlessIsVisionFlow(proxy.flow)) {
    c->vision_ = new (std::nothrow) protocol::VisionCtx();
    ok = c->vision_ != 0 && c->vision_->SetUuid(proxy.password);
  }
  Wipe(&proxy.password);
  if (!ok) {
    return false;
  }
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  c->tls_on_ = proxy.tls;
#if defined(PCLI_HAS_WS)
  SetWs(c, proxy);
#endif
#if defined(PCLI_HAS_GUN)
  SetGun(c, proxy);
#endif
#if defined(PCLI_HAS_XHTTP)
  SetXhttp(c, proxy);
#endif
  c->tls_insecure_ = proxy.insecure;
  c->tls_sni_ = proxy.sni;
  c->tls_reality_pbk_ = proxy.reality_pbk;
  c->tls_reality_sid_ = proxy.reality_sid;
  c->tls_reality_fp_ = proxy.reality_fp;
  c->tls_ca_ = proxy.ca_file;
  // xray 的 VLESS 入站把响应头缓冲到目标回第一段数据才发。这里若等响应头再
  // SYN-ACK，「客户端先说话」的流（HTTP、TLS）两边互等。和 vmess（PLAN M7）一样：
  // 连上就放行，响应头在回程里剥掉。
  c->vless_head_ = 1;
  c->vless_skip_ = 0;
  std::string ev("via vless");
  if (c->tls_on_) {
    ev += " tls";
  }
#if defined(PCLI_HAS_WS)
  if (c->ws_on_) {
    ev += " ws";
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_on_) {
    ev += " grpc";
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_on_) {
    ev += " xhttp";
  }
#endif
  LogTcp(c, ev);
  return true;
}
#endif

#if defined(PCLI_HAS_VMESS)
bool UseVmess(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  if (c->vmess_ == 0) {
    c->vmess_ = new (std::nothrow) protocol::Vmess();
  }
  if (c->vmess_ == 0) {
    Wipe(&proxy.password);
    return false;
  }
  protocol::VmessAddr addr;
  addr.be_addr = c->key.dst;
  addr.port = c->key.dport;
  addr.cmd = 0x01;
  addr.domain = decision.domain;
  const bool ok = c->vmess_->Start(proxy.password, addr, &c->pending_);
  Wipe(&proxy.password);
  if (!ok) {
    delete c->vmess_;
    c->vmess_ = 0;
    return false;
  }
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  c->tls_on_ = proxy.tls;
#if defined(PCLI_HAS_WS)
  SetWs(c, proxy);
#endif
#if defined(PCLI_HAS_GUN)
  SetGun(c, proxy);
#endif
#if defined(PCLI_HAS_XHTTP)
  SetXhttp(c, proxy);
#endif
  c->tls_insecure_ = proxy.insecure;
  c->tls_sni_ = proxy.sni;
  c->tls_reality_pbk_ = proxy.reality_pbk;
  c->tls_reality_sid_ = proxy.reality_sid;
  c->tls_reality_fp_ = proxy.reality_fp;
  c->tls_ca_ = proxy.ca_file;
  std::string ev("via vmess");
  if (c->tls_on_) {
    ev += " tls";
  }
#if defined(PCLI_HAS_WS)
  if (c->ws_on_) {
    ev += " ws";
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_on_) {
    ev += " grpc";
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_on_) {
    ev += " xhttp";
  }
#endif
  LogTcp(c, ev);
  return true;
}
#endif

#if defined(PCLI_HAS_SS2022)
bool UseSs(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  if (c->ss_ == 0) {
    c->ss_ = new (std::nothrow) protocol::Ss2022();
  }
  if (c->ss_ == 0) {
    Wipe(&proxy.password);
    return false;
  }
  protocol::SsAddr addr;
  addr.be_addr = c->key.dst;
  addr.port = c->key.dport;
  addr.domain = decision.domain;
  const bool ok = c->ss_->Start(proxy.method, proxy.password, addr, &c->pending_);
  Wipe(&proxy.password);
  if (!ok) {
    delete c->ss_;
    c->ss_ = 0;
    return false;
  }
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  LogTcp(c, "via ss2022");
  return true;
}
#endif

#if defined(PCLI_HAS_SOCKS5)
bool UseSocks(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  if (c->socks_ == 0) {
    c->socks_ = new (std::nothrow) protocol::Socks5();
  }
  if (c->socks_ == 0) {
    Wipe(&proxy.password);
    return false;
  }
  protocol::SocksCfg cfg;
  cfg.user = proxy.username;
  cfg.pass = proxy.password;
  protocol::SocksAddr addr;
  addr.be_addr = c->key.dst;
  addr.port = c->key.dport;
  addr.domain = decision.domain;
  const bool ok = c->socks_->Start(cfg, addr, &c->pending_);
  Wipe(&proxy.password);
  Wipe(&cfg.pass);
  if (!ok) {
    delete c->socks_;
    c->socks_ = 0;
    return false;
  }
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  c->reply_need_ = 1;
  LogTcp(c, "via socks5");
  return true;
}
#endif

#if defined(PCLI_HAS_HTTP)
bool UseHttp(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  if (c->http_ == 0) {
    c->http_ = new (std::nothrow) protocol::Http();
  }
  if (c->http_ == 0) {
    Wipe(&proxy.password);
    return false;
  }
  protocol::HttpCfg cfg;
  cfg.user = proxy.username;
  cfg.pass = proxy.password;
  protocol::HttpAddr addr;
  addr.be_addr = c->key.dst;
  addr.port = c->key.dport;
  addr.domain = decision.domain;
  const bool ok = c->http_->Start(cfg, addr, &c->pending_);
  Wipe(&proxy.password);
  Wipe(&cfg.pass);
  if (!ok) {
    delete c->http_;
    c->http_ = 0;
    return false;
  }
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  c->reply_need_ = 1;
  LogTcp(c, "via http");
  return true;
}
#endif


#if defined(PCLI_HAS_ANYTLS)
std::string AnytlsHost(const Conn* c, const route::Decision& decision) {
  if (!decision.domain.empty()) {
    return decision.domain;
  }
  char ip[INET_ADDRSTRLEN];
  in_addr addr;
  addr.s_addr = c->key.dst;
  if (::inet_ntop(AF_INET, &addr, ip, sizeof(ip)) == 0) {
    return std::string();
  }
  return std::string(ip);
}

bool UseAnytls(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  const std::string host = AnytlsHost(c, decision);
  if (host.empty() || proxy.password.empty()) {
    Wipe(&proxy.password);
    return false;
  }
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  c->tls_on_ = true;
  c->tls_insecure_ = proxy.insecure;
  c->tls_sni_ = proxy.sni;
  c->tls_reality_pbk_ = proxy.reality_pbk;
  c->tls_reality_sid_ = proxy.reality_sid;
  c->tls_reality_fp_ = proxy.reality_fp;
  c->tls_ca_ = proxy.ca_file;
  c->anytls_on_ = true;
  c->anytls_ready_ = false;
  c->anytls_udp_ = false;
  c->anytls_pass_ = proxy.password;
  c->anytls_host_ = host;
  c->anytls_port_ = c->key.dport;
  Wipe(&proxy.password);
  LogTcp(c, "via anytls");
  return true;
}
#endif

#if defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
std::string Hy2Host(const Conn* c, const route::Decision& decision) {
  if (!decision.domain.empty()) {
    return decision.domain;
  }
  char ip[INET_ADDRSTRLEN];
  in_addr addr;
  addr.s_addr = c->key.dst;
  if (::inet_ntop(AF_INET, &addr, ip, sizeof(ip)) == 0) {
    return std::string();
  }
  return std::string(ip);
}
#endif

#if defined(PCLI_HAS_HYSTERIA2)
bool UseHy2(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  const std::string host = Hy2Host(c, decision);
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
  cfg.egress = st->egress;
  cfg.server_be = proxy.server_be;
  cfg.port = proxy.port;
  cfg.conns = proxy.conns;
  cfg.ports = proxy.ports;
  cfg.hop_ports = proxy.hop_ports;
  cfg.hop_s = proxy.hop_s;
  cfg.hop_relay = proxy.hop_relay;
  cfg.lan_src_be = c->key.src;
  cfg.lan_sport = c->key.sport;
  hy2::Link* link = st->hy2_pool.OpenTcp(cfg, host, c->key.dport);
  Wipe(&proxy.password);
  Wipe(&proxy.obfs_password);
  Wipe(&cfg.auth);
  Wipe(&cfg.obfs_password);
  if (link == 0) {
    return false;
  }
  c->hy2_ = link;
  c->fd_ = link->Fd();
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  LogTcp(c, "via hysteria2");
  return true;
}
#endif

#if defined(PCLI_HAS_HY2MESH)
bool UseHy2m(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  const std::string host = Hy2Host(c, decision);
  if (host.empty()) {
    Wipe(&proxy.password);
    return false;
  }
  hy2m::Cfg cfg;
  cfg.auth = proxy.password;
  cfg.sni = proxy.sni;
  cfg.ca_file = proxy.ca_file;
  cfg.insecure = proxy.insecure;
  cfg.egress = st->egress;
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
  hy2m::Link* link = st->hy2m_pool.OpenTcp(cfg, host, c->key.dport);
  Wipe(&proxy.password);
  Wipe(&proxy.obfs_password);
  Wipe(&cfg.auth);
  Wipe(&cfg.obfs);
  if (link == 0) {
    return false;
  }
  c->hy2m_ = link;
  c->fd_ = link->Fd();
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  LogTcp(c, "via hysteria2mesh");
  return true;
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
bool UseHy2ml(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  const std::string host = Hy2Host(c, decision);
  if (host.empty()) {
    Wipe(&proxy.password);
    return false;
  }
  hy2ml::Cfg cfg;
  cfg.auth = proxy.password;
  cfg.egress = st->egress;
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
  hy2ml::TcpStream* link = st->hy2ml_pool.OpenTcp(cfg, host, c->key.dport);
  Wipe(&proxy.password);
  Wipe(&cfg.auth);
  if (link == 0) {
    return false;
  }
  c->hy2ml_ = link;
  c->fd_ = -1;
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  LogTcp(c, "via hy2meshlite");
  return true;
}
#endif

#if defined(PCLI_HAS_TCPMESH)
bool UseTcpMesh(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  const std::string host = Hy2Host(c, decision);
  if (host.empty()) {
    Wipe(&proxy.password);
    Wipe(&proxy.tcpmesh_cfg.auth);
    return false;
  }
  tcpmesh::ClientCfg cfg = proxy.tcpmesh_cfg;
  if (cfg.egress.empty()) {
    cfg.egress = st->egress;
  }
  tcpmesh::TcpStream* link = st->tcpmesh_pool.OpenTcp(cfg, host, c->key.dport);
  Wipe(&proxy.password);
  Wipe(&proxy.tcpmesh_cfg.auth);
  Wipe(&cfg.auth);
  if (link == 0) {
    return false;
  }
  c->tcpmesh_ = link;
  c->fd_ = -1;
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  LogTcp(c, "via tcpmesh");
  return true;
}
#endif

#if defined(PCLI_HAS_TUIC)
std::string TuicHost(const Conn* c, const route::Decision& decision) {
  if (!decision.domain.empty()) {
    return decision.domain;
  }
  char ip[INET_ADDRSTRLEN];
  in_addr addr;
  addr.s_addr = c->key.dst;
  if (::inet_ntop(AF_INET, &addr, ip, sizeof(ip)) == 0) {
    return std::string();
  }
  return std::string(ip);
}

bool UseTuic(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  const std::string host = TuicHost(c, decision);
  if (host.empty()) {
    Wipe(&proxy.password);
    Wipe(&proxy.uuid);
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
  cfg.egress = st->egress;
  cfg.server_be = proxy.server_be;
  cfg.port = proxy.port;
  cfg.udp_mode = (proxy.method == "quic") ? 1 : 0;
  cfg.conns = proxy.conns;
  cfg.ports = proxy.ports;
  cfg.lan_src_be = c->key.src;
  cfg.lan_sport = c->key.sport;
  tuic::Link* link = st->tuic_pool.OpenTcp(cfg, host, c->key.dport);
  Wipe(&proxy.password);
  Wipe(&proxy.uuid);
  Wipe(&cfg.password);
  Wipe(&cfg.uuid);
  if (link == 0) {
    return false;
  }
  c->tuic_ = link;
  c->fd_ = link->Fd();
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  LogTcp(c, "via tuic");
  return true;
}
#endif


#if defined(PCLI_HAS_TRUSTTUNNEL)
std::string TtAuthority(const Conn* c, const route::Decision& decision) {
  std::string host;
  if (!decision.domain.empty()) {
    host = decision.domain;
  } else {
    char ip[INET_ADDRSTRLEN];
    in_addr addr;
    addr.s_addr = c->key.dst;
    if (::inet_ntop(AF_INET, &addr, ip, sizeof(ip)) == 0) {
      return std::string();
    }
    host = ip;
  }
  return net::JoinHostPort(host, c->key.dport);
}

bool UseTrustTunnel(Stack* st, Conn* c, const route::Decision& decision) {
  route::Proxy proxy;
  if (st->route == 0 || !st->route->FindProxy(decision.outbound, &proxy)) {
    return false;
  }
  const std::string auth = TtAuthority(c, decision);
  if (auth.empty() || proxy.username.empty() || proxy.password.empty()) {
    Wipe(&proxy.password);
    return false;
  }
  c->via_be_ = proxy.server_be;
  c->via_port_ = proxy.port;
  c->tls_on_ = true;
  c->tls_insecure_ = proxy.insecure;
  c->tls_sni_ = proxy.sni;
  c->tls_reality_pbk_ = proxy.reality_pbk;
  c->tls_reality_sid_ = proxy.reality_sid;
  c->tls_reality_fp_ = proxy.reality_fp;
  c->tls_ca_ = proxy.ca_file;
  c->tt_on_ = true;
  c->tt_ready_ = false;
  c->tt_user_ = proxy.username;
  c->tt_pass_ = proxy.password;
  c->tt_authority_ = auth;
  Wipe(&proxy.password);
  LogTcp(c, "via trusttunnel");
  return true;
}
#endif


void NoteConnected(Stack* st, Conn* c) {
  if (c->local_open_) {
    c->state_ = kEstablished;
    FlushEarly(st, c);
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  } else {
    SendSynAck(st, c);
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2_ != 0) {
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m_ != 0) {
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0) {
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0) {
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic_ != 0) {
    return;
  }
#endif
  LogTcp(c, "connected");
}

void QueueClientBytes(Conn* c, const std::uint8_t* data, std::size_t n) {
  if (data == 0 || n == 0 || c->dead_) {
    return;
  }
  if (c->pipe_ != 0) {
    c->pending_.insert(c->pending_.end(), data, data + n);
    return;
  }
#if defined(PCLI_HAS_VLESS)
  if (VisionOut(c, data, n)) {
    return;
  }
#endif
#if defined(PCLI_HAS_VMESS)
  if (c->vmess_ != 0) {
    std::vector<std::uint8_t> sealed;
    if (!c->vmess_->Seal(data, n, &sealed)) {
      c->dead_ = true;
      return;
    }
    c->pending_.insert(c->pending_.end(), sealed.begin(), sealed.end());
    return;
  }
#endif
#if defined(PCLI_HAS_SS2022)
  if (c->ss_ != 0) {
    std::vector<std::uint8_t> sealed;
    if (!c->ss_->Seal(data, n, &sealed)) {
      c->dead_ = true;
      return;
    }
    c->pending_.insert(c->pending_.end(), sealed.begin(), sealed.end());
    return;
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (c->socks_ != 0) {
    std::vector<std::uint8_t> sealed;
    if (!c->socks_->Seal(data, n, &sealed)) {
      c->dead_ = true;
      return;
    }
    c->pending_.insert(c->pending_.end(), sealed.begin(), sealed.end());
    return;
  }
#endif
#if defined(PCLI_HAS_HTTP)
  if (c->http_ != 0) {
    std::vector<std::uint8_t> sealed;
    if (!c->http_->Seal(data, n, &sealed)) {
      c->dead_ = true;
      return;
    }
    c->pending_.insert(c->pending_.end(), sealed.begin(), sealed.end());
    return;
  }
#endif
  c->pending_.insert(c->pending_.end(), data, data + n);
}

bool DialOutbound(Stack* st, Conn* c) {
  if (c->pipe_ != 0) {
    c->state_ = kConnecting;
    c->last_ms_ = NowMs();
    return true;
  }
  if (c->dns_job_ > 0) {
    c->state_ = kConnecting;
    c->last_ms_ = NowMs();
    return true;
  }
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_on_) {
    if (DialXhttp(st, c)) {
      return true;
    }
    SendRst(st, c);
    c->dead_ = true;
    return false;
  }
#endif
#if defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_TUIC) || defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
  if (true
#if defined(PCLI_HAS_HYSTERIA2)
      && c->hy2_ == 0
#endif
#if defined(PCLI_HAS_HY2MESH)
      && c->hy2m_ == 0
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
      && c->hy2ml_ == 0
#endif
#if defined(PCLI_HAS_TCPMESH)
      && c->tcpmesh_ == 0
#endif
#if defined(PCLI_HAS_TUIC)
      && c->tuic_ == 0
#endif
  ) {
    c->fd_ = DialConn(*c, st->egress);
  }
#else
  c->fd_ = DialConn(*c, st->egress);
#endif
  if (c->fd_ < 0
#if defined(PCLI_HAS_HY2MESHLITE)
      && c->hy2ml_ == 0
#endif
#if defined(PCLI_HAS_TCPMESH)
      && c->tcpmesh_ == 0
#endif
  ) {
    SendRst(st, c);
    c->dead_ = true;
    return false;
  }
  c->state_ = kConnecting;
  c->last_ms_ = NowMs();
  return true;
}

void FinishSniff(Stack* st, Conn* c, const std::string& domain, net::SniffProto proto) {
  if (!c->sniff_pending_ || c->dead_) {
    return;
  }
  c->sniff_pending_ = false;
  if (!RouteConn(st, c, domain, proto)) {
    c->dead_ = true;
    return;
  }
  if (!c->sniff_buf_.empty()) {
    QueueClientBytes(c, &c->sniff_buf_[0], c->sniff_buf_.size());
    c->sniff_buf_.clear();
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  if (!DialOutbound(st, c)) {
#if defined(PCLI_HAS_VMESS)
    delete c->vmess_;
    c->vmess_ = 0;
#endif
#if defined(PCLI_HAS_SS2022)
    delete c->ss_;
    c->ss_ = 0;
#endif
#if defined(PCLI_HAS_SOCKS5)
    delete c->socks_;
    c->socks_ = 0;
#endif
#if defined(PCLI_HAS_HTTP)
    delete c->http_;
    c->http_ = 0;
#endif
#if defined(PCLI_HAS_HYSTERIA2)
    delete c->hy2_;
    c->hy2_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESH)
    delete c->hy2m_;
    c->hy2m_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    delete c->hy2ml_;
    c->hy2ml_ = 0;
#endif
#if defined(PCLI_HAS_TCPMESH)
    delete c->tcpmesh_;
    c->tcpmesh_ = 0;
#endif
#if defined(PCLI_HAS_TUIC)
    delete c->tuic_;
    c->tuic_ = 0;
#endif
#if defined(PCLI_HAS_ANYTLS)
    delete c->anytls_;
    c->anytls_ = 0;
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
    delete c->tt_;
    c->tt_ = 0;
#endif
    return;
  }
}

void FeedSniff(Stack* st, Conn* c, const TcpIn& in) {
  if (in.payload_len > 0) {
    const std::int32_t diff = static_cast<std::int32_t>(in.seq - c->their_seq_);
    if (diff != 0) {
      if (diff < 0) {
        SendAck(st, c);
      }
      return;
    }
    const std::size_t room = kSniffCap;
    if (c->sniff_buf_.size() < room) {
      std::size_t take = static_cast<std::size_t>(in.payload_len);
      if (c->sniff_buf_.size() + take > room) {
        take = room - c->sniff_buf_.size();
      }
      c->sniff_buf_.insert(c->sniff_buf_.end(), in.payload, in.payload + take);
      // 只确认实际收下的字节：截断部分由对端重传，不能按整段推进 seq（否则丢字节）
      c->their_seq_ += static_cast<std::uint32_t>(take);
      SendAck(st, c);
    }
  }
  net::SniffHit hit;
  const net::SniffStatus stt =
      net::TrySniff(c->sniff_buf_.empty() ? 0 : &c->sniff_buf_[0], c->sniff_buf_.size(),
                    &hit);
  const bool limit = c->sniff_buf_.size() >= kSniffCap;
  const bool timed = (NowMs() - c->sniff_start_ms_) >= 200;
  if (stt == net::kSniffFound) {
    if (hit.proto == net::kSniffHttp) {
      PCLI_LOG_DEBUG << "sniff http host=" << hit.domain;
    } else if (hit.proto == net::kSniffTls) {
      PCLI_LOG_DEBUG << "sniff tls sni=" << hit.domain;
    }
    FinishSniff(st, c, hit.domain, hit.proto);
    return;
  }
  if (stt == net::kSniffGiveUp || limit || timed) {
    FinishSniff(st, c, std::string(), net::kSniffNone);
  }
}

bool FailDial(Stack* st, Conn* c, const char* what) {
  LogTcp(c, std::string(what) + " dial failed");
  SendRst(st, c);
  return false;
}

bool RouteConn(Stack* st, Conn* c, const std::string& sniff_domain, net::SniffProto proto) {
  c->via_be_ = c->key.dst;
  c->via_port_ = c->key.dport;
  if (st->route == 0) {
    LogTcp(c, "via direct");
    return true;
  }
  route::Decision decision;
  const route::FlowInfo flow = TcpFlow(c->key.src, c->key.sport, c->key.dport, proto);
  if (!sniff_domain.empty() && st->route->SniffEnabled()) {
    decision = st->route->DecideSniff(c->key.dst, sniff_domain,
                                      st->route->SniffOverrideDestination(), flow);
  } else {
    decision = st->route->DecideDest(c->key.dst, flow);
  }
  c->domain_ = decision.domain;
  if (c->domain_.empty() && !sniff_domain.empty()) {
    c->domain_ = sniff_domain;
  }
  if (c->track_ == 0 && decision.allow && decision.type != "reject") {
    ConnMeta meta;
    meta.src_be = c->key.src;
    meta.src_port = c->key.sport;
    meta.dst_be = c->key.dst;
    meta.dst_port = c->key.dport;
    meta.host = c->domain_;
    meta.decision = &decision;
    c->track_ = TrackOpen(meta);
  }
  if (st->wire != 0 && decision.allow && !decision.type.empty() &&
      decision.type != "direct" && decision.type != "reject") {
    FlowPipe* pipe = st->wire->OpenTcp(decision, c->key.dst, c->key.dport, c->key.src,
                                       c->key.sport);
    if (pipe == 0) {
      return FailDial(st, c, decision.type.c_str());
    }
    c->pipe_ = pipe;
    LogTcp(c, std::string("via ") + decision.outbound);
    return true;
  }
  if (decision.type == "wireguard") {
    c->wg_out_ = decision.outbound;
    LogTcp(c, std::string("via ") + decision.outbound + " (wireguard pin)");
    return true;
  }
  if (decision.type == "trojan") {
    if (!UseTrojan(st, c, decision)) {
      return FailDial(st, c, "trojan");
    }
    return true;
  }
  if (decision.type == "vless") {
#if defined(PCLI_HAS_VLESS)
    if (!UseVless(st, c, decision)) {
      return FailDial(st, c, "vless");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "vless");
#endif
  }
  if (decision.type == "vmess") {
#if defined(PCLI_HAS_VMESS)
    if (!UseVmess(st, c, decision)) {
      return FailDial(st, c, "vmess");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "vmess");
#endif
  }
  if (decision.type == "ss2022") {
#if defined(PCLI_HAS_SS2022)
    if (!UseSs(st, c, decision)) {
      return FailDial(st, c, "ss2022");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "ss2022");
#endif
  }
  if (decision.type == "socks5") {
#if defined(PCLI_HAS_SOCKS5)
    if (!UseSocks(st, c, decision)) {
      return FailDial(st, c, "socks5");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "socks5");
#endif
  }
  if (decision.type == "http") {
#if defined(PCLI_HAS_HTTP)
    if (!UseHttp(st, c, decision)) {
      return FailDial(st, c, "http");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "http");
#endif
  }
  if (decision.type == "hysteria2") {
#if defined(PCLI_HAS_HYSTERIA2)
    if (!UseHy2(st, c, decision)) {
      return FailDial(st, c, "hysteria2");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "hysteria2");
#endif
  }
  if (decision.type == "hysteria2mesh") {
#if defined(PCLI_HAS_HY2MESH)
    if (!UseHy2m(st, c, decision)) {
      return FailDial(st, c, "hysteria2mesh");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "hysteria2mesh");
#endif
  }
  if (decision.type == "hy2meshlite") {
#if defined(PCLI_HAS_HY2MESHLITE)
    if (!UseHy2ml(st, c, decision)) {
      return FailDial(st, c, "hy2meshlite");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "hy2meshlite");
#endif
  }
  if (decision.type == "tcpmesh") {
#if defined(PCLI_HAS_TCPMESH)
    if (!UseTcpMesh(st, c, decision)) {
      return FailDial(st, c, "tcpmesh");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "tcpmesh");
#endif
  }
  if (decision.type == "tuic") {
#if defined(PCLI_HAS_TUIC)
    if (!UseTuic(st, c, decision)) {
      return FailDial(st, c, "tuic");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "tuic");
#endif
  }
  if (decision.type == "trusttunnel") {
#if defined(PCLI_HAS_TRUSTTUNNEL)
    if (!UseTrustTunnel(st, c, decision)) {
      return FailDial(st, c, "trusttunnel");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "trusttunnel");
#endif
  }
  if (decision.type == "anytls") {
#if defined(PCLI_HAS_ANYTLS)
    if (!UseAnytls(st, c, decision)) {
      return FailDial(st, c, "anytls");
    }
    return true;
#else
    (void)decision;
    return FailDial(st, c, "anytls");
#endif
  }
  if (!decision.allow) {
    LogReject(c, decision);
    SendRst(st, c);
    return false;
  }
  const DirectFix fix = PlanDirectDial(st->route, c->key.dst, c->domain_);
  if (fix.kind == kDirectReject) {
    LogTcp(c, "reject unmapped fake-ip");
    SendRst(st, c);
    return false;
  }
  if (fix.kind == kDirectResolve) {
    DnsInbound* dns = DnsInbound::Current();
    const int job = dns != 0 ? dns->AskRealA(st->route, fix.host) : -1;
    if (job < 0) {
      return FailDial(st, c, "direct resolve");
    }
    c->domain_ = fix.host;
    c->dns_job_ = job;
    c->via_be_ = 0;
    LogTcp(c, std::string("via direct resolve host=") + fix.host);
    return true;
  }
  c->via_be_ = fix.be;
  if (!fix.host.empty()) {
    c->domain_ = fix.host;
  }
  LogTcp(c, "via direct");
  return true;
}

void OnSyn(Stack* st, const TcpIn& in, std::map<Key, Conn>::iterator it) {
  if (it != st->conns.end()) {
    Conn& c = it->second;
    if (c.state_ == kSynAck) {
      SendSynAck(st, &c);
    }
    return;
  }
  if (static_cast<int>(st->conns.size()) >= st->max_conn) {
    Conn tmp;
    tmp.key = in.key;
    tmp.their_seq_ = in.seq + 1;
    SendRst(st, &tmp);
    return;
  }
  Conn c;
  c.key = in.key;
  c.their_seq_ = in.seq + 1;
  c.isn_ = NextIsn();
  c.our_seq_ = c.isn_;
  c.last_ms_ = NowMs();
  const bool want_sniff = st->route != 0 && st->route->SniffEnabled();
  if (want_sniff) {
    c.sniff_pending_ = true;
    c.local_open_ = true;
    c.sniff_start_ms_ = c.last_ms_;
    st->conns[in.key] = c;
    Conn* pc = &st->conns[in.key];
    SendSynAck(st, pc);
    LogTcp(pc, "sniff");
    return;
  }
  if (!RouteConn(st, &c, std::string(), net::kSniffNone)) {
    return;
  }
  if (c.pipe_ != 0 || c.dns_job_ > 0) {
    st->conns[in.key] = c;
    return;
  }
  bool dialed = false;
#if defined(PCLI_HAS_XHTTP)
  if (c.xhttp_on_) {
    // 连接在本线程的 XhttpPool 上，不另拨 TCP。
    dialed = true;
    if (!DialXhttp(st, &c)) {
      c.fd_ = -1;
    }
  }
#endif
#if defined(PCLI_HAS_HYSTERIA2) || defined(PCLI_HAS_TUIC) || defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
  if (!dialed
#if defined(PCLI_HAS_HYSTERIA2)
      && c.hy2_ == 0
#endif
#if defined(PCLI_HAS_HY2MESH)
      && c.hy2m_ == 0
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
      && c.hy2ml_ == 0
#endif
#if defined(PCLI_HAS_TCPMESH)
      && c.tcpmesh_ == 0
#endif
#if defined(PCLI_HAS_TUIC)
      && c.tuic_ == 0
#endif
  ) {
    c.fd_ = DialConn(c, st->egress);
  }
#else
  if (!dialed) {
    c.fd_ = DialConn(c, st->egress);
  }
#endif
  if (c.fd_ < 0
#if defined(PCLI_HAS_HY2MESHLITE)
      && c.hy2ml_ == 0
#endif
#if defined(PCLI_HAS_TCPMESH)
      && c.tcpmesh_ == 0
#endif
  ) {
    SendRst(st, &c);
#if defined(PCLI_HAS_VMESS)
    delete c.vmess_;
    c.vmess_ = 0;
#endif
#if defined(PCLI_HAS_SS2022)
    delete c.ss_;
    c.ss_ = 0;
#endif
#if defined(PCLI_HAS_SOCKS5)
    delete c.socks_;
    c.socks_ = 0;
#endif
#if defined(PCLI_HAS_HTTP)
    delete c.http_;
    c.http_ = 0;
#endif
#if defined(PCLI_HAS_HYSTERIA2)
    delete c.hy2_;
    c.hy2_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESH)
    delete c.hy2m_;
    c.hy2m_ = 0;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    delete c.hy2ml_;
    c.hy2ml_ = 0;
#endif
#if defined(PCLI_HAS_TCPMESH)
    delete c.tcpmesh_;
    c.tcpmesh_ = 0;
#endif
#if defined(PCLI_HAS_TUIC)
    delete c.tuic_;
    c.tuic_ = 0;
#endif
#if defined(PCLI_HAS_ANYTLS)
    delete c.anytls_;
    c.anytls_ = 0;
    for (std::size_t i = 0; i < c.anytls_pass_.size(); ++i) {
      c.anytls_pass_[i] = '\0';
    }
    c.anytls_pass_.clear();
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
    delete c.tt_;
    c.tt_ = 0;
#endif
    return;
  }
  st->conns[in.key] = c;
}

int ReadSome(Conn* c, std::uint8_t* buf, std::size_t n) {
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt_ != 0 && c->tt_ready_) {
    return c->tt_->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls_ != 0 && c->anytls_ready_) {
    return c->anytls_->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_ != 0 && c->xhttp_ready_) {
    return c->xhttp_->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_ != 0 && c->gun_ready_) {
    return c->gun_->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_WS)
  if (c->ws_ != 0 && c->ws_ready_) {
    return c->ws_->Read(buf, n);
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (c->tls_ != 0 && !SpliceRx(c)) {
    return c->tls_->Read(buf, n);
  }
#else
  (void)c;
#endif
  const ssize_t got = ::recv(c->fd_, buf, n, 0);
  if (got > 0) {
    return static_cast<int>(got);
  }
  if (got == 0) {
    return 0;
  }
  if (errno == EAGAIN || errno == EWOULDBLOCK) {
    return -1;
  }
  return -2;
}

// 剥掉回程开头的 VLESS 响应头（版本 0、附加长度、附加）。*off 前移到正文。
// 版本不对就 RST，返回 false。
bool StripVlessHead(Stack* st, Conn* c, const unsigned char* data, std::size_t n,
                    std::size_t* off) {
  while (c->vless_head_ != 0 && *off < n) {
    const unsigned char b = data[*off];
    *off += 1;
    if (c->vless_head_ == 1) {
      if (b != 0) {
        PCLI_LOG_WARN << "vless reply rejected";
        SendRst(st, c);
        c->dead_ = true;
        return false;
      }
      c->vless_head_ = 2;
    } else if (c->vless_head_ == 2) {
      c->vless_skip_ = b;
      c->vless_head_ = b == 0 ? 0 : 3;
    } else {
      c->vless_skip_ -= 1;
      if (c->vless_skip_ == 0) {
        c->vless_head_ = 0;
      }
    }
    if (c->vless_head_ == 0) {
      LogTcp(c, "vless ok");
    }
  }
  return true;
}

void DrainEarly(Stack* st, Conn* c) {
  unsigned char buf[kMss];
  for (int i = 0; i < 8; ++i) {
    const int r = ReadSome(c, buf, sizeof(buf));
    if (r > 0) {
      std::size_t off = 0;
      if (!StripVlessHead(st, c, buf, static_cast<std::size_t>(r), &off)) {
        return;
      }
      std::vector<std::uint8_t> io(buf + off, buf + r);
#if defined(PCLI_HAS_VLESS)
      if (!VisionIn(c, &io)) {
        SendRst(st, c);
        c->dead_ = true;
        return;
      }
#endif
      c->early_.insert(c->early_.end(), io.begin(), io.end());
      continue;
    }
    if (r == -1) {
      return;
    }
    if (r == 0) {
      c->peer_fin_ = true;
      return;
    }
    SendRst(st, c);
    c->dead_ = true;
    return;
  }
}

void FlushEarly(Stack* st, Conn* c) {
  std::size_t off = 0;
  while (off < c->early_.size()) {
    std::size_t n = c->early_.size() - off;
    if (n > static_cast<std::size_t>(kMss)) {
      n = static_cast<std::size_t>(kMss);
    }
    SendData(st, c, &c->early_[off], n);
    off += n;
  }
  c->early_.clear();
}

#if defined(PCLI_HAS_VMESS) || defined(PCLI_HAS_SS2022) || defined(PCLI_HAS_SOCKS5) || \
    defined(PCLI_HAS_HTTP)
void NotePieces(Stack* st, Conn* c, const std::vector<std::vector<std::uint8_t> >& pieces,
                bool to_early) {
  for (std::size_t i = 0; i < pieces.size(); ++i) {
    const std::vector<std::uint8_t>& part = pieces[i];
    if (part.empty()) {
      continue;
    }
    if (to_early) {
      c->early_.insert(c->early_.end(), part.begin(), part.end());
      continue;
    }
    std::size_t off = 0;
    while (off < part.size()) {
      std::size_t n = part.size() - off;
      if (n > static_cast<std::size_t>(kMss)) {
        n = static_cast<std::size_t>(kMss);
      }
      SendData(st, c, &part[off], n);
      off += n;
    }
  }
}

#if defined(PCLI_HAS_VMESS)
bool TakeVmess(Stack* st, Conn* c) {
  if (c->state_ != kReply || c->dead_ || c->vmess_ == 0) {
    return false;
  }
  std::uint8_t buf[2048];
  while (!c->vmess_->HeaderDone()) {
    const int r = ReadSome(c, buf, sizeof(buf));
    if (r == -1) {
      return true;
    }
    if (r <= 0) {
      PCLI_LOG_WARN << "vmess reply failed";
      SendRst(st, c);
      c->dead_ = true;
      return false;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (c->vmess_->Feed(buf, static_cast<std::size_t>(r), &pieces) < 0) {
      PCLI_LOG_WARN << "vmess reply failed";
      SendRst(st, c);
      c->dead_ = true;
      return false;
    }
    NotePieces(st, c, pieces, true);
  }
  LogTcp(c, "vmess ok");
  for (int i = 0; i < 8 && !c->vmess_->PeerFin(); ++i) {
    const int r = ReadSome(c, buf, sizeof(buf));
    if (r == -1) {
      break;
    }
    if (r <= 0) {
      c->peer_fin_ = true;
      break;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (c->vmess_->Feed(buf, static_cast<std::size_t>(r), &pieces) < 0) {
      SendRst(st, c);
      c->dead_ = true;
      return false;
    }
    NotePieces(st, c, pieces, true);
    if (c->vmess_->PeerFin()) {
      c->peer_fin_ = true;
    }
  }
  if (c->dead_) {
    return false;
  }
  NoteConnected(st, c);
  return true;
}
#endif
#endif

#if defined(PCLI_HAS_SOCKS5)
bool TakeSocks(Stack* st, Conn* c) {
  if (c->state_ != kReply || c->dead_ || c->socks_ == 0) {
    return false;
  }
  std::uint8_t buf[2048];
  while (!c->socks_->HeaderDone()) {
    if (!c->pending_.empty()) {
      FlushPending(c);
      if (c->dead_) {
        SendRst(st, c);
        return false;
      }
      if (!c->pending_.empty()) {
        return true;
      }
    }
    const int r = ReadSome(c, buf, sizeof(buf));
    if (r == -1) {
      return true;
    }
    if (r <= 0) {
      PCLI_LOG_WARN << "socks5 reply failed";
      SendRst(st, c);
      c->dead_ = true;
      return false;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (c->socks_->Feed(buf, static_cast<std::size_t>(r), &pieces) < 0) {
      PCLI_LOG_WARN << "socks5 reply failed";
      SendRst(st, c);
      c->dead_ = true;
      return false;
    }
    NotePieces(st, c, pieces, true);
    std::vector<std::uint8_t> tx;
    if (c->socks_->TakeTx(&tx)) {
      c->pending_.insert(c->pending_.end(), tx.begin(), tx.end());
      FlushPending(c);
      if (c->dead_) {
        SendRst(st, c);
        return false;
      }
      if (!c->pending_.empty()) {
        return true;
      }
    }
  }
  LogTcp(c, "socks5 ok");
  if (c->dead_) {
    return false;
  }
  NoteConnected(st, c);
  return true;
}
#endif

#if defined(PCLI_HAS_HTTP)
bool TakeHttp(Stack* st, Conn* c) {
  if (c->state_ != kReply || c->dead_ || c->http_ == 0) {
    return false;
  }
  std::uint8_t buf[2048];
  while (!c->http_->HeaderDone()) {
    if (!c->pending_.empty()) {
      FlushPending(c);
      if (c->dead_) {
        SendRst(st, c);
        return false;
      }
      if (!c->pending_.empty()) {
        return true;
      }
    }
    const int r = ReadSome(c, buf, sizeof(buf));
    if (r == -1) {
      return true;
    }
    if (r <= 0) {
      PCLI_LOG_WARN << "http reply failed";
      SendRst(st, c);
      c->dead_ = true;
      return false;
    }
    std::vector<std::vector<std::uint8_t> > pieces;
    if (c->http_->Feed(buf, static_cast<std::size_t>(r), &pieces) < 0) {
      PCLI_LOG_WARN << "http reply failed";
      SendRst(st, c);
      c->dead_ = true;
      return false;
    }
    NotePieces(st, c, pieces, true);
  }
  LogTcp(c, "http ok");
  if (c->dead_) {
    return false;
  }
  NoteConnected(st, c);
  return true;
}
#endif

bool TakeReply(Stack* st, Conn* c) {
  if (c->state_ != kReply || c->dead_) {
    return false;
  }
#if defined(PCLI_HAS_VMESS)
  if (c->vmess_ != 0) {
    return TakeVmess(st, c);
  }
#endif
#if defined(PCLI_HAS_SOCKS5)
  if (c->socks_ != 0) {
    return TakeSocks(st, c);
  }
#endif
#if defined(PCLI_HAS_HTTP)
  if (c->http_ != 0) {
    return TakeHttp(st, c);
  }
#endif
  return false;
}

#if defined(PCLI_HAS_HYSTERIA2)
void OnHy2(Stack* st, Conn* c);
#endif
#if defined(PCLI_HAS_HY2MESH)
void OnHy2m(Stack* st, Conn* c);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
void OnHy2ml(Stack* st, Conn* c);
#endif
#if defined(PCLI_HAS_TCPMESH)
void OnTcpMesh(Stack* st, Conn* c);
#endif

void OnClient(Stack* st, const TcpIn& in) {
  const bool syn = (in.flags & kSyn) != 0;
  const bool ack = (in.flags & kAck) != 0;
  const bool rst = (in.flags & kRst) != 0;
  std::map<Key, Conn>::iterator it = st->conns.find(in.key);
  if (rst) {
    if (it != st->conns.end()) {
      CloseConn(&it->second);
      st->conns.erase(it);
    }
    return;
  }
  if (syn && !ack) {
    OnSyn(st, in, it);
    return;
  }
  if (it == st->conns.end()) {
    return;
  }
  Conn& c = it->second;
  if (c.state_ == kSynAck && ack) {
    c.state_ = kEstablished;
    FlushEarly(st, &c);
#if defined(PCLI_HAS_HYSTERIA2)
    // 握手完成前读进缓冲的响应，在变成 established 时就要交出去。
    // 否则套接字已经空了，要等到下一次 poll（最多 1 秒）才会 Read。
    if (c.hy2_ != 0 && !c.dead_) {
      OnHy2(st, &c);
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    if (c.hy2m_ != 0 && !c.dead_) {
      OnHy2m(st, &c);
    }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    if (c.hy2ml_ != 0 && !c.dead_) {
      OnHy2ml(st, &c);
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    if (c.tcpmesh_ != 0 && !c.dead_) {
      OnTcpMesh(st, &c);
    }
#endif
#if defined(PCLI_HAS_WS)
    if (c.ws_ != 0 && c.ws_ready_ && !c.dead_) {
      PumpFromServer(st, &c);
    }
#endif
#if defined(PCLI_HAS_GUN)
    if (c.gun_ != 0 && c.gun_ready_ && !c.dead_) {
      PumpFromServer(st, &c);
    }
#endif
#if defined(PCLI_HAS_XHTTP)
    if (c.xhttp_ != 0 && c.xhttp_ready_ && !c.dead_) {
      PumpFromServer(st, &c);
    }
#endif
    if (c.peer_fin_ && !c.dead_) {
      SendFin(st, &c);
      CloseConn(&c);
    }
  }
  if (c.sniff_pending_) {
    c.last_ms_ = NowMs();
    if (c.state_ == kEstablished || c.state_ == kSynAck) {
      FeedSniff(st, &c, in);
    }
    if ((in.flags & kFin) != 0 && !c.dead_ && !c.sniff_pending_) {
      AcceptFin(st, &c, in);
    } else if ((in.flags & kFin) != 0 && c.sniff_pending_) {
      // 嗅探未完成就 FIN：按 IP 规则收尾
      FinishSniff(st, &c, std::string(), net::kSniffNone);
      if (!c.dead_) {
        AcceptFin(st, &c, in);
      }
    }
    return;
  }
  const bool dialing =
      c.local_open_ &&
      (c.state_ == kConnecting || c.state_ == kTls || c.state_ == kReply || c.state_ == kWs ||
       c.state_ == kGun || c.state_ == kXhttp || c.state_ == kAnytls || c.state_ == kTrust);
  if (c.state_ != kEstablished && c.state_ != kFinSent && !dialing) {
    return;
  }
  // 握手 / 等 VLESS 响应时不要被 LAN 重传刷 last_ms，否则 10s 超时永远轮不到。
  if ((c.state_ == kEstablished || c.state_ == kFinSent) && c.vless_head_ == 0) {
    c.last_ms_ = NowMs();
  }
  AcceptPayload(st, &c, in);
  if ((in.flags & kFin) != 0) {
    AcceptFin(st, &c, in);
  }
}

bool StopRead(Stack* st, Conn* c, int r) {
  if (r == -1) {
    return true;
  }
  if (c->vless_head_ != 0) {
    // 对端没给响应头就关了（UUID 不对、目标连不上）
    PCLI_LOG_WARN << "vless reply failed";
    SendRst(st, c);
    c->dead_ = true;
    return true;
  }
#if defined(PCLI_HAS_VMESS)
  if (c->vmess_ != 0 && !c->vmess_->HeaderDone()) {
    PCLI_LOG_WARN << "vmess reply failed";
    SendRst(st, c);
    c->dead_ = true;
    return true;
  }
#endif
  if (r == 0) {
    SendFin(st, c);
    CloseConn(c);
    if (c->fin_rcvd_) {
      c->dead_ = true;
    }
    return true;
  }
  if (c->our_seq_ > c->isn_ + 1) {
    SendFin(st, c);
    CloseConn(c);
    return true;
  }
  SendRst(st, c);
  c->dead_ = true;
  return true;
}

// gun / xhttp / anytls 把 TLS 里已解密的记录和解出的正文留在自己的缓冲里，poll 不会再提醒。
// 每轮 8 次读完还有缓冲就接着读；否则对端等 WINDOW_UPDATE、我们等 POLLIN，卡死。
bool H2Buffered(const Conn* c) {
#if defined(PCLI_HAS_GUN)
  if (c->gun_ != 0 && c->gun_ready_ && !c->dead_ && c->gun_->Buffered()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_ != 0 && c->xhttp_ready_ && !c->dead_ && c->xhttp_->Buffered()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls_ != 0 && c->anytls_ready_ && !c->dead_ && c->anytls_->Buffered()) {
    return true;
  }
#endif
#if defined(PCLI_HAS_VLESS)
  // Vision 填充阶段整段可能只有填充；TLS 里已收的记录不会再来 POLLIN。
  if (c->vision_ != 0 && c->tls_ != 0 && !c->tls_splice_rx_ && !c->dead_ && c->tls_->Pending()) {
    return true;
  }
#endif
  (void)c;
  return false;
}

void PumpFromServer(Stack* st, Conn* c) {
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2_ != 0) {
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m_ != 0) {
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0) {
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0) {
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic_ != 0) {
    return;
  }
#endif
  if (c->fd_ < 0 || c->fin_sent_ || c->dead_) {
    return;
  }
  unsigned char data[kMss];
  for (int i = 0; i < 8 || H2Buffered(c); ++i) {
    int r = 0;
#if defined(PCLI_HAS_TRUSTTUNNEL)
    if (c->tt_ != 0 && c->tt_ready_) {
      r = c->tt_->Read(data, sizeof(data));
    } else
#endif
#if defined(PCLI_HAS_ANYTLS)
    if (c->anytls_ != 0 && c->anytls_ready_) {
      r = c->anytls_->Read(data, sizeof(data));
    } else
#endif
#if defined(PCLI_HAS_XHTTP)
    if (c->xhttp_ != 0 && c->xhttp_ready_) {
      r = c->xhttp_->Read(data, sizeof(data));
    } else
#endif
#if defined(PCLI_HAS_GUN)
    if (c->gun_ != 0 && c->gun_ready_) {
      r = c->gun_->Read(data, sizeof(data));
    } else
#endif
#if defined(PCLI_HAS_WS)
    if (c->ws_ != 0 && c->ws_ready_) {
      r = c->ws_->Read(data, sizeof(data));
    } else
#endif
#if defined(PCLI_HAS_PROXY)
    if (c->tls_ != 0 && !SpliceRx(c)) {
      r = c->tls_->Read(data, sizeof(data));
    } else
#endif
    {
      const ssize_t n = ::recv(c->fd_, data, sizeof(data), 0);
      if (n > 0) {
        r = static_cast<int>(n);
      } else if (n == 0) {
        r = 0;
      } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        r = -1;
      } else {
        r = -2;
      }
    }
    if (r > 0) {
#if defined(PCLI_HAS_VMESS)
      if (c->vmess_ != 0) {
        const bool was = c->vmess_->HeaderDone();
        std::vector<std::vector<std::uint8_t> > pieces;
        if (c->vmess_->Feed(data, static_cast<std::size_t>(r), &pieces) < 0) {
          if (!c->vmess_->HeaderDone()) {
            PCLI_LOG_WARN << "vmess reply failed";
          }
          SendRst(st, c);
          c->dead_ = true;
          return;
        }
        if (!was && c->vmess_->HeaderDone()) {
          LogTcp(c, "vmess ok");
        }
        NotePieces(st, c, pieces, false);
        c->last_ms_ = NowMs();
        if (c->vmess_->PeerFin()) {
          SendFin(st, c);
          CloseConn(c);
          if (c->fin_rcvd_) {
            c->dead_ = true;
          }
          return;
        }
        continue;
      }
#endif
#if defined(PCLI_HAS_SS2022)
      if (c->ss_ != 0) {
        std::vector<std::vector<std::uint8_t> > pieces;
        if (c->ss_->Feed(data, static_cast<std::size_t>(r), &pieces) < 0) {
          SendRst(st, c);
          c->dead_ = true;
          return;
        }
        NotePieces(st, c, pieces, false);
        c->last_ms_ = NowMs();
        continue;
      }
#endif
#if defined(PCLI_HAS_SOCKS5)
      if (c->socks_ != 0) {
        std::vector<std::vector<std::uint8_t> > pieces;
        if (c->socks_->Feed(data, static_cast<std::size_t>(r), &pieces) < 0) {
          SendRst(st, c);
          c->dead_ = true;
          return;
        }
        NotePieces(st, c, pieces, false);
        c->last_ms_ = NowMs();
        continue;
      }
#endif
#if defined(PCLI_HAS_HTTP)
      if (c->http_ != 0) {
        std::vector<std::vector<std::uint8_t> > pieces;
        if (c->http_->Feed(data, static_cast<std::size_t>(r), &pieces) < 0) {
          SendRst(st, c);
          c->dead_ = true;
          return;
        }
        NotePieces(st, c, pieces, false);
        c->last_ms_ = NowMs();
        continue;
      }
#endif
      std::size_t off = 0;
      if (!StripVlessHead(st, c, data, static_cast<std::size_t>(r), &off)) {
        return;
      }
#if defined(PCLI_HAS_VLESS)
      if (off < static_cast<std::size_t>(r) && c->vision_ != 0 && c->vision_->RxPadding()) {
        std::vector<std::uint8_t> io(data + off, data + r);
        if (!VisionIn(c, &io)) {
          SendRst(st, c);
          c->dead_ = true;
          return;
        }
        // 转直连时 io 可能带着 TLS 里攒下的字节，超过一个 MSS：交给 FlushEarly 分段发。
        c->early_.insert(c->early_.end(), io.begin(), io.end());
        FlushEarly(st, c);
        c->last_ms_ = NowMs();
        continue;
      }
#endif
      if (off < static_cast<std::size_t>(r)) {
        SendData(st, c, data + off, static_cast<std::size_t>(r) - off);
      }
      c->last_ms_ = NowMs();
      continue;
    }
    StopRead(st, c, r);
    return;
  }
}

#if defined(PCLI_HAS_ANYTLS)
void DriveAnytls(Stack* st, Conn* c);
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
void DriveTrust(Stack* st, Conn* c);
#endif

#if defined(PCLI_HAS_PROXY)
bool AttachTls(Conn* c) {
  c->tls_ = new (std::nothrow) tls::Session();
  if (c->tls_ == 0) {
    return false;
  }
  tls::Opts opt;
  opt.verify = !c->tls_insecure_;
  opt.sni = c->tls_sni_;
  opt.reality_public_key = c->tls_reality_pbk_;
  opt.reality_short_id = c->tls_reality_sid_;
  opt.reality_fingerprint = c->tls_reality_fp_;
  opt.ca_file = c->tls_ca_;
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt_on_) {
    opt.alpn = "h2";
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_on_) {
    opt.alpn = "h2";
  }
#endif
  if (!c->tls_->Open(c->fd_, opt)) {
    return false;
  }
  return true;
}

void DriveTls(Stack* st, Conn* c) {
  if (c->tls_ == 0 || c->dead_) {
    return;
  }
  if (!c->tls_ready_) {
    const int step = c->tls_->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->tls_ready_ = true;
    LogTcp(c, "tls ok");
#if defined(PCLI_HAS_VLESS)
    if (c->vision_ != 0 && !c->tls_->Tls13()) {
      // 与 Xray 一致：Vision 要求外层是 TLS 1.3。
      PCLI_LOG_WARN << "vless vision: outer tls is not 1.3";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
#endif
#if defined(PCLI_HAS_WS)
    if (c->ws_on_) {
      c->state_ = kWs;
      return;
    }
#endif
#if defined(PCLI_HAS_GUN)
    if (c->gun_on_) {
      c->state_ = kGun;
      return;
    }
#endif
#if defined(PCLI_HAS_XHTTP)
    if (c->xhttp_on_) {
      c->state_ = kXhttp;
      return;
    }
#endif
#if defined(PCLI_HAS_ANYTLS)
    if (c->anytls_on_) {
      c->state_ = kAnytls;
      DriveAnytls(st, c);
      return;
    }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
    if (c->tt_on_) {
      c->state_ = kTrust;
      DriveTrust(st, c);
      return;
    }
#endif
  }
  if (!c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
    if (!c->pending_.empty() && !c->tls_->WantWrite()) {
      unsigned char junk[kMss];
      const int r = c->tls_->Read(junk, sizeof(junk));
      if (r > 0 || r < -1) {
        PCLI_LOG_WARN << "tls data before header";
        SendRst(st, c);
        c->dead_ = true;
        return;
      }
      if (r == 0) {
        SendRst(st, c);
        c->dead_ = true;
        return;
      }
      FlushPending(c);
    }
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
    if (!c->pending_.empty()) {
      return;
    }
  }
  if (c->reply_need_ > 0) {
    if (c->state_ == kTls) {
      c->state_ = kReply;
    }
    if (c->state_ == kReply) {
      TakeReply(st, c);
    }
    return;
  }
  if (c->state_ == kTls) {
    NoteConnected(st, c);
  }
}


#if defined(PCLI_HAS_WS)
bool AttachWs(Conn* c) {
  if (c->ws_ != 0) {
    return true;
  }
  c->ws_ = new (std::nothrow) ws::Session();
  if (c->ws_ == 0) {
    return false;
  }
  tls::Session* under = 0;
#if defined(PCLI_HAS_PROXY)
  under = c->tls_;
#endif
  if (!c->ws_->Open(c->fd_, under, c->ws_path_, c->ws_host_)) {
    delete c->ws_;
    c->ws_ = 0;
    return false;
  }
  return true;
}

void AfterWsReady(Stack* st, Conn* c) {
  if (!c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
    if (!c->pending_.empty()) {
      return;
    }
  }
  if (c->reply_need_ > 0) {
    c->state_ = kReply;
    TakeReply(st, c);
    return;
  }
  NoteConnected(st, c);
}

void DriveWs(Stack* st, Conn* c) {
  if (c->dead_) {
    return;
  }
  if (!c->ws_ready_) {
    if (!AttachWs(c)) {
      PCLI_LOG_WARN << "ws setup failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    const int step = c->ws_->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      PCLI_LOG_WARN << "ws handshake failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->ws_ready_ = true;
    LogTcp(c, "ws ok");
  }
  AfterWsReady(st, c);
}

void OnWsSocket(Stack* st, const pollfd& pfd, Conn* c) {
  const short rev = pfd.revents;
  if (c->state_ == kWs) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      DriveWs(st, c);
    }
    return;
  }
  if (c->state_ == kReply) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      TakeReply(st, c);
    }
    return;
  }
  if (c->state_ == kSynAck) {
    if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
      DrainEarly(st, c);
    }
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  if ((rev & (POLLIN | POLLOUT)) != 0 && !c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
    PumpFromServer(st, c);
  }
  if (c->dead_) {
    SendRst(st, c);
  }
}
#endif


#if defined(PCLI_HAS_GUN)
bool AttachGun(Conn* c) {
  if (c->gun_ != 0) {
    return true;
  }
  c->gun_ = new (std::nothrow) gun::Session();
  if (c->gun_ == 0) {
    return false;
  }
  tls::Session* under = 0;
#if defined(PCLI_HAS_PROXY)
  under = c->tls_;
#endif
  if (!c->gun_->Open(c->fd_, under, c->gun_service_, c->gun_host_)) {
    delete c->gun_;
    c->gun_ = 0;
    return false;
  }
  return true;
}

void AfterGunReady(Stack* st, Conn* c) {
  if (!c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
    if (!c->pending_.empty()) {
      return;
    }
  }
  if (c->reply_need_ > 0) {
    c->state_ = kReply;
    TakeReply(st, c);
    return;
  }
  NoteConnected(st, c);
}

void DriveGun(Stack* st, Conn* c) {
  if (c->dead_) {
    return;
  }
  if (!c->gun_ready_) {
    if (!AttachGun(c)) {
      PCLI_LOG_WARN << "grpc setup failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    const int step = c->gun_->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      PCLI_LOG_WARN << "grpc handshake failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->gun_ready_ = true;
    LogTcp(c, "grpc ok");
  }
  AfterGunReady(st, c);
}

void OnGunSocket(Stack* st, const pollfd& pfd, Conn* c) {
  const short rev = pfd.revents;
  if (c->state_ == kGun) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      DriveGun(st, c);
    }
    return;
  }
  if (c->state_ == kReply) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      TakeReply(st, c);
    }
    return;
  }
  if (c->state_ == kSynAck) {
    if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
      DrainEarly(st, c);
    }
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  if ((rev & (POLLIN | POLLOUT)) != 0 && !c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  // WantWrite 时只挂 POLLOUT：读一轮顺带把 h2 发送缓冲（WINDOW_UPDATE 等）冲出去。
  const bool h2_tx = (rev & POLLOUT) != 0 && c->gun_ != 0 && c->gun_->WantWrite();
  if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0 || h2_tx) {
    PumpFromServer(st, c);
  }
  if (c->dead_) {
    SendRst(st, c);
  }
}
#endif


#if defined(PCLI_HAS_XHTTP)
void AfterXhttpReady(Stack* st, Conn* c) {
  if (!c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
    if (!c->pending_.empty()) {
      return;
    }
  }
  if (c->reply_need_ > 0) {
    c->state_ = kReply;
    TakeReply(st, c);
    return;
  }
  NoteConnected(st, c);
}

void DriveXhttp(Stack* st, Conn* c) {
  if (c->dead_) {
    return;
  }
  if (!c->xhttp_ready_) {
    if (c->xhttp_ == 0) {
      PCLI_LOG_WARN << "xhttp setup failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    const int step = c->xhttp_->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      PCLI_LOG_WARN << "xhttp handshake failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->xhttp_ready_ = true;
    LogTcp(c, "xhttp ok");
  }
  AfterXhttpReady(st, c);
}

void OnXhttpSocket(Stack* st, const pollfd& pfd, Conn* c) {
  const short rev = pfd.revents;
  if (c->state_ == kXhttp) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      DriveXhttp(st, c);
    }
    return;
  }
  if (c->state_ == kReply) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      TakeReply(st, c);
    }
    return;
  }
  if (c->state_ == kSynAck) {
    if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
      DrainEarly(st, c);
    }
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  if ((rev & (POLLIN | POLLOUT)) != 0 && !c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
    PumpFromServer(st, c);
  }
  if (c->dead_) {
    SendRst(st, c);
  }
}
#endif


#if defined(PCLI_HAS_ANYTLS)
bool AttachAnytls(Conn* c) {
  if (c->anytls_ != 0) {
    return true;
  }
  if (c->tls_ == 0 || !c->tls_ready_) {
    return false;
  }
  c->anytls_ = new (std::nothrow) anytls::Session();
  if (c->anytls_ == 0) {
    return false;
  }
  if (!c->anytls_->Open(c->tls_, c->anytls_pass_, c->anytls_host_, c->anytls_port_,
                        c->anytls_udp_)) {
    delete c->anytls_;
    c->anytls_ = 0;
    return false;
  }
  Wipe(&c->anytls_pass_);
  return true;
}

void AfterAnytlsReady(Stack* st, Conn* c) {
  if (!c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
    if (!c->pending_.empty()) {
      return;
    }
  }
  if (c->reply_need_ > 0) {
    c->state_ = kReply;
    TakeReply(st, c);
    return;
  }
  NoteConnected(st, c);
}

void DriveAnytls(Stack* st, Conn* c) {
  if (c->dead_) {
    return;
  }
  if (!c->anytls_ready_) {
    if (!AttachAnytls(c)) {
      PCLI_LOG_WARN << "anytls setup failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    const int step = c->anytls_->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      PCLI_LOG_WARN << "anytls handshake failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->anytls_ready_ = true;
    LogTcp(c, "anytls ok");
  }
  AfterAnytlsReady(st, c);
}

void OnAnytlsSocket(Stack* st, const pollfd& pfd, Conn* c) {
  const short rev = pfd.revents;
  if (c->state_ == kAnytls) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      DriveAnytls(st, c);
    }
    return;
  }
  if (c->state_ == kReply) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      TakeReply(st, c);
    }
    return;
  }
  if (c->state_ == kSynAck) {
    if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
      DrainEarly(st, c);
    }
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  if ((rev & (POLLIN | POLLOUT)) != 0 && !c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
    PumpFromServer(st, c);
  }
  if (c->dead_) {
    SendRst(st, c);
  }
}
#endif


#if defined(PCLI_HAS_TRUSTTUNNEL)
bool AttachTrust(Conn* c) {
  if (c->tt_ != 0) {
    return true;
  }
  if (c->tls_ == 0 || !c->tls_ready_) {
    return false;
  }
  c->tt_ = new (std::nothrow) trusttunnel::Session();
  if (c->tt_ == 0) {
    return false;
  }
  if (!c->tt_->Open(c->tls_, c->tt_user_, c->tt_pass_, c->tt_authority_, false, 0, 0, 0, 0)) {
    delete c->tt_;
    c->tt_ = 0;
    return false;
  }
  Wipe(&c->tt_pass_);
  c->tt_user_.clear();
  return true;
}

void AfterTrustReady(Stack* st, Conn* c) {
  if (!c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
    if (!c->pending_.empty()) {
      return;
    }
  }
  NoteConnected(st, c);
}

void DriveTrust(Stack* st, Conn* c) {
  if (c->dead_) {
    return;
  }
  if (!c->tt_ready_) {
    if (!AttachTrust(c)) {
      PCLI_LOG_WARN << "trusttunnel setup failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    const int step = c->tt_->Handshake();
    if (step == 0) {
      return;
    }
    if (step < 0) {
      PCLI_LOG_WARN << "trusttunnel handshake failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->tt_ready_ = true;
    LogTcp(c, "trusttunnel ok");
  }
  AfterTrustReady(st, c);
}

void OnTrustSocket(Stack* st, const pollfd& pfd, Conn* c) {
  const short rev = pfd.revents;
  if (c->state_ == kTrust) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      DriveTrust(st, c);
    }
    return;
  }
  if (c->state_ == kSynAck) {
    if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
      DrainEarly(st, c);
    }
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  if ((rev & (POLLIN | POLLOUT)) != 0 && !c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  if ((rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
    PumpFromServer(st, c);
  }
  if (c->dead_) {
    SendRst(st, c);
  }
}
#endif

void OnTlsSocket(Stack* st, const pollfd& pfd, Conn* c) {
  const short rev = pfd.revents;
  if (c->state_ == kTls) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      DriveTls(st, c);
    }
    return;
  }
  if (c->state_ == kReply) {
    if ((rev & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
      TakeReply(st, c);
    }
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  if (!TlsWantWrite(c) && (rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
    PumpFromServer(st, c);
  }
  if (c->dead_ || c->pending_.empty()) {
    return;
  }
  if (TlsWantWrite(c)) {
    if ((rev & POLLOUT) != 0) {
      FlushPending(c);
    }
  } else if ((rev & (POLLIN | POLLOUT)) != 0) {
    FlushPending(c);
  }
  if (c->dead_) {
    SendRst(st, c);
  }
}
#endif

#if defined(PCLI_HAS_HYSTERIA2)
void OnHy2(Stack* st, Conn* c) {
  if (c->hy2_ == 0 || c->dead_) {
    return;
  }
  if (c->hy2_->Failed()) {
    if (!c->fin_sent_) {
      SendRst(st, c);
    }
    c->dead_ = true;
    return;
  }
  // DriveAll 已经推进 QUIC。握手不再 Drive 整条会话。
  const bool became = c->hy2_->Ready() && c->state_ == kConnecting;
  if (became) {
    NoteConnected(st, c);
    LogTcp(c, "hy2 ok");
  }
  if (c->dead_) {
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  const bool queued = !c->pending_.empty();
  if (queued) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  // NoteConnected / FlushPending 的 Write 发生在上面那次 Drive 之后，只进了队列。
  if (became || queued) {
    if (c->hy2_->Drive() < 0) {
      if (!c->fin_sent_) {
        SendRst(st, c);
      }
      c->dead_ = true;
      return;
    }
  }
  unsigned char buf[kMss];
  for (;;) {
    const int n = c->hy2_->Read(buf, sizeof(buf));
    if (n <= 0) {
      break;
    }
    SendData(st, c, buf, static_cast<std::size_t>(n));
    c->last_ms_ = NowMs();
  }
  if (c->hy2_->PeerFin() && !c->fin_sent_) {
    SendFin(st, c);
    CloseConn(c);
    if (c->fin_rcvd_) {
      c->dead_ = true;
    }
  }
}
#endif

#if defined(PCLI_HAS_HY2MESH)
void OnHy2m(Stack* st, Conn* c) {
  if (c->hy2m_ == 0 || c->dead_) {
    return;
  }
  if (c->hy2m_->Failed()) {
    if (!c->fin_sent_) {
      SendRst(st, c);
    }
    c->dead_ = true;
    return;
  }
  const bool became = c->hy2m_->Ready() && c->state_ == kConnecting;
  if (became) {
    NoteConnected(st, c);
    LogTcp(c, "hy2m ok");
  }
  if (c->dead_) {
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  const bool queued = !c->pending_.empty();
  if (queued) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  if (became || queued) {
    if (c->hy2m_->Drive() < 0) {
      if (!c->fin_sent_) {
        SendRst(st, c);
      }
      c->dead_ = true;
      return;
    }
  }
  unsigned char buf[kMss];
  for (;;) {
    const int n = c->hy2m_->Read(buf, sizeof(buf));
    if (n <= 0) {
      break;
    }
    SendData(st, c, buf, static_cast<std::size_t>(n));
    c->last_ms_ = NowMs();
  }
  if (c->hy2m_->PeerFin() && !c->fin_sent_) {
    SendFin(st, c);
    CloseConn(c);
    if (c->fin_rcvd_) {
      c->dead_ = true;
    }
  }
}
#endif

#if defined(PCLI_HAS_HY2MESHLITE)
void OnHy2ml(Stack* st, Conn* c) {
  if (c->hy2ml_ == 0 || c->dead_) {
    return;
  }
  if (c->hy2ml_->Failed()) {
    SendRst(st, c);
    c->dead_ = true;
    return;
  }
  if (!c->hy2ml_->Ready()) {
    return;
  }
  const bool became = c->state_ == kConnecting;
  if (became) {
    NoteConnected(st, c);
    LogTcp(c, "hy2ml ok");
  }
  if (c->dead_) {
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  const std::uint16_t wnd = LiteWindow(*c);
  FlushPending(c);
  if (c->dead_) {
    SendRst(st, c);
    return;
  }
  if (LiteWindow(*c) > wnd) {
    SendAck(st, c);
  }
  if (!c->fin_sent_) {
    unsigned char buf[kMss];
    for (;;) {
      const int n = c->hy2ml_->Read(buf, sizeof(buf));
      if (n < 0) {
        SendRst(st, c);
        c->dead_ = true;
        return;
      }
      if (n == 0) {
        break;
      }
      SendData(st, c, buf, static_cast<std::size_t>(n));
      c->last_ms_ = NowMs();
    }
    if (c->hy2ml_->PeerFin()) {
      SendFin(st, c);
      c->last_ms_ = NowMs();
    }
  }
  // 对端 FIN 只停下行。必须等 LAN FIN 且队列排空后才释放句柄。
  if (c->fin_sent_ && c->fin_rcvd_ && !c->local_fin_pending_ && c->hy2ml_->TxPending() == 0) {
    c->dead_ = true;
  }
}
#endif

#if defined(PCLI_HAS_TCPMESH)
void OnTcpMesh(Stack* st, Conn* c) {
  if (c->tcpmesh_ == 0 || c->dead_) {
    return;
  }
  if (c->tcpmesh_->Failed()) {
    SendRst(st, c);
    c->dead_ = true;
    return;
  }
  if (!c->tcpmesh_->Ready()) {
    return;
  }
  const bool became = c->state_ == kConnecting;
  if (became) {
    NoteConnected(st, c);
    LogTcp(c, "tcpmesh ok");
  }
  if (c->dead_) {
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  const std::uint16_t wnd = LiteWindow(*c);
  FlushPending(c);
  if (c->dead_) {
    SendRst(st, c);
    return;
  }
  if (LiteWindow(*c) > wnd) {
    SendAck(st, c);
  }
  if (!c->fin_sent_) {
    unsigned char buf[kMss];
    for (;;) {
      const int n = c->tcpmesh_->Read(buf, sizeof(buf));
      if (n < 0) {
        SendRst(st, c);
        c->dead_ = true;
        return;
      }
      if (n == 0) {
        break;
      }
      SendData(st, c, buf, static_cast<std::size_t>(n));
      c->last_ms_ = NowMs();
    }
    if (c->tcpmesh_->PeerFin()) {
      SendFin(st, c);
      c->last_ms_ = NowMs();
    }
  }
  if (c->fin_sent_ && c->fin_rcvd_ && !c->local_fin_pending_ && c->tcpmesh_->TxPending() == 0) {
    c->dead_ = true;
  }
}
#endif

#if defined(PCLI_HAS_TUIC)
void OnTuic(Stack* st, Conn* c) {
  if (c->tuic_ == 0 || c->dead_) {
    return;
  }
  if (c->tuic_->Failed()) {
    if (!c->fin_sent_) {
      SendRst(st, c);
    }
    c->dead_ = true;
    return;
  }
  // DriveAll 已经推进 QUIC。握手不再 Drive 整条会话。
  const bool became = c->tuic_->Ready() && c->state_ == kConnecting;
  if (became) {
    NoteConnected(st, c);
    LogTcp(c, "tuic ok");
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  const bool queued = !c->pending_.empty();
  if (queued) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  if (became || queued) {
    if (c->tuic_->Drive() < 0) {
      if (!c->fin_sent_) {
        SendRst(st, c);
      }
      c->dead_ = true;
      return;
    }
  }
  unsigned char buf[kMss];
  for (int i = 0; i < 8; ++i) {
    const int n = c->tuic_->Read(buf, sizeof(buf));
    if (n <= 0) {
      break;
    }
    SendData(st, c, buf, static_cast<std::size_t>(n));
    c->last_ms_ = NowMs();
  }
  if (c->tuic_->PeerFin() && !c->fin_sent_) {
    SendFin(st, c);
    CloseConn(c);
    if (c->fin_rcvd_) {
      c->dead_ = true;
    }
  }
}
#endif

void OnConnectReady(Stack* st, Conn* c) {
  int err = 0;
  socklen_t len = sizeof(err);
  if (::getsockopt(c->fd_, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
    SendRst(st, c);
    c->dead_ = true;
    return;
  }
#if defined(PCLI_HAS_PROXY)
  if (c->tls_on_) {
    if (!AttachTls(c)) {
      PCLI_LOG_WARN << "tls setup failed";
      SendRst(st, c);
      c->dead_ = true;
      return;
    }
    c->state_ = kTls;
    DriveTls(st, c);
    return;
  }
#endif
#if defined(PCLI_HAS_WS)
  if (c->ws_on_) {
    c->state_ = kWs;
    DriveWs(st, c);
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_on_) {
    c->state_ = kGun;
    DriveGun(st, c);
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_on_) {
    c->state_ = kXhttp;
    DriveXhttp(st, c);
    return;
  }
#endif
  if (c->reply_need_ > 0) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
    if (!c->pending_.empty()) {
      return;
    }
    c->state_ = kReply;
    return;
  }
  NoteConnected(st, c);
}

void OnSocket(Stack* st, const pollfd& pfd, Conn* c) {
  if (c->fd_ < 0 || c->dead_) {
    return;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2_ != 0) {
    OnHy2(st, c);
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m_ != 0) {
    OnHy2m(st, c);
    return;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0) {
    OnHy2ml(st, c);
    return;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0) {
    OnTcpMesh(st, c);
    return;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic_ != 0) {
    OnTuic(st, c);
    return;
  }
#endif
  if ((pfd.revents & POLLOUT) && c->state_ == kConnecting) {
    OnConnectReady(st, c);
  }
  if (c->dead_ || c->fd_ < 0) {
    return;
  }
#if defined(PCLI_HAS_WS)
  // 必须在 OnConnectReady 之后再判断：否则握手刚 AttachWs 会落到下面的 raw FlushPending。
  if (c->ws_ != 0 || c->state_ == kWs) {
    OnWsSocket(st, pfd, c);
    return;
  }
#endif
#if defined(PCLI_HAS_GUN)
  if (c->gun_ != 0 || c->state_ == kGun) {
    OnGunSocket(st, pfd, c);
    return;
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (c->xhttp_ != 0 || c->state_ == kXhttp) {
    OnXhttpSocket(st, pfd, c);
    return;
  }
#endif
#if defined(PCLI_HAS_ANYTLS)
  if (c->anytls_ != 0 || c->state_ == kAnytls) {
    OnAnytlsSocket(st, pfd, c);
    return;
  }
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
  if (c->tt_ != 0 || c->state_ == kTrust) {
    OnTrustSocket(st, pfd, c);
    return;
  }
#endif
#if defined(PCLI_HAS_PROXY)
  if (c->tls_ != 0) {
    OnTlsSocket(st, pfd, c);
    return;
  }
#endif
  if (c->state_ == kReply) {
    if ((pfd.revents & POLLOUT) && !c->pending_.empty()) {
      FlushPending(c);
      if (c->dead_) {
        SendRst(st, c);
        return;
      }
    }
    if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
      TakeReply(st, c);
    }
    return;
  }
  if ((pfd.revents & POLLOUT) && !c->pending_.empty()) {
    FlushPending(c);
    if (c->dead_) {
      SendRst(st, c);
      return;
    }
  }
  if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) &&
      (c->state_ == kEstablished || c->state_ == kFinSent)) {
    PumpFromServer(st, c);
  }
}

void Reap(Stack* st) {
  const std::int64_t now = NowMs();
  std::vector<Key> drop;
  for (std::map<Key, Conn>::iterator it = st->conns.begin(); it != st->conns.end();
       ++it) {
    Conn& c = it->second;
    if (c.dead_) {
      drop.push_back(it->first);
      continue;
    }
    if (TrackKilled(c.track_)) {
      LogTcp(&c, "api close");
      if (!c.fin_sent_) {
        SendRst(st, &c);
      }
      drop.push_back(it->first);
      continue;
    }
#if defined(PCLI_HAS_VMESS)
    if (c.vmess_ != 0 && !c.vmess_->HeaderDone() && now - c.last_ms_ > 10000) {
      PCLI_LOG_WARN << "vmess reply failed";
      if (!c.fin_sent_) {
        SendRst(st, &c);
      }
      drop.push_back(it->first);
      continue;
    }
#endif
    const bool shaking =
        c.state_ == kConnecting || c.state_ == kSynAck || c.state_ == kTls ||
        c.state_ == kReply || c.state_ == kWs || c.state_ == kGun || c.state_ == kXhttp ||
        c.vless_head_ != 0;
    const std::int64_t limit = shaking ? 10000 : 60000;
    if (now - c.last_ms_ > limit) {
      if (!c.fin_sent_) {
        SendRst(st, &c);
      }
      drop.push_back(it->first);
      continue;
    }
    if (c.sniff_pending_ && now - c.sniff_start_ms_ >= 200) {
      FinishSniff(st, &c, std::string(), net::kSniffNone);
      if (c.dead_) {
        drop.push_back(it->first);
        continue;
      }
    }
    if (c.state_ == kSynAck && now - c.last_tx_ms_ >= 1000) {
      SendSynAck(st, &c);
    }
  }
  for (std::size_t i = 0; i < drop.size(); ++i) {
    std::map<Key, Conn>::iterator it = st->conns.find(drop[i]);
    if (it != st->conns.end()) {
      CloseConn(&it->second);
      st->conns.erase(it);
    }
  }
}

void HandleFrame(Stack* st, unsigned char* buffer, std::size_t n) {
  if (st->wg != 0 && st->wg->Divert(buffer, n)) {
    return;
  }
  if (st->icmp != 0 && st->icmp->OnFrame(st->device, buffer, n)) {
    return;
  }
  if (st->udp != 0 && st->udp->OnFrame(st->device, buffer, n)) {
    return;
  }
  TcpIn in;
  if (!ParseTcp(buffer, n, &in)) {
    return;
  }
  OnClient(st, in);
}

void DrainTun(Stack* st, unsigned char* buffer, std::size_t cap) {
  for (int i = 0; i < 32; ++i) {
    Result<std::size_t> n = st->device->Read(buffer, cap);
    if (!n.Ok() || n.Value() == 0) {
      return;
    }
    HandleFrame(st, buffer, n.Value());
  }
}

void FillPoll(Stack* st, std::vector<pollfd>* pfds, std::vector<Key>* keys) {
  pfds->clear();
  keys->clear();
  pollfd tunp;
  tunp.fd = st->device->NativeFd();
  tunp.events = POLLIN;
  tunp.revents = 0;
  pfds->push_back(tunp);
  for (std::map<Key, Conn>::iterator it = st->conns.begin(); it != st->conns.end();
       ++it) {
    Conn& c = it->second;
    if (c.fd_ < 0) {
      continue;
    }
#if defined(PCLI_HAS_HYSTERIA2)
    if (c.hy2_ != 0) {
      continue;
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    if (c.hy2m_ != 0) {
      continue;
    }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    if (c.hy2ml_ != 0) {
      continue;
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    if (c.tcpmesh_ != 0) {
      continue;
    }
#endif
#if defined(PCLI_HAS_TUIC)
    if (c.tuic_ != 0) {
      continue;
    }
#endif
    pollfd p;
    p.fd = c.fd_;
    short ev = 0;
#if defined(PCLI_HAS_PROXY)
    if (c.tls_ != 0 && c.state_ != kConnecting && c.state_ != kWs && c.state_ != kGun &&
        c.state_ != kXhttp && c.state_ != kAnytls && c.state_ != kTrust
#if defined(PCLI_HAS_WS)
        && (c.ws_ == 0)
#endif
#if defined(PCLI_HAS_GUN)
        && (c.gun_ == 0)
#endif
#if defined(PCLI_HAS_XHTTP)
        && (c.xhttp_ == 0)
#endif
#if defined(PCLI_HAS_ANYTLS)
        && (c.anytls_ == 0)
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
        && (c.tt_ == 0)
#endif
    ) {
      ev = TlsWantWrite(&c) ? POLLOUT : POLLIN;
      if (SpliceTx(&c) && !c.pending_.empty()) {
        ev = static_cast<short>(ev | POLLOUT);  // 直写套接字 EAGAIN 后等可写
      }
    } else
#endif
#if defined(PCLI_HAS_WS)
    if (c.ws_ != 0 || c.state_ == kWs) {
      if (c.ws_ != 0 && c.ws_->WantWrite()) {
        ev = POLLOUT;
      } else {
        ev = static_cast<short>(POLLIN | POLLOUT);
      }
    } else
#endif
#if defined(PCLI_HAS_GUN)
    if (c.gun_ != 0 || c.state_ == kGun) {
      if (c.gun_ != 0 && c.gun_->WantWrite()) {
        ev = POLLOUT;
      } else {
        ev = static_cast<short>(POLLIN | POLLOUT);
      }
    } else
#endif
#if defined(PCLI_HAS_XHTTP)
    if (c.xhttp_ != 0 || c.state_ == kXhttp) {
      ev = POLLIN;  // eventfd 永远可写：握手推进、可读、发送窗口放开都会置位
    } else
#endif
#if defined(PCLI_HAS_ANYTLS)
    if (c.anytls_ != 0 || c.state_ == kAnytls) {
      if (c.anytls_ != 0 && c.anytls_->WantWrite()) {
        ev = POLLOUT;
      } else {
        ev = static_cast<short>(POLLIN | POLLOUT);
      }
    } else
#endif
#if defined(PCLI_HAS_TRUSTTUNNEL)
    if (c.tt_ != 0 || c.state_ == kTrust) {
      if (c.tt_ != 0 && c.tt_->WantWrite()) {
        ev = POLLOUT;
      } else {
        ev = static_cast<short>(POLLIN | POLLOUT);
      }
    } else
#endif
    {
      if (c.state_ == kConnecting || !c.pending_.empty()) {
        ev = static_cast<short>(ev | POLLOUT);
      }
      if (c.state_ == kEstablished || c.state_ == kFinSent || c.state_ == kReply) {
        ev = static_cast<short>(ev | POLLIN);
      }
    }
    p.events = ev;
    p.revents = 0;
    pfds->push_back(p);
    keys->push_back(it->first);
  }
  if (st->udp != 0) {
    st->udp->AppendPoll(pfds);
  }
  if (st->icmp != 0) {
    st->icmp->AppendPoll(pfds);
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (st->wire == 0) {
    st->hy2_pool.AppendPoll(pfds);
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (st->wire == 0) {
    st->hy2m_pool.AppendPoll(pfds);
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (st->wire == 0) {
    st->hy2ml_pool.AppendPoll(pfds);
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (st->wire == 0) {
    st->tcpmesh_pool.AppendPoll(pfds);
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (st->wire == 0) {
    st->tuic_pool.AppendPoll(pfds);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  st->xhttp_pool.AppendPoll(pfds);
#endif
  if (st->wire != 0) {
    pollfd wake;
    wake.fd = st->wire->StackFd();
    wake.events = POLLIN;
    wake.revents = 0;
    pfds->push_back(wake);
  }
  AppendWatch(st->watch, pfds);
}

/// 把已经确认的明文推进上行环。环满时留在 pending_。
void FlushPipePending(Stack* st, Conn* c) {
  if (c == 0 || c->pipe_ == 0 || !c->pipe_->Ready()) {
    return;
  }
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
  const bool lite = UsesLite(*c);
  const std::uint16_t wnd = lite ? LiteWindow(*c) : 0;
#endif
  bool kicked = false;
  while (!c->pending_.empty()) {
    const int n = c->pipe_->PushUp(&c->pending_[0], c->pending_.size());
    if (n <= 0) {
      break;
    }
    c->pending_.erase(c->pending_.begin(),
                      c->pending_.begin() + static_cast<std::size_t>(n));
    c->last_ms_ = NowMs();
    kicked = true;
  }
  if (kicked) {
    c->pipe_->KickOwner();
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
    if (lite && LiteWindow(*c) > wnd) {
      SendAck(st, c);
    }
#endif
  }
  if (c->pending_.empty() && c->local_fin_pending_) {
    c->local_fin_pending_ = false;
    c->pipe_->ShutdownUp();
    if (st->wire != 0) {
      st->wire->KickWire();
    }
    if (c->fin_sent_
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
        && !lite
#endif
    ) {
      c->dead_ = true;
    }
  }
}

/// 线线程有进展时，补 SYN-ACK、交下行，或在对端结束后发 FIN。
void PumpPipe(Stack* st, Conn* c) {
  if (st == 0 || c == 0 || c->pipe_ == 0 || c->dead_) {
    return;
  }
  if (c->pipe_->Dead()) {
    if (!c->fin_sent_) {
      SendRst(st, c);
    }
    c->dead_ = true;
    return;
  }
  if (c->pipe_->Ready() && c->state_ == kConnecting) {
    NoteConnected(st, c);
    LogTcp(c, "wire ok");
    if (c->dead_) {
      return;
    }
  }
  FlushPipePending(st, c);
#if defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
  if (UsesLite(*c) && c->fin_rcvd_ && c->fin_sent_ && c->pipe_->UpFinDone()) {
    c->dead_ = true;
  }
#endif
  if (c->dead_ || c->fin_sent_) {
    return;
  }
  if (c->state_ != kEstablished && c->state_ != kFinSent) {
    return;
  }
  unsigned char buf[kMss];
  bool kicked = false;
  for (int i = 0; i < 8; ++i) {
    const int n = c->pipe_->PullDown(buf, sizeof(buf));
    if (n <= 0) {
      break;
    }
    SendData(st, c, buf, static_cast<std::size_t>(n));
    c->last_ms_ = NowMs();
    kicked = true;
  }
  if (kicked) {
    c->pipe_->KickOwner();
  }
  if (c->pipe_->DownEof() && c->pipe_->DownSize() == 0) {
    SendFin(st, c);
    c->last_ms_ = NowMs();
  }
}

void PumpPipes(Stack* st) {
  if (st == 0) {
    return;
  }
  for (std::map<Key, Conn>::iterator it = st->conns.begin(); it != st->conns.end(); ++it) {
    PumpPipe(st, &it->second);
  }
  if (st->wire != 0) {
    st->wire->ReapDying();
  }
}

void PumpQuic(Stack* st) {
  if (st == 0) {
    return;
  }
  for (std::map<Key, Conn>::iterator it = st->conns.begin(); it != st->conns.end(); ++it) {
    Conn& c = it->second;
    if (c.dead_) {
      continue;
    }
#if defined(PCLI_HAS_HYSTERIA2)
    if (c.hy2_ != 0) {
      OnHy2(st, &c);
      continue;
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    if (c.hy2m_ != 0) {
      OnHy2m(st, &c);
      continue;
    }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    if (c.hy2ml_ != 0) {
      OnHy2ml(st, &c);
      continue;
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    if (c.tcpmesh_ != 0) {
      OnTcpMesh(st, &c);
      continue;
    }
#endif
#if defined(PCLI_HAS_TUIC)
    if (c.tuic_ != 0) {
      OnTuic(st, &c);
      continue;
    }
#endif
  }
}

bool PipeBusy(const Conn* c) {
  if (c == 0 || c->pipe_ == 0 || c->dead_) {
    return false;
  }
  if (c->pipe_->Dead()) {
    return true;
  }
  if (c->pipe_->Ready() &&
      (c->state_ == kConnecting || (!c->pending_.empty() && c->pipe_->UpFree() > 0))) {
    return true;
  }
  if (c->fin_sent_ || (c->state_ != kEstablished && c->state_ != kFinSent)) {
    return false;
  }
  return c->pipe_->DownSize() > 0;
}

bool StackBusy(const Stack* st) {
  if (st == 0) {
    return false;
  }
  for (std::map<Key, Conn>::const_iterator it = st->conns.begin(); it != st->conns.end();
       ++it) {
    if (PipeBusy(&it->second)) {
      return true;
    }
  }
  return false;
}

void DropConns(Stack* st) {
  std::vector<Key> keys;
  for (std::map<Key, Conn>::iterator it = st->conns.begin(); it != st->conns.end(); ++it) {
    keys.push_back(it->first);
  }
  for (std::size_t i = 0; i < keys.size(); ++i) {
    std::map<Key, Conn>::iterator it = st->conns.find(keys[i]);
    if (it == st->conns.end()) {
      continue;
    }
    CloseConn(&it->second);
    st->conns.erase(it);
  }
}

bool KeepQuicConn(const Conn* c) {
  if (c == 0) {
    return false;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  if (c->hy2_ != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (c->hy2m_ != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  if (c->hy2ml_ != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TCPMESH)
  if (c->tcpmesh_ != 0) {
    return true;
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (c->tuic_ != 0) {
    return true;
  }
#endif
  if (c->pipe_ != 0) {
    const std::string& tag = c->pipe_->decision.type;
    if (tag == "hysteria2" || tag == "hysteria2mesh" || tag == "hy2meshlite" ||
        tag == "tcpmesh" || tag == "tuic") {
      return true;
    }
  }
  return false;
}

void RstConns(Stack* st) {
  if (st == 0) {
    return;
  }
  std::vector<Key> keys;
  for (std::map<Key, Conn>::iterator it = st->conns.begin(); it != st->conns.end(); ++it) {
    keys.push_back(it->first);
  }
  for (std::size_t i = 0; i < keys.size(); ++i) {
    std::map<Key, Conn>::iterator it = st->conns.find(keys[i]);
    if (it == st->conns.end() || KeepQuicConn(&it->second)) {
      continue;
    }
    if (!it->second.fin_sent_) {
      SendRst(st, &it->second);
    }
    CloseConn(&it->second);
    st->conns.erase(it);
  }
}

void ResetQuic(Stack* st, std::uint32_t local_be) {
  if (st == 0 || st->wire != 0) {
    return;
  }
  CheckHub::Instance().SetEgress(st->egress);
#if defined(PCLI_HAS_HYSTERIA2)
  st->hy2_pool.SetEgress(st->egress);
  st->hy2_pool.Migrate(local_be);
#else
  (void)local_be;
#endif
#if defined(PCLI_HAS_HY2MESH)
  st->hy2m_pool.SetEgress(st->egress);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  st->hy2ml_pool.RetireAll();
#endif
#if defined(PCLI_HAS_TCPMESH)
  st->tcpmesh_pool.RetireAll();
#endif
#if defined(PCLI_HAS_XHTTP)
  st->xhttp_pool.RetireAll();
#endif
#if defined(PCLI_HAS_TUIC)
  st->tuic_pool.SetEgress(st->egress);
  st->tuic_pool.Migrate(local_be);
#endif
}

void OnWanChange(Stack* st) {
  if (st == 0 || !st->watch.Poll()) {
    return;
  }
  if (st->wire == 0) {
    LogEgressChange(st->watch);
  }
  st->egress = st->watch.Iface();
  RelaxRpFilter(st->egress);
  ResetQuic(st, st->watch.LocalBe());
  if (st->udp != 0) {
    st->udp->SetEgress(st->egress);
    st->udp->DropAll();
  }
  if (st->icmp != 0) {
    st->icmp->SetEgress(st->egress);
    st->icmp->DropAll();
  }
  RstConns(st);
  if (st->mixed != 0) {
    st->mixed->DropNonQuic();
    st->mixed->SetEgress(st->egress);
  }
  if (st->wg != 0) {
    st->wg->SetEgress(st->egress);
  }
}

/// 缺省不启动。workers>=2 时把代理出站放到 workers-1 个线线程。
bool AttachWire(Wire* wire, Stack* st, UdpDirect* udp) {
  if (wire == 0 || st == 0 || st->route == 0 || st->route->Workers() < 2) {
    return true;
  }
  WireOpt opt;
  opt.rules = st->route;
  opt.device = st->device;
  opt.egress = st->egress;
  opt.max_udp = st->route->MaxUdp();
  const int idle = st->route->UdpTimeoutSec() * 1000;
  opt.idle_ms = idle > 0 ? idle : 15000;
  opt.lanes = st->route->Workers() - 1;
  if (!wire->Start(opt)) {
    PCLI_LOG_ERROR << "wire thread failed";
    return false;
  }
  st->wire = wire;
  if (udp != 0) {
    udp->SetWire(wire);
  }
  return true;
}

void ServeSockets(Stack* st, const std::vector<pollfd>& pfds,
                  const std::vector<Key>& keys) {
  for (std::size_t i = 0; i < keys.size(); ++i) {
    std::map<Key, Conn>::iterator it = st->conns.find(keys[i]);
    if (it == st->conns.end()) {
      continue;
    }
    OnSocket(st, pfds[i + 1], &it->second);
  }
}

}  // namespace

int RunTcpDirect(tun::Device* device, const std::string& config_path) {
  if (device == 0 || !device->IsOpen()) {
    return 1;
  }
  SetNonBlock(device->NativeFd());
  route::Table table;
  route::Table* rules = 0;
  if (!config_path.empty()) {
    if (!table.LoadFile(config_path) || !table.PrepareChains()) {
      return 1;
    }
    rules = &table;
  }
  V6EdgeGuard v6_edge(device, rules);
  // st 里的 hy2/tuic Pool 要比 udp 晚析构：udp 的隧道持有池内会话的 Link。
  Stack st;
  std::uint32_t cfg_epoch = 0;
#if defined(PCLI_HAS_XHTTP)
  XhttpPool::SetCurrent(&st.xhttp_pool);
#endif
  UdpDirect udp;
  IcmpDirect icmp;
  st.device = device;
  st.udp = &udp;
  st.icmp = &icmp;
  st.wire = 0;
  st.mixed = 0;
  st.wg = 0;
  st.route = rules;
  st.max_conn = rules != 0 ? rules->MaxConn() : 512;
  st.egress = FindEgress(device->Name());
  st.watch.Open(device->Name());
  RelaxRpFilter(st.egress);
  udp.SetEgress(st.egress);
  udp.SetRoute(rules);
  udp.SetMaxFlows(rules != 0 ? rules->MaxUdp() : 512);
  if (rules != 0) {
    udp.SetIdleMs(rules->UdpTimeoutSec() * 1000);
  }
#if defined(PCLI_HAS_HYSTERIA2)
  udp.SetHy2Pool(&st.hy2_pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
  udp.SetHy2mPool(&st.hy2m_pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  udp.SetHy2mlPool(&st.hy2ml_pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
  udp.SetTcpMeshPool(&st.tcpmesh_pool);
#endif
#if defined(PCLI_HAS_TUIC)
  udp.SetTuicPool(&st.tuic_pool);
#endif
  icmp.SetEgress(st.egress);
  icmp.SetRoute(rules);
  icmp.SetMaxEcho(rules != 0 ? rules->MaxUdp() : 512);
  WgHub wg;
  {
    WgHubOpt wo;
    wo.device = device;
    wo.egress = st.egress;
    if (!wg.Open(rules, wo)) {
      PCLI_LOG_ERROR << "wireguard open failed";
      return 1;
    }
    st.wg = wg.Active() ? &wg : 0;
  }
  if (rules != 0) {
    StartUrltestProbes(rules);
  }
  DnsInbound dns_in;
  dns_in.SetMaxPending(rules != 0 ? rules->MaxUdp() : 512);
  if (rules != 0) {
    if (!dns_in.Open(*rules)) {
      return 1;
    }
  }
  DnsInbound::SetCurrent(&dns_in);
  std::cout.setf(std::ios::unitbuf);
  PCLI_LOG_INFO << "tcp-direct on " << device->Name() << " egress="
                << (st.egress.empty() ? std::string("(none)") : st.egress)
                << " udp=on icmp=on max_conn=" << st.max_conn
                << " max_udp=" << (rules != 0 ? rules->MaxUdp() : 512);
  if (st.egress.empty()) {
    PCLI_LOG_ERROR << "no egress iface; host route via tun will blackhole";
  }
  Wire split;
  if (!AttachWire(&split, &st, &udp)) {
    return 1;
  }
  if (st.wire != 0) {
    dns_in.SetWire(st.wire);
  }
  DebugHub& dbg = DebugHub::Instance();
  dbg.SetStackMeta("mini_userspace", rules != 0 ? rules->Workers() : 1);
  if (rules != 0 && !rules->DebugListen().empty()) {
    if (!dbg.Start(rules->DebugListen())) {
      return 1;
    }
  }
  CheckHub& chk = CheckHub::Instance();
  if (rules != 0) {
    if (!chk.Start(rules)) {
      return 1;
    }
  }
  if (st.wire == 0) {
    chk.SetEgress(st.egress);
#if defined(PCLI_HAS_HYSTERIA2)
    chk.SetHy2Pool(&st.hy2_pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
    chk.SetHy2mPool(&st.hy2m_pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    chk.SetHy2mlPool(&st.hy2ml_pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
    chk.SetTcpMeshPool(&st.tcpmesh_pool);
#endif
#if defined(PCLI_HAS_TUIC)
    chk.SetTuicPool(&st.tuic_pool);
#endif
  }
  // workers=2 时 mixed 入站跑在线线程（Wire 自己开），栈线程不开。
  MixedInbound mixed;
  if (st.wire == 0) {
    if (!mixed.Open(rules)) {
      return 1;
    }
    mixed.SetEgress(st.egress);
#if defined(PCLI_HAS_HYSTERIA2)
    mixed.SetHy2Pool(&st.hy2_pool);
#endif
#if defined(PCLI_HAS_HY2MESH)
    mixed.SetHy2mPool(&st.hy2m_pool);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    mixed.SetHy2mlPool(&st.hy2ml_pool);
#endif
#if defined(PCLI_HAS_TCPMESH)
    mixed.SetTcpMeshPool(&st.tcpmesh_pool);
#endif
#if defined(PCLI_HAS_TUIC)
    mixed.SetTuicPool(&st.tuic_pool);
#endif
    st.mixed = &mixed;
  }
  ApiHub& api = ApiHub::Instance();
  {
    ApiStackInfo info;
    info.stack = "mini_userspace";
    info.tun = device->Name();
    info.workers = rules != 0 ? rules->Workers() : 1;
    info.mixed_port = rules != 0 ? rules->MixedListenPort() : 0;
    info.mixed_host = rules != 0 ? rules->MixedListenHost() : std::string();
    info.dns = &dns_in;
    api.Start(rules, info);
  }
  std::uint64_t hy2_wait0_hits = 0;
  unsigned char buffer[2048];
  std::vector<pollfd> pfds;
  std::vector<Key> keys;
  pfds.reserve(64);
  keys.reserve(64);
  while (true) {
    FillPoll(&st, &pfds, &keys);
    dns_in.FillPoll(&pfds);
    dbg.FillPoll(&pfds);
    chk.FillPoll(&pfds);
    mixed.FillPoll(&pfds);
    wg.FillPoll(&pfds);
    api.FillPoll(&pfds);
    int wait_ms = wg.WaitMs();
    const int mixed_wait = mixed.WaitMs();
    if (mixed_wait >= 0 && (wait_ms < 0 || mixed_wait < wait_ms)) {
      wait_ms = mixed_wait;
    }
    api.ClampWait(&wait_ms);
    {
      const int dw = dns_in.WaitMs();
      if (dw >= 0 && (wait_ms < 0 || dw < wait_ms)) {
        wait_ms = dw;
      }
    }
    const std::int64_t now_ms = NowMs();
    for (std::map<Key, Conn>::iterator it = st.conns.begin(); it != st.conns.end(); ++it) {
      Conn& c = it->second;
      if (c.sniff_pending_) {
        const std::int64_t left = 200 - (now_ms - c.sniff_start_ms_);
        const int sniff_ms = left <= 0 ? 0 : static_cast<int>(left);
        if (sniff_ms < wait_ms) {
          wait_ms = sniff_ms;
        }
      }
      if (c.dns_job_ > 0 && (wait_ms < 0 || wait_ms > 5)) {
        wait_ms = 5;  // 等真实 A：短睡，不空转
      }
#if defined(PCLI_HAS_HYSTERIA2)
      if (c.hy2_ != 0) {
        const int w = c.hy2_->WaitMs();
        if (w >= 0 && w < wait_ms) {
          wait_ms = w;
        }
      }
#endif
#if defined(PCLI_HAS_HY2MESH)
      // hy2m 所有连接共享池，统一在下方 st.hy2m_pool.WaitMs() 计算，避免 O(N^2) 重复扫描。
#endif
#if defined(PCLI_HAS_TUIC)
      if (c.tuic_ != 0) {
        const int w = c.tuic_->WaitMs();
        if (w >= 0 && w < wait_ms) {
          wait_ms = w;
        }
      }
#endif
    }
#if defined(PCLI_HAS_HYSTERIA2)
    if (st.udp != 0) {
      const int w = st.udp->Hy2WaitMs();
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_TUIC)
    if (st.udp != 0) {
      const int w = st.udp->TuicWaitMs();
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_HYSTERIA2)
    {
      const int w = st.hy2_pool.WaitMs();
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    {
      const int w = st.hy2m_pool.WaitMs();
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    {
      const int w = st.hy2ml_pool.NextWaitMs();
      if (w >= 0 && (wait_ms < 0 || w < wait_ms)) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    {
      const int w = st.tcpmesh_pool.NextWaitMs();
      if (w >= 0 && (wait_ms < 0 || w < wait_ms)) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_TUIC)
    {
      const int w = st.tuic_pool.WaitMs();
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
#if defined(PCLI_HAS_XHTTP)
    {
      const int w = st.xhttp_pool.WaitMs();
      if (w >= 0 && w < wait_ms) {
        wait_ms = w;
      }
    }
#endif
    const char* wait_src = "netstack";
    int hy_w = -1;
    int ww = -1;
    if (st.wire != 0) {
      st.wire->FillWaitBreak(&hy_w, &ww);
      if (StackBusy(&st) || st.wire->TakeStackKick()) {
        wait_ms = 0;
        wait_src = "kick";
      } else if (wait_ms > 0) {
        st.wire->Arm();
        if (st.wire->ConsumeWake()) {
          st.wire->Disarm();
          wait_ms = 0;
          wait_src = "kick";
        }
      }
    }
#if defined(PCLI_HAS_HYSTERIA2)
    else {
      hy_w = st.hy2_pool.WaitMs();
      if (hy_w >= 0 && wait_ms == hy_w) {
        wait_src = "hy2";
      }
    }
#endif
    dbg.NoteWaitBreak(-1, hy_w, ww, wait_ms, wait_src);
    const int pr = ::poll(&pfds[0], static_cast<nfds_t>(pfds.size()), wait_ms);
    // 先存 errno：后面的 rule_set 重载会做文件 I/O、写日志，把 EINTR 冲掉，
    // 收到 SIGHUP 就被当成 poll 失败退出（面板「更新 GEO」/ update_resources.sh 会触发）。
    const int poll_errno = pr < 0 ? errno : 0;
    dbg.NotePoll(wait_ms, static_cast<int>(pfds.size()), pr);
    if (st.wire != 0) {
      st.wire->Disarm();
      if (pr > 0) {
        st.wire->DrainStack();
      }
    }
    if (StopRequested()) {
      DropConns(&st);
      dbg.Stop();
      return 0;
    }
    if (ConsumeReload()) {
      if (st.route != 0) {
        st.route->StartHotReload(true);  // SIGHUP（LuCI）：配置为准
      }
    }
    if (ConvergeConfig(st.route, &cfg_epoch,
#if defined(PCLI_HAS_HYSTERIA2)
                       st.wire == 0 ? &st.hy2_pool : 0,
#else
                       0,
#endif
#if defined(PCLI_HAS_TUIC)
                       st.wire == 0 ? &st.tuic_pool : 0,
#else
                       0,
#endif
#if defined(PCLI_HAS_XHTTP)
                       &st.xhttp_pool)) {
#else
                       0)) {
#endif
      StartUrltestProbes(st.route);
    }
    if (pr < 0) {
      if (poll_errno == EINTR) {
        continue;
      }
      DropConns(&st);
      dbg.Stop();
      return 1;
    }
    dbg.Drive(pfds);
    api.Drive(pfds);
    MemTrimTick();
    chk.Drive(pfds);
    if (st.wire != 0 && st.wire->Running() && chk.WantsTick()) {
      st.wire->KickWire();
    }
    {
      int est = 0;
      int dialing = 0;
      for (std::map<Key, Conn>::const_iterator it = st.conns.begin();
           it != st.conns.end(); ++it) {
        const ConnState s = it->second.state_;
        if (s == kEstablished || s == kFinSent) {
          ++est;
        } else {
          ++dialing;
        }
      }
      dbg.SetTcp(static_cast<int>(st.conns.size()), est, dialing, 0, 0);
      {
        std::uint64_t udp_up = 0;
        std::uint64_t udp_down = 0;
        udp.FillBytes(&udp_up, &udp_down);
        dbg.SetUdp(udp.FlowCount(), udp_up, udp_down);
        dbg.SetWg(wg.StatsJson());
      }
      if (st.wire != 0 && st.wire->Running()) {
        dbg.SetUdpExtra(st.wire->TunnelSessions(), st.wire->TunnelIdleMs(),
                        st.wire->TunnelLastReapAgeMs());
        dbg.SetWire(true, st.wire->QueueDepth(), st.wire->DriveCount());
        dbg.SetWireExtra(st.wire->SlotCount(), st.wire->KickStackCount());
#if defined(PCLI_HAS_HYSTERIA2)
        hy2::StreamStats hs;
        st.wire->FillHy2Stats(&hs);
        dbg.SetHy2(st.wire->Hy2Sessions(), hs.live, st.wire->Hy2RxPending(),
                   st.wire->Hy2DriveCount(), hy2_wait0_hits);
        dbg.SetHy2Stats(hs.live, hs.orphan, hs.failed, hs.held, hs.fin_local,
                        hs.fin_peer, hs.open, hs.udp, hs.app_unsent);
        dbg.SetHy2Buf(hs.rx_live, hs.rx_cap, hs.tx_live);
        {
          hy2::ConnSnap cs;
          st.wire->FillHy2ConnSnap(&cs);
          DebugHub::Hy2ConnView hv;
          hv.bytes_up = cs.bytes_up;
          hv.bytes_down = cs.bytes_down;
          hv.rtt_us = cs.rtt_us;
          hv.rttvar_us = cs.rttvar_us;
          hv.min_rtt_us = cs.min_rtt_us;
          hv.cwnd = cs.cwnd;
          hv.bytes_in_flight = cs.bytes_in_flight;
          hv.loss_pkts = cs.loss_pkts;
          hv.max_data_left = cs.max_data_left;
          hv.stream_credit_min = cs.stream_credit_min;
          hv.credit_min_stream.id = cs.credit_min_stream.id;
          hv.credit_min_stream.credit = cs.credit_min_stream.credit;
          hv.credit_min_stream.bytes_up = cs.credit_min_stream.bytes_up;
          hv.credit_min_stream.bytes_down = cs.credit_min_stream.bytes_down;
          hv.credit_min_stream.blocked = cs.credit_min_stream.blocked;
          hv.credit_min_stream.fin_local = cs.credit_min_stream.fin_local;
          hv.credit_min_stream.fin_peer = cs.credit_min_stream.fin_peer;
          hv.busy_down_stream.id = cs.busy_down_stream.id;
          hv.busy_down_stream.credit = cs.busy_down_stream.credit;
          hv.busy_down_stream.bytes_up = cs.busy_down_stream.bytes_up;
          hv.busy_down_stream.bytes_down = cs.busy_down_stream.bytes_down;
          hv.busy_down_stream.blocked = cs.busy_down_stream.blocked;
          hv.busy_down_stream.fin_local = cs.busy_down_stream.fin_local;
          hv.busy_down_stream.fin_peer = cs.busy_down_stream.fin_peer;
          hv.credit_zero = cs.credit_zero;
          hv.max_stream_data_n = cs.max_stream_data_n;
          hv.max_stream_data_age_ms = cs.max_stream_data_age_ms;
          hv.tx_blocked = cs.tx_blocked;
          hv.pace_wait = cs.pace_wait;
          hv.crypto_wait = cs.crypto_wait;
          hv.dg_tx = cs.dg_tx;
          hv.dg_drop = cs.dg_drop;
          hv.dg_lost = cs.dg_lost;
          hv.dg_rx = cs.dg_rx;
          hv.dg_rx_drop = cs.dg_rx_drop;
          hv.dg_tx_frag = cs.dg_tx_frag;
          hv.dg_rx_frag = cs.dg_rx_frag;
          dbg.SetHy2Conn(hv);
          dbg.SetHy2ConnsJson(st.wire->Hy2ConnsJson());
#if defined(PCLI_HAS_TUIC)
          dbg.SetTuicConnsJson(st.wire->TuicConnsJson());
#endif
        }
#endif
#if defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
        if (dbg.Hy2mSnapshotDue()) {
#if defined(PCLI_HAS_HY2MESH)
          dbg.SetHy2mJson(st.wire->Hy2mSessionsJson());
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
          dbg.SetHy2mlJson(st.wire->Hy2mlSessionsJson());
#endif
#if defined(PCLI_HAS_TCPMESH)
          dbg.SetTcpMeshJson(st.wire->TcpMeshSessionsJson());
#endif
        }
#endif
      } else {
        dbg.SetUdpExtra(0, 0, -1);
        dbg.SetWire(false, 0, 0);
        dbg.SetWireExtra(0, 0);
#if defined(PCLI_HAS_HYSTERIA2)
        const int hw = st.hy2_pool.WaitMs();
        if (hw == 0) {
          ++hy2_wait0_hits;
        }
        hy2::StreamStats hs;
        st.hy2_pool.FillStreamStats(&hs);
        dbg.SetHy2(st.hy2_pool.SessionCount(), hs.live,
                   st.hy2_pool.RxPendingCount(), st.hy2_pool.DriveCount(),
                   hy2_wait0_hits);
        dbg.SetHy2Stats(hs.live, hs.orphan, hs.failed, hs.held, hs.fin_local,
                        hs.fin_peer, hs.open, hs.udp, hs.app_unsent);
        dbg.SetHy2Buf(hs.rx_live, hs.rx_cap, hs.tx_live);
        {
          hy2::ConnSnap cs;
          st.hy2_pool.FillConnSnap(&cs);
          DebugHub::Hy2ConnView hv;
          hv.bytes_up = cs.bytes_up;
          hv.bytes_down = cs.bytes_down;
          hv.rtt_us = cs.rtt_us;
          hv.rttvar_us = cs.rttvar_us;
          hv.min_rtt_us = cs.min_rtt_us;
          hv.cwnd = cs.cwnd;
          hv.bytes_in_flight = cs.bytes_in_flight;
          hv.loss_pkts = cs.loss_pkts;
          hv.max_data_left = cs.max_data_left;
          hv.stream_credit_min = cs.stream_credit_min;
          hv.credit_min_stream.id = cs.credit_min_stream.id;
          hv.credit_min_stream.credit = cs.credit_min_stream.credit;
          hv.credit_min_stream.bytes_up = cs.credit_min_stream.bytes_up;
          hv.credit_min_stream.bytes_down = cs.credit_min_stream.bytes_down;
          hv.credit_min_stream.blocked = cs.credit_min_stream.blocked;
          hv.credit_min_stream.fin_local = cs.credit_min_stream.fin_local;
          hv.credit_min_stream.fin_peer = cs.credit_min_stream.fin_peer;
          hv.busy_down_stream.id = cs.busy_down_stream.id;
          hv.busy_down_stream.credit = cs.busy_down_stream.credit;
          hv.busy_down_stream.bytes_up = cs.busy_down_stream.bytes_up;
          hv.busy_down_stream.bytes_down = cs.busy_down_stream.bytes_down;
          hv.busy_down_stream.blocked = cs.busy_down_stream.blocked;
          hv.busy_down_stream.fin_local = cs.busy_down_stream.fin_local;
          hv.busy_down_stream.fin_peer = cs.busy_down_stream.fin_peer;
          hv.credit_zero = cs.credit_zero;
          hv.max_stream_data_n = cs.max_stream_data_n;
          hv.max_stream_data_age_ms = cs.max_stream_data_age_ms;
          hv.tx_blocked = cs.tx_blocked;
          hv.pace_wait = cs.pace_wait;
          hv.crypto_wait = cs.crypto_wait;
          hv.dg_tx = cs.dg_tx;
          hv.dg_drop = cs.dg_drop;
          hv.dg_lost = cs.dg_lost;
          hv.dg_rx = cs.dg_rx;
          hv.dg_rx_drop = cs.dg_rx_drop;
          hv.dg_tx_frag = cs.dg_tx_frag;
          hv.dg_rx_frag = cs.dg_rx_frag;
          dbg.SetHy2Conn(hv);
          dbg.SetHy2ConnsJson(st.hy2_pool.ConnsJson());
#if defined(PCLI_HAS_TUIC)
          dbg.SetTuicConnsJson(st.tuic_pool.ConnsJson());
#endif
        }
#endif
#if defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
        if (dbg.Hy2mSnapshotDue()) {
#if defined(PCLI_HAS_HY2MESH)
          dbg.SetHy2mJson(st.hy2m_pool.SessionsJson());
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
          dbg.SetHy2mlJson(st.hy2ml_pool.SessionsJson());
#endif
#if defined(PCLI_HAS_TCPMESH)
          dbg.SetTcpMeshJson(st.tcpmesh_pool.SessionsJson());
#endif
        }
#endif
      }
    }
    OnWanChange(&st);
    if (pfds[0].revents & POLLIN) {
      DrainTun(&st, buffer, sizeof(buffer));
    }
#if defined(PCLI_HAS_HYSTERIA2)
    if (st.wire == 0) {
      st.hy2_pool.DriveAll(&pfds);
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    if (st.wire == 0) {
      st.hy2m_pool.DriveAll(&pfds);
    }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    if (st.wire == 0) {
      st.hy2ml_pool.Poll(pfds);
      st.hy2ml_pool.Tick();
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    if (st.wire == 0) {
      st.tcpmesh_pool.Poll(pfds);
      st.tcpmesh_pool.Tick();
    }
#endif
#if defined(PCLI_HAS_TUIC)
    if (st.wire == 0) {
      st.tuic_pool.DriveAll(&pfds);
    }
#endif
#if defined(PCLI_HAS_XHTTP)
    st.xhttp_pool.DriveAll();
#endif
    if (st.wire == 0) {
      chk.Tick();
    }
    PumpPipes(&st);
    PumpQuic(&st);
    mixed.Dispatch(pfds);
    ServeSockets(&st, pfds, keys);
    udp.Dispatch(st.device, pfds);
    udp.Reap();
    icmp.Dispatch(st.device, pfds);
    icmp.Reap();
    wg.Dispatch(pfds);
    dns_in.Dispatch(rules, pfds);
    for (std::map<Key, Conn>::iterator it = st.conns.begin(); it != st.conns.end(); ++it) {
      Conn& c = it->second;
      if (c.dead_ || c.dns_job_ <= 0) {
        continue;
      }
      std::uint32_t be = 0;
      const int got = dns_in.TakeReal(c.dns_job_, &be);
      if (got == 0) {
        continue;
      }
      c.dns_job_ = 0;
      if (got < 0 || be == 0 || (!DirectV6Slot(be) && DirectMustNotDial(rules, be))) {
        FailDial(&st, &c, "direct resolve");
        c.dead_ = true;
        continue;
      }
      c.via_be_ = be;
      LogTcp(&c, std::string("via direct dest=") + net::Dotted4(be));
      if (!DialOutbound(&st, &c)) {
        c.dead_ = true;
      }
    }
    Reap(&st);
  }
}

}  // namespace stack
}  // namespace pcli
