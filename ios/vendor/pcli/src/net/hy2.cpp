#include "pcli/net/hy2.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/log.hpp"

#include "pcli/net/h3.hpp"
#include "pcli/net/quic_conn.hpp"
#include "pcli/net/quic_pool.hpp"
#include "pcli/protocol/hysteria2.hpp"

#include "pcli/net/socket.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <new>
#include <sstream>
#include <utility>
#include <vector>

namespace pcli {
namespace hy2 {

/// 下行数据报每轮暂存上限（条）：一轮最多 64 个包，每包可带多个 DATAGRAM。
const std::size_t kRawDgMax = 512;
const ngtcp2_tstamp kTcpHsNs = 10 * NGTCP2_SECONDS;

/// UDP 入队时携带地址：上行为目的，下行为真实来源。
struct Datagram {
  std::string addr;
  std::vector<std::uint8_t> data;
};

struct Flow {
  quic::Pipe tcp;
  std::string target;
  bool udp_mode;
  bool tcp_req_sent;
  bool ready;
  bool failed;
  bool orphan;
  std::uint32_t sid;
  std::size_t in_at;
  std::vector<Datagram> in_dg;
  std::vector<Datagram> early_dg;
  std::vector<std::vector<std::uint8_t> > parts;
  std::string asm_addr;
  std::uint16_t asm_pid;
  std::uint8_t asm_count;
  std::uint8_t asm_got;
  ngtcp2_tstamp born;
  std::uint64_t bytes_up;
  std::uint64_t bytes_down;
  Flow();
};

Flow::Flow()
    : udp_mode(false),
      tcp_req_sent(false),
      ready(false),
      failed(false),
      orphan(false),
      sid(0),
      in_at(0),
      asm_pid(0),
      asm_count(0),
      asm_got(0),
      born(0),
      bytes_up(0),
      bytes_down(0) {}

/// Salamander：包前 8 字节盐 + XOR 载荷。
class Salamander : public quic::PacketFilter {
 public:
  std::string psk;
  std::size_t Overhead() const { return 8; }
  bool Wrap(const std::uint8_t* in, std::size_t n, std::uint8_t* out, std::size_t cap,
            std::size_t* out_n) {
    return protocol::Hy2SalamanderWrap(psk, in, n, out, cap, out_n);
  }
  bool Unwrap(const std::uint8_t* in, std::size_t n, std::uint8_t* out, std::size_t cap,
              std::size_t* out_n) {
    return n > 8 && protocol::Hy2SalamanderUnwrap(psk, in, n, out, cap, out_n);
  }
};

struct Session;

bool Progress(Session* s);
void FailFlowWhy(Session* s, Flow* flow, const char* why);
void NoteTcpClosed(Session* s, Flow* flow);
Flow* FlowOfPipe(Session* s, const quic::Pipe* pipe);
int DriveSession(Session* s);
bool SessionUsable(const Session* s);
int LiveOn(const Session* s);
void FreeFlows(Session* s);

/// 一条 Hysteria2 QUIC：核心连接 + HTTP/3 认证 + 代理流。
struct Session : public quic::PoolSess {
  Salamander salamander;
  h3::Session h3;
  /// 认证请求的流 id，没发为 -1。
  std::int64_t auth_id;
  std::string auth;
  std::string cc_rx;
  Cfg key;
  bool udp_ok;
  int auth_status;
  std::vector<std::vector<std::uint8_t> > raw_dg;
  std::vector<Flow*> flows;
  std::uint32_t next_sid;
  std::uint16_t pkt_id;
  /// 多连接时 "conn[i] up" 已经打过。
  bool up_logged;
  Session()
      : auth_id(-1),
        udp_ok(false),
        auth_status(-1),
        next_sid(1),
        pkt_id(0),
        up_logged(false) {}
  ~Session() { hy2::FreeFlows(this); }

  const quic::PeerCfg& Key() const { return key; }
  quic::PeerCfg& Key() { return key; }
  int DriveSess() { return DriveSession(this); }
  bool Usable() const { return SessionUsable(this); }
  int LiveFlows() const { return LiveOn(this); }
  void FreeFlows() { hy2::FreeFlows(this); }

  bool Progress(quic::Conn*) { return hy2::Progress(this); }
  int OnStreamData(quic::Conn* c, const quic::StreamData& in, std::size_t* used) {
    return h3.OnStreamData(c, in, used);
  }
  int OnAcked(quic::Conn* c, std::int64_t id, std::uint64_t n) { return h3.OnAcked(c, id, n); }
  void OnStreamClose(quic::Conn* c, std::int64_t id, quic::Pipe* pipe, std::uint64_t err) {
    if (pipe != 0) {
      NoteTcpClosed(this, FlowOfPipe(this, pipe));
    } else {
      h3.OnStreamClose(c, id, err);
    }
  }
  void OnStreamReset(quic::Conn* c, std::int64_t id) { h3.OnStreamReset(c, id); }
  void OnExtendStream(quic::Conn* c, std::int64_t id) { h3.OnExtendStream(c, id); }
  bool OnDatagram(quic::Conn*, const std::uint8_t* data, std::size_t n) {
    if (raw_dg.size() >= kRawDgMax) {
      return false;
    }
    raw_dg.push_back(std::vector<std::uint8_t>(data, data + n));
    return true;
  }
  void OnPipeFail(quic::Conn*, quic::Pipe* pipe, const char* why) {
    FailFlowWhy(this, FlowOfPipe(this, pipe), why);
  }
  int WriteOwned(quic::Conn* c, std::uint8_t* buf, std::size_t cap) {
    return h3.WriteOwned(c, buf, cap);
  }
  bool OwnedPending() const { return h3.Pending(); }

 private:
  Session(const Session&);
  Session& operator=(const Session&);
};

Flow* FindUdp(Session* s, std::uint32_t sid) {
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    Flow* f = s->flows[i];
    if (f != 0 && f->udp_mode && f->sid == sid) {
      return f;
    }
  }
  return 0;
}

void DropFlow(Session* s, Flow* flow) {
  if (s == 0 || flow == 0) {
    return;
  }
  if (!flow->udp_mode) {
    // 背压后没读的 rx 在 Detach 里还掉，否则连接窗口一直关着（忙轮询）。
    quic::Detach(&s->q, &flow->tcp);
  } else {
    flow->in_dg.clear();
    flow->in_at = 0;
  }
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    if (s->flows[i] == flow) {
      s->flows.erase(s->flows.begin() + static_cast<std::ptrdiff_t>(i));
      break;
    }
  }
  delete flow;
}

Flow* FlowOfPipe(Session* s, const quic::Pipe* pipe) {
  if (s == 0 || pipe == 0) {
    return 0;
  }
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    Flow* f = s->flows[i];
    if (f != 0 && &f->tcp == pipe) {
      return f;
    }
  }
  return 0;
}

void FailFlow(Session* s, Flow* flow) {
  if (flow == 0 || flow->failed) {
    return;
  }
  flow->failed = true;
  flow->ready = false;
  quic::FailPipe(&s->q, &flow->tcp);
}

void FailFlowWhy(Session* s, Flow* flow, const char* why) {
  if (flow == 0 || flow->failed) {
    return;
  }
  if (why != 0 && why[0] != '\0' && !flow->udp_mode) {
    if (flow->target.empty()) {
      PCLI_LOG_WARN << "hy2 tcp fail reason=" << why;
    } else {
      PCLI_LOG_WARN << "hy2 tcp fail reason=" << why << " host=" << flow->target;
    }
  }
  FailFlow(s, flow);
}

/// 对端关了还没拿到应答的 TCP 流：算失败，不再 RESET（流已经关了）。
void NoteTcpClosed(Session* s, Flow* f) {
  (void)s;
  if (f == 0 || f->udp_mode) {
    return;
  }
  f->tcp.fin_peer = true;
  if (f->ready || f->failed) {
    return;
  }
  if (f->target.empty()) {
    PCLI_LOG_WARN << "hy2 tcp fail reason=close";
  } else {
    PCLI_LOG_WARN << "hy2 tcp fail reason=close host=" << f->target;
  }
  f->failed = true;
  f->ready = false;
  f->tcp.failed = true;
  f->tcp.fin_local = true;
  f->tcp.fin_done = true;
}

bool SessionUsable(const Session* s) {
  if (s == 0 || !quic::Usable(&s->q)) {
    return false;
  }
  return !(s->q.hs_done && s->auth_status >= 0 && s->auth_status != 233);
}

void FreeFlows(Session* s) {
  if (s == 0) {
    return;
  }
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    delete s->flows[i];
  }
  s->flows.clear();
  s->q.pipes.clear();
}

/// 发认证请求（HTTP/3 POST /auth）。-1 失败，0 流号暂时用完，1 已发。
int SendAuth(Session* s) {
  std::vector<protocol::Hy2Hdr> hdrs;
  if (!protocol::Hy2AuthHeaders(s->auth, s->cc_rx, &hdrs)) {
    return -1;
  }
  std::vector<h3::Header> req;
  req.reserve(hdrs.size());
  for (std::size_t i = 0; i < hdrs.size(); ++i) {
    req.push_back(h3::Header(hdrs[i].name, hdrs[i].value));
  }
  const std::int64_t id = s->h3.Request(req, false);
  if (id == -2) {
    return 0;
  }
  if (id < 0) {
    return -1;
  }
  s->auth_id = id;
  return 1;
}

/// 认证进度。-1 失败，0 还在等，1 通过（233）。
int Authenticate(Session* s) {
  if (s->h3.Failed()) {
    return -1;
  }
  // 开流失败（对端单向流额度还没到）下一轮再试，认证超时由看门狗兜底。
  if (!s->h3.Started() && !s->h3.Start(&s->q)) {
    return 0;
  }
  if (s->auth_id < 0) {
    const int sent = SendAuth(s);
    if (sent <= 0) {
      return sent;
    }
  }
  const int status = s->h3.Status(s->auth_id);
  if (status == 0) {
    if (s->h3.Reset(s->auth_id)) {
      PCLI_LOG_WARN << "hy2 auth failed reason=reset";
      return -1;
    }
    return 0;
  }
  if (status < 0) {
    return -1;
  }
  s->auth_status = status;
  std::string udp;
  s->udp_ok = s->h3.FindHeader(s->auth_id, "hysteria-udp", &udp) && udp == "true";
  if (status != 233) {
    PCLI_LOG_WARN << "hy2 auth failed status=" << status;
    return -1;
  }
  return 1;
}

bool OpenProxy(Session* s, Flow* flow) {
  if (flow == 0 || flow->udp_mode) {
    return false;
  }
  if (flow->tcp.id >= 0 || flow->target.empty()) {
    return flow->tcp.id >= 0;
  }
  std::vector<std::uint8_t> req;
  if (!protocol::Hy2EncodeTcpRequest(flow->target, &req)) {
    return false;
  }
  std::int64_t id = -1;
  const int rv = ngtcp2_conn_open_bidi_stream(s->q.conn, &id, 0);
  // 对端 MAX_STREAMS 用尽时等流号回来，不要立刻失败。其它错误才算开流失败。
  if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
    return true;
  }
  if (rv != 0) {
    return false;
  }
  flow->tcp.id = id;
  flow->tcp.tx.Assign(&req[0], req.size());
  flow->tcp_req_sent = true;
  quic::Attach(&s->q, &flow->tcp);
  ngtcp2_conn_extend_max_stream_offset(s->q.conn, id, quic::kRxStreamWin);
  quic::NoteAppTx(&s->q);
  return true;
}

bool ParseTcpResp(Session* s, Flow* flow) {
  if (flow == 0 || flow->ready || flow->failed || flow->tcp.id < 0 || !flow->tcp_req_sent) {
    return true;
  }
  protocol::Hy2TcpResp resp;
  const std::size_t live = quic::Live(flow->tcp.rx, flow->tcp.rx_off);
  const int rc = live == 0 ? 0
                           : protocol::Hy2DecodeTcpResponse(&flow->tcp.rx[flow->tcp.rx_off], live,
                                                            &resp);
  if (rc == 0) {
    if (live > 65536) {
      if (flow->target.empty()) {
        PCLI_LOG_WARN << "hy2 tcp rejected reason=rx_overflow live=" << live;
      } else {
        PCLI_LOG_WARN << "hy2 tcp rejected reason=rx_overflow live=" << live
                      << " host=" << flow->target;
      }
      FailFlow(s, flow);
    }
    return true;
  }
  if (rc < 0) {
    // Hy2DecodeTcpResponse sets status before returning -1 for status!=0;
    // frame/length errors leave the default status=-1.
    log::LogLine rej(log::kWarn);
    if (resp.status >= 0) {
      rej << "hy2 tcp rejected reason=status code=" << resp.status;
    } else {
      rej << "hy2 tcp rejected reason=frame live=" << live;
    }
    if (!flow->target.empty()) {
      rej << " host=" << flow->target;
    }
    FailFlow(s, flow);
    return true;
  }
  flow->tcp.rx_off += static_cast<std::size_t>(resp.used);
  quic::Compact(&flow->tcp.rx, &flow->tcp.rx_off);
  quic::CreditPipeRx(&s->q, &flow->tcp, static_cast<std::size_t>(resp.used));
  flow->ready = true;
  return true;
}

void TakeParts(Flow* flow, const protocol::Hy2Udp& msg) {
  if (flow == 0) {
    return;
  }
  if (msg.count == 1) {
    if (msg.frag == 0) {
      Datagram pkt;
      pkt.addr = msg.addr;
      pkt.data = msg.data;
      flow->in_dg.push_back(std::move(pkt));
    }
    return;
  }
  if (msg.count > 16 || msg.frag >= msg.count) {
    return;
  }
  if (flow->asm_count != msg.count || flow->asm_pid != msg.pid ||
      flow->asm_addr != msg.addr || flow->parts.size() != msg.count) {
    flow->asm_addr = msg.addr;
    flow->asm_pid = msg.pid;
    flow->asm_count = msg.count;
    flow->asm_got = 0;
    flow->parts.assign(msg.count, std::vector<std::uint8_t>());
  }
  if (!flow->parts[msg.frag].empty()) {
    return;
  }
  flow->parts[msg.frag] = msg.data;
  ++flow->asm_got;
  if (flow->asm_got != flow->asm_count) {
    return;
  }
  std::vector<std::uint8_t> all;
  for (std::size_t i = 0; i < flow->parts.size(); ++i) {
    all.insert(all.end(), flow->parts[i].begin(), flow->parts[i].end());
  }
  Datagram pkt;
  pkt.addr = flow->asm_addr;
  pkt.data.swap(all);
  flow->in_dg.push_back(std::move(pkt));
  flow->parts.clear();
  flow->asm_count = 0;
}

void DrainDg(Session* s) {
  for (std::size_t i = 0; i < s->raw_dg.size(); ++i) {
    protocol::Hy2Udp msg;
    if (!protocol::Hy2DecodeUdp(&s->raw_dg[i][0], s->raw_dg[i].size(), &msg)) {
      continue;
    }
    if (msg.count > 1) {
      ++s->q.dg_rx_frag;
    }
    Flow* flow = FindUdp(s, msg.sid);
    if (flow != 0) {
      TakeParts(flow, msg);
    }
  }
  s->raw_dg.clear();
}

/// @brief 单个 hy2 UDP 分片能装的内层字节数：按路径上限扣 QUIC 与 hy2 头。
/// 固定 900 时 1000B 以上的内层包都拆两片，任何一片丢整包就丢，等于丢包率翻倍。
/// 对端 max_datagram_frame_size=1200（hysteria 实测）时可到 ~1170。
std::size_t UdpFragBudget(const Session* s, const std::string& addr) {
  const std::size_t hdr = 8 + 2 + addr.size();
  const std::size_t room = quic::DgPktRoom(&s->q);
  return hdr + 256 > room ? 256 : room - hdr;
}

bool QueueUdp(Session* s, Flow* flow, const std::string& addr,
              const std::uint8_t* data, std::size_t n) {
  if (flow == 0 || n == 0 || n > 4096 || addr.empty() ||
      quic::DgBacklog(&s->q) >= quic::kOutDgMax) {
    return false;
  }
  const std::size_t budget = UdpFragBudget(s, addr);
  std::uint8_t count = static_cast<std::uint8_t>((n + budget - 1) / budget);
  if (count == 0) {
    count = 1;
  }
  if (count > 1) {
    s->q.dg_tx_frag += count;
  }
  const std::uint16_t pid = s->pkt_id;
  ++s->pkt_id;
  std::size_t off = 0;
  for (std::uint8_t frag = 0; frag < count; ++frag) {
    std::size_t take = n - off;
    if (take > budget) {
      take = budget;
    }
    protocol::Hy2Udp msg;
    msg.sid = flow->sid;
    msg.pid = pid;
    msg.frag = frag;
    msg.count = count;
    msg.addr = addr;
    msg.data.assign(data + off, data + off + take);
    std::vector<std::uint8_t> raw;
    if (!protocol::Hy2EncodeUdp(msg, &raw) || raw.size() > quic::DgPktRoom(&s->q)) {
      return false;
    }
    quic::QueueDatagram(&s->q, &raw);
    off += take;
  }
  return true;
}

bool ProgressFlow(Session* s, Flow* flow) {
  if (flow == 0 || flow->ready || flow->failed) {
    return true;
  }
  const ngtcp2_tstamp now = s->q.now;
  if (flow->born == 0) {
    flow->born = now;
  }
  if (flow->udp_mode) {
    if (!s->udp_ok) {
      PCLI_LOG_WARN << "hy2 udp disabled";
      FailFlow(s, flow);
      return true;
    }
    flow->ready = true;
    for (std::size_t i = 0; i < flow->early_dg.size(); ++i) {
      const Datagram& pkt = flow->early_dg[i];
      if (!pkt.data.empty() && !QueueUdp(s, flow, pkt.addr, &pkt.data[0], pkt.data.size())) {
        FailFlow(s, flow);
        return true;
      }
    }
    flow->early_dg.clear();
    return true;
  }
  if (flow->tcp.id < 0) {
    if (!OpenProxy(s, flow)) {
      FailFlowWhy(s, flow, "open");
      return true;
    }
    if (flow->tcp.id < 0) {
      // MAX_STREAMS 阻塞时也要受握手超时约束，否则流会永远占着 StreamCount。
      if (now > flow->born && now - flow->born > kTcpHsNs) {
        FailFlowWhy(s, flow, "handshake");
      }
      return true;
    }
    flow->born = now;
  }
  if (now > flow->born && now - flow->born > kTcpHsNs) {
    FailFlowWhy(s, flow, "handshake");
    return true;
  }
  return ParseTcpResp(s, flow);
}

bool Progress(Session* s) {
  if (!s->q.hs_done) {
    return true;
  }
  if (s->h3.Failed()) {
    return false;
  }
  if (!s->q.ready) {
    const int a = Authenticate(s);
    if (a <= 0) {
      return a == 0;
    }
    s->q.ready = true;
  }
  DrainDg(s);
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    if (!ProgressFlow(s, s->flows[i])) {
      return false;
    }
  }
  return true;
}

bool OpenImpl(Session* s, const Cfg& cfg, mpq::Tunnel* tun) {
  if (!protocol::Hy2CodecOk() || cfg.auth.empty() || cfg.port == 0 || cfg.server_be == 0) {
    return false;
  }
  if (!cfg.obfs_password.empty() && cfg.obfs_password.size() < 4) {
    return false;
  }
  s->key = cfg;
  s->slot = cfg.slot;
  s->auth = cfg.auth;
  s->cc_rx = "0";
  if (cfg.rx_bps != 0) {
    char rate[32];
    std::snprintf(rate, sizeof(rate), "%llu", static_cast<unsigned long long>(cfg.rx_bps));
    s->cc_rx = rate;
  }
  quic::Opts o;
  o.tag = "hy2";
  o.alpn = "h3";
  o.sni = cfg.sni;
  o.ca_file = cfg.ca_file;
  o.egress = cfg.egress;
  o.insecure = cfg.insecure;
  o.server_be = cfg.server_be;
  o.port = cfg.port;
  o.hop_ports = cfg.hop_ports;
  o.hop_s = cfg.hop_s;
  o.hop_relay = cfg.hop_relay;
  o.cc = cfg.cc;
  o.tx_bps = cfg.tx_bps;
  o.mpq = cfg.mpq;
  o.mpq_upstream = cfg.mpq_upstream;
  o.mpq_tun = tun;
  if (!cfg.obfs_password.empty()) {
    s->salamander.psk = cfg.obfs_password;
    o.filter = &s->salamander;
  }
  return quic::Open(&s->q, o, s);
}

std::string MakeTarget(const std::string& host, std::uint16_t port) {
  if (net::IsV6Literal(host)) {
    return net::JoinHostPort(host, port);
  }
  std::string out = host;
  out.push_back(':');
  char buf[8];
  std::snprintf(buf, sizeof(buf), "%u", static_cast<unsigned>(port));
  out.append(buf);
  return out;
}

Flow* AddFlow(Session* s, bool udp, const std::string& host, std::uint16_t port) {
  if (s == 0 || host.empty() || port == 0 || host.size() > 2000) {
    return 0;
  }
  Flow* flow = new (std::nothrow) Flow();
  if (flow == 0) {
    return 0;
  }
  flow->udp_mode = udp;
  flow->born = s->q.now;
  flow->target = MakeTarget(host, port);
  if (udp) {
    flow->sid = s->next_sid;
    ++s->next_sid;
    if (s->next_sid == 0) {
      s->next_sid = 1;
    }
  }
  s->flows.push_back(flow);
  return flow;
}

void ReapOrphans(Session* s) {
  std::size_t i = 0;
  while (i < s->flows.size()) {
    Flow* f = s->flows[i];
    if (f == 0 || !f->orphan) {
      ++i;
      continue;
    }
    // 应用已经放开这条流。等 FIN 会把 AppUnsent 卡住，WaitMs 空转，流号也不还。
    if (!f->failed) {
      FailFlow(s, f);
    }
    DropFlow(s, f);
  }
}

/// 驱动一条会话。-1 已拆，0 未认证，1 可以转发。
int DriveSession(Session* s) {
  if (s == 0 || s->q.dead || s->q.conn == 0) {
    return -1;
  }
  const int rc = quic::Drive(&s->q);
  if (rc < 0) {
    if (s->key.conns > 1) {
      PCLI_LOG_WARN << "hy2 conn[" << s->slot << "] down reason="
                    << (s->q.down_reason != 0 ? s->q.down_reason : "dead");
    }
    if (s->refs == 0) {
      FreeFlows(s);
    }
    return -1;
  }
  if (s->q.ready && !s->up_logged) {
    s->up_logged = true;
    if (s->key.conns > 1) {
      if (s->key.cc == "brutal") {
        PCLI_LOG_INFO << "hy2 conn[" << s->slot << "] up port=" << s->key.port
                      << " tx_bps=" << s->q.tx_bps;
      } else {
        PCLI_LOG_INFO << "hy2 conn[" << s->slot << "] up port=" << s->key.port;
      }
    }
  }
  ReapOrphans(s);
  return rc;
}

bool FlowRxPending(const Flow* flow) {
  if (flow == 0) {
    return false;
  }
  if (flow->udp_mode) {
    return flow->in_at < flow->in_dg.size();
  }
  return quic::Live(flow->tcp.rx, flow->tcp.rx_off) > 0;
}

void NoteIn(Flow* flow) {
  if (flow == 0) {
    return;
  }
  if (flow->in_at >= flow->in_dg.size()) {
    flow->in_dg.clear();
    flow->in_at = 0;
    return;
  }
  if (flow->in_at >= 32) {
    flow->in_dg.erase(flow->in_dg.begin(),
                      flow->in_dg.begin() + static_cast<std::ptrdiff_t>(flow->in_at));
    flow->in_at = 0;
  }
}

Cfg::Cfg() : rx_bps(0), tx_bps(0) {}

quic::PeerCfg* Cfg::Clone() const { return new (std::nothrow) Cfg(*this); }

bool Cfg::SameProto(const quic::PeerCfg& o) const {
  const Cfg& b = static_cast<const Cfg&>(o);
  return auth == b.auth && obfs_password == b.obfs_password && rx_bps == b.rx_bps &&
         tx_bps == b.tx_bps && cc == b.cc;
}

Link::Link() : sess_(0), flow_(0), owned_(false) {}

Link::~Link() {
  if (sess_ == 0) {
    return;
  }
  if (flow_ != 0) {
    if (!sess_->q.dead) {
      // App will never Read again: credit+drop buffered rx so SessionWaitMs
      // does not return 0 forever (FlowRxPending) after relay close.
      if (!flow_->udp_mode) {
        const std::size_t live = quic::Live(flow_->tcp.rx, flow_->tcp.rx_off);
        if (live > 0) {
          quic::CreditStreamRx(&sess_->q, flow_->tcp.id, live);
          flow_->tcp.rx.clear();
          flow_->tcp.rx_off = 0;
        }
      } else {
        flow_->in_dg.clear();
        flow_->in_at = 0;
      }
      // 立刻 RESET+摘掉：不要先 fin_local 等 FIN（AppUnsent→WaitMs=0），
      // 也不要把死流留在 map 里把 StreamCount 顶到几百。
      if (!flow_->failed) {
        FailFlow(sess_, flow_);
      }
      quic::NoteAppTx(&sess_->q);
      DropFlow(sess_, flow_);
    }
    if (sess_->refs > 0) {
      --sess_->refs;
    }
    flow_ = 0;
  }
  if (owned_) {
    quic::Shutdown(&sess_->q);
    FreeFlows(sess_);
    delete sess_;
  } else if (sess_->q.dead && sess_->refs == 0) {
    FreeFlows(sess_);
    delete sess_;
  }
  sess_ = 0;
}

bool Link::Open(const Cfg& cfg) {
  if (sess_ != 0) {
    return false;
  }
  Session* s = new (std::nothrow) Session();
  if (s == 0) {
    return false;
  }
  if (!OpenImpl(s, cfg, 0)) {
    delete s;
    return false;
  }
  sess_ = s;
  owned_ = true;
  return true;
}

bool Link::SetTcp(const std::string& host, std::uint16_t port) {
  if (sess_ == 0 || flow_ != 0) {
    return false;
  }
  flow_ = AddFlow(sess_, false, host, port);
  if (flow_ == 0) {
    return false;
  }
  ++sess_->refs;
  return true;
}

bool Link::SetUdp(const std::string& host, std::uint16_t port) {
  if (sess_ == 0 || flow_ != 0) {
    return false;
  }
  flow_ = AddFlow(sess_, true, host, port);
  if (flow_ == 0) {
    return false;
  }
  ++sess_->refs;
  return true;
}

int Link::Fd() const { return sess_ == 0 ? -1 : quic::PollFd(&sess_->q); }

int Link::WaitMs() const { return sess_ == 0 ? -1 : quic::SoloWaitMs(&sess_->q); }

bool Link::WantWrite() const {
  return sess_ != 0 && !sess_->q.dead && quic::HoldPending(&sess_->q);
}

int Link::Drive() {
  if (sess_ == 0 || (flow_ != 0 && flow_->failed)) {
    return -1;
  }
  const int rc = DriveSession(sess_);
  if (rc < 0) {
    return -1;
  }
  if (flow_ == 0) {
    return rc;
  }
  if (flow_->failed) {
    return -1;
  }
  return flow_->ready ? 1 : 0;
}

bool Link::Ready() const {
  return sess_ != 0 && !sess_->q.dead && flow_ != 0 && !flow_->failed && flow_->ready;
}

bool Link::Failed() const {
  if (sess_ == 0 || sess_->q.dead) {
    return true;
  }
  return flow_ != 0 && flow_->failed;
}

bool Link::CanWrite() const {
  if (flow_ == 0 || flow_->failed || !flow_->ready || flow_->udp_mode) {
    return false;
  }
  return flow_->tcp.tx.Size() <= quic::kAppTxCap;
}

int Link::Write(const std::uint8_t* data, std::size_t n) {
  if (flow_ != 0 && flow_->failed) {
    return -1;
  }
  if (sess_ == 0 || flow_ == 0 || !flow_->ready || flow_->udp_mode || data == 0 || n == 0) {
    return 0;
  }
  if (flow_->tcp.tx.Size() > quic::kAppTxCap) {
    return 0;
  }
  flow_->tcp.tx.Append(data, n);
  sess_->q.bytes_up += n;
  flow_->bytes_up += n;
  quic::NoteAppTx(&sess_->q);
  return static_cast<int>(n);
}

int Link::Read(std::uint8_t* data, std::size_t n) {
  if (flow_ != 0 && flow_->failed) {
    return -1;
  }
  if (sess_ == 0 || flow_ == 0 || !flow_->ready || flow_->udp_mode || data == 0 || n == 0) {
    return 0;
  }
  const std::size_t live = quic::Live(flow_->tcp.rx, flow_->tcp.rx_off);
  if (live == 0) {
    return sess_->q.dead ? -1 : 0;
  }
  const std::size_t take = live < n ? live : n;
  std::memcpy(data, &flow_->tcp.rx[flow_->tcp.rx_off], take);
  flow_->tcp.rx_off += take;
  quic::Compact(&flow_->tcp.rx, &flow_->tcp.rx_off);
  quic::CreditPipeRx(&sess_->q, &flow_->tcp, take);
  sess_->q.bytes_down += take;
  flow_->bytes_down += take;
  return static_cast<int>(take);
}

bool Link::PeerFin() const {
  return flow_ != 0 && flow_->tcp.fin_peer && quic::Live(flow_->tcp.rx, flow_->tcp.rx_off) == 0;
}

bool Link::RxPending() const {
  if (flow_ == 0 || flow_->failed) {
    return false;
  }
  if (FlowRxPending(flow_)) {
    return true;
  }
  return PeerFin();
}

void Link::ShutdownWrite() {
  if (flow_ != 0 && sess_ != 0) {
    flow_->tcp.fin_local = true;
    quic::NoteAppTx(&sess_->q);
  }
}

int Link::SendDatagram(const std::uint8_t* data, std::size_t n) {
  return flow_ == 0 ? 0 : SendDatagram(data, n, flow_->target);
}

int Link::SendDatagram(const std::uint8_t* data, std::size_t n, const std::string& addr) {
  if (flow_ != 0 && flow_->failed) {
    return -1;
  }
  if (sess_ == 0 || flow_ == 0 || !flow_->udp_mode || data == 0 || n == 0 ||
      n > 4096 || addr.empty() || addr.size() > 2048) {
    return 0;
  }
  if (!flow_->ready) {
    if (flow_->early_dg.size() >= 32) {
      return 0;
    }
    Datagram pkt;
    pkt.addr = addr;
    pkt.data.assign(data, data + n);
    flow_->early_dg.push_back(std::move(pkt));
    sess_->q.bytes_up += n;
    return 1;
  }
  if (quic::DgBacklog(&sess_->q) >= quic::kOutDgMax || !QueueUdp(sess_, flow_, addr, data, n)) {
    ++sess_->q.dg_drop;
    return 0;
  }
  sess_->q.bytes_up += n;
  quic::NoteAppTx(&sess_->q);
  return 1;
}

int Link::RecvDatagram(std::uint8_t* data, std::size_t cap) {
  return RecvDatagram(data, cap, 0);
}

int Link::RecvDatagram(std::uint8_t* data, std::size_t cap, std::string* addr) {
  if (addr != 0) {
    addr->clear();
  }
  if (flow_ == 0 || data == 0 || flow_->in_at >= flow_->in_dg.size()) {
    return 0;
  }
  const Datagram& dg = flow_->in_dg[flow_->in_at];
  const std::vector<std::uint8_t>& pkt = dg.data;
  if (pkt.empty() || pkt.size() > cap) {
    ++flow_->in_at;
    NoteIn(flow_);
    return -1;
  }
  std::memcpy(data, &pkt[0], pkt.size());
  const int n = static_cast<int>(pkt.size());
  if (addr != 0) {
    *addr = dg.addr;
  }
  ++flow_->in_at;
  NoteIn(flow_);
  if (sess_ != 0) {
    sess_->q.bytes_down += static_cast<std::uint64_t>(n);
  }
  return n;
}

int LiveOn(const Session* s) {
  if (s == 0 || s->q.dead) {
    return 0;
  }
  int n = 0;
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    const Flow* f = s->flows[i];
    if (f != 0 && !f->failed && !f->orphan) {
      ++n;
    }
  }
  return n;
}

/// 槽配置：公共部分之外，多连接时速率按条数平分。
Cfg MakeSlotCfg(const Cfg& base, int i) {
  Cfg c = base;
  quic::ToSlot(&c, i);
  const int n = quic::ConnN(base);
  if (c.cc == "brutal" && n > 1 && c.tx_bps > 0) {
    c.tx_bps = c.tx_bps / static_cast<std::uint64_t>(n);
  }
  if (n > 1 && c.rx_bps > 0) {
    c.rx_bps = c.rx_bps / static_cast<std::uint64_t>(n);
  }
  return c;
}

/// 给通用连接池开 hy2 会话。
class Proto : public quic::PoolProto {
 public:
  quic::PoolSess* Open(const quic::PeerCfg& base, int slot, mpq::Tunnel* tun) {
    const Cfg& b = static_cast<const Cfg&>(base);
    const Cfg cfg = slot < 0 ? b : MakeSlotCfg(b, slot);
    Session* s = new (std::nothrow) Session();
    if (s == 0) {
      return 0;
    }
    if (!OpenImpl(s, cfg, tun)) {
      delete s;
      return 0;
    }
    if (slot >= 0 && b.conns > 1 && b.cc == "brutal") {
      PCLI_LOG_INFO << "hy2 conn[" << slot << "] brutal tx_bps=" << cfg.tx_bps;
    }
    return s;
  }
};

struct Pool::Impl {
  Proto proto;
  quic::PoolCore core;
  Impl() : core(&proto) {}
};

Session* AsSess(quic::PoolSess* p) { return static_cast<Session*>(p); }

Pool::Pool() : impl_(new (std::nothrow) Impl) {}

Pool::~Pool() {
  delete impl_;
  impl_ = 0;
}

/// 挑会话、加流、包成 Link。失败返回 0。
Link* OpenLink(quic::PoolCore* core, const Cfg& cfg, bool udp, const std::string& host,
               std::uint16_t port) {
  Session* s = AsSess(core->Pick(cfg, host, port));
  Flow* flow = s == 0 ? 0 : AddFlow(s, udp, host, port);
  if (s == 0 || flow == 0) {
    DropFlow(s, flow);
    return 0;
  }
  Link* link = new (std::nothrow) Link();
  if (link == 0) {
    DropFlow(s, flow);
    return 0;
  }
  link->sess_ = s;
  link->flow_ = flow;
  link->owned_ = false;
  ++s->refs;
  return link;
}

Link* Pool::OpenTcp(const Cfg& cfg, const std::string& host, std::uint16_t port) {
  return impl_ == 0 ? 0 : OpenLink(&impl_->core, cfg, false, host, port);
}

Link* Pool::OpenUdp(const Cfg& cfg, const std::string& host, std::uint16_t port) {
  return impl_ == 0 ? 0 : OpenLink(&impl_->core, cfg, true, host, port);
}

void Pool::DriveAll(const std::vector<net::PollFd>* pfds, bool recv) {
  if (impl_ != 0) {
    impl_->core.DriveAll(pfds, recv);
  }
}

void Pool::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (impl_ != 0) {
    impl_->core.AppendPoll(pfds);
  }
}

int Pool::WaitMs() const { return impl_ == 0 ? -1 : impl_->core.WaitMs(); }

void Pool::SetEgress(const std::string& iface) {
  if (impl_ != 0) {
    impl_->core.SetEgress(iface);
  }
}

void Pool::DropAll() {
  if (impl_ != 0) {
    impl_->core.DropAll();
  }
}

void Pool::Prune(const std::vector<std::pair<std::uint32_t, std::uint16_t> >& active) {
  if (impl_ != 0) {
    impl_->core.Prune(active);
  }
}

void Pool::Warm() {
  if (impl_ != 0) {
    impl_->core.Warm();
  }
}

int Pool::Migrate(std::uint32_t local_be) {
  return impl_ == 0 ? 0 : impl_->core.Migrate(local_be);
}

int Pool::SessionCount() const { return impl_ == 0 ? 0 : impl_->core.SessionCount(); }

int Pool::StreamCount() const {
  if (impl_ == 0) {
    return 0;
  }
  int n = 0;
  for (std::size_t i = 0; i < impl_->core.Live().size(); ++i) {
    const Session* s = AsSess(impl_->core.Live()[i]);
    if (s == 0 || s->q.dead) {
      continue;
    }
    for (std::size_t f = 0; f < s->flows.size(); ++f) {
      const Flow* flow = s->flows[f];
      if (flow != 0 && !flow->failed && !flow->orphan) {
        ++n;
      }
    }
  }
  return n;
}

int Pool::RxPendingCount() const {
  if (impl_ == 0) {
    return 0;
  }
  int n = 0;
  for (std::size_t i = 0; i < impl_->core.Live().size(); ++i) {
    const Session* s = AsSess(impl_->core.Live()[i]);
    if (s == 0 || s->q.dead) {
      continue;
    }
    for (std::size_t f = 0; f < s->flows.size(); ++f) {
      if (FlowRxPending(s->flows[f])) {
        ++n;
      }
    }
  }
  return n;
}

std::uint64_t Pool::DriveCount() const {
  return impl_ == 0 ? 0 : impl_->core.Drives();
}

void Pool::FillStreamStats(StreamStats* out) const {
  if (out == 0) {
    return;
  }
  *out = StreamStats();
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->core.Live().size(); ++i) {
    const Session* s = AsSess(impl_->core.Live()[i]);
    if (s == 0 || s->q.dead) {
      continue;
    }
    // out_dg 也会让 AppUnsent→WaitMs=0，旧统计只数 TCP PipePending，
    // 关浏览器后 udp 挂高时看起来像 app_unsent=0 却在空转。
    if (s->q.out_at < s->q.out_dg.size()) {
      ++out->app_unsent;
    }
    for (std::size_t f = 0; f < s->flows.size(); ++f) {
      const Flow* flow = s->flows[f];
      if (flow == 0) {
        continue;
      }
      ++out->held;
      if (flow->failed) {
        ++out->failed;
      } else if (flow->orphan) {
        ++out->orphan;
      } else {
        ++out->live;
        if (flow->udp_mode) {
          ++out->udp;
        }
      }
      if (!flow->udp_mode) {
        out->rx_live += flow->tcp.rx.size() - flow->tcp.rx_off;
        out->rx_cap += flow->tcp.rx.capacity();
        out->tx_live += flow->tcp.tx.Size();
        if (flow->tcp.fin_local) {
          ++out->fin_local;
        }
        if (flow->tcp.fin_peer) {
          ++out->fin_peer;
        }
        if (flow->tcp.id >= 0 && !flow->failed && !flow->tcp.closed) {
          ++out->open;
        }
        if (!flow->failed && !flow->orphan && quic::PipePending(flow->tcp)) {
          ++out->app_unsent;
        }
      }
    }
  }
}

StreamSnap::StreamSnap()
    : id(-1),
      credit(0),
      bytes_up(0),
      bytes_down(0),
      blocked(0),
      fin_local(0),
      fin_peer(0) {}

ConnSnap::ConnSnap()
    : bytes_up(0),
      bytes_down(0),
      rtt_us(0),
      rttvar_us(0),
      min_rtt_us(0),
      cwnd(0),
      bytes_in_flight(0),
      loss_pkts(0),
      max_data_left(0),
      stream_credit_min(0),
      credit_zero(0),
      max_stream_data_n(0),
      max_stream_data_age_ms(-1),
      tx_blocked(0),
      pace_wait(0),
      crypto_wait(0),
      dg_tx(0),
      dg_drop(0),
      dg_lost(0),
      dg_rx(0),
      dg_rx_drop(0),
      dg_tx_frag(0),
      dg_rx_frag(0) {}

SlotSnap::SlotSnap()
    : port(0),
      state("idle"),
      rtt_us(0),
      cwnd(0),
      bytes_up(0),
      bytes_down(0),
      streams(0),
      udp_sessions(0),
      reconnects(0),
      path_mtu(0),
      dg_lost(0),
      mpq(0) {}

void FillStreamSnap(StreamSnap* out, Flow* flow, std::uint64_t credit) {
  if (out == 0 || flow == 0) {
    return;
  }
  out->id = flow->tcp.id;
  out->credit = credit;
  out->bytes_up = flow->bytes_up;
  out->bytes_down = flow->bytes_down;
  const bool pending = flow->tcp.tx.Size() > 0;
  out->blocked = (credit == 0 || (flow->tcp.stream_blocked && pending)) ? 1 : 0;
  out->fin_local = flow->tcp.fin_local ? 1 : 0;
  out->fin_peer = flow->tcp.fin_peer ? 1 : 0;
}

void Pool::FillConnSnap(ConnSnap* out) const {
  if (out == 0) {
    return;
  }
  *out = ConnSnap();
  if (impl_ == 0) {
    return;
  }
  std::uint64_t best_bif = 0;
  bool have_info = false;
  std::uint64_t credit_min = 0;
  bool have_credit = false;
  std::uint64_t busy_down = 0;
  bool have_busy = false;
  ngtcp2_tstamp newest_msd = 0;
  const ngtcp2_tstamp now = quic::NowNs();
  for (std::size_t i = 0; i < impl_->core.Live().size(); ++i) {
    Session* s = AsSess(impl_->core.Live()[i]);
    if (s == 0 || s->q.dead) {
      continue;
    }
    out->bytes_up += s->q.bytes_up;
    out->bytes_down += s->q.bytes_down;
    out->max_stream_data_n += s->q.max_stream_data_n;
    out->dg_tx += s->q.dg_tx;
    out->dg_drop += s->q.dg_drop;
    out->dg_lost += s->q.dg_lost;
    out->dg_rx += s->q.dg_rx;
    out->dg_rx_drop += s->q.dg_rx_drop;
    out->dg_tx_frag += s->q.dg_tx_frag;
    out->dg_rx_frag += s->q.dg_rx_frag;
    if (s->q.last_max_stream_data_ns != 0 &&
        (newest_msd == 0 || s->q.last_max_stream_data_ns > newest_msd)) {
      newest_msd = s->q.last_max_stream_data_ns;
    }
    if (s->q.tx_blocked) {
      ++out->tx_blocked;
    }
    if (s->q.pace_wait) {
      ++out->pace_wait;
    }
    if (!s->q.hs_done) {
      ++out->crypto_wait;
    }
    if (s->q.conn == 0) {
      continue;
    }
    ngtcp2_conn_info info;
    std::memset(&info, 0, sizeof(info));
    ngtcp2_conn_get_conn_info(s->q.conn, &info);
    const std::uint64_t bif = info.bytes_in_flight;
    if (!have_info || bif >= best_bif) {
      have_info = true;
      best_bif = bif;
      out->rtt_us = info.smoothed_rtt / NGTCP2_MICROSECONDS;
      out->rttvar_us = info.rttvar / NGTCP2_MICROSECONDS;
      out->min_rtt_us = info.min_rtt / NGTCP2_MICROSECONDS;
      out->cwnd = info.cwnd;
      out->bytes_in_flight = bif;
      out->max_data_left = ngtcp2_conn_get_max_data_left(s->q.conn);
    }
    for (std::size_t f = 0; f < s->flows.size(); ++f) {
      Flow* flow = s->flows[f];
      // 已关的流只剩应用还没 close 的本地连接（CLOSE_WAIT），不占 QUIC 流窗口。
      if (flow == 0 || flow->udp_mode || flow->failed || flow->tcp.id < 0 || flow->tcp.closed) {
        continue;
      }
      out->loss_pkts += ngtcp2_conn_get_stream_loss_count(s->q.conn, flow->tcp.id);
      const std::uint64_t left =
          ngtcp2_conn_get_max_stream_data_left(s->q.conn, flow->tcp.id);
      if (left == 0) {
        ++out->credit_zero;
      }
      if (!have_credit || left < credit_min) {
        have_credit = true;
        credit_min = left;
        FillStreamSnap(&out->credit_min_stream, flow, left);
      }
      if (!have_busy || flow->bytes_down > busy_down ||
          (flow->bytes_down == busy_down && left < out->busy_down_stream.credit)) {
        have_busy = true;
        busy_down = flow->bytes_down;
        FillStreamSnap(&out->busy_down_stream, flow, left);
      }
    }
  }
  if (have_credit) {
    out->stream_credit_min = credit_min;
  }
  if (newest_msd != 0 && now >= newest_msd) {
    out->max_stream_data_age_ms =
        static_cast<std::int64_t>((now - newest_msd) / NGTCP2_MILLISECONDS);
  }
}

void FillOneSnap(SlotSnap* snap, Session* s, int reconnects, std::uint16_t port) {
  if (snap == 0) {
    return;
  }
  *snap = SlotSnap();
  snap->port = port;
  snap->reconnects = reconnects;
  if (s == 0 || s->q.dead) {
    snap->state = s == 0 ? "idle" : "down";
    return;
  }
  snap->state = s->q.ready ? "authed" : "connecting";
  snap->mpq = quic::TunnelOf(&s->q);
  snap->bytes_up = s->q.bytes_up;
  snap->bytes_down = s->q.bytes_down;
  snap->dg_lost = s->q.dg_lost;
  snap->path_mtu = quic::PathMtu(&s->q);
  int tcp_n = 0;
  int udp_n = 0;
  for (std::size_t f = 0; f < s->flows.size(); ++f) {
    const Flow* flow = s->flows[f];
    if (flow == 0 || flow->failed || flow->orphan) {
      continue;
    }
    if (flow->udp_mode) {
      ++udp_n;
    } else {
      ++tcp_n;
    }
  }
  snap->streams = tcp_n;
  snap->udp_sessions = udp_n;
  if (s->q.conn == 0) {
    return;
  }
  ngtcp2_conn_info info;
  std::memset(&info, 0, sizeof(info));
  ngtcp2_conn_get_conn_info(s->q.conn, &info);
  snap->rtt_us = info.smoothed_rtt / NGTCP2_MICROSECONDS;
  snap->cwnd = info.cwnd;
}

void Pool::FillSlotSnaps(std::vector<SlotSnap>* out) const {
  if (out == 0) {
    return;
  }
  out->clear();
  if (impl_ == 0) {
    return;
  }
  std::vector<quic::PoolCore::SlotView> slots;
  impl_->core.Slots(&slots);
  for (std::size_t i = 0; i < slots.size(); ++i) {
    SlotSnap snap;
    FillOneSnap(&snap, AsSess(slots[i].sess), slots[i].reconnects, slots[i].port);
    out->push_back(snap);
  }
}

std::string Pool::ConnsJson() const {
  std::vector<SlotSnap> snaps;
  FillSlotSnaps(&snaps);
  std::string out = "[";
  for (std::size_t i = 0; i < snaps.size(); ++i) {
    if (i != 0) {
      out += ",";
    }
    char buf[384];
    const int n = std::snprintf(
        buf, sizeof(buf),
        "{\"port\":%u,\"state\":\"%s\",\"rtt\":%llu,\"cwnd\":%llu,"
        "\"bytes_up\":%llu,\"bytes_down\":%llu,\"streams\":%d,\"udp_sessions\":%d,"
        "\"reconnects\":%d,\"path_mtu\":%u,\"dg_lost\":%llu}",
        static_cast<unsigned>(snaps[i].port), snaps[i].state != 0 ? snaps[i].state : "idle",
        static_cast<unsigned long long>(snaps[i].rtt_us),
        static_cast<unsigned long long>(snaps[i].cwnd),
        static_cast<unsigned long long>(snaps[i].bytes_up),
        static_cast<unsigned long long>(snaps[i].bytes_down), snaps[i].streams,
        snaps[i].udp_sessions, snaps[i].reconnects,
        static_cast<unsigned>(snaps[i].path_mtu),
        static_cast<unsigned long long>(snaps[i].dg_lost));
    if (n > 0) {
      out.append(buf, static_cast<std::size_t>(n));
    }
#if defined(PCLI_HAS_MPQUIC)
    if (n > 0 && snaps[i].mpq != 0) {
      out.erase(out.size() - 1);
      out += ",\"mpq\":" + mpq::TunnelJson(*snaps[i].mpq) + "}";
    }
#endif
  }
  out += "]";
  return out;
}

bool IsolateCheck(Link* a, Link* b) {
  if (a == 0 || b == 0 || a->sess_ == 0 || a->flow_ == 0 || b->flow_ == 0) {
    return false;
  }
  Session* s = a->sess_;
  s->q.hs_done = true;
  s->q.ready = true;
  s->auth_status = 233;
  s->udp_ok = true;
  b->flow_->tcp.id = 100;
  b->flow_->tcp_req_sent = true;
  b->flow_->tcp.rx.push_back(1);
  b->flow_->tcp.rx.push_back(0);
  b->flow_->tcp.rx.push_back(0);
  if (!Progress(s) || !b->flow_->failed || s->q.dead || a->flow_->failed) {
    return false;
  }
  quic::AbsorbStreamWrite(&s->q, &a->flow_->tcp, NGTCP2_ERR_STREAM_SHUT_WR);
  if (s->q.dead || !a->flow_->failed) {
    return false;
  }
  s->q.out_dg.push_back(std::vector<std::uint8_t>(1, 0));
  s->q.out_at = 0;
  if (!quic::AbsorbDatagramWrite(&s->q, NGTCP2_ERR_INVALID_ARGUMENT) || s->q.out_at != 1 || s->q.dead) {
    return false;
  }
  if (!quic::AbsorbDatagramWrite(&s->q, NGTCP2_ERR_INVALID_STATE) || !s->q.out_dg.empty() || s->q.dead) {
    return false;
  }
  return a->Fd() == b->Fd();
}

bool PoolCheck() {
  Cfg test_base;
  test_base.conns = 4;
  test_base.tx_bps = 4000;
  test_base.rx_bps = 20000;
  test_base.cc = "brutal";
  const Cfg s0 = MakeSlotCfg(test_base, 0);
  if (s0.tx_bps != 1000 || s0.rx_bps != 5000) {
    return false;
  }
  test_base.cc = "bbr";
  const Cfg s1 = MakeSlotCfg(test_base, 0);
  if (s1.tx_bps != 4000 || s1.rx_bps != 5000) {
    return false;
  }
  test_base.cc.clear();
  const Cfg s2 = MakeSlotCfg(test_base, 0);
  if (s2.tx_bps != 4000 || s2.rx_bps != 5000) {
    return false;
  }
  Cfg cfg;
  cfg.auth = "mux-check";
  cfg.insecure = true;
  cfg.server_be = htonl(INADDR_LOOPBACK);
  cfg.port = 1;
  cfg.conns = 4;
  cfg.ports.push_back(1);
  cfg.ports.push_back(2);
  cfg.ports.push_back(3);
  cfg.ports.push_back(4);
  const std::uint32_t src = htonl(0x0a000001);
  const std::uint32_t dst = htonl(0x01010101);
  std::uint16_t sport0 = 0;
  std::uint16_t sport1 = 0;
  for (std::uint16_t p = 1000; p < 4000 && (sport0 == 0 || sport1 == 0); ++p) {
    const int slot = static_cast<int>(quic::FlowHash(src, p, dst, 80) % 4u);
    if (slot == 0 && sport0 == 0) {
      sport0 = p;
    }
    if (slot == 1 && sport1 == 0) {
      sport1 = p;
    }
  }
  Pool pool;
  cfg.lan_src_be = src;
  cfg.lan_sport = sport0;
  Link* a = pool.OpenTcp(cfg, "1.1.1.1", 80);
  Link* a2 = pool.OpenTcp(cfg, "1.1.1.1", 80);
  const bool sticky = a != 0 && a2 != 0 && a->Fd() == a2->Fd() && pool.SessionCount() == 1;
  cfg.lan_sport = sport1;
  Link* b = pool.OpenTcp(cfg, "1.1.1.1", 80);
  const bool lazy = b != 0 && a != 0 && b->Fd() != a->Fd() && pool.SessionCount() == 2;
  if (b != 0 && b->sess_ != 0) {
    b->sess_->q.hs_done = true;
    b->sess_->q.ready = true;
    b->sess_->auth_status = 233;
    b->sess_->q.hs_logged = true;
    b->sess_->q.ready_logged = true;
    b->sess_->q.pmtu_seen = 65535;
    b->sess_->up_logged = true;
    b->sess_->q.last_prog_ns = quic::NowNs();
    b->sess_->q.last_rx_ns = b->sess_->q.last_prog_ns;
  }
  cfg.lan_sport = sport0;
  Link* c_unauth = pool.OpenTcp(cfg, "1.1.1.1", 80);
  const bool skip_unauth =
      c_unauth != 0 && b != 0 && c_unauth->Fd() == b->Fd() && a != 0 && c_unauth->Fd() != a->Fd();
  if (a != 0 && a->sess_ != 0) {
    // 走 Shutdown 置 dead（同线上），直接置位会让 Link 析构时漏掉 conn/ptls。
    a->sess_->Teardown();
  }
  Link* c = pool.OpenTcp(cfg, "1.1.1.1", 80);
  const bool skip = c != 0 && b != 0 && c->Fd() == b->Fd();
  if (a != 0 && a->sess_ != 0) {
    a->sess_->key.conns = 1;
  }
  if (b != 0 && b->sess_ != 0) {
    b->sess_->q.ready = false;
    b->sess_->q.hs_done = false;
    b->sess_->key.conns = 1;
  }
  pool.DriveAll();
  Cfg one;
  one.auth = "mux-check";
  one.insecure = true;
  one.server_be = htonl(INADDR_LOOPBACK);
  one.port = 1;
  Pool p1;
  Link* x = p1.OpenTcp(one, "1.1.1.1", 80);
  Link* y = p1.OpenTcp(one, "8.8.8.8", 443);
  const bool single = x != 0 && y != 0 && x->Fd() == y->Fd() && p1.SessionCount() == 1;
  const bool json_ok = p1.ConnsJson().find("\"port\"") != std::string::npos;
  delete a2;
  delete a;
  delete b;
  delete c_unauth;
  delete c;
  quic::PoolCore::idle_recycle_ns = 0;
  pool.DriveAll();
  pool.DriveAll();
  const bool recyc = pool.SessionCount() <= 1;
  quic::PoolCore::idle_recycle_ns = 60 * NGTCP2_SECONDS;
  delete x;
  delete y;
  const bool ok = sticky && lazy && skip_unauth && skip && single && recyc && json_ok;
  if (!ok) {
    std::cerr << "hysteria2 pool self-check failed\n";
  }
  return ok;
}

bool MuxCheck() {
  Cfg cfg;
  cfg.auth = "mux-check";
  cfg.insecure = true;
  cfg.server_be = htonl(INADDR_LOOPBACK);
  cfg.port = 1;
  Pool pool;
  Link* a = pool.OpenTcp(cfg, "1.1.1.1", 80);
  Link* b = pool.OpenTcp(cfg, "8.8.8.8", 443);
  Link* u = pool.OpenUdp(cfg, "1.1.1.1", 53);
  std::vector<net::PollFd> pfds;
  pool.AppendPoll(&pfds);
  const bool poll_ok = pfds.size() == 1 && a != 0 && pfds[0].fd == a->Fd() &&
                       (pfds[0].events & POLLIN) != 0 &&
                       ((pfds[0].events & POLLOUT) == 0 || a->WantWrite());
  const bool wait_ok = pool.WaitMs() >= 0;
  const ngtcp2_tstamp t0 = 1000 * NGTCP2_MILLISECONDS;
  const bool expiry_ok =
      quic::ExpiryWaitMs(true, false, false, t0, t0) == 1000 &&
      quic::ExpiryWaitMs(true, false, false, t0, t0 + NGTCP2_MILLISECONDS / 2) == 1000 &&
      quic::ExpiryWaitMs(true, false, false, t0, t0 + NGTCP2_MILLISECONDS) == 1000 &&
      quic::ExpiryWaitMs(true, false, false, t0, t0 + 10 * NGTCP2_MILLISECONDS) == 1000 &&
      quic::ExpiryWaitMs(true, false, false, t0, t0 + 50 * NGTCP2_MILLISECONDS) == 50 &&
      quic::ExpiryWaitMs(true, false, true, t0, t0) == 1 &&
      quic::ExpiryWaitMs(true, false, true, t0, t0 + NGTCP2_MILLISECONDS / 2) == 1 &&
      quic::ExpiryWaitMs(true, true, false, t0, t0) == 1 &&
      quic::ExpiryWaitMs(false, false, false, t0, t0) == 1;
  const bool ok = poll_ok && wait_ok && expiry_ok && a != 0 && b != 0 && u != 0 &&
                  a->Fd() >= 0 && a->Fd() == b->Fd() && u->Fd() == a->Fd() && IsolateCheck(a, b);
  const int before = pool.StreamCount();
  delete a;
  delete b;
  delete u;
  // Link 析构必须立刻从 session map 摘掉流，不能等下一轮 ReapOrphans。
  const bool streams_ok = before >= 1 && pool.StreamCount() == 0;
  if (!ok || !streams_ok) {
    std::cerr << "hysteria2 mux self-check failed\n";
  }
  return ok && streams_ok;
}

bool ResetCheck() {
  Cfg cfg;
  cfg.auth = "mux-check";
  cfg.insecure = true;
  cfg.server_be = htonl(INADDR_LOOPBACK);
  cfg.port = 1;
  Pool pool;
  Link* a = pool.OpenTcp(cfg, "1.1.1.1", 80);
  if (a == 0 || a->Fd() < 0) {
    delete a;
    std::cerr << "hysteria2 reset self-check failed\n";
    return false;
  }
  pool.DropAll();
  if (a->Fd() >= 0) {
    delete a;
    std::cerr << "hysteria2 reset self-check failed\n";
    return false;
  }
  pool.Warm();
  Link* b = pool.OpenTcp(cfg, "1.1.1.1", 80);
  const bool ok = b != 0 && b->Fd() >= 0;
  delete a;
  delete b;
  if (!ok) {
    std::cerr << "hysteria2 reset self-check failed\n";
  }
  return ok;
}

bool MigrateCheck() {
  Cfg cfg;
  cfg.auth = "mux-check";
  cfg.insecure = true;
  cfg.server_be = htonl(INADDR_LOOPBACK);
  cfg.port = 1;
  Pool pool;
  Link* a = pool.OpenTcp(cfg, "1.1.1.1", 80);
  if (a == 0 || a->Fd() < 0) {
    delete a;
    std::cerr << "hysteria2 migrate self-check failed\n";
    return false;
  }
  pool.Migrate(htonl(0x0a000002));
  const bool torn = a->Fd() < 0 && pool.SessionCount() >= 1;
  delete a;
  Pool pool2;
  Link* b = pool2.OpenTcp(cfg, "1.1.1.1", 80);
  pool2.Migrate(htonl(INADDR_LOOPBACK));
  const bool same = b != 0 && b->Fd() >= 0 && pool2.SessionCount() == 1;
  delete b;
  Pool pool0;
  Link* c = pool0.OpenTcp(cfg, "1.1.1.1", 80);
  if (c == 0 || c->Fd() < 0) {
    delete c;
    std::cerr << "hysteria2 migrate self-check failed\n";
    return false;
  }
  pool0.Migrate(0);
  const bool held = c->Fd() >= 0 && pool0.SessionCount() == 1;
  delete c;
  const ngtcp2_tstamp t0 = 10 * NGTCP2_SECONDS;
  const ngtcp2_duration grace = 3 * NGTCP2_SECONDS;
  const bool idle_math = !quic::IdlePast(UINT64_MAX, t0, grace) && quic::IdlePast(t0, t0, grace) &&
                         quic::IdlePast(t0 + 2 * NGTCP2_SECONDS, t0, grace) &&
                         !quic::IdlePast(t0 + 4 * NGTCP2_SECONDS, t0, grace);
  const bool keep_implicit = quic::KeepAfterPvFail(true) && !quic::KeepAfterPvFail(false);
  if (!torn || !same || !held || !idle_math || !keep_implicit) {
    std::cerr << "hysteria2 migrate self-check failed\n";
    return false;
  }
  return true;
}

namespace {
struct ScopedStderrMute {
  // sink_ 要先于 orig_ 构造：初始化 orig_ 时已经要用 sink_.rdbuf()。
  std::ostringstream sink_;
  std::streambuf* orig_;
  ScopedStderrMute() : orig_(std::cerr.rdbuf(sink_.rdbuf())) {}
  ~ScopedStderrMute() { std::cerr.rdbuf(orig_); }
};
}  // namespace

struct MuxBoot {
  MuxBoot() {
#if defined(_WIN32)
    net::SocketRuntime runtime;
#endif
    log::SetBootQuiet(true);
    ScopedStderrMute mute;
    const bool ok = MuxCheck() && ResetCheck() && PoolCheck() && MigrateCheck();
    log::SetBootQuiet(false);
    if (!ok) {
      std::cerr.rdbuf(mute.orig_);
      std::cerr << mute.sink_.str();
    }
  }
};

const MuxBoot kMuxBoot;

}  // namespace hy2
}  // namespace pcli
