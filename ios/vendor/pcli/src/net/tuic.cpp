#include "pcli/net/tuic.hpp"
#include "pcli/log.hpp"

#include "pcli/net/quic_conn.hpp"
#include "pcli/net/quic_pool.hpp"
#include "pcli/protocol/tuic.hpp"

#include "pcli/net/socket.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <map>
#include <new>
#include <sstream>
#include <vector>

namespace pcli {
namespace tuic {

/// 单条服务端单向流（一个 UDP 包）字节上限。
const std::size_t kUniRxCap = 8192;
/// quic 模式待发/在途单向流上限，超出按 UDP 语义丢包。Dissociate 不计入。
const std::size_t kUniTxCap = 256;
/// 每个 UDP 关联最多暂存的下行包。
const std::size_t kInDgMax = 64;
/// quic 模式通告给对端的单向流并发。关一条服务端单向流后再补 1。
const std::uint64_t kPeerUniStreams = 100;
// glitch 限速不再在这里设：quic::Opts 缺省就是 kGlitchBurstBulk / kGlitchRateBulk。
// quic 模式每个 UDP 包一条服务端单向流，重传、重复 FIN、已关流上的 MAX_STREAM_DATA
// 都记 glitch；native 的大下载重复 STREAM 数据同样记，两种模式都要大值。
/// quic 模式 QUIC PING 间隔。TUIC Heartbeat 不走单向流（EAimTY 1.0.0 会拆连接），也不发数据报。
const ngtcp2_duration kQuicKeepAlive = 3 * NGTCP2_SECONDS;
/// native 的 QUIC keep-alive。应用层心跳另走数据报。
const ngtcp2_duration kNativeKeepAlive = 2 * NGTCP2_SECONDS;
/// native 应用层心跳间隔。
const ngtcp2_tstamp kHeartbeatNs = 3 * NGTCP2_SECONDS;

/// 本端单向流：quic 模式的一个 UDP 包，或一条 Dissociate。
struct UniPipe {
  quic::Pipe p;
  /// 控制命令（Dissociate）。不计入 quic 模式 UDP 单向流 256 上限，队列满也不丢。
  bool ctrl;
  UniPipe() : ctrl(false) { p.app = false; }
};

struct Flow {
  quic::Pipe tcp;
  std::string target_host;
  std::uint16_t target_port;
  bool udp_mode;
  bool connect_sent;
  bool ready;
  bool failed;
  bool orphan;
  std::uint16_t assoc_id;
  std::size_t in_at;
  std::vector<std::vector<std::uint8_t> > in_dg;
  std::vector<std::vector<std::uint8_t> > early_dg;
  std::vector<std::vector<std::uint8_t> > parts;
  std::uint16_t asm_pid;
  std::uint8_t asm_count;
  std::uint8_t asm_got;
  /// 曾经 ready 或真正发出过 UDP 包。FailFlow 会清掉 ready，回收仍靠这个发 Dissociate。
  bool announced;
  Flow()
      : target_port(0),
        udp_mode(false),
        connect_sent(false),
        ready(false),
        failed(false),
        orphan(false),
        assoc_id(0),
        in_at(0),
        asm_pid(0),
        asm_count(0),
        asm_got(0),
        announced(false) {}
};

struct Session;

bool Progress(Session* s);
void FailFlow(Session* s, Flow* flow);
Flow* FlowOfPipe(Session* s, const quic::Pipe* pipe);
void TakeUniData(Session* s, std::int64_t id, const std::uint8_t* data, std::size_t datalen,
                 bool fin);
void TakePacket(Session* s, const std::uint8_t* data, std::size_t datalen);
int DriveSession(Session* s);
int LiveOn(const Session* s);
void FreeFlows(Session* s);
int HeartbeatWaitMs(const Session* s);

/// 一条 TUIC QUIC：核心连接 + exporter 认证 + Connect 流 + UDP 关联。
struct Session : public quic::PoolSess {
  Cfg key;
  std::uint8_t uuid[16];
  /// 认证命令的单向流。
  quic::Pipe auth;
  bool auth_sent;
  bool up_logged;
  std::vector<Flow*> flows;
  /// 单向流发送队列：quic 模式每个 UDP 包一条；两种模式的 Dissociate。
  std::vector<UniPipe*> uni_tx;
  /// quic 模式下行：服务端单向流按 id 攒字节，FIN 时整包解析。
  std::map<std::int64_t, std::vector<std::uint8_t> > uni_rx;
  std::uint16_t pkt_id;
  std::uint16_t next_assoc;
  ngtcp2_tstamp last_hb_ns;
  std::uint64_t dg_drop_oversize;   ///< 需要超过 16 片而丢弃的内层包
  std::uint64_t udp_dissociate_tx;  ///< 已排队的 Dissociate（本连接，重连不继承）
  /// 服务端单向流收齐、且不是 2 字节心跳时加一，再交给 TakePacket。数据报不计。
  std::uint64_t udp_stream_rx;
  /**
   * quic 模式两项之和，native 不加：
   * (1) 非控制的单向流已达 kUniTxCap 而丢掉的 UDP 包；
   * (2) TendUni 里 ngtcp2_conn_open_uni_stream 返回 STREAM_ID_BLOCKED 的次数。
   * 同一轮只试第一条还没开的流，所以一次重试计 1，不是每条等待中的包各计 1。
   */
  std::uint64_t udp_stream_blocked;
  Session()
      : auth_sent(false),
        up_logged(false),
        pkt_id(0),
        next_assoc(1),
        last_hb_ns(0),
        dg_drop_oversize(0),
        udp_dissociate_tx(0),
        udp_stream_rx(0),
        udp_stream_blocked(0) {
    std::memset(uuid, 0, sizeof(uuid));
    auth.app = false;
  }
  ~Session() { tuic::FreeFlows(this); }

  bool QuicMode() const { return key.udp_mode == protocol::kTuicUdpQuic; }

  const quic::PeerCfg& Key() const { return key; }
  quic::PeerCfg& Key() { return key; }
  int DriveSess() { return DriveSession(this); }
  int LiveFlows() const { return LiveOn(this); }
  void FreeFlows() { tuic::FreeFlows(this); }

  bool Progress(quic::Conn*) { return tuic::Progress(this); }
  int OnStreamData(quic::Conn*, const quic::StreamData& in, std::size_t* used) {
    TakeUniData(this, in.id, in.data, in.n, in.fin);
    *used = in.n;
    return 0;
  }
  void OnStreamClose(quic::Conn* c, std::int64_t id, quic::Pipe*, std::uint64_t) {
    uni_rx.erase(id);
    if ((id & 0x3) == 0x3 && c->conn != 0) {
      // ngtcp2 不自动补对端流额度：服务端单向流关一条补一条，并发维持在初始额度。
      ngtcp2_conn_extend_max_streams_uni(c->conn, 1);
    }
  }
  bool OnDatagram(quic::Conn*, const std::uint8_t* data, std::size_t n) {
    // native 的 Packet，以及 quic 模式对端仍把 Packet 放进数据报时，都走 TakePacket。
    if (n == 2 && data[0] == protocol::kTuicVer && data[1] == protocol::kTuicHeartbeat) {
      return true;
    }
    TakePacket(this, data, n);
    return true;
  }
  void OnPipeFail(quic::Conn* c, quic::Pipe* pipe, const char*) {
    Flow* f = FlowOfPipe(this, pipe);
    if (f != 0) {
      FailFlow(this, f);
    } else {
      quic::FailPipe(c, pipe);
    }
  }
  int WaitHintMs(const quic::Conn*) const { return HeartbeatWaitMs(this); }

 private:
  Session(const Session&);
  Session& operator=(const Session&);
};

Flow* FindAssoc(Session* s, std::uint16_t assoc) {
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    Flow* f = s->flows[i];
    if (f != 0 && f->udp_mode && f->assoc_id == assoc) {
      return f;
    }
  }
  return 0;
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
  // ready 马上会被清掉。UDP 回收在 DropFlow，这里先记住服务端可能已经有这个 assoc。
  if (flow->udp_mode && flow->ready) {
    flow->announced = true;
  }
  flow->failed = true;
  flow->ready = false;
  quic::FailPipe(&s->q, &flow->tcp);
}

/// 未认证、已死、正在关时不发。新会话不继承旧 assoc。
bool CanDissociate(const Session* s) { return quic::Usable(&s->q) && s->q.ready; }

/// 占 256 上限的 UDP 包单向流。ctrl（Dissociate）不算。
std::size_t UdpUniQueued(const Session* s) {
  std::size_t n = 0;
  for (std::size_t i = 0; i < s->uni_tx.size(); ++i) {
    const UniPipe* p = s->uni_tx[i];
    if (p != 0 && !p->ctrl) {
      ++n;
    }
  }
  return n;
}

/**
 * @brief 回收已关闭的单向流，并按对端额度给还没开的管道分配流号。
 * 额度不够时管道留在队列里，对端补额度的包到了下一轮 Progress 再开。
 * quic 模式把这一次 STREAM_ID_BLOCKED 计入 udp_stream_blocked。
 * @return 没有因为额度停住时返回 true。连接没有了也返回 false。
 */
bool TendUni(Session* s) {
  std::size_t keep = 0;
  for (std::size_t i = 0; i < s->uni_tx.size(); ++i) {
    UniPipe* p = s->uni_tx[i];
    if (p == 0) {
      continue;
    }
    if (p->p.closed || (p->p.fin_done && p->p.tx.Empty())) {
      quic::Detach(&s->q, &p->p);
      delete p;
      continue;
    }
    s->uni_tx[keep++] = p;
  }
  s->uni_tx.resize(keep);
  if (s->q.conn == 0 || s->q.dead) {
    return false;
  }
  for (std::size_t i = 0; i < s->uni_tx.size(); ++i) {
    UniPipe* p = s->uni_tx[i];
    if (p->p.id >= 0) {
      continue;
    }
    std::int64_t id = -1;
    const int rv = ngtcp2_conn_open_uni_stream(s->q.conn, &id, 0);
    if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
      if (s->QuicMode()) {
        ++s->udp_stream_blocked;
      }
      return false;
    }
    if (rv != 0) {
      return false;
    }
    p->p.id = id;
    quic::Attach(&s->q, &p->p);
    quic::NoteAppTx(&s->q);
  }
  return true;
}

/// 新排了单向流：握手后马上开流，免得等下一轮 Drive。
void PushUni(Session* s, UniPipe* pipe) {
  s->uni_tx.push_back(pipe);
  if (s->q.hs_done) {
    TendUni(s);
  }
}

/**
 * @brief 把 Dissociate 排进 uni_tx，按流额度开单向流并带 FIN。
 * 不占 quic 模式 UDP 的 256 上限，额度不够就留在队列里，不静默丢掉。
 */
void QueueDissociate(Session* s, std::uint16_t assoc) {
  if (!CanDissociate(s)) {
    return;
  }
  std::vector<std::uint8_t> frame;
  if (!protocol::TuicEncodeDissociate(assoc, &frame) || frame.size() != 4) {
    return;
  }
  UniPipe* pipe = new (std::nothrow) UniPipe();
  if (pipe == 0) {
    return;
  }
  pipe->ctrl = true;
  pipe->p.tx.Assign(&frame[0], frame.size());
  pipe->p.fin_local = true;
  ++s->udp_dissociate_tx;
  PushUni(s, pipe);
}

/// 活连接上回收已向服务端亮过相的 UDP 流时，先排队 Dissociate 再摘掉。
void NoteDissociate(Session* s, Flow* flow) {
  if (s == 0 || flow == 0 || !flow->udp_mode) {
    return;
  }
  if (!flow->ready && !flow->announced) {
    return;
  }
  const std::uint16_t assoc = flow->assoc_id;
  flow->announced = false;
  flow->ready = false;
  QueueDissociate(s, assoc);
}

void DropFlow(Session* s, Flow* flow) {
  if (s == 0 || flow == 0) {
    return;
  }
  // 先入队再从 flows 摘掉，分配器在这一拍仍能看见这个 id。
  NoteDissociate(s, flow);
  if (!flow->udp_mode) {
    quic::Detach(&s->q, &flow->tcp);
  }
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    if (s->flows[i] == flow) {
      s->flows.erase(s->flows.begin() + static_cast<std::ptrdiff_t>(i));
      break;
    }
  }
  delete flow;
}

/// 连接已经拆掉或即将删除。只释放本地对象，不补 Dissociate。
void FreeFlows(Session* s) {
  if (s == 0) {
    return;
  }
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    delete s->flows[i];
  }
  s->flows.clear();
  for (std::size_t i = 0; i < s->uni_tx.size(); ++i) {
    delete s->uni_tx[i];
  }
  s->uni_tx.clear();
  s->uni_rx.clear();
  s->q.pipes.clear();
}

/**
 * @brief 收服务端发起的单向流（quic 模式 UDP 回包），FIN 时按 Packet 命令解析。
 * @param s 会话。
 * @param id 流 id，只收服务端单向流（id & 3 == 3）。
 * @param data 本段数据。
 * @param datalen 本段长度。
 * @param fin 对端是否已 FIN。
 */
void TakeUniData(Session* s, std::int64_t id, const std::uint8_t* data, std::size_t datalen,
                 bool fin) {
  if ((id & 0x3) != 0x3) {
    return;
  }
  std::vector<std::uint8_t>& buf = s->uni_rx[id];
  if (buf.size() + datalen > kUniRxCap) {
    s->uni_rx.erase(id);
    return;
  }
  if (data != 0 && datalen > 0) {
    buf.insert(buf.end(), data, data + datalen);
  }
  if (!fin) {
    return;
  }
  std::vector<std::uint8_t> whole;
  whole.swap(buf);
  s->uni_rx.erase(id);
  if (whole.empty()) {
    return;
  }
  // 对端若把心跳放在单向流上，丢掉，不计 udp_stream_rx。本端 quic 模式不发这条命令。
  if (whole.size() == 2 && whole[0] == protocol::kTuicVer &&
      whole[1] == protocol::kTuicHeartbeat) {
    return;
  }
  ++s->udp_stream_rx;
  TakePacket(s, &whole[0], whole.size());
}

/**
 * @brief 解析一条 Packet 命令（数据报或服务端单向流）并按 assoc 投递/重组。
 * @param s 会话。
 * @param data 整条命令。
 * @param datalen 长度。
 */
void TakePacket(Session* s, const std::uint8_t* data, std::size_t datalen) {
  protocol::TuicPktHdr hdr;
  const std::uint8_t* payload = 0;
  std::size_t used = 0;
  if (!protocol::TuicDecodePacket(data, datalen, &hdr, &payload, &used) || used != datalen) {
    return;
  }
  if (hdr.frag_total > 1 && hdr.frag_total <= 16 && hdr.frag_id < hdr.frag_total) {
    ++s->q.dg_rx_frag;
  }
  Flow* flow = FindAssoc(s, hdr.assoc_id);
  if (flow == 0 || flow->in_dg.size() - flow->in_at >= kInDgMax) {
    return;
  }
  if (hdr.frag_total == 1 && hdr.frag_id == 0 && payload != 0) {
    flow->in_dg.push_back(std::vector<std::uint8_t>(payload, payload + hdr.size));
    return;
  }
  if (hdr.frag_total == 0 || hdr.frag_id >= hdr.frag_total || hdr.frag_total > 16) {
    return;
  }
  if (flow->asm_pid != hdr.pkt_id || flow->asm_count != hdr.frag_total) {
    flow->parts.assign(hdr.frag_total, std::vector<std::uint8_t>());
    flow->asm_pid = hdr.pkt_id;
    flow->asm_count = hdr.frag_total;
    flow->asm_got = 0;
  }
  if (flow->parts[hdr.frag_id].empty()) {
    flow->parts[hdr.frag_id].assign(payload, payload + hdr.size);
    ++flow->asm_got;
  }
  if (flow->asm_got == flow->asm_count) {
    std::vector<std::uint8_t> full;
    for (std::uint8_t i = 0; i < flow->asm_count; ++i) {
      full.insert(full.end(), flow->parts[i].begin(), flow->parts[i].end());
    }
    flow->in_dg.push_back(full);
    flow->parts.clear();
    flow->asm_got = 0;
  }
}

/// 发认证命令（TLS exporter：label=UUID，context=口令）。-1 失败，0 流号暂时用完，1 已发。
int SendAuth(Session* s) {
  if (s->auth_sent) {
    return 1;
  }
  std::uint8_t token[32];
  std::memset(token, 0, sizeof(token));
  ptls_iovec_t label = ptls_iovec_init(s->uuid, 16);
  ptls_iovec_t ctx = ptls_iovec_init(
      s->key.password.empty() ? reinterpret_cast<const void*>("") : s->key.password.data(),
      s->key.password.size());
  if (s->q.cptls.ptls == 0 ||
      ptls_export_secret_vec(s->q.cptls.ptls, token, sizeof(token), label, ctx, 0) != 0) {
    PCLI_LOG_WARN << "tuic export token failed";
    return -1;
  }
  std::vector<std::uint8_t> frame;
  if (!protocol::TuicEncodeAuth(s->uuid, token, &frame)) {
    return -1;
  }
  std::int64_t id = -1;
  const int rv = ngtcp2_conn_open_uni_stream(s->q.conn, &id, 0);
  if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
    return 0;
  }
  if (rv != 0) {
    return -1;
  }
  s->auth.id = id;
  s->auth.tx.Assign(&frame[0], frame.size());
  s->auth.fin_local = true;
  s->auth_sent = true;
  quic::Attach(&s->q, &s->auth);
  quic::NoteAppTx(&s->q);
  return 1;
}

protocol::TuicTarget MakeTarget(const Flow* flow) {
  protocol::TuicTarget t;
  if (flow == 0) {
    return t;
  }
  t.port = flow->target_port;
  unsigned a = 0;
  unsigned b = 0;
  unsigned c = 0;
  unsigned d = 0;
  char junk = 0;
  if (std::sscanf(flow->target_host.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &junk) == 4 &&
      a <= 255 && b <= 255 && c <= 255 && d <= 255) {
    const std::uint8_t raw[4] = {static_cast<std::uint8_t>(a), static_cast<std::uint8_t>(b),
                                 static_cast<std::uint8_t>(c), static_cast<std::uint8_t>(d)};
    std::uint32_t be = 0;
    std::memcpy(&be, raw, 4);
    t.be_addr = be;
  } else {
    t.domain = flow->target_host;
  }
  return t;
}

/// 开 Connect 流。TUIC 没有应答，发出即 ready。流号用完时等下一轮。
bool SendConnect(Session* s, Flow* flow) {
  if (flow == 0 || flow->udp_mode || flow->connect_sent || flow->tcp.id >= 0) {
    return true;
  }
  std::vector<std::uint8_t> frame;
  if (!protocol::TuicEncodeConnect(MakeTarget(flow), &frame)) {
    return false;
  }
  std::int64_t id = -1;
  const int rv = ngtcp2_conn_open_bidi_stream(s->q.conn, &id, 0);
  if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
    return true;
  }
  if (rv != 0) {
    return false;
  }
  flow->tcp.id = id;
  flow->tcp.tx.Assign(&frame[0], frame.size());
  flow->connect_sent = true;
  flow->ready = true;
  quic::Attach(&s->q, &flow->tcp);
  ngtcp2_conn_extend_max_stream_offset(s->q.conn, id, quic::kRxStreamWin);
  quic::NoteAppTx(&s->q);
  return true;
}

/// frag_id==0 的 Packet 头长度（含地址）。IPv4 为 17，域名为 14+域名长度。
std::size_t PktHdrLen(const protocol::TuicTarget& addr) {
  if (!addr.domain.empty()) {
    return 14 + addr.domain.size();
  }
  return 17;
}

/// native 分片入参。pkt_id 已在整包探测时分配。
struct NativeUdp {
  Flow* flow;
  const std::uint8_t* data;
  std::size_t n;
  std::uint16_t pkt_id;
};

/**
 * @brief 把装不进一个数据报的 native UDP 包拆成最多 16 片。
 * 每片载荷 = 数据报预算减去带地址的 Packet 头。超过 16 片则丢弃并计数。
 * @return 编码失败返回 false；丢弃或入队返回 true。
 */
bool EnqueueFrags(Session* s, const NativeUdp& in) {
  const protocol::TuicTarget addr = MakeTarget(in.flow);
  const std::size_t room = quic::DgPktRoom(&s->q);
  const std::size_t hdr = PktHdrLen(addr);
  const std::size_t budget = hdr < room ? room - hdr : 0;
  if (budget == 0 || in.n == 0) {
    ++s->dg_drop_oversize;
    return true;
  }
  const std::size_t count = (in.n + budget - 1) / budget;
  if (count > 16) {
    ++s->dg_drop_oversize;
    return true;
  }
  const std::uint8_t total = static_cast<std::uint8_t>(count);
  std::vector<std::vector<std::uint8_t> > frames;
  std::size_t off = 0;
  for (std::uint8_t i = 0; i < total; ++i) {
    const std::size_t len = (off + budget > in.n) ? (in.n - off) : budget;
    protocol::TuicPktHdr part;
    part.assoc_id = in.flow->assoc_id;
    part.pkt_id = in.pkt_id;
    part.frag_total = total;
    part.frag_id = i;
    part.size = static_cast<std::uint16_t>(len);
    if (i == 0) {
      part.addr = addr;
    }
    std::vector<std::uint8_t> frame;
    if (!protocol::TuicEncodePacket(part, in.data + off, len, &frame)) {
      return false;
    }
    if (frame.size() > room) {
      ++s->dg_drop_oversize;
      return true;
    }
    frames.push_back(frame);
    off += len;
  }
  if (total > 1) {
    s->q.dg_tx_frag += total;
  }
  in.flow->announced = true;
  for (std::size_t i = 0; i < frames.size(); ++i) {
    quic::QueueDatagram(&s->q, &frames[i]);
  }
  return true;
}

/**
 * @brief 把 UDP 包排进发送：quic 模式每包一条单向流（不分片），native 走数据报（超长分片）。
 * @return 编码失败返回 false；队列满或过大按 UDP 语义静默丢弃并返回 true。
 */
bool QueueUdp(Session* s, Flow* flow, const std::uint8_t* data, std::size_t n) {
  if (flow == 0 || n == 0 || n > 4096) {
    return false;
  }
  std::vector<std::uint8_t> probe;
  protocol::TuicPktHdr hdr;
  hdr.assoc_id = flow->assoc_id;
  hdr.pkt_id = ++s->pkt_id;
  hdr.frag_total = 1;
  hdr.frag_id = 0;
  hdr.size = static_cast<std::uint16_t>(n);
  hdr.addr = MakeTarget(flow);
  if (!protocol::TuicEncodePacket(hdr, data, n, &probe)) {
    return false;
  }
  if (s->QuicMode()) {
    if (UdpUniQueued(s) >= kUniTxCap) {
      ++s->udp_stream_blocked;
      return true;
    }
    UniPipe* pipe = new (std::nothrow) UniPipe();
    if (pipe == 0) {
      return true;
    }
    pipe->p.tx.Assign(&probe[0], probe.size());
    pipe->p.fin_local = true;
    flow->announced = true;
    PushUni(s, pipe);
    return true;
  }
  if (quic::DgBacklog(&s->q) >= quic::kOutDgMax) {
    ++s->q.dg_drop;
    return true;
  }
  if (probe.size() <= quic::DgPktRoom(&s->q)) {
    quic::QueueDatagram(&s->q, &probe);
    flow->announced = true;
    return true;
  }
  NativeUdp in;
  in.flow = flow;
  in.data = data;
  in.n = n;
  in.pkt_id = hdr.pkt_id;
  return EnqueueFrags(s, in);
}

/// native：认证后每 3 秒一个心跳数据报。quic 模式只靠 QUIC PING。
void MaybeHeartbeat(Session* s) {
  if (!s->q.ready || s->QuicMode()) {
    return;
  }
  const ngtcp2_tstamp now = quic::NowNs();
  if (s->last_hb_ns != 0 && now < s->last_hb_ns + kHeartbeatNs) {
    return;
  }
  std::vector<std::uint8_t> hb;
  s->last_hb_ns = now;
  if (!protocol::TuicEncodeHeartbeat(&hb) || hb.empty()) {
    return;
  }
  quic::QueueDatagram(&s->q, &hb);
}

int HeartbeatWaitMs(const Session* s) {
  if (!s->q.ready || s->QuicMode() || s->last_hb_ns == 0) {
    return -1;
  }
  const ngtcp2_tstamp now = quic::NowNs();
  const ngtcp2_tstamp due = s->last_hb_ns + kHeartbeatNs;
  return now >= due ? 0 : static_cast<int>((due - now + NGTCP2_MILLISECONDS - 1) /
                                           NGTCP2_MILLISECONDS);
}

bool ProgressFlow(Session* s, Flow* flow) {
  if (flow == 0 || flow->ready || flow->failed) {
    return true;
  }
  if (flow->udp_mode) {
    flow->ready = true;
    flow->announced = true;
    for (std::size_t i = 0; i < flow->early_dg.size(); ++i) {
      if (!flow->early_dg[i].empty() &&
          !QueueUdp(s, flow, &flow->early_dg[i][0], flow->early_dg[i].size())) {
        FailFlow(s, flow);
        return true;
      }
    }
    flow->early_dg.clear();
    return true;
  }
  if (!SendConnect(s, flow)) {
    FailFlow(s, flow);
  }
  return true;
}

bool Progress(Session* s) {
  if (!s->q.hs_done) {
    return true;
  }
  if (!s->q.ready) {
    const int a = SendAuth(s);
    if (a <= 0) {
      return a == 0;
    }
    s->q.ready = true;
    s->last_hb_ns = quic::NowNs();
  }
  TendUni(s);
  MaybeHeartbeat(s);
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    if (!ProgressFlow(s, s->flows[i])) {
      return false;
    }
  }
  return true;
}

bool OpenImpl(Session* s, const Cfg& cfg, mpq::Tunnel* tun) {
  if (!protocol::TuicCodecOk() || cfg.uuid.empty() || cfg.password.empty() || cfg.port == 0 ||
      cfg.server_be == 0) {
    return false;
  }
  if (!protocol::TuicParseUuid(cfg.uuid, s->uuid)) {
    return false;
  }
  s->key = cfg;
  s->slot = cfg.slot;
  quic::Opts o;
  o.tag = "tuic";
  o.alpn = cfg.alpn.empty() ? std::string("tuic") : cfg.alpn;
  o.sni = cfg.sni;
  o.ca_file = cfg.ca_file;
  o.egress = cfg.egress;
  o.insecure = cfg.insecure;
  o.server_be = cfg.server_be;
  o.port = cfg.port;
  o.mpq = cfg.mpq;
  o.mpq_upstream = cfg.mpq_upstream;
  o.mpq_tun = tun;
  o.pkt_cap = quic::kPktMax;
  o.exporter = true;
  if (cfg.udp_mode == protocol::kTuicUdpQuic) {
    // 不收 DATAGRAM（RFC 9221：0 表示不支持）。对端单向流额度显式给到 kPeerUniStreams。
    o.no_datagram = true;
    o.peer_uni = kPeerUniStreams;
    o.keep_alive = kQuicKeepAlive;
  } else {
    o.keep_alive = kNativeKeepAlive;
  }
  return quic::Open(&s->q, o, s);
}

/**
 * @brief 分配一个没被本连接上仍活着的 UDP 流占用的 assoc_id。
 * 从 next_assoc 起最多转一圈（65535 个）。0 不用。全占满则失败。
 * Dissociate 已经入队的 id 不再算活的：同一类单向流按队列顺序先发 Dissociate。
 */
bool TakeAssoc(Session* s, std::uint16_t* id) {
  for (int n = 0; n < 65535; ++n) {
    std::uint16_t cand = s->next_assoc;
    if (cand == 0) {
      cand = 1;
    }
    std::uint16_t nxt = static_cast<std::uint16_t>(cand + 1);
    if (nxt == 0) {
      nxt = 1;
    }
    s->next_assoc = nxt;
    if (FindAssoc(s, cand) == 0) {
      *id = cand;
      return true;
    }
  }
  return false;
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
  flow->target_host = host;
  flow->target_port = port;
  if (udp) {
    std::uint16_t id = 0;
    if (!TakeAssoc(s, &id)) {
      delete flow;
      return 0;
    }
    flow->assoc_id = id;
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
    if (!f->failed) {
      FailFlow(s, f);
    }
    DropFlow(s, f);
  }
}

/// 还占着 assoc 的 UDP 流（未失败、未孤儿）。
int UdpAssocActive(const Session* s) {
  int n = 0;
  for (std::size_t i = 0; i < s->flows.size(); ++i) {
    const Flow* f = s->flows[i];
    if (f != 0 && f->udp_mode && !f->failed && !f->orphan) {
      ++n;
    }
  }
  return n;
}

/// 驱动一条会话。-1 已拆，0 未认证，1 可以转发。
int DriveSession(Session* s) {
  if (s == 0 || s->q.dead || s->q.conn == 0) {
    return -1;
  }
  const int rc = quic::Drive(&s->q);
  if (rc < 0) {
    if (s->key.conns > 1) {
      PCLI_LOG_WARN << "tuic conn[" << s->slot << "] down reason="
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
      PCLI_LOG_INFO << "tuic conn[" << s->slot << "] up port=" << s->key.port;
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

Cfg::Cfg() : udp_mode(0) {}

quic::PeerCfg* Cfg::Clone() const { return new (std::nothrow) Cfg(*this); }

bool Cfg::SameProto(const quic::PeerCfg& o) const {
  const Cfg& b = static_cast<const Cfg&>(o);
  return uuid == b.uuid && password == b.password && alpn == b.alpn && udp_mode == b.udp_mode;
}

Link::Link() : sess_(0), flow_(0), owned_(false) {}

Link::~Link() {
  if (sess_ == 0) {
    return;
  }
  if (flow_ != 0) {
    if (!sess_->q.dead) {
      // 应用不会再读：没读的 rx 还给流窗口，再 RESET 摘掉。UDP 在 DropFlow 里补 Dissociate。
      if (!flow_->udp_mode) {
        const std::size_t live = quic::Live(flow_->tcp.rx, flow_->tcp.rx_off);
        if (live > 0) {
          quic::CreditStreamRx(&sess_->q, flow_->tcp.id, live);
          flow_->tcp.rx.clear();
          flow_->tcp.rx_off = 0;
        }
      }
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
  return !flow_->udp_mode && PeerFin();
}

void Link::ShutdownWrite() {
  if (flow_ != 0 && sess_ != 0) {
    flow_->tcp.fin_local = true;
    quic::NoteAppTx(&sess_->q);
  }
}

int Link::SendDatagram(const std::uint8_t* data, std::size_t n) {
  if (flow_ != 0 && flow_->failed) {
    return -1;
  }
  if (sess_ == 0 || flow_ == 0 || !flow_->udp_mode || data == 0 || n == 0) {
    return 0;
  }
  if (!flow_->ready) {
    if (flow_->early_dg.size() >= 32) {
      return 0;
    }
    flow_->early_dg.push_back(std::vector<std::uint8_t>(data, data + n));
    sess_->q.bytes_up += n;
    return 1;
  }
  if (!QueueUdp(sess_, flow_, data, n)) {
    return 0;
  }
  sess_->q.bytes_up += n;
  quic::NoteAppTx(&sess_->q);
  return 1;
}

int Link::RecvDatagram(std::uint8_t* data, std::size_t cap) {
  if (flow_ == 0 || data == 0 || flow_->in_at >= flow_->in_dg.size()) {
    return 0;
  }
  const std::vector<std::uint8_t>& pkt = flow_->in_dg[flow_->in_at];
  if (pkt.empty() || pkt.size() > cap) {
    ++flow_->in_at;
    NoteIn(flow_);
    return -1;
  }
  std::memcpy(data, &pkt[0], pkt.size());
  const int n = static_cast<int>(pkt.size());
  ++flow_->in_at;
  NoteIn(flow_);
  if (sess_ != 0) {
    sess_->q.bytes_down += static_cast<std::uint64_t>(n);
  }
  return n;
}

/// 槽配置：只有公共部分（端口、槽号）。
Cfg MakeSlotCfg(const Cfg& base, int i) {
  Cfg c = base;
  quic::ToSlot(&c, i);
  return c;
}

/// 给通用连接池开 TUIC 会话。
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
      dg_tx(0),
      dg_rx(0),
      dg_tx_frag(0),
      dg_rx_frag(0),
      dg_drop_oversize(0),
      udp_dissociate_tx(0),
      udp_assoc_active(0),
      udp_stream_rx(0),
      udp_stream_blocked(0),
      mpq(0) {}

void FillOneSnap(SlotSnap* snap, Session* s, int reconnects, std::uint16_t port) {
  *snap = SlotSnap();
  snap->port = port;
  snap->reconnects = reconnects;
  if (s == 0) {
    return;
  }
  snap->udp_dissociate_tx = s->udp_dissociate_tx;
  snap->udp_assoc_active = UdpAssocActive(s);
  snap->udp_stream_rx = s->udp_stream_rx;
  snap->udp_stream_blocked = s->udp_stream_blocked;
  if (s->q.dead) {
    snap->state = "down";
    return;
  }
  snap->state = s->q.ready ? "authed" : "connecting";
  snap->mpq = quic::TunnelOf(&s->q);
  snap->bytes_up = s->q.bytes_up;
  snap->bytes_down = s->q.bytes_down;
  snap->dg_lost = s->q.dg_lost;
  snap->dg_tx = s->q.dg_tx;
  snap->dg_rx = s->q.dg_rx;
  snap->dg_tx_frag = s->q.dg_tx_frag;
  snap->dg_rx_frag = s->q.dg_rx_frag;
  snap->dg_drop_oversize = s->dg_drop_oversize;
  snap->path_mtu = quic::PathMtu(&s->q);
  for (std::size_t f = 0; f < s->flows.size(); ++f) {
    const Flow* flow = s->flows[f];
    if (flow == 0 || flow->failed || flow->orphan) {
      continue;
    }
    if (flow->udp_mode) {
      ++snap->udp_sessions;
    } else {
      ++snap->streams;
    }
  }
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
    char buf[1280];
    const int n = std::snprintf(
        buf, sizeof(buf),
        "{\"port\":%u,\"state\":\"%s\",\"rtt\":%llu,\"cwnd\":%llu,"
        "\"bytes_up\":%llu,\"bytes_down\":%llu,\"streams\":%d,\"udp_sessions\":%d,"
        "\"reconnects\":%d,\"path_mtu\":%u,\"dg_lost\":%llu,\"dg_tx\":%llu,\"dg_rx\":%llu,"
        "\"dg_tx_frag\":%llu,\"dg_rx_frag\":%llu,\"dg_drop_oversize\":%llu,"
        "\"udp_dissociate_tx\":%llu,\"udp_assoc_active\":%d,"
        "\"udp_stream_rx\":%llu,\"udp_stream_blocked\":%llu}",
        static_cast<unsigned>(snaps[i].port), snaps[i].state != 0 ? snaps[i].state : "idle",
        static_cast<unsigned long long>(snaps[i].rtt_us),
        static_cast<unsigned long long>(snaps[i].cwnd),
        static_cast<unsigned long long>(snaps[i].bytes_up),
        static_cast<unsigned long long>(snaps[i].bytes_down), snaps[i].streams,
        snaps[i].udp_sessions, snaps[i].reconnects,
        static_cast<unsigned>(snaps[i].path_mtu),
        static_cast<unsigned long long>(snaps[i].dg_lost),
        static_cast<unsigned long long>(snaps[i].dg_tx),
        static_cast<unsigned long long>(snaps[i].dg_rx),
        static_cast<unsigned long long>(snaps[i].dg_tx_frag),
        static_cast<unsigned long long>(snaps[i].dg_rx_frag),
        static_cast<unsigned long long>(snaps[i].dg_drop_oversize),
        static_cast<unsigned long long>(snaps[i].udp_dissociate_tx), snaps[i].udp_assoc_active,
        static_cast<unsigned long long>(snaps[i].udp_stream_rx),
        static_cast<unsigned long long>(snaps[i].udp_stream_blocked));
    if (n > 0 && static_cast<std::size_t>(n) < sizeof(buf)) {
      out.append(buf, static_cast<std::size_t>(n));
#if defined(PCLI_HAS_MPQUIC)
      if (snaps[i].mpq != 0) {
        out.erase(out.size() - 1);
        out += ",\"mpq\":" + mpq::TunnelJson(*snaps[i].mpq) + "}";
      }
#endif
    }
  }
  out += "]";
  return out;
}

Cfg LoopCfg() {
  Cfg cfg;
  cfg.uuid = "00000000-0000-0000-0000-000000000000";
  cfg.password = "mux-check";
  cfg.insecure = true;
  cfg.server_be = htonl(INADDR_LOOPBACK);
  cfg.port = 1;
  return cfg;
}

/// 自检里假装握手、认证都完成了。
void FakeAuthed(Session* s) {
  s->q.hs_done = true;
  s->q.ready = true;
  s->q.hs_logged = true;
  s->q.ready_logged = true;
  s->q.pmtu_seen = 65535;
  s->up_logged = true;
  s->q.last_prog_ns = quic::NowNs();
  s->q.last_rx_ns = s->q.last_prog_ns;
}

bool IsolateCheck(Link* a, Link* b) {
  if (a == 0 || b == 0 || a->sess_ == 0 || a->flow_ == 0 || b->flow_ == 0) {
    return false;
  }
  Session* s = a->sess_;
  // 写失败只拆这一条流。
  quic::AbsorbStreamWrite(&s->q, &a->flow_->tcp, NGTCP2_ERR_STREAM_SHUT_WR);
  if (!a->flow_->failed || b->flow_->failed || s->q.dead) {
    return false;
  }
  s->q.hs_done = true;
  s->q.out_dg.push_back(std::vector<std::uint8_t>(1, 0));
  s->q.out_at = 0;
  if (!quic::AbsorbDatagramWrite(&s->q, NGTCP2_ERR_INVALID_ARGUMENT) || s->q.out_at != 1 ||
      s->q.dead) {
    return false;
  }
  if (!quic::AbsorbDatagramWrite(&s->q, NGTCP2_ERR_INVALID_STATE) || !s->q.out_dg.empty() ||
      s->q.dead) {
    return false;
  }
  return a->Fd() == b->Fd();
}

bool PoolCheck() {
  Cfg cfg = LoopCfg();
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
    FakeAuthed(b->sess_);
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
  const Cfg one = LoopCfg();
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
    std::cerr << "tuic pool self-check failed\n";
  }
  return ok;
}

bool MuxCheck() {
  const Cfg cfg = LoopCfg();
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
  const bool ok = poll_ok && wait_ok && a != 0 && b != 0 && u != 0 && a->Fd() >= 0 &&
                  a->Fd() == b->Fd() && u->Fd() == a->Fd() && IsolateCheck(a, b);
  delete a;
  delete b;
  delete u;
  if (!ok) {
    std::cerr << "tuic mux self-check failed\n";
  }
  return ok;
}

bool ResetCheck() {
  const Cfg cfg = LoopCfg();
  Pool pool;
  Link* a = pool.OpenTcp(cfg, "1.1.1.1", 80);
  if (a == 0 || a->Fd() < 0) {
    delete a;
    std::cerr << "tuic reset self-check failed\n";
    return false;
  }
  pool.DropAll();
  if (a->Fd() >= 0) {
    delete a;
    std::cerr << "tuic reset self-check failed\n";
    return false;
  }
  pool.Warm();
  Link* b = pool.OpenTcp(cfg, "1.1.1.1", 80);
  const bool ok = b != 0 && b->Fd() >= 0;
  delete a;
  delete b;
  if (!ok) {
    std::cerr << "tuic reset self-check failed\n";
  }
  return ok;
}

/// 未握手的会话迁到别的地址必须拆掉并 Warm；地址没变或是 0 则留着原来的 fd。
bool MigrateCheck() {
  const Cfg cfg = LoopCfg();
  Pool dropped;
  Link* a = dropped.OpenTcp(cfg, "1.1.1.1", 80);
  dropped.Migrate(htonl(0x0a000002));
  const bool lost = a != 0 && a->Fd() < 0 && dropped.SessionCount() >= 1;
  delete a;
  Pool kept;
  Link* b = kept.OpenTcp(cfg, "1.1.1.1", 80);
  kept.Migrate(htonl(INADDR_LOOPBACK));
  const bool stay = b != 0 && b->Fd() >= 0 && kept.SessionCount() == 1;
  delete b;
  Pool held;
  Link* c = held.OpenTcp(cfg, "1.1.1.1", 80);
  held.Migrate(0);
  const bool stay0 = c != 0 && c->Fd() >= 0 && held.SessionCount() == 1;
  delete c;
  if (!lost || !stay || !stay0) {
    std::cerr << "tuic migrate self-check failed\n";
    return false;
  }
  return true;
}

/// 不联网：握手前路径上限是 1200，分片预算不看写包上限。native 小包不分片、
/// 大包按这个预算拆片且不超过 16；quic 模式仍整包一条单向流。
/// 硬上限必须是 kPktMax（1452），否则 1406/1444 探测写不出去。
bool FragCheck() {
  Cfg cfg = LoopCfg();
  Pool pool;
  Link* u = pool.OpenUdp(cfg, "1.1.1.1", 53);
  Session* s = u != 0 ? u->sess_ : 0;
  bool ok = quic::kPktMax >= 1452 && s != 0 && u->flow_ != 0 && s->q.conn != 0;
  if (ok) {
    ok = ngtcp2_conn_get_max_tx_udp_payload_size2(s->q.conn) == quic::kPktMax &&
         quic::PathMtu(&s->q) == 1200;
  }
  if (ok) {
    u->flow_->ready = true;
    std::uint8_t tiny[16];
    std::memset(tiny, 7, sizeof(tiny));
    ok = u->SendDatagram(tiny, sizeof(tiny)) == 1 && s->q.out_dg.size() == 1 &&
         s->q.dg_tx_frag == 0 && s->dg_drop_oversize == 0 &&
         s->q.out_dg[0].size() <= quic::DgPktRoom(&s->q);
  }
  if (ok) {
    protocol::TuicPktHdr hdr;
    const std::uint8_t* pl = 0;
    std::size_t used = 0;
    ok = protocol::TuicDecodePacket(&s->q.out_dg[0][0], s->q.out_dg[0].size(), &hdr, &pl,
                                    &used) &&
         hdr.frag_total == 1 && hdr.frag_id == 0;
  }
  if (ok) {
    std::vector<std::uint8_t> big(3000, 9);
    const bool sent = u->SendDatagram(&big[0], big.size()) == 1;
    const std::size_t nfrag = s->q.out_dg.size() - 1;
    ok = sent && nfrag >= 2 && nfrag <= 16 && s->q.dg_tx_frag == nfrag;
    for (std::size_t i = 1; ok && i < s->q.out_dg.size(); ++i) {
      if (s->q.out_dg[i].size() > quic::DgPktRoom(&s->q)) {
        ok = false;
      }
    }
  }
  delete u;
  cfg.udp_mode = protocol::kTuicUdpQuic;
  Pool qp;
  Link* q = qp.OpenUdp(cfg, "1.1.1.1", 53);
  Session* qs = q != 0 ? q->sess_ : 0;
  bool qok = qs != 0 && q->flow_ != 0;
  if (qok) {
    q->flow_->ready = true;
    std::vector<std::uint8_t> big(3000, 3);
    qok = q->SendDatagram(&big[0], big.size()) == 1 && qs->uni_tx.size() == 1 &&
          qs->q.out_dg.empty() && qs->q.dg_tx_frag == 0 && qs->dg_drop_oversize == 0;
  }
  delete q;
  if (!ok || !qok) {
    std::cerr << "tuic frag self-check failed\n";
  }
  return ok && qok;
}

/// 队列里这条是不是指定 assoc 的 4 字节 Dissociate，并且带 FIN。
bool PipeIsDissoc(const UniPipe* pipe, std::uint16_t assoc) {
  if (pipe == 0 || !pipe->ctrl || !pipe->p.fin_local || pipe->p.tx.Size() != 4) {
    return false;
  }
  const std::uint8_t* p = 0;
  if (pipe->p.tx.Span(0, &p) != 4 || p == 0) {
    return false;
  }
  const std::uint8_t hi = static_cast<std::uint8_t>((assoc >> 8) & 0xff);
  const std::uint8_t lo = static_cast<std::uint8_t>(assoc & 0xff);
  return p[0] == 0x05 && p[1] == 0x03 && p[2] == hi && p[3] == lo;
}

/// 假认证的连接上，ready 的 UDP 流析构后应有一条 Dissociate，计数和 JSON 一起涨。
bool DissocLive(const Cfg& cfg) {
  Pool pool;
  Link* u = pool.OpenUdp(cfg, "1.1.1.1", 53);
  if (u == 0 || u->sess_ == 0 || u->flow_ == 0 || u->sess_->q.conn == 0) {
    delete u;
    return false;
  }
  Session* s = u->sess_;
  FakeAuthed(s);
  u->flow_->ready = true;
  const std::uint16_t id = u->flow_->assoc_id;
  const int active = UdpAssocActive(s);
  delete u;
  if (active != 1 || UdpAssocActive(s) != 0 || s->udp_dissociate_tx != 1) {
    return false;
  }
  if (s->uni_tx.size() != 1 || !PipeIsDissoc(s->uni_tx[0], id)) {
    return false;
  }
  const std::string js = pool.ConnsJson();
  return js.find("\"udp_dissociate_tx\":1") != std::string::npos &&
         js.find("\"udp_assoc_active\":0") != std::string::npos;
}

/// 没认证，或连接已死：只本地丢掉，不排队。死连接要留一个引用，避免析构把会话释放掉。
bool DissocQuiet(const Cfg& cfg) {
  Pool pool;
  Link* raw = pool.OpenUdp(cfg, "1.1.1.1", 53);
  if (raw == 0 || raw->sess_ == 0) {
    delete raw;
    return false;
  }
  Session* s = raw->sess_;
  delete raw;
  if (!s->uni_tx.empty() || s->udp_dissociate_tx != 0) {
    return false;
  }
  Link* u = pool.OpenUdp(cfg, "1.1.1.1", 53);
  if (u == 0 || u->sess_ != s || u->flow_ == 0) {
    delete u;
    return false;
  }
  u->flow_->ready = true;
  delete u;
  if (!s->uni_tx.empty() || s->udp_dissociate_tx != 0) {
    return false;
  }
  Link* hold = pool.OpenTcp(cfg, "1.1.1.1", 80);
  Link* v = pool.OpenUdp(cfg, "8.8.8.8", 53);
  if (hold == 0 || v == 0 || v->sess_ != s || hold->sess_ != s || v->flow_ == 0) {
    delete v;
    delete hold;
    return false;
  }
  s->q.ready = true;
  v->flow_->ready = true;
  s->q.dead = true;
  delete v;
  const bool quiet = s->uni_tx.empty() && s->udp_dissociate_tx == 0;
  s->q.dead = false;
  s->q.ready = false;
  delete hold;
  return quiet;
}

/// 单向流已经塞满 256 条 UDP 包时，Dissociate 仍然入队，并且不计入这个上限。
bool DissocCap(const Cfg& cfg) {
  Pool pool;
  Link* u = pool.OpenUdp(cfg, "1.1.1.1", 53);
  if (u == 0 || u->sess_ == 0 || u->flow_ == 0) {
    delete u;
    return false;
  }
  Session* s = u->sess_;
  bool filled = true;
  for (std::size_t i = 0; i < kUniTxCap; ++i) {
    UniPipe* p = new (std::nothrow) UniPipe();
    if (p == 0) {
      filled = false;
      break;
    }
    s->uni_tx.push_back(p);
  }
  s->q.ready = true;
  u->flow_->ready = true;
  const std::uint16_t id = u->flow_->assoc_id;
  delete u;
  if (!filled) {
    return false;
  }
  return s->udp_dissociate_tx == 1 && s->uni_tx.size() == kUniTxCap + 1 &&
         UdpUniQueued(s) == kUniTxCap && PipeIsDissoc(s->uni_tx[kUniTxCap], id);
}

/// next_assoc 从 65535 绕回 1，并且跳过仍被活流占用的 id。没 ready 的流不发 Dissociate。
bool AssocWrap(const Cfg& cfg) {
  Pool pool;
  Link* anchor = pool.OpenUdp(cfg, "1.1.1.1", 53);
  if (anchor == 0 || anchor->sess_ == 0 || anchor->flow_ == 0) {
    delete anchor;
    return false;
  }
  Session* s = anchor->sess_;
  bool ok = anchor->flow_->assoc_id == 1;
  s->next_assoc = 65535;
  Flow* hi = AddFlow(s, true, "1.1.1.1", 53);
  ok = ok && hi != 0 && hi->assoc_id == 65535 && s->next_assoc == 1;
  Flow* skip = 0;
  if (ok) {
    skip = AddFlow(s, true, "1.1.1.1", 54);
    ok = skip != 0 && skip->assoc_id == 2;
  }
  Flow* nxt = 0;
  if (ok) {
    s->next_assoc = 65535;
    nxt = AddFlow(s, true, "1.1.1.1", 55);
    ok = nxt != 0 && nxt->assoc_id == 3;
  }
  const std::uint64_t tx = s->udp_dissociate_tx;
  const std::size_t pipes = s->uni_tx.size();
  DropFlow(s, hi);
  DropFlow(s, skip);
  DropFlow(s, nxt);
  ok = ok && s->udp_dissociate_tx == tx && s->uni_tx.size() == pipes;
  delete anchor;
  return ok;
}

bool DissociateCheck() {
  const Cfg cfg = LoopCfg();
  const bool ok = DissocLive(cfg) && DissocQuiet(cfg) && DissocCap(cfg) && AssocWrap(cfg);
  if (!ok) {
    std::cerr << "tuic dissociate self-check failed\n";
  }
  return ok;
}

/// 这条单向流是不是整包、frag_total=1 的 Packet。跨块时 Span 对不上整段，算失败。
bool PipeIsWholePkt(const UniPipe* pipe, std::uint16_t size) {
  if (pipe == 0 || pipe->ctrl || !pipe->p.fin_local) {
    return false;
  }
  const std::uint8_t* p = 0;
  const std::size_t n = pipe->p.tx.Span(0, &p);
  if (p == 0 || n == 0 || n != pipe->p.tx.Size()) {
    return false;
  }
  protocol::TuicPktHdr hdr;
  const std::uint8_t* pl = 0;
  std::size_t used = 0;
  return protocol::TuicDecodePacket(p, n, &hdr, &pl, &used) && used == n && hdr.frag_total == 1 &&
         hdr.frag_id == 0 && hdr.size == size;
}

bool EncodeOne(const Flow* flow, std::uint8_t b, std::vector<std::uint8_t>* out) {
  protocol::TuicPktHdr hdr;
  hdr.assoc_id = flow->assoc_id;
  hdr.pkt_id = 1;
  hdr.frag_total = 1;
  hdr.frag_id = 0;
  hdr.size = 1;
  hdr.addr = MakeTarget(flow);
  return protocol::TuicEncodePacket(hdr, &b, 1, out);
}

/// 两种模式交给核心的 glitch 限速和保活。glitch 两种模式都是核心缺省的大值。
bool RelayLimits(const Session* s) {
  const quic::Opts& o = s->q.opts;
  if (o.glitch_burst != quic::kGlitchBurstBulk || o.glitch_rate != quic::kGlitchRateBulk) {
    return false;
  }
  if (s->QuicMode()) {
    return o.keep_alive == kQuicKeepAlive && o.no_datagram && o.peer_uni == kPeerUniStreams;
  }
  return o.keep_alive == kNativeKeepAlive && !o.no_datagram && o.exporter &&
         o.pkt_cap == quic::kPktMax;
}

/// native：传输参数仍是 65535 / 单向流 32，心跳在 out_dg，不进 uni_tx。
bool RelayNative(Session* s) {
  if (s->q.conn == 0) {
    return false;
  }
  const ngtcp2_transport_params* tp = ngtcp2_conn_get_local_transport_params2(s->q.conn);
  bool ok = tp != 0 && tp->max_datagram_frame_size == 65535 && tp->initial_max_streams_uni == 32 &&
            RelayLimits(s);
  s->q.ready = true;
  s->last_hb_ns = 0;
  MaybeHeartbeat(s);
  ok = ok && s->uni_tx.empty() && s->q.out_dg.size() == 1 && s->q.out_dg[0].size() == 2 &&
       s->q.out_dg[0][0] == protocol::kTuicVer && s->q.out_dg[0][1] == protocol::kTuicHeartbeat;
  const ngtcp2_tstamp stamp = s->last_hb_ns;
  MaybeHeartbeat(s);
  const int wait = HeartbeatWaitMs(s);
  return ok && stamp != 0 && s->last_hb_ns == stamp && s->q.out_dg.size() == 1 &&
         s->uni_tx.empty() && wait > 2000 && wait <= 3000;
}

/// quic：不收 DATAGRAM，不排心跳单向流，也不把心跳放进 out_dg。保活已设成 QUIC PING。
bool RelayQuicHb(Session* s) {
  if (s->q.conn == 0) {
    return false;
  }
  const ngtcp2_transport_params* tp = ngtcp2_conn_get_local_transport_params2(s->q.conn);
  bool ok = tp != 0 && tp->max_datagram_frame_size == 0 &&
            tp->initial_max_streams_uni == kPeerUniStreams && RelayLimits(s);
  s->q.ready = true;
  s->last_hb_ns = 0;
  MaybeHeartbeat(s);
  ok = ok && s->q.out_dg.empty() && s->uni_tx.empty() && HeartbeatWaitMs(s) < 0;
  s->last_hb_ns = quic::NowNs() - 4 * NGTCP2_SECONDS;
  MaybeHeartbeat(s);
  return ok && s->uni_tx.empty() && s->q.out_dg.empty();
}

/// 大包在 quic 模式只占一条单向流，frag_total=1，out_dg 保持空。
bool RelayQuicPkt(Link* link, Flow* flow, Session* s) {
  flow->ready = true;
  std::vector<std::uint8_t> big(3000, 3);
  if (link->SendDatagram(&big[0], big.size()) != 1) {
    return false;
  }
  return s->uni_tx.size() == 1 && s->q.out_dg.empty() && UdpUniQueued(s) == 1 &&
         s->q.dg_tx_frag == 0 && PipeIsWholePkt(s->uni_tx[0], 3000);
}

/// 256 满了再来的 UDP 丢掉并计数。心跳不入队，所以队列仍停在 256，out_dg 仍空。
bool RelayQuicCap(Link* link, Flow* flow, Session* s) {
  flow->ready = true;
  bool filled = true;
  for (std::size_t i = 0; i < kUniTxCap; ++i) {
    UniPipe* p = new (std::nothrow) UniPipe();
    if (p == 0) {
      filled = false;
      break;
    }
    s->uni_tx.push_back(p);
  }
  std::uint8_t b = 1;
  if (!filled || link->SendDatagram(&b, 1) != 1 || UdpUniQueued(s) != kUniTxCap ||
      s->udp_stream_blocked != 1 || !s->q.out_dg.empty()) {
    return false;
  }
  s->q.ready = true;
  s->last_hb_ns = 0;
  MaybeHeartbeat(s);
  return s->uni_tx.size() == kUniTxCap && UdpUniQueued(s) == kUniTxCap && s->q.out_dg.empty();
}

/// 握手前对端还没给单向流额度：开流被挡住就留在队列里，每次重试计一次。
bool RelayQuicCredit(Link* link, Session* s, Pool* pool) {
  if (s->q.conn == 0 || s->flows.empty() || s->flows[0] == 0) {
    return false;
  }
  s->flows[0]->ready = true;
  std::uint8_t b = 4;
  if (link->SendDatagram(&b, 1) != 1 || s->uni_tx.size() != 1 || s->uni_tx[0] == 0 ||
      s->uni_tx[0]->p.id >= 0 || !s->q.out_dg.empty()) {
    return false;
  }
  if (TendUni(s) || s->udp_stream_blocked != 1 || s->uni_tx[0]->p.id >= 0) {
    return false;
  }
  if (TendUni(s) || s->udp_stream_blocked != 2 || s->uni_tx[0]->p.id >= 0) {
    return false;
  }
  const std::string js = pool->ConnsJson();
  return js.find("\"udp_stream_blocked\":2}") != std::string::npos;
}

/// 数据报和一条服务端单向流都进同一个 in_dg。心跳单向流不计 udp_stream_rx。
bool RelayQuicDown(Pool* pool, Flow* flow, Session* s) {
  std::vector<std::uint8_t> pkt;
  if (!EncodeOne(flow, 9, &pkt)) {
    return false;
  }
  s->OnDatagram(&s->q, &pkt[0], pkt.size());
  if (s->udp_stream_rx != 0 || flow->in_dg.size() != 1 || flow->in_dg[0].size() != 1 ||
      flow->in_dg[0][0] != 9) {
    return false;
  }
  if (!EncodeOne(flow, 8, &pkt)) {
    return false;
  }
  TakeUniData(s, 3, &pkt[0], pkt.size(), true);
  if (s->udp_stream_rx != 1 || flow->in_dg.size() != 2 || flow->in_dg[1].size() != 1 ||
      flow->in_dg[1][0] != 8) {
    return false;
  }
  const std::uint8_t hb[2] = {protocol::kTuicVer, protocol::kTuicHeartbeat};
  TakeUniData(s, 7, hb, 2, true);
  if (s->udp_stream_rx != 1 || flow->in_dg.size() != 2) {
    return false;
  }
  const std::string js = pool->ConnsJson();
  return js.find("\"udp_stream_rx\":1,\"udp_stream_blocked\":0}") != std::string::npos;
}

bool QuicRelayCheck() {
  const Cfg base = LoopCfg();
  Pool native_pool;
  Link* native = native_pool.OpenUdp(base, "1.1.1.1", 53);
  const bool native_ok = native != 0 && native->sess_ != 0 && RelayNative(native->sess_);
  delete native;

  Cfg cfg = base;
  cfg.udp_mode = protocol::kTuicUdpQuic;
  Pool hb_pool;
  Link* hb = hb_pool.OpenUdp(cfg, "1.1.1.1", 53);
  const bool hb_ok = hb != 0 && hb->sess_ != 0 && RelayQuicHb(hb->sess_);
  delete hb;

  Pool pkt_pool;
  Link* pkt = pkt_pool.OpenUdp(cfg, "1.1.1.1", 53);
  const bool pkt_ok =
      pkt != 0 && pkt->sess_ != 0 && pkt->flow_ != 0 && RelayQuicPkt(pkt, pkt->flow_, pkt->sess_);
  delete pkt;

  Pool cap_pool;
  Link* cap = cap_pool.OpenUdp(cfg, "1.1.1.1", 53);
  const bool cap_ok =
      cap != 0 && cap->sess_ != 0 && cap->flow_ != 0 && RelayQuicCap(cap, cap->flow_, cap->sess_);
  delete cap;

  Pool credit_pool;
  Link* credit = credit_pool.OpenUdp(cfg, "1.1.1.1", 53);
  const bool credit_ok =
      credit != 0 && credit->sess_ != 0 && RelayQuicCredit(credit, credit->sess_, &credit_pool);
  delete credit;

  Pool down_pool;
  Link* down = down_pool.OpenUdp(cfg, "1.1.1.1", 53);
  const bool down_ok = down != 0 && down->sess_ != 0 && down->flow_ != 0 &&
                       RelayQuicDown(&down_pool, down->flow_, down->sess_);
  delete down;

  const bool ok = native_ok && hb_ok && pkt_ok && cap_ok && credit_ok && down_ok;
  if (!ok) {
    std::cerr << "tuic quic relay self-check failed\n";
  }
  return ok;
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
    const bool ok = MuxCheck() && ResetCheck() && MigrateCheck() && PoolCheck() && FragCheck() &&
                    DissociateCheck() && QuicRelayCheck();
    log::SetBootQuiet(false);
    if (!ok) {
      std::cerr.rdbuf(mute.orig_);
      std::cerr << mute.sink_.str();
    }
  }
};

const MuxBoot kMuxBoot;

}  // namespace tuic
}  // namespace pcli
