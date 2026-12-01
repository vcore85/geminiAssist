#include "pcli/stack/netstack/engine.hpp"

#include "pcli/stack/netstack/cong.hpp"
#include "pcli/stack/netstack/csum.hpp"
#include "pcli/stack/netstack/host.hpp"
#include "pcli/stack/netstack/rto.hpp"
#include "pcli/stack/netstack/rst.hpp"
#include "pcli/stack/netstack/sack.hpp"
#include "pcli/stack/netstack/seq.hpp"
#include "pool.hpp"
#include "test_peer.hpp"

#include <cstring>
#include <iostream>
#include <vector>

namespace pcli {
namespace stack {
namespace netstack {
namespace {

bool CheckSeq() {
  if (!SeqLt(0xfffffff0u, 0x10u)) {
    return false;
  }
  if (SeqLt(0x10u, 0xfffffff0u) || SeqLt(1u, 1u)) {
    return false;
  }
  return SeqLe(1u, 1u) && SeqLe(1u, 2u);
}

bool CheckIpSum() {
  const std::uint8_t golden[] = {0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06,
                                 0xb1, 0xe6, 0xac, 0x10, 0x0a, 0x63, 0xac, 0x10, 0x0a, 0x0c};
  std::uint8_t header[20];
  std::memcpy(header, golden, 20);
  header[10] = 0;
  header[11] = 0;
  if (IpChecksum(header, 20) != 0xb1e6u) {
    return false;
  }
  return ChecksumOk(golden, 20);
}

bool CheckSack() {
  Scoreboard sb;
  SackIns a;
  a.start = 10;
  a.end = 20;
  a.flags = kSackAcked;
  SackIns b = a;
  b.start = 30;
  b.end = 40;
  SackIns mid = a;
  mid.start = 20;
  mid.end = 30;
  if (!ScoreAdd(&sb, a) || !ScoreAdd(&sb, b) || sb.count != 2) {
    return false;
  }
  if (!ScoreAdd(&sb, mid) || sb.count != 1 || sb.block[0].start != 10 || sb.block[0].end != 40) {
    return false;
  }
  SackIns ds;
  ds.start = 10;
  ds.end = 20;
  ds.flags = static_cast<std::uint8_t>(kSackRetrans | kSackDsack);
  if (!ScoreAdd(&sb, ds) || sb.count != 2) {
    return false;
  }
  return ScoreHasFlag(&sb, kSackDsack);
}

bool CheckRto() {
  RtoState state;
  RtoInit(&state);
  if (state.rto_us != 1000000u || RtoGiveUp(&state)) {
    return false;
  }
  RtoOnTimeout(&state);
  if (state.rto_us != 2000000u) {
    return false;
  }
  RtoOnTimeout(&state);
  if (state.rto_us != 4000000u || state.backoff != 2) {
    return false;
  }
  RtoOnTimeout(&state);
  RtoOnTimeout(&state);
  RtoOnTimeout(&state);
  RtoOnTimeout(&state);
  if (!RtoGiveUp(&state) || state.backoff != 6) {
    return false;
  }
  RtoInit(&state);
  RtoNoteSample(&state, 200000u);
  if (state.srtt_us != 200000u || state.rttvar_us != 100000u || state.rto_us != 600000u ||
      state.backoff != 0) {
    return false;
  }
  RtoInit(&state);
  RtoNoteSample(&state, 1000u);
  return state.rto_us == 200000u && state.backoff == 0;
}

void PutBe32(std::uint8_t* p, std::uint32_t host) {
  p[0] = static_cast<std::uint8_t>(host >> 24);
  p[1] = static_cast<std::uint8_t>((host >> 16) & 0xffu);
  p[2] = static_cast<std::uint8_t>((host >> 8) & 0xffu);
  p[3] = static_cast<std::uint8_t>(host & 0xffu);
}

bool TcpSumMatches(const std::uint8_t* ip) {
  std::uint8_t tcp[20];
  std::memcpy(tcp, ip + 20, 20);
  const unsigned got =
      (static_cast<unsigned>(tcp[16]) << 8) | static_cast<unsigned>(tcp[17]);
  tcp[16] = 0;
  tcp[17] = 0;
  TcpCsum in;
  std::memcpy(&in.src_be, ip + 12, 4);
  std::memcpy(&in.dst_be, ip + 16, 4);
  in.tcp = tcp;
  in.len = 20;
  return TcpChecksum(in) == got;
}

bool CheckRst() {
  std::uint8_t syn[40];
  std::memset(syn, 0, sizeof(syn));
  syn[0] = 0x45;
  syn[3] = 40;
  syn[8] = 64;
  syn[9] = 6;
  PutBe32(syn + 12, 0x0a000001u);
  PutBe32(syn + 16, 0x01010101u);
  syn[20] = 0x30;
  syn[21] = 0x39;
  syn[23] = 80;
  PutBe32(syn + 24, 1000u);
  syn[32] = 0x50;
  syn[33] = 0x02;
  std::uint8_t rst[40];
  RstIn in;
  in.data = syn;
  in.size = sizeof(syn);
  RstOut out;
  out.data = rst;
  out.cap = sizeof(rst);
  if (!BuildTcpRst(in, &out) || out.size != 40) {
    return false;
  }
  if (rst[33] != 0x14 || rst[30] != 0x03 || rst[31] != 0xe9 || rst[24] != 0) {
    return false;
  }
  if (rst[12] != 1 || rst[15] != 1 || rst[16] != 10 || rst[19] != 1) {
    return false;
  }
  return ChecksumOk(rst, 20) && TcpSumMatches(rst);
}

bool FailTcp(const char* what) {
  std::cerr << "netstack tcp " << what << "\n";
  return false;
}

struct Grab {
  const std::vector<std::uint8_t>* pkt;
  testpeer::Taken* got;
  std::vector<std::uint8_t>* reply;
  Grab() : pkt(0), got(0), reply(0) {}
};

bool TakePkt(testpeer::Peer* peer, Grab* grab) {
  if (grab == 0 || grab->pkt == 0) {
    return false;
  }
  testpeer::TakeIo io;
  io.frame = grab->pkt->empty() ? 0 : &(*grab->pkt)[0];
  io.len = grab->pkt->size();
  io.info = grab->got;
  io.reply = grab->reply;
  return testpeer::PeerTake(peer, &io);
}

testpeer::Peer NewPeer(std::uint16_t wnd) {
  testpeer::Peer peer;
  peer.src_be = testpeer::MemAddr(10, 0, 0, 2);
  peer.dst_be = testpeer::MemAddr(1, 1, 1, 1);
  peer.sport = 40000;
  peer.dport = 80;
  peer.mss = 1000;
  peer.wscale = 0;
  peer.wnd = wnd;
  peer.snd_nxt = 1000;
  return peer;
}

FlowKey KeyOf(const testpeer::Peer& peer) {
  FlowKey key;
  key.client_be = peer.src_be;
  key.client_port = peer.sport;
  key.dest_be = peer.dst_be;
  key.dest_port = peer.dport;
  return key;
}

bool OpenLab(Host* host) {
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 4;
  // 自检会同时留着几份 Host。这里用最小池，真正启动仍是默认 8MB。
  opt.pool_bytes = kPoolMinBytes;
  return host->Open(opt);
}

bool Shake(Host* host, testpeer::Peer* peer) {
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(peer, &pkt)) {
    return FailTcp("syn build");
  }
  host->SetNowUs(0);
  host->Input(&pkt[0], pkt.size());
  if (!host->Pop(&pkt)) {
    return FailTcp("missing synack");
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &ack;
  if (!TakePkt(peer, &grab)) {
    return FailTcp("synack parse");
  }
  if (!got.syn || (got.flags & kTcpAck) == 0 || got.mss != 1000 || got.wscale != 7 ||
      ack.empty()) {
    return FailTcp("synack fields");
  }
  host->Input(&ack[0], ack.size());
  while (host->Pop(&pkt)) {
    testpeer::Taken extra;
    std::vector<std::uint8_t> reply;
    Grab grab;
    grab.pkt = &pkt;
    grab.got = &extra;
    grab.reply = &reply;
    if (!TakePkt(peer, &grab) || extra.len != 0 || extra.rst) {
      return FailTcp("handshake extra");
    }
  }
  return host->Live() == 1;
}

bool PullAll(Host* host, const FlowKey& key, std::vector<std::uint8_t>* out) {
  std::uint8_t buf[2048];
  for (int i = 0; i < 64; ++i) {
    ByteSpan span;
    span.data = buf;
    span.len = sizeof(buf);
    const int n = host->TestPull(key, &span);
    if (n == 0) {
      return true;
    }
    if (n < 0) {
      return true;
    }
    out->insert(out->end(), buf, buf + n);
  }
  return false;
}

bool Exchange(Host* host, testpeer::Peer* peer) {
  std::vector<std::uint8_t> pkt;
  for (int guard = 0; guard < 200 && host->Pop(&pkt); ++guard) {
    testpeer::Taken got;
    std::vector<std::uint8_t> reply;
    Grab grab;
    grab.pkt = &pkt;
    grab.got = &got;
    grab.reply = &reply;
    if (!TakePkt(peer, &grab)) {
      return FailTcp("exchange parse");
    }
    if (got.rst) {
      return FailTcp("unexpected rst");
    }
    if (!reply.empty()) {
      host->Input(&reply[0], reply.size());
    }
  }
  return true;
}

bool CheckReorder(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(host, &peer)) {
    return false;
  }
  const FlowKey key = KeyOf(peer);
  std::uint8_t tail[10];
  std::uint8_t head[10];
  std::memset(tail, 'B', sizeof(tail));
  std::memset(head, 'A', sizeof(head));
  std::vector<std::uint8_t> pkt;
  testpeer::Chunk chunk;
  chunk.seq = peer.snd_nxt + 10u;
  chunk.data = tail;
  chunk.len = sizeof(tail);
  if (!testpeer::PeerBytes(&peer, chunk, &pkt)) {
    return FailTcp("reorder tail");
  }
  host->Input(&pkt[0], pkt.size());
  std::vector<std::uint8_t> got;
  if (!PullAll(host, key, &got) || !got.empty()) {
    return FailTcp("reorder early");
  }
  chunk.seq = peer.snd_nxt;
  chunk.data = head;
  chunk.len = sizeof(head);
  if (!testpeer::PeerBytes(&peer, chunk, &pkt)) {
    return FailTcp("reorder head");
  }
  peer.snd_nxt += 20u;
  host->Input(&pkt[0], pkt.size());
  got.clear();
  if (!PullAll(host, key, &got) || got.size() != 20) {
    return FailTcp("reorder size");
  }
  for (int i = 0; i < 10; ++i) {
    if (got[static_cast<std::size_t>(i)] != 'A' || got[static_cast<std::size_t>(i + 10)] != 'B') {
      return FailTcp("reorder bytes");
    }
  }
  return true;
}

bool CheckDupAndFin(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(host, &peer)) {
    return false;
  }
  const FlowKey key = KeyOf(peer);
  std::uint8_t body[30];
  std::memset(body, 'D', sizeof(body));
  std::vector<std::uint8_t> pkt;
  testpeer::Chunk chunk;
  chunk.data = body;
  chunk.len = sizeof(body);
  if (!testpeer::PeerSend(&peer, chunk, &pkt)) {
    return FailTcp("dup send");
  }
  host->Input(&pkt[0], pkt.size());
  host->Input(&pkt[0], pkt.size());
  std::vector<std::uint8_t> got;
  if (!PullAll(host, key, &got) || got.size() != sizeof(body)) {
    return FailTcp("dup len");
  }
  chunk.fin = true;
  chunk.data = 0;
  chunk.len = 0;
  if (!testpeer::PeerSend(&peer, chunk, &pkt)) {
    return FailTcp("fin send");
  }
  host->Input(&pkt[0], pkt.size());
  ByteSpan span;
  std::uint8_t one = 0;
  span.data = &one;
  span.len = 1;
  if (host->TestPull(key, &span) != 0) {
    return FailTcp("fin eof");
  }
  const char* reply = "Z";
  ConstBytes bytes;
  bytes.data = reinterpret_cast<const std::uint8_t*>(reply);
  bytes.len = 1;
  if (host->TestPush(key, bytes) != 1) {
    return FailTcp("push");
  }
  host->TestShutdown(key);
  if (!Exchange(host, &peer) || peer.got.size() != 1 || peer.got[0] != 'Z' || !peer.saw_fin) {
    return FailTcp("close bytes");
  }
  host->SetNowUs(1000000ull);
  host->Tick();
  if (host->Live() != 0) {
    return FailTcp("timewait");
  }
  return true;
}

/// 回归：出站 EOF 后我方 FIN 已被确认（FIN_WAIT2），LAN 客户端一直不关也不发包时，
/// kFinIdleUs 后 RST 回收；之前只要还有对端报文就不回收。以前会永久挂在 closing。
bool CheckFinIdle(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(host, &peer)) {
    return false;
  }
  const FlowKey key = KeyOf(peer);
  host->TestShutdown(key);
  if (!Exchange(host, &peer) || !peer.saw_fin) {
    return FailTcp("finidle fin");
  }
  host->SetNowUs(30000000ull);
  host->Tick();
  if (host->Live() != 1) {
    return FailTcp("finidle early");
  }
  host->SetNowUs(61000000ull);  // detail::kFinIdleUs = 60s
  host->Tick();
  return host->Live() == 0 || FailTcp("finidle reap");
}

bool CheckZeroWnd(Host* host) {
  testpeer::Peer peer = NewPeer(1000);
  if (!Shake(host, &peer)) {
    return false;
  }
  std::vector<std::uint8_t> payload(3000, 'W');
  ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host->TestPush(KeyOf(peer), bytes) != 3000) {
    return FailTcp("zwnd push");
  }
  std::vector<std::uint8_t> pkt;
  if (!host->Pop(&pkt)) {
    return FailTcp("zwnd seg");
  }
  testpeer::Taken first;
  peer.wnd = 0;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &first;
  grab.reply = &ack;
  if (!TakePkt(&peer, &grab) || first.len != 1000) {
    return FailTcp("zwnd first");
  }
  host->Input(&ack[0], ack.size());
  if (host->Pop(&pkt)) {
    return FailTcp("zwnd leaked");
  }
  // 对端窗口关着但仍回复探测时，不能按数据丢失次数拆连接。
  int probes = 0;
  while (host->NowUs() < 300000000ull && probes < 8) {
    const int wait = host->WaitMs();
    host->SetNowUs(host->NowUs() + static_cast<std::uint64_t>(wait > 0 ? wait : 1) * 1000ull);
    host->Tick();
    while (host->Pop(&pkt)) {
      ParsedTcp parsed;
      if (!ParseTcp(&pkt[0], pkt.size(), &parsed) || (parsed.seg.flags & kTcpRst) != 0) {
        return FailTcp("zwnd persist reset");
      }
      if (parsed.seg.len != 1 || parsed.seg.seq != peer.rcv_nxt) {
        return FailTcp("zwnd probe");
      }
      ++probes;
      // 零窗口拒收探测字节，ACK 不能前移；PeerTake 会把字节当成已接收。
      if (!testpeer::PeerAck(&peer, &ack)) {
        return FailTcp("zwnd probe ack");
      }
      host->Input(&ack[0], ack.size());
    }
  }
  if (probes < 8 || host->Live() != 1) {
    return FailTcp("zwnd persist");
  }
  peer.wnd = 65535;
  if (!testpeer::PeerAck(&peer, &ack)) {
    return FailTcp("zwnd open");
  }
  host->Input(&ack[0], ack.size());
  if (!Exchange(host, &peer) || peer.got != payload) {
    return FailTcp("zwnd rest");
  }
  // 窗口再次关闭后不再回复探测，仍必须回收失联的对端。
  peer.wnd = 0;
  if (!testpeer::PeerAck(&peer, &ack)) {
    return FailTcp("zwnd silent ack");
  }
  host->Input(&ack[0], ack.size());
  if (host->TestPush(KeyOf(peer), bytes) != static_cast<int>(payload.size())) {
    return FailTcp("zwnd silent push");
  }
  const std::uint64_t deadline = host->NowUs() + 600000000ull;
  bool reset = false;
  while (host->Live() != 0 && host->NowUs() < deadline) {
    const int wait = host->WaitMs();
    host->SetNowUs(host->NowUs() + static_cast<std::uint64_t>(wait > 0 ? wait : 1) * 1000ull);
    host->Tick();
    while (host->Pop(&pkt)) {
      ParsedTcp parsed;
      if (!ParseTcp(&pkt[0], pkt.size(), &parsed)) {
        return FailTcp("zwnd silent parse");
      }
      reset = reset || (parsed.seg.flags & kTcpRst) != 0;
    }
  }
  return (reset && host->Live() == 0) || FailTcp("zwnd silent reap");
}

bool CheckFast(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(host, &peer)) {
    return false;
  }
  std::vector<std::uint8_t> payload(2000, 'F');
  ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host->TestPush(KeyOf(peer), bytes) != 2000) {
    return FailTcp("fast push");
  }
  std::vector<std::vector<std::uint8_t> > segs;
  std::vector<std::uint8_t> pkt;
  while (host->Pop(&pkt)) {
    segs.push_back(pkt);
  }
  if (segs.size() != 2) {
    return FailTcp("fast count");
  }
  testpeer::Taken first;
  std::vector<std::uint8_t> ignore;
  Grab grab;
  grab.pkt = &segs[0];
  grab.got = &first;
  grab.reply = &ignore;
  if (!TakePkt(&peer, &grab) || first.len != 1000) {
    return FailTcp("fast first");
  }
  const std::uint32_t want = first.seq + 1000u;
  for (int i = 0; i < 4; ++i) {
    std::vector<std::uint8_t> ack;
    if (!testpeer::PeerAck(&peer, &ack)) {
      return FailTcp("fast ack");
    }
    host->Input(&ack[0], ack.size());
  }
  if (!host->Pop(&pkt)) {
    return FailTcp("fast retx");
  }
  testpeer::Taken again;
  grab.pkt = &pkt;
  grab.got = &again;
  grab.reply = &ignore;
  if (!TakePkt(&peer, &grab) || again.seq != want) {
    return FailTcp("fast seq");
  }
  return true;
}

bool CheckRto(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(host, &peer)) {
    return false;
  }
  const char* msg = "retry-me";
  ConstBytes bytes;
  bytes.data = reinterpret_cast<const std::uint8_t*>(msg);
  bytes.len = 8;
  if (host->TestPush(KeyOf(peer), bytes) != 8) {
    return FailTcp("rto push");
  }
  std::vector<std::uint8_t> pkt;
  if (!host->Pop(&pkt)) {
    return FailTcp("rto seg");
  }
  testpeer::Taken first;
  std::vector<std::uint8_t> ignore;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &first;
  grab.reply = &ignore;
  if (!TakePkt(&peer, &grab) || first.len != 8) {
    return FailTcp("rto len");
  }
  host->SetNowUs(1000000ull);
  host->Tick();
  if (!host->Pop(&pkt)) {
    return FailTcp("rto retx");
  }
  testpeer::Taken again;
  grab.pkt = &pkt;
  grab.got = &again;
  grab.reply = &ignore;
  if (!TakePkt(&peer, &grab) || again.seq != first.seq || again.len != 8) {
    return FailTcp("rto seq");
  }
  std::vector<std::uint8_t> ack;
  if (!testpeer::PeerAck(&peer, &ack)) {
    return FailTcp("rto ack");
  }
  host->Input(&ack[0], ack.size());
  return peer.got.size() == 8;
}

bool CheckGiveUp(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt)) {
    return FailTcp("giveup syn");
  }
  host->SetNowUs(0);
  host->Input(&pkt[0], pkt.size());
  const std::uint64_t marks[] = {1000000ull, 3000000ull, 7000000ull, 15000000ull, 31000000ull,
                                 63000000ull};
  bool saw_rst = false;
  for (int i = 0; i < 6; ++i) {
    host->SetNowUs(marks[i]);
    host->Tick();
    while (host->Pop(&pkt)) {
      testpeer::Taken got;
      Grab grab;
      grab.pkt = &pkt;
      grab.got = &got;
      if (!TakePkt(&peer, &grab)) {
        return FailTcp("giveup parse");
      }
      if (got.rst) {
        saw_rst = true;
      }
    }
  }
  if (!saw_rst || host->Live() != 0) {
    return FailTcp("giveup");
  }
  return true;
}

/// 丢掉首个 GSO 后触发 RTO；重传必须遵守包含时间戳选项的有效 MSS。
bool CheckGsoRetx(bool timestamps) {
  Host host;
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 1;
  opt.pool_bytes = kPoolMinBytes;
  opt.gso = true;
  if (!host.Open(opt)) return FailTcp("gso retx open");
  testpeer::Peer peer = NewPeer(65535);
  peer.ts = timestamps;
  peer.ts_val = 1;
  if (!Shake(&host, &peer)) return false;
  std::vector<std::uint8_t> data(8000, 'G'), pkt;
  ConstBytes bytes;
  bytes.data = &data[0];
  bytes.len = data.size();
  if (host.TestPush(KeyOf(peer), bytes) != 8000 || host.FrontGso() == 0) {
    return FailTcp("gso retx push");
  }
  while (host.Pop(&pkt)) {}  // 模拟整组丢包，不向对端交付。
  host.SetNowUs(1000000);
  host.Tick();
  if (!host.Pop(&pkt)) return FailTcp("gso retx missing");
  ParsedTcp parsed;
  if (!ParseTcp(&pkt[0], pkt.size(), &parsed) || parsed.seg.seq != peer.rcv_nxt ||
      parsed.seg.len != (timestamps ? 988u : 1000u) || pkt.size() > 1040) {
    return FailTcp("gso retx exceeds option-adjusted MSS");
  }
  return true;
}

bool CheckGsoCap() {
  const std::uint32_t n = GsoPayload(1460, 40);
  if (n != 62780u || n / 1460u > static_cast<std::uint32_t>(kGsoMaxSegs) || n > kGsoMaxBytes) {
    return FailTcp("gso cap");
  }
  return true;
}

bool CheckCubicMath() {
  CubicState st;
  const std::uint32_t ss = CubicOnLoss(&st, 100000u, 1000u);
  if (ss < 69000u || ss > 71000u) {
    return FailTcp("cubic ss");
  }
  const double at0 = CubicSegs(&st, 0, 200000u);
  if (at0 < 69.0 || at0 > 71.0) {
    return FailTcp("cubic t0");
  }
  const double atk = CubicSegs(&st, st.k_sec, 200000u);
  if (atk < 99.0 || atk > 101.0) {
    return FailTcp("cubic k");
  }
  return true;
}

bool CheckOpts() {
  TcpSeg syn;
  syn.src_be = testpeer::MemAddr(10, 0, 0, 2);
  syn.dst_be = testpeer::MemAddr(1, 1, 1, 1);
  syn.sport = 9;
  syn.dport = 80;
  syn.flags = static_cast<std::uint8_t>(kTcpSyn | kTcpAck);
  syn.mss = 1460;
  syn.wscale = 7;
  syn.sack_perm = true;
  syn.ts_ok = true;
  syn.ts_val = 5;
  syn.ts_ecr = 9;
  syn.wnd = 65535;
  std::vector<std::uint8_t> raw(256);
  BuiltTcp built;
  built.data = &raw[0];
  built.cap = raw.size();
  if (!WriteTcp(syn, &built)) {
    return FailTcp("opt syn");
  }
  ParsedTcp parsed;
  if (!ParseTcp(&raw[0], built.size, &parsed) || !parsed.seg.sack_perm || !parsed.seg.ts_ok ||
      parsed.seg.mss != 1460 || parsed.seg.wscale != 7 || parsed.seg.ts_val != 5 ||
      parsed.seg.ts_ecr != 9) {
    return FailTcp("opt syn parse");
  }
  TcpSeg ack = syn;
  ack.flags = kTcpAck;
  ack.mss = 0;
  ack.wscale = -1;
  ack.sack_perm = false;
  ack.sack_n = 1;
  ack.sack_l[0] = 1000;
  ack.sack_r[0] = 2000;
  ack.ts_val = 11;
  ack.ts_ecr = 5;
  built.size = 0;
  if (!WriteTcp(ack, &built)) {
    return FailTcp("opt sack");
  }
  if (!ParseTcp(&raw[0], built.size, &parsed) || parsed.seg.sack_n != 1 ||
      parsed.seg.sack_l[0] != 1000 || parsed.seg.sack_r[0] != 2000 || parsed.seg.ts_val != 11) {
    return FailTcp("opt sack parse");
  }
  return true;
}

bool CheckPace() {
  Host host;
  if (!OpenLab(&host)) {
    return FailTcp("pace open");
  }
  testpeer::Peer peer = NewPeer(65535);
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt)) {
    return FailTcp("pace syn");
  }
  host.SetNowUs(0);
  host.Input(&pkt[0], pkt.size());
  if (!host.Pop(&pkt)) {
    return FailTcp("pace synack");
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &ack;
  if (!TakePkt(&peer, &grab)) {
    return FailTcp("pace take");
  }
  host.SetNowUs(200000ull);
  host.Input(&ack[0], ack.size());
  std::vector<std::uint8_t> payload(20000, 'P');
  ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host.TestPush(KeyOf(peer), bytes) != 20000) {
    return FailTcp("pace push");
  }
  int n = 0;
  std::uint32_t end = 0;
  while (host.Pop(&pkt)) {
    ParsedTcp parsed;
    if (!ParseTcp(&pkt[0], pkt.size(), &parsed) || parsed.seg.len == 0) {
      return FailTcp("pace seg");
    }
    end = parsed.seg.seq + static_cast<std::uint32_t>(parsed.seg.len);
    ++n;
  }
  if (n != 10) {
    return FailTcp("pace burst");
  }
  TcpSeg ackseg;
  ackseg.src_be = peer.src_be;
  ackseg.dst_be = peer.dst_be;
  ackseg.sport = peer.sport;
  ackseg.dport = peer.dport;
  ackseg.seq = peer.snd_nxt;
  ackseg.ack = end;
  ackseg.wnd = 65535;
  ackseg.flags = kTcpAck;
  std::vector<std::uint8_t> raw(128);
  BuiltTcp built;
  built.data = &raw[0];
  built.cap = raw.size();
  if (!WriteTcp(ackseg, &built)) {
    return FailTcp("pace ack");
  }
  host.Input(&raw[0], built.size);
  while (host.Pop(&pkt)) {
  }
  host.SetNowUs(210000ull);
  host.Tick();
  int more = 0;
  while (host.Pop(&pkt)) {
    ++more;
  }
  if (more < 1) {
    return FailTcp("pace tick");
  }
  return true;
}

/// 发完并 ACK 之后 WaitMs 不能因残留 pacing 变成 0。
bool CheckPaceIdle() {
  Host host;
  if (!OpenLab(&host)) {
    return FailTcp("pace idle open");
  }
  testpeer::Peer peer = NewPeer(65535);
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt)) {
    return FailTcp("pace idle syn");
  }
  host.SetNowUs(0);
  host.Input(&pkt[0], pkt.size());
  if (!host.Pop(&pkt)) {
    return FailTcp("pace idle synack");
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &ack;
  if (!TakePkt(&peer, &grab) || ack.empty()) {
    return FailTcp("pace idle take");
  }
  host.SetNowUs(1000ull);
  host.Input(&ack[0], ack.size());
  std::vector<std::uint8_t> payload(10000, 'I');
  ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host.TestPush(KeyOf(peer), bytes) != 10000) {
    return FailTcp("pace idle push");
  }
  std::uint32_t end = 0;
  while (host.Pop(&pkt)) {
    ParsedTcp parsed;
    if (!ParseTcp(&pkt[0], pkt.size(), &parsed) || parsed.seg.len == 0) {
      continue;
    }
    end = parsed.seg.seq + static_cast<std::uint32_t>(parsed.seg.len);
  }
  if (end == 0) {
    return FailTcp("pace idle seg");
  }
  TcpSeg ackseg;
  ackseg.src_be = peer.src_be;
  ackseg.dst_be = peer.dst_be;
  ackseg.sport = peer.sport;
  ackseg.dport = peer.dport;
  ackseg.seq = peer.snd_nxt;
  ackseg.ack = end;
  ackseg.wnd = 65535;
  ackseg.flags = kTcpAck;
  std::vector<std::uint8_t> raw(128);
  BuiltTcp built;
  built.data = &raw[0];
  built.cap = raw.size();
  if (!WriteTcp(ackseg, &built)) {
    return FailTcp("pace idle ack");
  }
  host.Input(&raw[0], built.size);
  while (host.Pop(&pkt)) {
  }
  host.Tick();
  while (host.Pop(&pkt)) {
  }
  if (host.WaitMs() == 0) {
    return FailTcp("pace idle wait");
  }
  return true;
}

/// 未确认数据上时间跳到很远之后，Tick 不能把 WaitMs 留在 0。
bool CheckInFlightWait() {
  Host host;
  if (!OpenLab(&host)) {
    return FailTcp("inflight wait open");
  }
  testpeer::Peer peer = NewPeer(65535);
  peer.sack = true;
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt)) {
    return FailTcp("inflight wait syn");
  }
  host.SetNowUs(0);
  host.Input(&pkt[0], pkt.size());
  if (!host.Pop(&pkt)) {
    return FailTcp("inflight wait synack");
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &ack;
  if (!TakePkt(&peer, &grab) || ack.empty()) {
    return FailTcp("inflight wait take");
  }
  host.SetNowUs(1000ull);
  host.Input(&ack[0], ack.size());
  std::vector<std::uint8_t> payload(4000, 'J');
  ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host.TestPush(KeyOf(peer), bytes) != 4000) {
    return FailTcp("inflight wait push");
  }
  while (host.Pop(&pkt)) {
  }
  host.SetNowUs(10000000ull);
  host.Tick();
  while (host.Pop(&pkt)) {
  }
  if (host.WaitMs() == 0) {
    return FailTcp("inflight wait");
  }
  return true;
}

bool CheckRack() {
  Host host;
  if (!OpenLab(&host)) {
    return FailTcp("rack open");
  }
  testpeer::Peer peer = NewPeer(65535);
  peer.sack = true;
  peer.ts = true;
  peer.ts_val = 1000;
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt)) {
    return FailTcp("rack syn");
  }
  host.SetNowUs(0);
  host.Input(&pkt[0], pkt.size());
  if (!host.Pop(&pkt)) {
    return FailTcp("rack synack");
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &ack;
  if (!TakePkt(&peer, &grab) || !got.mss) {
    return FailTcp("rack synack parse");
  }
  ParsedTcp synack;
  if (!ParseTcp(&pkt[0], pkt.size(), &synack) || !synack.seg.sack_perm || !synack.seg.ts_ok) {
    return FailTcp("rack offer");
  }
  host.SetNowUs(200000ull);
  host.Input(&ack[0], ack.size());
  std::vector<std::uint8_t> payload(3000, 'R');
  ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host.TestPush(KeyOf(peer), bytes) != 3000) {
    return FailTcp("rack push");
  }
  std::uint32_t seqs[3];
  int n = 0;
  while (host.Pop(&pkt) && n < 3) {
    ParsedTcp parsed;
    if (!ParseTcp(&pkt[0], pkt.size(), &parsed) || parsed.seg.len != 988) {
      return FailTcp("rack seg");
    }
    seqs[n] = parsed.seg.seq;
    ++n;
  }
  if (n != 3) {
    return FailTcp("rack count");
  }
  TcpSeg sack;
  sack.src_be = peer.src_be;
  sack.dst_be = peer.dst_be;
  sack.sport = peer.sport;
  sack.dport = peer.dport;
  sack.seq = peer.snd_nxt;
  sack.ack = seqs[0] + 988u;
  sack.wnd = 65535;
  sack.flags = kTcpAck;
  sack.ts_ok = true;
  sack.ts_val = 1100;
  sack.ts_ecr = synack.seg.ts_val;
  sack.sack_n = 1;
  sack.sack_l[0] = seqs[2];
  sack.sack_r[0] = seqs[2] + 988u;
  std::vector<std::uint8_t> raw(128);
  BuiltTcp built;
  built.data = &raw[0];
  built.cap = raw.size();
  if (!WriteTcp(sack, &built)) {
    return FailTcp("rack build");
  }
  host.Input(&raw[0], built.size);
  while (host.Pop(&pkt)) {
  }
  host.SetNowUs(400000ull);
  host.Tick();
  if (!host.Pop(&pkt)) {
    return FailTcp("rack retx");
  }
  ParsedTcp again;
  if (!ParseTcp(&pkt[0], pkt.size(), &again) || again.seg.seq != seqs[1]) {
    return FailTcp("rack seq");
  }
  return true;
}

bool OpenCong(Host* host, int cong) {
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 4;
  opt.cong = cong;
  return host->Open(opt);
}

bool CheckBbrMath() {
  const std::uint32_t bdp = BbrBdp(1250000ull, 20000u);
  if (bdp != 25000u) {
    return FailTcp("bbr bdp");
  }
  BbrCwndIn in;
  in.bdp = bdp;
  in.num = 2;
  in.den = 1;
  in.mss = 1000;
  if (BbrCwndFromBdp(in) != 50000u) {
    return FailTcp("bbr cwnd2");
  }
  in.num = 289;
  in.den = 100;
  if (BbrCwndFromBdp(in) != 72250u) {
    return FailTcp("bbr startup cwnd");
  }
  BbrCtrl st;
  BbrReset(&st);
  st.btlbw = 1250000ull;
  st.rtprop_us = 20000u;
  st.mode = kBbrStartup;
  if (BbrTargetCwnd(&st, 1000u) != 72250u) {
    return FailTcp("bbr target");
  }
  BbrSampleIn sample;
  sample.delta_bytes = 10000;
  sample.interval_us = 10000;
  sample.now_us = 10000;
  BbrNoteSample(&st, sample);
  if (st.btlbw != 1000000ull) {
    return FailTcp("bbr sample");
  }
  sample.delta_bytes = 2000;
  sample.app_limited = true;
  sample.now_us = 20000;
  BbrNoteSample(&st, sample);
  if (st.btlbw != 1000000ull) {
    return FailTcp("bbr applim low");
  }
  sample.delta_bytes = 50000;
  sample.app_limited = true;
  sample.now_us = 30000;
  BbrNoteSample(&st, sample);
  if (st.btlbw != 5000000ull) {
    return FailTcp("bbr applim high");
  }
  return true;
}

bool CheckBbrLoss() {
  BbrCtrl st;
  BbrReset(&st);
  st.btlbw = 1250000ull;
  st.rtprop_us = 20000u;
  st.mode = kBbrStartup;
  const std::uint32_t before = BbrTargetCwnd(&st, 1000u);
  BbrLossIn loss;
  loss.now_us = 1000000ull;
  BbrNoteLoss(&st, loss);
  if (st.mode != kBbrDrain) {
    return FailTcp("bbr drain");
  }
  const std::uint32_t after = BbrTargetCwnd(&st, 1000u);
  if (after * 10u < before * 9u) {
    return FailTcp("bbr loss cut");
  }
  const BbrGain pacing = BbrPacingGain(&st);
  if (pacing.num != 100u || pacing.den != 289u) {
    return FailTcp("bbr drain gain");
  }
  CubicState cubic;
  const std::uint32_t cut = CubicOnLoss(&cubic, before, 1000u);
  if (cut > before * 3u / 4u) {
    return FailTcp("bbr cubic ref");
  }
  return true;
}

bool CheckBbrRounds() {
  BbrCtrl st;
  BbrReset(&st);
  st.mode = kBbrStartup;
  st.rtprop_us = 20000u;
  BbrSampleIn sample;
  sample.delta_bytes = 10000;
  sample.interval_us = 20000;
  sample.now_us = 100000;
  BbrNoteSample(&st, sample);
  for (int i = 0; i < 4; ++i) {
    const std::uint32_t end = 1000u + static_cast<std::uint32_t>(i + 1) * 1000u;
    BbrOnSend(&st, end);
    sample.now_us = 200000ull + static_cast<std::uint64_t>(i) * 20000ull;
    BbrNoteSample(&st, sample);
    BbrAckIn ack;
    ack.pipe = 50000;
    ack.mss = 1000;
    ack.iss = 1000;
    ack.una = end;
    ack.now_us = sample.now_us;
    BbrOnAck(&st, ack);
  }
  if (st.mode != kBbrDrain) {
    return FailTcp("bbr plateau");
  }
  BbrAckIn leave;
  leave.pipe = 0;
  leave.mss = 1000;
  leave.iss = 1003;
  leave.una = 5000;
  leave.now_us = 400000;
  BbrOnAck(&st, leave);
  if (st.mode != kBbrProbeBw || st.cycle != 3) {
    return FailTcp("bbr cycle");
  }
  const BbrGain up = BbrPacingGain(&st);
  if (up.num != 1u || up.den != 1u) {
    return FailTcp("bbr cruise");
  }
  st.cycle = 0;
  const BbrGain probe = BbrPacingGain(&st);
  if (probe.num != 5u || probe.den != 4u) {
    return FailTcp("bbr probe gain");
  }
  return true;
}

bool CheckBbrProbe() {
  BbrCtrl st;
  BbrReset(&st);
  st.mode = kBbrProbeBw;
  st.rtprop_us = 20000u;
  st.rtprop_stamp = 1000;
  st.cycle_stamp = 1000;
  BbrAckIn late;
  late.pipe = 100000;
  late.mss = 1000;
  late.iss = 1000;
  late.now_us = 1000ull + 10000000ull;
  BbrOnAck(&st, late);
  if (st.mode != kBbrProbeRtt || BbrTargetCwnd(&st, 1000u) != 4000u) {
    return FailTcp("bbr rtt enter");
  }
  late.pipe = 4000;
  late.now_us += 1000ull;
  BbrOnAck(&st, late);
  if (st.mode != kBbrProbeRtt) {
    return FailTcp("bbr rtt hold");
  }
  late.now_us += 200000ull;
  BbrOnAck(&st, late);
  if (st.mode != kBbrProbeBw) {
    return FailTcp("bbr rtt exit");
  }
  return true;
}

std::uint32_t SumPayload(Host* host) {
  std::uint32_t n = 0;
  std::vector<std::uint8_t> pkt;
  while (host->Pop(&pkt)) {
    ParsedTcp parsed;
    if (!ParseTcp(&pkt[0], pkt.size(), &parsed)) {
      return 0xffffffffu;
    }
    n += static_cast<std::uint32_t>(parsed.seg.len);
  }
  return n;
}

bool CheckBbrFlow() {
  Host host;
  if (!OpenCong(&host, kCongBbr)) {
    return FailTcp("bbr open");
  }
  testpeer::Peer peer = NewPeer(65535);
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt)) {
    return FailTcp("bbr syn");
  }
  host.SetNowUs(0);
  host.Input(&pkt[0], pkt.size());
  if (!host.Pop(&pkt)) {
    return FailTcp("bbr synack");
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &ack;
  if (!TakePkt(&peer, &grab)) {
    return FailTcp("bbr take");
  }
  host.SetNowUs(200000ull);
  host.Input(&ack[0], ack.size());
  std::vector<std::uint8_t> payload(60000, 'B');
  ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host.TestPush(KeyOf(peer), bytes) != 60000) {
    return FailTcp("bbr push");
  }
  std::uint32_t end = 0;
  std::uint32_t first = 0;
  while (host.Pop(&pkt)) {
    ParsedTcp parsed;
    if (!ParseTcp(&pkt[0], pkt.size(), &parsed)) {
      return FailTcp("bbr seg");
    }
    if (parsed.seg.len == 0) {
      continue;
    }
    end = parsed.seg.seq + static_cast<std::uint32_t>(parsed.seg.len);
    first += static_cast<std::uint32_t>(parsed.seg.len);
  }
  if (first != 10000u || end == 0) {
    return FailTcp("bbr iw");
  }
  TcpSeg ackseg;
  ackseg.src_be = peer.src_be;
  ackseg.dst_be = peer.dst_be;
  ackseg.sport = peer.sport;
  ackseg.dport = peer.dport;
  ackseg.seq = peer.snd_nxt;
  ackseg.ack = end;
  ackseg.wnd = 65535;
  ackseg.flags = kTcpAck;
  std::vector<std::uint8_t> raw(128);
  BuiltTcp built;
  built.data = &raw[0];
  built.cap = raw.size();
  if (!WriteTcp(ackseg, &built)) {
    return FailTcp("bbr ack");
  }
  host.SetNowUs(220000ull);
  host.Input(&raw[0], built.size);
  const std::uint32_t more = SumPayload(&host);
  if (more == 0xffffffffu || more < 10000u) {
    return FailTcp("bbr grow");
  }
  return true;
}

const std::uint64_t kKaIdleUs = 300000000ull;
const std::uint64_t kKaIntvlUs = 75000000ull;

struct Seen {
  int n;
  int pure;
  int rst;
  std::uint32_t seq;
  Seen() : n(0), pure(0), rst(0), seq(0) {}
};

bool DrainSeen(Host* host, Seen* seen) {
  *seen = Seen();
  std::vector<std::uint8_t> pkt;
  while (host->Pop(&pkt)) {
    ParsedTcp parsed;
    if (!ParseTcp(&pkt[0], pkt.size(), &parsed)) {
      return false;
    }
    seen->n += 1;
    if ((parsed.seg.flags & kTcpRst) != 0) {
      seen->rst += 1;
      continue;
    }
    if (parsed.seg.flags == kTcpAck && parsed.seg.len == 0) {
      seen->pure += 1;
      seen->seq = parsed.seg.seq;
    }
  }
  return true;
}

bool ShakeAt(Host* host, testpeer::Peer* peer, std::uint64_t now) {
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(peer, &pkt)) {
    return false;
  }
  host->SetNowUs(now);
  host->Input(&pkt[0], pkt.size());
  if (!host->Pop(&pkt)) {
    return false;
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &ack;
  if (!TakePkt(peer, &grab) || ack.empty()) {
    return false;
  }
  host->Input(&ack[0], ack.size());
  Seen extra;
  return DrainSeen(host, &extra) && host->Live() == 1;
}

bool QuietAt(Host* host, std::uint64_t now) {
  host->SetNowUs(now);
  host->Tick();
  Seen seen;
  return DrainSeen(host, &seen) && seen.n == 0;
}

bool ProbeAt(Host* host, std::uint64_t now, std::uint32_t una) {
  host->SetNowUs(now);
  host->Tick();
  Seen seen;
  if (!DrainSeen(host, &seen) || seen.n != 1 || seen.pure != 1 || seen.rst != 0) {
    return false;
  }
  return seen.seq == una - 1u && host->Live() == 1;
}

bool CheckKaIdle(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  // 0 表示还没武装，握手必须放在非 0 时刻。
  const std::uint64_t t0 = 1000000ull;
  if (!ShakeAt(host, &peer, t0)) {
    return FailTcp("ka shake");
  }
  const std::uint32_t una = peer.rcv_nxt;
  host->SetNowUs(t0 + kKaIdleUs - 500000ull);
  if (host->WaitMs() > 500) {
    return FailTcp("ka wait");
  }
  if (!QuietAt(host, t0 + kKaIdleUs - 1ull)) {
    return FailTcp("ka early");
  }
  host->SetNowUs(t0 + kKaIdleUs);
  if (host->WaitMs() != 0) {
    return FailTcp("ka due");
  }
  if (!ProbeAt(host, t0 + kKaIdleUs, una)) {
    return FailTcp("ka probe");
  }
  std::vector<std::uint8_t> ack;
  if (!testpeer::PeerAck(&peer, &ack)) {
    return FailTcp("ka ack");
  }
  const std::uint64_t t1 = t0 + kKaIdleUs;
  host->SetNowUs(t1);
  host->Input(&ack[0], ack.size());
  Seen junk;
  if (!DrainSeen(host, &junk) || junk.n != 0) {
    return FailTcp("ka ack out");
  }
  if (!QuietAt(host, t1 + kKaIdleUs - 1ull)) {
    return FailTcp("ka reset");
  }
  std::uint64_t now = t1 + kKaIdleUs;
  for (int i = 0; i < 9; ++i) {
    if (!ProbeAt(host, now, una)) {
      return FailTcp("ka series");
    }
    now += kKaIntvlUs;
  }
  host->SetNowUs(now);
  host->Tick();
  Seen dead;
  if (!DrainSeen(host, &dead) || dead.rst != 1 || dead.pure != 0 || host->Live() != 0) {
    return FailTcp("ka die");
  }
  return true;
}

bool CheckKaPipe(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  const std::uint64_t t0 = 2000000ull;
  if (!ShakeAt(host, &peer, t0)) {
    return FailTcp("ka pipe shake");
  }
  const char* msg = "inflight";
  ConstBytes bytes;
  bytes.data = reinterpret_cast<const std::uint8_t*>(msg);
  bytes.len = 8;
  if (host->TestPush(KeyOf(peer), bytes) != 8) {
    return FailTcp("ka pipe push");
  }
  Seen sent;
  if (!DrainSeen(host, &sent) || sent.n < 1) {
    return FailTcp("ka pipe seg");
  }
  host->SetNowUs(t0 + kKaIdleUs + kKaIntvlUs);
  host->Tick();
  Seen seen;
  if (!DrainSeen(host, &seen) || seen.pure != 0) {
    return FailTcp("ka pipe probe");
  }
  if (seen.n < 1 || seen.rst != 0 || host->Live() != 1) {
    return FailTcp("ka pipe retx");
  }
  return true;
}

bool CheckKaZero(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  if (!ShakeAt(host, &peer, 0)) {
    return FailTcp("ka zero shake");
  }
  const std::uint64_t far = kKaIdleUs + 10ull * kKaIntvlUs;
  if (!QuietAt(host, far) || host->Live() != 1) {
    return FailTcp("ka zero");
  }
  return true;
}

bool CheckKeepalive() {
  Host idle;
  Host busy;
  Host zero;
  if (!OpenLab(&idle) || !OpenLab(&busy) || !OpenLab(&zero)) {
    return FailTcp("ka open");
  }
  return CheckKaIdle(&idle) && CheckKaPipe(&busy) && CheckKaZero(&zero);
}

bool CheckSendCap() {
  Host host;
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 2;
  opt.pool_bytes = kPoolMinBytes;
  opt.conn_bytes = kDefaultConnBytes;
  if (!host.Open(opt)) {
    return FailTcp("cap open");
  }
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(&host, &peer)) {
    return false;
  }
  const FlowKey key = KeyOf(peer);
  if (!host.TestCanPull(key)) {
    return FailTcp("cap room");
  }
  std::vector<std::uint8_t> payload(kDefaultConnBytes, static_cast<std::uint8_t>('Q'));
  ConstBytes bytes;
  bytes.data = &payload[0];
  bytes.len = payload.size();
  if (host.TestPush(key, bytes) != static_cast<int>(kDefaultConnBytes)) {
    return FailTcp("cap push");
  }
  if (host.TestCanPull(key)) {
    return FailTcp("cap pull");
  }
  std::uint8_t extra[8];
  std::memset(extra, 'Z', sizeof(extra));
  ConstBytes more;
  more.data = extra;
  more.len = sizeof(extra);
  return host.TestPush(key, more) == 0 || FailTcp("cap stop");
}

bool ReserveOne(Host* host, int index, bool want_rst) {
  testpeer::Peer peer = NewPeer(65535);
  peer.sport = static_cast<std::uint16_t>(40000 + index);
  std::vector<std::uint8_t> syn;
  if (!testpeer::PeerSyn(&peer, &syn)) {
    return FailTcp("reserve syn");
  }
  host->Input(&syn[0], syn.size());
  std::vector<std::uint8_t> pkt;
  if (!host->Pop(&pkt)) {
    return FailTcp("reserve out");
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> reply;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &reply;
  if (!TakePkt(&peer, &grab)) {
    return FailTcp("reserve parse");
  }
  if (want_rst) {
    if (!got.rst) {
      return FailTcp("reserve rst");
    }
  } else if (got.rst || !got.syn || got.wnd != 65535) {
    return FailTcp("reserve wnd");
  }
  while (host->Pop(&pkt)) {
  }
  return true;
}

bool CheckReserve() {
  Host host;
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 24;
  opt.pool_bytes = kPoolMinBytes;
  opt.conn_bytes = kDefaultConnBytes;
  if (!host.Open(opt)) {
    return FailTcp("reserve open");
  }
  host.SetNowUs(0);
  for (int i = 0; i < 16; ++i) {
    if (!ReserveOne(&host, i, false)) {
      return false;
    }
  }
  if (!ReserveOne(&host, 16, true)) {
    return false;
  }
  return host.Live() == 16 || FailTcp("reserve live");
}

/// 回归：大量 EST 各占初始接收预留、池压到预留线下时，空 send buf 的连接仍能拉下行
/// （kDownFloorBytes 保底）。以前普通额度为 0 → 所有下行停住，出站缓冲囤满。
bool CheckDownFloor() {
  Host host;
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 24;
  opt.pool_bytes = kPoolMinBytes;
  opt.conn_bytes = kDefaultConnBytes;
  if (!host.Open(opt)) {
    return FailTcp("floor open");
  }
  host.SetNowUs(0);
  FlowKey last;
  for (int i = 0; i < 14; ++i) {
    testpeer::Peer peer = NewPeer(65535);
    peer.sport = static_cast<std::uint16_t>(41000 + i);
    // Shake 末尾按单连接判 Live()==1，这里按累计条数判。
    if (!Shake(&host, &peer) && host.Live() != i + 1) {
      return FailTcp("floor shake");
    }
    last = KeyOf(peer);
  }
  std::vector<std::uint8_t> pkt;
  while (host.Pop(&pkt)) {
  }
  return host.TestCanPull(last) || FailTcp("floor pull");
}

bool SizeIs(const char* text, std::uint32_t expect) {
  std::uint32_t got = 0;
  if (text == 0 || !ParseByteSize(text, &got) || got != expect) {
    return false;
  }
  return true;
}

bool CheckBudget() {
  if (!SizeIs("8m", kDefaultPoolBytes) || !SizeIs("8M", kDefaultPoolBytes) ||
      !SizeIs("8mb", kDefaultPoolBytes) || !SizeIs("256k", kDefaultConnBytes) ||
      !SizeIs("256K", kDefaultConnBytes) || !SizeIs("8388608", kDefaultPoolBytes)) {
    return FailTcp("budget parse");
  }
  std::uint32_t junk = 1;
  if (ParseByteSize("nope", &junk) || ParseByteSize("0", &junk) || ParseByteSize("", &junk)) {
    return FailTcp("budget reject");
  }
  PoolBudget def;
  PoolBudget tight;
  PoolBudget bad_pool;
  PoolBudget bad_conn;
  const int def_blocks = static_cast<int>(kDefaultPoolBytes / kBlockBytes);
  const int def_data = def_blocks - static_cast<int>(kTxHoldBlocks);
  int def_admit = static_cast<int>(kAdmitBytes / kBlockBytes);
  if (def_admit > def_data / 4) {
    def_admit = def_data / 4;
  }
  if (!FitBudget(0, 0, &def) || def.pool_bytes != kDefaultPoolBytes ||
      def.conn_bytes != kDefaultConnBytes || def.rcv_init != kRcvInitBytes ||
      def.blocks != def_blocks || def.tx_hold != static_cast<int>(kTxHoldBlocks) ||
      def.admit != def_admit) {
    return FailTcp("budget default");
  }
  if (!FitBudget(kPoolMinBytes, kDefaultConnBytes, &tight) || tight.blocks != 512 ||
      tight.admit != 64 || tight.rcv_init != kRcvInitBytes) {
    return FailTcp("budget tight");
  }
  if (FitBudget(1024u, 0, &bad_pool) || FitBudget(kPoolMinBytes, 2u * 1024u * 1024u, &bad_conn)) {
    return FailTcp("budget range");
  }
  char text[16];
  FormatByteSize(kDefaultConnBytes, text, sizeof(text));
  if (std::strcmp(text, "256k") != 0) {
    return FailTcp("budget text");
  }
  return true;
}

bool Feed(Host* host, testpeer::Peer* peer, std::uint32_t n) {
  std::uint8_t buf[1000];
  std::memset(buf, 'G', sizeof(buf));
  while (n > 0) {
    testpeer::Chunk chunk;
    chunk.data = buf;
    chunk.len = n > 1000u ? 1000u : n;
    std::vector<std::uint8_t> pkt;
    if (!testpeer::PeerSend(peer, chunk, &pkt)) {
      return FailTcp("grow send");
    }
    host->Input(&pkt[0], pkt.size());
    n -= static_cast<std::uint32_t>(chunk.len);
  }
  return true;
}

struct WndSeen {
  std::uint16_t max_wnd;
  bool hit;
  WndSeen() : max_wnd(0), hit(false) {}
};

bool CollectWnd(Host* host, testpeer::Peer* peer, WndSeen* seen, std::uint16_t mark) {
  std::vector<std::uint8_t> pkt;
  for (int guard = 0; guard < 400 && host->Pop(&pkt); ++guard) {
    testpeer::Taken got;
    std::vector<std::uint8_t> reply;
    Grab grab;
    grab.pkt = &pkt;
    grab.got = &got;
    grab.reply = &reply;
    if (!TakePkt(peer, &grab) || got.rst) {
      return FailTcp("grow parse");
    }
    if (!got.syn && got.wnd > seen->max_wnd) {
      seen->max_wnd = got.wnd;
    }
    if (!got.syn && got.wnd == mark) {
      seen->hit = true;
    }
    if (!reply.empty()) {
      host->Input(&reply[0], reply.size());
    }
  }
  return true;
}

bool CheckGrow() {
  Host host;
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 2;
  opt.pool_bytes = kPoolMinBytes;
  opt.conn_bytes = kDefaultConnBytes;
  if (!host.Open(opt)) {
    return FailTcp("grow open");
  }
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(&host, &peer)) {
    return false;
  }
  const FlowKey key = KeyOf(peer);
  if (!Feed(&host, &peer, 4096u)) {
    return false;
  }
  std::vector<std::uint8_t> got;
  if (!PullAll(&host, key, &got) || got.size() != 4096u) {
    return FailTcp("grow small");
  }
  WndSeen early;
  if (!CollectWnd(&host, &peer, &early, 1024) || early.hit || early.max_wnd > 512) {
    return FailTcp("grow early");
  }
  if (!Feed(&host, &peer, 65536u)) {
    return false;
  }
  WndSeen full;
  if (!CollectWnd(&host, &peer, &full, 1024) || full.hit) {
    return FailTcp("grow held");
  }
  got.clear();
  if (!PullAll(&host, key, &got) || got.size() != 65536u) {
    return FailTcp("grow pull");
  }
  // 非忙流可读满后翻倍到 conn（默认 256KB）；这里 64→128KB（scale7 → 1024）。
  WndSeen grown;
  if (!CollectWnd(&host, &peer, &grown, 1024) || !grown.hit || grown.max_wnd != 1024) {
    return FailTcp("grow wnd");
  }
  return true;
}


/// 回归：上行空闲 kRcvIdleUs 后接收预留缩到 kIdleSpareBytes，块还给池（下行可用）；
/// 已通告右沿内再来的数据按需补块照收。以前每条空闲连接永久占 64KB，200 条吃满 16MB 池。
bool CheckIdleTrim() {
  Host host;
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 2;
  opt.pool_bytes = kPoolMinBytes;
  opt.conn_bytes = kDefaultConnBytes;
  if (!host.Open(opt)) {
    return FailTcp("trim open");
  }
  host.SetNowUs(0);
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(&host, &peer)) {
    return false;
  }
  const FlowKey key = KeyOf(peer);
  std::vector<std::uint8_t> got;
  if (!Feed(&host, &peer, 4000u) || !PullAll(&host, key, &got) || got.size() != 4000u ||
      !Exchange(&host, &peer)) {
    return FailTcp("trim feed");
  }
  Host::PoolSnap before;
  host.FillPoolSnap(&before);
  host.SetNowUs(3000000ull);
  host.Tick();
  Host::PoolSnap after;
  host.FillPoolSnap(&after);
  if (before.spare_kb < 32 || after.spare_kb > 8u /* kIdleSpareBytes */ ||
      after.free_kb < before.free_kb + before.spare_kb - after.spare_kb) {
    return FailTcp("trim spare");
  }
  got.clear();
  if (!Feed(&host, &peer, 30000u) || !PullAll(&host, key, &got) || got.size() != 30000u) {
    return FailTcp("trim lazy");
  }
  return Exchange(&host, &peer) || FailTcp("trim ack");
}

bool PushBlob(Host* host, testpeer::Peer* peer, const FlowKey& key, std::uint32_t n) {
  std::uint8_t buf[4096];
  std::memset(buf, 'B', sizeof(buf));
  std::uint32_t left = n;
  while (left > 0) {
    ConstBytes chunk;
    chunk.data = buf;
    chunk.len = left > sizeof(buf) ? sizeof(buf) : left;
    const int got = host->TestPush(key, chunk);
    if (got <= 0) {
      return false;
    }
    left -= static_cast<std::uint32_t>(got);
    if (!Exchange(host, peer)) {
      return false;
    }
  }
  return true;
}

bool CheckBusyRwnd() {
  Host host;
  HostOpt opt;
  opt.test_app = true;
  opt.mss = 1000;
  opt.max_conn = 4;
  opt.pool_bytes = kDefaultPoolBytes;
  opt.conn_bytes = kDefaultConnBytes;
  opt.busy_rwnd = true;
  if (!host.Open(opt)) {
    return FailTcp("busy open");
  }
  testpeer::Peer peer = NewPeer(65535);
  if (!Shake(&host, &peer)) {
    return false;
  }
  const FlowKey key = KeyOf(peer);
  host.SetNowUs(0);
  host.Tick();
  if (!PushBlob(&host, &peer, key, 250u * 1024u)) {
    return FailTcp("busy push1");
  }
  host.SetNowUs(1000000ull);
  host.Tick();
  if (!PushBlob(&host, &peer, key, 250u * 1024u)) {
    return FailTcp("busy push2");
  }
  host.SetNowUs(2000000ull);
  host.Tick();
  // Tick 内 AdaptRwnd 提升后 Pump 已排队窗口更新，勿先 Exchange 吃掉。
  WndSeen seen;
  if (!CollectWnd(&host, &peer, &seen, 8192) || !seen.hit) {
    return FailTcp("busy promote");
  }
  Host::TcpSnap snap;
  host.FillTcpSnap(&snap);
  if (snap.sample_down == 0) {
    return FailTcp("busy sample delta");
  }
  return true;
}

/// 无主报文：ACK 回 RST；RST 什么都不回（否则两端的无主 RST 互弹成环）。
bool CheckOrphanRst(Host* host) {
  testpeer::Peer peer = NewPeer(65535);
  std::vector<std::uint8_t> syn;
  if (!testpeer::PeerSyn(&peer, &syn)) {
    return FailTcp("orphan syn build");
  }
  std::uint8_t rst[40];
  RstIn in;
  in.data = &syn[0];
  in.size = syn.size();
  RstOut out;
  out.data = rst;
  out.cap = sizeof(rst);
  if (!BuildTcpRst(in, &out) || out.size != 40) {
    return FailTcp("orphan rst build");
  }
  host->SetNowUs(0);
  host->Input(rst, out.size);
  std::vector<std::uint8_t> pkt;
  if (host->Pop(&pkt)) {
    return FailTcp("rst answered with rst");
  }
  return true;
}

struct MockSink {
  int allow;
  int direct_n;
  std::uint16_t last_gso;
  bool last_partial;
  std::vector<std::uint8_t> last_pkt;
  MockSink() : allow(100), direct_n(0), last_gso(0), last_partial(false) {}
};

int MockSinkWrite(void* ctx, const tun::TcpVecReq& req) {
  MockSink* s = static_cast<MockSink*>(ctx);
  if (s->allow <= 0) {
    return 0;
  }
  --s->allow;
  ++s->direct_n;
  s->last_gso = req.gso_size;
  s->last_partial = req.partial_csum;
  s->last_pkt.clear();
  s->last_pkt.reserve(req.total_len);
  for (int i = 0; i < req.count; ++i) {
    const std::uint8_t* p = static_cast<const std::uint8_t*>(req.slices[i].base);
    s->last_pkt.insert(s->last_pkt.end(), p, p + req.slices[i].len);
  }
  return s->last_pkt.size() == req.total_len ? 1 : -1;
}

bool CheckParseSkipCsum() {
  testpeer::Peer peer = NewPeer(65535);
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt) || pkt.size() < 40) {
    return FailTcp("skip csum syn");
  }
  pkt[36] ^= 0xffu;  // 破坏 TCP 校验和
  ParsedTcp parsed;
  if (ParseTcp(&pkt[0], pkt.size(), &parsed, false)) {
    return FailTcp("skip csum should fail");
  }
  if (!ParseTcp(&pkt[0], pkt.size(), &parsed, true) || !parsed.ok) {
    return FailTcp("skip csum should pass");
  }
  return true;
}

bool CheckDirectTxSink() {
  Host host;
  HostOpt opt;
  opt.test_app = true;
  opt.gso = true;
  opt.mss = 1460;
  if (!host.Open(opt)) {
    return FailTcp("sink open");
  }
  MockSink sink;
  host.SetTxSink(MockSinkWrite, &sink, true);
  testpeer::Peer peer = NewPeer(65535);
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt)) {
    return FailTcp("sink syn");
  }
  host.SetNowUs(0);
  host.Input(&pkt[0], pkt.size());
  if (sink.direct_n != 1 || !sink.last_partial || sink.last_pkt.size() < 40) {
    return FailTcp("sink synack");
  }
  // 补齐伪首部部分和以便 testpeer 解析（真实内核由 VIRTIO_NET_HDR_F_NEEDS_CSUM 处理）。
  ParsedTcp synack;
  if (!ParseTcp(&sink.last_pkt[0], sink.last_pkt.size(), &synack, true) ||
      (synack.seg.flags & (kTcpSyn | kTcpAck)) != (kTcpSyn | kTcpAck)) {
    return FailTcp("sink synack parse");
  }
  TcpSeg ack;
  ack.src_be = peer.src_be;
  ack.dst_be = peer.dst_be;
  ack.sport = peer.sport;
  ack.dport = peer.dport;
  ack.seq = peer.snd_nxt;
  ack.ack = synack.seg.seq + 1u;
  ack.wnd = 65535;
  ack.flags = kTcpAck;
  std::vector<std::uint8_t> raw(128);
  BuiltTcp built;
  built.data = &raw[0];
  built.cap = raw.size();
  if (!WriteTcp(ack, &built)) {
    return FailTcp("sink ack build");
  }
  host.SetNowUs(500);
  host.Input(&raw[0], built.size);
  // 推 20KB 跨多 ByteQ 块触发 GSO 零拷贝直写。
  std::vector<std::uint8_t> data(20000, 'Z');
  ConstBytes bytes;
  bytes.data = &data[0];
  bytes.len = data.size();
  if (host.TestPush(KeyOf(peer), bytes) != 20000) {
    return FailTcp("sink push");
  }
  if (sink.direct_n < 2 || sink.last_gso == 0 || !sink.last_partial || sink.last_pkt.size() <= 1500) {
    return FailTcp("sink gso direct");
  }
  // 确认已发字节腾出 cwnd，然后模拟 EAGAIN 回退到 outq 并保留 FrontPartialCsum。
  ParsedTcp sent;
  if (!ParseTcp(&sink.last_pkt[0], sink.last_pkt.size(), &sent, true) || sent.seg.len == 0) {
    return FailTcp("sink sent parse");
  }
  sink.allow = 0;
  ack.ack = sent.seg.seq + static_cast<std::uint32_t>(sent.seg.len);
  built.size = 0;
  if (!WriteTcp(ack, &built)) {
    return FailTcp("sink ack2 build");
  }
  host.SetNowUs(1000);
  host.Input(&raw[0], built.size);
  const std::uint8_t* fd = 0;
  std::size_t fn = 0;
  if (!host.Front(&fd, &fn) || !host.FrontPartialCsum() || fn <= 40) {
    return FailTcp("sink fallback outq");
  }
  host.PopFront();
  host.ResetTxBlocked();
  return true;
}

bool CheckByteQSlab() {
  detail::Pool pool;
  if (!pool.Open(0, 0)) {
    return FailTcp("slab pool");
  }
  const int base_free = pool.free_n;
  detail::ByteQ q;
  detail::ReadSlab rslab;
  q.PrepareRead(&pool, 20000u, false, &rslab);
  if (rslab.count < 3) {
    return FailTcp("slab prepare");
  }
  // 模拟只读了 10000 字节（部分块用满，剩余未用块应释放）。
  std::uint32_t fill_rem = 10000u;
  for (int i = 0; i < rslab.count && fill_rem > 0; ++i) {
    const std::uint32_t m = fill_rem < rslab.lens[i] ? fill_rem : static_cast<std::uint32_t>(rslab.lens[i]);
    std::memset(rslab.ptrs[i], static_cast<int>(0x41 + i), m);
    fill_rem -= m;
  }
  q.CommitRead(&pool, rslab, 10000u);
  if (q.Size() != 10000u) {
    return FailTcp("slab commit size");
  }
  // 再准备一次应复用 tail 剩余空间，模拟 0 读归还所有新块。
  detail::ReadSlab rslab2;
  q.PrepareRead(&pool, 16000u, false, &rslab2);
  if (rslab2.count < 2 || rslab2.ids[0] != -1) {
    return FailTcp("slab reuse tail");
  }
  q.CommitRead(&pool, rslab2, 0);
  if (q.Size() != 10000u) {
    return FailTcp("slab zero commit");
  }
  detail::SendSlab sslab;
  q.CollectSend(&pool, 1000u, 9000u, &sslab);
  if (sslab.total != 9000u || sslab.count < 2) {
    return FailTcp("slab collect");
  }
  q.Clear(&pool);
  if (pool.free_n != base_free) {
    return FailTcp("slab leak");
  }
  return true;
}

bool CheckBatchAck() {
  Host host;
  if (!OpenLab(&host)) {
    return FailTcp("batch ack open");
  }
  testpeer::Peer peer = NewPeer(65535);
  std::vector<std::uint8_t> pkt;
  if (!testpeer::PeerSyn(&peer, &pkt)) {
    return FailTcp("batch ack syn");
  }
  host.SetNowUs(0);
  host.Input(&pkt[0], pkt.size());
  if (!host.Pop(&pkt)) {
    return FailTcp("batch ack synack");
  }
  testpeer::Taken got;
  std::vector<std::uint8_t> ack;
  Grab grab;
  grab.pkt = &pkt;
  grab.got = &got;
  grab.reply = &ack;
  if (!TakePkt(&peer, &grab)) {
    return FailTcp("batch ack take");
  }
  host.SetNowUs(1000);
  host.Input(&ack[0], ack.size());
  // 在同一批次内连续喂入 4 个按序数据包，应合并为 1 个累计 ACK。
  std::vector<std::uint8_t> payload(1000, 'A');
  host.BeginBatch();
  for (int i = 0; i < 4; ++i) {
    TcpSeg seg;
    seg.src_be = peer.src_be;
    seg.dst_be = peer.dst_be;
    seg.sport = peer.sport;
    seg.dport = peer.dport;
    seg.seq = peer.snd_nxt;
    seg.ack = peer.rcv_nxt;
    seg.wnd = 65535;
    seg.flags = kTcpAck;
    seg.payload = &payload[0];
    seg.len = payload.size();
    std::vector<std::uint8_t> raw(1200);
    BuiltTcp b;
    b.data = &raw[0];
    b.cap = raw.size();
    if (!WriteTcp(seg, &b)) {
      return FailTcp("batch ack seg");
    }
    peer.snd_nxt += static_cast<std::uint32_t>(payload.size());
    host.Input(&raw[0], b.size);
  }
  int mid_acks = 0;
  while (host.Pop(&pkt)) {
    ++mid_acks;
  }
  host.EndBatch();
  int end_acks = 0;
  std::uint32_t last_ack = 0;
  while (host.Pop(&pkt)) {
    ParsedTcp parsed;
    if (!ParseTcp(&pkt[0], pkt.size(), &parsed)) {
      return FailTcp("batch ack parse");
    }
    last_ack = parsed.seg.ack;
    ++end_acks;
  }
  if (mid_acks != 0 || end_acks != 1 || last_ack != peer.snd_nxt) {
    return FailTcp("batch ack coalesce");
  }
  return true;
}

bool CheckTcp() {
  if (!CheckBudget()) {
    return false;
  }
  if (!detail::PoolAccountOk()) {
    return FailTcp("pool");
  }
  if (!CheckSendCap() || !CheckReserve() || !CheckDownFloor() || !CheckGrow() ||
      !CheckBusyRwnd()) {
    return false;
  }
  Host reorder;
  Host dup;
  Host zero;
  Host fast;
  Host rto;
  Host give;
  Host fin;
  Host orphan;
  if (!OpenLab(&reorder) || !OpenLab(&dup) || !OpenLab(&zero) || !OpenLab(&fast) ||
      !OpenLab(&rto) || !OpenLab(&give) || !OpenLab(&fin) || !OpenLab(&orphan)) {
    return FailTcp("open");
  }
  return CheckOrphanRst(&orphan) && CheckReorder(&reorder) && CheckDupAndFin(&dup) && CheckZeroWnd(&zero) &&
         CheckFinIdle(&fin) && CheckIdleTrim() && CheckFast(&fast) && CheckRto(&rto) && CheckGiveUp(&give) && CheckGsoCap() && CheckGsoRetx(false) && CheckGsoRetx(true) &&
         CheckCubicMath() && CheckOpts() && CheckPace() && CheckPaceIdle() &&
         CheckInFlightWait() && CheckRack() &&
         CheckBbrMath() &&
         CheckBbrLoss() && CheckBbrRounds() && CheckBbrProbe() && CheckBbrFlow() &&
         CheckKeepalive() && CheckParseSkipCsum() && CheckDirectTxSink() && CheckByteQSlab() &&
         CheckBatchAck();
}

}  // namespace

bool SelfCheck() {
  return CheckSeq() && CheckIpSum() && CheckSack() && CheckRto() && CheckRst() && CheckTcp();
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
