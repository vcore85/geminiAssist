#include "pcli/net/mpq.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <vector>

#include "mpq_quic.hpp"

extern "C" {
#include <picotls/openssl.h>
#include "picoquic_internal.h"
}

namespace pcli {
namespace mpq {
namespace {

const std::size_t kDgLen = 200;
const int kDgCount = 64;

/// 内存里的一个 UDP 包。
struct SimPkt {
  std::vector<std::uint8_t> bytes;
  sockaddr_storage from;
  sockaddr_storage to;
};

/// 每一端的回调计数。
struct SideCtx {
  bool ready;
  int dg_rx;
  int dg_left;
  int paths;
  SideCtx() : ready(false), dg_rx(0), dg_left(0), paths(0) {}
};

int OnEvent(picoquic_cnx_t* cnx, std::uint64_t, std::uint8_t* bytes, std::size_t length,
            picoquic_call_back_event_t ev, void* ctx, void*) {
  SideCtx* s = static_cast<SideCtx*>(ctx);
  if (s == 0) {
    return 0;
  }
  switch (ev) {
    case picoquic_callback_ready:
      s->ready = true;
      break;
    case picoquic_callback_datagram:
      if (length == kDgLen && bytes[0] == 0x5a) {
        ++s->dg_rx;
      }
      break;
    case picoquic_callback_prepare_datagram: {
      if (s->dg_left <= 0 || length < kDgLen) {
        picoquic_provide_datagram_buffer_ex(bytes, 0,
                                            s->dg_left > 0 ? picoquic_datagram_active_any_path
                                                           : picoquic_datagram_not_active);
        break;
      }
      --s->dg_left;
      std::uint8_t* out = picoquic_provide_datagram_buffer_ex(
          bytes, kDgLen,
          s->dg_left > 0 ? picoquic_datagram_active_any_path : picoquic_datagram_not_active);
      if (out != 0) {
        std::memset(out, 0x5a, kDgLen);
      }
      break;
    }
    case picoquic_callback_path_available:
      ++s->paths;
      break;
    case picoquic_callback_almost_ready:
    default:
      break;
  }
  (void)cnx;
  return 0;
}

void SetAddr(sockaddr_storage* ss, const char* ip, std::uint16_t port) {
  std::memset(ss, 0, sizeof(*ss));
  sockaddr_in* a = reinterpret_cast<sockaddr_in*>(ss);
  a->sin_family = AF_INET;
  a->sin_port = htons(port);
  ::inet_pton(AF_INET, ip, &a->sin_addr);
}

std::uint16_t PortOf(const sockaddr_storage& ss) {
  return ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
}

/// 自签 P-256 证书和私钥（DER）。只给自检用。
bool MakeCert(std::vector<std::uint8_t>* cert, EVP_PKEY** key) {
  EVP_PKEY* pk = EVP_EC_gen("P-256");
  X509* x = X509_new();
  bool ok = pk != 0 && x != 0;
  if (ok) {
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, pk);
    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("mpq.test"), -1, -1, 0);
    X509_set_issuer_name(x, name);
    ok = X509_sign(x, pk, EVP_sha256()) > 0;
  }
  if (ok) {
    const int cl = i2d_X509(x, 0);
    ok = cl > 0;
    if (ok) {
      cert->resize(static_cast<std::size_t>(cl));
      unsigned char* cp = &(*cert)[0];
      i2d_X509(x, &cp);
    }
  }
  X509_free(x);
  if (ok) {
    *key = pk;
  } else {
    EVP_PKEY_free(pk);
  }
  return ok;
}

/// 把证书交给 picoquic（它接管 iovec 与 base 的所有权）。
/// picoquic 头里声明的 picoquic_set_tls_key 没有实现，签名器直接挂到 picotls 上下文。
bool InstallCert(picoquic_quic_t* q, const std::vector<std::uint8_t>& cert, EVP_PKEY* key) {
  ptls_iovec_t* list = static_cast<ptls_iovec_t*>(std::malloc(sizeof(ptls_iovec_t)));
  std::uint8_t* base = static_cast<std::uint8_t*>(std::malloc(cert.size()));
  if (list == 0 || base == 0) {
    std::free(list);
    std::free(base);
    return false;
  }
  std::memcpy(base, &cert[0], cert.size());
  list[0] = ptls_iovec_init(base, cert.size());
  picoquic_set_tls_certificate_chain(q, list, 1);
  ptls_openssl_sign_certificate_t* signer = static_cast<ptls_openssl_sign_certificate_t*>(
      std::malloc(sizeof(ptls_openssl_sign_certificate_t)));
  if (signer == 0 || ptls_openssl_init_sign_certificate(signer, key) != 0) {
    std::free(signer);
    return false;
  }
  ptls_context_t* ctx = static_cast<ptls_context_t*>(q->tls_master_ctx);
  ctx->sign_certificate = &signer->super;
  picoquic_enforce_client_only(q, 0);
  return true;
}

picoquic_quic_t* MakeQuic(std::uint64_t* sim_time, SideCtx* side, bool server) {
  QuicOpt opt;
  opt.server = server;
  opt.insecure = true;
  opt.paths = 4;
  opt.clock = sim_time;
  opt.cb = OnEvent;
  opt.cb_ctx = side;
  return NewQuic(opt);
}

/// 两端之间的内存链路。
struct Sim {
  std::uint64_t now;
  picoquic_quic_t* cli;
  picoquic_quic_t* srv;
  SideCtx cside;
  SideCtx sside;
  std::deque<SimPkt> to_srv;
  std::deque<SimPkt> to_cli;
  int srv_short_port[2];
  Sim() : now(1000000), cli(0), srv(0) {
    srv_short_port[0] = 0;
    srv_short_port[1] = 0;
  }
};

void Drain(Sim* sim, picoquic_quic_t* q, std::deque<SimPkt>* out) {
  for (int guard = 0; guard < 256; ++guard) {
    SimPkt p;
    p.bytes.resize(PICOQUIC_MAX_PACKET_SIZE);
    std::size_t len = 0;
    int if_index = 0;
    picoquic_connection_id_t log_cid;
    picoquic_cnx_t* last = 0;
    std::memset(&p.from, 0, sizeof(p.from));
    std::memset(&p.to, 0, sizeof(p.to));
    if (picoquic_prepare_next_packet_ex(q, sim->now, &p.bytes[0], p.bytes.size(), &len, &p.to,
                                        &p.from, &if_index, &log_cid, &last, 0) != 0 ||
        len == 0) {
      return;
    }
    p.bytes.resize(len);
    if (p.from.ss_family == 0 && q == sim->cli) {
      SetAddr(&p.from, "10.0.0.1", 40001);
    }
    out->push_back(p);
  }
}

void Deliver(Sim* sim, picoquic_quic_t* q, std::deque<SimPkt>* in) {
  while (!in->empty()) {
    SimPkt& p = in->front();
    if (q == sim->srv && !p.bytes.empty() && (p.bytes[0] & 0x80) == 0) {
      const std::uint16_t port = PortOf(p.to);
      if (port == 30001) {
        ++sim->srv_short_port[0];
      } else if (port == 30002) {
        ++sim->srv_short_port[1];
      }
    }
    picoquic_cnx_t* first = 0;
    picoquic_incoming_packet_ex(q, &p.bytes[0], p.bytes.size(),
                                reinterpret_cast<sockaddr*>(&p.from),
                                reinterpret_cast<sockaddr*>(&p.to), 0, 0, &first, sim->now);
    in->pop_front();
  }
}

void Step(Sim* sim) {
  Drain(sim, sim->cli, &sim->to_srv);
  Drain(sim, sim->srv, &sim->to_cli);
  sim->now += 1000;
  Deliver(sim, sim->srv, &sim->to_srv);
  Deliver(sim, sim->cli, &sim->to_cli);
}

bool RunUntil(Sim* sim, bool (*done)(const Sim*), int max_steps) {
  for (int i = 0; i < max_steps; ++i) {
    if (done(sim)) {
      return true;
    }
    Step(sim);
  }
  return done(sim);
}

bool BothReady(const Sim* s) { return s->cside.ready && s->sside.ready; }
/// 首条路径不发 path_available，第二条验证通过后才发。
bool TwoPaths(const Sim* s) { return s->cside.paths >= 1; }
bool AllDatagrams(const Sim* s) { return s->sside.dg_rx >= kDgCount; }

bool Fail(const char* why) {
  std::cerr << "mpquic self-check failed: " << why << "\n";
  return false;
}

bool RunSim(Sim* sim, picoquic_cnx_t* cnx) {
  if (!RunUntil(sim, BothReady, 400)) {
    return Fail("handshake");
  }
  sockaddr_storage peer;
  sockaddr_storage local;
  SetAddr(&peer, "10.0.0.2", 30002);
  SetAddr(&local, "10.0.0.1", 40002);
  if (picoquic_probe_new_path_ex(cnx, reinterpret_cast<sockaddr*>(&peer),
                                 reinterpret_cast<sockaddr*>(&local), 0, sim->now, 0) != 0) {
    return Fail("probe path");
  }
  if (!RunUntil(sim, TwoPaths, 400)) {
    return Fail("second path");
  }
  sim->cside.dg_left = kDgCount;
  picoquic_mark_datagram_ready(cnx, 1);
  if (!RunUntil(sim, AllDatagrams, 400)) {
    return Fail("datagram");
  }
  if (sim->srv_short_port[0] == 0 || sim->srv_short_port[1] == 0) {
    return Fail("path traffic");
  }
  return true;
}

/// 记下交付的首字节。
class SeqSink : public Reorder::Sink {
 public:
  void Deliver(const std::uint8_t* data, std::size_t n) {
    got.push_back(n > 0 ? data[0] : 0xff);
  }
  std::vector<std::uint8_t> got;
};

void PushAt(Reorder* r, std::uint32_t seq, std::uint64_t path, std::uint64_t now,
            SeqSink* sink) {
  const std::uint8_t b = static_cast<std::uint8_t>(seq);
  Reorder::Pkt p;
  p.seq = seq;
  p.path = path;
  p.data = &b;
  p.len = 1;
  r->Push(p, now, sink);
}

bool CtlCheck() {
  std::string buf;
  if (!PutCtl(kCtlOpen, ChanBytes(0x1234) + "hy2", &buf) || !PutCtl(kCtlOk, "", &buf)) {
    return false;
  }
  std::string part = buf.substr(0, 4);
  CtlMsg m;
  if (TakeCtl(&part, &m) != 0) {
    return false;
  }
  std::uint16_t chan = 0;
  if (TakeCtl(&buf, &m) != 1 || m.type != kCtlOpen || !ChanOf(m.body, &chan) || chan != 0x1234 ||
      m.body.substr(2) != "hy2") {
    return false;
  }
  if (TakeCtl(&buf, &m) != 1 || m.type != kCtlOk || !buf.empty()) {
    return false;
  }
  std::string bad("\x01\xff\xff", 3);
  std::uint8_t hdr[kDgHdr];
  std::uint32_t seq = 0;
  PutDgHdr(hdr, 7, 0xdeadbeef);
  return TakeCtl(&bad, &m) == -1 && GetDgHdr(hdr, kDgHdr, &chan, &seq) && chan == 7 &&
         seq == 0xdeadbeef && !GetDgHdr(hdr, kDgHdr - 1, &chan, &seq);
}

bool ObfsRound(const std::uint8_t* p, std::size_t n) {
  std::uint8_t out[1400 + kObfsSalt];
  const std::size_t w = ObfsWrap("obfs-key", p, n, out, sizeof(out));
  if (w != n + kObfsSalt) {
    return false;
  }
  std::uint8_t buf[1400 + kObfsSalt];
  std::memcpy(buf, out, w);
  const std::size_t u = ObfsUnwrap("obfs-key", buf, w);
  return u == n && std::memcmp(buf + kObfsSalt, p, n) == 0;
}

bool ObfsCheck() {
  std::uint8_t p[1400];
  for (int i = 0; i < 1400; ++i) {
    p[i] = static_cast<std::uint8_t>(i * 3);
  }
  std::uint8_t short_buf[kObfsSalt];
  return ObfsRound(p, 7) && ObfsRound(p, 8) && ObfsRound(p, 9) && ObfsRound(p, 1400) &&
         ObfsUnwrap("obfs-key", short_buf, kObfsSalt) == 0;
}

bool ByteQCheck() {
  ByteQ q(4);
  const std::uint8_t v[] = {1, 2, 3, 4, 5};
  for (int i = 0; i < 4; ++i) {
    if (!q.Push(&v[i], 1)) {
      return false;
    }
  }
  if (q.Push(&v[0], 1) || q.At(0)[0] != 1) {
    return false;
  }
  q.Pop();
  q.Erase(1);
  if (q.Size() != 2 || q.At(0)[0] != 2 || q.At(1)[0] != 4) {
    return false;
  }
  q.Clear();
  const std::uint8_t hdr[] = {9, 8};
  const std::uint8_t body[] = {7, 6};
  if (!q.PushHdr(hdr, 2, body, 2) || q.LenAt(0) != 4 || q.At(0)[0] != 9 || q.At(0)[3] != 6) {
    return false;
  }
  ByteQ r(4);
  for (int i = 0; i < 4; ++i) {
    if (!r.Push(&v[i], 1)) {
      return false;
    }
  }
  r.Pop();
  r.Pop();
  r.Pop();
  if (!r.Push(&v[4], 1) || r.Size() != 2 || r.At(0)[0] != 4 || r.At(1)[0] != 5) {
    return false;
  }
  r.Pop();
  return r.Size() == 1 && r.At(0)[0] == 5;
}

bool ReorderCheck() {
  // A=1、B=2 两条路径。B 先到的 12 要等 A 越过 11；13 丢在 A 上且 A 不再来包，只能等计时器。
  Reorder r(5000);
  SeqSink sink;
  PushAt(&r, 10, 1, 0, &sink);
  PushAt(&r, 12, 2, 100, &sink);
  PushAt(&r, 11, 1, 200, &sink);
  PushAt(&r, 14, 2, 300, &sink);
  // 10/11/12 已交付，只剩 14（t_in=300），hold=5000 → 还要等 5000。
  if (r.WaitUs(300) != 5000 || r.WaitUs(5299) != 1 || r.WaitUs(5300) != 0) {
    return false;
  }
  r.Expire(6000, &sink);
  PushAt(&r, 13, 1, 6100, &sink);
  const std::uint8_t want[] = {10, 11, 12, 14, 13};
  if (sink.got.size() != sizeof(want) || std::memcmp(&sink.got[0], want, sizeof(want)) != 0) {
    return false;
  }
  const Reorder::Stats& st = r.stats();
  if (st.held != 2 || st.skipped != 1 || st.timeout != 1 || st.late != 1 ||
      r.WaitUs(7000) != -1) {
    return false;
  }
  // 1 丢在 A 上：B 送来 2 时 A 还没越过 1，要等；A 送来 3 后不等计时器立刻判丢。
  Reorder mp(1000000);
  SeqSink s4;
  PushAt(&mp, 0, 7, 0, &s4);
  PushAt(&mp, 2, 9, 0, &s4);
  if (s4.got.size() != 1) {
    return false;
  }
  PushAt(&mp, 3, 7, 0, &s4);
  if (s4.got.size() != 3 || s4.got[1] != 2 || mp.stats().skipped != 1 ||
      mp.stats().timeout != 0) {
    return false;
  }
  // 单路径：后到的更大 seq 不能立刻判丢，要等 hold。
  Reorder one(5000);
  SeqSink s1;
  PushAt(&one, 0, 3, 0, &s1);
  PushAt(&one, 2, 3, 100, &s1);
  if (s1.got.size() != 1 || one.stats().skipped != 0) {
    return false;
  }
  one.Expire(5100, &s1);
  if (s1.got.size() != 2 || s1.got[1] != 2 || one.stats().timeout != 1) {
    return false;
  }
  // 两个空洞后的包：WaitUs 跟最早 t_in，不扫窗口。
  Reorder tmin(1000);
  SeqSink tsink;
  PushAt(&tmin, 0, 1, 0, &tsink);
  PushAt(&tmin, 2, 1, 100, &tsink);
  PushAt(&tmin, 3, 1, 400, &tsink);
  if (tsink.got.size() != 1 || tmin.WaitUs(400) != 700 || tmin.WaitUs(1100) != 0) {
    return false;
  }
  tmin.Expire(1100, &tsink);
  if (tsink.got.size() != 3 || tsink.got[1] != 2 || tsink.got[2] != 3 ||
      tmin.WaitUs(1100) != -1) {
    return false;
  }
  // 按序直送后连冲缓冲：补上 1 立刻放出 2,3,4，队列空。
  Reorder run(5000);
  SeqSink sr;
  PushAt(&run, 0, 1, 0, &sr);
  if (sr.got.size() != 1 || run.WaitUs(0) != -1) {
    return false;
  }
  PushAt(&run, 2, 1, 100, &sr);
  PushAt(&run, 3, 1, 200, &sr);
  PushAt(&run, 4, 1, 300, &sr);
  if (sr.got.size() != 1 || run.WaitUs(300) != 4800) {
    return false;
  }
  PushAt(&run, 1, 1, 400, &sr);
  if (sr.got.size() != 5 || sr.got[4] != 4 || run.WaitUs(400) != -1) {
    return false;
  }
  Reorder pass(0);
  SeqSink s2;
  PushAt(&pass, 5, 1, 0, &s2);
  PushAt(&pass, 3, 1, 0, &s2);
  // 窗口外的跳跃：先交付缓冲，再从新 seq 继续。
  Reorder far(5000);
  SeqSink s3;
  PushAt(&far, 0, 1, 0, &s3);
  PushAt(&far, 2, 2, 0, &s3);
  PushAt(&far, 2000, 2, 0, &s3);
  // 全程按序后窗口跃迁：count_==0，不分配槽，直送。
  Reorder jump(5000);
  SeqSink sj;
  PushAt(&jump, 0, 1, 0, &sj);
  PushAt(&jump, 1, 1, 0, &sj);
  PushAt(&jump, 2000, 1, 0, &sj);
  return s2.got.size() == 2 && s3.got.size() == 3 && s3.got[1] == 2 &&
         s3.got[2] == static_cast<std::uint8_t>(2000) && sj.got.size() == 3 &&
         sj.got[2] == static_cast<std::uint8_t>(2000) && jump.WaitUs(0) == -1;
}

/// 一种 AEAD 的加密 + 解密耗时。返回 false 表示算法不可用或解密失败。
bool BenchOne(const char* name, ptls_aead_algorithm_t* algo, std::size_t len, int iters) {
  std::uint8_t key[32];
  std::uint8_t iv[12];
  std::memset(key, 0x11, sizeof(key));
  std::memset(iv, 0x22, sizeof(iv));
  ptls_aead_context_t* enc = ptls_aead_new_direct(algo, 1, key, iv);
  ptls_aead_context_t* dec = ptls_aead_new_direct(algo, 0, key, iv);
  if (enc == 0 || dec == 0) {
    if (enc != 0) {
      ptls_aead_free(enc);
    }
    if (dec != 0) {
      ptls_aead_free(dec);
    }
    std::printf("%-22s unavailable\n", name);
    return false;
  }
  std::vector<std::uint8_t> plain(len, 0x5a);
  std::vector<std::uint8_t> sealed(len + algo->tag_size);
  std::vector<std::uint8_t> opened(len + algo->tag_size);
  const std::uint8_t aad[16] = {0};
  std::uint64_t enc_ns = 0;
  std::uint64_t dec_ns = 0;
  bool ok = true;
  for (int i = 0; i < iters && ok; ++i) {
    const std::uint64_t t0 = NowNs();
    const std::size_t n = ptls_aead_encrypt(enc, &sealed[0], &plain[0], len,
                                            static_cast<std::uint64_t>(i), aad, sizeof(aad));
    const std::uint64_t t1 = NowNs();
    const std::size_t m = ptls_aead_decrypt(dec, &opened[0], &sealed[0], n,
                                            static_cast<std::uint64_t>(i), aad, sizeof(aad));
    dec_ns += NowNs() - t1;
    enc_ns += t1 - t0;
    ok = m == len;
  }
  ptls_aead_free(enc);
  ptls_aead_free(dec);
  if (!ok) {
    std::printf("%-22s decrypt failed\n", name);
    return false;
  }
  const double e = static_cast<double>(enc_ns) / iters;
  const double d = static_cast<double>(dec_ns) / iters;
  std::printf("%-22s enc=%7.0f ns/pkt (%6.1f MB/s)  dec=%7.0f ns/pkt (%6.1f MB/s)\n", name, e,
              len * 1000.0 / e, d, len * 1000.0 / d);
  return true;
}

/// /proc/cpuinfo 里第一行 Features / flags，看有没有 aes / pmull。
void PrintCpuFlags() {
  FILE* f = std::fopen("/proc/cpuinfo", "r");
  if (f == 0) {
    return;
  }
  char line[2048];
  while (std::fgets(line, sizeof(line), f) != 0) {
    if (std::strncmp(line, "Features", 8) == 0 || std::strncmp(line, "flags", 5) == 0) {
      const bool aes = std::strstr(line, " aes") != 0;
      const bool pmull = std::strstr(line, " pmull") != 0 || std::strstr(line, " pclmulqdq") != 0;
      std::printf("cpu aes=%s pmull/clmul=%s\n", aes ? "yes" : "no", pmull ? "yes" : "no");
      break;
    }
  }
  std::fclose(f);
}

}  // namespace

int CryptoBench(std::size_t len, int iters) {
  if (len == 0 || len > 65536 || iters <= 0) {
    return 2;
  }
  PrintCpuFlags();
  std::printf("aead len=%u iters=%d (picotls + OpenSSL %s)\n", static_cast<unsigned>(len), iters,
              OpenSSL_version(OPENSSL_VERSION));
  bool any = BenchOne("aes128gcm", &ptls_openssl_aes128gcm, len, iters);
  any = BenchOne("aes256gcm", &ptls_openssl_aes256gcm, len, iters) || any;
#if defined(PTLS_OPENSSL_HAVE_CHACHA20_POLY1305)
  any = BenchOne("chacha20poly1305", &ptls_openssl_chacha20poly1305, len, iters) || any;
#endif
  return any ? 0 : 1;
}

bool SelfCheck() {
  if (!CtlCheck()) {
    return Fail("ctl");
  }
  if (!ObfsCheck()) {
    return Fail("obfs");
  }
  if (!ByteQCheck()) {
    return Fail("byteq");
  }
  if (!ReorderCheck()) {
    return Fail("reorder");
  }
  std::vector<std::uint8_t> cert;
  EVP_PKEY* key = 0;
  if (!MakeCert(&cert, &key)) {
    return Fail("cert");
  }
  Sim sim;
  sim.cli = MakeQuic(&sim.now, &sim.cside, false);
  sim.srv = MakeQuic(&sim.now, &sim.sside, true);
  bool ok = sim.cli != 0 && sim.srv != 0 && InstallCert(sim.srv, cert, key);
  EVP_PKEY_free(key);
  if (!ok) {
    Fail("context");
  }
  picoquic_cnx_t* cnx = 0;
  if (ok) {
    sockaddr_storage srv_addr;
    sockaddr_storage cli_addr;
    SetAddr(&srv_addr, "10.0.0.2", 30001);
    SetAddr(&cli_addr, "10.0.0.1", 40001);
    cnx = picoquic_create_cnx(sim.cli, picoquic_null_connection_id, picoquic_null_connection_id,
                              reinterpret_cast<sockaddr*>(&srv_addr), sim.now, 0, "mpq.test",
                              kAlpnH3, 1);
    ok = cnx != 0;
    if (ok) {
      picoquic_set_callback(cnx, OnEvent, &sim.cside);
      ok = picoquic_start_client_cnx(cnx) == 0;
    }
    if (!ok) {
      Fail("client cnx");
    }
  }
  if (ok) {
    ok = RunSim(&sim, cnx);
  }
  if (sim.cli != 0) {
    picoquic_free(sim.cli);
  }
  if (sim.srv != 0) {
    picoquic_free(sim.srv);
  }
  return ok;
}

}  // namespace mpq
}  // namespace pcli
