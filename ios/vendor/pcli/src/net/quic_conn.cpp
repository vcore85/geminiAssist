#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "pcli/net/quic_conn.hpp"
#include "pcli/net/hop.hpp"
#include "pcli/log.hpp"

#include "pcli/net/quic.hpp"

#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#include "pcli/net/win_cert_store.hpp"
#include <chrono>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <cstring>
#include <new>

namespace pcli {
namespace quic {

namespace {

/// rx 读空后保留的最大 capacity（= 初始流窗口量级）；只有调大过窗口的流读空时才释放。
const std::size_t kKeepCap = 256 * 1024;
const int kPumpN = 64;
/// 上行令牌低于这个就不发下一包（约一个 QUIC 包）。
const std::uint64_t kTxMin = 1200;
/// 空闲/堵住时忽略短于这个的 ngtcp2 定时器（1ms granularity 和残留 pacing）。
const int kIdleFloorMs = 20;
/// 下行每流窗口上限：活跃流少时单流可到 2MB（200ms RTT 下 ~10MB/s）。
const std::uint64_t kRxStreamWinMax = 2ull * 1024ull * 1024ull;
/// 下行每流窗口下限（流再多也保证每条能走）。
const std::uint64_t kRxStreamWinMin = 64ull * 1024ull;
/// 下行窗口超出初始 kRxStreamWin 部分的总预算（所有 app 流合计）：
/// 每活跃流目标 = 预算 / 活跃流数，夹在 [Min, Max]；超额部分合计不超过预算。
/// 只按最近 kRxActiveNs 内被读过的流分，空闲连接不摊薄下载流。
const std::uint64_t kRxBudget = 8ull * 1024ull * 1024ull;
const ngtcp2_tstamp kRxActiveNs = NGTCP2_SECONDS;
/// 在途字节超过它才算“有数据在等确认”（只剩 PING/ACK 不算）。
const std::size_t kMaxUdpPayload = 1252;
/// QUIC 短包头（DCID ≤20）+ AEAD 标签 + DATAGRAM 帧头的上限，留余量。
const std::size_t kDgQuicOverhead = 48;
/// 握手完成后多久还没拿到认证结果就拆掉重连（新源端口）。
const ngtcp2_tstamp kAuthTimeoutNs = 8 * NGTCP2_SECONDS;
/// 已认证会话连续多久一个包都没收到就拆掉重连。保活 2s 一个 PING，正常必有 ACK。
const ngtcp2_tstamp kRxSilentNs = 12 * NGTCP2_SECONDS;
/// 有数据在途却多久没有应用层进展就拆掉重连。小包照通、大包丢的路径上收包不断，
/// rx silent 不触发，连接会一直重传同一批包。
const ngtcp2_tstamp kStallNs = 10 * NGTCP2_SECONDS;

// picotls 只给 key_exchanges[0] 带 key_share。all[] 把 P-521 放第一位，
// quic-go 默认曲线没有 P-521，会 HelloRetry 或直接丢掉。X25519 放前面。
ptls_key_exchange_algorithm_t* kKeyExchanges[] = {
#if PTLS_OPENSSL_HAVE_X25519
    &ptls_openssl_x25519,
#endif
    &ptls_openssl_secp256r1,
#ifdef PTLS_OPENSSL_HAVE_SECP384R1
    &ptls_openssl_secp384r1,
#endif
    0};

ptls_cipher_suite_t* kCipherSuites[] = {
    &ptls_openssl_aes128gcmsha256, &ptls_openssl_aes256gcmsha384,
#if PTLS_OPENSSL_HAVE_CHACHA20_POLY1305
    &ptls_openssl_chacha20poly1305sha256,
#endif
    0};

// insecure 的 verify 回调不能让 algos 为空，否则组 ClientHello 时崩。
const std::uint16_t kSigAlgos[] = {
    PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256,
#ifdef PTLS_OPENSSL_HAVE_SECP384R1
    PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384,
#endif
#ifdef PTLS_OPENSSL_HAVE_SECP521R1
    PTLS_SIGNATURE_ECDSA_SECP521R1_SHA512,
#endif
    PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256, PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384,
    PTLS_SIGNATURE_RSA_PSS_RSAE_SHA512, UINT16_MAX};

const char* Tag(const Conn* c) { return c->opts.tag != 0 ? c->opts.tag : "quic"; }

Pipe* FindPipe(Conn* c, std::int64_t id) {
  for (std::size_t i = 0; i < c->pipes.size(); ++i) {
    Pipe* p = c->pipes[i];
    if (p != 0 && p->id == id) {
      return p;
    }
  }
  return 0;
}

/// 关掉迁移留下的旧套接字。hold 里还指着它的包改走当前 fd。
void ClosePrev(Conn* c) {
  if (c->fd_prev == net::kInvalidSocket) {
    c->mig_deadline = 0;
    return;
  }
  const net::Socket old = c->fd_prev;
  net::CloseSocket(c->fd_prev);
  c->fd_prev = net::kInvalidSocket;
  c->mig_deadline = 0;
  for (int i = c->hold_lo; i < c->hold_hi; ++i) {
    if (c->hold[i].tx_fd == old) {
      c->hold[i].tx_fd = c->fd;
    }
  }
}

/// 先删通道（发 CLOSE），再删独占隧道。
void CloseMpq(Conn* c) {
#if defined(PCLI_HAS_MPQUIC)
  delete c->mpq_ch;
  c->mpq_ch = 0;
  delete c->mpq_own;
  c->mpq_own = 0;
#endif
  c->mpq_tun = 0;
}

/// rx 扩容：kKeepCap 以内按 2 倍，之上按 1.25 倍，1MB 未读不至于占 2MB capacity。
void GrowRx(std::vector<std::uint8_t>* buf, std::size_t add) {
  const std::size_t need = buf->size() + add;
  if (need <= buf->capacity()) {
    return;
  }
  const std::size_t cap = buf->capacity();
  std::size_t want = cap < kKeepCap ? cap * 2 : cap + cap / 4;
  if (want < kCompact) {
    want = kCompact;
  }
  if (want < need) {
    want = need;
  }
  buf->reserve(want);
}

/// 已交给 ngtcp2、还没从本端缓冲丢掉的前缀。
std::size_t AckCap(const Pipe* pipe) {
  if (pipe == 0 || pipe->sent < pipe->base) {
    return 0;
  }
  const std::size_t queued = static_cast<std::size_t>(pipe->sent - pipe->base);
  const std::size_t live = pipe->tx.Size();
  return queued < live ? queued : live;
}

void TakeAcked(Pipe* pipe, std::uint64_t n) {
  const std::size_t cap = AckCap(pipe);
  const std::size_t take = n > cap ? cap : static_cast<std::size_t>(n);
  if (take == 0) {
    return;
  }
  pipe->tx.Drop(take);
  pipe->base += take;
}

/// 按 ngtcp2 连续确认的偏移丢发送缓冲。只丢已写出前缀，不吃未发送字节。
void ConsumeAck(Pipe* pipe, std::uint64_t offset, std::uint64_t datalen) {
  if (pipe == 0 || datalen == 0) {
    return;
  }
  if (offset > pipe->base) {
    TakeAcked(pipe, offset - pipe->base);
    if (pipe->base != offset) {
      return;
    }
  }
  if (offset != pipe->base) {
    return;
  }
  TakeAcked(pipe, datalen);
}

/// 登记流写失败：app 流交给协议层记原因，别的流只停写。
void FailPipeWhy(Conn* c, Pipe* pipe, const char* why) {
  if (pipe == 0) {
    return;
  }
  if (pipe->app && c->hooks != 0) {
    c->hooks->OnPipeFail(c, pipe, why);
    return;
  }
  pipe->fin_done = true;
  pipe->fin_local = true;
}

extern "C" ngtcp2_conn* QGetConn(ngtcp2_crypto_conn_ref* ref) {
  return static_cast<Conn*>(ref->user_data)->conn;
}

extern "C" void QRand(std::uint8_t* dest, std::size_t destlen, const ngtcp2_rand_ctx*) {
  if (dest != 0 && destlen > 0) {
    RAND_bytes(dest, static_cast<int>(destlen));
  }
}

extern "C" int QNewCid(ngtcp2_conn*, ngtcp2_cid* cid, std::uint8_t* token, std::size_t cidlen,
                       void* user) {
  Conn* c = static_cast<Conn*>(user);
  if (cid == 0 || cidlen > NGTCP2_MAX_CIDLEN) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  cid->datalen = cidlen;
  if (RAND_bytes(cid->data, static_cast<int>(cidlen)) != 1) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  if (ngtcp2_crypto_generate_stateless_reset_token(token, c->secret, sizeof(c->secret), cid) !=
      0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

extern "C" int QHandshake(ngtcp2_conn*, void* user) {
  static_cast<Conn*>(user)->hs_done = true;
  return 0;
}

extern "C" int QExtendStreamData(ngtcp2_conn*, std::int64_t stream_id, std::uint64_t,
                                 void* user, void*) {
  Conn* c = static_cast<Conn*>(user);
  ++c->max_stream_data_n;
  c->last_max_stream_data_ns = NowNs();
  if (FindPipe(c, stream_id) == 0) {
    c->hooks->OnExtendStream(c, stream_id);
  }
  return 0;
}

extern "C" int QStream(ngtcp2_conn* conn, std::uint32_t flags, std::int64_t stream_id,
                       std::uint64_t, const std::uint8_t* data, std::size_t datalen, void* user,
                       void*) {
  Conn* c = static_cast<Conn*>(user);
  c->last_prog_ns = c->now;
  const bool fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
  Pipe* pipe = FindPipe(c, stream_id);
  // 连接窗口立刻还，避免几条下载把 max_data 吃光后新流收不到应答。
  // app 流仍扣着流窗口，等应用读走（CreditPipeRx），单流背压还在。
  ngtcp2_conn_extend_max_offset(conn, datalen);
  if (pipe == 0) {
    std::size_t used = datalen;
    StreamData in;
    in.id = stream_id;
    in.data = data;
    in.n = datalen;
    in.fin = fin;
    if (c->hooks->OnStreamData(c, in, &used) < 0) {
      return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (used > 0) {
      ngtcp2_conn_extend_max_stream_offset(conn, stream_id, used);
    }
    return 0;
  }
  if (datalen > 0 && data != 0) {
    GrowRx(&pipe->rx, datalen);
    pipe->rx.insert(pipe->rx.end(), data, data + datalen);
  }
  if (fin) {
    pipe->fin_peer = true;
  }
  if (!pipe->app) {
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
  }
  return 0;
}

extern "C" int QAcked(ngtcp2_conn*, std::int64_t stream_id, std::uint64_t offset,
                      std::uint64_t datalen, void* user, void*) {
  Conn* c = static_cast<Conn*>(user);
  c->last_prog_ns = c->now;
  Pipe* pipe = FindPipe(c, stream_id);
  if (pipe != 0) {
    ConsumeAck(pipe, offset, datalen);
    return 0;
  }
  return c->hooks->OnAcked(c, stream_id, datalen) < 0 ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}

extern "C" int QDgram(ngtcp2_conn*, std::uint32_t, const std::uint8_t* data, std::size_t datalen,
                      void* user) {
  Conn* c = static_cast<Conn*>(user);
  if (data == 0 || datalen == 0 || datalen > 4096) {
    return 0;
  }
  ++c->dg_rx;
  c->last_prog_ns = c->now;
  if (!c->hooks->OnDatagram(c, data, datalen)) {
    ++c->dg_rx_drop;
  }
  return 0;
}

extern "C" int QDgramLost(ngtcp2_conn*, std::uint64_t, void* user) {
  ++static_cast<Conn*>(user)->dg_lost;
  return 0;
}

extern "C" int QClosed(ngtcp2_conn*, std::uint32_t flags, std::int64_t stream_id,
                       std::uint64_t app_err, void* user, void*) {
  Conn* c = static_cast<Conn*>(user);
  Pipe* pipe = FindPipe(c, stream_id);
  if (pipe != 0) {
    pipe->fin_peer = true;
    pipe->closed = true;
  }
  if ((flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) == 0) {
    app_err = 0;
  }
  c->hooks->OnStreamClose(c, stream_id, pipe, app_err);
  return 0;
}

extern "C" int QStreamReset(ngtcp2_conn*, std::int64_t stream_id, std::uint64_t, std::uint64_t,
                            void* user, void*) {
  Conn* c = static_cast<Conn*>(user);
  if (FindPipe(c, stream_id) == 0) {
    c->hooks->OnStreamReset(c, stream_id);
  }
  return 0;
}

extern "C" int QStopSending(ngtcp2_conn*, std::int64_t stream_id, std::uint64_t, void* user,
                            void*) {
  Conn* c = static_cast<Conn*>(user);
  if (FindPipe(c, stream_id) == 0) {
    c->hooks->OnStreamReset(c, stream_id);
  }
  return 0;
}

extern "C" int QPathValidated(ngtcp2_conn*, std::uint32_t, const ngtcp2_path*,
                              const ngtcp2_path*, ngtcp2_path_validation_result res, void* user) {
  Conn* c = static_cast<Conn*>(user);
  if (c == 0) {
    return 0;
  }
  if (res == NGTCP2_PATH_VALIDATION_RESULT_SUCCESS) {
    PCLI_LOG_INFO << Tag(c) << " migrate ok";
    ClosePrev(c);
    return 0;
  }
  if (res != NGTCP2_PATH_VALIDATION_RESULT_FAILURE) {
    return 0;
  }
  if (KeepAfterPvFail(c->mig_rx)) {
    PCLI_LOG_INFO << Tag(c) << " migrate ok implicit";
    ClosePrev(c);
    return 0;
  }
  PCLI_LOG_WARN << Tag(c) << " migrate fail";
  c->mig_fail = true;
  return 0;
}

extern "C" int QInsecureSign(void*, std::uint16_t, ptls_iovec_t, ptls_iovec_t) { return 0; }

extern "C" int QInsecureVerify(ptls_verify_certificate_t*, ptls_t*, const char*,
                               int (**verify_sign)(void*, std::uint16_t, ptls_iovec_t,
                                                   ptls_iovec_t),
                               void** verify_data, ptls_iovec_t*, std::size_t) {
  *verify_sign = QInsecureSign;
  *verify_data = 0;
  return 0;
}

/// 配置名 → ngtcp2 拥塞控制（只管本端发送 = 上行）。
ngtcp2_cc_algo CcAlgo(const std::string& name) {
  if (name == "cubic") {
    return NGTCP2_CC_ALGO_CUBIC;
  }
  if (name == "reno") {
    return NGTCP2_CC_ALGO_RENO;
  }
  if (name == "brutal") {
    return NGTCP2_CC_ALGO_BRUTAL;
  }
  return NGTCP2_CC_ALGO_BBR;
}

#if !defined(_WIN32)
bool SetNonBlock(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

bool HopSocketDisconnect(net::Socket fd) {
#if defined(_WIN32)
  // Winsock 拒绝 AF_UNSPEC（WSAEAFNOSUPPORT）。IPv4 地址全 0 才解除已连接的 UDP。
  sockaddr_in sa;
  std::memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  return ::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0;
#else
  sockaddr sa;
  std::memset(&sa, 0, sizeof(sa));
  sa.sa_family = AF_UNSPEC;
  return ::connect(fd, &sa, sizeof(sa)) == 0;
#endif
}

bool AdvanceHop(Conn* c) {
  if (c->opts.hop_ports.empty() ||
      !net::HopDue(c->now, c->hop_deadline)) return true;
  std::uint32_t r;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&r), sizeof(r)) != 1) return false;
  c->hop_index = net::HopIndex(c->opts.hop_ports.size(), c->hop_index, r);
  c->hop_remote.sin_port = htons(c->opts.hop_ports[c->hop_index]);
  const unsigned seconds = static_cast<unsigned>(c->opts.hop_s);
  c->hop_deadline = c->now + static_cast<ngtcp2_tstamp>(seconds) * NGTCP2_SECONDS;
  return true;
}

void SetPath(Conn* c, socklen_t local_len) {
  c->path.local.addr = reinterpret_cast<ngtcp2_sockaddr*>(&c->local);
  c->path.local.addrlen = local_len;
  c->path.remote.addr = reinterpret_cast<ngtcp2_sockaddr*>(&c->remote);
  c->path.remote.addrlen = sizeof(c->remote);
}

/// 隧道代替 UDP 套接字。ngtcp2 的路径地址只是标签：本地 127.0.0.1:1，远端是内层服务器。
bool OpenMpq(Conn* c) {
#if !defined(PCLI_HAS_MPQUIC)
  (void)c;
  return false;
#else
  mpq::Tunnel* tun = c->mpq_tun;
  if (tun == 0) {
    c->mpq_own = new (std::nothrow) mpq::Tunnel(c->opts.mpq);
    if (c->mpq_own == 0 || !c->mpq_own->Start()) {
      return false;
    }
    tun = c->mpq_own;
  }
  c->mpq_ch = tun->Open(c->opts.mpq_upstream);
  if (c->mpq_ch == 0) {
    return false;
  }
  c->fd = net::kInvalidSocket;
  c->remote.sin_family = AF_INET;
  c->remote.sin_port = htons(c->opts.port);
  c->remote.sin_addr.s_addr = c->opts.server_be;
  c->local.sin_family = AF_INET;
  c->local.sin_port = htons(1);
  c->local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  SetPath(c, sizeof(c->local));
  return true;
#endif
}

bool OpenSocket(Conn* c) {
  if (c->opts.mpq.enabled()) {
    return OpenMpq(c);
  }
  c->fd = net::CreateSocket(AF_INET, SOCK_DGRAM, 0);
  if (c->fd == net::kInvalidSocket) {
    return false;
  }
  const int sock_buf = 4 * 1024 * 1024;
  net::SetSocketOption(c->fd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf));
  net::SetSocketOption(c->fd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf));
  if (!c->opts.egress.empty() && (ntohl(c->opts.server_be) >> 24) != 127 &&
      !net::BindSocketEgress(c->fd, c->opts.egress)) {
    net::CloseSocket(c->fd);
    c->fd = net::kInvalidSocket;
    return false;
  }
  c->remote.sin_family = AF_INET;
  c->remote.sin_port = htons(c->opts.port);
  c->remote.sin_addr.s_addr = c->opts.server_be;
  if (!c->opts.hop_ports.empty()) {
    sockaddr_in bind_to;
    std::memset(&bind_to, 0, sizeof(bind_to));
    bind_to.sin_family = AF_INET;
    if (::bind(c->fd, reinterpret_cast<sockaddr*>(&bind_to), sizeof(bind_to)) != 0) {
      net::CloseSocket(c->fd);
      c->fd = net::kInvalidSocket;
      return false;
    }
  }
  if (::connect(c->fd, reinterpret_cast<sockaddr*>(&c->remote), sizeof(c->remote)) != 0) {
    net::CloseSocket(c->fd);
    c->fd = net::kInvalidSocket;
    return false;
  }
  net::SockLen len = sizeof(c->local);
  if (::getsockname(c->fd, reinterpret_cast<sockaddr*>(&c->local), &len) != 0) {
    net::CloseSocket(c->fd);
    c->fd = net::kInvalidSocket;
    return false;
  }
  if (!c->opts.hop_ports.empty() && !HopSocketDisconnect(c->fd)) {
    net::CloseSocket(c->fd);
    c->fd = net::kInvalidSocket;
    return false;
  }
  c->hop_remote = c->remote;
  SetPath(c, len);
  return true;
}

bool LoadVerify(Conn* c) {
  if (c->opts.insecure) {
    c->insecure.cb = QInsecureVerify;
    c->insecure.algos = kSigAlgos;
    c->ctx.verify_certificate = &c->insecure;
    return true;
  }
  X509_STORE* store = ptls_openssl_create_default_certificate_store();
  if (store == 0) {
    return false;
  }
#if defined(_WIN32)
  pcli::net::LoadWindowsSystemRoots(store);
#endif
  if (!c->opts.ca_file.empty()) {
    X509_LOOKUP* lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
    if (lookup == 0 ||
        X509_LOOKUP_load_file(lookup, c->opts.ca_file.c_str(), X509_FILETYPE_PEM) != 1) {
      X509_STORE_free(store);
      return false;
    }
  }
  if (ptls_openssl_init_verify_certificate(&c->verify, store) != 0) {
    X509_STORE_free(store);
    return false;
  }
  X509_STORE_free(store);
  c->verify_on = true;
  c->ctx.verify_certificate = &c->verify.super;
  return true;
}

bool PrepTls(Conn* c) {
  ngtcp2_crypto_picotls_ctx_init(&c->cptls);
  c->ctx.random_bytes = ptls_openssl_random_bytes;
  c->ctx.get_time = &ptls_get_time;
  c->ctx.key_exchanges = kKeyExchanges;
  c->ctx.cipher_suites = kCipherSuites;
  c->ctx.require_dhe_on_psk = 1;
  c->ctx.use_exporter = c->opts.exporter ? 1 : 0;
  if (!LoadVerify(c)) {
    return false;
  }
  if (ngtcp2_crypto_picotls_configure_client_context(&c->ctx) != 0) {
    return false;
  }
  c->cptls.ptls = ptls_client_new(&c->ctx);
  if (c->cptls.ptls == 0) {
    return false;
  }
  c->ref.get_conn = QGetConn;
  c->ref.user_data = c;
  *ptls_get_data_ptr(c->cptls.ptls) = &c->ref;
  const std::string name = c->opts.sni.empty() ? std::string("localhost") : c->opts.sni;
  return ptls_set_server_name(c->cptls.ptls, name.c_str(), name.size()) == 0;
}

void FillCallbacks(ngtcp2_callbacks* cb) {
  std::memset(cb, 0, sizeof(*cb));
  cb->client_initial = ngtcp2_crypto_client_initial_cb;
  cb->recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
  cb->handshake_completed = QHandshake;
  cb->encrypt = ngtcp2_crypto_encrypt_cb;
  cb->decrypt = ngtcp2_crypto_decrypt_cb;
  cb->hp_mask = ngtcp2_crypto_hp_mask_cb;
  cb->recv_stream_data = QStream;
  cb->acked_stream_data_offset = QAcked;
  cb->stream_close = QClosed;
  cb->stream_reset = QStreamReset;
  cb->stream_stop_sending = QStopSending;
  cb->extend_max_stream_data = QExtendStreamData;
  cb->recv_retry = ngtcp2_crypto_recv_retry_cb;
  cb->rand = QRand;
  cb->get_new_connection_id = QNewCid;
  cb->update_key = ngtcp2_crypto_update_key_cb;
  cb->delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cb->delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cb->recv_datagram = QDgram;
  cb->lost_datagram = QDgramLost;
  cb->get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
  cb->path_validation = QPathValidated;
  cb->version_negotiation = ngtcp2_crypto_version_negotiation_cb;
}

void FillParams(const Opts& o, ngtcp2_transport_params* params) {
  ngtcp2_transport_params_default(params);
  // 下行每流窗口：起步 kRxStreamWin，之后按 kRxBudget / 活跃流数调（CreditPipeRx）。
  // 固定 1MB 时读得慢的流各自囤满 1MB，90 条就是 ~90MB 未读 rx。
  params->initial_max_stream_data_bidi_local = kRxStreamWin;
  params->initial_max_stream_data_bidi_remote = kRxStreamWin;
  params->initial_max_stream_data_uni = kRxStreamWin;
  params->initial_max_data = 8ull * 1024ull * 1024ull;
  params->initial_max_streams_bidi = 256;
  params->initial_max_streams_uni = o.peer_uni != 0 ? o.peer_uni : 32;
  params->max_idle_timeout = 120 * NGTCP2_SECONDS;
  params->max_ack_delay = 10 * NGTCP2_MILLISECONDS;
  params->active_connection_id_limit = 7;
  // 1200 时对端若按包 MTU 发更大的 DATAGRAM，ngtcp2 会 PROTOCOL_VIOLATION 拆连接。
  params->max_datagram_frame_size = o.no_datagram ? 0 : 65535;
}

bool SetAlpn(Conn* c) {
  c->exts = new (std::nothrow) ptls_raw_extension_t[2];
  if (c->exts == 0) {
    return false;
  }
  std::memset(c->exts, 0, sizeof(ptls_raw_extension_t) * 2);
  c->exts[0].type = UINT16_MAX;
  c->exts[1].type = UINT16_MAX;
  c->cptls.handshake_properties.additional_extensions = c->exts;
  if (ngtcp2_crypto_picotls_configure_client_session(&c->cptls, c->conn) != 0) {
    return false;
  }
  c->configured = true;
  c->alpn_name = c->opts.alpn.empty() ? std::string("h3") : c->opts.alpn;
  c->alpn.base = reinterpret_cast<std::uint8_t*>(&c->alpn_name[0]);
  c->alpn.len = c->alpn_name.size();
  c->cptls.handshake_properties.client.negotiated_protocols.list = &c->alpn;
  c->cptls.handshake_properties.client.negotiated_protocols.count = 1;
  ngtcp2_conn_set_tls_native_handle(c->conn, &c->cptls);
  return true;
}

bool MakeConn(Conn* c) {
  ngtcp2_callbacks cb;
  FillCallbacks(&cb);
  ngtcp2_settings settings;
  ngtcp2_settings_default(&settings);
  settings.initial_ts = NowNs();
  settings.cc_algo = CcAlgo(c->opts.cc);
  settings.handshake_timeout = 10 * NGTCP2_SECONDS;
  // 一个响应包也立刻回 ACK。默认要攒 2 个包，短连接会多等一个 ack delay。
  settings.ack_thresh = 1;
  // PMTUD 探测上限 = 我们写包的缓冲。默认 1452 时首个探测 > PktCap，ngtcp2 每次
  // 都跳过且不前进，路径上限永远 1200。
  settings.max_tx_udp_payload_size = PktCap(c);
  // 窗口由 CreditPipeRx 按总预算自己管，关掉 ngtcp2 自动调窗。
  settings.max_stream_window = 0;
  if (c->opts.glitch_burst != 0) {
    settings.glitch_ratelim_burst = c->opts.glitch_burst;
  }
  if (c->opts.glitch_rate != 0) {
    settings.glitch_ratelim_rate = c->opts.glitch_rate;
  }
  ngtcp2_transport_params params;
  FillParams(c->opts, &params);
  ngtcp2_cid scid;
  ngtcp2_cid dcid;
  std::memset(&scid, 0, sizeof(scid));
  std::memset(&dcid, 0, sizeof(dcid));
  scid.datalen = kClientScidLen;
  dcid.datalen = 18;
  if (RAND_bytes(scid.data, static_cast<int>(kClientScidLen)) != 1 ||
      RAND_bytes(dcid.data, 18) != 1 || RAND_bytes(c->secret, 32) != 1) {
    return false;
  }
  if (ngtcp2_conn_client_new(&c->conn, &dcid, &scid, &c->path, NGTCP2_PROTO_VER_V1, &cb,
                             &settings, &params, 0, c) != 0) {
    return false;
  }
  // brutal：按固定速率发，丢包不降窗（只按确认率补偿）；其它算法忽略。
  ngtcp2_conn_set_brutal_bps(c->conn, c->tx_bps);
  // 空闲超时取双方较小值。服务端常见 4–30s。不发 PING 的话，
  // 安静的连接会被静默关掉，日志就是 ERR_IDLE_CLOSE，下一次还要重新握手。
  ngtcp2_conn_set_keep_alive_timeout(
      c->conn, c->opts.keep_alive != 0 ? c->opts.keep_alive : 2 * NGTCP2_SECONDS);
  return SetAlpn(c);
}

/// 本机地址刚被撤掉。已连接 UDP 的 send/recv 会返回这些 errno。
bool LocalGone(int err) {
#if defined(_WIN32)
  return err == WSAENETUNREACH || err == WSAENETDOWN || err == WSAEHOSTUNREACH ||
         err == WSAEADDRNOTAVAIL || err == ENETUNREACH || err == ENETDOWN ||
         err == EHOSTUNREACH || err == EADDRNOTAVAIL;
#else
  return err == ENETUNREACH || err == ENETDOWN || err == EHOSTUNREACH || err == EADDRNOTAVAIL ||
         err == ENODEV;
#endif
}

/// 清掉套接字上挂着的错误，避免之后 poll 一直报 POLLERR。
void DrainErr(net::Socket fd) {
  if (fd == net::kInvalidSocket) {
    return;
  }
  int err = 0;
  net::SockLen n = sizeof(err);
  net::GetSocketOption(fd, SOL_SOCKET, SO_ERROR, &err, &n);
  (void)err;
}

/// 这次 0.0.0.0 里第一次看到的 errno 打一行。
void NoteHoldErr(Conn* c, int err) {
  if (!c->addr_hold || c->hold_errno != 0) {
    return;
  }
  c->hold_errno = err != 0 ? err : -1;
  PCLI_LOG_INFO << Tag(c) << " hold errno=" << err;
}

/// 地址不在时把已经排队的数据报丢掉，不送进 ngtcp2。
void DiscardRx(Conn* c, net::Socket fd) {
  if (fd == net::kInvalidSocket) {
    return;
  }
  std::uint8_t buf[2048];
  for (int i = 0; i < 32; ++i) {
    const int n = net::Recv(fd, buf, sizeof(buf));
    if (n < 0) {
      const int err = net::LastSocketError();
      if (err != 0 && !net::SocketWouldBlock(err) && !net::SocketInterrupted(err)) {
        NoteHoldErr(c, err);
      }
      return;
    }
    if (n == 0) {
      return;
    }
  }
}

void ClearHold(Conn* c) {
  if (!c->addr_hold) {
    return;
  }
  DrainErr(c->fd);
  DrainErr(c->fd_prev);
  c->addr_hold = false;
  c->hold_errno = 0;
  const ngtcp2_tstamp now = c->now != 0 ? c->now : NowNs();
  c->last_rx_ns = now;
  c->last_prog_ns = now;
  if (c->hs_done && !c->ready) {
    c->hs_ns = now;
  }
}

int SendOneFd(Conn* c, net::Socket fd, const Wire& w) {
  for (;;) {
    const int n = c->opts.hop_ports.empty()
                      ? net::Send(fd, w.data, w.len)
                      : static_cast<int>(::sendto(fd, reinterpret_cast<const char*>(w.data),
                            static_cast<int>(w.len), 0,
                            reinterpret_cast<const sockaddr*>(&c->hop_remote),
                            sizeof(c->hop_remote)));
    if (n >= 0) {
      return 1;
    }
    const int err = net::LastSocketError();
    if (net::SocketInterrupted(err)) {
      continue;
    }
    if (net::SocketWouldBlock(err)) {
      return 0;
    }
    if (!c->opts.hop_ports.empty() &&
#if defined(_WIN32)
        (err == WSAECONNREFUSED || err == WSAECONNRESET)
#else
        err == ECONNREFUSED
#endif
    ) return 1;
    if (c->addr_hold) {
      NoteHoldErr(c, err);
      return 1;
    }
    if (LocalGone(err)) {
      return 1;
    }
    return -1;
  }
}

/// 迁移窗口里逐包 send。旧口写失败只丢掉这一包，不能拆掉已经迁过去的连接。
int SendEach(Conn* c, Wire* w, int n) {
  int done = 0;
  for (int i = 0; i < n; ++i) {
    net::Socket fd = w[i].tx_fd;
    if (fd == net::kInvalidSocket) {
      fd = c->fd;
    }
    const int rc = SendOneFd(c, fd, w[i]);
    if (rc > 0) {
      ++done;
      continue;
    }
    if (c->fd_prev != net::kInvalidSocket && fd == c->fd_prev) {
      ++done;
      continue;
    }
    if (rc < 0) {
      return done > 0 ? done : -1;
    }
    return done;
  }
  return done;
}

/// 隧道发送：队列满等同 UDP 丢包，ngtcp2 按 PTO 重传。
int SendMpq(Conn* c, Wire* w, int n) {
#if defined(PCLI_HAS_MPQUIC)
  for (int i = 0; i < n; ++i) {
    if (c->mpq_ch->Send(w[i].data, w[i].len) < 0) {
      return i > 0 ? i : -1;
    }
  }
  return n;
#else
  (void)c;
  (void)w;
  (void)n;
  return -1;
#endif
}

/// sendmmsg 不可用时逐包发。
int SendSerial(Conn* c, Wire* w, int n) {
  int done = 0;
  for (int i = 0; i < n; ++i) {
    const int rc = SendOneFd(c, c->fd, w[i]);
    if (rc < 0) {
      return done > 0 ? done : -1;
    }
    if (rc == 0) {
      return done;
    }
    ++done;
  }
  return done;
}

int SendWires(Conn* c, Wire* w, int n) {
  if (n <= 0) {
    return 0;
  }
  if (c->mpq_ch != 0) {
    return SendMpq(c, w, n);
  }
  if (!c->opts.hop_ports.empty()) {
    return SendEach(c, w, n);
  }
  if (c->fd_prev != net::kInvalidSocket) {
    return SendEach(c, w, n);
  }
  // 握手和网页请求大多一次只出一个包。单包走 send，避免 sendmmsg 在
  // 只发 1 个数据报时把阻塞语义和已连接 UDP 套接字缠在一起。
  if (n == 1) {
    return SendOneFd(c, c->fd, w[0]);
  }
#if !defined(_WIN32)
  struct mmsghdr msgs[kWireN];
  struct iovec iov[kWireN];
  std::memset(msgs, 0, sizeof(msgs));
  for (int i = 0; i < n; ++i) {
    iov[i].iov_base = w[i].data;
    iov[i].iov_len = w[i].len;
    msgs[i].msg_hdr.msg_iov = &iov[i];
    msgs[i].msg_hdr.msg_iovlen = 1;
  }
  for (;;) {
    const int sent = ::sendmmsg(c->fd, msgs, static_cast<unsigned>(n), MSG_DONTWAIT);
    if (sent > 0) {
      return sent;
    }
    if (sent < 0 && errno == EINTR) {
      continue;
    }
    if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return 0;
    }
    if (sent < 0 && LocalGone(errno)) {
      return n;
    }
    if (sent < 0 && errno != ENOSYS && errno != EINVAL) {
      return -1;
    }
    return SendSerial(c, w, n);
  }
#else
  return SendSerial(c, w, n);
#endif
}

int FlushHold(Conn* c) {
  if (!HoldPending(c)) {
    c->hold_lo = 0;
    c->hold_hi = 0;
    return 0;
  }
  const int left = c->hold_hi - c->hold_lo;
  const int sent = SendWires(c, c->hold + c->hold_lo, left);
  if (sent < 0) {
    return -1;
  }
  if (sent == 0) {
    return 0;
  }
  c->hold_lo += sent;
  if (c->hold_lo >= c->hold_hi) {
    c->hold_lo = 0;
    c->hold_hi = 0;
    return 1;
  }
  return 0;
}

// 1 全部发出，0 剩下的进了 hold，-1 失败。hold 必须是空的。
int FlushBuilt(Conn* c, Wire* batch, int n) {
  if (n <= 0) {
    return 1;
  }
  const int sent = SendWires(c, batch, n);
  if (sent < 0) {
    return -1;
  }
  if (sent >= n) {
    return 1;
  }
  const int keep = n - sent;
  for (int i = 0; i < keep; ++i) {
    c->hold[i] = batch[sent + i];
  }
  c->hold_lo = 0;
  c->hold_hi = keep;
  return 0;
}

/// ngtcp2 刚写出的包是不是还要走迁移前的本地地址。
bool LocalIsPrev(const Conn* c) {
  if (c->fd_prev == net::kInvalidSocket) {
    return false;
  }
  const ngtcp2_addr* addr = &c->tx_ps.path.local;
  if (addr->addr == 0 || addr->addrlen < sizeof(sockaddr_in)) {
    return false;
  }
  const sockaddr_in* in = reinterpret_cast<const sockaddr_in*>(addr->addr);
  return in->sin_addr.s_addr == c->local_prev.sin_addr.s_addr &&
         in->sin_port == c->local_prev.sin_port;
}

bool Pack(Conn* c, const std::uint8_t* raw, std::size_t n, Wire* w) {
  if (raw == 0 || w == 0 || n == 0 || n > kPktMax) {
    return false;
  }
  w->tx_fd = LocalIsPrev(c) ? c->fd_prev : c->fd;
  if (c->opts.filter == 0) {
    std::memcpy(w->data, raw, n);
    w->len = static_cast<std::uint16_t>(n);
    return true;
  }
  std::size_t out_n = 0;
  if (!c->opts.filter->Wrap(raw, n, w->data, sizeof(w->data), &out_n) ||
      out_n > sizeof(w->data)) {
    return false;
  }
  w->len = static_cast<std::uint16_t>(out_n);
  return true;
}

bool AppUnsent(const Conn* c) {
  if (c->out_at < c->out_dg.size()) {
    return true;
  }
  if (c->hooks != 0 && c->hooks->OwnedPending()) {
    return true;
  }
  for (std::size_t i = 0; i < c->pipes.size(); ++i) {
    const Pipe* p = c->pipes[i];
    if (p != 0 && !p->failed && PipePending(*p)) {
      return true;
    }
  }
  return false;
}

std::uint64_t TxBurst(const Conn* c) {
  // 至少 8 个包，或大约 50ms 的额度，避免空闲后一次性倒出一整秒。
  std::uint64_t burst = c->tx_bps / 20ull;
  const std::uint64_t floor = 8ull * 1400ull;
  if (burst < floor) {
    burst = floor;
  }
  return burst;
}

void RefillTx(Conn* c) {
  if (c->tx_bps == 0) {
    return;
  }
  if (c->tx_stamp == 0) {
    c->tx_stamp = c->now != 0 ? c->now : NowNs();
    c->tx_tokens = TxBurst(c);
    c->tx_frac = 0;
    return;
  }
  if (c->now <= c->tx_stamp) {
    return;
  }
  const std::uint64_t dt = c->now - c->tx_stamp;
  const std::uint64_t sec = 1000000000ull;
  if (dt >= 2ull * sec) {
    c->tx_tokens = TxBurst(c);
    c->tx_frac = 0;
    c->tx_stamp = c->now;
    return;
  }
  const std::uint64_t whole = dt / sec;
  const std::uint64_t nsec = dt % sec;
  std::uint64_t add = c->tx_bps * whole;
  const std::uint64_t rem = c->tx_bps % sec;
  const std::uint64_t prod = rem * nsec + c->tx_frac;
  add += prod / sec;
  c->tx_frac = prod % sec;
  c->tx_tokens += add;
  const std::uint64_t cap = TxBurst(c);
  if (c->tx_tokens > cap) {
    c->tx_tokens = cap;
  }
  c->tx_stamp = c->now;
}

int CreditWaitMs(const Conn* c) {
  if (c->tx_bps == 0 || c->tx_tokens >= kTxMin) {
    return 0;
  }
  const std::uint64_t need = kTxMin - c->tx_tokens;
  std::uint64_t ms = (need * 1000ull) / c->tx_bps;
  if (ms < 1) {
    ms = 1;
  }
  if (ms > 1000) {
    ms = 1000;
  }
  return static_cast<int>(ms);
}

void SpendTx(Conn* c, std::uint64_t n) {
  if (c->tx_bps == 0 || n == 0) {
    return;
  }
  if (c->tx_tokens > n) {
    c->tx_tokens -= n;
  } else {
    c->tx_tokens = 0;
  }
}

/// 一条流当前未用额度（已给 - 已读，含已到未读）。
std::uint64_t RxWin(const Pipe& p) {
  const std::uint64_t granted = kRxStreamWin + p.rx_extra;
  return granted > p.rx_read ? granted - p.rx_read : 0;
}

/// 额度超出初始窗口的部分（占 kRxBudget）。
std::uint64_t RxExcess(std::uint64_t win) { return win > kRxStreamWin ? win - kRxStreamWin : 0; }

/// 补额度的依据：每活跃流目标与全局超额预算余量。
struct RxPlan {
  std::uint64_t target;
  std::uint64_t room;
};

/// 目标 = kRxBudget / 活跃流数（最近 kRxActiveNs 内被读过且已读 > kRxStreamWin/2），夹在 [Min, Max]；
/// 余量 = kRxBudget - 活跃（或有未读 rx）流的超额之和。
RxPlan RxPlanOf(const Conn* c, ngtcp2_tstamp now) {
  std::uint64_t active = 0;
  std::uint64_t used = 0;
  for (std::size_t i = 0; i < c->pipes.size(); ++i) {
    const Pipe* p = c->pipes[i];
    if (p == 0 || !p->app || p->failed || p->id < 0) {
      continue;
    }
    const bool recent = p->rx_last_ns != 0 && now < p->rx_last_ns + kRxActiveNs;
    // 超额只算最近读过或还有未读 rx 的流：下载完仍 keep-alive 的连接手里剩的额度没在用。
    if (recent || Live(p->rx, p->rx_off) > 0) {
      used += RxExcess(RxWin(*p));
    }
    // 只算真在下载的流：偶尔收几百字节的保活长连接不参与摊分。
    if (recent && p->rx_read * 2u > kRxStreamWin) {
      ++active;
    }
  }
  RxPlan plan;
  plan.target = active == 0 ? kRxStreamWinMax : kRxBudget / active;
  if (plan.target > kRxStreamWinMax) {
    plan.target = kRxStreamWinMax;
  }
  if (plan.target < kRxStreamWinMin) {
    plan.target = kRxStreamWinMin;
  }
  plan.room = kRxBudget > used ? kRxBudget - used : 0;
  return plan;
}

int TimerMs(const Conn* c) {
  if (c->conn == 0) {
    return 1000;
  }
  return ExpiryWaitMs(c->ready, c->tx_more, c->pace_wait, NowNs(),
                      ngtcp2_conn_get_expiry(c->conn));
}

void NoteOut(Conn* c) {
  if (c->out_at >= c->out_dg.size()) {
    c->out_dg.clear();
    c->out_at = 0;
    return;
  }
  if (c->out_at >= 32) {
    c->out_dg.erase(c->out_dg.begin(), c->out_dg.begin() + static_cast<std::ptrdiff_t>(c->out_at));
    c->out_at = 0;
  }
}

int BuildPipe(Conn* c, Pipe* pipe, std::uint8_t* buf) {
  const std::size_t live = pipe->tx.Size();
  if (pipe->sent < pipe->base || static_cast<std::size_t>(pipe->sent - pipe->base) > live) {
    FailPipeWhy(c, pipe, "ack");
    return 0;
  }
  const std::size_t queued = static_cast<std::size_t>(pipe->sent - pipe->base);
  std::uint32_t flags = 0;
  const std::uint8_t* data = 0;
  std::size_t datalen = 0;
  if (queued < live) {
    datalen = pipe->tx.Span(queued, &data);
  } else if (pipe->fin_local && !pipe->fin_done) {
    flags = NGTCP2_WRITE_STREAM_FLAG_FIN;
  } else {
    return 0;
  }
  ngtcp2_pkt_info pi;
  std::memset(&pi, 0, sizeof(pi));
  ngtcp2_ssize accepted = -1;
  ngtcp2_path_storage_zero(&c->tx_ps);
  const ngtcp2_ssize n = ngtcp2_conn_write_stream(c->conn, &c->tx_ps.path, &pi, buf, PktCap(c),
                                                  &accepted, flags, pipe->id, data, datalen,
                                                  c->now);
  if (n < 0) {
    if (AbsorbStreamWrite(c, pipe, static_cast<int>(n))) {
      return 0;
    }
    PCLI_LOG_WARN << Tag(c) << " write " << ngtcp2_strerror(static_cast<int>(n));
    return -1;
  }
  if (n == 0) {
    return 0;
  }
  if (accepted > 0) {
    pipe->sent += static_cast<std::uint64_t>(accepted);
    c->app_got = true;
    pipe->stream_blocked = false;
  }
  if ((flags & NGTCP2_WRITE_STREAM_FLAG_FIN) != 0 && accepted >= 0) {
    pipe->fin_done = true;
    c->app_got = true;
  }
  return static_cast<int>(n);
}

int FinishPkt(Conn* c, std::uint8_t* buf) {
  ngtcp2_pkt_info pi;
  std::memset(&pi, 0, sizeof(pi));
  const ngtcp2_ssize n =
      ngtcp2_conn_write_pkt(c->conn, &c->tx_ps.path, &pi, buf, PktCap(c), c->now);
  if (n < 0) {
    PCLI_LOG_WARN << Tag(c) << " pkt " << ngtcp2_strerror(static_cast<int>(n));
    return -1;
  }
  return static_cast<int>(n);
}

/// 已收下一份数据报：出队并计数。
void TookDatagram(Conn* c) {
  ++c->out_at;
  ++c->dg_tx;
  c->app_got = true;
  NoteOut(c);
}

/// 尽量把多份数据报装进同一个 QUIC 包（FLAG_MORE）。一份一包时几百条流的小 ACK/请求
/// 各占一个包，包头开销翻倍吃掉拥塞窗口。
int BuildDatagram(Conn* c, std::uint8_t* buf) {
  bool pending = false;
  ngtcp2_path_storage_zero(&c->tx_ps);
  while (c->out_at < c->out_dg.size()) {
    ngtcp2_pkt_info pi;
    std::memset(&pi, 0, sizeof(pi));
    int accepted = 0;
    const std::vector<std::uint8_t>& dg = c->out_dg[c->out_at];
    const ngtcp2_ssize n = ngtcp2_conn_write_datagram(
        c->conn, &c->tx_ps.path, &pi, buf, PktCap(c), &accepted, NGTCP2_WRITE_DATAGRAM_FLAG_MORE,
        0, &dg[0], dg.size(), c->now);
    if (n == NGTCP2_ERR_WRITE_MORE) {
      TookDatagram(c);
      pending = true;
      continue;
    }
    if (n < 0 && pending) {
      // 包里已有前几份：先把它收尾发出，这一份下轮再单独处理（丢弃或重试）。
      // 不能重做 path storage，否则和 WRITE_MORE 不是同一个 path。
      return FinishPkt(c, buf);
    }
    if (n < 0) {
      if (AbsorbDatagramWrite(c, static_cast<int>(n))) {
        return 0;
      }
      PCLI_LOG_WARN << Tag(c) << " dgram " << ngtcp2_strerror(static_cast<int>(n));
      return -1;
    }
    if (accepted != 0) {
      TookDatagram(c);
    }
    return static_cast<int>(n);
  }
  return pending ? FinishPkt(c, buf) : 0;
}

int BuildOne(Conn* c, std::uint8_t* buf) {
  // 这条流被拥塞挡住时，ACK 和其他流还得继续写，不然对端要等一个 PTO。
  if (c->hooks->OwnedPending()) {
    const int n = c->hooks->WriteOwned(c, buf, PktCap(c));
    if (n != 0) {
      return n;
    }
  }
  for (std::size_t i = 0; i < c->pipes.size(); ++i) {
    Pipe* p = c->pipes[i];
    if (p == 0 || p->failed || !PipePending(*p)) {
      continue;
    }
    const int n = BuildPipe(c, p, buf);
    if (n != 0) {
      return n;
    }
  }
  if (c->out_at < c->out_dg.size()) {
    const int n = BuildDatagram(c, buf);
    if (n != 0) {
      return n;
    }
  }
  ngtcp2_path_storage_zero(&c->tx_ps);
  return FinishPkt(c, buf);
}

void NotePace(Conn* c) {
  if (c->conn != 0) {
    ngtcp2_conn_update_pkt_tx_time(c->conn, c->now);
  }
}

void ArmReply(Conn* c, bool want, std::size_t wired) {
  if (want && wired > 0) {
    c->reply_until = c->now + 2 * NGTCP2_SECONDS;
  }
}

/// 写不出去：记下原因后返回。
void Stall(Conn* c, bool want_reply, std::size_t wired) {
  c->tx_blocked = true;
  c->tx_more = false;
  c->pace_wait = false;
  NotePace(c);
  ArmReply(c, want_reply, wired);
}

/// 这一轮写完：按有没有写满 quantum、还有没有应用字节决定下一轮怎么等。
int FinishPump(Conn* c, int bn, bool hit_quantum, bool want_reply, std::size_t wired) {
  // 窗口还够、只是这一轮写满了，马上再写。碰到 quantum 就交给 pacing 定时器。
  // 只写满 ACK 时 AppUnsent 为假，不要把 tx_more 设上，否则打开页面会空转一核。
  if (hit_quantum) {
    c->tx_more = false;
    c->tx_blocked = true;
    c->pace_wait = true;
  } else {
    c->tx_more = c->app_got && AppUnsent(c);
    c->tx_blocked = AppUnsent(c) && !c->app_got;
    c->pace_wait = false;
  }
  if (bn > 0) {
    const int rc = FlushBuilt(c, c->scratch, bn);
    if (rc < 0) {
      return -1;
    }
    if (rc == 0) {
      c->tx_blocked = true;
      c->tx_more = false;
      c->pace_wait = false;
    }
  }
  NotePace(c);
  ArmReply(c, want_reply, wired);
  return 0;
}

/// 没东西可写了：刷出已拼好的包。刷出 ACK 不代表 STREAM 还能写。
int PumpIdle(Conn* c, int bn, bool want_reply, std::size_t wired) {
  if (bn > 0) {
    const int rc = FlushBuilt(c, c->scratch, bn);
    if (rc < 0) {
      return -1;
    }
    // tx_blocked 为假时 WaitMs=0，测完残留字节会空转一核。
    c->tx_blocked = rc == 0 || AppUnsent(c);
  } else {
    c->tx_blocked = AppUnsent(c);
  }
  c->tx_more = false;
  // 还有应用字节却写不出：多半是 pacing 不让发（窗口满时到期的是丢包定时器）。
  // 按到期时刻醒，不能套"空闲残留 pacing 睡 1000ms"的规则，否则上行只靠 ACK
  // 时钟推进，100ms RTT 下 BBR 的带宽估计涨不上去（5MB 上传 >60s → 1.5s）。
  c->pace_wait = c->tx_blocked;
  NotePace(c);
  ArmReply(c, want_reply, wired);
  return 0;
}

/// 令牌不够：刷出已拼好的包后等令牌。返回 -1 发送失败。
int WaitCredit(Conn* c, int bn, bool want_reply, std::size_t wired) {
  if (bn > 0 && FlushBuilt(c, c->scratch, bn) < 0) {
    return -1;
  }
  c->tx_credit_wait = true;
  Stall(c, want_reply, wired);
  return 0;
}

int Pump(Conn* c) {
  const bool want_reply = !c->hs_done || !c->ready || AppUnsent(c);
  const int held = FlushHold(c);
  if (held < 0) {
    return -1;
  }
  std::size_t wired = held > 0 ? static_cast<std::size_t>(held) : 0;
  if (HoldPending(c)) {
    c->tx_blocked = true;
    c->tx_more = false;
    c->pace_wait = false;
    c->tx_credit_wait = false;
    ArmReply(c, want_reply, wired);
    return 0;
  }
  c->tx_more = false;
  c->pace_wait = false;
  c->tx_credit_wait = false;
  c->app_got = false;
  // 这一轮会走到 write_pkt，待发的 MAX_STREAM_DATA 随之发出。
  c->fc_due = false;
  const std::size_t quantum = ngtcp2_conn_get_send_quantum(c->conn);
  int bn = 0;
  for (int i = 0; i < kPumpN; ++i) {
    if (quantum > 0 && wired >= quantum) {
      return FinishPump(c, bn, true, want_reply, wired);
    }
    if (c->tx_bps != 0) {
      RefillTx(c);
      if (c->tx_tokens < kTxMin) {
        return WaitCredit(c, bn, want_reply, wired);
      }
    }
    if (bn == kWireN) {
      const int rc = FlushBuilt(c, c->scratch, bn);
      bn = 0;
      if (rc <= 0) {
        if (rc == 0) {
          Stall(c, want_reply, wired);
        }
        return rc < 0 ? -1 : 0;
      }
    }
    std::uint8_t raw[kPktMax];
    const int n = BuildOne(c, raw);
    if (n < 0) {
      return -1;
    }
    if (n == 0) {
      return PumpIdle(c, bn, want_reply, wired);
    }
    if (!Pack(c, raw, static_cast<std::size_t>(n), &c->scratch[bn])) {
      return -1;
    }
    SpendTx(c, c->scratch[bn].len);
    ++bn;
    wired += static_cast<std::size_t>(n);
  }
  return FinishPump(c, bn, false, want_reply, wired);
}

int Ingest(Conn* c, const std::uint8_t* pkt, std::size_t pkt_n) {
  ngtcp2_pkt_info pi;
  std::memset(&pi, 0, sizeof(pi));
  const ngtcp2_path* path = c->rx_path.local.addr != 0 ? &c->rx_path : &c->path;
  const int rv = ngtcp2_conn_read_pkt(c->conn, path, &pi, pkt, pkt_n, c->now);
  if (rv == 0) {
    return 0;
  }
  log::LogLine recv_line(log::kWarn);
  recv_line << Tag(c) << " recv " << ngtcp2_strerror(rv);
  if (rv == NGTCP2_ERR_DRAINING) {
    const ngtcp2_ccerr* ce = ngtcp2_conn_get_ccerr(c->conn);
    if (ce != 0) {
      recv_line << " code=" << ce->error_code;
      if (ce->type == NGTCP2_CCERR_TYPE_APPLICATION) {
        recv_line << " app";
      }
    }
  }
  const int tls_err = ngtcp2_conn_get_tls_error(c->conn);
  if (tls_err != 0) {
    recv_line << " tls=" << tls_err;
  }
  return -1;
}

void SetRxPath(Conn* c, sockaddr_in* local) {
  c->rx_path.local.addr = reinterpret_cast<ngtcp2_sockaddr*>(local);
  c->rx_path.local.addrlen = sizeof(*local);
  c->rx_path.remote.addr = reinterpret_cast<ngtcp2_sockaddr*>(&c->remote);
  c->rx_path.remote.addrlen = sizeof(c->remote);
  c->rx_path.user_data = 0;
}

/// io_buf 里收到的 n 字节：解过滤后交给 ngtcp2。-1 拆连接，0 继续收，1 这一轮停。
int TakeRaw(Conn* c, std::size_t n) {
  ++c->rx_pkts;
  c->last_rx_ns = c->now != 0 ? c->now : NowNs();
  const std::uint8_t* pkt = c->io_buf;
  std::size_t pkt_n = n;
  if (c->opts.filter != 0) {
    std::size_t plain_n = 0;
    if (!c->opts.filter->Unwrap(c->io_buf, pkt_n, c->plain_buf, sizeof(c->plain_buf),
                                &plain_n)) {
      return 0;
    }
    pkt = c->plain_buf;
    pkt_n = plain_n;
  }
  if (Ingest(c, pkt, pkt_n) < 0) {
    return c->addr_hold ? 1 : -1;
  }
  return 0;
}

int RecvFd(Conn* c, net::Socket fd, sockaddr_in* local) {
  SetRxPath(c, local);
  for (int i = 0; i < kPumpN; ++i) {
    if (c->fd != fd && c->fd_prev != fd) {
      return 0;
    }
    sockaddr_in from;
    net::SockLen from_len = sizeof(from);
    const int n = c->opts.hop_ports.empty()
                      ? net::Recv(fd, c->io_buf, sizeof(c->io_buf))
                      : static_cast<int>(::recvfrom(fd, reinterpret_cast<char*>(c->io_buf),
                            sizeof(c->io_buf), 0, reinterpret_cast<sockaddr*>(&from), &from_len));
    if (n < 0) {
      const int err = net::LastSocketError();
      if (net::SocketWouldBlock(err) || net::SocketInterrupted(err) ||
#if defined(_WIN32)
          err == WSAECONNREFUSED || err == WSAECONNRESET ||
#else
          err == ECONNREFUSED ||
#endif
          LocalGone(err)) {
        return 0;
      }
      if (c->addr_hold) {
        NoteHoldErr(c, err);
        return 0;
      }
      return -1;
    }
    if (n == 0) {
      return 0;
    }
    if (!c->opts.hop_ports.empty() &&
        (from_len < sizeof(from) || from.sin_family != AF_INET ||
         !net::HopSource4Allowed(c->remote.sin_addr.s_addr, from.sin_addr.s_addr,
                                 ntohs(from.sin_port), c->opts.hop_ports))) {
      continue;
    }
    const int took = TakeRaw(c, static_cast<std::size_t>(n));
    if (took != 0) {
      return took < 0 ? -1 : 0;
    }
    if (fd == c->fd && c->mig_deadline != 0) {
      c->mig_rx = true;
    }
    if (c->mig_fail) {
      return 0;
    }
  }
  return 0;
}

/// 隧道通道收包。通道失败（隧道断、中继关通道）时拆这条内层连接。
int RecvMpq(Conn* c) {
#if defined(PCLI_HAS_MPQUIC)
  SetRxPath(c, &c->local);
  // 读空：每轮只读 kPumpN 时通道接收队列会满丢包（见 Channel::kRxMax）。
  for (int i = 0; i < mpq::Channel::kRxMax; ++i) {
    const int n = c->mpq_ch->Recv(c->io_buf, sizeof(c->io_buf));
    if (n < 0) {
      c->down_reason = "mpq down";
      return -1;
    }
    if (n == 0) {
      return 0;
    }
    const int took = TakeRaw(c, static_cast<std::size_t>(n));
    if (took != 0) {
      return took < 0 ? -1 : 0;
    }
  }
  return 0;
#else
  (void)c;
  return -1;
#endif
}

int ReadSock(Conn* c) {
  if (c->mpq_ch != 0) {
    return RecvMpq(c);
  }
  if (c->fd == net::kInvalidSocket) {
    return -1;
  }
  if (RecvFd(c, c->fd, &c->local) < 0) {
    return -1;
  }
  if (c->fd_prev == net::kInvalidSocket || c->mig_fail) {
    return 0;
  }
  // 旧地址已经撤了，ICMP 不可达只收掉旧 fd，不拆已经迁走的连接。
  if (RecvFd(c, c->fd_prev, &c->local_prev) < 0) {
    ClosePrev(c);
  }
  return 0;
}

int Expire(Conn* c) {
  const ngtcp2_tstamp exp = ngtcp2_conn_get_expiry(c->conn);
  if (exp != UINT64_MAX && exp <= c->now) {
    const int rv = ngtcp2_conn_handle_expiry(c->conn, c->now);
    if (rv != 0) {
      PCLI_LOG_WARN << Tag(c) << " timeout " << ngtcp2_strerror(rv);
      return -1;
    }
  }
  return 0;
}

/// 双方较小的 max_idle_timeout。对端 0 表示不限制，用本端。
ngtcp2_duration NegotiatedIdle(const ngtcp2_conn* conn) {
  if (conn == 0) {
    return 0;
  }
  const ngtcp2_transport_params* local = ngtcp2_conn_get_local_transport_params2(conn);
  const ngtcp2_transport_params* remote = ngtcp2_conn_get_remote_transport_params2(conn);
  ngtcp2_duration idle = local != 0 ? local->max_idle_timeout : 0;
  if (remote != 0 && remote->max_idle_timeout != 0 &&
      (idle == 0 || remote->max_idle_timeout < idle)) {
    idle = remote->max_idle_timeout;
  }
  return idle;
}

/// 在途字节超过一个包（只剩 PING 不算）。被对端流控卡住时什么都没发出，不是路径问题。
bool WantsProgress(const Conn* c) {
  ngtcp2_conn_info ci;
  ngtcp2_conn_get_conn_info(c->conn, &ci);
  return ci.bytes_in_flight > kMaxUdpPayload;
}

/// 记阶段；认证超时或长期收不到包时返回 false（调用方拆会话，下次新建会换源端口）。
bool Watchdog(Conn* c) {
  if (c->hs_done && !c->hs_logged) {
    c->hs_logged = true;
    c->hs_ns = c->now;
    c->last_prog_ns = c->now;
    LogPhase(c, "handshake ok");
  }
  if (c->ready && !c->ready_logged) {
    c->ready_logged = true;
    c->last_prog_ns = c->now;
    LogPhase(c, "auth ok");
  }
  if (c->hs_done) {
    const std::size_t pmtu = PathMtu(c);
    if (pmtu > c->pmtu_seen) {
      c->pmtu_seen = pmtu;
      LogPhase(c, "pmtu");
    }
  }
  if (c->ready && c->now > c->last_prog_ns + kStallNs && WantsProgress(c)) {
    c->down_reason = "stalled";
    LogPhase(c, "stalled");
    return false;
  }
  if (c->hs_done && !c->ready && c->now > c->hs_ns + kAuthTimeoutNs) {
    c->down_reason = "auth timeout";
    LogPhase(c, "auth timeout");
    return false;
  }
  if (c->ready && c->last_rx_ns != 0 && c->now > c->last_rx_ns + kRxSilentNs) {
    c->down_reason = "rx silent";
    LogPhase(c, "rx silent");
    return false;
  }
  return true;
}

void ExpirePrev(Conn* c) {
  if (c->fd_prev != net::kInvalidSocket && c->mig_deadline != 0 && c->now >= c->mig_deadline) {
    ClosePrev(c);
  }
}

bool BindSame(Conn* c) {
  // 链式中转口在 127.0.0.1：不绑出口网卡（绑了连不上回环）。
  if (c->opts.egress.empty() || (ntohl(c->remote.sin_addr.s_addr) >> 24) == 127) {
    return true;
  }
  if (c->fd == net::kInvalidSocket) {
    return false;
  }
  return net::BindSocketEgress(c->fd, c->opts.egress);
}

/// 绑在 local_be 上、连着对端的新 UDP 套接字。失败返回 -1。
net::Socket OpenMigSock(Conn* c, std::uint32_t local_be, sockaddr_in* out) {
  const net::Socket fd = net::CreateSocket(AF_INET, SOCK_DGRAM, 0);
  if (fd == net::kInvalidSocket) {
    return net::kInvalidSocket;
  }
  const int sock_buf = 4 * 1024 * 1024;
  net::SetSocketOption(fd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf));
  net::SetSocketOption(fd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf));
  if (!c->opts.egress.empty() && (ntohl(c->remote.sin_addr.s_addr) >> 24) != 127 &&
      !net::BindSocketEgress(fd, c->opts.egress)) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  sockaddr_in bind_to;
  std::memset(&bind_to, 0, sizeof(bind_to));
  bind_to.sin_family = AF_INET;
  bind_to.sin_addr.s_addr = local_be;
  std::memset(out, 0, sizeof(*out));
  net::SockLen len = sizeof(*out);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&bind_to), sizeof(bind_to)) != 0 ||
      ::connect(fd, reinterpret_cast<sockaddr*>(&c->remote), sizeof(c->remote)) != 0 ||
      ::getsockname(fd, reinterpret_cast<sockaddr*>(out), &len) != 0 ||
      out->sin_family != AF_INET) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  if (!c->opts.hop_ports.empty() && !HopSocketDisconnect(fd)) {
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  return fd;
}

/// 1 已换上新套接字。0 新地址还绑不上，或 ngtcp2 这次拒绝，旧 fd 不动。
/// -1 握手没完成，调用方拆掉重拨。
int TryMigrate(Conn* c, std::uint32_t local_be) {
  if (c->dead || c->conn == 0 || c->fd == net::kInvalidSocket) {
    return -1;
  }
  if (ngtcp2_conn_get_handshake_completed2(c->conn) == 0) {
    return -1;
  }
  sockaddr_in neu;
  const net::Socket fd = OpenMigSock(c, local_be, &neu);
  if (fd == net::kInvalidSocket) {
    return 0;
  }
  ngtcp2_path path;
  std::memset(&path, 0, sizeof(path));
  path.local.addr = reinterpret_cast<ngtcp2_sockaddr*>(&neu);
  path.local.addrlen = sizeof(neu);
  path.remote.addr = reinterpret_cast<ngtcp2_sockaddr*>(&c->remote);
  path.remote.addrlen = sizeof(c->remote);
  const ngtcp2_tstamp now = c->now != 0 ? c->now : NowNs();
  if (ngtcp2_conn_initiate_immediate_migration(c->conn, &path, now) != 0) {
    net::CloseSocket(fd);
    return 0;
  }
  const sockaddr_in old_local = c->local;
  if (c->fd_prev != net::kInvalidSocket) {
    ClosePrev(c);
  }
  c->fd_prev = c->fd;
  c->local_prev = old_local;
  c->fd = fd;
  c->local = neu;
  SetPath(c, sizeof(c->local));
  c->now = now;
  c->mig_deadline = now + 3 * NGTCP2_SECONDS;
  c->mig_fail = false;
  c->mig_rx = false;
  char old_ip[32];
  char new_ip[32];
  old_ip[0] = 0;
  new_ip[0] = 0;
  ::inet_ntop(AF_INET, &old_local.sin_addr, old_ip, sizeof(old_ip));
  ::inet_ntop(AF_INET, &c->local.sin_addr, new_ip, sizeof(new_ip));
  PCLI_LOG_INFO << Tag(c) << " migrate local=" << old_ip << ":" << ntohs(old_local.sin_port)
                << " -> " << new_ip << ":" << ntohs(c->local.sin_port);
  ngtcp2_conn_set_brutal_bps(c->conn, c->tx_bps);
  return 1;
}

/// Turn 的结果。
enum TurnRc { kTurnOk = 0, kTurnDog = 1, kTurnIo = 2, kTurnMig = 3 };

/// 收包 → 定时器 → Progress → 发包 → 看门狗。
TurnRc Turn(Conn* c) {
  ExpirePrev(c);
  DriveOwnTunnel(c);
  const int rd = ReadSock(c);
  if (c->mig_fail) {
    return kTurnMig;
  }
  const int ex = Expire(c);
  const bool prog = c->hooks->Progress(c);
  const int pu = Pump(c);
  DriveOwnTunnel(c);
  if (rd < 0 || ex < 0 || !prog || pu < 0) {
    return kTurnIo;
  }
  return Watchdog(c) ? kTurnOk : kTurnDog;
}

}  // namespace

Pipe::Pipe()
    : id(-1),
      base(0),
      sent(0),
      rx_off(0),
      fin_local(false),
      fin_peer(false),
      fin_done(false),
      closed(false),
      stream_blocked(false),
      failed(false),
      app(true),
      rx_read(0),
      rx_extra(0),
      rx_last_ns(0) {}

Opts::Opts()
    : tag("quic"),
      alpn("h3"),
      insecure(false),
      server_be(0),
      port(0),
      hop_s(30),
      hop_relay(false),
      tx_bps(0),
      mpq_tun(0),
      filter(0),
      pkt_cap(0),
      keep_alive(0),
      glitch_burst(kGlitchBurstBulk),
      glitch_rate(kGlitchRateBulk),
      peer_uni(0),
      no_datagram(false),
      exporter(false) {}

Conn::Conn()
    : fd(net::kInvalidSocket),
      mpq_ch(0),
      mpq_tun(0),
      mpq_own(0),
      fd_prev(net::kInvalidSocket),
      mig_deadline(0),
      mig_fail(false),
      mig_rx(false),
      addr_hold(false),
      hold_errno(0),
      hold_ns(0),
      conn(0),
      exts(0),
      verify_on(false),
      configured(false),
      hop_index(0),
      hop_deadline(0),
      hooks(0),
      hs_done(false),
      ready(false),
      dead(false),
      tx_blocked(false),
      tx_more(false),
      pace_wait(false),
      app_got(false),
      reply_until(0),
      now(0),
      hold_lo(0),
      hold_hi(0),
      out_at(0),
      down_reason(0),
      bytes_up(0),
      bytes_down(0),
      max_stream_data_n(0),
      last_max_stream_data_ns(0),
      dg_tx(0),
      dg_drop(0),
      dg_lost(0),
      dg_rx(0),
      dg_rx_drop(0),
      dg_tx_frag(0),
      dg_rx_frag(0),
      pmtu_seen(0),
      tx_bps(0),
      tx_tokens(0),
      tx_frac(0),
      tx_stamp(0),
      tx_credit_wait(false),
      fc_due(false),
      born_ns(0),
      hs_ns(0),
      last_rx_ns(0),
      rx_pkts(0),
      last_prog_ns(0),
      hs_logged(false),
      ready_logged(false) {
  std::memset(&cptls, 0, sizeof(cptls));
  std::memset(&ref, 0, sizeof(ref));
  std::memset(&ctx, 0, sizeof(ctx));
  std::memset(&verify, 0, sizeof(verify));
  std::memset(&insecure, 0, sizeof(insecure));
  std::memset(&local, 0, sizeof(local));
  std::memset(&local_prev, 0, sizeof(local_prev));
  std::memset(&remote, 0, sizeof(remote));
  std::memset(&hop_remote, 0, sizeof(hop_remote));
  std::memset(&path, 0, sizeof(path));
  std::memset(&rx_path, 0, sizeof(rx_path));
  ngtcp2_path_storage_zero(&tx_ps);
  std::memset(&alpn, 0, sizeof(alpn));
  std::memset(secret, 0, sizeof(secret));
}

int Hooks::OnStreamData(Conn*, const StreamData& in, std::size_t* used) {
  *used = in.n;
  return 0;
}

int Hooks::OnAcked(Conn*, std::int64_t, std::uint64_t) { return 0; }

void Hooks::OnStreamClose(Conn*, std::int64_t, Pipe*, std::uint64_t) {}

void Hooks::OnStreamReset(Conn*, std::int64_t) {}

void Hooks::OnExtendStream(Conn*, std::int64_t) {}

bool Hooks::OnDatagram(Conn*, const std::uint8_t*, std::size_t) { return false; }

void Hooks::OnPipeFail(Conn* c, Pipe* pipe, const char*) { FailPipe(c, pipe); }

int Hooks::WriteOwned(Conn*, std::uint8_t*, std::size_t) { return 0; }

bool Hooks::OwnedPending() const { return false; }

int Hooks::WaitHintMs(const Conn*) const { return -1; }

ngtcp2_tstamp NowNs() {
#if defined(_WIN32)
  return static_cast<ngtcp2_tstamp>(std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count());
#else
  timespec ts;
  std::memset(&ts, 0, sizeof(ts));
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<ngtcp2_tstamp>(ts.tv_sec) * NGTCP2_SECONDS +
         static_cast<ngtcp2_tstamp>(ts.tv_nsec);
#endif
}

long long MsSince(ngtcp2_tstamp now, ngtcp2_tstamp t) {
  return t == 0 || now < t ? -1 : static_cast<long long>((now - t) / NGTCP2_MILLISECONDS);
}

std::size_t Live(const std::vector<std::uint8_t>& buf, std::size_t off) {
  return off >= buf.size() ? 0 : buf.size() - off;
}

void Compact(std::vector<std::uint8_t>* buf, std::size_t* off) {
  if (buf == 0 || off == 0 || *off == 0) {
    return;
  }
  if (*off >= buf->size()) {
    // 读空时 clear 不还 capacity：大窗口 × 几十条长寿流会一直占着。
    // 超过 kKeepCap 就整块释放，下次到包再按需增长。
    if (buf->capacity() > kKeepCap) {
      std::vector<std::uint8_t>().swap(*buf);
    } else {
      buf->clear();
    }
    *off = 0;
    return;
  }
  if (*off < kCompact) {
    return;
  }
  buf->erase(buf->begin(), buf->begin() + static_cast<std::ptrdiff_t>(*off));
  *off = 0;
}

bool Open(Conn* c, const Opts& o, Hooks* hooks) {
  if (c == 0 || hooks == 0 || o.port == 0 || o.server_be == 0) {
    return false;
  }
  if ((!o.hop_ports.empty() && o.hop_s <= 0) || !net::HopMpqCompatible(o.hop_ports, o.mpq.enabled())) return false;
  if (!net::HopRelayEgressAllowed(o.hop_relay, o.egress)) {
    PCLI_LOG_WARN << "hy2 hopping via IPv6 relay cannot honor an explicit egress";
    return false;
  }
  c->opts = o;
  c->hooks = hooks;
  c->mpq_tun = o.mpq_tun;
  c->tx_bps = o.tx_bps;
  c->tx_tokens = 0;
  c->tx_frac = 0;
  c->tx_stamp = 0;
  c->tx_credit_wait = false;
  if (!OpenSocket(c) || !PrepTls(c) || !MakeConn(c)) {
    Shutdown(c);
    return false;
  }
  c->now = NowNs();
  c->hop_index = c->opts.hop_ports.size();
  c->hop_deadline = 0;
  if (!AdvanceHop(c)) {
    Shutdown(c);
    return false;
  }
  c->born_ns = c->now;
  if (Pump(c) < 0) {
    Shutdown(c);
    return false;
  }
  return true;
}

void Shutdown(Conn* c) {
  if (c->conn != 0) {
    ngtcp2_conn_del(c->conn);
    c->conn = 0;
  }
  if (c->configured) {
    ngtcp2_crypto_picotls_deconfigure_session(&c->cptls);
    c->configured = false;
  }
  if (c->cptls.ptls != 0) {
    ptls_free(c->cptls.ptls);
    c->cptls.ptls = 0;
  }
  delete[] c->exts;
  c->exts = 0;
  if (c->verify_on) {
    ptls_openssl_dispose_verify_certificate(&c->verify);
    c->verify_on = false;
  }
  if (c->fd != net::kInvalidSocket) {
    net::CloseSocket(c->fd);
    c->fd = net::kInvalidSocket;
  }
  CloseMpq(c);
  ClosePrev(c);
  c->dead = true;
}

bool Usable(const Conn* c) {
  if (c == 0 || c->dead || c->conn == 0) {
    return false;
  }
  return ngtcp2_conn_in_draining_period(c->conn) == 0 &&
         ngtcp2_conn_in_closing_period(c->conn) == 0;
}

int Drive(Conn* c) {
  if (c == 0 || c->dead || c->conn == 0) {
    return -1;
  }
  c->now = NowNs();
  if (!AdvanceHop(c)) {
    Shutdown(c);
    return -1;
  }
  // 地址不在：不发探测、不跑看门狗、不把套接字上的垃圾送进 ngtcp2。
  if (c->addr_hold) {
    c->mig_fail = false;
    DiscardRx(c, c->fd);
    DiscardRx(c, c->fd_prev);
    return c->ready ? 1 : 0;
  }
  if (c->mig_fail) {
    c->down_reason = "migrate";
    Shutdown(c);
    return -1;
  }
  const TurnRc rc = Turn(c);
  if (rc == kTurnOk) {
    return c->ready ? 1 : 0;
  }
  if (rc == kTurnMig) {
    c->down_reason = "migrate";
  } else if (rc == kTurnIo) {
    c->down_reason = c->ready ? "down" : (c->hs_done ? "down before auth" : "down in handshake");
    LogPhase(c, c->down_reason);
  }
  Shutdown(c);
  return -1;
}

int Flush(Conn* c) {
  if (c == 0 || c->dead || c->conn == 0) {
    return -1;
  }
  if (c->addr_hold) {
    return 0;
  }
  c->now = NowNs();
  if (!AdvanceHop(c)) return -1;
  if (Pump(c) < 0) {
    c->down_reason = "down";
    LogPhase(c, c->down_reason);
    Shutdown(c);
    return -1;
  }
  return 0;
}

int HopWaitCap(const Conn* c, int wait) {
  if (c->hop_deadline == 0) return wait;
  const ngtcp2_tstamp now = NowNs();
  const ngtcp2_tstamp ns = c->hop_deadline > now ? c->hop_deadline - now : 0;
  const ngtcp2_tstamp ms = (ns + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS;
  const int hop_ms = ms > static_cast<ngtcp2_tstamp>(std::numeric_limits<int>::max())
                         ? std::numeric_limits<int>::max() : static_cast<int>(ms);
  return wait < 0 || hop_ms < wait ? hop_ms : wait;
}

int WaitMs(const Conn* c) {
  if (c == 0 || c->dead || c->conn == 0) {
    return -1;
  }
  if (c->addr_hold) {
    return 1000;
  }
  if (c->tx_more || (c->fc_due && !HoldPending(c))) {
    return 0;
  }
  if (c->tx_credit_wait) {
    const int credit = CreditWaitMs(c);
    if (credit > 0) {
      const int timer = TimerMs(c);
      return HopWaitCap(c, timer >= 0 && timer < credit ? timer : credit);
    }
  }
  if (AppUnsent(c) && !c->tx_blocked) {
    return 0;
  }
  // 未读 rx 不把超时打成 0（背压时会空转）。ACK/PTO 走 POLLIN 和 get_expiry。
  const int timer = HopWaitCap(c, TimerMs(c));
  const int hint = c->hooks != 0 ? c->hooks->WaitHintMs(c) : -1;
  return hint >= 0 && (timer < 0 || hint < timer) ? hint : timer;
}

int SoloWaitMs(const Conn* c) {
  int w = WaitMs(c);
#if defined(PCLI_HAS_MPQUIC)
  if (c != 0 && c->mpq_own != 0) {
    // 只 poll 首条路径；别的路径的包靠短超时捞。
    const int tw = c->mpq_own->WaitMs();
    const int cap = tw < 5 ? tw : 5;
    w = (w < 0 || cap < w) ? cap : w;
  }
#endif
  return w;
}

bool HoldPending(const Conn* c) { return c->hold_lo < c->hold_hi; }

void AppendPoll(const Conn* c, std::vector<net::PollFd>* pfds) {
  if (c == 0 || pfds == 0 || c->dead || c->fd == net::kInvalidSocket || c->addr_hold) {
    return;
  }
  net::PollFd p;
  p.fd = c->fd;
  p.events = POLLIN;
  if (HoldPending(c)) {
    p.events = static_cast<short>(p.events | POLLOUT);
  }
  p.revents = 0;
  pfds->push_back(p);
  if (c->fd_prev != net::kInvalidSocket) {
    net::PollFd oldp;
    oldp.fd = c->fd_prev;
    oldp.events = POLLIN;
    oldp.revents = 0;
    pfds->push_back(oldp);
  }
}

net::Socket PollFd(const Conn* c) {
  if (c == 0) {
    return net::kInvalidSocket;
  }
#if defined(PCLI_HAS_MPQUIC)
  // 隧道会话没有自己的套接字。调用方把 fd<0 当成连接已死，这里给隧道首条路径的 fd
  // （池已经登记了隧道全部套接字，重复登记无害）。
  if (c->mpq_ch != 0) {
    const mpq::Tunnel* tun = TunnelOf(c);
    return tun != 0 ? tun->PrimaryFd() : net::kInvalidSocket;
  }
#endif
  return c->fd;
}

void DriveOwnTunnel(Conn* c) {
#if defined(PCLI_HAS_MPQUIC)
  if (c->mpq_own != 0) {
    c->mpq_own->Drive();
  }
#else
  (void)c;
#endif
}

const mpq::Tunnel* TunnelOf(const Conn* c) {
  if (c == 0) {
    return 0;
  }
  return c->mpq_own != 0 ? c->mpq_own : c->mpq_tun;
}

void EnterHold(Conn* c) {
  if (c == 0 || c->dead || c->addr_hold) {
    return;
  }
  c->addr_hold = true;
  c->hold_errno = 0;
  c->hold_ns = NowNs();
  DrainErr(c->fd);
  DrainErr(c->fd_prev);
  PCLI_LOG_INFO << Tag(c) << " addr hold";
}

bool HoldIdleDead(const Conn* c, ngtcp2_tstamp now) {
  if (c == 0 || c->conn == 0) {
    return true;
  }
  const ngtcp2_duration idle = NegotiatedIdle(c->conn);
  if (idle == 0) {
    return false;
  }
  const ngtcp2_tstamp start = c->last_rx_ns != 0 ? c->last_rx_ns : c->hold_ns;
  if (start == 0) {
    return false;
  }
  return IdlePast(start + idle, now, 3 * NGTCP2_SECONDS);
}

int Migrate(Conn* c, std::uint32_t local_be) {
  if (c == 0 || c->dead || c->fd == net::kInvalidSocket) {
    return -1;
  }
  const int moved =
      c->local.sin_addr.s_addr == local_be ? (BindSame(c) ? 1 : 0) : TryMigrate(c, local_be);
  if (moved == 1) {
    ClearHold(c);
  }
  return moved;
}

void Attach(Conn* c, Pipe* pipe) {
  if (c == 0 || pipe == 0) {
    return;
  }
  for (std::size_t i = 0; i < c->pipes.size(); ++i) {
    if (c->pipes[i] == pipe) {
      return;
    }
  }
  c->pipes.push_back(pipe);
}

void Detach(Conn* c, Pipe* pipe) {
  if (c == 0 || pipe == 0) {
    return;
  }
  // 背压后没读的 rx 必须还掉，否则连接窗口一直关着、WaitMs 一直是 0（忙轮询）。
  const std::size_t live = Live(pipe->rx, pipe->rx_off);
  if (pipe->app && live > 0 && c->conn != 0 && !c->dead && pipe->id >= 0) {
    // 连接窗口收包时已经还过，这里只还流窗口。
    ngtcp2_conn_extend_max_stream_offset(c->conn, pipe->id, live);
    NoteAppTx(c);
  }
  for (std::size_t i = 0; i < c->pipes.size(); ++i) {
    if (c->pipes[i] == pipe) {
      c->pipes.erase(c->pipes.begin() + static_cast<std::ptrdiff_t>(i));
      break;
    }
  }
}

void FailPipe(Conn* c, Pipe* pipe) {
  if (pipe == 0 || pipe->failed) {
    return;
  }
  pipe->failed = true;
  pipe->fin_local = true;
  pipe->fin_done = true;
  if (c != 0 && c->conn != 0 && !c->dead && pipe->id >= 0) {
    ngtcp2_conn_shutdown_stream(c->conn, 0, pipe->id, 0);
  }
}

bool PipePending(const Pipe& pipe) {
  if (pipe.id < 0 || pipe.fin_done) {
    return false;
  }
  if (pipe.sent < pipe.base + pipe.tx.Size()) {
    return true;
  }
  return pipe.fin_local && !pipe.fin_done;
}

void CreditPipeRx(Conn* c, Pipe* pipe, std::size_t n) {
  if (c == 0 || pipe == 0 || c->conn == 0 || c->dead || pipe->id < 0 || n == 0) {
    return;
  }
  pipe->rx_read += n;
  const ngtcp2_tstamp now = c->now != 0 ? c->now : NowNs();
  pipe->rx_last_ns = now;
  const std::uint64_t win = RxWin(*pipe);
  const RxPlan plan = RxPlanOf(c, now);
  // 按需增长：窗口最多到累计已读的 2 倍（类似自动调窗慢启动）。
  std::uint64_t target = plan.target;
  const std::uint64_t demand =
      pipe->rx_read * 2u > kRxStreamWin ? pipe->rx_read * 2u : kRxStreamWin;
  if (target > demand) {
    target = demand;
  }
  if (win < target) {
    std::uint64_t add = target - win;
    const std::uint64_t grow = RxExcess(win + add) - RxExcess(win);
    if (grow > plan.room) {
      add -= grow - plan.room;
    }
    if (win + add < kRxStreamWinMin) {
      add = kRxStreamWinMin - win;
    }
    if (add > 0) {
      ngtcp2_conn_extend_max_stream_offset(c->conn, pipe->id, add);
      pipe->rx_extra += add;
      c->fc_due = true;
    }
  }
  NoteAppTx(c);
}

void CreditStreamRx(Conn* c, std::int64_t id, std::size_t n) {
  if (c == 0 || c->conn == 0 || c->dead || id < 0 || n == 0) {
    return;
  }
  ngtcp2_conn_extend_max_stream_offset(c->conn, id, n);
  NoteAppTx(c);
}

void NoteAppTx(Conn* c) {
  c->tx_blocked = false;
  c->tx_more = false;
  c->pace_wait = false;
  c->tx_credit_wait = false;
}

std::size_t DgBacklog(const Conn* c) { return c->out_dg.size() - c->out_at; }

void QueueDatagram(Conn* c, std::vector<std::uint8_t>* dg) {
  c->out_dg.push_back(std::vector<std::uint8_t>());
  c->out_dg.back().swap(*dg);
}

std::size_t PathMtu(const Conn* c) {
  return c->conn == 0 ? 0 : ngtcp2_conn_get_path_max_tx_udp_payload_size2(c->conn);
}

std::size_t PeerDgFrameMax(const Conn* c) {
  if (c->conn == 0) {
    return 0;
  }
  const ngtcp2_transport_params* tp = ngtcp2_conn_get_remote_transport_params2(c->conn);
  if (tp == 0 || tp->max_datagram_frame_size == 0) {
    return 0;
  }
  const std::uint64_t v = tp->max_datagram_frame_size;
  return v > 65535 ? 65535 : static_cast<std::size_t>(v);
}

std::size_t DgPktRoom(const Conn* c) {
  std::size_t cap = PktCap(c);
  const std::size_t path = PathMtu(c);
  if (path > 0 && path < cap) {
    cap = path;
  }
  std::size_t room = cap - kDgQuicOverhead;
  const std::size_t peer = PeerDgFrameMax(c);
  if (peer > 8 && peer - 8 < room) {
    room = peer - 8;
  }
  return room;
}

std::size_t PktCap(const Conn* c) {
  if (c == 0) {
    return 1400;
  }
  std::size_t cap = c->opts.pkt_cap != 0 && c->opts.pkt_cap < kPktMax ? c->opts.pkt_cap : 1400;
  if (c->opts.pkt_cap >= kPktMax) {
    cap = kPktMax;
  }
  // 隧道 DATAGRAM 只装得下 kMaxInner；更大的 PMTUD 探测只会被通道丢掉。
  if (c->opts.mpq.enabled() && cap > mpq::Channel::kMaxInner) {
    cap = mpq::Channel::kMaxInner;
  }
  if (c->opts.filter != 0) {
    cap -= c->opts.filter->Overhead();
  }
  return cap;
}

void LogPhase(const Conn* c, const char* what) {
  char local[32];
  ::inet_ntop(AF_INET, &c->local.sin_addr, local, sizeof(local));
  ngtcp2_conn_info ci;
  std::memset(&ci, 0, sizeof(ci));
  if (c->conn != 0) {
    ngtcp2_conn_get_conn_info(c->conn, &ci);
  }
  const long long min_rtt =
      ci.min_rtt == UINT64_MAX ? -1 : static_cast<long long>(ci.min_rtt / NGTCP2_MILLISECONDS);
  const bool ok = std::strcmp(what, "handshake ok") == 0 || std::strcmp(what, "auth ok") == 0 ||
                  std::strcmp(what, "pmtu") == 0;
  log::LogLine line(ok ? log::kInfo : log::kWarn);
  line << Tag(c) << " " << what << " local=" << local << ":" << ntohs(c->local.sin_port)
       << " age_ms=" << MsSince(c->now, c->born_ns) << " rx_pkts=" << c->rx_pkts
       << " rx_idle_ms=" << MsSince(c->now, c->last_rx_ns)
       << " prog_idle_ms=" << MsSince(c->now, c->last_prog_ns) << " ready=" << (c->ready ? 1 : 0)
       << " q_sent=" << ci.pkt_sent << " q_recv=" << ci.pkt_recv << " q_lost=" << ci.pkt_lost
       << " q_discard=" << ci.pkt_discarded << " min_rtt_ms=" << min_rtt
       << " bif=" << ci.bytes_in_flight << " dg_lost=" << c->dg_lost
       << " path_mtu=" << PathMtu(c) << " peer_dg_max=" << PeerDgFrameMax(c)
       << " dg_tx_frag=" << c->dg_tx_frag << " dg_rx_frag=" << c->dg_rx_frag;
}

int ExpiryWaitMs(bool ready, bool tx_more, bool pace_wait, ngtcp2_tstamp now,
                 ngtcp2_tstamp exp) {
  if (exp == UINT64_MAX) {
    return 1000;
  }
  if (!ready || tx_more || pace_wait) {
    if (exp <= now) {
      return 1;
    }
    const std::uint64_t ms = (exp - now) / NGTCP2_MILLISECONDS;
    if (ms == 0) {
      return 1;
    }
    return ms > 1000 ? 1000 : static_cast<int>(ms);
  }
  if (exp <= now) {
    return 1000;
  }
  const std::uint64_t ms = (exp - now) / NGTCP2_MILLISECONDS;
  if (ms < static_cast<std::uint64_t>(kIdleFloorMs)) {
    return 1000;
  }
  return ms > 1000 ? 1000 : static_cast<int>(ms);
}

bool IdlePast(ngtcp2_tstamp exp, ngtcp2_tstamp now, ngtcp2_duration grace) {
  if (exp == UINT64_MAX) {
    return false;
  }
  return exp <= now + grace;
}

/// 官方 HY2 的 quic-go 开了 DisablePathManager：换源地址后改对端地址继续传，
/// 不回 PATH_RESPONSE。immediate migration 没有 fallback，失败后 ngtcp2 仍停在新路径。
/// 新 fd 上已经收到包就留下这条会话。
bool KeepAfterPvFail(bool peer_rx) { return peer_rx; }

bool AbsorbStreamWrite(Conn* c, Pipe* pipe, int rv) {
  if (rv == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
    if (pipe != 0) {
      pipe->stream_blocked = true;
    }
    return true;
  }
  if (rv != NGTCP2_ERR_STREAM_SHUT_WR && rv != NGTCP2_ERR_STREAM_NOT_FOUND) {
    return false;
  }
  if (pipe != 0) {
    pipe->fin_done = true;
    pipe->fin_local = true;
  }
  FailPipeWhy(c, pipe, "shut");
  return true;
}

/// 数据报太大或对端未开 DATAGRAM 时只丢掉这一份，不断整条 QUIC。
bool AbsorbDatagramWrite(Conn* c, int rv) {
  if (rv == NGTCP2_ERR_INVALID_ARGUMENT) {
    if (c != 0 && c->out_at < c->out_dg.size()) {
      ++c->out_at;
    }
    return true;
  }
  if (rv != NGTCP2_ERR_INVALID_STATE) {
    return false;
  }
  if (c == 0 || !c->hs_done) {
    return true;
  }
  c->out_dg.clear();
  c->out_at = 0;
  return true;
}

}  // namespace quic
}  // namespace pcli
