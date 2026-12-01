#include "pcli/net/h3.hpp"

#include "pcli/log.hpp"
#include "pcli/net/quic_conn.hpp"

#include <nghttp3/nghttp3.h>
#include <openssl/rand.h>

#include <cstring>
#include <iostream>
#include <map>
#include <new>

namespace pcli {
namespace h3 {

namespace {

/// writev_stream 一次最多拿几段。
const std::size_t kVecN = 16;
/// 一个包里试几条流（被流控挡住的流先 block 掉再试下一条）。
const int kWriteTries = 16;
/// 应答头总长上限（字节）。
const std::size_t kMaxHeaderBytes = 64 * 1024;

/// 一条请求流。
struct Strm {
  std::int64_t id;
  /// 请求体：已交给 nghttp3 的字节确认前地址不能动。
  net::StableBuf tx;
  /// tx 里已经交给 nghttp3（read_data）的前缀长度。
  std::size_t given;
  bool has_body;
  bool tx_fin;
  /// read_data 回了 WOULDBLOCK，有新数据时要 resume。
  bool tx_wait;
  int status;
  std::size_t hdr_bytes;
  std::vector<Header> headers;
  std::vector<std::uint8_t> rx;
  std::size_t rx_off;
  bool fin;
  bool closed;
  bool reset;
  Strm()
      : id(-1),
        given(0),
        has_body(false),
        tx_fin(false),
        tx_wait(false),
        status(0),
        hdr_bytes(0),
        rx_off(0),
        fin(false),
        closed(false),
        reset(false) {}
};

}  // namespace

struct Session::Impl {
  quic::Conn* qc;
  nghttp3_conn* conn;
  std::map<std::int64_t, Strm*> streams;
  bool failed;
  bool goaway;
  /// 请求流接收窗口；0 用核心的初始窗口。
  std::uint64_t rx_window;
  /// 可能还有字节要写（控制流 / QPACK / 请求）。writev 返回没有流时清掉。
  bool dirty;
  Impl() : qc(0), conn(0), failed(false), goaway(false), rx_window(0), dirty(false) {}
  ~Impl() {
    if (conn != 0) {
      nghttp3_conn_del(conn);
    }
    for (std::map<std::int64_t, Strm*>::iterator it = streams.begin(); it != streams.end();
         ++it) {
      delete it->second;
    }
  }
  Strm* Find(std::int64_t id) const {
    std::map<std::int64_t, Strm*>::const_iterator it = streams.find(id);
    return it == streams.end() ? 0 : it->second;
  }
};

namespace {

typedef Session::Impl Impl;

Impl* ImplOf(void* user) { return static_cast<Impl*>(user); }

/// 还流窗口（连接窗口在收包时已经还过）。
void Credit(Impl* m, std::int64_t id, std::size_t n) {
  if (m->qc != 0) {
    quic::CreditStreamRx(m->qc, id, n);
  }
}

extern "C" int H3Acked(nghttp3_conn*, std::int64_t id, std::uint64_t n, void* user, void*) {
  Strm* s = ImplOf(user)->Find(id);
  if (s == 0) {
    return 0;
  }
  const std::size_t take = n > s->given ? s->given : static_cast<std::size_t>(n);
  s->tx.Drop(take);
  s->given -= take;
  return 0;
}

extern "C" int H3Close(nghttp3_conn*, std::int64_t id, std::uint64_t, void* user, void*) {
  Strm* s = ImplOf(user)->Find(id);
  if (s != 0) {
    s->closed = true;
    if (!s->fin) {
      s->reset = true;
    }
  }
  return 0;
}

extern "C" int H3RecvData(nghttp3_conn*, std::int64_t id, const std::uint8_t* data,
                          std::size_t n, void* user, void*) {
  Impl* m = ImplOf(user);
  Strm* s = m->Find(id);
  if (s == 0) {
    // 已经 Close 的流：不再有人读，直接还窗口。
    Credit(m, id, n);
    return 0;
  }
  s->rx.insert(s->rx.end(), data, data + n);
  return 0;
}

extern "C" int H3Deferred(nghttp3_conn*, std::int64_t id, std::size_t n, void* user, void*) {
  Credit(ImplOf(user), id, n);
  return 0;
}

extern "C" int H3BeginHeaders(nghttp3_conn*, std::int64_t id, void* user, void*) {
  Strm* s = ImplOf(user)->Find(id);
  if (s != 0) {
    // 1xx 之后还会有最终应答，重新收。
    s->headers.clear();
    s->hdr_bytes = 0;
  }
  return 0;
}

extern "C" int H3RecvHeader(nghttp3_conn*, std::int64_t id, std::int32_t, nghttp3_rcbuf* name,
                            nghttp3_rcbuf* value, std::uint8_t, void* user, void*) {
  Strm* s = ImplOf(user)->Find(id);
  if (s == 0) {
    return 0;
  }
  const nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
  const nghttp3_vec vv = nghttp3_rcbuf_get_buf(value);
  s->hdr_bytes += nv.len + vv.len;
  if (s->hdr_bytes > kMaxHeaderBytes) {
    return NGHTTP3_ERR_CALLBACK_FAILURE;
  }
  s->headers.push_back(Header(std::string(reinterpret_cast<const char*>(nv.base), nv.len),
                              std::string(reinterpret_cast<const char*>(vv.base), vv.len)));
  return 0;
}

int ParseStatus(const std::string& v) {
  if (v.size() != 3) {
    return -1;
  }
  int code = 0;
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i] < '0' || v[i] > '9') {
      return -1;
    }
    code = code * 10 + (v[i] - '0');
  }
  return code;
}

extern "C" int H3EndHeaders(nghttp3_conn*, std::int64_t id, int, void* user, void*) {
  Strm* s = ImplOf(user)->Find(id);
  if (s == 0) {
    return 0;
  }
  for (std::size_t i = 0; i < s->headers.size(); ++i) {
    if (s->headers[i].name == ":status") {
      const int code = ParseStatus(s->headers[i].value);
      if (code < 100) {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
      }
      // 1xx 不是最终应答。
      if (code >= 200) {
        s->status = code;
      }
      return 0;
    }
  }
  return NGHTTP3_ERR_CALLBACK_FAILURE;
}

extern "C" int H3EndStream(nghttp3_conn*, std::int64_t id, void* user, void*) {
  Strm* s = ImplOf(user)->Find(id);
  if (s != 0) {
    s->fin = true;
  }
  return 0;
}

extern "C" int H3StopSending(nghttp3_conn*, std::int64_t id, std::uint64_t err, void* user,
                             void*) {
  Impl* m = ImplOf(user);
  if (m->qc != 0 && m->qc->conn != 0) {
    ngtcp2_conn_shutdown_stream_read(m->qc->conn, 0, id, err);
  }
  return 0;
}

extern "C" int H3ResetStream(nghttp3_conn*, std::int64_t id, std::uint64_t err, void* user,
                             void*) {
  Impl* m = ImplOf(user);
  if (m->qc != 0 && m->qc->conn != 0) {
    ngtcp2_conn_shutdown_stream_write(m->qc->conn, 0, id, err);
  }
  return 0;
}

extern "C" int H3Shutdown(nghttp3_conn*, std::int64_t, void* user) {
  ImplOf(user)->goaway = true;
  return 0;
}

extern "C" void H3Rand(std::uint8_t* dest, std::size_t n) {
  if (dest != 0 && n > 0) {
    RAND_bytes(dest, static_cast<int>(n));
  }
}

/// 请求体：从 tx 里 given 之后的字节给 nghttp3。
extern "C" nghttp3_ssize H3ReadData(nghttp3_conn*, std::int64_t id, nghttp3_vec* vec,
                                    std::size_t veccnt, std::uint32_t* pflags, void* user,
                                    void*) {
  Strm* s = ImplOf(user)->Find(id);
  if (s == 0) {
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 0;
  }
  std::size_t cnt = 0;
  while (cnt < veccnt && s->given < s->tx.Size()) {
    const std::uint8_t* p = 0;
    const std::size_t len = s->tx.Span(s->given, &p);
    if (len == 0) {
      break;
    }
    vec[cnt].base = const_cast<std::uint8_t*>(p);
    vec[cnt].len = len;
    s->given += len;
    ++cnt;
  }
  if (s->given >= s->tx.Size() && s->tx_fin) {
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return static_cast<nghttp3_ssize>(cnt);
  }
  if (cnt == 0) {
    s->tx_wait = true;
    return NGHTTP3_ERR_WOULDBLOCK;
  }
  return static_cast<nghttp3_ssize>(cnt);
}

void FillCallbacks(nghttp3_callbacks* cb) {
  std::memset(cb, 0, sizeof(*cb));
  cb->acked_stream_data = H3Acked;
  cb->stream_close = H3Close;
  cb->recv_data = H3RecvData;
  cb->deferred_consume = H3Deferred;
  cb->begin_headers = H3BeginHeaders;
  cb->recv_header = H3RecvHeader;
  cb->end_headers = H3EndHeaders;
  cb->stop_sending = H3StopSending;
  cb->end_stream = H3EndStream;
  cb->reset_stream = H3ResetStream;
  cb->rand = H3Rand;
  cb->shutdown = H3Shutdown;
}

bool OpenUni(quic::Conn* c, std::int64_t* id) {
  return ngtcp2_conn_open_uni_stream(c->conn, id, 0) == 0;
}

void Fail(Impl* m, const char* what, int rv) {
  if (!m->failed) {
    PCLI_LOG_WARN << (m->qc != 0 && m->qc->opts.tag != 0 ? m->qc->opts.tag : "h3") << " h3 "
                  << what << " " << nghttp3_strerror(rv);
  }
  m->failed = true;
}

}  // namespace

Session::Session() : impl_(new Impl) {}

Session::~Session() { delete impl_; }

bool Session::Start(quic::Conn* c) {
  if (impl_->conn != 0) {
    return true;
  }
  if (c == 0 || c->conn == 0) {
    return false;
  }
  impl_->qc = c;
  nghttp3_callbacks cb;
  FillCallbacks(&cb);
  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  // 只用静态表：hy2 / Xray 的服务端都宣告动态表 0，编码端也不必维护。
  settings.qpack_max_dtable_capacity = 0;
  settings.qpack_encoder_max_dtable_capacity = 0;
  settings.qpack_blocked_streams = 0;
  if (nghttp3_conn_client_new(&impl_->conn, &cb, &settings, 0, impl_) != 0) {
    impl_->conn = 0;
    return false;
  }
  std::int64_t ctrl = -1;
  std::int64_t enc = -1;
  std::int64_t dec = -1;
  if (!OpenUni(c, &ctrl) || !OpenUni(c, &enc) || !OpenUni(c, &dec) ||
      nghttp3_conn_bind_control_stream(impl_->conn, ctrl) != 0 ||
      nghttp3_conn_bind_qpack_streams(impl_->conn, enc, dec) != 0) {
    nghttp3_conn_del(impl_->conn);
    impl_->conn = 0;
    return false;
  }
  impl_->dirty = true;
  return true;
}

bool Session::Started() const { return impl_->conn != 0; }

bool Session::Failed() const { return impl_->failed; }

bool Session::GoingAway() const { return impl_->goaway; }

void Session::SetRxWindow(std::uint64_t n) { impl_->rx_window = n; }

std::size_t Session::Streams() const { return impl_->streams.size(); }

std::size_t Session::TxQueued() const {
  std::size_t n = 0;
  for (std::map<std::int64_t, Strm*>::const_iterator it = impl_->streams.begin();
       it != impl_->streams.end(); ++it) {
    n += it->second->tx.Size();
  }
  return n;
}

std::int64_t Session::Request(const std::vector<Header>& hdrs, bool has_body) {
  if (impl_->conn == 0 || impl_->failed || impl_->goaway || hdrs.empty()) {
    return -1;
  }
  std::int64_t id = -1;
  const int rv = ngtcp2_conn_open_bidi_stream(impl_->qc->conn, &id, 0);
  if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
    return -2;
  }
  if (rv != 0) {
    return -1;
  }
  std::vector<nghttp3_nv> nva(hdrs.size());
  for (std::size_t i = 0; i < hdrs.size(); ++i) {
    nva[i].name = reinterpret_cast<const std::uint8_t*>(hdrs[i].name.data());
    nva[i].namelen = hdrs[i].name.size();
    nva[i].value = reinterpret_cast<const std::uint8_t*>(hdrs[i].value.data());
    nva[i].valuelen = hdrs[i].value.size();
    nva[i].flags = NGHTTP3_NV_FLAG_NONE;
  }
  Strm* s = new (std::nothrow) Strm();
  if (s == 0) {
    ngtcp2_conn_shutdown_stream(impl_->qc->conn, 0, id, 0);
    return -1;
  }
  s->id = id;
  s->has_body = has_body;
  s->tx_fin = !has_body;
  impl_->streams[id] = s;
  nghttp3_data_reader dr;
  dr.read_data = H3ReadData;
  if (nghttp3_conn_submit_request(impl_->conn, id, &nva[0], nva.size(), has_body ? &dr : 0,
                                  0) != 0) {
    impl_->streams.erase(id);
    delete s;
    ngtcp2_conn_shutdown_stream(impl_->qc->conn, 0, id, 0);
    return -1;
  }
  if (impl_->rx_window > quic::kRxStreamWin) {
    // 核心关了自动调窗，长 RTT 下单流要一开始就给够。
    ngtcp2_conn_extend_max_stream_offset(impl_->qc->conn, id,
                                         impl_->rx_window - quic::kRxStreamWin);
  }
  impl_->dirty = true;
  quic::NoteAppTx(impl_->qc);
  return id;
}

int Session::Send(std::int64_t id, const std::uint8_t* data, std::size_t n, bool fin) {
  Strm* s = impl_->Find(id);
  if (s == 0 || !s->has_body || s->tx_fin || s->closed) {
    return -1;
  }
  if (n > 0 && data != 0) {
    s->tx.Append(data, n);
  }
  if (fin) {
    s->tx_fin = true;
  }
  if (s->tx_wait && (n > 0 || fin)) {
    s->tx_wait = false;
    nghttp3_conn_resume_stream(impl_->conn, id);
  }
  impl_->dirty = true;
  quic::NoteAppTx(impl_->qc);
  return static_cast<int>(n);
}

std::size_t Session::Unacked(std::int64_t id) const {
  const Strm* s = impl_->Find(id);
  return s == 0 ? 0 : s->tx.Size();
}

int Session::Status(std::int64_t id) const {
  const Strm* s = impl_->Find(id);
  return s == 0 ? -1 : s->status;
}

bool Session::FindHeader(std::int64_t id, const char* name, std::string* value) const {
  const Strm* s = impl_->Find(id);
  if (s == 0 || s->status == 0) {
    return false;
  }
  for (std::size_t i = 0; i < s->headers.size(); ++i) {
    if (s->headers[i].name == name) {
      *value = s->headers[i].value;
      return true;
    }
  }
  return false;
}

std::size_t Session::Read(std::int64_t id, std::uint8_t* buf, std::size_t n) {
  Strm* s = impl_->Find(id);
  if (s == 0 || buf == 0 || n == 0) {
    return 0;
  }
  const std::size_t live = quic::Live(s->rx, s->rx_off);
  const std::size_t take = live < n ? live : n;
  if (take == 0) {
    return 0;
  }
  std::memcpy(buf, &s->rx[s->rx_off], take);
  s->rx_off += take;
  quic::Compact(&s->rx, &s->rx_off);
  Credit(impl_, id, take);
  return take;
}

std::size_t Session::Buffered(std::int64_t id) const {
  const Strm* s = impl_->Find(id);
  return s == 0 ? 0 : quic::Live(s->rx, s->rx_off);
}

bool Session::Eof(std::int64_t id) const {
  const Strm* s = impl_->Find(id);
  return s != 0 && s->fin && quic::Live(s->rx, s->rx_off) == 0;
}

bool Session::Reset(std::int64_t id) const {
  const Strm* s = impl_->Find(id);
  return s == 0 || s->reset;
}

void Session::Close(std::int64_t id) {
  Strm* s = impl_->Find(id);
  if (s == 0) {
    return;
  }
  const std::size_t live = quic::Live(s->rx, s->rx_off);
  if (live > 0) {
    Credit(impl_, id, live);
  }
  if (!s->closed && impl_->qc != 0 && impl_->qc->conn != 0 && !impl_->qc->dead) {
    nghttp3_conn_shutdown_stream_read(impl_->conn, id);
    ngtcp2_conn_shutdown_stream(impl_->qc->conn, 0, id, NGHTTP3_H3_REQUEST_CANCELLED);
  }
  impl_->streams.erase(id);
  delete s;
}

int Session::OnStreamData(quic::Conn* c, const quic::StreamData& in, std::size_t* used) {
  if (impl_->conn == 0) {
    *used = in.n;
    return 0;
  }
  const nghttp3_ssize rv =
      nghttp3_conn_read_stream2(impl_->conn, in.id, in.data, in.n, in.fin ? 1 : 0, c->now);
  if (rv < 0) {
    Fail(impl_, "read", static_cast<int>(rv));
    return -1;
  }
  *used = static_cast<std::size_t>(rv);
  // 读到 SETTINGS / 头块后 QPACK 解码流可能要回字节。
  impl_->dirty = true;
  return 0;
}

int Session::OnAcked(quic::Conn*, std::int64_t id, std::uint64_t n) {
  if (impl_->conn == 0) {
    return 0;
  }
  const int rv = nghttp3_conn_add_ack_offset(impl_->conn, id, n);
  if (rv != 0) {
    Fail(impl_, "ack", rv);
    return -1;
  }
  return 0;
}

void Session::OnStreamClose(quic::Conn*, std::int64_t id, std::uint64_t app_err) {
  if (impl_->conn == 0) {
    return;
  }
  if (app_err == 0) {
    app_err = NGHTTP3_H3_NO_ERROR;
  }
  const int rv = nghttp3_conn_close_stream(impl_->conn, id, app_err);
  if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) {
    Fail(impl_, "close", rv);
  }
}

void Session::OnStreamReset(quic::Conn*, std::int64_t id) {
  if (impl_->conn != 0) {
    nghttp3_conn_shutdown_stream_read(impl_->conn, id);
  }
}

void Session::OnExtendStream(quic::Conn*, std::int64_t id) {
  if (impl_->conn != 0 && nghttp3_conn_unblock_stream(impl_->conn, id) == 0) {
    impl_->dirty = true;
  }
}

int Session::WriteOwned(quic::Conn* c, std::uint8_t* buf, std::size_t cap) {
  if (impl_->conn == 0 || !impl_->dirty) {
    return 0;
  }
  for (int t = 0; t < kWriteTries; ++t) {
    std::int64_t sid = -1;
    int fin = 0;
    nghttp3_vec vec[kVecN];
    const nghttp3_ssize cnt = nghttp3_conn_writev_stream(impl_->conn, &sid, &fin, vec, kVecN);
    if (cnt < 0) {
      Fail(impl_, "writev", static_cast<int>(cnt));
      return -1;
    }
    if (sid < 0) {
      impl_->dirty = false;
      return 0;
    }
    ngtcp2_pkt_info pi;
    std::memset(&pi, 0, sizeof(pi));
    ngtcp2_ssize accepted = -1;
    ngtcp2_path_storage_zero(&c->tx_ps);
    const std::uint32_t flags = fin != 0 ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
    const ngtcp2_ssize n = ngtcp2_conn_writev_stream(
        c->conn, &c->tx_ps.path, &pi, buf, cap, &accepted, flags, sid,
        reinterpret_cast<const ngtcp2_vec*>(vec), static_cast<std::size_t>(cnt), c->now);
    if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
      nghttp3_conn_block_stream(impl_->conn, sid);
      continue;
    }
    if (n == NGTCP2_ERR_STREAM_SHUT_WR || n == NGTCP2_ERR_STREAM_NOT_FOUND) {
      nghttp3_conn_shutdown_stream_write(impl_->conn, sid);
      continue;
    }
    if (n < 0) {
      PCLI_LOG_WARN << (c->opts.tag != 0 ? c->opts.tag : "h3") << " h3 write "
                    << ngtcp2_strerror(static_cast<int>(n));
      return -1;
    }
    if (accepted >= 0) {
      if (nghttp3_conn_add_write_offset(impl_->conn, sid, static_cast<std::size_t>(accepted)) !=
          0) {
        Fail(impl_, "offset", NGHTTP3_ERR_CALLBACK_FAILURE);
        return -1;
      }
      c->app_got = true;
    }
    return static_cast<int>(n);
  }
  return 0;
}

bool Session::Pending() const { return impl_->conn != 0 && impl_->dirty && !impl_->failed; }

bool SelfCheck() {
  const nghttp3_info* info = nghttp3_version(0);
  if (info == 0 || info->version_str == 0 || std::strcmp(info->version_str, "1.18.0") != 0) {
    std::cerr << "nghttp3 self-check failed\n";
    return false;
  }
  return true;
}

}  // namespace h3
}  // namespace pcli
