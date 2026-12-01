// XHTTP 连接池（XMUX）和代理流，照 Xray splithttp 的 mux.go / dialer.go / client.go（v26.10.21）。
#include "pcli/stack/xhttp_pool.hpp"

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#include <chrono>
#else
#include <arpa/inet.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdio>
#include <map>
#include <memory>
#include <new>
#include <thread>

#include <openssl/rand.h>

#include "pcli/log.hpp"
#if defined(PCLI_HAS_H3)
#include "pcli/net/h3.hpp"
#include "pcli/net/quic_conn.hpp"
#endif
#include "pcli/net/tls.hpp"
#include "pcli/net/xhttp_req.hpp"
#include "pcli/stack/egress.hpp"

namespace pcli {
namespace stack {
namespace {

/// 每条流 / 每条连接的接收窗口。CPE 上 200ms 级 RTT 要够大才跑得满。
const std::uint32_t kStreamRecvWindow = 1 << 20;
const std::uint32_t kConnRecvWindow = 4 << 20;
/// packet-up 同时在途的 POST 数（Xray 服务端缺省最多缓冲 30 条乱序包）。
const std::size_t kMaxInflight = 16;
/// 没有流的连接空闲这么久就关（Xray net.ConnIdleTimeout）。
const std::int64_t kIdleCloseMs = 300 * 1000;
/// h2 保活缺省周期（Chrome 45 秒），PING 没回的超时。
const std::int64_t kKeepAliveMs = 45 * 1000;
const std::int64_t kPingTimeoutMs = 15 * 1000;
const std::int64_t kConnectTimeoutMs = 10 * 1000;

std::int64_t NowMs() {
#if defined(_WIN32)
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
#else
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
#endif
}

std::string AddrText(std::uint32_t be) {
  char buf[INET_ADDRSTRLEN] = {0};
  in_addr a;
  a.s_addr = be;
  ::inet_ntop(AF_INET, &a, buf, sizeof(buf));
  return buf;
}

std::uint32_t RandU32() {
  std::uint32_t v = 0;
  RAND_bytes(reinterpret_cast<unsigned char*>(&v), sizeof(v));
  return v;
}

int MinWait(int a, int b) {
  if (a < 0) {
    return b;
  }
  return (b < 0 || a < b) ? a : b;
}

/// HTTP/2 连接：非阻塞 connect → TLS / REALITY（ALPN h2）或 h2c → h2::Conn。
class H2Mux : public MuxConn {
 public:
  H2Mux(const XhttpEndpoint& ep, const std::string& egress, std::int64_t keep_alive_ms,
        std::int64_t now)
      : fd_(net::kInvalidSocket), tls_(0), st_(kDead), ep_(ep), started_(now), last_rx_ms_(now), last_rx_(0),
        ping_ms_(0), acks_(0), keep_alive_ms_(keep_alive_ms) {
    fd_ = ConnectStream(ep.server_be, ep.port, egress);
    st_ = fd_ != net::kInvalidSocket ? kConnecting : kDead;
  }
  ~H2Mux() {
    delete tls_;
    if (fd_ != net::kInvalidSocket) {
      net::CloseSocket(fd_);
    }
  }

  void FillPoll(net::PollFd* p) const override {
    p->fd = st_ == kDead ? net::kInvalidSocket : fd_;
    p->revents = 0;
    if (st_ == kConnecting) {
      p->events = POLLOUT;
    } else if (st_ == kTls) {
      p->events = static_cast<short>(POLLIN | (tls_->WantWrite() ? POLLOUT : 0));
    } else {
      p->events = static_cast<short>(POLLIN | (h2_.WantWrite() ? POLLOUT : 0));
    }
  }

  void Drive(short revents, std::int64_t now) override {
    if (st_ == kConnecting) {
      if ((revents & (POLLOUT | POLLERR | POLLHUP)) == 0) {
        if (now - started_ > kConnectTimeoutMs) {
          st_ = kDead;
        }
        return;
      }
      int err = 0;
      net::SockLen len = sizeof(err);
      if (net::GetSocketOption(fd_, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
        st_ = kDead;
        return;
      }
      if (!ep_.tls) {
        StartH2(now);
        return;
      }
      if (!StartTls()) {
        st_ = kDead;
        return;
      }
    }
    if (st_ == kTls) {
      const int step = tls_->Handshake();
      if (step < 0 || (step == 0 && now - started_ > kConnectTimeoutMs)) {
        st_ = kDead;
        return;
      }
      if (step == 0) {
        return;
      }
      StartH2(now);
    }
    if (st_ == kReady) {
      if ((revents & (POLLIN | POLLERR | POLLHUP)) != 0 || h2_.Pending()) {
        h2_.Pump();
      }
      KeepAlive(now);
    }
  }

  int WaitMs(std::int64_t now) const override {
    if (st_ == kConnecting || st_ == kTls) {
      const std::int64_t left = started_ + kConnectTimeoutMs - now;
      return left > 0 ? static_cast<int>(left) : 0;
    }
    if (st_ != kReady || keep_alive_ms_ <= 0) {
      return -1;
    }
    const std::int64_t due = ping_ms_ != 0 ? ping_ms_ + kPingTimeoutMs : last_rx_ms_ + keep_alive_ms_;
    return due > now ? static_cast<int>(due - now) : 0;
  }

  bool Ready() const override { return st_ == kReady && !h2_.Dead(); }
  bool Dead() const override { return st_ == kDead || h2_.Dead(); }
  bool GoingAway() const override { return h2_.GoingAway(); }
  void Flush() override {
    if (st_ == kReady) {
      h2_.Flush();
    }
  }
  std::size_t Streams() const override { return h2_.Streams(); }
  int OpenStream(const h2::Request& req) override {
    return st_ == kReady ? h2_.OpenStream(req) : -1;
  }
  int Send(std::uint32_t id, const std::uint8_t* d, std::size_t n, bool fin) override {
    return h2_.Send(id, d, n, fin);
  }
  int Recv(std::uint32_t id, std::uint8_t* b, std::size_t n) override {
    return h2_.Recv(id, b, n);
  }
  std::int64_t SendRoom(std::uint32_t id) const override { return h2_.SendRoom(id); }
  std::int64_t NewStreamRoom() const override { return h2_.NewStreamRoom(); }
  int Status(std::uint32_t id) const override { return h2_.Status(id); }
  bool Readable(std::uint32_t id) const override { return h2_.Readable(id); }
  bool Eof() const override { return h2_.Eof(); }
  void Close(std::uint32_t id) override { h2_.Close(id); }
  void Kill() override { st_ = kDead; }

 private:
  enum State { kConnecting, kTls, kReady, kDead };

  bool StartTls() {
    tls_ = new (std::nothrow) tls::Session();
    if (tls_ == 0) {
      return false;
    }
    tls::Opts opt;
    opt.verify = !ep_.insecure;
    opt.sni = ep_.sni;
    opt.ca_file = ep_.ca_file;
    opt.reality_public_key = ep_.reality_pbk;
    opt.reality_short_id = ep_.reality_sid;
    opt.reality_fingerprint = ep_.reality_fp;
    opt.alpn = "h2";
    st_ = kTls;
    return tls_->Open(fd_, opt);
  }

  void StartH2(std::int64_t now) {
    h2::Opts opts;
    opts.stream_window = kStreamRecvWindow;
    opts.conn_window = kConnRecvWindow;
    st_ = h2_.Open(fd_, tls_, opts) ? kReady : kDead;
    last_rx_ms_ = now;
    if (st_ == kReady) {
      h2_.Flush();
    }
  }

  /// 同 Go http2 的 ReadIdleTimeout：太久没收到东西就 PING，PING 超时算连接坏了。
  void KeepAlive(std::int64_t now) {
    if (h2_.RxTotal() != last_rx_ || h2_.PingAcks() != acks_) {
      last_rx_ = h2_.RxTotal();
      acks_ = h2_.PingAcks();
      last_rx_ms_ = now;
      ping_ms_ = 0;
    }
    if (keep_alive_ms_ <= 0 || h2_.Dead()) {
      return;
    }
    if (ping_ms_ != 0 && now - ping_ms_ > kPingTimeoutMs) {
      PCLI_LOG_WARN << "xhttp h2 ping timeout";
      st_ = kDead;
    } else if (ping_ms_ == 0 && now - last_rx_ms_ > keep_alive_ms_) {
      h2_.Ping();
      h2_.Flush();
      ping_ms_ = now;
    }
  }

  net::Socket fd_;
  tls::Session* tls_;
  h2::Conn h2_;
  State st_;
  XhttpEndpoint ep_;
  std::int64_t started_;
  std::int64_t last_rx_ms_;
  std::uint64_t last_rx_;
  std::int64_t ping_ms_;
  std::uint64_t acks_;
  std::int64_t keep_alive_ms_;
};

#if defined(PCLI_HAS_H3)
/// h3 每条请求流 / 整条连接最多排这么多还没确认的请求体。
const std::size_t kH3StreamTx = 1u << 20;
const std::size_t kH3ConnTx = 4u << 20;

/// HTTP/3 连接：共用 QUIC 核心 + nghttp3（ALPN 恰好为 h3 时用，同 Xray）。
/// MuxConn 的流号是 QUIC 双向流号 / 4 + 1（从 1 起，同 h2 的"大于 0 是有效流"）。
/// 保活用核心的 QUIC PING（2 秒），不另发 HTTP 层 PING。
class H3Mux : public MuxConn, public quic::Hooks {
 public:
  H3Mux(const XhttpEndpoint& ep, const std::string& egress) {
    quic::Opts o;
    o.tag = "xhttp";
    o.alpn = "h3";
    o.sni = ep.sni;
    o.ca_file = ep.ca_file;
    o.insecure = ep.insecure;
    o.egress = egress;
    o.server_be = ep.server_be;
    o.port = ep.port;
    h3_.SetRxWindow(kStreamRecvWindow);
    // 失败时 Open 已经 Shutdown，dead 为真。
    quic::Open(&q_, o, this);
  }
  ~H3Mux() {
    if (!q_.dead) {
      quic::Shutdown(&q_);
    }
  }

  void FillPoll(net::PollFd* p) const override {
    p->fd = q_.dead ? net::kInvalidSocket : quic::PollFd(&q_);
    p->events = static_cast<short>(POLLIN | (quic::HoldPending(&q_) ? POLLOUT : 0));
    p->revents = 0;
  }
  void Drive(short revents, std::int64_t) override {
    if (!q_.dead && (revents != 0 || quic::WaitMs(&q_) == 0)) {
      quic::Drive(&q_);
    }
  }
  int WaitMs(std::int64_t) const override { return quic::WaitMs(&q_); }
  bool Ready() const override { return q_.ready && !q_.dead; }
  bool Dead() const override { return q_.dead; }
  bool GoingAway() const override { return h3_.GoingAway(); }
  void Flush() override {
    if (q_.ready && !q_.dead) {
      quic::Flush(&q_);
    }
  }
  std::size_t Streams() const override { return h3_.Streams(); }

  int OpenStream(const h2::Request& req) override {
    if (!Ready()) {
      return -1;
    }
    std::vector<h3::Header> hdrs;
    hdrs.push_back(h3::Header(":method", req.method));
    hdrs.push_back(h3::Header(":scheme", "https"));
    hdrs.push_back(h3::Header(":authority", req.authority));
    hdrs.push_back(h3::Header(":path", req.path));
    for (std::size_t i = 0; i < req.headers.size(); ++i) {
      std::string name = req.headers[i].first;
      for (std::size_t k = 0; k < name.size(); ++k) {
        if (name[k] >= 'A' && name[k] <= 'Z') {
          name[k] = static_cast<char>(name[k] - 'A' + 'a');
        }
      }
      hdrs.push_back(h3::Header(name, req.headers[i].second));
    }
    const std::int64_t qid = h3_.Request(hdrs, !req.end_stream);
    return qid < 0 ? -1 : static_cast<int>(qid / 4 + 1);
  }
  int Send(std::uint32_t id, const std::uint8_t* d, std::size_t n, bool fin) override {
    const std::int64_t room = SendRoom(id);
    const std::size_t take = static_cast<std::int64_t>(n) < room ? n : static_cast<std::size_t>(room);
    if (n > 0 && take == 0) {
      return h3_.Status(Qid(id)) < 0 ? -1 : 0;
    }
    return h3_.Send(Qid(id), d, take, fin && take == n);
  }
  /// 同 h2：正数正文，0 正常结束，-1 暂时没有，-2 被重置或连接坏了。
  int Recv(std::uint32_t id, std::uint8_t* b, std::size_t n) override {
    const std::int64_t qid = Qid(id);
    const std::size_t k = h3_.Read(qid, b, n);
    if (k > 0) {
      return static_cast<int>(k);
    }
    if (h3_.Eof(qid)) {
      return 0;
    }
    if (h3_.Reset(qid) || q_.dead) {
      return -2;
    }
    return -1;
  }
  std::int64_t SendRoom(std::uint32_t id) const override {
    const std::size_t s = h3_.Unacked(Qid(id));
    const std::size_t c = h3_.TxQueued();
    if (!Ready() || s >= kH3StreamTx || c >= kH3ConnTx) {
      return 0;
    }
    const std::size_t room = kH3StreamTx - s < kH3ConnTx - c ? kH3StreamTx - s : kH3ConnTx - c;
    return static_cast<std::int64_t>(room);
  }
  std::int64_t NewStreamRoom() const override {
    const std::size_t c = h3_.TxQueued();
    if (!Ready() || GoingAway() || c >= kH3ConnTx) {
      return 0;
    }
    const std::size_t room = kH3ConnTx - c;
    return static_cast<std::int64_t>(room < kH3StreamTx ? room : kH3StreamTx);
  }
  int Status(std::uint32_t id) const override { return h3_.Status(Qid(id)); }
  bool Readable(std::uint32_t id) const override {
    const std::int64_t qid = Qid(id);
    return h3_.Buffered(qid) > 0 || h3_.Eof(qid) || h3_.Reset(qid) || q_.dead;
  }
  bool Eof() const override { return false; }
  void Close(std::uint32_t id) override { h3_.Close(Qid(id)); }
  void Kill() override {
    if (!q_.dead) {
      quic::Shutdown(&q_);
    }
  }

  // ---- quic::Hooks ----
  bool Progress(quic::Conn* c) override {
    if (!c->hs_done) {
      return true;
    }
    if (!h3_.Started() && !h3_.Start(c)) {
      PCLI_LOG_WARN << "xhttp h3 start failed";
      return false;
    }
    if (h3_.Failed()) {
      return false;
    }
    c->ready = true;
    return true;
  }
  int OnStreamData(quic::Conn* c, const quic::StreamData& in, std::size_t* used) override {
    return h3_.OnStreamData(c, in, used);
  }
  int OnAcked(quic::Conn* c, std::int64_t id, std::uint64_t n) override {
    return h3_.OnAcked(c, id, n);
  }
  void OnStreamClose(quic::Conn* c, std::int64_t id, quic::Pipe*, std::uint64_t err) override {
    h3_.OnStreamClose(c, id, err);
  }
  void OnStreamReset(quic::Conn* c, std::int64_t id) override { h3_.OnStreamReset(c, id); }
  void OnExtendStream(quic::Conn* c, std::int64_t id) override { h3_.OnExtendStream(c, id); }
  int WriteOwned(quic::Conn* c, std::uint8_t* buf, std::size_t cap) override {
    return h3_.WriteOwned(c, buf, cap);
  }
  bool OwnedPending() const override { return h3_.Pending(); }

 private:
  static std::int64_t Qid(std::uint32_t id) {
    return id == 0 ? -1 : static_cast<std::int64_t>(id - 1) * 4;
  }

  quic::Conn q_;
  h3::Session h3_;
};
#endif

thread_local XhttpPool* g_current = 0;

}  // namespace

/// XmuxClient（mux.go）：一条连接和它的复用计数。
struct XhttpPool::Client {
  std::unique_ptr<MuxConn> conn;
  /// Xray 的 Running：用它当初始上 / 下行连接的代理流数。
  int running;
  /// 还拿着这个指针的代理流引用（含 packet-up 的在途 POST）。
  int refs;
  int left_usage;
  int left_requests;
  std::int64_t unreusable_at;
  bool not_used;
  std::int64_t idle_since;
  /// ipPool 选中的服务器地址（网络序）；没用池为 0。
  std::uint32_t ip_be;
  bool was_ready;
  /// 所属 Manager，统计排空中的连接数用。
  const void* owner;
  /// 退役时刻；drain_ms > 0 且排空超时就强制关闭。
  std::int64_t retired_at;
  std::int64_t drain_ms;
  Client()
      : running(0), refs(0), left_usage(-1), left_requests(INT_MAX), unreusable_at(0),
        not_used(false), idle_since(0), ip_be(0), was_ready(false), owner(0), retired_at(0),
        drain_ms(0) {}
  bool Closed() const { return conn->Dead() || conn->GoingAway(); }
};

namespace {

/// ipPool 里一个地址的探测状态。
struct IpSlot {
  std::uint32_t be;
  bool ok;
  std::int64_t checked_ms;
  std::int64_t bad_until;
  IpSlot() : be(0), ok(false), checked_ms(0), bad_until(0) {}
};

const std::int64_t kIpOkTtlMs = 60 * 1000;
const std::int64_t kIpBadMs = 10 * 1000;
const std::int64_t kFallbackReuseMs = 10 * 1000;

/// 并发探测一批地址的 TCP 端口一轮，最长 timeout_ms；ok 与 addrs 一一对应。
void ProbeRound(const std::vector<std::uint32_t>& addrs, std::uint16_t port,
                const std::string& egress, int timeout_ms, std::vector<bool>* ok) {
  std::vector<net::PollFd> pfds(addrs.size());
  ok->assign(addrs.size(), false);
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    pfds[i].fd = ConnectStream(addrs[i], port, egress);
    pfds[i].events = POLLOUT;
    pfds[i].revents = 0;
  }
  const std::int64_t end = NowMs() + timeout_ms;
  std::size_t pending = 0;
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if (pfds[i].fd != net::kInvalidSocket) {
      ++pending;
    }
  }
  while (pending > 0) {
    const std::int64_t left = end - NowMs();
    if (left <= 0 || net::Poll(pfds.empty() ? nullptr : &pfds[0], pfds.size(), static_cast<int>(left)) < 0) {
      break;
    }
    for (std::size_t i = 0; i < pfds.size(); ++i) {
      if (pfds[i].fd == net::kInvalidSocket || pfds[i].revents == 0) {
        continue;
      }
      int err = 0;
      net::SockLen len = sizeof(err);
      (*ok)[i] = net::GetSocketOption(pfds[i].fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0 &&
                 (pfds[i].revents & POLLOUT) != 0;
      net::CloseSocket(pfds[i].fd);
      pfds[i].fd = net::kInvalidSocket;
      --pending;
    }
  }
  for (std::size_t i = 0; i < pfds.size(); ++i) {
    if (pfds[i].fd != net::kInvalidSocket) {
      net::CloseSocket(pfds[i].fd);
    }
  }
}

/// 探测 tries 轮：每轮只重试上一轮没通的（丢包线路上首个 SYN 丢了要等一秒多才重传）。
void ProbeTcp(const std::vector<std::uint32_t>& addrs, std::uint16_t port,
              const std::string& egress, int timeout_ms, int tries, std::vector<bool>* ok) {
  ok->assign(addrs.size(), false);
  for (int round = 0; round < (tries < 1 ? 1 : tries); ++round) {
    std::vector<std::size_t> left;
    std::vector<std::uint32_t> sub;
    for (std::size_t i = 0; i < addrs.size(); ++i) {
      if (!(*ok)[i]) {
        left.push_back(i);
        sub.push_back(addrs[i]);
      }
    }
    if (sub.empty()) {
      break;
    }
    std::vector<bool> r;
    ProbeRound(sub, port, egress, timeout_ms, &r);
    for (std::size_t k = 0; k < left.size(); ++k) {
      (*ok)[left[k]] = r[k];
    }
  }
}

/// 后台探测一批地址（std::thread 只跑 ProbeTcp，不碰池状态）。done 置位后 ok 才可读。
struct ProbeJob {
  std::vector<std::size_t> idx;
  std::vector<std::uint32_t> addrs;
  std::uint16_t port;
  std::string egress;
  int timeout_ms;
  int tries;
  std::vector<bool> ok;
  std::atomic<bool> done;
  ProbeJob() : port(0), timeout_ms(0), tries(1), done(false) {}
};

void StartProbe(const std::shared_ptr<ProbeJob>& job) {
  try {
    std::thread([job]() {
      ProbeTcp(job->addrs, job->port, job->egress, job->timeout_ms, job->tries, &job->ok);
      job->done.store(true);
    }).detach();
  } catch (...) {
    job->ok.assign(job->addrs.size(), false);  // 起不了线程：当作全不可达，下一轮再试
    job->done.store(true);
  }
}

/// XmuxManager：同一组拨号参数下的连接。
struct Manager {
  /// 下一批要换上的地址（已经在后台探测过或正在探测）。
  std::vector<std::size_t> next;
  std::shared_ptr<ProbeJob> job;
  /// job 探测的是 next 这一批（否则是在用地址的刷新）。
  bool job_is_next;
  /// 上次打"回退到节点地址"日志的时刻（限频）。
  std::int64_t fb_log_ms;
  xhttp::IpPool pool;
  std::vector<IpSlot> ips;
  /// 当前这一批在用的地址（ips 下标）。
  std::vector<std::size_t> active;
  std::int64_t hop_at;
  xhttp::Xmux xmux;
  XhttpEndpoint ep;
  std::string egress;
  xhttp::OptsPtr hold;
  int concurrency;
  int connections;
  std::vector<XhttpPool::Client*> clients;
  Manager() : job_is_next(false), fb_log_ms(0), hop_at(0), concurrency(0), connections(0) {}
};

}  // namespace

struct XhttpPool::Impl {
  std::vector<std::unique_ptr<Client> > all;
  std::map<std::string, std::unique_ptr<Manager> > managers;
  std::vector<XhttpStream::Impl*> streams;

  static void Retire(Client* c, std::int64_t now) {
    if (!c->not_used) {
      c->not_used = true;
      c->retired_at = now;
    }
  }

  /// 抽一批地址：随机洗牌，冷却中的、已在 avoid 里的排后面（有别的可选时换新）。
  std::vector<std::size_t> Draw(Manager* m, std::int64_t now, const std::vector<std::size_t>& avoid) {
    std::vector<std::size_t> order;
    for (std::size_t i = 0; i < m->ips.size(); ++i) {
      order.push_back(i);
    }
    for (std::size_t i = order.size(); i > 1; --i) {
      std::swap(order[i - 1], order[RandU32() % i]);
    }
    std::stable_sort(order.begin(), order.end(), [m, now, &avoid](std::size_t a, std::size_t b) {
      const bool ga = m->ips[a].bad_until <= now && std::find(avoid.begin(), avoid.end(), a) == avoid.end();
      const bool gb = m->ips[b].bad_until <= now && std::find(avoid.begin(), avoid.end(), b) == avoid.end();
      return ga > gb;
    });
    std::size_t want = m->pool.parallel > 0 ? static_cast<std::size_t>(m->pool.parallel)
                                            : static_cast<std::size_t>(m->connections > 0 ? m->connections : 3);
    if (want > order.size()) {
      want = order.size();
    }
    order.resize(want);
    return order;
  }

  void Apply(Manager* m, const std::vector<std::size_t>& idx, const std::vector<bool>& ok,
             std::int64_t now) {
    for (std::size_t i = 0; i < idx.size() && i < ok.size(); ++i) {
      IpSlot& e = m->ips[idx[i]];
      e.ok = ok[i];
      e.checked_ms = now;
      e.bad_until = ok[i] ? 0 : now + kIpBadMs;
      if (!ok[i]) {
        PCLI_LOG_WARN << "xhttp ipPool: " << AddrText(e.be) << " unreachable, skipped";
      }
    }
  }

  void BeginProbe(Manager* m, const std::vector<std::size_t>& idx, bool is_next) {
    std::shared_ptr<ProbeJob> j = std::make_shared<ProbeJob>();
    j->idx = idx;
    for (std::size_t i = 0; i < idx.size(); ++i) {
      j->addrs.push_back(m->ips[idx[i]].be);
    }
    j->port = m->ep.port;
    j->egress = m->egress;
    j->timeout_ms = m->pool.probe_ms;
    j->tries = m->pool.probe_tries;
    m->job = j;
    m->job_is_next = is_next;
    StartProbe(j);
  }

  /// h3 走 UDP，TCP 探测没意义：直接当可用，连不上由连接死亡后标坏（冷却过了再放回来）。
  void MarkOk(Manager* m, const std::vector<std::size_t>& idx, std::int64_t now) {
    std::vector<bool> ok(idx.size(), true);
    Apply(m, idx, ok, now);
  }

  int Draining(const Manager* m) const {
    int n = 0;
    for (std::size_t i = 0; i < all.size(); ++i) {
      const Client* c = all[i].get();
      n += (c->owner == m && c->not_used && !c->conn->Dead()) ? 1 : 0;
    }
    return n;
  }

  static std::int64_t NextHop(std::int64_t now, std::int64_t hop) {
    return hop > 0 ? now + hop - hop / 10 + static_cast<std::int64_t>(RandU32() % (hop / 5 + 1)) : 0;
  }

  /// ipPool 的后台工作：收探测结果、刷新过期地址、提前探测下一批、到点切换。
  void Service(Manager* m, std::int64_t now) {
    if (m->job && m->job->done.load()) {
      Apply(m, m->job->idx, m->job->ok, now);
      if (m->job_is_next) {
        // 只留可用的；本批全坏就丢掉，下一轮重抽。
        std::vector<std::size_t> good;
        for (std::size_t i = 0; i < m->next.size(); ++i) {
          if (m->ips[m->next[i]].ok) {
            good.push_back(m->next[i]);
          }
        }
        m->next = good;
      }
      m->job.reset();
    }
    const std::int64_t hop = static_cast<std::int64_t>(m->pool.hop_secs) * 1000;
    const bool h3 = m->ep.alpn == "h3";
    if (m->active.empty()) {
      // 第一次用：后台探测，探测完之前新连接先回退到节点自己的地址，不堵栈线程。
      m->active = Draw(m, now, std::vector<std::size_t>());
      m->hop_at = NextHop(now, hop);
      if (h3) {
        MarkOk(m, m->active, now);
      } else {
        BeginProbe(m, m->active, false);
      }
      return;
    }
    if (h3) {
      for (std::size_t i = 0; i < m->active.size(); ++i) {
        IpSlot& e = m->ips[m->active[i]];
        if (!e.ok && now >= e.bad_until) {
          e.ok = true;
          e.checked_ms = now;
        }
      }
    }
    if (m->job) {
      return;
    }
    // 在用的一批全坏且冷却已过：池比一批大就换一批（否则要等到跳转才换，hop 关闭时永远不换）。
    if (m->ips.size() > m->active.size()) {
      bool all_bad = true;
      for (std::size_t i = 0; i < m->active.size(); ++i) {
        const IpSlot& e = m->ips[m->active[i]];
        all_bad = all_bad && !e.ok && now >= e.bad_until;
      }
      if (all_bad) {
        m->active = Draw(m, now, m->active);
        if (h3) {
          MarkOk(m, m->active, now);
        } else {
          BeginProbe(m, m->active, false);
          return;
        }
      }
    }
    // 刷新过期的在用地址（旧结果在刷新完成前继续有效）。
    std::vector<std::size_t> stale;
    for (std::size_t i = 0; i < m->active.size(); ++i) {
      const IpSlot& e = m->ips[m->active[i]];
      if (now - e.checked_ms >= (e.ok ? kIpOkTtlMs : kIpBadMs)) {
        stale.push_back(m->active[i]);
      }
    }
    if (!stale.empty() && !h3) {
      BeginProbe(m, stale, false);
      return;
    }
    // 池比一批大才有得换。
    if (hop <= 0 || m->ips.size() <= m->active.size()) {
      return;
    }
    const std::int64_t lead = hop / 2 < 10000 ? hop / 2 : 10000;
    if (m->next.empty() && now >= m->hop_at - lead) {
      m->next = Draw(m, now, m->active);
      if (h3) {
        MarkOk(m, m->next, now);
      } else {
        BeginProbe(m, m->next, true);
      }
      return;
    }
    if (m->next.empty() || now < m->hop_at) {
      return;
    }
    const int cap = m->pool.max_draining > 0 ? m->pool.max_draining
                                             : 2 * static_cast<int>(m->active.size());
    if (Draining(m) >= cap) {
      m->hop_at = now + 5000;  // 排空中的连接太多：推迟，不强拆
      PCLI_LOG_INFO << "xhttp ipPool: hop postponed 5s (draining " << Draining(m) << " >= " << cap << ")";
      return;
    }
    // 切换：旧连接不再接新流，跑完即关；正在传的流不受影响。
    for (std::size_t i = 0; i < m->clients.size(); ++i) {
      Retire(m->clients[i], now);
    }
    m->clients.clear();
    m->active = m->next;
    m->next.clear();
    m->hop_at = NextHop(now, hop);
    std::string list;
    for (std::size_t i = 0; i < m->active.size(); ++i) {
      list += (list.empty() ? "" : ",") + AddrText(m->ips[m->active[i]].be);
    }
    PCLI_LOG_INFO << "xhttp ipPool: hop to " << list << " (draining " << Draining(m) << ")";
  }

  /// 从在用的一批里挑当前连接最少的、探测通过的地址；一个都没有返回 false（调用方回退）。
  bool PickIp(Manager* m, std::uint32_t* out) {
    int best_n = INT_MAX;
    std::vector<std::uint32_t> best;
    for (std::size_t i = 0; i < m->active.size(); ++i) {
      const IpSlot& e = m->ips[m->active[i]];
      if (!e.ok) {
        continue;
      }
      int n = 0;
      for (std::size_t k = 0; k < m->clients.size(); ++k) {
        n += m->clients[k]->ip_be == e.be ? 1 : 0;
      }
      if (n < best_n) {
        best_n = n;
        best.clear();
      }
      if (n == best_n) {
        best.push_back(e.be);
      }
    }
    if (best.empty()) {
      return false;
    }
    *out = best[RandU32() % best.size()];
    return true;
  }

  /// forced_ip 非 0 时连指定的池内地址（亲和），否则按"当前连接最少"挑，挑不到就回退。
  Client* NewClient(Manager* m, std::int64_t now, std::uint32_t forced_ip = 0) {
    XhttpEndpoint ep = m->ep;
    std::uint32_t ip = 0;
    bool fallback = false;
    if (forced_ip != 0) {
      ip = forced_ip;
      ep.server_be = ip;
    } else if (!m->ips.empty()) {
      if (PickIp(m, &ip)) {
        ep.server_be = ip;
      } else {
        // 池里没有探测通过的地址（还在探测、或全不可达）：用节点自己的地址，不让流失败。
        fallback = true;
        if (now - m->fb_log_ms >= 30000) {
          m->fb_log_ms = now;
          PCLI_LOG_WARN << "xhttp ipPool: no verified address, falling back to " << AddrText(ep.server_be);
        }
      }
    }
    std::unique_ptr<Client> c(new (std::nothrow) Client);
    if (!c) {
      return 0;
    }
    c->ip_be = ip;
    c->owner = m;
    if (ip != 0) {
      PCLI_LOG_INFO << "xhttp ipPool: new connection to " << AddrText(ip)
                    << (forced_ip != 0 ? " (affinity)" : "");
    }
    c->drain_ms = static_cast<std::int64_t>(m->pool.drain_secs) * 1000;
    const std::int64_t ka = m->xmux.keep_alive_secs == 0 ? kKeepAliveMs
                                                          : m->xmux.keep_alive_secs * 1000;
#if defined(PCLI_HAS_H3)
    if (m->ep.alpn == "h3") {
      c->conn.reset(new (std::nothrow) H3Mux(ep, m->egress));
    } else {
      c->conn.reset(new (std::nothrow) H2Mux(ep, m->egress, ka, now));
    }
#else
    c->conn.reset(new (std::nothrow) H2Mux(ep, m->egress, ka, now));
#endif
    if (!c->conn) {
      return 0;
    }
    const std::int32_t reuse = m->xmux.c_max_reuse_times.Pick();
    if (reuse > 0) {
      c->left_usage = reuse - 1;
    }
    const std::int32_t reqs = m->xmux.h_max_request_times.Pick();
    if (reqs > 0) {
      c->left_requests = reqs;
    }
    const std::int32_t secs = m->xmux.h_max_reusable_secs.Pick();
    if (secs > 0) {
      c->unreusable_at = now + static_cast<std::int64_t>(secs) * 1000;
    }
    if (fallback) {
      // 回退连接只短用，池里有可用地址后要尽快让位。
      const std::int64_t until = now + kFallbackReuseMs;
      if (c->unreusable_at == 0 || c->unreusable_at > until) {
        c->unreusable_at = until;
      }
    }
    Client* raw = c.get();
    all.push_back(std::move(c));
    m->clients.push_back(raw);
    return raw;
  }

  static std::uint64_t Mix64(std::uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
  }

  /// 最高随机权重（一致性哈希）：在用且探测通过的地址里取"键 + 地址"得分最高的。
  /// 地址失效或换批时只有映射到变动地址的键会换，其余不动。没有可用地址返回 0。
  static std::uint32_t AffinityIp(const Manager* m, std::uint64_t key) {
    std::uint32_t best = 0;
    std::uint64_t best_score = 0;
    for (std::size_t i = 0; i < m->active.size(); ++i) {
      const IpSlot& e = m->ips[m->active[i]];
      if (!e.ok) {
        continue;
      }
      const std::uint64_t score = Mix64(key ^ (static_cast<std::uint64_t>(e.be) * 0x9E3779B97F4A7C15ULL));
      if (best == 0 || score > best_score) {
        best = e.be;
        best_score = score;
      }
    }
    return best;
  }

  /// 亲和选连接：只用连着 target 的连接；没有就新建一条连 target；到单地址连接上限且都满，
  /// 就挑运行流最少的那条（同一个键不去别的 IP）。
  Client* PickAt(Manager* m, std::int64_t now, std::uint32_t target) {
    std::vector<Client*> at;
    std::vector<Client*> cands;
    for (std::size_t i = 0; i < m->clients.size(); ++i) {
      Client* c = m->clients[i];
      if (c->ip_be != target) {
        continue;
      }
      at.push_back(c);
      if (m->concurrency <= 0 || c->running < m->concurrency) {
        cands.push_back(c);
      }
    }
    if (!cands.empty()) {
      Client* c = cands[RandU32() % cands.size()];
      if (c->left_usage > 0) {
        --c->left_usage;
      }
      return c;
    }
    const std::size_t cap = m->connections > 0 ? static_cast<std::size_t>(m->connections) : 3;
    if (at.size() < cap) {
      return NewClient(m, now, target);
    }
    Client* best = at[0];
    for (std::size_t i = 1; i < at.size(); ++i) {
      if (at[i]->running < best->running) {
        best = at[i];
      }
    }
    return best;
  }

  /// getXmuxClient：剔除不能再用的，按 maxConnections / maxConcurrency 决定新建还是随机复用。
  Client* Pick(Manager* m, std::int64_t now, std::uint64_t affinity) {
    if (!m->ips.empty()) {
      Service(m, now);
    }
    for (std::size_t i = 0; i < m->clients.size();) {
      Client* c = m->clients[i];
      if (c->conn->Ready()) {
        c->was_ready = true;
      }
      if (c->ip_be != 0 && !c->was_ready && c->conn->Dead()) {
        for (std::size_t k = 0; k < m->ips.size(); ++k) {
          if (m->ips[k].be == c->ip_be) {
            m->ips[k].ok = false;
            m->ips[k].checked_ms = now;
            m->ips[k].bad_until = now + kIpBadMs;
          }
        }
      }
      if (c->Closed() || c->left_usage == 0 || c->left_requests <= 0 ||
          (c->unreusable_at != 0 && now > c->unreusable_at)) {
        Retire(c, now);
        m->clients.erase(m->clients.begin() + static_cast<std::ptrdiff_t>(i));
      } else {
        ++i;
      }
    }
    if (affinity != 0 && m->pool.affinity && !m->ips.empty()) {
      const std::uint32_t target = AffinityIp(m, affinity);
      if (target != 0) {
        return PickAt(m, now, target);
      }
    }
    if (m->clients.empty() ||
        (m->connections > 0 && m->clients.size() < static_cast<std::size_t>(m->connections))) {
      return NewClient(m, now);
    }
    std::vector<Client*> cands;
    for (std::size_t i = 0; i < m->clients.size(); ++i) {
      if (m->concurrency <= 0 || m->clients[i]->running < m->concurrency) {
        cands.push_back(m->clients[i]);
      }
    }
    if (cands.empty()) {
      return NewClient(m, now);
    }
    Client* c = cands[RandU32() % cands.size()];
    if (c->left_usage > 0) {
      --c->left_usage;
    }
    return c;
  }

  /// Get 的参数包（参数超过 5 个用结构体）。
  struct GetReq {
    const std::string* key;
    const XhttpEndpoint* ep;
    const std::string* egress;
    const xhttp::Settings* s;
    const xhttp::OptsPtr* hold;
    bool running;
    std::uint64_t affinity;
    GetReq() : key(0), ep(0), egress(0), s(0), hold(0), running(false), affinity(0) {}
  };

  Client* Get(const GetReq& r) {
    const XhttpEndpoint& ep = *r.ep;
    const std::string& egress = *r.egress;
    const xhttp::Settings& s = *r.s;
    const xhttp::OptsPtr& hold = *r.hold;
    const bool running = r.running;
    std::unique_ptr<Manager>& slot = managers[*r.key];
    if (!slot) {
      slot.reset(new (std::nothrow) Manager);
      if (!slot) {
        return 0;
      }
      slot->xmux = s.xmux;
      slot->ep = ep;
      slot->egress = egress;
      slot->hold = hold;
      slot->concurrency = s.xmux.max_concurrency.Pick();
      slot->connections = s.xmux.max_connections.Pick();
      slot->pool = s.ip_pool;
      for (std::size_t i = 0; i < s.ip_pool.addrs_be.size(); ++i) {
        IpSlot e;
        e.be = s.ip_pool.addrs_be[i];
        slot->ips.push_back(e);
      }
    }
    Client* c = Pick(slot.get(), NowMs(), r.affinity);
    if (c != 0) {
      ++c->refs;
      if (running) {
        ++c->running;
      }
    }
    return c;
  }

  void Release(Client* c, bool running) {
    if (c == 0) {
      return;
    }
    --c->refs;
    if (running) {
      --c->running;
    }
  }

  /// 删掉没人引用的坏连接、退役连接和空闲太久的连接。
  void Sweep(std::int64_t now) {
    for (std::size_t i = 0; i < all.size();) {
      Client* c = all[i].get();
      bool drop = false;
      if (c->not_used && c->drain_ms > 0 && c->refs > 0 && now - c->retired_at > c->drain_ms) {
        c->conn->Kill();  // drainSecs：排空超时，强制关（这会打断连接上剩下的流）
      }
      if (c->refs <= 0) {
        if (c->idle_since == 0) {
          c->idle_since = now;
        }
        drop = c->not_used || c->conn->Dead() || now - c->idle_since > kIdleCloseMs;
      } else {
        c->idle_since = 0;
      }
      if (!drop) {
        ++i;
        continue;
      }
      for (std::map<std::string, std::unique_ptr<Manager> >::iterator it = managers.begin();
           it != managers.end(); ++it) {
        std::vector<Client*>& v = it->second->clients;
        for (std::size_t k = 0; k < v.size(); ++k) {
          if (v[k] == c) {
            v.erase(v.begin() + static_cast<std::ptrdiff_t>(k));
            break;
          }
        }
      }
      all.erase(all.begin() + static_cast<std::ptrdiff_t>(i));
    }
    for (std::map<std::string, std::unique_ptr<Manager> >::iterator it = managers.begin();
         it != managers.end();) {
      if (it->second->clients.empty() && it->second->ips.empty()) {
        managers.erase(it++);
      } else {
        ++it;
      }
    }
  }
};

struct XhttpStream::Impl {
  struct Post {
    XhttpPool::Client* c;
    int id;
    /// 正文还没进连接发送缓冲的部分（发送缓冲到高水位时 Send 只收一部分）。
    std::vector<std::uint8_t> rest;
  };
  XhttpPool::Impl* pool;
  XhttpDial dial;
  std::string up_key;
  std::string down_key;
  XhttpEndpoint down_ep;
  XhttpPool::Client* up_c;
  XhttpPool::Client* down_c;
  XhttpPool::Client* post_c;
  bool post_switch;
#if defined(_WIN32)
  net::SocketWake wake;
#else
  int efd;
#endif
  bool armed;
  bool ready;
  bool dead;
  bool shut;
  bool shut_sent;
  bool up_done;
  bool write_blocked;
  /// Read 已经报过 0：之后下行不再算"有事可做"，免得 eventfd 一直置位空转。
  bool eof_seen;
  /// packet-up 这轮因为连接没就绪或没窗口停下：等套接字事件，不靠定时器空转。
  bool post_stalled;
  /// stream-one 的唯一流，或下行 GET。
  int main_id;
  /// stream-up 的上行流。
  int up_id;
  std::string session;
  std::uint64_t seq;
  std::size_t max_post;
  std::int64_t next_post_ms;
  /// Open 时刻；连接 / TLS / h2 超过 kConnectTimeoutMs 还没 Ready 就拆。
  std::int64_t born_ms;
  /// Handshake 排进请求的时刻；下行一直没有 HEADERS 就拆 mux，避免占着 XMUX 让别的流跟着挂。
  std::int64_t ready_ms;
  std::vector<Post> posts;
  std::vector<std::uint8_t> up_buf;

  Impl()
      : pool(0), up_c(0), down_c(0), post_c(0), post_switch(false),
#if !defined(_WIN32)
        efd(-1),
#endif
        armed(false),
        ready(false), dead(false), shut(false), shut_sent(false), up_done(false),
        write_blocked(false), eof_seen(false), post_stalled(false), main_id(-1), up_id(-1), seq(0), max_post(1000000),
        next_post_ms(0), born_ms(0), ready_ms(0) {}

  const xhttp::Settings& UpS() const { return dial.opts->up; }
  const xhttp::Settings& DownS() const {
    return dial.opts->has_download ? dial.opts->down : dial.opts->up;
  }
  MuxConn* MainConn() const {
    return dial.mode == xhttp::kStreamOne ? up_c->conn.get() : down_c->conn.get();
  }

  void Fail(const char* why, bool kill_mux = false) {
    if (!dead) {
      PCLI_LOG_WARN << "xhttp " << why;
    }
    dead = true;
    if (!kill_mux) {
      return;
    }
    if (up_c != 0 && up_c->conn) {
      up_c->conn->Kill();
    }
    if (down_c != 0 && down_c != up_c && down_c->conn) {
      down_c->conn->Kill();
    }
  }

  /// 按 Settings 生成请求并在连接上开流。
  int Request(XhttpPool::Client* c, const xhttp::Settings& s, bool tls, xhttp::ReqKind kind,
              const std::uint8_t* payload, std::size_t len, bool* body) {
    xhttp::ReqIn in;
    in.kind = kind;
    in.tls = tls;
    in.authority = s.host;
    in.session = session;
    in.seq = seq;
    in.payload = payload;
    in.payload_len = len;
    h2::Request req;
    const bool with_body = xhttp::BuildRequest(s, in, &req);
    if (body != 0) {
      *body = with_body;
    }
    --c->left_requests;
    return c->conn->OpenStream(req);
  }

  /// 上行流的应答：要 200；正文读走丢掉。0 还在跑，1 已结束，-1 出错。
  int CheckUpload(MuxConn* c, int id) {
    const std::uint32_t sid = static_cast<std::uint32_t>(id);
    const int status = c->Status(sid);
    if (status > 0 && status != 200) {
      PCLI_LOG_WARN << "xhttp upload status " << status;
      return -1;
    }
    std::uint8_t sink[4096];
    int r = 0;
    while ((r = c->Recv(sid, sink, sizeof(sink))) > 0) {
    }
    if (r == -2 && !c->Eof()) {
      return -1;
    }
    if (r == 0 && !c->Eof()) {
      if (status != 200) {
        return -1;
      }
      c->Close(sid);
      return 1;
    }
    return 0;
  }

  /// 把 POST 正文剩下的部分继续塞进连接（带 END_STREAM）。
  void FlushPosts() {
    for (std::size_t i = 0; i < posts.size(); ++i) {
      Post& p = posts[i];
      if (p.rest.empty()) {
        continue;
      }
      MuxConn* c = p.c->conn.get();
      const int k = c->Send(static_cast<std::uint32_t>(p.id), &p.rest[0], p.rest.size(), true);
      if (k < 0) {
        Fail("upload packet write failed");
        return;
      }
      p.rest.erase(p.rest.begin(), p.rest.begin() + k);
      c->Flush();
    }
  }

  void CheckStreams() {
    const int status = MainConn()->Status(static_cast<std::uint32_t>(main_id));
    if (status > 0 && status != 200) {
      PCLI_LOG_WARN << "xhttp download status " << status;
      Fail("download rejected", true);
      return;
    }
    if (up_id > 0 && !up_done) {
      const int rc = CheckUpload(up_c->conn.get(), up_id);
      if (rc < 0) {
        Fail("upload failed");
        return;
      }
      up_done = rc > 0;
    }
    for (std::size_t i = 0; i < posts.size();) {
      const int rc = CheckUpload(posts[i].c->conn.get(), posts[i].id);
      if (rc < 0) {
        Fail("upload packet failed");
        return;
      }
      if (rc > 0) {
        pool->Release(posts[i].c, false);
        posts.erase(posts.begin() + static_cast<std::ptrdiff_t>(i));
      } else {
        ++i;
      }
    }
  }

  /// packet-up：按 scMinPostsIntervalMs、在途上限和窗口把缓冲编成 POST（同 Xray dialer.go 上传循环）。
  void PumpPackets(std::int64_t now) {
    int guard = 0;
    post_stalled = false;
    while (!up_buf.empty() && posts.size() < kMaxInflight && !dead && now >= next_post_ms) {
      if (post_switch || post_c->Closed()) {
        if (++guard > 2) {
          Fail("no usable connection for upload");
          return;
        }
        const xhttp::Settings& up_s = UpS();
        XhttpPool::Impl::GetReq rq;
        rq.key = &up_key;
        rq.ep = &dial.up;
        rq.egress = &dial.egress;
        rq.s = &up_s;
        rq.hold = &dial.opts;
        rq.affinity = dial.affinity;
        XhttpPool::Client* n = pool->Get(rq);
        if (n == 0) {
          Fail("upload connection");
          return;
        }
        pool->Release(post_c, false);
        post_c = n;
        post_switch = false;
      }
      MuxConn* c = post_c->conn.get();
      if (!c->Ready()) {
        post_stalled = true;
        return;
      }
      const xhttp::Settings& s = UpS();
      const bool in_body = s.data_placement != "header" && s.data_placement != "cookie";
      std::size_t size = up_buf.size() < max_post ? up_buf.size() : max_post;
      if (in_body) {
        const std::int64_t room = c->NewStreamRoom();
        size = static_cast<std::int64_t>(size) < room ? size : static_cast<std::size_t>(room);
      }
      if (size == 0) {
        post_stalled = true;
        return;
      }
      bool body = false;
      const int id = Request(post_c, s, dial.up.tls, xhttp::kReqPacket, &up_buf[0], size, &body);
      if (id < 0) {
        post_switch = true;
        post_stalled = true;
        return;
      }
      Post p;
      p.c = post_c;
      p.id = id;
      if (body) {
        const int k = c->Send(static_cast<std::uint32_t>(id), &up_buf[0], size, true);
        const std::size_t sent = k > 0 ? static_cast<std::size_t>(k) : 0;
        if (sent < size) {
          p.rest.assign(up_buf.begin() + static_cast<std::ptrdiff_t>(sent),
                        up_buf.begin() + static_cast<std::ptrdiff_t>(size));
        }
      }
      ++post_c->refs;
      posts.push_back(p);
      ++seq;
      up_buf.erase(up_buf.begin(), up_buf.begin() + static_cast<std::ptrdiff_t>(size));
      next_post_ms = now + s.min_post_interval_ms.Pick();
      if (post_c->left_requests <= 0 || (post_c->unreusable_at != 0 && now > post_c->unreusable_at)) {
        post_switch = true;
      }
      c->Flush();
    }
  }

  void Service(std::int64_t now) {
    if (!ready || dead) {
      return;
    }
    if (MainConn()->Dead() && !MainConn()->Eof()) {
      Fail("connection lost", true);
      return;
    }
    FlushPosts();
    CheckStreams();
    if (dead) {
      return;
    }
    if (dial.mode == xhttp::kPacketUp) {
      PumpPackets(now);
    } else if (shut && !shut_sent && !up_done) {
      MuxConn* c = up_c->conn.get();
      const int id = dial.mode == xhttp::kStreamOne ? main_id : up_id;
      if (c->Send(static_cast<std::uint32_t>(id), 0, 0, true) >= 0) {
        shut_sent = true;
        c->Flush();
      }
    }
  }

  std::size_t UpCap() const { return max_post > 65536 ? max_post : 65536; }

  bool Actionable() const {
    if (dead) {
      return true;
    }
    if (!ready) {
      const MuxConn* u = up_c->conn.get();
      const MuxConn* d = down_c->conn.get();
      return (u->Ready() || u->Dead()) && (d->Ready() || d->Dead());
    }
    if (!eof_seen && MainConn()->Readable(static_cast<std::uint32_t>(main_id))) {
      return true;
    }
    if (!write_blocked) {
      return false;
    }
    if (dial.mode == xhttp::kPacketUp) {
      return up_buf.size() < UpCap();
    }
    const int id = dial.mode == xhttp::kStreamOne ? main_id : up_id;
    return up_c->conn->SendRoom(static_cast<std::uint32_t>(id)) > 0;
  }

  /// eventfd 跟着"调用方有事可做"走：有就置位，没有就清掉（同水平触发的套接字）。
  void Arm() {
    const bool want = Actionable();
#if defined(_WIN32)
    if (want && !armed) {
      if (wake.Notify()) {
        armed = true;
      }
    } else if (!want && armed) {
      wake.Drain();
      armed = false;
    }
#else
    if (want && !armed) {
      const std::uint64_t one = 1;
      if (::write(efd, &one, sizeof(one)) == sizeof(one)) {
        armed = true;
      }
    } else if (!want && armed) {
      std::uint64_t v = 0;
      if (::read(efd, &v, sizeof(v)) == sizeof(v)) {
        armed = false;
      }
    }
#endif
  }

  int WaitMs(std::int64_t now) const {
    if (dead) {
      return -1;
    }
    if (!ready) {
      const std::int64_t due = born_ms + kConnectTimeoutMs;
      return due > now ? static_cast<int>(due - now) : 0;
    }
    int w = -1;
    if (main_id > 0) {
      const int st = MainConn()->Status(static_cast<std::uint32_t>(main_id));
      if (st <= 0) {
        const std::int64_t due = ready_ms + kConnectTimeoutMs;
        w = due > now ? static_cast<int>(due - now) : 0;
      }
    }
    if (dial.mode != xhttp::kPacketUp || up_buf.empty() || posts.size() >= kMaxInflight ||
        post_stalled) {
      return w;
    }
    const int post = next_post_ms > now ? static_cast<int>(next_post_ms - now) : 0;
    return MinWait(w, post);
  }

  /// DriveAll 每圈都跑：连接超时和下行 HEADERS 超时不依赖 eventfd，也不等 45s PING。
  void Tick(std::int64_t now) {
    if (dead) {
      return;
    }
    if (!ready) {
      if (now - born_ms > kConnectTimeoutMs) {
        Fail("connect timeout", true);
      }
      return;
    }
    Service(now);
    if (dead || main_id <= 0) {
      return;
    }
    const int st = MainConn()->Status(static_cast<std::uint32_t>(main_id));
    if (st <= 0 && now - ready_ms > kConnectTimeoutMs) {
      Fail("download timeout", true);
    }
  }

  void Detach() {
    if (pool == 0) {
      return;
    }
    if (up_c == 0 || down_c == 0) {
      main_id = -1;
      up_id = -1;
    }
    if (main_id > 0) {
      MainConn()->Close(static_cast<std::uint32_t>(main_id));
    }
    if (up_id > 0) {
      up_c->conn->Close(static_cast<std::uint32_t>(up_id));
    }
    for (std::size_t i = 0; i < posts.size(); ++i) {
      posts[i].c->conn->Close(static_cast<std::uint32_t>(posts[i].id));
      pool->Release(posts[i].c, false);
    }
    posts.clear();
    pool->Release(up_c, true);
    if (down_c != up_c) {
      pool->Release(down_c, true);
    }
    pool->Release(post_c, false);
    for (std::size_t i = 0; i < pool->streams.size(); ++i) {
      if (pool->streams[i] == this) {
        pool->streams.erase(pool->streams.begin() + static_cast<std::ptrdiff_t>(i));
        break;
      }
    }
    pool = 0;
  }
};

namespace {

std::string KeyOf(const void* opts, const char* dir, const std::string& egress) {
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%p|%s|", opts, dir);
  return buf + egress;
}

}  // namespace

XhttpStream::XhttpStream() : impl_(new (std::nothrow) Impl) {}

XhttpStream::~XhttpStream() {
  if (impl_ != 0) {
    impl_->Detach();
#if !defined(_WIN32)
    if (impl_->efd >= 0) {
      ::close(impl_->efd);
    }
#endif
  }
  delete impl_;
}

bool XhttpStream::Open(XhttpPool* pool, const XhttpDial& dial) {
  Impl* s = impl_;
  if (s == 0 || pool == 0 || pool->impl_ == 0 || !dial.opts || s->pool != 0) {
    return false;
  }
  const xhttp::Opts& o = *dial.opts;
  if (o.has_download && dial.mode == xhttp::kStreamOne) {
    return false;
  }
#if defined(_WIN32)
  if (!s->wake.Open()) {
    return false;
  }
#else
  s->efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (s->efd < 0) {
    return false;
  }
#endif
  s->dial = dial;
  if (o.up_h3) {
    s->dial.up.alpn = "h3";
  }
  s->pool = pool->impl_;
  s->born_ms = NowMs();
  s->up_key = KeyOf(dial.opts.get(), "up", dial.egress);
  XhttpPool::Impl::GetReq up_req;
  up_req.key = &s->up_key;
  up_req.ep = &s->dial.up;
  up_req.egress = &dial.egress;
  up_req.s = &o.up;
  up_req.hold = &dial.opts;
  up_req.running = true;
  up_req.affinity = dial.affinity;
  s->up_c = s->pool->Get(up_req);
  if (o.has_download) {
    s->down_key = KeyOf(dial.opts.get(), "down", dial.egress);
    s->down_ep = o.down_ep;
    XhttpPool::Impl::GetReq down_req = up_req;
    down_req.key = &s->down_key;
    down_req.ep = &s->down_ep;
    down_req.s = &o.down;
    s->down_c = s->pool->Get(down_req);
  } else {
    s->down_c = s->up_c;
  }
  s->post_c = s->up_c;
  if (s->up_c != 0) {
    ++s->up_c->refs;
  }
  s->pool->streams.push_back(s);
  if (s->up_c == 0 || s->down_c == 0) {
    s->dead = true;
    return false;
  }
  if (dial.mode != xhttp::kStreamOne) {
    s->session = xhttp::NewSessionId(o.up);
  }
  const std::int32_t mp = o.up.max_each_post.Pick();
  s->max_post = mp > 0 ? static_cast<std::size_t>(mp) : 1000000;
  s->Arm();
  return true;
}

net::Socket XhttpStream::Fd() const {
#if defined(_WIN32)
  return impl_ == 0 ? net::kInvalidSocket : impl_->wake.Fd();
#else
  return impl_ == 0 ? -1 : impl_->efd;
#endif
}

int XhttpStream::Handshake() {
  Impl* s = impl_;
  if (s == 0 || s->pool == 0 || s->dead) {
    return -1;
  }
  if (s->ready) {
    return 1;
  }
  MuxConn* u = s->up_c->conn.get();
  MuxConn* d = s->down_c->conn.get();
  if (u->Dead() || d->Dead()) {
    s->Fail("connect failed", true);
    return -1;
  }
  if (!u->Ready() || !d->Ready()) {
    s->Arm();
    return 0;
  }
  const bool down_tls = s->dial.opts->has_download ? s->down_ep.tls : s->dial.up.tls;
  if (s->dial.mode == xhttp::kStreamOne) {
    s->main_id = s->Request(s->up_c, s->UpS(), s->dial.up.tls, xhttp::kReqStreamOne, 0, 0, 0);
  } else {
    s->main_id = s->Request(s->down_c, s->DownS(), down_tls, xhttp::kReqDownload, 0, 0, 0);
    if (s->dial.mode == xhttp::kStreamUp && s->main_id > 0) {
      s->up_id = s->Request(s->up_c, s->UpS(), s->dial.up.tls, xhttp::kReqStreamUp, 0, 0, 0);
    }
  }
  if (s->main_id < 0 || (s->dial.mode == xhttp::kStreamUp && s->up_id < 0)) {
    s->Fail("open request failed", true);
    return -1;
  }
  u->Flush();
  d->Flush();
  s->ready = true;
  s->ready_ms = NowMs();
  s->Arm();
  return 1;
}

bool XhttpStream::Ready() const { return impl_ != 0 && impl_->ready && !impl_->dead; }

bool XhttpStream::Failed() const { return impl_ == 0 || impl_->dead || impl_->pool == 0; }

int XhttpStream::Write(const std::uint8_t* data, std::size_t n) {
  Impl* s = impl_;
  if (s == 0 || !s->ready || data == 0 || n == 0) {
    return 0;
  }
  if (s->dead || s->pool == 0) {
    return -2;
  }
  if (s->dial.mode != xhttp::kPacketUp) {
    if (s->up_done) {
      return -2;
    }
    MuxConn* c = s->up_c->conn.get();
    const int id = s->dial.mode == xhttp::kStreamOne ? s->main_id : s->up_id;
    const int k = c->Send(static_cast<std::uint32_t>(id), data, n, false);
    if (k < 0 || c->Dead()) {
      s->Fail("upload write failed");
      return -2;
    }
    if (k == 0) {
      s->write_blocked = true;
      s->Arm();
      return -1;
    }
    s->write_blocked = false;
    c->Flush();
    return k;
  }
  const std::int64_t now = NowMs();
  if (s->up_buf.size() >= s->UpCap()) {
    s->PumpPackets(now);
    if (s->up_buf.size() >= s->UpCap()) {
      s->write_blocked = true;
      s->Arm();
      return s->dead ? -2 : -1;
    }
  }
  const std::size_t room = s->UpCap() - s->up_buf.size();
  const std::size_t take = n < room ? n : room;
  s->up_buf.insert(s->up_buf.end(), data, data + take);
  s->write_blocked = false;
  s->PumpPackets(now);
  return s->dead ? -2 : static_cast<int>(take);
}

int XhttpStream::Read(std::uint8_t* buf, std::size_t n) {
  Impl* s = impl_;
  if (s == 0 || !s->ready || buf == 0 || n == 0) {
    return 0;
  }
  if (s->pool == 0) {
    return -2;
  }
  s->Service(NowMs());
  const int r = s->MainConn()->Recv(static_cast<std::uint32_t>(s->main_id), buf, n);
  if (r >= 0) {
    if (r == 0) {
      s->eof_seen = true;
      s->Arm();
    }
    return r;
  }
  if (r == -2 || s->dead) {
    s->dead = true;
    s->Arm();
    return -2;
  }
  s->Arm();
  return -1;
}

void XhttpStream::Shutdown() {
  Impl* s = impl_;
  if (s == 0 || !s->ready || s->dead || s->pool == 0) {
    return;
  }
  // stream-one / stream-up：发完后补一个空 DATA END_STREAM。packet-up 没有上行结束的说法。
  s->shut = true;
  s->Service(NowMs());
}

bool XhttpStream::Buffered() const {
  const Impl* s = impl_;
  if (s == 0 || !s->ready) {
    return false;
  }
  return s->dead || s->pool == 0 ||
         s->MainConn()->Readable(static_cast<std::uint32_t>(s->main_id));
}

XhttpPool::XhttpPool() : impl_(new (std::nothrow) Impl) {}

XhttpPool::~XhttpPool() {
  if (impl_ != 0) {
    for (std::size_t i = 0; i < impl_->streams.size(); ++i) {
      impl_->streams[i]->pool = 0;
      impl_->streams[i]->dead = true;
    }
  }
  if (g_current == this) {
    g_current = 0;
  }
  delete impl_;
}

XhttpPool* XhttpPool::Current() { return g_current; }

void XhttpPool::SetCurrent(XhttpPool* pool) { g_current = pool; }

void XhttpPool::AppendPoll(std::vector<net::PollFd>* pfds) const {
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->all.size(); ++i) {
    net::PollFd p;
    impl_->all[i]->conn->FillPoll(&p);
    if (p.fd != net::kInvalidSocket) {
      pfds->push_back(p);
    }
  }
}

void XhttpPool::DriveAll() {
  if (impl_ == 0 || (impl_->all.empty() && impl_->streams.empty())) {
    return;
  }
  const std::int64_t now = NowMs();
  std::vector<net::PollFd> pfds(impl_->all.size());
  for (std::size_t i = 0; i < impl_->all.size(); ++i) {
    impl_->all[i]->conn->FillPoll(&pfds[i]);
  }
  if (!pfds.empty()) {
    net::Poll(pfds.empty() ? nullptr : &pfds[0], pfds.size(), 0);
  }
  const std::size_t n = pfds.size();
  for (std::size_t i = 0; i < n && i < impl_->all.size(); ++i) {
    impl_->all[i]->conn->Drive(pfds[i].fd != net::kInvalidSocket ? pfds[i].revents : 0, now);
  }
  for (std::size_t i = 0; i < impl_->streams.size(); ++i) {
    impl_->streams[i]->Tick(now);
    impl_->streams[i]->Arm();
  }
  for (std::size_t i = 0; i < impl_->all.size(); ++i) {
    impl_->all[i]->conn->Flush();
  }
  impl_->Sweep(now);
}

int XhttpPool::WaitMs() const {
  if (impl_ == 0) {
    return -1;
  }
  const std::int64_t now = NowMs();
  int w = -1;
  for (std::size_t i = 0; i < impl_->all.size(); ++i) {
    w = MinWait(w, impl_->all[i]->conn->WaitMs(now));
  }
  for (std::size_t i = 0; i < impl_->streams.size(); ++i) {
    w = MinWait(w, impl_->streams[i]->WaitMs(now));
  }
  // 没 ref 的空闲连接到点要关。
  return w;
}

std::size_t XhttpPool::ConnCount() const { return impl_ == 0 ? 0 : impl_->all.size(); }

void XhttpPool::RetireAll() {
  if (impl_ == 0) {
    return;
  }
  for (std::size_t i = 0; i < impl_->all.size(); ++i) {
    impl_->all[i]->not_used = true;
  }
  for (std::map<std::string, std::unique_ptr<Manager> >::iterator it = impl_->managers.begin();
       it != impl_->managers.end(); ++it) {
    it->second->clients.clear();
  }
}

}  // namespace stack
}  // namespace pcli
