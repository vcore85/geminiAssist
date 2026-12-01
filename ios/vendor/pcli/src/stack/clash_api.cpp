#include "api_http.hpp"
#include "api_service.hpp"
#include "clash_ui.hpp"
#include "pcli/net/ip6.hpp"
#include "pcli/net/route6.hpp"
#include "pcli/stack/v6_edge.hpp"
#include "pcli/json.hpp"
#include "pcli/log.hpp"
#include "pcli/route/table.hpp"
#if !defined(_WIN32)
#include "pcli/stack/check_hub.hpp"
#endif
#include "pcli/stack/conn_track.hpp"
#if !defined(_WIN32)
#include "pcli/stack/dns_inbound.hpp"
#endif
#include "pcli/stack/egress.hpp"
#if !defined(_WIN32)
#include "pcli/stack/debug_hub.hpp"
#endif
#include "pcli/stack/stop.hpp"
#include "pcli/stack/urltest.hpp"
#include "pcli/version.hpp"
#include "api_process.hpp"
#include "pcli/net/socket.hpp"
#include "pcli/stack/api_dns.hpp"
#if defined(_WIN32)
#include "pcli/windows/fake_dns.hpp"
#endif

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <condition_variable>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <map>
#include <string>
#include <mutex>
#include <vector>

#if !defined(_WIN32)
extern char** environ;
#endif

namespace pcli {
namespace stack {
namespace api {
namespace {

#if defined(_WIN32)
using ApiProcess = std::intptr_t;
using ApiPipe = std::intptr_t;
#else
using ApiProcess = pid_t;
using ApiPipe = int;
#endif

using json::Writer;

#if defined(_WIN32)
void WarnApiExposure(const route::ApiConfig& config) {
  const std::size_t colon = config.clash_listen.rfind(':');
  if (config.clash_listen.empty() || !config.secret.empty() ||
      colon == std::string::npos || colon == 0) return;
  in_addr address = {};
  const std::string host = config.clash_listen.substr(0, colon);
  if (::inet_pton(AF_INET, host.c_str(), &address) == 1 &&
      (ntohl(address.s_addr) >> 24) != 127) {
    PCLI_LOG_WARN << "clash_api " << config.clash_listen
                  << " is not loopback and has no secret; anyone on the LAN can control pcli";
  }
}
#endif

enum Topic {
  kTopicNone = 0,
  kTopicTraffic,
  kTopicMemory,
  kTopicConns,
  kTopicLogs,
  kTopicHy2m
};

const int kDelayWorkers = 3;
const int kMaxDelayMs = 10000;
/// 测速请求在 timeout 之后再等这么久就按已有结果回。
const int kDelaySlackMs = 500;
/// /dns/query 停住等 DnsInbound 的上限（上游 3s + 一点余量）。
const int kJobDnsMs = 3500;
/// /restart 回复后等这么久再停栈，让回复写完。
const int kRestartDelayMs = 200;
const std::size_t kLogRing = 256;

// ---------- 日志旁路 ----------

struct LogItem {
  std::uint64_t seq;
  int level;
  std::string text;
};

std::mutex g_log_mu;
std::deque<LogItem> g_log_ring;
std::uint64_t g_log_seq = 0;

void LogSink(log::Level level, const std::string& message) {
  std::lock_guard<std::mutex> lock(g_log_mu);
  LogItem item;
  item.seq = ++g_log_seq;
  item.level = level;
  item.text = message;
  g_log_ring.push_back(item);
  if (g_log_ring.size() > kLogRing) {
    g_log_ring.pop_front();
  }
}

std::uint64_t LogSeq() {
  std::lock_guard<std::mutex> lock(g_log_mu);
  return g_log_seq;
}

void LogSince(std::uint64_t seq, std::vector<LogItem>* out) {
  out->clear();
  std::lock_guard<std::mutex> lock(g_log_mu);
  for (std::size_t i = 0; i < g_log_ring.size(); ++i) {
    if (g_log_ring[i].seq > seq) {
      out->push_back(g_log_ring[i]);
    }
  }
}

const char* ClashLevel(int level) {
  switch (level) {
    case log::kDebug:
      return "debug";
    case log::kWarn:
      return "warning";
    case log::kError:
      return "error";
    default:
      return "info";
  }
}

int ParseClashLevel(const std::string& s) {
  if (s == "debug") {
    return log::kDebug;
  }
  if (s == "warning" || s == "warn") {
    return log::kWarn;
  }
  if (s == "error") {
    return log::kError;
  }
  if (s == "silent") {
    return log::kError + 1;
  }
  return log::kInfo;
}

unsigned ParseDnsType(const std::string& s) {
  if (s.empty() || s == "A" || s == "a") {
    return 1;
  }
  if (s == "AAAA" || s == "aaaa") {
    return 28;
  }
  char* end = 0;
  const unsigned long v = std::strtoul(s.c_str(), &end, 10);
  if (end != s.c_str() && end != 0 && *end == '\0' && v >= 1 && v <= 65535u) {
    return static_cast<unsigned>(v);
  }
  return 1;
}

std::string JsonDnsName(const std::string& host) {
  if (host.empty()) {
    return ".";
  }
  return host[host.size() - 1] == '.' ? host : host + ".";
}

std::string DnsToJson(const ApiDns& a, const std::string& qname, unsigned qtype) {
  unsigned status = 2;
  std::string name = qname;
  unsigned qt = qtype;
  std::vector<std::uint32_t> addrs;
  if (a.ok && a.msg.size() >= 4) {
    status = static_cast<unsigned>(a.msg[3] & 0x0f);
    std::string parsed;
    if (route::ParseQueryName(&a.msg[0], a.msg.size(), &parsed) && !parsed.empty()) {
      name = parsed;
    }
    const unsigned got = route::QueryType(&a.msg[0], a.msg.size());
    if (got != 0) {
      qt = got;
    }
    route::CollectA(&a.msg[0], a.msg.size(), 0, &addrs);
  }
  Writer w;
  w.BeginObject();
  w.Key("Status");
  w.Int(static_cast<std::int64_t>(status));
  w.Key("Question");
  w.BeginArray();
  w.BeginObject();
  w.Key("name");
  w.Str(JsonDnsName(name));
  w.Key("type");
  w.Int(static_cast<std::int64_t>(qt));
  w.EndObject();
  w.EndArray();
  w.Key("Answer");
  w.BeginArray();
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    char ip[INET_ADDRSTRLEN];
    in_addr addr;
    addr.s_addr = addrs[i];
    if (::inet_ntop(AF_INET, &addr, ip, sizeof(ip)) == 0) {
      continue;
    }
    w.BeginObject();
    w.Key("name");
    w.Str(JsonDnsName(name));
    w.Key("type");
    w.Int(1);
    w.Key("TTL");
    w.Int(60);
    w.Key("data");
    w.Str(ip);
    w.EndObject();
  }
  w.EndArray();
  w.EndObject();
  return w.Take();
}

// ---------- 小工具 ----------

std::string Rfc3339(std::int64_t unix_ms) {
  const time_t sec = static_cast<time_t>(unix_ms / 1000);
  tm t;
#if defined(_WIN32)
  gmtime_s(&t, &sec);
#else
  gmtime_r(&sec, &t);
#endif
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", t.tm_year + 1900,
                t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec,
                static_cast<int>(unix_ms % 1000));
  return buf;
}

std::string Dotted(std::uint32_t be) {
  char buf[INET_ADDRSTRLEN];
  if (inet_ntop(AF_INET, &be, buf, sizeof(buf)) == 0) {
    return std::string();
  }
  return buf;
}

std::string ConnId(std::uint64_t id) {
  char buf[48];
  std::snprintf(buf, sizeof(buf), "00000000-0000-4000-8000-%012llx",
                static_cast<unsigned long long>(id));
  return buf;
}

std::uint64_t ParseConnId(const std::string& s) {
  const std::size_t dash = s.rfind('-');
  const std::string tail = dash == std::string::npos ? s : s.substr(dash + 1);
  return std::strtoull(tail.c_str(), 0, 16);
}

/// 出站 type → Clash 面板认的类型名。
std::string ClashType(const std::string& t) {
  static const char* const kMap[][2] = {
      {"direct", "Direct"},       {"reject", "Reject"},     {"ss2022", "Shadowsocks"},
      {"vmess", "Vmess"},         {"vless", "Vless"},       {"trojan", "Trojan"},
      {"socks5", "Socks5"},       {"http", "Http"},         {"hysteria2", "Hysteria2"},
      {"hysteria2mesh", "Hysteria2Mesh"},
      {"hy2meshlite", "Hy2MeshLite"},
      {"tcpmesh", "TcpMesh"},
      {"tuic", "Tuic"},           {"wireguard", "WireGuard"}, {"anytls", "AnyTLS"},
      {"trusttunnel", "TrustTunnel"}, {"selector", "Selector"}, {"urltest", "URLTest"},
      {"balancer", "LoadBalance"}};
  for (std::size_t i = 0; i < sizeof(kMap) / sizeof(kMap[0]); ++i) {
    if (t == kMap[i][0]) {
      return kMap[i][1];
    }
  }
  return t;
}

std::string RuleName(const std::string& t) {
  if (t == "IP-CIDR") {
    return "IPCIDR";
  }
  if (t == "DOMAIN") {
    return "Domain";
  }
  if (t == "DOMAIN-SUFFIX") {
    return "DomainSuffix";
  }
  if (t == "MATCH") {
    return "Match";
  }
  return t;
}

std::string Message(const char* text) {
  Writer w;
  w.BeginObject();
  w.Key("message");
  w.Str(text);
  w.EndObject();
  return w.Take();
}

bool ReadInt(const std::string& s, int* out) {
  if (s.empty()) {
    return false;
  }
  char* end = 0;
  const long v = std::strtol(s.c_str(), &end, 10);
  if (end == s.c_str() || *end != '\0') {
    return false;
  }
  *out = static_cast<int>(v);
  return true;
}

void SplitPath(const std::string& path, std::vector<std::string>* parts) {
  parts->clear();
  std::size_t at = 0;
  while (at < path.size()) {
    std::size_t slash = path.find('/', at);
    if (slash == std::string::npos) {
      slash = path.size();
    }
    if (slash > at) {
      parts->push_back(path.substr(at, slash - at));
    }
    at = slash + 1;
  }
}

// ---------- 测速线程池 ----------

struct DelayTask {
  std::uint64_t req;
  std::size_t idx;
  std::string name;
  std::string url;
  int timeout_ms;
  int ms;
};

/// 后台跑 clash_api.geo_update_command：在 dir 里 /bin/sh -c。fork 之后子进程只做
/// 异步信号安全的事：关掉继承来的 fd（不然 /restart 之后 9090 等端口还被它占着）、
/// 放开信号掩码、SIGPIPE 回缺省、chdir、exec。stdout/stderr 照旧进 pcli 的日志。
ApiProcess SpawnShell(const std::string& dir, const std::string& command) {
#if defined(_WIN32)
  return SpawnApiProcess(dir, command, std::vector<std::string>(), 0);
#else
  std::vector<int> fds;
  DIR* d = ::opendir("/proc/self/fd");
  if (d != 0) {
    const int self = ::dirfd(d);
    for (dirent* e = ::readdir(d); e != 0; e = ::readdir(d)) {
      const int fd = std::atoi(e->d_name);
      if (fd > 2 && fd != self) {
        fds.push_back(fd);
      }
    }
    ::closedir(d);
  }
  const char* cwd = dir.empty() ? "/" : dir.c_str();
  const char* cmd = command.c_str();
  const pid_t pid = ::fork();
  if (pid != 0) {
    return pid;
  }
  for (std::size_t i = 0; i < fds.size(); ++i) {
    ::close(fds[i]);
  }
  sigset_t none;
  sigemptyset(&none);
  ::sigprocmask(SIG_SETMASK, &none, 0);
  ::signal(SIGPIPE, SIG_DFL);
  if (::chdir(cwd) != 0) {
    ::_exit(126);
  }
  ::execl("/bin/sh", "sh", "-c", cmd, static_cast<char*>(0));
  ::_exit(127);
#endif
}

/// 普通出站的阻塞测速放后台线程；结果经管道叫醒栈线程。
class DelayPool {
 public:
  DelayPool(route::Table* table, const ApiStackInfo& info)
      : table_(table), stop_(false), busy_(0) {
#if defined(_WIN32)
    interface_ = info.egress;
#else
    interface_ = info.tun;
#endif
    wake_.Open();
  }

  ~DelayPool() { Quiesce(); }

  void Quiesce() {
    {
      std::lock_guard<std::mutex> lock(mu_);
      stop_ = true;
      todo_.clear();
    }
    cv_.notify_all();
    for (std::size_t i = 0; i < threads_.size(); ++i) JoinThread(&threads_[i]);
    threads_.clear();
  }

  void Resume(const std::string& tun) {
    std::lock_guard<std::mutex> lock(mu_);
    interface_ = tun;
    stop_ = false;
  }

  net::Socket ReadFd() const { return wake_.Fd(); }

  void Post(const DelayTask& t) {
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (stop_) return;
      todo_.push_back(t);
      if (threads_.size() < static_cast<std::size_t>(kDelayWorkers) &&
          todo_.size() + busy_ > threads_.size()) {
        ThreadHandle th;
        if (SpawnThread(&th, &DelayPool::Main, this) == 0) {
          threads_.push_back(std::move(th));
        }
      }
    }
    cv_.notify_one();
  }

  void Take(std::vector<DelayTask>* out) {
    wake_.Drain();
    out->clear();
    std::lock_guard<std::mutex> lock(mu_);
    out->swap(done_);
  }

 private:
  static void* Main(void* arg) {
    DelayPool* self = static_cast<DelayPool*>(arg);
    for (;;) {
      DelayTask t;
      {
        std::unique_lock<std::mutex> lock(self->mu_);
        while (!self->stop_ && self->todo_.empty()) {
          self->cv_.wait(lock);
        }
        if (self->stop_) {
          return 0;
        }
        t = self->todo_.front();
        self->todo_.pop_front();
        ++self->busy_;
      }
#if defined(_WIN32)
      const std::string& egress = self->interface_;
#else
      // Linux re-discovers the physical egress after interface changes.
      const std::string egress = self->interface_.empty() ? std::string() : FindEgress(self->interface_);
#endif
      t.ms = ProbeDelay(self->table_, t.name, t.url, t.timeout_ms, egress);
      {
        std::lock_guard<std::mutex> lock(self->mu_);
        --self->busy_;
        self->done_.push_back(t);
      }
      self->wake_.Notify();
    }
  }

  route::Table* table_;
  std::string interface_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<DelayTask> todo_;
  std::vector<DelayTask> done_;
  std::vector<ThreadHandle> threads_;
  bool stop_;
  std::size_t busy_;
  net::SocketWake wake_;
};

/// 一次 /delay 请求（单个出站或整组）。
struct DelayReq {
  std::uint64_t conn;
  bool group;
  std::vector<std::string> names;
  std::vector<int> ms;
  std::size_t left;
  /// 到点还没测完就按已有结果回（组里 hy2/TUIC 串行，不能让面板一直挂着）。
  std::int64_t deadline_ms;
};

/// hy2 / TUIC 成员：一次一个经 CheckHub 的活 Pool 测。
struct QuicProbe {
  DelayTask task;
  std::string host;
  std::uint16_t port;
  std::string path;
};

class ClashApi : public Service, public HttpHandler {
 public:
  ClashApi(route::Table* table, const ApiStackInfo& info)
      : table_(table), info_(info), pool_(table, info), next_req_(1), quic_fd_(net::kInvalidSocket),
        last_up_(0), last_down_(0), last_tick_ms_(0), up_rate_(0), down_rate_(0), restart_at_ms_(0), geo_pid_(0) {}

  ~ClashApi() {
#if defined(_WIN32)
    Quiesce();
#endif
    log::SetSink(0);
    if (quic_fd_ != net::kInvalidSocket) {
      net::CloseSocket(quic_fd_);
    }
  }

  bool Open() {
    const route::ApiConfig& cfg = table_->Api();
    if (!http_.Listen(cfg.clash_listen)) {
      return false;
    }
    CorsCfg cors;
    cors.origins = cfg.allow_origin;
    cors.private_network = cfg.allow_private_network;
    http_.SetCors(cors);
    http_.SetHandler(this);
    ui_.Open(cfg.external_ui, cfg.external_ui_download_url);
    log::SetSink(&LogSink);
#if defined(_WIN32)
    WarnApiExposure(cfg);
#endif
    PCLI_LOG_INFO << "clash_api listen=" << cfg.clash_listen
                  << " mode=" << ModeName(table_->GetClashMode())
                  << (cfg.secret.empty() ? " secret=none" : " secret=set")
                  << (cfg.external_ui.empty() ? "" : " ui=" + cfg.external_ui);
    return true;
  }

#if defined(_WIN32)
  bool PrepareReload(const route::Table& candidate, const ApiStackInfo&) override {
    staged_cfg_ = candidate.Api();
    return http_.PrepareListen(staged_cfg_.clash_listen);
  }

  void UpdateInfo(const ApiStackInfo& info) override {
    pool_.Quiesce();
    std::vector<DelayTask> discarded;
    pool_.Take(&discarded);
    for (std::map<std::uint64_t, DelayReq>::const_iterator it = reqs_.begin();
         it != reqs_.end(); ++it) CancelRequest(it->second.conn);
    reqs_.clear();
    info_ = info;
    pool_.Resume(info_.egress);
  }

  void CommitReload(const ApiStackInfo& info) override {
    std::vector<std::uint64_t> keep;
    for (std::size_t i = 0; i < reload_waits_.size(); ++i) keep.push_back(reload_waits_[i].conn);
    http_.DropConnectionsExcept(keep);
    http_.CommitListen();
    CorsCfg cors;
    cors.origins = staged_cfg_.allow_origin;
    cors.private_network = staged_cfg_.allow_private_network;
    http_.SetCors(cors);
    http_.SetHandler(this);
    info_ = info;
    ui_.Open(staged_cfg_.external_ui, staged_cfg_.external_ui_download_url);
    log::SetSink(staged_cfg_.clash_listen.empty() ? 0 : &LogSink);
    WarnApiExposure(staged_cfg_);
  }

  void AbortReload() override { http_.AbortListen(); }
  bool PendingReload() const override { return !reload_waits_.empty(); }

  void Quiesce() override {
    pool_.Quiesce();
    ui_.Quiesce();
    std::vector<DelayTask> discarded;
    pool_.Take(&discarded);
    for (std::map<std::uint64_t, DelayReq>::const_iterator it = reqs_.begin();
         it != reqs_.end(); ++it) CancelRequest(it->second.conn);
    reqs_.clear();
    for (std::size_t i = 0; i < dns_reqs_.size(); ++i) {
      windows::CancelDns(dns_reqs_[i].job);
      CancelRequest(dns_reqs_[i].conn);
    }
    dns_reqs_.clear();
    for (std::size_t i = 0; i < ex_reqs_.size(); ++i) {
      ExplainReq& request = ex_reqs_[i];
      if (!request.got_a && request.job_a >= 0) windows::CancelDns(request.job_a);
      if (!request.got_aaaa && request.job_aaaa >= 0) windows::CancelDns(request.job_aaaa);
      StopApiProcess(request.pid);
      CloseApiPipe(request.fd);
      CancelRequest(request.conn);
    }
    ex_reqs_.clear();
    StopApiProcess(geo_pid_);
    geo_pid_ = 0;
  }

  void Resume() override {
    pool_.Resume(info_.egress);
    ui_.Resume();
  }

  void CancelRequest(std::uint64_t id) {
    HttpConn* conn = http_.Find(id);
    if (conn == 0) return;
    conn->parked = false;
    http_.ReplyJson(conn, 503, Message("request interrupted by configuration reload"));
  }
#endif

  void FillPoll(std::vector<net::PollFd>* pfds) override {
    http_.FillPoll(pfds);
    net::PollFd p;
    p.events = POLLIN;
    p.revents = 0;
    p.fd = pool_.ReadFd();
    pfds->push_back(p);
    p.fd = quic_fd_;
    pfds->push_back(p);
  }

  void Drive(const std::vector<net::PollFd>& pfds, std::int64_t now_ms) override {
    http_.Drive(pfds, now_ms);
    for (std::size_t i = 0; i < pfds.size(); ++i) {
      if (pfds[i].revents == 0) {
        continue;
      }
      if (pfds[i].fd == pool_.ReadFd() && pfds[i].fd != net::kInvalidSocket) {
        TakePool();
      }
#if !defined(_WIN32)
      else if (pfds[i].fd == quic_fd_ && quic_fd_ != net::kInvalidSocket) {
        TakeQuic();
      }
#endif
    }
    Tick(now_ms);
  }

  int WaitMs(std::int64_t now_ms) const override {
    bool any = false;
    std::int64_t next = 0;
    const std::vector<HttpConn*>& conns = const_cast<HttpServer&>(http_).Conns();
    for (std::size_t i = 0; i < conns.size(); ++i) {
      const HttpConn* c = conns[i];
      if (c->dead || c->stream == kStreamNone) {
        continue;
      }
      std::int64_t due = c->next_push_ms;
      if (c->topic == kTopicLogs) {
        due = now_ms + 250;
      }
      if (!any || due < next) {
        next = due;
        any = true;
      }
    }
    if (geo_pid_ > 0 && (!any || now_ms + 1000 < next)) {
      // 每秒醒一次收子进程。
      next = now_ms + 1000;
      any = true;
    }
    if (!reload_waits_.empty() && (!any || now_ms + 50 < next)) {
      next = now_ms + 50;
      any = true;
    }
    if (!ex_reqs_.empty() && (!any || now_ms + 50 < next)) {
      next = now_ms + 50;
      any = true;
    }
#if defined(_WIN32)
    if (!dns_reqs_.empty() && (!any || now_ms + 50 < next)) {
      next = now_ms + 50;
      any = true;
    }
#endif
    if (restart_at_ms_ != 0 && (!any || restart_at_ms_ < next)) {
      next = restart_at_ms_;
      any = true;
    }
    for (std::map<std::uint64_t, DelayReq>::const_iterator it = reqs_.begin();
         it != reqs_.end(); ++it) {
      if (!any || it->second.deadline_ms < next) {
        next = it->second.deadline_ms;
        any = true;
      }
    }
    for (std::size_t i = 0; i < dns_reqs_.size(); ++i) {
      if (!any || dns_reqs_[i].deadline_ms < next) {
        next = dns_reqs_[i].deadline_ms;
        any = true;
      }
    }
    if (!any) {
      return -1;
    }
    return next <= now_ms ? 0 : static_cast<int>(next - now_ms);
  }

  void OnRequest(HttpConn* c, const HttpRequest& req) override;

 private:
  static const char* ModeName(route::ClashMode m) {
    return m == route::kModeGlobal ? "global" : (m == route::kModeDirect ? "direct" : "rule");
  }

  bool Authed(const HttpRequest& req) const;
  void Tick(std::int64_t now_ms);
  void PushOne(HttpConn* c, std::int64_t now_ms);
  bool StartStream(HttpConn* c, const HttpRequest& req, int topic, int interval_ms);

  void GetConfigs(HttpConn* c);
  void WriteDns(Writer* w) const;
  void UpdateGeo(HttpConn* c);
  void ReapGeo();
  void PatchConfigs(HttpConn* c, const HttpRequest& req);
  void WriteProxy(Writer* w, const std::string& name) const;
  bool ProxyExists(const std::string& name) const;
  bool IsGroup(const std::string& name, std::vector<std::string>* members,
               std::string* now) const;
  void GetProxies(HttpConn* c);
  void GetGroups(HttpConn* c);
  void Proxies(HttpConn* c, const HttpRequest& req, const std::vector<std::string>& parts);
  void Groups(HttpConn* c, const HttpRequest& req, const std::vector<std::string>& parts);
  void Providers(HttpConn* c, const std::vector<std::string>& parts);
  void SelectProxy(HttpConn* c, const std::string& group, const HttpRequest& req);
  void GetRules(HttpConn* c);
  std::string ConnsJson() const;
  void Connections(HttpConn* c, const HttpRequest& req, const std::vector<std::string>& parts);
  /// hy2m 会话/路径快照；sessions 文本来自 DebugHub 缓存。
  std::string Hy2mJson() const;
  void Hy2m(HttpConn* c, const HttpRequest& req);

  void StartDelay(HttpConn* c, const HttpRequest& req, const std::vector<std::string>& names,
                  bool group);
  void StartDnsQuery(HttpConn* c, const HttpRequest& req);
  void ReplyDns(HttpConn* c, const ApiDns& a, const std::string& qname, unsigned qtype);
  void QueueTask(const DelayTask& t);
#if !defined(_WIN32)
  void NextQuic();
#endif
  void TakePool();
#if !defined(_WIN32)
  void TakeQuic();
#endif
  void Finish(const DelayTask& t);
  /// 按已有结果回复并删掉这条请求。
  void Reply(std::map<std::uint64_t, DelayReq>::iterator it);

  struct ExplainReq {
    std::uint64_t conn;
    int stage;
    int job_a;
    int job_aaaa;
    bool got_a;
    bool got_aaaa;
    bool dns_timeout;
    bool done;
    int rcode_a;
    int rcode_aaaa;
    std::string target;
    std::string input;
    std::string scheme;
    int url_port;
    std::string host;
    std::string network;
    std::string protocol;
    route::FlowInfo flow;
    std::vector<std::string> a;
    std::vector<std::string> aaaa;
    std::string dst;
    std::string hook;
    std::string hook_err;
    ApiProcess pid;
    ApiPipe fd;
    std::string out;
    std::int64_t deadline_ms;
    ExplainReq()
        : conn(0), stage(0), job_a(-1), job_aaaa(-1), got_a(false), got_aaaa(false),
          dns_timeout(false), done(false), rcode_a(-1), rcode_aaaa(-1), pid(-1), fd(-1),
          deadline_ms(0) {}
  };
  std::string ExplainHook() const;
  void StartExplain(HttpConn* c, const HttpRequest& req);
  bool ExplainDns(const ApiDns& a);
  void ExplainAfterDns(ExplainReq* r);
  void ExplainPoll(std::int64_t now_ms);
  void WriteTrace(Writer* w, const route::RouteTrace& tr) const;
  std::string ExplainJson(const ExplainReq& r) const;
  std::vector<ExplainReq> ex_reqs_;

  struct DnsReq {
    std::uint64_t conn;
    int job;
    unsigned qtype;
    std::int64_t deadline_ms;
    std::string qname;
  };

  route::Table* table_;
  ApiStackInfo info_;
  HttpServer http_;
  UiFiles ui_;
  DelayPool pool_;
  std::uint64_t next_req_;
  std::map<std::uint64_t, DelayReq> reqs_;
  std::deque<QuicProbe> quic_q_;
  QuicProbe quic_cur_;
  net::Socket quic_fd_;
  std::string quic_buf_;
  std::uint64_t last_up_;
  std::uint64_t last_down_;
  std::int64_t last_tick_ms_;
  std::uint64_t up_rate_;
  std::uint64_t down_rate_;
  /// /restart 之后的停栈时刻；0 表示没有。
  std::int64_t restart_at_ms_;
  /// 在跑的 geo_update_command；0 表示没有。
  ApiProcess geo_pid_;
  std::vector<DnsReq> dns_reqs_;
  struct ReloadWait {
    std::uint64_t conn;
    std::uint64_t ticket;
    std::int64_t deadline_ms;
  };
  std::vector<ReloadWait> reload_waits_;
#if defined(_WIN32)
  route::ApiConfig staged_cfg_;
#endif
#if defined(_WIN32)
  void ParkReload(HttpConn* connection, bool force);
#endif
};

bool ClashApi::Authed(const HttpRequest& req) const {
  const std::string& secret = table_->Api().secret;
  if (secret.empty()) {
    return true;
  }
  const std::string auth = req.Header("authorization");
  if (auth.size() > 7 && auth.compare(0, 7, "Bearer ") == 0 && auth.substr(7) == secret) {
    return true;
  }
  // 浏览器 WebSocket 带不了头，面板把 secret 放在 ?token=。
  return req.Query("token") == secret;
}
#if defined(_WIN32)
void ClashApi::ParkReload(HttpConn* c, bool force) {
  ReloadWait wait;
  wait.conn = c->id;
  wait.ticket = table_->StartHotReload(false, force);
  wait.deadline_ms = MonoMs() + 60000;
  reload_waits_.push_back(wait);
  c->parked = true;
}
#endif

void ClashApi::OnRequest(HttpConn* c, const HttpRequest& req) {
  std::vector<std::string> parts;
  SplitPath(req.path, &parts);
  if (!parts.empty() && parts[0] == "ui") {
    ui_.Serve(&http_, c, req);
    return;
  }
  if (!Authed(req)) {
    http_.ReplyJson(c, 401, Message("Unauthorized"));
    return;
  }
  const std::string& m = req.method;
  const std::string head = parts.empty() ? std::string() : parts[0];
  if (head.empty()) {
    http_.ReplyJson(c, 200, "{\"hello\":\"clash\"}");
  } else if (head == "version") {
    Writer w;
    w.BeginObject();
    w.Key("meta");
    w.Bool(true);
    w.Key("premium");
    w.Bool(true);
    w.Key("version");
    w.Str(std::string("pcli ") + kVersionString);
    w.EndObject();
    http_.ReplyJson(c, 200, w.Take());
  } else if (head == "configs" && m == "GET") {
    GetConfigs(c);
  } else if (head == "configs" && m == "PATCH") {
    PatchConfigs(c, req);
  } else if (head == "configs" && m == "PUT") {
#if defined(_WIN32)
    ParkReload(c, req.Query("force_restart") == "1" || req.Query("force") == "true");
#else
    // 热重载：后台线程读新配置，按改动分 incremental / hot / restart / failed，
    // 做完在 Tick 里回 {"reload":...,"reason":...}。?force_restart=1 直接走原地重启。
    if (req.Query("force_restart") == "1" || req.Query("force") == "true") {
      http_.ReplyJson(c, 200, "{\"reload\":\"restart\",\"reason\":\"forced\"}");
      if (restart_at_ms_ == 0) {
        restart_at_ms_ = MonoMs() + kRestartDelayMs;
      }
    } else {
      ReloadWait w;
      w.conn = c->id;
      w.ticket = table_->StartHotReload();
      w.deadline_ms = MonoMs() + 60000;
      reload_waits_.push_back(w);
      c->parked = true;
    }
#endif
  } else if (head == "configs" && parts.size() == 2 && parts[1] == "geo" && m == "POST") {
    UpdateGeo(c);
  } else if (head == "restart" && m == "POST") {
#if defined(_WIN32)
    ParkReload(c, true);
#else
    // 先把回复写出去，过一会儿再停栈；main 原地 execv，重读配置文件。
    http_.ReplyJson(c, 200, "{\"status\":\"ok\"}");
    if (restart_at_ms_ == 0) {
      restart_at_ms_ = MonoMs() + kRestartDelayMs;
      PCLI_LOG_INFO << "clash_api restart requested";
    }
#endif
  } else if (head == "proxies") {
    Proxies(c, req, parts);
  } else if (head == "group") {
    Groups(c, req, parts);
  } else if (head == "providers") {
    Providers(c, parts);
  } else if (head == "rules" && m == "GET") {
    GetRules(c);
  } else if (head == "connections") {
    Connections(c, req, parts);
  } else if (head == "traffic" && m == "GET") {
    StartStream(c, req, kTopicTraffic, 1000);
  } else if (head == "memory" && m == "GET") {
    StartStream(c, req, kTopicMemory, 1000);
  } else if (head == "logs" && m == "GET") {
    if (StartStream(c, req, kTopicLogs, 0)) {
      c->level = ParseClashLevel(req.Query("level"));
      c->next_push_ms = static_cast<std::int64_t>(LogSeq());
    }
  } else if (head == "cache" && parts.size() == 3 && parts[1] == "fakeip" &&
             parts[2] == "flush" && m == "POST") {
    table_->FlushFakeIp();
    http_.Reply(c, 204, 0, std::string());
  } else if (head == "fakeip" && parts.size() == 2 && parts[1] == "flush" && m == "POST") {
    table_->FlushFakeIp();
    http_.Reply(c, 204, 0, std::string());
  } else if (head == "dns" && parts.size() == 2 && parts[1] == "query" && m == "GET") {
    StartDnsQuery(c, req);
  } else if (head == "pcli" && parts.size() == 2 && parts[1] == "hy2m" && m == "GET") {
    Hy2m(c, req);
  } else if (head == "pcli" && parts.size() == 3 && parts[1] == "route" &&
             parts[2] == "explain" && m == "GET") {
    StartExplain(c, req);
  } else {
    http_.ReplyJson(c, 404, Message("Resource not found"));
  }
}

bool ClashApi::StartStream(HttpConn* c, const HttpRequest& req, int topic, int interval_ms) {
  if (!http_.UpgradeWs(c, req)) {
    http_.StartChunked(c, "application/json");
  }
  c->topic = topic;
  c->interval_ms = interval_ms;
  c->next_push_ms = 0;
  if (topic != kTopicLogs) {
    PushOne(c, MonoMs());
  }
  return true;
}

void ClashApi::Tick(std::int64_t now_ms) {
  ReapGeo();
  for (std::size_t i = 0; i < reload_waits_.size();) {
    route::Table::ReloadResult r;
    const bool done = table_->ReloadDone(reload_waits_[i].ticket, &r);
#if defined(_WIN32)
    const bool waiting = !done;
#else
    const bool waiting = !done && reload_waits_[i].deadline_ms > now_ms;
#endif
    if (waiting) {
      ++i;
      continue;
    }
    HttpConn* c = http_.Find(reload_waits_[i].conn);
    reload_waits_.erase(reload_waits_.begin() + static_cast<std::ptrdiff_t>(i));
    if (c == 0) {
      continue;
    }
    c->parked = false;
    if (!done) {
      http_.ReplyJson(c, 504, Message("reload timeout"));
      continue;
    }
    Writer w;
    w.BeginObject();
    w.Key("reload");
    w.Str(r.mode);
    w.Key("reason");
    w.Str(r.reason);
    w.EndObject();
    http_.ReplyJson(c, r.mode == "failed" ? 400 : 200, w.Take());
  }
  if (restart_at_ms_ != 0 && now_ms >= restart_at_ms_) {
    restart_at_ms_ = 0;
    RequestRestart();
  }
  std::map<std::uint64_t, DelayReq>::iterator it = reqs_.begin();
  while (it != reqs_.end()) {
    std::map<std::uint64_t, DelayReq>::iterator cur = it++;
    if (cur->second.deadline_ms <= now_ms) {
      Reply(cur);
    }
  }
#if !defined(_WIN32)
  if (info_.dns != 0) {
    ApiDns a;
    while (info_.dns->TakeApi(&a)) {
      if (ExplainDns(a)) {
        continue;
      }
      for (std::size_t i = 0; i < dns_reqs_.size(); ++i) {
        if (dns_reqs_[i].job != a.id) {
          continue;
        }
        const std::string qname = dns_reqs_[i].qname;
        const unsigned qtype = dns_reqs_[i].qtype;
        HttpConn* c = http_.Find(dns_reqs_[i].conn);
        dns_reqs_.erase(dns_reqs_.begin() + static_cast<std::ptrdiff_t>(i));
        if (c != 0) {
          c->parked = false;
          ReplyDns(c, a, qname, qtype);
          http_.Resume(c);
        }
        break;
      }
    }
  }
#else
  for (std::size_t i = 0; i < dns_reqs_.size();) {
    DnsReq& r = dns_reqs_[i];
    HttpConn* c = http_.Find(r.conn);
    if (c == 0 || c->dead) {
      windows::CancelDns(r.job);
      dns_reqs_.erase(dns_reqs_.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ApiDns a;
    a.id = r.job;
    const int status = windows::TakeDns(r.job, &a.msg);
    if (status == 0) {
      ++i;
      continue;
    }
    a.ok = status > 0 && !a.msg.empty();
    const std::string qname = r.qname;
    const unsigned qtype = r.qtype;
    dns_reqs_.erase(dns_reqs_.begin() + static_cast<std::ptrdiff_t>(i));
    c->parked = false;
    ReplyDns(c, a, qname, qtype);
    http_.Resume(c);
  }
#endif
  ExplainPoll(now_ms);
  std::size_t di = 0;
  while (di < dns_reqs_.size()) {
    if (dns_reqs_[di].deadline_ms > now_ms) {
      ++di;
      continue;
    }
#if defined(_WIN32)
    windows::CancelDns(dns_reqs_[di].job);
#endif
    HttpConn* c = http_.Find(dns_reqs_[di].conn);
    dns_reqs_.erase(dns_reqs_.begin() + static_cast<std::ptrdiff_t>(di));
    if (c != 0) {
      c->parked = false;
      http_.ReplyJson(c, 504, Message("Timeout"));
      http_.Resume(c);
    }
  }
  if (now_ms - last_tick_ms_ >= 1000) {
    const std::uint64_t up = ConnTrack::Instance().TotalUp();
    const std::uint64_t down = ConnTrack::Instance().TotalDown();
    if (last_tick_ms_ != 0) {
      const std::uint64_t span = static_cast<std::uint64_t>(now_ms - last_tick_ms_);
      up_rate_ = (up - last_up_) * 1000 / span;
      down_rate_ = (down - last_down_) * 1000 / span;
    }
    last_up_ = up;
    last_down_ = down;
    last_tick_ms_ = now_ms;
  }
  std::vector<HttpConn*>& conns = http_.Conns();
  for (std::size_t i = 0; i < conns.size(); ++i) {
    HttpConn* c = conns[i];
    if (c->dead || c->stream == kStreamNone) {
      continue;
    }
    if (c->topic == kTopicLogs || now_ms >= c->next_push_ms) {
      PushOne(c, now_ms);
    }
  }
}

void ClashApi::PushOne(HttpConn* c, std::int64_t now_ms) {
  Writer w;
  if (c->topic == kTopicTraffic) {
    w.BeginObject();
    w.Key("up");
    w.Uint(up_rate_);
    w.Key("down");
    w.Uint(down_rate_);
    w.Key("upTotal");
    w.Uint(ConnTrack::Instance().TotalUp());
    w.Key("downTotal");
    w.Uint(ConnTrack::Instance().TotalDown());
    w.EndObject();
    http_.Push(c, w.Take());
  } else if (c->topic == kTopicMemory) {
    w.BeginObject();
    w.Key("inuse");
    w.Uint(RssBytes());
    w.Key("oslimit");
    w.Uint(0);
    w.EndObject();
    http_.Push(c, w.Take());
  } else if (c->topic == kTopicConns) {
    http_.Push(c, ConnsJson());
  } else if (c->topic == kTopicHy2m) {
    http_.Push(c, Hy2mJson());
  } else if (c->topic == kTopicLogs) {
    // 日志流里 next_push_ms 记的是已推到的日志序号。
    std::vector<LogItem> items;
    LogSince(static_cast<std::uint64_t>(c->next_push_ms), &items);
    for (std::size_t i = 0; i < items.size(); ++i) {
      c->next_push_ms = static_cast<std::int64_t>(items[i].seq);
      if (items[i].level < c->level) {
        continue;
      }
      w.BeginObject();
      w.Key("type");
      w.Str(ClashLevel(items[i].level));
      w.Key("payload");
      w.Str(items[i].text);
      w.EndObject();
      http_.Push(c, w.Take());
    }
    return;
  }
  c->next_push_ms = now_ms + (c->interval_ms > 0 ? c->interval_ms : 1000);
}

void ClashApi::GetConfigs(HttpConn* c) {
  Writer w;
  w.BeginObject();
  w.Key("port");
  w.Int(0);
  w.Key("socks-port");
  w.Int(0);
  w.Key("redir-port");
  w.Int(0);
  w.Key("tproxy-port");
  w.Int(0);
  w.Key("mixed-port");
  w.Int(info_.mixed_port > 0 ? info_.mixed_port : 0);
  w.Key("allow-lan");
  w.Bool(info_.mixed_port > 0 && info_.mixed_host != "127.0.0.1");
  w.Key("bind-address");
  w.Str(info_.mixed_host.empty() ? std::string("*") : info_.mixed_host);
  w.Key("mode");
  w.Str(ModeName(table_->GetClashMode()));
  w.Key("mode-list");
  w.BeginArray();
  w.Str("rule");
  w.Str("global");
  w.Str("direct");
  w.EndArray();
  w.Key("log-level");
  w.Str(ClashLevel(log::GetLevel()));
  w.Key("ipv6");
  w.Bool(table_ != 0 && table_->Ipv6Path());
  w.Key("unified-delay");
  w.Bool(false);
  w.Key("interface-name");
  w.Str(std::string());
  WriteDns(&w);
  w.Key("tun");
  w.BeginObject();
  w.Key("enable");
  w.Bool(true);
  w.Key("device");
  w.Str(info_.tun);
  w.Key("stack");
  w.Str(info_.stack);
  w.EndObject();
  w.EndObject();
  http_.ReplyJson(c, 200, w.Take());
}

void ClashApi::UpdateGeo(HttpConn* c) {
  const route::ApiConfig& cfg = table_->Api();
  if (cfg.geo_update_command.empty()) {
    http_.ReplyJson(c, 400, Message("geo update is not configured (clash_api.geo_update_command)"));
    return;
  }
  // 同 mihomo 回 204，但这里只是开始：命令在后台跑，下完由它自己 SIGHUP 重载 rule_set。
  if (geo_pid_ > 0) {
    PCLI_LOG_INFO << "clash_api geo update already running pid=" << geo_pid_;
    http_.Reply(c, 204, 0, std::string());
    return;
  }
  geo_pid_ = SpawnShell(cfg.work_dir, cfg.geo_update_command);
  if (geo_pid_ < 0) {
    PCLI_LOG_WARN << "clash_api geo update fork failed errno=" << errno;
    geo_pid_ = 0;
    http_.ReplyJson(c, 500, Message("geo update failed to start"));
    return;
  }
  PCLI_LOG_INFO << "clash_api geo update started pid=" << geo_pid_;
  http_.Reply(c, 204, 0, std::string());
}

void ClashApi::ReapGeo() {
  if (geo_pid_ <= 0) {
    return;
  }
#if defined(_WIN32)
  unsigned long status = 0;
  if (!ReapApiProcess(geo_pid_, &status)) return;
  PCLI_LOG_INFO << "clash_api geo update finished rc=" << status;
#else
  int status = 0;
  if (::waitpid(geo_pid_, &status, WNOHANG) != geo_pid_) {
    return;
  }
  PCLI_LOG_INFO << "clash_api geo update finished rc="
                << (WIFEXITED(status) ? WEXITSTATUS(status) : -1);
#endif
  geo_pid_ = 0;
}

void ClashApi::WriteDns(Writer* w) const {
  const bool forward = table_->Mode() == route::kDnsForward;
  const bool fake = table_->FakeIpEnabled();
  w->Key("dns");
  w->BeginObject();
  w->Key("enable");
  w->Bool(forward && table_->DnsListenPort() > 0);
  w->Key("listen");
  if (table_->DnsListenPort() > 0) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%s:%d", table_->DnsListenHost().c_str(),
                  table_->DnsListenPort());
    w->Str(buf);
  } else {
    w->Str(std::string());
  }
  w->Key("enhanced-mode");
  if (fake) {
    w->Str("fake-ip");
  } else {
    w->Str(forward ? "redir-host" : "normal");
  }
  w->Key("nameserver");
  w->BeginArray();
  if (forward) {
    w->Str(table_->ChinaDns());
    w->Str(table_->RemoteDns());
  }
  w->EndArray();
  w->Key("fallback");
  w->BeginArray();
  w->EndArray();
  w->Key("fake-ip-range");
  w->Str(fake ? table_->FakeIpRangeText() : std::string());
  w->Key("use-hosts");
  w->Bool(false);
  w->EndObject();
}

void ClashApi::PatchConfigs(HttpConn* c, const HttpRequest& req) {
  json::Json body;
  json::Parser parser(req.body);
  if (!parser.Parse(&body) || body.type != json::Json::kObject) {
    http_.ReplyJson(c, 400, Message("Body invalid"));
    return;
  }
  // 只认 mode / log-level。其余（端口、allow-lan、tun、dns……）由 pcli 配置文件决定，
  // 回 400 让面板提示失败，不要回 204 假装改了。
  for (std::size_t i = 0; i < body.obj.size(); ++i) {
    const std::string& key = body.obj[i].first;
    if (key != "mode" && key != "log-level") {
      const std::string text = key + " is not supported by pcli; change it in the config file";
      http_.ReplyJson(c, 400, Message(text.c_str()));
      return;
    }
  }
  const json::Json* mode = body.Get("mode");
  if (mode != 0 && mode->type == json::Json::kString) {
    std::string m = mode->text;
    for (std::size_t i = 0; i < m.size(); ++i) {
      if (m[i] >= 'A' && m[i] <= 'Z') {
        m[i] = static_cast<char>(m[i] - 'A' + 'a');
      }
    }
    if (m == "rule") {
      table_->SetClashMode(route::kModeRule);
    } else if (m == "global") {
      table_->SetClashMode(route::kModeGlobal);
    } else if (m == "direct") {
      table_->SetClashMode(route::kModeDirect);
    } else {
      http_.ReplyJson(c, 400, Message("Body invalid"));
      return;
    }
    PCLI_LOG_INFO << "clash_api mode=" << m;
  }
  const json::Json* lvl = body.Get("log-level");
  if (lvl != 0 && lvl->type == json::Json::kString) {
    const int level = ParseClashLevel(lvl->text);
    log::SetCliLevel(static_cast<log::Level>(level > log::kError ? log::kError : level));
  }
  http_.Reply(c, 204, 0, std::string());
}

bool ClashApi::IsGroup(const std::string& name, std::vector<std::string>* members,
                       std::string* now) const {
  if (name == route::Table::GlobalName()) {
    members->clear();
    for (std::size_t i = 0; i < table_->OutboundCount(); ++i) {
      route::OutboundInfo info;
      if (table_->OutboundAt(i, &info)) {
        members->push_back(info.name);
      }
    }
    *now = table_->GlobalSelected();
    return true;
  }
  for (std::size_t i = 0; i < table_->UrltestCount(); ++i) {
    const route::UrltestGroup* g = table_->UrltestAt(i);
    if (g != 0 && g->name == name) {
      *members = g->members;
      const std::size_t idx = g->winner;
      *now = idx < g->members.size() ? g->members[idx] : std::string();
      return true;
    }
  }
  return false;
}

bool ClashApi::ProxyExists(const std::string& name) const {
  if (name == route::Table::GlobalName()) {
    return true;
  }
  for (std::size_t i = 0; i < table_->OutboundCount(); ++i) {
    route::OutboundInfo info;
    if (table_->OutboundAt(i, &info) && info.name == name) {
      return true;
    }
  }
  return false;
}

void ClashApi::WriteProxy(Writer* w, const std::string& name) const {
  route::OutboundInfo info;
  if (name == route::Table::GlobalName()) {
    info.name = name;
    info.type = "selector";
    info.udp = true;
  } else {
    for (std::size_t i = 0; i < table_->OutboundCount(); ++i) {
      if (table_->OutboundAt(i, &info) && info.name == name) {
        break;
      }
    }
  }
  std::vector<route::DelayItem> hist;
  table_->DelayHistory(name, &hist);
  w->BeginObject();
  w->Key("name");
  w->Str(name);
  w->Key("type");
  w->Str(ClashType(info.type));
  w->Key("udp");
  w->Bool(info.udp);
  w->Key("xudp");
  w->Bool(false);
  w->Key("tfo");
  w->Bool(false);
  w->Key("alive");
  w->Bool(hist.empty() || hist.back().ms > 0);
  w->Key("history");
  w->BeginArray();
  for (std::size_t i = 0; i < hist.size(); ++i) {
    w->BeginObject();
    w->Key("time");
    w->Str(Rfc3339(hist[i].time * 1000));
    w->Key("delay");
    w->Int(hist[i].ms > 0 ? hist[i].ms : 0);
    w->EndObject();
  }
  w->EndArray();
  std::vector<std::string> members;
  std::string now;
  if (IsGroup(name, &members, &now)) {
    w->Key("now");
    w->Str(now);
    w->Key("all");
    w->BeginArray();
    for (std::size_t i = 0; i < members.size(); ++i) {
      w->Str(members[i]);
    }
    w->EndArray();
    w->Key("hidden");
    w->Bool(false);
    w->Key("icon");
    w->Str("");
    for (std::size_t i = 0; i < table_->UrltestCount(); ++i) {
      const route::UrltestGroup* g = table_->UrltestAt(i);
      if (g != 0 && g->name == name && !g->selector) {
        std::string url = g->url;
        if (url.empty() && g->strategy != route::kBalNone && table_->HasObservatory()) {
          url = table_->Observatory().probe_url;
        }
        if (!url.empty()) {
          w->Key("testUrl");
          w->Str(url);
        }
      }
    }
  }
  w->EndObject();
}

void ClashApi::GetProxies(HttpConn* c) {
  Writer w;
  w.BeginObject();
  w.Key("proxies");
  w.BeginObject();
  for (std::size_t i = 0; i < table_->OutboundCount(); ++i) {
    route::OutboundInfo info;
    if (!table_->OutboundAt(i, &info)) {
      continue;
    }
    w.Key(info.name);
    WriteProxy(&w, info.name);
  }
  w.Key(route::Table::GlobalName());
  WriteProxy(&w, route::Table::GlobalName());
  w.EndObject();
  w.EndObject();
  http_.ReplyJson(c, 200, w.Take());
}

void ClashApi::GetGroups(HttpConn* c) {
  Writer w;
  w.BeginObject();
  w.Key("proxies");
  w.BeginArray();
  for (std::size_t i = 0; i < table_->UrltestCount(); ++i) {
    const route::UrltestGroup* g = table_->UrltestAt(i);
    if (g != 0) {
      WriteProxy(&w, g->name);
    }
  }
  WriteProxy(&w, route::Table::GlobalName());
  w.EndArray();
  w.EndObject();
  http_.ReplyJson(c, 200, w.Take());
}

void ClashApi::SelectProxy(HttpConn* c, const std::string& group, const HttpRequest& req) {
  json::Json body;
  json::Parser parser(req.body);
  const json::Json* name = 0;
  if (parser.Parse(&body) && body.type == json::Json::kObject) {
    name = body.Get("name");
  }
  if (name == 0 || name->type != json::Json::kString) {
    http_.ReplyJson(c, 400, Message("Body invalid"));
    return;
  }
  const int rc = table_->Select(group, name->text);
  if (rc == 1) {
    http_.ReplyJson(c, 404, Message("Resource not found"));
  } else if (rc == 2) {
    http_.ReplyJson(c, 400, Message("Must be a Selector"));
  } else if (rc == 3) {
    http_.ReplyJson(c, 400, Message("Proxy does not exist"));
  } else {
    PCLI_LOG_INFO << "clash_api select " << group << " -> " << name->text;
    http_.Reply(c, 204, 0, std::string());
  }
}

void ClashApi::Proxies(HttpConn* c, const HttpRequest& req,
                       const std::vector<std::string>& parts) {
  if (parts.size() == 1) {
    GetProxies(c);
    return;
  }
  const std::string& name = parts[1];
  if (!ProxyExists(name)) {
    http_.ReplyJson(c, 404, Message("Resource not found"));
    return;
  }
  if (parts.size() == 3 && parts[2] == "delay" && req.method == "GET") {
    StartDelay(c, req, std::vector<std::string>(1, name), false);
    return;
  }
  if (parts.size() != 2) {
    http_.ReplyJson(c, 404, Message("Resource not found"));
  } else if (req.method == "PUT") {
    SelectProxy(c, name, req);
  } else if (req.method == "DELETE") {
    // mihomo 的"取消固定"：urltest 这里没有固定的概念。
    http_.Reply(c, 204, 0, std::string());
  } else {
    Writer w;
    WriteProxy(&w, name);
    http_.ReplyJson(c, 200, w.Take());
  }
}

void ClashApi::Groups(HttpConn* c, const HttpRequest& req,
                      const std::vector<std::string>& parts) {
  if (parts.size() == 1) {
    GetGroups(c);
    return;
  }
  std::vector<std::string> members;
  std::string now;
  if (!IsGroup(parts[1], &members, &now)) {
    http_.ReplyJson(c, 404, Message("Resource not found"));
    return;
  }
  if (parts.size() == 3 && parts[2] == "delay") {
    StartDelay(c, req, members, true);
    return;
  }
  Writer w;
  WriteProxy(&w, parts[1]);
  http_.ReplyJson(c, 200, w.Take());
}

void ClashApi::Providers(HttpConn* c, const std::vector<std::string>& parts) {
  if (parts.size() >= 2 && parts[1] == "rules") {
    http_.ReplyJson(c, 200, "{\"providers\":{}}");
    return;
  }
  if (parts.size() < 2 || parts[1] != "proxies") {
    http_.ReplyJson(c, 404, Message("Resource not found"));
    return;
  }
  if (parts.size() >= 4) {
    // healthcheck：没有 provider 级测速。
    http_.Reply(c, 204, 0, std::string());
    return;
  }
  Writer w;
  if (parts.size() == 2) {
    w.BeginObject();
    w.Key("providers");
    w.BeginObject();
    w.Key("default");
  }
  w.BeginObject();
  w.Key("name");
  w.Str("default");
  w.Key("type");
  w.Str("Proxy");
  w.Key("vehicleType");
  w.Str("Compatible");
  w.Key("proxies");
  w.BeginArray();
  for (std::size_t i = 0; i < table_->OutboundCount(); ++i) {
    route::OutboundInfo info;
    if (table_->OutboundAt(i, &info) && info.type != "urltest" && info.type != "selector" &&
        info.type != "balancer") {
      WriteProxy(&w, info.name);
    }
  }
  w.EndArray();
  w.EndObject();
  if (parts.size() == 2) {
    w.EndObject();
    w.EndObject();
  }
  http_.ReplyJson(c, 200, w.Take());
}

void ClashApi::GetRules(HttpConn* c) {
  Writer w;
  w.BeginObject();
  w.Key("rules");
  w.BeginArray();
  for (std::size_t i = 0; i < table_->RuleCount(); ++i) {
    route::RuleInfo r;
    if (!table_->RuleAt(i, &r)) {
      continue;
    }
    w.BeginObject();
    w.Key("type");
    w.Str(RuleName(r.type));
    w.Key("payload");
    w.Str(r.payload);
    w.Key("proxy");
    w.Str(r.outbound);
    w.Key("size");
    w.Int(-1);
    w.EndObject();
  }
  w.BeginObject();
  w.Key("type");
  w.Str("Match");
  w.Key("payload");
  w.Str("");
  w.Key("proxy");
  w.Str(table_->Final());
  w.Key("size");
  w.Int(-1);
  w.EndObject();
  w.EndArray();
  w.EndObject();
  http_.ReplyJson(c, 200, w.Take());
}

std::string ClashApi::ConnsJson() const {
  std::vector<ConnSnap> snaps;
  ConnTrack::Instance().Snapshot(&snaps);
  Writer w;
  w.BeginObject();
  w.Key("downloadTotal");
  w.Uint(ConnTrack::Instance().TotalDown());
  w.Key("uploadTotal");
  w.Uint(ConnTrack::Instance().TotalUp());
  w.Key("memory");
  w.Uint(RssBytes());
  w.Key("inboundEndpoints");
  w.Bool(true);
  w.Key("connections");
  w.BeginArray();
  for (std::size_t i = 0; i < snaps.size(); ++i) {
    const ConnSnap& s = snaps[i];
    w.BeginObject();
    w.Key("id");
    w.Str(ConnId(s.id));
    w.Key("metadata");
    w.BeginObject();
    w.Key("network");
    w.Str(s.udp ? "udp" : "tcp");
    w.Key("type");
    w.Str(s.inbound == kInMixed ? "Mixed" : "Tun");
    w.Key("inboundName");
    w.Str(s.inbound == kInMixed ? "mixed" : "tun");
    if (s.listen_port != 0) {
      w.Key("inboundEndpoint");
      w.Str(Dotted(s.listen_be) + ":" + std::to_string(s.listen_port));
    }
    w.Key("sourceIP");
    // IPv6 二期：v6 客户端在栈里是 100.127.x.y，这里显示回原来的 v6 地址。
    {
      const V6Edge* edge = V6Edge::IsInternal(s.src_be) ? V6Edge::Current() : 0;
      const std::string v6src = edge != 0 ? edge->ClientText(s.src_be) : std::string();
      w.Str(v6src.empty() ? Dotted(s.src_be) : v6src);
    }
    w.Key("sourcePort");
    w.Str(std::to_string(s.src_port));
    w.Key("destinationIP");
    {
      // 三期：v6 直连（含直连域名回的真实 AAAA）显示真实 v6 目的，不显示栈里的 198.18 槽位。
      std::uint8_t real6[16];
      if (net::IsV6Literal(s.host)) {
        w.Str(s.host);
      } else if (s.dst_be != 0 && V6Edge::RealV6(s.dst_be, real6)) {
        w.Str(net::V6Text(real6));
      } else {
        w.Str(s.dst_be != 0 ? Dotted(s.dst_be) : std::string());
      }
    }
    w.Key("destinationPort");
    w.Str(std::to_string(s.dst_port));
    w.Key("host");
    w.Str(s.host);
    w.Key("dnsMode");
    w.Str("normal");
    w.Key("processPath");
    w.Str("");
    w.EndObject();
    w.Key("upload");
    w.Uint(s.up);
    w.Key("download");
    w.Uint(s.down);
    w.Key("start");
    w.Str(Rfc3339(s.start_ms));
    w.Key("chains");
    w.BeginArray();
    if (table_ != 0) {
      // 链式出站：最外层前置在前，界面倒序显示成 组 → 节点 → 前置。
      const std::vector<std::string> hops = table_->DetourChain(s.outbound);
      for (std::size_t h = hops.size(); h > 0; --h) {
        w.Str(hops[h - 1]);
      }
    }
    w.Str(s.outbound);
    if (!s.via.empty()) {
      w.Str(s.via);
    }
    w.EndArray();
    route::RuleInfo r;
    std::string rule = "Match";
    std::string payload;
    if (s.rule == route::Table::kRuleGlobal) {
      rule = "Global";
    } else if (s.rule == route::Table::kRuleDirect) {
      rule = "Direct";
    } else if (s.rule >= 0 && table_->RuleAt(static_cast<std::size_t>(s.rule), &r)) {
      rule = RuleName(r.type);
      payload = r.payload;
    }
    w.Key("rule");
    w.Str(rule);
    w.Key("rulePayload");
    w.Str(payload);
    w.EndObject();
  }
  w.EndArray();
  w.EndObject();
  return w.Take();
}

void ClashApi::Connections(HttpConn* c, const HttpRequest& req,
                           const std::vector<std::string>& parts) {
  if (req.method == "DELETE") {
    const std::uint64_t id = parts.size() >= 2 ? ParseConnId(parts[1]) : 0;
    if (parts.size() >= 2 && id == 0) {
      http_.ReplyJson(c, 404, Message("Resource not found"));
      return;
    }
    ConnTrack::Instance().Kill(id);
    http_.Reply(c, 204, 0, std::string());
    return;
  }
  if (req.method != "GET") {
    http_.ReplyJson(c, 405, Message("Method not allowed"));
    return;
  }
  if (!req.Header("upgrade").empty()) {
    int interval = 1000;
    if (!ReadInt(req.Query("interval"), &interval) || interval < 200) {
      interval = 1000;
    }
    StartStream(c, req, kTopicConns, interval);
    return;
  }
  http_.ReplyJson(c, 200, ConnsJson());
}

namespace {

/// 合并两个 JSON 数组文本（每个形如 [...]），跳过空数组。
std::string MergeJsonArrays(const std::string& a, const std::string& b) {
  auto inner = [](const std::string& s) -> std::string {
    const std::size_t l = s.find('[');
    const std::size_t r = s.rfind(']');
    if (l == std::string::npos || r == std::string::npos || r <= l + 1) {
      return std::string();
    }
    std::size_t b0 = l + 1;
    std::size_t e0 = r;
    while (b0 < e0 && (s[b0] == ' ' || s[b0] == '\t' || s[b0] == '\r' || s[b0] == '\n')) {
      ++b0;
    }
    while (e0 > b0 && (s[e0 - 1] == ' ' || s[e0 - 1] == '\t' || s[e0 - 1] == '\r' || s[e0 - 1] == '\n')) {
      --e0;
    }
    return s.substr(b0, e0 - b0);
  };
  const std::string ia = inner(a);
  const std::string ib = inner(b);
  if (ia.empty() && ib.empty()) {
    return std::string("[]");
  }
  std::string out = "[";
  if (!ia.empty()) {
    out.append(ia);
  }
  if (!ib.empty()) {
    if (!ia.empty()) {
      out.push_back(',');
    }
    out.append(ib);
  }
  out.push_back(']');
  return out;
}

}  // namespace

std::string ClashApi::Hy2mJson() const {
#if defined(_WIN32)
  return Message("hy2m debug snapshot not available on Windows");
#else
  DebugHub& dbg = DebugHub::Instance();
  dbg.RequestHy2m();
  std::string out = "{\"now_ms\":";
  out.append(std::to_string(static_cast<unsigned long long>(dbg.Hy2mNowMs())));
  out.append(",\"sessions\":");
  out.append(MergeJsonArrays(MergeJsonArrays(dbg.Hy2mJson(), dbg.Hy2mlJson()), dbg.TcpMeshJson()));
  out.append("}");
  return out;
#endif
}

void ClashApi::Hy2m(HttpConn* c, const HttpRequest& req) {
#if defined(_WIN32)
  (void)req;
  http_.ReplyJson(c, 501, Message("hy2m debug snapshot not available on Windows"));
  return;
#endif
  if (!req.Header("upgrade").empty()) {
    int interval = 1000;
    if (!ReadInt(req.Query("interval"), &interval) || interval < 200) {
      interval = 1000;
    } else if (interval > 5000) {
      interval = 5000;
    }
    StartStream(c, req, kTopicHy2m, interval);
    return;
  }
  http_.ReplyJson(c, 200, Hy2mJson());
}



// ---- 路由分析：GET /pcli/route/explain?target=&port=&network= ----
// 1) 域名先经 DnsInbound::Ask 问一遍 A / AAAA（同客户端：Fake-IP 本地合成，或真实上游）；
// 2) 用应答里的地址（客户端真正会连的目的）调 Table::Explain，规则轨迹由真实决策函数边判边写；
// 3) 「进不进 TUN」由设备侧脚本（route_explain_command / tun_explain.sh）读真实 nft / ip rule 判断。

namespace {

const int kExplainHookMs = 4000;
const std::size_t kExplainOutMax = 16384;

// ---- 输入解析：浏览器网址（https://hf-mirror.com/）、host:port、[v6]:port、裸域名 / 地址 ----
const std::uint32_t kPunyBase = 36;
const std::uint32_t kPunyTmin = 1;
const std::uint32_t kPunyTmax = 26;

char PunyDigit(std::uint32_t d) {
  return static_cast<char>(d < 26 ? 'a' + d : '0' + (d - 26));
}

std::uint32_t PunyAdapt(std::uint32_t delta, std::uint32_t points, bool first) {
  delta = first ? delta / 700 : delta / 2;
  delta += delta / points;
  std::uint32_t k = 0;
  while (delta > ((kPunyBase - kPunyTmin) * kPunyTmax) / 2) {
    delta /= kPunyBase - kPunyTmin;
    k += kPunyBase;
  }
  return k + (kPunyBase - kPunyTmin + 1) * delta / (delta + 38);
}

/// RFC 3492 编码一个标签（不含 xn-- 前缀）。
bool PunyEncode(const std::vector<std::uint32_t>& in, std::string* out) {
  std::uint32_t n = 128;
  std::uint32_t delta = 0;
  std::uint32_t bias = 72;
  std::uint32_t b = 0;
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] < 0x80) {
      out->push_back(static_cast<char>(in[i]));
      ++b;
    }
  }
  std::uint32_t h = b;
  if (b > 0) {
    out->push_back('-');
  }
  while (h < in.size()) {
    std::uint32_t m = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < in.size(); ++i) {
      if (in[i] >= n && in[i] < m) {
        m = in[i];
      }
    }
    if ((m - n) > (0xFFFFFFFFu - delta) / (h + 1)) {
      return false;
    }
    delta += (m - n) * (h + 1);
    n = m;
    for (std::size_t i = 0; i < in.size(); ++i) {
      if (in[i] < n && ++delta == 0) {
        return false;
      }
      if (in[i] == n) {
        std::uint32_t q = delta;
        for (std::uint32_t k = kPunyBase;; k += kPunyBase) {
          const std::uint32_t t = k <= bias ? kPunyTmin : (k >= bias + kPunyTmax ? kPunyTmax : k - bias);
          if (q < t) {
            break;
          }
          out->push_back(PunyDigit(t + (q - t) % (kPunyBase - t)));
          q = (q - t) / (kPunyBase - t);
        }
        out->push_back(PunyDigit(q));
        bias = PunyAdapt(delta, h + 1, h == b);
        delta = 0;
        ++h;
      }
    }
    ++delta;
    ++n;
  }
  return true;
}

/// 含非 ASCII 的域名逐标签转 xn--（IDN）；UTF-8 不合法返回 false。
bool IdnToAscii(const std::string& host, std::string* out) {
  out->clear();
  std::size_t at = 0;
  while (at <= host.size()) {
    std::size_t dot = host.find('.', at);
    if (dot == std::string::npos) {
      dot = host.size();
    }
    const std::string label = host.substr(at, dot - at);
    bool ascii = true;
    for (std::size_t i = 0; i < label.size(); ++i) {
      if (static_cast<unsigned char>(label[i]) >= 0x80) {
        ascii = false;
      }
    }
    if (!out->empty() || at > 0) {
      out->push_back('.');
    }
    if (ascii) {
      *out += label;
    } else {
      std::vector<std::uint32_t> cps;
      for (std::size_t i = 0; i < label.size();) {
        const unsigned char c = static_cast<unsigned char>(label[i]);
        std::uint32_t cp = 0;
        std::size_t len = 0;
        if (c < 0x80) {
          cp = c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
          len = 1;
        } else if ((c & 0xE0) == 0xC0) {
          cp = c & 0x1F;
          len = 2;
        } else if ((c & 0xF0) == 0xE0) {
          cp = c & 0x0F;
          len = 3;
        } else if ((c & 0xF8) == 0xF0) {
          cp = c & 0x07;
          len = 4;
        } else {
          return false;
        }
        if (i + len > label.size()) {
          return false;
        }
        for (std::size_t k = 1; k < len; ++k) {
          const unsigned char cc = static_cast<unsigned char>(label[i + k]);
          if ((cc & 0xC0) != 0x80) {
            return false;
          }
          cp = (cp << 6) | (cc & 0x3F);
        }
        cps.push_back(cp);
        i += len;
      }
      std::string enc;
      if (!PunyEncode(cps, &enc)) {
        return false;
      }
      *out += "xn--" + enc;
    }
    at = dot + 1;
  }
  return true;
}

int SchemeDefaultPort(const std::string& scheme) {
  if (scheme == "https" || scheme == "wss") {
    return 443;
  }
  if (scheme == "http" || scheme == "ws") {
    return 80;
  }
  if (scheme == "ftp") {
    return 21;
  }
  return 0;
}

/// 把输入拆成主机 / 端口 / 协议。端口 0 = 输入里没有；scheme 空 = 不是网址。
bool ParseExplainInput(const std::string& raw, std::string* host, int* port, std::string* scheme) {
  std::size_t b = 0;
  std::size_t e = raw.size();
  while (b < e && (raw[b] == ' ' || raw[b] == '\t')) {
    ++b;
  }
  while (e > b && (raw[e - 1] == ' ' || raw[e - 1] == '\t' || raw[e - 1] == '\r' || raw[e - 1] == '\n')) {
    --e;
  }
  std::string s = raw.substr(b, e - b);
  scheme->clear();
  *port = 0;
  const std::size_t sep = s.find("://");
  if (sep != std::string::npos && sep > 0) {
    std::string sc = s.substr(0, sep);
    for (std::size_t i = 0; i < sc.size(); ++i) {
      char ch = sc[i];
      if (ch >= 'A' && ch <= 'Z') {
        ch = static_cast<char>(ch - 'A' + 'a');
        sc[i] = ch;
      }
      if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.')) {
        return false;
      }
    }
    *scheme = sc;
    s = s.substr(sep + 3);
  } else if (s.size() > 2 && s[0] == '/' && s[1] == '/') {
    s = s.substr(2);
  }
  const bool url_like = !scheme->empty() || s.find_first_of("/?#@") != std::string::npos;
  if (url_like) {
    const std::size_t cut = s.find_first_of("/?#");
    if (cut != std::string::npos) {
      s = s.substr(0, cut);
    }
    const std::size_t at = s.rfind('@');
    if (at != std::string::npos) {
      s = s.substr(at + 1);
    }
  }
  std::string h;
  std::string p;
  if (!s.empty() && s[0] == '[') {
    const std::size_t rb = s.find(']');
    if (rb == std::string::npos) {
      return false;
    }
    h = s.substr(1, rb - 1);
    const std::string rest = s.substr(rb + 1);
    if (!rest.empty()) {
      if (rest[0] != ':') {
        return false;
      }
      p = rest.substr(1);
    }
  } else {
    const std::size_t c1 = s.find(':');
    if (c1 != std::string::npos && s.find(':', c1 + 1) == std::string::npos) {
      h = s.substr(0, c1);
      p = s.substr(c1 + 1);
    } else {
      h = s;  // 无冒号，或裸 IPv6（多个冒号）
    }
  }
  if (!p.empty()) {
    int v = 0;
    for (std::size_t i = 0; i < p.size(); ++i) {
      if (p[i] < '0' || p[i] > '9' || v > 65535) {
        return false;
      }
      v = v * 10 + (p[i] - '0');
    }
    if (v < 1 || v > 65535) {
      return false;
    }
    *port = v;
  }
  while (!h.empty() && h[h.size() - 1] == '.') {
    h.erase(h.size() - 1);
  }
  if (h.empty()) {
    return false;
  }
  std::string ascii;
  if (!IdnToAscii(h, &ascii)) {
    return false;
  }
  *host = ascii;
  return true;
}

bool ExplainTargetOk(const std::string& t) {
  if (t.empty() || t.size() > 253) {
    return false;
  }
  for (std::size_t i = 0; i < t.size(); ++i) {
    const char ch = t[i];
    const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == ':' ||
                    ch == '_' || ch == '[' || ch == ']';
    if (!ok) {
      return false;
    }
  }
  return true;
}

/// fork + exec `sh -c cmd`，stdout 接管道（非阻塞读端放 *out_fd）。环境变量在 fork 前备好。
ApiProcess SpawnCapture(const std::string& dir, const std::string& command,
                        const std::vector<std::string>& extra_env, ApiPipe* out_fd) {
#if defined(_WIN32)
  return SpawnApiProcess(dir, command, extra_env, out_fd);
#else
  int p[2];
  if (::pipe(p) != 0) {
    return -1;
  }
  std::vector<int> fds;
  DIR* d = ::opendir("/proc/self/fd");
  if (d != 0) {
    const int self = ::dirfd(d);
    for (dirent* e = ::readdir(d); e != 0; e = ::readdir(d)) {
      const int fd = std::atoi(e->d_name);
      if (fd > 2 && fd != self && fd != p[1]) {
        fds.push_back(fd);
      }
    }
    ::closedir(d);
  }
  std::vector<std::string> env_store;
  for (char** e = environ; e != 0 && *e != 0; ++e) {
    if (std::strncmp(*e, "PCLI_", 5) != 0) {
      env_store.push_back(*e);
    }
  }
  for (std::size_t i = 0; i < extra_env.size(); ++i) {
    env_store.push_back(extra_env[i]);
  }
  std::vector<char*> envp;
  for (std::size_t i = 0; i < env_store.size(); ++i) {
    envp.push_back(const_cast<char*>(env_store[i].c_str()));
  }
  envp.push_back(0);
  const char* cwd = dir.empty() ? "/" : dir.c_str();
  const char* cmd = command.c_str();
  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(p[0]);
    ::close(p[1]);
    return -1;
  }
  if (pid == 0) {
    ::dup2(p[1], 1);
    const int nul = ::open("/dev/null", O_RDWR);
    if (nul >= 0) {
      ::dup2(nul, 0);
      ::dup2(nul, 2);
    }
    for (std::size_t i = 0; i < fds.size(); ++i) {
      ::close(fds[i]);
    }
    if (p[1] > 2) {
      ::close(p[1]);
    }
    sigset_t none;
    sigemptyset(&none);
    ::sigprocmask(SIG_SETMASK, &none, 0);
    ::signal(SIGPIPE, SIG_DFL);
    if (::chdir(cwd) != 0) {
      ::_exit(126);
    }
    ::execle("/bin/sh", "sh", "-c", cmd, static_cast<char*>(0), &envp[0]);
    ::_exit(127);
  }
  ::close(p[1]);
  ::fcntl(p[0], F_SETFL, ::fcntl(p[0], F_GETFL) | O_NONBLOCK);
  ::fcntl(p[0], F_SETFD, FD_CLOEXEC);
  *out_fd = p[0];
  return pid;
#endif
}

void WriteStrArray(Writer* w, const std::vector<std::string>& v) {
  w->BeginArray();
  for (std::size_t i = 0; i < v.size(); ++i) {
    w->Str(v[i]);
  }
  w->EndArray();
}

}  // namespace

std::string ClashApi::ExplainHook() const {
  const route::ApiConfig& cfg = table_->Api();
  if (!cfg.route_explain_command.empty()) {
    return cfg.route_explain_command;
  }
#if !defined(_WIN32)
  if (::access("/usr/share/pcli/tun_explain.sh", R_OK) == 0) {
    return "sh /usr/share/pcli/tun_explain.sh";
  }
  if (!cfg.work_dir.empty() && ::access((cfg.work_dir + "/tun_explain.sh").c_str(), R_OK) == 0) {
    return "sh ./tun_explain.sh";
  }
#endif
  return std::string();
}

void ClashApi::StartExplain(HttpConn* c, const HttpRequest& req) {
  ExplainReq r;
  r.conn = c->id;
  r.input = req.Query("target");
  if (r.input.empty()) {
    r.input = req.Query("host");
  }
  // 支持浏览器网址：https://hf-mirror.com/、http://h:8080/p、[v6]:port、host:port。
  if (r.input.size() > 2048 || !ParseExplainInput(r.input, &r.target, &r.url_port, &r.scheme) ||
      !ExplainTargetOk(r.target)) {
    http_.ReplyJson(c, 400, Message("target must be a domain, IPv4 / IPv6 address or URL"));
    return;
  }
  if (r.url_port == 0) {
    r.url_port = SchemeDefaultPort(r.scheme);
  }
  r.flow.dst_port = static_cast<std::uint16_t>(r.url_port);
  const std::string port = req.Query("port");
  if (!port.empty()) {
    int v = 0;
    if (!ReadInt(port, &v) || v < 0 || v > 65535) {
      http_.ReplyJson(c, 400, Message("bad port"));
      return;
    }
    r.flow.dst_port = static_cast<std::uint16_t>(v);
  }
  r.network = req.Query("network");
  if (r.network.empty() && SchemeDefaultPort(r.scheme) != 0) {
    r.network = "tcp";  // 网址（http/https/ws/wss/ftp）默认 TCP
  }
  if (r.network == "tcp") {
    r.flow.network = route::kFlowNetTcp;
  } else if (r.network == "udp") {
    r.flow.network = route::kFlowNetUdp;
  } else if (!r.network.empty()) {
    http_.ReplyJson(c, 400, Message("network must be tcp or udp"));
    return;
  }
  const std::string proto = req.Query("protocol");
  if (proto == "tls") {
    r.flow.protocol = route::kFlowProtoTls;
  } else if (proto == "http") {
    r.flow.protocol = route::kFlowProtoHttp;
  } else if (proto == "quic") {
    r.flow.protocol = route::kFlowProtoQuic;
  } else if (proto == "dns") {
    r.flow.protocol = route::kFlowProtoDns;
  }
  r.protocol = proto;
  // 先判断输入是不是地址。
  in_addr a4;
  std::uint8_t a6[16];
  std::string t = r.target;
  if (t.size() > 2 && t[0] == '[' && t[t.size() - 1] == ']') {
    t = t.substr(1, t.size() - 2);
  }
  const bool literal = ::inet_pton(AF_INET, t.c_str(), &a4) == 1 || net::ParseV6Literal(t, a6);
  r.deadline_ms = MonoMs() + kJobDnsMs;
  if (!literal) {
    r.host = t;
    for (std::size_t i = 0; i < r.host.size(); ++i) {
      if (r.host[i] >= 'A' && r.host[i] <= 'Z') {
        r.host[i] = static_cast<char>(r.host[i] - 'A' + 'a');
      }
    }
    while (!r.host.empty() && r.host[r.host.size() - 1] == '.') {
      r.host.erase(r.host.size() - 1);
    }
#if !defined(_WIN32)
    if (info_.dns != 0) {
      r.job_a = info_.dns->Ask(table_, r.host, 1);
      r.job_aaaa = info_.dns->Ask(table_, r.host, 28);
    }
#else
    std::vector<std::uint8_t> wire;
    if (route::WriteQuery(r.host, 1, &wire)) r.job_a = windows::AskDns(table_, wire);
    if (route::WriteQuery(r.host, 28, &wire)) r.job_aaaa = windows::AskDns(table_, wire);
#endif
    r.got_a = r.job_a < 0;
    r.got_aaaa = r.job_aaaa < 0;
    if (!r.got_a || !r.got_aaaa) {
      r.stage = 0;
      ex_reqs_.push_back(r);
      c->parked = true;
      return;
    }
  } else {
    r.dst = t;
  }
  ex_reqs_.push_back(r);
  c->parked = true;
  ExplainAfterDns(&ex_reqs_.back());
}

bool ClashApi::ExplainDns(const ApiDns& a) {
  for (std::size_t i = 0; i < ex_reqs_.size(); ++i) {
    ExplainReq& r = ex_reqs_[i];
    if (r.stage != 0 || (a.id != r.job_a && a.id != r.job_aaaa)) {
      continue;
    }
    const bool is_a = a.id == r.job_a;
    if (a.ok && a.msg.size() >= 4) {
      const int rcode = a.msg[3] & 0x0f;
      if (is_a) {
        r.rcode_a = rcode;
        std::vector<std::uint32_t> addrs;
        route::CollectA(&a.msg[0], a.msg.size(), 0, &addrs);
        for (std::size_t k = 0; k < addrs.size(); ++k) {
          r.a.push_back(Dotted(addrs[k]));
        }
      } else {
        r.rcode_aaaa = rcode;
        std::vector<std::string> raw;
        route::CollectAaaaRecords(a.msg, &raw);
        for (std::size_t k = 0; k < raw.size(); ++k) {
          if (raw[k].size() == 16) {
            r.aaaa.push_back(net::V6Text(reinterpret_cast<const std::uint8_t*>(raw[k].data())));
          }
        }
      }
    }
    if (is_a) {
      r.got_a = true;
    } else {
      r.got_aaaa = true;
    }
    if (r.got_a && r.got_aaaa) {
      ExplainAfterDns(&r);
    }
    return true;
  }
  return false;
}

void ClashApi::ExplainAfterDns(ExplainReq* r) {
  if (!r->host.empty()) {
    if (!r->a.empty()) {
      r->dst = r->a[0];
    } else if (!r->aaaa.empty()) {
      r->dst = r->aaaa[0];
    }
  }
  r->stage = 1;
  r->hook = ExplainHook();
  if (r->dst.empty() || r->hook.empty()) {
    r->done = true;
    return;
  }
  route::RouteTrace tr;
  const route::Decision d = table_->Explain(r->dst, r->flow, &tr);
  std::vector<std::string> env;
  env.push_back("PCLI_DST=" + r->dst);
  env.push_back("PCLI_PORT=" + std::to_string(r->flow.dst_port));
  env.push_back("PCLI_NET=" + r->network);
  env.push_back(std::string("PCLI_FAKE=") +
                ((tr.kind == "fake-ip" || tr.kind == "fake-ip6") ? "1" : "0"));
  env.push_back("PCLI_TUN=" + info_.tun);
  env.push_back("PCLI_OUT_TYPE=" + d.type);
  env.push_back(std::string("PCLI_IPV6PATH=") + (table_->Ipv6Path() ? "1" : "0"));
  r->pid = SpawnCapture(table_->Api().work_dir, r->hook, env, &r->fd);
  if (r->pid <= 0) {
    r->hook_err = "spawn failed";
    r->done = true;
    return;
  }
  r->deadline_ms = MonoMs() + kExplainHookMs;
}

void ClashApi::ExplainPoll(std::int64_t now_ms) {
  for (std::size_t i = 0; i < ex_reqs_.size(); ++i) {
    ExplainReq& r = ex_reqs_[i];
    if (r.done) {
      continue;
    }
    if (r.stage == 0) {
#if defined(_WIN32)
      if (http_.Find(r.conn) == 0) {
        if (!r.got_a && r.job_a >= 0) windows::CancelDns(r.job_a);
        if (!r.got_aaaa && r.job_aaaa >= 0) windows::CancelDns(r.job_aaaa);
        r.done = true;
        continue;
      }
      for (int type = 0; type < 2 && r.stage == 0; ++type) {
        const int job = type == 0 ? r.job_a : r.job_aaaa;
        if (job < 0 || (type == 0 ? r.got_a : r.got_aaaa)) continue;
        ApiDns a;
        a.id = job;
        const int status = windows::TakeDns(job, &a.msg);
        if (status != 0) {
          a.ok = status > 0 && !a.msg.empty();
          ExplainDns(a);
        }
      }
      if (r.stage != 0) continue;
#endif
      if (now_ms >= r.deadline_ms) {
#if defined(_WIN32)
        if (!r.got_a && r.job_a >= 0) windows::CancelDns(r.job_a);
        if (!r.got_aaaa && r.job_aaaa >= 0) windows::CancelDns(r.job_aaaa);
#endif
        r.dns_timeout = true;
        ExplainAfterDns(&r);
      }
      continue;
    }
#if defined(_WIN32)
    if (r.fd >= 0) {
      char buffer[2048];
      for (;;) {
        const int count = ReadApiPipe(r.fd, buffer, sizeof(buffer));
        if (count > 0) {
          if (r.out.size() < kExplainOutMax) {
            const std::size_t room = kExplainOutMax - r.out.size();
            r.out.append(buffer, std::min(room, static_cast<std::size_t>(count)));
          }
          continue;
        }
        if (count == 0 || count == -2) {
          CloseApiPipe(r.fd);
          r.fd = -1;
        }
        break;
      }
    }
    if (r.fd < 0 && ReapApiProcess(r.pid, 0)) {
      r.pid = -1;
      r.done = true;
    } else if (now_ms >= r.deadline_ms) {
      StopApiProcess(r.pid);
      CloseApiPipe(r.fd);
      r.pid = r.fd = -1;
      r.hook_err = "timeout";
      r.done = true;
    }
#else
    if (r.fd >= 0) {
      char buf[2048];
      for (;;) {
        const ssize_t n = ::read(r.fd, buf, sizeof(buf));
        if (n > 0) {
          if (r.out.size() < kExplainOutMax) {
            r.out.append(buf, static_cast<std::size_t>(n));
          }
          continue;
        }
        if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
          ::close(r.fd);
          r.fd = -1;
        }
        break;
      }
    }
    if (r.fd < 0) {
      int st = 0;
      ::waitpid(r.pid, &st, 0);
      r.pid = -1;
      r.done = true;
    } else if (now_ms >= r.deadline_ms) {
      ::kill(r.pid, SIGKILL);
      ::waitpid(r.pid, 0, 0);
      ::close(r.fd);
      r.fd = -1;
      r.pid = -1;
      r.hook_err = "timeout";
      r.done = true;
    }
#endif
  }
  std::size_t i = 0;
  while (i < ex_reqs_.size()) {
    if (!ex_reqs_[i].done) {
      ++i;
      continue;
    }
    HttpConn* c = http_.Find(ex_reqs_[i].conn);
    if (c != 0) {
      c->parked = false;
      http_.ReplyJson(c, 200, ExplainJson(ex_reqs_[i]));
      http_.Resume(c);
    }
    ex_reqs_.erase(ex_reqs_.begin() + static_cast<std::ptrdiff_t>(i));
  }
}

void ClashApi::WriteTrace(Writer* w, const route::RouteTrace& tr) const {
  w->BeginObject();
  w->Key("mode");
  w->Str(tr.mode);
  w->Key("kind");
  w->Str(tr.kind);
  w->Key("host");
  w->Str(tr.host);
  w->Key("notes");
  WriteStrArray(w, tr.notes);
  w->Key("steps");
  w->BeginArray();
  for (std::size_t i = 0; i < tr.steps.size(); ++i) {
    const route::RouteTraceStep& s = tr.steps[i];
    w->BeginObject();
    w->Key("index");
    w->Int(s.index);
    w->Key("type");
    w->Str(RuleName(s.type));
    w->Key("payload");
    w->Str(s.payload);
    w->Key("outbound");
    w->Str(s.outbound);
    w->Key("cond");
    w->Str(s.cond);
    w->Key("cond_ok");
    w->Bool(s.cond_ok);
    w->Key("hit");
    w->Bool(s.hit);
    w->Key("matched");
    w->Str(s.matched);
    w->EndObject();
  }
  w->EndArray();
  w->Key("final_used");
  w->Bool(tr.final_used);
  w->Key("final");
  w->Str(table_->Final());
  w->Key("steered");
  w->Bool(tr.steered);
  w->Key("pre_steer");
  w->Str(tr.pre_steer);
  w->EndObject();
}

std::string ClashApi::ExplainJson(const ExplainReq& r) const {
  // 规则判断用「客户端真正会连的目的」：域名有 A/AAAA 应答就用应答地址（Fake-IP 或真实 IP）。
  route::RouteTrace tr;
  const std::string subject = r.dst.empty() ? r.host : r.dst;
  const route::Decision d = table_->Explain(subject, r.flow, &tr);
  Writer w;
  w.BeginObject();
  w.Key("target");
  w.Str(r.target);
  w.Key("input");
  w.Str(r.input);
  w.Key("parsed");
  w.BeginObject();
  w.Key("scheme");
  w.Str(r.scheme);
  w.Key("host");
  w.Str(r.target);
  w.Key("port");
  w.Int(r.flow.dst_port);
  w.EndObject();
  w.Key("network");
  w.Str(r.network);
  w.Key("port");
  w.Int(r.flow.dst_port);
  w.Key("protocol");
  w.Str(r.protocol);
  w.Key("dest");
  w.Str(r.dst);
  w.Key("dns");
#if defined(_WIN32)
  if (r.host.empty()) {
    w.Null();
  } else {
    route::RouteTrace dtr;
    table_->Explain(r.dst.empty() ? r.host : r.dst, r.flow, &dtr);
    w.BeginObject();
    w.Key("query");
    w.Str(r.host);
    w.Key("running");
    w.Bool(r.job_a >= 0 || r.job_aaaa >= 0);
    w.Key("timeout");
    w.Bool(r.dns_timeout);
    w.Key("fake_ip");
    w.Bool(dtr.kind == "fake-ip" || dtr.kind == "fake-ip6");
    w.Key("fake_ip_enabled");
    w.Bool(table_->FakeIpEnabled());
    w.Key("rcode");
    w.Int(r.rcode_a);
    w.Key("a");
    WriteStrArray(&w, r.a);
    w.Key("aaaa");
    WriteStrArray(&w, r.aaaa);
    w.Key("ipv6");
    w.Bool(table_->DnsIpv6());
    w.Key("ipv6_path");
    w.Bool(table_->Ipv6Path());
    w.EndObject();
  }
#else
  if (r.host.empty()) {
    w.Null();
  } else {
    DnsPick pick;
    DnsInbound::PickUpstream(table_, r.host, 1, &pick);
    const std::string& server = pick.server;
    const std::string& fallback = pick.fallback;
    const std::vector<std::string>& checks = pick.check_sets;
    route::RouteTrace dtr;
    table_->Explain(r.dst.empty() ? r.host : r.dst, r.flow, &dtr);
    const bool fake = dtr.kind == "fake-ip" || dtr.kind == "fake-ip6";
    w.BeginObject();
    w.Key("query");
    w.Str(r.host);
    w.Key("running");
    w.Bool(info_.dns != 0);
    w.Key("timeout");
    w.Bool(r.dns_timeout);
    w.Key("fake_ip");
    w.Bool(fake);
    w.Key("fake_ip_enabled");
    w.Bool(table_->FakeIpEnabled());
    w.Key("outbound_host");
    w.Bool(table_->IsOutboundHost(r.host));
    w.Key("server");
    w.Str(fake ? std::string() : server);
    const route::DnsServer* ds = fake ? 0 : table_->FindDnsServer(server);
    w.Key("server_addrs");
    w.BeginArray();
    if (ds != 0) {
      for (std::size_t i = 0; i < ds->addrs.size(); ++i) {
        w.Str(ds->addrs[i].text);
      }
    }
    w.EndArray();
    w.Key("detour");
    w.Str(ds != 0 ? ds->detour : std::string());
    w.Key("fallback");
    w.Str(fake ? std::string() : fallback);
    w.Key("check_sets");
    WriteStrArray(&w, fake ? std::vector<std::string>() : checks);
    w.Key("rcode");
    w.Int(r.rcode_a);
    w.Key("a");
    WriteStrArray(&w, r.a);
    w.Key("aaaa");
    WriteStrArray(&w, r.aaaa);
    w.Key("ipv6");
    w.Bool(table_->DnsIpv6());
    w.Key("ipv6_path");
    w.Bool(table_->Ipv6Path());
    w.Key("real_aaaa");
    w.Bool(table_->RealAaaaAllowed(r.host));
    w.EndObject();
  }
#endif
  w.Key("route");
  WriteTrace(&w, tr);
  if (!r.host.empty() && !r.dst.empty()) {
    // 按域名直接匹配（mixed/socks 入站带域名、或嗅探到 SNI 时走这条）。
    route::RouteTrace htr;
    table_->Explain(r.host, r.flow, &htr);
    w.Key("route_by_domain");
    WriteTrace(&w, htr);
  }
  // 出站：规则给的名字 → 组解析路径 → 具体节点 → 前置链。
  std::string rule_out = table_->Final();
  if (tr.mode == "global") {
    rule_out = route::Table::GlobalName();
  } else if (tr.mode == "direct") {
    rule_out = d.outbound;
  } else if (tr.steered) {
    rule_out = table_->Final();
  } else {
    for (std::size_t i = 0; i < tr.steps.size(); ++i) {
      if (tr.steps[i].hit) {
        rule_out = tr.steps[i].outbound;
      }
    }
  }
  w.Key("outbound");
  w.BeginObject();
  w.Key("rule_outbound");
  w.Str(rule_out);
  w.Key("path");
  WriteStrArray(&w, d.type == "missing" && d.outbound == "reject" ? std::vector<std::string>()
                                                                  : table_->GroupPath(rule_out));
  w.Key("node");
  w.Str(d.outbound);
  w.Key("type");
  w.Str(d.type);
  w.Key("allow");
  w.Bool(d.allow);
  route::OutboundInfo info;
  bool have = false;
  for (std::size_t i = 0; i < table_->OutboundCount() && !have; ++i) {
    have = table_->OutboundAt(i, &info) && info.name == d.outbound;
  }
  // 链式节点的 server 已改写成本机中转口，这里报真实服务端。
  std::string relay;
  for (std::size_t i = 0; have && i < table_->Chains().size(); ++i) {
    const route::Table::ChainBind& cb = table_->Chains()[i];
    if (cb.name == d.outbound) {
      relay = "127.0.0.1:" + std::to_string(cb.local_port);
      info.server = cb.real_host.empty() ? Dotted(cb.real_be) : cb.real_host;
      info.port = cb.real_port;
    }
  }
  w.Key("server");
  w.Str(have ? info.server : std::string());
  w.Key("server_port");
  w.Int(have ? info.port : 0);
  w.Key("relay");
  w.Str(relay);
  // 直连：pcli 的套接字绑在出口网卡上（SO_BINDTODEVICE），v6 直连用 v6 默认路由的网卡。
  w.Key("egress");
  if (d.type == "direct") {
#if defined(_WIN32)
    w.Str(FindEgress(info_.tun));
#else
    const bool v6 = tr.kind == "ipv6" || net::IsV6Literal(tr.host);
    w.Str(v6 ? net::V6EgressIface() : FindEgress(info_.tun));
#endif
  } else {
    w.Str("");
  }
  w.Key("detour");
  w.BeginArray();
  const std::vector<std::string> hops = table_->DetourChain(d.outbound);
  for (std::size_t h = 0; h < hops.size(); ++h) {
    route::OutboundInfo hi;
    bool hh = false;
    for (std::size_t i = 0; i < table_->OutboundCount() && !hh; ++i) {
      hh = table_->OutboundAt(i, &hi) && hi.name == hops[h];
    }
    for (std::size_t i = 0; hh && i < table_->Chains().size(); ++i) {
      const route::Table::ChainBind& cb = table_->Chains()[i];
      if (cb.name == hops[h]) {
        hi.server = cb.real_host.empty() ? Dotted(cb.real_be) : cb.real_host;
        hi.port = cb.real_port;
      }
    }
    w.BeginObject();
    w.Key("name");
    w.Str(hops[h]);
    w.Key("type");
    w.Str(hh ? hi.type : std::string());
    w.Key("server");
    w.Str(hh ? hi.server : std::string());
    w.Key("server_port");
    w.Int(hh ? hi.port : 0);
    w.EndObject();
  }
  w.EndArray();
  w.EndObject();
  w.Key("tun");
  std::string out = r.out;
  while (!out.empty() && (out[out.size() - 1] == '\n' || out[out.size() - 1] == ' ' ||
                          out[out.size() - 1] == '\r')) {
    out.erase(out.size() - 1);
  }
  json::Json parsed;
  if (!r.hook.empty() && r.hook_err.empty() && !out.empty() && out[0] == '{' &&
      json::Parser(out).Parse(&parsed) && parsed.type == json::Json::kObject) {
    w.Raw(out);
  } else {
    w.BeginObject();
    w.Key("source");
    w.Str("pcli");
    w.Key("hook");
    w.Str(r.hook);
    w.Key("error");
    w.Str(r.hook.empty() ? std::string("no tun_explain hook on this device")
                         : (r.hook_err.empty() ? std::string("hook output is not a JSON object")
                                               : r.hook_err));
    w.Key("raw");
    w.Str(out.substr(0, 2000));
    w.Key("enter");
    if (tr.kind == "fake-ip" || tr.kind == "fake-ip6") {
      w.Bool(true);
      w.Key("reason");
      w.Str("目的在 Fake-IP 段，路由表把这段指向 TUN");
    } else {
      w.Null();
      w.Key("reason");
      w.Str("缺少防火墙状态，无法判断真实 IP 是否进 TUN");
    }
    w.EndObject();
  }
  w.Key("ipv6");
  w.Bool(table_->DnsIpv6());
  w.Key("ipv6_path");
  w.Bool(table_->Ipv6Path());
  w.Key("stack");
  w.Str(info_.stack);
  w.Key("tun_name");
  w.Str(info_.tun);
  w.EndObject();
  return w.Take();
}

void ClashApi::StartDnsQuery(HttpConn* c, const HttpRequest& req) {
#if !defined(_WIN32)
  if (info_.dns == 0) {
    http_.ReplyJson(c, 500, Message("dns inbound is not running"));
    return;
  }
#endif
  const std::string name = req.Query("name");
  if (name.empty()) {
    http_.ReplyJson(c, 400, Message("missing name"));
    return;
  }
  const unsigned qtype = ParseDnsType(req.Query("type"));
#if defined(_WIN32)
  std::vector<std::uint8_t> wire;
  const int job = route::WriteQuery(name, qtype, &wire) ? windows::AskDns(table_, wire) : -1;
#else
  const int job = info_.dns->Ask(table_, name, qtype);
#endif
  if (job < 0) {
    http_.ReplyJson(c, 500, Message("dns query failed"));
    return;
  }
  DnsReq r;
  r.conn = c->id;
  r.job = job;
  r.qtype = qtype;
  r.deadline_ms = MonoMs() + kJobDnsMs;
  r.qname = name;
  dns_reqs_.push_back(r);
  c->parked = true;
}

void ClashApi::ReplyDns(HttpConn* c, const ApiDns& a, const std::string& qname, unsigned qtype) {
  http_.ReplyJson(c, 200, DnsToJson(a, qname, qtype));
}

void ClashApi::StartDelay(HttpConn* c, const HttpRequest& req,
                          const std::vector<std::string>& names, bool group) {
  std::string url = req.Query("url");
  if (url.empty()) {
    url = "http://www.gstatic.com/generate_204";
  }
  int timeout = 5000;
  if (!ReadInt(req.Query("timeout"), &timeout) || timeout <= 0) {
    timeout = 5000;
  }
  if (timeout > kMaxDelayMs) {
    timeout = kMaxDelayMs;
  }
  if (names.empty()) {
    http_.ReplyJson(c, 200, "{}");
    return;
  }
  const std::uint64_t id = next_req_++;
  DelayReq& r = reqs_[id];
  r.conn = c->id;
  r.group = group;
  r.names = names;
  r.ms.assign(names.size(), -1);
  r.left = names.size();
  const std::int64_t budget = group ? (static_cast<std::int64_t>(names.size()) * timeout) : timeout;
  r.deadline_ms = MonoMs() + budget + kDelaySlackMs;
  c->parked = true;
  for (std::size_t i = 0; i < names.size(); ++i) {
    DelayTask t;
    t.req = id;
    t.idx = i;
    t.name = table_->ResolveName(names[i]);
    t.url = url;
    t.timeout_ms = timeout;
    t.ms = -1;
    QueueTask(t);
  }
}

void ClashApi::QueueTask(const DelayTask& t) {
  if (table_->DecideOutbound(t.name, std::string()).type == "reject") {
    // 同 mihomo：REJECT 测速是失败，不是本地回环的几毫秒。
    DelayTask done = t;
    done.ms = -1;
    Finish(done);
    return;
  }
#if defined(_WIN32)
  pool_.Post(t);
#else
  route::Proxy proxy;
  const bool found = table_->FindOutboundProxy(t.name, &proxy);
  const bool lite = found && (proxy.type == "hy2meshlite" || proxy.type == "tcpmesh");
  const bool quic = found && (lite || proxy.type == "hysteria2" ||
                             proxy.type == "hysteria2mesh" || proxy.type == "tuic");
  proxy.password.clear();
  proxy.uuid.clear();
  proxy.obfs_password.clear();
#if defined(PCLI_HAS_TCPMESH)
  proxy.tcpmesh_cfg.auth.clear();
#endif
  if (!quic) {
    pool_.Post(t);
    return;
  }
  QuicProbe q;
  q.task = t;
  std::string rest = t.url;
  const std::size_t scheme = rest.find("://");
  if (scheme != std::string::npos) {
    // CheckHub 走活跃会话但只会发明文 HTTP，不能把 HTTPS 悄悄降级。
    if (lite && rest.substr(0, scheme) != "http") {
      DelayTask done = t;
      done.ms = -1;
      Finish(done);
      return;
    }
    rest = rest.substr(scheme + 3);
  }
  const std::size_t slash = rest.find('/');
  q.path = slash == std::string::npos ? std::string("/") : rest.substr(slash);
  std::string hp = rest.substr(0, slash);
  q.port = 80;
  const std::size_t colon = hp.rfind(':');
  if (colon != std::string::npos) {
    q.port = static_cast<std::uint16_t>(std::atoi(hp.c_str() + colon + 1));
    hp = hp.substr(0, colon);
  }
  q.host = hp;
  quic_q_.push_back(q);
  std::map<std::uint64_t, DelayReq>::iterator it = reqs_.find(t.req);
  if (it != reqs_.end()) {
    const std::int64_t q_wait = static_cast<std::int64_t>(quic_q_.size()) * t.timeout_ms;
    const std::int64_t needed = MonoMs() + q_wait + kDelaySlackMs;
    if (it->second.deadline_ms < needed) {
      it->second.deadline_ms = needed;
    }
  }
  NextQuic();
#endif
}

#if !defined(_WIN32)
void ClashApi::NextQuic() {
  // 请求已过期回掉的就不再占 CheckHub 的探测槽。
  while (!quic_q_.empty() && reqs_.find(quic_q_.front().task.req) == reqs_.end()) {
    quic_q_.pop_front();
  }
  if (quic_fd_ >= 0 || quic_q_.empty()) {
    return;
  }
  quic_cur_ = quic_q_.front();
  quic_q_.pop_front();
  std::map<std::uint64_t, DelayReq>::iterator it = reqs_.find(quic_cur_.task.req);
  if (it != reqs_.end()) {
    const std::int64_t needed = MonoMs() + quic_cur_.task.timeout_ms + kDelaySlackMs;
    if (it->second.deadline_ms < needed) {
      it->second.deadline_ms = needed;
    }
  }
  int sv[2];
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
    Finish(quic_cur_.task);
    NextQuic();
    return;
  }
  ::fcntl(sv[0], F_SETFL, ::fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
  quic_fd_ = sv[0];
  quic_buf_.clear();
  ProbeTarget target;
  target.outbound = quic_cur_.task.name;
  target.host = quic_cur_.host;
  target.port = quic_cur_.port;
  target.path = quic_cur_.path;
  target.timeout_ms = quic_cur_.task.timeout_ms;
  CheckHub::Instance().Submit(sv[1], target);
}

void ClashApi::TakeQuic() {
  char buf[128];
  for (;;) {
    const ssize_t n = ::read(quic_fd_, buf, sizeof(buf));
    if (n > 0) {
      quic_buf_.append(buf, static_cast<std::size_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return;
    }
    break;
  }
  ::close(quic_fd_);
  quic_fd_ = -1;
  DelayTask t = quic_cur_.task;
  t.ms = -1;
  if (quic_buf_.compare(0, 3, "ms=") == 0) {
    t.ms = std::atoi(quic_buf_.c_str() + 3);
  }
  Finish(t);
  NextQuic();
}
#endif

void ClashApi::TakePool() {
  std::vector<DelayTask> done;
  pool_.Take(&done);
  for (std::size_t i = 0; i < done.size(); ++i) {
    Finish(done[i]);
  }
}

void ClashApi::Finish(const DelayTask& t) {
  std::map<std::uint64_t, DelayReq>::iterator it = reqs_.find(t.req);
  if (it == reqs_.end()) {
    return;
  }
  DelayReq& r = it->second;
  if (t.idx < r.ms.size()) {
    r.ms[t.idx] = t.ms;
    table_->RecordDelay(r.names[t.idx], t.ms);
    if (r.names[t.idx] != t.name) {
      table_->RecordDelay(t.name, t.ms);
    }
  }
  if (--r.left != 0) {
    return;
  }
  Reply(it);
}

void ClashApi::Reply(std::map<std::uint64_t, DelayReq>::iterator it) {
  DelayReq& r = it->second;
  HttpConn* c = http_.Find(r.conn);
  if (c != 0) {
    c->parked = false;
    Writer w;
    w.BeginObject();
    if (r.group) {
      for (std::size_t i = 0; i < r.names.size(); ++i) {
        if (r.ms[i] > 0) {
          w.Key(r.names[i]);
          w.Int(r.ms[i]);
        }
      }
      w.EndObject();
      http_.ReplyJson(c, 200, w.Take());
    } else if (r.ms[0] > 0) {
      w.Key("delay");
      w.Int(r.ms[0]);
      w.EndObject();
      http_.ReplyJson(c, 200, w.Take());
    } else {
      http_.ReplyJson(c, 504, Message("Timeout"));
    }
    http_.Resume(c);
  }
  reqs_.erase(it);
}

}  // namespace

Service* NewClashApi(route::Table* table, const ApiStackInfo& info, bool open) {
  ClashApi* api = new ClashApi(table, info);
  if (open && !api->Open()) {
    delete api;
    return 0;
  }
  return api;
}

}  // namespace api
}  // namespace stack
}  // namespace pcli
