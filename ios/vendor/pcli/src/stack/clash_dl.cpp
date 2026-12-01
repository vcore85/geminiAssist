#include "clash_ui.hpp"
#include "clash_ui_fs.hpp"
#include "pcli/net/socket.hpp"

#include "pcli/log.hpp"
#if !defined(_WIN32)
#include "pcli/stack/stop.hpp"
#endif
#if defined(PCLI_HAS_TLS_CLIENT)
#include "pcli/net/tls.hpp"
#endif

#if !defined(_WIN32)
#include <netdb.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(PCLI_HAVE_ZLIB)
#include <zlib.h>
#endif

#include <cerrno>
#include <atomic>
#include <chrono>
#include <system_error>
#if defined(_WIN32)
#include <thread>
#endif
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace pcli {
namespace stack {
namespace api {

struct UiDownloadState {
  net::SocketRuntime runtime;
  net::SocketWake wake;
  std::atomic<bool> stop;
  std::string dir;
  std::string url;
#if defined(_WIN32)
  std::thread thread;
#else
  pthread_t thread;
#endif
  bool started;
  UiDownloadState() : stop(false), started(false) {}
};

namespace {

const int kIoMs = 20000;
const std::size_t kMaxZip = 32u * 1024 * 1024;
const std::size_t kMaxUnzipped = 96u * 1024 * 1024;
const int kMaxRedirects = 5;

std::int64_t NowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch()).count();
}

bool WaitFd(net::Socket fd, bool write, std::int64_t deadline, UiDownloadState* job) {
  while (!job->stop.load()) {
    const std::int64_t left = deadline - NowMs();
    if (left <= 0) return false;
    net::PollFd p[2];
    p[0].fd = fd;
    p[0].events = static_cast<short>(write ? POLLOUT : POLLIN);
    p[0].revents = 0;
    p[1].fd = job->wake.Fd();
    p[1].events = POLLIN;
    p[1].revents = 0;
    const int rc = net::Poll(p, 2, static_cast<int>(left));
    if (job->stop.load() || p[1].revents != 0) return false;
    if (rc > 0) return p[0].revents != 0;
    if (rc == 0 || !net::SocketInterrupted(net::LastSocketError())) return false;
  }
  return false;
}

struct Url {
  bool tls;
  std::string host;
  std::uint16_t port;
  std::string path;
};

bool ParseUrl(const std::string& text, Url* out) {
  std::string rest;
  if (text.compare(0, 7, "http://") == 0) {
    out->tls = false;
    out->port = 80;
    rest = text.substr(7);
  } else if (text.compare(0, 8, "https://") == 0) {
    out->tls = true;
    out->port = 443;
    rest = text.substr(8);
  } else {
    return false;
  }
  const std::size_t slash = rest.find('/');
  std::string hp = rest.substr(0, slash);
  out->path = slash == std::string::npos ? std::string("/") : rest.substr(slash);
  const std::size_t colon = hp.rfind(':');
  if (colon != std::string::npos) {
    const int p = std::atoi(hp.c_str() + colon + 1);
    if (p <= 0 || p > 65535) {
      return false;
    }
    out->port = static_cast<std::uint16_t>(p);
    hp = hp.substr(0, colon);
  }
  out->host = hp;
  return !hp.empty();
}

net::Socket Dial(const Url& url, std::int64_t deadline, UiDownloadState* job) {
  addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = 0;
  char port[8];
  std::snprintf(port, sizeof(port), "%u", static_cast<unsigned>(url.port));
  if (::getaddrinfo(url.host.c_str(), port, &hints, &res) != 0 || res == 0) {
    PCLI_LOG_WARN << "clash_api ui download: resolve " << url.host << " failed";
    return net::kInvalidSocket;
  }
  net::Socket fd = net::kInvalidSocket;
  for (addrinfo* a = res; a != 0 && fd == net::kInvalidSocket && !job->stop.load();
       a = a->ai_next) {
    fd = net::CreateSocket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd == net::kInvalidSocket) break;
    const int rc = ::connect(fd, a->ai_addr, static_cast<net::SockLen>(a->ai_addrlen));
    int err = rc == 0 ? 0 : net::LastSocketError();
    if (net::SocketConnectPending(err) && WaitFd(fd, true, deadline, job)) {
      net::SockLen len = sizeof(err);
      if (net::GetSocketOption(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
        err = net::LastSocketError();
      }
    }
    if (err != 0 || job->stop.load()) {
      PCLI_LOG_WARN << "clash_api ui download: connect " << url.host << " error=" << err;
      net::CloseSocket(fd);
      fd = net::kInvalidSocket;
    }
  }
  ::freeaddrinfo(res);
  return fd;
}

/// 明文或 TLS 上的阻塞式读写（内部 poll 等待）。
class Stream {
 public:
  explicit Stream(UiDownloadState* job)
      : fd_(net::kInvalidSocket), deadline_(0), tls_on_(false), job_(job) {}
  ~Stream() { net::CloseSocket(fd_); }

  bool Open(const Url& url, std::int64_t deadline) {
    deadline_ = deadline;
#if !defined(PCLI_HAS_TLS_CLIENT)
    if (url.tls) {
      PCLI_LOG_WARN << "clash_api ui download: https needs a TLS outbound built in";
      return false;
    }
#endif
    fd_ = Dial(url, deadline, job_);
    if (fd_ == net::kInvalidSocket) {
      return false;
    }
    if (!url.tls) {
      return true;
    }
#if defined(PCLI_HAS_TLS_CLIENT)
    tls::Opts opts;
    opts.sni = url.host;
    opts.alpn = "http/1.1";
    if (!tls_.Open(fd_, opts)) {
      return false;
    }
    for (;;) {
      const int rc = tls_.Handshake();
      if (rc == 1) {
        return true;
      }
      if (job_->stop.load() || rc < 0 ||
          !WaitFd(fd_, tls_.WantWrite(), deadline_, job_)) {
        return false;
      }
    }
#else
    PCLI_LOG_WARN << "clash_api ui download: https needs a TLS outbound built in";
    return false;
#endif
  }

  bool WriteAll(const std::string& data) {
    std::size_t off = 0;
    while (off < data.size()) {
      if (job_->stop.load()) return false;
      int n = 0;
#if defined(PCLI_HAS_TLS_CLIENT)
      if (tls_on_) {
        n = tls_.Write(reinterpret_cast<const std::uint8_t*>(data.data()) + off,
                       data.size() - off);
      } else
#endif
      {
        const int w = net::Send(fd_, data.data() + off, data.size() - off);
        n = w > 0 ? w : ((w < 0 && net::SocketWouldBlock(net::LastSocketError()))
                            ? -1 : -2);
      }
      if (n > 0) {
        off += static_cast<std::size_t>(n);
      } else if (n == -1 && WaitFd(fd_, WantWrite(true), deadline_, job_)) {
        continue;
      } else {
        return false;
      }
    }
    return true;
  }

  /// >0 字节，0 关闭，<0 失败或超时。
  int Read(std::uint8_t* buf, std::size_t cap) {
    for (;;) {
      if (job_->stop.load()) return -2;
      int n = 0;
#if defined(PCLI_HAS_TLS_CLIENT)
      if (tls_on_) {
        n = tls_.Read(buf, cap);
      } else
#endif
      {
        const int r = net::Recv(fd_, buf, cap);
        n = r >= 0 ? r : (net::SocketWouldBlock(net::LastSocketError()) ? -1 : -2);
      }
      if (n != -1) {
        return n;
      }
      if (!WaitFd(fd_, WantWrite(false), deadline_, job_)) {
        return -2;
      }
    }
  }

  void SetTls(bool on) { tls_on_ = on; }

 private:
  bool WantWrite(bool plain_write) const {
#if defined(PCLI_HAS_TLS_CLIENT)
    if (tls_on_) return tls_.WantWrite();
#endif
    return plain_write;
  }

  net::Socket fd_;
  std::int64_t deadline_;
  bool tls_on_;
  UiDownloadState* job_;
#if defined(PCLI_HAS_TLS_CLIENT)
  tls::Session tls_;
#endif
};

std::string HeaderValue(const std::string& head, const char* name) {
  const std::string want = name;
  std::size_t at = head.find("\r\n");
  while (at != std::string::npos) {
    const std::size_t from = at + 2;
    at = head.find("\r\n", from);
    const std::string line = head.substr(from, at == std::string::npos ? std::string::npos
                                                                       : at - from);
    const std::size_t colon = line.find(':');
    if (colon == std::string::npos || colon != want.size()) {
      continue;
    }
#if defined(_WIN32)
    if (::_strnicmp(line.c_str(), want.c_str(), want.size()) != 0) {
#else
    if (::strncasecmp(line.c_str(), want.c_str(), want.size()) != 0) {
#endif
      continue;
    }
    std::size_t v = colon + 1;
    while (v < line.size() && line[v] == ' ') {
      ++v;
    }
    return line.substr(v);
  }
  return std::string();
}

bool Unchunk(const std::string& in, std::string* out) {
  std::size_t at = 0;
  for (;;) {
    const std::size_t eol = in.find("\r\n", at);
    if (eol == std::string::npos) {
      return false;
    }
    const unsigned long n = std::strtoul(in.c_str() + at, 0, 16);
    at = eol + 2;
    if (n == 0) {
      return true;
    }
    if (at + n > in.size()) {
      return false;
    }
    out->append(in, at, n);
    at += n + 2;
  }
}

/// 一次 GET。3xx 时把 Location 填进 redirect 并返回 true。
bool Fetch(const Url& url, std::string* body, std::string* redirect, UiDownloadState* job) {
  const std::int64_t deadline = NowMs() + 10 * kIoMs;
  Stream s(job);
  if (!s.Open(url, deadline)) {
    PCLI_LOG_WARN << "clash_api ui download: open " << url.host << " failed";
    return false;
  }
  s.SetTls(url.tls);
  const std::string host =
      (url.port == 80 || url.port == 443) ? url.host
                                          : url.host + ":" + std::to_string(url.port);
  if (!s.WriteAll("GET " + url.path + " HTTP/1.1\r\nHost: " + host +
                  "\r\nUser-Agent: pcli\r\nAccept: */*\r\nConnection: close\r\n\r\n")) {
    return false;
  }
  std::string raw;
  std::uint8_t buf[16384];
  for (;;) {
    const int n = s.Read(buf, sizeof(buf));
    if (n == 0) {
      break;
    }
    if (n < 0) {
      PCLI_LOG_WARN << "clash_api ui download: read from " << url.host << " failed after "
                    << static_cast<unsigned long>(raw.size()) << " bytes";
      return false;
    }
    raw.append(reinterpret_cast<char*>(buf), static_cast<std::size_t>(n));
    if (raw.size() > kMaxZip + 65536) {
      return false;
    }
  }
  const std::size_t end = raw.find("\r\n\r\n");
  if (end == std::string::npos || raw.compare(0, 5, "HTTP/") != 0) {
    PCLI_LOG_WARN << "clash_api ui download: bad response from " << url.host;
    return false;
  }
  const std::string head = raw.substr(0, end);
  const int status = std::atoi(head.c_str() + head.find(' ') + 1);
  if (status >= 300 && status < 400) {
    *redirect = HeaderValue(head, "Location");
    return !redirect->empty();
  }
  if (status != 200) {
    PCLI_LOG_WARN << "clash_api ui download status=" << status;
    return false;
  }
  const std::string te = HeaderValue(head, "Transfer-Encoding");
  if (te.find("chunked") != std::string::npos) {
    return Unchunk(raw.substr(end + 4), body);
  }
  body->assign(raw, end + 4, std::string::npos);
  return true;
}

bool Download(const std::string& start, std::string* body, UiDownloadState* job) {
  std::string at = start;
  for (int hop = 0; hop <= kMaxRedirects; ++hop) {
    if (job->stop.load()) return false;
    Url url;
    if (!ParseUrl(at, &url)) {
      return false;
    }
    std::string redirect;
    body->clear();
    if (!Fetch(url, body, &redirect, job)) {
      return false;
    }
    if (redirect.empty()) {
      return true;
    }
    if (redirect[0] == '/') {
      redirect = std::string(url.tls ? "https://" : "http://") + url.host + ":" +
                 std::to_string(url.port) + redirect;
    }
    at = redirect;
  }
  return false;
}

std::uint32_t U16(const std::string& z, std::size_t at) {
  return static_cast<std::uint8_t>(z[at]) | (static_cast<std::uint8_t>(z[at + 1]) << 8);
}

std::uint32_t U32(const std::string& z, std::size_t at) {
  return U16(z, at) | (U16(z, at + 2) << 16);
}

bool Inflate(const std::string& z, std::size_t at, std::size_t n, std::size_t out_n,
             std::string* out) {
#if defined(PCLI_HAVE_ZLIB)
  out->assign(out_n, '\0');
  z_stream st;
  std::memset(&st, 0, sizeof(st));
  if (inflateInit2(&st, -15) != Z_OK) {
    return false;
  }
  st.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(z.data() + at));
  st.avail_in = static_cast<uInt>(n);
  st.next_out = reinterpret_cast<Bytef*>(out_n == 0 ? 0 : &(*out)[0]);
  st.avail_out = static_cast<uInt>(out_n);
  const int rc = inflate(&st, Z_FINISH);
  inflateEnd(&st);
  return rc == Z_STREAM_END && st.total_out == out_n;
#else
  (void)z;
  (void)at;
  (void)n;
  (void)out_n;
  (void)out;
  return false;
#endif
}

bool MakeDirs(const std::string& path) {
#if defined(_WIN32)
  return ui_fs::MakeDirectories(path);
#else
  for (std::size_t i = 1; i <= path.size(); ++i) {
    if (i == path.size() || path[i] == '/') {
      const std::string part = path.substr(0, i);
      if (::mkdir(part.c_str(), 0755) != 0 && errno != EEXIST) {
        return false;
      }
    }
  }
  return true;
#endif
}

bool SafeName(const std::string& name) {
  if (name.empty() || name[0] == '/' || name.find('\\') != std::string::npos ||
      name.find('\0') != std::string::npos) {
    return false;
  }
#if defined(_WIN32)
  std::size_t at = 0;
  while (at < name.size()) {
    const std::size_t end = name.find('/', at);
    const std::string segment = name.substr(at, end == std::string::npos
                                                   ? std::string::npos : end - at);
    if (!ui_fs::SafeSegment(segment)) return false;
    if (end == std::string::npos) break;
    at = end + 1;
  }
#endif
  return name != ".." && name.find("../") == std::string::npos &&
         name.compare(name.size() >= 3 ? name.size() - 3 : 0, 3, "/..") != 0;
}

struct ZipEntry {
  std::string name;
  std::uint32_t method;
  std::uint32_t comp;
  std::uint32_t size;
  std::uint32_t local;
};

bool ReadCentral(const std::string& z, std::vector<ZipEntry>* out) {
  if (z.size() < 22) {
    return false;
  }
  std::size_t eocd = std::string::npos;
  const std::size_t low = z.size() > 65557 ? z.size() - 65557 : 0;
  for (std::size_t i = z.size() - 22 + 1; i-- > low;) {
    if (U32(z, i) == 0x06054b50u) {
      eocd = i;
      break;
    }
  }
  if (eocd == std::string::npos) {
    return false;
  }
  const std::uint32_t count = U16(z, eocd + 10);
  std::size_t at = U32(z, eocd + 16);
  for (std::uint32_t i = 0; i < count; ++i) {
    if (at + 46 > z.size() || U32(z, at) != 0x02014b50u) {
      return false;
    }
    ZipEntry e;
    e.method = U16(z, at + 10);
    e.comp = U32(z, at + 20);
    e.size = U32(z, at + 24);
    const std::uint32_t nl = U16(z, at + 28);
    const std::uint32_t xl = U16(z, at + 30);
    const std::uint32_t cl = U16(z, at + 32);
    e.local = U32(z, at + 42);
    if (at + 46 + nl > z.size()) {
      return false;
    }
    e.name = z.substr(at + 46, nl);
    out->push_back(e);
    at += 46 + nl + xl + cl;
  }
  return true;
}

/// 所有条目共享的唯一顶层目录（GitHub 的 xxx-gh-pages/），没有则空。
std::string CommonRoot(const std::vector<ZipEntry>& entries) {
  std::string root;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    const std::size_t slash = entries[i].name.find('/');
    if (slash == std::string::npos) {
      return std::string();
    }
    const std::string head = entries[i].name.substr(0, slash + 1);
    if (root.empty()) {
      root = head;
    } else if (root != head) {
      return std::string();
    }
  }
  return root;
}

bool Unzip(const std::string& z, const std::string& dir, UiDownloadState* job) {
  std::vector<ZipEntry> entries;
  if (!ReadCentral(z, &entries)) {
    PCLI_LOG_WARN << "clash_api ui: not a zip";
    return false;
  }
  const std::string root = CommonRoot(entries);
  std::size_t total = 0;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    if (job->stop.load()) return false;
    const ZipEntry& e = entries[i];
    std::string name = e.name.substr(root.size());
    if (name.empty()) {
      continue;
    }
    if (!SafeName(name)) {
      PCLI_LOG_WARN << "clash_api ui: unsafe zip entry " << e.name;
      return false;
    }
    const std::string path = dir + "/" + name;
    if (name[name.size() - 1] == '/') {
      if (!MakeDirs(path.substr(0, path.size() - 1))) {
        return false;
      }
      continue;
    }
    total += e.size;
    if (total > kMaxUnzipped || e.local + 30 > z.size() || U32(z, e.local) != 0x04034b50u) {
      return false;
    }
    const std::size_t data = e.local + 30 + U16(z, e.local + 26) + U16(z, e.local + 28);
    if (data + e.comp > z.size()) {
      return false;
    }
    std::string bytes;
    if (e.method == 0) {
      bytes = z.substr(data, e.comp);
    } else if (e.method != 8 || !Inflate(z, data, e.comp, e.size, &bytes)) {
      PCLI_LOG_WARN << "clash_api ui: cannot unpack " << e.name << " method=" << e.method;
      return false;
    }
    const std::size_t slash = path.rfind('/');
    if (!MakeDirs(path.substr(0, slash))) {
      return false;
    }
#if defined(_WIN32)
    std::FILE* f = ui_fs::OpenFile(path, L"wb");
#else
    std::FILE* f = std::fopen(path.c_str(), "wb");
#endif
    if (f == 0) {
      return false;
    }
    const bool written = bytes.empty() ||
                         std::fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    const bool closed = std::fclose(f) == 0;
    if (!written || !closed) {
      return false;
    }
  }
  return true;
}

const int kUiRetries = 10;
const unsigned kUiRetrySec = 30;

bool RetryWait(UiDownloadState* job) {
  const std::int64_t deadline = NowMs() + kUiRetrySec * 1000;
  while (!job->stop.load()) {
    const std::int64_t left = deadline - NowMs();
    if (left <= 0) return true;
    net::PollFd p;
    p.fd = job->wake.Fd();
    p.events = POLLIN;
    p.revents = 0;
    const int rc = net::Poll(&p, 1, static_cast<int>(left));
    if (rc == 0) return !job->stop.load();
    if (rc > 0 || !net::SocketInterrupted(net::LastSocketError())) return false;
  }
  return false;
}

bool Install(const std::string& tmp, const std::string& dir) {
#if defined(_WIN32)
  const std::wstring source = ui_fs::WidePath(tmp);
  const std::wstring target = ui_fs::WidePath(dir);
  if (source.empty() || target.empty()) return false;
  if (!::RemoveDirectoryW(target.c_str())) {
    const DWORD error = ::GetLastError();
    if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) return false;
  }
  return ::MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH) != 0;
#else
  ::rmdir(dir.c_str());
  return ::rename(tmp.c_str(), dir.c_str()) == 0;
#endif
}

void* DownloadMain(void* arg) {
  UiDownloadState* job = static_cast<UiDownloadState*>(arg);
  PCLI_LOG_INFO << "clash_api ui download " << job->url << " -> " << job->dir;
  std::string zip;
  bool got = Download(job->url, &zip, job);
  for (int attempt = 1; !got && attempt < kUiRetries && !job->stop.load(); ++attempt) {
    PCLI_LOG_WARN << "clash_api ui download failed, retry " << attempt << "/" << kUiRetries - 1
                  << " in " << kUiRetrySec << "s";
    if (!RetryWait(job)) return 0;
    zip.clear();
    got = Download(job->url, &zip, job);
  }
  if (job->stop.load()) return 0;
  if (!got) {
    PCLI_LOG_WARN << "clash_api ui download failed";
  } else if (zip.size() > kMaxZip) {
    PCLI_LOG_WARN << "clash_api ui download too large";
  } else {
    const std::string tmp = job->dir + ".pcli-tmp";
#if defined(_WIN32)
    if (!ui_fs::RemoveTree(tmp) || !MakeDirs(tmp) || !Unzip(zip, tmp, job)) {
#else
    if (!MakeDirs(tmp) || !Unzip(zip, tmp, job)) {
#endif
      if (!job->stop.load()) {
        PCLI_LOG_WARN << "clash_api ui unzip failed (left in " << tmp << ")";
      }
#if defined(_WIN32)
      else {
        ui_fs::RemoveTree(tmp);
      }
#endif
    } else if (!job->stop.load()) {
      if (!Install(tmp, job->dir)) {
        PCLI_LOG_WARN << "clash_api ui rename " << tmp << " failed";
      } else {
        PCLI_LOG_INFO << "clash_api ui ready bytes=" << static_cast<unsigned long>(zip.size());
      }
    }
  }
  return 0;
}

}  // namespace

UiFiles::UiFiles() : download_(0) {}

UiFiles::~UiFiles() { Quiesce(); }

void UiFiles::Quiesce() {
  if (download_ == 0) return;
  download_->stop.store(true);
  download_->wake.Notify();
  if (download_->started) {
#if defined(_WIN32)
    download_->thread.join();
#else
    ::pthread_join(download_->thread, 0);
#endif
  }
  delete download_;
  download_ = 0;
}

void UiFiles::Resume() {
  if (download_ != 0 || dir_.empty() || download_url_.empty() || !DirEmpty(dir_)) return;
  UiDownloadState* job = new UiDownloadState();
  job->dir = dir_;
  job->url = download_url_;
  if (!job->runtime.Ok() || !job->wake.Open()) {
    PCLI_LOG_WARN << "clash_api ui download: socket wake initialization failed";
    delete job;
    return;
  }
#if defined(_WIN32)
  try {
    job->thread = std::thread(&DownloadMain, job);
  } catch (const std::system_error& error) {
    PCLI_LOG_WARN << "clash_api ui download: thread start failed: " << error.what();
    delete job;
    return;
  }
#else
  if (SpawnThread(&job->thread, &DownloadMain, job) != 0) {
    PCLI_LOG_WARN << "clash_api ui download: thread start failed";
    delete job;
    return;
  }
#endif
  job->started = true;
  download_ = job;
}

}  // namespace api
}  // namespace stack
}  // namespace pcli
