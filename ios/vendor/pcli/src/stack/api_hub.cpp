#include "pcli/stack/api_hub.hpp"

#include "api_service.hpp"
#include "pcli/log.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/conn_track.hpp"

#if defined(_WIN32)
#include <windows.h>
#include <psapi.h>
#else
#include <time.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <cstdlib>
#include <cstdio>
#include <cstring>

namespace pcli {
namespace stack {
namespace api {

std::int64_t MonoMs() {
#if defined(_WIN32)
  return static_cast<std::int64_t>(::GetTickCount64());
#else
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
#endif
}

std::uint64_t RssBytes() {
#if defined(_WIN32)
  PROCESS_MEMORY_COUNTERS counters = {};
  counters.cb = sizeof(counters);
  if (!::GetProcessMemoryInfo(::GetCurrentProcess(), &counters, sizeof(counters))) {
    return 0;
  }
  return static_cast<std::uint64_t>(counters.WorkingSetSize);
#else
  std::FILE* f = std::fopen("/proc/self/statm", "r");
  if (f == 0) {
    return 0;
  }
  unsigned long size = 0;
  unsigned long rss = 0;
  const int got = std::fscanf(f, "%lu %lu", &size, &rss);
  std::fclose(f);
  if (got != 2) {
    return 0;
  }
  const long page = ::sysconf(_SC_PAGESIZE);
  return static_cast<std::uint64_t>(rss) * static_cast<std::uint64_t>(page > 0 ? page : 4096);
#endif
}

net::Socket ListenTcp(const std::string& spec, const char* what) {
  const std::size_t colon = spec.rfind(':');
  const std::string host = colon == std::string::npos || colon == 0
                               ? "127.0.0.1" : spec.substr(0, colon);
  const std::string port = colon == std::string::npos ? spec : spec.substr(colon + 1);
  char* end = 0;
  const long value = std::strtol(port.c_str(), &end, 10);
  if (port.empty() || end == 0 || *end != 0 || value < 1 || value > 65535) {
    return net::kInvalidSocket;
  }
  sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<std::uint16_t>(value));
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    return net::kInvalidSocket;
  }
  const net::Socket fd = net::CreateSocket(AF_INET, SOCK_STREAM);
  if (fd == net::kInvalidSocket) {
    PCLI_LOG_ERROR << what << " socket failed error=" << net::LastSocketError();
    return net::kInvalidSocket;
  }
  const int on = 1;
#if defined(_WIN32)
  // Never let a second Windows listener steal an existing bound address.
  const int option = SO_EXCLUSIVEADDRUSE;
#else
  const int option = SO_REUSEADDR;
#endif
  if (net::SetSocketOption(fd, SOL_SOCKET, option, &on, sizeof(on)) != 0 ||
      ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(fd, 16) != 0) {
    PCLI_LOG_ERROR << what << " listen " << spec << " error=" << net::LastSocketError();
    net::CloseSocket(fd);
    return net::kInvalidSocket;
  }
  return fd;
}

std::uint32_t UptimeSec() {
  static const std::int64_t boot = MonoMs();
  return static_cast<std::uint32_t>((MonoMs() - boot) / 1000);
}

}  // namespace api

struct ApiHub::Impl {
  std::vector<api::Service*> services;
#if defined(_WIN32)
  route::Table* table = 0;
  api::Service* staged = 0;
  bool staged_new = false;
  bool quiesced = false;
  std::string reload_error;
#endif
};

ApiHub& ApiHub::Instance() {
  static ApiHub hub;
  return hub;
}

ApiHub::ApiHub() : impl_(new Impl()) {}

bool ApiHub::Start(route::Table* table, const ApiStackInfo& info) {
  Stop();
  if (table == 0) {
    return true;
  }
  api::UptimeSec();
#if defined(_WIN32)
  impl_->table = table;
#endif
  const route::ApiConfig& cfg = table->Api();
  bool ok = true;
#if defined(PCLI_HAS_CLASH_API)
  if (!cfg.clash_listen.empty()) {
    api::Service* s = api::NewClashApi(table, info);
    if (s != 0) {
      impl_->services.push_back(s);
    } else {
      ok = false;
    }
  }
#endif
#if defined(PCLI_HAS_V2RAY_API)
  if (!cfg.v2ray_listen.empty()) {
    api::Service* s = api::NewV2rayApi(table);
    if (s != 0) {
      impl_->services.push_back(s);
    } else {
      ok = false;
    }
  }
#endif
  (void)info;
  (void)cfg;
  if (!impl_->services.empty()) {
    ConnTrack::Instance().Enable(table);
  }
  return ok;
}

void ApiHub::Stop() {
#if defined(_WIN32)
  AbortReload();
  impl_->table = 0;
  impl_->quiesced = false;
#endif
  for (std::size_t i = 0; i < impl_->services.size(); ++i) {
    delete impl_->services[i];
  }
  impl_->services.clear();
}

bool ApiHub::Active() const { return !impl_->services.empty(); }

void ApiHub::FillPoll(std::vector<net::PollFd>* pfds) {
#if defined(_WIN32)
  if (impl_->quiesced) return;
#endif
  for (std::size_t i = 0; i < impl_->services.size(); ++i) {
    impl_->services[i]->FillPoll(pfds);
  }
}

void ApiHub::Drive(const std::vector<net::PollFd>& pfds) {
#if defined(_WIN32)
  if (impl_->quiesced) return;
#endif
  if (impl_->services.empty()) {
    return;
  }
  const std::int64_t now = api::MonoMs();
  for (std::size_t i = 0; i < impl_->services.size(); ++i) {
    impl_->services[i]->Drive(pfds, now);
  }
}

int ApiHub::WaitMs() const {
  if (impl_->services.empty()) {
    return -1;
  }
  const std::int64_t now = api::MonoMs();
  int best = -1;
  for (std::size_t i = 0; i < impl_->services.size(); ++i) {
    const int w = impl_->services[i]->WaitMs(now);
    if (w >= 0 && (best < 0 || w < best)) {
      best = w;
    }
  }
  return best;
}

#if defined(_WIN32)
bool ApiHub::PrepareReload(const route::Table& candidate, const ApiStackInfo& info) {
  AbortReload();
  impl_->reload_error.clear();
  if (!candidate.Api().v2ray_listen.empty()) {
    impl_->reload_error = "v2ray_api is not supported by native Windows";
    return false;
  }
#if defined(PCLI_HAS_CLASH_API)
  api::Service* service = impl_->services.empty() ? 0 : impl_->services.front();
  if (service == 0 && candidate.Api().clash_listen.empty()) return true;
  if (service == 0) {
    service = api::NewClashApi(impl_->table, info, false);
    impl_->staged_new = true;
  }
  if (service == 0 || !service->PrepareReload(candidate, info)) {
    if (impl_->staged_new) delete service;
    impl_->staged_new = false;
    impl_->reload_error = "clash_api listener preparation failed: " + candidate.Api().clash_listen;
    return false;
  }
  impl_->staged = service;
  return true;
#else
  if (candidate.Api().clash_listen.empty()) return true;
  impl_->reload_error = "clash_api is not compiled";
  return false;
#endif
}

void ApiHub::UpdateStackInfo(const ApiStackInfo& info) {
  for (std::size_t i = 0; i < impl_->services.size(); ++i) impl_->services[i]->UpdateInfo(info);
}

void ApiHub::CommitReload(const ApiStackInfo& info) {
  if (impl_->staged == 0) return;
  impl_->staged->CommitReload(info);
  if (impl_->staged_new) impl_->services.push_back(impl_->staged);
  impl_->staged = 0;
  impl_->staged_new = false;
  if (impl_->table != 0) ConnTrack::Instance().Enable(impl_->table);
}

void ApiHub::AbortReload() {
  if (impl_->staged != 0) {
    impl_->staged->AbortReload();
    if (impl_->staged_new) delete impl_->staged;
  }
  impl_->staged = 0;
  impl_->staged_new = false;
}

void ApiHub::Quiesce() {
  impl_->quiesced = true;
  for (std::size_t i = 0; i < impl_->services.size(); ++i) impl_->services[i]->Quiesce();
}

void ApiHub::Resume() {
  for (std::size_t i = 0; i < impl_->services.size(); ++i) impl_->services[i]->Resume();
  impl_->quiesced = false;
}

std::string ApiHub::ReloadError() const { return impl_->reload_error; }
#endif

}  // namespace stack
}  // namespace pcli
