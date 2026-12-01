#include "pcli_ios.h"
#include "profile.hpp"

#include "pcli/net/socket.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/stop.hpp"
#include "pcli/stack/urltest.hpp"
#include "pcli/version.hpp"

#include <openssl/ssl.h>
#include <signal.h>
#include <sys/stat.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <system_error>
#include <vector>

namespace {
namespace stack = pcli::stack;
struct Paths { std::string config; std::string ca; };
struct Core {
  std::mutex lifecycle;
  stack::ThreadHandle worker;
  bool joinable = false;
  std::atomic<int> running{0};
  std::atomic<int> ready{0};
};
Core core;

int FileError(const char* path) {
  if (!path || !*path) return EINVAL;
  struct stat st = {};
  if (::stat(path, &st) != 0) return errno;
  if (!S_ISREG(st.st_mode) || st.st_size == 0) return EINVAL;
  if (st.st_size > 4 * 1024 * 1024) return EFBIG;
  return 0;
}

bool LoadTrust(const std::string& ca) {
  // Do not read an external openssl.cnf from the host process environment.
  if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1) return false;
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
  return ctx && SSL_CTX_load_verify_locations(ctx.get(), ca.c_str(), nullptr) == 1;
}

struct StopProbes {
  ~StopProbes() {
    core.ready.store(0);
    stack::StopUrltestProbes();  // joins before MixedInbound and Table are destroyed
  }
};

int Run(const Paths& paths) {
  pcli::route::Table table;
  if (stack::StopRequested()) return 0;
  if (const int err = FileError(paths.ca.c_str())) return -err;
  if (!LoadTrust(paths.ca)) return -EINVAL;
  ga::ca_file = paths.ca;
  ga::profile_error = nullptr;
  if (!table.LoadFile(paths.config, true)) return -EINVAL;
  if (stack::StopRequested()) return 0;
  if (table.MixedListenHost() != "127.0.0.1" || table.MixedListenPort() < 1 ||
      !table.MixedExtras().empty() || table.DnsListenPort() >= 0 || !table.DebugListen().empty())
    return -EINVAL;
  if (!table.PrepareChains()) return -EINVAL;
  stack::MixedInbound mixed;
  errno = 0;
  if (!mixed.Open(&table) || !mixed.Active()) return errno ? -errno : -EIO;
  if (stack::StopRequested()) return 0;
  StopProbes stop_probes;
  stack::StartUrltestProbes(&table);
  core.ready.store(1);

  std::vector<pcli::net::PollFd> fds;
  while (!stack::StopRequested()) {
    fds.clear();
    mixed.FillPoll(&fds);
    const int wait = mixed.WaitMs();
    const int polled = pcli::net::Poll(fds.data(), fds.size(), wait < 0 ? 200 : std::min(wait, 200));
    if (polled < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (!stack::StopRequested()) mixed.Dispatch(fds);
  }
  return 0;
}

void* Worker(void* input) noexcept {
  std::unique_ptr<Paths> paths(static_cast<Paths*>(input));
#if !defined(__APPLE__)
  // OpenSSL's socket BIO can write without MSG_NOSIGNAL. Do not change the
  // app's process-wide signal handler; child resolver/probe threads inherit it.
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGPIPE);
  pthread_sigmask(SIG_BLOCK, &mask, nullptr);
#endif
  int result = 0;
  try {
    result = Run(*paths);
  } catch (const std::bad_alloc&) {
    result = -ENOMEM;
  } catch (...) {
    result = -EIO;
  }
  ga::ca_file.clear();
  ga::proxy_username.clear();
  ga::proxy_password.clear();
  core.ready.store(stack::StopRequested() ? 0 : result);
  core.running.store(0);
  return nullptr;
}

char* CopyDiagnostic(const char* message) {
  const auto bytes = std::strlen(message) + 1;
  char* copy = static_cast<char*>(std::malloc(bytes));
  if (copy) std::memcpy(copy, message, bytes);
  return copy;
}

struct CheckScope {
  CheckScope() { ga::checking = true; ga::profile_error = nullptr; }
  ~CheckScope() { ga::checking = false; ga::profile_error = nullptr; }
};
}  // namespace

const char* ga_pcli_version(void) { return pcli::kVersionString; }
const char* ga_pcli_capabilities(void) {
  return R"(["mixed","direct","reject","vless","trojan","vmess","ss2022","socks5","http","anytls","tcp","tls","ws","grpc","vision","selector","urltest","balancer"])";
}

int ga_pcli_start(const char* config_path, const char* ca_file) {
  try {
    std::lock_guard<std::mutex> lock(core.lifecycle);
    if (core.running.load()) return -EBUSY;
    if (core.joinable) {
      stack::JoinThread(&core.worker);
      core.joinable = false;
    }
    core.ready.store(0);
    if (const int err = FileError(config_path)) return -err;
    if (const int err = FileError(ca_file)) return -err;
    std::unique_ptr<Paths> paths(new Paths{config_path, ca_file});
    stack::ResetStop();
    core.running.store(1);
    // Release ownership before spawning: the worker may finish before return.
    Paths* args = paths.release();
    const int rc = stack::SpawnThread(&core.worker, Worker, args);
    if (rc != 0) {
      delete args;
      core.running.store(0);
      return -rc;
    }
    core.joinable = true;
    return 0;
  } catch (const std::bad_alloc&) { return -ENOMEM; }
    catch (...) { return -EIO; }
}

int ga_pcli_ready(void) { return stack::StopRequested() ? 0 : core.ready.load(); }
int ga_pcli_running(void) { return core.running.load(); }
void ga_pcli_request_stop(void) { stack::RequestStop(); }

int ga_pcli_stop(void) {
  try {
    std::lock_guard<std::mutex> lock(core.lifecycle);
    if (core.joinable) {
      stack::RequestStop();
      stack::JoinThread(&core.worker);
      core.joinable = false;
    }
    core.ready.store(0);
    stack::ResetStop();
    return 0;
  } catch (...) { return -EIO; }
}

char* ga_pcli_check(const char* config_path) {
  try {
    std::lock_guard<std::mutex> lock(core.lifecycle);
    if (core.running.load()) return CopyDiagnostic("Stop the native core before checking a configuration");
    if (FileError(config_path)) return CopyDiagnostic("Cannot read the configuration file");
    CheckScope check;
    pcli::route::Table table;
    if (!table.LoadFile(config_path, true))
      return CopyDiagnostic(ga::profile_error ? ga::profile_error : "Invalid pcli configuration");
    return CopyDiagnostic("");
  } catch (const std::bad_alloc&) { return nullptr; }
    catch (...) { return CopyDiagnostic("Native configuration check failed"); }
}

void ga_pcli_free(char* text) { std::free(text); }
