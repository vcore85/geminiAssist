#pragma once

#include "pcli/log.hpp"
#include "pcli/route/table.hpp"
#include "pcli/stack/api_hub.hpp"
#include "pcli/stack/hot_converge.hpp"
#include "pcli/stack/stop.hpp"
#include "pcli/stack/urltest.hpp"
#include "pcli/windows/tun_runtime.hpp"
#include "wait.hpp"
#include <sddl.h>
#include <iostream>

namespace pcli {
namespace windows {

inline std::wstring ReloadEventName(DWORD pid) {
  return L"Local\\pcli-reload-" + std::to_wstring(pid);
}

inline void FillOwnerWake(std::vector<net::PollFd>* sockets) {
  if (stack::StopWakeFd() == net::kInvalidSocket) return;
  net::PollFd wake = {};
  wake.fd = stack::StopWakeFd();
  wake.events = POLLIN;
  sockets->push_back(wake);
}

/// Protected DACL: only this process user, SYSTEM and administrators may signal it.
class ReloadEvent {
 public:
  ~ReloadEvent() { if (event_ != nullptr) CloseHandle(event_); }
  DWORD Open() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return GetLastError();
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<unsigned char> storage(size);
    const BOOL read = GetTokenInformation(token, TokenUser, storage.data(), size, &size);
    const DWORD token_error = read ? NO_ERROR : GetLastError();
    CloseHandle(token);
    if (!read) return token_error;
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &sid))
      return GetLastError();
    const std::wstring acl =
        L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + std::wstring(sid) + L")S:(ML;;NW;;;ME)";
    LocalFree(sid);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) return GetLastError();
    SECURITY_ATTRIBUTES security = {sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    SetLastError(NO_ERROR);
    event_ = CreateEventW(&security, FALSE, FALSE, ReloadEventName(GetCurrentProcessId()).c_str());
    const DWORD created = GetLastError();
    const DWORD error = event_ == nullptr || created == ERROR_ALREADY_EXISTS ? created : NO_ERROR;
    if (error != NO_ERROR && event_ != nullptr) { CloseHandle(event_); event_ = nullptr; }
    LocalFree(descriptor);
    return error;
  }
  bool Consume() const { return event_ != nullptr && WaitForSingleObject(event_, 0) == WAIT_OBJECT_0; }
 private:
  HANDLE event_ = nullptr;
};

inline int SignalReload(const char* text) {
  DWORD pid = 0;
  if (*text == '\0') return 2;
  for (const char* p = text; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9' || pid > (MAXDWORD - static_cast<DWORD>(*p - '0')) / 10) return 2;
    pid = pid * 10 + static_cast<DWORD>(*p - '0');
  }
  if (pid == 0) return 2;
  HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, ReloadEventName(pid).c_str());
  if (event == nullptr) {
    std::cerr << "open reload event failed error=" << GetLastError() << "\n";
    return 1;
  }
  const BOOL signaled = SetEvent(event);
  const DWORD error = signaled ? NO_ERROR : GetLastError();
  CloseHandle(event);
  if (!signaled) std::cerr << "signal reload event failed error=" << error << "\n";
  return signaled ? 0 : 1;
}

inline stack::ApiStackInfo StackInfo(const route::Table& table, const std::string& tun) {
  stack::ApiStackInfo info;
  info.stack = tun.empty() ? "mini_userspace" : "netstack";
  info.tun = tun;
  info.workers = 1;
  info.mixed_port = table.MixedListenPort();
  info.mixed_host = table.MixedListenHost();
  return info;
}

inline bool SameTunOptions(const TunOptions& a, const TunOptions& b) {
  return a.name == b.name && a.address == b.address && a.target == b.target &&
      a.auto_route == b.auto_route && a.egress == b.egress && a.egress_guid == b.egress_guid &&
      a.dns_server == b.dns_server;
}

/// Owner-only coordinator. A staged candidate never changes the live table on the worker.
class ReloadControl {
 public:
  ReloadControl(route::Table* table, const TunOptions* base)
      : table_(table), tun_(base != nullptr), api_(stack::ApiHub::Instance()) {
    if (base != nullptr) base_ = *base;
  }
  ~ReloadControl() { stack::StopUrltestProbes(); api_.Stop(); }
  bool Open(const TunOptions& options) {
    options_ = options;
    const DWORD error = event_.Open();
    if (error != NO_ERROR) {
      std::cerr << "create protected reload event failed error=" << error << "\n";
      return false;
    }
    api_.Start(table_, Info(*table_, options_));
    stack::SetUrltestEgress(egress_);
    if (!tun_ || !egress_.empty()) stack::StartUrltestProbes(table_);
    return true;
  }
  bool Poll() {
    if (event_.Consume() || stack::ConsumeReload()) table_->StartHotReload(true);
    if (pending_) return true;
    if (!table_->TakeReloadCandidate(&candidate_)) return false;
    if (!candidate_.table) { table_->CompleteReload(candidate_.result); return false; }
    std::string error;
    next_ = options_;
    if (!ConfigCapabilities(*candidate_.table, tun_)) error = "candidate has unsupported Windows capabilities";
    else if (tun_) EffectiveTunOptions(*candidate_.table, base_, &next_, &error);
    if (!error.empty()) { Reject(error); return false; }
    if (recovery_ || (tun_ && !SameTunOptions(options_, next_)) ||
        !table_->ReloadRestartReason(*candidate_.table).empty()) {
      candidate_.force_restart = true;
    }
    if (!candidate_.force_restart) {
      candidate_.result = table_->CommitReloadCandidate(&candidate_);
      if (candidate_.result.mode != "failed") {
        stack::ConvergeConfig(table_, &seen_, nullptr, nullptr, nullptr);
        if (!tun_ || !egress_.empty()) stack::StartUrltestProbes(table_);
      }
      table_->CompleteReload(candidate_.result);
      candidate_.table.reset();
      return false;
    }
    if (!candidate_.table->PrepareChains()) {
      Reject("candidate chain relay bind failed");
      return false;
    }
    if (!api_.PrepareReload(*candidate_.table, Info(*candidate_.table, next_))) {
      Reject("prepare management API: " + api_.ReloadError());
      return false;
    }
    api_.Quiesce();
    candidate_.result = table_->CommitReloadCandidate(&candidate_);
    pending_ = true;
    return true;
  }
  void Exchange() {
    stack::StopUrltestProbes();
    table_->ExchangeConfiguration(candidate_.table.get());
    exchanged_ = !exchanged_;
  }
  void Accept() {
    options_ = next_;
    log::Level level = log::kInfo;
    log::ParseLevel(table_->LogLevel(), &level);
    log::SetConfigLevel(level);
    api_.CommitReload(Info(*table_, options_));
    api_.Resume();
    if (!tun_ || !egress_.empty()) stack::StartUrltestProbes(table_);
    candidate_.result.mode = "restart";
    table_->CompleteReload(candidate_.result);
    candidate_.table.reset();
    pending_ = false;
    exchanged_ = false;
  }
  void Reject(const std::string& reason) {
    if (exchanged_) Exchange();
    api_.AbortReload();
    api_.UpdateStackInfo(Info(*table_, options_));
    api_.Resume();
    candidate_.result.mode = "failed";
    candidate_.result.reason = reason;
    std::cerr << "Windows reload failed: " << reason << "\n";
    table_->CompleteReload(candidate_.result);
    candidate_.table.reset();
    pending_ = false;
  }
  void RequireRebuild(bool required) { recovery_ = required; }
  void SetEgress(const std::string& egress, bool publish = true) {
    if (egress_ == egress) return;
    egress_ = egress;
    if (tun_) stack::StopUrltestProbes();
    stack::SetUrltestEgress(egress);
    if (tun_ && !egress.empty()) stack::StartUrltestProbes(table_);
    if (publish) api_.UpdateStackInfo(Info(*table_, options_));
  }
  bool WaitApi(HANDLE stop, HANDLE network, DWORD timeout) {
    sockets_.clear();
    api_.FillPoll(&sockets_);
    FillOwnerWake(&sockets_);
    int wait = static_cast<int>(timeout);
    api_.ClampWait(&wait);
    if (!wait_.Wait(&sockets_, nullptr, stop, static_cast<DWORD>(wait), network)) {
      std::cerr << "Windows offline API wait failed Win32=" << GetLastError()
                << " WSA=" << net::LastSocketError() << "\n";
      return false;
    }
    stack::DrainStopWake();
    api_.Drive(sockets_);
    return true;
  }
  const TunOptions& NextOptions() const { return next_; }
  stack::ApiHub& Api() { return api_; }
 private:
  stack::ApiStackInfo Info(const route::Table& table, const TunOptions& options) const {
    stack::ApiStackInfo info = StackInfo(table, tun_ ? options.name : std::string());
    info.egress = egress_;
    return info;
  }
  route::Table* table_;
  bool tun_;
  TunOptions base_;
  TunOptions options_;
  TunOptions next_;
  std::string egress_;
  route::Table::ReloadCandidate candidate_;
  stack::ApiHub& api_;
  ReloadEvent event_;
  bool pending_ = false;
  bool exchanged_ = false;
  bool recovery_ = false;
  std::uint32_t seen_ = 0;
  NetworkWait wait_;
  std::vector<net::PollFd> sockets_;
};

}  // namespace windows
}  // namespace pcli
