#include "pcli/windows/dns.hpp"
#include <windows.h>
#include <objbase.h>
#include <cstdint>
#include <limits>
#include <vector>

namespace pcli {
namespace windows {
namespace {
constexpr DWORD kHandshakeMs = 15000;
constexpr DWORD kStopMs = 30000;
constexpr DWORD kStatusMagic = 0x31475344;  // DSG1
constexpr DWORD kReady = 1;
constexpr DWORD kApplied = 2;
constexpr DWORD kStopped = 3;

class Handle {
 public:
  Handle() = default;
  explicit Handle(HANDLE value) : value_(value) {}
  ~Handle() { Reset(); }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  HANDLE Get() const { return value_; }
  HANDLE Release() {
    HANDLE value = value_;
    value_ = nullptr;
    return value;
  }
  void Reset(HANDLE value = nullptr) {
    if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
    value_ = value;
  }
 private:
  HANDLE value_ = nullptr;
};

class Attributes {
 public:
  ~Attributes() {
    if (list_ != nullptr) DeleteProcThreadAttributeList(list_);
  }
  DWORD Open(HANDLE* handles, SIZE_T count) {
    SIZE_T bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
    if (bytes == 0) return GetLastError();
    storage_.resize(bytes);
    auto* candidate = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
    if (!InitializeProcThreadAttributeList(candidate, 1, 0, &bytes)) return GetLastError();
    list_ = candidate;
    if (!UpdateProcThreadAttribute(list_, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   handles, count * sizeof(HANDLE), nullptr, nullptr))
      return GetLastError();
    return NO_ERROR;
  }
  LPPROC_THREAD_ATTRIBUTE_LIST Get() const { return list_; }
 private:
  std::vector<unsigned char> storage_;
  LPPROC_THREAD_ATTRIBUTE_LIST list_ = nullptr;
};

struct Status {
  DWORD magic;
  DWORD phase;
  DWORD error;
};

struct Channels {
  Handle parent;
  Handle stop;
  Handle activate;
  Handle writer;
  Handle reader;
};

bool Decimal(const char* text, std::uintptr_t maximum, std::uintptr_t* value) {
  if (text == nullptr || *text == '\0') return false;
  std::uintptr_t number = 0;
  for (const char* p = text; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') return false;
    const unsigned digit = static_cast<unsigned>(*p - '0');
    if (number > (maximum - digit) / 10) return false;
    number = number * 10 + digit;
  }
  *value = number;
  return number != 0;
}

bool Ipv4Literal(const std::string& text) {
  std::size_t at = 0;
  for (unsigned part = 0; part < 4; ++part) {
    const std::size_t start = at;
    unsigned value = 0;
    while (at < text.size() && text[at] >= '0' && text[at] <= '9') {
      value = value * 10 + static_cast<unsigned>(text[at++] - '0');
      if (at - start > 3 || value > 255) return false;
    }
    if (at == start || (at - start > 1 && text[start] == '0')) return false;
    if (part != 3 && (at == text.size() || text[at++] != '.')) return false;
  }
  return at == text.size();
}

bool GuidLiteral(const char* text, GUID* guid) {
  if (text == nullptr) return false;
  const std::string input(text);
  if (input.size() != 38 || input.front() != '{' || input.back() != '}') return false;
  for (std::size_t i = 1; i < 37; ++i) {
    const char c = input[i];
    if (i == 9 || i == 14 || i == 19 || i == 24) {
      if (c != '-') return false;
    } else if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') ||
                 (c >= 'a' && c <= 'f'))) return false;
  }
  const std::wstring wide(input.begin(), input.end());
  const GUID empty = {};
  return CLSIDFromString(const_cast<wchar_t*>(wide.c_str()), guid) == S_OK &&
      !IsEqualGUID(*guid, empty);
}

/// 按 Windows CRT 规则转义，路径中的反斜线不能逃逸结尾引号。
std::wstring Quote(const std::wstring& text) {
  std::wstring quoted = L"\"";
  std::size_t slashes = 0;
  for (wchar_t c : text) {
    if (c == L'\\') {
      ++slashes;
      continue;
    }
    quoted.append(slashes * (c == L'"' ? 2 : 1), L'\\');
    if (c == L'"') quoted += L'\\';
    quoted += c;
    slashes = 0;
  }
  quoted.append(slashes * 2, L'\\');
  quoted += L'"';
  return quoted;
}

DWORD MakeChannels(Channels* channels) {
  SECURITY_ATTRIBUTES security = {sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
  HANDLE parent = nullptr;
  if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                       &parent, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, TRUE, 0))
    return GetLastError();
  channels->parent.Reset(parent);
  channels->stop.Reset(CreateEventW(&security, TRUE, FALSE, nullptr));
  if (channels->stop.Get() == nullptr) return GetLastError();
  channels->activate.Reset(CreateEventW(&security, TRUE, FALSE, nullptr));
  if (channels->activate.Get() == nullptr) return GetLastError();
  HANDLE reader = nullptr;
  HANDLE writer = nullptr;
  if (!CreatePipe(&reader, &writer, &security, 0)) return GetLastError();
  channels->reader.Reset(reader);
  channels->writer.Reset(writer);
  if (!SetHandleInformation(reader, HANDLE_FLAG_INHERIT, 0)) return GetLastError();
  return NO_ERROR;
}

DWORD Spawn(Channels* channels, const GUID& interface_id, const std::string& server, Handle* process) {
  std::wstring executable(32768, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, &executable[0],
                                         static_cast<DWORD>(executable.size()));
  if (length == 0) return GetLastError();
  if (length >= executable.size()) return ERROR_INSUFFICIENT_BUFFER;
  executable.resize(length);
  HANDLE inherited[] = {channels->parent.Get(), channels->stop.Get(),
                        channels->activate.Get(), channels->writer.Get()};
  Attributes attributes;
  DWORD error = attributes.Open(inherited, 4);
  if (error != NO_ERROR) return error;
  std::wstring command = Quote(executable) + L" --internal-dns-guard";
  for (HANDLE handle : inherited)
    command += L" " + std::to_wstring(reinterpret_cast<std::uintptr_t>(handle));
  wchar_t identity[39] = {};
  if (StringFromGUID2(interface_id, identity, 39) != 39) return ERROR_INVALID_PARAMETER;
  command += L" " + std::wstring(identity) + L" " + std::wstring(server.begin(), server.end());
  if (command.size() >= 32767) return ERROR_FILENAME_EXCED_RANGE;
  STARTUPINFOEXW startup = {};
  startup.StartupInfo.cb = sizeof(startup);
  startup.lpAttributeList = attributes.Get();
  PROCESS_INFORMATION child = {};
  if (!CreateProcessW(executable.c_str(), &command[0], nullptr, nullptr, TRUE,
                      CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                      nullptr, nullptr, &startup.StartupInfo, &child))
    return GetLastError();
  process->Reset(child.hProcess);
  Handle thread(child.hThread);
  return NO_ERROR;
}

DWORD ReadAvailable(HANDLE pipe, Status* status, bool* available) {
  *available = false;
  DWORD bytes = 0;
  if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &bytes, nullptr)) return GetLastError();
  if (bytes == 0) return NO_ERROR;
  if (bytes < sizeof(Status)) return NO_ERROR;
  DWORD received = 0;
  if (!ReadFile(pipe, status, sizeof(*status), &received, nullptr)) return GetLastError();
  if (received != sizeof(*status) || status->magic != kStatusMagic ||
      status->phase < kReady || status->phase > kStopped) return ERROR_INVALID_DATA;
  *available = true;
  return NO_ERROR;
}

DWORD ChildFailure(HANDLE process) {
  DWORD exit = NO_ERROR;
  if (!GetExitCodeProcess(process, &exit)) return GetLastError();
  return exit == NO_ERROR || exit == STILL_ACTIVE ? ERROR_PROCESS_ABORTED : exit;
}

DWORD AwaitStatus(HANDLE process, HANDLE pipe, DWORD phase) {
  const ULONGLONG deadline = GetTickCount64() + kHandshakeMs;
  for (;;) {
    Status status = {};
    bool available = false;
    const DWORD error = ReadAvailable(pipe, &status, &available);
    if (error == NO_ERROR && available)
      return status.phase == phase ? status.error : ERROR_INVALID_DATA;
    if (error != NO_ERROR && error != ERROR_BROKEN_PIPE) return error;
    const DWORD state = WaitForSingleObject(process, 0);
    if (state == WAIT_OBJECT_0) {
      // 子进程可能恰在首次窥视后写入最后一条状态，再退出。
      bool final_available = false;
      const DWORD final = ReadAvailable(pipe, &status, &final_available);
      if (final == NO_ERROR && final_available)
        return status.phase == phase ? status.error : ERROR_INVALID_DATA;
      return ChildFailure(process);
    }
    if (state == WAIT_FAILED) return GetLastError();
    if (error != NO_ERROR) return error;
    if (GetTickCount64() >= deadline) return ERROR_TIMEOUT;
    const DWORD wait = WaitForSingleObject(process, 20);
    if (wait == WAIT_FAILED) return GetLastError();
  }
}

bool Report(HANDLE pipe, DWORD phase, DWORD error) {
  const Status status = {kStatusMagic, phase, error};
  DWORD written = 0;
  return WriteFile(pipe, &status, sizeof(status), &written, nullptr) && written == sizeof(status);
}

/// 仅查询内核对象类型，不通过 SetEvent/ResetEvent 改写已到达的停止信号。
DWORD CheckObjectType(HANDLE handle, const wchar_t* expected) {
  using QueryObject = LONG (WINAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
  static const auto query = reinterpret_cast<QueryObject>(
      GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
  if (query == nullptr) return ERROR_PROC_NOT_FOUND;
  struct TypeName {
    USHORT length;
    USHORT maximum;
    PWSTR buffer;
  };
  alignas(void*) unsigned char storage[4096] = {};
  ULONG bytes = 0;
  // ObjectTypeInformation 的首字段为 UNICODE_STRING，后续字段不依赖 SDK。
  if (query(handle, 2, storage, sizeof(storage), &bytes) < 0)
    return ERROR_INVALID_HANDLE;
  const auto* type = reinterpret_cast<const TypeName*>(storage);
  const std::size_t length = std::char_traits<wchar_t>::length(expected);
  const std::uintptr_t start = reinterpret_cast<std::uintptr_t>(storage);
  const std::uintptr_t name = reinterpret_cast<std::uintptr_t>(type->buffer);
  if (type->length != length * sizeof(wchar_t) || name < start ||
      name > start + sizeof(storage) - type->length ||
      std::char_traits<wchar_t>::compare(type->buffer, expected, length) != 0)
    return ERROR_INVALID_HANDLE;
  return NO_ERROR;
}

DWORD ParseChild(int argc, char** argv, Channels* channels, GUID* interface_id,
                 std::string* server) {
  if (argc != 8 || argv == nullptr || argv[1] == nullptr ||
      std::string(argv[1]) != "--internal-dns-guard") return ERROR_INVALID_PARAMETER;
  HANDLE handles[4] = {};
  for (unsigned i = 0; i < 4; ++i) {
    std::uintptr_t value = 0;
    if (!Decimal(argv[i + 2], (std::numeric_limits<std::uintptr_t>::max)(), &value) ||
        value == (std::numeric_limits<std::uintptr_t>::max)()) return ERROR_INVALID_HANDLE;
    handles[i] = reinterpret_cast<HANDLE>(value);
    DWORD flags = 0;
    if (!GetHandleInformation(handles[i], &flags) || !(flags & HANDLE_FLAG_INHERIT))
      return ERROR_INVALID_HANDLE;
    for (unsigned j = 0; j < i; ++j)
      if (handles[i] == handles[j]) return ERROR_INVALID_HANDLE;
  }
  const DWORD parent_id = GetProcessId(handles[0]);
  if (parent_id == 0 || parent_id == GetCurrentProcessId() ||
      GetFileType(handles[3]) != FILE_TYPE_PIPE) return ERROR_INVALID_HANDLE;
  const wchar_t* types[] = {L"Process", L"Event", L"Event", L"File"};
  for (unsigned i = 0; i < 4; ++i) {
    const DWORD error = CheckObjectType(handles[i], types[i]);
    if (error != NO_ERROR) return error;
  }
  for (unsigned i = 0; i < 3; ++i)
    if (WaitForSingleObject(handles[i], 0) == WAIT_FAILED) return ERROR_INVALID_HANDLE;
  if (!GuidLiteral(argv[6], interface_id) ||
      argv[7] == nullptr || !Ipv4Literal(argv[7])) return ERROR_INVALID_PARAMETER;
  channels->parent.Reset(handles[0]);
  channels->stop.Reset(handles[1]);
  channels->activate.Reset(handles[2]);
  channels->writer.Reset(handles[3]);
  *server = argv[7];
  return NO_ERROR;
}

/// 父进程与停止信号优先于激活；激活后的退出交给独立事务回滚。
DWORD Serve(Channels* channels, const GUID& interface_id, const std::string& server) {
  DnsTransaction transaction;
  DWORD error = transaction.Open();
  if (!Report(channels->writer.Get(), kReady, error)) {
    if (error != NO_ERROR) return error;
    const DWORD restore = transaction.Rollback();
    return restore != NO_ERROR ? restore : ERROR_BROKEN_PIPE;
  }
  if (error != NO_ERROR) {
    Report(channels->writer.Get(), kStopped, error);
    return error;
  }
  HANDLE waits[] = {channels->parent.Get(), channels->stop.Get(), channels->activate.Get()};
  DWORD wait = WaitForMultipleObjects(3, waits, FALSE, INFINITE);
  DWORD operation = NO_ERROR;
  if (wait == WAIT_OBJECT_0 + 2) {
    // 再检查退出信号，缩小激活与父进程死亡同时发生的窗口。
    wait = WaitForMultipleObjects(2, waits, FALSE, 0);
    if (wait == WAIT_TIMEOUT) {
      operation = transaction.Apply(interface_id, server);
      if (!Report(channels->writer.Get(), kApplied, operation) && operation == NO_ERROR)
        operation = ERROR_BROKEN_PIPE;
      if (operation == NO_ERROR) {
        wait = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wait == WAIT_FAILED) operation = GetLastError();
      }
    } else if (wait == WAIT_FAILED) {
      operation = GetLastError();
    }
  } else if (wait == WAIT_FAILED) {
    operation = GetLastError();
  }
  error = transaction.Rollback();
  const DWORD result = error != NO_ERROR ? error : operation;
  Report(channels->writer.Get(), kStopped, result);
  return result;
}
}  // namespace

struct DnsGuard::Impl {
  Handle process;
  Handle stop;
  Handle activate;
  Handle reader;
  bool prepared = false;
  bool activated = false;
  DWORD result = NO_ERROR;

  DWORD Reap() {
    DWORD exit = NO_ERROR;
    DWORD error = GetExitCodeProcess(process.Get(), &exit) ? NO_ERROR : GetLastError();
    bool stopped = false;
    DWORD reported = NO_ERROR;
    for (;;) {
      Status status = {};
      bool available = false;
      const DWORD read = ReadAvailable(reader.Get(), &status, &available);
      if (read != NO_ERROR || !available) break;
      if (status.phase == kStopped) {
        stopped = true;
        reported = status.error;
      }
    }
    if (!stopped) {
      // 只有确认子进程死亡后才争用 DNS 锁；超时仍存活时绝不并发恢复。
      const DWORD recovery = RecoverDns();
      if (recovery != NO_ERROR) error = recovery;
      else if (error == NO_ERROR) error = exit == NO_ERROR ? ERROR_PROCESS_ABORTED : exit;
    } else if (error == NO_ERROR) {
      error = reported != NO_ERROR ? reported : exit;
    }
    process.Reset();
    stop.Reset();
    activate.Reset();
    reader.Reset();
    prepared = false;
    activated = false;
    if (result == NO_ERROR) result = error;
    return result;
  }
};

DnsGuard::DnsGuard() = default;
DnsGuard::~DnsGuard() { Close(); }

DWORD DnsGuard::Prepare(const GUID& interface_id, const std::string& server) {
  if (!impl_) impl_.reset(new Impl);
  if (impl_->process.Get() != nullptr) return ERROR_ALREADY_EXISTS;
  if (impl_->result != NO_ERROR) return impl_->result;
  const GUID empty = {};
  if (IsEqualGUID(interface_id, empty) || !Ipv4Literal(server)) return ERROR_INVALID_PARAMETER;
  Channels channels;
  DWORD error = MakeChannels(&channels);
  if (error != NO_ERROR) return error;
  error = Spawn(&channels, interface_id, server, &impl_->process);
  if (error != NO_ERROR) return error;
  impl_->stop.Reset(channels.stop.Release());
  impl_->activate.Reset(channels.activate.Release());
  impl_->reader.Reset(channels.reader.Release());
  // 父侧必须立即关闭写端，否则无法观察子进程关闭管道。
  channels.writer.Reset();
  channels.parent.Reset();
  error = AwaitStatus(impl_->process.Get(), impl_->reader.Get(), kReady);
  if (error == NO_ERROR) {
    impl_->prepared = true;
    return NO_ERROR;
  }
  const DWORD cleanup = Close();
  return cleanup != NO_ERROR ? cleanup : error;
}

DWORD DnsGuard::Activate() {
  if (!impl_) return ERROR_INVALID_STATE;
  if (impl_->result != NO_ERROR) return impl_->result;
  if (!impl_->prepared || impl_->process.Get() == nullptr) return ERROR_INVALID_STATE;
  if (impl_->activated) return ERROR_ALREADY_EXISTS;
  DWORD error = NO_ERROR;
  if (!SetEvent(impl_->activate.Get())) error = GetLastError();
  else error = AwaitStatus(impl_->process.Get(), impl_->reader.Get(), kApplied);
  if (error == NO_ERROR) {
    impl_->activated = true;
    return NO_ERROR;
  }
  const DWORD cleanup = Close();
  return cleanup != NO_ERROR ? cleanup : error;
}

DWORD DnsGuard::Close() {
  if (!impl_) return NO_ERROR;
  if (impl_->process.Get() == nullptr) return impl_->result;
  const DWORD signal = SetEvent(impl_->stop.Get()) ? NO_ERROR : GetLastError();
  if (impl_->result == NO_ERROR) impl_->result = signal;
  const DWORD wait = WaitForSingleObject(impl_->process.Get(), kStopMs);
  if (wait == WAIT_TIMEOUT) {
    // 保留仍在执行系统调用的守护进程；它最终观察停止或真实父进程退出。
    if (impl_->result == NO_ERROR) impl_->result = ERROR_TIMEOUT;
    return impl_->result;
  }
  if (wait == WAIT_FAILED) {
    if (impl_->result == NO_ERROR) impl_->result = GetLastError();
    return impl_->result;
  }
  const DWORD error = impl_->Reap();
  return error != NO_ERROR ? error : signal;
}

HANDLE DnsGuard::Process() const { return impl_ ? impl_->process.Get() : nullptr; }

int RunDnsGuard(int argc, char** argv) {
  Channels channels;
  GUID interface_id = {};
  std::string server;
  const DWORD error = ParseChild(argc, argv, &channels, &interface_id, &server);
  return static_cast<int>(error != NO_ERROR ? error : Serve(&channels, interface_id, server));
}

}  // namespace windows
}  // namespace pcli
