#include "pcli/windows/dns.hpp"
#include "pcli/windows/network.hpp"
#include "dns_store.hpp"

#include <iphlpapi.h>
#include <netioapi.h>
#include <algorithm>
#include <cwchar>
#include <iostream>
#include <utility>
#include <vector>

namespace pcli {
namespace windows {
namespace dns_detail {
namespace {

bool ParseAddress(const std::wstring& text, std::wstring* normalized) {
  if (text.empty() || text.size() > 15) return false;
  unsigned octets[4] = {};
  std::size_t position = 0;
  for (unsigned part = 0; part != 4; ++part) {
    const std::size_t start = position;
    unsigned value = 0;
    while (position != text.size() && text[position] >= L'0' && text[position] <= L'9') {
      value = value * 10 + static_cast<unsigned>(text[position++] - L'0');
      if (value > 255 || position - start > 3) return false;
    }
    if (position == start || (position - start > 1 && text[start] == L'0')) return false;
    octets[part] = value;
    if (part != 3) {
      if (position == text.size() || text[position++] != L'.') return false;
    }
  }
  if (position != text.size()) return false;
  wchar_t buffer[16] = {};
  std::swprintf(buffer, 16, L"%u.%u.%u.%u", octets[0], octets[1], octets[2], octets[3]);
  *normalized = buffer;
  return true;
}

bool Separator(wchar_t character) {
  return character == L',' || character == L' ';
}

}  // namespace

bool NormalizeServers(const std::wstring& input, std::wstring* normalized) {
  normalized->clear();
  if (input.size() > 4096) return false;
  std::size_t position = 0;
  while (position != input.size() && input[position] == L' ') ++position;
  if (position == input.size()) return true;
  while (position != input.size()) {
    const std::size_t start = position;
    while (position != input.size() && !Separator(input[position])) ++position;
    std::wstring address;
    if (!ParseAddress(input.substr(start, position - start), &address)) return false;
    if (!normalized->empty()) normalized->push_back(L',');
    normalized->append(address);
    while (position != input.size() && input[position] == L' ') ++position;
    if (position != input.size() && input[position] == L',') {
      ++position;
      while (position != input.size() && input[position] == L' ') ++position;
      if (position == input.size()) return false;
    }
  }
  return !normalized->empty();
}

}  // namespace dns_detail
namespace {

using dns_detail::Handle;
using dns_detail::Record;

// 本地定义 v1 ABI，避免依赖新版 SDK；仅启用 IPv4 NameServer 标志。
struct DnsSettingsV1 {
  ULONG Version;
  ULONG64 Flags;
  PWSTR Domain;
  PWSTR NameServer;
  PWSTR SearchList;
  ULONG RegistrationEnabled;
  ULONG RegisterAdapterName;
  ULONG EnableLLMNR;
  ULONG QueryAdapterName;
  PWSTR ProfileNameServer;
};
using SetDns = DWORD (WINAPI*)(GUID, const DnsSettingsV1*);
using GetDns = DWORD (WINAPI*)(GUID, DnsSettingsV1*);
using FreeDns = void (WINAPI*)(DnsSettingsV1*);

// 换网后旧日记已不再控制当前 DNS。只在本文件内使用，不传给调用方。
constexpr DWORD kStaleDnsJournal = 0xE1001306;
constexpr ULONG64 kDnsNameServerFlag = 0x2;

struct ApiDnsRaw {
  bool supported = false;
  std::wstring name_server;
  std::wstring profile_name_server;
};

class DnsApi {
 public:
  ~DnsApi() { if (module_ != nullptr) FreeLibrary(module_); }
  DWORD Open() {
    if (set_ != nullptr) return NO_ERROR;
    if (module_ != nullptr) return ERROR_NOT_SUPPORTED;
    wchar_t directory[MAX_PATH + 1] = {};
    const UINT length = GetSystemDirectoryW(directory, MAX_PATH + 1);
    if (length == 0) return GetLastError();
    if (length > MAX_PATH) return ERROR_INSUFFICIENT_BUFFER;
    const std::wstring path = std::wstring(directory, length) + L"\\iphlpapi.dll";
    module_ = LoadLibraryExW(path.c_str(), nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module_ == nullptr) return GetLastError();
    set_ = reinterpret_cast<SetDns>(GetProcAddress(module_, "SetInterfaceDnsSettings"));
    get_ = reinterpret_cast<GetDns>(GetProcAddress(module_, "GetInterfaceDnsSettings"));
    free_ = reinterpret_cast<FreeDns>(GetProcAddress(module_, "FreeInterfaceDnsSettings"));
    if (free_ == nullptr)
      free_ = reinterpret_cast<FreeDns>(GetProcAddress(module_, "FreeDnsInterfaceSettings"));
    return set_ != nullptr ? NO_ERROR : ERROR_NOT_SUPPORTED;
  }
  DWORD Set(const GUID& guid, const std::wstring& servers) {
    DWORD error = Open();
    if (error != NO_ERROR) return error;
    DnsSettingsV1 settings = {};
    settings.Version = 1;
    settings.Flags = kDnsNameServerFlag;
    settings.NameServer = const_cast<wchar_t*>(servers.c_str());
    return set_(guid, &settings);
  }
  // 设置界面看到的是这个 API，不一定等于注册表 NameServer。
  // 按 MSDN 规范，调用 GetInterfaceDnsSettings 时只填 Version，Flags 必须为 0（IPv4）。
  DWORD Read(const GUID& guid, ApiDnsRaw* out) {
    *out = ApiDnsRaw();
    DWORD error = Open();
    if (error != NO_ERROR) return error;
    if (get_ == nullptr || free_ == nullptr) return ERROR_NOT_SUPPORTED;
    out->supported = true;
    DnsSettingsV1 settings = {};
    settings.Version = 1;
    settings.Flags = 0;
    error = get_(guid, &settings);
    if (error != NO_ERROR) return error;
    if (settings.NameServer != nullptr) out->name_server = settings.NameServer;
    if (settings.ProfileNameServer != nullptr)
      out->profile_name_server = settings.ProfileNameServer;
    free_(&settings);
    return NO_ERROR;
  }
 private:
  HMODULE module_ = nullptr;
  SetDns set_ = nullptr;
  GetDns get_ = nullptr;
  FreeDns free_ = nullptr;
};

class RegistryKey {
 public:
  ~RegistryKey() { if (value_ != nullptr) RegCloseKey(value_); }
  HKEY* Address() { return &value_; }
  HKEY Get() const { return value_; }
 private:
  HKEY value_ = nullptr;
};

struct StaticSetting {
  bool present = false;
  std::wstring text;
  std::wstring normalized;
};

DWORD InterfaceKey(const GUID& guid, REGSAM access, RegistryKey* key) {
  wchar_t name[39] = {};
  const int length = std::swprintf(name, 39,
      L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
      guid.Data1, guid.Data2, guid.Data3, guid.Data4[0], guid.Data4[1],
      guid.Data4[2], guid.Data4[3], guid.Data4[4], guid.Data4[5],
      guid.Data4[6], guid.Data4[7]);
  if (length != 38) return ERROR_INVALID_DATA;
  const std::wstring path =
      L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" +
      std::wstring(name);
  // HKLM\SYSTEM 不受 WOW64 重定向影响；键不存在绝不当成 DHCP。
  return RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, access, key->Address());
}

DWORD ReadStatic(HKEY key, StaticSetting* setting) {
  DWORD type = 0;
  DWORD size = 0;
  LONG error = RegQueryValueExW(key, L"NameServer", nullptr, &type, nullptr, &size);
  *setting = StaticSetting();
  if (error == ERROR_FILE_NOT_FOUND) return NO_ERROR;
  if (error != ERROR_SUCCESS) return static_cast<DWORD>(error);
  if (type != REG_SZ || size > 8194 || size % sizeof(wchar_t) != 0)
    return ERROR_INVALID_DATA;
  // Windows may store an empty DHCP NameServer as a zero-byte REG_SZ.
  if (size == 0) {
    setting->present = true;
    return NO_ERROR;
  }
  std::vector<wchar_t> text(size / sizeof(wchar_t));
  const DWORD expected = size;
  error = RegQueryValueExW(key, L"NameServer", nullptr, &type,
                           reinterpret_cast<BYTE*>(text.data()), &size);
  if (error != ERROR_SUCCESS) return static_cast<DWORD>(error);
  if (type != REG_SZ || size != expected || text.back() != L'\0' ||
      std::find(text.begin(), text.end() - 1, L'\0') != text.end() - 1)
    return ERROR_INVALID_DATA;
  setting->present = true;
  setting->text.assign(text.data(), text.size() - 1);
  return dns_detail::NormalizeServers(setting->text, &setting->normalized) ?
      NO_ERROR : ERROR_INVALID_DATA;
}

DWORD Snapshot(const GUID& guid, StaticSetting* setting) {
  RegistryKey key;
  DWORD error = InterfaceKey(guid, KEY_QUERY_VALUE, &key);
  return error == NO_ERROR ? ReadStatic(key.Get(), setting) : error;
}

bool SameSnapshot(const StaticSetting& left, const StaticSetting& right) {
  return left.present == right.present && left.text == right.text;
}

DWORD CheckInterface(const GUID& guid) {
  NET_LUID luid = {};
  DWORD error = ConvertInterfaceGuidToLuid(&guid, &luid);
  if (error != NO_ERROR) return error;
  MIB_IF_ROW2 row = {};
  row.InterfaceLuid = luid;
  error = GetIfEntry2(&row);
  if (error != NO_ERROR) return error;
  return EligibleEgressInterface(row, false) ? NO_ERROR : ERROR_NOT_SUPPORTED;
}


DWORD RestorePresence(const Record& record) {
  if (record.original_present || !record.original.empty()) return NO_ERROR;
  RegistryKey key;
  DWORD error = InterfaceKey(record.interface_guid, KEY_QUERY_VALUE | KEY_SET_VALUE, &key);
  if (error != NO_ERROR) return error;
  StaticSetting current;
  error = ReadStatic(key.Get(), &current);
  if (error != NO_ERROR || !current.present) return error;
  if (!current.normalized.empty()) return ERROR_REVISION_MISMATCH;
  // API 清空 DNS 后，只删除仍为空的原始缺失值，不用 DHCP 有效地址冒充静态值。
  const LONG result = RegDeleteValueW(key.Get(), L"NameServer");
  if (result != ERROR_SUCCESS && result != ERROR_FILE_NOT_FOUND) return result;
  error = RegFlushKey(key.Get());
  return error;
}

bool AbsentInterface(DWORD error) {
  return error == ERROR_NOT_FOUND || error == ERROR_FILE_NOT_FOUND ||
      error == ERROR_PATH_NOT_FOUND || error == ERROR_DEV_NOT_EXIST ||
      error == ERROR_NO_SUCH_DEVICE;
}

DWORD InterfacePresent(const GUID& guid) {
  NET_LUID luid = {};
  DWORD error = ConvertInterfaceGuidToLuid(&guid, &luid);
  if (error != NO_ERROR) return error;
  MIB_IF_ROW2 row = {};
  row.InterfaceLuid = luid;
  return GetIfEntry2(&row);
}

struct DnsView {
  bool registry_ok = false;
  StaticSetting registry;
  bool api_ok = false;
  bool name_server_valid = false;
  std::wstring name_server;
  bool profile_valid = false;
  std::wstring profile_name_server;
};

// 仅在仍由本程序写入的单一 applied 值占据当前设置时返回 true，避免误覆盖外部改写。
bool OwnsApplied(const DnsView& view, const std::wstring& applied) {
  if (view.registry_ok && view.registry.normalized == applied) return true;
  if (view.api_ok && view.name_server_valid && view.name_server == applied) return true;
  return view.api_ok && view.profile_valid && view.profile_name_server == applied;
}

// 校验回滚后是否已恢复为原静态值或自动获取；兼容原静态值原本就等于 applied 的情况。
bool RestoredMatchesOriginal(const DnsView& view, const std::wstring& original,
                             const std::wstring& applied) {
  if (!view.registry_ok && !(view.api_ok && view.name_server_valid)) return false;
  if (view.registry_ok && view.registry.normalized != original) return false;
  if (view.api_ok && view.name_server_valid && view.name_server != original) return false;
  if (original != applied && view.api_ok && view.profile_valid &&
      view.profile_name_server == applied)
    return false;
  return true;
}

DWORD LoadDnsView(DnsApi* api, const GUID& guid, DnsView* view) {
  *view = DnsView();
  const DWORD registry_error = Snapshot(guid, &view->registry);
  view->registry_ok = registry_error == NO_ERROR;
  ApiDnsRaw raw;
  const DWORD read_error = api->Read(guid, &raw);
  if (raw.supported && read_error == NO_ERROR) {
    view->api_ok = true;
    view->name_server_valid = dns_detail::NormalizeServers(raw.name_server, &view->name_server);
    view->profile_valid =
        dns_detail::NormalizeServers(raw.profile_name_server, &view->profile_name_server);
  }
  if (view->registry_ok || (view->api_ok && (view->name_server_valid || view->profile_valid)))
    return NO_ERROR;
  if (registry_error == ERROR_ACCESS_DENIED || read_error == ERROR_ACCESS_DENIED)
    return ERROR_ACCESS_DENIED;
  const DWORD present = InterfacePresent(guid);
  // 接口已消失，或注册表与 API 均报对象不存在：不再卡住后续启动。
  if (AbsentInterface(present) ||
      (AbsentInterface(registry_error) && (!raw.supported || AbsentInterface(read_error))))
    return kStaleDnsJournal;
  if (registry_error != NO_ERROR) return registry_error;
  return read_error != NO_ERROR ? read_error : ERROR_INVALID_DATA;
}

DWORD WriteOwnedNameServer(const GUID& guid, const Record& record) {
  RegistryKey key;
  DWORD error = InterfaceKey(guid, KEY_QUERY_VALUE | KEY_SET_VALUE, &key);
  if (error != NO_ERROR) return error;
  StaticSetting current;
  error = ReadStatic(key.Get(), &current);
  if (error != NO_ERROR) return error;
  std::wstring applied;
  if (!dns_detail::NormalizeServers(record.applied, &applied) ||
      current.normalized != applied) return ERROR_REVISION_MISMATCH;
  LONG result = ERROR_SUCCESS;
  if (record.original.empty() && !record.original_present) {
    result = RegDeleteValueW(key.Get(), L"NameServer");
    if (result == ERROR_FILE_NOT_FOUND) result = ERROR_SUCCESS;
  } else {
    const DWORD bytes = static_cast<DWORD>((record.original.size() + 1) * sizeof(wchar_t));
    result = RegSetValueExW(key.Get(), L"NameServer", 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(record.original.c_str()), bytes);
  }
  if (result != ERROR_SUCCESS) return static_cast<DWORD>(result);
  return RegFlushKey(key.Get());
}

DWORD Restore(DnsApi* api, const Record& record) {
  std::wstring applied;
  std::wstring original;
  if (!dns_detail::NormalizeServers(record.applied, &applied) || applied.empty() ||
      !dns_detail::NormalizeServers(record.original, &original))
    return ERROR_INVALID_DATA;
  // 网卡已拔除/消失（哪怕注册表仍残留旧键）：丢弃过期日记，不改系统。
  if (AbsentInterface(InterfacePresent(record.interface_guid))) return kStaleDnsJournal;
  DnsView view;
  DWORD error = LoadDnsView(api, record.interface_guid, &view);
  if (error != NO_ERROR) return error;
  if (RestoredMatchesOriginal(view, original, applied)) {
    const DWORD presence = RestorePresence(record);
    if (presence != NO_ERROR && presence != ERROR_REVISION_MISMATCH) return presence;
    return NO_ERROR;
  }
  if (!OwnsApplied(view, applied)) {
    // 换网或外部已经拿掉本程序写入的 DNS。不覆盖当前值，只丢掉过期日记。
    return kStaleDnsJournal;
  }
  // 仍是本程序写入的值（通常是 127.0.0.1）才回滚。接口拔掉也不要求它仍是合法出口。
  error = api->Set(record.interface_guid, record.original);
  if (error != NO_ERROR) {
    if (AbsentInterface(error) && AbsentInterface(InterfacePresent(record.interface_guid)))
      return kStaleDnsJournal;
    return error;
  }
  error = LoadDnsView(api, record.interface_guid, &view);
  if (error == kStaleDnsJournal) return NO_ERROR;
  if (error != NO_ERROR) return error;
  if (!RestoredMatchesOriginal(view, original, applied) &&
      view.registry_ok && view.registry.normalized == applied) {
    error = WriteOwnedNameServer(record.interface_guid, record);
    if (error != NO_ERROR) return error;
    error = api->Set(record.interface_guid, record.original);
    if (error != NO_ERROR) return error;
    error = LoadDnsView(api, record.interface_guid, &view);
    if (error == kStaleDnsJournal) return NO_ERROR;
    if (error != NO_ERROR) return error;
  }
  if (!RestoredMatchesOriginal(view, original, applied)) return ERROR_REVISION_MISMATCH;
  const DWORD presence = RestorePresence(record);
  if (presence != NO_ERROR && presence != ERROR_REVISION_MISMATCH) return presence;
  return NO_ERROR;
}

DWORD LockDns(Handle* mutex) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  DWORD error = dns_detail::MakeSecurity(&descriptor);
  if (error != NO_ERROR) return error;
  SECURITY_ATTRIBUTES attributes = {sizeof(attributes), descriptor, FALSE};
  mutex->Reset(CreateMutexW(&attributes, FALSE, L"Global\\pcli-IPv4-DNS"));
  if (mutex->Get() == nullptr) error = GetLastError();
  LocalFree(descriptor);
  if (error != NO_ERROR) return error;
  error = dns_detail::CheckSecurity(mutex->Get(), SE_KERNEL_OBJECT);
  if (error != NO_ERROR) return error;
  const DWORD wait = WaitForSingleObject(mutex->Get(), 0);
  if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) return NO_ERROR;
  return wait == WAIT_TIMEOUT ? ERROR_BUSY : GetLastError();
}

class DnsMutex {
 public:
  ~DnsMutex() { if (locked_) ReleaseMutex(handle_.Get()); }
  DWORD Open() {
    const DWORD error = LockDns(&handle_);
    locked_ = error == NO_ERROR;
    return error;
  }
 private:
  Handle handle_;
  bool locked_ = false;
};

}  // namespace

struct DnsTransaction::Impl {
  DnsMutex mutex;
  dns_detail::Store store;
  DnsApi api;
  Record record;
  bool pending = false;
  bool attempted = false;

  DWORD Open() {
    DWORD error = mutex.Open();
    if (error != NO_ERROR) return error;
    error = store.Open();
    if (error == NO_ERROR) error = store.Read(&record, &pending);
    if (error == NO_ERROR) error = Rollback();
    return error;
  }

  DWORD Rollback() {
    if (!pending) return NO_ERROR;
    DWORD error = Restore(&api, record);
    const bool stale = error == kStaleDnsJournal;
    if (stale) error = NO_ERROR;
    if (error == NO_ERROR) error = store.Remove();
    if (error == NO_ERROR) pending = false;
    if (stale && error == NO_ERROR) {
      std::cerr << "pending DNS journal does not match this network; "
                << "left current DNS unchanged and removed the stale journal\n";
    }
    return error;
  }

  DWORD Apply(const GUID& interface_id, const std::string& server) {
    if (attempted || pending) return ERROR_INVALID_FUNCTION;
    std::wstring wide;
    wide.reserve(server.size());
    for (unsigned char character : server) {
      if (character > 127) return ERROR_INVALID_PARAMETER;
      wide.push_back(static_cast<wchar_t>(character));
    }
    std::wstring normalized;
    if (wide.empty() || wide.size() > 15 ||
        !dns_detail::NormalizeServers(wide, &normalized) || normalized != wide ||
        normalized.find(L',') != std::wstring::npos) return ERROR_INVALID_PARAMETER;
    record.interface_guid = interface_id;
    DWORD error = CheckInterface(record.interface_guid);
    if (error != NO_ERROR) return error;
    // 先确认系统支持，不为不支持的系统制造不必要的待恢复日志。
    error = api.Open();
    if (error != NO_ERROR) return error;
    StaticSetting before;
    error = Snapshot(record.interface_guid, &before);
    if (error != NO_ERROR) return error;
    record.original_present = before.present;
    record.original = before.text;
    record.applied = normalized;
    attempted = true;
    error = store.Write(record);
    if (error != NO_ERROR) return error;
    pending = true;
    StaticSetting current;
    error = Snapshot(record.interface_guid, &current);
    if (error != NO_ERROR) return error;
    if (!SameSnapshot(before, current)) return ERROR_REVISION_MISMATCH;
    error = CheckInterface(record.interface_guid);
    if (error != NO_ERROR) return error;
    error = api.Set(record.interface_guid, record.applied);
    if (error != NO_ERROR) return error;
    error = Snapshot(record.interface_guid, &current);
    if (error != NO_ERROR) return error;
    return current.present && current.normalized == record.applied ?
        NO_ERROR : ERROR_REVISION_MISMATCH;
  }
};

DnsTransaction::DnsTransaction() = default;

DnsTransaction::~DnsTransaction() {
  if (impl_) impl_->Rollback();
}

DWORD DnsTransaction::Open() {
  if (impl_) return ERROR_ALREADY_INITIALIZED;
  std::unique_ptr<Impl> implementation(new Impl);
  const DWORD error = implementation->Open();
  if (error == NO_ERROR) impl_ = std::move(implementation);
  return error;
}

DWORD DnsTransaction::Apply(const GUID& interface_id, const std::string& server) {
  return impl_ ? impl_->Apply(interface_id, server) : ERROR_INVALID_HANDLE;
}

DWORD DnsTransaction::Rollback() {
  return impl_ ? impl_->Rollback() : ERROR_INVALID_HANDLE;
}

DWORD RecoverDns() {
  DnsTransaction transaction;
  return transaction.Open();
}

}  // namespace windows
}  // namespace pcli
