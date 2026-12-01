#include "pcli/tun/wintun.hpp"

#include <cstring>
#include <new>
#include <utility>

namespace pcli {
namespace tun {
namespace {

std::error_code WinError(DWORD code) {
  return std::error_code(static_cast<int>(code), std::system_category());
}

template <typename T>
bool Bind(HMODULE module, const char* name, T** function) {
  FARPROC address = GetProcAddress(module, name);
  static_assert(sizeof(address) == sizeof(*function), "Windows function pointer size");
  std::memcpy(function, &address, sizeof(address));
  return address != nullptr;
}

struct Api {
  HMODULE module = nullptr;
  WINTUN_CREATE_ADAPTER_FUNC* create = nullptr;
  WINTUN_OPEN_ADAPTER_FUNC* open = nullptr;
  WINTUN_CLOSE_ADAPTER_FUNC* close = nullptr;
  WINTUN_GET_ADAPTER_LUID_FUNC* luid = nullptr;
  WINTUN_START_SESSION_FUNC* start = nullptr;
  WINTUN_END_SESSION_FUNC* end = nullptr;
  WINTUN_GET_READ_WAIT_EVENT_FUNC* event = nullptr;
  WINTUN_RECEIVE_PACKET_FUNC* receive = nullptr;
  WINTUN_RELEASE_RECEIVE_PACKET_FUNC* release = nullptr;
  WINTUN_ALLOCATE_SEND_PACKET_FUNC* allocate = nullptr;
  WINTUN_SEND_PACKET_FUNC* send = nullptr;

  ~Api() {
    if (module != nullptr) {
      FreeLibrary(module);
    }
  }

  std::error_code Load() {
    std::wstring path(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, &path[0], static_cast<DWORD>(path.size()));
    if (n == 0) {
      return WinError(GetLastError());
    }
    if (n >= path.size()) {
      return WinError(ERROR_FILENAME_EXCED_RANGE);
    }
    path.resize(n);
    const std::size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
      return WinError(ERROR_BAD_PATHNAME);
    }
    path.resize(slash + 1);
    path += L"wintun.dll";
    module = LoadLibraryExW(path.c_str(), nullptr,
                           LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module == nullptr) {
      return WinError(GetLastError());
    }
    if (!Bind(module, "WintunCreateAdapter", &create) ||
        !Bind(module, "WintunOpenAdapter", &open) ||
        !Bind(module, "WintunCloseAdapter", &close) ||
        !Bind(module, "WintunGetAdapterLUID", &luid) ||
        !Bind(module, "WintunStartSession", &start) ||
        !Bind(module, "WintunEndSession", &end) ||
        !Bind(module, "WintunGetReadWaitEvent", &event) ||
        !Bind(module, "WintunReceivePacket", &receive) ||
        !Bind(module, "WintunReleaseReceivePacket", &release) ||
        !Bind(module, "WintunAllocateSendPacket", &allocate) ||
        !Bind(module, "WintunSendPacket", &send)) {
      return WinError(ERROR_PROC_NOT_FOUND);
    }
    return std::error_code();
  }
};

}  // namespace

struct Wintun::Impl {
  Api api;
  WINTUN_ADAPTER_HANDLE adapter = nullptr;
  WINTUN_SESSION_HANDLE session = nullptr;
  HANDLE read_event = nullptr;
  NET_LUID luid = {};

  ~Impl() {
    if (session != nullptr) {
      api.end(session);
    }
    if (adapter != nullptr) {
      api.close(adapter);
    }
  }
};

WintunPacket::WintunPacket() : data_(nullptr), size_(0), session_(nullptr), release_(nullptr) {}

WintunPacket::WintunPacket(BYTE* data, DWORD size, WINTUN_SESSION_HANDLE session,
                           WINTUN_RELEASE_RECEIVE_PACKET_FUNC* release)
    : data_(data), size_(size), session_(session), release_(release) {}

WintunPacket::WintunPacket(WintunPacket&& other) noexcept : WintunPacket() {
  *this = std::move(other);
}

WintunPacket& WintunPacket::operator=(WintunPacket&& other) noexcept {
  if (this != &other) {
    Release();
    data_ = other.data_;
    size_ = other.size_;
    session_ = other.session_;
    release_ = other.release_;
    other.data_ = nullptr;
    other.size_ = 0;
  }
  return *this;
}

void WintunPacket::Release() {
  if (data_ != nullptr) {
    release_(session_, data_);
    data_ = nullptr;
    size_ = 0;
  }
}

WintunPacket::~WintunPacket() { Release(); }

Wintun::Wintun() = default;
Wintun::Wintun(Wintun&& other) noexcept = default;
Wintun& Wintun::operator=(Wintun&& other) noexcept = default;
Wintun::~Wintun() = default;

std::error_code Wintun::CheckLibrary() {
  Api api;
  return api.Load();
}

Result<Wintun> Wintun::Open(const std::wstring& name, DWORD capacity) {
  if (name.empty() || name.size() >= MAX_ADAPTER_NAME ||
      name.find(L'\0') != std::wstring::npos || capacity < WINTUN_MIN_RING_CAPACITY ||
      capacity > WINTUN_MAX_RING_CAPACITY || (capacity & (capacity - 1)) != 0) {
    return Result<Wintun>(std::make_error_code(std::errc::invalid_argument));
  }
  Wintun out;
  out.impl_.reset(new (std::nothrow) Impl());
  if (!out.impl_) {
    return Result<Wintun>(std::make_error_code(std::errc::not_enough_memory));
  }
  Impl& state = *out.impl_;
  const std::error_code loaded = state.api.Load();
  if (loaded) {
    return Result<Wintun>(loaded);
  }
  WINTUN_ADAPTER_HANDLE existing = state.api.open(name.c_str());
  if (existing != nullptr) {
    state.api.close(existing);
    return Result<Wintun>(WinError(ERROR_ALREADY_EXISTS));
  }
  const DWORD open_error = GetLastError();
  if (open_error != ERROR_FILE_NOT_FOUND && open_error != ERROR_PATH_NOT_FOUND &&
      open_error != ERROR_NOT_FOUND) {
    return Result<Wintun>(WinError(open_error));
  }
  state.adapter = state.api.create(name.c_str(), L"pcli", nullptr);
  if (state.adapter == nullptr) {
    return Result<Wintun>(WinError(GetLastError()));
  }
  state.api.luid(state.adapter, &state.luid);
  state.session = state.api.start(state.adapter, capacity);
  if (state.session == nullptr) {
    return Result<Wintun>(WinError(GetLastError()));
  }
  state.read_event = state.api.event(state.session);
  if (state.read_event == nullptr) {
    return Result<Wintun>(WinError(GetLastError()));
  }
  return Result<Wintun>(std::move(out));
}

bool Wintun::IsOpen() const { return impl_ && impl_->session != nullptr; }
HANDLE Wintun::ReadEvent() const { return impl_ ? impl_->read_event : nullptr; }
NET_LUID Wintun::Luid() const { return impl_ ? impl_->luid : NET_LUID{}; }
void Wintun::Close() { impl_.reset(); }

Result<WintunPacket> Wintun::Receive() {
  if (!IsOpen()) {
    return Result<WintunPacket>(WinError(ERROR_INVALID_HANDLE));
  }
  DWORD size = 0;
  BYTE* packet = impl_->api.receive(impl_->session, &size);
  if (packet == nullptr) {
    const DWORD error = GetLastError();
    if (error == ERROR_NO_MORE_ITEMS) {
      return Result<WintunPacket>(std::make_error_code(std::errc::resource_unavailable_try_again));
    }
    return Result<WintunPacket>(WinError(error));
  }
  return Result<WintunPacket>(WintunPacket(packet, size, impl_->session, impl_->api.release));
}

Result<std::size_t> Wintun::Write(const void* packet, std::size_t length) {
  if (!IsOpen()) {
    return Result<std::size_t>(WinError(ERROR_INVALID_HANDLE));
  }
  if (packet == nullptr || length == 0 || length > WINTUN_MAX_IP_PACKET_SIZE) {
    return Result<std::size_t>(std::make_error_code(std::errc::invalid_argument));
  }
  BYTE* send = impl_->api.allocate(impl_->session, static_cast<DWORD>(length));
  if (send == nullptr) {
    const DWORD error = GetLastError();
    if (error == ERROR_BUFFER_OVERFLOW) {
      return Result<std::size_t>(std::make_error_code(std::errc::resource_unavailable_try_again));
    }
    return Result<std::size_t>(WinError(error));
  }
  std::memcpy(send, packet, length);
  impl_->api.send(impl_->session, send);
  return Result<std::size_t>(length);
}

}  // namespace tun
}  // namespace pcli
