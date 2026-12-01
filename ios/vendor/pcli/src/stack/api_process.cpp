#include "api_process.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <cwchar>

namespace pcli {
namespace stack {
namespace api {
namespace {

std::wstring Wide(const std::string& text) {
  if (text.empty()) return std::wstring();
  const int size = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                       static_cast<int>(text.size()), 0, 0);
  if (size <= 0) return std::wstring();
  std::wstring result(static_cast<std::size_t>(size), L'\0');
  ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                        static_cast<int>(text.size()), &result[0], size);
  return result;
}

bool Environment(const std::vector<std::string>& extra, std::vector<wchar_t>* result) {
  std::vector<std::wstring> entries;
  wchar_t* block = ::GetEnvironmentStringsW();
  if (block == 0) return false;
  for (const wchar_t* entry = block; *entry != 0; entry += std::wcslen(entry) + 1) {
    if (::_wcsnicmp(entry, L"PCLI_", 5) != 0) entries.push_back(entry);
  }
  ::FreeEnvironmentStringsW(block);
  for (std::size_t i = 0; i < extra.size(); ++i) {
    const std::wstring value = Wide(extra[i]);
    if (value.empty() && !extra[i].empty()) return false;
    entries.push_back(value);
  }
  std::sort(entries.begin(), entries.end(), [](const std::wstring& a, const std::wstring& b) {
    return ::_wcsicmp(a.c_str(), b.c_str()) < 0;
  });
  for (std::size_t i = 0; i < entries.size(); ++i) {
    result->insert(result->end(), entries[i].begin(), entries[i].end());
    result->push_back(0);
  }
  result->push_back(0);
  if (entries.empty()) result->push_back(0);
  return true;
}

struct Capture {
  HANDLE read = 0;
  HANDLE inherited[2] = {};
  HANDLE write = 0;
  HANDLE nul = INVALID_HANDLE_VALUE;
  std::vector<unsigned char> attributes;
  ~Capture() {
    if (read != 0) ::CloseHandle(read);
    if (write != 0) ::CloseHandle(write);
    if (nul != INVALID_HANDLE_VALUE) ::CloseHandle(nul);
  }
};

bool PrepareCapture(Capture* capture, STARTUPINFOEXW* startup) {
  SECURITY_ATTRIBUTES security = {sizeof(security), 0, TRUE};
  if (!::CreatePipe(&capture->read, &capture->write, &security, 0) ||
      !::SetHandleInformation(capture->read, HANDLE_FLAG_INHERIT, 0)) return false;
  capture->nul = ::CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, &security,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if (capture->nul == INVALID_HANDLE_VALUE) return false;
  SIZE_T bytes = 0;
  ::InitializeProcThreadAttributeList(0, 1, 0, &bytes);
  capture->attributes.resize(bytes);
  startup->lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(capture->attributes.data());
  if (!::InitializeProcThreadAttributeList(startup->lpAttributeList, 1, 0, &bytes)) {
    startup->lpAttributeList = 0;
    return false;
  }
  capture->inherited[0] = capture->write;
  capture->inherited[1] = capture->nul;
  if (!::UpdateProcThreadAttribute(startup->lpAttributeList, 0,
                                   PROC_THREAD_ATTRIBUTE_HANDLE_LIST, capture->inherited,
                                   sizeof(capture->inherited), 0, 0)) return false;
  startup->StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup->StartupInfo.hStdOutput = capture->write;
  startup->StartupInfo.hStdInput = capture->nul;
  startup->StartupInfo.hStdError = capture->nul;
  return true;
}

}  // namespace

std::intptr_t SpawnApiProcess(const std::string& directory, const std::string& command,
                             const std::vector<std::string>& environment,
                             std::intptr_t* output) {
  const std::wstring wide_command = Wide(command);
  const std::wstring cwd = Wide(directory);
  if (wide_command.empty() || (!directory.empty() && cwd.empty())) return -1;
  wchar_t system[MAX_PATH + 1] = {};
  const UINT length = ::GetSystemDirectoryW(system, MAX_PATH);
  if (length == 0 || length >= MAX_PATH) return -1;
  const std::wstring shell = std::wstring(system) + L"\\cmd.exe";
  std::wstring line = L"\"" + shell + L"\" /D /S /C \"" + wide_command + L"\"";
  std::vector<wchar_t> env;
  if (!Environment(environment, &env)) return -1;
  STARTUPINFOEXW startup = {};
  startup.StartupInfo.cb = sizeof(STARTUPINFOW);
  Capture capture;
  bool ready = true;
  if (output != 0) {
    startup.StartupInfo.cb = sizeof(startup);
    ready = PrepareCapture(&capture, &startup);
  }
  PROCESS_INFORMATION process = {};
  const DWORD flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT |
                      (output != 0 ? EXTENDED_STARTUPINFO_PRESENT : 0);
  const BOOL created = ready && ::CreateProcessW(shell.c_str(), &line[0], 0, 0,
      output != 0, flags, env.data(), cwd.empty() ? 0 : cwd.c_str(),
      &startup.StartupInfo, &process);
  if (startup.lpAttributeList != 0) ::DeleteProcThreadAttributeList(startup.lpAttributeList);
  if (!created) return -1;
  ::CloseHandle(process.hThread);
  if (output != 0) {
    *output = reinterpret_cast<std::intptr_t>(capture.read);
    capture.read = 0;
  }
  return reinterpret_cast<std::intptr_t>(process.hProcess);
}

bool ReapApiProcess(std::intptr_t process, unsigned long* status) {
  HANDLE handle = reinterpret_cast<HANDLE>(process);
  if (::WaitForSingleObject(handle, 0) != WAIT_OBJECT_0) return false;
  DWORD code = 0;
  if (!::GetExitCodeProcess(handle, &code)) code = static_cast<DWORD>(-1);
  if (status != 0) *status = code;
  ::CloseHandle(handle);
  return true;
}

void StopApiProcess(std::intptr_t process) {
  if (process <= 0) return;
  HANDLE handle = reinterpret_cast<HANDLE>(process);
  if (::WaitForSingleObject(handle, 0) == WAIT_TIMEOUT) {
    ::TerminateProcess(handle, ERROR_CANCELLED);
    ::WaitForSingleObject(handle, INFINITE);
  }
  ::CloseHandle(handle);
}

int ReadApiPipe(std::intptr_t pipe, char* data, unsigned long capacity) {
  HANDLE handle = reinterpret_cast<HANDLE>(pipe);
  DWORD available = 0;
  if (!::PeekNamedPipe(handle, 0, 0, 0, &available, 0)) {
    return ::GetLastError() == ERROR_BROKEN_PIPE ? 0 : -2;
  }
  if (available == 0) return -1;
  DWORD count = 0;
  if (!::ReadFile(handle, data, std::min(capacity, available), &count, 0)) return -2;
  return static_cast<int>(count);
}

void CloseApiPipe(std::intptr_t pipe) {
  if (pipe >= 0) ::CloseHandle(reinterpret_cast<HANDLE>(pipe));
}

}  // namespace api
}  // namespace stack
}  // namespace pcli
#endif
