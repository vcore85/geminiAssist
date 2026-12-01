#pragma once

#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#include <windows.h>

#include <cstdio>
#include <cwchar>
#include <string>

namespace pcli {
namespace stack {
namespace api {
namespace ui_fs {

inline std::wstring WidePath(const std::string& path) {
  if (path.empty() || path.find('\0') != std::string::npos) return std::wstring();
  const int size = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                        path.c_str(), -1, 0, 0);
  if (size <= 1) return std::wstring();
  std::wstring result(static_cast<std::size_t>(size), L'\0');
  if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1,
                            &result[0], size) != size) return std::wstring();
  result.resize(result.size() - 1);
  return result;
}

inline bool IsDirectory(const std::wstring& path) {
  if (path.empty()) return false;
  const DWORD attributes = ::GetFileAttributesW(path.c_str());
  return attributes != INVALID_FILE_ATTRIBUTES &&
         (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

inline std::FILE* OpenFile(const std::string& path, const wchar_t* mode) {
  const std::wstring wide = WidePath(path);
  return wide.empty() ? 0 : ::_wfopen(wide.c_str(), mode);
}

inline bool BaseIs(const std::string& segment, std::size_t length, const char* name) {
  for (std::size_t i = 0; i < length; ++i) {
    if (name[i] == '\0') return false;
    char c = segment[i];
    if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    if (c != name[i]) return false;
  }
  return name[length] == '\0';
}

// Win32 aliases (trailing dots/spaces, device names, ADS) must not escape the
// ordinary relative filename semantics used by HTTP paths and ZIP entries.
inline bool SafeSegment(const std::string& segment) {
  if (segment.empty()) return true;
  if (segment.back() == '.' || segment.back() == ' ') return false;
  if (segment.find_first_of("<>:\"|?*\\") != std::string::npos) return false;
  for (std::size_t i = 0; i < segment.size(); ++i) {
    if (static_cast<unsigned char>(segment[i]) < 32) return false;
  }
  const std::size_t dot = segment.find('.');
  const std::size_t length = dot == std::string::npos ? segment.size() : dot;
  if (BaseIs(segment, length, "CON") || BaseIs(segment, length, "PRN") ||
      BaseIs(segment, length, "AUX") || BaseIs(segment, length, "NUL") ||
      BaseIs(segment, length, "CONIN$") || BaseIs(segment, length, "CONOUT$")) return false;
  if (length < 4 || (!BaseIs(segment, 3, "COM") && !BaseIs(segment, 3, "LPT"))) return true;
  if (length == 4 && segment[3] >= '1' && segment[3] <= '9') return false;
  // Win32 also recognizes the superscript 1, 2 and 3 device aliases.
  return !(length == 5 && static_cast<unsigned char>(segment[3]) == 0xc2 &&
           (static_cast<unsigned char>(segment[4]) == 0xb9 ||
            static_cast<unsigned char>(segment[4]) == 0xb2 ||
            static_cast<unsigned char>(segment[4]) == 0xb3));
}

inline bool MakeDirectories(const std::string& path) {
  const std::wstring wide = WidePath(path);
  if (wide.empty()) return false;
  const DWORD size = ::GetFullPathNameW(wide.c_str(), 0, 0, 0);
  if (size == 0) return false;
  std::wstring full(size, L'\0');
  const DWORD got = ::GetFullPathNameW(wide.c_str(), size, &full[0], 0);
  if (got == 0 || got >= size) return false;
  full.resize(got);
  for (std::size_t i = 0; i < full.size(); ++i) {
    if (full[i] == L'/') full[i] = L'\\';
  }
  std::size_t root = 3;  // GetFullPathNameW produces a drive root or UNC path.
  if (full.compare(0, 2, L"\\\\") == 0) {
    root = full.find(L'\\', 2);
    if (root == std::wstring::npos) return false;
    root = full.find(L'\\', root + 1);
    if (root == std::wstring::npos) return IsDirectory(full);
    ++root;
  }
  for (std::size_t i = root; i <= full.size(); ++i) {
    if (i != full.size() && full[i] != L'\\') continue;
    const wchar_t saved = full[i];
    full[i] = L'\0';
    // Inherit the parent's DACL rather than inventing POSIX permission bits.
    const bool ok = ::CreateDirectoryW(full.c_str(), 0) ||
                    (::GetLastError() == ERROR_ALREADY_EXISTS && IsDirectory(full));
    full[i] = saved;
    if (!ok) return false;
  }
  return true;
}

inline bool RemoveTreeW(const std::wstring& path) {
  const DWORD attr = ::GetFileAttributesW(path.c_str());
  if (attr == INVALID_FILE_ATTRIBUTES) {
    const DWORD err = ::GetLastError();
    return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
  }
  if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
  if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0) return ::DeleteFileW(path.c_str()) != 0;
  WIN32_FIND_DATAW entry;
  HANDLE search = ::FindFirstFileW((path + L"\\*").c_str(), &entry);
  if (search == INVALID_HANDLE_VALUE) return false;
  bool ok = true;
  do {
    if (std::wcscmp(entry.cFileName, L".") == 0 || std::wcscmp(entry.cFileName, L"..") == 0) continue;
    if (!RemoveTreeW(path + L"\\" + entry.cFileName)) ok = false;
  } while (ok && ::FindNextFileW(search, &entry));
  ::FindClose(search);
  return ok && ::RemoveDirectoryW(path.c_str()) != 0;
}

inline bool RemoveTree(const std::string& path) {
  const std::wstring wide = WidePath(path);
  return !wide.empty() && RemoveTreeW(wide);
}

}  // namespace ui_fs
}  // namespace api
}  // namespace stack
}  // namespace pcli
#endif
