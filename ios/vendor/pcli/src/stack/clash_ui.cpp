#include "clash_ui.hpp"
#include "clash_ui_fs.hpp"

#include "pcli/log.hpp"

#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#endif

#include <cstdio>
#include <cstring>

namespace pcli {
namespace stack {
namespace api {
namespace {

const long kMaxFile = 16L * 1024 * 1024;

const char* MimeOf(const std::string& path) {
  static const char* const kMap[][2] = {
      {".html", "text/html; charset=utf-8"},
      {".htm", "text/html; charset=utf-8"},
      {".js", "application/javascript"},
      {".mjs", "application/javascript"},
      {".css", "text/css"},
      {".json", "application/json"},
      {".webmanifest", "application/manifest+json"},
      {".svg", "image/svg+xml"},
      {".png", "image/png"},
      {".jpg", "image/jpeg"},
      {".jpeg", "image/jpeg"},
      {".gif", "image/gif"},
      {".ico", "image/x-icon"},
      {".webp", "image/webp"},
      {".woff", "font/woff"},
      {".woff2", "font/woff2"},
      {".ttf", "font/ttf"},
      {".txt", "text/plain; charset=utf-8"},
      {".wasm", "application/wasm"},
      {".map", "application/json"}};
  const std::size_t dot = path.rfind('.');
  if (dot == std::string::npos) {
    return "application/octet-stream";
  }
  const std::string ext = path.substr(dot);
  for (std::size_t i = 0; i < sizeof(kMap) / sizeof(kMap[0]); ++i) {
    if (ext == kMap[i][0]) {
      return kMap[i][1];
    }
  }
  return "application/octet-stream";
}

/// 只认普通的相对路径段：不许 ..、空段以外的怪东西。
bool SafeRel(const std::string& rel) {
  std::size_t at = 0;
  while (at <= rel.size()) {
    std::size_t slash = rel.find('/', at);
    if (slash == std::string::npos) {
      slash = rel.size();
    }
    const std::string seg = rel.substr(at, slash - at);
    if (seg == ".." || seg == "." || seg.find('\\') != std::string::npos ||
        seg.find('\0') != std::string::npos) {
      return false;
    }
#if defined(_WIN32)
    if (!ui_fs::SafeSegment(seg)) return false;
#endif
    at = slash + 1;
  }
  return true;
}

bool ReadFile(const std::string& path, std::string* out) {
#if defined(_WIN32)
  const std::wstring wide = ui_fs::WidePath(path);
  if (wide.empty()) return false;
  HANDLE file = ::CreateFileW(wide.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if (file == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION info;
  const bool regular = ::GetFileInformationByHandle(file, &info) &&
                       !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                       info.nFileSizeHigh == 0 && info.nFileSizeLow <= kMaxFile;
  bool ok = false;
  if (regular) {
    out->resize(info.nFileSizeLow);
    DWORD got = 0;
    ok = out->empty() || (::ReadFile(file, &(*out)[0], info.nFileSizeLow, &got, 0) &&
                          got == info.nFileSizeLow);
  }
  ::CloseHandle(file);
  return ok;
#else
  struct stat st;
  if (::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > kMaxFile) {
    return false;
  }
  std::FILE* f = std::fopen(path.c_str(), "rb");
  if (f == 0) {
    return false;
  }
  out->resize(static_cast<std::size_t>(st.st_size));
  const std::size_t got = out->empty() ? 0 : std::fread(&(*out)[0], 1, out->size(), f);
  std::fclose(f);
  return got == out->size();
#endif
}

}  // namespace

bool DirEmpty(const std::string& dir) {
#if defined(_WIN32)
  const std::wstring wide = ui_fs::WidePath(dir);
  if (wide.empty()) return false;
  WIN32_FIND_DATAW entry;
  HANDLE search = ::FindFirstFileW((wide + L"\\*").c_str(), &entry);
  if (search == INVALID_HANDLE_VALUE) {
    const DWORD error = ::GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
  }
  bool empty = true;
  do {
    if (std::wcscmp(entry.cFileName, L".") != 0 &&
        std::wcscmp(entry.cFileName, L"..") != 0) {
      empty = false;
      break;
    }
  } while (::FindNextFileW(search, &entry));
  const DWORD error = empty ? ::GetLastError() : ERROR_SUCCESS;
  ::FindClose(search);
  return empty && error == ERROR_NO_MORE_FILES;
#else
  DIR* d = ::opendir(dir.c_str());
  if (d == 0) {
    return true;
  }
  bool empty = true;
  while (dirent* e = ::readdir(d)) {
    if (std::strcmp(e->d_name, ".") != 0 && std::strcmp(e->d_name, "..") != 0) {
      empty = false;
      break;
    }
  }
  ::closedir(d);
  return empty;
#endif
}

void UiFiles::Open(const std::string& dir, const std::string& download_url) {
  Quiesce();
  dir_ = dir;
  while (dir_.size() > 1 && (dir_.back() == '/'
#if defined(_WIN32)
                            || (dir_.back() == '\\' &&
                                !(dir_.size() == 3 && dir_[1] == ':'))
#endif
                            )) {
#if defined(_WIN32)
    if (dir_.size() == 3 && dir_[1] == ':') break;
#endif
    dir_.erase(dir_.size() - 1);
  }
  download_url_ = download_url;
  Resume();
}

void UiFiles::Serve(HttpServer* http, HttpConn* c, const HttpRequest& req) {
  if (dir_.empty()) {
    http->ReplyJson(c, 404, "{\"message\":\"external_ui not set\"}");
    return;
  }
  if (req.method != "GET" && req.method != "HEAD") {
    http->ReplyJson(c, 405, "{\"message\":\"Method not allowed\"}");
    return;
  }
  if (req.path == "/ui") {
    http->ReplyHead(c, 302, "Location: /ui/\r\n", std::string());
    return;
  }
  std::string rel = req.path.substr(3);
  while (!rel.empty() && rel[0] == '/') {
    rel.erase(0, 1);
  }
  if (rel.empty() || rel[rel.size() - 1] == '/') {
    rel += "index.html";
  }
  if (!SafeRel(rel)) {
    http->ReplyJson(c, 403, "{\"message\":\"Forbidden\"}");
    return;
  }
  std::string body;
  std::string path = dir_ + "/" + rel;
#if defined(_WIN32)
  if (ui_fs::IsDirectory(ui_fs::WidePath(path))) path += "/index.html";
#else
  struct stat st;
  if (::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
    path += "/index.html";
  }
#endif
  if (!ReadFile(path, &body)) {
    if (DirEmpty(dir_)) {
      http->ReplyJson(c, 503, "{\"message\":\"external_ui is empty (downloading?)\"}");
      return;
    }
    http->ReplyJson(c, 404, "{\"message\":\"Resource not found\"}");
    return;
  }
  http->Reply(c, 200, MimeOf(path), req.method == "HEAD" ? std::string() : body);
}

}  // namespace api
}  // namespace stack
}  // namespace pcli
