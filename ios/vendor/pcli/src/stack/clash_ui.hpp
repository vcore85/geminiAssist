#pragma once

#include "api_http.hpp"

#include <string>

namespace pcli {
namespace stack {
namespace api {

struct UiDownloadState;

/// clash_api.external_ui：/ui/ 下给本地目录里的面板文件。
/// external_ui_download_url 非空且目录为空时，后台线程直连下载 zip 并解到目录里。
class UiFiles {
 public:
  UiFiles();
  ~UiFiles();
  void Open(const std::string& dir, const std::string& download_url);
  void Serve(HttpServer* http, HttpConn* c, const HttpRequest& req);
  /// Stop and join the downloader before configuration ownership changes.
  void Quiesce();
  /// Restart an interrupted download only when the configured directory is empty.
  void Resume();

 private:
  UiFiles(const UiFiles&) = delete;
  UiFiles& operator=(const UiFiles&) = delete;
  std::string dir_;
  std::string download_url_;
  UiDownloadState* download_;
};

/// 目录不存在或为空。
bool DirEmpty(const std::string& dir);

}  // namespace api
}  // namespace stack
}  // namespace pcli
