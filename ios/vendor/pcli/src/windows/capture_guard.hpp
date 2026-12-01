#pragma once

#include <winsock2.h>
#include <windows.h>
#include <netioapi.h>

namespace pcli {
namespace windows {

// Owns a dynamic WFP session. Callers must serialize operations on this object.
class CaptureGuard {
 public:
  CaptureGuard() = default;
  ~CaptureGuard();
  CaptureGuard(const CaptureGuard&) = delete;
  CaptureGuard& operator=(const CaptureGuard&) = delete;

  DWORD Open();
  DWORD SetInterface(NET_LUID luid);
  DWORD Close();

 private:
  HANDLE engine_ = nullptr;
  GUID sublayer_ = {};
  UINT64 interface_filters_[4] = {};
  UINT64 interface_luid_ = 0;
};

}  // namespace windows
}  // namespace pcli
