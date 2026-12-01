#pragma once

#include "pcli/net/socket.hpp"
#include <aclapi.h>
#include <memory>
#include <string>
#include <vector>

namespace pcli {
namespace windows {
namespace dns_detail {

// 仅序列化值，不将本机结构体布局或指针写入日志。
struct Record {
  GUID interface_guid = {};
  bool original_present = false;
  std::wstring original;
  std::wstring applied;
};

class Handle {
 public:
  Handle() = default;
  ~Handle() { Reset(); }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  HANDLE Get() const { return value_; }
  void Reset(HANDLE value = INVALID_HANDLE_VALUE) {
    if (value_ != INVALID_HANDLE_VALUE && value_ != nullptr) CloseHandle(value_);
    value_ = value;
  }
 private:
  HANDLE value_ = INVALID_HANDLE_VALUE;
};

// 创建者和已有对象均只信任管理员组及 SYSTEM。
DWORD MakeSecurity(PSECURITY_DESCRIPTOR* descriptor);
DWORD CheckSecurity(HANDLE object, SE_OBJECT_TYPE type);
bool NormalizeServers(const std::wstring& input, std::wstring* normalized);

class Store {
 public:
  DWORD Open();
  DWORD Read(Record* record, bool* present);
  DWORD Write(const Record& record);
  DWORD Remove();
 private:
  DWORD OpenFile(const std::wstring& path, Handle* file);
  DWORD RemoveTemporary();
  std::vector<std::unique_ptr<Handle>> parents_;
  Handle directory_;
  Handle journal_;
  std::wstring directory_path_;
  std::wstring journal_path_;
  std::wstring temporary_path_;
};

}  // namespace dns_detail
}  // namespace windows
}  // namespace pcli
