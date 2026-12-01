#include "dns_store.hpp"

#include <sddl.h>
#include <shlobj.h>
#include <cstdint>
#include <cstring>
#include <vector>

namespace pcli {
namespace windows {
namespace dns_detail {
namespace {

constexpr DWORD kMaximumFile = 32768;
constexpr std::size_t kHeaderSize = 20;
const unsigned char kMagic[8] = {'P', 'C', 'L', 'I', 'D', 'N', 'S', '1'};

bool TrustedSid(PSID sid) {
  return IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
         IsWellKnownSid(sid, WinLocalSystemSid);
}

DWORD CheckFile(HANDLE file, bool directory) {
  BY_HANDLE_FILE_INFORMATION information = {};
  if (!GetFileInformationByHandle(file, &information)) return GetLastError();
  const DWORD attributes = information.dwFileAttributes;
  if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
      ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory)
    return ERROR_ACCESS_DENIED;
  if (!directory && information.nNumberOfLinks != 1) return ERROR_ACCESS_DENIED;
  return NO_ERROR;
}

DWORD OpenDirectory(const std::wstring& path, Handle* handle) {
  handle->Reset(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                           nullptr));
  if (handle->Get() == INVALID_HANDLE_VALUE) return GetLastError();
  return CheckFile(handle->Get(), true);
}

DWORD HoldParents(const std::wstring& path,
                  std::vector<std::unique_ptr<Handle>>* handles) {
  // 固定所有祖先，防止持有日志目录期间通过重命名祖先替换路径。
  if (path.size() < 3 || path[1] != L':' || path[2] != L'\\' ||
      !((path[0] >= L'A' && path[0] <= L'Z') ||
        (path[0] >= L'a' && path[0] <= L'z')))
    return ERROR_BAD_PATHNAME;
  std::size_t end = 3;
  while (true) {
    std::unique_ptr<Handle> handle(new Handle);
    DWORD error = OpenDirectory(path.substr(0, end), handle.get());
    if (error != NO_ERROR) return error;
    handles->push_back(std::move(handle));
    if (end == path.size()) return NO_ERROR;
    end = path.find(L'\\', end == 3 ? 3 : end + 1);
    if (end == std::wstring::npos) end = path.size();
  }
}

void Append32(std::vector<unsigned char>* bytes, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8)
    bytes->push_back(static_cast<unsigned char>(value >> shift));
}

std::uint32_t Read32(const std::vector<unsigned char>& bytes, std::size_t offset) {
  std::uint32_t value = 0;
  for (unsigned index = 0; index != 4; ++index)
    value |= static_cast<std::uint32_t>(bytes[offset + index]) << (index * 8);
  return value;
}

std::uint32_t Checksum(const std::vector<unsigned char>& bytes) {
  std::uint32_t crc = 0xffffffffu;
  for (std::size_t index = kHeaderSize; index != bytes.size(); ++index) {
    crc ^= bytes[index];
    for (unsigned bit = 0; bit != 8; ++bit)
      crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
  }
  return ~crc;
}

void AppendText(std::vector<unsigned char>* bytes, const std::wstring& text) {
  for (wchar_t character : text) {
    bytes->push_back(static_cast<unsigned char>(character));
    bytes->push_back(static_cast<unsigned char>(character >> 8));
  }
}

std::wstring ReadText(const std::vector<unsigned char>& bytes,
                      std::size_t offset, std::size_t count) {
  std::wstring text;
  text.reserve(count);
  for (std::size_t index = 0; index != count; ++index) {
    const std::size_t position = offset + index * 2;
    text.push_back(static_cast<wchar_t>(bytes[position] | (bytes[position + 1] << 8)));
  }
  return text;
}

bool ValidRecord(const Record& record) {
  std::wstring normalized;
  GUID zero = {};
  if (std::memcmp(&record.interface_guid, &zero, sizeof(zero)) == 0 ||
      record.original.size() > 4096 || record.applied.empty() ||
      record.applied.size() > 15 ||
      (!record.original_present && !record.original.empty())) return false;
  if (!NormalizeServers(record.original, &normalized)) return false;
  return NormalizeServers(record.applied, &normalized) &&
         normalized == record.applied && normalized.find(L',') == std::wstring::npos;
}

std::vector<unsigned char> Encode(const Record& record) {
  std::vector<unsigned char> bytes;
  bytes.reserve(48 + (record.original.size() + record.applied.size()) * 2);
  bytes.insert(bytes.end(), kMagic, kMagic + sizeof(kMagic));
  Append32(&bytes, 1);
  Append32(&bytes, 0);
  Append32(&bytes, 0);
  Append32(&bytes, record.interface_guid.Data1);
  Append32(&bytes, record.interface_guid.Data2 |
                   (static_cast<std::uint32_t>(record.interface_guid.Data3) << 16));
  bytes.insert(bytes.end(), record.interface_guid.Data4, record.interface_guid.Data4 + 8);
  Append32(&bytes, record.original_present ? 1 : 0);
  Append32(&bytes, static_cast<std::uint32_t>(record.original.size()));
  Append32(&bytes, static_cast<std::uint32_t>(record.applied.size()));
  AppendText(&bytes, record.original);
  AppendText(&bytes, record.applied);
  const std::uint32_t size = static_cast<std::uint32_t>(bytes.size());
  const std::uint32_t checksum = Checksum(bytes);
  for (unsigned index = 0; index != 4; ++index) {
    bytes[12 + index] = static_cast<unsigned char>(size >> (index * 8));
    bytes[16 + index] = static_cast<unsigned char>(checksum >> (index * 8));
  }
  return bytes;
}

DWORD Decode(const std::vector<unsigned char>& bytes, Record* record) {
  if (bytes.size() < 48 || std::memcmp(bytes.data(), kMagic, sizeof(kMagic)) != 0 ||
      Read32(bytes, 8) != 1 || Read32(bytes, 12) != bytes.size() ||
      Read32(bytes, 16) != Checksum(bytes)) return ERROR_INVALID_DATA;
  const std::uint32_t present = Read32(bytes, 36);
  const std::uint32_t original = Read32(bytes, 40);
  const std::uint32_t applied = Read32(bytes, 44);
  if (present > 1 || original > 4096 || applied > 15 ||
      bytes.size() != 48 + (original + applied) * 2) return ERROR_INVALID_DATA;
  record->interface_guid.Data1 = Read32(bytes, 20);
  record->interface_guid.Data2 = static_cast<USHORT>(Read32(bytes, 24));
  record->interface_guid.Data3 = static_cast<USHORT>(Read32(bytes, 24) >> 16);
  std::memcpy(record->interface_guid.Data4, bytes.data() + 28, 8);
  record->original_present = present != 0;
  record->original = ReadText(bytes, 48, original);
  record->applied = ReadText(bytes, 48 + original * 2, applied);
  return ValidRecord(*record) ? NO_ERROR : ERROR_INVALID_DATA;
}

DWORD DeleteOpened(Handle* file) {
  FILE_DISPOSITION_INFO disposition = {};
  disposition.DeleteFile = TRUE;
  if (!SetFileInformationByHandle(file->Get(), FileDispositionInfo,
                                  &disposition, sizeof(disposition))) return GetLastError();
  file->Reset();
  return NO_ERROR;
}

}  // namespace

DWORD MakeSecurity(PSECURITY_DESCRIPTOR* descriptor) {
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, descriptor, nullptr))
    return GetLastError();
  return NO_ERROR;
}

DWORD CheckSecurity(HANDLE object, SE_OBJECT_TYPE type) {
  PSID owner = nullptr;
  PACL acl = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  DWORD error = GetSecurityInfo(object, type,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      &owner, nullptr, &acl, nullptr, &descriptor);
  if (error != NO_ERROR) return error;
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  bool valid = owner != nullptr && TrustedSid(owner) && acl != nullptr &&
      IsValidAcl(acl) && GetSecurityDescriptorControl(descriptor, &control, &revision) &&
      (control & SE_DACL_PROTECTED) != 0;
  for (DWORD index = 0; valid && index != acl->AceCount; ++index) {
    void* raw = nullptr;
    valid = GetAce(acl, index, &raw) != FALSE;
    if (!valid) break;
    const ACE_HEADER* header = static_cast<const ACE_HEADER*>(raw);
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
        (header->AceFlags & (INHERIT_ONLY_ACE | INHERITED_ACE)) != 0) {
      valid = false;
      break;
    }
    const ACCESS_ALLOWED_ACE* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
    valid = header->AceSize >= sizeof(ACCESS_ALLOWED_ACE) &&
            IsValidSid(const_cast<DWORD*>(&ace->SidStart)) &&
            TrustedSid(const_cast<DWORD*>(&ace->SidStart));
  }
  LocalFree(descriptor);
  return valid ? NO_ERROR : ERROR_ACCESS_DENIED;
}

DWORD Store::Open() {
  PWSTR folder = nullptr;
  const HRESULT result = SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT,
                                             nullptr, &folder);
  if (FAILED(result)) return HRESULT_FACILITY(result) == FACILITY_WIN32 ?
      HRESULT_CODE(result) : ERROR_PATH_NOT_FOUND;
  const std::wstring root(folder);
  CoTaskMemFree(folder);
  DWORD error = HoldParents(root, &parents_);
  if (error != NO_ERROR) return error;
  directory_path_ = root + L"\\pcli-dns";
  journal_path_ = directory_path_ + L"\\pending.bin";
  temporary_path_ = directory_path_ + L"\\pending.tmp";
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  error = MakeSecurity(&descriptor);
  if (error != NO_ERROR) return error;
  SECURITY_ATTRIBUTES attributes = {sizeof(attributes), descriptor, FALSE};
  if (!CreateDirectoryW(directory_path_.c_str(), &attributes)) {
    error = GetLastError();
    if (error == ERROR_ALREADY_EXISTS) error = NO_ERROR;
  }
  LocalFree(descriptor);
  if (error != NO_ERROR) return error;
  error = OpenDirectory(directory_path_, &directory_);
  if (error == NO_ERROR) error = CheckSecurity(directory_.Get(), SE_FILE_OBJECT);
  if (error != NO_ERROR) return error;
  return RemoveTemporary();
}

DWORD Store::OpenFile(const std::wstring& path, Handle* file) {
  file->Reset(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL,
                          0, nullptr, OPEN_EXISTING,
                          FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr));
  if (file->Get() == INVALID_HANDLE_VALUE) return GetLastError();
  DWORD error = CheckFile(file->Get(), false);
  if (error == NO_ERROR) error = CheckSecurity(file->Get(), SE_FILE_OBJECT);
  return error;
}

DWORD Store::RemoveTemporary() {
  // 临时文件从未授权写 DNS，崩溃残留可以删除；已提交日志绝不走此路径。
  Handle temporary;
  DWORD error = OpenFile(temporary_path_, &temporary);
  if (error == ERROR_FILE_NOT_FOUND) return NO_ERROR;
  if (error != NO_ERROR) return error;
  return DeleteOpened(&temporary);
}

DWORD Store::Read(Record* record, bool* present) {
  *present = false;
  DWORD error = OpenFile(journal_path_, &journal_);
  if (error == ERROR_FILE_NOT_FOUND) return NO_ERROR;
  if (error != NO_ERROR) return error;
  LARGE_INTEGER size = {};
  if (!GetFileSizeEx(journal_.Get(), &size)) return GetLastError();
  if (size.QuadPart < 48 || size.QuadPart > kMaximumFile) return ERROR_INVALID_DATA;
  std::vector<unsigned char> bytes(static_cast<std::size_t>(size.QuadPart));
  DWORD read = 0;
  if (!ReadFile(journal_.Get(), bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr))
    return GetLastError();
  if (read != bytes.size()) return ERROR_HANDLE_EOF;
  error = Decode(bytes, record);
  if (error == NO_ERROR) *present = true;
  return error;
}

DWORD Store::Write(const Record& record) {
  if (!ValidRecord(record)) return ERROR_INVALID_DATA;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  DWORD error = MakeSecurity(&descriptor);
  if (error != NO_ERROR) return error;
  SECURITY_ATTRIBUTES attributes = {sizeof(attributes), descriptor, FALSE};
  Handle temporary;
  temporary.Reset(CreateFileW(temporary_path_.c_str(), GENERIC_WRITE | READ_CONTROL,
      0, &attributes, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
      nullptr));
  if (temporary.Get() == INVALID_HANDLE_VALUE) error = GetLastError();
  LocalFree(descriptor);
  if (error != NO_ERROR) return error;
  error = CheckFile(temporary.Get(), false);
  if (error == NO_ERROR) error = CheckSecurity(temporary.Get(), SE_FILE_OBJECT);
  if (error != NO_ERROR) return error;
  const std::vector<unsigned char> bytes = Encode(record);
  DWORD written = 0;
  if (!WriteFile(temporary.Get(), bytes.data(), static_cast<DWORD>(bytes.size()),
                 &written, nullptr)) return GetLastError();
  if (written != bytes.size()) return ERROR_WRITE_FAULT;
  if (!FlushFileBuffers(temporary.Get())) return GetLastError();
  temporary.Reset();
  // 不替换已有日志；只有完整且落盘的临时文件才原子提交为恢复依据。
  if (!MoveFileExW(temporary_path_.c_str(), journal_path_.c_str(), MOVEFILE_WRITE_THROUGH))
    return GetLastError();
  error = OpenFile(journal_path_, &journal_);
  if (error != NO_ERROR) return error;
  return FlushFileBuffers(journal_.Get()) ? NO_ERROR : GetLastError();
}

DWORD Store::Remove() {
  // 已完成恢复后按句柄删除，不按可被替换的路径删除。
  return DeleteOpened(&journal_);
}

}  // namespace dns_detail
}  // namespace windows
}  // namespace pcli
