#pragma once

#include "pcli/result.hpp"
#include <wintun.h>

#include <cstddef>
#include <memory>
#include <string>

namespace pcli {
namespace tun {

/// Wintun 接收环借用的报文；析构归还，不复制载荷。所属 Wintun 必须活得更久。
class WintunPacket {
 public:
  WintunPacket();
  WintunPacket(const WintunPacket&) = delete;
  WintunPacket& operator=(const WintunPacket&) = delete;
  WintunPacket(WintunPacket&& other) noexcept;
  WintunPacket& operator=(WintunPacket&& other) noexcept;
  ~WintunPacket();

  BYTE* Data() const { return data_; }
  DWORD Size() const { return size_; }

 private:
  friend class Wintun;
  WintunPacket(BYTE* data, DWORD size, WINTUN_SESSION_HANDLE session,
               WINTUN_RELEASE_RECEIVE_PACKET_FUNC* release);
  void Release();
  BYTE* data_;
  DWORD size_;
  WINTUN_SESSION_HANDLE session_;
  WINTUN_RELEASE_RECEIVE_PACKET_FUNC* release_;
};

/// Windows 原生 TUN 后端。不伪造 POSIX fd，不修改既有适配器、默认路由或 DNS。
class Wintun {
 public:
  Wintun();
  Wintun(const Wintun&) = delete;
  Wintun& operator=(const Wintun&) = delete;
  Wintun(Wintun&& other) noexcept;
  Wintun& operator=(Wintun&& other) noexcept;
  ~Wintun();

  /// 只加载 EXE 同目录的官方 DLL 并验证所用导出，不创建适配器。
  static std::error_code CheckLibrary();
  /// 创建本进程独占的新适配器；同名已存在时失败。默认双环各 1 MiB。
  static Result<Wintun> Open(const std::wstring& name, DWORD capacity = 0x100000);
  bool IsOpen() const;
  /// 借用 session 的事件，调用方不能 CloseHandle；Close 后失效。
  HANDLE ReadEvent() const;
  NET_LUID Luid() const;
  /// 空环返回 resource_unavailable_try_again，其他错误保留 Win32 错误码。
  Result<WintunPacket> Receive();
  /// 从接收环回包时只复制到独立发送环，不额外分配临时载荷。
  Result<std::size_t> Write(const void* packet, std::size_t length);
  void Close();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tun
}  // namespace pcli
