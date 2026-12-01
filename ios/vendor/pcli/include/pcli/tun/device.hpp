#pragma once

#include "pcli/result.hpp"
#if defined(_WIN32)
#include "pcli/net/socket.hpp"
#include "pcli/tun/wintun.hpp"
#endif

#include <cstddef>
#include <cstdint>
#include <string>
#include <system_error>
#include <vector>

namespace pcli {
namespace tun {

struct OpenOpts {
  std::string name;
  bool persist;
  /// 仅 netstack 打开。失败时退回普通 TUN，Offload() 为假。
  bool offload;
  OpenOpts() : name("pcli0"), persist(false), offload(false) {}
};

/// IPv6 二期：TUN 边缘的 v6↔v4 转换钩子（实现见 stack/v6_edge）。
/// 没装钩子时（默认，dns.ipv6=false）数据面只多一次判空，行为与内存都不变。
class PacketHook {
 public:
  virtual ~PacketHook() {}
  /// 读到 IPv6 帧时调：原地改写成 IPv4 并返回新长度；返回 0 表示吞掉（丢弃或已本地回包）。
  virtual std::size_t Ingress(std::uint8_t* frame, std::size_t len, std::size_t cap) = 0;
  /// 写出 IPv4 帧前调：返回 true 表示由钩子接管，out 是要写的 IPv6 帧（空 = 丢弃）。
  virtual bool Egress(const std::uint8_t* ip, std::size_t len, std::vector<std::uint8_t>* out) = 0;
};

/// 分散写切片（不依赖 POSIX iovec，跨平台通用）。
struct IoSlice {
  const void* base;
  std::size_t len;
  IoSlice() : base(0), len(0) {}
};

/// TCP 分散直写请求：iov[0] 为 IPv4+TCP 头，其余切片为负载。
struct TcpVecReq {
  const IoSlice* slices;
  int count;
  std::size_t total_len;
  std::uint16_t gso_size;
  bool partial_csum;
  TcpVecReq() : slices(0), count(0), total_len(0), gso_size(0), partial_csum(false) {}
};

class Device {
 public:
  Device();
  Device(const Device&) = delete;
  Device& operator=(const Device&) = delete;
  Device(Device&& other);
  Device& operator=(Device&& other);
  ~Device();

  static Result<Device> Open(const OpenOpts& opts);
#if defined(_WIN32)
  /// 接管已连接的 datagram socket，仅供无特权 IP 包冒烟；不代表 Wintun。
  static Device Adopt(net::Socket socket, const std::string& name);
  net::Socket NativeFd() const;
  /// Wintun 原生事件和接口标识；不伪造 POSIX fd。Adopt 传输的事件为空。
  HANDLE NativeReadEvent() const;
  NET_LUID NativeLuid() const;
#else
  /// 接管一个已打开的 fd（不是 TUN，如 socketpair 一端），析构时关闭。
  static Device Adopt(int fd, const std::string& name);
  int NativeFd() const;
#endif
  const std::string& Name() const;
  bool IsOpen() const;
  bool Offload() const;
  bool SetMtu(int mtu);
  /// TUNSETPERSIST：为真时关掉 fd 网卡也留着（地址、路由跟着留），原地重启用。
  bool SetPersist(bool on);

  Result<std::size_t> Read(void* buffer, std::size_t length);
  /// 读一帧；若 offload 开启且内核已标记校验和有效/待补，TCP 帧不补算校验和并置 *csum_valid=true。
  Result<std::size_t> ReadPacket(void* buffer, std::size_t length, bool* csum_valid);
  Result<std::size_t> Write(const void* buffer, std::size_t length);
  /// ip 是不含 virtio 头的 IPv4。gso_size 是内核切分用的 MSS。
  Result<std::size_t> WriteGso(const void* ip, std::size_t length, std::uint16_t gso_size);
  /// 写一帧 IPv4 TCP：partial_csum 为真表示调用方已在 TCP 校验和栏填入伪首部部分和。
  Result<std::size_t> WriteTcpOffload(const void* ip, std::size_t length, std::uint16_t gso_size,
                                      bool partial_csum);
  /// 写一帧 IPv4 UDP（调用方已在 UDP 校验和栏填入伪首部部分和，走内核 CSUM 卸载）。
  Result<std::size_t> WriteUdpOffload(const void* ip, std::size_t length);
  /// 分散直写 IPv4 TCP 帧（零 payload 拷贝）；装有 IPv6 钩子时自动退回线性写。
  Result<std::size_t> WriteTcpVec(const TcpVecReq& req);
  /// 装 / 卸 v6 边缘钩子（栈线程起来之前装，退出后卸）。
  void SetHook(PacketHook* hook) { hook_ = hook; }
  bool HasHook() const { return hook_ != nullptr; }
  /// 不过钩子直接写（钩子自己的本地回包用）。
  Result<std::size_t> WriteRaw(const void* buffer, std::size_t length);

 private:
#if defined(_WIN32)
  Device(net::Socket socket, const std::string& name, bool offload);
#else
  Device(int fd, const std::string& name, bool offload);
#endif
  void CloseFd();
  Result<std::size_t> ReadOne(void* buffer, std::size_t length, bool skip_tcp_csum,
                              bool* csum_valid);

#if defined(_WIN32)
  Wintun wintun_;
  net::Socket fd_;
#else
  int fd_;
#endif
  std::string name_;
  bool offload_;
  PacketHook* hook_ = nullptr;
};

}  // namespace tun
}  // namespace pcli
