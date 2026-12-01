#pragma once

#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcli/net/h2conn.hpp"
#include "pcli/net/xhttp.hpp"
#include "pcli/net/xhttp_opts.hpp"

namespace pcli {
namespace stack {

/// 一条 HTTP 连接（h2，之后 h3），可以同时跑多条请求流。由 XhttpPool 拨号和驱动。
class MuxConn {
 public:
  virtual ~MuxConn() {}
  /// 给 poll 的 fd 和事件；没有 fd 时 fd 为 -1。
  virtual void FillPoll(net::PollFd* p) const = 0;
  /// 连接 / 握手 / 收帧。revents 为 0 时也可以调（只推进定时器）。
  virtual void Drive(short revents, std::int64_t now_ms) = 0;
  /// 下一个定时器的毫秒数，没有为 -1。
  virtual int WaitMs(std::int64_t now_ms) const = 0;
  virtual bool Ready() const = 0;
  virtual bool Dead() const = 0;
  /// 不能再开新流（GOAWAY）。
  virtual bool GoingAway() const = 0;
  virtual void Flush() = 0;
  virtual std::size_t Streams() const = 0;
  virtual int OpenStream(const h2::Request& req) = 0;
  virtual int Send(std::uint32_t id, const std::uint8_t* data, std::size_t n, bool fin) = 0;
  virtual int Recv(std::uint32_t id, std::uint8_t* buf, std::size_t n) = 0;
  virtual std::int64_t SendRoom(std::uint32_t id) const = 0;
  virtual std::int64_t NewStreamRoom() const = 0;
  virtual int Status(std::uint32_t id) const = 0;
  virtual bool Readable(std::uint32_t id) const = 0;
  virtual bool Eof() const = 0;
  virtual void Close(std::uint32_t id) = 0;
  /// 强制关掉整条连接（ipPool 的 drainSecs 到期）。
  virtual void Kill() = 0;
};

/// 一端的拨号参数（上行用出站本身，下行用 downloadSettings）。
typedef xhttp::Endpoint XhttpEndpoint;

/// 亲和键：同一客户端源 IP 访问同一目标域名（没有域名时用目标 IP）得到同一个值，不含端口，
/// 域名不分大小写。结果永不为 0（0 表示不要亲和）。三个出站入口共用，保证口径一致。
inline std::uint64_t XhttpAffinityKey(std::uint32_t src_be, const std::string& domain,
                                      std::uint32_t dst_be) {
  std::uint64_t h = 1469598103934665603ULL;
  for (int i = 0; i < 4; ++i) {
    h ^= static_cast<unsigned char>(src_be >> (8 * i));
    h *= 1099511628211ULL;
  }
  if (domain.empty()) {
    for (int i = 0; i < 4; ++i) {
      h ^= static_cast<unsigned char>(dst_be >> (8 * i));
      h *= 1099511628211ULL;
    }
  } else {
    for (std::size_t i = 0; i < domain.size(); ++i) {
      unsigned char c = static_cast<unsigned char>(domain[i]);
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<unsigned char>(c - 'A' + 'a');
      }
      h ^= c;
      h *= 1099511628211ULL;
    }
  }
  return h == 0 ? 1 : h;
}

/// 一条代理流的拨号参数。
struct XhttpDial {
  XhttpEndpoint up;
  std::string egress;
  xhttp::Mode mode;
  /// 必填：出站的 xhttp 参数（host 已按 host > SNI > 地址补好）。
  xhttp::OptsPtr opts;
  /// ipPool 的亲和键（XhttpAffinityKey）；0 = 不要求亲和。
  std::uint64_t affinity;
  XhttpDial() : mode(xhttp::kPacketUp), affinity(0) {}
};

class XhttpPool;

/// 一条 XHTTP 代理流（stream-one / stream-up / packet-up），跑在 XhttpPool 的共享连接上。
/// Fd() 是一个 eventfd：有数据可读、流结束、握手能推进或发送窗口放开时可读，调用方照常 poll。
/// Read / Write 的返回值同 tls::Session（正数字节，0 结束，-1 稍后，-2 失败）。
class XhttpStream {
 public:
  XhttpStream();
  ~XhttpStream();

  bool Open(XhttpPool* pool, const XhttpDial& dial);
  net::Socket Fd() const;
  /// 1 就绪（请求已排进连接），0 等连接，-1 失败。
  int Handshake();
  bool Ready() const;
  bool Failed() const;
  int Read(std::uint8_t* buf, std::size_t n);
  int Write(const std::uint8_t* data, std::size_t n);
  void Shutdown();
  /// 已收下没交给调用方的正文（或流已结束）。
  bool Buffered() const;

 private:
  friend class XhttpPool;
  XhttpStream(const XhttpStream&);
  XhttpStream& operator=(const XhttpStream&);
  struct Impl;
  Impl* impl_;
};

/// XMUX 连接池（同 Xray splithttp/mux.go）。每个跑代理的线程一个，由栈循环驱动：
/// AppendPoll → poll → DriveAll，超时取 WaitMs。XhttpStream 用 Current() 找本线程的池。
class XhttpPool {
 public:
  XhttpPool();
  ~XhttpPool();

  static XhttpPool* Current();
  static void SetCurrent(XhttpPool* pool);

  void AppendPoll(std::vector<net::PollFd>* pfds) const;
  void DriveAll();
  int WaitMs() const;
  std::size_t ConnCount() const;
  /// 出口网卡变了：现有连接都不再分配新流，跑完就关。
  void RetireAll();

  struct Client;
  struct Impl;

 private:
  friend class XhttpStream;
  XhttpPool(const XhttpPool&);
  XhttpPool& operator=(const XhttpPool&);
  Impl* impl_;
};

}  // namespace stack
}  // namespace pcli
