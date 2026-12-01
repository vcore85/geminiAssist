#pragma once
#include "pcli/net/socket.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "pcli/net/hpack.hpp"

namespace pcli {
namespace tls {
class Session;
}
namespace h2 {

/// 连接参数。窗口是我们给对端的接收窗口。
struct Opts {
  /// SETTINGS_INITIAL_WINDOW_SIZE（每条流）。
  std::uint32_t stream_window;
  /// 连接级接收窗口（握手时用 WINDOW_UPDATE 从 65535 补到这个值）。
  std::uint32_t conn_window;
  Opts() : stream_window(65535), conn_window(65535) {}
};

/// 一个请求。:scheme 按有无 TLS 自动填；CONNECT 只发 :method 和 :authority。
struct Request {
  std::string method;
  std::string path;
  std::string authority;
  std::vector<hpack::Header> headers;
  /// HEADERS 带 END_STREAM（没有正文的 GET）。
  bool end_stream;
  Request() : end_stream(false) {}
};

/// HTTP/2 客户端连接，可同时跑多条流（gun、XHTTP、TrustTunnel 共用）。
/// 明文 h2c 先验知识，或叠在 TLS（ALPN h2）上。非阻塞：调用方在可读 / 可写时调 Pump。
/// - 流的接收窗口按调用方读走的量补（背压到每条流）；连接级窗口收到就补。
/// - 发送遵守对端的 INITIAL_WINDOW_SIZE / MAX_FRAME_SIZE / MAX_CONCURRENT_STREAMS。
class Conn {
 public:
  Conn();
  ~Conn();

  /// 排好 preface + SETTINGS + 连接窗口，等 Flush 发出。fd 和 tls 仍归调用方；有 tls 时 fd 可为 -1。
  bool Open(net::Socket fd, tls::Session* tls, const Opts& opts);
  /// 发 HEADERS，返回流号；连接坏了、收到 GOAWAY 或到了对端并发上限返回 -1。
  int OpenStream(const Request& req);
  /// 把最多 n 字节编成 DATA（受两级发送窗口和发送缓冲上限约束），返回收下的字节数（可为 0）。
  /// fin：全部收下时最后一帧带 END_STREAM；n 为 0 时只发一个空 END_STREAM。流不可写返回 -1。
  int Send(std::uint32_t id, const std::uint8_t* data, std::size_t n, bool fin);
  /// 正数：读到的正文；0：对端正常结束（END_STREAM / RST NO_ERROR / 连接关闭）；
  /// -1：暂时没有；-2：流被重置或连接出错。
  int Recv(std::uint32_t id, std::uint8_t* buf, std::size_t n);
  /// 能发的字节数：min(连接窗口, 流窗口)，发送缓冲满时为 0。
  std::int64_t SendRoom(std::uint32_t id) const;
  /// 新开一条流后马上能发的字节数：min(连接窗口, 对端初始流窗口)，发送缓冲满时为 0。
  std::int64_t NewStreamRoom() const;
  /// 首个响应头的 :status；还没收到为 0，流不存在为 -1。
  int Status(std::uint32_t id) const;
  /// 对端已结束这条流（END_STREAM 或 RST）。
  bool Ended(std::uint32_t id) const;
  /// 还有没交给调用方的正文，或流已结束、调用方还没读到 0。
  bool Readable(std::uint32_t id) const;
  /// 忘掉一条流；对端没结束时补 RST_STREAM(CANCEL)。
  void Close(std::uint32_t id);
  void Ping();

  /// 读套接字直到读空，处理帧，再 Flush。返回 -1 表示连接已坏。
  int Pump();
  /// 1 写空，0 套接字堵，-1 出错。
  int Flush();
  bool WantWrite() const;
  /// TLS 里已解密还没读的字节（poll 不会再提醒）。
  bool Pending() const;
  bool Dead() const { return dead_; }
  /// 收到 GOAWAY 后不能再开新流。
  bool GoingAway() const { return goaway_; }
  /// 收到连接关闭（EOF）。
  bool Eof() const { return eof_; }
  std::size_t Streams() const { return streams_.size(); }
  /// 对端的 PING ACK 计数（保活用）。
  std::uint64_t PingAcks() const { return ping_acks_; }
  /// 累计从套接字读到的字节（保活看有没有动静）。
  std::uint64_t RxTotal() const { return rx_total_; }

  static bool SelfCheck();

 private:
  struct Stream {
    std::int64_t send_window;
    std::vector<std::uint8_t> rx;
    std::size_t rx_head;
    std::int64_t unacked;
    int status;
    bool ended;
    bool reset;
    bool local_fin;
    Stream()
        : send_window(0), rx_head(0), unacked(0), status(0), ended(false), reset(false),
          local_fin(false) {}
  };

  Conn(const Conn&);
  Conn& operator=(const Conn&);
  int IoWrite(const std::uint8_t* p, std::size_t n);
  int IoRead(std::uint8_t* p, std::size_t n);
  void PutFrame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream,
                const std::uint8_t* p, std::size_t n);
  void PutWindowUpdate(std::uint32_t stream, std::uint32_t incr);
  int HandleFrames();
  int OnFrame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream, const std::uint8_t* p,
              std::size_t len);
  void OnSettings(std::uint8_t flags, const std::uint8_t* p, std::size_t len);
  int OnData(std::uint32_t stream, std::uint8_t flags, const std::uint8_t* p, std::size_t len);
  int OnHeaderBlock();
  void OnGoaway(const std::uint8_t* p, std::size_t len);
  Stream* Find(std::uint32_t id);
  const Stream* Find(std::uint32_t id) const;

  net::Socket fd_;
  tls::Session* tls_;
  Opts opts_;
  bool dead_;
  bool eof_;
  bool goaway_;
  std::vector<std::uint8_t> tx_;
  std::vector<std::uint8_t> rx_;
  hpack::Decoder dec_;
  std::uint32_t hdr_stream_;
  bool hdr_end_stream_;
  std::vector<std::uint8_t> hdr_block_;
  std::int64_t conn_send_;
  std::int64_t peer_init_;
  std::size_t peer_frame_;
  std::size_t peer_streams_;
  std::int64_t conn_unacked_;
  std::uint32_t next_id_;
  std::uint64_t ping_acks_;
  std::uint64_t rx_total_;
  std::map<std::uint32_t, Stream> streams_;
};

}  // namespace h2
}  // namespace pcli
