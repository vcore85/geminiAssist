#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace quic {
struct Conn;
struct StreamData;
}

namespace h3 {

/// 一个 HTTP/3 头。名字必须小写。
struct Header {
  std::string name;
  std::string value;
  Header() {}
  Header(const std::string& n, const std::string& v) : name(n), value(v) {}
};

/**
 * @brief nghttp3 客户端的薄封装，挂在一条 quic::Conn 上。
 *
 * 只管 nghttp3 认识的流（控制流、QPACK 流、Request 开的请求流）。协议层自己开的
 * 裸双向流（hy2 代理流）登记成 quic::Pipe，不经过这里。协议层的 quic::Hooks 把
 * 没登记的流事件转给 OnStreamData / OnAcked / ... 这几个入口。
 */
class Session {
 public:
  Session();
  ~Session();

  /// 握手完成后调：建 nghttp3 客户端，开控制流和两条 QPACK 流。
  bool Start(quic::Conn* c);
  bool Started() const;
  /// nghttp3 报了连接级错误，调用方应拆连接。
  bool Failed() const;
  /// 收到 GOAWAY：不能再开新请求。
  bool GoingAway() const;
  /// 之后开的请求流的接收窗口（字节）。0 或不大于 quic::kRxStreamWin 时用核心的初始窗口。
  void SetRxWindow(std::uint64_t n);
  /// 还在跟踪的请求流数。
  std::size_t Streams() const;
  /// 所有请求体里还没被确认的字节（含未写出）。
  std::size_t TxQueued() const;

  /// 发请求。has_body 为 false 时请求随头结束。返回流 id；-1 失败；-2 流号暂时用完。
  std::int64_t Request(const std::vector<Header>& hdrs, bool has_body);
  /// 追加请求体。fin 时结束请求体。返回收下的字节，-1 流不在或已结束。
  int Send(std::int64_t id, const std::uint8_t* data, std::size_t n, bool fin);
  /// 请求体还没被确认的字节（含未写出）。
  std::size_t Unacked(std::int64_t id) const;

  /// 应答状态码，没收到头为 0，流不在为 -1。
  int Status(std::int64_t id) const;
  /// 应答头里第一个叫 name 的值，没有返回 false。
  bool FindHeader(std::int64_t id, const char* name, std::string* value) const;
  /// 读应答正文。返回字节数，0 暂时没有。读走的字节还给流窗口。
  std::size_t Read(std::int64_t id, std::uint8_t* buf, std::size_t n);
  /// 还没读的应答正文字节。
  std::size_t Buffered(std::int64_t id) const;
  /// 对端已结束应答（FIN）且正文读完。
  bool Eof(std::int64_t id) const;
  /// 流被对端 RESET / 关闭且没有正常结束。
  bool Reset(std::int64_t id) const;
  /// 应用不要这条流了：RESET 两个方向并忘掉。
  void Close(std::int64_t id);

  // ---- quic::Hooks 转发入口 ----
  int OnStreamData(quic::Conn* c, const quic::StreamData& in, std::size_t* used);
  int OnAcked(quic::Conn* c, std::int64_t id, std::uint64_t n);
  void OnStreamClose(quic::Conn* c, std::int64_t id, std::uint64_t app_err);
  void OnStreamReset(quic::Conn* c, std::int64_t id);
  void OnExtendStream(quic::Conn* c, std::int64_t id);
  /// 写一个包。返回包长，0 没有可写，-1 拆连接。
  int WriteOwned(quic::Conn* c, std::uint8_t* buf, std::size_t cap);
  bool Pending() const;

  struct Impl;

 private:
  Session(const Session&);
  Session& operator=(const Session&);
  Impl* impl_;
};

/// 启动自检：nghttp3 版本。
bool SelfCheck();

}  // namespace h3
}  // namespace pcli
