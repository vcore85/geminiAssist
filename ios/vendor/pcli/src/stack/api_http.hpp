#pragma once

#include "api_service.hpp"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace pcli {
namespace stack {
namespace api {

/// 解析好的一条请求。头名已转小写。
struct HttpRequest {
  std::string method;
  /// 去掉查询串、已 %-解码的路径。
  std::string path;
  /// 原始查询串（不含 ?）。
  std::string query;
  std::vector<std::pair<std::string, std::string> > headers;
  std::string body;

  /// 头值；没有返回空串。name 用小写。
  std::string Header(const char* name) const;
  /// 查询参数（已解码）；没有返回空串。
  std::string Query(const char* key) const;
  bool HasQuery(const char* key) const;
};

/// 推流方式：WebSocket 文本帧，或 HTTP chunked（每条一行 JSON）。
enum StreamKind { kStreamNone = 0, kStreamWs = 1, kStreamChunked = 2 };

/// 一个客户端。handler 可以把它挂起（等异步结果）或转成推流。
struct HttpConn {
  net::Socket fd;
  std::uint64_t id;
  std::string in;
  std::string out;
  /// 写完 out 就关。
  bool close_after;
  /// 已收完一条请求、在等 handler 异步回复。
  bool parked;
  bool dead;
  StreamKind stream;
  /// handler 自定义的推流主题与参数。
  int topic;
  int interval_ms;
  int level;
  std::int64_t next_push_ms;
  std::int64_t idle_ms;
  /// 本条请求的 Origin 与私网预检标记，写 CORS 头用。
  std::string origin;
  bool pna;
  HttpConn()
      : fd(net::kInvalidSocket), id(0), close_after(false), parked(false), dead(false),
        stream(kStreamNone),
        topic(0), interval_ms(0), level(0), next_push_ms(0), idle_ms(0), pna(false) {}
};

class HttpHandler {
 public:
  virtual ~HttpHandler() {}
  /// 每条完整请求一次。须在返回前 Reply / Park / 转推流之一。
  virtual void OnRequest(HttpConn* c, const HttpRequest& req) = 0;
};

/// CORS 设置（clash_api.access_control_*）。
struct CorsCfg {
  std::vector<std::string> origins;
  bool private_network;
  CorsCfg() : private_network(false) {}
};

/// 非阻塞 HTTP/1.1 服务（keep-alive，Content-Length 请求体），可升级 WebSocket。
/// 只在一个线程（栈线程）上用。
class HttpServer {
 public:
  HttpServer();
  ~HttpServer();

  /// spec 为 "IPv4:PORT"。
  bool Listen(const std::string& spec);
  /// 暂存监听变更；空 spec 停止监听，同一地址复用当前 socket。
  bool PrepareListen(const std::string& spec);
  /// 提交或取消暂存变更；现有连接不受监听切换影响。
  void CommitListen();
  void AbortListen();
  void Close();
  bool Active() const { return listen_fd_ != net::kInvalidSocket; }
  void SetHandler(HttpHandler* h) { handler_ = h; }
  void SetCors(const CorsCfg& cors) { cors_ = cors; }

  void FillPoll(std::vector<net::PollFd>* pfds);
  void Drive(const std::vector<net::PollFd>& pfds, std::int64_t now_ms);

  void Reply(HttpConn* c, int status, const char* ctype, const std::string& body);
  void ReplyJson(HttpConn* c, int status, const std::string& json) {
    Reply(c, status, "application/json; charset=utf-8", json);
  }
  /// 已经拼好的头（不含 CORS / Content-Length）+ 体。
  void ReplyHead(HttpConn* c, int status, const std::string& extra_head,
                 const std::string& body);
  /// 回 101 并转成 WebSocket 推流。请求不是升级时返回 false。
  bool UpgradeWs(HttpConn* c, const HttpRequest& req);
  /// 回 200 chunked 并转成推流。
  void StartChunked(HttpConn* c, const char* ctype);
  /// 推一条（WS 文本帧或一个 chunk）。积压超上限时断开。
  void Push(HttpConn* c, const std::string& text);
  /// 解除挂起后继续处理同一连接里排着的请求。
  void Resume(HttpConn* c);

  std::vector<HttpConn*>& Conns() { return conns_; }
  HttpConn* Find(std::uint64_t id);
  /// 关闭旧鉴权连接；保留的异步结果连接回复后也必须关闭。
  void DropConnectionsExcept(const std::vector<std::uint64_t>& ids);

 private:
  HttpServer(const HttpServer&);
  HttpServer& operator=(const HttpServer&);
  void Accept(std::int64_t now_ms);
  void ReadConn(HttpConn* c);
  void Parse(HttpConn* c);
  bool ParseOne(HttpConn* c);
  void ReadWs(HttpConn* c);
  void Flush(HttpConn* c);
  void Kill(HttpConn* c);
  std::string CorsHead(const HttpConn* c) const;

  net::Socket listen_fd_;
  net::Socket staged_fd_;
  std::string listen_spec_;
  std::string staged_spec_;
  bool listen_prepared_;
  bool reuse_listener_;
  std::uint64_t next_id_;
  HttpHandler* handler_;
  CorsCfg cors_;
  std::vector<HttpConn*> conns_;
  std::size_t poll_base_;
  std::size_t poll_n_;
  bool polled_;
};

/// %XX 与 + 解码。
std::string UrlDecode(const std::string& in);

}  // namespace api
}  // namespace stack
}  // namespace pcli
