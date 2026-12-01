#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// HTTP CONNECT 账号。user 为空则不发 Proxy-Authorization。
struct HttpCfg {
  std::string user;
  std::string pass;
};

struct HttpAddr {
  std::uint32_t be_addr;
  std::uint16_t port;
  std::string domain;
  HttpAddr() : be_addr(0), port(0) {}
};

/// 出站 HTTP CONNECT。读到 HTTP/1.0 或 1.1 的 200 后原样转发。没有 UDP。
class Http {
 public:
  Http();
  ~Http();

  bool Start(const HttpCfg& cfg, const HttpAddr& addr, std::vector<std::uint8_t>* header);
  int Feed(const std::uint8_t* data, std::size_t n,
           std::vector<std::vector<std::uint8_t> >* pieces);
  bool Seal(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out);
  bool HeaderDone() const;

 private:
  struct Impl;
  Impl* impl_;
  Http(const Http&);
  Http& operator=(const Http&);
};

}  // namespace protocol
}  // namespace pcli
