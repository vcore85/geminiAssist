#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// SOCKS5 账号。user 为空则不认证。
struct SocksCfg {
  std::string user;
  std::string pass;
};

struct SocksAddr {
  std::uint32_t be_addr;
  std::uint16_t port;
  std::string domain;
  SocksAddr() : be_addr(0), port(0) {}
};

struct SocksBind {
  std::uint32_t be;
  std::uint16_t port;
  std::size_t used;
  SocksBind() : be(0), port(0), used(0) {}
};

struct SocksPkt {
  const std::uint8_t* data;
  std::size_t n;
  SocksPkt() : data(0), n(0) {}
};

/// 一条 TCP。先方法协商，可选用户名密码，再 CONNECT。成功后原样转发。
class Socks5 {
 public:
  Socks5();
  ~Socks5();

  bool Start(const SocksCfg& cfg, const SocksAddr& addr, std::vector<std::uint8_t>* header);
  int Feed(const std::uint8_t* data, std::size_t n,
           std::vector<std::vector<std::uint8_t> >* pieces);
  bool TakeTx(std::vector<std::uint8_t>* out);
  bool Seal(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out);
  bool HeaderDone() const;

 private:
  struct Impl;
  Impl* impl_;
  Socks5(const Socks5&);
  Socks5& operator=(const Socks5&);
};

bool SocksGreeting(const SocksCfg& cfg, std::vector<std::uint8_t>* out);
bool SocksAuth(const SocksCfg& cfg, std::vector<std::uint8_t>* out);
bool SocksAssociate(std::vector<std::uint8_t>* out);
int SocksMethod(const std::uint8_t* data, std::size_t n, std::uint8_t* method);
int SocksAuthOk(const std::uint8_t* data, std::size_t n);
int SocksReply(const std::uint8_t* data, std::size_t n, SocksBind* bind);
bool SocksSealUdp(const SocksAddr& addr, const SocksPkt& pkt, std::vector<std::uint8_t>* out);

struct SocksUdpMsg {
  SocksAddr from;
  std::vector<std::uint8_t> payload;
};

int SocksReadUdp(const std::uint8_t* data, std::size_t n, SocksUdpMsg* msg);
int SocksOpenUdp(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* payload);

}  // namespace protocol
}  // namespace pcli
