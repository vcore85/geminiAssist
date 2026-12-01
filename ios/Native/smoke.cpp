#include "pcli_ios.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>

namespace {
using Clock = std::chrono::steady_clock;
void Expect(bool ok, const char* context) {
  if (!ok) { std::fprintf(stderr, "smoke: %s (errno=%d, ready=%d)\n", context, errno, ga_pcli_ready()); std::exit(1); }
}
struct FD {
  explicit FD(int fd) : value(fd) {}
  FD(const FD&) = delete;
  FD(FD&& other) noexcept : value(other.value) { other.value = -1; }
  int value;
  ~FD() { if (value >= 0) ::close(value); }
};
FD Listen(sockaddr_in* addr) {
  FD s{::socket(AF_INET, SOCK_STREAM, 0)};
  Expect(s.value >= 0, "socket");
  *addr = {};
  addr->sin_family = AF_INET;
  addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  Expect(::bind(s.value, reinterpret_cast<sockaddr*>(addr), sizeof(*addr)) == 0, "bind");
  socklen_t len = sizeof(*addr);
  Expect(::getsockname(s.value, reinterpret_cast<sockaddr*>(addr), &len) == 0, "getsockname");
  Expect(::listen(s.value, 4) == 0, "listen");
  return s;
}
FD Connect(const sockaddr_in& addr) {
  FD s{::socket(AF_INET, SOCK_STREAM, 0)};
  Expect(s.value >= 0, "client socket");
  timeval deadline{3, 0};
  Expect(::setsockopt(s.value, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof(deadline)) == 0, "recv timeout");
  Expect(::connect(s.value, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0, "connect");
  return s;
}
void Send(int fd, const std::string& bytes) {
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const auto n = ::send(fd, bytes.data() + offset, bytes.size() - offset, 0);
    Expect(n > 0, "send");
    offset += static_cast<std::size_t>(n);
  }
}
std::string Recv(int fd, std::size_t size) {
  std::string out(size, '\0');
  std::size_t offset = 0;
  while (offset < size) {
    const auto n = ::recv(fd, &out[offset], size - offset, 0);
    Expect(n > 0, "receive");
    offset += static_cast<std::size_t>(n);
  }
  return out;
}
std::string RecvHeader(int fd) {
  std::string header;
  while (header.size() < 8192 && header.find("\r\n\r\n") == std::string::npos) header += Recv(fd, 1);
  return header;
}
void Write(const char* path, const std::string& body) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  Expect(static_cast<bool>(file << body), "write generated config");
}
std::string Check(const char* path) {
  char* result = ga_pcli_check(path);
  Expect(result != nullptr, "check allocation");
  std::string text(result);
  ga_pcli_free(result);
  return text;
}
int Wait() {
  const auto until = Clock::now() + std::chrono::seconds(5);
  while (Clock::now() < until) {
    const int ready = ga_pcli_ready();
    if (ready != 0 || !ga_pcli_running()) return ga_pcli_ready();
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return 0;
}
}  // namespace

int main(int argc, char** argv) {
  Expect(argc == 2, "CA path argument");
  Expect(std::string(ga_pcli_version()) == "0.2.307", "version");
  char path[] = "/tmp/ga-pcli-smoke-XXXXXX";
  FD config{::mkstemp(path)};
  Expect(config.value >= 0, "temporary config");
  sockaddr_in bound;
  FD occupied = Listen(&bound);
  auto Config = [&](const std::string& outbound, const char* host = "127.0.0.1", const char* final = "node") {
    return "{\"gemini_auth\":{\"username\":\"smoke\",\"password\":\"0123456789abcdef0123456789abcdef\"},\"inbound\":{\"mixed_listen\":\"" + std::string(host) + ":" +
           std::to_string(ntohs(bound.sin_port)) + "\"},\"outbounds\":[" + outbound +
           "],\"route\":{\"final\":\"" + final + "\"}}";
  };
  const std::string direct = R"({"name":"node","type":"direct"})";
  Write(path, Config(direct, "0.0.0.0"));
  Expect(!Check(path).empty(), "reject non-loopback");
  Write(path, Config(R"({"name":"node","type":"vless","reality":{"enabled":true}})"));
  Expect(Check(path).find("REALITY") != std::string::npos, "reject REALITY explicitly");
  Write(path, Config(R"({"name":"node","type":"vmess","network":"xhttp"})"));
  Expect(!Check(path).empty(), "reject XHTTP");
  Write(path, Config(R"({"name":"node","type":"trojan","insecure":true})"));
  Expect(!Check(path).empty(), "reject insecure");
  Write(path, Config(direct));
  Expect(Check(path).empty(), "direct config valid");
  Expect(ga_pcli_start(path, argv[1]) == 0 && Wait() == -EADDRINUSE, "occupied bind reports errno");
  Expect(ga_pcli_stop() == 0, "failed start joins");
  ::close(occupied.value);
  occupied.value = -1;

  sockaddr_in target;
  FD server = Listen(&target);
  const unsigned port = ntohs(target.sin_port);
  std::thread echo([&] {
    for (int i = 0; i < 2; ++i) {
      FD peer{::accept(server.value, nullptr, nullptr)};
      Expect(peer.value >= 0, "echo accept");
      Expect(Recv(peer.value, 4) == "ping", "pcli forwards upload");
      Send(peer.value, "pong");
    }
  });
  Expect(ga_pcli_start(path, argv[1]) == 0 && Wait() == 1, "real listener ready");
  Expect(ga_pcli_start(path, argv[1]) == -EBUSY && !Check(path).empty(), "lifecycle serialized");
  {
    auto s = Connect(bound);
    Send(s.value, "CONNECT localhost:" + std::to_string(port) + " HTTP/1.1\r\n\r\n");
    Expect(RecvHeader(s.value).find(" 407 ") != std::string::npos, "unauthenticated HTTP cannot use the node");
  }
  {
    auto s = Connect(bound);
    Send(s.value, std::string("\x05\x01\x00", 3));
    Expect(Recv(s.value, 2) == std::string("\x05\xff", 2), "unauthenticated SOCKS cannot use the node");
  }
  {
    auto s = Connect(bound);
    Send(s.value, "CONNECT localhost:" + std::to_string(port) + " HTTP/1.1\r\nProxy-Authorization: Basic c21va2U6YmFk\r\n\r\n");
    Expect(RecvHeader(s.value).find(" 407 ") != std::string::npos, "incorrect HTTP password must be rejected");
  }
  {
    auto s = Connect(bound);
    Send(s.value, std::string("\x05\x01\x02", 3));
    Expect(Recv(s.value, 2) == std::string("\x05\x02", 2), "SOCKS5 auth offered");
    Send(s.value, std::string("\x01\x05", 2) + "smoke" + std::string("\x03", 1) + "bad");
    Expect(Recv(s.value, 2) == std::string("\x01\x01", 2), "incorrect SOCKS5 password must be rejected");
  }
  {
    auto s = Connect(bound);
    Send(s.value, "CONNECT localhost:" + std::to_string(port) + " HTTP/1.1\r\nProxy-Authorization: Basic c21va2U6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\r\n\r\n");
    Expect(RecvHeader(s.value).find(" 200 ") != std::string::npos, "HTTP CONNECT works");
    Send(s.value, "ping");
    Expect(Recv(s.value, 4) == "pong", "HTTP CONNECT payload");
  }
  {
    auto s = Connect(bound);
    Send(s.value, std::string("\x05\x01\x02", 3));
    Expect(Recv(s.value, 2) == std::string("\x05\x02", 2), "SOCKS5 requires authentication");
    Send(s.value, std::string("\x01\x05", 2) + "smoke" + std::string("\x20", 1) + "0123456789abcdef0123456789abcdef");
    Expect(Recv(s.value, 2) == std::string("\x01\x00", 2), "SOCKS5 validates instance credentials");
    std::string req("\x05\x01\x00\x01\x7f\x00\x00\x01", 8);
    req.push_back(static_cast<char>(port >> 8));
    req.push_back(static_cast<char>(port));
    Send(s.value, req);
    Expect(Recv(s.value, 10).substr(0, 2) == std::string("\x05\x00", 2), "SOCKS5 CONNECT works");
    Send(s.value, "ping");
    Expect(Recv(s.value, 4) == "pong", "SOCKS5 payload");
  }
  echo.join();
  const auto stop = Clock::now();
  Expect(ga_pcli_stop() == 0 && Clock::now() - stop < std::chrono::milliseconds(500), "bounded idle stop");
  Expect(!ga_pcli_ready() && !ga_pcli_running(), "cleared state");
  // An actual upstream HTTP proxy must receive the original destination, not
  // a direct fallback. The destination is intentionally not resolvable.
  for (const char* tag : {"node", "direct"}) {
    sockaddr_in upstream;
    FD upstream_server = Listen(&upstream);
    Write(path, Config("{\"name\":\"" + std::string(tag) + "\",\"type\":\"http\",\"server\":\"127.0.0.1\",\"port\":" +
                       std::to_string(ntohs(upstream.sin_port)) + "}", "127.0.0.1", tag));
    Expect(Check(path).empty(), "check HTTP upstream independent of its name");
    std::thread remote([&] {
      FD peer{::accept(upstream_server.value, nullptr, nullptr)};
      Expect(peer.value >= 0, "upstream accept");
      Expect(RecvHeader(peer.value).find("CONNECT local-smoke.invalid:443 HTTP/") == 0, "real HTTP outbound");
      Send(peer.value, "HTTP/1.1 200 OK\r\n\r\n");
      Expect(Recv(peer.value, 4) == "ping", "HTTP outbound upload");
      Send(peer.value, "pong");
    });
    Expect(ga_pcli_start(path, argv[1]) == 0 && Wait() == 1, "restart after stop");
    {
      auto s = Connect(bound);
      Send(s.value, "CONNECT local-smoke.invalid:443 HTTP/1.1\r\nProxy-Authorization: Basic c21va2U6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\r\n\r\n");
      Expect(RecvHeader(s.value).find(" 200 ") != std::string::npos, "named direct proxy must not become a direct route");
      Send(s.value, "ping");
      Expect(Recv(s.value, 4) == "pong", "HTTP outbound download");
    }
    remote.join();
    Expect(ga_pcli_stop() == 0 && ga_pcli_stop() == 0, "idempotent stop");
  }
  Expect(ga_pcli_start(path, path) == 0 && Wait() == -EINVAL, "invalid CA is rejected");
  Expect(ga_pcli_stop() == 0, "join after CA error");
  ::unlink(path);
}
