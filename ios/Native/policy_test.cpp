#include "pcli_ios.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {
const char* proxy = R"({"name":"node","type":"http","server":"127.0.0.1","port":9})";
void Expect(bool condition, const char* message) {
  if (!condition) { std::fprintf(stderr, "policy: %s\n", message); std::exit(1); }
}
std::string Config(const std::string& outbounds, const std::string& route, const std::string& extra = "") {
  return R"({"gemini_auth":{"username":"smoke","password":"0123456789abcdef0123456789abcdef"},"inbound":{"mixed_listen":"127.0.0.1:15330"},"outbounds":[)" + outbounds +
         "],\"route\":" + route + extra + "}";
}
bool Valid(const char* path, const std::string& text) {
  std::ofstream file(path, std::ios::trunc); file << text; file.close();
  char* error = ga_pcli_check(path);
  Expect(error != nullptr, "allocated diagnostic");
  const bool valid = *error == '\0'; ga_pcli_free(error);
  return valid;
}
}
int main() {
  char path[] = "/tmp/ga-policy-XXXXXX";
  const int fd = ::mkstemp(path); Expect(fd >= 0, "temporary config"); ::close(fd);
  Expect(Valid(path, Config(proxy, R"({"final":"node"})")), "valid proxy config");
  Expect(!Valid(path, Config(R"({"name":"node","type":"http","server":"127.0.0.1","port":9,"tls":true})", R"({"final":"node"})")), "HTTP outbound TLS must not be silently removed");
  Expect(!Valid(path, Config(R"({"name":"node","type":"socks5","server":"127.0.0.1","port":9,"tls":true})", R"({"final":"node"})")), "SOCKS TLS must not be silently removed");
  for (const char* final : {R"({"final":{"tag":"node"}})", R"({"final":false})", R"({"final":"unknown"})", "{}"})
    Expect(!Valid(path, Config(proxy, final)), "invalid route final must be rejected, not defaulted");
  Expect(!Valid(path, Config(proxy, R"({"final":"node"})", R"(,"rule_set":[])")), "rule sets must not be silently empty");
  Expect(!Valid(path, Config(proxy, R"({"final":"node"})", R"(,"rules":[])")), "unsupported route rules rejected");
  const std::string bad_group = std::string(proxy) + R"(,{"name":"group","type":"selector","outbounds":["missing"]})";
  Expect(!Valid(path, Config(bad_group, R"({"final":"group"})")), "group cannot reference missing outbound");
  const std::string cycle = R"({"name":"a","type":"selector","outbounds":["b"]},{"name":"b","type":"selector","outbounds":["a"]})";
  Expect(!Valid(path, Config(cycle, R"({"final":"a"})")), "cyclic route graph rejected");
  const std::string duplicate = std::string(proxy) + "," + proxy;
  Expect(!Valid(path, Config(duplicate, R"({"final":"node"})")), "duplicate outbound names rejected");
  const std::string fifo = std::string(path) + "-fifo";
  Expect(::mkfifo(fifo.c_str(), 0600) == 0, "FIFO fixture");
  ::alarm(2);
  Expect(!Valid(path, Config(proxy, R"({"final":"node"})", ",\"rule_set\":[{\"tag\":\"bad\",\"type\":\"local_cache\",\"path\":\"" + fifo + "\"}]")), "file rule sets rejected before I/O");
  ::alarm(0);
  ::unlink(fifo.c_str()); ::unlink(path);
}
