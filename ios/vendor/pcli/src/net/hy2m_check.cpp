#include "pcli/net/hy2m.hpp"
#include "pcli/log.hpp"
#include "mpq_quic.hpp"
#include "pcli_mp.h"
#include "pcli/net/socket.hpp"

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <cstdlib>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>
#endif
#include <cstdio>
#include <cstring>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <algorithm>
#include <string>
#include <vector>

namespace pcli {
namespace hy2m {
#if !defined(_WIN32)
std::uint64_t Hy2mDownUnitShare(const std::uint32_t* ips, int count, int at, bool stripe);
#endif
namespace {

const char kToken[] = "example-hy2m-token";
const char kSni[] = "hy2m.test";

bool CtlOk() {
  std::string buf;
  if (!PutCtl(kCtlAuth, std::string(1, static_cast<char>(kVersion)) + "pw", &buf)) {
    return false;
  }
  CtlMsg m;
  if (TakeCtl(&buf, &m) != 1 || m.type != kCtlAuth || m.body.size() < 2) {
    return false;
  }
  if (!SameToken("abc", "abc") || SameToken("abc", "abd") || SameToken("a", "ab")) {
    return false;
  }
  if (!buf.empty()) {
    return false;
  }
  std::string rx_body;
  std::uint64_t rx = 0;
  if (!PutRxRate(1250000ull, &rx_body) || rx_body.size() != 8 ||
      TakeRxRate(rx_body, &rx) != 1 || rx != 1250000ull) {
    return false;
  }
  if (!PutRxRate(0, &rx_body) || TakeRxRate(rx_body, &rx) != 1 || rx != kRxFloor ||
      !PutRxRate(kRxFloor - 1, &rx_body) || TakeRxRate(rx_body, &rx) != 1 || rx != kRxFloor ||
      !PutRxRate(std::numeric_limits<std::uint64_t>::max(), &rx_body) ||
      TakeRxRate(rx_body, &rx) != 1 || rx != std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  if (TakeRxRate("", &rx) != -1 || TakeRxRate("1234567", &rx) != -1 ||
      TakeRxRate("123456789", &rx) != -1) {
    return false;
  }
  if (!PutCtl(kCtlRxRate, rx_body, &buf) || TakeCtl(&buf, &m) != 1 ||
      m.type != kCtlRxRate || m.body != rx_body || !buf.empty()) {
    return false;
  }
  return true;
}

bool PathWire() {
  PathHop h;
  h.role = kRoleUp;
  h.ip_be = htonl(0x7f000001u);
  h.port = 443;
  h.nport = 2;
  PathHop d = h;
  d.role = kRoleDown;
  d.port = 445;
  d.nport = 1;
  PathHop big = h;
  big.nport = 100;
  std::vector<PathHop> in;
  in.push_back(h);
  in.push_back(d);
  std::string body;
  if (!PutPathTable(in, &body)) {
    return false;
  }
  std::vector<PathHop> out;
  if (TakePathTable(body, &out) != 1 || out.size() != 2 || out[0].role != kRoleUp ||
      out[0].port != 443 || out[0].nport != 2 || out[0].listen != 0 ||
      out[1].role != kRoleDown || out[1].port != 445 || out[1].listen != 0) {
    return false;
  }
  h.listen = 28001;
  h.port = 20000;
  h.nport = 4;
  in.clear();
  in.push_back(h);
  if (!PutPathTable(in, &body) || TakePathTable(body, &out) != 1 || out.size() != 1 ||
      out[0].listen != 28001 || out[0].port != 20000 || out[0].nport != 4) {
    return false;
  }
  h.role = 3;
  in[0] = h;
  if (PutPathTable(in, &body)) {
    return false;
  }
  std::string ok;
  if (!PutPathOk(h.ip_be, 443, &ok)) {
    return false;
  }
  std::uint32_t ip = 0;
  std::uint16_t port = 0;
  if (TakePathOk(ok, &ip, &port) != 1 || ip != h.ip_be || port != 443) {
    return false;
  }
  if (TakePathOk("x", &ip, &port) != -1) {
    return false;
  }
  std::vector<PathHop> wide;
  wide.push_back(big);
  if (!PutPathTable(wide, &body) || TakePathTable(body, &out) != 1 || out[0].nport != 100) {
    return false;
  }
  big.nport = 101;
  wide[0] = big;
  if (PutPathTable(wide, &body)) {
    return false;
  }
  return true;
}

#if !defined(_WIN32)
bool FwdWire() {
  std::string hello;
  std::vector<std::uint16_t> ports;
  ports.push_back(443);
  ports.push_back(444);
  if (!PutFwdHello("tok", ports, &hello)) {
    return false;
  }
  std::vector<std::uint16_t> many(100);
  for (int i = 0; i < 100; ++i) {
    many[static_cast<std::size_t>(i)] = static_cast<std::uint16_t>(30001 + i);
  }
  std::string h100;
  std::vector<std::uint16_t> got100;
  std::string tok100;
  if (!PutFwdHello("tok", many, &h100) ||
      TakeFwdHello(reinterpret_cast<const std::uint8_t*>(h100.data()), h100.size(), &tok100,
                   &got100) != 1 ||
      got100.size() != 100 || got100[99] != 30100) {
    return false;
  }
  std::string tok;
  std::vector<std::uint16_t> got;
  if (TakeFwdHello(reinterpret_cast<const std::uint8_t*>(hello.data()), hello.size(), &tok, &got) !=
          1 ||
      tok != "tok" || got.size() != 2 || got[0] != 443 || got[1] != 444) {
    return false;
  }
  std::string ok;
  if (!PutFwdOk(&ok) || !IsFwdOk(reinterpret_cast<const std::uint8_t*>(ok.data()), ok.size())) {
    return false;
  }
  const std::uint8_t pay[] = {'q', 'u', 'i', 'c'};
  std::string frame;
  if (!PutFwdFrame(kFwdData, 0x00020007u, pay, 4, &frame)) {
    return false;
  }
  std::uint8_t type = 0;
  std::uint32_t tag = 0;
  const std::uint8_t* p = 0;
  std::size_t n = 0;
  if (TakeFwdFrame(reinterpret_cast<const std::uint8_t*>(frame.data()), frame.size(), &type, &tag, &p,
                   &n) != 1 ||
      type != kFwdData || tag != 0x00020007u || n != 4 || std::memcmp(p, pay, 4) != 0) {
    return false;
  }
  if (TakeFwdHello(pay, 4, &tok, &got) != 0) {
    return false;
  }
  std::uint16_t next = 0;
  if (TakeU16(&next, 0, 0) != 1 || next != 2) {
    return false;
  }
  next = 65535;
  const std::uint16_t busy[] = {1};
  if (TakeU16(&next, busy, 1) != 65535 || next != 1) {
    return false;
  }
  if (TakeU16(&next, busy, 1) != 2 || next != 3) {
    return false;
  }
  std::vector<PubRange> pubs;
  PubRange pr;
  pr.listen = 28001;
  pr.pub_start = 20000;
  pr.pub_n = 4;
  pubs.push_back(pr);
  std::string hello2;
  std::vector<std::uint16_t> listens;
  listens.push_back(28001);
  std::vector<PubRange> got_pubs;
  if (!PutFwdHello("tok", listens, pubs, &hello2) ||
      TakeFwdHello(reinterpret_cast<const std::uint8_t*>(hello2.data()), hello2.size(), &tok,
                   &got, &got_pubs) != 1 ||
      got.size() != 1 || got[0] != 28001 || got_pubs.size() != 1 ||
      got_pubs[0].listen != 28001 || got_pubs[0].pub_start != 20000 || got_pubs[0].pub_n != 4) {
    return false;
  }
  std::string unbound;
  if (!PutFwdUnbound(28001, htonl(0x7f000001u), 12345, pay, 4, &unbound)) {
    return false;
  }
  std::uint16_t ul = 0;
  std::uint32_t uip = 0;
  std::uint16_t upo = 0;
  if (TakeFwdUnbound(reinterpret_cast<const std::uint8_t*>(unbound.data()), unbound.size(), &ul,
                     &uip, &upo, &p, &n) != 1 ||
      ul != 28001 || uip != htonl(0x7f000001u) || upo != 12345 || n != 4 ||
      std::memcmp(p, pay, 4) != 0) {
    return false;
  }
  std::string rebind;
  if (!PutFwdRebind(0x6d710001u, htonl(0x7f000001u), 23456, &rebind)) {
    return false;
  }
  std::uint32_t rtag = 0;
  if (TakeFwdRebind(reinterpret_cast<const std::uint8_t*>(rebind.data()), rebind.size(), &rtag,
                    &uip, &upo) != 1 ||
      rtag != 0x6d710001u || upo != 23456) {
    return false;
  }
  return true;
}
#endif

#if !defined(_WIN32)

bool WriteCert(const std::string& dir) {
  EVP_PKEY* pk = EVP_EC_gen("P-256");
  X509* x = X509_new();
  bool ok = pk != 0 && x != 0;
  if (ok) {
    ASN1_INTEGER_set(X509_get_serialNumber(x), 7);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, pk);
    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(kSni), -1, -1, 0);
    X509_set_issuer_name(x, name);
    X509V3_CTX v3;
    X509V3_set_ctx(&v3, x, x, 0, 0, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(0, &v3, NID_subject_alt_name, "DNS:hy2m.test");
    ok = ext != 0 && X509_add_ext(x, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    ok = ok && X509_sign(x, pk, EVP_sha256()) > 0;
  }
  FILE* fc = ok ? std::fopen((dir + "/cert.pem").c_str(), "w") : 0;
  FILE* fk = ok ? std::fopen((dir + "/key.pem").c_str(), "w") : 0;
  ok = fc != 0 && fk != 0 && PEM_write_X509(fc, x) == 1 &&
       PEM_write_PrivateKey(fk, pk, 0, 0, 0, 0, 0) == 1;
  if (fc != 0) {
    std::fclose(fc);
  }
  if (fk != 0) {
    std::fclose(fk);
  }
  X509_free(x);
  EVP_PKEY_free(pk);
  return ok;
}

struct CertDir {
  std::string path;
  const char* get() {
    char tmpl[] = "/tmp/pcli-hy2m-XXXXXX";
    const char* d = ::mkdtemp(tmpl);
    if (d == 0) {
      return 0;
    }
    path = d;
    if (!WriteCert(path)) {
      return 0;
    }
    return path.c_str();
  }
  ~CertDir() {
    if (!path.empty()) {
      ::unlink((path + "/cert.pem").c_str());
      ::unlink((path + "/key.pem").c_str());
      ::rmdir(path.c_str());
    }
  }
};


int SetNb(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 ? 0 : -1;
}

int ListenTcp(std::uint16_t* port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a;
  std::memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof(a);
  const int one = 1;
  if (fd < 0 || SetNb(fd) != 0 || ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
      ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || ::listen(fd, 128) != 0 ||
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    if (fd >= 0) {
      ::close(fd);
    }
    return -1;
  }
  *port = ntohs(a.sin_port);
  return fd;
}

int ListenUdp(std::uint16_t* port, std::uint16_t listen = 0) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  sockaddr_in a;
  std::memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(listen);
  socklen_t len = sizeof(a);
  if (fd < 0 || SetNb(fd) != 0 || ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 ||
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    if (fd >= 0) {
      ::close(fd);
    }
    return -1;
  }
  *port = ntohs(a.sin_port);
  return fd;
}

bool ProbeUdpBlock(std::uint16_t base, const std::uint16_t* offsets, std::size_t count) {
  std::vector<int> fds;
  fds.reserve(count);
  bool ok = true;
  for (std::size_t i = 0; i < count; ++i) {
    const unsigned port = static_cast<unsigned>(base) + offsets[i];
    if (port == 0 || port > 65535u) {
      ok = false;
      break;
    }
    std::uint16_t bound = 0;
    const int fd = ListenUdp(&bound, static_cast<std::uint16_t>(port));
    if (fd < 0) {
      ok = false;
      break;
    }
    fds.push_back(fd);
  }
  for (std::size_t i = 0; i < fds.size(); ++i) {
    ::close(fds[i]);
  }
  return ok;
}

std::uint16_t FindFreeUdpBlock(std::uint16_t seed, std::uint16_t step,
                               const std::uint16_t* offsets, std::size_t count) {
  std::uint16_t max_off = 0;
  for (std::size_t i = 0; i < count; ++i) {
    if (offsets[i] > max_off) {
      max_off = offsets[i];
    }
  }
  const unsigned lo = 20000u;
  const unsigned hi = 60000u > max_off ? 60000u - max_off : lo;
  unsigned cur = (seed < lo || seed > hi) ? lo : seed;
  for (int tries = 0; tries < 64; ++tries) {
    if (ProbeUdpBlock(static_cast<std::uint16_t>(cur), offsets, count)) {
      return static_cast<std::uint16_t>(cur);
    }
    cur += step;
    if (cur > hi) {
      cur = lo + ((cur - lo) % step);
    }
  }
  return seed;
}

void EchoTcp(int listen_fd, int* acc) {
  if (*acc < 0) {
    const int c = ::accept(listen_fd, 0, 0);
    if (c >= 0) {
      SetNb(c);
      *acc = c;
    }
  }
  if (*acc < 0) {
    return;
  }
  std::uint8_t buf[1024];
  const ssize_t n = ::recv(*acc, buf, sizeof(buf), MSG_DONTWAIT);
  if (n > 0) {
    ::send(*acc, buf, static_cast<std::size_t>(n), MSG_DONTWAIT);
  }
}

void EchoUdp(int fd) {
  for (int i = 0; i < 32; ++i) {
    std::uint8_t buf[2048];
    sockaddr_in from;
    socklen_t fl = sizeof(from);
    const ssize_t n =
        ::recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
    if (n <= 0) {
      return;
    }
    ::sendto(fd, buf, static_cast<std::size_t>(n), 0, reinterpret_cast<sockaddr*>(&from), fl);
  }
}

void SendBlob(int listen_fd, int* acc, const std::uint8_t* blob, std::size_t n, std::size_t* off) {
  if (acc == 0 || blob == 0 || off == 0) {
    return;
  }
  if (*acc < 0) {
    const int c = ::accept(listen_fd, 0, 0);
    if (c >= 0) {
      SetNb(c);
      *acc = c;
    }
  }
  if (*acc < 0 || *off >= n) {
    return;
  }
  const ssize_t w = ::send(*acc, blob + *off, n - *off, MSG_DONTWAIT);
  if (w > 0) {
    *off += static_cast<std::size_t>(w);
  }
}

/// 回环上模拟不同公网源 IP，仅代理中继到 hub 的 UDP，不改真实中继的数据面。
struct RoleProxy {
  int fd;
  int upstream;
  sockaddr_in hub;
  sockaddr_in relay;
  RoleProxy() : fd(-1), upstream(-1) {
    std::memset(&hub, 0, sizeof(hub));
    std::memset(&relay, 0, sizeof(relay));
  }
  ~RoleProxy() {
    if (upstream >= 0) {
      ::close(upstream);
    }
    if (fd >= 0) {
      ::close(fd);
    }
  }
  bool Start(std::uint32_t ip, std::uint16_t port) {
    fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in local;
    std::memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = ip;
    hub.sin_family = AF_INET;
    hub.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hub.sin_port = htons(port);
    return fd >= 0 && SetNb(fd) == 0 &&
           ::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0;
  }
  std::uint16_t Port() const {
    sockaddr_in local;
    socklen_t n = sizeof(local);
    return ::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &n) == 0
               ? ntohs(local.sin_port) : 0;
  }
  bool Hello(const std::vector<std::uint16_t>& ports) {
    std::string hello;
    if (!PutFwdHello(kToken, ports, &hello)) {
      return false;
    }
    return ::sendto(upstream >= 0 ? upstream : fd, hello.data(), hello.size(), 0,
                     reinterpret_cast<const sockaddr*>(&hub), sizeof(hub)) ==
           static_cast<ssize_t>(hello.size());
  }
  bool Rebind(const std::vector<std::uint16_t>& ports) {
    sockaddr_in local;
    socklen_t n = sizeof(local);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &n) != 0) {
      return false;
    }
    if (upstream >= 0) {
      ::close(upstream);
      upstream = -1;
    }
    local.sin_port = 0;
    upstream = ::socket(AF_INET, SOCK_DGRAM, 0);
    return upstream >= 0 && SetNb(upstream) == 0 &&
           ::bind(upstream, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0 &&
           Hello(ports);
  }
  void Drive() {
    std::uint8_t buf[65536];
    const int sockets[] = {fd, upstream};
    for (int k = 0; k < 2; ++k) {
      if (sockets[k] < 0) {
        continue;
      }
      for (int i = 0; i < 32; ++i) {
        sockaddr_in from;
        socklen_t len = sizeof(from);
        const ssize_t n = ::recvfrom(sockets[k], buf, sizeof(buf), MSG_DONTWAIT,
                                     reinterpret_cast<sockaddr*>(&from), &len);
        if (n <= 0) {
          break;
        }
        const bool reply = from.sin_addr.s_addr == hub.sin_addr.s_addr &&
                           from.sin_port == hub.sin_port;
        if (!reply) {
          relay = from;
        }
        const sockaddr_in& to = reply ? relay : hub;
        const int out = reply || upstream < 0 ? fd : upstream;
        if (to.sin_port != 0) {
          ::sendto(out, buf, static_cast<std::size_t>(n), 0,
                   reinterpret_cast<const sockaddr*>(&to), sizeof(to));
        }
      }
    }
  }
};

struct Pump {
  Hub* hub;
  Relay* rel[4];
  RoleProxy* proxy[4];
  int nrel;
  int mute;
  Pool* pool;
  int tfd;
  int* acc;
  int ufd;
  const std::uint8_t* blob;
  std::size_t blob_n;
  std::size_t* blob_off;
  Pump()
      : hub(0),
        nrel(0),
        mute(-1),
        pool(0),
        tfd(-1),
        acc(0),
        ufd(-1),
        blob(0),
        blob_n(0),
        blob_off(0) {
    for (int i = 0; i < 4; ++i) {
      rel[i] = 0;
      proxy[i] = 0;
    }
  }
};

int MinWait(int a, int b) {
  if (b < 0) {
    return a;
  }
  if (a < 0 || b < a) {
    return b;
  }
  return a;
}

bool LiveRel(const Pump* p, int i) {
  return p != 0 && i >= 0 && i < p->nrel && i != p->mute && p->rel[i] != 0;
}

void Spin(Pump* p, int max_ms) {
  std::vector<pollfd> pfds;
  p->hub->AppendPoll(&pfds);
  for (int i = 0; i < p->nrel; ++i) {
    if (LiveRel(p, i)) {
      p->rel[i]->AppendPoll(&pfds);
    }
    if (p->proxy[i] != 0) {
      pollfd proxy_fd;
      std::memset(&proxy_fd, 0, sizeof(proxy_fd));
      proxy_fd.fd = p->proxy[i]->fd;
      proxy_fd.events = POLLIN;
      pfds.push_back(proxy_fd);
      if (p->proxy[i]->upstream >= 0) {
        proxy_fd.fd = p->proxy[i]->upstream;
        pfds.push_back(proxy_fd);
      }
    }
  }
  p->pool->AppendPoll(&pfds);
  pollfd e;
  std::memset(&e, 0, sizeof(e));
  e.fd = p->tfd;
  e.events = POLLIN;
  pfds.push_back(e);
  if (*p->acc >= 0) {
    e.fd = *p->acc;
    pfds.push_back(e);
  }
  e.fd = p->ufd;
  pfds.push_back(e);
  int w = p->hub->WaitMs();
  w = MinWait(w, p->pool->WaitMs());
  for (int i = 0; i < p->nrel; ++i) {
    if (LiveRel(p, i)) {
      w = MinWait(w, p->rel[i]->WaitMs());
    }
  }
  if (w < 0 || w > max_ms) {
    w = max_ms;
  }
  ::poll(pfds.empty() ? 0 : &pfds[0], pfds.size(), w);
  if (p->blob != 0 && p->blob_off != 0) {
    SendBlob(p->tfd, p->acc, p->blob, p->blob_n, p->blob_off);
  } else {
    EchoTcp(p->tfd, p->acc);
  }
  EchoUdp(p->ufd);
  if (p->pool != 0) {
    p->pool->DriveAll(&pfds);
  }
  for (int i = 0; i < p->nrel; ++i) {
    if (LiveRel(p, i)) {
      p->rel[i]->Drive(&pfds);
    }
    if (p->proxy[i] != 0) {
      p->proxy[i]->Drive();
    }
  }
  p->hub->Drive(&pfds);
  for (int i = 0; i < p->nrel; ++i) {
    if (p->proxy[i] != 0) {
      p->proxy[i]->Drive();
    }
    if (LiveRel(p, i)) {
      p->rel[i]->Drive(&pfds);
    }
  }
  if (p->pool != 0) {
    p->pool->DriveAll(&pfds);
  }
}

void Spin(Hub* hub, Pool* pool, int tcp_l, int* tcp_a, int udp, int max_ms) {
  Pump p;
  p.hub = hub;
  p.pool = pool;
  p.tfd = tcp_l;
  p.acc = tcp_a;
  p.ufd = udp;
  Spin(&p, max_ms);
}

/// 探路错峰后二次 PATH_CHALLENGE 可能隔 25–60ms；按墙钟等，不按空转次数。
void WaitBidir(Pump* p, int want) {
  const std::uint64_t deadline = mpq::NowUs() + 4000000ull;
  while (p != 0 && p->pool != 0 && p->pool->BidirPaths() < want && mpq::NowUs() < deadline) {
    Spin(p, 10);
  }
}

struct Extra {
  const char* obfs;
  const char* alpn;
  const char* cc;
  std::uint64_t tx_bps;
  bool explicit_roles;
  bool mixed_roles;
  /// PCLI PATCH（路径存活）：hub 的 mp 参数；0 = 缺省。
  const MpCfg* mp;
  Extra()
      : obfs(0), alpn(0), cc(0), tx_bps(0), explicit_roles(false), mixed_roles(false), mp(0) {}
};

bool StartHub(const char* dir, int nlisten, Hub* hub, Extra extra = Extra()) {
  HubCfg hc;
  hc.listen_be = htonl(INADDR_LOOPBACK);
  hc.port = 0;
  if (nlisten > 1) {
    hc.ports.assign(static_cast<std::size_t>(nlisten), 0);
  }
  hc.cert_file = std::string(dir) + "/cert.pem";
  hc.key_file = std::string(dir) + "/key.pem";
  hc.token = kToken;
  if (extra.alpn != 0) {
    hc.alpn = extra.alpn;
  }
  if (extra.cc != 0) {
    hc.cc = extra.cc;
  }
  hc.tx_bps = extra.tx_bps;
  if (extra.mp != 0) {
    hc.mp = *extra.mp;
  }
  if (extra.explicit_roles) {
    hc.relay_up.push_back(htonl(0x7f000003u));
    hc.relay_down.push_back(htonl(0x7f000002u));
    hc.relay_down.push_back(htonl(extra.mixed_roles ? 0x7f000003u : 0x7f000004u));
  }
  return hub->Start(hc) && hub->ListenPort() != 0 &&
         static_cast<int>(hub->ListenPorts().size()) == nlisten;
}

void FillCfg(const Hub& hub, const std::string& ca, int paths, Cfg* cfg, Extra extra = Extra()) {
  cfg->auth = kToken;
  cfg->sni = kSni;
  cfg->ca_file = ca;
  cfg->server_be = htonl(INADDR_LOOPBACK);
  cfg->port = hub.ListenPort();
  cfg->ports = hub.ListenPorts();
  cfg->paths = paths;
  if (extra.obfs != 0) {
    cfg->obfs = extra.obfs;
  }
  if (extra.alpn != 0) {
    cfg->alpn = extra.alpn;
  }
  if (extra.cc != 0) {
    cfg->cc = extra.cc;
  }
  cfg->tx_bps = extra.tx_bps;
}

bool EchoOn(Pump* p, Link* tcp, Link* udp) {
  for (int i = 0; i < 400 && (!tcp->Ready() || !udp->Ready()) && !tcp->Failed(); ++i) {
    Spin(p, 10);
  }
  if (!tcp->Ready()) {
    std::cerr << "hy2m self-check failed: tcp not ready\n";
    return false;
  }
  const char hello[] = "hy2m-tcp";
  if (tcp->Write(reinterpret_cast<const std::uint8_t*>(hello), 8) != 8) {
    return false;
  }
  std::uint8_t pad[1024];
  std::memset(pad, 'x', sizeof(pad));
  for (int i = 0; i < 8; ++i) {
    tcp->Write(pad, sizeof(pad));
  }
  std::uint8_t rx[32];
  int got = 0;
  for (int i = 0; i < 400 && got < 8; ++i) {
    Spin(p, 10);
    const int n = tcp->Read(rx + got, static_cast<std::size_t>(8 - got));
    if (n > 0) {
      got += n;
    }
  }
  if (got != 8 || std::memcmp(rx, hello, 8) != 0) {
    std::cerr << "hy2m self-check failed: tcp mismatch\n";
    return false;
  }
  const char ping[] = "hy2m-udp";
  for (int i = 0; i < 16; ++i) {
    if (udp->SendDatagram(reinterpret_cast<const std::uint8_t*>(ping), 8) < 8) {
      return false;
    }
  }
  got = 0;
  for (int i = 0; i < 400 && got <= 0; ++i) {
    Spin(p, 10);
    got = udp->RecvDatagram(rx, sizeof(rx));
  }
  if (got != 8 || std::memcmp(rx, ping, 8) != 0) {
    std::cerr << "hy2m self-check failed: udp mismatch\n";
    return false;
  }
  WaitBidir(p, 2);
  return true;
}

bool EchoTcpUdp(Hub* hub, Pool* pool, Link* tcp, Link* udp, int tfd, int* acc, int ufd) {
  Pump p;
  p.hub = hub;
  p.pool = pool;
  p.tfd = tfd;
  p.acc = acc;
  p.ufd = ufd;
  return EchoOn(&p, tcp, udp);
}

bool CheckPaths(Pool* pool, int want_dests, const char* tag) {
  if (pool->BidirPaths() < 2) {
    std::cerr << "hy2m self-check failed: " << tag << " need 2 bidir paths got "
              << pool->BidirPaths() << "\n";
    return false;
  }
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  if (static_cast<int>(snap.size()) < 2) {
    std::cerr << "hy2m self-check failed: " << tag << " snap size\n";
    return false;
  }
  int dests = 0;
  for (std::size_t i = 0; i < snap.size(); ++i) {
    bool seen = false;
    for (std::size_t j = 0; j < i; ++j) {
      if (snap[j].port == snap[i].port) {
        seen = true;
      }
      if (snap[j].src == snap[i].src && snap[i].src != 0) {
        std::cerr << "hy2m self-check failed: " << tag << " duplicate src\n";
        return false;
      }
    }
    if (!seen) {
      ++dests;
    }
  }
  if (want_dests <= 1 && dests != 1) {
    std::cerr << "hy2m self-check failed: " << tag << " want one dest port\n";
    return false;
  }
  if (want_dests > 1 && dests < want_dests) {
    std::cerr << "hy2m self-check failed: " << tag << " want " << want_dests << " dest ports got "
              << dests << "\n";
    return false;
  }
  return true;
}

bool Loopback(int nlisten, int paths, bool single, const char* tag) {
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  Extra extra;
  if (std::strstr(tag, "pcli-hy2m") != 0) {
    extra.alpn = kAlpn;
  } else if (std::strstr(tag, "h3") != 0) {
    extra.alpn = kAlpnH3;
  }
  extra.cc = std::strstr(tag, "brutal") != 0 ? "brutal" : 0;
  extra.tx_bps = extra.cc != 0 ? 1000000ull : 0;
  if (!StartHub(dir, nlisten, &hub, extra)) {
    std::cerr << "hy2m self-check failed: " << tag << " hub\n";
    return false;
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  if (tfd < 0 || ufd < 0) {
    return false;
  }
  int acc = -1;
  Pool pool;
  Cfg cfg;
  FillCfg(hub, std::string(dir) + "/cert.pem", paths, &cfg, extra);
  if (single) {
    cfg.ports.clear();
    cfg.ports.push_back(cfg.port);
  }
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  if (tcp == 0 || udp == 0) {
    return false;
  }
  const bool ok = EchoTcpUdp(&hub, &pool, tcp, udp, tfd, &acc, ufd) &&
                  CheckPaths(&pool, single ? 1 : 2, tag);
  delete tcp;
  delete udp;
  ::close(tfd);
  if (acc >= 0) {
    ::close(acc);
  }
  ::close(ufd);
  return ok;
}

bool WaitReady(Hub* hub, Pool* pool, Link* tcp, int tfd, int* acc, int ufd) {
  const std::uint64_t deadline = mpq::NowUs() + 4000000ull;
  while (!tcp->Ready() && !tcp->Failed() && mpq::NowUs() < deadline) {
    Spin(hub, pool, tfd, acc, ufd, 10);
  }
  return tcp->Ready();
}

bool ReapCheck() {
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  if (!StartHub(dir, 1, &hub)) {
    return false;
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  if (tfd < 0 || ufd < 0) {
    return false;
  }
  int acc = -1;
  Pool pool;
  Cfg cfg;
  FillCfg(hub, std::string(dir) + "/cert.pem", 1, &cfg);
  for (int i = 0; i < 40; ++i) {
    Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
    if (tcp == 0 || !WaitReady(&hub, &pool, tcp, tfd, &acc, ufd)) {
      std::cerr << "hy2m self-check failed: hub tcp reap at " << i << "\n";
      delete tcp;
      return false;
    }
    delete tcp;
    for (int k = 0; k < 3; ++k) {
      Spin(&hub, &pool, tfd, &acc, ufd, 10);
    }
    if (acc >= 0) {
      ::close(acc);
      acc = -1;
    }
  }
  std::vector<Link*> held;
  held.reserve(8000);
  for (int i = 0; i < 8016; ++i) {
    Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
    if (tcp != 0) {
      held.push_back(tcp);
    }
  }
  Spin(&hub, &pool, tfd, &acc, ufd, 2);
  const std::size_t got = held.size();
  for (std::size_t i = held.size(); i > 0; --i) {
    delete held[i - 1];
  }
  if (got != 8000) {
    std::cerr << "hy2m self-check failed: client flow cap got " << got << "\n";
    return false;
  }
  for (int k = 0; k < 20; ++k) {
    Spin(&hub, &pool, tfd, &acc, ufd, 2);
  }
  if (acc >= 0) {
    ::close(acc);
    acc = -1;
  }
  Link* again = pool.OpenTcp(cfg, "127.0.0.1", tport);
  const std::uint64_t reap_deadline = mpq::NowUs() + 2000000ull;
  while (again == 0 && mpq::NowUs() < reap_deadline) {
    Spin(&hub, &pool, tfd, &acc, ufd, 5);
    again = pool.OpenTcp(cfg, "127.0.0.1", tport);
  }
  if (again == 0 || !WaitReady(&hub, &pool, again, tfd, &acc, ufd)) {
    std::cerr << "hy2m self-check failed: client flow not reaped\n";
    delete again;
    return false;
  }
  delete again;
  ::close(tfd);
  if (acc >= 0) {
    ::close(acc);
  }
  ::close(ufd);
  return true;
}

bool StartRelay(const Hub& hub, const std::string& token, Relay* relay, const char* obfs = 0,
                int nport = 1, std::uint16_t base = 0) {
  RelayCfg rc;
  rc.listen_be = htonl(INADDR_LOOPBACK);
  rc.port = 0;
  if (nport > 1) {
    if (base != 0) {
      for (int i = 0; i < nport; ++i) {
        rc.ports.push_back(static_cast<std::uint16_t>(base + i));
      }
    } else {
      rc.ports.assign(static_cast<std::size_t>(nport), 0);
    }
  }
  rc.hub_be = htonl(INADDR_LOOPBACK);
  rc.hub_port = hub.ListenPort();
  rc.token = token;
  if (obfs != 0) {
    rc.obfs = obfs;
  }
  return relay->Start(rc) && relay->ListenPort() != 0 &&
         static_cast<int>(relay->ListenPorts().size()) == (nport > 1 ? nport : 1);
}

void FillMesh(Relay** rels, int nrelay, const std::string& ca, int paths, Cfg* cfg,
              Extra extra = Extra()) {
  const int nup = nrelay <= 1 ? 1 : nrelay / 2;
  const int ndown = nrelay <= 1 ? 0 : nrelay - nup;
  cfg->auth = kToken;
  cfg->sni = kSni;
  cfg->ca_file = ca;
  cfg->paths = paths;
  for (int i = 0; i < nup; ++i) {
    Dest u;
    u.ip_be = htonl(INADDR_LOOPBACK);
    u.port = rels[i]->ListenPort();
    cfg->up.push_back(u);
  }
  if (ndown <= 0) {
    cfg->down = cfg->up;
  } else {
    for (int i = 0; i < ndown; ++i) {
      Dest d;
      d.ip_be = htonl(INADDR_LOOPBACK);
      d.port = rels[nup + i]->ListenPort();
      cfg->down.push_back(d);
    }
  }
  if (extra.obfs != 0) {
    cfg->obfs = extra.obfs;
  }
  if (extra.alpn != 0) {
    cfg->alpn = extra.alpn;
  }
  if (extra.cc != 0) {
    cfg->cc = extra.cc;
  }
  cfg->tx_bps = extra.tx_bps;
}

bool WaitRelays(Pump* p) {
  const std::uint64_t deadline = mpq::NowUs() + 4000000ull;
  while (mpq::NowUs() < deadline) {
    bool ready = true;
    for (int k = 0; k < p->nrel; ++k) {
      if (p->rel[k] != 0 && !p->rel[k]->Ready()) {
        ready = false;
      }
    }
    if (ready) {
      return true;
    }
    Spin(p, 10);
  }
  return false;
}

bool CheckRoles(Pool* pool, int nrelay, const char* tag) {
  if (nrelay < 2) {
    return true;
  }
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  bool up = false;
  bool down = false;
  for (std::size_t i = 0; i < snap.size(); ++i) {
    if ((snap[i].role & kRoleUp) != 0) {
      up = true;
    }
    if ((snap[i].role & kRoleDown) != 0) {
      down = true;
    }
  }
  if (!up || !down) {
    std::cerr << "hy2m self-check failed: " << tag << " role " << pool->SessionsJson() << "\n";
    return false;
  }
  return true;
}

bool MeshLoop(int nrelay, const char* tag, Extra extra = Extra(), int flow_paths = 0) {
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  if (!StartHub(dir, 1, &hub, extra)) {
    std::cerr << "hy2m self-check failed: " << tag << " hub\n";
    return false;
  }
  Relay rels[4];
  if (nrelay < 1 || nrelay > 4) {
    return false;
  }
  for (int i = 0; i < nrelay; ++i) {
    if (!StartRelay(hub, kToken, &rels[i], extra.obfs)) {
      std::cerr << "hy2m self-check failed: " << tag << " relay " << i << "\n";
      return false;
    }
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  if (tfd < 0 || ufd < 0) {
    return false;
  }
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.nrel = nrelay;
  for (int i = 0; i < nrelay; ++i) {
    p.rel[i] = &rels[i];
  }
  p.pool = &pool;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  if (!WaitRelays(&p)) {
    std::cerr << "hy2m self-check failed: " << tag << " hello\n";
    return false;
  }
  Cfg cfg;
  Relay* rp[4];
  for (int i = 0; i < nrelay; ++i) {
    rp[i] = &rels[i];
  }
  const int paths = flow_paths > 0 ? flow_paths : (nrelay == 1 ? 4 : nrelay);
  FillMesh(rp, nrelay, std::string(dir) + "/cert.pem", paths, &cfg, extra);
  cfg.flow_paths = flow_paths;
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  if (tcp == 0 || udp == 0) {
    return false;
  }
  bool ok = EchoOn(&p, tcp, udp) && CheckPaths(&pool, nrelay == 1 ? 1 : nrelay, tag) &&
            CheckRoles(&pool, nrelay, tag);
  if (ok && flow_paths > 0) {
    const std::uint64_t deadline = mpq::NowUs() + 4000000ull;
    while (pool.BidirPaths() < flow_paths && mpq::NowUs() < deadline) {
      Spin(&p, 10);
    }
    ok = pool.BidirPaths() == flow_paths;
    if (!ok) {
      std::cerr << "hy2m self-check failed: " << tag << " bidir paths="
                << pool.BidirPaths() << " want=" << flow_paths << "\n";
    }
  }
  delete tcp;
  delete udp;
  ::close(tfd);
  if (acc >= 0) {
    ::close(acc);
  }
  ::close(ufd);
  return ok;
}

bool DigestSha256(const std::uint8_t* p, std::size_t n, unsigned char out[32]) {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  unsigned int len = 0;
  const bool ok = ctx != 0 && EVP_DigestInit_ex(ctx, EVP_sha256(), 0) == 1 &&
                  EVP_DigestUpdate(ctx, p, n) == 1 && EVP_DigestFinal_ex(ctx, out, &len) == 1 &&
                  len == 32;
  EVP_MD_CTX_free(ctx);
  return ok;
}

bool SnapHasPort(Pool* pool, std::uint16_t port) {
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  for (std::size_t i = 0; i < snap.size(); ++i) {
    if (snap[i].port == port) {
      return true;
    }
  }
  return false;
}

std::uint16_t DownOnlyPort(Pool* pool) {
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  for (std::size_t i = 0; i < snap.size(); ++i) {
    if ((snap[i].role & kRoleDown) != 0 && (snap[i].role & kRoleUp) == 0) {
      return snap[i].port;
    }
  }
  return 0;
}

std::uint16_t DownPort(Pool* pool) {
  const std::uint16_t only = DownOnlyPort(pool);
  if (only != 0) {
    return only;
  }
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  for (std::size_t i = 0; i < snap.size(); ++i) {
    if ((snap[i].role & kRoleDown) != 0) {
      return snap[i].port;
    }
  }
  return 0;
}

bool SnapHasRole(Pool* pool, std::uint16_t port, std::uint8_t bit) {
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  for (std::size_t i = 0; i < snap.size(); ++i) {
    if (snap[i].port == port && (snap[i].role & bit) != 0) {
      return true;
    }
  }
  return false;
}

/// 每轮使用独立请求标识；前一轮未消费完的 UDP 回声不能误报错或冒充换路成功。
bool UdpRound(Pump* p, Link* udp, const char* tag) {
  static std::uint64_t serial = 0;
  char ping[128];
  const int len = std::snprintf(ping, sizeof(ping), "hy2m-round:%llu:%s",
                                 static_cast<unsigned long long>(++serial), tag);
  if (len <= 0 || static_cast<std::size_t>(len) >= sizeof(ping)) {
    return false;
  }
  std::uint8_t rx[256];
  for (int i = 0; i < 8; ++i) {
    if (udp->SendDatagram(reinterpret_cast<const std::uint8_t*>(ping),
                          static_cast<std::size_t>(len)) != len) {
      std::cerr << "hy2m self-check failed: " << tag << " udp send\n";
      return false;
    }
  }
  int unrelated = 0;
  for (int i = 0; i < 400; ++i) {
    Spin(p, 10);
    for (int j = 0; j < 32; ++j) {
      const int got = udp->RecvDatagram(rx, sizeof(rx));
      if (got <= 0) {
        break;
      }
      if (got == len && std::memcmp(rx, ping, static_cast<std::size_t>(len)) == 0) {
        return true;
      }
      ++unrelated;
    }
  }
  std::cerr << "hy2m self-check failed: " << tag
            << " udp no matching reply, unrelated=" << unrelated << "\n";
  return false;
}

void CloseEnds(int tfd, int acc, int ufd) {
  ::close(tfd);
  if (acc >= 0) {
    ::close(acc);
  }
  ::close(ufd);
}

bool WaitSpareDown(Pump* p, Hub* hub, std::uint16_t old_only, int mute_at, std::uint16_t neu) {
  p->mute = mute_at;
  if (!hub->AgeListen(old_only)) {
    std::cerr << "hy2m self-check failed: death age " << hub->FwdDebug() << "\n";
    return false;
  }
  const std::uint64_t deadline = mpq::NowUs() + 3000000ull;
  while (mpq::NowUs() < deadline && !SnapHasRole(p->pool, neu, kRoleDown)) {
    Spin(p, 10);
  }
  if (SnapHasRole(p->pool, neu, kRoleDown)) {
    return true;
  }
  std::cerr << "hy2m self-check failed: death no assign old=" << old_only << " mute=" << mute_at
            << " " << hub->FwdDebug() << " json=" << p->pool->SessionsJson() << "\n";
  return false;
}

void FillBlob(std::vector<std::uint8_t>* blob) {
  blob->assign(32768, 0);
  for (std::size_t i = 0; i < blob->size(); ++i) {
    (*blob)[i] = static_cast<std::uint8_t>((i * 131u + 17u) & 0xffu);
  }
}

bool RecvSwitch(Pump* p, Hub* hub, Link* tcp, const std::vector<std::uint8_t>& blob,
                const unsigned char want[32]) {
  std::string rx;
  std::uint8_t buf[2048];
  bool switched = false;
  const std::uint64_t deadline = mpq::NowUs() + 10000000ull;
  while (mpq::NowUs() < deadline) {
    Spin(p, 10);
    const int n = tcp->Read(buf, sizeof(buf));
    if (n > 0) {
      rx.append(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(n));
    }
    if (!switched && rx.size() >= 4096) {
      if (!hub->SwitchDown()) {
        std::cerr << "hy2m self-check failed: switch down\n";
        return false;
      }
      switched = true;
    }
    if (tcp->Failed()) {
      std::cerr << "hy2m self-check failed: switch rst\n";
      return false;
    }
    if (switched && rx.size() >= blob.size()) {
      break;
    }
  }
  unsigned char got[32];
  if (!switched || rx.size() != blob.size() ||
      !DigestSha256(reinterpret_cast<const std::uint8_t*>(rx.data()), rx.size(), got) ||
      std::memcmp(want, got, 32) != 0) {
    std::cerr << "hy2m self-check failed: switch sha256 got=" << rx.size() << "\n";
    return false;
  }
  return true;
}

bool WaitMoved(Pump* p, Pool* pool, std::uint16_t old_only, std::uint16_t neu) {
  const std::uint64_t deadline = mpq::NowUs() + 4000000ull;
  while (mpq::NowUs() < deadline) {
    const bool neu_down = SnapHasRole(pool, neu, kRoleDown);
    const bool old_gone = old_only == 0 || !SnapHasPort(pool, old_only);
    const bool old_up_only = old_only == 0 || !SnapHasRole(pool, old_only, kRoleDown);
    if (neu_down && (old_gone || old_up_only)) {
      return true;
    }
    Spin(p, 10);
  }
  std::cerr << "hy2m self-check failed: switch paths old=" << old_only << " new=" << neu
            << " json=" << pool->SessionsJson() << "\n";
  return false;
}

/// 下载中换下行中继。主节点挂了所有 TCP2 一起断；H5 不做多 hub、不迁 TCP2。
bool HotSwitch() {
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  if (!StartHub(dir, 1, &hub)) {
    std::cerr << "hy2m self-check failed: switch hub\n";
    return false;
  }
  Relay rels[3];
  for (int i = 0; i < 2; ++i) {
    if (!StartRelay(hub, kToken, &rels[i])) {
      std::cerr << "hy2m self-check failed: switch relay " << i << "\n";
      return false;
    }
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  if (tfd < 0 || ufd < 0) {
    return false;
  }
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.nrel = 2;
  p.rel[0] = &rels[0];
  p.rel[1] = &rels[1];
  p.pool = &pool;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  if (!WaitRelays(&p)) {
    std::cerr << "hy2m self-check failed: switch hello\n";
    return false;
  }
  Cfg cfg;
  Relay* rp[2];
  rp[0] = &rels[0];
  rp[1] = &rels[1];
  FillMesh(rp, 2, std::string(dir) + "/cert.pem", 2, &cfg);
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  if (tcp == 0 || udp == 0) {
    return false;
  }
  for (int i = 0; i < 400 && (!tcp->Ready() || !udp->Ready()) && !tcp->Failed(); ++i) {
    Spin(&p, 10);
  }
  WaitBidir(&p, 2);
  if (!tcp->Ready() || pool.SessionCount() != 1 || !UdpRound(&p, udp, "switch-pre")) {
    std::cerr << "hy2m self-check failed: switch not ready\n";
    return false;
  }
  if (!StartRelay(hub, kToken, &rels[2])) {
    std::cerr << "hy2m self-check failed: switch spare\n";
    return false;
  }
  p.rel[2] = &rels[2];
  p.nrel = 3;
  if (!WaitRelays(&p)) {
    std::cerr << "hy2m self-check failed: switch spare hello\n";
    return false;
  }
  std::vector<std::uint8_t> blob;
  FillBlob(&blob);
  unsigned char want[32];
  std::size_t sent = 0;
  if (!DigestSha256(&blob[0], blob.size(), want)) {
    return false;
  }
  p.blob = &blob[0];
  p.blob_n = blob.size();
  p.blob_off = &sent;
  const std::uint16_t old_only = DownOnlyPort(&pool);
  const bool ok = RecvSwitch(&p, &hub, tcp, blob, want) && pool.SessionCount() == 1 &&
                  WaitMoved(&p, &pool, old_only, rels[2].ListenPort()) &&
                  UdpRound(&p, udp, "switch-post") && !tcp->Failed();
  if (!ok && pool.SessionCount() != 1) {
    std::cerr << "hy2m self-check failed: switch extra sess\n";
  }
  delete tcp;
  delete udp;
  ::close(tfd);
  if (acc >= 0) {
    ::close(acc);
  }
  ::close(ufd);
  return ok;
}

int MuteIdx(Pump* p, std::uint16_t port) {
  if (p == 0 || port == 0) {
    return -1;
  }
  for (int i = 0; i < p->nrel; ++i) {
    if (p->rel[i] != 0 && p->rel[i]->ListenPort() == port) {
      return i;
    }
  }
  return -1;
}

bool RecvAuto(Pump* p, Link* tcp, const std::vector<std::uint8_t>& blob,
              const unsigned char want[32], int mute_at) {
  std::string rx;
  std::uint8_t buf[2048];
  if (mute_at >= 0) {
    p->mute = mute_at;
  }
  for (int i = 0; i < 2500; ++i) {
    Spin(p, 10);
    const int n = tcp->Read(buf, sizeof(buf));
    if (n > 0) {
      rx.append(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(n));
    }
    if (tcp->Failed()) {
      std::cerr << "hy2m self-check failed: auto rst\n";
      return false;
    }
    if (rx.size() >= blob.size()) {
      break;
    }
  }
  unsigned char got[32];
  if (rx.size() != blob.size() ||
      !DigestSha256(reinterpret_cast<const std::uint8_t*>(rx.data()), rx.size(), got) ||
      std::memcmp(want, got, 32) != 0) {
    std::cerr << "hy2m self-check failed: auto sha256 got=" << rx.size() << "\n";
    return false;
  }
  return true;
}

bool WatchAssign() {
  SetSched(20000, 0, 0);
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    SetSched(0, 0, 0);
    return false;
  }
  Hub hub;
  hub.HoldAssign(true);
  if (!StartHub(dir, 1, &hub)) {
    SetSched(0, 0, 0);
    return false;
  }
  Relay rel;
  if (!StartRelay(hub, kToken, &rel)) {
    SetSched(0, 0, 0);
    return false;
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.nrel = 1;
  p.rel[0] = &rel;
  p.pool = &pool;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  if (tfd < 0 || ufd < 0 || !WaitRelays(&p)) {
    SetSched(0, 0, 0);
    return false;
  }
  Cfg cfg;
  Relay* rp[1];
  rp[0] = &rel;
  FillMesh(rp, 1, std::string(dir) + "/cert.pem", 4, &cfg);
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  for (int i = 0; i < 400 && tcp != 0 && !tcp->Ready() && !tcp->Failed(); ++i) {
    Spin(&p, 10);
  }
  for (int i = 0; i < 200 && pool.WatchCount() < 1; ++i) {
    Spin(&p, 10);
  }
  const int watches = pool.WatchCount();
  hub.HoldAssign(false);
  for (int i = 0; i < 400 && !SnapHasRole(&pool, rel.ListenPort(), kRoleDown); ++i) {
    Spin(&p, 10);
  }
  const bool ok = tcp != 0 && udp != 0 && watches >= 1 && tcp->Ready() &&
                  SnapHasRole(&pool, rel.ListenPort(), kRoleDown) && EchoOn(&p, tcp, udp);
  if (!ok) {
    std::cerr << "hy2m self-check failed: watch assign n=" << watches
              << " json=" << pool.SessionsJson() << "\n";
  }
  delete tcp;
  delete udp;
  ::close(tfd);
  if (acc >= 0) {
    ::close(acc);
  }
  ::close(ufd);
  SetSched(0, 0, 0);
  return ok;
}

/// 只有上、下行两枚中继时，正常下行负载不能偷换正在用的上行中继。
bool LoadWithoutSpare(Pump* p, Link* tcp) {
  const std::uint16_t down = p->hub->AssignedDownPort();
  SetSched(0, 0, 4096);
  std::vector<std::uint8_t> blob;
  FillBlob(&blob);
  unsigned char want[32];
  std::size_t sent = 0;
  p->blob = &blob[0];
  p->blob_n = blob.size();
  p->blob_off = &sent;
  const bool data_ok = DigestSha256(&blob[0], blob.size(), want) &&
                       RecvAuto(p, tcp, blob, want, -1);
  p->blob = 0;
  p->blob_off = 0;
  SetSched(0, 0, 0);
  const bool stable = down != 0 && p->hub->AssignedDownPort() == down;
  if (!data_ok || !stable) {
    std::cerr << "hy2m self-check failed: busy downlink stole assigned uplink\n";
  }
  return data_ok && stable;
}

/// 在临时源口段以下预留连续测试口；不同 IP 分区，死亡注入不会命中另一中继。
std::uint16_t FindRolePool(std::uint32_t ip, unsigned octet) {
  for (unsigned attempt = 0; attempt < 40; ++attempt) {
    const unsigned slot = (static_cast<unsigned>(::getpid()) + attempt) % 40u;
    const unsigned base = 10000u + (octet - 2u) * 4000u + slot * 100u;
    int fds[100];
    int count = 0;
    bool exhausted = false;
    for (unsigned i = 0; i < 100; ++i) {
      const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) {
        exhausted = true;
        break;
      }
      sockaddr_in addr;
      std::memset(&addr, 0, sizeof(addr));
      addr.sin_family = AF_INET;
      addr.sin_addr.s_addr = ip;
      addr.sin_port = htons(static_cast<std::uint16_t>(base + i));
      if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        break;
      }
      fds[count++] = fd;
    }
    for (int i = 0; i < count; ++i) {
      ::close(fds[i]);
    }
    if (count == 100) {
      return static_cast<std::uint16_t>(base);
    }
    if (exhausted) {
      return 0;
    }
  }
  return 0;
}

/// 注册源地址固定为 .2/.3/.4，排序奇偶会误派为上/下/上，不能碰巧通过。
bool StartRoleRelay(Hub* hub, Relay* relay, RoleProxy* proxy, unsigned octet, bool ports) {
  const std::uint32_t ip = htonl(0x7f000000u + octet);
  if (!proxy->Start(ip, hub->ListenPort())) {
    return false;
  }
  RelayCfg cfg;
  cfg.listen_be = ip;
  cfg.hub_be = ip;
  cfg.hub_port = proxy->Port();
  cfg.token = kToken;
  if (ports) {
    const std::uint16_t base = FindRolePool(ip, octet);
    if (base == 0) {
      std::cerr << "hy2m self-check failed: no free role port pool\n";
      return false;
    }
    for (unsigned i = 0; i < 100; ++i) {
      cfg.ports.push_back(static_cast<std::uint16_t>(base + i));
    }
  }
  if (!relay->Start(cfg) || relay->ListenPort() == 0) {
    std::cerr << "hy2m self-check failed: role relay start ip=127.0.0." << octet
              << " pool=" << (ports ? cfg.ports[0] : 0) << "\n";
    return false;
  }
  return true;
}

/// 消费者快照必须精确匹配 IP/角色；撤销中的零角色路径允许暂留。
bool ExplicitSnap(Pool* pool, unsigned down_mask) {
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  bool up = false;
  unsigned seen = 0;
  for (std::size_t i = 0; i < snap.size(); ++i) {
    const PathSnap& s = snap[i];
    if (s.role == 0) {
      continue;
    }
    const unsigned octet = ntohl(s.ip_be) - 0x7f000000u;
    if (octet == 3 && s.role == kRoleUp) {
      up = up || s.up;
    } else if ((octet == 2 || octet == 4) && s.role == kRoleDown &&
               (down_mask & (1u << octet)) != 0) {
      if (s.up) {
        seen |= 1u << octet;
      }
    } else {
      return false;
    }
  }
  return up && seen == down_mask;
}
/// 精确检查百口池的绑定数和已验证状态，不以“见过两个 IP”替代配额均分验收。
bool ExplicitCounts(Pool* pool) {
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  int up = 0;
  int down2 = 0;
  int down4 = 0;
  if (snap.size() != 32) {
    return false;
  }
  for (std::size_t i = 0; i < snap.size(); ++i) {
    const PathSnap& s = snap[i];
    if (!s.up) {
      return false;
    }
    if (s.ip_be == htonl(0x7f000003u) && s.role == kRoleUp) {
      ++up;
    } else if (s.ip_be == htonl(0x7f000002u) && s.role == kRoleDown) {
      ++down2;
    } else if (s.ip_be == htonl(0x7f000004u) && s.role == kRoleDown) {
      ++down4;
    } else {
      return false;
    }
  }
  return up == 16 && down2 == 8 && down4 == 8;
}


/// 下行死亡后不能借用上行或未列出的中继；耗尽时只撤销，不伪造替代。
bool ExplicitDeath(Pump* p, int index, unsigned remaining) {
  const std::uint16_t port = p->rel[index]->ListenPort();
  p->mute = index;
  if (!p->hub->AgeListen(port)) {
    return false;
  }
  for (int i = 0; i < 200; ++i) {
    Spin(p, 10);
    if (ExplicitSnap(p->pool, remaining)) {
      p->rel[index] = 0;
      p->mute = -1;
      return !p->hub->SwitchDown();
    }
  }
  return false;
}
/// 同一 TCP 流逐阶段发独立负载并完整消费，不把前阶段回声留给恢复验收。
bool ExplicitTcpRound(Pump* p, Link* tcp, const char* tag) {
  const std::size_t want = std::strlen(tag);
  if (want > 128 || tcp->Write(reinterpret_cast<const std::uint8_t*>(tag), want) !=
                        static_cast<int>(want)) {
    return false;
  }
  std::uint8_t rx[128];
  std::size_t got = 0;
  for (int i = 0; i < 400 && got < want && !tcp->Failed(); ++i) {
    Spin(p, 10);
    const int n = tcp->Read(rx + got, want - got);
    if (n > 0) {
      got += static_cast<std::size_t>(n);
    }
  }
  return got == want && std::memcmp(rx, tag, want) == 0;
}

long long SessionId(Pool* pool) {
  const std::string j = pool->SessionsJson();
  const std::size_t at = j.find("\"id\":");
  return at == std::string::npos ? -1 : std::atoll(j.c_str() + at + 5);
}

/// PCLI PATCH（路径存活）：显式角色（1 上行 + 2 下行中继）下
/// A) 双向完全空闲超过连接 idle timeout（30s）后，原会话不重连直接恢复；
/// B) 持续单向下载超过 idle timeout：客户端的下行路径只收不发，不得被按空闲淘汰；
/// C) 下行中继真正死亡后路径仍被清理。fix=false 时关闭 recv_live 与保活，只打印对照计数。
bool PathIdle(bool fix, int phase_s) {
  CertDir cert;
  const char* dir = cert.get();
  if (dir == 0) {
    return false;
  }
  MpCfg mp;
  if (!fix) {
    mp.path_recv_live = false;
    mp.path_keepalive_ms = 0;
  }
  Hub hub;
  Extra extra;
  extra.explicit_roles = true;
  extra.mp = &mp;
  if (!StartHub(dir, 1, &hub, extra)) {
    return false;
  }
  Relay rels[3];
  RoleProxy proxies[3];
  const unsigned octets[] = {4, 3, 2};
  for (int i = 0; i < 3; ++i) {
    if (!StartRoleRelay(&hub, &rels[i], &proxies[i], octets[i], false)) {
      return false;
    }
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.pool = &pool;
  p.nrel = 3;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  for (int i = 0; i < 3; ++i) {
    p.rel[i] = &rels[i];
    p.proxy[i] = &proxies[i];
  }
  if (tfd < 0 || ufd < 0 || !WaitRelays(&p)) {
    CloseEnds(tfd, acc, ufd);
    return false;
  }
  Cfg cfg;
  cfg.auth = kToken;
  cfg.sni = kSni;
  cfg.ca_file = std::string(dir) + "/cert.pem";
  cfg.paths = 3;
  cfg.paths_up = 1;
  cfg.paths_down = 2;
  cfg.flow_paths = 2;
  cfg.mp = mp;
  for (int i = 0; i < 3; ++i) {
    Dest d;
    d.ip_be = htonl(0x7f000000u + octets[i]);
    d.port = rels[i].ListenPort();
    (i == 1 ? cfg.up : cfg.down).push_back(d);
  }
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  const unsigned both = (1u << 2) | (1u << 4);
  bool ok = tcp != 0 && udp != 0 && EchoOn(&p, tcp, udp);
  for (int i = 0; ok && i < 400 && !ExplicitSnap(&pool, both); ++i) {
    Spin(&p, 10);
  }
  ok = ok && ExplicitSnap(&pool, both);
  // EchoOn 只读回 8 字节，剩余回声先排空，免得污染后面的分阶段校验。
  for (int i = 0; ok && i < 100; ++i) {
    Spin(&p, 10);
    std::uint8_t sink[4096];
    while (tcp->Read(sink, sizeof(sink)) > 0) {
    }
    while (udp->RecvDatagram(sink, sizeof(sink)) > 0) {
    }
  }
  const long long sid = SessionId(&pool);
  const std::uint64_t idle0 = picoquic_pcli_gone_count(PCLI_PATH_GONE_IDLE);
  // A：双向空闲 36s（> 30s idle timeout）。
  const std::uint64_t phase_us = static_cast<std::uint64_t>(phase_s) * 1000000ull;
  const std::uint64_t a_end = mpq::NowUs() + phase_us;
  while (ok && mpq::NowUs() < a_end) {
    Spin(&p, 50);
  }
  const std::uint64_t idle_a = picoquic_pcli_gone_count(PCLI_PATH_GONE_IDLE) - idle0;
  const bool same_a = SessionId(&pool) == sid;
  const bool tcp_a = ok && ExplicitTcpRound(&p, tcp, "after-idle");
  const bool echo_a = tcp_a && UdpRound(&p, udp, "after-idle");
  const bool snap_a = ExplicitSnap(&pool, both);
  // B：36s 持续单向下载（服务端按 64KiB/s 放量，客户端只读）。
  std::vector<std::uint8_t> blob(static_cast<std::size_t>(phase_s) * 65536u + 65536u);
  for (std::size_t i = 0; i < blob.size(); ++i) {
    blob[i] = static_cast<std::uint8_t>(i * 131u + 7u);
  }
  std::size_t sent = 0;
  std::size_t got = 0;
  bool match = true;
  p.blob = &blob[0];
  p.blob_n = 0;
  p.blob_off = &sent;
  const std::uint64_t b_start = mpq::NowUs();
  const std::uint64_t idle1 = picoquic_pcli_gone_count(PCLI_PATH_GONE_IDLE);
  while (echo_a && mpq::NowUs() < b_start + phase_us + 1000000ull && !tcp->Failed()) {
    p.blob_n = std::min<std::size_t>(blob.size(),
                                     static_cast<std::size_t>((mpq::NowUs() - b_start) / 1000 * 64));
    Spin(&p, 20);
    std::uint8_t buf[16384];
    int n = 0;
    while ((n = tcp->Read(buf, sizeof(buf))) > 0) {
      for (int k = 0; k < n && got + static_cast<std::size_t>(k) < blob.size(); ++k) {
        match = match && buf[k] == blob[got + static_cast<std::size_t>(k)];
      }
      got += static_cast<std::size_t>(n);
    }
  }
  p.blob_off = 0;
  const std::uint64_t idle_b = picoquic_pcli_gone_count(PCLI_PATH_GONE_IDLE) - idle1;
  const bool same_b = SessionId(&pool) == sid;
  const bool snap_b = ExplicitSnap(&pool, both);
  // C：一个下行中继真正死亡，路径被清理，剩余下行仍可用。
  const bool dead_c = echo_a && ExplicitDeath(&p, 0, 1u << 2) &&
                      UdpRound(&p, udp, "after-death");
  // 等被弃路径在 picoquic 里真正删除（demote 计时到期 → path_deleted → “path gone” 日志）。
  for (int i = 0; i < 500; ++i) {
    Spin(&p, 10);
  }
  const std::string json = pool.SessionsJson();
  const std::size_t ka = json.find("\"ka_probes\":");
  std::cout << "hy2m path idle fix=" << fix << " idle_gone_A=" << idle_a << " same_session_A="
            << same_a << " tcp_A=" << tcp_a << " echo_A=" << echo_a << " snap_A=" << snap_a << " idle_gone_B=" << idle_b
            << " same_session_B=" << same_b << " snap_B=" << snap_b << " oneway_bytes=" << got
            << " match=" << match << " dead_cleanup_C=" << dead_c << " client_ka_probes="
            << (ka == std::string::npos ? -1 : std::atoll(json.c_str() + ka + 12))
            << " keepalive_dead=" << picoquic_pcli_gone_count(PCLI_PATH_GONE_KEEPALIVE_DEAD)
            << "\n";
  const bool pass = !fix || (ok && idle_a == 0 && same_a && echo_a && snap_a && idle_b == 0 &&
                             same_b && snap_b && match && got >= static_cast<std::size_t>(phase_s - 6) * 65536u && dead_c);
  if (!pass) {
    std::cerr << "hy2m self-check failed: path idle " << json << "\n";
  }
  delete tcp;
  delete udp;
  CloseEnds(tfd, acc, ufd);
  return pass;
}

/// 每次拓扑变化均验收现有会话的精确角色、验证路径和新的 TCP/UDP 往返。
bool ExplicitStage(Pump* p, Link* tcp, Link* udp, unsigned down, const char* tag) {
  for (int i = 0; i < 400; ++i) {
    Spin(p, 10);
    if (tcp->Ready() && udp->Ready() && ExplicitSnap(p->pool, down)) {
      break;
    }
  }
  const bool ok = tcp->Ready() && udp->Ready() && p->pool->SessionCount() == 1 &&
                  ExplicitSnap(p->pool, down) && ExplicitTcpRound(p, tcp, tag) &&
                  UdpRound(p, udp, tag) && !p->hub->SwitchDown();
  if (!ok) {
    std::cerr << "hy2m self-check failed: " << tag << " " << p->pool->SessionsJson() << "\n";
  }
  return ok;
}

/// 记录当前下行源口，确保增量补派没有撤换原先已验证的业务路径。
std::uint16_t ExplicitSource(Pool* pool, unsigned octet) {
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  for (std::size_t i = 0; i < snap.size(); ++i) {
    if (snap[i].ip_be == htonl(0x7f000000u + octet) && snap[i].role == kRoleDown &&
        snap[i].up) {
      return snap[i].src;
    }
  }
  return 0;
}

/// 晚注册、keep/hello 两种恢复和 NAT 换源口，均须恢复双下行并保留同一业务会话。
bool ExplicitLifecycle() {
  struct Schedule {
    Schedule() { SetSched(0, 600000, 0); }
    ~Schedule() { SetSched(0, 0, 0); }
  } schedule;
  CertDir cert;
  const char* dir = cert.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  Extra extra;
  extra.explicit_roles = true;
  if (!StartHub(dir, 1, &hub, extra)) {
    return false;
  }
  Relay rels[3];
  RoleProxy proxies[3];
  if (!StartRoleRelay(&hub, &rels[1], &proxies[1], 3, false) ||
      !StartRoleRelay(&hub, &rels[2], &proxies[2], 2, false)) {
    return false;
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.pool = &pool;
  p.nrel = 3;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  for (int i = 1; i < 3; ++i) {
    p.rel[i] = &rels[i];
    p.proxy[i] = &proxies[i];
  }
  if (tfd < 0 || ufd < 0 || !WaitRelays(&p)) {
    CloseEnds(tfd, acc, ufd);
    return false;
  }
  Cfg cfg;
  cfg.auth = kToken;
  cfg.sni = kSni;
  cfg.ca_file = std::string(dir) + "/cert.pem";
  cfg.paths = 3;
  cfg.paths_up = 1;
  cfg.paths_down = 2;
  cfg.flow_paths = 2;
  Dest up;
  up.ip_be = htonl(0x7f000003u);
  up.port = rels[1].ListenPort();
  cfg.up.push_back(up);
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  const unsigned both = (1u << 2) | (1u << 4);
  bool ok = tcp != 0 && udp != 0 &&
            ExplicitStage(&p, tcp, udp, 1u << 2, "explicit-before-late");
  const std::uint16_t retained = ExplicitSource(&pool, 2);
  ok = ok && retained != 0 &&
       StartRoleRelay(&hub, &rels[0], &proxies[0], 4, false);
  p.rel[0] = &rels[0];
  p.proxy[0] = &proxies[0];
  ok = ok && WaitRelays(&p) && ExplicitStage(&p, tcp, udp, both, "explicit-late") &&
       ExplicitSource(&pool, 2) == retained && ExplicitDeath(&p, 0, 1u << 2) &&
       ExplicitStage(&p, tcp, udp, 1u << 2, "explicit-before-keep-recovery");
  p.rel[0] = &rels[0];
  ok = ok && ExplicitStage(&p, tcp, udp, both, "explicit-keep-recovery") &&
       ExplicitDeath(&p, 0, 1u << 2);
  p.rel[0] = &rels[0];
  ok = ok && proxies[0].Hello(rels[0].ListenPorts()) &&
       ExplicitStage(&p, tcp, udp, both, "explicit-hello-recovery") &&
       proxies[0].Rebind(rels[0].ListenPorts());
  if (ok) {
    const std::uint64_t deadline = mpq::NowUs() + 2 * DeadUs();
    while (mpq::NowUs() < deadline) {
      Spin(&p, 10);
    }
    ok = hub.FwdAlive() == 3 && hub.FwdDead() == 0 &&
         ExplicitStage(&p, tcp, udp, both, "explicit-rebound-past-death");
  }
  if (!ok) {
    std::cerr << "hy2m self-check failed: explicit lifecycle " << hub.FwdDebug() << "\n";
  }
  delete tcp;
  delete udp;
  CloseEnds(tfd, acc, ufd);
  return ok;
}

/// 混合角色按角色计数、共享物理绑定；单下行配额不得被第二个中继首口突破。
bool ExplicitBudgetSnap(Pool* pool, bool mixed) {
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  if (snap.size() != static_cast<std::size_t>(mixed ? 3 : 2)) {
    return false;
  }
  int both = 0;
  int up = 0;
  int down = 0;
  for (std::size_t i = 0; i < snap.size(); ++i) {
    const PathSnap& s = snap[i];
    if (!s.up) {
      return false;
    }
    if (s.ip_be == htonl(0x7f000003u) && s.role == (kRoleUp | kRoleDown) && mixed) {
      ++both;
    } else if (s.ip_be == htonl(0x7f000003u) && s.role == kRoleUp) {
      ++up;
    } else if (s.role == kRoleDown && (s.ip_be == htonl(0x7f000002u) ||
               (!mixed && s.ip_be == htonl(0x7f000004u)))) {
      ++down;
    } else {
      return false;
    }
  }
  return both == (mixed ? 1 : 0) && up == 1 && down == 1;
}

/// 两种百口池边界复用真实中继/回声：2up+2down 混合角色与 1up+1down 严格配额。
bool ExplicitBudgets(bool mixed) {
  CertDir cert;
  const char* dir = cert.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  Extra extra;
  extra.explicit_roles = true;
  extra.mixed_roles = mixed;
  if (!StartHub(dir, 1, &hub, extra)) {
    return false;
  }
  Relay rels[3];
  RoleProxy proxies[3];
  const unsigned octets[] = {3, 2, 4};
  const int nrel = mixed ? 2 : 3;
  for (int i = nrel - 1; i >= 0; --i) {
    if (!StartRoleRelay(&hub, &rels[i], &proxies[i], octets[i], true)) {
      return false;
    }
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.pool = &pool;
  p.nrel = nrel;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  for (int i = 0; i < nrel; ++i) {
    p.rel[i] = &rels[i];
    p.proxy[i] = &proxies[i];
  }
  if (tfd < 0 || ufd < 0 || !WaitRelays(&p)) {
    CloseEnds(tfd, acc, ufd);
    return false;
  }
  Cfg cfg;
  cfg.auth = kToken;
  cfg.sni = kSni;
  cfg.ca_file = std::string(dir) + "/cert.pem";
  cfg.paths = mixed ? 4 : 2;
  cfg.paths_up = mixed ? 2 : 1;
  cfg.paths_down = mixed ? 2 : 1;
  cfg.flow_paths = 2;
  Dest up;
  up.ip_be = htonl(0x7f000003u);
  up.port = rels[0].ListenPort();
  cfg.up.push_back(up);
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  for (int i = 0; i < 400 && tcp != 0 && !tcp->Failed(); ++i) {
    Spin(&p, 10);
    if (tcp->Ready() && udp != 0 && udp->Ready() && ExplicitBudgetSnap(&pool, mixed)) {
      break;
    }
  }
  const char* tag = mixed ? "explicit-mixed-budget" : "explicit-one-down-budget";
  const bool ok = tcp != 0 && udp != 0 && tcp->Ready() && udp->Ready() &&
                  ExplicitBudgetSnap(&pool, mixed) && ExplicitTcpRound(&p, tcp, tag) &&
                  UdpRound(&p, udp, tag) && ExplicitBudgetSnap(&pool, mixed) &&
                  pool.SessionCount() == 1;
  if (!ok) {
    std::cerr << "hy2m self-check failed: " << tag << " " << pool.SessionsJson() << "\n";
  }
  delete tcp;
  delete udp;
  CloseEnds(tfd, acc, ufd);
  return ok;
}


/// 单口验证双下行业务；百口池加满 32 路配额，防止首个 down 挤掉第二个的首口。
bool ExplicitMesh(bool ports = false) {
  CertDir cert;
  const char* dir = cert.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  Extra extra;
  extra.explicit_roles = true;
  if (!StartHub(dir, 1, &hub, extra)) {
    return false;
  }
  Relay rels[4];
  RoleProxy proxies[4];
  // 反序注册；百口池首口不重复，避免按 listen 口注入死亡时命中另一中继。
  const unsigned octets[] = {4, 3, 2, 5};
  for (int i = 0; i < 3; ++i) {
    if (!StartRoleRelay(&hub, &rels[i], &proxies[i], octets[i], ports)) {
      return false;
    }
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.pool = &pool;
  p.nrel = 3;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  for (int i = 0; i < 4; ++i) {
    p.rel[i] = &rels[i];
    p.proxy[i] = &proxies[i];
  }
  if (tfd < 0 || ufd < 0 || !WaitRelays(&p)) {
    CloseEnds(tfd, acc, ufd);
    return false;
  }
  Cfg cfg;
  cfg.auth = kToken;
  cfg.sni = kSni;
  cfg.ca_file = std::string(dir) + "/cert.pem";
  cfg.paths = ports ? 32 : 3;
  cfg.paths_up = ports ? 16 : 1;
  cfg.paths_down = ports ? 16 : 2;
  cfg.flow_paths = 2;
  for (int i = 0; i < 3; ++i) {
    Dest d;
    d.ip_be = htonl(0x7f000000u + octets[i]);
    d.port = rels[i].ListenPort();
    (i == 1 ? cfg.up : cfg.down).push_back(d);
  }
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  const unsigned both = (1u << 2) | (1u << 4);
  for (int i = 0; i < 400 && tcp != 0 && !tcp->Failed(); ++i) {
    Spin(&p, 10);
    if (tcp->Ready() && udp != 0 && udp->Ready() &&
        hub.AssignedDownPort() != 0 && ExplicitSnap(&pool, both) &&
        (!ports || ExplicitCounts(&pool))) {
      break;
    }
  }
  bool ok = tcp != 0 && udp != 0 && tcp->Ready() && ExplicitSnap(&pool, both) &&
            (!ports || ExplicitCounts(&pool));
  // 未列出的第四枚中继可认证，但不可成为自动过载或热切备用。
  ok = ok && StartRoleRelay(&hub, &rels[3], &proxies[3], octets[3], ports);
  p.nrel = 4;
  ok = ok && WaitRelays(&p) && LoadWithoutSpare(&p, tcp) &&
       ExplicitSnap(&pool, both) && EchoOn(&p, tcp, udp) && !hub.SwitchDown() &&
       ExplicitDeath(&p, 0, 1u << 2) && UdpRound(&p, udp, "explicit-one-down") &&
       ExplicitDeath(&p, 2, 0) && ExplicitSnap(&pool, 0);
  if (!ok) {
    std::cerr << "hy2m self-check failed: explicit roles " << pool.SessionsJson() << "\n";
  }
  delete tcp;
  delete udp;
  CloseEnds(tfd, acc, ufd);
  return ok;
}

bool AutoSwitch(const char* tag, bool death) {
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  if (!StartHub(dir, 1, &hub)) {
    return false;
  }
  Relay rels[3];
  for (int i = 0; i < 2; ++i) {
    if (!StartRelay(hub, kToken, &rels[i])) {
      return false;
    }
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.nrel = 2;
  p.rel[0] = &rels[0];
  p.rel[1] = &rels[1];
  p.pool = &pool;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  if (tfd < 0 || ufd < 0 || !WaitRelays(&p)) {
    return false;
  }
  Cfg cfg;
  Relay* rp[2];
  rp[0] = &rels[0];
  rp[1] = &rels[1];
  FillMesh(rp, 2, std::string(dir) + "/cert.pem", 2, &cfg);
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  for (int i = 0; i < 400 && tcp != 0 && (!tcp->Ready() || (udp != 0 && !udp->Ready())) &&
       !tcp->Failed();
       ++i) {
    Spin(&p, 10);
  }
  WaitBidir(&p, 2);
  if (tcp == 0 || udp == 0 || !tcp->Ready() || pool.SessionCount() != 1 ||
      !UdpRound(&p, udp, tag)) {
    std::cerr << "hy2m self-check failed: " << tag << " not ready\n";
    delete tcp;
    delete udp;
    return false;
  }
  if (!death && !LoadWithoutSpare(&p, tcp)) {
    delete tcp;
    delete udp;
    CloseEnds(tfd, acc, ufd);
    return false;
  }
  if (!StartRelay(hub, kToken, &rels[2])) {
    delete tcp;
    delete udp;
    return false;
  }
  p.rel[2] = &rels[2];
  p.nrel = 3;
  if (!WaitRelays(&p)) {
    delete tcp;
    delete udp;
    return false;
  }
  const std::uint16_t old_only = death ? hub.AssignedDownPort() : DownPort(&pool);
  const int mute_at = death ? MuteIdx(&p, old_only) : -1;
  if (old_only == 0 || (death && mute_at < 0)) {
    std::cerr << "hy2m self-check failed: " << tag << " no down json=" << pool.SessionsJson()
              << "\n";
    delete tcp;
    delete udp;
    CloseEnds(tfd, acc, ufd);
    return false;
  }
  if (death && !WaitSpareDown(&p, &hub, old_only, mute_at, rels[2].ListenPort())) {
    delete tcp;
    delete udp;
    CloseEnds(tfd, acc, ufd);
    return false;
  }
  bool ok = false;
  if (death) {
    ok = pool.SessionCount() == 1 && UdpRound(&p, udp, tag) && !tcp->Failed();
  } else {
    SetSched(0, 0, 4096);
    std::vector<std::uint8_t> blob;
    FillBlob(&blob);
    unsigned char want[32];
    std::size_t sent = 0;
    ok = DigestSha256(&blob[0], blob.size(), want);
    p.blob = &blob[0];
    p.blob_n = blob.size();
    p.blob_off = &sent;
    ok = ok && RecvAuto(&p, tcp, blob, want, -1) && pool.SessionCount() == 1 &&
         WaitMoved(&p, &pool, old_only, rels[2].ListenPort()) && UdpRound(&p, udp, tag) &&
         !tcp->Failed();
  }
  if (!ok) {
    std::cerr << "hy2m self-check failed: " << tag << " json=" << pool.SessionsJson() << "\n";
  }
  delete tcp;
  delete udp;
  CloseEnds(tfd, acc, ufd);
  SetSched(0, 0, 0);
  return ok;
}

/// 独立会话的首个拨号口不能固定为配置首口；两种配置入口都覆盖。
bool RandomBoot(const Cfg& cfg) {
  for (int mode = 0; mode < 2; ++mode) {
    Cfg c = cfg;
    if (mode == 1) {
      c.server_be = c.up[0].ip_be;
      c.ports.clear();
      for (std::size_t i = 0; i < c.up.size(); ++i) c.ports.push_back(c.up[i].port);
      c.up.clear();
      c.down.clear();
      c.paths = 1;
    }
    std::vector<std::uint16_t> seen;
    for (int i = 0; i < 24; ++i) {
      Pool pool;
      Link* link = pool.OpenTcp(c, "127.0.0.1", 9);
      std::vector<PathSnap> snap;
      pool.Snap(&snap);
      const bool ok = link != 0 && !snap.empty();
      delete link;
      if (!ok) return false;
      const std::uint16_t port = snap[0].dial_port;
      if (std::find(seen.begin(), seen.end(), port) == seen.end()) seen.push_back(port);
    }
    if (seen.size() < 2) return false;
  }
  return true;
}

/// 所有绑定按真实听口去重，重复跳跃保持公网段和源口不变。
bool CheckPubBindings(Pool* pool, std::uint16_t base, int count) {
  std::vector<PathSnap> snap;
  pool->Snap(&snap);
  if (snap.size() != static_cast<std::size_t>(count)) return false;
  for (std::size_t i = 0; i < snap.size(); ++i) {
    const PathSnap& p = snap[i];
    if (p.listen_port != base && p.listen_port != base + 1) return false;
    const unsigned start = base + (p.listen_port == base ? 100 : 200);
    if (p.dial_port < start || p.dial_port >= start + 4) return false;
    for (std::size_t j = 0; j < i; ++j) {
      if (p.ip_be == snap[j].ip_be && p.listen_port == snap[j].listen_port) return false;
    }
  }
  return true;
}

bool ExercisePubHops(Pump* p, Pool* pool, std::uint16_t base, int count) {
  std::vector<PathSnap> before;
  pool->Snap(&before);
  for (int i = 0; i < 12; ++i) {
    Spin(p, 15);
    pool->HopOnce();
    if (!CheckPubBindings(pool, base, count)) return false;
    std::vector<PathSnap> after;
    pool->Snap(&after);
    for (std::size_t j = 0; j < before.size(); ++j) {
      if (before[j].src != after[j].src || before[j].listen_port != after[j].listen_port) return false;
    }
  }
  return true;
}

bool PubGroupHop(bool extended = false, bool single = false) {
  SetHop(30000, 30000);
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    SetHop(0, 0);
    return false;
  }
  Hub hub;
  if (!StartHub(dir, 1, &hub)) {
    SetHop(0, 0);
    return false;
  }
  const std::uint16_t seed =
      static_cast<std::uint16_t>(22000 + (static_cast<unsigned>(::getpid()) % 1500u) * 16u);
  const std::uint16_t pub_offsets[] = {0, 1, 100, 101, 102, 103, 200, 201, 202, 203};
  const std::uint16_t single_offsets[] = {0, 100, 101, 102, 103};
  const std::uint16_t base = FindFreeUdpBlock(
      seed, 256, single ? single_offsets : pub_offsets,
      single ? sizeof(single_offsets) / sizeof(single_offsets[0])
             : sizeof(pub_offsets) / sizeof(pub_offsets[0]));
  Relay rel;
  RelayCfg rc;
  rc.listen_be = htonl(INADDR_LOOPBACK);
  rc.ports.push_back(base);
  if (!single) rc.ports.push_back(static_cast<std::uint16_t>(base + 1));
  rc.hub_be = htonl(INADDR_LOOPBACK);
  rc.hub_port = hub.ListenPort();
  rc.token = kToken;
  rc.bind_pubs = true;
  PubRange a;
  a.listen = base;
  a.pub_start = static_cast<std::uint16_t>(base + 100);
  a.pub_n = 4;
  PubRange b = a;
  b.listen = static_cast<std::uint16_t>(base + 1);
  b.pub_start = static_cast<std::uint16_t>(base + 200);
  rc.pub_map.push_back(a);
  if (!single) rc.pub_map.push_back(b);
  if (!rel.Start(rc) || rel.ListenPorts().size() != (single ? 1u : 2u)) {
    SetHop(0, 0);
    return false;
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.nrel = 1;
  p.rel[0] = &rel;
  p.pool = &pool;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  if (tfd < 0 || ufd < 0 || !WaitRelays(&p)) {
    SetHop(0, 0);
    return false;
  }
  Cfg cfg;
  Relay* rp[1];
  rp[0] = &rel;
  FillMesh(rp, 1, std::string(dir) + "/cert.pem", 4, &cfg);
  cfg.paths_up = 2;
  cfg.paths_down = 2;
  if (extended) {
    cfg.up.clear();
    for (unsigned i = 0; i < a.pub_n; ++i) {
      Dest d;
      d.ip_be = rc.listen_be;
      d.port = static_cast<std::uint16_t>(a.pub_start + i);
      cfg.up.push_back(d);
    }
    if (!RandomBoot(cfg)) {
      SetHop(0, 0);
      return false;
    }
  }
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  for (int i = 0; i < 400 && tcp != 0 && !tcp->Ready() && !tcp->Failed(); ++i) {
    Spin(&p, 10);
  }
  for (int i = 0; i < 80 && pool.HopCount() < 1; ++i) {
    Spin(&p, 5);
  }
  if (pool.HopCount() < 1) {
    pool.HopOnce();
    Spin(&p, 20);
  }
  const bool echo_ok = tcp != 0 && udp != 0 && tcp->Ready() &&
                       (!extended || ExercisePubHops(&p, &pool, base, single ? 1 : 2)) && EchoOn(&p, tcp, udp);
  std::vector<PathSnap> snap;
  pool.Snap(&snap);
  const bool ok = echo_ok && pool.SessionCount() == 1 && pool.HopCount() >= 1 &&
                  static_cast<int>(snap.size()) >= (single ? 1 : 2) && static_cast<int>(snap.size()) <= 4;
  if (!ok) {
    std::cerr << "hy2m self-check failed: pub group hop hops=" << pool.HopCount()
              << " bind=" << snap.size() << " json=" << pool.SessionsJson() << "\n";
  }
  delete tcp;
  delete udp;
  CloseEnds(tfd, acc, ufd);
  SetHop(0, 0);
  return ok;
}

bool PoolHop() {
  SetHop(30000, 30000);
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    SetHop(0, 0);
    return false;
  }
  Hub hub;
  if (!StartHub(dir, 1, &hub)) {
    SetHop(0, 0);
    return false;
  }
  Relay rels[2];
  const std::uint16_t seed =
      static_cast<std::uint16_t>(20000 + (static_cast<unsigned>(::getpid()) % 2000u) * 8u);
  const std::uint16_t pool_offsets[] = {0, 1, 2, 3, 8, 9, 10, 11};
  const std::uint16_t base = FindFreeUdpBlock(
      seed, 16, pool_offsets, sizeof(pool_offsets) / sizeof(pool_offsets[0]));
  if (!StartRelay(hub, kToken, &rels[0], 0, 4, base) ||
      !StartRelay(hub, kToken, &rels[1], 0, 4, static_cast<std::uint16_t>(base + 8))) {
    SetHop(0, 0);
    return false;
  }
  std::uint16_t tport = 0;
  std::uint16_t uport = 0;
  const int tfd = ListenTcp(&tport);
  const int ufd = ListenUdp(&uport);
  int acc = -1;
  Pool pool;
  Pump p;
  p.hub = &hub;
  p.nrel = 2;
  p.rel[0] = &rels[0];
  p.rel[1] = &rels[1];
  p.pool = &pool;
  p.tfd = tfd;
  p.acc = &acc;
  p.ufd = ufd;
  if (tfd < 0 || ufd < 0 || !WaitRelays(&p)) {
    SetHop(0, 0);
    return false;
  }
  Cfg cfg;
  Relay* rp[2];
  rp[0] = &rels[0];
  rp[1] = &rels[1];
  FillMesh(rp, 2, std::string(dir) + "/cert.pem", 5, &cfg);
  cfg.paths_up = 2;
  cfg.paths_down = 3;
  Link* tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
  Link* udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
  for (int i = 0; i < 400 && tcp != 0 && !tcp->Ready() && !tcp->Failed(); ++i) {
    Spin(&p, 10);
  }
  for (int i = 0; i < 60 && pool.HopCount() < 1; ++i) {
    Spin(&p, 5);
  }
  if (pool.HopCount() < 1) {
    pool.HopOnce();
    Spin(&p, 10);
  }
  const bool echo_ok = tcp != 0 && udp != 0 && tcp->Ready() && EchoOn(&p, tcp, udp);
  std::vector<PathSnap> snap;
  pool.Snap(&snap);
  const int nbind = static_cast<int>(snap.size());
  const bool ok =
      echo_ok && nbind >= 4 && nbind <= 6 && pool.SessionCount() == 1 && pool.HopCount() >= 1;
  if (!ok) {
    std::cerr << "hy2m self-check failed: pool hop bind=" << nbind << " hops=" << pool.HopCount()
              << " json=" << pool.SessionsJson() << "\n";
  }
  delete tcp;
  delete udp;
  CloseEnds(tfd, acc, ufd);
  SetHop(0, 0);
  return ok;
}
int AcceptOne(int lfd) {
  const int c = ::accept(lfd, 0, 0);
  if (c >= 0) {
    SetNb(c);
  }
  return c;
}

void PushAll(int* acc, int n, const std::uint8_t* blob, std::size_t bn, std::size_t* off) {
  for (int i = 0; i < n; ++i) {
    if (acc[i] < 0 || off[i] >= bn) {
      continue;
    }
    const ssize_t w = ::send(acc[i], blob + off[i], bn - off[i], MSG_DONTWAIT);
    if (w > 0) {
      off[i] += static_cast<std::size_t>(w);
    }
  }
}

void FairDrive(Hub* hub, Pool* pool) {
  std::vector<pollfd> pfds;
  hub->AppendPoll(&pfds);
  pool->AppendPoll(&pfds);
  ::poll(pfds.empty() ? 0 : &pfds[0], pfds.size(), 5);
  pool->DriveAll(&pfds);
  hub->Drive(&pfds);
}

bool FairStreams() {
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) {
    return false;
  }
  Hub hub;
  if (!StartHub(dir, 1, &hub)) {
    std::cerr << "hy2m self-check failed: fair hub\n";
    return false;
  }
  std::uint16_t tport = 0;
  const int tfd = ListenTcp(&tport);
  if (tfd < 0) {
    return false;
  }
  Pool pool;
  Cfg cfg;
  FillCfg(hub, std::string(dir) + "/cert.pem", 1, &cfg);
  const int n = 4;
  Link* links[4];
  int acc[4];
  std::size_t off[4];
  std::size_t got[4];
  for (int i = 0; i < n; ++i) {
    links[i] = pool.OpenTcp(cfg, "127.0.0.1", tport);
    acc[i] = -1;
    off[i] = 0;
    got[i] = 0;
    if (links[i] == 0) {
      ::close(tfd);
      return false;
    }
  }
  bool ready = false;
  const std::uint64_t ready_deadline = mpq::NowUs() + 4000000ull;
  while (mpq::NowUs() < ready_deadline && !ready) {
    for (int j = 0; j < n; ++j) {
      if (acc[j] < 0) {
        acc[j] = AcceptOne(tfd);
      }
    }
    FairDrive(&hub, &pool);
    ready = true;
    for (int j = 0; j < n; ++j) {
      if (links[j]->Failed() || !links[j]->Ready()) {
        ready = false;
      }
    }
  }
  for (int k = 0; k < 8; ++k) {
    for (int j = 0; j < n; ++j) {
      if (acc[j] < 0) {
        acc[j] = AcceptOne(tfd);
      }
    }
  }
  for (int j = 0; j < n; ++j) {
    if (acc[j] < 0) {
      ready = false;
    }
  }
  std::uint8_t blob[65536];
  std::memset(blob, 'F', sizeof(blob));
  bool ok = ready;
  bool unfair = false;
  const std::uint64_t xfer_deadline = mpq::NowUs() + 6000000ull;
  while (ok && mpq::NowUs() < xfer_deadline) {
    PushAll(acc, n, blob, sizeof(blob), off);
    FairDrive(&hub, &pool);
    std::size_t lo = static_cast<std::size_t>(-1);
    std::size_t hi = 0;
    for (int j = 0; j < n; ++j) {
      std::uint8_t buf[4096];
      const int r = links[j]->Read(buf, sizeof(buf));
      if (r > 0) {
        got[j] += static_cast<std::size_t>(r);
      }
      if (links[j]->Failed()) {
        ok = false;
      }
      if (got[j] < lo) {
        lo = got[j];
      }
      if (got[j] > hi) {
        hi = got[j];
      }
    }
    if (hi >= 49152 && lo == 0) {
      unfair = true;
      ok = false;
    }
    if (lo >= 8192) {
      break;
    }
  }
  if (!ok || got[0] < 8192) {
    std::cerr << "hy2m self-check failed: fair" << (unfair ? " fifo" : "") << " got=" << got[0]
              << "," << got[1] << "," << got[2] << "," << got[3] << "\n";
    ok = false;
  }
  for (int i = 0; i < n; ++i) {
    delete links[i];
    if (acc[i] >= 0) {
      ::close(acc[i]);
    }
  }
  ::close(tfd);
  return ok;
}
/// 连续下行不能推迟向 hub 发送认证登记，否则 hub 重启后中继无法恢复。
bool RelayRegisterUnderDownlink() {
  std::uint16_t port = 0;
  const int hub_fd = ListenUdp(&port);
  if (hub_fd < 0) {
    return false;
  }
  Relay relay;
  RelayCfg cfg;
  cfg.listen_be = htonl(INADDR_LOOPBACK);
  cfg.hub_be = htonl(INADDR_LOOPBACK);
  cfg.hub_port = port;
  cfg.token = kToken;
  if (!relay.Start(cfg)) {
    ::close(hub_fd);
    return false;
  }
  std::uint8_t buf[2048];
  sockaddr_in peer;
  socklen_t len = sizeof(peer);
  const ssize_t n = ::recvfrom(hub_fd, buf, sizeof(buf), 0,
                                reinterpret_cast<sockaddr*>(&peer), &len);
  std::string ok;
  if (n <= 0 || !PutFwdOk(&ok)) {
    ::close(hub_fd);
    return false;
  }
  ::sendto(hub_fd, ok.data(), ok.size(), 0, reinterpret_cast<sockaddr*>(&peer), len);
  relay.Drive(0);
  SetSched(0, 300000, 0);
  std::string down;
  PutFwdFrame(kFwdKeep, 0, 0, 0, &down);
  int hellos = 0;
  const std::uint64_t deadline = mpq::NowUs() + 3000000ull;
  while (mpq::NowUs() < deadline && hellos < 2) {
    ::sendto(hub_fd, down.data(), down.size(), 0,
             reinterpret_cast<sockaddr*>(&peer), len);
    relay.Drive(0);
    for (;;) {
      const ssize_t got = ::recv(hub_fd, buf, sizeof(buf), MSG_DONTWAIT);
      if (got <= 0) {
        break;
      }
      std::string token;
      std::vector<std::uint16_t> ports;
      if (TakeFwdHello(buf, static_cast<std::size_t>(got), &token, &ports) == 1 &&
          token == kToken && ports == relay.ListenPorts()) {
        ++hellos;
      }
    }
    ::poll(0, 0, 5);
  }
  SetSched(0, 0, 0);
  ::close(hub_fd);
  if (hellos < 2) {
    std::cerr << "hy2m self-check failed: downlink suppressed relay registration\n";
  }
  return hellos >= 2;
}

/// 独立进程拥有独立 relay 注册源口；最多四个进程共享同一 IPv4。
struct AffRelay {
  pid_t pid;
  int nports;
  std::uint16_t ports[kMaxRelayPorts];
  AffRelay() : pid(-1), nports(0) { std::memset(ports, 0, sizeof(ports)); }
  ~AffRelay() { Stop(); }
  void Stop() {
    if (pid > 0) {
      ::kill(pid, SIGKILL);
      while (::waitpid(pid, 0, 0) < 0 && errno == EINTR) {}
      pid = -1;
    }
  }
  bool Start(const Hub& hub, int count = 2) {
    if (pid > 0 || count < 1 || count > kMaxRelayPorts) {
      return false;
    }
    nports = count;
    int pipefd[2];
    if (::pipe(pipefd) != 0) {
      return false;
    }
    pid = ::fork();
    if (pid == 0) {
      ::close(pipefd[0]);
      Relay relay;
      if (!StartRelay(hub, kToken, &relay, 0, count)) {
        ::_exit(1);
      }
      const std::vector<std::uint16_t> listen = relay.ListenPorts();
      std::uint16_t ready[kMaxRelayPorts] = {};
      if (listen.size() != static_cast<std::size_t>(count)) {
        ::_exit(1);
      }
      for (int i = 0; i < count; ++i) {
        ready[i] = listen[i];
      }
      if (::write(pipefd[1], ready, sizeof(ready)) != static_cast<ssize_t>(sizeof(ready))) {
        ::_exit(1);
      }
      ::close(pipefd[1]);
      for (;;) {
        std::vector<pollfd> pfds;
        relay.AppendPoll(&pfds);
        const int ms = relay.WaitMs();
        ::poll(pfds.empty() ? 0 : &pfds[0], pfds.size(), ms < 0 || ms > 10 ? 10 : ms);
        relay.Drive(&pfds);
      }
    }
    ::close(pipefd[1]);
    const ssize_t n = pid > 0 ? ::read(pipefd[0], ports, sizeof(ports)) : -1;
    ::close(pipefd[0]);
    if (n != static_cast<ssize_t>(sizeof(ports))) {
      return false;
    }
    for (int i = 0; i < count; ++i) {
      if (ports[i] == 0) {
        return false;
      }
    }
    return true;
  }
};

struct AffCase {
  CertDir cert;
  Hub hub;
  Pool pool;
  AffRelay rel[4];
  Pump pump;
  Link* tcp;
  Link* udp;
  int acc;
  int relay_ports;
  bool budget;
  bool uostream;
  bool eat;
  bool adapt;
  std::uint64_t budget_bps;
  std::uint64_t client_rx_bps;
  /// PCLI PATCH: 两端同时启用的可疑路径闸门 / 重注入 / 冗余（默认全关，仅 MpStripeCheck 设置）。
  MpCfg mp;
  /// PCLI PATCH（mpquic-opt 第 5 项）：hub 手动组上限（默认空）。
  std::vector<RelayDownRate> caps;
  std::set<std::uint64_t> stripe_choices;
  AffCase()
      : tcp(0),
        udp(0),
        acc(-1),
        relay_ports(0),
        budget(false),
        uostream(false),
        eat(false),
        adapt(false),
        budget_bps(1024u * 1024u),
        client_rx_bps(0) {
    pump.hub = &hub;
    pump.pool = &pool;
    pump.acc = &acc;
  }
  ~AffCase() {
    for (int i = 0; i < 4; ++i) {
      rel[i].Stop();
    }
    delete tcp;
    delete udp;
    CloseEnds(pump.tfd, acc, pump.ufd);
  }
  bool Start(int stripe_ports = 0, int available = 2, bool shared_budget = false,
             bool stream_udp = false) {
    uostream = stream_udp;
    relay_ports = stripe_ports;
    budget = shared_budget;
    const char* dir = cert.get();
    if (dir == 0) {
      return false;
    }
    HubCfg hc;
    hc.listen_be = htonl(INADDR_LOOPBACK);
    hc.cert_file = std::string(dir) + "/cert.pem";
    hc.key_file = std::string(dir) + "/key.pem";
    hc.token = kToken;
    if (eat) hc.stripe_scheduler = "eat";
    hc.mp = mp;
    hc.relay_adapt = adapt;
    hc.relay_down_caps = caps;
    hc.relay_up.push_back(hc.listen_be);
    hc.relay_down = hc.relay_up;
    if (budget) {
      hc.cc = "brutal";
      RelayDownRate rate;
      rate.ip_be = hc.listen_be;
      rate.bps = budget_bps;
      hc.relay_down_rates.push_back(rate);
    }
    if (!hub.Start(hc) || !rel[0].Start(hub, available)) {
      return false;
    }
    std::uint16_t tport = 0;
    std::uint16_t uport = 0;
    pump.tfd = ListenTcp(&tport);
    pump.ufd = ListenUdp(&uport, uostream ? 443 : 0);
    if (pump.tfd < 0 || pump.ufd < 0) {
      return false;
    }
    for (int i = 0; i < 400 && hub.FwdAlive() != 1; ++i) {
      Spin(&pump, 10);
    }
    Cfg cfg;
    cfg.auth = kToken;
    cfg.sni = kSni;
    cfg.ca_file = std::string(dir) + "/cert.pem";
    cfg.paths = relay_ports > 0 ? kMaxActive : 4;
    cfg.flow_paths = 4;
    cfg.rx_bps = client_rx_bps;
    cfg.mp = mp;
    if (relay_ports > 0) {
      cfg.transport_mode = "relay-stripe";
      cfg.relay_ports = relay_ports;
    }
    for (int i = 0; i < rel[0].nports; ++i) {
      Dest d;
      d.ip_be = hc.listen_be;
      d.port = rel[0].ports[i];
      cfg.up.push_back(d);
    }
    cfg.down = cfg.up;
    tcp = pool.OpenTcp(cfg, "127.0.0.1", tport);
    udp = pool.OpenUdp(cfg, "127.0.0.1", uport);
    return tcp != 0 && udp != 0;
  }
};

bool AffReady(AffCase* c, int groups) {
  for (int i = 0; i < 600; ++i) {
    Spin(&c->pump, 10);
    std::vector<PathSnap> snap;
    c->pool.Snap(&snap);
    unsigned seen = 0;
    unsigned want = 0;
    for (int r = 0; r < groups; ++r) {
      if (c->rel[r].pid > 0) {
        for (int p = 0; p < c->rel[r].nports; ++p) {
          want |= 1u << (r * kMaxRelayPorts + p);
        }
      }
    }
    for (std::size_t j = 0; j < snap.size(); ++j) {
      for (int r = 0; r < groups; ++r) {
        for (int p = 0; c->rel[r].pid > 0 && p < c->rel[r].nports; ++p) {
          if (snap[j].up && !snap[j].revoked && !snap[j].retiring &&
              (snap[j].role & kRoleDown) && snap[j].port == c->rel[r].ports[p]) {
            seen |= 1u << (r * kMaxRelayPorts + p);
          }
        }
      }
    }
    if (c->tcp->Failed() || c->udp->Failed()) {
      return false;
    }
    if (want != 0 && c->tcp->Ready() && c->udp->Ready() && seen == want) {
      return c->pool.SessionCount() == 1;
    }
  }
  return false;
}

/// flow-path 的业务不得泄到其它中继；允许 ACK/探测控制流量。
bool AffTraffic(AffCase* c, const std::vector<PathSnap>& before, int group) {
  std::vector<PathSnap> after;
  c->pool.Snap(&after);
  std::uint64_t bytes[4][kMaxRelayPorts] = {};
  for (std::size_t i = 0; i < after.size(); ++i) {
    std::uint64_t old = 0;
    for (std::size_t j = 0; j < before.size(); ++j) {
      if (before[j].port == after[i].port && before[j].src == after[i].src) {
        old = before[j].bytes_recv;
      }
    }
    for (int r = 0; r < 4; ++r) {
      for (int p = 0; p < c->rel[r].nports; ++p) {
        if (after[i].port == c->rel[r].ports[p] && after[i].bytes_recv >= old) {
          bytes[r][p] += after[i].bytes_recv - old;
        }
      }
    }
  }
  bool ok = true;
  if (group >= 0) {
    const int other = 1 - group;
    ok = bytes[other][0] + bytes[other][1] < 32768;
  }
  if (!ok) {
    std::cerr << "hy2m self-check failed: relay "
              << (group >= 0 ? "affinity" : "stripe")
              << " group=" << group << " requested=" << c->relay_ports << " recv=";
    for (int r = 0; r < 4; ++r) {
      std::cerr << " [";
      for (int p = 0; p < c->rel[r].nports; ++p) {
        std::cerr << (p == 0 ? "" : ",") << bytes[r][p];
      }
      std::cerr << "]";
    }
    std::cerr << "\n";
  }
  return ok;
}

bool AffTcp(AffCase* c, int group) {
  std::vector<std::uint8_t> blob(1024u * 1024u);
  for (std::size_t i = 0; i < blob.size(); ++i) {
    blob[i] = static_cast<std::uint8_t>((i * 131u + i / 101u + group) & 255u);
  }
  unsigned char hash[32];
  std::size_t sent = 0;
  std::vector<PathSnap> before;
  c->pool.Snap(&before);
  c->pump.blob = &blob[0];
  c->pump.blob_n = blob.size();
  c->pump.blob_off = &sent;
  const std::uint64_t start = mpq::NowUs();
  const bool ok = DigestSha256(&blob[0], blob.size(), hash) &&
                  RecvAuto(&c->pump, c->tcp, blob, hash, -1);
  c->pump.blob = 0;
  c->pump.blob_off = 0;
  const std::uint64_t elapsed = mpq::NowUs() - start;
  // 同 IPv4 多进程、多口、TCP+UDP 共用 1 MiB/s；不能每组各领一份预算。
  const bool capped = !c->budget || elapsed >= 600000;
  if (!capped) {
    std::cerr << "hy2m self-check failed: relay stripe shared node cap us=" << elapsed << "\n";
  }
  return ok && capped && (group < 0 || AffTraffic(c, before, group));
}

bool AffUdp(AffCase* c, int group) {
  std::vector<PathSnap> before;
  c->pool.Snap(&before);
  std::uint8_t tx[1024];
  std::uint8_t rx[2048];
  bool seen[256] = {};
  for (unsigned base = 0; base < 256; base += 32) {
    for (unsigned serial = base; serial < base + 32; ++serial) {
      for (std::size_t j = 0; j < sizeof(tx); ++j) {
        tx[j] = static_cast<std::uint8_t>((serial + j * 17u + group) & 255u);
      }
      if (c->udp->SendDatagram(tx, sizeof(tx)) != static_cast<int>(sizeof(tx))) {
        return false;
      }
    }
    unsigned received = 0;
    for (int i = 0; i < 400 && received < 32; ++i) {
      Spin(&c->pump, 10);
      for (int k = 0; k < 32; ++k) {
        const int got = c->udp->RecvDatagram(rx, sizeof(rx));
        if (got <= 0) {
          break;
        }
        const unsigned serial = (static_cast<unsigned>(rx[0]) + 256u - group) & 255u;
        if (got != static_cast<int>(sizeof(tx)) || serial < base ||
            serial >= base + 32 || seen[serial]) {
          return false;
        }
        for (std::size_t j = 0; j < sizeof(tx); ++j) {
          if (rx[j] != static_cast<std::uint8_t>((serial + j * 17u + group) & 255u)) {
            return false;
          }
        }
        seen[serial] = true;
        ++received;
      }
    }
    if (received != 32) {
      return false;
    }
  }
  // H19 的非 443 UDP 在条带模式下只选一个中继，不要求跨组分担字节。
  return group < 0 || AffTraffic(c, before, group);
}

/// 在同一 TCP 的下行仍有未消费数据时失去原中继，核对完整字节和 SHA-256。
bool AffMove(AffCase* c, bool age, int victim = 0) {
  std::vector<std::uint8_t> blob(1024u * 1024u);
  for (std::size_t i = 0; i < blob.size(); ++i) {
    blob[i] = static_cast<std::uint8_t>((i * 97u + i / 73u) & 255u);
  }
  std::size_t sent = 0;
  std::vector<std::uint8_t> rx;
  std::uint8_t buf[4096];
  c->pump.blob = &blob[0];
  c->pump.blob_n = blob.size();
  c->pump.blob_off = &sent;
  bool stopped = false;
  bool ok = true;
  const int dead_before = c->hub.FwdDead();
  const std::uint64_t deadline = mpq::NowUs() + 15000000ull;
  while (ok && rx.size() < blob.size() && mpq::NowUs() < deadline) {
    Spin(&c->pump, 10);
    const int n = c->tcp->Read(buf, sizeof(buf));
    if (n > 0) {
      rx.insert(rx.end(), buf, buf + n);
    }
    if (!stopped && rx.size() >= 128u * 1024u) {
      c->rel[victim].Stop();
      stopped = true;
      ok = !age || c->hub.AgeListen(c->rel[victim].ports[0]);
    }
    ok = ok && !c->tcp->Failed();
  }
  c->pump.blob = 0;
  c->pump.blob_off = 0;
  while (ok && stopped && c->hub.FwdDead() == dead_before &&
         mpq::NowUs() < deadline) {
    Spin(&c->pump, 10);
    ok = !c->tcp->Failed() && !c->udp->Failed();
  }
  unsigned char want[32];
  unsigned char got[32];
  return ok && stopped && rx.size() == blob.size() && c->hub.FwdDead() > dead_before &&
         DigestSha256(&blob[0], blob.size(), want) &&
         DigestSha256(&rx[0], rx.size(), got) && std::memcmp(want, got, 32) == 0;
}

/// 原组两口 < flow_paths=4 时不可从晚到的另一进程补齐；死亡/撤销后整组迁移。
bool RelayAffinity(bool age) {
  struct Schedule {
    Schedule() { SetSched(0, 600000, 0); }
    ~Schedule() { SetSched(0, 0, 0); }
  } schedule;
  AffCase c;
  bool ok = c.Start() && AffReady(&c, 1) && AffTcp(&c, 0) && AffUdp(&c, 0) &&
            c.rel[1].Start(c.hub) && AffReady(&c, 2) &&
            AffTcp(&c, 0) && AffUdp(&c, 0);
  if (ok) {
    ok = AffMove(&c, age) && AffTcp(&c, 1) && AffUdp(&c, 1) &&
         c.pool.SessionCount() == 1 && !c.tcp->Failed();
  }
  if (!ok) {
    std::cerr << "hy2m self-check failed: same-IP relay affinity "
              << (age ? "revoke" : "death") << " " << c.pool.SessionsJson() << "\n";
  }
  return ok;
}

/// 捕获现有 Hub DebugConn 的实际 aff_id；不把客户端 ready 当成 Hub 已完成亲和。
struct StripeLog {
  std::ostringstream text;
  std::streambuf* old;
  log::Level level;
  bool quiet;
  StripeLog() : old(std::cout.rdbuf(text.rdbuf())), level(log::GetLevel()),
                quiet(log::g_boot_quiet.load()) {
    log::SetLevel(log::kDebug);
    log::SetBootQuiet(false);
  }
  ~StripeLog() {
    std::cout.rdbuf(old);
    log::SetLevel(level);
    log::SetBootQuiet(quiet);
  }
};

std::uint64_t StripeField(const std::string& line, const char* field) {
  const std::size_t pos = line.find(field);
  return pos == std::string::npos ? 0 : std::strtoull(line.c_str() + pos + std::strlen(field), 0, 10);
}

bool StripeAffinity(AffCase* c, const std::string& text, int groups) {
  std::map<std::uint64_t, unsigned> ports;
  std::map<std::uint64_t, std::set<std::uint64_t> > streams;
  std::set<std::uint64_t> udp;
  std::istringstream lines(text);
  std::string line;
  bool scheduler_seen = false;
  while (std::getline(lines, line)) {
    if (line.find("hy2m hub send conn=") != std::string::npos) {
      if (StripeField(line, " stripe_eat=") != static_cast<unsigned>(c->eat)) return false;
      scheduler_seen = line.find(" stripe_eat=") != std::string::npos;
    }
    if (line.find("hy2m hub path conn=") != std::string::npos &&
        line.find(" relay_listen=") != std::string::npos) {
      const bool live = StripeField(line, " verified=") != 0 &&
                        StripeField(line, " demoted=") == 0 &&
                        (StripeField(line, " role=") & kRoleDown) != 0;
      ports[StripeField(line, " id=")] = live ? StripeField(line, " relay_listen=") : 0;
    }
    const bool tcp = line.find("hy2m hub TCP conn=") != std::string::npos;
    const bool dg = line.find("hy2m hub UDP conn=") != std::string::npos;
    const std::size_t at = line.find(" aff=[");
    if ((!tcp && !dg) || at == std::string::npos) continue;
    std::set<std::uint64_t> ids;
    const char* p = line.c_str() + at + 6;
    while (*p && *p != ']') {
      char* end = 0;
      ids.insert(std::strtoull(p, &end, 10));
      if (end == p) break;
      p = *end == ',' ? end + 1 : end;
    }
    if (tcp) streams[StripeField(line, " stream=")] = ids;
    else udp = ids;
  }
  if (!scheduler_seen || streams.size() != (c->uostream ? 2u : 1u) ||
      udp.size() != (c->uostream ? 0u : 1u)) return false;
  for (std::map<std::uint64_t, std::set<std::uint64_t> >::const_iterator it = streams.begin();
       it != streams.end(); ++it) {
    int counts[4] = {};
    std::set<unsigned> selected_ports;
    for (std::set<std::uint64_t>::const_iterator id = it->second.begin(); id != it->second.end(); ++id) {
      bool found = false;
      if (!selected_ports.insert(ports[*id]).second) return false;
      for (int r = 0; r < groups; ++r) {
        for (int p = 0; c->rel[r].pid > 0 && p < c->rel[r].nports; ++p) {
          if (ports[*id] == c->rel[r].ports[p]) { ++counts[r]; found = true; }
        }
      }
      if (!found) return false;
    }
    int total = 0;
    for (int r = 0; r < groups; ++r) {
      const int want = c->rel[r].pid > 0 ? std::min(c->relay_ports, c->rel[r].nports) : 0;
      if (counts[r] != want) return false;
      total += want;
    }
    if (it->second.size() != static_cast<std::size_t>(total) || total > kMaxDownFlowPaths)
      return false;
    // 第一条流为同一条 TCP；活着且仍可选的旧路径必须保留。
    if (it == streams.begin()) {
      for (std::set<std::uint64_t>::const_iterator old = c->stripe_choices.begin();
           old != c->stripe_choices.end(); ++old) {
        bool live = false;
        for (int r = 0; r < groups; ++r)
          for (int p = 0; c->rel[r].pid > 0 && p < c->rel[r].nports; ++p)
            live = live || ports[*old] == c->rel[r].ports[p];
        if (live && it->second.count(*old) == 0) return false;
      }
      c->stripe_choices = it->second;
    }
  }
  return true;
}

/// 所有阶段复用同一 TCP Link / UDP sid，核对 SHA-256、完整回送和实际 Hub 亲和。
bool StripeRound(AffCase* c, int groups) {
  StripeLog logs;
  if (!AffReady(c, groups) || !AffTcp(c, -1) || !AffUdp(c, -1)) {
    std::cerr << "hy2m self-check failed: stripe payload groups=" << groups << "\n";
    return false;
  }
  logs.text.str("");
  const std::uint64_t deadline = mpq::NowUs() + 5000000;
  std::uint64_t next_ping = 0;
  unsigned sent = 0, received = 0;
  while (mpq::NowUs() < deadline) {
    const std::uint8_t ping = 42;
    if (sent == received && mpq::NowUs() >= next_ping) {
      if (c->udp->SendDatagram(&ping, 1) != 1) return false;
      ++sent;
      next_ping = mpq::NowUs() + 100000;
    }
    Spin(&c->pump, 10);
    std::uint8_t rx[2048];
    int got = 0;
    while ((got = c->udp->RecvDatagram(rx, sizeof(rx))) > 0) {
      if (got != 1 || rx[0] != ping || ++received > sent) return false;
    }
    if (sent == received && StripeAffinity(c, logs.text.str(), groups)) {
      std::cerr << "hy2m stripe verified Hub affinity requested=" << c->relay_ports << " widths=";
      for (int r = 0; r < groups; ++r)
        std::cerr << (r == 0 ? "" : "/")
                  << (c->rel[r].pid > 0 ? std::min(c->relay_ports, c->rel[r].nports) : 0);
      std::cerr << " tcp_sha256=ok udp_contents=ok uostream=" << c->uostream << "\n";
      return c->pool.SessionCount() == 1 && !c->tcp->Failed() && !c->udp->Failed();
    }
  }
  std::cerr << "hy2m self-check failed: actual Hub stripe affinity groups=" << groups
            << " requested=" << c->relay_ports << "\n" << logs.text.str();
  return false;
}

/// 11 路（同 IP 4+4+3）与旧 flow-path 的所有分母均严格守恒。
bool StripeUnits() {
  std::uint32_t ips[kMaxDownFlowPaths] = {};
  for (int total = 1; total <= kMaxDownFlowPaths; ++total) {
    std::uint64_t sum = 0;
    std::uint64_t lo = 10080, hi = 0;
    for (int rank = 0; rank < total; ++rank) {
      const std::uint64_t units = Hy2mDownUnitShare(ips, total, rank, false);
      if (units != Hy2mDownUnitShare(ips, total, rank, true)) return false;
      sum += units;
      lo = std::min(lo, units);
      hi = std::max(hi, units);
    }
    if (sum != 10080 || hi - lo > 1) return false;
  }
  // 交错的预算 IP：第一个 IP 三组 4+4+3=11，第二个 IP 五路，不能因多组多领。
  std::uint64_t sums[2] = {};
  for (int i = 0; i < 16; ++i) ips[i] = (i % 3 == 0 && i < 15) ? 1 : 0;
  for (int i = 0; i < 16; ++i)
    sums[ips[i]] += Hy2mDownUnitShare(ips, 16, i, true);
  if (sums[0] != 10080 || sums[1] != 10080) return false;
  std::uint64_t flow_sum = 0;
  for (int i = 0; i < 16; ++i) flow_sum += Hy2mDownUnitShare(ips, 16, i, false);
  if (flow_sum != 10080) return false;
  std::cerr << "hy2m stripe units verified denominators=1..32 same-IP=4+4+3 mixed-IP=11+5"
            << " units_per_IP=10080 flow-path_total=10080\n";
  return true;
}

bool RelayStripe(int ports, bool age, bool budget = false, bool eat = false) {
  AffCase c;
  c.eat = eat;
  bool ok = c.Start(ports, kMaxRelayPorts, budget) && StripeRound(&c, 1);
  const int groups = ports == kMaxRelayPorts ? 4 : 3;
  for (int r = 1; ok && r < groups; ++r) {
    // 晚到的独立进程必须加入已有流，而不是只影响此后创建的流。
    ok = c.rel[r].Start(c.hub, kMaxRelayPorts) && StripeRound(&c, r + 1);
  }
  if (ok) {
    ok = AffMove(&c, age) && StripeRound(&c, groups);
  }
  if (!ok) {
    std::cerr << "hy2m self-check failed: same-IP relay stripe ports=" << ports
              << " groups=" << groups << " " << (age ? "revoke" : "death")
              << " budget=" << budget << " " << c.pool.SessionsJson() << "\n";
  }
  return ok;
}

/// 从客户端会话 JSON 的 "mp" 对象取一个计数；没有返回 -1。
long long MpStat(const std::string& json, const char* key) {
  const std::string k = std::string("\"") + key + "\":";
  const std::size_t mp = json.find("\"mp\":{");
  const std::size_t at = mp == std::string::npos ? mp : json.find(k, mp);
  return at == std::string::npos ? -1 : std::atoll(json.c_str() + at + k.size());
}

/// 上行 1 MiB 经 echo 回环；写出 128 KiB 后 SIGSTOP 一个中继进程（不回 ICMP 的真黑洞），
/// stall_ms 后 SIGCONT。两个方向逐字节比对 SHA-256。
bool MpEchoStall(AffCase* c, pid_t victim, int stall_ms) {
  std::vector<std::uint8_t> blob(1024u * 1024u);
  for (std::size_t i = 0; i < blob.size(); ++i) {
    blob[i] = static_cast<std::uint8_t>((i * 197u + i / 89u) & 255u);
  }
  std::vector<std::uint8_t> rx;
  rx.reserve(blob.size());
  std::size_t sent = 0;
  std::uint64_t resume_at = 0;
  bool stopped = false;
  const std::uint64_t deadline = mpq::NowUs() + 30000000ull;
  // 收完也要等到恢复中继：黑洞路径上残留的在途包要等满阈值才判可疑。
  while ((rx.size() < blob.size() || stopped) && mpq::NowUs() < deadline && !c->tcp->Failed()) {
    while (sent < blob.size()) {
      const std::size_t want = std::min<std::size_t>(16384, blob.size() - sent);
      const int n = c->tcp->Write(&blob[sent], want);
      if (n <= 0) {
        break;
      }
      sent += static_cast<std::size_t>(n);
    }
    if (victim > 0 && !stopped && resume_at == 0 && sent >= 128u * 1024u) {
      stopped = ::kill(victim, SIGSTOP) == 0;
      resume_at = mpq::NowUs() + static_cast<std::uint64_t>(stall_ms) * 1000ull;
    }
    if (stopped && mpq::NowUs() >= resume_at) {
      ::kill(victim, SIGCONT);
      stopped = false;
    }
    Spin(&c->pump, 10);
    std::uint8_t buf[16384];
    int n = 0;
    while ((n = c->tcp->Read(buf, sizeof(buf))) > 0) {
      rx.insert(rx.end(), buf, buf + n);
    }
  }
  if (stopped) {
    ::kill(victim, SIGCONT);
  }
  unsigned char want[32];
  unsigned char got[32];
  const bool ok = rx.size() == blob.size() && DigestSha256(&blob[0], blob.size(), want) &&
                  DigestSha256(&rx[0], rx.size(), got) && std::memcmp(want, got, 32) == 0;
  if (!ok) {
    std::cerr << "hy2m self-check failed: mp echo stall sent=" << sent << " got=" << rx.size()
              << " failed=" << c->tcp->Failed() << "\n";
  }
  return ok;
}

/// PCLI PATCH: 两端启用 mp：跨中继条带、上行 echo 期间中继进程停顿（黑洞）与中继死亡后仍逐字节
/// 正确，且客户端确实走过可疑判定（suspect_events>0）；dup=true 时同时打开预算冗余。
bool RelayStripeMp(bool dup) {
  AffCase c;
  c.mp.suspect = true;
  c.mp.reinject = true;
  c.mp.dup = dup;
  bool ok = c.Start(2, kMaxRelayPorts) && StripeRound(&c, 1);
  for (int r = 1; ok && r < 3; ++r) {
    ok = c.rel[r].Start(c.hub, kMaxRelayPorts) && StripeRound(&c, r + 1);
  }
  ok = ok && MpEchoStall(&c, c.rel[0].pid, 1500) && StripeRound(&c, 3);
  ok = ok && AffMove(&c, false) && StripeRound(&c, 3);
  const std::string json = c.pool.SessionsJson();
  const long long suspects = MpStat(json, "suspect_events");
  std::cout << "hy2m mp stripe dup=" << dup << " ok=" << ok << " suspect_events=" << suspects
            << " recover_events=" << MpStat(json, "recover_events")
            << " reinject_pkts=" << MpStat(json, "reinject_pkts")
            << " reinject_sent_bytes=" << MpStat(json, "reinject_sent_bytes")
            << " dup_pkts=" << MpStat(json, "dup_pkts")
            << " dup_budget_drops=" << MpStat(json, "dup_budget_drops")
            << " copies_outstanding=" << MpStat(json, "copies_outstanding") << "\n";
  if (!ok || suspects <= 0) {
    std::cerr << "hy2m self-check failed: mp stripe dup=" << dup << " " << json << "\n";
    return false;
  }
  return true;
}

/// PCLI PATCH（mpquic-opt 第 2 项）：两端启用端口质量（阈值调到回环可触发），只开质量不开闸门；
/// 中继停顿期间该口应被隔离（quality_isolations>0），数据仍逐字节正确，恢复后条带照常。
bool RelayStripeQuality() {
  AffCase c;
  c.mp.quality = true;
  c.mp.q_window_ms = 1000;
  c.mp.q_min_samples = 8;
  c.mp.q_loss_pml = 20;
  c.mp.q_isolate_ms = 200;
  c.mp.q_recover_ms = 300;
  bool ok = c.Start(2, kMaxRelayPorts) && StripeRound(&c, 1);
  for (int r = 1; ok && r < 3; ++r) {
    ok = c.rel[r].Start(c.hub, kMaxRelayPorts) && StripeRound(&c, r + 1);
  }
  ok = ok && MpEchoStall(&c, c.rel[0].pid, 1500) && StripeRound(&c, 3);
  ok = ok && AffMove(&c, false) && StripeRound(&c, 3);
  const std::string json = c.pool.SessionsJson();
  const std::size_t at = json.find("\"quality_isolations\":");
  const long long iso = at == std::string::npos ? -1 : std::atoll(json.c_str() + at + 21);
  std::cout << "hy2m mp quality ok=" << ok << " quality_isolations=" << iso << "\n";
  if (!ok || iso <= 0) {
    std::cerr << "hy2m self-check failed: mp quality " << json << "\n";
    return false;
  }
  return true;
}

/// PCLI PATCH（mpquic-opt 第 5 项）：hub 对唯一中继 IP 设 4Mbps 组上限（bbr），1MiB echo 的下行
/// 被钳住：耗时在 1.5s..8s（允许启动及调度误差），数据逐字节正确。
bool RelayDownCap() {
  AffCase c;
  RelayDownRate cap;
  cap.ip_be = htonl(INADDR_LOOPBACK);
  cap.bps = 500000;
  c.caps.push_back(cap);
  bool ok = c.Start(2, kMaxRelayPorts) && StripeRound(&c, 1);
  const std::uint64_t t0 = mpq::NowUs();
  ok = ok && MpEchoStall(&c, 0, 0);
  const std::uint64_t capped_ms = (mpq::NowUs() - t0) / 1000;
  AffCase free_case;
  bool free_ok = free_case.Start(2, kMaxRelayPorts) && StripeRound(&free_case, 1);
  const std::uint64_t t1 = mpq::NowUs();
  free_ok = free_ok && MpEchoStall(&free_case, 0, 0);
  const std::uint64_t free_ms = (mpq::NowUs() - t1) / 1000;
  // 顺带记录第 3 项批量收包效果：每次收包系统调用平均收到的包数。
  const std::string fj = free_case.pool.SessionsJson();
  const std::size_t sr = fj.find("\"sys_rx\":");
  const std::size_t pr = fj.find("\"pkts_rx\":");
  std::cout << "hy2m relay down cap ok=" << ok << " capped_ms=" << capped_ms
            << " uncapped_ok=" << free_ok << " uncapped_ms=" << free_ms << " client_sys_rx="
            << (sr == std::string::npos ? -1 : std::atoll(fj.c_str() + sr + 9)) << " client_pkts_rx="
            << (pr == std::string::npos ? -1 : std::atoll(fj.c_str() + pr + 10)) << "\n";
  if (!ok || !free_ok || capped_ms < 1500 || capped_ms > 8000) {
    std::cerr << "hy2m self-check failed: relay down cap " << c.pool.SessionsJson() << "\n";
    return false;
  }
  return true;
}

/// 4/2/3 独立宽度；少口组消失与恢复均不能收缩其它组。
bool RelayStripeUnequal() {
  AffCase c;
  const bool ok = c.Start(kMaxRelayPorts, 4, true) && StripeRound(&c, 1) &&
                  c.rel[1].Start(c.hub, 2) && StripeRound(&c, 2) &&
                  c.rel[2].Start(c.hub, 3) && StripeRound(&c, 3) &&
                  AffMove(&c, true, 1) && StripeRound(&c, 3) &&
                  c.rel[1].Start(c.hub, 4) && StripeRound(&c, 3) &&
                  AffMove(&c, false, 2) && StripeRound(&c, 3) &&
                  c.rel[2].Start(c.hub, 3) && StripeRound(&c, 3);
  if (!ok) {
    std::cerr << "hy2m self-check failed: unequal relay stripe " << c.pool.SessionsJson()
              << "\n";
  }
  return ok;
}

#endif
}  // namespace

#if !defined(_WIN32)
bool RelayAffinityCheck() {
  struct Quiet {
    Quiet() { log::SetBootQuiet(true); }
    ~Quiet() { log::SetBootQuiet(false); }
  } quiet;
  return RelayAffinity(true) && RelayAffinity(false);
}

bool RelayStripeCheck() {
  struct QuietSchedule {
    QuietSchedule() {
      log::SetBootQuiet(true);
      SetSched(0, 600000, 0);
    }
    ~QuietSchedule() {
      SetSched(0, 0, 0);
      log::SetBootQuiet(false);
    }
  } quiet;
  for (int ports = 1; ports <= kMaxRelayPorts; ++ports) {
    if (!RelayStripe(ports, (ports & 1) == 0)) {
      return false;
    }
  }
  AffCase uostream;
  uostream.eat = true;
  return StripeUnits() && uostream.Start(4, 4, false, true) && StripeRound(&uostream, 1) &&
         uostream.rel[1].Start(uostream.hub, 2) && StripeRound(&uostream, 2) &&
         RelayStripe(kMaxRelayPorts, false) && RelayStripeUnequal() &&
         RelayStripe(2, true, true) && RelayStripe(2, true, true, true);
}

bool MpStripeCheck() {
  struct QuietSchedule {
    QuietSchedule() {
      log::SetBootQuiet(true);
      SetSched(0, 600000, 0);
    }
    ~QuietSchedule() {
      SetSched(0, 0, 0);
      log::SetBootQuiet(false);
    }
  } quiet;
  return RelayStripeMp(false) && RelayStripeMp(true) && RelayStripeQuality();
}

#ifndef PCLI_PATH_IDLE_S
#define PCLI_PATH_IDLE_S 36  // > 30s 连接 idle timeout
#endif
bool PathIdleCheck(bool fix) {
  bool ok = false;
  std::string text;
  {
    StripeLog log_capture;
    ok = PathIdle(fix, PCLI_PATH_IDLE_S);
    text = log_capture.text.str();
  }
  // 路径淘汰必须在应用日志里带原因与双向空闲时长（阶段 C 的死路径至少产生一条）。
  std::istringstream lines(text);
  std::string line;
  int gone = 0;
  bool detailed = true;
  while (std::getline(lines, line)) {
    if (line.find("hy2m path idle ") != std::string::npos) {
      std::cout << line << "\n";  // 各阶段结果行（被日志捕获一并收走）
      continue;
    }
    if (line.find("path gone") == std::string::npos) {
      continue;
    }
    ++gone;
    std::cout << line << "\n";
    detailed = detailed && line.find(" cause=") != std::string::npos &&
               line.find(" send_idle_ms=") != std::string::npos &&
               line.find(" recv_idle_ms=") != std::string::npos &&
               line.find(" inflight_B=") != std::string::npos && line.find(" role=") != std::string::npos;
  }
  std::cout << "hy2m path idle gone_log_lines=" << gone << " detailed=" << detailed << "\n";
  if (fix && (gone == 0 || !detailed)) {
    std::cerr << "hy2m self-check failed: path gone log missing cause/idle fields\n";
    return false;
  }
  return ok;
}

bool RelayDownCapCheck() {
  struct QuietSchedule {
    QuietSchedule() {
      log::SetBootQuiet(true);
      SetSched(0, 600000, 0);
    }
    ~QuietSchedule() {
      SetSched(0, 0, 0);
      log::SetBootQuiet(false);
    }
  } quiet;
  return RelayDownCap();
}

std::string* g_rx_rate_log = 0;

void OnRxRateLog(log::Level, const std::string& msg) {
  if (g_rx_rate_log != 0 && msg.find("hy2m hub allocation ") != std::string::npos) {
    g_rx_rate_log->append(msg);
    g_rx_rate_log->push_back('\n');
  }
}

bool RxRateCase(bool adapt, bool ignore_rx) {
  struct Guard {
    bool prev_ignore;
    explicit Guard(bool ignore) : prev_ignore(IgnoreRxRateForTest()) {
      SetIgnoreRxRateForTest(ignore);
    }
    ~Guard() { SetIgnoreRxRateForTest(prev_ignore); }
  } guard(ignore_rx);

  struct SinkCapture {
    std::string buf;
    SinkCapture() {
      g_rx_rate_log = &buf;
      log::SetSink(OnRxRateLog);
    }
    ~SinkCapture() {
      log::SetSink(0);
      g_rx_rate_log = 0;
    }
  };

  bool ok = false;
  std::string snap;
  SinkCapture cap;
  {
    StripeLog log_capture;
    AffCase c;
    c.adapt = adapt;
    c.budget_bps = 10000000ull;  // 80 Mbps 节点预算
    c.client_rx_bps = 1250000ull;  // 10 Mbps 客户端下行声明
    ok = c.Start(1, 2, true) && StripeRound(&c, 1);
    if (ok && adapt && !ignore_rx) {
      const std::uint64_t wait_until = mpq::NowUs() + 2200000ull;
      while (ok && mpq::NowUs() < wait_until &&
             cap.buf.find("access_Bps=1250000") == std::string::npos) {
        ok = AffTcp(&c, -1);
      }
    }
    if (ok) snap = c.pool.SessionsJson();
  }
  if (!ok || snap.find("\"rx_bps\":1250000") == std::string::npos) {
    std::cerr << "hy2m rx_rate check failed: adapt=" << adapt << " ignore=" << ignore_rx
              << " ok=" << ok << " snap=" << snap << "\n";
    return false;
  }
  if (adapt && !ignore_rx) {
    std::istringstream in(cap.buf);
    std::string line;
    int seen = 0;
    while (std::getline(in, line)) {
      const std::size_t ap = line.find("access_Bps=");
      const std::size_t rp = line.find("rx_Bps=");
      const std::size_t gp = line.find("granted_Bps=");
      if (ap == std::string::npos || rp == std::string::npos || gp == std::string::npos) continue;
      const std::uint64_t access = std::strtoull(line.c_str() + ap + 11, 0, 10);
      const std::uint64_t rx = std::strtoull(line.c_str() + rp + 7, 0, 10);
      const std::uint64_t granted = std::strtoull(line.c_str() + gp + 12, 0, 10);
      if (rx != 1250000ull || access > 1250000ull || granted > 1250000ull) {
        std::cerr << "hy2m rx_rate log exceeded cap: " << line << "\n";
        return false;
      }
      if (access > 0) ++seen;
    }
    if (seen == 0) {
      std::cerr << "hy2m rx_rate missing hub allocation log\n";
      return false;
    }
  }
  return true;
}

bool RxRateCheck() {
  struct QuietSchedule {
    QuietSchedule() {
      log::SetBootQuiet(true);
      SetSched(0, 600000, 0);
    }
    ~QuietSchedule() {
      SetSched(0, 0, 0);
      log::SetBootQuiet(false);
    }
  } quiet;
  return RxRateCase(true, false) && RxRateCase(false, false) && RxRateCase(true, true);
}

bool BackpressureCheck() {
  CertDir cdir;
  const char* dir = cdir.get();
  if (dir == 0) return false;
  Hub hub;
  if (!StartHub(dir, 1, &hub)) return false;
  std::uint16_t port = 0;
  const int listener = ListenTcp(&port);
  if (listener < 0) return false;
  Pool pool;
  Cfg cfg;
  FillCfg(hub, std::string(dir) + "/cert.pem", 1, &cfg);
  Link* link = pool.OpenTcp(cfg, "127.0.0.1", port);
  int origin = -1;
  const std::uint64_t ready_deadline = mpq::NowUs() + 10000000;
  while (link != 0 && !link->Ready() && !link->Failed() && mpq::NowUs() < ready_deadline) {
    if (origin < 0) origin = AcceptOne(listener);
    FairDrive(&hub, &pool);
  }
  if (origin < 0) origin = AcceptOne(listener);
  bool ok = link != 0 && link->Ready() && origin >= 0;
  if (!ok) std::cerr << "backpressure setup " << pool.SessionsJson() << " origin=" << origin << "\n";
  const std::size_t total = 32u << 20;
  std::size_t sent = 0, got = 0;
  std::uint8_t data[65536], rx[65536];
  for (std::size_t i = 0; i < sizeof(data); ++i) data[i] = i % 251;
  const std::uint64_t deadline = mpq::NowUs() + 180000000;
  int rounds = 0, phase = 0;
  std::uint64_t resume_at = 0;
  std::size_t peak = 0;
  while (ok && got < total && mpq::NowUs() < deadline) {
    if (sent < total) {
      const std::size_t offset = sent % sizeof(data);
      const ssize_t n = ::send(origin, data + offset, sizeof(data) - offset,
                               MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0) sent += static_cast<std::size_t>(n);
      else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ok = false;
      if (sent == total) ::shutdown(origin, SHUT_WR);
    }
    FairDrive(&hub, &pool);
    // 先积压 3MiB，再消费 64KiB 触发补窗，然后暂停读取；模拟 LAN 背压。
    const std::string snap = pool.SessionsJson();
    const std::string key = "\"rx_pending\":";
    const std::size_t pos = snap.find(key);
    const std::size_t pending = pos == std::string::npos ? 0 :
        std::strtoull(snap.c_str() + pos + key.size(), 0, 10);
    peak = std::max(peak, pending);
    int n = 0;
    if (phase == 0 && pending >= (3u << 20)) {
      n = link->Read(rx, sizeof(rx));
      phase = 1;
      resume_at = mpq::NowUs() + 45000000;
    } else if (phase == 1 && mpq::NowUs() >= resume_at) {
      n = link->Read(rx, sizeof(rx));
    }
    ++rounds;
    if (rounds % 2000 == 0) std::cerr << "backpressure progress phase=" << phase << " pending=" << pending << " sent=" << sent << " got=" << got << "\n";
    for (int i = 0; i < n; ++i) {
      if (rx[i] != data[(got + static_cast<std::size_t>(i)) % sizeof(data)]) ok = false;
    }
    if (n > 0) got += static_cast<std::size_t>(n);
    if (link->Failed()) ok = false;
  }
  ok = ok && got == total;
  std::cerr << "hy2m backpressure " << (ok ? "ok" : "failed")
            << " sent=" << sent << " received=" << got << " rounds=" << rounds << " peak=" << peak << "\n";
  delete link;
  if (origin >= 0) ::close(origin);
  ::close(listener);
  return ok;
}

bool PortHopCheck() {
  return PubGroupHop(true) && PubGroupHop(true, true) && PubGroupHop() && PoolHop();
}

bool RelayRolesCheck() {
  log::SetBootQuiet(true);
  const bool ok = ExplicitMesh() && ExplicitMesh(true) &&
                  ExplicitLifecycle() && ExplicitBudgets(true) && ExplicitBudgets(false) &&
                  RelayAffinityCheck();
  log::SetBootQuiet(false);
  return ok;
}
#endif

bool SelfCheck() {
  struct Quiet {
    Quiet() { log::SetBootQuiet(true); }
    ~Quiet() { log::SetBootQuiet(false); }
  } quiet;
  if (!CtlOk()) {
    std::cerr << "hy2m self-check failed: ctl\n";
    return false;
  }
  if (!PathWire()) {
    std::cerr << "hy2m self-check failed: path table\n";
    return false;
  }
#if !defined(_WIN32)
  if (!FwdWire()) {
    std::cerr << "hy2m self-check failed: fwd\n";
    return false;
  }
#endif
  return true;
}

bool FullSelfCheck() {
  if (!SelfCheck()) {
    return false;
  }
  struct Quiet {
    Quiet() { log::SetBootQuiet(true); }
    ~Quiet() { log::SetBootQuiet(false); }
  } quiet;
#if !defined(_WIN32)
  if (!Loopback(1, 4, true, "single-port")) {
    return false;
  }
  if (!Loopback(2, 2, false, "multi-port")) {
    return false;
  }
  if (!ReapCheck()) {
    return false;
  }
  if (!MeshLoop(1, "relay-eight", Extra(), 8)) {
    return false;
  }
  if (!MeshLoop(2, "triangle")) {
    return false;
  }
  if (!MeshLoop(4, "mxn")) {
    return false;
  }
  if (!HotSwitch()) {
    return false;
  }
  if (!WatchAssign()) {
    return false;
  }
  if (!AutoSwitch("death", true)) {
    return false;
  }
  if (!AutoSwitch("overload", false)) {
    return false;
  }
  if (!Loopback(1, 4, true, "h3")) {
    return false;
  }
  if (!Loopback(1, 4, true, "pcli-hy2m")) {
    return false;
  }
  if (!Loopback(1, 4, true, "brutal")) {
    return false;
  }
  Extra obfs;
  obfs.obfs = "example-obfs-key";
  if (!MeshLoop(1, "obfs", obfs)) {
    return false;
  }
  Extra both;
  both.obfs = "example-obfs-key";
  both.alpn = kAlpnH3;
  if (!MeshLoop(1, "obfs-h3", both)) {
    return false;
  }
  if (!PoolHop()) {
    return false;
  }
  if (!PubGroupHop()) {
    return false;
  }
  if (!FairStreams()) {
    return false;
  }
  if (!RelayRegisterUnderDownlink()) {
    return false;
  }
#endif
  return true;
}

}  // namespace hy2m
}  // namespace pcli
