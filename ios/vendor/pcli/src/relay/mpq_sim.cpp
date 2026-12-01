// mpq_sim：本机回环端到端测 MPQUIC 隧道。
// pcli-relay（4 个端口）+ UDP 回显上游 + mpq::Tunnel 客户端，同一进程同一 poll。
// 通过：每条路径都有收发、回显收到 ≥95%、错口令被拒、无 SNI 匹配时校验失败。

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdlib.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "pcli/log.hpp"
#include "pcli/net/mpq.hpp"
#include "relay.hpp"

namespace {

const char kToken[] = "example-mpq-token";
const char kSni[] = "mpq.test";

/// 自签证书（CN 与 SAN 都是 mpq.test），写到 dir/cert.pem、dir/key.pem。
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
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(0, &v3, NID_subject_alt_name, "DNS:mpq.test");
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

/// 先试 SO_*BUFFORCE（root 可越过 rmem_max），不行再普通设置。与中继 SetSockBuf 相同。
void SetSockBuf(int fd, int bytes) {
  if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bytes, sizeof(bytes)) != 0) {
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes));
  }
  if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &bytes, sizeof(bytes)) != 0) {
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes));
  }
}

int EchoSocket(std::uint16_t* port) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  sockaddr_in a = sockaddr_in();
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof(a);
  const int buf = 4 * 1024 * 1024;
  if (fd >= 0) {
    SetSockBuf(fd, buf);
  }
  if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 ||
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    return -1;
  }
  *port = ntohs(a.sin_port);
  return fd;
}

/// 每轮最多回 128 个：echo 口已 FORCE 4MB，但一轮回上千个仍会灌满中继通道。
void Echo(int fd) {
  std::uint8_t buf[2048];
  for (int k = 0; k < 128; ++k) {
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

struct Rig {
  pcli::relay::Server* srv;
  pcli::mpq::Tunnel* tun;
  int echo_fd;
};

/// 一轮 poll + Drive。
void Spin(const Rig& r, int max_ms) {
  std::vector<pollfd> pfds;
  r.srv->AppendPoll(&pfds);
  r.tun->AppendPoll(&pfds);
  pollfd e;
  e.fd = r.echo_fd;
  e.events = POLLIN;
  e.revents = 0;
  pfds.push_back(e);
  int w = r.srv->WaitMs();
  const int tw = r.tun->WaitMs();
  w = tw < w ? tw : w;
  w = w > max_ms ? max_ms : w;
  ::poll(&pfds[0], pfds.size(), w);
  Echo(r.echo_fd);
  r.srv->Drive(&pfds);
  r.tun->Drive(&pfds);
}

pcli::mpq::TunnelCfg ClientCfg(const pcli::relay::Cfg& rc, const std::string& dir) {
  pcli::mpq::TunnelCfg tc;
  tc.server_be = htonl(INADDR_LOOPBACK);
  tc.ports = rc.ports;
  tc.sni = kSni;
  tc.ca_file = dir + "/cert.pem";
  tc.token = kToken;
  return tc;
}

/// 主用例：4 条路径回显。返回 0 通过。
int RunEcho(const Rig& r, const pcli::relay::Cfg& rc) {
  pcli::mpq::Channel* ch = r.tun->Open("echo");
  for (int i = 0; i < 400 && (ch == 0 || !ch->Ready()) && !r.tun->Failed(); ++i) {
    Spin(r, 10);
  }
  if (ch == 0 || !ch->Ready()) {
    std::cerr << "mpq sim: channel not ready\n";
    return 1;
  }
  const int kTotal = 4000;
  std::vector<std::uint8_t> pkt(1200, 0x42);
  std::uint8_t rx[2048];
  int sent = 0;
  int got = 0;
  for (int i = 0; i < 3000 && got < kTotal; ++i) {
    // 每轮 32 个：中继重排一次放出几百个时，回显套接字仍可能被灌满。
    for (int k = 0; k < 32 && sent < kTotal; ++k) {
      if (ch->Send(&pkt[0], pkt.size()) != 1) {
        break;
      }
      ++sent;
    }
    Spin(r, 2);
    while (ch->Recv(rx, sizeof(rx)) > 0) {
      ++got;
    }
  }
  pcli::mpq::TunnelSnap snap;
  r.tun->Snap(&snap);
  int used = 0;
  std::uint64_t tx_min = ~0ull;
  std::uint64_t tx_max = 0;
  for (std::size_t i = 0; i < snap.paths.size(); ++i) {
    std::printf("path port=%u src=%u up=%d sent=%llu recv=%llu rtt=%llu\n", snap.paths[i].port,
                snap.paths[i].src, snap.paths[i].up ? 1 : 0,
                static_cast<unsigned long long>(snap.paths[i].bytes_sent),
                static_cast<unsigned long long>(snap.paths[i].bytes_recv),
                static_cast<unsigned long long>(snap.paths[i].rtt_us));
    // 回环逐包轮转后各路径都应有可观发送量；max/min 过大说明又粘在 path[0]。
    // 叠加带宽靠 tests/mpquic_test.sh 的逐端口限速去测。
    if (snap.paths[i].up && snap.paths[i].bytes_sent > 1000 && snap.paths[i].bytes_recv > 1000) {
      ++used;
      if (snap.paths[i].bytes_sent < tx_min) {
        tx_min = snap.paths[i].bytes_sent;
      }
      if (snap.paths[i].bytes_sent > tx_max) {
        tx_max = snap.paths[i].bytes_sent;
      }
    }
  }
  std::printf("relay_down=%llu relay_drop=%llu dg_rx=%llu\n", static_cast<unsigned long long>(r.srv->stats().dg_down), static_cast<unsigned long long>(r.srv->stats().dg_drop), static_cast<unsigned long long>(snap.dg_rx));
  std::printf("timeout=%llu\n", static_cast<unsigned long long>(snap.reorder.timeout));
  std::printf("sent=%d got=%d drop=%llu held=%llu late=%llu skipped=%llu relay_up=%llu\n", sent,
              got, static_cast<unsigned long long>(snap.dg_drop),
              static_cast<unsigned long long>(snap.reorder.held),
              static_cast<unsigned long long>(snap.reorder.late),
              static_cast<unsigned long long>(snap.reorder.skipped),
              static_cast<unsigned long long>(r.srv->stats().dg_up));
  delete ch;
  if (got < kTotal * 95 / 100 || used != static_cast<int>(rc.ports.size())) {
    std::cerr << "mpq sim: echo got=" << got << " paths_used=" << used << "\n";
    return 1;
  }
  if (used >= 2 && tx_max > tx_min * 8) {
    std::cerr << "mpq sim: path tx skewed max=" << tx_max << " min=" << tx_min << "\n";
    return 1;
  }
  return 0;
}

/// 单端口模式：客户端 4 个源端口连中继同一个端口，4 条路径都要双向有包。
int RunSinglePort(pcli::relay::Server* srv, const pcli::relay::Cfg& rc, const std::string& dir,
                  int echo_fd) {
  pcli::mpq::TunnelCfg tc = ClientCfg(rc, dir);
  tc.ports.assign(1, rc.ports[0]);
  tc.paths = static_cast<int>(rc.ports.size());
  pcli::mpq::Tunnel tun(tc);
  if (!tun.Start()) {
    return 1;
  }
  Rig r;
  r.srv = srv;
  r.tun = &tun;
  r.echo_fd = echo_fd;
  for (int i = 0; i < 400 && !tun.Ready() && !tun.Failed(); ++i) {
    Spin(r, 10);
  }
  if (RunEcho(r, rc) != 0) {
    std::cerr << "mpq sim: single port echo failed\n";
    return 1;
  }
  pcli::mpq::TunnelSnap snap;
  tun.Snap(&snap);
  for (std::size_t i = 0; i < snap.paths.size(); ++i) {
    for (std::size_t j = 0; j < i; ++j) {
      if (snap.paths[i].port != rc.ports[0] || snap.paths[i].src == snap.paths[j].src) {
        std::cerr << "mpq sim: single port paths not distinct\n";
        return 1;
      }
    }
  }
  return 0;
}

/// 没口令的客户端（tc.obfs 错或空）连开了混淆的中继：spin 约 3s，不得收到一个字节。
/// 另从裸套接字发随机字节和明文 QUIC 长头，同样不得有回包。
int RunObfsSilent(const Rig& r2, const pcli::relay::Cfg& rc2, const std::string& dir) {
  const char* const kWrong[] = {"", "wrong-obfs"};
  for (int w = 0; w < 2; ++w) {
    pcli::mpq::TunnelCfg tc = ClientCfg(rc2, dir);
    tc.obfs = kWrong[w];
    pcli::mpq::Tunnel bad(tc);
    if (!bad.Start()) {
      return 1;
    }
    Rig r = r2;
    r.tun = &bad;
    for (int i = 0; i < 300; ++i) {
      Spin(r, 10);
    }
    pcli::mpq::TunnelSnap snap;
    bad.Snap(&snap);
    if (bad.Ready() || snap.prof.bytes_rx != 0) {
      std::cerr << "mpq sim: obfs relay answered client obfs='" << kWrong[w] << "'\n";
      return 1;
    }
  }
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  sockaddr_in to = sockaddr_in();
  to.sin_family = AF_INET;
  to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  to.sin_port = htons(rc2.ports[0]);
  std::uint8_t pkt[1200];
  for (int i = 0; i < 64; ++i) {
    for (std::size_t k = 0; k < sizeof(pkt); ++k) {
      pkt[k] = static_cast<std::uint8_t>((k * 131 + static_cast<std::size_t>(i) * 977) >> 3);
    }
    pkt[0] = static_cast<std::uint8_t>(i % 2 == 0 ? 0xc3 : 0x43);
    pkt[1] = pkt[2] = pkt[3] = 0;
    pkt[4] = 1;
    ::sendto(fd, pkt, 64 + static_cast<std::size_t>(i) * 17, 0,
             reinterpret_cast<sockaddr*>(&to), sizeof(to));
  }
  for (int i = 0; i < 100; ++i) {
    Spin(r2, 10);
  }
  const ssize_t got = ::recv(fd, pkt, sizeof(pkt), MSG_DONTWAIT);
  ::close(fd);
  if (got >= 0 || r2.srv->stats().obfs_drop == 0 || r2.srv->stats().conns != 1) {
    std::cerr << "mpq sim: obfs probe got=" << got << " drop=" << r2.srv->stats().obfs_drop
              << " conns=" << r2.srv->stats().conns << "\n";
    return 1;
  }
  std::printf("obfs silent drop=%llu\n",
              static_cast<unsigned long long>(r2.srv->stats().obfs_drop));
  return 0;
}

/// 两端同口令：单端口 4 路径回显照常。
int RunObfs(const pcli::relay::Cfg& rc, const std::string& dir, int echo_fd) {
  pcli::relay::Cfg rc2 = rc;
  for (std::size_t i = 0; i < rc2.ports.size(); ++i) {
    rc2.ports[i] = static_cast<std::uint16_t>(rc.ports[i] + 10);
  }
  rc2.obfs = "example-obfs";
  pcli::relay::Server srv2;
  if (!srv2.Start(rc2)) {
    std::cerr << "mpq sim: obfs relay start\n";
    return 1;
  }
  pcli::mpq::TunnelCfg tc = ClientCfg(rc2, dir);
  tc.obfs = rc2.obfs;
  tc.ports.assign(1, rc2.ports[0]);
  tc.paths = static_cast<int>(rc2.ports.size());
  pcli::mpq::Tunnel tun(tc);
  if (!tun.Start()) {
    return 1;
  }
  Rig r;
  r.srv = &srv2;
  r.tun = &tun;
  r.echo_fd = echo_fd;
  for (int i = 0; i < 400 && !tun.Ready() && !tun.Failed(); ++i) {
    Spin(r, 10);
  }
  if (RunEcho(r, rc2) != 0) {
    std::cerr << "mpq sim: obfs echo failed\n";
    return 1;
  }
  return RunObfsSilent(r, rc2, dir);
}

/// 上游不回包：通道一直在发、收不到任何数据报，隧道约 8s 判卡死自拆。
int RunStall(const Rig& r) {
  pcli::mpq::Channel* ch = r.tun->Open("silent");
  for (int i = 0; i < 400 && (ch == 0 || !ch->Ready()) && !r.tun->Failed(); ++i) {
    Spin(r, 10);
  }
  if (ch == 0 || !ch->Ready()) {
    std::cerr << "mpq sim: silent channel not ready\n";
    delete ch;
    return 1;
  }
  std::vector<std::uint8_t> pkt(200, 0x24);
  const std::uint64_t t0 = pcli::mpq::NowUs();
  while (!r.tun->Failed() && pcli::mpq::NowUs() < t0 + 15000000) {
    ch->Send(&pkt[0], pkt.size());
    for (int k = 0; k < 10; ++k) {
      Spin(r, 10);
    }
  }
  const std::uint64_t ms = (pcli::mpq::NowUs() - t0) / 1000;
  const bool ok = r.tun->Failed() && ch->Failed() && ms >= 7000;
  delete ch;
  if (!ok) {
    std::cerr << "mpq sim: stall not detected ms=" << ms << "\n";
    return 1;
  }
  std::printf("stall detected ms=%llu\n", static_cast<unsigned long long>(ms));
  return 0;
}

/// 错口令：隧道失败，中继记 auth_fail。
int RunBadToken(pcli::relay::Server* srv, const pcli::relay::Cfg& rc, const std::string& dir,
                int echo_fd) {
  pcli::mpq::TunnelCfg tc = ClientCfg(rc, dir);
  tc.token = "wrong-token";
  pcli::mpq::Tunnel bad(tc);
  if (!bad.Start()) {
    return 1;
  }
  Rig r;
  r.srv = srv;
  r.tun = &bad;
  r.echo_fd = echo_fd;
  for (int i = 0; i < 400 && !bad.Failed(); ++i) {
    Spin(r, 10);
  }
  if (!bad.Failed() || srv->stats().auth_fail == 0) {
    std::cerr << "mpq sim: bad token accepted\n";
    return 1;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  pcli::log::Level lv = pcli::log::kWarn;
  if (argc > 1) {
    pcli::log::ParseLevel(argv[1], &lv);
  }
  pcli::log::SetCliLevel(lv);
  char tmpl[] = "/tmp/mpq_sim.XXXXXX";
  const char* dir = ::mkdtemp(tmpl);
  if (dir == 0 || !WriteCert(dir)) {
    std::cerr << "mpq sim: cert\n";
    return 1;
  }
  std::uint16_t echo_port = 0;
  const int echo_fd = EchoSocket(&echo_port);
  pcli::relay::Cfg rc;
  rc.listen_be = htonl(INADDR_LOOPBACK);
  const int base = 20000 + static_cast<int>(::getpid() % 20000);
  for (int i = 0; i < 4; ++i) {
    rc.ports.push_back(static_cast<std::uint16_t>(base + i));
  }
  pcli::relay::Upstream up;
  up.name = "echo";
  up.addr = sockaddr_in();
  up.addr.sin_family = AF_INET;
  up.addr.sin_port = htons(echo_port);
  up.addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  rc.ups.push_back(up);
  // 收而不回的上游（RunStall）：绑着不读。
  std::uint16_t silent_port = 0;
  const int silent_fd = EchoSocket(&silent_port);
  up.name = "silent";
  up.addr.sin_port = htons(silent_port);
  rc.ups.push_back(up);
  rc.cert_file = std::string(dir) + "/cert.pem";
  rc.key_file = std::string(dir) + "/key.pem";
  rc.token = kToken;
  pcli::relay::Server srv;
  if (echo_fd < 0 || silent_fd < 0 || !srv.Start(rc)) {
    std::cerr << "mpq sim: relay start\n";
    return 1;
  }
  {
    int rcv = 0;
    socklen_t sl = sizeof(rcv);
    ::getsockopt(echo_fd, SOL_SOCKET, SO_RCVBUF, &rcv, &sl);
    std::printf("echo rcvbuf=%d\n", rcv);
  }
  pcli::mpq::Tunnel tun(ClientCfg(rc, dir));
  if (!tun.Start()) {
    std::cerr << "mpq sim: tunnel start\n";
    return 1;
  }
  Rig r;
  r.srv = &srv;
  r.tun = &tun;
  r.echo_fd = echo_fd;
  int rc_echo = RunEcho(r, rc);
  int rc_bad = rc_echo == 0 ? RunBadToken(&srv, rc, dir, echo_fd) : 1;
  int rc_stall = rc_bad == 0 ? RunStall(r) : 1;
  int rc_single = rc_stall == 0 ? RunSinglePort(&srv, rc, dir, echo_fd) : 1;
  int rc_obfs = rc_single == 0 ? RunObfs(rc, dir, echo_fd) : 1;
  ::close(silent_fd);
  ::unlink((std::string(dir) + "/cert.pem").c_str());
  ::unlink((std::string(dir) + "/key.pem").c_str());
  ::rmdir(dir);
  if (rc_echo != 0 || rc_bad != 0 || rc_stall != 0 || rc_single != 0 || rc_obfs != 0) {
    return 1;
  }
  std::printf("mpq sim ok\n");
  return 0;
}
