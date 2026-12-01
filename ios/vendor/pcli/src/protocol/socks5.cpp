#include "pcli/protocol/socks5.hpp"

#include "pcli/outbound/registry.hpp"
#include "pcli/net/ip6.hpp"

#include <cstring>
#include <iostream>
#include <new>
#include <vector>

#if defined(PCLI_HAS_SOCKS5)

namespace pcli {
namespace protocol {
namespace {

void Wipe(std::string* text) {
  if (text == 0) {
    return;
  }
  for (std::size_t i = 0; i < text->size(); ++i) {
    (*text)[i] = '\0';
  }
  text->clear();
}

bool PutAddr(const SocksAddr& addr, bool allow_zero, std::vector<std::uint8_t>* out) {
  if (out == 0) {
    return false;
  }
  if (net::IsV6Literal(addr.domain)) {
    net::PutV6Addr(addr.domain, 0x04, out);
  } else if (!addr.domain.empty()) {
    if (addr.domain.size() > 255) {
      return false;
    }
    out->push_back(0x03);
    out->push_back(static_cast<std::uint8_t>(addr.domain.size()));
    out->insert(out->end(), addr.domain.begin(), addr.domain.end());
  } else {
    if (!allow_zero && addr.be_addr == 0) {
      return false;
    }
    out->push_back(0x01);
    const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&addr.be_addr);
    out->insert(out->end(), raw, raw + 4);
  }
  if (!allow_zero && addr.port == 0) {
    return false;
  }
  out->push_back(static_cast<std::uint8_t>(addr.port >> 8));
  out->push_back(static_cast<std::uint8_t>(addr.port));
  return true;
}

bool BuildConnect(const SocksAddr& addr, std::vector<std::uint8_t>* out) {
  out->clear();
  out->push_back(0x05);
  out->push_back(0x01);
  out->push_back(0x00);
  return PutAddr(addr, false, out);
}

int SkipAddr(const std::uint8_t* p, std::size_t n, std::size_t* used) {
  if (p == 0 || used == 0 || n < 1) {
    return 0;
  }
  if (p[0] == 0x01) {
    if (n < 7) {
      return 0;
    }
    *used = 7;
    return 1;
  }
  if (p[0] != 0x03 || n < 2) {
    return p[0] == 0x03 ? 0 : -1;
  }
  const std::size_t need = static_cast<std::size_t>(2 + p[1] + 2);
  if (n < need) {
    return 0;
  }
  *used = need;
  return 1;
}

struct Box {
  int phase;
  bool auth;
  bool header_done;
  SocksCfg cfg;
  SocksAddr addr;
  std::vector<std::uint8_t> buf;
  std::vector<std::uint8_t> tx;
  Box() : phase(0), auth(false), header_done(false) {}
};

int TakeMethod(Box* box) {
  std::uint8_t method = 0;
  const int rc = SocksMethod(&box->buf[0], box->buf.size(), &method);
  if (rc <= 0) {
    return rc;
  }
  box->buf.erase(box->buf.begin(), box->buf.begin() + 2);
  if (box->auth) {
    if (method != 0x02 || !SocksAuth(box->cfg, &box->tx)) {
      return -1;
    }
    Wipe(&box->cfg.pass);
    box->phase = 1;
    return 1;
  }
  if (method != 0x00 || !BuildConnect(box->addr, &box->tx)) {
    return -1;
  }
  box->phase = 2;
  return 1;
}

int TakeAuth(Box* box) {
  const int rc = SocksAuthOk(&box->buf[0], box->buf.size());
  if (rc <= 0) {
    return rc;
  }
  box->buf.erase(box->buf.begin(), box->buf.begin() + 2);
  if (!BuildConnect(box->addr, &box->tx)) {
    return -1;
  }
  box->phase = 2;
  return 1;
}

int TakeReply(Box* box, std::vector<std::vector<std::uint8_t> >* pieces) {
  SocksBind bind;
  const int rc = SocksReply(&box->buf[0], box->buf.size(), &bind);
  if (rc <= 0) {
    return rc;
  }
  box->buf.erase(box->buf.begin(), box->buf.begin() + static_cast<std::ptrdiff_t>(bind.used));
  box->header_done = true;
  box->phase = 3;
  if (!box->buf.empty() && pieces != 0) {
    pieces->push_back(box->buf);
    box->buf.clear();
  }
  return 1;
}

int Drive(Box* box, std::vector<std::vector<std::uint8_t> >* pieces) {
  if (!box->tx.empty()) {
    return 0;
  }
  if (box->phase == 0) {
    return TakeMethod(box);
  }
  if (box->phase == 1) {
    return TakeAuth(box);
  }
  if (box->phase == 2) {
    return TakeReply(box, pieces);
  }
  if (!box->buf.empty() && pieces != 0) {
    pieces->push_back(box->buf);
    box->buf.clear();
  }
  return 0;
}

bool Same(const std::vector<std::uint8_t>& got, const char* text) {
  const std::size_t n = std::strlen(text);
  if (got.size() != n) {
    return false;
  }
  return std::memcmp(&got[0], text, n) == 0;
}

bool TcpRound() {
  Socks5 client;
  SocksCfg cfg;
  SocksAddr addr;
  const std::uint8_t ip[4] = {1, 2, 3, 4};
  std::memcpy(&addr.be_addr, ip, 4);
  addr.port = 80;
  std::vector<std::uint8_t> hello;
  if (!client.Start(cfg, addr, &hello) || hello.size() != 3 || hello[0] != 5 || hello[1] != 1 ||
      hello[2] != 0) {
    return false;
  }
  const std::uint8_t method[2] = {5, 0};
  std::vector<std::vector<std::uint8_t> > pieces;
  if (client.Feed(method, 2, &pieces) < 0) {
    return false;
  }
  std::vector<std::uint8_t> tx;
  if (!client.TakeTx(&tx) || tx.size() != 10 || tx[0] != 5 || tx[1] != 1 || tx[3] != 1) {
    return false;
  }
  if (tx[4] != 1 || tx[5] != 2 || tx[6] != 3 || tx[7] != 4 || tx[8] != 0 || tx[9] != 80) {
    return false;
  }
  const std::uint8_t reply[] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 'p', 'i', 'n', 'g'};
  if (client.Feed(reply, sizeof(reply), &pieces) < 0 || !client.HeaderDone() || pieces.size() != 1 ||
      !Same(pieces[0], "ping")) {
    return false;
  }
  std::vector<std::uint8_t> raw;
  const std::uint8_t abc[] = {'a', 'b', 'c'};
  return client.Seal(abc, 3, &raw) && Same(raw, "abc");
}

bool AuthRound() {
  Socks5 client;
  SocksCfg cfg;
  cfg.user = "u";
  cfg.pass = "p";
  SocksAddr addr;
  addr.domain = "ex.test";
  addr.port = 443;
  std::vector<std::uint8_t> hello;
  if (!client.Start(cfg, addr, &hello) || hello.size() != 3 || hello[2] != 2) {
    return false;
  }
  const std::uint8_t pick[2] = {5, 2};
  std::vector<std::vector<std::uint8_t> > pieces;
  if (client.Feed(pick, 2, &pieces) < 0) {
    return false;
  }
  std::vector<std::uint8_t> tx;
  if (!client.TakeTx(&tx) || tx.size() != 5 || tx[0] != 1 || tx[1] != 1 || tx[2] != 'u' ||
      tx[3] != 1 || tx[4] != 'p') {
    return false;
  }
  const std::uint8_t ok[2] = {1, 0};
  if (client.Feed(ok, 2, &pieces) < 0 || !client.TakeTx(&tx)) {
    return false;
  }
  return tx.size() == 14 && tx[3] == 3 && tx[4] == 7;
}

bool UdpRound() {
  SocksAddr addr;
  const std::uint8_t ip[4] = {1, 2, 3, 4};
  std::memcpy(&addr.be_addr, ip, 4);
  addr.port = 53;
  SocksPkt pkt;
  const std::uint8_t hi[] = {'h', 'i'};
  pkt.data = hi;
  pkt.n = 2;
  std::vector<std::uint8_t> wire;
  if (!SocksSealUdp(addr, pkt, &wire) || wire.size() != 12 || wire[0] != 0 || wire[1] != 0 ||
      wire[2] != 0 || wire[3] != 1) {
    return false;
  }
  std::vector<std::uint8_t> got;
  if (SocksOpenUdp(&wire[0], wire.size(), &got) < 0 || !Same(got, "hi")) {
    return false;
  }
  std::vector<std::uint8_t> assoc;
  return SocksAssociate(&assoc) && assoc.size() == 10 && assoc[1] == 3;
}

bool SelfCheck() { return TcpRound() && AuthRound() && UdpRound(); }

bool Ready() {
  static int state = 0;
  if (state != 0) {
    return state > 0;
  }
  state = 1;
  if (!SelfCheck()) {
    state = -1;
    std::cerr << "socks5 self-check failed\n";
    return false;
  }
  return true;
}

}  // namespace

bool SocksGreeting(const SocksCfg& cfg, std::vector<std::uint8_t>* out) {
  if (out == 0 || cfg.user.size() > 255 || cfg.pass.size() > 255) {
    return false;
  }
  if (cfg.user.empty() && !cfg.pass.empty()) {
    return false;
  }
  out->clear();
  out->push_back(0x05);
  out->push_back(0x01);
  out->push_back(cfg.user.empty() ? 0x00 : 0x02);
  return true;
}

bool SocksAuth(const SocksCfg& cfg, std::vector<std::uint8_t>* out) {
  if (out == 0 || cfg.user.empty() || cfg.user.size() > 255 || cfg.pass.size() > 255) {
    return false;
  }
  out->clear();
  out->push_back(0x01);
  out->push_back(static_cast<std::uint8_t>(cfg.user.size()));
  out->insert(out->end(), cfg.user.begin(), cfg.user.end());
  out->push_back(static_cast<std::uint8_t>(cfg.pass.size()));
  out->insert(out->end(), cfg.pass.begin(), cfg.pass.end());
  return true;
}

bool SocksAssociate(std::vector<std::uint8_t>* out) {
  if (out == 0) {
    return false;
  }
  out->assign(10, 0);
  (*out)[0] = 0x05;
  (*out)[1] = 0x03;
  (*out)[3] = 0x01;
  return true;
}

int SocksMethod(const std::uint8_t* data, std::size_t n, std::uint8_t* method) {
  if (method == 0) {
    return -1;
  }
  if (data == 0 || n < 2) {
    return 0;
  }
  if (data[0] != 0x05 || data[1] == 0xff) {
    return -1;
  }
  *method = data[1];
  return 1;
}

int SocksAuthOk(const std::uint8_t* data, std::size_t n) {
  if (data == 0 || n < 2) {
    return 0;
  }
  if (data[0] != 0x01 || data[1] != 0x00) {
    return -1;
  }
  return 1;
}

int SocksReply(const std::uint8_t* data, std::size_t n, SocksBind* bind) {
  if (bind == 0) {
    return -1;
  }
  if (data == 0 || n < 4) {
    return 0;
  }
  if (data[0] != 0x05 || data[1] != 0x00 || data[2] != 0x00) {
    return -1;
  }
  std::size_t need = 0;
  if (data[3] == 0x01) {
    need = 10;
  } else if (data[3] == 0x03) {
    if (n < 5) {
      return 0;
    }
    need = static_cast<std::size_t>(5 + data[4] + 2);
  } else {
    return -1;
  }
  if (n < need) {
    return 0;
  }
  bind->used = need;
  bind->be = 0;
  bind->port = static_cast<std::uint16_t>((data[need - 2] << 8) | data[need - 1]);
  if (data[3] == 0x01) {
    std::memcpy(&bind->be, data + 4, 4);
  }
  return 1;
}

bool SocksSealUdp(const SocksAddr& addr, const SocksPkt& pkt, std::vector<std::uint8_t>* out) {
  if (out == 0 || pkt.n > 2048 || (pkt.n > 0 && pkt.data == 0)) {
    return false;
  }
  out->clear();
  out->push_back(0);
  out->push_back(0);
  out->push_back(0);
  if (!PutAddr(addr, false, out)) {
    return false;
  }
  if (pkt.n > 0) {
    out->insert(out->end(), pkt.data, pkt.data + pkt.n);
  }
  return true;
}

int SocksReadUdp(const std::uint8_t* data, std::size_t n, SocksUdpMsg* msg) {
  if (msg == 0 || data == 0 || n < 4 + 7) {
    return -1;
  }
  msg->from = SocksAddr();
  msg->payload.clear();
  if (data[0] != 0 || data[1] != 0 || data[2] != 0) {
    return -1;
  }
  std::size_t used = 0;
  const int rc = SkipAddr(data + 3, n - 3, &used);
  if (rc <= 0) {
    return -1;
  }
  const std::uint8_t* p = data + 3;
  if (p[0] == 0x01) {
    std::memcpy(&msg->from.be_addr, p + 1, 4);
    msg->from.port = static_cast<std::uint16_t>((p[5] << 8) | p[6]);
  } else if (p[0] == 0x03) {
    msg->from.domain.assign(reinterpret_cast<const char*>(p + 2), p[1]);
    const std::size_t at = static_cast<std::size_t>(2 + p[1]);
    msg->from.port = static_cast<std::uint16_t>((p[at] << 8) | p[at + 1]);
  } else {
    return -1;
  }
  msg->payload.assign(data + 3 + used, data + n);
  return 1;
}

int SocksOpenUdp(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* payload) {
  SocksUdpMsg msg;
  if (payload == 0 || SocksReadUdp(data, n, &msg) < 0) {
    return -1;
  }
  payload->swap(msg.payload);
  return 1;
}

struct Socks5::Impl {
  Box box;
};

Socks5::Socks5() : impl_(new (std::nothrow) Impl) {}

Socks5::~Socks5() { delete impl_; }

bool Socks5::Start(const SocksCfg& cfg, const SocksAddr& addr, std::vector<std::uint8_t>* header) {
  if (impl_ == 0 || header == 0 || !Ready()) {
    return false;
  }
  if (!SocksGreeting(cfg, header)) {
    return false;
  }
  impl_->box = Box();
  impl_->box.auth = !cfg.user.empty();
  impl_->box.cfg = cfg;
  impl_->box.addr = addr;
  return true;
}

int Socks5::Feed(const std::uint8_t* data, std::size_t n,
                 std::vector<std::vector<std::uint8_t> >* pieces) {
  if (impl_ == 0) {
    return -1;
  }
  if (n > 0 && data != 0) {
    impl_->box.buf.insert(impl_->box.buf.end(), data, data + n);
  }
  const int rc = Drive(&impl_->box, pieces);
  return rc < 0 ? -1 : 0;
}

bool Socks5::TakeTx(std::vector<std::uint8_t>* out) {
  if (impl_ == 0 || out == 0 || impl_->box.tx.empty()) {
    return false;
  }
  out->swap(impl_->box.tx);
  impl_->box.tx.clear();
  return true;
}

bool Socks5::Seal(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  if (impl_ == 0 || out == 0 || !impl_->box.header_done || data == 0 || n == 0) {
    return false;
  }
  out->assign(data, data + n);
  return true;
}

bool Socks5::HeaderDone() const { return impl_ != 0 && impl_->box.header_done; }

namespace {

struct Boot {
  Boot() { Ready(); }
};

const outbound::AutoReg kSocksReg("socks5");
const Boot kSocksBoot;

}  // namespace
}  // namespace protocol
}  // namespace pcli

#endif
