// pcli-relay：自用 MPQUIC 中继。客户端经 N 个端口的多路径 QUIC 连进来，
// 每个通道的内层 UDP 包转给本机白名单上游（官方 hysteria / tuic-server）。
// 不进设备二进制，只在服务端跑。

#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "pcli/log.hpp"
#include "pcli/net/mpq.hpp"
#include "pcli/version.hpp"
#include "relay.hpp"

namespace {

volatile sig_atomic_t g_stop = 0;

void OnSignal(int) { g_stop = 1; }

void Usage() {
  std::cerr << "usage: pcli-relay --listen IP:PORTS --upstream NAME=IP:PORT [--upstream ...]\n"
               "                  --cert FILE --key FILE --token-file FILE\n"
               "                  [--reorder-ms 0..1000, default 100] [--log-level debug|info|warn|error]\n"
               "                  [--cc bbr|bbr1|cubic|newreno, default bbr] [--queue 64..8192, default 2048]\n"
               "                  [--obfs-file FILE (salamander-style outer obfuscation, 4..255 bytes)]\n"
               "                  [--alpn h3|pcli-mpq/1, default h3]\n"
               "  PORTS: 30001-30100 or 30001,30003 (max 128; a client uses up to 16 at once)\n";
}

bool ParseAddr(const std::string& text, sockaddr_in* out) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string::npos) {
    return false;
  }
  const int port = std::atoi(text.c_str() + colon + 1);
  sockaddr_in a = sockaddr_in();
  a.sin_family = AF_INET;
  a.sin_port = htons(static_cast<std::uint16_t>(port));
  if (port <= 0 || port > 65535 ||
      ::inet_pton(AF_INET, text.substr(0, colon).c_str(), &a.sin_addr) != 1) {
    return false;
  }
  *out = a;
  return true;
}

bool ReadToken(const std::string& path, std::string* out) {
  std::ifstream in(path.c_str());
  if (!in) {
    return false;
  }
  std::getline(in, *out);
  while (!out->empty() && (out->back() == '\r' || out->back() == ' ')) {
    out->pop_back();
  }
  return !out->empty() && out->size() <= 255;
}

bool ParseListen(const std::string& v, pcli::relay::Cfg* cfg) {
  const std::size_t colon = v.rfind(':');
  in_addr ip;
  if (colon == std::string::npos || ::inet_pton(AF_INET, v.substr(0, colon).c_str(), &ip) != 1) {
    return false;
  }
  cfg->listen_be = ip.s_addr;
  return pcli::relay::ParsePorts(v.substr(colon + 1), &cfg->ports);
}

bool ParseUpstream(const std::string& v, pcli::relay::Cfg* cfg) {
  const std::size_t eq = v.find('=');
  pcli::relay::Upstream up;
  if (eq == std::string::npos || eq == 0 || eq > 255 || !ParseAddr(v.substr(eq + 1), &up.addr)) {
    return false;
  }
  up.name = v.substr(0, eq);
  cfg->ups.push_back(up);
  return true;
}

/// 解析命令行。失败返回 false（已打用法）。
bool ParseArgs(int argc, char** argv, pcli::relay::Cfg* cfg) {
  std::string token_file;
  std::string obfs_file;
  for (int i = 1; i < argc; ++i) {
    const std::string k = argv[i];
    if (i + 1 >= argc) {
      Usage();
      return false;
    }
    const std::string v = argv[++i];
    bool ok = true;
    if (k == "--listen") {
      ok = ParseListen(v, cfg);
    } else if (k == "--upstream") {
      ok = ParseUpstream(v, cfg);
    } else if (k == "--cert") {
      cfg->cert_file = v;
    } else if (k == "--key") {
      cfg->key_file = v;
    } else if (k == "--token-file") {
      token_file = v;
    } else if (k == "--obfs-file") {
      obfs_file = v;
    } else if (k == "--alpn") {
      ok = pcli::mpq::OkAlpn(v) && !v.empty();
      cfg->alpn = v;
    } else if (k == "--reorder-ms") {
      const int ms = std::atoi(v.c_str());
      ok = ms >= 0 && ms <= 1000;
      cfg->reorder_us = static_cast<std::uint32_t>(ms) * 1000u;
    } else if (k == "--cc") {
      ok = v == "bbr" || v == "bbr1" || v == "cubic" || v == "newreno";
      cfg->cc = v;
    } else if (k == "--queue") {
      cfg->queue = std::atoi(v.c_str());
      ok = cfg->queue >= 64 && cfg->queue <= 8192;
    } else if (k == "--log-level") {
      pcli::log::Level lv;
      ok = pcli::log::ParseLevel(v, &lv);
      if (ok) {
        pcli::log::SetCliLevel(lv);
      }
    } else {
      ok = false;
    }
    if (!ok) {
      std::cerr << "pcli-relay: bad " << k << "\n";
      Usage();
      return false;
    }
  }
  if (cfg->ports.empty() || cfg->ups.empty() || cfg->cert_file.empty() || cfg->key_file.empty() ||
      token_file.empty()) {
    Usage();
    return false;
  }
  if (!ReadToken(token_file, &cfg->token)) {
    std::cerr << "pcli-relay: cannot read token file (1..255 bytes, first line)\n";
    return false;
  }
  if (!obfs_file.empty() &&
      (!ReadToken(obfs_file, &cfg->obfs) || cfg->obfs.size() < pcli::mpq::kObfsMin)) {
    std::cerr << "pcli-relay: cannot read obfs file (4..255 bytes, first line)\n";
    return false;
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  pcli::relay::Cfg cfg;
  if (!ParseArgs(argc, argv, &cfg)) {
    return 2;
  }
  ::signal(SIGINT, OnSignal);
  ::signal(SIGTERM, OnSignal);
  ::signal(SIGPIPE, SIG_IGN);
  pcli::relay::Server srv;
  if (!srv.Start(cfg)) {
    std::cerr << "pcli-relay: start failed\n";
    return 1;
  }
  PCLI_LOG_INFO << "pcli-relay " << pcli::kVersionString << " ports=" << cfg.ports.size()
                << " upstreams=" << cfg.ups.size() << " cc=" << (cfg.cc.empty() ? "bbr" : cfg.cc)
                << " queue=" << cfg.queue << (cfg.obfs.empty() ? "" : " obfs=salamander");
  std::vector<pollfd> pfds;
  while (!g_stop) {
    pfds.clear();
    srv.AppendPoll(&pfds);
    ::poll(pfds.empty() ? 0 : &pfds[0], pfds.size(), srv.WaitMs());
    srv.Drive(&pfds);
  }
  PCLI_LOG_INFO << "pcli-relay stop conns=" << srv.stats().conns
                << " auth_fail=" << srv.stats().auth_fail << " obfs_drop=" << srv.stats().obfs_drop;
  return 0;
}
