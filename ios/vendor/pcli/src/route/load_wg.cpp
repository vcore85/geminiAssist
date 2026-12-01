#include "pcli/config_diagnostics.hpp"
/**
 * @file load_wg.cpp
 * @brief wireguard 出站配置：JSON 字段 + wg-quick 文件（wg_conf）合并、校验，
 *        以及把 allowed_ips 生成为最前面的 IP-CIDR 规则。
 */
#include "pcli/route/table.hpp"
#include "pcli/route/singbox.hpp"

#include "singbox_util.hpp"

#include "pcli/net/socket.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>

namespace pcli {
namespace route {
namespace {
bool IsAbs(const std::string& p) {
  if (p.empty()) return false;
  if (p[0] == '/' || p[0] == '\\') return true;
#if defined(_WIN32)
  if (p.size() >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\')) return true;
#endif
  return false;
}

std::string Trim(const std::string& text) {
  std::size_t b = 0;
  std::size_t e = text.size();
  while (b < e && (text[b] == ' ' || text[b] == '\t' || text[b] == '\r')) {
    ++b;
  }
  while (e > b && (text[e - 1] == ' ' || text[e - 1] == '\t' || text[e - 1] == '\r')) {
    --e;
  }
  return text.substr(b, e - b);
}

std::string Lower(std::string text) {
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] >= 'A' && text[i] <= 'Z') {
      text[i] = static_cast<char>(text[i] - 'A' + 'a');
    }
  }
  return text;
}

/// 逗号分隔列表，去空白、跳过空项。
std::vector<std::string> SplitComma(const std::string& text) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (start <= text.size()) {
    std::size_t comma = text.find(',', start);
    if (comma == std::string::npos) {
      comma = text.size();
    }
    const std::string item = Trim(text.substr(start, comma - start));
    if (!item.empty()) {
      out.push_back(item);
    }
    start = comma + 1;
  }
  return out;
}

/// 非负十进制整数；空串或越界返回 false。
bool ParseUint(const std::string& text, long max_value, long* out) {
  if (text.empty() || text.size() > 6) {
    return false;
  }
  long value = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] < '0' || text[i] > '9') {
      return false;
    }
    value = value * 10 + (text[i] - '0');
  }
  if (value > max_value) {
    return false;
  }
  *out = value;
  return true;
}

/// "a.b.c.d" 或 "a.b.c.d/n"（缺省 /32）。network 为主机序且已按前缀清零主机位。
bool ParseCidr4(const std::string& text, Cidr4* out) {
  const std::size_t slash = text.find('/');
  const std::string ip = text.substr(0, slash);
  long prefix = 32;
  if (slash != std::string::npos && !ParseUint(text.substr(slash + 1), 32, &prefix)) {
    return false;
  }
  in_addr addr;
  if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
    return false;
  }
  const std::uint32_t mask = prefix == 0 ? 0u : (0xffffffffu << (32 - prefix));
  out->network = ntohl(addr.s_addr) & mask;
  out->prefix = static_cast<int>(prefix);
  return true;
}

/// base64 的 32 字节密钥：44 字符、末尾单个 '='。
bool KeyTextOk(const std::string& text) {
  if (text.size() != 44 || text[43] != '=') {
    return false;
  }
  for (std::size_t i = 0; i < 43; ++i) {
    const char c = text[i];
    const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '+' || c == '/';
    if (!ok) {
      return false;
    }
  }
  return true;
}

void FillIfEmpty(std::string* dst, const std::string& value) {
  if (dst->empty()) {
    *dst = value;
  }
}

/// 一行 key = value 填入草稿（JSON 已给出的字段优先）。
void ApplyConfLine(const std::string& section, const std::string& key, const std::string& value,
                   OutboundDraft* draft) {
  if (section == "interface") {
    if (key == "privatekey") {
      FillIfEmpty(&draft->private_key, value);
    } else if (key == "address" && draft->local_address.empty()) {
      const std::vector<std::string> list = SplitComma(value);
      for (std::size_t i = 0; i < list.size() && draft->local_address.empty(); ++i) {
        if (list[i].find(':') == std::string::npos) {
          draft->local_address = list[i];
        }
      }
    } else if (key == "mtu") {
      FillIfEmpty(&draft->mtu_text, value);
    }
    return;
  }
  if (section != "peer") {
    return;
  }
  if (key == "publickey") {
    FillIfEmpty(&draft->peer_public_key, value);
  } else if (key == "presharedkey") {
    FillIfEmpty(&draft->pre_shared_key, value);
  } else if (key == "allowedips" && draft->allowed_ips.empty()) {
    draft->allowed_ips = SplitComma(value);
  } else if (key == "persistentkeepalive") {
    FillIfEmpty(&draft->keepalive_text, value);
  } else if (key == "endpoint" && draft->server.empty()) {
    const std::size_t colon = value.rfind(':');
    if (colon != std::string::npos) {
      draft->server = value.substr(0, colon);
      FillIfEmpty(&draft->port_text, value.substr(colon + 1));
    }
  }
}

/// 读 wg-quick 格式文件（只取第一个 [Peer]）。
bool LoadWgConf(const std::string& path, OutboundDraft* draft) {
  std::ifstream in(path.c_str());
  if (!in) {
    PCLI_CONFIG_ERR << "wireguard wg_conf open failed: " << path << "\n";
    return false;
  }
  std::string line;
  std::string section;
  int peers = 0;
  while (std::getline(in, line)) {
    const std::size_t hash = line.find('#');
    line = Trim(hash == std::string::npos ? line : line.substr(0, hash));
    if (line.empty()) {
      continue;
    }
    if (line[0] == '[') {
      section = Lower(Trim(line.substr(1, line.find(']') - 1)));
      peers += section == "peer" ? 1 : 0;
      if (peers > 1) {
        PCLI_CONFIG_ERR << "wireguard wg_conf: only first [Peer] used\n";
        break;
      }
      continue;
    }
    const std::size_t eq = line.find('=');
    if (eq == std::string::npos) {
      continue;
    }
    ApplyConfLine(section, Lower(Trim(line.substr(0, eq))), Trim(line.substr(eq + 1)), draft);
  }
  return true;
}

/// 密钥、地址、端口等基本字段。
bool FinishWgBasics(const OutboundDraft& draft, WgOutbound* wg) {
  if (!KeyTextOk(draft.private_key) || !KeyTextOk(draft.peer_public_key) ||
      (!draft.pre_shared_key.empty() && !KeyTextOk(draft.pre_shared_key))) {
    PCLI_CONFIG_ERR << "wireguard " << draft.name << " bad key (need base64 32 bytes)\n";
    return false;
  }
  long port = 0;
  if (draft.server.empty() || !ParseUint(draft.port_text, 65535, &port) || port == 0) {
    PCLI_CONFIG_ERR << "wireguard " << draft.name << " server/port missing\n";
    return false;
  }
  Cidr4 local;
  if (!ParseCidr4(draft.local_address, &local)) {
    PCLI_CONFIG_ERR << "wireguard " << draft.name << " local_address bad: " << draft.local_address
              << "\n";
    return false;
  }
  in_addr addr;
  inet_pton(AF_INET, draft.local_address.substr(0, draft.local_address.find('/')).c_str(), &addr);
  wg->local_be = addr.s_addr;
  long keepalive = 0;
  if (!draft.keepalive_text.empty() && !ParseUint(draft.keepalive_text, 65535, &keepalive)) {
    PCLI_CONFIG_ERR << "wireguard " << draft.name << " persistent_keepalive bad\n";
    return false;
  }
  long mtu = 1420;
  if (!draft.mtu_text.empty() && (!ParseUint(draft.mtu_text, 1500, &mtu) || mtu < 576)) {
    PCLI_CONFIG_ERR << "wireguard " << draft.name << " mtu must be 576..1500\n";
    return false;
  }
  wg->name = draft.name;
  wg->server = draft.server;
  wg->port = static_cast<std::uint16_t>(port);
  wg->private_key = draft.private_key;
  wg->peer_public_key = draft.peer_public_key;
  wg->pre_shared_key = draft.pre_shared_key;
  wg->keepalive_sec = static_cast<int>(keepalive);
  wg->mtu = static_cast<int>(mtu);
  wg->route_allowed_ips = draft.route_allowed_ips;
  if (inet_pton(AF_INET, draft.server.c_str(), &addr) == 1) {
    wg->server_be = addr.s_addr;
  } else {
    std::vector<std::string> addrs;
    if (ResolveV4(draft.server, &addrs) && !addrs.empty() &&
        inet_pton(AF_INET, addrs[0].c_str(), &addr) == 1) {
      wg->server_be = addr.s_addr;
    } else {
      PCLI_CONFIG_ERR << "wireguard " << draft.name << " endpoint resolve deferred: " << draft.server
                << "\n";
    }
  }
  return true;
}

}  // namespace

bool Table::CommitWireguard(const OutboundDraft& input) {
  Route& R_ = Cur();
#ifndef PCLI_HAS_WIREGUARD
  PCLI_CONFIG_ERR << "wireguard disabled at build time (PCLI_ENABLE_WIREGUARD=OFF): " << input.name
            << "\n";
  return false;
#endif
  OutboundDraft draft = input;
  bool ok = true;
  if (!draft.wg_conf.empty()) {
    const std::string path =
        IsAbs(draft.wg_conf) ? draft.wg_conf : config_dir_ + "/" + draft.wg_conf;
    ok = LoadWgConf(path, &draft);
  }
  WgOutbound wg;
  ok = ok && FinishWgBasics(draft, &wg);
  if (!draft.wg_conf.empty()) {
    wg.stamp_file =
        (IsAbs(draft.wg_conf) ? draft.wg_conf : config_dir_ + "/" + draft.wg_conf) + ".stamp";
  }
  std::size_t v6_allowed = 0;
  for (std::size_t i = 0; ok && i < draft.allowed_ips.size(); ++i) {
    if (draft.allowed_ips[i].find(':') != std::string::npos) {
      // IPv6 三期：v6 allowed_ip 能解析、校验（坏的照样报错），但 wg 隧道里只跑 IPv4，不进路由。
      IpRange6 r6;
      if (!ParseIpv6Cidr(draft.allowed_ips[i], &r6)) {
        PCLI_CONFIG_ERR << "wireguard " << draft.name << " bad allowed_ip " << draft.allowed_ips[i]
                  << "\n";
        ok = false;
        break;
      }
      ++v6_allowed;
      continue;
    }
    Cidr4 cidr;
    if (!ParseCidr4(draft.allowed_ips[i], &cidr)) {
      PCLI_CONFIG_ERR << "wireguard " << draft.name << " bad allowed_ip " << draft.allowed_ips[i] << "\n";
      ok = false;
      break;
    }
    wg.allowed.push_back(cidr);
  }
  if (ok && v6_allowed > 0) {
    PCLI_CONFIG_ERR << "wireguard " << draft.name << " " << v6_allowed
              << " ipv6 allowed_ip accepted but not routed (wg data path is IPv4 only)\n";
  }
  if (ok && wg.allowed.empty()) {
    PCLI_CONFIG_ERR << "wireguard " << draft.name
              << (v6_allowed > 0 ? " has only ipv6 allowed_ips (IPv4 needed)\n"
                                 : " allowed_ips empty\n");
    ok = false;
  }
  for (std::size_t i = 0; i < draft.private_key.size(); ++i) {
    draft.private_key[i] = '\0';
  }
  for (std::size_t i = 0; i < draft.pre_shared_key.size(); ++i) {
    draft.pre_shared_key[i] = '\0';
  }
  if (!ok) {
    return false;
  }
  Outbound ob;
  ob.name = wg.name;
  ob.type = "wireguard";
  ob.server_be = wg.server_be;
  ob.port = wg.port;
  R_.outbounds_.push_back(ob);
  R_.wgs_.push_back(wg);
  return true;
}

namespace singbox {

void InlineWgConf(json::Json* config, const std::string& config_dir,
                  std::vector<std::string>* warns) {
  using json::Json;
  using namespace util;
  Json* obs = 0;
  for (std::size_t i = 0; i < config->obj.size(); ++i) {
    if (config->obj[i].first == "outbounds") {
      obs = &config->obj[i].second;
    }
  }
  for (std::size_t i = 0; obs != 0 && obs->type == Json::kArray && i < obs->arr.size(); ++i) {
    Json& ob = obs->arr[i];
    std::string path = Text(ob, "wg_conf");
    if (Text(ob, "type") != "wireguard" || path.empty()) {
      continue;
    }
    if (path[0] != '/' && !config_dir.empty()) {
      path = config_dir + "/" + path;
    }
    OutboundDraft draft;
    if (!LoadWgConf(path, &draft) || draft.private_key.empty()) {
      warns->push_back("wireguard " + Text(ob, "name") + ": cannot read wg_conf " + path);
      continue;
    }
    if (ob.Get("private_key") == 0) {
      PutStr(&ob, "private_key", draft.private_key);
    }
    if (ob.Get("local_address") == 0 && !draft.local_address.empty()) {
      Put(&ob, "local_address", StrArr(std::vector<std::string>(1, draft.local_address)));
    }
    if (ob.Get("peer_public_key") == 0) {
      PutStr(&ob, "peer_public_key", draft.peer_public_key);
    }
    if (ob.Get("pre_shared_key") == 0) {
      PutStr(&ob, "pre_shared_key", draft.pre_shared_key);
    }
    if (ob.Get("server") == 0) {
      PutStr(&ob, "server", draft.server);
    }
    if (ob.Get("port") == 0 && !draft.port_text.empty()) {
      Put(&ob, "port", NumText(draft.port_text));
    }
    if (ob.Get("allowed_ips") == 0 && !draft.allowed_ips.empty()) {
      Put(&ob, "allowed_ips", StrArr(draft.allowed_ips));
    }
    if (ob.Get("persistent_keepalive") == 0 && !draft.keepalive_text.empty()) {
      Put(&ob, "persistent_keepalive", NumText(draft.keepalive_text));
    }
    if (ob.Get("mtu") == 0 && !draft.mtu_text.empty()) {
      Put(&ob, "mtu", NumText(draft.mtu_text));
    }
    Erase(&ob, "wg_conf");
  }
}

}  // namespace singbox

void Table::PrependWgRules() {
  Route& R_ = Cur();
  std::vector<Rule> head;
  for (std::size_t w = 0; w < R_.wgs_.size(); ++w) {
    if (!R_.wgs_[w].route_allowed_ips) {
      continue;
    }
    for (std::size_t i = 0; i < R_.wgs_[w].allowed.size(); ++i) {
      Rule rule;
      rule.kind = kCidr;
      rule.network = R_.wgs_[w].allowed[i].network;
      rule.prefix = R_.wgs_[w].allowed[i].prefix;
      rule.outbound = R_.wgs_[w].name;
      in_addr addr;
      addr.s_addr = htonl(rule.network);
      char buf[INET_ADDRSTRLEN];
      inet_ntop(AF_INET, &addr, buf, sizeof(buf));
      rule.value = std::string(buf) + "/" + std::to_string(rule.prefix);
      head.push_back(rule);
    }
  }
  if (!head.empty()) {
    R_.rules_.insert(R_.rules_.begin(), head.begin(), head.end());
    PCLI_CONFIG_OUT << "wireguard rules prepended=" << head.size() << "\n";
  }
}

}  // namespace route
}  // namespace pcli
