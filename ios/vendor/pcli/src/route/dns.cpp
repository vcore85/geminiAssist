#include "pcli/route/table.hpp"
#include "pcli/log.hpp"

#include "pcli/net/socket.hpp"
#if defined(PCLI_GEMINI_MIXED)
#include "resolve.hpp"
#endif
#ifndef _WIN32
#include <netdb.h>
#endif

#include <cstring>

namespace pcli {
namespace route {
namespace {

void AppendU16(std::vector<std::uint8_t>* pkt, unsigned value) {
  pkt->push_back(static_cast<std::uint8_t>(value >> 8));
  pkt->push_back(static_cast<std::uint8_t>(value));
}

bool ReadName(const std::uint8_t* msg, std::size_t length, std::size_t offset,
              std::string* name, std::size_t* next) {
  std::size_t pos = offset;
  std::size_t end = offset;
  bool jumped = false;
  int labels = 0;
  int jumps = 0;
  name->clear();
  while (pos < length) {
    const unsigned lab = msg[pos];
    if (lab == 0) {
      if (!jumped) {
        end = pos + 1;
      }
      *next = end;
      return true;
    }
    if ((lab & 0xc0u) == 0xc0u) {
      if (++jumps > 16 || pos + 1 >= length) {
        return false;
      }
      if (!jumped) {
        end = pos + 2;
        jumped = true;
      }
      pos = ((lab & 0x3fu) << 8) | msg[pos + 1];
      continue;
    }
    if ((lab & 0xc0u) != 0 || pos + 1 + lab > length) {
      return false;
    }
    if (++labels > 128) {
      return false;
    }
    const std::size_t add = (name->empty() ? 0u : 1u) + lab;
    if (name->size() + add > 255u) {
      return false;
    }
    if (!name->empty()) {
      name->push_back('.');
    }
    name->append(reinterpret_cast<const char*>(msg + pos + 1), lab);
    pos += 1 + lab;
    if (!jumped) {
      end = pos;
    }
  }
  return false;
}

void AppendName(std::vector<std::uint8_t>* pkt, const std::string& host) {
  std::size_t i = 0;
  while (i < host.size()) {
    std::size_t dot = host.find('.', i);
    if (dot == std::string::npos) {
      dot = host.size();
    }
    const std::size_t len = dot - i;
    if (len == 0 || len > 63) {
      return;
    }
    pkt->push_back(static_cast<std::uint8_t>(len));
    pkt->insert(pkt->end(), host.begin() + static_cast<std::ptrdiff_t>(i),
                host.begin() + static_cast<std::ptrdiff_t>(dot));
    if (dot == host.size()) {
      break;
    }
    i = dot + 1;
  }
  pkt->push_back(0);
}

void WriteAnswer(std::vector<std::uint8_t>* pkt, const std::uint8_t* id, unsigned flags,
                 const std::string& name, const std::vector<std::string>& addrs) {
  pkt->clear();
  pkt->push_back(id[0]);
  pkt->push_back(id[1]);
  AppendU16(pkt, flags);
  AppendU16(pkt, 1);
  AppendU16(pkt, static_cast<unsigned>(addrs.size()));
  AppendU16(pkt, 0);
  AppendU16(pkt, 0);
  AppendName(pkt, name);
  AppendU16(pkt, 1);
  AppendU16(pkt, 1);
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    in_addr addr;
    if (inet_pton(AF_INET, addrs[i].c_str(), &addr) != 1) {
      continue;
    }
    pkt->push_back(0xc0);
    pkt->push_back(0x0c);
    AppendU16(pkt, 1);
    AppendU16(pkt, 1);
    AppendU16(pkt, 0);
    AppendU16(pkt, 60);
    AppendU16(pkt, 4);
    const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(&addr.s_addr);
    pkt->insert(pkt->end(), raw, raw + 4);
  }
}

}  // namespace

bool ResolveV4(const std::string& name, std::vector<std::string>* dotted) {
  if (dotted == 0 || name.empty()) {
    return false;
  }
  dotted->clear();
#if defined(PCLI_GEMINI_MIXED)
  std::vector<sockaddr_storage> addresses;
  if (!ga::Resolve(name, AF_INET, &addresses)) return false;
  for (const auto& address : addresses) {
    const auto* in = reinterpret_cast<const sockaddr_in*>(&address);
    char buf[INET_ADDRSTRLEN];
    if (::inet_ntop(AF_INET, &in->sin_addr, buf, sizeof(buf))) dotted->push_back(buf);
  }
#else
  addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* res = 0;
  if (getaddrinfo(name.c_str(), 0, &hints, &res) != 0) {
    return false;
  }
  for (addrinfo* it = res; it != 0; it = it->ai_next) {
    if (it->ai_family != AF_INET || it->ai_addr == 0) {
      continue;
    }
    const sockaddr_in* in = reinterpret_cast<const sockaddr_in*>(it->ai_addr);
    char buf[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &in->sin_addr, buf, sizeof(buf)) != 0) {
      dotted->push_back(buf);
    }
  }
  freeaddrinfo(res);
#endif
  return !dotted->empty();
}

bool SystemAnswer(const DnsMsg& query, std::vector<std::uint8_t>* out, Table* learn) {
  if (query.data == 0 || out == 0 || query.size < 12) {
    return false;
  }
  const std::uint8_t* raw = query.data;
  const std::size_t qlen = query.size;
  const unsigned qd = (static_cast<unsigned>(raw[4]) << 8) | raw[5];
  if (qd != 1) {
    return false;
  }
  std::string name;
  std::size_t next = 0;
  if (!ReadName(raw, qlen, 12, &name, &next) || next + 4 > qlen) {
    return false;
  }
  const unsigned qtype = (static_cast<unsigned>(raw[next]) << 8) | raw[next + 1];
  const unsigned qclass = (static_cast<unsigned>(raw[next + 2]) << 8) | raw[next + 3];
  if (qclass != 1 || qtype != 1) {
    return false;
  }
  std::vector<std::string> addrs;
  const bool found = ResolveV4(name, &addrs);
  WriteAnswer(out, raw, found ? 0x8180u : 0x8183u, name, found ? addrs : std::vector<std::string>());
  if (learn != 0) {
    for (std::size_t i = 0; i < addrs.size(); ++i) {
      in_addr addr;
      if (inet_pton(AF_INET, addrs[i].c_str(), &addr) == 1) {
        learn->Learn(addr.s_addr, name);
        PCLI_LOG_DEBUG << "dns " << name << " A " << addrs[i];
      }
    }
  }
  return !out->empty();
}

bool ParseQueryName(const std::uint8_t* msg, std::size_t length, std::string* name) {
  if (msg == 0 || name == 0 || length < 12) {
    return false;
  }
  const unsigned qd = (static_cast<unsigned>(msg[4]) << 8) | msg[5];
  if (qd < 1) {
    return false;
  }
  std::size_t next = 0;
  return ReadName(msg, length, 12, name, &next);
}

bool CollectA(const std::uint8_t* msg, std::size_t length, std::string* qname,
              std::vector<std::uint32_t>* addrs) {
  if (msg == 0 || addrs == 0 || length < 12) {
    return false;
  }
  const unsigned flags = (static_cast<unsigned>(msg[2]) << 8) | msg[3];
  if ((flags & 0x8000u) == 0) {
    return false;
  }
  const unsigned qd = (static_cast<unsigned>(msg[4]) << 8) | msg[5];
  const unsigned an = (static_cast<unsigned>(msg[6]) << 8) | msg[7];
  if (qd > 4 || an > 64) {
    return false;
  }
  std::size_t off = 12;
  std::string first;
  for (unsigned i = 0; i < qd; ++i) {
    std::string name;
    std::size_t next = 0;
    if (!ReadName(msg, length, off, &name, &next) || next + 4 > length) {
      return false;
    }
    if (i == 0) {
      first = name;
    }
    off = next + 4;
  }
  if (qname != 0) {
    *qname = first;
  }
  for (unsigned i = 0; i < an; ++i) {
    std::string owner;
    std::size_t next = 0;
    if (!ReadName(msg, length, off, &owner, &next) || next + 10 > length) {
      return true;
    }
    const unsigned typ = (static_cast<unsigned>(msg[next]) << 8) | msg[next + 1];
    const unsigned cls = (static_cast<unsigned>(msg[next + 2]) << 8) | msg[next + 3];
    const unsigned rdlen = (static_cast<unsigned>(msg[next + 8]) << 8) | msg[next + 9];
    const std::size_t rdata = next + 10;
    if (rdata + rdlen > length) {
      return true;
    }
    if (typ == 1 && cls == 1 && rdlen == 4) {
      std::uint32_t be = 0;
      std::memcpy(&be, msg + rdata, 4);
      addrs->push_back(be);
    }
    off = rdata + rdlen;
  }
  return true;
}

bool LearnResponse(const std::uint8_t* msg, std::size_t length, Table* learn) {
  if (learn == 0) {
    return false;
  }
  std::string qname;
  std::vector<std::uint32_t> addrs;
  if (!CollectA(msg, length, &qname, &addrs)) {
    return false;
  }
  for (std::size_t i = 0; i < addrs.size(); ++i) {
    char buf[INET_ADDRSTRLEN];
    in_addr addr;
    addr.s_addr = addrs[i];
    if (inet_ntop(AF_INET, &addr, buf, sizeof(buf)) != 0) {
      learn->Learn(addrs[i], qname);
      PCLI_LOG_DEBUG << "dns " << qname << " A " << buf;
    }
  }
  return !addrs.empty();
}

bool WriteQuery(const std::string& name, unsigned qtype, std::vector<std::uint8_t>* out) {
  if (out == 0 || name.empty() || qtype == 0 || qtype > 65535u) {
    return false;
  }
  std::string host = name;
  for (std::size_t i = 0; i < host.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(host[i]);
    if (ch >= 'A' && ch <= 'Z') {
      host[i] = static_cast<char>(ch - 'A' + 'a');
    }
  }
  while (!host.empty() && host[host.size() - 1] == '.') {
    host.erase(host.size() - 1);
  }
  if (host.empty() || host.size() > 253) {
    return false;
  }
  out->clear();
  AppendU16(out, 0);
  AppendU16(out, 0x0100);
  AppendU16(out, 1);
  AppendU16(out, 0);
  AppendU16(out, 0);
  AppendU16(out, 0);
  std::size_t start = 0;
  while (start < host.size()) {
    std::size_t dot = host.find('.', start);
    if (dot == std::string::npos) {
      dot = host.size();
    }
    const std::size_t lab = dot - start;
    if (lab == 0 || lab > 63) {
      out->clear();
      return false;
    }
    out->push_back(static_cast<std::uint8_t>(lab));
    out->insert(out->end(), host.begin() + static_cast<std::ptrdiff_t>(start),
                host.begin() + static_cast<std::ptrdiff_t>(dot));
    if (dot >= host.size()) {
      break;
    }
    start = dot + 1;
  }
  out->push_back(0);
  AppendU16(out, qtype);
  AppendU16(out, 1);
  return true;
}

unsigned QueryType(const std::uint8_t* msg, std::size_t length) {
  if (msg == 0 || length < 12) {
    return 0;
  }
  std::string name;
  std::size_t next = 0;
  if (!ReadName(msg, length, 12, &name, &next) || next + 4 > length) {
    return 0;
  }
  return (static_cast<unsigned>(msg[next]) << 8) | msg[next + 1];
}

bool IsTruncated(const std::uint8_t* msg, std::size_t length) {
  return msg != 0 && length >= 12 && (msg[2] & 0x02u) != 0;
}

namespace {

bool SkipQuestions(const std::uint8_t* msg, std::size_t length, std::size_t* end) {
  if (msg == 0 || length < 12 || end == 0) {
    return false;
  }
  const unsigned qd = (static_cast<unsigned>(msg[4]) << 8) | msg[5];
  if (qd < 1 || qd > 4) {
    return false;
  }
  std::size_t off = 12;
  for (unsigned i = 0; i < qd; ++i) {
    std::string name;
    std::size_t next = 0;
    if (!ReadName(msg, length, off, &name, &next) || next + 4 > length) {
      return false;
    }
    off = next + 4;
  }
  *end = off;
  return true;
}

struct ReplySpec {
  const std::uint8_t* query;
  std::size_t qlen;
  unsigned rcode;
  const std::uint32_t* addr_be;
  unsigned ttl;
};

bool WriteReply(const ReplySpec& spec, std::vector<std::uint8_t>* out) {
  std::size_t qend = 0;
  if (out == 0 || !SkipQuestions(spec.query, spec.qlen, &qend)) {
    return false;
  }
  out->assign(spec.query, spec.query + qend);
  (*out)[2] = static_cast<std::uint8_t>(0x81);
  (*out)[3] = static_cast<std::uint8_t>(0x80u | (spec.rcode & 0x0fu));
  const bool have_a = spec.addr_be != 0;
  (*out)[6] = 0;
  (*out)[7] = have_a ? 1 : 0;
  (*out)[8] = 0;
  (*out)[9] = 0;
  (*out)[10] = 0;
  (*out)[11] = 0;
  if (!have_a) {
    return true;
  }
  out->push_back(0xc0);
  out->push_back(0x0c);
  AppendU16(out, 1);
  AppendU16(out, 1);
  AppendU16(out, static_cast<unsigned>(spec.ttl >> 16));
  AppendU16(out, static_cast<unsigned>(spec.ttl & 0xffffu));
  AppendU16(out, 4);
  const std::uint8_t* raw = reinterpret_cast<const std::uint8_t*>(spec.addr_be);
  out->insert(out->end(), raw, raw + 4);
  return true;
}

}  // namespace

bool WriteNxdomain(const std::uint8_t* query, std::size_t qlen, std::vector<std::uint8_t>* out) {
  ReplySpec spec;
  spec.query = query;
  spec.qlen = qlen;
  spec.rcode = 3;
  spec.addr_be = 0;
  spec.ttl = 0;
  return WriteReply(spec, out);
}

bool WriteNodata(const std::uint8_t* query, std::size_t qlen, std::vector<std::uint8_t>* out) {
  ReplySpec spec;
  spec.query = query;
  spec.qlen = qlen;
  spec.rcode = 0;
  spec.addr_be = 0;
  spec.ttl = 0;
  return WriteReply(spec, out);
}

bool WriteFakeA(const std::uint8_t* query, std::size_t qlen, std::uint32_t addr_be, unsigned ttl,
                std::vector<std::uint8_t>* out) {
  if (addr_be == 0) {
    return false;
  }
  ReplySpec spec;
  spec.query = query;
  spec.qlen = qlen;
  spec.rcode = 0;
  spec.addr_be = &addr_be;
  spec.ttl = ttl;
  return WriteReply(spec, out);
}

bool WriteFakeAaaa(const std::uint8_t* query, std::size_t qlen, const std::uint8_t addr[16],
                   unsigned ttl, std::vector<std::uint8_t>* out) {
  if (addr == 0 || !WriteNodata(query, qlen, out) || out->size() < 12) {
    return false;
  }
  (*out)[7] = 1;
  out->push_back(0xc0);
  out->push_back(0x0c);
  AppendU16(out, 28);
  AppendU16(out, 1);
  AppendU16(out, static_cast<unsigned>(ttl >> 16));
  AppendU16(out, static_cast<unsigned>(ttl & 0xffffu));
  AppendU16(out, 16);
  out->insert(out->end(), addr, addr + 16);
  return true;
}

namespace {
unsigned WalkAaaa(std::vector<std::uint8_t>* msg, std::vector<std::string>* collect);
}  // namespace

unsigned HideAaaaRecords(std::vector<std::uint8_t>* msg) { return WalkAaaa(msg, 0); }

void CollectAaaaRecords(const std::vector<std::uint8_t>& msg, std::vector<std::string>* raw16) {
  std::vector<std::uint8_t> copy = msg;
  WalkAaaa(&copy, raw16);
}

namespace {
unsigned WalkAaaa(std::vector<std::uint8_t>* msg, std::vector<std::string>* collect) {
  if (msg == 0 || msg->size() < 12) {
    return 0;
  }
  std::uint8_t* raw = &(*msg)[0];
  const std::size_t length = msg->size();
  const unsigned flags = (static_cast<unsigned>(raw[2]) << 8) | raw[3];
  if ((flags & 0x8000u) == 0) {
    return 0;
  }
  const unsigned qd = (static_cast<unsigned>(raw[4]) << 8) | raw[5];
  const unsigned rr = ((static_cast<unsigned>(raw[6]) << 8) | raw[7]) +
                      ((static_cast<unsigned>(raw[8]) << 8) | raw[9]) +
                      ((static_cast<unsigned>(raw[10]) << 8) | raw[11]);
  if (qd > 4 || rr > 256) {
    return 0;
  }
  std::size_t off = 12;
  for (unsigned i = 0; i < qd; ++i) {
    std::string name;
    std::size_t next = 0;
    if (!ReadName(raw, length, off, &name, &next) || next + 4 > length) {
      return 0;
    }
    off = next + 4;
  }
  unsigned hidden = 0;
  for (unsigned i = 0; i < rr; ++i) {
    std::string owner;
    std::size_t next = 0;
    if (!ReadName(raw, length, off, &owner, &next) || next + 10 > length) {
      break;
    }
    const unsigned typ = (static_cast<unsigned>(raw[next]) << 8) | raw[next + 1];
    const unsigned rdlen = (static_cast<unsigned>(raw[next + 8]) << 8) | raw[next + 9];
    if (next + 10 + rdlen > length) {
      break;
    }
    if (typ == 28 && collect != 0) {
      if (rdlen == 16) {
        collect->push_back(std::string(reinterpret_cast<const char*>(raw + next + 10), 16));
      }
    } else if (typ == 28) {
      // 私用类型 65280：长度与压缩不变，客户端当未知类型忽略。
      raw[next] = 0xff;
      raw[next + 1] = 0x00;
      ++hidden;
    }
    off = next + 10 + rdlen;
  }
  return hidden;
}
}  // namespace

bool PatchARecords(std::vector<std::uint8_t>* msg, std::uint32_t addr_be, unsigned ttl) {
  if (msg == 0 || msg->size() < 12 || addr_be == 0) {
    return false;
  }
  std::uint8_t* raw = &(*msg)[0];
  const std::size_t length = msg->size();
  const unsigned flags = (static_cast<unsigned>(raw[2]) << 8) | raw[3];
  if ((flags & 0x8000u) == 0) {
    return false;
  }
  const unsigned qd = (static_cast<unsigned>(raw[4]) << 8) | raw[5];
  const unsigned an = (static_cast<unsigned>(raw[6]) << 8) | raw[7];
  if (qd > 4 || an == 0 || an > 64) {
    return false;
  }
  std::size_t off = 12;
  for (unsigned i = 0; i < qd; ++i) {
    std::string name;
    std::size_t next = 0;
    if (!ReadName(raw, length, off, &name, &next) || next + 4 > length) {
      return false;
    }
    off = next + 4;
  }
  int patched = 0;
  for (unsigned i = 0; i < an; ++i) {
    std::string owner;
    std::size_t next = 0;
    if (!ReadName(raw, length, off, &owner, &next) || next + 10 > length) {
      break;
    }
    const unsigned typ = (static_cast<unsigned>(raw[next]) << 8) | raw[next + 1];
    const unsigned rdlen = (static_cast<unsigned>(raw[next + 8]) << 8) | raw[next + 9];
    const std::size_t rdata = next + 10;
    if (rdata + rdlen > length) {
      break;
    }
    if (typ == 1 && rdlen == 4) {
      raw[next + 4] = static_cast<std::uint8_t>(ttl >> 24);
      raw[next + 5] = static_cast<std::uint8_t>(ttl >> 16);
      raw[next + 6] = static_cast<std::uint8_t>(ttl >> 8);
      raw[next + 7] = static_cast<std::uint8_t>(ttl);
      std::memcpy(raw + rdata, &addr_be, 4);
      ++patched;
    }
    off = rdata + rdlen;
  }
  return patched > 0;
}

}  // namespace route
}  // namespace pcli
