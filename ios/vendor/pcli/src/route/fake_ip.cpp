#include "pcli/route/fake_ip.hpp"

#include "pcli/net/socket.hpp"

#include <cstring>

namespace pcli {
namespace route {
namespace {

std::uint32_t MaskOf(int prefix) {
  if (prefix <= 0) {
    return 0;
  }
  if (prefix >= 32) {
    return 0xffffffffu;
  }
  return 0xffffffffu << (32 - prefix);
}

bool ParseV4Cidr(const std::string& text, std::uint32_t* network, int* prefix) {
  const std::size_t slash = text.find('/');
  if (slash == std::string::npos || text.find(':') != std::string::npos) {
    return false;
  }
  const std::string ip = text.substr(0, slash);
  const std::string bits = text.substr(slash + 1);
  if (bits.empty() || bits.size() > 2) {
    return false;
  }
  int pref = 0;
  for (std::size_t i = 0; i < bits.size(); ++i) {
    if (bits[i] < '0' || bits[i] > '9') {
      return false;
    }
    pref = pref * 10 + (bits[i] - '0');
  }
  if (pref < 8 || pref > 24) {
    return false;
  }
  in_addr addr;
  if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
    return false;
  }
  const std::uint32_t host = ntohl(addr.s_addr);
  const std::uint32_t mask = MaskOf(pref);
  *prefix = pref;
  *network = host & mask;
  return true;
}

bool OctetOk(std::uint32_t host) {
  const unsigned oct = host & 0xffu;
  return oct != 0 && oct != 255;
}

std::string LowerHost(const std::string& in) {
  std::string out = in;
  for (std::size_t i = 0; i < out.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(out[i]);
    if (ch >= 'A' && ch <= 'Z') {
      out[i] = static_cast<char>(ch - 'A' + 'a');
    }
  }
  while (!out.empty() && out[out.size() - 1] == '.') {
    out.erase(out.size() - 1);
  }
  return out;
}

}  // namespace

FakeIpPool::Slot::Slot() : ip_host(0), real_be(0), tick(0) {}

FakeIpPool::FakeIpPool()
    : enabled_(false),
      ttl_(60),
      prefix_(15),
      network_(0xc6120000u),
      first_(0),
      last_(0),
      next_(0),
      tick_(0) {}

void FakeIpPool::ResetLocked() {
  enabled_ = false;
  ttl_ = 60;
  prefix_ = 15;
  network_ = 0xc6120000u;
  first_ = 0;
  last_ = 0;
  next_ = 0;
  tick_ = 0;
  range_text_.clear();
  slots_.clear();
  by_domain_.clear();
  by_ip_.clear();
}

void FakeIpPool::Reset() {
  std::lock_guard<std::mutex> lk(mu_);
  ResetLocked();
}

bool FakeIpPool::Configure(const std::string& cidr, unsigned ttl) {
  std::lock_guard<std::mutex> lk(mu_);
  ResetLocked();
  if (ttl < 1 || ttl > 86400) {
    return false;
  }
  std::uint32_t net = 0;
  int pref = 0;
  if (!ParseV4Cidr(cidr, &net, &pref)) {
    return false;
  }
  const std::uint32_t size = 1u << (32 - pref);
  if (size < 16) {
    return false;
  }
  ttl_ = ttl;
  prefix_ = pref;
  network_ = net;
  first_ = net + 1;
  last_ = net + size - 2;
  next_ = first_;
  range_text_ = cidr;
  enabled_ = true;
  return true;
}

bool FakeIpPool::Enabled() const {
  std::lock_guard<std::mutex> lk(mu_);
  return enabled_;
}

unsigned FakeIpPool::Ttl() const {
  std::lock_guard<std::mutex> lk(mu_);
  return ttl_;
}

int FakeIpPool::Prefix() const {
  std::lock_guard<std::mutex> lk(mu_);
  return prefix_;
}

void FakeIpPool::Flush() {
  std::lock_guard<std::mutex> lk(mu_);
  if (!enabled_) {
    return;
  }
  slots_.clear();
  by_domain_.clear();
  by_ip_.clear();
  next_ = first_;
  tick_ = 0;
}

bool FakeIpPool::Contains(std::uint32_t be_addr) const {
  std::lock_guard<std::mutex> lk(mu_);
  if (!enabled_ || be_addr == 0) {
    return false;
  }
  const std::uint32_t host = ntohl(be_addr);
  const std::uint32_t mask = MaskOf(prefix_);
  return (host & mask) == (network_ & mask);
}

std::uint32_t FakeIpPool::EvictOldest() {
  if (slots_.empty()) {
    return 0;
  }
  std::size_t victim = 0;
  for (std::size_t i = 1; i < slots_.size(); ++i) {
    if (slots_[i].tick < slots_[victim].tick) {
      victim = i;
    }
  }
  const std::uint32_t ip = slots_[victim].ip_host;
  by_domain_.erase(slots_[victim].domain);
  by_ip_.erase(ip);
  const std::size_t last = slots_.size() - 1;
  if (victim != last) {
    slots_[victim] = slots_[last];
    by_domain_[slots_[victim].domain] = victim;
    by_ip_[slots_[victim].ip_host] = victim;
  }
  slots_.pop_back();
  return ip;
}

std::uint32_t FakeIpPool::TakeFree() {
  if (!enabled_ || last_ < first_) {
    return 0;
  }
  const std::uint32_t span = last_ - first_ + 1;
  std::uint32_t ip = next_;
  for (std::uint32_t n = 0; n < span; ++n) {
    if (ip < first_ || ip > last_) {
      ip = first_;
    }
    if (OctetOk(ip) && by_ip_.find(ip) == by_ip_.end()) {
      next_ = ip + 1;
      if (next_ > last_) {
        next_ = first_;
      }
      return ip;
    }
    ++ip;
  }
  return 0;
}

std::uint32_t FakeIpPool::Alloc(const std::string& domain) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!enabled_) {
    return 0;
  }
  const std::string host = LowerHost(domain);
  if (host.empty()) {
    return 0;
  }
  const std::map<std::string, std::size_t>::iterator it = by_domain_.find(host);
  if (it != by_domain_.end()) {
    slots_[it->second].tick = ++tick_;
    return htonl(slots_[it->second].ip_host);
  }
  std::uint32_t ip = (slots_.size() >= kCap) ? EvictOldest() : TakeFree();
  if (ip == 0 && !slots_.empty()) {
    ip = EvictOldest();
  }
  if (ip == 0) {
    return 0;
  }
  Slot slot;
  slot.ip_host = ip;
  slot.domain = host;
  slot.tick = ++tick_;
  const std::size_t idx = slots_.size();
  slots_.push_back(slot);
  by_domain_[host] = idx;
  by_ip_[ip] = idx;
  return htonl(ip);
}

bool FakeIpPool::Find(std::uint32_t be_addr, std::string* out) const {
  std::lock_guard<std::mutex> lk(mu_);
  if (!enabled_ || be_addr == 0) {
    return false;
  }
  const std::map<std::uint32_t, std::size_t>::const_iterator it =
      by_ip_.find(ntohl(be_addr));
  if (it == by_ip_.end()) {
    return false;
  }
  if (out != 0) {
    *out = slots_[it->second].domain;
  }
  return true;
}

void FakeIpPool::RememberHostIp(const std::string& domain, std::uint32_t be_addr) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!enabled_ || be_addr == 0) {
    return;
  }
  const std::map<std::string, std::size_t>::iterator it =
      by_domain_.find(LowerHost(domain));
  if (it == by_domain_.end()) {
    return;
  }
  slots_[it->second].real_be = be_addr;
}

std::uint32_t FakeIpPool::LookupHostIp(const std::string& domain) const {
  std::lock_guard<std::mutex> lk(mu_);
  const std::map<std::string, std::size_t>::const_iterator it =
      by_domain_.find(LowerHost(domain));
  if (it == by_domain_.end()) {
    return 0;
  }
  return slots_[it->second].real_be;
}

void FakeIpPool::Swap(FakeIpPool* other) {
  if (other == 0 || other == this) {
    return;
  }
  std::lock(mu_, other->mu_);
  std::lock_guard<std::mutex> lk1(mu_, std::adopt_lock);
  std::lock_guard<std::mutex> lk2(other->mu_, std::adopt_lock);
  using std::swap;
  swap(enabled_, other->enabled_);
  swap(ttl_, other->ttl_);
  swap(prefix_, other->prefix_);
  swap(network_, other->network_);
  swap(first_, other->first_);
  swap(last_, other->last_);
  swap(next_, other->next_);
  swap(tick_, other->tick_);
  swap(range_text_, other->range_text_);
  swap(slots_, other->slots_);
  swap(by_domain_, other->by_domain_);
  swap(by_ip_, other->by_ip_);
}

bool IsDnsCanary(const std::string& host) {
  const std::string h = LowerHost(host);
  return h == "use-application-dns.net" || h == "_dns.resolver.arpa";
}

}  // namespace route
}  // namespace pcli
