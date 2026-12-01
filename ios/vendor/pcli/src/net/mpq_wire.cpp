#include "pcli/net/mpq.hpp"

#include <openssl/rand.h>
#include <time.h>

#include <cstring>
#include <new>

#include "pcli/crypto/blake2b.hpp"

namespace pcli {
namespace mpq {

const char kAlpn[] = "pcli-mpq/1";
const char kAlpnH3[] = "h3";

namespace {

/// 每线程缓存 256 字节盐，避免逐包 RAND_bytes 和多 worker 共享游标竞争。
bool TakeSalt(std::uint8_t out[kObfsSalt]) {
  static thread_local std::uint8_t pool[4096];
  static thread_local std::size_t at = sizeof(pool);
  if (at + kObfsSalt > sizeof(pool)) {
    if (RAND_bytes(pool, static_cast<int>(sizeof(pool))) != 1) {
      return false;
    }
    at = 0;
  }
  std::memcpy(out, pool + at, kObfsSalt);
  at += kObfsSalt;
  return true;
}

/// key = BLAKE2b-256(psk ‖ salt)，载荷按 32 字节循环异或（支持原地或融合拷贝）。
bool XorCopyWithKey(const std::string& psk, const std::uint8_t* salt,
                    const std::uint8_t* in, std::uint8_t* out, std::size_t n) {
  std::uint8_t mat[kObfsMax + kObfsSalt];
  std::uint8_t key[32];
  if (psk.size() < kObfsMin || psk.size() > kObfsMax) {
    return false;
  }
  std::memcpy(mat, psk.data(), psk.size());
  std::memcpy(mat + psk.size(), salt, kObfsSalt);
  if (!crypto::Blake2b256(mat, psk.size() + kObfsSalt, key)) {
    return false;
  }
  std::uint64_t kw[4];
  std::memcpy(kw, key, sizeof(kw));
  std::size_t i = 0;
  for (; i + 32 <= n; i += 32) {
    std::uint64_t v0, v1, v2, v3;
    std::memcpy(&v0, in + i, 8);
    std::memcpy(&v1, in + i + 8, 8);
    std::memcpy(&v2, in + i + 16, 8);
    std::memcpy(&v3, in + i + 24, 8);
    v0 ^= kw[0];
    v1 ^= kw[1];
    v2 ^= kw[2];
    v3 ^= kw[3];
    std::memcpy(out + i, &v0, 8);
    std::memcpy(out + i + 8, &v1, 8);
    std::memcpy(out + i + 16, &v2, 8);
    std::memcpy(out + i + 24, &v3, 8);
  }
  for (; i + 8 <= n; i += 8) {
    std::uint64_t v;
    std::memcpy(&v, in + i, 8);
    v ^= kw[(i >> 3) & 3];
    std::memcpy(out + i, &v, 8);
  }
  for (; i < n; ++i) {
    out[i] = static_cast<std::uint8_t>(in[i] ^ key[i % 32]);
  }
  return true;
}

}  // namespace

std::size_t ObfsWrap(const std::string& psk, const std::uint8_t* in, std::size_t n,
                     std::uint8_t* out, std::size_t cap) {
  if (n == 0 || cap < kObfsSalt || n > cap - kObfsSalt || psk.size() < kObfsMin ||
      psk.size() > kObfsMax || !TakeSalt(out)) {
    return 0;
  }
  return XorCopyWithKey(psk, out, in, out + kObfsSalt, n) ? n + kObfsSalt : 0;
}

std::size_t ObfsUnwrap(const std::string& psk, std::uint8_t* buf, std::size_t n) {
  if (n <= kObfsSalt || !XorCopyWithKey(psk, buf, buf + kObfsSalt, buf + kObfsSalt, n - kObfsSalt)) {
    return 0;
  }
  return n - kObfsSalt;
}

bool PutCtl(std::uint8_t type, const std::string& body, std::string* out) {
  if (body.size() > kCtlMax) {
    return false;
  }
  out->push_back(static_cast<char>(type));
  out->push_back(static_cast<char>((body.size() >> 8) & 0xff));
  out->push_back(static_cast<char>(body.size() & 0xff));
  out->append(body);
  return true;
}

int TakeCtl(std::string* buf, CtlMsg* out) {
  if (buf->size() < 3) {
    return 0;
  }
  const std::size_t len = (static_cast<std::size_t>(static_cast<std::uint8_t>((*buf)[1])) << 8) |
                          static_cast<std::uint8_t>((*buf)[2]);
  if (len > kCtlMax) {
    return -1;
  }
  if (buf->size() < 3 + len) {
    return 0;
  }
  out->type = static_cast<std::uint8_t>((*buf)[0]);
  out->body.assign(*buf, 3, len);
  buf->erase(0, 3 + len);
  return 1;
}

std::string ChanBytes(std::uint16_t chan) {
  std::string s(2, '\0');
  s[0] = static_cast<char>(chan >> 8);
  s[1] = static_cast<char>(chan & 0xff);
  return s;
}

bool ChanOf(const std::string& body, std::uint16_t* chan) {
  if (body.size() < 2) {
    return false;
  }
  *chan = static_cast<std::uint16_t>((static_cast<std::uint8_t>(body[0]) << 8) |
                                     static_cast<std::uint8_t>(body[1]));
  return true;
}

void PutDgHdr(std::uint8_t* out, std::uint16_t chan, std::uint32_t seq) {
  out[0] = static_cast<std::uint8_t>(chan >> 8);
  out[1] = static_cast<std::uint8_t>(chan);
  out[2] = static_cast<std::uint8_t>(seq >> 24);
  out[3] = static_cast<std::uint8_t>(seq >> 16);
  out[4] = static_cast<std::uint8_t>(seq >> 8);
  out[5] = static_cast<std::uint8_t>(seq);
}

bool GetDgHdr(const std::uint8_t* in, std::size_t n, std::uint16_t* chan, std::uint32_t* seq) {
  if (n < kDgHdr) {
    return false;
  }
  *chan = static_cast<std::uint16_t>((in[0] << 8) | in[1]);
  *seq = (static_cast<std::uint32_t>(in[2]) << 24) | (static_cast<std::uint32_t>(in[3]) << 16) |
         (static_cast<std::uint32_t>(in[4]) << 8) | in[5];
  return true;
}

std::uint64_t NowNs() {
  timespec ts;
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec);
}

std::uint64_t NowUs() {
  timespec ts;
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  // picoquic 把 0 当成「未设置」，从 1 秒起算。
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec) / 1000ull + 1000000ull;
}

ByteQ::ByteQ(int cap)
    : slots_(0), ord_(0), free_(0), cap_(0), n_(0), nfree_(0), head_(0) {
  if (cap < 1) {
    return;
  }
  slots_ = new Slot[static_cast<std::size_t>(cap)];
  ord_ = new int[static_cast<std::size_t>(cap)];
  free_ = new int[static_cast<std::size_t>(cap)];
  cap_ = cap;
  nfree_ = cap;
  for (int i = 0; i < cap; ++i) {
    free_[i] = i;
  }
}

ByteQ::~ByteQ() {
  delete[] slots_;
  delete[] ord_;
  delete[] free_;
}

void ByteQ::Clear() {
  n_ = 0;
  nfree_ = cap_;
  head_ = 0;
  for (int i = 0; i < cap_; ++i) {
    free_[i] = i;
  }
}

bool ByteQ::Push(const std::uint8_t* p, std::size_t n) { return PushHdr(p, n, 0, 0); }

bool ByteQ::PushHdr(const std::uint8_t* hdr, std::size_t hn, const std::uint8_t* body,
                    std::size_t bn) {
  if (n_ >= cap_ || hn > kBuf || bn > kBuf - hn || (hn > 0 && hdr == 0) ||
      (bn > 0 && body == 0)) {
    return false;
  }
  const int id = free_[--nfree_];
  slots_[id].n = static_cast<std::uint16_t>(hn + bn);
  if (hn > 0) {
    std::memcpy(slots_[id].b, hdr, hn);
  }
  if (bn > 0) {
    std::memcpy(slots_[id].b + hn, body, bn);
  }
  ord_[OrdAt(n_)] = id;
  ++n_;
  return true;
}

const std::uint8_t* ByteQ::At(int i) const {
  if (i < 0 || i >= n_) {
    return 0;
  }
  return slots_[ord_[OrdAt(i)]].b;
}

std::size_t ByteQ::LenAt(int i) const {
  if (i < 0 || i >= n_) {
    return 0;
  }
  return slots_[ord_[OrdAt(i)]].n;
}

void ByteQ::Erase(int i) {
  if (i < 0 || i >= n_) {
    return;
  }
  free_[nfree_++] = ord_[OrdAt(i)];
  if (i == 0) {
    head_ = (head_ + 1) % cap_;
    --n_;
    return;
  }
  if (i + 1 == n_) {
    --n_;
    return;
  }
  for (int k = i - 1; k >= 0; --k) {
    ord_[OrdAt(k + 1)] = ord_[OrdAt(k)];
  }
  head_ = (head_ + 1) % cap_;
  --n_;
}

Reorder::Reorder(std::uint32_t hold_us)
    : hold_us_(hold_us),
      started_(false),
      next_(0),
      count_(0),
      min_t_in_(0),
      min_seq_(0),
      have_ahead_(false) {}

void Reorder::RefreshMin() {
  have_ahead_ = false;
  min_t_in_ = ~0ull;
  if (count_ == 0 || !slots_) {
    return;
  }
  for (int i = 0; i < kWindow; ++i) {
    if (slots_[i].used && slots_[i].t_in < min_t_in_) {
      min_t_in_ = slots_[i].t_in;
    }
  }
  for (int i = 1; i < kWindow; ++i) {
    const std::uint32_t seq = next_ + static_cast<std::uint32_t>(i);
    const Slot& s = slots_[seq % kWindow];
    if (s.used && s.seq == seq) {
      min_seq_ = seq;
      have_ahead_ = true;
      break;
    }
  }
}

void Reorder::NoteInsert(std::uint32_t seq, std::uint64_t t_in) {
  if (count_ == 1) {
    min_t_in_ = t_in;
    have_ahead_ = false;
  } else if (t_in < min_t_in_) {
    min_t_in_ = t_in;
  }
  const std::int32_t d = static_cast<std::int32_t>(seq - next_);
  if (d > 0 && d < kWindow) {
    if (!have_ahead_ || static_cast<std::int32_t>(seq - min_seq_) < 0) {
      min_seq_ = seq;
      have_ahead_ = true;
    }
  }
}

void Reorder::Emit(Slot* s, Sink* sink) {
  sink->Deliver(s->len == 0 ? 0 : s->data, s->len);
  ++stats_.delivered;
  s->used = false;
  s->len = 0;
  --count_;
}

void Reorder::FlushRun(Sink* sink) {
  bool did = false;
  while (count_ > 0) {
    Slot* s = &slots_[next_ % kWindow];
    if (!s->used || s->seq != next_) {
      break;
    }
    Emit(s, sink);
    ++next_;
    did = true;
  }
  if (!did) {
    return;
  }
  if (count_ == 0) {
    have_ahead_ = false;
    return;
  }
  RefreshMin();
}

/// 放弃 next_ 处的空洞，跳到缓冲里最小的 seq，再交付连续的一段。
bool Reorder::SkipToOldest(Sink* sink) {
  if (count_ == 0) {
    return false;
  }
  std::int32_t d = have_ahead_ ? static_cast<std::int32_t>(min_seq_ - next_) : 0;
  if (!have_ahead_ || d <= 0 || d >= kWindow) {
    RefreshMin();
    d = have_ahead_ ? static_cast<std::int32_t>(min_seq_ - next_) : 0;
    if (!have_ahead_ || d <= 0 || d >= kWindow) {
      return false;
    }
  }
  stats_.skipped += static_cast<std::uint64_t>(d);
  next_ = min_seq_;
  FlushRun(sink);
  return true;
}

void Reorder::NotePath(std::uint64_t path, std::uint32_t seq, std::uint64_t now_us) {
  PathSeq* slot = 0;
  PathSeq* oldest = &paths_[0];
  for (int i = 0; i < kPaths; ++i) {
    PathSeq& p = paths_[i];
    if (p.used && p.id == path) {
      slot = &p;
      break;
    }
    if (!p.used || p.last_us < oldest->last_us) {
      oldest = &p;
    }
  }
  if (slot == 0) {
    slot = oldest;
    slot->used = true;
    slot->id = path;
    slot->max_seq = seq;
  } else if (static_cast<std::int32_t>(seq - slot->max_seq) > 0) {
    slot->max_seq = seq;
  }
  slot->last_us = now_us;
}

/// 最近 1s 有包的每条路径（至少 2 条活跃）都越过了 next_：那个包不会再来了。
bool Reorder::HoleLost(std::uint64_t now_us) const {
  const std::uint64_t kActiveUs = 1000000;
  int active = 0;
  for (int i = 0; i < kPaths; ++i) {
    const PathSeq& p = paths_[i];
    if (!p.used || now_us > p.last_us + kActiveUs) {
      continue;
    }
    ++active;
    if (static_cast<std::int32_t>(p.max_seq - next_) <= 0) {
      return false;
    }
  }
  return active >= 2;
}

void Reorder::SkipLost(std::uint64_t now_us, Sink* sink) {
  while (count_ > 0 && HoleLost(now_us)) {
    ++stats_.skipped;
    ++next_;
    FlushRun(sink);
  }
}

void Reorder::Push(const Pkt& pkt, std::uint64_t now_us, Sink* sink) {
  if (!started_) {
    started_ = true;
    next_ = pkt.seq;
  }
  NotePath(pkt.path, pkt.seq, now_us);
  std::int32_t d = static_cast<std::int32_t>(pkt.seq - next_);
  if (hold_us_ == 0 || d < 0) {
    if (d < 0) {
      ++stats_.late;
    } else {
      next_ = pkt.seq + 1;
    }
    sink->Deliver(pkt.data, pkt.len);
    ++stats_.delivered;
    return;
  }
  while (static_cast<std::int32_t>(pkt.seq - next_) >= kWindow) {
    if (count_ == 0 || !SkipToOldest(sink)) {
      stats_.skipped += pkt.seq - next_;
      next_ = pkt.seq;
      RefreshMin();
      break;
    }
  }
  d = static_cast<std::int32_t>(pkt.seq - next_);
  if (d == 0) {
    sink->Deliver(pkt.data, pkt.len);
    ++stats_.delivered;
    ++next_;
    FlushRun(sink);
    SkipLost(now_us, sink);
    return;
  }
  if (!slots_) {
    slots_.reset(new (std::nothrow) Slot[kWindow]);
    if (!slots_) {
      sink->Deliver(pkt.data, pkt.len);
      ++stats_.delivered;
      return;
    }
  }
  Slot* s = &slots_[pkt.seq % kWindow];
  if (s->used) {
    ++stats_.dup;
    return;
  }
  if (pkt.len > sizeof(s->data)) {
    sink->Deliver(pkt.data, pkt.len);
    ++stats_.delivered;
    return;
  }
  s->used = true;
  s->seq = pkt.seq;
  s->t_in = now_us;
  s->len = static_cast<std::uint16_t>(pkt.len);
  if (pkt.len > 0) {
    std::memcpy(s->data, pkt.data, pkt.len);
  }
  ++count_;
  NoteInsert(pkt.seq, now_us);
  if (pkt.seq != next_) {
    ++stats_.held;
  }
  FlushRun(sink);
  SkipLost(now_us, sink);
}

void Reorder::Expire(std::uint64_t now_us, Sink* sink) {
  SkipLost(now_us, sink);
  while (count_ > 0) {
    const std::int64_t w = WaitUs(now_us);
    const std::uint64_t before = stats_.skipped;
    if (w > 0 || !SkipToOldest(sink)) {
      return;
    }
    stats_.timeout += stats_.skipped - before;
  }
}

std::int64_t Reorder::WaitUs(std::uint64_t now_us) const {
  if (count_ == 0) {
    return -1;
  }
  const std::uint64_t due = min_t_in_ + hold_us_;
  return due <= now_us ? 0 : static_cast<std::int64_t>(due - now_us);
}

}  // namespace mpq
}  // namespace pcli
