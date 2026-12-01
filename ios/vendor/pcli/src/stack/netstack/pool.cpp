#include "pool.hpp"

#include <cstdio>
#include <cstring>
#include <new>

namespace pcli {
namespace stack {
namespace netstack {
namespace detail {
namespace {

/// 取块方式：普通（留组帧+入场预留）、组帧（全可用）、入场（只留组帧）。
enum PutMode { kPutNormal, kPutFrame, kPutAdmit };

struct Put {
  const std::uint8_t* data;
  std::uint32_t n;
  PutMode mode;
};

void Link(Pool* pool, int* head, int* tail, int id) {
  pool->blk[id].next = -1;
  pool->blk[id].off = 0;
  pool->blk[id].len = 0;
  if (*head < 0) {
    *head = id;
    *tail = id;
    return;
  }
  pool->blk[*tail].next = id;
  *tail = id;
}

std::uint32_t PutBytes(ByteQ* q, Pool* pool, const Put& in) {
  if (q == 0 || pool == 0 || in.data == 0 || in.n == 0) {
    return 0;
  }
  std::uint32_t done = 0;
  while (done < in.n) {
    if (q->tail >= 0) {
      Blk& tail = pool->blk[q->tail];
      const std::uint32_t room = kBlockBytes - static_cast<std::uint32_t>(tail.off + tail.len);
      if (room > 0) {
        std::uint32_t m = in.n - done;
        if (m > room) {
          m = room;
        }
        std::memcpy(pool->At(q->tail) + tail.off + tail.len, in.data + done, m);
        tail.len = static_cast<std::uint16_t>(tail.len + m);
        q->size += m;
        done += m;
        continue;
      }
    }
    const int id = in.mode == kPutAdmit ? pool->AllocAdmit() : pool->Alloc(in.mode == kPutFrame);
    if (id < 0) {
      break;
    }
    Link(pool, &q->head, &q->tail, id);
  }
  return done;
}

void TouchPages(std::uint8_t* mem, std::uint32_t n) {
  volatile std::uint8_t* page = mem;
  for (std::uint32_t off = 0; off < n; off += kBlockBytes) {
    page[off] = 0;
  }
}

}  // namespace

Pool::Pool()
    : mem(0),
      blk(0),
      scratch(0),
      free_head(-1),
      free_n(0),
      nblocks(0),
      pool_bytes(0),
      conn_cap(0),
      rcv_init(0),
      tx_hold(0),
      admit(0) {}

Pool::~Pool() { Close(); }

bool Pool::Open(std::uint32_t want_pool, std::uint32_t want_conn) {
  Close();
  PoolBudget budget;
  if (!FitBudget(want_pool, want_conn, &budget)) {
    return false;
  }
  mem = new (std::nothrow) std::uint8_t[budget.pool_bytes];
  blk = new (std::nothrow) Blk[static_cast<std::size_t>(budget.blocks)];
  scratch = new (std::nothrow) std::uint8_t[kScratchBytes * 2u];
  if (mem == 0 || blk == 0 || scratch == 0) {
    Close();
    return false;
  }
  // 启动时写过每一页。这块板过度分配，malloc 成功不等于有物理页。
  TouchPages(mem, budget.pool_bytes);
  nblocks = budget.blocks;
  pool_bytes = budget.pool_bytes;
  conn_cap = budget.conn_bytes;
  rcv_init = budget.rcv_init;
  tx_hold = budget.tx_hold;
  admit = budget.admit;
  free_n = nblocks;
  free_head = 0;
  for (int i = 0; i < nblocks; ++i) {
    blk[i].next = i + 1;
    blk[i].off = 0;
    blk[i].len = 0;
  }
  blk[nblocks - 1].next = -1;
  return true;
}

void Pool::Close() {
  delete[] mem;
  delete[] blk;
  delete[] scratch;
  mem = 0;
  blk = 0;
  scratch = 0;
  free_head = -1;
  free_n = 0;
  nblocks = 0;
  pool_bytes = 0;
  conn_cap = 0;
  rcv_init = 0;
  tx_hold = 0;
  admit = 0;
}

int Pool::Take(int keep) {
  if (mem == 0 || free_head < 0 || keep < 0) {
    return -1;
  }
  if (free_n <= keep) {
    return -1;
  }
  const int id = free_head;
  free_head = blk[id].next;
  blk[id].next = -1;
  blk[id].off = 0;
  blk[id].len = 0;
  --free_n;
  return id;
}

int Pool::Alloc(bool frame) {
  if (frame) {
    return Take(0);
  }
  return Take(tx_hold + admit);
}

int Pool::AllocAdmit() { return Take(tx_hold); }

void Pool::Free(int id) {
  if (mem == 0 || id < 0 || id >= nblocks) {
    return;
  }
  blk[id].next = free_head;
  blk[id].off = 0;
  blk[id].len = 0;
  free_head = id;
  ++free_n;
}

std::uint8_t* Pool::At(int id) {
  return mem + static_cast<std::size_t>(id) * kBlockBytes;
}

const std::uint8_t* Pool::Read(int id) const {
  return mem + static_cast<std::size_t>(id) * kBlockBytes;
}

ByteQ::ByteQ() : head(-1), tail(-1), size(0) {}

void ByteQ::Clear(Pool* pool) {
  if (pool == 0) {
    Reset();
    return;
  }
  Drop(pool, size, 0);
}

std::uint32_t ByteQ::Append(Pool* pool, const std::uint8_t* data, std::uint32_t n) {
  Put in;
  in.data = data;
  in.n = n;
  in.mode = kPutNormal;
  return PutBytes(this, pool, in);
}

std::uint32_t ByteQ::AppendFrame(Pool* pool, const std::uint8_t* data, std::uint32_t n) {
  Put in;
  in.data = data;
  in.n = n;
  in.mode = kPutFrame;
  return PutBytes(this, pool, in);
}

std::uint32_t ByteQ::AppendAdmit(Pool* pool, const std::uint8_t* data, std::uint32_t n) {
  Put in;
  in.data = data;
  in.n = n;
  in.mode = kPutAdmit;
  return PutBytes(this, pool, in);
}

void ByteQ::Drop(Pool* pool, std::uint32_t n, Recycle* back) {
  if (pool == 0 || n == 0 || head < 0) {
    return;
  }
  if (n > size) {
    n = size;
  }
  while (n > 0 && head >= 0) {
    Blk& cur = pool->blk[head];
    if (n < cur.len) {
      cur.off = static_cast<std::uint16_t>(cur.off + n);
      cur.len = static_cast<std::uint16_t>(cur.len - n);
      size -= n;
      return;
    }
    n -= cur.len;
    size -= cur.len;
    const int id = head;
    head = cur.next;
    if (back != 0 && back->head != 0 && back->tail != 0 && back->bytes != 0 &&
        (back->cap == 0 ||
         static_cast<std::uint64_t>(size) + back->other + *back->bytes + kBlockBytes <=
             back->cap)) {
      Link(pool, back->head, back->tail, id);
      *back->bytes += kBlockBytes;
    } else {
      pool->Free(id);
    }
  }
  if (head < 0) {
    tail = -1;
    size = 0;
  }
}

void ByteQ::CopyTo(const Pool* pool, std::uint32_t off, Dest dst) const {
  if (pool == 0 || dst.p == 0 || dst.n == 0 || head < 0) {
    return;
  }
  int id = head;
  std::uint32_t pos = 0;
  std::uint32_t filled = 0;
  while (id >= 0 && filled < dst.n) {
    const Blk& cur = pool->blk[id];
    const std::uint32_t end = pos + cur.len;
    if (off < end) {
      const std::uint32_t into = off > pos ? off - pos : 0;
      std::uint32_t m = dst.n - filled;
      const std::uint32_t avail = cur.len - into;
      if (m > avail) {
        m = avail;
      }
      std::memcpy(dst.p + filled, pool->Read(id) + cur.off + into, m);
      filled += m;
      off = end;
    }
    pos = end;
    id = cur.next;
  }
}

const std::uint8_t* ByteQ::Span(Pool* pool, std::uint32_t off, std::uint32_t n) const {
  if (pool == 0 || n == 0 || off > size || n > size - off || n > kScratchBytes) {
    return 0;
  }
  int id = head;
  std::uint32_t pos = 0;
  while (id >= 0) {
    const Blk& cur = pool->blk[id];
    const std::uint32_t end = pos + cur.len;
    if (off < end) {
      const std::uint32_t into = off - pos;
      if (cur.len - into >= n) {
        return pool->Read(id) + cur.off + into;
      }
      Dest dst;
      dst.p = pool->scratch + kScratchBytes;
      dst.n = n;
      std::uint32_t filled = 0;
      int cur_id = id;
      std::uint32_t cur_off = off;
      std::uint32_t cur_pos = pos;
      while (cur_id >= 0 && filled < n) {
        const Blk& b = pool->blk[cur_id];
        const std::uint32_t b_end = cur_pos + b.len;
        if (cur_off < b_end) {
          const std::uint32_t b_into = cur_off > cur_pos ? cur_off - cur_pos : 0;
          std::uint32_t m = n - filled;
          const std::uint32_t avail = b.len - b_into;
          if (m > avail) {
            m = avail;
          }
          std::memcpy(dst.p + filled, pool->Read(cur_id) + b.off + b_into, m);
          filled += m;
          cur_off = b_end;
        }
        cur_pos = b_end;
        cur_id = b.next;
      }
      return dst.p;
    }
    pos = end;
    id = cur.next;
  }
  return 0;
}

std::uint32_t ByteQ::TailRoom(const Pool* pool) const {
  if (pool == 0 || tail < 0) {
    return 0;
  }
  const Blk& cur = pool->blk[tail];
  return kBlockBytes - static_cast<std::uint32_t>(cur.off + cur.len);
}

void ByteQ::Head(const Pool* pool, const std::uint8_t** p, std::uint32_t* n) const {
  if (p == 0 || n == 0) {
    return;
  }
  *p = 0;
  *n = 0;
  if (pool == 0 || head < 0) {
    return;
  }
  const Blk& cur = pool->blk[head];
  if (cur.len == 0) {
    return;
  }
  *p = pool->Read(head) + cur.off;
  *n = cur.len;
}

void ByteQ::CollectSend(const Pool* pool, std::uint32_t off, std::uint32_t n,
                        SendSlab* out) const {
  if (out == 0) {
    return;
  }
  out->count = 0;
  out->total = 0;
  if (pool == 0 || n == 0 || off >= size) {
    return;
  }
  if (n > size - off) {
    n = size - off;
  }
  std::uint32_t pos = 0;
  int id = head;
  while (id >= 0 && out->total < n && out->count < SendSlab::kMax) {
    const Blk& cur = pool->blk[id];
    const std::uint32_t end = pos + cur.len;
    if (off < end) {
      const std::uint32_t into = off > pos ? off - pos : 0;
      std::uint32_t take = n - out->total;
      const std::uint32_t avail = cur.len - into;
      if (take > avail) {
        take = avail;
      }
      if (take > 0) {
        out->ptrs[out->count] = pool->Read(id) + cur.off + into;
        out->lens[out->count] = take;
        ++out->count;
        out->total += take;
      }
    }
    pos = end;
    id = cur.next;
  }
}

void ByteQ::PrepareRead(Pool* pool, std::uint32_t max_bytes, bool admit, ReadSlab* slab) {
  if (slab == 0) {
    return;
  }
  slab->count = 0;
  if (pool == 0 || max_bytes == 0) {
    return;
  }
  std::uint32_t cap = 0;
  if (tail >= 0) {
    const Blk& t = pool->blk[tail];
    const std::uint32_t room = kBlockBytes - static_cast<std::uint32_t>(t.off + t.len);
    if (room > 0) {
      const std::uint32_t take = room < max_bytes ? room : max_bytes;
      slab->ptrs[0] = pool->At(tail) + t.off + t.len;
      slab->lens[0] = take;
      slab->ids[0] = -1;
      slab->count = 1;
      cap += take;
    }
  }
  while (cap < max_bytes && slab->count < ReadSlab::kMax) {
    const int id = admit ? pool->AllocAdmit() : pool->Alloc(false);
    if (id < 0) {
      break;
    }
    const std::uint32_t need = max_bytes - cap;
    const std::uint32_t take = need < kBlockBytes ? need : kBlockBytes;
    const int idx = slab->count++;
    slab->ptrs[idx] = pool->At(id);
    slab->lens[idx] = take;
    slab->ids[idx] = id;
    cap += take;
  }
}

void ByteQ::CommitRead(Pool* pool, const ReadSlab& slab, std::uint32_t got) {
  if (pool == 0) {
    return;
  }
  std::uint32_t rem = got;
  for (int i = 0; i < slab.count; ++i) {
    const std::uint32_t cap = static_cast<std::uint32_t>(slab.lens[i]);
    const std::uint32_t take = rem < cap ? rem : cap;
    if (slab.ids[i] < 0) {
      if (take > 0 && tail >= 0) {
        pool->blk[tail].len = static_cast<std::uint16_t>(pool->blk[tail].len + take);
        size += take;
        rem -= take;
      }
      continue;
    }
    if (take > 0) {
      Link(pool, &head, &tail, slab.ids[i]);
      pool->blk[slab.ids[i]].len = static_cast<std::uint16_t>(take);
      size += take;
      rem -= take;
    } else {
      pool->Free(slab.ids[i]);
    }
  }
}

void ByteQ::PushBlock(Pool* pool, int id) {
  if (pool == 0 || id < 0) {
    return;
  }
  Link(pool, &head, &tail, id);
}

void ByteQ::WriteTail(Pool* pool, const std::uint8_t* data, std::uint32_t n) {
  if (pool == 0 || data == 0 || n == 0 || tail < 0) {
    return;
  }
  Blk& cur = pool->blk[tail];
  std::memcpy(pool->At(tail) + cur.off + cur.len, data, n);
  cur.len = static_cast<std::uint16_t>(cur.len + n);
  size += n;
}

void ByteQ::Take(Pool* pool, ByteQ* src) {
  if (pool == 0 || src == 0 || src->size == 0 || src->head < 0) {
    return;
  }
  if (head < 0) {
    head = src->head;
    tail = src->tail;
    size = src->size;
    src->Reset();
    return;
  }
  pool->blk[tail].next = src->head;
  tail = src->tail;
  size += src->size;
  src->Reset();
}

namespace {

bool FillPattern(ByteQ* q, Pool* pool, std::uint32_t n, std::uint8_t mark) {
  const std::uint32_t before = q->Size();
  std::uint8_t raw[256];
  std::memset(raw, mark, sizeof(raw));
  std::uint32_t left = n;
  while (left > 0) {
    std::uint32_t m = left;
    if (m > sizeof(raw)) {
      m = static_cast<std::uint32_t>(sizeof(raw));
    }
    if (q->Append(pool, raw, m) != m) {
      return false;
    }
    left -= m;
  }
  return q->Size() == before + n;
}

bool SpanMatches(Pool* pool, ByteQ* q) {
  const std::uint8_t* p = q->Span(pool, 4050, 100);
  if (p == 0) {
    return false;
  }
  for (int i = 0; i < 100; ++i) {
    if (p[i] != 0x5a) {
      return false;
    }
  }
  return true;
}

}  // namespace

bool PoolAccountOk() {
  Pool pool;
  // 用最小池验证记账。默认 32MB 只在真正打开 netstack 时分配。
  if (!pool.Open(kPoolMinBytes, kDefaultConnBytes) || pool.free_n != pool.nblocks) {
    return false;
  }
  if (pool.nblocks != 512 || pool.conn_cap != kDefaultConnBytes ||
      pool.rcv_init != kRcvInitBytes || pool.tx_hold != static_cast<int>(kTxHoldBlocks) ||
      pool.admit != 64) {
    return false;
  }
  const int all = pool.free_n;
  ByteQ q;
  if (!FillPattern(&q, &pool, 100, 0x11) || pool.free_n != all - 1) {
    return false;
  }
  if (!FillPattern(&q, &pool, 5000, 0x5a) || q.Size() != 5100 || pool.free_n != all - 2) {
    return false;
  }
  if (!SpanMatches(&pool, &q)) {
    return false;
  }
  q.Drop(&pool, 100, 0);
  if (q.Size() != 5000 || pool.free_n != all - 2) {
    return false;
  }
  q.Clear(&pool);
  if (q.Size() != 0 || pool.free_n != all) {
    return false;
  }
  std::uint8_t block[4096];
  std::memset(block, 0x22, sizeof(block));
  int got = 0;
  while (q.Append(&pool, block, sizeof(block)) == sizeof(block)) {
    ++got;
    if (got > all) {
      q.Clear(&pool);
      return false;
    }
  }
  if (pool.free_n != pool.tx_hold + pool.admit || q.Append(&pool, block, 1) != 0) {
    q.Clear(&pool);
    return false;
  }
  ByteQ frame;
  std::uint8_t ack[40];
  std::memset(ack, 0x33, sizeof(ack));
  if (frame.AppendFrame(&pool, ack, sizeof(ack)) != sizeof(ack)) {
    q.Clear(&pool);
    return false;
  }
  frame.Clear(&pool);
  q.Clear(&pool);
  return pool.free_n == all;
}

}  // namespace detail

const char* BudgetRangeText() {
  return "netstack pool must be 2m..128m and conn 4k..8m";
}

PoolBudget::PoolBudget()
    : pool_bytes(0), conn_bytes(0), rcv_init(0), blocks(0), tx_hold(0), admit(0) {}

namespace {

std::uint32_t AlignDown(std::uint32_t n) {
  return n / kBlockBytes * kBlockBytes;
}

bool Digits(const std::string& text, std::size_t* i, std::uint64_t* v) {
  if (i == 0 || v == 0 || *i >= text.size()) {
    return false;
  }
  if (text[*i] < '0' || text[*i] > '9') {
    return false;
  }
  *v = 0;
  while (*i < text.size() && text[*i] >= '0' && text[*i] <= '9') {
    const std::uint64_t digit = static_cast<std::uint64_t>(text[*i] - '0');
    if (*v > (0xffffffffull - digit) / 10ull) {
      return false;
    }
    *v = *v * 10ull + digit;
    *i += 1;
  }
  return true;
}

}  // namespace

bool ParseByteSize(const std::string& text, std::uint32_t* out) {
  if (out == 0 || text.empty()) {
    return false;
  }
  std::size_t i = 0;
  std::uint64_t v = 0;
  if (!Digits(text, &i, &v) || v == 0) {
    return false;
  }
  std::uint64_t mul = 1;
  if (i < text.size()) {
    char suffix = text[i];
    if (suffix >= 'A' && suffix <= 'Z') {
      suffix = static_cast<char>(suffix - 'A' + 'a');
    }
    if (suffix == 'k') {
      mul = 1024ull;
    } else if (suffix == 'm') {
      mul = 1024ull * 1024ull;
    } else {
      return false;
    }
    i += 1;
    if (i < text.size() && (text[i] == 'b' || text[i] == 'B')) {
      i += 1;
    }
    if (i != text.size()) {
      return false;
    }
  }
  if (v > 0xffffffffull / mul) {
    return false;
  }
  v *= mul;
  if (v == 0 || v > 0xffffffffull) {
    return false;
  }
  *out = static_cast<std::uint32_t>(v);
  return true;
}

bool FitBudget(std::uint32_t pool_bytes, std::uint32_t conn_bytes, PoolBudget* out) {
  if (out == 0) {
    return false;
  }
  if (pool_bytes == 0) {
    pool_bytes = kDefaultPoolBytes;
  } else {
    pool_bytes = AlignDown(pool_bytes);
  }
  if (conn_bytes == 0) {
    conn_bytes = kDefaultConnBytes;
  } else {
    conn_bytes = AlignDown(conn_bytes);
  }
  if (pool_bytes < kPoolMinBytes || pool_bytes > kPoolMaxBytes) {
    return false;
  }
  if (conn_bytes < kConnMinBytes || conn_bytes > kConnMaxBytes) {
    return false;
  }
  const std::uint32_t wire = (65535u << 7) / kBlockBytes * kBlockBytes;
  if (conn_bytes > wire) {
    conn_bytes = wire;
  }
  const int blocks = static_cast<int>(pool_bytes / kBlockBytes);
  const int tx_hold = static_cast<int>(kTxHoldBlocks);
  if (blocks <= tx_hold) {
    return false;
  }
  const int data = blocks - tx_hold;
  int admit = static_cast<int>(kAdmitBytes / kBlockBytes);
  if (admit > data / 4) {
    admit = data / 4;
  }
  if (admit < 0) {
    admit = 0;
  }
  if (conn_bytes > static_cast<std::uint32_t>(data) * kBlockBytes) {
    return false;
  }
  std::uint32_t init = kRcvInitBytes;
  if (init > conn_bytes) {
    init = conn_bytes;
  }
  out->pool_bytes = pool_bytes;
  out->conn_bytes = conn_bytes;
  out->rcv_init = init;
  out->blocks = blocks;
  out->tx_hold = tx_hold;
  out->admit = admit;
  return true;
}

void FormatByteSize(std::uint32_t n, char* dst, std::size_t cap) {
  if (dst == 0 || cap == 0) {
    return;
  }
  if (n % (1024u * 1024u) == 0) {
    std::snprintf(dst, cap, "%um", n / (1024u * 1024u));
    return;
  }
  if (n % 1024u == 0) {
    std::snprintf(dst, cap, "%uk", n / 1024u);
    return;
  }
  std::snprintf(dst, cap, "%u", n);
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
