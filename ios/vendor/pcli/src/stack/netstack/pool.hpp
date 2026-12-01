#pragma once

#include "pcli/stack/netstack/budget.hpp"

#include <cstdint>

namespace pcli {
namespace stack {
namespace netstack {

/// 初始慢启动阈值仍按窗口缩放 7 的旧上限，不跟着缓冲一起改小。
const std::uint32_t kInitSsthresh = 65535u << 7;

namespace detail {

struct Dest {
  std::uint8_t* p;
  std::uint32_t n;
  Dest() : p(0), n(0) {}
};

/// 释放块时交回这条预留链，而不是全局空闲表。
struct Recycle {
  int* head;
  int* tail;
  std::uint32_t* bytes;
  std::uint32_t other;
  std::uint32_t cap;
  Recycle() : head(0), tail(0), bytes(0), other(0), cap(0) {}
};

struct Blk {
  int next;
  std::uint16_t off;
  std::uint16_t len;
  Blk() : next(-1), off(0), len(0) {}
};

/// 固定块池。耗尽时分配失败，热路径不再向系统要内存。
struct Pool {
  std::uint8_t* mem;
  Blk* blk;
  std::uint8_t* scratch;
  int free_head;
  int free_n;
  int nblocks;
  std::uint32_t pool_bytes;
  std::uint32_t conn_cap;
  std::uint32_t rcv_init;
  int tx_hold;
  int admit;
  Pool();
  ~Pool();
  /// 两个参数为 0 时用默认 8MB 和 256KB。
  bool Open(std::uint32_t pool_bytes, std::uint32_t conn_bytes);
  void Close();
  /// frame 为真时可以动用留给组帧的那一段。否则要留下组帧和入场预留。
  int Alloc(bool frame);
  /// 新连接的初始窗口可以动用入场预留，仍不能动组帧预留。
  int AllocAdmit();
  void Free(int id);
  std::uint8_t* At(int id);
  const std::uint8_t* Read(int id) const;

 private:
  int Take(int keep);
  Pool(const Pool&);
  Pool& operator=(const Pool&);
};

/// 分散零拷贝读切片（用于直连 readv 直接写入 ByteQ 块）。
struct ReadSlab {
  static const int kMax = 16;
  std::uint8_t* ptrs[kMax];
  std::size_t lens[kMax];
  int ids[kMax];  ///< -1 表示复用现有 tail 块尾余空间。
  int count;
  ReadSlab() : count(0) {}
};

/// 分散零拷贝发切片（用于 writev / sendmsg 直接读 ByteQ 块）。
struct SendSlab {
  static const int kMax = 24;
  const std::uint8_t* ptrs[kMax];
  std::size_t lens[kMax];
  int count;
  std::uint32_t total;
  SendSlab() : count(0), total(0) {}
};

/// 按块串起来的字节队列。只在头上丢、在尾上加。
struct ByteQ {
  int head;
  int tail;
  std::uint32_t size;
  ByteQ();
  bool Empty() const { return size == 0; }
  std::uint32_t Size() const { return size; }
  bool One() const { return head >= 0 && head == tail; }
  void Reset() {
    head = -1;
    tail = -1;
    size = 0;
  }
  void Clear(Pool* pool);
  std::uint32_t Append(Pool* pool, const std::uint8_t* data, std::uint32_t n);
  std::uint32_t AppendFrame(Pool* pool, const std::uint8_t* data, std::uint32_t n);
  /// 可动用入场预留（不动组帧预留），只给下行保底用。
  std::uint32_t AppendAdmit(Pool* pool, const std::uint8_t* data, std::uint32_t n);
  /// back 非空时，空出来的整块回到预留链。
  void Drop(Pool* pool, std::uint32_t n, Recycle* back);
  void CopyTo(const Pool* pool, std::uint32_t off, Dest dst) const;
  /// 落在一块里就直接返回指针，否则拷进池的上半草稿。
  const std::uint8_t* Span(Pool* pool, std::uint32_t off, std::uint32_t n) const;
  std::uint32_t TailRoom(const Pool* pool) const;
  void Head(const Pool* pool, const std::uint8_t** p, std::uint32_t* n) const;
  /// 从 off 起收集最多 SendSlab::kMax 个只读块切片，总字节不超过 n。
  void CollectSend(const Pool* pool, std::uint32_t off, std::uint32_t n, SendSlab* out) const;
  /// 预留最多 ReadSlab::kMax 个可写块切片（总计不超过 max_bytes），供 readv 直接读入。
  void PrepareRead(Pool* pool, std::uint32_t max_bytes, bool admit, ReadSlab* slab);
  /// 提交 readv 实际读到的 got 字节，释放多余预分配块。
  void CommitRead(Pool* pool, const ReadSlab& slab, std::uint32_t got);
  void PushBlock(Pool* pool, int id);
  void WriteTail(Pool* pool, const std::uint8_t* data, std::uint32_t n);
  void Take(Pool* pool, ByteQ* src);
  ByteQ(ByteQ&& other) noexcept;
  ByteQ& operator=(ByteQ&& other) noexcept;

 private:
  ByteQ(const ByteQ&);
  ByteQ& operator=(const ByteQ&);
};

inline ByteQ::ByteQ(ByteQ&& other) noexcept : head(other.head), tail(other.tail), size(other.size) {
  other.Reset();
}

inline ByteQ& ByteQ::operator=(ByteQ&& other) noexcept {
  if (this != &other) {
    head = other.head;
    tail = other.tail;
    size = other.size;
    other.Reset();
  }
  return *this;
}

bool PoolAccountOk();

}  // namespace detail
}  // namespace netstack
}  // namespace stack
}  // namespace pcli
