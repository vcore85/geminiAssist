#include "pcli/stack/netstack/sack.hpp"

#include "pcli/stack/netstack/seq.hpp"

namespace pcli {
namespace stack {
namespace netstack {
namespace {

bool Touch(std::uint32_t a0, std::uint32_t a1, std::uint32_t b0, std::uint32_t b1) {
  if (a1 == b0 || b1 == a0) {
    return true;
  }
  return SeqLt(a0, b1) && SeqLt(b0, a1);
}

void Cover(SackBlock* cur, const SackBlock& block) {
  if (SeqLt(block.start, cur->start)) {
    cur->start = block.start;
  }
  if (SeqLt(cur->end, block.end)) {
    cur->end = block.end;
  }
}

int InsertAt(const SackBlock* keep, int n, std::uint32_t start) {
  int at = n;
  for (int i = 0; i < n; ++i) {
    if (SeqLt(start, keep[i].start)) {
      at = i;
      break;
    }
  }
  return at;
}

}  // namespace

bool ScoreAdd(Scoreboard* sb, const SackIns& in) {
  if (sb == 0 || !SeqLt(in.start, in.end)) {
    return false;
  }
  SackBlock cur;
  cur.start = in.start;
  cur.end = in.end;
  cur.flags = in.flags;
  SackBlock keep[16];
  int n = 0;
  for (int i = 0; i < sb->count; ++i) {
    const SackBlock& block = sb->block[i];
    if (block.flags == in.flags && Touch(cur.start, cur.end, block.start, block.end)) {
      Cover(&cur, block);
    } else {
      if (n >= 16) {
        return false;
      }
      keep[n] = block;
      ++n;
    }
  }
  if (n >= 16) {
    return false;
  }
  const int at = InsertAt(keep, n, cur.start);
  for (int i = n; i > at; --i) {
    keep[i] = keep[i - 1];
  }
  keep[at] = cur;
  ++n;
  sb->count = n;
  for (int i = 0; i < n; ++i) {
    sb->block[i] = keep[i];
  }
  return true;
}

bool ScoreHasFlag(const Scoreboard* sb, std::uint8_t flag) {
  if (sb == 0 || flag == 0) {
    return false;
  }
  for (int i = 0; i < sb->count; ++i) {
    if ((sb->block[i].flags & flag) != 0) {
      return true;
    }
  }
  return false;
}

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
