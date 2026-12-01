/* 路径亲和选路、跳口间隔、探路错峰。C/C++ 共用，便于单测。 */
#ifndef PCLI_HY2M_AFF_H
#define PCLI_HY2M_AFF_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SplitMix64 低 32 位；同一 (path, salt) 稳定，不同流打散。 */
static inline uint32_t hy2m_aff_mix32(uint64_t x) {
  x ^= x >> 30;
  x *= 0xbf58476d1ce4e5b9ull;
  x ^= x >> 27;
  x *= 0x94d049bb133111ebull;
  x ^= x >> 31;
  return (uint32_t)x;
}

/* Hub：load 优先，同负载用 mix 打散。 */
static inline int hy2m_aff_better_hub(int load, uint32_t mix, int best_load, uint32_t best_mix) {
  return load < best_load || (load == best_load && mix < best_mix);
}

/* 客户端：load → 更大 cwin → mix。 */
static inline int hy2m_aff_better_client(int load, uint64_t cwin, uint32_t mix, int best_load,
                                         uint64_t best_cwin, uint32_t best_mix) {
  return load < best_load || (load == best_load && cwin > best_cwin) ||
         (load == best_load && cwin == best_cwin && mix < best_mix);
}

/* 跳口间隔：base × [0.8, 1.2]，rnd401 ∈ [0, 400]。 */
static inline uint64_t hy2m_hop_gap_us(uint64_t base_us, uint64_t rnd401) {
  if (base_us == 0) {
    return 0;
  }
  if (rnd401 > 400) {
    rnd401 = 400;
  }
  return base_us * (800ull + rnd401) / 1000ull;
}

/*
 * 模拟一次「补一口」选路：paths 个口，loads[i] 为本连接已钉流数（含闲流）。
 * 选中后 loads[best]++。返回路径下标，无候选返回 -1。
 */
static inline int hy2m_aff_pick_one(int* loads, const uint64_t* path_ids, int paths, uint64_t salt) {
  int best = -1;
  int best_load = 0;
  uint32_t best_mix = 0;
  int i;
  if (loads == 0 || path_ids == 0 || paths < 1) {
    return -1;
  }
  for (i = 0; i < paths; ++i) {
    const uint32_t mix = hy2m_aff_mix32(path_ids[i] ^ salt);
    if (best < 0 || hy2m_aff_better_hub(loads[i], mix, best_load, best_mix)) {
      best = i;
      best_load = loads[i];
      best_mix = mix;
    }
  }
  if (best >= 0) {
    loads[best] += 1;
  }
  return best;
}

/* 次级口探路间隔 [25ms, 60ms]；整批队尾 2s。 */
enum {
  HY2M_PROBE_GAP_MIN_US = 25000,
  HY2M_PROBE_GAP_MAX_US = 60000
};
#define HY2M_PROBE_TAIL_US 2000000ull

/* rnd 映射到 [min, max] 闭区间；min>=max 时返回 min。 */
static inline uint64_t hy2m_probe_gap_us(uint32_t rnd, uint64_t min_us, uint64_t max_us) {
  uint32_t span;
  if (min_us >= max_us) {
    return min_us;
  }
  span = (uint32_t)(max_us - min_us + 1ull);
  if (span == 0) {
    return min_us;
  }
  return min_us + (uint64_t)(rnd % span);
}

/* 剩余 remaining 口（含当前）要落在 budget 内时，把 gap 收短。 */
static inline uint64_t hy2m_probe_fit_gap_us(uint64_t gap_us, int remaining, uint64_t budget_us) {
  uint64_t cap;
  if (remaining <= 0) {
    return gap_us;
  }
  cap = budget_us / (uint64_t)remaining;
  if (cap < 1ull) {
    cap = 1ull;
  }
  if (gap_us > cap) {
    return cap;
  }
  return gap_us;
}

/* 迟到重排：原间隔已达 min 则保留，否则用新随机间隔。 */
static inline uint64_t hy2m_probe_rebase_gap_us(uint64_t old_gap_us, uint64_t fresh_gap_us,
                                                uint64_t min_us) {
  if (old_gap_us >= min_us) {
    return old_gap_us;
  }
  return fresh_gap_us;
}

struct hy2m_probe_arm {
  uint64_t cursor_us;
  uint64_t t0_us;
  uint64_t tail_us;
  int n;
  const uint32_t* rnd;
  uint64_t* out;
};

/* 给 n 个新口写截止时间：从 cursor 起累加间隔，整批相对 t0 不超过 tail。返回最后截止。 */
static inline uint64_t hy2m_probe_arm_batch(const struct hy2m_probe_arm* a) {
  int i;
  uint64_t cursor;
  if (a == 0 || a->n < 1 || a->rnd == 0 || a->out == 0) {
    return a == 0 ? 0 : a->cursor_us;
  }
  cursor = a->cursor_us;
  for (i = 0; i < a->n; ++i) {
    uint64_t end = a->t0_us + a->tail_us;
    uint64_t budget = end > cursor ? end - cursor : 1ull;
    uint64_t gap = hy2m_probe_gap_us(a->rnd[i], HY2M_PROBE_GAP_MIN_US, HY2M_PROBE_GAP_MAX_US);
    gap = hy2m_probe_fit_gap_us(gap, a->n - i, budget);
    if (gap < 1ull) {
      gap = 1ull;
    }
    cursor += gap;
    a->out[i] = cursor;
  }
  return cursor;
}

struct hy2m_probe_rebase {
  uint64_t now_us;
  int due_n;
  const uint8_t* keep;
  const uint64_t* old_at;
  uint64_t* out_at;
  const uint32_t* rnd;
};

/* 已到期口：keep[i]!=0 维持原截止，其余从 now 起按间隔重排。 */
static inline void hy2m_probe_rebase_due(const struct hy2m_probe_rebase* a) {
  int i;
  int remain;
  uint64_t cursor;
  if (a == 0 || a->due_n < 1 || a->keep == 0 || a->old_at == 0 || a->out_at == 0) {
    return;
  }
  remain = 0;
  for (i = 0; i < a->due_n; ++i) {
    a->out_at[i] = a->old_at[i];
    if (a->keep[i] == 0) {
      remain++;
    }
  }
  if (remain == 0) {
    return;
  }
  cursor = a->now_us;
  for (i = 0; i < a->due_n; ++i) {
    uint64_t old_gap;
    uint64_t fresh;
    uint64_t end;
    uint64_t budget;
    uint64_t gap;
    if (a->keep[i] != 0) {
      continue;
    }
    old_gap = 0;
    if (i > 0 && a->old_at[i] > a->old_at[i - 1]) {
      old_gap = a->old_at[i] - a->old_at[i - 1];
    }
    fresh = (a->rnd != 0) ? hy2m_probe_gap_us(a->rnd[i], HY2M_PROBE_GAP_MIN_US, HY2M_PROBE_GAP_MAX_US)
                          : (uint64_t)HY2M_PROBE_GAP_MIN_US;
    end = a->now_us + (uint64_t)HY2M_PROBE_TAIL_US;
    budget = end > cursor ? end - cursor : 1ull;
    gap = hy2m_probe_rebase_gap_us(old_gap, fresh, (uint64_t)HY2M_PROBE_GAP_MIN_US);
    gap = hy2m_probe_fit_gap_us(gap, remain, budget);
    if (gap < 1ull) {
      gap = 1ull;
    }
    cursor += gap;
    a->out_at[i] = cursor;
    remain--;
  }
}

/* 在若干候选目的口中选当前绑定数最少的中继。binds[i] 为候选 i 所属中继的现有绑定数；
 * 同绑定数用 rnd[i] 打散（较小者胜），再退到较小下标。n<1 或 binds 为空时返回 -1。 */
static inline int hy2m_pick_least_relay(const int* binds, const uint32_t* rnd, int n) {
  int best = -1;
  int best_load = 0;
  uint32_t best_rnd = 0;
  int i;
  if (binds == 0 || n < 1) {
    return -1;
  }
  for (i = 0; i < n; ++i) {
    uint32_t r = (rnd != 0) ? rnd[i] : (uint32_t)i;
    if (best < 0 || binds[i] < best_load || (binds[i] == best_load && r < best_rnd)) {
      best = i;
      best_load = binds[i];
      best_rnd = r;
    }
  }
  return best;
}

#ifdef __cplusplus
}
#endif

#endif /* PCLI_HY2M_AFF_H */
