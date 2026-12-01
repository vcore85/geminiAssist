#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include "pcli/result.hpp"

namespace pcli {
namespace hy2m {
namespace alloc {

using Amount = std::uint64_t;
constexpr int kClients = 512;
constexpr int kGroups = 8;
using Row = std::array<Amount, kGroups>;

/** 同一整数单位的需求快照；edge=0 表示无路径/失效路径，access=0 表示禁止接入。
 * weight 必须为正，默认 1；minimum 是硬下限，不可行时返回错误，不偷偷降级。
 * spread=true 表示条带会话：在同等吞吐和公平水位解中优先把份额平分到可达组（仅作拆分偏好，
 * 组容量受限时仍可能不均）。
 */
struct Client {
  Amount demand = 0;
  Amount access = 0;
  Amount minimum = 0;
  Amount weight = 1;
  bool spread = false;
  Row edge{};
};

/** 节点额度须已扣控制池及其它保留量；同一节点的多个端口须先聚合。
 * 输入是全量替换快照，不锁定历史分配，旧分配可以完全重路由。
 */
struct Input {
  int clients = 0;
  int groups = 0;
  std::array<Client, kClients> client{};
  Row capacity{};
};

struct Output {
  std::array<Row, kClients> x{};
  Amount total = 0;
  Amount fair_level = 0;
  Amount minimum_level = 0;
};

/** 独立、无 I/O、无动态内存的低频分配器，实例不可并发调用。
 * 第一目标：满足 minimum 后最大化 sum(x)。第二目标：在等吞吐解中最小化
 * max_c ceil(sum_g x[c][g] / weight[c])，以整数二分求解。它只是加权 minimax，
 * 同等吞吐和最优最大水位内，再最大化按单连接可达上限截断的共同最低水位，
 * 避免独立瓶颈把最大水位固定后，另一节点的新连接在同分解中被饿死。
 * 不声称完整字典序 max-min 或比例公平；剩余同分解仍可能不均衡。
 * Edmonds-Karp 残量反向边允许撤回旧边分配，不是一遍贪心。
 * V=C+G+2，E=C*G+C+G；最多 130 次双阶段最大流，O(128*V*E^2)，
 * O(V+E) 固定工作区（约 169KiB），运行次数不随带宽单位线性增长。
 * capacity 总和超过 uint64 上限返回 value_too_large，不饱和截断总量。
 * owner 快照一致性、先减后增预留、补偿开销和路径速率应用均由调用方负责。
 */
class Allocator {
 public:
  Result<Output> Solve(const Input& input) {
    const std::error_code error = Validate(input);
    if (error) return Result<Output>(error);
    Amount high = 0;
    for (int c = 0; c < input.clients; ++c) {
      const Client& client = input.client[c];
      const Amount cap = std::min(client.demand, client.access);
      high = std::max(high, cap / client.weight + (cap % client.weight != 0));
    }
    Amount target = 0;
    if (!Run(input, high, &target))
      return Result<Output>(std::make_error_code(std::errc::no_space_on_device));
    Amount low = 0;
    while (low < high) {
      const Amount mid = low + (high - low) / 2;
      Amount achieved = 0;
      if (Run(input, mid, &achieved) && achieved == target) high = mid;
      else low = mid + 1;
    }
    const Amount minimum_level = Spread(input, low, target);
    Output out;
    out.total = target;
    out.fair_level = low;
    out.minimum_level = minimum_level;
    for (int c = 0; c < input.clients; ++c)
      for (int g = 0; g < input.groups; ++g)
        out.x[c][g] = edges_[links_[c][g] ^ 1].room;
    return Result<Output>(std::move(out));
  }

 private:
  static constexpr int kVertices = kClients + kGroups + 2;
  static constexpr int kEdges = 2 * (kClients * kGroups + kClients + kGroups);
  struct Edge {
    Amount room = 0;
    int to = 0;
    int next = -1;
  };
  std::array<Edge, kEdges> edges_{};
  std::array<int, kVertices> head_{};
  std::array<int, kVertices> parent_{};
  std::array<int, kVertices> queue_{};
  std::array<int, kClients> sources_{};
  std::array<std::array<int, kGroups>, kClients> links_{};
  int edge_count_ = 0;
  int sink_ = 0;

  static std::error_code Validate(const Input& input) {
    if (input.clients < 0 || input.clients > kClients ||
        input.groups < 0 || input.groups > kGroups)
      return std::make_error_code(std::errc::invalid_argument);
    Amount sum = 0;
    for (int g = 0; g < input.groups; ++g) {
      if (input.capacity[g] > std::numeric_limits<Amount>::max() - sum)
        return std::make_error_code(std::errc::value_too_large);
      sum += input.capacity[g];
    }
    Amount floors = 0;
    for (int c = 0; c < input.clients; ++c) {
      const Client& client = input.client[c];
      if (client.weight == 0 || client.minimum > std::min(client.demand, client.access))
        return std::make_error_code(std::errc::invalid_argument);
      if (client.minimum > sum - floors)
        return std::make_error_code(std::errc::no_space_on_device);
      floors += client.minimum;
    }
    return std::error_code();
  }

  int Add(int from, int to, Amount room) {
    const int index = edge_count_;
    edges_[edge_count_] = Edge{room, to, head_[from]};
    head_[from] = edge_count_++;
    edges_[edge_count_] = Edge{0, from, head_[to]};
    head_[to] = edge_count_++;
    return index;
  }

  /** BFS 最短增广路；反向边使受限连接能挤出可改走其它节点的连接。 */
  bool FindPath() {
    parent_.fill(-1);
    parent_[0] = -2;
    int begin = 0;
    int end = 0;
    queue_[end++] = 0;
    while (begin < end) {
      const int from = queue_[begin++];
      for (int e = head_[from]; e != -1; e = edges_[e].next) {
        const int to = edges_[e].to;
        if (edges_[e].room == 0 || parent_[to] != -1) continue;
        parent_[to] = e;
        if (to == sink_) return true;
        queue_[end++] = to;
      }
    }
    return false;
  }

  Amount Flow() {
    Amount total = 0;
    while (FindPath()) {
      Amount take = std::numeric_limits<Amount>::max();
      for (int v = sink_; v != 0; v = edges_[parent_[v] ^ 1].to)
        take = std::min(take, edges_[parent_[v]].room);
      for (int v = sink_; v != 0; v = edges_[parent_[v] ^ 1].to) {
        const int e = parent_[v];
        edges_[e].room -= take;
        edges_[e ^ 1].room += take;
      }
      total += take;
    }
    return total;
  }

  static Amount Limit(const Client& client, Amount level) {
    const Amount cap = std::min(client.demand, client.access);
    if (level > cap / client.weight) return cap;
    return std::min(cap, level * client.weight);
  }

  /** 在保持既定吞吐/最大水位时寻找可行最低水位，饱和的小需求不压低其它连接。 */
  Amount Spread(const Input& input, Amount maximum, Amount target) {
    Input fair = input;
    Amount low = 0, high = maximum;
    while (low < high) {
      const Amount gap = high - low;
      const Amount mid = low + gap / 2 + gap % 2;
      SetFloors(input, mid, &fair);
      Amount total = 0;
      if (!Validate(fair) && Run(fair, maximum, &total) && total == target) low = mid;
      else high = mid - 1;
    }
    SetFloors(input, low, &fair);
    Amount total = 0;
    Run(fair, maximum, &total);
    return low;
  }

  static void SetFloors(const Input& input, Amount level, Input* fair) {
    for (int c = 0; c < input.clients; ++c) {
      Client bounded = input.client[c];
      const Amount cap = std::min(bounded.demand, bounded.access);
      Amount reachable = 0;
      for (int g = 0; g < input.groups; ++g)
        reachable += std::min(cap - reachable,
                              std::min(bounded.edge[g], input.capacity[g]));
      bounded.access = reachable;
      fair->client[c].minimum = std::max(input.client[c].minimum, Limit(bounded, level));
    }
  }

  static Amount SpreadShare(const Input& input, const Client& client, Amount level) {
    if (!client.spread) return std::numeric_limits<Amount>::max();
    int reach = 0;
    for (int g = 0; g < input.groups; ++g) {
      if (client.edge[g] > 0 && input.capacity[g] > 0) ++reach;
    }
    if (reach == 0) return std::numeric_limits<Amount>::max();
    const Amount lim = Limit(client, level);
    const Amount r = static_cast<Amount>(reach);
    return lim / r + (lim % r != 0 ? 1 : 0);
  }

  void ExpandLinks(const Input& input, Amount level) {
    for (int c = 0; c < input.clients; ++c) {
      const Client& client = input.client[c];
      if (!client.spread) continue;
      const Amount share = SpreadShare(input, client, level);
      for (int g = 0; g < input.groups; ++g) {
        const Amount cap = std::min(client.edge[g], share);
        if (client.edge[g] > cap) edges_[links_[c][g]].room += client.edge[g] - cap;
      }
    }
  }

  /** 先求硬下限可行流，再分两阶段扩源边与条带上限求最大流；最终残量图等价，total/fair_level 不变。 */
  bool Run(const Input& input, Amount level, Amount* total) {
    head_.fill(-1);
    edge_count_ = 0;
    sink_ = input.clients + input.groups + 1;
    Amount floors = 0;
    for (int c = input.clients - 1; c >= 0; --c) {
      const Client& client = input.client[c];
      if (Limit(client, level) < client.minimum) return false;
      sources_[c] = Add(0, c + 1, client.minimum);
      floors += client.minimum;
      const Amount share = SpreadShare(input, client, level);
      for (int g = input.groups - 1; g >= 0; --g)
        links_[c][g] = Add(c + 1, input.clients + g + 1, std::min(client.edge[g], share));
    }
    for (int g = 0; g < input.groups; ++g)
      Add(input.clients + g + 1, sink_, input.capacity[g]);
    Amount got = Flow();
    bool expanded = false;
    if (got < floors) {
      ExpandLinks(input, level);
      expanded = true;
      got += Flow();
    }
    if (got != floors) return false;
    for (int c = 0; c < input.clients; ++c)
      edges_[sources_[c]].room += Limit(input.client[c], level) - input.client[c].minimum;
    got += Flow();
    if (!expanded) {
      ExpandLinks(input, level);
      got += Flow();
    }
    *total = got;
    return true;
  }
};

}  // namespace alloc
}  // namespace hy2m
}  // namespace pcli
