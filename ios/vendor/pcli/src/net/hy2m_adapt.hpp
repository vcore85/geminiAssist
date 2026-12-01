#pragma once

#include "hy2m_alloc.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <system_error>
#include <thread>
#include <vector>

namespace pcli {
namespace hy2m {
/** owner 只提交值快照；generation 不复用，禁止控制线程接触 QUIC。 */
struct AdaptSample {
  std::uint64_t generation = 0;
  std::uint64_t at = 0;
  alloc::Client client;
  alloc::Row delivered{}, lost{}, inflight{}, rtt{};
};
/** 内部链接测试钩子；默认实现不收窄节点 ceil。不是配置接口。 */
std::uint64_t Hy2mAdaptEdgeLimit(std::uint64_t generation, std::uint32_t ip, std::uint64_t ceiling);
struct AdaptApplied {
  std::uint64_t generation = 0;
  unsigned owner = 0;
  alloc::Row nominal{}, pacing{}, delivered{};
};
void Hy2mAdaptObserve(const AdaptApplied& sample);
struct AdaptResult {
  std::uint64_t expires = 0;
  std::map<std::uint64_t, alloc::Row> rows;
};
/** 低频全局求解。短锁只交换不可变快照指针，求解与分配均在锁外。 */
class AdaptController {
 public:
  using Samples = std::vector<AdaptSample>;
  static std::uint64_t Now() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
  }
  explicit AdaptController(const alloc::Row& caps, int groups)
      : caps_(caps), groups_(groups) {
    // musl 默认线程栈约 128KiB，小于分配器工作区；只扩大这条服务端控制线程。
    pthread_attr_t attr;
    int error = ::pthread_attr_init(&attr);
    if (error != 0) throw std::system_error(error, std::generic_category());
    error = ::pthread_attr_setstacksize(&attr, 2u * 1024u * 1024u);
    if (error == 0) error = ::pthread_create(&thread_, &attr, ThreadMain, this);
    ::pthread_attr_destroy(&attr);
    if (error != 0) throw std::system_error(error, std::generic_category());
  }
  ~AdaptController() { Stop(); ::pthread_join(thread_, 0); }
  void Stop() {
    { std::lock_guard<std::mutex> lock(mutex_); stop_ = true; }
    cv_.notify_all();
  }
  std::uint64_t Generation() { return next_.fetch_add(1, std::memory_order_relaxed); }
  void Publish(unsigned owner, std::shared_ptr<const Samples> samples) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (owner < snapshots_.size()) snapshots_[owner] = std::move(samples);
  }
  std::shared_ptr<const AdaptResult> Read() {
    std::lock_guard<std::mutex> lock(mutex_);
    return result_;
  }
  /** 显式边上限注入（内部测试接口）；只限指定 HConn，不修改节点额度。 */
  void SetEdgeLimit(std::uint64_t generation, const alloc::Row& edge) {
    std::lock_guard<std::mutex> lock(mutex_);
    limits_[generation] = edge;
  }
 private:
  alloc::Row caps_;
  int groups_;
  std::mutex mutex_;
  std::condition_variable cv_;
  bool stop_ = false;
  std::atomic<std::uint64_t> next_{1};
  std::array<std::shared_ptr<const Samples>, 16> snapshots_{};
  std::shared_ptr<const AdaptResult> result_;
  std::map<std::uint64_t, alloc::Row> limits_;
  pthread_t thread_{};

  static void* ThreadMain(void* context) {
    static_cast<AdaptController*>(context)->Run();
    return 0;
  }

  void Run() {
    try {
      alloc::Allocator solver;
      for (;;) {
        std::array<std::shared_ptr<const Samples>, 16> snapshots;
        std::map<std::uint64_t, alloc::Row> limits;
        {
          std::unique_lock<std::mutex> lock(mutex_);
          if (cv_.wait_for(lock, std::chrono::milliseconds(200), [this] { return stop_; })) return;
          snapshots = snapshots_;
          limits = limits_;
        }
        alloc::Input input;
        input.groups = groups_;
        input.capacity = caps_;
        std::vector<std::uint64_t> ids;
        std::shared_ptr<AdaptResult> result(new AdaptResult());
        const std::uint64_t now = Now();
        result->expires = now + 1000000;
        for (const auto& owner : snapshots) {
          if (!owner) continue;
          for (const auto& sample : *owner) {
            if (sample.at + 1000000 <= now || input.clients == alloc::kClients) continue;
            alloc::Client client = sample.client;
            const auto limit = limits.find(sample.generation);
            if (limit != limits.end())
              for (int g = 0; g < groups_; ++g) client.edge[g] = std::min(client.edge[g], limit->second[g]);
            input.client[input.clients++] = client;
            ids.push_back(sample.generation);
            result->expires = std::min(result->expires, sample.at + 1000000);
          }
        }
        const auto solved = solver.Solve(input);
        if (solved.Ok())
          for (int c = 0; c < input.clients; ++c) result->rows[ids[c]] = solved.Value().x[c];
        {
          std::lock_guard<std::mutex> lock(mutex_);
          result_ = result;
          // 注入记录随过期/退出清理，不能跨重连继承。
          for (auto it = limits_.begin(); it != limits_.end(); ) {
            if (result->rows.count(it->first) == 0) it = limits_.erase(it);
            else ++it;
          }
        }
      }
    } catch (...) {
      // 失败时旧结果自然到期，owner 仅保留控制/恢复探测份额。
    }
  }
};
}  // namespace hy2m
}  // namespace pcli
