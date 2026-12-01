#include "hy2m_io.hpp"

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <limits>
#include <map>
#include <mutex>
#include <new>
#include <utility>

#include <asio/error.hpp>
#include <asio/executor_work_guard.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/post.hpp>
#include <asio/posix/stream_descriptor.hpp>
#include <asio/signal_set.hpp>
#include <asio/steady_timer.hpp>
#include <asio/system_error.hpp>

namespace pcli {
namespace hy2m {
namespace {

/// 每方向最多一个未完成 wait；Asio 在调用 handler 前释放操作内存，
/// 因此重新武装可复用同一块存储，包括连续就绪的 level-trigger fd。
/// 存储容量在编译时检查，不为逐次就绪分配堆内存。
struct OperationStorage {
  alignas(std::max_align_t) unsigned char bytes[512];
  bool used = false;
};

template <class T>
class OperationAllocator {
 public:
  typedef T value_type;

  explicit OperationAllocator(OperationStorage* storage) noexcept : storage_(storage) {}
  template <class U>
  OperationAllocator(const OperationAllocator<U>& other) noexcept : storage_(other.storage_) {}

  T* allocate(std::size_t count) {
    static_assert(sizeof(T) <= sizeof(OperationStorage::bytes), "Asio wait operation exceeds reserved storage");
    static_assert(alignof(T) <= alignof(OperationStorage), "Asio wait operation needs greater alignment");
    if (count != 1 || storage_->used) {
      throw std::bad_alloc();
    }
    storage_->used = true;
    return reinterpret_cast<T*>(storage_->bytes);
  }

  void deallocate(T*, std::size_t) noexcept { storage_->used = false; }

  template <class U>
  bool operator==(const OperationAllocator<U>& other) const noexcept { return storage_ == other.storage_; }
  template <class U>
  bool operator!=(const OperationAllocator<U>& other) const noexcept { return !(*this == other); }

 private:
  template <class U> friend class OperationAllocator;
  OperationStorage* storage_;
};

}  // namespace

struct IoLoop::Impl {
  struct WatchState;

  struct WaitHandler {
    typedef OperationAllocator<unsigned char> allocator_type;
    std::shared_ptr<WatchState> watch;
    std::uint64_t generation;
    unsigned direction;

    allocator_type get_allocator() const noexcept;
    void operator()(const asio::error_code& error) const;
  };

  struct WatchState : std::enable_shared_from_this<WatchState> {
    Impl* loop;
    /// 存储寿命覆盖 descriptor 及所有尚未交付的 completion。
    OperationStorage storage[2];
    asio::posix::stream_descriptor descriptor;
    IoCallback callback = nullptr;
    void* context = nullptr;
    std::uint64_t generation = 1;
    short events = 0;
    bool active = true;
    bool pending[2] = {false, false};

    WatchState(Impl* owner, int fd, asio::error_code& error)
        : loop(owner), descriptor(owner->io) {
      descriptor.assign(fd, error);
    }

    ~WatchState() {
      // 包括异常路径在内，此包装器都不拥有调用方的 fd。
      if (descriptor.is_open()) {
        descriptor.release();
      }
    }

    void Retire() {
      active = false;
      callback = nullptr;
      context = nullptr;
      ++generation;
      // 调用方关闭/复用 fd 前先注销并取消；active 同时屏蔽
      // 已经排入队列、但还没有交付的成功 completion。
      if (descriptor.is_open()) {
        descriptor.release();
      }
    }

    void Arm() {
      if (!active || loop->stopped.load(std::memory_order_acquire)) {
        return;
      }
      for (unsigned direction = 0; direction != 2; ++direction) {
        const short event = direction == 0 ? POLLIN : POLLOUT;
        if (!(events & event) || pending[direction]) {
          continue;
        }
        pending[direction] = true;
        try {
          descriptor.async_wait(direction == 0 ? asio::posix::stream_descriptor::wait_read
                                               : asio::posix::stream_descriptor::wait_write,
                                WaitHandler{shared_from_this(), generation, direction});
        } catch (...) {
          pending[direction] = false;
          throw;
        }
      }
    }
  };

  struct ResolveState {
    std::unique_ptr<asio::ip::tcp::resolver> resolver;
    IoResolveCallback callback;
    void* context;
    std::uint64_t generation;
    bool active = true;

    ResolveState(IoResolveCallback cb, void* ctx, std::uint64_t gen)
        : callback(cb), context(ctx), generation(gen) {}

    void Retire() {
      active = false;
      callback = nullptr;
      context = nullptr;
      ++generation;
      // 析构 resolver 同样取消查询，且不会为新 cancel token 分配内存。
      resolver.reset();
    }
  };

  struct TimerHandler {
    typedef OperationAllocator<unsigned char> allocator_type;
    Impl* loop;
    std::uint64_t generation;

    allocator_type get_allocator() const noexcept { return allocator_type(&loop->timer_storage); }

    void operator()(const asio::error_code& error) const {
      loop->timer_pending = false;
      loop->timer_cancelled = false;
      if (loop->stopped.load(std::memory_order_acquire)) {
        return;
      }
      if (!error && loop->timer_active && generation == loop->timer_generation) {
        const IoCallback callback = loop->timer_callback;
        void* const context = loop->timer_context;
        loop->timer_active = false;
        loop->timer_callback = nullptr;
        loop->timer_context = nullptr;
        callback(context, 0);
      }
      // 旧 generation 不调用退休上下文；反复 Timer() 重置时，
      // 仍只允许一条 wait 占用操作存储。
      loop->ArmTimer();
    }
  };

  // io_context 在 timer 析构之后才销毁排队操作；
  // 定时器操作存储必须同时覆盖 timer 与 context 的寿命。
  OperationStorage timer_storage;
  asio::io_context io;
  asio::executor_work_guard<asio::io_context::executor_type> work;
  asio::steady_timer timer;
  std::map<int, std::shared_ptr<WatchState>> watches;
  std::map<void*, std::shared_ptr<ResolveState>> resolves;
  std::size_t resolve_pending = 0;
  std::uint64_t resolve_generation = 0;
  std::atomic<bool> stopped{false};
  std::mutex stop_mutex;
  asio::steady_timer::time_point timer_due;
  IoCallback timer_callback = nullptr;
  void* timer_context = nullptr;
  std::uint64_t timer_generation = 0;
  bool timer_active = false;
  bool timer_pending = false;
  bool timer_cancelled = false;

  Impl() : work(asio::make_work_guard(io)), timer(io) {}

  ~Impl() {
    Stop();
    for (auto& entry : watches) {
      entry.second->Retire();
    }
    for (auto& entry : resolves) {
      entry.second->Retire();
    }
  }

  bool Prepare() {
    // Stop 与 restart 串行，避免 run 开始前丢失停止通知。
    std::lock_guard<std::mutex> lock(stop_mutex);
    if (stopped.load(std::memory_order_acquire)) {
      return false;
    }
    if (io.stopped()) {
      io.restart();
    }
    return true;
  }

  void Stop() {
    std::lock_guard<std::mutex> lock(stop_mutex);
    stopped.store(true, std::memory_order_release);
    io.stop();
  }

  void CompleteResolve(const std::shared_ptr<ResolveState>& query, std::uint64_t generation,
                       std::uint32_t address, const std::error_code& error) {
    --resolve_pending;
    if (!query->active || generation != query->generation) {
      return;
    }
    const auto found = resolves.find(query->context);
    if (found == resolves.end() || found->second.get() != query.get() ||
        found->second->generation != generation) {
      return;
    }
    const IoResolveCallback callback = query->callback;
    void* const context = query->context;
    query->active = false;
    query->callback = nullptr;
    query->context = nullptr;
    resolves.erase(found);
    if (!stopped.load(std::memory_order_acquire)) {
      callback(context, address, error);
    }
  }

  void ArmTimer() {
    if (!timer_active || timer_pending || stopped.load(std::memory_order_acquire)) {
      return;
    }
    timer.expires_at(timer_due);
    timer_pending = true;
    try {
      timer.async_wait(TimerHandler{this, timer_generation});
    } catch (...) {
      timer_pending = false;
      throw;
    }
  }

  void CancelTimerWait() {
    if (timer_pending && !timer_cancelled) {
      timer_cancelled = true;
      asio::error_code ignored;
      timer.cancel(ignored);
    }
  }
};

IoLoop::Impl::WaitHandler::allocator_type IoLoop::Impl::WaitHandler::get_allocator() const noexcept {
  return allocator_type(&watch->storage[direction]);
}

void IoLoop::Impl::WaitHandler::operator()(const asio::error_code& error) const {
  watch->pending[direction] = false;
  if (!watch->active || watch->loop->stopped.load(std::memory_order_acquire)) {
    return;
  }
  const short event = direction == 0 ? POLLIN : POLLOUT;
  if (generation == watch->generation && (watch->events & event) &&
      error != asio::error::operation_aborted) {
    const IoCallback callback = watch->callback;
    void* const context = watch->context;
    callback(context, error ? POLLERR : event);
  }
  // 回调可以注销、更换上下文或修改兴趣；共享所有权只保活
  // 已退休的 watch 存储，不保活已经撤销的回调上下文。
  watch->Arm();
}

IoLoop::IoLoop() : impl_(new Impl) {}
IoLoop::~IoLoop() = default;

bool IoLoop::Watch(int fd, short events, IoCallback callback, void* context) {
  if (fd < 0 || !callback || !(events & (POLLIN | POLLOUT)) ||
      (events & ~(POLLIN | POLLOUT)) || impl_->stopped.load(std::memory_order_acquire)) {
    return false;
  }
  auto found = impl_->watches.find(fd);
  try {
    if (found == impl_->watches.end()) {
      asio::error_code error;
      auto watch = std::make_shared<Impl::WatchState>(impl_.get(), fd, error);
      if (error) {
        return false;
      }
      found = impl_->watches.emplace(fd, std::move(watch)).first;
    }
    const auto& watch = found->second;
    if (watch->callback != callback || watch->context != context) {
      ++watch->generation;
      watch->events = events;
      watch->callback = callback;
      watch->context = context;
      // 旧 completion 交付前不能复用操作存储；
      // generation 同时屏蔽 cancel 前已排队的成功 completion。
      asio::error_code ignored;
      watch->descriptor.cancel(ignored);
    } else if (watch->events != events) {
      // 同一回调与上下文仅切换 POLLIN/POLLOUT 时，避免 cancel() 连带打断未变化方向：
      // 已移除方向若后续触发，WaitHandler 检查 watch->events 会静默忽略且不再重挂。
      watch->events = events;
    }
    watch->Arm();
    return true;
  } catch (const std::bad_alloc&) {
    Unwatch(fd);
    return false;
  } catch (const asio::system_error&) {
    Unwatch(fd);
    return false;
  }
}

void IoLoop::Unwatch(int fd) {
  const auto found = impl_->watches.find(fd);
  if (found == impl_->watches.end()) {
    return;
  }
  found->second->Retire();
  impl_->watches.erase(found);
}

bool IoLoop::Resolve4(const std::string& host, IoResolveCallback callback, void* context) {
  if (!callback || host.empty() || impl_->stopped.load(std::memory_order_acquire) ||
      impl_->resolve_pending >= 256 || impl_->resolves.find(context) != impl_->resolves.end()) {
    return false;
  }
  bool reserved = false;
  try {
    auto query = std::make_shared<Impl::ResolveState>(callback, context, ++impl_->resolve_generation);
    impl_->resolves.emplace(context, query);
    ++impl_->resolve_pending;
    reserved = true;
    const std::uint64_t generation = query->generation;
    Impl* const loop = impl_.get();
    in_addr numeric;
    if (::inet_pton(AF_INET, host.c_str(), &numeric) == 1) {
      // 即使数字地址也异步交付，以保持相同的取消和生命周期语义。
      asio::post(impl_->io, [loop, query, generation, numeric]() {
        loop->CompleteResolve(query, generation, numeric.s_addr, std::error_code());
      });
    } else {
      // 仅真正的域名查询创建 resolver；Asio 每个 io_context 懒建一个
      // DNS 辅助线程，不在 QUIC owner 上调用阻塞 getaddrinfo。
      query->resolver.reset(new asio::ip::tcp::resolver(impl_->io));
      query->resolver->async_resolve(
          asio::ip::tcp::v4(), host, "",
          [loop, query, generation](const asio::error_code& error,
                                    const asio::ip::tcp::resolver::results_type& results) {
            std::uint32_t address = 0;
            asio::error_code result_error = error;
            if (!result_error) {
              bool found = false;
              for (const auto& result : results) {
                const auto ip = result.endpoint().address();
                if (ip.is_v4()) {
                  address = htonl(ip.to_v4().to_uint());
                  found = true;
                  break;
                }
              }
              if (!found) {
                result_error = asio::error::host_not_found;
              }
            }
            loop->CompleteResolve(query, generation, address, result_error);
          });
    }
    return true;
  } catch (const std::bad_alloc&) {
    CancelResolve(context);
  } catch (const asio::system_error&) {
    CancelResolve(context);
  }
  if (reserved) {
    --impl_->resolve_pending;
  }
  return false;
}

void IoLoop::CancelResolve(void* context) {
  const auto found = impl_->resolves.find(context);
  if (found == impl_->resolves.end()) {
    return;
  }
  found->second->Retire();
  impl_->resolves.erase(found);
  // 直到旧 completion 回收才释放容量，防止取消/重提绕过队列上限。
}

void IoLoop::Timer(std::uint64_t delay_us, IoCallback callback, void* context) {
  if (impl_->stopped.load(std::memory_order_acquire)) {
    return;
  }
  if (!callback) {
    impl_->timer_active = false;
    impl_->timer_callback = nullptr;
    impl_->timer_context = nullptr;
    ++impl_->timer_generation;
    impl_->CancelTimerWait();
    return;
  }
  const auto now = asio::steady_timer::clock_type::now();
  const auto remaining = asio::steady_timer::time_point::max() - now;
  const auto max_us = std::chrono::duration_cast<std::chrono::microseconds>(remaining).count();
  // 转换成时钟 duration 前饱和过大的相对延迟。
  const auto due = delay_us >= static_cast<std::uint64_t>(max_us)
                       ? asio::steady_timer::time_point::max()
                       : now + std::chrono::microseconds(static_cast<std::int64_t>(delay_us));
  if (impl_->timer_active && impl_->timer_callback == callback && impl_->timer_context == context &&
      impl_->timer_due <= due) {
    return;
  }
  impl_->timer_active = true;
  impl_->timer_due = due;
  impl_->timer_callback = callback;
  impl_->timer_context = context;
  ++impl_->timer_generation;
  impl_->CancelTimerWait();
  impl_->ArmTimer();
}

void IoLoop::Poll() {
  if (!impl_->Prepare()) {
    return;
  }
  // 持续就绪的 fd / 零延迟定时器可能让 poll() 永不返回；
  // 限制交付数量，避免饿死外部自检的其它事件源。
  for (unsigned count = 0; count != 128; ++count) {
    if (!impl_->io.poll_one()) {
      break;
    }
  }
}

void IoLoop::Run(bool signals) {
  if (!impl_->Prepare()) {
    return;
  }
  if (signals) {
    asio::signal_set signal_set(impl_->io, SIGINT, SIGTERM);
    Impl* const loop = impl_.get();
    signal_set.async_wait([loop](const asio::error_code& error, int) {
      // Asio 在 owner 线程而非 POSIX 信号处理器里交付；
      // 此处不读取、解引用任何引擎状态或业务回调上下文。
      if (!error) {
        loop->Stop();
      }
    });
    impl_->io.run();
  } else {
    impl_->io.run();
  }
}

void IoLoop::Stop() { impl_->Stop(); }

}  // namespace hy2m
}  // namespace pcli

#endif
