#ifndef PCLI_NET_STABLE_BUF_HPP
#define PCLI_NET_STABLE_BUF_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <vector>

namespace pcli {
namespace net {

/**
 * @brief QUIC 流发送缓冲：已交给 ngtcp2 的字节地址在被确认前保持不变。
 *
 * ngtcp2 的 STREAM 帧只记指针（ngtcp2_vec），丢包重传时回读应用内存，
 * 要求数据在 acked_stream_data_offset 之前原地不动。std::vector 追加会
 * realloc、前端 erase 会搬移，重传就读到别的字节（上行数据损坏）。
 * 这里按固定大小分块，块只在尾部追加、整块确认后才释放。
 */
class StableBuf {
 public:
  StableBuf() : head_(0), size_(0) {}
  StableBuf(const StableBuf&) = delete;
  StableBuf& operator=(const StableBuf&) = delete;

  /// 未丢弃字节数。
  std::size_t Size() const { return size_; }

  /// 是否为空。
  bool Empty() const { return size_ == 0; }

  /**
   * @brief 尾部追加，已有字节地址不变。
   * @param data 数据。
   * @param n 长度。
   */
  void Append(const std::uint8_t* data, std::size_t n) {
    while (n > 0) {
      if (chunks_.empty() || chunks_.back().size() == kChunk) {
        chunks_.push_back(std::vector<std::uint8_t>());
        chunks_.back().reserve(kChunk);
      }
      std::vector<std::uint8_t>& tail = chunks_.back();
      const std::size_t room = kChunk - tail.size();
      const std::size_t take = n < room ? n : room;
      tail.insert(tail.end(), data, data + take);
      data += take;
      n -= take;
      size_ += take;
    }
  }

  /**
   * @brief 清空后写入（一次性帧）。
   * @param data 数据。
   * @param n 长度。
   */
  void Assign(const std::uint8_t* data, std::size_t n) {
    Clear();
    Append(data, n);
  }

  /**
   * @brief 丢弃前缀（已确认），整块用完才释放。
   * @param n 字节数，超过 Size() 按 Size() 处理。
   */
  void Drop(std::size_t n) {
    if (n > size_) {
      n = size_;
    }
    size_ -= n;
    head_ += n;
    if (size_ == 0) {
      Clear();
      return;
    }
    // 除最后一块外每块都满 kChunk；前块整块消费完才弹出。
    while (head_ >= kChunk) {
      chunks_.pop_front();
      head_ -= kChunk;
    }
  }

  /**
   * @brief 逻辑偏移 off 起、同一块内的连续字节。
   * @param off 相对未丢弃前缀的偏移，须小于 Size()。
   * @param out 输出起始指针。
   * @return 连续长度；off 越界返回 0。
   */
  std::size_t Span(std::size_t off, const std::uint8_t** out) const {
    if (off >= size_ || out == 0) {
      return 0;
    }
    const std::size_t pos = head_ + off;
    const std::size_t idx = pos / kChunk;
    const std::size_t at = pos % kChunk;
    const std::vector<std::uint8_t>& c = chunks_[idx];
    *out = &c[at];
    return c.size() - at;
  }

  /// 释放全部（流已关或不会再被 ngtcp2 引用时调用）。
  void Clear() {
    chunks_.clear();
    head_ = 0;
    size_ = 0;
  }

 private:
  static const std::size_t kChunk = 16384;
  /// 每块预留 kChunk，绝不超过，元素 vector 永不 realloc；deque 首尾增删不搬元素。
  std::deque<std::vector<std::uint8_t> > chunks_;
  std::size_t head_;
  std::size_t size_;
};

}  // namespace net
}  // namespace pcli

#endif
