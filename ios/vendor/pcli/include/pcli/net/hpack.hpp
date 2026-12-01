#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <utility>
#include <vector>

namespace pcli {
namespace hpack {

/// 只读游标。p 走到 end 即读完。
struct Cursor {
  const std::uint8_t* p;
  const std::uint8_t* end;
  Cursor() : p(0), end(0) {}
};

/// 整数前缀：低 bits 位放值，head 是首字节高位的标志。
struct Pref {
  int bits;
  std::uint8_t head;
  Pref() : bits(0), head(0) {}
};

/// RFC 7541 5.1 整数解码（QPACK 同一规则）。
bool ReadInt(Cursor* c, int prefix, std::uint64_t* out);
/// RFC 7541 5.1 整数编码。
void PutInt(std::vector<std::uint8_t>* out, Pref pref, std::uint64_t v);
/// 7 位前缀、不压缩的字符串字面量。
void PutRaw(std::vector<std::uint8_t>* out, const std::string& s);
/// 7 位前缀字符串字面量，H 位决定是否 Huffman。
bool ReadStr(Cursor* c, std::string* out);

/// RFC 7541 附录 B 的 Huffman（HPACK 与 QPACK 共用一张表）。
bool HuffDecode(const std::uint8_t* p, std::size_t n, std::vector<std::uint8_t>* out);
bool HuffEncode(const std::uint8_t* s, std::size_t n, std::vector<std::uint8_t>* out);

typedef std::pair<std::string, std::string> Header;

/// HPACK 解码器：静态表 + 动态表。一条 HTTP/2 连接一个实例。
class Decoder {
 public:
  explicit Decoder(std::size_t max_table = 4096) : max_(max_table), cap_(max_table), size_(0) {}

  /// 解一整块（HEADERS + CONTINUATION 拼好的）头部。失败即连接错误。
  bool Decode(const std::uint8_t* p, std::size_t n, std::vector<Header>* out);

 private:
  bool Lookup(std::uint64_t idx, Header* h) const;
  void Insert(const Header& h);
  void Evict();

  std::size_t max_;
  std::size_t cap_;
  std::size_t size_;
  std::deque<Header> dyn_;
};

/// 编码一条"不入表、新名字"的字面量头（RFC 7541 6.2.2，0x00 前缀，不 Huffman）。
void PutLiteral(std::vector<std::uint8_t>* out, const std::string& name,
                const std::string& value);

/// RFC 7541 C.3 / C.4 向量。
bool SelfCheck();

}  // namespace hpack
}  // namespace pcli
