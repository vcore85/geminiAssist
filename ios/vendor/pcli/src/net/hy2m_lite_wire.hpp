#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcli/net/hy2m_lite.hpp"

namespace pcli {
namespace hy2ml {

/// 数据包明文 8B 头标志位。
enum PktFlags : std::uint8_t {
  kFlagHasAck = 0x01,
  kFlagIsFec = 0x02,
  kFlagIsCtl = 0x04,
  kFlagIsHandshake = 0x08
};

/// 密文内部紧凑帧类型。
enum FrameType : std::uint8_t {
  kFrameStreamDataLast = 0x01,
  kFrameStreamData = 0x02,
  kFrameSack = 0x03,
  kFrameStreamOpen = 0x04,
  kFrameStreamOpenOk = 0x05,
  kFrameStreamFin = 0x06,
  kFrameStreamRst = 0x07,
  kFrameStreamWin = 0x08,
  kFrameUdpDg = 0x09,
  kFramePathPing = 0x0A,
  kFramePathPong = 0x0B,
  kFramePathTable = 0x0C,
  kFrameFecParity = 0x0D,
  kFramePathClose = 0x0E
};

/// 地址类型编码。
enum AddrType : std::uint8_t {
  kAddrIpv4 = 1,
  kAddrDomain = 3
};

/// 会话序号从 1 开始，保留半空间，耗尽前停止使用该密钥。
constexpr std::uint32_t kPacketSeqLimit = 1u << 31;

/// 8 字节数据包明文头。
struct PktHeader {
  std::uint16_t session_id;
  std::uint8_t path_id;
  std::uint8_t flags;
  std::uint32_t pkt_seq;
  PktHeader() : session_id(0), path_id(0), flags(0), pkt_seq(0) {}
};

/// 双向会话对称密钥组（1-RTT X25519 + PSK HKDF 派生）。
struct SessionKeys {
  std::uint8_t k_c2s[16];
  std::uint8_t k_s2c[16];
  std::uint8_t k_hdr_c2s[16];
  std::uint8_t k_hdr_s2c[16];
  bool valid;
  SessionKeys() : valid(false) {}
};

/// X25519 临时密钥对。
struct X25519KeyPair {
  std::uint8_t priv[32];
  std::uint8_t pub[32];
  bool valid;
  X25519KeyPair() : valid(false) {}
};

/// ClientHello 解析结果。
struct ClientHelloInfo {
  std::uint8_t salt[12];
  std::uint8_t client_pub[32];
  std::uint64_t ts_sec;
  std::uint32_t client_nonce;
  std::uint8_t flags;
  ClientHelloInfo() : ts_sec(0), client_nonce(0), flags(0) {}
};

/// ServerHello 解析结果。
struct ServerHelloInfo {
  std::uint8_t salt_s[12];
  std::uint8_t server_pub[32];
  std::uint16_t session_id;
  std::uint32_t client_nonce;
  ServerHelloInfo() : session_id(0), client_nonce(0) {}
};

/// 16384-bit 滑动窗口防重放过滤器（O(1) 环形位图，适配千兆高带宽多中继乱序）。
class ReplayFilter {
 public:
  static const std::uint32_t kWindowBits = 16384u;
  static const std::size_t kWindowWords = 256u;
  ReplayFilter() : initialized_(false), highest_(0) { Reset(); }
  /// 检验 seq 是否为合法新包；合法则记录并返回 true，重复或过期返回 false。
  bool CheckAndAccept(std::uint32_t seq);
  void Reset();
 private:
  bool initialized_;
  std::uint32_t highest_;
  std::uint64_t words_[kWindowWords];
};

/// 轻量 XOR FEC：10B 帧头，XOR 数据以 2B 明文长度开头。
constexpr std::size_t kFecHeaderLen = 10;
constexpr std::size_t kFecLengthPrefix = 2;
constexpr std::size_t kFecMaxPayload =
    kMaxWirePacket - kWireOverhead - kFecHeaderLen;
constexpr std::uint8_t kFecDefaultGroupN = 16;
constexpr std::uint8_t kFecMaxGroupN = 32;

struct FecParityFrame {
  std::uint16_t group_id;
  std::uint32_t base_seq;
  std::uint8_t group_n;
  std::uint16_t xor_len;
  const std::uint8_t* xor_data;
  std::size_t xor_data_len;
  FecParityFrame()
      : group_id(0), base_seq(0), group_n(0), xor_len(0), xor_data(0), xor_data_len(0) {}
};

/// 生成 X25519 临时密钥对。
bool GenerateX25519(X25519KeyPair* out);

/// 构造 ClientHello（附带随机 Salt 与 0..128B 随机填充）。
bool EncodeClientHello(const std::string& psk, const X25519KeyPair& kp,
                       std::uint64_t now_sec, std::uint32_t client_nonce,
                       std::vector<std::uint8_t>* out,
                       std::uint8_t salt_out[12]);

/// 校验并解码 ClientHello（口令错或时间戳偏差 >120s 返回 false，调用方静默丢弃）。
bool DecodeClientHello(const std::string& psk, const std::uint8_t* wire,
                       std::size_t wire_len, std::uint64_t now_sec,
                       ClientHelloInfo* out);

/// 构造 ServerHello（附带随机 Salt_s 与 0..64B 随机填充）。
bool EncodeServerHello(const std::string& psk, const X25519KeyPair& kp,
                       std::uint16_t session_id, std::uint32_t client_nonce,
                       std::vector<std::uint8_t>* out,
                       std::uint8_t salt_s_out[12]);

/// 校验并解码 ServerHello。
bool DecodeServerHello(const std::string& psk, const std::uint8_t* wire,
                       std::size_t wire_len, ServerHelloInfo* out);

/// 由 X25519 私钥、对端公钥、PSK 与双向 Salt 派生会话对称密钥组。
bool DeriveSessionKeys(const std::uint8_t my_priv[32],
                       const std::uint8_t peer_pub[32],
                       const std::string& psk,
                       const std::uint8_t salt_c[12],
                       const std::uint8_t salt_s[12],
                       SessionKeys* out);

/// 加密并掩码单个数据包（dir: 0=C2S, 1=S2C）。返回写入 out 的总字节数（0 表示失败）。
std::size_t SealPacket(const SessionKeys& keys, std::uint8_t dir,
                       const PktHeader& hdr, const std::uint8_t* pt,
                       std::size_t pt_len, std::uint8_t* out,
                       std::size_t out_cap);

/// 仅解掩码 8B 包头以供 O(1) 路由查找 session_id（需要对应方向的 k_hdr）。
bool UnmaskHeader(const std::uint8_t k_hdr[16], const std::uint8_t* wire,
                  std::size_t wire_len, PktHeader* out);

/// 解掩码并 AEAD 解密单个数据包（dir: 0=C2S, 1=S2C）。返回明文长度（<0 表示认证失败）。
int OpenPacket(const SessionKeys& keys, std::uint8_t dir,
               const std::uint8_t* wire, std::size_t wire_len,
               PktHeader* hdr_out, std::uint8_t* pt_out, std::size_t pt_cap);

/// 已通过 UnmaskHeader 解出 hdr 后直接 AEAD 解密（免二次 AES-ECB 包头解掩码）。
int OpenPacketWithHeader(const SessionKeys& keys, std::uint8_t dir,
                         const PktHeader& hdr, const std::uint8_t* wire,
                         std::size_t wire_len, std::uint8_t* pt_out,
                         std::size_t pt_cap);

/// 内部帧编解码辅助（全部使用网络序大端）。
struct SackFrame {
  std::uint32_t largest_seq;
  std::uint16_t delay_16us;
  std::uint64_t bitmap[4];  ///< 256-bit SACK 位图，覆盖多中继大乱序窗口
  std::uint8_t path_id;
  SackFrame() : largest_seq(0), delay_16us(0), path_id(0) {
    bitmap[0] = bitmap[1] = bitmap[2] = bitmap[3] = 0;
  }
};

struct PathTableEntry {
  std::uint8_t role;  ///< 1=up, 2=down
  std::uint32_t ip_be;
  std::uint16_t port;
  std::uint8_t nport;
  PathTableEntry() : role(0), ip_be(0), port(0), nport(0) {}
};

/// 写入单个帧到 buf[off..cap]，返回写入字节数（0=空间不足）。
std::size_t PutStreamDataLast(std::uint8_t* buf, std::size_t cap,
                              std::uint16_t stream_id, std::uint32_t offset,
                              const std::uint8_t* data, std::size_t len);
std::size_t PutStreamData(std::uint8_t* buf, std::size_t cap,
                          std::uint16_t stream_id, std::uint32_t offset,
                          const std::uint8_t* data, std::size_t len);
std::size_t PutSack(std::uint8_t* buf, std::size_t cap, const SackFrame& f);
std::size_t PutStreamOpen(std::uint8_t* buf, std::size_t cap,
                          std::uint16_t stream_id, const std::string& host,
                          std::uint16_t port);
std::size_t PutStreamOpenOk(std::uint8_t* buf, std::size_t cap,
                            std::uint16_t stream_id, std::uint8_t status);
std::size_t PutStreamFin(std::uint8_t* buf, std::size_t cap,
                         std::uint16_t stream_id, std::uint32_t final_offset);
std::size_t PutStreamRst(std::uint8_t* buf, std::size_t cap,
                         std::uint16_t stream_id, std::uint8_t code);
std::size_t PutStreamWin(std::uint8_t* buf, std::size_t cap,
                         std::uint16_t stream_id, std::uint32_t max_offset);
std::size_t PutUdpDg(std::uint8_t* buf, std::size_t cap, std::uint16_t sid,
                     const std::string& host, std::uint16_t port,
                     const std::uint8_t* data, std::size_t len);
std::size_t PutPathPing(std::uint8_t* buf, std::size_t cap,
                        std::uint8_t type, std::uint8_t path_id,
                        std::uint64_t tx_us);
std::size_t PutPathTable(std::uint8_t* buf, std::size_t cap,
                         const std::vector<PathTableEntry>& entries);
std::size_t PutFecParity(std::uint8_t* buf, std::size_t cap,
                         const FecParityFrame& f);
/// 解析独占整个明文的校验帧，不复制载荷。
bool ParseFecParity(const std::uint8_t* pt, std::size_t pt_len,
                    FecParityFrame* out);
std::size_t PutPathClose(std::uint8_t* buf, std::size_t cap,
                         std::uint8_t path_id);

/// 计算或恢复 XOR 校验载荷（dst[i] ^= src[i]）。
void XorAccumulate(std::uint8_t* dst, const std::uint8_t* src, std::size_t len);

/// 零加密中继内网帧头（pcli-lfwd/1，8B 对齐，仅 Relay ↔ Hub）。
const std::size_t kLfwdHdrLen = 8;
bool EncodeLfwdHello(const std::string& token,
                     const std::vector<std::uint16_t>& ports,
                     std::vector<std::uint8_t>* out);
bool DecodeLfwdHello(const std::uint8_t* data, std::size_t len,
                     std::string* token, std::vector<std::uint16_t>* ports);

}  // namespace hy2ml
}  // namespace pcli
