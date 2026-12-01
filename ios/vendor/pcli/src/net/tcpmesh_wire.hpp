#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <string>
#include <unordered_set>
#include <vector>

#include "pcli/net/tcpmesh.hpp"

namespace pcli {
namespace tcpmesh {

/// 帧头 flags 位定义。
enum FrameFlags : std::uint8_t {
  kFlagPadded = 0x01,          ///< 载荷尾部含 pad(pad_len) + pad_len(2B BE)
  kFlagFin = 0x02,             ///< STREAM_CHUNK 捎带流结束
  kFlagReinject = 0x04,        ///< 断路重发或慢块补发副本
  kFlagReqAckSnapshot = 0x08   ///< 仅 SUBFLOW_PING：要求立即回传全量快照
};

/// 全部合法 flag 掩码。
constexpr std::uint8_t kFlagKnownMask =
    kFlagPadded | kFlagFin | kFlagReinject | kFlagReqAckSnapshot;

/// 内层帧类型定义（pcli-tcpmesh/1）。
enum FrameType : std::uint8_t {
  kFrameSubflowBind = 0x01,
  kFrameSubflowBindOk = 0x02,
  kFrameSubflowDrain = 0x03,
  kFrameSubflowPing = 0x04,
  kFrameSubflowPong = 0x05,
  kFrameSubflowAck = 0x06,
  kFrameStreamOpen = 0x10,
  kFrameStreamOpenOk = 0x11,
  kFrameStreamChunk = 0x12,
  kFrameStreamFin = 0x14,
  kFrameStreamFinAck = 0x15,
  kFrameStreamRst = 0x16,
  kFrameStreamWin = 0x17,
  kFrameStreamRstAck = 0x18,
  kFrameUdpDg = 0x20
};

/// 各帧类型最大随机填充长度（字节）。
constexpr std::uint32_t kMaxPadBind = 900;
constexpr std::uint32_t kMaxPadChunk = 4096;

/// 各帧类型分配前载荷硬上限（字节）。
constexpr std::uint32_t kMaxPayloadBind = 2048;
constexpr std::uint32_t kMaxPayloadCtrl = 64;
constexpr std::uint32_t kMaxPayloadOpen = 512;
constexpr std::uint32_t kMaxPayloadChunkUnpadded = 65544;
constexpr std::uint32_t kMaxPayloadChunkPadded = 69642;
constexpr std::uint32_t kMaxPayloadUdpDg = 16384;

/// 认证时间偏差上限与防重放参数（秒）。
constexpr std::uint64_t kSubflowBindMaxSkewSec = 120;
constexpr std::uint64_t kHmtfMaxSkewSec = 60;
constexpr std::uint64_t kHmtfReplayTtlSec = 120;
constexpr std::size_t kHmtfDefaultReplayCap = 65536;

/// 增量流式解析结果状态。
enum ParseStatus : std::uint8_t {
  kNeedMore = 0,
  kComplete = 1,
  kInvalid = 2
};

/// 10 字节固定帧头。
struct FrameHeader {
  std::uint8_t type;
  std::uint8_t flags;
  std::uint32_t stream_id;
  std::uint32_t payload_len;
  FrameHeader() : type(0), flags(0), stream_id(0), payload_len(0) {}
};

/// SUBFLOW_BIND（0x01）帧体。
struct SubflowBindFrame {
  std::uint64_t session_id;
  std::uint32_t subflow_id;
  std::uint8_t role;         ///< SubflowRole（1..3）
  std::uint8_t relay_group;
  std::uint16_t flags_bind;
  std::uint64_t ts_sec;
  std::uint8_t nonce[16];
  std::uint8_t mac[16];
  SubflowBindFrame()
      : session_id(0), subflow_id(0), role(0), relay_group(0),
        flags_bind(0), ts_sec(0) {
    std::memset(nonce, 0, sizeof(nonce));
    std::memset(mac, 0, sizeof(mac));
  }
};

/// SUBFLOW_BIND_OK（0x02）帧体。
struct SubflowBindOkFrame {
  std::uint64_t session_id;
  std::uint32_t subflow_id;
  std::uint8_t status;
  std::uint32_t max_chunk;   ///< 协商单块上限（status==0 时须在 16384..65536）
  SubflowBindOkFrame()
      : session_id(0), subflow_id(0), status(0), max_chunk(kMaxChunkSize) {}
};

/// SUBFLOW_DRAIN（0x03）帧体。
struct SubflowDrainFrame {
  std::uint8_t reason;
  SubflowDrainFrame() : reason(0) {}
};

/// SUBFLOW_PING（0x04）帧体。
struct SubflowPingFrame {
  std::uint64_t tx_us;
  bool req_ack_snapshot;
  SubflowPingFrame() : tx_us(0), req_ack_snapshot(false) {}
};

/// SUBFLOW_ACK（0x06）帧体。
struct SubflowAckFrame {
  std::uint32_t acked_subflow_id;
  std::uint64_t rx_bytes;
  std::uint64_t rx_rate_bps;
  SubflowAckFrame() : acked_subflow_id(0), rx_bytes(0), rx_rate_bps(0) {}
};

/// STREAM_OPEN（0x10）帧体。
struct StreamOpenFrame {
  std::uint32_t stream_id;
  std::uint8_t flags_mode;
  AddrPort target;
  std::uint32_t init_win;
  StreamOpenFrame() : stream_id(0), flags_mode(0), init_win(0) {}
};

/// STREAM_OPEN_OK（0x11）帧体。
struct StreamOpenOkFrame {
  std::uint32_t stream_id;
  std::uint8_t status;
  std::uint32_t init_win;
  StreamOpenOkFrame() : stream_id(0), status(0), init_win(0) {}
};

/// STREAM_CHUNK（0x12）帧体（解码为零拷贝视图）。
struct StreamChunkFrame {
  std::uint32_t stream_id;
  std::uint64_t offset;
  const std::uint8_t* data;
  std::size_t data_len;
  bool fin;
  bool reinject;
  StreamChunkFrame()
      : stream_id(0), offset(0), data(NULL), data_len(0),
        fin(false), reinject(false) {}
};

/// STREAM_FIN（0x14）与 STREAM_FIN_ACK（0x15）共用帧体。
struct StreamFinFrame {
  std::uint32_t stream_id;
  std::uint64_t final_offset;
  StreamFinFrame() : stream_id(0), final_offset(0) {}
};

/// STREAM_RST（0x16）与 STREAM_RST_ACK（0x18）共用帧体。
struct StreamRstFrame {
  std::uint32_t stream_id;
  std::uint8_t code;         ///< RstCode（1..6）
  StreamRstFrame() : stream_id(0), code(0) {}
};

/// STREAM_WIN（0x17）帧体。
struct StreamWinFrame {
  std::uint32_t stream_id;
  std::uint64_t max_offset;
  std::uint64_t rcv_next_offset;
  StreamWinFrame() : stream_id(0), max_offset(0), rcv_next_offset(0) {}
};

/// UDP_DG（0x20）帧体（解码为零拷贝视图）。
struct UdpDgFrame {
  std::uint16_t sid;
  AddrPort target;
  const std::uint8_t* payload;
  std::size_t payload_len;
  UdpDgFrame() : sid(0), payload(NULL), payload_len(0) {}
};

// ======================== 帧头与分配前上限校验 ========================

/// 判断帧类型是否为已注册合法类型。
bool IsValidFrameType(std::uint8_t type);

/// 返回指定帧类型允许的最大随机填充字节数（0 表示禁止 FLAG_PADDED）。
std::uint32_t MaxPadLen(std::uint8_t type);

/// 返回指定帧类型不含填充的最小有效载荷长度（字节）；非法类型返回 0。
std::uint32_t MinBodyLen(std::uint8_t type);

/// 返回指定帧类型与 flags 在分配缓冲前的载荷硬上限（字节）；非法类型返回 0。
std::uint32_t MaxPayloadLen(std::uint8_t type, std::uint8_t flags);

/// 序列化 10 字节大端帧头。
void EncodeFrameHeader(const FrameHeader& hdr, std::uint8_t out[kFrameHeaderLen]);

/// 反序列化 10 字节大端帧头。
void DecodeFrameHeader(const std::uint8_t in[kFrameHeaderLen], FrameHeader* out);

/// 分配 payload 内存前校验帧头合法性（类型、flags 约束与长度硬上限）。
bool ValidateFrameHeader(const FrameHeader& hdr);

/// 剥离并校验帧尾随机填充，输出实际正文长度（不含 pad 与 pad_len）。
bool StripPadding(std::uint8_t type, std::uint8_t flags,
                  const std::uint8_t* payload, std::size_t payload_len,
                  std::size_t* body_len_out);

// ======================== 统一 AddrPort 编解码 ========================

/// 返回 AddrPort 编码所需字节数；非法地址返回 0。
std::size_t EncodedAddrPortLen(const AddrPort& addr);

/// 写入 AddrPort 到缓冲区，返回写入字节数（0 表示地址非法或空间不足）。
std::size_t WriteAddrPort(std::uint8_t* buf, std::size_t cap, const AddrPort& addr);

/// 追加编码 AddrPort 到字节数组。
bool EncodeAddrPort(const AddrPort& addr, std::vector<std::uint8_t>* out);

/// 从字节流严格解码 AddrPort 并返回消耗字节数。
bool DecodeAddrPort(const std::uint8_t* data, std::size_t len,
                    AddrPort* out, std::size_t* consumed_out);

/// 从主机字符串（IPv4/IPv6/域名）与端口构造 AddrPort。
bool MakeAddrPortFromHost(const std::string& host, std::uint16_t port, AddrPort* out);

/// 将 AddrPort 的主机部分格式化为字符串。
std::string AddrPortHostString(const AddrPort& addr);

// ======================== SUBFLOW_BIND 认证与各帧编解码 ========================

/// 计算 SUBFLOW_BIND 精确 92 字节输入的 16 字节截断 HMAC-SHA256。
bool ComputeSubflowBindMac(const SubflowBindFrame& f,
                           const std::string& session_psk,
                           const std::uint8_t exporter_binding[kBindExporterLen],
                           std::uint8_t mac_out[16]);

/// 常量时间校验 SUBFLOW_BIND 的 MAC、角色与时间戳偏差（|now - ts| <= 120s）。
bool VerifySubflowBind(const SubflowBindFrame& f,
                       const std::string& session_psk,
                       const std::uint8_t exporter_binding[kBindExporterLen],
                       std::uint64_t now_sec);

/// 编码完整 SUBFLOW_BIND 帧（强制 FLAG_PADDED，pad_len <= 900）。
bool EncodeSubflowBind(const SubflowBindFrame& f, std::uint16_t pad_len,
                       std::vector<std::uint8_t>* out);
bool DecodeSubflowBind(const FrameHeader& hdr, const std::uint8_t* payload,
                       std::size_t payload_len, SubflowBindFrame* out);

/// 编码/解码 SUBFLOW_BIND_OK 帧（可选 FLAG_PADDED，pad_len <= 900）。
bool EncodeSubflowBindOk(const SubflowBindOkFrame& f, bool padded,
                         std::uint16_t pad_len, std::vector<std::uint8_t>* out);
bool DecodeSubflowBindOk(const FrameHeader& hdr, const std::uint8_t* payload,
                         std::size_t payload_len, SubflowBindOkFrame* out);

/// 编码/解码 SUBFLOW_DRAIN 帧。
bool EncodeSubflowDrain(std::uint8_t reason, std::vector<std::uint8_t>* out);
bool DecodeSubflowDrain(const FrameHeader& hdr, const std::uint8_t* payload,
                        std::size_t payload_len, SubflowDrainFrame* out);

/// 编码/解码 SUBFLOW_PING 与 SUBFLOW_PONG 帧。
bool EncodeSubflowPing(std::uint64_t tx_us, bool req_ack_snapshot,
                       std::vector<std::uint8_t>* out);
bool DecodeSubflowPing(const FrameHeader& hdr, const std::uint8_t* payload,
                       std::size_t payload_len, SubflowPingFrame* out);
bool EncodeSubflowPong(std::uint64_t tx_us, std::vector<std::uint8_t>* out);
bool DecodeSubflowPong(const FrameHeader& hdr, const std::uint8_t* payload,
                       std::size_t payload_len, std::uint64_t* tx_us_out);

/// 编码/解码 SUBFLOW_ACK 帧。
bool EncodeSubflowAck(const SubflowAckFrame& f, std::vector<std::uint8_t>* out);
bool DecodeSubflowAck(const FrameHeader& hdr, const std::uint8_t* payload,
                      std::size_t payload_len, SubflowAckFrame* out);

/// 编码/解码 STREAM_OPEN 帧（解码严格禁止 init_win 后尾随多余字节）。
bool EncodeStreamOpen(const StreamOpenFrame& f, std::vector<std::uint8_t>* out);
bool DecodeStreamOpen(const FrameHeader& hdr, const std::uint8_t* payload,
                      std::size_t payload_len, StreamOpenFrame* out);

/// 编码/解码 STREAM_OPEN_OK 帧。
bool EncodeStreamOpenOk(const StreamOpenOkFrame& f, std::vector<std::uint8_t>* out);
bool DecodeStreamOpenOk(const FrameHeader& hdr, const std::uint8_t* payload,
                        std::size_t payload_len, StreamOpenOkFrame* out);

/// 编码/解码 STREAM_CHUNK 帧（可选 FLAG_PADDED，pad_len <= 4096）。
bool EncodeStreamChunk(const StreamChunkFrame& f, bool padded,
                       std::uint16_t pad_len, std::vector<std::uint8_t>* out);
bool DecodeStreamChunk(const FrameHeader& hdr, const std::uint8_t* payload,
                       std::size_t payload_len, StreamChunkFrame* out);

/// 编码/解码 STREAM_FIN 与 STREAM_FIN_ACK 帧。
bool EncodeStreamFin(const StreamFinFrame& f, std::vector<std::uint8_t>* out);
bool DecodeStreamFin(const FrameHeader& hdr, const std::uint8_t* payload,
                     std::size_t payload_len, StreamFinFrame* out);
bool EncodeStreamFinAck(const StreamFinFrame& f, std::vector<std::uint8_t>* out);
bool DecodeStreamFinAck(const FrameHeader& hdr, const std::uint8_t* payload,
                        std::size_t payload_len, StreamFinFrame* out);

/// 编码/解码 STREAM_RST 与 STREAM_RST_ACK 帧。
bool EncodeStreamRst(const StreamRstFrame& f, std::vector<std::uint8_t>* out);
bool DecodeStreamRst(const FrameHeader& hdr, const std::uint8_t* payload,
                     std::size_t payload_len, StreamRstFrame* out);
bool EncodeStreamRstAck(const StreamRstFrame& f, std::vector<std::uint8_t>* out);
bool DecodeStreamRstAck(const FrameHeader& hdr, const std::uint8_t* payload,
                        std::size_t payload_len, StreamRstFrame* out);

/// 编码/解码 STREAM_WIN 帧与合法性辅助校验。
bool EncodeStreamWin(const StreamWinFrame& f, std::vector<std::uint8_t>* out);
bool DecodeStreamWin(const FrameHeader& hdr, const std::uint8_t* payload,
                     std::size_t payload_len, StreamWinFrame* out);
bool ValidateStreamWin(const StreamWinFrame& f, std::uint64_t local_tx_sent_offset);

/// 编码/解码 UDP_DG 帧。
bool EncodeUdpDg(const UdpDgFrame& f, std::vector<std::uint8_t>* out);
bool DecodeUdpDg(const FrameHeader& hdr, const std::uint8_t* payload,
                 std::size_t payload_len, UdpDgFrame* out);

// ======================== pcli-tfwd/1 (HMTF) 与第 0 层鉴权 ========================

/// `pcli-tfwd/1` 中继转发前导头。
struct HmtfHeader {
  std::uint8_t ver;
  std::uint8_t flags;
  std::uint16_t relay_id;
  std::uint64_t ts_sec;
  std::uint8_t nonce[16];
  std::uint8_t mac[32];
  std::uint8_t client_af;          ///< 4=IPv4, 6=IPv6
  std::uint8_t client_ip[16];      ///< 网络序 IP（IPv4 用前 4B，IPv6 用 16B）
  std::uint16_t client_port;
  const std::uint8_t* client_hello;
  std::uint16_t client_hello_len;
  HmtfHeader()
      : ver(1), flags(0), relay_id(0), ts_sec(0), client_af(4),
        client_port(0), client_hello(NULL), client_hello_len(0) {
    std::memset(nonce, 0, sizeof(nonce));
    std::memset(mac, 0, sizeof(mac));
    std::memset(client_ip, 0, sizeof(client_ip));
  }
};

/// HMTF 滑动防重放缓存（120s TTL，带条目数硬上限以防内存 DoS）。
class HmtfReplayCache {
 public:
  explicit HmtfReplayCache(std::size_t max_entries = kHmtfDefaultReplayCap,
                           std::uint64_t ttl_sec = kHmtfReplayTtlSec);

  /// 若 (relay_id, nonce) 未在 TTL 内出现过则记录并返回 true，否则返回 false。
  bool CheckAndInsert(std::uint16_t relay_id, const std::uint8_t nonce[16],
                      std::uint64_t now_sec);

  /// 清理已过期条目。
  void Prune(std::uint64_t now_sec);

  /// 清空全部缓存记录。
  void Clear();

  /// 返回当前缓存条目数。
  std::size_t Size() const { return seen_.size(); }

 private:
  struct Key {
    std::uint16_t relay_id;
    std::uint8_t nonce[16];
    bool operator==(const Key& o) const {
      return relay_id == o.relay_id && std::memcmp(nonce, o.nonce, 16) == 0;
    }
  };

  struct KeyHash {
    std::size_t operator()(const Key& k) const;
  };

  struct Entry {
    Key key;
    std::uint64_t insert_sec;
  };

  std::size_t max_entries_;
  std::uint64_t ttl_sec_;
  std::deque<Entry> fifo_;
  std::unordered_set<Key, KeyHash> seen_;
};

/// 计算 `pcli-tfwd/1` 的 32 字节 HMAC-SHA256。
bool ComputeHmtfMac(const HmtfHeader& h, const std::string& relay_secret,
                    std::uint8_t mac_out[32]);

/// 编码完整 `pcli-tfwd/1` 报文（自动用 relay_secret 计算并填充 32B MAC）。
bool EncodeHmtf(const HmtfHeader& h, const std::string& relay_secret,
                std::vector<std::uint8_t>* out);

/// 流式解析 `pcli-tfwd/1` 报文（成功时 client_hello 零拷贝指向输入缓冲）。
ParseStatus DecodeHmtf(const std::uint8_t* data, std::size_t len,
                       HmtfHeader* out, std::size_t* consumed_out);

/// 第 0 层鉴权：校验时间窗（<=60s）、常量时间 HMAC-SHA256 与 120s 防重放。
bool VerifyHmtfAuth(const HmtfHeader& h, const std::string& relay_secret,
                    std::uint64_t now_sec, HmtfReplayCache* replay_cache);

// ======================== TLS ClientHello 首包解析 ========================

/// TLS ClientHello 解析结果（供 Relay 首包校验与 SNI 提取）。
struct TlsClientHelloInfo {
  std::uint16_t record_version;   ///< TLS Record 版本（0x0300..0x0304）
  std::uint16_t client_version;   ///< ClientHello.legacy_version
  std::size_t record_len;         ///< 完整 TLS Record 字节数（含 5B 头）
  bool has_sni;                   ///< 是否包含合法 SNI 扩展
  std::string sni;                ///< 小写 SNI 主机名（无 SNI 时为空）
  TlsClientHelloInfo()
      : record_version(0), client_version(0), record_len(0), has_sni(false) {}
};

/// 严格解析单条 TLS ClientHello 记录（总长上限 16384B），提取可选 SNI。
ParseStatus ParseTlsClientHello(const std::uint8_t* data, std::size_t len,
                                TlsClientHelloInfo* info);

}  // namespace tcpmesh
}  // namespace pcli
