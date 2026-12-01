#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace protocol {

/// Pad 的输出。tls 经外层 TLS 发；raw 是 cmd 2 帧之后的字节，外层 TLS 发完 tls 后直接写套接字。
struct VisionTx {
  std::vector<std::uint8_t> tls;
  std::vector<std::uint8_t> raw;
};

/// XTLS Vision 的填充帧状态机（客户端，一条 TCP 一份），按 Xray `proxy/proxy.go` 的规则。
///
/// 帧格式：[UUID 16 字节，只在每个方向第一帧][cmd 1][content 长 2][padding 长 2][content][padding]。
/// cmd：0 继续填充，1 填充结束（之后照常走外层 TLS），2 填充结束并转直连（之后绕过外层 TLS）。
///
/// 上行和下行共用一份内层 TLS 嗅探：上行看到 ClientHello 才算内层 TLS；下行 ServerHello
/// 带 TLS 1.3 supported_versions、套件不是 TLS_AES_128_CCM_8_SHA256 时才允许直连。
/// 内层不是 TLS 1.3 时只发 cmd 1；非 TLS 流量约 8 个包后发 cmd 1 停止填充。
class VisionCtx {
 public:
  VisionCtx();

  /// 设置用户 UUID（8-4-4-4-12 或 32 位十六进制）。失败返回 false。
  bool SetUuid(const std::string& uuid);

  /// 上行：把应用写入的一段明文包成 Vision 帧追加到 out->tls。
  /// 内层记录边界跨写入跟踪：这一段里从某个边界起到最后一个完整记录结束都是应用数据记录时，
  /// 帧只包到那个边界（最后一帧带 cmd 2 / 1），剩下的半条记录 cmd 2 时进 out->raw、cmd 1 时进 out->tls。
  /// 填充已结束时原样追加到 out->tls。返回 false 表示参数错。
  bool Pad(const std::uint8_t* data, std::size_t n, VisionTx* out);

  /// 下行：去掉 Vision 帧，把内层字节追加到 out。数据不够一帧头时留在内部缓冲。
  bool Unpad(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out);

  /// 上行已发出 cmd 2：这一帧必须经外层 TLS 发完，之后的字节直接写套接字。
  bool TxDirect() const { return tx_direct_; }
  /// 上行还在填充（Pad 会改写数据）。
  bool TxPadding() const { return tx_padding_; }
  /// 下行收到 cmd 2：之后直接读套接字，外层 TLS 里剩下的字节也要交出去。
  bool RxDirect() const { return rx_direct_; }
  /// 下行还在去填充（Unpad 会改写数据）。
  bool RxPadding() const { return rx_padding_; }

  /// 每帧上限，与 Xray buf.Size=8192 一致（含 UUID 与 5 字节帧头）。
  static const std::size_t kFrameMax = 8192;

 private:
  /// 一帧要包的内容。
  struct Piece {
    const std::uint8_t* data;
    std::size_t n;
    std::uint8_t cmd;
    bool long_pad;
  };

  void Filter(const std::uint8_t* data, std::size_t n);
  std::size_t ScanRecords(const std::uint8_t* data, std::size_t n, bool* app_only);
  void PadOne(const Piece& piece, std::vector<std::uint8_t>* out);
  bool UnpadBuffered(std::vector<std::uint8_t>* out);

  std::uint8_t uuid_[16];
  bool tx_uuid_sent_;
  bool tx_padding_;
  bool tx_direct_;
  bool rx_padding_;
  bool rx_direct_;
  bool rx_started_;

  /// 内层 TLS 嗅探（XtlsFilterTls）。
  int packets_to_filter_;
  bool is_tls_;
  bool is_tls12_or_above_;
  bool enable_xtls_;
  int remaining_server_hello_;
  std::uint16_t cipher_;

  /// 上行内层 TLS 记录边界：当前记录头已收字节数（0 表示在边界上）和记录体剩余字节。
  std::uint8_t tx_rec_hdr_[5];
  std::size_t tx_rec_hdr_n_;
  std::size_t tx_rec_left_;

  /// 下行去填充（XtlsUnpadding）。-1 表示还没读到帧头。
  int rx_cmd_left_;
  int rx_content_left_;
  int rx_padding_left_;
  int rx_cmd_;
  std::vector<std::uint8_t> rx_buf_;
};

}  // namespace protocol
}  // namespace pcli
