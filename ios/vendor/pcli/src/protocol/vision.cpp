#include "pcli/protocol/vision.hpp"

#include "pcli/protocol/vless.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <cstring>

namespace pcli {
namespace protocol {
namespace {

/// Xray XtlsFilterTls 最多看的包数（两个方向合计）。
const int kPacketsToFilter = 8;
/// UUID 16 + 帧头 5。
const std::size_t kFrameOverhead = 21;
/// 一帧最多装的内容，对应 Xray ReshapeMultiBuffer 的 buf.Size-21。
const std::size_t kPieceMax = VisionCtx::kFrameMax - kFrameOverhead;

const std::uint8_t kCmdContinue = 0x00;
const std::uint8_t kCmdEnd = 0x01;
const std::uint8_t kCmdDirect = 0x02;

const std::uint8_t kTls13SupportedVersions[] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};

/// [0, bound) 的随机数；RAND_bytes 失败时退回 0（只影响填充长度）。
std::size_t RandBelow(std::size_t bound) {
  std::uint32_t r = 0;
  if (bound == 0 || RAND_bytes(reinterpret_cast<unsigned char*>(&r), sizeof(r)) != 1) {
    return 0;
  }
  return static_cast<std::size_t>(r % bound);
}

/// 套件是否属于允许直连的 TLS 1.3 套件（排除 TLS_AES_128_CCM_8_SHA256）。
bool XtlsCipher(std::uint16_t cipher) { return cipher >= 0x1301 && cipher <= 0x1304; }

}  // namespace

VisionCtx::VisionCtx()
    : tx_uuid_sent_(false),
      tx_padding_(true),
      tx_direct_(false),
      rx_padding_(true),
      rx_direct_(false),
      rx_started_(false),
      packets_to_filter_(kPacketsToFilter),
      is_tls_(false),
      is_tls12_or_above_(false),
      enable_xtls_(false),
      remaining_server_hello_(-1),
      cipher_(0),
      tx_rec_hdr_n_(0),
      tx_rec_left_(0),
      rx_cmd_left_(-1),
      rx_content_left_(-1),
      rx_padding_left_(-1),
      rx_cmd_(0) {
  std::memset(uuid_, 0, sizeof(uuid_));
  std::memset(tx_rec_hdr_, 0, sizeof(tx_rec_hdr_));
}

bool VisionCtx::SetUuid(const std::string& uuid) { return VlessUuid(uuid, uuid_); }

void VisionCtx::Filter(const std::uint8_t* data, std::size_t n) {
  if (packets_to_filter_ <= 0 || data == 0 || n == 0) {
    return;
  }
  --packets_to_filter_;
  if (n >= 6) {
    if (data[0] == 0x16 && data[1] == 0x03 && data[2] == 0x03 && data[5] == 0x02) {
      // ServerHello：记录总长；够长时取套件（43 是 session id 长度字节的位置）。
      remaining_server_hello_ = ((static_cast<int>(data[3]) << 8) | data[4]) + 5;
      is_tls12_or_above_ = true;
      is_tls_ = true;
      if (n >= 79 && remaining_server_hello_ >= 79) {
        const std::size_t sid = data[43];
        if (43 + sid + 3 <= n) {
          cipher_ = static_cast<std::uint16_t>((data[44 + sid] << 8) | data[45 + sid]);
        }
      }
    } else if (data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01) {
      is_tls_ = true;  // ClientHello
    }
  }
  if (remaining_server_hello_ > 0) {
    const std::size_t end = std::min(static_cast<std::size_t>(remaining_server_hello_), n);
    remaining_server_hello_ -= static_cast<int>(std::min(n, static_cast<std::size_t>(0x7fffffff)));
    const std::uint8_t* hit =
        std::search(data, data + end, kTls13SupportedVersions,
                    kTls13SupportedVersions + sizeof(kTls13SupportedVersions));
    if (hit != data + end) {
      enable_xtls_ = XtlsCipher(cipher_);
      packets_to_filter_ = 0;
    } else if (remaining_server_hello_ <= 0) {
      packets_to_filter_ = 0;
    }
  }
}

void VisionCtx::PadOne(const Piece& piece, std::vector<std::uint8_t>* out) {
  std::size_t pad = 0;
  if (piece.n < 900 && piece.long_pad) {
    pad = RandBelow(500) + 900 - piece.n;
  } else {
    pad = RandBelow(256);
  }
  if (pad > kPieceMax - piece.n) {
    pad = kPieceMax - piece.n;
  }
  if (!tx_uuid_sent_) {
    out->insert(out->end(), uuid_, uuid_ + sizeof(uuid_));
    tx_uuid_sent_ = true;
  }
  out->push_back(piece.cmd);
  out->push_back(static_cast<std::uint8_t>(piece.n >> 8));
  out->push_back(static_cast<std::uint8_t>(piece.n));
  out->push_back(static_cast<std::uint8_t>(pad >> 8));
  out->push_back(static_cast<std::uint8_t>(pad));
  if (piece.n > 0) {
    out->insert(out->end(), piece.data, piece.data + piece.n);
  }
  out->insert(out->end(), pad, 0);
}

std::size_t VisionCtx::ScanRecords(const std::uint8_t* data, std::size_t n, bool* app_only) {
  std::size_t i = 0;
  std::size_t last = 0;
  int complete = 0;  // 在这一段里开头、也在这一段里结束的记录数
  bool all_app = true;
  bool started_here = false;
  bool cur_app = false;
  while (i < n) {
    if (tx_rec_hdr_n_ < 5) {
      if (tx_rec_hdr_n_ == 0) {
        started_here = true;
      }
      tx_rec_hdr_[tx_rec_hdr_n_++] = data[i++];
      if (tx_rec_hdr_n_ < 5) {
        continue;
      }
      tx_rec_left_ = (static_cast<std::size_t>(tx_rec_hdr_[3]) << 8) | tx_rec_hdr_[4];
      cur_app = tx_rec_hdr_[0] == 0x17 && tx_rec_hdr_[1] == 0x03 && tx_rec_hdr_[2] == 0x03;
    } else {
      const std::size_t take = std::min(tx_rec_left_, n - i);
      i += take;
      tx_rec_left_ -= take;
    }
    if (tx_rec_left_ == 0) {
      if (started_here) {
        ++complete;
        all_app = all_app && cur_app;
      }
      last = i;
      tx_rec_hdr_n_ = 0;
      started_here = false;
    }
  }
  *app_only = complete > 0 && all_app;
  return last;
}

bool VisionCtx::Pad(const std::uint8_t* data, std::size_t n, VisionTx* out) {
  if (out == 0 || (data == 0 && n > 0)) {
    return false;
  }
  Filter(data, n);
  if (!tx_padding_) {
    out->tls.insert(out->tls.end(), data, data + n);
    return true;
  }
  // Xray 的规则是整段都是完整的应用数据记录才转直连。这里跨写入跟踪记录边界：
  // 上一条记录的尾巴之后、到最后一个完整记录为止都是应用数据记录，就包到这个边界，
  // 线上和一次正好对齐的 Xray 客户端一样。否则写入切块和记录长度对不上时永远不转。
  bool app_only = false;
  const std::size_t edge = ScanRecords(data, n, &app_only);
  const bool app_data = is_tls_ && app_only && edge > 0;
  const std::size_t body = app_data ? edge : n;
  // 一次写入只算一个包；内容按 kPieceMax 切开，帧头的 16 位长度不会溢出。
  bool long_pad = is_tls_;
  std::size_t off = 0;
  do {
    Piece piece;
    piece.data = data + off;
    piece.n = std::min(body - off, kPieceMax);
    piece.cmd = kCmdContinue;
    piece.long_pad = long_pad;
    const bool last = off + piece.n == body;
    if (app_data) {
      // 内层第一条应用数据：最后一帧带 cmd 1/2，之后不再填充。
      piece.long_pad = off == 0;
      long_pad = false;
      if (last) {
        piece.cmd = enable_xtls_ ? kCmdDirect : kCmdEnd;
        tx_padding_ = false;
        tx_direct_ = enable_xtls_;
      }
    } else if (!is_tls12_or_above_ && packets_to_filter_ <= 1) {
      // 不是 TLS 1.2+：提前一包结束填充，剩下的原样跟在后面。
      piece.cmd = kCmdEnd;
      tx_padding_ = false;
      PadOne(piece, &out->tls);
      off += piece.n;
      out->tls.insert(out->tls.end(), data + off, data + n);
      return true;
    }
    PadOne(piece, &out->tls);
    off += piece.n;
  } while (off < body);
  // 边界之后的半条记录：cmd 2 之后直写套接字，cmd 1 之后照常走外层 TLS（不再填充）。
  std::vector<std::uint8_t>* tail = tx_direct_ ? &out->raw : &out->tls;
  tail->insert(tail->end(), data + body, data + n);
  return true;
}

bool VisionCtx::UnpadBuffered(std::vector<std::uint8_t>* out) {
  std::size_t off = 0;
  if (!rx_started_) {
    if (rx_buf_.size() < kFrameOverhead) {
      return true;  // 不够判断，等下一段
    }
    if (std::memcmp(&rx_buf_[0], uuid_, sizeof(uuid_)) != 0) {
      // 服务端没有填充（与 Xray 一样按原样交出），之后不再去填充。
      rx_padding_ = false;
      out->insert(out->end(), rx_buf_.begin(), rx_buf_.end());
      rx_buf_.clear();
      return true;
    }
    rx_started_ = true;
    off = sizeof(uuid_);
    rx_cmd_left_ = 5;
  }
  while (off < rx_buf_.size()) {
    if (rx_cmd_left_ > 0) {
      const int b = rx_buf_[off++];
      switch (rx_cmd_left_) {
        case 5: rx_cmd_ = b; break;
        case 4: rx_content_left_ = b << 8; break;
        case 3: rx_content_left_ |= b; break;
        case 2: rx_padding_left_ = b << 8; break;
        default: rx_padding_left_ |= b; break;
      }
      --rx_cmd_left_;
    } else if (rx_content_left_ > 0) {
      const std::size_t take =
          std::min(static_cast<std::size_t>(rx_content_left_), rx_buf_.size() - off);
      out->insert(out->end(), rx_buf_.begin() + static_cast<std::ptrdiff_t>(off),
                  rx_buf_.begin() + static_cast<std::ptrdiff_t>(off + take));
      off += take;
      rx_content_left_ -= static_cast<int>(take);
    } else if (rx_padding_left_ > 0) {
      const std::size_t take =
          std::min(static_cast<std::size_t>(rx_padding_left_), rx_buf_.size() - off);
      off += take;
      rx_padding_left_ -= static_cast<int>(take);
    }
    if (rx_cmd_left_ > 0 || rx_content_left_ > 0 || rx_padding_left_ > 0) {
      continue;
    }
    if (rx_cmd_ == kCmdContinue) {
      rx_cmd_left_ = 5;
      continue;
    }
    if (rx_cmd_ != kCmdEnd && rx_cmd_ != kCmdDirect) {
      return false;
    }
    // 填充结束：帧后面的字节已经不是 Vision 帧，原样交出。
    rx_padding_ = false;
    rx_direct_ = rx_cmd_ == kCmdDirect;
    out->insert(out->end(), rx_buf_.begin() + static_cast<std::ptrdiff_t>(off), rx_buf_.end());
    off = rx_buf_.size();
  }
  rx_buf_.erase(rx_buf_.begin(), rx_buf_.begin() + static_cast<std::ptrdiff_t>(off));
  return true;
}

bool VisionCtx::Unpad(const std::uint8_t* data, std::size_t n, std::vector<std::uint8_t>* out) {
  if (out == 0 || (data == 0 && n > 0)) {
    return false;
  }
  const std::size_t start = out->size();
  if (rx_padding_) {
    rx_buf_.insert(rx_buf_.end(), data, data + n);
    if (!UnpadBuffered(out)) {
      return false;
    }
  } else {
    out->insert(out->end(), data, data + n);
  }
  // Xray 在去填充之后看内层字节（下行 ServerHello 决定能否直连）。
  if (out->size() > start) {
    Filter(&(*out)[start], out->size() - start);
  }
  return true;
}

}  // namespace protocol
}  // namespace pcli
