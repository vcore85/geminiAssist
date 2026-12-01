#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pcli {
namespace stack {
namespace netstack {

/// 每块 4KB。发送缓冲、接收缓冲、乱序和待写帧都从这里切。
const std::uint32_t kBlockBytes = 4096;
/// 不写大小时的池。启动时一次拿齐，热路径不再向系统要内存。
/// UDX710 空闲常只剩 30–50MB；默认 8MB。20m/32m 易 OOM，勿抬默认。
const std::uint32_t kDefaultPoolBytes = 8u * 1024u * 1024u;
/// 一条连接接收方向、发送方向各自的默认上限（8m 池下 256k 更稳）。
const std::uint32_t kDefaultConnBytes = 256u * 1024u;
/// 握手初始接收窗口。填满且应用读走后可翻倍，非忙流最高到 conn 上限。
const std::uint32_t kRcvInitBytes = 64u * 1024u;
/// 忙流提升目标（仅 inbound.netstack_busy_rwnd / --netstack-busy-rwnd）。
const std::uint32_t kRcvBusyBytes = 1024u * 1024u;
/// 近 1s 下行速率阈值（字节/秒）。约 200KB/s。
const std::uint32_t kBusyDownBps = 200u * 1024u;
/// 采样间隔。
const std::uint64_t kBusySampleUs = 1000000ull;
/// 连续超阈值样本数后才提升；连续低于后降回默认。
const int kBusyPromoteN = 2;
const int kBusyDemoteN = 3;
/// 同时持有 1MB 大窗的 EST 上限。2×1MB，避免 max_conn×busy 掏空池。
const int kBusyMaxFlows = 2;
/// 从出站多读进发送缓冲的下限，再和两倍拥塞窗口取较大者。
const std::uint32_t kReadAheadBytes = 64u * 1024u;
/// 窗口增长和下载预读不能动用的字节，留给新连接的初始窗口。
const std::uint32_t kAdmitBytes = 2u * 1024u * 1024u;
/// 下行保底：池被各连接的接收预留占满（普通拉取额度为 0）时，每条连接 send buf
/// 低于这个量仍可动用入场预留去拉出站数据。否则 ~90 条 EST × 64KB 接收预留就把
/// 8MB 池压到预留线以下，所有下行停住，出站（hy2）侧缓冲囤满不放。
const std::uint32_t kDownFloorBytes = 16u * 1024u;
/// 留给组帧的块数，约 1MB。
const std::uint32_t kTxHoldBlocks = 256;
const std::uint32_t kPoolMinBytes = 2u * 1024u * 1024u;
const std::uint32_t kPoolMaxBytes = 128u * 1024u * 1024u;
const std::uint32_t kConnMinBytes = 4096;
/// 超过窗口缩放 7 能通告的部分会在对齐时收进 65535<<7。
const std::uint32_t kConnMaxBytes = 8u * 1024u * 1024u;
const std::uint32_t kScratchBytes = 65536;

/// 对齐之后的池和单连接上限。
struct PoolBudget {
  std::uint32_t pool_bytes;
  std::uint32_t conn_bytes;
  std::uint32_t rcv_init;
  int blocks;
  int tx_hold;
  int admit;
  PoolBudget();
};

/// 范围不合法时的说明。配置、命令行和启动共用这一句。
const char* BudgetRangeText();

/// 解析 8m、256k 或裸字节。后缀可以再带一个 b。
bool ParseByteSize(const std::string& text, std::uint32_t* out);

/// 向下对齐到 4KB 并检查范围。传入 0 表示用默认。
bool FitBudget(std::uint32_t pool_bytes, std::uint32_t conn_bytes, PoolBudget* out);

/// 写成 8m 或 256k。dst 至少要能放下十几字节。
void FormatByteSize(std::uint32_t n, char* dst, std::size_t cap);

}  // namespace netstack
}  // namespace stack
}  // namespace pcli
