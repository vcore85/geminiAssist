#pragma once

/**
 * @file wg_hub.hpp
 * @brief wireguard 出站在栈里的入口：L3 分流（Divert）+ 隧道的 poll/计时，
 *        以及给"已在栈内终结、需要再拨 wg"的 TCP/UDP 用的 pin 拨号。
 *
 * 与 hy2/tuic/direct 并存：每个从 TUN 读到的包先问 Divert，
 * 目的地址按路由（含 urltest/selector 解析、DNS 学到的域名）判定为 wireguard 出站时才被拿走，
 * 其余包原样交回各栈。只有配置了 wg 出站时 Divert 才做事。
 */

#include "pcli/net/socket.hpp"
#include "pcli/stack/flow.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace route {
class Table;
}
namespace tun {
class Device;
}
namespace stack {

class WgTunnel;

/// WgHub::Open 的参数。
struct WgHubOpt {
  tun::Device* device;
  std::string egress;
  /// stack=system：内核 listener 经 TUN 回给客户端的包（src=TUN 地址、sport=listen 端口）不分流。
  std::uint32_t skip_src_be;
  std::uint16_t skip_sport;
  WgHubOpt();
};

class WgHub {
 public:
  WgHub();
  ~WgHub();
  WgHub(const WgHub&) = delete;
  WgHub& operator=(const WgHub&) = delete;

  /// 按路由表里的 wg 出站建隧道。没有 wg 出站时返回 true 且 Active() 为假。
  bool Open(const route::Table* rules, const WgHubOpt& opt);
  void Close();
  bool Active() const;
  /// TUN 读到的包：属于 wg 出站则拿走（原地改写）并返回 true。
  bool Divert(std::uint8_t* pkt, std::size_t n);
  void FillPoll(std::vector<net::PollFd>* pfds);
  /// 处理本 hub 的 fd（按 fd 号匹配，不依赖位置）并跑计时器。
  void Dispatch(const std::vector<net::PollFd>& pfds);
  int WaitMs() const;
  void SetEgress(const std::string& egress);
  /// 调试输出一行统计。
  std::string StatsLine() const;
  /// 调试 JSON 片段 `"wg":[{...}]`；没有隧道时返回空串。
  std::string StatsJson() const;

 private:
  /// 没有带条件的规则时 flow 全 0，等同只按目的 IP 缓存。
  int Lookup(std::uint32_t dst_be, const route::FlowInfo& flow);
  int FindTunnel(const std::string& name) const;

  struct CacheSlot {
    std::uint32_t dst_be;
    route::FlowInfo flow;
    std::uint32_t gen;
    int tunnel;
    bool valid;
  };

  const route::Table* rules_;
  WgHubOpt opt_;
  /// 裸指针 + 析构里 delete：禁用 wireguard 时 WgTunnel 不参与链接。
  std::vector<WgTunnel*> tunnels_;
  CacheSlot cache_[256];
  /// UDP 流认出的 QUIC / DNS（规则 protocol 条件）。
  FlowProtoMemo protos_;
};

/// pin 拨号：建非阻塞 TCP，绑 TUN 网卡、先 bind 拿本地端口并登记 pin，再 connect。
/// SYN 从 TUN 回到栈时 Divert 按 pin 送进 outbound 对应隧道。wg 未启用返回 -1。
net::Socket WgConnectTcp(const std::string& outbound, std::uint32_t be_addr, std::uint16_t port);

/// pin 拨号的 UDP 版：返回已 connect 的非阻塞 UDP socket（绑 TUN），-1 失败。
net::Socket WgConnectUdp(const std::string& outbound, std::uint32_t be_addr, std::uint16_t port);

/// 当前是否有活跃的 wg hub（决定 wireguard 判定能否拨号）。
bool WgAvailable();

}  // namespace stack
}  // namespace pcli
