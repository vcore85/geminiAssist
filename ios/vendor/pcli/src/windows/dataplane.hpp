#pragma once

#include "pcli/windows/tun_runtime.hpp"
#include "pcli/stack/netstack/host.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/udp_direct.hpp"
#include "pcli/stack/wg_hub.hpp"
#include "wait.hpp"
#include <memory>

namespace pcli {
namespace windows {
class ReloadControl;
class DnsService;
constexpr int kDataPlaneReload = 5;

/// Prepared before a reload is acknowledged; owns every mixed listener and host pool.
class DataPlane {
 public:
  DataPlane();
  ~DataPlane();
  bool Open(route::Table* table, const DataPlaneOptions& options);
  int Run(tun::Device* device, HANDLE stop, ReloadControl* reload);
 private:
  route::Table* table_ = nullptr;
  DataPlaneOptions options_;
  stack::netstack::Host host_;
  stack::UdpDirect udp_;
  stack::MixedInbound mixed_;
  std::unique_ptr<DnsService> dns_;
  stack::WgHub wg_;
  NetworkWait wait_;
};
}  // namespace windows
}  // namespace pcli
