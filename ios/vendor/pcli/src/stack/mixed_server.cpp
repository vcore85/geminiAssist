// Mixed-only production driver; also used by the standalone integration harness.
#include "pcli/route/table.hpp"
#include "pcli/stack/mixed_inbound.hpp"
#include "pcli/stack/api_hub.hpp"
#include "pcli/stack/debug_hub.hpp"
#include "pcli/stack/dns_inbound.hpp"
#include "pcli/stack/stop.hpp"
#include "pcli/stack/hot_converge.hpp"
#include "pcli/stack/urltest.hpp"
#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
#include "pcli/net/hy2m_lite.hpp"
#endif
#if defined(PCLI_HAS_TCPMESH)
#include "pcli/net/tcpmesh.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif
#if defined(PCLI_HAS_XHTTP)
#include "pcli/stack/xhttp_pool.hpp"
#endif

#include <poll.h>
#include <signal.h>

#include <iostream>
#include <vector>

namespace {
volatile sig_atomic_t g_stop = 0;
volatile sig_atomic_t g_reload = 0;
void OnSignal(int) { g_stop = 1; }
void OnHup(int) { g_reload = 1; }
}  // namespace

int pcli::stack::RunMixed(const std::string& config, const char* label) {
  pcli::route::Table table;
  if (!table.LoadFile(config) || !table.PrepareChains()) {
    return 1;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  pcli::hy2::Pool hy2;
#endif
#if defined(PCLI_HAS_HY2MESH)
  pcli::hy2m::Pool hy2m;
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  pcli::hy2ml::Pool hy2ml;
#endif
#if defined(PCLI_HAS_TCPMESH)
  pcli::tcpmesh::Pool tcpmesh;
#endif
#if defined(PCLI_HAS_TUIC)
  pcli::tuic::Pool tuic;
#endif
#if defined(PCLI_HAS_XHTTP)
  pcli::stack::XhttpPool xhttp;
  pcli::stack::XhttpPool::SetCurrent(&xhttp);
#endif
  pcli::stack::MixedInbound mixed;
  if (!mixed.Open(&table) || !mixed.Active()) {
    std::cerr << label << " needs an active mixed listener\n";
    return 1;
  }
#if defined(PCLI_HAS_HYSTERIA2)
  mixed.SetHy2Pool(&hy2);
#endif
#if defined(PCLI_HAS_HY2MESH)
  mixed.SetHy2mPool(&hy2m);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
  mixed.SetHy2mlPool(&hy2ml);
#endif
#if defined(PCLI_HAS_TCPMESH)
  mixed.SetTcpMeshPool(&tcpmesh);
#endif
#if defined(PCLI_HAS_TUIC)
  mixed.SetTuicPool(&tuic);
#endif
  pcli::stack::DebugHub& dbg = pcli::stack::DebugHub::Instance();
  if (!table.DebugListen().empty() && !dbg.Start(table.DebugListen())) {
    std::cerr << label << " debug_listen failed\n";
    return 1;
  }
  mixed.SetEgress("");
  pcli::stack::DnsInbound dns_in;
  dns_in.SetMaxPending(table.MaxUdp());
  if (!dns_in.Open(table)) {
    std::cerr << label << " dns listen failed\n";
    return 1;
  }
  pcli::stack::DnsInbound::SetCurrent(&dns_in);
  pcli::stack::ApiHub& api = pcli::stack::ApiHub::Instance();
  {
    pcli::stack::ApiStackInfo info;
    info.stack = label;
    info.mixed_port = table.MixedListenPort();
    info.mixed_host = table.MixedListenHost();
    info.dns = &dns_in;
    api.Start(&table, info);
  }
  ::signal(SIGTERM, OnSignal);
  ::signal(SIGINT, OnSignal);
  ::signal(SIGHUP, OnHup);
  std::uint32_t cfg_epoch = table.ConfigEpoch();
  pcli::route::Table::SetRestartHook(&pcli::stack::RequestRestart);
  std::cout.setf(std::ios::unitbuf);
  std::cout << label << " ready\n";
  // With no TUN to reattach, restart requests terminate this driver.
  while (!g_stop && !pcli::stack::StopRequested()) {
    if (g_reload || pcli::stack::ConsumeReload()) {
      g_reload = 0;
      table.StartHotReload(true);  // SIGHUP（LuCI）：配置为准
    }
    if (pcli::stack::ConvergeConfig(&table, &cfg_epoch,
#if defined(PCLI_HAS_HYSTERIA2)
                                    &hy2,
#else
                                    0,
#endif
#if defined(PCLI_HAS_TUIC)
                                    &tuic,
#else
                                    0,
#endif
#if defined(PCLI_HAS_XHTTP)
                                    &xhttp)) {
#else
                                    0)) {
#endif
      pcli::stack::StartUrltestProbes(&table);
    }
    std::vector<pollfd> pfds;
    mixed.FillPoll(&pfds);
#if defined(PCLI_HAS_HYSTERIA2)
    hy2.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_TUIC)
    tuic.AppendPoll(&pfds);
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp.AppendPoll(&pfds);
    const int xw = xhttp.WaitMs();
#endif
    dbg.FillPoll(&pfds);
    api.FillPoll(&pfds);
    dns_in.FillPoll(&pfds);
    int w = mixed.WaitMs();
    api.ClampWait(&w);
    const int dw = dns_in.WaitMs();
    if (dw >= 0 && (w < 0 || dw < w)) {
      w = dw;
    }
#if defined(PCLI_HAS_HYSTERIA2)
    const int hw = hy2.WaitMs();
    if (hw >= 0 && (w < 0 || hw < w)) {
      w = hw;
    }
#endif
#if defined(PCLI_HAS_HY2MESH)
    const int hmw = hy2m.WaitMs();
    if (hmw >= 0 && (w < 0 || hmw < w)) {
      w = hmw;
    }
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    const int hmlw = hy2ml.NextWaitMs();
    if (hmlw >= 0 && (w < 0 || hmlw < w)) {
      w = hmlw;
    }
#endif
#if defined(PCLI_HAS_TCPMESH)
    const int tmw = tcpmesh.NextWaitMs();
    if (tmw >= 0 && (w < 0 || tmw < w)) {
      w = tmw;
    }
#endif
#if defined(PCLI_HAS_TUIC)
    const int tw = tuic.WaitMs();
    if (tw >= 0 && (w < 0 || tw < w)) {
      w = tw;
    }
#endif
#if defined(PCLI_HAS_XHTTP)
    if (xw >= 0 && (w < 0 || xw < w)) {
      w = xw;
    }
#endif
    if (::poll(pfds.empty() ? 0 : &pfds[0], pfds.size(), w < 0 ? 200 : w) < 0) {
      continue;
    }
#if defined(PCLI_HAS_HYSTERIA2)
    hy2.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml.Poll(pfds);
    hy2ml.Tick();
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh.Poll(pfds);
    tcpmesh.Tick();
#endif
#if defined(PCLI_HAS_TUIC)
    tuic.DriveAll(&pfds);
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp.DriveAll();
#endif
    mixed.Dispatch(pfds);
    dns_in.Dispatch(&table, pfds);
    dbg.Drive(pfds);
    api.Drive(pfds);
#if defined(PCLI_HAS_HYSTERIA2)
    hy2.DriveAll(0, false);
    dbg.SetHy2ConnsJson(hy2.ConnsJson());
#endif
#if defined(PCLI_HAS_HY2MESH)
    hy2m.DriveAll(0, false);
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
    hy2ml.Tick();
#endif
#if defined(PCLI_HAS_TCPMESH)
    tcpmesh.Tick();
#endif
#if defined(PCLI_HAS_HY2MESH) || defined(PCLI_HAS_HY2MESHLITE) || defined(PCLI_HAS_TCPMESH)
    if (dbg.Hy2mSnapshotDue()) {
#if defined(PCLI_HAS_HY2MESH)
      dbg.SetHy2mJson(hy2m.SessionsJson());
#endif
#if defined(PCLI_HAS_HY2MESHLITE)
      dbg.SetHy2mlJson(hy2ml.SessionsJson());
#endif
#if defined(PCLI_HAS_TCPMESH)
      dbg.SetTcpMeshJson(tcpmesh.SessionsJson());
#endif
    }
#endif
#if defined(PCLI_HAS_TUIC)
    tuic.DriveAll(0, false);
    dbg.SetTuicConnsJson(tuic.ConnsJson());
#endif
#if defined(PCLI_HAS_XHTTP)
    xhttp.DriveAll();
#endif
  }
  mixed.DropAll();
  std::cout << label << " clients=" << mixed.ClientCount() << "\n";
  return 0;
}
