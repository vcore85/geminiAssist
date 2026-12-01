#include "pcli/stack/hot_converge.hpp"

#include "pcli/log.hpp"
#include "pcli/route/table.hpp"
#if defined(PCLI_HAS_HYSTERIA2)
#include "pcli/net/hy2.hpp"
#endif
#if defined(PCLI_HAS_HY2MESH)
#include "pcli/net/hy2m.hpp"
#endif
#if defined(PCLI_HAS_TUIC)
#include "pcli/net/tuic.hpp"
#endif
#if defined(PCLI_HAS_XHTTP)
#include "pcli/stack/xhttp_pool.hpp"
#endif

#include <utility>
#include <vector>

namespace pcli {
namespace stack {

bool ConvergeConfig(const route::Table* table, std::uint32_t* seen, const ConvergePools& pools) {
  if (table == 0 || seen == 0) {
    return false;
  }
  const std::uint32_t e = table->ConfigEpoch();
  if (e == *seen) {
    return false;
  }
  *seen = e;
  std::vector<std::pair<std::uint32_t, std::uint16_t> > eps;
  table->QuicEndpoints(&eps);
#if defined(PCLI_HAS_HYSTERIA2)
  if (pools.hy2 != 0) {
    pools.hy2->Prune(eps);
  }
#endif
#if defined(PCLI_HAS_HY2MESH)
  if (pools.hy2m != 0) {
    pools.hy2m->Prune(eps);
  }
#endif
#if defined(PCLI_HAS_TUIC)
  if (pools.tuic != 0) {
    pools.tuic->Prune(eps);
  }
#endif
#if defined(PCLI_HAS_XHTTP)
  if (pools.xhttp != 0 && !table->LastSwapIncremental()) {
    pools.xhttp->RetireAll();
  }
#endif
  return true;
}

bool ConvergeConfig(const route::Table* table, std::uint32_t* seen, hy2::Pool* hy,
                    tuic::Pool* tu, XhttpPool* xp) {
  ConvergePools pools;
  pools.hy2 = hy;
  pools.tuic = tu;
  pools.xhttp = xp;
  return ConvergeConfig(table, seen, pools);
}

}  // namespace stack
}  // namespace pcli
