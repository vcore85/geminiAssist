#include "capture_guard.hpp"

#include <fwpmu.h>
#include <objbase.h>
#include <initializer_list>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <cstdlib>
#include <cwchar>

namespace pcli {
namespace windows {
namespace {

#if defined(__MINGW32__)
// MinGW's fwpmu.h omits these built-in identifiers. Values are the Windows SDK
// ABI (um/fwpmu.h); keep them local rather than depending on uuid.lib contents.
const GUID FWPM_LAYER_ALE_AUTH_CONNECT_V4 = {0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}};
const GUID FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 = {0xe1cd9fe7, 0xf4b5, 0x4273, {0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}};
const GUID FWPM_LAYER_ALE_AUTH_CONNECT_V6 = {0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}};
const GUID FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 = {0xa3b42c97, 0x9f04, 0x4672, {0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}};
const GUID FWPM_CONDITION_IP_PROTOCOL = {0x3971ef2b, 0x623e, 0x4f9a, {0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}};
const GUID FWPM_CONDITION_IP_LOCAL_PORT = {0x0c1ba1af, 0x5765, 0x453f, {0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}};
const GUID FWPM_CONDITION_IP_REMOTE_PORT = {0xc35a604d, 0xd22b, 0x4e1a, {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}};
const GUID FWPM_CONDITION_IP_REMOTE_ADDRESS = {0xb235ae9a, 0x1d64, 0x49b8, {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}};
const GUID FWPM_CONDITION_IP_LOCAL_ADDRESS = {0xd9ee00de, 0xc1ef, 0x4617, {0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}};
const GUID FWPM_CONDITION_ALE_APP_ID = {0xd78e1e87, 0x8644, 0x4ea5, {0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}};
const GUID FWPM_CONDITION_FLAGS = {0x632ce23b, 0x5167, 0x435c, {0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}};
const GUID FWPM_CONDITION_IP_LOCAL_INTERFACE = {0x4cd62a49, 0x59c3, 0x4969, {0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}};
const GUID& FWPM_CONDITION_ICMP_TYPE = FWPM_CONDITION_IP_LOCAL_PORT;
const GUID& FWPM_CONDITION_ICMP_CODE = FWPM_CONDITION_IP_REMOTE_PORT;
#endif
constexpr UINT32 kDynamicSession = 0x00000001;  // FWPM_SESSION_FLAG_DYNAMIC

const GUID* const kLayers[] = {
    &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    &FWPM_LAYER_ALE_AUTH_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};

FWPM_FILTER_CONDITION0 UintCondition(const GUID& key, FWP_DATA_TYPE type,
                                    UINT32 value) {
  FWPM_FILTER_CONDITION0 condition = {};
  condition.fieldKey = key;
  condition.matchType = FWP_MATCH_EQUAL;
  condition.conditionValue.type = type;
  if (type == FWP_UINT8) condition.conditionValue.uint8 = static_cast<UINT8>(value);
  else if (type == FWP_UINT16) condition.conditionValue.uint16 = static_cast<UINT16>(value);
  else condition.conditionValue.uint32 = value;
  return condition;
}

DWORD AddFilter(HANDLE engine, const GUID& sublayer, const GUID& layer,
                FWP_ACTION_TYPE action, FWPM_FILTER_CONDITION0* conditions,
                UINT32 count, UINT64* id = nullptr) {
  FWPM_FILTER0 filter = {};
  filter.displayData.name = const_cast<wchar_t*>(L"Prism capture guard");
  filter.layerKey = layer;
  filter.subLayerKey = sublayer;
  // A soft permit lets blocks in other sublayers continue to apply.
  filter.action.type = action;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = action == FWP_ACTION_BLOCK ? 0 : 15;
  filter.numFilterConditions = count;
  filter.filterCondition = conditions;
  return FwpmFilterAdd0(engine, &filter, nullptr, id);
}

DWORD AddAllLayers(HANDLE engine, const GUID& sublayer, FWP_ACTION_TYPE action,
                   FWPM_FILTER_CONDITION0* conditions, UINT32 count,
                   UINT64* ids = nullptr) {
  for (unsigned i = 0; i != 4; ++i) {
    DWORD error = AddFilter(engine, sublayer, *kLayers[i], action, conditions,
                            count, ids ? &ids[i] : nullptr);
    if (error != ERROR_SUCCESS) return error;
  }
  return ERROR_SUCCESS;
}

DWORD AddControlFilters(HANDLE engine, const GUID& sublayer) {
  // DHCPv4: requests are broadcasts, responses use the server/client ports.
  FWPM_FILTER_CONDITION0 v4[] = {
      UintCondition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, 17),
      UintCondition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, 68),
      UintCondition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 67),
      UintCondition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32, 0xffffffffu)};
  DWORD error = AddFilter(engine, sublayer, *kLayers[0], FWP_ACTION_PERMIT, v4, 4);
  if (error) return error;
  error = AddFilter(engine, sublayer, *kLayers[1], FWP_ACTION_PERMIT, v4, 3);
  if (error) return error;

  FWP_V6_ADDR_AND_MASK link_local = {};
  link_local.addr[0] = 0xfe;
  link_local.addr[1] = 0x80;
  link_local.prefixLength = 10;
  FWP_BYTE_ARRAY16 multicast = {};
  multicast.byteArray16[0] = 0xff;
  multicast.byteArray16[1] = 0x02;
  multicast.byteArray16[13] = 1;
  multicast.byteArray16[15] = 2;  // ff02::1:2
  FWPM_FILTER_CONDITION0 v6[5] = {
      UintCondition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, 17),
      UintCondition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, 546),
      UintCondition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 547), {}, {}};
  v6[3].fieldKey = FWPM_CONDITION_IP_LOCAL_ADDRESS;
  v6[3].matchType = FWP_MATCH_EQUAL;
  v6[3].conditionValue.type = FWP_V6_ADDR_MASK;
  v6[3].conditionValue.v6AddrMask = &link_local;
  v6[4].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
  v6[4].matchType = FWP_MATCH_EQUAL;
  v6[4].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
  v6[4].conditionValue.byteArray16 = &multicast;
  error = AddFilter(engine, sublayer, *kLayers[2], FWP_ACTION_PERMIT, v6, 5);
  if (error) return error;
  multicast.byteArray16[1] = 0x05;
  multicast.byteArray16[15] = 3;  // ff05::1:3
  error = AddFilter(engine, sublayer, *kLayers[2], FWP_ACTION_PERMIT, v6, 5);
  if (error) return error;
  v6[4].conditionValue.type = FWP_V6_ADDR_MASK;
  v6[4].conditionValue.v6AddrMask = &link_local;
  error = AddFilter(engine, sublayer, *kLayers[3], FWP_ACTION_PERMIT, v6, 5);
  if (error) return error;

  // ALE exposes ICMP type/code but not hop limit. Restrict router messages
  // to their standard direction and address; neighbor messages need both.
  FWPM_FILTER_CONDITION0 ndp[4] = {
      UintCondition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, 58),
      UintCondition(FWPM_CONDITION_ICMP_TYPE, FWP_UINT16, 133),
      UintCondition(FWPM_CONDITION_ICMP_CODE, FWP_UINT16, 0), {}};
  FWP_BYTE_ARRAY16 routers = {};
  routers.byteArray16[0] = 0xff;
  routers.byteArray16[1] = 0x02;
  routers.byteArray16[15] = 2;
  ndp[3].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
  ndp[3].matchType = FWP_MATCH_EQUAL;
  ndp[3].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
  ndp[3].conditionValue.byteArray16 = &routers;
  error = AddFilter(engine, sublayer, *kLayers[2], FWP_ACTION_PERMIT, ndp, 4);
  if (error) return error;
  ndp[3].conditionValue.type = FWP_V6_ADDR_MASK;
  ndp[3].conditionValue.v6AddrMask = &link_local;
  for (UINT16 type : {static_cast<UINT16>(134), static_cast<UINT16>(137)}) {
    ndp[1].conditionValue.uint16 = type;
    error = AddFilter(engine, sublayer, *kLayers[3], FWP_ACTION_PERMIT, ndp, 4);
    if (error) return error;
  }
  for (UINT16 type : {static_cast<UINT16>(135), static_cast<UINT16>(136)}) {
    ndp[1].conditionValue.uint16 = type;
    for (unsigned i = 2; i != 4; ++i) {
      error = AddFilter(engine, sublayer, *kLayers[i], FWP_ACTION_PERMIT, ndp, 3);
      if (error) return error;
    }
  }
  return ERROR_SUCCESS;
}

// CPE start.sh keeps the LAN prefix on the main table (pref 900). Windows
// auto-route already prefers those more-specific routes, but the block-all
// filter then drops them. Permit the same private prefixes so LAN hosts can
// reach this machine and this machine can reach the LAN. Public bypass stays blocked.
DWORD AddLanFilters(HANDLE engine, const GUID& sublayer) {
  const FWP_V4_ADDR_AND_MASK prefixes[] = {
      {0x0a000000u, 0xff000000u},  // 10.0.0.0/8
      {0xac100000u, 0xfff00000u},  // 172.16.0.0/12
      {0xc0a80000u, 0xffff0000u},  // 192.168.0.0/16
      {0xa9fe0000u, 0xffff0000u},  // 169.254.0.0/16
  };
  for (const FWP_V4_ADDR_AND_MASK& prefix : prefixes) {
    FWP_V4_ADDR_AND_MASK mask = prefix;
    FWPM_FILTER_CONDITION0 condition = {};
    condition.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    condition.matchType = FWP_MATCH_EQUAL;
    condition.conditionValue.type = FWP_V4_ADDR_MASK;
    condition.conditionValue.v4AddrMask = &mask;
    for (unsigned layer = 0; layer != 2; ++layer) {
      const DWORD error = AddFilter(engine, sublayer, *kLayers[layer], FWP_ACTION_PERMIT,
                                    &condition, 1);
      if (error) return error;
    }
  }
  return ERROR_SUCCESS;
}

// A localhost portproxy listener is loopback, but its backend connection is not.
// Trust only registered IPv4 forwards to an on-link virtual adapter, and only
// the Windows IP Helper host. Never exempt the virtual subnet or DNS.
bool VirtualPeer(IN_ADDR address, NET_LUID* luid) {
  SOCKADDR_INET destination = {};
  destination.Ipv4.sin_family = AF_INET;
  destination.Ipv4.sin_addr = address;
  MIB_IPFORWARD_ROW2 route = {};
  SOCKADDR_INET source = {};
  if (GetBestRoute2(nullptr, 0, nullptr, &destination, 0, &route, &source) != NO_ERROR ||
      route.Loopback || route.DestinationPrefix.PrefixLength <= 1 ||
      route.NextHop.Ipv4.sin_addr.s_addr != 0) return false;
  MIB_IF_ROW2 adapter = {};
  adapter.InterfaceLuid = route.InterfaceLuid;
  if (GetIfEntry2(&adapter) != NO_ERROR || adapter.Type != IF_TYPE_ETHERNET_CSMACD ||
      adapter.InterfaceAndOperStatusFlags.HardwareInterface) return false;
  *luid = route.InterfaceLuid;
  return true;
}

DWORD AddPortProxyFilters(HANDLE engine, const GUID& sublayer) {
  HKEY key = nullptr;
  LONG result = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Services\\PortProxy\\v4tov4\\tcp",
      0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
  if (result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND) return NO_ERROR;
  if (result != ERROR_SUCCESS) return static_cast<DWORD>(result);
  wchar_t path[MAX_PATH];
  const UINT length = GetSystemDirectoryW(path, MAX_PATH);
  DWORD error = length == 0 ? GetLastError() : NO_ERROR;
  constexpr wchar_t suffix[] = L"\\svchost.exe";
  if (!error && length + sizeof(suffix) / sizeof(suffix[0]) > MAX_PATH)
    error = ERROR_INSUFFICIENT_BUFFER;
  FWP_BYTE_BLOB* app_id = nullptr;
  if (!error) {
    std::wcscpy(path + length, suffix);
    error = FwpmGetAppIdFromFileName0(path, &app_id);
  }
  for (DWORD index = 0; !error; ++index) {
    wchar_t name[64] = {};
    wchar_t target[64] = {};
    DWORD name_size = 64, target_size = sizeof(target), type = 0;
    result = RegEnumValueW(key, index, name, &name_size, nullptr, &type,
                          reinterpret_cast<BYTE*>(target), &target_size);
    if (result == ERROR_NO_MORE_ITEMS) break;
    if (result == ERROR_MORE_DATA) continue;
    if (result != ERROR_SUCCESS) { error = static_cast<DWORD>(result); break; }
    if (type != REG_SZ || target_size < sizeof(wchar_t) ||
        target_size > sizeof(target) || target_size % sizeof(wchar_t) != 0 ||
        target[target_size / sizeof(wchar_t) - 1] != L'\0') continue;
    wchar_t* separator = std::wcschr(target, L'/');
    if (!separator) continue;
    *separator++ = L'\0';
    if (*separator < L'0' || *separator > L'9') continue;
    wchar_t* end = nullptr;
    const unsigned long port = std::wcstoul(separator, &end, 10);
    if (*end != L'\0' || port == 0 || port > 65535 || port == 53) continue;
    IN_ADDR address = {};
    NET_LUID luid = {};
    if (InetPtonW(AF_INET, target, &address) != 1 || !VirtualPeer(address, &luid)) continue;
    FWPM_FILTER_CONDITION0 conditions[5] = {
        UintCondition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_TCP),
        UintCondition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32, ntohl(address.s_addr)),
        UintCondition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, static_cast<UINT16>(port)), {}, {}};
    conditions[3].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    conditions[3].matchType = FWP_MATCH_EQUAL;
    conditions[3].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conditions[3].conditionValue.byteBlob = app_id;
    conditions[4].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
    conditions[4].matchType = FWP_MATCH_EQUAL;
    conditions[4].conditionValue.type = FWP_UINT64;
    conditions[4].conditionValue.uint64 = &luid.Value;
    error = AddFilter(engine, sublayer, *kLayers[0], FWP_ACTION_PERMIT, conditions, 5);
  }
  if (app_id) FwpmFreeMemory0(reinterpret_cast<void**>(&app_id));
  RegCloseKey(key);
  return error;
}

}  // namespace

CaptureGuard::~CaptureGuard() { Close(); }

DWORD CaptureGuard::Open() {
  if (engine_) return ERROR_SUCCESS;
  GUID sublayer = {};
  HRESULT hr = CoCreateGuid(&sublayer);
  if (FAILED(hr)) return static_cast<DWORD>(hr);

  wchar_t path[32768];
  DWORD length = GetModuleFileNameW(nullptr, path, static_cast<DWORD>(sizeof(path) / sizeof(path[0])));
  if (!length) return GetLastError();
  if (length >= sizeof(path) / sizeof(path[0])) return ERROR_INSUFFICIENT_BUFFER;
  FWP_BYTE_BLOB* app_id = nullptr;
  DWORD error = FwpmGetAppIdFromFileName0(path, &app_id);
  if (error) return error;

  FWPM_SESSION0 session = {};
  session.displayData.name = const_cast<wchar_t*>(L"Prism capture guard");
  session.flags = kDynamicSession;
  session.txnWaitTimeoutInMSec = INFINITE;
  HANDLE engine = nullptr;
  error = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
  if (error) {
    FwpmFreeMemory0(reinterpret_cast<void**>(&app_id));
    return error;
  }
  error = FwpmTransactionBegin0(engine, 0);
  if (!error) {
    FWPM_SUBLAYER0 layer = {};
    layer.subLayerKey = sublayer;
    layer.displayData.name = const_cast<wchar_t*>(L"Prism capture guard");
    layer.weight = 0xffff;
    error = FwpmSubLayerAdd0(engine, &layer, nullptr);
    FWPM_FILTER_CONDITION0 app = {};
    app.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    app.matchType = FWP_MATCH_EQUAL;
    app.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    app.conditionValue.byteBlob = app_id;
    if (!error) error = AddAllLayers(engine, sublayer, FWP_ACTION_PERMIT, &app, 1);
    FWPM_FILTER_CONDITION0 loopback = UintCondition(FWPM_CONDITION_FLAGS, FWP_UINT32,
                                                     FWP_CONDITION_FLAG_IS_LOOPBACK);
    loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
    if (!error) error = AddAllLayers(engine, sublayer, FWP_ACTION_PERMIT, &loopback, 1);
    if (!error) error = AddControlFilters(engine, sublayer);
    if (!error) error = AddPortProxyFilters(engine, sublayer);
    if (!error) error = AddLanFilters(engine, sublayer);
    if (!error) error = AddAllLayers(engine, sublayer, FWP_ACTION_BLOCK, nullptr, 0);
    if (!error) error = FwpmTransactionCommit0(engine);
    if (error) FwpmTransactionAbort0(engine);
  }
  FwpmFreeMemory0(reinterpret_cast<void**>(&app_id));
  if (error) {
    FwpmEngineClose0(engine);
    return error;
  }
  engine_ = engine;
  sublayer_ = sublayer;
  return ERROR_SUCCESS;
}

DWORD CaptureGuard::SetInterface(NET_LUID luid) {
  if (!engine_) return ERROR_INVALID_HANDLE;
  if (luid.Value == interface_luid_) return ERROR_SUCCESS;
  DWORD error = FwpmTransactionBegin0(engine_, 0);
  if (error) return error;
  UINT64 new_ids[4] = {};
  for (unsigned i = 0; i != 4 && !error; ++i) {
    if (interface_filters_[i]) error = FwpmFilterDeleteById0(engine_, interface_filters_[i]);
  }
  if (!error && luid.Value) {
    FWPM_FILTER_CONDITION0 condition = {};
    condition.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
    condition.matchType = FWP_MATCH_EQUAL;
    condition.conditionValue.type = FWP_UINT64;
    condition.conditionValue.uint64 = &luid.Value;
    error = AddAllLayers(engine_, sublayer_, FWP_ACTION_PERMIT, &condition, 1, new_ids);
  }
  if (!error) error = FwpmTransactionCommit0(engine_);
  if (error) {
    FwpmTransactionAbort0(engine_);
    return error;
  }
  for (unsigned i = 0; i != 4; ++i) interface_filters_[i] = new_ids[i];
  interface_luid_ = luid.Value;
  return ERROR_SUCCESS;
}

DWORD CaptureGuard::Close() {
  if (!engine_) return ERROR_SUCCESS;
  DWORD error = FwpmEngineClose0(engine_);
  if (!error) {
    engine_ = nullptr;
    sublayer_ = {};
    interface_luid_ = 0;
    for (auto& id : interface_filters_) id = 0;
  }
  return error;
}

}  // namespace windows
}  // namespace pcli
