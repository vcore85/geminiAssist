cmake_minimum_required(VERSION 3.21)
project(gemini_pcli LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(PCLI "${CMAKE_CURRENT_SOURCE_DIR}/../vendor/pcli")
file(STRINGS "${PCLI}/VERSION" PCLI_VERSION LIMIT_COUNT 1)
if(NOT PCLI_VERSION STREQUAL "0.2.307")
  message(FATAL_ERROR "Unexpected pcli source version: ${PCLI_VERSION}")
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "iOS")
  if(NOT PCLI_OPENSSL_PREFIX)
    message(FATAL_ERROR "Pass the pinned iPhoneOS OpenSSL prefix (build-native.sh)")
  endif()
  foreach(lib ssl crypto)
    add_library(ga_${lib} STATIC IMPORTED)
    set_target_properties(ga_${lib} PROPERTIES
      IMPORTED_LOCATION "${PCLI_OPENSSL_PREFIX}/lib/lib${lib}.a"
      INTERFACE_INCLUDE_DIRECTORIES "${PCLI_OPENSSL_PREFIX}/include")
  endforeach()
  set(tls_libraries ga_ssl ga_crypto)
else()
  find_package(OpenSSL 3 REQUIRED)
  set(tls_libraries OpenSSL::SSL OpenSSL::Crypto)
endif()
find_package(Threads REQUIRED)
if(CMAKE_SYSTEM_NAME STREQUAL "iOS")
  # Use only the SDK zlib, not a host Homebrew copy.
  add_library(ZLIB::ZLIB INTERFACE IMPORTED)
  target_link_libraries(ZLIB::ZLIB INTERFACE z)
else()
  find_package(ZLIB REQUIRED)
endif()

# No CLI, management servers, OS TUN/netstack runtime, Linux wire worker,
# DNS listener, QUIC, Mesh or XHTTP. The small netstack portion is the shared
# buffer pool used by OutboundTcp and validation. Device only owns a socketpair.
set(core_sources
  error.cpp json.cpp log.cpp
  net/packet.cpp net/socket.cpp net/route6.cpp net/sniff.cpp net/tls.cpp
  net/ws.cpp net/ws_key.cpp net/gun.cpp net/h2conn.cpp net/hpack.cpp net/anytls.cpp
  stack/mixed_inbound.cpp stack/stop.cpp stack/outbound_tcp.cpp stack/urltest.cpp
  stack/udp_tunnel.cpp stack/udp_nat.cpp stack/ss_udp.cpp stack/socks_udp.cpp
  stack/v6_edge.cpp stack/fake_ip_direct.cpp stack/netstack/pool.cpp
  route/table.cpp route/load.cpp route/chain.cpp route/hot_reload.cpp route/v6_relay.cpp
  route/load_wg.cpp
  route/dns.cpp route/fake_ip.cpp route/dns_upstream.cpp
  route/ruleset.cpp route/srs.cpp route/geogen.cpp route/mmdb.cpp
  outbound/registry.cpp outbound/direct.cpp
  protocol/vless.cpp protocol/vision.cpp protocol/vmess.cpp protocol/trojan.cpp
  protocol/ss2022.cpp protocol/socks5.cpp protocol/http.cpp crypto/blake3.cpp)
list(TRANSFORM core_sources PREPEND "${PCLI}/src/")
add_library(gemini_pcli_core STATIC pcli_ios.cpp profile.cpp packet_socket.cpp egress.cpp resolve.cpp ${core_sources})
target_include_directories(gemini_pcli_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" PRIVATE "${PCLI}/include")
target_compile_definitions(gemini_pcli_core PRIVATE
  PCLI_GEMINI_MIXED=1 PCLI_HAVE_ZLIB=1 PCLI_HAS_TLS_CLIENT=1
  PCLI_HAS_DIRECT=1 PCLI_HAS_VLESS=1 PCLI_HAS_VMESS=1 PCLI_HAS_TROJAN=1
  PCLI_HAS_SS2022=1 PCLI_HAS_SOCKS5=1 PCLI_HAS_HTTP=1 PCLI_HAS_ANYTLS=1
  PCLI_HAS_WS=1 PCLI_HAS_GUN=1)
target_link_libraries(gemini_pcli_core PUBLIC ${tls_libraries} ZLIB::ZLIB Threads::Threads)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "iOS")
  enable_testing()
  add_executable(ga_pcli_smoke smoke.cpp)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Force every object through the linker; an archive alone can hide missing symbols.
    target_link_libraries(ga_pcli_smoke PRIVATE -Wl,--whole-archive gemini_pcli_core -Wl,--no-whole-archive)
  else()
    target_link_libraries(ga_pcli_smoke PRIVATE gemini_pcli_core)
  endif()
  add_test(NAME mixed_smoke COMMAND ga_pcli_smoke "${CMAKE_CURRENT_SOURCE_DIR}/../Resources/cacert.pem")
  set_tests_properties(mixed_smoke PROPERTIES TIMEOUT 20)
  add_executable(ga_policy_checks policy_test.cpp)
  target_link_libraries(ga_policy_checks PRIVATE gemini_pcli_core)
  add_test(NAME strict_policy COMMAND ga_policy_checks)
  set_tests_properties(strict_policy PROPERTIES TIMEOUT 10)
endif()
