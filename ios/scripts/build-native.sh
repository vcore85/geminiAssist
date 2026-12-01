#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'build-native: %s\n' "$*" >&2; exit 1; }
[[ $(uname -s) == Darwin ]] || fail 'requires macOS with Xcode (Linux smoke: cmake -S ios/Native -B /tmp/ga-pcli-build)'
for tool in xcodebuild xcrun cmake perl make curl shasum tar; do
  command -v "$tool" >/dev/null || fail "required tool not found: $tool"
done
xcodebuild -version >/dev/null || fail 'select an Xcode installation with xcode-select'

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
cc=$(xcrun --sdk iphoneos --find clang)
cxx=$(xcrun --sdk iphoneos --find clang++)
min_ios=17.0
jobs=${GA_BUILD_JOBS:-$(sysctl -n hw.logicalcpu)}
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || fail 'GA_BUILD_JOBS must be a positive integer'
export IPHONEOS_DEPLOYMENT_TARGET=$min_ios

out="$root/build/native"
cache="$out/downloads"
mkdir -p "$cache"
work=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
# Never leave a stale archive at the path the App build consumes after failure.
rm -f -- "$out/libgemini_pcli.a"

verify() { printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c -; }
(cd "$root/vendor/pcli" && shasum -a 256 -c PATCHED.SHA256) > "$work/source-verification.log" \
  || fail 'patched pcli sources differ from PATCHED.SHA256; review edits and refresh the manifest explicitly'
ca_sha=427c064216761a1e72a8b30f0d954d08cb6e4435a82091fb865afd20c8497285
verify "$ca_sha" "$root/Resources/cacert.pem" || fail 'CA bundle does not match its pinned hash'

openssl_version=3.5.8
openssl_sha=a8f84a39918ec6415ce765d9b429d313ba97b8143169c172e734b9514464f5b2
tarball="$cache/openssl-$openssl_version.tar.gz"
if [[ ! -f "$tarball" ]] || ! verify "$openssl_sha" "$tarball"; then
  temporary="$work/openssl.tar.gz"
  curl -q --proto '=https' --proto-redir '=https' -fLsS --retry 3 --connect-timeout 15 \
    "https://www.openssl.org/source/openssl-$openssl_version.tar.gz" -o "$temporary"
  verify "$openssl_sha" "$temporary" || fail 'OpenSSL source does not match its pinned hash'
  mv -f -- "$temporary" "$tarball"
fi

tar -xzf "$tarball" -C "$work"
mkdir -p "$work/openssl-build"
ssl="$work/openssl-install"
(
  cd -- "$work/openssl-build"
  # OpenSSL's official ios64-xcrun target selects iPhoneOS arm64 assembly.
  # Use the explicitly selected compiler/SDK and set the iOS floor for C/asm.
  unset CFLAGS CPPFLAGS CXXFLAGS LDFLAGS CROSS_COMPILE
  CC="$cc" AR="$(xcrun --sdk iphoneos --find ar)" RANLIB="$(xcrun --sdk iphoneos --find ranlib)" \
    perl "$work/openssl-$openssl_version/Configure" ios64-xcrun \
    no-shared no-module no-dso no-legacy no-apps no-tests \
    --prefix="$ssl" --libdir=lib --openssldir=/nonexistent \
    -isysroot "$sdk" "-miphoneos-version-min=$min_ios"
  make -j "$jobs" build_libs
  make install_dev
)

cmake -S "$root/Native" -B "$work/core" -G 'Unix Makefiles' \
  -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_OSX_SYSROOT="$sdk" -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$min_ios" -DCMAKE_CXX_COMPILER="$cxx" \
  -DPCLI_OPENSSL_PREFIX="$ssl"
cmake --build "$work/core" --parallel "$jobs"

archive="$work/libgemini_pcli.a"
xcrun --sdk iphoneos libtool -static -o "$archive" \
  "$work/core/libgemini_pcli_core.a" "$ssl/lib/libssl.a" "$ssl/lib/libcrypto.a"
# -verify_arch consumes all following arguments as architecture names; input goes first.
xcrun --sdk iphoneos lipo "$archive" -verify_arch arm64

# Link a throwaway iOS executable against the exact archive. A static archive
# by itself would not catch a missing reference or an unavailable SDK symbol.
printf '#include "pcli_ios.h"\nint main() { return ga_pcli_running(); }\n' > "$work/link-check.cpp"
"$cxx" -arch arm64 -isysroot "$sdk" "-miphoneos-version-min=$min_ios" \
  -I "$root/Native" "$work/link-check.cpp" "$archive" -lz -lresolv -o "$work/link-check"

mv -f -- "$archive" "$out/libgemini_pcli.a"
printf 'Built iPhoneOS arm64 (iOS %s+) static archive: %s\n' "$min_ios" "$out/libgemini_pcli.a"
