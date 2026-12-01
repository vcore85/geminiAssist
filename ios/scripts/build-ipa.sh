#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'build-ipa: %s\n' "$*" >&2
    exit 1
}

[[ "$(uname -s)" == Darwin ]] || fail 'macOS with Xcode and the iPhoneOS SDK is required; no IPA was built.'
[[ $# -eq 0 ]] || fail 'usage: build-ipa.sh (requires a previously built native iOS archive)'

for tool in xcodegen xcodebuild xcrun swift python3 shasum; do
    command -v "$tool" >/dev/null || fail "$tool is required"
done
xcrun --sdk iphoneos --show-sdk-path >/dev/null || fail 'the selected Xcode has no iPhoneOS SDK'

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ios_dir="$(dirname -- "$script_dir")"
build_dir="$ios_dir/build"
artifacts_dir="$build_dir/artifacts"
native_archive="$build_dir/native/libgemini_pcli.a"
[[ -f "$native_archive" && -s "$native_archive" ]] || fail "missing or empty $native_archive; run $script_dir/build-native.sh first"

swift test --package-path "$ios_dir" --scratch-path "$build_dir/swift-tests"

work_dir="$(mktemp -d "$build_dir/.ipa-build.XXXXXXXX")"
trap 'rm -rf "$work_dir"' EXIT
xcodegen generate --spec "$ios_dir/project.yml" --project "$build_dir"
xcodebuild \
    -project "$build_dir/GeminiAssist.xcodeproj" -scheme GeminiAssist \
    -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
    -derivedDataPath "$work_dir/derived" \
    "CONFIGURATION_BUILD_DIR=$work_dir/products" \
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY= \
    build

app="$work_dir/products/GeminiAssist.app"
version="$(python3 "$script_dir/validate-ipa.py" --app "$app")"
ipa_name="geminiassist-ipad-${version}-unsigned.ipa"

mkdir "$work_dir/Payload"
# Preserve the bundle and its execute bits. Store any symlinks as-is so the validator rejects them.
/bin/cp -RPp "$app" "$work_dir/Payload/"
(
    cd "$work_dir"
    /usr/bin/zip -q -r -y -X "$ipa_name" Payload
    python3 "$script_dir/validate-ipa.py" "$ipa_name"
    shasum -a 256 "$ipa_name" > "$ipa_name.sha256"
)

mkdir -p "$artifacts_dir"
mv -f "$work_dir/$ipa_name" "$work_dir/$ipa_name.sha256" "$artifacts_dir/"
printf 'Unsigned IPA: %s\nSHA-256: %s\n' \
    "$artifacts_dir/$ipa_name" "$artifacts_dir/$ipa_name.sha256"
