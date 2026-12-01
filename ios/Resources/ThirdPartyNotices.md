# Licenses and third-party notices

## geminiAssist
GPLv3. Full license: Licenses/geminiAssist-GPL-3.0.txt.
Source: https://github.com/vcore85/geminiAssist (including ios/).
This is an independent client, not a Google product. Google and Gemini names belong to their respective owners.

## prism-client / pcli
Local source snapshot 0.2.307, Copyright (c) 2026 vcore85, MIT.
Full license: Licenses/pcli-MIT.txt. Source is included in this repository under ios/vendor/pcli, with original-source provenance and checksums in SOURCE.md and ORIGINAL.SHA256. No upstream commit ID is asserted. The curated iOS port modifies platform I/O, routing validation, loopback authentication and lifecycle; it is not an unmodified upstream release.

## OpenSSL
OpenSSL 3.5.8, Apache License 2.0.
Full license: Licenses/OpenSSL-Apache-2.0.txt.
Official source: https://www.openssl.org/source/openssl-3.5.8.tar.gz.
See ios/scripts/build-native.sh and build provenance for the pinned source SHA-256.
OpenSSL is built from source and linked statically; normal TLS peer/hostname verification is retained.

## Mozilla CA certificate extract
curl's Mozilla CA bundle dated 2026-11-05, MPL 2.0.
Full license: Licenses/cacert-MPL-2.0.txt.
Versioned extract: https://curl.se/ca/cacert-2026-11-05.pem.
Source/certificate attribution: https://curl.se/docs/caextract.html and the source URL in cacert.pem.
The bundle is unmodified. Its pinned SHA-256 is recorded in ios/vendor/pcli/SOURCE.md.

## Apple platform libraries
WebKit, Network, SwiftUI, Security, CryptoKit and system zlib are provided by the operating system/SDK; the application does not redistribute a third-party zlib binary.
