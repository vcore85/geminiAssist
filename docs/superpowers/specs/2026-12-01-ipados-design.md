# geminiAssist for iPad — design

## Intent
Build a personal-use iOS/iPadOS counterpart of this repository, primarily for iPad. The user explicitly requested direct implementation, independent review by sol on other accounts, and an IPA built by the main agent. The user has Windows only and prefers zero-cost build/install infrastructure.

## Approach and alternatives
- **Chosen:** native SwiftUI shell with WKWebView, iPadOS 17.0 minimum, a local in-process pcli mixed proxy, and WebKit's public per-data-store proxy configuration. Reuse pcli configuration semantics rather than Android JNI/UI code.
- A website/PWA is simpler but cannot embed the existing proxy core or manage the same app-specific network path.
- A system VPN/Network Extension is out of scope: unnecessary for app-local traffic, more signing/capability requirements, and different background semantics.
- An explicit external HTTP CONNECT/SOCKS5 proxy setting is useful independently; it must never be mislabeled as the bundled pcli engine.

## Goals
- iPad-first layout with landscape/portrait, Split View/Stage Manager resizing, keyboard shortcuts, system light/dark appearance, and iPhone compatibility.
- Gemini website chat, per-connection persistent WebKit website data, navigation/refresh, confirmed reset clearing all registered profiles' cookies/cache/site data, and external-link confirmation. Direct and different proxy configurations have different data-store identifiers; a connection change never clears an old proxy session's proxy configuration.
- WebKit-native file uploads/downloads; export downloads through the system share sheet. Download requests must not be reissued by a direct URLSession. Bind downloads to the active session and allowlisted Gemini/Google attachment origins; retain private protected staging until cancellation completes. Cap concurrent transfers at 4 and enforce 512 MiB / 5 minutes using expected length, polled actual staging size, and final size validation. Polling may overshoot transient disk usage between checks; oversized files never publish.
- Three explicit connection modes: direct, embedded pcli, and external proxy. Default to embedded mode with an unconfigured gate: do not contact Gemini until the user configures a node or explicitly chooses direct mode.
- Import raw pcli JSON and common supported node links; reject unknown/malformed links rather than dropping unsupported security/transport options silently.
- Store node credentials/settings in Keychain, not UserDefaults or logs. Runtime config is private, file-protected, excluded from backup, and bound to 127.0.0.1.
- Set ProxyConfiguration.allowFailover=false. Stop/blank/retire old web views before changing connection settings, cancel downloads while retaining ownership until completion, and configure a network-isolated website data store before constructing/loading a new view.
- An external browser is outside app proxy coverage; warn before handing off links. System-browser login does not promise to transfer cookies to WKWebView.
- Use the platform's Google login flow as exposed by the webpage; no cookie extraction, credentials interception, or user-agent tricks to bypass Google restrictions.

## Native core and lifecycle
- Compile pcli and dependencies as iOS libraries, no subprocesses, no TUN, no shared/enterprise signing entitlement requirements.
- Provide a small C ABI for config validation, start/stop/nonblocking stop request, and state. Serialize lifecycle and bound startup checks; atomically check cancellation tickets when starting. Release builds must not silently substitute a stub for a missing core.
- Use a per-start loopback port and random instance authentication; disable inbound outbound selection. Authentication is enforced in HTTP CONNECT and SOCKS5, not merely assumed from loopback binding.
- Suspend webpage use before stopping the engine on backgrounding. On return, restore/restart the selected mode before browsing. iOS background proxy persistence is not promised.
- Preserve ordinary TLS certificate verification. Never set insecure=true as an iOS compatibility workaround. CA trust provisioning must be explicit and reproducible.
- The first curated profile supports VLESS/Trojan/VMess/SS2022/SOCKS5/HTTP/AnyTLS plus applicable WS/gRPC. REALITY/QUIC/Mesh/XHTTP/management API are excluded. Unsupported features are explicitly rejected, never stripped into a weaker node.
- First-version config policy is deliberately narrow: explicit typed route.final, valid named acyclic groups, no rules/rule-set files/remote assets/detour chains. Raw JSON duplicate keys are rejected before normalization. The App rejects any direct outbound in embedded mode; direct browsing requires the explicit UI mode.
- System DNS is a real limitation: node hostnames (including unselected candidates) resolve with the system resolver; custom forward DNS configs are rejected, not converted. There is no claim of DNS full-tunnel isolation. IPv6 literal destinations/direct AAAA-only targets remain unsupported. State these limitations prominently in settings and README.
- Any remaining unsupported native dependency is a release blocker, not a claim that the existing Android .so runs on iOS.

## Build and delivery
- New code under ios/ plus a dedicated .github/workflows/ios.yml and these design/plan documents. Preserve the user's existing Android working-tree changes.
- Generate Xcode project reproducibly, build unsigned arm64 iphoneos app, validate executable and package Payload/GeminiAssist.app into a versioned unsigned IPA for Windows re-signing.
- Public GitHub standard macOS runners are the intended free build host. No Apple credentials go to CI. No auto-publish or releases.
- Native git commits/pushes require user confirmation. Current environment has no Xcode and the remote-device MCP grant is expired. An actual IPA is blocked until an approved macOS build path is available; do not fabricate an IPA from source files.
- Host Swift unit tests cover configuration, URL policy, and filenames. CI additionally compiles the actual iOS app and checks IPA structure/native binary.

## Independent review and acceptance
- Main account detected as ains-openai-us2-6. Use other available ains-openai-* providers with gpt-6.2-sol:high for independent code/build/security review.
- Fix important findings and add regression coverage. Clearly distinguish Linux Swift tests, macOS/Xcode build evidence, and iPad real-device evidence.
- No promise of App Store approval, guaranteed Google login, or background engine uptime.

## Decisions delegated by the user
The user said to implement directly; no design-approval pause is required. Native SwiftUI/WebKit, iPadOS 17+, an isolated ios/ directory in the current checkout, and unsigned IPA delivery are implementation choices by the assistant, not statements that the user selected specific APIs. No remote commit/push permission is inferred from the implementation request.
