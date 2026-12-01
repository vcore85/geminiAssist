import Foundation
import XCTest
@testable import GeminiAssistCore

final class CoreTests: XCTestCase {
    func testDefaultRequiresConfiguredEmbeddedProxy() {
        let settings = ConnectionSettings()
        XCTAssertEqual(settings.mode, .embedded)
        XCTAssertThrowsError(try settings.validated())
        var direct = settings
        direct.mode = .direct
        XCTAssertNoThrow(try direct.validated())
    }

    func testExternalEndpointValidationAndIPv6() throws {
        XCTAssertEqual(try ProxyEndpoint(host: "[::1]", port: 8080).validated().host, "::1")
        XCTAssertNoThrow(try ProxyEndpoint(host: "proxy.example.com", port: 443, tls: true).validated())
        for host in ["", "http://proxy.example", "user@host", "host/path", "a\nb", "2001:::1", "256.0.0.1"] {
            XCTAssertThrowsError(try ProxyEndpoint(host: host, port: 8080).validated(), host)
        }
        for port in [-1, 0, 65536] {
            XCTAssertThrowsError(try ProxyEndpoint(host: "localhost", port: port).validated())
        }
    }

    func testRawConfigIsRestrictedToLoopbackMixedMode() throws {
        let raw = #"{"tun":{"name":"utun1"},"inbound":{"mixed_listen":"0.0.0.0:9999","socks_listen":"0.0.0.0:1080"},"outbounds":[{"name":"node","type":"direct"}],"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090","secret":"old"}}}"#
        let text = try PcliConfiguration.prepare(raw: raw, mixedPort: 15330)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let inbound = try XCTUnwrap(root["inbound"] as? [String: Any])
        XCTAssertEqual(inbound["mixed_listen"] as? String, "127.0.0.1:15330")
        XCTAssertNil(inbound["socks_listen"])
        XCTAssertNil(root["tun"])
        XCTAssertNil(root["experimental"], "The iOS mixed-only build must not expose a management API")
    }

    func testRawConfigRejectsMissingOutboundsAndInvalidPorts() {
        for raw in ["garbage", "[]", "{}", #"{"outbounds":[]}"#] {
            XCTAssertThrowsError(try PcliConfiguration.prepare(raw: raw, mixedPort: 15330))
        }
        XCTAssertThrowsError(try PcliConfiguration.prepare(raw: #"{"outbounds":[{}]}"#, mixedPort: 0))
        XCTAssertThrowsError(try PcliConfiguration.prepare(raw: #"{"outbounds":[{}]}"#, mixedPort: 65536))
    }

    func testCommonNodeLinksAndMalformedLinks() throws {
        let id = "00112233-4455-6677-8899-aabbccddeeff"
        let publicKey = Data(repeating: 1, count: 32).base64EncodedString().replacingOccurrences(of: "=", with: "")
        let text = try NodeLinkParser.configuration(from: "vless://\(id)@node.example:443?security=reality&sni=cdn.example&pbk=\(publicKey)&sid=ab&fp=safari&type=tcp#My%20Node")
        XCTAssertTrue(text.contains("reality"))
        XCTAssertTrue(text.contains("cdn.example"))
        XCTAssertNoThrow(try NodeLinkParser.configuration(from: "trojan://password@node.example:443?security=tls&sni=node.example"))
        let key = Data(repeating: 2, count: 16).base64EncodedString()
        let user = Data("2022-blake3-aes-128-gcm:\(key)".utf8).base64EncodedString()
        XCTAssertNoThrow(try NodeLinkParser.configuration(from: "ss://\(user)@node.example:8388#SS"))
        for link in ["https://example.com", "vless://bad@node:443", "trojan://x@node:0", "trojan://x@node:443?allowInsecure=1", "vless://\(id)@node:443?type=unknown", "trojan://x@node:443?unknownOption=value", "ss://bad@node:8388"] {
            XCTAssertThrowsError(try NodeLinkParser.configuration(from: link), link)
        }
    }

    func testNodeLinksRejectConflictingNamesAndHeaderControlCharacters() {
        let id = "00112233-4455-6677-8899-aabbccddeeff"
        for query in [
            "security=tls&sni=one.example&peer=two.example",
            "security=tls&type=ws&host=example.com%0D%0AX-Injected%3Ayes",
            "security=tls&type=ws&path=%2Fchat%0AInjected",
            "security=tls&alpn=h2%00http%2F1.1"
        ] {
            XCTAssertThrowsError(try NodeLinkParser.configuration(from: "vless://\(id)@node.example:443?\(query)"), query)
        }
    }

    func testNavigationOriginAndSchemeBoundaries() {
        XCTAssertTrue(NavigationPolicy.isGemini(URL(string: "https://gemini.google.com/app")!))
        for text in ["http://gemini.google.com", "https://gemini.google.com.evil.example", "https://gemini.google.com:444", "https://user:pass@gemini.google.com"] {
            XCTAssertFalse(NavigationPolicy.isGemini(URL(string: text)!), text)
        }
        XCTAssertEqual(NavigationPolicy.decision(for: URL(string: "https://accounts.google.com/signin")!, userInitiated: true), .allow)
        XCTAssertEqual(NavigationPolicy.decision(for: URL(string: "https://example.com")!, userInitiated: true), .askExternal)
        XCTAssertEqual(NavigationPolicy.decision(for: URL(string: "javascript:alert(1)")!, userInitiated: true), .cancel)
        XCTAssertEqual(NavigationPolicy.decision(for: URL(string: "file:///etc/passwd")!, userInitiated: false), .cancel)
        XCTAssertEqual(NavigationPolicy.decision(for: URL(string: "blob:https://gemini.google.com/123")!, userInitiated: true), .allow)
        XCTAssertEqual(NavigationPolicy.decision(for: URL(string: "blob:https://evil.example/123")!, userInitiated: true), .cancel)
    }

    func testFilenameCannotEscapeDownloadDirectory() {
        for raw in ["../../secret.txt", "/etc/passwd", "..", ".", "", "a\\b.txt", "a\u{0000}b.txt", String(repeating: "字", count: 300)] {
            let name = DownloadFilename.sanitize(raw)
            XCTAssertFalse(name.isEmpty)
            XCTAssertFalse(name.contains("/"))
            XCTAssertFalse(name.contains("\\"))
            XCTAssertFalse(name.hasPrefix("."))
            XCTAssertLessThanOrEqual(name.utf8.count, 180)
            XCTAssertFalse(name.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) })
        }
        XCTAssertEqual(DownloadFilename.sanitize("image.png"), "image.png")
    }
}
