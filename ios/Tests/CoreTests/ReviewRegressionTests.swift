import Foundation
import XCTest
@testable import GeminiAssistCore

final class ReviewRegressionTests: XCTestCase {
    func testDifferentConnectionsHaveDifferentWebsiteIdentity() throws {
        var direct = ConnectionSettings(); direct.mode = .direct
        var external = ConnectionSettings(); external.mode = .external
        external.endpoint = ProxyEndpoint(host: "one.example", port: 443)
        XCTAssertNotEqual(try direct.websiteIdentity(), try external.websiteIdentity())
        var changed = external; changed.endpoint.host = "two.example"
        XCTAssertNotEqual(try changed.websiteIdentity(), try external.websiteIdentity())
        changed = external; changed.preferMobileLayout = true
        XCTAssertEqual(try changed.websiteIdentity(), try external.websiteIdentity())
    }

    func testExternalMainFrameRedirectRequiresConfirmationButSubframeDoesNotHandoff() {
        let url = URL(string: "https://external.example/path")!
        XCTAssertEqual(NavigationPolicy.decision(for: url, userInitiated: false), .askExternal)
        XCTAssertEqual(NavigationPolicy.decision(for: url, userInitiated: false, isMainFrame: false), .allow)
    }

    func testExternalConfirmationCannotBeOverwrittenOrAcceptedWithStaleID() throws {
        var gate = ExternalRequestGate()
        let first = URL(string: "https://first.example")!, second = URL(string: "https://second.example")!
        gate.propose(first)
        let request = try XCTUnwrap(gate.pending)
        gate.propose(second)
        XCTAssertEqual(gate.pending?.url, first)
        XCTAssertNil(gate.take(id: UUID()))
        XCTAssertEqual(gate.take(id: request.id), first)
        XCTAssertNil(gate.pending)
    }

    func testOnlyTrustedOpenerCanCreateBlankLoginWindow() {
        let google = NavigationPolicy.home
        let origin = WebOrigin(scheme: "https", host: "gemini.google.com", port: 443)
        XCTAssertTrue(PopupPolicy.allowsInitial(URL(string: "about:blank")!, opener: google, source: origin))
        XCTAssertFalse(PopupPolicy.allowsInitial(URL(string: "about:blank")!, opener: URL(string: "https://evil.example")!, source: origin))
        XCTAssertFalse(PopupPolicy.allowsInitial(URL(string: "https://evil.example")!, opener: google, source: origin))
        XCTAssertFalse(WebOrigin(scheme: "https", host: "gemini.google.com", port: 444).isGemini)
    }

    func testDialogBelongsToOwnerAndCompletesExactlyOnce() throws {
        var dialogs = DialogCoordinator()
        let owner = UUID(), other = UUID()
        var answers: [String?] = []
        dialogs.enqueue(owner: owner, kind: .confirm, host: "accounts.google.com", message: "Continue?", defaultText: "") { answers.append($0) }
        let id = try XCTUnwrap(dialogs.pending?.id)
        dialogs.cancel(owner: other)
        XCTAssertNotNil(dialogs.pending)
        dialogs.cancel(owner: owner)
        dialogs.finish(id: id, answer: "yes")
        XCTAssertEqual(answers.count, 1)
        XCTAssertNil(answers[0])
    }

    func testMalformedRawAuthorityAndInvalidUTF8AreRejected() {
        for link in ["trojan://x@[not-an-ipv6]:443", "trojan://x@y@node.example:443", "trojan://x@node.example:443?sni=%FF", "trojan://x@node.example:443?alpn=%FF", "trojan://x:%FF@node.example:443"] {
            XCTAssertThrowsError(try NodeLinkParser.configuration(from: link), link)
        }
        XCTAssertThrowsError(try ProxyEndpoint(host: "[not-an-ipv6]", port: 443).validated())
    }

    func testGeneratedLinkUsesSupportedDNSAndRawForwardDNSIsNotDowngraded() throws {
        let text = try NodeLinkParser.configuration(from: "trojan://x@node.example:443")
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        XCTAssertEqual((root["dns"] as? [String: Any])?["mode"] as? String, "system")
        XCTAssertThrowsError(try PcliConfiguration.prepare(raw: #"{"outbounds":[{"name":"n","type":"direct"}],"dns":{"mode":"forward","remote":["1.1.1.1"]}}"#))
    }

    func testDuplicateJSONKeysAreRejectedBeforeFoundationNormalization() {
        for raw in [
            #"{"outbounds":[{"name":"n","type":"http","server":"h","port":1}],"dns":{"mode":"forward","mode":"system"}}"#,
            #"{"outbounds":[{"name":"n","type":"http","type":"direct"}]}"#,
            #"{"outbounds":[{"name":"n","type":"http"}],"dns":{"mode":"forward","m\u006fde":"system"}}"#
        ] { XCTAssertThrowsError(try PcliConfiguration.prepare(raw: raw)) }
    }

    func testEmbeddedSettingsCannotHideExplicitDirectRoutes() {
        var settings = ConnectionSettings()
        settings.nodeConfiguration = #"{"outbounds":[{"name":"n","type":"direct"}],"route":{"final":"n"}}"#
        XCTAssertThrowsError(try settings.validated())
    }

    func testUnknownLengthDownloadIsBoundedByActualBytesAndTime() {
        XCTAssertTrue(DownloadBudget.acceptsExpectedLength(-1))
        XCTAssertFalse(DownloadBudget.acceptsExpectedLength(DownloadBudget.maximumBytes + 1))
        XCTAssertTrue(DownloadBudget.shouldCancel(bytes: DownloadBudget.maximumBytes + 1, elapsed: 1))
        XCTAssertTrue(DownloadBudget.shouldCancel(bytes: 1, elapsed: 301))
        XCTAssertFalse(DownloadBudget.shouldCancel(bytes: 1024, elapsed: 1))
    }

    func testDownloadOriginBoundary() {
        XCTAssertTrue(DownloadOriginPolicy.allows(URL(string: "https://lh3.googleusercontent.com/file")!))
        XCTAssertTrue(DownloadOriginPolicy.allows(URL(string: "blob:https://gemini.google.com/123")!))
        for text in ["https://googleusercontent.com.evil.example/file", "https://user:pass@gemini.google.com/file", "http://gemini.google.com/file", "https://lh3.googleusercontent.com:444/file"] {
            XCTAssertFalse(DownloadOriginPolicy.allows(URL(string: text)!), text)
        }
    }
}
