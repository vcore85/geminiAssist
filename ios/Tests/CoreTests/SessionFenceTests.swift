import XCTest
@testable import GeminiAssistCore

final class SessionFenceTests: XCTestCase {
    func testSettingsChangeRejectsOldAsyncCompletion() {
        var fence = SessionFence()
        let first = fence.token
        XCTAssertTrue(fence.accepts(first))
        fence.invalidate()
        XCTAssertFalse(fence.accepts(first))
        XCTAssertTrue(fence.accepts(fence.token))
    }

    func testBackgroundRejectsEveryPendingCompletionAndNeedsFreshToken() {
        var fence = SessionFence()
        let pending = fence.token
        fence.setForeground(false)
        XCTAssertFalse(fence.accepts(pending))
        XCTAssertFalse(fence.accepts(fence.token))
        fence.setForeground(true)
        XCTAssertFalse(fence.accepts(pending))
        XCTAssertTrue(fence.accepts(fence.token))
    }
}
