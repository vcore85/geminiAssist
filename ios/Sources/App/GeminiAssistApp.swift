import SwiftUI

@main
@MainActor
struct GeminiAssistApp: App {
    @StateObject private var browser = BrowserModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(browser: browser)
                .task { browser.start() }
                .onChange(of: scenePhase) { _, value in browser.sceneChanged(value) }
        }
    }
}
