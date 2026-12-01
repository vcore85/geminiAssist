import SwiftUI
import WebKit

@MainActor
struct ContentView: View {
    @ObservedObject var browser: BrowserModel
    @State private var showSettings = false
    @State private var showDownloads = false
    @State private var confirmReset = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if browser.loading { ProgressView(value: browser.progress).progressViewStyle(.linear).tint(.teal) }
                if let view = browser.webView {
                    WebViewSurface(view: view).id(ObjectIdentifier(view))
                } else {
                    connectionGate
                }
            }
            .background(Color(uiColor: .systemBackground))
            .navigationTitle("geminiAssist")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { controls }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                HStack(spacing: 6) {
                    Image(systemName: browser.settings.mode == .direct ? "network" : "lock.shield")
                    Text(browser.status).lineLimit(2)
                    Spacer(minLength: 0)
                }
                .font(.caption).foregroundStyle(.secondary)
                .padding(.horizontal, 14).padding(.vertical, 5).background(.bar)
            }
        }
        .tint(.teal)
        .sheet(isPresented: $showSettings) {
            SettingsView(initial: browser.settings, coreVersion: browser.coreVersion) { browser.applySettings($0) }
        }
        .sheet(isPresented: $showDownloads) { DownloadsView(browser: browser) }
        .sheet(isPresented: Binding(get: { browser.popup != nil }, set: { if !$0 { browser.closePopup() } })) {
            NavigationStack {
                if let popup = browser.popup {
                    WebViewSurface(view: popup).id(ObjectIdentifier(popup))
                        .navigationTitle("网站登录窗口")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("关闭") { browser.closePopup() } } }
                }
            }
            .modifier(WebsiteDialogPresenter(browser: browser, active: browser.popup != nil))
        }
        .confirmationDialog("清除本应用内所有网站数据？", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("清除并退出登录", role: .destructive) { browser.resetWebsiteData() }
        } message: {
            Text("会清除 Cookie、缓存和本地网站数据并退出 Google 登录，不会删除 Google 云端聊天记录，也不会删除节点配置。")
        }
        .alert("打开外部应用？", isPresented: Binding(get: { browser.pendingExternal != nil }, set: { if !$0 { browser.cancelExternal() } }), presenting: browser.pendingExternal) { request in
            Button("取消", role: .cancel) { browser.cancelExternal() }
            Button("继续打开") { browser.openExternal(id: request.id) }
        } message: { request in
            Text("\(request.url.host ?? request.url.scheme ?? "链接")\n外部浏览器或其他 App 不受本应用代理保护。外部浏览器的登录状态也不会自动同步回来。")
        }
        .alert("提示", isPresented: Binding(get: { browser.errorMessage != nil }, set: { if !$0 { browser.errorMessage = nil } })) {
            Button("知道了") { browser.errorMessage = nil }
        } message: { Text(browser.errorMessage ?? "") }
        .modifier(WebsiteDialogPresenter(browser: browser, active: browser.popup == nil))
    }

    private var connectionGate: some View {
        VStack(spacing: 18) {
            Image(systemName: "bubble.left.and.text.bubble.right.fill")
                .font(.system(size: 58)).foregroundStyle(.teal)
            Text(browser.phase == .connecting ? "正在准备连接" : "为 iPad 准备的 Gemini 工作区")
                .font(.title2.bold()).multilineTextAlignment(.center)
            Text(browser.status).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .textSelection(.enabled)
            if browser.phase == .connecting { ProgressView() }
            HStack {
                Button("连接设置", systemImage: "slider.horizontal.3") { showSettings = true }
                    .buttonStyle(.borderedProminent)
                if browser.phase == .failed {
                    Button("重试", systemImage: "arrow.clockwise") { browser.retry() }.buttonStyle(.bordered)
                }
            }
            Text("支持横竖屏、分屏、文件上传下载。首次使用请导入节点或设置外部代理；不需要代理时，可在设置中明确选择直接连接。")
                .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
        }
        .padding(28).frame(maxWidth: 560).frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ToolbarContentBuilder
    private var controls: some ToolbarContent {
        ToolbarItemGroup(placement: .topBarLeading) {
            Button { browser.goBack() } label: { Image(systemName: "chevron.backward") }
                .disabled(!browser.canGoBack).accessibilityLabel("后退").keyboardShortcut("[", modifiers: .command)
            Button { browser.goForward() } label: { Image(systemName: "chevron.forward") }
                .disabled(!browser.canGoForward).accessibilityLabel("前进").keyboardShortcut("]", modifiers: .command)
        }
        ToolbarItemGroup(placement: .topBarTrailing) {
            Button { browser.reload() } label: { Image(systemName: "arrow.clockwise") }
                .disabled(browser.webView == nil).accessibilityLabel("刷新").keyboardShortcut("r", modifiers: .command)
            Menu {
                Button("Gemini 首页", systemImage: "house") { browser.goHome() }.disabled(browser.webView == nil)
                Button("下载文件", systemImage: "arrow.down.doc") { showDownloads = true }
                Button("重新连接", systemImage: "network") { browser.retry() }
                Button("清除网站数据", systemImage: "trash", role: .destructive) { confirmReset = true }
            } label: { Image(systemName: "ellipsis.circle") }.accessibilityLabel("更多操作")
            Button { showSettings = true } label: { Image(systemName: "slider.horizontal.3") }
                .accessibilityLabel("连接设置").keyboardShortcut(",", modifiers: .command)
        }
    }
}
