import Foundation
import Combine
import Network
import SwiftUI
import UIKit
import WebKit

@MainActor
final class BrowserModel: NSObject, ObservableObject {
    enum Phase { case idle, connecting, ready, failed, suspended }
    @Published private(set) var webView: WKWebView?
    @Published private(set) var popup: WKWebView?
    @Published private(set) var settings = ConnectionSettings()
    @Published private(set) var phase: Phase = .idle
    @Published private(set) var status = "请先配置连接"
    @Published private(set) var progress = 0.0
    @Published private(set) var loading = false
    @Published private(set) var canGoBack = false
    @Published private(set) var canGoForward = false
    @Published private var externalGate = ExternalRequestGate()
    @Published private var dialogs = DialogCoordinator()
    @Published var errorMessage: String?
    var pendingExternal: ExternalRequest? { externalGate.pending }
    var dialog: WebDialog? { dialogs.pending }
    var downloads: [DownloadItem] { downloadManager.completed }
    var activeDownloadCount: Int { downloadManager.activeCount }
    var coreVersion: String { proxy.version }

    private let proxy = EmbeddedProxy()
    private let keychain = KeychainStore()
    private let stores = WebsiteStoreRegistry()
    private let downloadManager = DownloadManager()
    private var downloadUpdates: AnyCancellable?
    private var observations: [NSKeyValueObservation] = []
    private var transition: Task<Void, Never>?
    private var resetOperation: Task<Void, Error>?
    private var fence = SessionFence()
    private var lastURL = NavigationPolicy.home
    private var started = false
    private var settingsLoaded = false
    private var viewOwners: [ObjectIdentifier: UUID] = [:]
    private var watchdog: Timer?
    private var store: WKWebsiteDataStore?
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid

    override init() {
        super.init()
        downloadManager.onError = { [weak self] in self?.errorMessage = $0 }
        downloadUpdates = downloadManager.objectWillChange.sink { [weak self] _ in
            Task { @MainActor in self?.objectWillChange.send() }
        }
    }
    func start() {
        guard !started else { return }; started = true
        loadStoredSettings()
    }
    private func loadStoredSettings() {
        do {
            settings = try keychain.load(); settingsLoaded = true
            applySettings(settings, persist: false)
        } catch { phase = .failed; status = error.localizedDescription }
    }
    func applySettings(_ proposed: ConnectionSettings, persist: Bool = true) {
        invalidateSession()
        let token = fence.token
        phase = .connecting; status = "正在准备连接…"
        let validated: ConnectionSettings
        do {
            validated = try proposed.validated()
            if persist { try keychain.save(validated) }
            settings = validated; settingsLoaded = true
        } catch {
            phase = .failed; status = error.localizedDescription
            transition = Task { await proxy.stop() }
            return
        }
        transition = Task { [weak self] in
            guard let self else { return }
            await self.proxy.stop()
            guard self.isCurrent(token) else { return }
            do {
                try await self.completePendingReset()
                guard self.isCurrent(token) else { return }
                let connectionStore = try self.stores.store(for: validated)
                var embeddedEndpoint: ProxyEndpoint?
                if validated.mode == .embedded { embeddedEndpoint = try await self.proxy.start(config: validated.nodeConfiguration) }
                guard self.isCurrent(token) else { return }
                try self.configureWebsiteProxy(validated, store: connectionStore, embeddedEndpoint: embeddedEndpoint)
                self.store = connectionStore
                try self.downloadManager.activate(token)
                self.makeBrowser(store: connectionStore)
                self.phase = .ready
                self.status = validated.mode == .direct ? "直接连接（未使用内置代理）" : "\(validated.mode.title) · 不自动回退直连"
                self.webView?.load(URLRequest(url: self.lastURL))
                if validated.mode == .embedded { self.monitorCore() }
            } catch {
                guard self.isCurrent(token) else { return }
                self.phase = .failed; self.status = error.localizedDescription
            }
        }
    }
    private func isCurrent(_ token: UUID) -> Bool { !Task.isCancelled && fence.accepts(token) }
    private func isActive(_ view: WKWebView) -> Bool {
        fence.isForeground && phase == .ready && (view === webView || view === popup) && viewOwners[ObjectIdentifier(view)] != nil
    }
    private func origin(_ value: WKSecurityOrigin) -> WebOrigin {
        WebOrigin(scheme: value.protocol, host: value.host, port: value.port)
    }
    private func configureWebsiteProxy(_ settings: ConnectionSettings, store: WKWebsiteDataStore, embeddedEndpoint: ProxyEndpoint?) throws {
        // Store identifiers include network settings; this NEVER clears another session's proxy.
        guard settings.mode != .direct else { store.proxyConfigurations = []; return }
        let endpoint: ProxyEndpoint
        if settings.mode == .embedded {
            guard let embeddedEndpoint else { throw ConfigurationError("缺少内置代理会话信息。") }
            endpoint = embeddedEndpoint
        } else { endpoint = settings.endpoint }
        let address = NWEndpoint.hostPort(host: NWEndpoint.Host(endpoint.host), port: NWEndpoint.Port(rawValue: UInt16(endpoint.port))!)
        var configuration: ProxyConfiguration
        if endpoint.kind == .socks5 { configuration = ProxyConfiguration(socksv5Proxy: address) }
        else { configuration = ProxyConfiguration(httpCONNECTProxy: address, tlsOptions: endpoint.tls ? NWProtocolTLS.Options() : nil) }
        configuration.allowFailover = false
        if !endpoint.username.isEmpty || !endpoint.password.isEmpty { configuration.applyCredential(username: endpoint.username, password: endpoint.password) }
        store.proxyConfigurations = [configuration]
    }
    private func makeBrowser(store: WKWebsiteDataStore) {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = store
        configuration.defaultWebpagePreferences.preferredContentMode = settings.preferMobileLayout || UIDevice.current.userInterfaceIdiom != .pad ? .mobile : .desktop
        configuration.allowsInlineMediaPlayback = true
        configuration.mediaTypesRequiringUserActionForPlayback = .all
        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = self; view.uiDelegate = self
        view.allowsBackForwardNavigationGestures = true
        view.scrollView.keyboardDismissMode = .interactive
        view.isOpaque = false; view.backgroundColor = .systemBackground
        viewOwners[ObjectIdentifier(view)] = UUID()
        webView = view
        observations = [
            view.observe(\.estimatedProgress, options: [.initial, .new]) { [weak self] view, _ in
                Task { @MainActor in guard self?.webView === view else { return }; self?.progress = view.estimatedProgress }
            },
            view.observe(\.isLoading, options: [.initial, .new]) { [weak self] view, _ in
                Task { @MainActor in guard self?.webView === view else { return }; self?.loading = view.isLoading; self?.updateNavigation() }
            }
        ]
    }
    private func monitorCore() {
        watchdog?.invalidate()
        watchdog = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.settings.mode == .embedded, self.phase == .ready, ga_pcli_ready() != 1 else { return }
                self.invalidateSession(); self.phase = .failed
                self.status = "内置代理已停止，网页已关闭。不会改为直连，请重试。"
                self.transition = Task { await self.proxy.stop() }
            }
        }
    }
    private func updateNavigation() { canGoBack = webView?.canGoBack ?? false; canGoForward = webView?.canGoForward ?? false }
    private func retire(_ view: WKWebView) {
        if let owner = viewOwners.removeValue(forKey: ObjectIdentifier(view)) { dialogs.cancel(owner: owner) }
        view.stopLoading(); view.navigationDelegate = nil; view.uiDelegate = nil
        view.configuration.userContentController.removeAllUserScripts()
        view.loadHTMLString("", baseURL: nil)
    }
    private func invalidateSession() {
        fence.invalidate(); transition?.cancel(); proxy.requestStop()
        watchdog?.invalidate(); watchdog = nil
        closePopup()
        if let view = webView {
            if let url = view.url, NavigationPolicy.isInternal(url) { lastURL = url }
            webView = nil; retire(view)
        }
        observations.removeAll(); store = nil
        downloadManager.cancelAll() // cancellation completion owns staging cleanup
        dialogs.cancelAll(); externalGate.cancel()
        progress = 0; loading = false; canGoBack = false; canGoForward = false
    }
    func sceneChanged(_ phase: ScenePhase) {
        if phase == .background {
            beginBackgroundStop()
            fence.setForeground(false); invalidateSession(); self.phase = .suspended
            status = "已暂停，返回前台后重新连接"
            transition = Task { [weak self] in
                guard let self else { return }
                await self.proxy.stop(); self.endBackgroundStop()
            }
        } else if phase == .active {
            let wasBackground = !fence.isForeground
            fence.setForeground(true); endBackgroundStop()
            if wasBackground { retry() }
        }
    }
    private func beginBackgroundStop() {
        guard backgroundTask == .invalid else { return }
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Stop private proxy") { [weak self] in
            Task { @MainActor in self?.proxy.requestStop(); self?.endBackgroundStop() }
        }
    }
    private func endBackgroundStop() {
        guard backgroundTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(backgroundTask); backgroundTask = .invalid
    }
    func retry() { if settingsLoaded { applySettings(settings, persist: false) } else { loadStoredSettings() } }
    func goBack() { webView?.goBack() }
    func goForward() { webView?.goForward() }
    func reload() { webView?.reload() }
    func goHome() { webView?.load(URLRequest(url: NavigationPolicy.home)) }
    func closePopup() {
        if let child = popup { popup = nil; retire(child) }
    }
    func cancelExternal() { externalGate.cancel() }
    func openExternal(id: UUID) {
        guard let url = externalGate.take(id: id) else { return }
        UIApplication.shared.open(url, options: [:]) { [weak self] success in
            if !success { Task { @MainActor in self?.errorMessage = "系统无法打开此链接。" } }
        }
    }
    private func completePendingReset() async throws {
        if let operation = resetOperation { try await operation.value; return }
        guard try keychain.resetPending() else { return }
        let operation = Task { @MainActor [proxy, stores, keychain] in
            await proxy.stop()
            try await stores.clearAll()
            try keychain.setResetPending(false)
        }
        resetOperation = operation
        do { try await operation.value; resetOperation = nil }
        catch { resetOperation = nil; throw error }
    }
    func resetWebsiteData() {
        do { try keychain.setResetPending(true) }
        catch { errorMessage = error.localizedDescription; return }
        invalidateSession(); lastURL = NavigationPolicy.home
        let token = fence.token
        phase = .connecting; status = "正在清除所有连接的网站数据…"
        // This operation is not canceled by backgrounding; its persisted intent gates every future load.
        transition = Task { [weak self] in
            guard let self else { return }
            do {
                try await self.completePendingReset()
                guard self.isCurrent(token) else { return }
                self.applySettings(self.settings, persist: false)
            } catch {
                guard self.isCurrent(token) else { return }
                self.phase = .failed; self.status = "网站数据尚未清除，请解锁设备后重试。不会恢复旧会话。"
            }
        }
    }
    func resolveDialog(id: UUID, answer: String?) { dialogs.finish(id: id, answer: answer) }
    func cancelDialog() { dialogs.cancelAll() }
    private func presentDialog(from view: WKWebView, frame: WKFrameInfo, kind: WebDialog.Kind,
                               message: String, defaultText: String = "", completion: @escaping (String?) -> Void) {
        guard isActive(view), origin(frame.securityOrigin).isInternal,
              view.url.map(NavigationPolicy.isInternal) == true,
              let owner = viewOwners[ObjectIdentifier(view)] else { completion(nil); return }
        dialogs.enqueue(owner: owner, kind: kind, host: frame.securityOrigin.host, message: message, defaultText: defaultText, completion: completion)
    }
    func deleteDownload(_ item: DownloadItem) { downloadManager.delete(item) }
    func canShare(_ item: DownloadItem) -> Bool { downloadManager.readable(item) }
}

extension BrowserModel: WKNavigationDelegate {
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard isActive(webView), let url = action.request.url else { decisionHandler(.cancel); return }
        let isMain = action.targetFrame?.isMainFrame ?? true
        let decision = NavigationPolicy.decision(for: url, userInitiated: action.navigationType == .linkActivated, isMainFrame: isMain)
        switch decision {
        case .cancel: decisionHandler(.cancel)
        case .askExternal:
            decisionHandler(.cancel)
            if webView === popup { closePopup() }
            externalGate.propose(url)
        case .allow:
            if action.shouldPerformDownload {
                decisionHandler(DownloadOriginPolicy.allows(url) ? .download : .cancel)
            } else { decisionHandler(.allow) }
        }
    }
    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse, decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        guard isActive(webView), let url = response.response.url else { decisionHandler(.cancel); return }
        if response.canShowMIMEType { decisionHandler(.allow) }
        else { decisionHandler(response.isForMainFrame && DownloadOriginPolicy.allows(url) ? .download : .cancel) }
    }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if webView === self.webView, isActive(webView) {
            if let url = webView.url, NavigationPolicy.isInternal(url) { lastURL = url }
            updateNavigation()
        }
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { handleNavigationError(error, from: webView) }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { handleNavigationError(error, from: webView) }
    private func handleNavigationError(_ error: Error, from view: WKWebView) {
        let value = error as NSError
        guard isActive(view), !(value.domain == NSURLErrorDomain && value.code == NSURLErrorCancelled), value.code != 102 else { return }
        errorMessage = "网页加载失败（\(value.code)）。请检查网络、节点或 Google 登录限制；不会自动改为直连。"
    }
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { if isActive(webView) { errorMessage = "网页进程已被系统回收，请刷新页面重试。" } }
    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        guard isActive(webView), let source = navigationAction.request.url else { download.cancel { _ in }; return }
        downloadManager.register(download, source: source, session: fence.token)
    }
    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        guard isActive(webView), navigationResponse.isForMainFrame, let source = navigationResponse.response.url else { download.cancel { _ in }; return }
        downloadManager.register(download, source: source, session: fence.token)
    }
}

extension BrowserModel: WKUIDelegate {
    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        guard isActive(webView), popup == nil, let store, let url = action.request.url, let opener = webView.url,
              PopupPolicy.allowsInitial(url, opener: opener, source: origin(action.sourceFrame.securityOrigin)) else { return nil }
        configuration.websiteDataStore = store
        let child = WKWebView(frame: .zero, configuration: configuration)
        child.navigationDelegate = self; child.uiDelegate = self; child.allowsBackForwardNavigationGestures = true
        viewOwners[ObjectIdentifier(child)] = UUID()
        popup = child
        return child
    }
    func webViewDidClose(_ webView: WKWebView) { if webView === popup { closePopup() } }
    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        presentDialog(from: webView, frame: frame, kind: .alert, message: message) { _ in completionHandler() }
    }
    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        presentDialog(from: webView, frame: frame, kind: .confirm, message: message) { completionHandler($0 == "yes") }
    }
    func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String, defaultText: String?, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (String?) -> Void) {
        presentDialog(from: webView, frame: frame, kind: .prompt, message: prompt, defaultText: defaultText ?? "", completion: completionHandler)
    }
    func webView(_ webView: WKWebView, requestMediaCapturePermissionFor origin: WKSecurityOrigin, initiatedByFrame frame: WKFrameInfo, type: WKMediaCaptureType, decisionHandler: @escaping (WKPermissionDecision) -> Void) {
        decisionHandler(isActive(webView) && self.origin(origin).isGemini && self.origin(frame.securityOrigin).isGemini && webView.url.map(NavigationPolicy.isGemini) == true ? .prompt : .deny)
    }
}
