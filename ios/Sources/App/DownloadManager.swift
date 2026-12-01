import Foundation
import Combine
import WebKit

struct DownloadItem: Identifiable {
    let id = UUID()
    let url: URL
    var name: String { url.lastPathComponent }
}

@MainActor
final class DownloadManager: NSObject, ObservableObject, WKDownloadDelegate {
    private final class Transfer {
        let id = UUID()
        let download: WKDownload
        let session: UUID
        let started = ProcessInfo.processInfo.systemUptime
        var directory: URL?
        var file: URL?
        var cancelled = false
        init(_ download: WKDownload, session: UUID) { self.download = download; self.session = session }
    }
    @Published private(set) var completed: [DownloadItem] = []
    @Published private(set) var activeCount = 0
    var onError: ((String) -> Void)?
    private var session: UUID?
    private var transfers: [ObjectIdentifier: Transfer] = [:]
    private var timer: Timer?
    private var cleaned = false

    private func stagingRoot() throws -> URL {
        try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            .appendingPathComponent("DownloadStaging", isDirectory: true)
    }
    func activate(_ session: UUID) throws {
        if !cleaned {
            let root = try stagingRoot()
            if FileManager.default.fileExists(atPath: root.path) { try FileManager.default.removeItem(at: root) }
            cleaned = true
        }
        self.session = session
    }
    func register(_ download: WKDownload, source: URL, session: UUID) {
        guard self.session == session, DownloadOriginPolicy.allows(source), transfers.count < 4 else {
            download.cancel { _ in }; onError?("下载未开始：来源不受支持、会话已结束或已有 4 个下载正在处理。")
            return
        }
        transfers[ObjectIdentifier(download)] = Transfer(download, session: session)
        download.delegate = self
        updateCount()
        if timer == nil {
            timer = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.checkBudgets() }
            }
        }
    }
    private func updateCount() { activeCount = transfers.values.filter { !$0.cancelled }.count }
    private func checkBudgets() {
        for transfer in Array(transfers.values) where !transfer.cancelled {
            let bytes = transfer.file.flatMap { try? FileManager.default.attributesOfItem(atPath: $0.path)[.size] as? NSNumber }?.int64Value ?? 0
            if DownloadBudget.shouldCancel(bytes: bytes, elapsed: ProcessInfo.processInfo.systemUptime - transfer.started) {
                onError?("下载已取消：超过 512 MiB 或 5 分钟限制。")
                cancel(transfer)
            }
        }
    }
    private func cancel(_ transfer: Transfer) {
        guard !transfer.cancelled else { return }
        transfer.cancelled = true
        updateCount()
        let key = ObjectIdentifier(transfer.download), nonce = transfer.id
        transfer.download.cancel { [weak self] _ in
            Task { @MainActor in self?.finish(key, nonce: nonce, publish: false) }
        }
    }
    func cancelAll() {
        session = nil
        for transfer in Array(transfers.values) { cancel(transfer) }
    }
    private func finish(_ key: ObjectIdentifier, nonce: UUID, publish: Bool) {
        guard let transfer = transfers[key], transfer.id == nonce else { return }
        transfers.removeValue(forKey: key)
        transfer.download.delegate = nil
        updateCount()
        defer {
            if let directory = transfer.directory { try? FileManager.default.removeItem(at: directory) }
            if transfers.isEmpty { timer?.invalidate(); timer = nil }
        }
        guard publish, !transfer.cancelled, session == transfer.session, let source = transfer.file else { return }
        var finalDirectory: URL?
        do {
            let manager = FileManager.default
            let size = (try manager.attributesOfItem(atPath: source.path)[.size] as? NSNumber)?.int64Value ?? -1
            guard size >= 0, size <= DownloadBudget.maximumBytes else { throw ConfigurationError("文件超过下载限制。") }
            var directory = try manager.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
                .appendingPathComponent("Downloads", isDirectory: true).appendingPathComponent(UUID().uuidString, isDirectory: true)
            try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.complete])
            finalDirectory = directory
            var values = URLResourceValues(); values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
            let target = directory.appendingPathComponent(source.lastPathComponent)
            try manager.moveItem(at: source, to: target)
            try manager.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: target.path)
            completed.insert(DownloadItem(url: target), at: 0)
        } catch {
            if let finalDirectory { try? FileManager.default.removeItem(at: finalDirectory) }
            onError?("下载文件无法保存，请重试。")
        }
    }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String,
                  completionHandler: @escaping (URL?) -> Void) {
        guard let transfer = transfers[ObjectIdentifier(download)], !transfer.cancelled, session == transfer.session,
              response.url.map(DownloadOriginPolicy.allows) == true,
              DownloadBudget.acceptsExpectedLength(response.expectedContentLength) else {
            completionHandler(nil)
            if let transfer = transfers[ObjectIdentifier(download)] { cancel(transfer) }
            onError?("下载已拒绝：来源、文件大小或会话状态不符合要求。")
            return
        }
        do {
            var directory = try stagingRoot().appendingPathComponent(transfer.id.uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.complete])
            transfer.directory = directory // register before any subsequent operation can fail
            var values = URLResourceValues(); values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
            let target = directory.appendingPathComponent(DownloadFilename.sanitize(suggestedFilename))
            transfer.file = target
            completionHandler(target)
        } catch {
            completionHandler(nil); cancel(transfer); onError?("无法创建受保护的下载暂存文件。")
        }
    }
    func download(_ download: WKDownload, willPerformHTTPRedirection response: HTTPURLResponse,
                  newRequest request: URLRequest, decisionHandler: @escaping (WKDownload.RedirectPolicy) -> Void) {
        let transfer = transfers[ObjectIdentifier(download)]
        let allowed = transfer.map { !$0.cancelled && session == $0.session } == true && request.url.map(DownloadOriginPolicy.allows) == true
        decisionHandler(allowed ? .allow : .cancel)
    }
    func downloadDidFinish(_ download: WKDownload) {
        guard let transfer = transfers[ObjectIdentifier(download)] else { return }
        finish(ObjectIdentifier(download), nonce: transfer.id, publish: true)
    }
    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        guard let transfer = transfers[ObjectIdentifier(download)] else { return }
        let report = !transfer.cancelled
        finish(ObjectIdentifier(download), nonce: transfer.id, publish: false)
        if report { onError?("下载失败，未切换为直连，请重试。") }
    }
    func delete(_ item: DownloadItem) {
        do {
            if FileManager.default.fileExists(atPath: item.url.path) { try FileManager.default.removeItem(at: item.url.deletingLastPathComponent()) }
            completed.removeAll { $0.id == item.id }
        } catch { onError?("无法删除此下载。") }
    }
    func readable(_ item: DownloadItem) -> Bool {
        guard FileManager.default.isReadableFile(atPath: item.url.path) else {
            completed.removeAll { $0.id == item.id }; onError?("文件已被移动或删除。")
            return false
        }
        return true
    }
}
