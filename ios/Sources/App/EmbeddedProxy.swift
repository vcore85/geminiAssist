import Foundation
import Darwin
import Security

/// Lifecycle work is serial; cancellation signals are nonblocking and never join on the UI thread.
final class EmbeddedProxy: @unchecked Sendable {
    private let queue = DispatchQueue(label: "geminiassist.pcli.lifecycle", qos: .userInitiated)
    private let lock = NSLock()
    private var epoch: UInt64 = 0
    var version: String { String(cString: ga_pcli_version()) }

    func requestStop() {
        lock.lock(); epoch &+= 1; lock.unlock()
        ga_pcli_request_stop()
    }
    private func ticket() -> UInt64 { lock.lock(); defer { lock.unlock() }; return epoch }
    private func accepts(_ ticket: UInt64) -> Bool { lock.lock(); defer { lock.unlock() }; return epoch == ticket }

    private func launch(ticket: UInt64, config: String, ca: String) -> Int32 {
        // Serialize ticket check and native ResetStop/start, but never hold this lock while joining.
        lock.lock(); defer { lock.unlock() }
        guard epoch == ticket else { return -ECANCELED }
        return config.withCString { path in ca.withCString { ga_pcli_start(path, $0) } }
    }

    private func makeEndpoint() throws -> ProxyEndpoint {
        var random = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, random.count, &random) == errSecSuccess else { throw ConfigurationError("无法生成本地代理认证信息。") }
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ConfigurationError("无法分配本地代理端口。") }
        defer { Darwin.close(fd) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, size) } }
        guard bound == 0 else { throw ConfigurationError("无法绑定本地代理端口。") }
        let named = withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &size) } }
        guard named == 0 else { throw ConfigurationError("无法读取本地代理端口。") }
        return ProxyEndpoint(host: "127.0.0.1", port: Int(UInt16(bigEndian: address.sin_port)), username: "geminiassist", password: Data(random).base64EncodedString())
    }

    func start(config: String) async throws -> ProxyEndpoint {
        let ticket = ticket()
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<ProxyEndpoint, Error>) in
            queue.async {
                var launched = false
                do {
                    guard self.accepts(ticket) else { throw CancellationError() }
                    let required = try PcliConfiguration.requiredFeatures(in: config)
                    let data = Data(String(cString: ga_pcli_capabilities()).utf8)
                    guard let capabilities = try? JSONDecoder().decode([String].self, from: data) else {
                        throw ConfigurationError("内核未提供有效的协议能力信息。")
                    }
                    let unsupported = required.subtracting(Set(capabilities))
                    guard unsupported.isEmpty else {
                        throw ConfigurationError("此 iOS 内核尚不支持：\(unsupported.sorted().joined(separator: "、"))。请改用受支持的节点或其他代理方案。")
                    }
                    guard let ca = Bundle.main.url(forResource: "cacert", withExtension: "pem") else { throw ConfigurationError("缺少 TLS CA 证书包，已阻止代理启动。") }
                    let manager = FileManager.default
                    var directory = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
                        .appendingPathComponent("PrivateRuntime", isDirectory: true)
                    try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.complete])
                    var values = URLResourceValues(); values.isExcludedFromBackup = true
                    try directory.setResourceValues(values)
                    let endpoint = try self.makeEndpoint()
                    guard var runtime = try JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any],
                          var inbound = runtime["inbound"] as? [String: Any] else { throw ConfigurationError("运行配置无效。") }
                    inbound["mixed_listen"] = "127.0.0.1:\(endpoint.port)"
                    inbound["mixed_select_outbound"] = false
                    runtime["inbound"] = inbound
                    runtime["gemini_auth"] = ["username": endpoint.username, "password": endpoint.password]
                    let file = directory.appendingPathComponent("pcli.json")
                    try JSONSerialization.data(withJSONObject: runtime).write(to: file, options: [.atomic, .completeFileProtection])
                    guard self.accepts(ticket) else { throw CancellationError() }
                    guard let diagnostic = file.path.withCString({ ga_pcli_check($0) }) else { throw ConfigurationError("内核无法校验配置。") }
                    let message = String(cString: diagnostic)
                    ga_pcli_free(diagnostic)
                    guard message.isEmpty else {
                        // ga_pcli_check only returns redacted fixed diagnostics, never raw configuration.
                        throw ConfigurationError("pcli 配置校验失败：\(message)")
                    }
                    guard self.accepts(ticket) else { throw CancellationError() }
                    let result = self.launch(ticket: ticket, config: file.path, ca: ca.path)
                    guard result == 0 else { throw ConfigurationError("内置代理启动失败（代码 \(result)），没有回退直连。") }
                    launched = true
                    let deadline = ProcessInfo.processInfo.systemUptime + 8
                    while ga_pcli_ready() == 0 && ProcessInfo.processInfo.systemUptime < deadline && self.accepts(ticket) {
                        if ga_pcli_running() == 0 { break }
                        Thread.sleep(forTimeInterval: 0.04)
                    }
                    guard self.accepts(ticket) else { throw CancellationError() }
                    guard ga_pcli_ready() == 1 else { throw ConfigurationError("内置代理未能就绪，请检查配置和端口；没有回退直连。") }
                    continuation.resume(returning: endpoint)
                } catch {
                    if launched { _ = ga_pcli_stop() }
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    func stop() async {
        requestStop()
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            queue.async { _ = ga_pcli_stop(); continuation.resume() }
        }
    }
}
