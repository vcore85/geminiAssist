import CryptoKit
import Foundation
import WebKit

/// A connection never mutates the proxy configuration of another connection's network session.
@MainActor
final class WebsiteStoreRegistry {
    private let keychain = KeychainStore(account: "website-store-identifiers-v1")

    private func identifiers() throws -> [String: UUID] {
        guard let data = try keychain.readData() else { return [:] }
        do { return try JSONDecoder().decode([String: UUID].self, from: data) }
        catch { throw ConfigurationError("网站会话索引无法读取，已阻止创建新的网络会话。") }
    }

    func store(for settings: ConnectionSettings) throws -> WKWebsiteDataStore {
        let identity = try settings.websiteIdentity()
        let fingerprint = SHA256.hash(data: identity).map { String(format: "%02x", $0) }.joined()
        var entries = try identifiers()
        if let id = entries[fingerprint] { return WKWebsiteDataStore(forIdentifier: id) }
        guard entries.count < 128 else { throw ConfigurationError("连接配置历史过多，请先清除网站数据。") }
        let id = UUID()
        entries[fingerprint] = id
        try keychain.saveData(JSONEncoder().encode(entries))
        return WKWebsiteDataStore(forIdentifier: id)
    }

    func clearAll() async throws {
        let ids = try identifiers().values
        for id in ids {
            let store = WKWebsiteDataStore(forIdentifier: id)
            await store.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast)
        }
        await WKWebsiteDataStore.default().removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast)
        // Future views get fresh identifiers even if a retiring network process wrote late cookies.
        try keychain.saveData(JSONEncoder().encode([String: UUID]()))
    }
}
