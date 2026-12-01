import Foundation
import Security

struct KeychainStore {
    private let service = "io.github.vcore85.geminiassist.connection"
    private let account: String
    init(account: String = "settings-v1") { self.account = account }
    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }
    func readData() throws -> Data? {
        var request = query
        request[kSecReturnData as String] = true; request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw ConfigurationError("无法读取本机钥匙串。请解锁设备后重试；不会自动切换为直连。")
        }
        return data
    }
    func saveData(_ data: Data) throws {
        let attributes: [String: Any] = [kSecValueData as String: data, kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        var status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var item = query; attributes.forEach { item[$0.key] = $0.value }
            status = SecItemAdd(item as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw ConfigurationError("设置未能保存到钥匙串，请解锁设备后重试。") }
    }
    func load() throws -> ConnectionSettings {
        guard let data = try readData() else { return ConnectionSettings() }
        do { return try JSONDecoder().decode(ConnectionSettings.self, from: data) }
        catch { throw ConfigurationError("已保存的连接设置无法读取，请重新配置。") }
    }
    func save(_ settings: ConnectionSettings) throws { try saveData(JSONEncoder().encode(settings)) }
    func resetPending() throws -> Bool {
        try KeychainStore(account: "website-reset-pending-v1").readData()?.first == 1
    }
    func setResetPending(_ pending: Bool) throws {
        try KeychainStore(account: "website-reset-pending-v1").saveData(Data([pending ? 1 : 0]))
    }
}
