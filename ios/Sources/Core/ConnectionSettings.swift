import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct ConfigurationError: LocalizedError, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

public enum ConnectionMode: String, Codable, CaseIterable, Identifiable {
    case embedded, external, direct
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .embedded: return "内置 pcli"
        case .external: return "外部代理"
        case .direct: return "直接连接"
        }
    }
}

public enum ProxyKind: String, Codable, CaseIterable, Identifiable {
    case httpConnect, socks5
    public var id: String { rawValue }
    public var title: String { self == .httpConnect ? "HTTP CONNECT" : "SOCKS5" }
}

public struct ProxyEndpoint: Codable, Equatable {
    public var host: String
    public var port: Int
    public var kind: ProxyKind
    public var tls: Bool
    public var username: String
    public var password: String

    public init(host: String = "", port: Int = 8080, kind: ProxyKind = .httpConnect,
                tls: Bool = false, username: String = "", password: String = "") {
        self.host = host; self.port = port; self.kind = kind; self.tls = tls
        self.username = username; self.password = password
    }

    public func validated() throws -> ProxyEndpoint {
        var result = self
        result.host = try Self.validatedHost(host)
        guard (1...65535).contains(port) else { throw ConfigurationError("代理端口必须在 1–65535 之间。") }
        guard !(kind == .socks5 && tls) else { throw ConfigurationError("SOCKS5 模式不支持此处的 TLS 包装，请使用 HTTP CONNECT 或关闭该选项。") }
        guard !username.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !password.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw ConfigurationError("代理认证信息不能包含控制字符。")
        }
        return result
    }

    public static func validatedHost(_ input: String) throws -> String {
        var host = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let bracketed = host.hasPrefix("[") && host.hasSuffix("]")
        if bracketed { host = String(host.dropFirst().dropLast()) }
        if bracketed && !host.contains(":") { throw ConfigurationError("方括号只可用于有效的 IPv6 地址。") }
        guard !host.isEmpty, host.utf8.count <= 253,
              !host.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) }),
              host.rangeOfCharacter(from: CharacterSet(charactersIn: "/\\@?#%[]")) == nil else {
            throw ConfigurationError("请填写主机名或 IP，不要包含协议、路径、用户名或端口。")
        }
        if host.contains(":") {
            var address = in6_addr()
            guard host.withCString({ inet_pton(AF_INET6, $0, &address) }) == 1 else {
                throw ConfigurationError("IPv6 地址格式不正确。")
            }
        } else {
            let labels = host.hasSuffix(".") ? host.dropLast().split(separator: ".", omittingEmptySubsequences: false) : host.split(separator: ".", omittingEmptySubsequences: false)
            guard labels.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 63 && !$0.hasPrefix("-") && !$0.hasSuffix("-") }),
                  host.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "." }) else {
                throw ConfigurationError("代理主机名格式不正确。")
            }
            if labels.count == 4 && labels.allSatisfy({ $0.allSatisfy(\.isNumber) }) {
                guard labels.allSatisfy({ Int($0).map { (0...255).contains($0) } == true }) else {
                    throw ConfigurationError("IPv4 地址格式不正确。")
                }
            }
        }
        return host
    }
}

public struct ConnectionSettings: Codable, Equatable {
    public var mode: ConnectionMode = .embedded
    public var endpoint = ProxyEndpoint()
    public var nodeConfiguration: String = ""
    public var preferMobileLayout = false
    public init() {}

    /// A network identity, not a UI identity: different proxy settings never share a mutable store.
    public func websiteIdentity() throws -> Data {
        var identity = self
        identity.preferMobileLayout = false
        if mode != .external { identity.endpoint = ProxyEndpoint() }
        if mode != .embedded { identity.nodeConfiguration = "" }
        let encoder = JSONEncoder(); encoder.outputFormatting = .sortedKeys
        return try encoder.encode(identity)
    }

    public func validated() throws -> ConnectionSettings {
        var result = self
        switch mode {
        case .direct: break
        case .external: result.endpoint = try endpoint.validated()
        case .embedded:
            guard !nodeConfiguration.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw ConfigurationError("请先导入节点链接或 pcli JSON 配置；也可以明确选择外部代理或直接连接。")
            }
            let raw = try NodeLinkParser.configuration(from: nodeConfiguration)
            result.nodeConfiguration = try PcliConfiguration.prepare(raw: raw, mixedPort: PcliConfiguration.mixedPort)
            guard try !PcliConfiguration.requiredFeatures(in: result.nodeConfiguration).contains("direct") else {
                throw ConfigurationError("内置代理配置不能包含 direct 出站，以避免隐藏直连路径。需要直连时，请明确选择“直接连接”模式。")
            }
        }
        return result
    }
}
