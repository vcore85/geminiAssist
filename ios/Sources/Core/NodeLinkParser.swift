import Foundation

/// A conservative importer. Unknown options are errors, not silently discarded settings.
public enum NodeLinkParser {
    public static func configuration(from input: String) throws -> String {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, text.utf8.count <= PcliConfiguration.maximumBytes else {
            throw ConfigurationError("请粘贴单个节点链接或不超过 1 MiB 的 pcli JSON。")
        }
        if text.hasPrefix("{") { return try PcliConfiguration.prepare(raw: text) }
        guard !text.contains("\n"), !text.contains("\r"), let parts = URLComponents(string: text),
              let scheme = parts.scheme?.lowercased(), ["vless", "trojan", "ss", "anytls"].contains(scheme),
              let host = parts.host, let port = parts.port else {
            throw ConfigurationError("此链接尚不支持。请使用 VLESS、Trojan、SS2022、AnyTLS，或导入 pcli JSON。")
        }
        guard let authorityStart = text.range(of: "://")?.upperBound else { throw ConfigurationError("节点链接缺少 authority。") }
        let authority = text[authorityStart...].prefix { !"/?#".contains($0) }
        guard authority.filter({ $0 == "@" }).count == 1, let at = authority.firstIndex(of: "@"),
              parts.percentEncodedPassword == nil,
              let encodedUser = parts.percentEncodedUser,
              encodedUser.removingPercentEncoding != nil else {
            throw ConfigurationError("节点认证信息必须正确 URL 编码，不能包含未编码的 @ 或冒号。")
        }
        let rawEndpoint = String(authority[authority.index(after: at)...])
        let rawHost: String
        if rawEndpoint.hasPrefix("[") {
            guard let closing = rawEndpoint.firstIndex(of: "]"),
                  rawEndpoint[rawEndpoint.index(after: closing)...].first == ":" else { throw ConfigurationError("IPv6 节点地址无效。") }
            rawHost = String(rawEndpoint[...closing])
        } else {
            guard let colon = rawEndpoint.lastIndex(of: ":") else { throw ConfigurationError("节点缺少端口。") }
            rawHost = String(rawEndpoint[..<colon])
        }
        _ = try ProxyEndpoint.validatedHost(rawHost)
        let endpoint = try ProxyEndpoint(host: host, port: port).validated()
        var options: [String: String] = [:]
        let allowed: Set<String> = ["security", "sni", "peer", "alpn", "type", "path", "host", "serviceName", "flow", "encryption", "pbk", "sid", "fp", "allowInsecure", "insecure"]
        for item in parts.percentEncodedQueryItems ?? [] {
            guard let name = item.name.removingPercentEncoding,
                  let value = (item.value ?? "").removingPercentEncoding else { throw ConfigurationError("节点参数不是有效的 UTF-8 URL 编码。") }
            guard allowed.contains(name), options[name] == nil else {
                throw ConfigurationError("链接包含不支持或重复的参数，请使用原始 pcli JSON 配置。")
            }
            guard !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
                throw ConfigurationError("节点参数不能包含控制字符。")
            }
            options[name] = value
        }
        guard options["sni"] == nil || options["peer"] == nil else {
            throw ConfigurationError("链接同时包含 sni 和 peer，请明确保留一个服务器名称参数。")
        }
        for key in ["insecure", "allowInsecure"] where options[key] != nil {
            guard ["0", "false"].contains(options[key]!.lowercased()) else {
                throw ConfigurationError("不导入关闭 TLS 证书验证的节点链接。")
            }
        }
        guard parts.path.isEmpty || parts.path == "/" else { throw ConfigurationError("节点地址中不能含有额外路径。") }
        var node: [String: Any] = ["name": "node-main", "type": scheme, "server": endpoint.host, "port": port]
        if scheme == "ss" {
            guard options.isEmpty, parts.password == nil, let user = parts.user,
                  let decoded = decodeBase64(user), let separator = decoded.firstIndex(of: ":") else {
                throw ConfigurationError("需要 SIP002 格式的 SS2022 链接；插件和旧版 SS 链接请改用 JSON。")
            }
            let method = String(decoded[..<separator])
            let password = String(decoded[decoded.index(after: separator)...])
            let keyLength: Int
            switch method {
            case "2022-blake3-aes-128-gcm": keyLength = 16
            case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305": keyLength = 32
            default: throw ConfigurationError("此版本链接导入只支持 SS2022 加密方式。")
            }
            guard let key = Data(base64Encoded: password), key.count == keyLength else { throw ConfigurationError("SS2022 密钥长度或 Base64 格式不正确。") }
            node["type"] = "ss2022"; node["method"] = method; node["password"] = password
        } else {
            guard let credential = parts.user, !credential.isEmpty, parts.password == nil else {
                throw ConfigurationError("节点认证字段无效；特殊字符需要 URL 编码。")
            }
            if scheme == "vless" {
                guard let uuid = UUID(uuidString: credential) else { throw ConfigurationError("VLESS UUID 格式不正确。") }
                node["uuid"] = uuid.uuidString.lowercased()
                guard options["encryption"] == nil || options["encryption"] == "none" else { throw ConfigurationError("不支持此 VLESS encryption 参数。") }
            } else {
                guard options["encryption"] == nil, options["flow"] == nil else { throw ConfigurationError("此协议不接受 VLESS 专用参数。") }
                node["password"] = credential
            }
            let security = options["security"] ?? (scheme == "vless" ? "none" : "tls")
            guard ["none", "tls", "reality"].contains(security),
                  !(scheme != "vless" && security != "tls") else { throw ConfigurationError("节点安全类型不受支持。") }
            let network = options["type"] ?? "tcp"
            guard ["tcp", "ws", "grpc"].contains(network), !(scheme == "anytls" && network != "tcp") else {
                throw ConfigurationError("链接导入只支持 TCP、WebSocket 和 gRPC；其他传输请使用 JSON 并检查内核能力。")
            }
            if security != "none" {
                node["tls"] = true
                if let sni = options["sni"] ?? options["peer"], !sni.isEmpty {
                    node["sni"] = try ProxyEndpoint.validatedHost(sni)
                } else { node["sni"] = endpoint.host }
                if let alpn = options["alpn"], !alpn.isEmpty { node["alpn"] = alpn }
            } else if ["sni", "peer", "alpn", "pbk", "sid", "fp"].contains(where: { options[$0] != nil }) {
                throw ConfigurationError("未启用 TLS 的链接包含 TLS/REALITY 参数。")
            }
            if security == "reality" {
                guard scheme == "vless", network == "tcp", let publicKey = options["pbk"],
                      let key = decodeBase64Data(publicKey), key.count == 32 else {
                    throw ConfigurationError("REALITY 需要有效的 32 字节公钥，并使用 VLESS TCP。")
                }
                let shortID = options["sid"] ?? ""
                guard shortID.count <= 16, shortID.count % 2 == 0, shortID.allSatisfy(\.isHexDigit) else {
                    throw ConfigurationError("REALITY short ID 必须是至多 16 位的偶数长度十六进制字符串。")
                }
                let fingerprint = options["fp"] ?? "chrome"
                guard ["chrome", "firefox", "safari", "edge", "ios", "random", "randomized"].contains(fingerprint) else {
                    throw ConfigurationError("REALITY 指纹参数不受支持。")
                }
                node["reality"] = ["public_key": publicKey, "short_id": shortID, "fingerprint": fingerprint]
            } else if ["pbk", "sid", "fp"].contains(where: { options[$0] != nil }) {
                throw ConfigurationError("这些指纹/公钥参数需要 REALITY；请使用 JSON 表达其他高级 TLS 配置。")
            }
            if let flow = options["flow"], !flow.isEmpty, flow != "none" {
                guard flow == "xtls-rprx-vision", network == "tcp", security != "none" else { throw ConfigurationError("此 VLESS flow 不受支持。") }
                node["flow"] = flow
            }
            switch network {
            case "ws":
                guard options["serviceName"] == nil else { throw ConfigurationError("WebSocket 链接包含 gRPC 参数。") }
                node["network"] = "ws"; node["path"] = options["path"] ?? "/"
                if let host = options["host"] { node["host"] = host }
            case "grpc":
                guard options["host"] == nil, options["path"] == nil else { throw ConfigurationError("gRPC 链接包含其他传输参数。") }
                node["network"] = "grpc"; node["path"] = options["serviceName"] ?? ""
            default:
                guard ["path", "host", "serviceName"].allSatisfy({ options[$0] == nil }) else { throw ConfigurationError("TCP 链接包含不适用的传输参数。") }
            }
        }
        let root: [String: Any] = [
            "outbounds": [node], "route": ["final": "node-main"],
            "dns": ["mode": "system"]
        ]
        let data = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
        return try PcliConfiguration.prepare(raw: String(decoding: data, as: UTF8.self))
    }

    private static func decodeBase64Data(_ text: String) -> Data? {
        var normalized = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        normalized += String(repeating: "=", count: (4 - normalized.count % 4) % 4)
        return Data(base64Encoded: normalized)
    }
    private static func decodeBase64(_ text: String) -> String? {
        decodeBase64Data(text).flatMap { String(data: $0, encoding: .utf8) }
    }
}
