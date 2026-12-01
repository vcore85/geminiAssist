import Foundation

public struct ExternalRequest: Identifiable {
    public let id = UUID()
    public let url: URL
}
public struct ExternalRequestGate {
    public private(set) var pending: ExternalRequest?
    public init() {}
    public mutating func propose(_ url: URL) {
        if pending == nil { pending = ExternalRequest(url: url) }
    }
    public mutating func take(id: UUID) -> URL? {
        guard pending?.id == id else { return nil }
        defer { pending = nil }
        return pending?.url
    }
    public mutating func cancel() { pending = nil }
}

public struct WebOrigin {
    public let scheme: String
    public let host: String
    public let port: Int
    public init(scheme: String, host: String, port: Int) { self.scheme = scheme; self.host = host; self.port = port }
    public var isGemini: Bool { scheme.lowercased() == "https" && host.lowercased() == "gemini.google.com" && (port == 0 || port == 443) }
    public var isInternal: Bool {
        guard scheme.lowercased() == "https", port == 0 || port == 443 else { return false }
        var components = URLComponents(); components.scheme = "https"; components.host = host
        return components.url.map(NavigationPolicy.isInternal) == true
    }
}
public enum PopupPolicy {
    public static func allowsInitial(_ destination: URL, opener: URL, source: WebOrigin) -> Bool {
        NavigationPolicy.isInternal(opener) && source.isInternal &&
            (destination.absoluteString == "about:blank" || NavigationPolicy.isInternal(destination))
    }
}

public struct WebDialog: Identifiable {
    public enum Kind { case alert, confirm, prompt }
    public let id = UUID()
    public let owner: UUID
    public let kind: Kind
    public let host: String
    public let message: String
    public let defaultText: String
    fileprivate let completion: (String?) -> Void
}
public struct DialogCoordinator {
    public private(set) var pending: WebDialog?
    public init() {}
    public mutating func enqueue(owner: UUID, kind: WebDialog.Kind, host: String, message: String, defaultText: String, completion: @escaping (String?) -> Void) {
        guard pending == nil else { completion(nil); return }
        pending = WebDialog(owner: owner, kind: kind, host: host, message: String(message.prefix(2000)), defaultText: String(defaultText.prefix(10000)), completion: completion)
    }
    public mutating func finish(id: UUID, answer: String?) {
        guard let value = pending, value.id == id else { return }
        pending = nil
        value.completion(answer)
    }
    public mutating func cancel(owner: UUID) {
        if let value = pending, value.owner == owner { finish(id: value.id, answer: nil) }
    }
    public mutating func cancelAll() { if let value = pending { finish(id: value.id, answer: nil) } }
}
