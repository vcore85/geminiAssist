import Foundation

public enum NavigationDecision: Equatable { case allow, askExternal, cancel }

public enum NavigationPolicy {
    public static let home = URL(string: "https://gemini.google.com/app")!
    private static let internalHosts: Set<String> = [
        "gemini.google.com", "accounts.google.com", "myaccount.google.com",
        "consent.google.com", "accounts.youtube.com"
    ]

    public static func isGemini(_ url: URL) -> Bool {
        url.scheme?.lowercased() == "https" && url.host?.lowercased() == "gemini.google.com" &&
        (url.port == nil || url.port == 443) && url.user == nil && url.password == nil
    }

    public static func isInternal(_ url: URL) -> Bool {
        url.scheme?.lowercased() == "https" && internalHosts.contains(url.host?.lowercased() ?? "") &&
        (url.port == nil || url.port == 443) && url.user == nil && url.password == nil
    }

    public static func decision(for url: URL, userInitiated: Bool, isMainFrame: Bool = true) -> NavigationDecision {
        switch url.scheme?.lowercased() {
        case "about": return url.absoluteString == "about:blank" ? .allow : .cancel
        case "blob":
            let inner = String(url.absoluteString.dropFirst(5))
            return URL(string: inner).map(isGemini) == true ? .allow : .cancel
        case "https", "http":
            guard url.user == nil, url.password == nil, url.host != nil else { return .cancel }
            // Main-frame script/redirect navigation can also invoke Universal Links.
            // Subframes remain in WebKit and are never handed to another application.
            return isMainFrame && !isInternal(url) ? .askExternal : .allow
        case "mailto", "tel": return userInitiated ? .askExternal : .cancel
        default: return .cancel
        }
    }
}
