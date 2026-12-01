import Foundation

public enum DownloadBudget {
    public static let maximumBytes: Int64 = 512 * 1024 * 1024
    public static func acceptsExpectedLength(_ value: Int64) -> Bool { value >= -1 && value <= maximumBytes }
    public static func shouldCancel(bytes: Int64, elapsed: TimeInterval) -> Bool {
        bytes > maximumBytes || !elapsed.isFinite || elapsed > 300
    }
}
public enum DownloadOriginPolicy {
    public static func allows(_ url: URL) -> Bool {
        if url.scheme?.lowercased() == "blob" {
            return URL(string: String(url.absoluteString.dropFirst(5))).map(NavigationPolicy.isGemini) == true
        }
        guard url.scheme?.lowercased() == "https", url.user == nil, url.password == nil,
              url.port == nil || url.port == 443, let host = url.host?.lowercased() else { return false }
        return host == "gemini.google.com" || host == "googleusercontent.com" || host.hasSuffix(".googleusercontent.com") || host == "storage.googleapis.com"
    }
}
