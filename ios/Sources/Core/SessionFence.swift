import Foundation

/// Authorizes only the latest foreground connection to publish a usable web view.
public struct SessionFence {
    public private(set) var token = UUID()
    public private(set) var isForeground = true
    public init() {}
    public mutating func invalidate() { token = UUID() }
    public mutating func setForeground(_ value: Bool) {
        if isForeground != value { invalidate() }
        isForeground = value
    }
    public func accepts(_ candidate: UUID) -> Bool { isForeground && candidate == token }
}
