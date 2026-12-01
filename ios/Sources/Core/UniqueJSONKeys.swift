import Foundation

/// Detect duplicates on original UTF-8, before JSONSerialization collapses object members.
/// Foundation remains the JSON syntax/value decoder; this only preserves key uniqueness.
enum UniqueJSONKeys {
    static func validate(_ text: String) throws {
        var scanner = Scanner(bytes: Array(text.utf8))
        try scanner.value(depth: 0)
        scanner.space()
        guard scanner.position == scanner.bytes.count else { throw ConfigurationError("配置 JSON 结构无效。") }
    }
    private struct Scanner {
        let bytes: [UInt8]
        var position = 0
        mutating func space() { while position < bytes.count && [9, 10, 13, 32].contains(bytes[position]) { position += 1 } }
        mutating func consume(_ byte: UInt8) throws {
            space()
            guard position < bytes.count, bytes[position] == byte else { throw ConfigurationError("配置 JSON 结构无效。") }
            position += 1
        }
        mutating func string() throws -> String {
            space(); let start = position
            try consume(34)
            while position < bytes.count {
                let byte = bytes[position]; position += 1
                if byte == 92 {
                    guard position < bytes.count else { break }
                    position += 1
                } else if byte == 34 {
                    let data = Data(bytes[start..<position])
                    guard let decoded = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) as? String else {
                        throw ConfigurationError("配置 JSON 字符串无效。")
                    }
                    return decoded
                }
            }
            throw ConfigurationError("配置 JSON 字符串未结束。")
        }
        mutating func value(depth: Int) throws {
            space()
            guard depth < 128, position < bytes.count else { throw ConfigurationError("配置 JSON 过深或结构无效。") }
            switch bytes[position] {
            case 123:
                position += 1; space()
                if position < bytes.count && bytes[position] == 125 { position += 1; return }
                var keys = Set<String>()
                while true {
                    let key = try string()
                    guard keys.insert(key).inserted else { throw ConfigurationError("配置 JSON 包含重复字段，已拒绝归一化。") }
                    try consume(58); try value(depth: depth + 1); space()
                    if position < bytes.count && bytes[position] == 125 { position += 1; return }
                    try consume(44)
                }
            case 91:
                position += 1; space()
                if position < bytes.count && bytes[position] == 93 { position += 1; return }
                while true {
                    try value(depth: depth + 1); space()
                    if position < bytes.count && bytes[position] == 93 { position += 1; return }
                    try consume(44)
                }
            case 34: _ = try string()
            default:
                let start = position
                while position < bytes.count && ![9, 10, 13, 32, 44, 93, 125].contains(bytes[position]) { position += 1 }
                guard position > start else { throw ConfigurationError("配置 JSON 值无效。") }
            }
        }
    }
}
