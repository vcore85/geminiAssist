import Foundation

public enum DownloadFilename {
    public static func sanitize(_ input: String) -> String {
        let forbidden = CharacterSet.controlCharacters.union(CharacterSet(charactersIn: "/\\:"))
        let cleaned = input.unicodeScalars.map { forbidden.contains($0) ? "_" : String($0) }.joined()
        var name = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        while name.hasPrefix(".") { name.removeFirst() }
        var result = ""
        for character in name {
            let next = result + String(character)
            if next.utf8.count > 180 { break }
            result = next
        }
        return result.isEmpty ? "download" : result
    }
}
