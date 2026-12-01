import SwiftUI

@MainActor
struct LicenseNoticesView: View {
    private let files = [
        ("第三方声明", "ThirdPartyNotices", "md"),
        ("geminiAssist · GPLv3", "geminiAssist-GPL-3.0", "txt"),
        ("pcli · MIT", "pcli-MIT", "txt"),
        ("OpenSSL · Apache 2.0", "OpenSSL-Apache-2.0", "txt"),
        ("CA 证书包 · MPL 2.0", "cacert-MPL-2.0", "txt")
    ]
    var body: some View {
        List {
            ForEach(files, id: \.1) { file in
                NavigationLink(file.0) {
                    ScrollView {
                        Text(text(named: file.1, ext: file.2))
                            .font(.system(.caption, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading).padding().textSelection(.enabled)
                    }.navigationTitle(file.0).navigationBarTitleDisplayMode(.inline)
                }
            }
        }.navigationTitle("开源许可证").navigationBarTitleDisplayMode(.inline)
    }
    private func text(named: String, ext: String) -> String {
        let url = Bundle.main.url(forResource: named, withExtension: ext)
            ?? Bundle.main.url(forResource: named, withExtension: ext, subdirectory: "Licenses")
        guard let url, let value = try? String(contentsOf: url, encoding: .utf8) else { return "许可证文件无法读取，请查看本项目源代码仓库。" }
        return value
    }
}
