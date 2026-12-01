import SwiftUI

/// Present on the currently visible controller (main page or login sheet), never behind a sheet.
@MainActor
struct WebsiteDialogPresenter: ViewModifier {
    @ObservedObject var browser: BrowserModel
    let active: Bool
    @State private var text = ""
    func body(content: Content) -> some View {
        content.alert("网页提示 · \(browser.dialog?.host ?? "")", isPresented: Binding(
            get: { active && browser.dialog != nil },
            set: { if !$0 && active { browser.cancelDialog() } }
        ), presenting: active ? browser.dialog : nil) { dialog in
            if dialog.kind == .prompt { TextField("输入", text: $text) }
            if dialog.kind != .alert {
                Button("取消", role: .cancel) { browser.resolveDialog(id: dialog.id, answer: nil) }
            }
            Button("确定") { browser.resolveDialog(id: dialog.id, answer: dialog.kind == .prompt ? text : "yes") }
        } message: { dialog in Text(dialog.message) }
        .onChange(of: browser.dialog?.id) { _, _ in text = browser.dialog?.defaultText ?? "" }
    }
}
