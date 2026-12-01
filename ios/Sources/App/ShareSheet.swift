import SwiftUI
import UIKit
import WebKit

@MainActor
struct WebViewSurface: UIViewRepresentable {
    let view: WKWebView
    func makeUIView(context: Context) -> WKWebView { view }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
    static func dismantleUIView(_ uiView: WKWebView, coordinator: ()) {
        uiView.stopLoading()
        uiView.navigationDelegate = nil
        uiView.uiDelegate = nil
        uiView.loadHTMLString("", baseURL: nil)
    }
}

@MainActor
struct ShareSheet: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }
    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

@MainActor
struct DownloadsView: View {
    @ObservedObject var browser: BrowserModel
    @Environment(\.dismiss) private var dismiss
    @State private var sharing: DownloadItem?

    var body: some View {
        NavigationStack {
            List {
                if browser.activeDownloadCount > 0 {
                    Label("正在下载 \(browser.activeDownloadCount) 个文件", systemImage: "arrow.down.circle")
                }
                if browser.downloads.isEmpty {
                    Text("本次打开期间完成的下载会显示在这里。已保存文件也可在系统“文件”App 的“我的 iPad/iPhone → geminiAssist → Downloads”中查看。")
                        .font(.callout).foregroundStyle(.secondary)
                }
                ForEach(browser.downloads) { item in
                    HStack {
                        Label(item.name, systemImage: "doc")
                        Spacer()
                        Button { if browser.canShare(item) { sharing = item } } label: { Image(systemName: "square.and.arrow.up") }
                            .accessibilityLabel("导出 \(item.name)")
                    }
                    .swipeActions {
                        Button("删除", role: .destructive) { browser.deleteDownload(item) }
                    }
                }
                Section {
                    Text("下载沿用网页会话和代理。进入后台或更改连接设置会取消尚未完成的下载；完成后请选择分享按钮，再选择“存储到文件”。")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("下载文件")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("完成") { dismiss() } } }
            .sheet(item: $sharing) { item in ShareSheet(url: item.url) }
        }
    }
}
