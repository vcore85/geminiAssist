import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct SettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var draft: ConnectionSettings
    @State private var portText: String
    @State private var importing = false
    @State private var errorMessage: String?
    @State private var confirmDirect = false
    let coreVersion: String
    let onSave: (ConnectionSettings) -> Void

    init(initial: ConnectionSettings, coreVersion: String, onSave: @escaping (ConnectionSettings) -> Void) {
        _draft = State(initialValue: initial)
        _portText = State(initialValue: String(initial.endpoint.port))
        self.coreVersion = coreVersion; self.onSave = onSave
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("连接方式", selection: $draft.mode) {
                        ForEach(ConnectionMode.allCases) { mode in Text(mode.title).tag(mode) }
                    }
                } footer: {
                    Text("代理仅作用于本应用的网页。打开外部浏览器或其他 App 时不受此代理保护。")
                }
                if draft.mode == .embedded { embeddedSection }
                if draft.mode == .external { externalSection }
                if draft.mode == .direct {
                    Section {
                        Label("直接连接不会经过内置 pcli 或外部代理。", systemImage: "exclamationmark.shield")
                    }
                }
                Section("iPad 显示") {
                    Toggle("使用移动版网页", isOn: $draft.preferMobileLayout)
                    Text("默认使用适合设备的网页布局，支持横竖屏和分屏。修改显示布局会重新加载；不同连接配置使用独立的网站会话，切换节点/代理方式可能需要重新登录。")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Section("使用说明") {
                    Text("Google 可能限制在内嵌浏览器中登录。如果遇到不支持的浏览器或登录拦截，此 App 不能保证解决，也不会提取 Safari Cookie 或绕过登录保护。")
                    Text("普通 iOS App 在后台可能被挂起。进入后台会暂停网页和未完成的下载；返回前台后重新建立连接。")
                    Text("重置只清除本应用的网站数据，不删除 Google 云端会话。请勿向他人发送节点配置或认证信息。")
                }.font(.footnote).foregroundStyle(.secondary)
                Section("关于") {
                    LabeledContent("版本", value: "1.0.0 · iPadOS 17+")
                    LabeledContent("内核", value: coreVersion)
                    NavigationLink("开源许可证与第三方声明") { LicenseNoticesView() }
                    Text("独立开源客户端，并非 Google 官方应用。网页数据由 Google 处理；App 本身不添加分析或广告 SDK。GPLv3，源代码与许可证见本项目。")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("连接设置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存并连接") {
                        if draft.mode == .direct { confirmDirect = true } else { save() }
                    }.fontWeight(.semibold)
                }
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.json, .plainText]) { result in
                do {
                    let url = try result.get()
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    let handle = try FileHandle(forReadingFrom: url)
                    defer { try? handle.close() }
                    guard let data = try handle.read(upToCount: PcliConfiguration.maximumBytes + 1),
                          data.count <= PcliConfiguration.maximumBytes, let text = String(data: data, encoding: .utf8) else {
                        throw ConfigurationError("需要不超过 1 MiB 的 UTF-8 文本配置。")
                    }
                    draft.nodeConfiguration = text
                } catch { errorMessage = "导入失败：\(error.localizedDescription)" }
            }
            .alert("设置未保存", isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })) {
                Button("知道了") { errorMessage = nil }
            } message: { Text(errorMessage ?? "") }
            .confirmationDialog("使用直接连接？", isPresented: $confirmDirect, titleVisibility: .visible) {
                Button("确认直接连接") { save() }
            } message: { Text("网页将不经过此 App 的代理设置。请确认你的网络环境允许且你接受此连接方式。") }
        }
    }

    private var embeddedSection: some View {
        Section {
            TextEditor(text: $draft.nodeConfiguration)
                .font(.system(.caption, design: .monospaced)).frame(minHeight: 200, idealHeight: 260)
                .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                .accessibilityLabel("节点链接或 pcli JSON 配置")
            HStack {
                PasteButton(payloadType: String.self) { values in
                    if let value = values.first {
                        if value.utf8.count <= PcliConfiguration.maximumBytes { draft.nodeConfiguration = value }
                        else { errorMessage = "配置不能超过 1 MiB。" }
                    }
                }
                Spacer()
                Button("导入文件", systemImage: "doc.badge.plus") { importing = true }
            }
        } header: { Text("节点配置") } footer: {
            Text("可粘贴 VLESS / Trojan / SS2022 / AnyTLS 链接，或兼容的 pcli JSON。首版不支持 REALITY、QUIC/Mesh、XHTTP、自定义远端 DNS 或 IPv6 字面量目标；未知配置会拒绝启动。内核会用系统 DNS 解析节点主机名及显式直连目标，不提供 DNS 全隧道保证。有严格 DNS 隔离要求时请勿使用此内置模式。配置保存在本机钥匙串中。")
        }
    }

    private var externalSection: some View {
        Section {
            Picker("代理协议", selection: $draft.endpoint.kind) {
                ForEach(ProxyKind.allCases) { kind in Text(kind.title).tag(kind) }
            }
            TextField("主机名或 IP（不含协议和端口）", text: $draft.endpoint.host)
                .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            TextField("端口", text: $portText).keyboardType(.numberPad)
            if draft.endpoint.kind == .httpConnect { Toggle("代理连接使用 TLS（HTTPS 代理）", isOn: $draft.endpoint.tls) }
            TextField("用户名（可选）", text: $draft.endpoint.username)
                .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
            SecureField("密码（可选）", text: $draft.endpoint.password).privacySensitive()
        } header: { Text("外部代理服务器") } footer: {
            Text("这里填写 iPad 能访问的代理地址。127.0.0.1 指向 iPad 自己，不是你的 Windows 电脑；连接电脑上的代理应填写电脑的局域网 IP，并允许局域网访问。未开启代理 TLS 时，代理认证信息可能经明文连接传输。")
        }
    }

    private func save() {
        do {
            var candidate = draft
            if candidate.mode == .external {
                guard let port = Int(portText) else { throw ConfigurationError("请输入有效的数字端口。") }
                candidate.endpoint.port = port
                if candidate.endpoint.kind == .socks5 { candidate.endpoint.tls = false }
            }
            let validated = try candidate.validated()
            onSave(validated)
            dismiss()
        } catch { errorMessage = error.localizedDescription }
    }
}
