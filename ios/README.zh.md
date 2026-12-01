# geminiAssist — iPad / iPhone

这是独立的 SwiftUI + WKWebView 工程，主要面向 **iPadOS 17.0 及以上**，同时支持 iPhone。它不是 Google 官方客户端，也不是把 Android APK 转换成 IPA。

## 功能与边界

- 适配横竖屏、iPad 分屏/窗口缩放，默认在 iPad 使用桌面网页布局，可切换移动版。
- 为每个连接配置持久保存独立的 Google 网页会话。切换节点/代理方式可能需要重新登录；改变布局不会更换会话。可确认清除所有连接配置的 Cookie、缓存和网站数据，不会删除 Google 云端聊天记录。
- 三种明确的连接模式：内置 pcli、本应用专用的外部 HTTP CONNECT / SOCKS5 代理、直接连接。
- 默认使用“未配置的内置代理”状态，配置前不访问 Gemini。选择直连需要明确确认。
- 内置代理只作用于 App 内网页，不是系统 VPN，不接管 Safari 或其他 App。
- 代理设置 `allowFailover = false`，启动失败或核心停止后不会静默切换为直连。
- 节点配置和代理密码保存于本机钥匙串，运行配置文件受 iOS 文件保护且不参与备份。内置监听使用每次启动分配的 loopback 端口和随机认证令牌，关闭客户端选择出站的功能。
- 链接导入支持严格校验的 VLESS / Trojan / SS2022 / AnyTLS；复杂传输、其他协议可尝试 pcli JSON，但只有当前内核明确声明支持的配置才能启动。
- pcli 是独立的 iOS Mixed-only 移植，**不等于 Android 全协议版本**。不支持的协议/安全类型会拒绝启动；不要通过去掉 TLS/REALITY 等安全参数来“修复”节点。
- 原生 WebKit 文件上传和下载；下载不改用会绕过网页代理的独立 URLSession。只接受 Gemini/受支持 Google 附件来源，最多同时处理 4 个文件，每个上限 512 MiB / 5 分钟。未知长度下载按实际暂存大小轮询取消，完成时再次校验；超限文件不发布到 Files。下载先写受保护的私有暂存目录，成功后才可以分享或“存储到文件”。
- 用户点击的外部链接先提示，再打开系统浏览器/其他 App；外部应用不受这里的代理保护。

### 必须知道的限制

1. **Google 登录不保证可用。** Google 可能拒绝嵌入式浏览器登录。App 不会提取 Safari Cookie，不拦截 Google 密码，不使用伪装 UA 绕过限制。外部浏览器登录成功不表示登录状态能同步回来。
2. **后台不保证持续连接。** App 进入后台会关闭网页及未完成下载、停止内核；返回前台后重新连接。完整的 iPad 真机验收需要检查登录、上传下载、前后台和分屏行为。
3. **系统 DNS 不等于 DNS 经代理。** 首版用系统 DNS 解析节点主机名，包括未选择的候选节点。代理 CONNECT 的目标域名可透传，但尚未在真机验证 WebKit 全部 DNS/媒体流量；不提供 DNS 全隧道或所有流量隔离保证。有严格 DNS 隔离要求时不要使用此内置模式。导入的远端 DNS 配置会被拒绝，不会静默改成系统 DNS。
4. **IPv6 有限制。** Native Mixed 入站尚不支持 IPv6 字面量目标，直连域名路径也不支持 AAAA-only 目标。外部代理设置支持 IPv6 地址不代表内置核心已通过 IPv6-only/DNS64 网络验收。
5. WebKit 网页布局和 Gemini 功能由网站控制，可能随网站更新变化。
6. 本工程提供个人自用构建路径，不承诺 App Store 审核通过。

## 连接设置

### 内置 pcli

粘贴单个受支持的节点链接，或导入 UTF-8 的兼容 pcli JSON 文件（最多 1 MiB）。App 会重建只监听 `127.0.0.1` 的随机端口和本次启动的认证令牌，移除导入配置中的 TUN、公开监听和管理 API。

首版只接受明确的字符串 `route.final`，必须指向已声明的节点；组成员、默认项与引用必须有效且无环。暂不接受路由规则、文件/远程规则集、detour 链或外部资源，以避免缺失规则静默放行、文件读取卡死或额外的无认证监听。内置模式拒绝包含 `type: direct` 的配置；需要直连请在界面选择“直接连接”。重复 JSON 字段在归一化前直接拒绝。

“清除网站数据”不会清除节点设置。勿将含节点密码的配置上传到 GitHub、日志或 issue。

### 外部代理

填写 iPad 能访问的代理主机、端口，以及可选的认证信息。

- `127.0.0.1` 指 iPad 自己，不是 Windows 电脑。
- 如果代理在 Windows 上，需要填写电脑的局域网 IP，代理工具允许局域网连接，并正确配置防火墙。只对可信局域网开放，不要把未认证的代理暴露到公网。
- HTTP CONNECT 可开启 TLS 来连接 HTTPS 代理；没有 TLS 的代理连接可能明文传输代理认证信息。SOCKS5 不提供此处的 TLS 包装选项。

## Windows 用户免费安装

### 获取构建产物

推荐使用现有公开 GitHub 仓库的标准 macOS runner。开发者需先将本工程及 `.github/workflows/ios.yml` 提交并推送；仅在本地写好代码并不能让 GitHub 执行新工作流。

1. 在 GitHub 的 Actions 中运行 **iOS unsigned IPA**。
2. 等待 Native 构建、Swift 测试、Xcode 真机架构构建和 IPA 校验全部成功。
3. 下载 `geminiassist-ios-unsigned-<commit>` artifact，其中包含：
   - `geminiassist-ipad-1.0.0-unsigned.ipa`
   - 对应 `.sha256`
   - `provenance.txt`（commit、run URL、Xcode/SDK/构建工具版本等）
4. 在 Windows PowerShell 中可用 `Get-FileHash <IPA路径> -Algorithm SHA256` 对照校验和。

**产物是未签名的真机 arm64 IPA，不可直接点击安装，也不是模拟器 App。** 工作流不会收集 Apple 账号密码、上传 App Store 或自动发布 GitHub Release。标准 runner 的公开仓库免费政策以 GitHub 当前规则为准。

### 签名并安装

1. 从 [Sideloadly 官网](https://sideloadly.io/)下载 Windows 工具，按官网说明安装需要的苹果驱动。
2. 数据线连接 iPad，确认信任电脑。
3. 把 IPA 拖入 Sideloadly，用你自己的 Apple 账号签名安装。
4. 按 iPad 提示信任开发者，并在需要时开启“隐私与安全性 → 开发者模式”。

免费 Apple 账号的签名通常有效 **7 天**，每台设备最多 3 个这种免费签名 App。可以配置自动续签，但电脑需要运行后台程序，并能连接 iPad。续签不需要重新编译原安装包；不要为了续签先卸载 App，以免丢失应用内数据。

不要把 Apple 密码、验证码、`.p12` 私钥或描述文件提交到仓库，也不要发给项目维护者。

## 本地 macOS 构建

需要完整 Xcode、iPhoneOS SDK、CMake、Python 3、XcodeGen，以及可下载固定构建依赖的网络环境：

```bash
bash ios/scripts/build-native.sh
bash ios/scripts/build-ipa.sh
python3 ios/scripts/validate-ipa.py ios/build/artifacts/geminiassist-ipad-1.0.0-unsigned.ipa
```

脚本只在 macOS/Xcode 上构建实际 iPhoneOS arm64 App；缺内核、缺 SDK 或运行在 Linux/Windows 时会报错，不生成伪装成 IPA 的源码 ZIP。生成的 Xcode 工程和构建产物位于被忽略的 `ios/build/`。

## 测试

不需要 iOS SDK 的 Foundation 测试可在安装了 Swift 5.9+ 的 macOS/Linux 上执行：

```bash
swift test --package-path ios
python3 -m unittest discover -s ios/scripts -p test_validate_ipa.py -v
bash -n ios/scripts/build-native.sh ios/scripts/build-ipa.sh
cmake -S ios/Native -B /tmp/geminiassist-native-tests -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/geminiassist-native-tests --parallel
ctest --test-dir /tmp/geminiassist-native-tests --output-on-failure
```

这些测试不等于 iOS App 已成功编译。只有真正的 Xcode 构建成功、产物通过真机 Mach-O/IPA 结构校验后，才能宣称已产出 IPA。Google 登录、代理出口、下载和语音等功能还需要 iPad 真机验证。

## 许可证

本仓库根目录的 GPLv3 许可证适用于本应用；pcli 与第三方组件的许可证及源码来源见 `ios/vendor/` 和 Native 构建说明。IPA 资源包含 `ThirdPartyNotices.md` 与 GPL/MIT/Apache/MPL 许可证文本。图标由本工程 `scripts/generate-icon.py` 生成，不使用 Google 商标图标。
