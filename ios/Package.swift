// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "GeminiAssistCore",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "GeminiAssistCore", targets: ["GeminiAssistCore"])],
    targets: [
        .target(name: "GeminiAssistCore", path: "Sources/Core"),
        .testTarget(name: "GeminiAssistCoreTests", dependencies: ["GeminiAssistCore"], path: "Tests/CoreTests")
    ]
)
