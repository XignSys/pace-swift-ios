// swift-tools-version: 6.2

import PackageDescription

/// Settings for every target: warnings fail the build, and every use of an unsafe construct is marked.
let strictSettings: [SwiftSetting] = [
    .treatAllWarnings(as: .error),
    .strictMemorySafety()
]

let package = Package(
    name: "pace-swift-ios",
    platforms: [
        .iOS(.v15),
        .macOS(.v12)
    ],
    products: [
        .library(name: "PACE", targets: ["PACE"])
    ],
    dependencies: [
        .package(url: "https://github.com/XignSys/pace-crypto-swift.git", from: "1.0.0"),
        .package(url: "https://github.com/XignSys/pace-crypto-openssl-swift.git", from: "1.0.0"),
        .package(url: "https://github.com/apple/swift-asn1.git", from: "1.7.4"),
        // For development only: SwiftLint's command plugin (`swift package plugin swiftlint`). No target uses it, so it
        // never runs in the build of an app.
        .package(url: "https://github.com/SimplyDanny/SwiftLintPlugins.git", from: "0.65.1")
    ],
    targets: [
        .target(
            name: "PACE",
            dependencies: [
                .product(name: "PACECrypto", package: "pace-crypto-swift"),
                .product(name: "SwiftASN1", package: "swift-asn1")
            ],
            swiftSettings: strictSettings
        ),
        .testTarget(
            name: "PACETests",
            dependencies: [
                "PACE",
                .product(name: "PACECryptoConformance", package: "pace-crypto-swift"),
                // The implementation the tests run with; the library itself names none.
                .product(name: "PACECryptoOpenSSL", package: "pace-crypto-openssl-swift")
            ],
            swiftSettings: strictSettings
        )
    ],
    swiftLanguageModes: [.v6]
)
