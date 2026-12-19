// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SecureVaultCore",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "SecureVaultCore", targets: ["SecureVaultCore"])
    ],
    dependencies: [
        // Same pinned version KeeperCore already uses.
        .package(url: "https://github.com/jedisct1/swift-sodium", exact: "0.9.1")
    ],
    targets: [
        .target(
            name: "SecureVaultCore",
            dependencies: [.product(name: "Sodium", package: "swift-sodium")]
        ),
        .testTarget(name: "SecureVaultCoreTests", dependencies: ["SecureVaultCore"])
    ]
)
