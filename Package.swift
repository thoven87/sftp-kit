// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "sftp-kit",
  platforms: [.macOS(.v14)],
  products: [
    .library(name: "SFTPKit", targets: ["SFTPKit"])
  ],
  dependencies: [
    .package(url: "https://github.com/thoven87/swift-nio-ssh", branch: "rsa-support-stevenson"),
    // Match the versions already resolved in Brebo so SPM uses one shared binary.
    .package(url: "https://github.com/apple/swift-nio.git", from: "2.101.3"),
    .package(url: "https://github.com/apple/swift-log.git", from: "1.0.0"),
  ],
  targets: [
    .target(
      name: "SFTPKit",
      dependencies: [
        .product(name: "NIOSSH", package: "swift-nio-ssh"),
        .product(name: "NIOCore", package: "swift-nio"),
        .product(name: "NIOPosix", package: "swift-nio"),
        .product(name: "NIOConcurrencyHelpers", package: "swift-nio"),
        .product(name: "Logging", package: "swift-log"),
      ],
      swiftSettings: [
        .swiftLanguageMode(.v6),
      ]
  ),
  .testTarget(
      name: "SFTPKitTests",
      dependencies: [
          "SFTPKit",
          .product(name: "NIOEmbedded", package: "swift-nio"),
          .product(name: "NIOCore",     package: "swift-nio"),
      ],
      swiftSettings: [
          .swiftLanguageMode(.v6),
      ]
    )
  ]
)
