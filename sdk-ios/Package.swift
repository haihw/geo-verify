// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "GeoVerify",
    platforms: [
        .iOS(.v15),
        // macOS is supported only so that `swift test` runs on a development Mac.
        // iOS-only collectors (CoreMotion, App Attest in practice) report "unsupported" there.
        .macOS(.v12),
    ],
    products: [
        .library(name: "GeoVerify", targets: ["GeoVerify"]),
    ],
    targets: [
        .target(
            name: "GeoVerify",
            path: "Sources/GeoVerify"
        ),
        .testTarget(
            name: "GeoVerifyTests",
            dependencies: ["GeoVerify"],
            path: "Tests/GeoVerifyTests"
        ),
    ],
    swiftLanguageModes: [.v6]
)
