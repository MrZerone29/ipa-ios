// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "IPAFetcherCore",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "IPAFetcherCore", targets: ["IPAFetcherCore"]),
    ],
    targets: [
        .systemLibrary(
            name: "CZlib",
            providers: [
                .apt(["zlib1g-dev"]),
                .brew(["zlib"]),
            ]
        ),
        .target(
            name: "IPAFetcherCore",
            dependencies: ["CZlib"]
        ),
        .testTarget(
            name: "IPAFetcherCoreTests",
            dependencies: ["IPAFetcherCore"]
        ),
    ]
)
