// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FlowGate",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "FlowGateCore",
            targets: ["FlowGateCore"]
        ),
        .executable(
            name: "FlowGateApp",
            targets: ["FlowGateApp"]
        ),
    ],
    targets: [
        .target(
            name: "FlowGateCore",
            path: "FlowGateCore",
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .executableTarget(
            name: "FlowGateApp",
            dependencies: ["FlowGateCore"],
            path: "FlowGateApp",
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .testTarget(
            name: "FlowGateTests",
            dependencies: ["FlowGateCore"],
            path: "FlowGateTests",
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
    ]
)
