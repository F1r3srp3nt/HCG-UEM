// swift-tools-version:5.9
// HCG UEM native macOS endpoint client (0.1.0-dev).
import PackageDescription

let package = Package(
    name: "HCGUEM",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "HCGUEMKit", targets: ["HCGUEMKit"]),
        .executable(name: "HCGUEMClient", targets: ["HCGUEMClient"]),
    ],
    targets: [
        .target(name: "HCGUEMKit"),
        .executableTarget(
            name: "HCGUEMClient",
            dependencies: ["HCGUEMKit"],
            exclude: ["Resources/Info.plist"]
        ),
        .testTarget(
            name: "HCGUEMKitTests",
            dependencies: ["HCGUEMKit"],
            resources: [.copy("Resources/proof-v1.json")]
        ),
    ]
)
