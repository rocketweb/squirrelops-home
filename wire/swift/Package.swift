// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SquirrelOpsWire",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "SquirrelOpsWire", targets: ["SquirrelOpsWire"])],
    targets: [
        .target(name: "SquirrelOpsWire"),
        .testTarget(name: "SquirrelOpsWireTests", dependencies: ["SquirrelOpsWire"])
    ]
)
