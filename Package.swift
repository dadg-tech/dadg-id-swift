// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "DADGID",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "DADGID", targets: ["DADGID"])],
    dependencies: [.package(url: "https://github.com/vapor/jwt-kit.git", from: "5.2.0")],
    targets: [
        .target(name: "DADGID", dependencies: [.product(name: "JWTKit", package: "jwt-kit")]),
        .testTarget(name: "DADGIDTests", dependencies: ["DADGID", .product(name: "JWTKit", package: "jwt-kit")])
    ]
)
