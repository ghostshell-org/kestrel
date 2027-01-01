// swift-tools-version: 5.9
import Foundation
import PackageDescription

let kestrelCoreTarget: Target
#if canImport(Darwin)
if ProcessInfo.processInfo.environment["USE_SYSTEM_KESTREL"] != nil {
    kestrelCoreTarget = .systemLibrary(
        name: "KestrelCore",
        path: "KestrelCore",
        pkgConfig: "kestrel-core-1.0"
    )
} else {
    kestrelCoreTarget = .binaryTarget(
        name: "KestrelCore",
        url: "https://github.com/frida/kestrel-core/releases/download/17.32.1/KestrelCore.xcframework.zip",
        checksum: "636cf6b60bd378df44f9f444810e01c9efed4c50b3e3952648cf3bfebcf211b9"
    )
}
#else
kestrelCoreTarget = .systemLibrary(
    name: "KestrelCore",
    path: "KestrelCore",
    pkgConfig: "kestrel-core-1.0"
)
#endif

let package = Package(
    name: "KestrelSwift",
    platforms: [
        .macOS(.v11),
        .iOS(.v13),
    ],
    products: [
        .library(
            name: "Kestrel",
            targets: ["Kestrel"]
        ),
    ],
    targets: [
        kestrelCoreTarget,
        .target(
            name: "Kestrel",
            dependencies: [
                "KestrelCore",
            ],
            path: "Kestrel",
            exclude: [
                "Kestrel.version",
                "Kestrel_Private",
                "Info.plist",
                "generate-framework.py",
                "meson.build",
                "GLib/meson.build",
                "JSONGLib/meson.build",
            ],
            linkerSettings: [
                .linkedLibrary("resolv", .when(platforms: [.macOS, .iOS])),
            ]
        ),
        .testTarget(
            name: "KestrelTests",
            dependencies: ["Kestrel"]
        ),
    ]
)
