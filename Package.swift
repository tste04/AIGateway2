// swift-tools-version: 5.7
import PackageDescription

let package = Package(
    name: "AIGateway",
    platforms: [
        .macOS(.v12),
    ],
    products: [
        .library(name: "GatewayCore", targets: ["GatewayCore"]),
        .library(name: "InputFirewall", targets: ["InputFirewall"]),
        .library(name: "GatewayServer", targets: ["GatewayServer"]),
        .executable(name: "aigatewayd", targets: ["aigatewayd"]),
    ],
    targets: [
        // Types and protocols only, no dependencies.
        .target(name: "GatewayCore"),
        // Firewall stages: injection, PII, DLP, malware.
        .target(name: "InputFirewall", dependencies: ["GatewayCore"]),
        // Transport, provider adapters, pipeline wiring.
        .target(name: "GatewayServer", dependencies: ["GatewayCore", "InputFirewall"]),
        // The daemon, thin on purpose: security logic belongs in the
        // libraries, where it is tested.
        .executableTarget(name: "aigatewayd", dependencies: ["GatewayServer", "GatewayCore"]),

        .testTarget(name: "GatewayCoreTests", dependencies: ["GatewayCore"]),
        .testTarget(name: "InputFirewallTests", dependencies: ["InputFirewall", "GatewayCore"]),
        .testTarget(name: "GatewayServerTests",
                    dependencies: ["GatewayServer", "GatewayCore", "InputFirewall"]),
    ]
)
