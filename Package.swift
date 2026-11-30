// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "SecretBroker",
  platforms: [.macOS(.v13)],
  targets: [
    // C system-library bridges (no external deps).
    .systemLibrary(name: "CSQLite", path: "Sources/CSQLite"),
    .systemLibrary(name: "CCommonCrypto", path: "Sources/CCommonCrypto"),

    // Shared contract types + protocol.
    .target(name: "SecretBrokerCore"),

    // Chrome cookie extraction + AES-128-CBC decryption.
    .target(
      name: "SecretBrokerChrome",
      dependencies: ["SecretBrokerCore", "CSQLite", "CCommonCrypto"]),

    // Encrypted vault backed by Keychain + Touch ID gate.
    .target(
      name: "SecretBrokerVault",
      dependencies: ["SecretBrokerCore"]),

    // Daemon: unix socket server + broker + audit.
    .executableTarget(
      name: "secretbrokerd",
      dependencies: ["SecretBrokerCore", "SecretBrokerChrome", "SecretBrokerVault"]),

    // CLI: the universal surface any skill calls over Bash.
    .executableTarget(
      name: "secretbroker",
      dependencies: ["SecretBrokerCore"]),

    // Menu-bar app: approval panel + Touch ID over the approver channel.
    .executableTarget(
      name: "SecretBrokerApp",
      dependencies: ["SecretBrokerCore"]),

    // MCP server: agent-native tools (sb_exec / sb_get_state_file / sb_list_scopes).
    .executableTarget(
      name: "secretbroker-mcp",
      dependencies: ["SecretBrokerCore"]),

    .target(
      name: "SecretBrokerTestSupport",
      dependencies: [
        "SecretBrokerCore", "SecretBrokerChrome", "SecretBrokerVault", "CCommonCrypto", "CSQLite",
      ]),

    .executableTarget(
      name: "secretbroker-check",
      dependencies: ["SecretBrokerTestSupport"]),

    .testTarget(
      name: "SecretBrokerTests",
      dependencies: ["SecretBrokerTestSupport", "SecretBrokerApp"]),
  ],
  swiftLanguageModes: [.v5]
)
