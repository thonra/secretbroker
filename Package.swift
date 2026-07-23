// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "KeyBroker",
  platforms: [.macOS(.v13)],
  targets: [
    // C system-library bridges (no external deps).
    .systemLibrary(name: "CSQLite", path: "Sources/CSQLite"),
    .systemLibrary(name: "CCommonCrypto", path: "Sources/CCommonCrypto"),

    // Shared contract types + protocol.
    .target(name: "KeyBrokerCore"),

    // Chrome cookie extraction + AES-128-CBC decryption.
    .target(
      name: "KeyBrokerChrome",
      dependencies: ["KeyBrokerCore", "CSQLite", "CCommonCrypto"]),

    // Encrypted vault backed by Keychain + Touch ID gate.
    .target(
      name: "KeyBrokerVault",
      dependencies: ["KeyBrokerCore"]),

    // Daemon: unix socket server + broker + audit.
    .executableTarget(
      name: "keybrokerd",
      dependencies: ["KeyBrokerCore", "KeyBrokerChrome", "KeyBrokerVault"]),

    // CLI: the universal surface any skill calls over Bash.
    .executableTarget(
      name: "keybroker",
      dependencies: ["KeyBrokerCore"]),

    // Menu-bar app: approval panel + Touch ID over the approver channel.
    .executableTarget(
      name: "KeyBrokerApp",
      dependencies: ["KeyBrokerCore"]),

    // MCP server: agent-native tools (kb_exec / kb_get_state_file / kb_list_scopes).
    .executableTarget(
      name: "keybroker-mcp",
      dependencies: ["KeyBrokerCore"]),

    .target(
      name: "KeyBrokerTestSupport",
      dependencies: [
        "KeyBrokerCore", "KeyBrokerChrome", "KeyBrokerVault", "CCommonCrypto", "CSQLite",
      ]),

    .executableTarget(
      name: "keybroker-check",
      dependencies: ["KeyBrokerTestSupport"]),

    .testTarget(
      name: "KeyBrokerTests",
      dependencies: ["KeyBrokerTestSupport"]),
  ],
  swiftLanguageModes: [.v5]
)
