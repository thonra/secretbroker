import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

final class AgentSummaryTests: XCTestCase {
  private var home = ""

  override func setUpWithError() throws {
    home = NSTemporaryDirectory() + "agent-summary-\(UUID().uuidString)"
    try FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
  }

  override func tearDownWithError() throws {
    try FileManager.default.removeItem(atPath: home)
  }

  private func claudeStatus(command: String?) throws -> AgentStatus {
    if let command {
      let config = ["mcpServers": ["secretbroker": ["command": command]]]
      try JSONSerialization.data(withJSONObject: config)
        .write(to: URL(fileURLWithPath: home + "/.claude.json"))
    }
    return AgentConnector(
      home: home, mcpPath: "/fixture/secretbroker-mcp", environment: [:], systemDirectories: []
    ).inspect(.claudeCode)
  }

  func testRegistrationAloneIsNeverShownAsReady() throws {
    let status = try claudeStatus(command: "/fixture/secretbroker-mcp")
    XCTAssertEqual(status.state, .registered)
    for server: MCPServerCheck in [
      .serviceUnavailable, .failed(.timedOut), .failed(.unexpectedReply), .failed(.missing),
    ] {
      XCTAssertEqual(AgentSummary(status, server: server).level, .attention)
    }
    let ready = AgentSummary(status, server: .ready(toolCount: 5))
    XCTAssertEqual(ready.level, .ready)
    XCTAssertTrue(ready.details.contains { $0.contains("Start a new Claude Code session") })
  }

  func testMissingCommandOffersCopyInsteadOfAChange() throws {
    for command in [nil, "/missing/secretbroker-mcp"] {
      let status = try claudeStatus(command: command)
      let summary = AgentSummary(status, server: .ready(toolCount: 5))
      XCTAssertNil(summary.action)
      XCTAssertTrue(summary.offersCopy)
    }
  }

  func testABrokenProgramIsNotRegistered() throws {
    let summary = AgentSummary(
      try claudeStatus(command: nil), server: .failed(.unexpectedReply))
    XCTAssertNil(summary.action)
    XCTAssertFalse(summary.offersCopy)
  }
}
