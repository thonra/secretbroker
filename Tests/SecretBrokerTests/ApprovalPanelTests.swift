import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

final class ApprovalPanelTests: XCTestCase {
  func testGrantChoicesHonorEachOfferedDuration() {
    XCTAssertEqual(ApprovalPanel.Grant.available(for: request(["once"])), [.once])
    XCTAssertEqual(
      ApprovalPanel.Grant.available(for: request(["once", "window"])), [.once, .window])
    XCTAssertEqual(
      ApprovalPanel.Grant.available(for: request(["once", "session"])), [.once, .session])
    XCTAssertEqual(
      ApprovalPanel.Grant.available(for: request(["session", "window", "once"])), [.once])
    XCTAssertEqual(
      ApprovalPanel.Grant.available(for: request(["once", "window"], windowSeconds: 0)), [.once])
    XCTAssertTrue(ApprovalPanel.Grant.available(for: request(["future-grant"])).isEmpty)
  }

  func testSubMinuteDurationRemainsDistinct() {
    let grant = ApprovalPanel.Grant.window
    XCTAssertEqual(grant.title(windowSeconds: 30), "30 seconds")
    XCTAssertEqual(grant.title(windowSeconds: 90), "1 minute, 30 seconds")
    XCTAssertEqual(
      grant.title(windowSeconds: Int.max), "2562047788015215 hours, 30 minutes, 7 seconds")
  }

  func testProvisioningOnlyOffersOneTimeApproval() {
    XCTAssertEqual(
      ApprovalPanel.Grant.available(for: request(["once", "window", "session"], kind: "import")),
      [.once])
    XCTAssertTrue(ApprovalPanel.Grant.available(for: request(["session"], kind: "import")).isEmpty)
  }

  func testOnlyWarningLinesAreEmphasized() throws {
    let summary = "Command: git push 'WARNING: x'\nWARNING: Repository hooks: pre-push\nBranch: main"
    let text = ApprovalPanel.emphasizingWarnings(in: summary)
    XCTAssertEqual(text.string, summary)
    func isBold(_ needle: String) throws -> Bool {
      let index = (summary as NSString).range(of: needle).location
      let font = try XCTUnwrap(text.attribute(.font, at: index, effectiveRange: nil) as? NSFont)
      return font.fontDescriptor.symbolicTraits.contains(.bold)
    }
    XCTAssertFalse(try isBold("Command"))
    XCTAssertTrue(try isBold("Repository hooks"))
    XCTAssertFalse(try isBold("Branch"))
  }

  private func request(
    _ allowedGrants: [String], kind: String = "release", windowSeconds: Int = 30
  ) -> ApprovalRequest {
    ApprovalRequest(
      id: "fixture", scope: "fleet.example.test", clientLabel: nil, mode: "exec",
      sensitive: true, credentialName: "Fixture", allowedGrants: allowedGrants,
      defaultWindowSecs: windowSeconds, kind: kind)
  }
}
