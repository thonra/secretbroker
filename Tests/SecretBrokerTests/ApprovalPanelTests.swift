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

  func testWarningsAreCountedAndRepeatedOnlyWhenShortened() throws {
    XCTAssertNil(ApprovalPanel.Warnings(summary: "Command: git push 'WARNING: x'\nBranch: main"))

    let few = try XCTUnwrap(
      ApprovalPanel.Warnings(summary: "Command: x\nWARNING: one\nWARNING: two\nBranch: main"))
    XCTAssertEqual(few.shown, ["one", "two"])
    XCTAssertEqual(few.title, "2 warnings")
    XCTAssertEqual(few.remainingSummary, "Command: x\nBranch: main")

    let summary =
      "Command: x\n" + (1...23).map { "WARNING: \($0)\n" }.joined() + "WARNING: … and 7 more"
    let many = try XCTUnwrap(ApprovalPanel.Warnings(summary: summary))
    XCTAssertEqual(many.shown, ["1", "2", "3", "4"])
    XCTAssertEqual(many.total, 30)
    XCTAssertFalse(many.isComplete)
    XCTAssertEqual(many.remainingSummary, summary)

    let forged = ApprovalPanel.Warnings(summary: "WARNING: a\nWARNING: … and \(Int.max) more")
    XCTAssertEqual(forged?.total, 2)

    let long = try XCTUnwrap(
      ApprovalPanel.Warnings(summary: "WARNING: " + String(repeating: "a", count: 400)))
    XCTAssertEqual(long.shown.first?.count, ApprovalPanel.Warnings.maxShownLength)
    XCTAssertFalse(long.isComplete)
  }

  @MainActor
  func testWarningsStayOutsideTheScrollAreaOfALongRequest() throws {
    var request = request(["once"])
    request.summary =
      "Command: git push " + String(repeating: "long-branch-name ", count: 60)
      + "\nWARNING: Repository hooks: pre-push\nBranch: main"
    let approval = ApprovalPanel(
      request: request, title: "Run a Command", approveTitle: "Approve…",
      summary: request.summary, executesCode: false)
    let content = try XCTUnwrap(approval.panel.contentView)
    func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
    XCTAssertTrue(views(content).contains { $0 is NSScrollView })
    let warning = try XCTUnwrap(
      views(content).first {
        ($0 as? NSTextField)?.stringValue == "Repository hooks: pre-push"
      })
    XCTAssertNil(warning.enclosingScrollView)
    content.layoutSubtreeIfNeeded()
    XCTAssertTrue(content.bounds.contains(warning.convert(warning.bounds, to: content)))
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
