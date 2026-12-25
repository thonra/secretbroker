import AppKit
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
    let summary =
      "Command: git push 'WARNING: x'\nWARNING: Repository hooks: pre-push\nBranch: main"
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

  func testSimilarLongNamesStayDistinguishable() async throws {
    try await MainActor.run {
      let prefix = String(repeating: "production-deployment-token-", count: 8)
      for (first, second) in [
        (prefix + "east", prefix + "west"),
        ("a" + String(repeating: "x", count: 100) + "b", "a" + String(repeating: "x", count: 100)),
        (
          String(repeating: "x", count: 50) + "1" + String(repeating: "x", count: 50),
          String(repeating: "x", count: 50) + "2" + String(repeating: "x", count: 50)
        ),
      ] {
        let texts = try [first, second].map { name -> [String] in
          let (window, labels) = try panel(named: name)
          XCTAssertEqual(window.frame.width, 600, accuracy: 1)
          XCTAssertLessThan(window.frame.height, 760)
          let headline = try XCTUnwrap(labels.first { $0.stringValue.hasPrefix("Use ") })
          XCTAssertTrue(headline.stringValue.contains("…"))
          assertFits(headline)
          let complete = try XCTUnwrap(labels.first { $0.stringValue == name })
          assertFits(complete)
          return labels.map(\.stringValue)
        }
        XCTAssertNotEqual(texts[0], texts[1])
      }
    }
  }

  func testUnbrokenNameWrapsInsteadOfBeingClipped() async throws {
    try await MainActor.run {
      let name = String(repeating: "W", count: 60)
      let (window, labels) = try panel(named: name)
      let headline = try XCTUnwrap(labels.first { $0.stringValue == "Use \(name)?" })
      XCTAssertEqual(headline.lineBreakMode, .byCharWrapping)
      assertFits(headline)
      XCTAssertEqual(window.frame.width, 600, accuracy: 1)
    }
  }

  func testInvisibleCharactersInNamesAreEscaped() async throws {
    try await MainActor.run {
      let name = "deploy\u{200B}\u{202E}token"
      let (_, labels) = try panel(named: name)
      XCTAssertTrue(
        labels.contains { $0.stringValue == "Use deploy\\u{200B}\\u{202E}token?" })
      let long = name + String(repeating: "\u{200B}", count: 70)
      let (window, longLabels) = try panel(named: long)
      XCTAssertTrue(longLabels.contains { $0.stringValue == sanitizedDisplay(long) })
      XCTAssertFalse(longLabels.contains { $0.stringValue.contains("\u{200B}") })
      XCTAssertLessThan(window.frame.height, 760)
    }
  }

  func testExpandingACommandProviderIsNotPresentedAsAddingOne() throws {
    func descriptor(_ kind: String, _ mode: String) throws
      -> ApprovalController.ProvisioningApprovalDescriptor
    {
      try XCTUnwrap(
        ApprovalController.provisioningDescriptor(for: request(["once"], kind: kind, mode: mode)))
    }
    let expand = try descriptor("provider-add", "provider-scope-add")
    XCTAssertEqual(expand.title, "Expand Credential Scope?")
    XCTAssertEqual(expand.approveTitle, "Add Scope")
    XCTAssertTrue(expand.executesCode)
    let add = try descriptor("provider-add", "provider-add")
    XCTAssertEqual(add.title, "Add Command Provider?")
    XCTAssertEqual(add.approveTitle, "Add Provider")
    let plain = try descriptor("scope-add", "scope-add")
    XCTAssertEqual(plain.title, expand.title)
    XCTAssertFalse(plain.executesCode)
  }

  @MainActor
  private func panel(named name: String) throws -> (NSWindow, [NSTextField]) {
    _ = NSApplication.shared
    let approval = ApprovalPanel(
      request: request(["once"], credentialName: name), title: "Run a Command",
      approveTitle: "Approve…", summary: "Command: true", executesCode: false)
    let content = try XCTUnwrap(approval.panel.contentView)
    content.layoutSubtreeIfNeeded()
    func labels(_ view: NSView) -> [NSTextField] {
      (view as? NSTextField).map { [$0] } ?? view.subviews.flatMap(labels)
    }
    // The label views stay alive with the window that is returned.
    return (approval.panel, labels(content))
  }

  /// The label is large enough for all of its text at its laid-out width.
  @MainActor
  private func assertFits(_ label: NSTextField, line: UInt = #line) {
    let needed = label.cell?.cellSize(
      forBounds: NSRect(x: 0, y: 0, width: label.bounds.width, height: .greatestFiniteMagnitude))
    XCTAssertLessThanOrEqual(needed?.height ?? .infinity, label.bounds.height + 1, line: line)
    // The panel is 600 points wide with 24-point insets; labels add a small text inset.
    XCTAssertLessThanOrEqual(label.bounds.width, 556, line: line)
  }

  private func request(
    _ allowedGrants: [String], kind: String = "release", mode: String = "exec",
    windowSeconds: Int = 30, credentialName: String = "Fixture"
  ) -> ApprovalRequest {
    ApprovalRequest(
      id: "fixture", scope: "fleet.example.test", clientLabel: nil, mode: mode,
      sensitive: true, credentialName: credentialName, allowedGrants: allowedGrants,
      defaultWindowSecs: windowSeconds, kind: kind)
  }
}
