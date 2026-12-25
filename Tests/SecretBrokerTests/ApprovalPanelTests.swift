import AppKit
import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

final class ApprovalPanelTests: XCTestCase {
  func testGrantChoicesHonorEachOfferedDuration() {
    XCTAssertEqual(ApprovalPanel.Grant.available(for: request(["once"])), [.once])
    XCTAssertEqual(
      ApprovalPanel.Grant.available(for: request(["once", "window"])), [.once, .window])
    // Older daemons can still list "session", which is no longer offered.
    XCTAssertEqual(ApprovalPanel.Grant.available(for: request(["once", "session"])), [.once])
    XCTAssertEqual(
      ApprovalPanel.Grant.available(for: request(["session", "window", "once"])), [.once])
    XCTAssertEqual(
      ApprovalPanel.Grant.available(for: request(["once", "window"], windowSeconds: 0)), [.once])
    XCTAssertTrue(ApprovalPanel.Grant.available(for: request(["future-grant"])).isEmpty)
  }

  @MainActor
  func testTheReuseNoteSaysWhoCanReuse() throws {
    _ = NSApplication.shared
    for (shared, expected) in [
      (true, "Covers identical requests from any program that uses the CLI. "),
      (false, "Covers identical requests. Each MCP server asks for itself. "),
      (nil, "Covers identical requests. "),
    ] {
      var request = request(["once", "window"])
      request.reuseShared = shared
      let approval = ApprovalPanel(
        request: request, title: "Run a Command", approveTitle: "Approve…",
        summary: "Command: true", executesCode: false)
      let content = try XCTUnwrap(approval.panel.contentView)
      content.layoutSubtreeIfNeeded()
      func labels(_ view: NSView) -> [NSTextField] {
        (view as? NSTextField).map { [$0] } ?? view.subviews.flatMap(labels)
      }
      let note = try XCTUnwrap(
        labels(content).first { $0.stringValue.hasSuffix("Approval requires authentication.") })
      XCTAssertEqual(note.stringValue, expected + "Approval requires authentication.")
      assertFits(note)
    }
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

  @MainActor
  func testLongNameAndSeveralWarningsFitTogether() throws {
    _ = NSApplication.shared
    let name = String(repeating: "production-deployment-token-", count: 8) + "east"
    let warnings = (1...4).map { "Warning \($0) " + String(repeating: "wide text ", count: 20) }
    var request = request(["once", "window"], credentialName: name)
    request.clientLabel = "Fixture agent"
    request.deadline = Date()
    request.summary =
      "Command: git push " + String(repeating: "long-branch-name ", count: 60) + "\n"
      + warnings.map { "WARNING: \($0)\n" }.joined() + "WARNING: … and 3 more"
    let approval = ApprovalPanel(
      request: request, title: "Run a Command", approveTitle: "Approve…",
      summary: request.summary, executesCode: false)
    let content = try XCTUnwrap(approval.panel.contentView)
    content.layoutSubtreeIfNeeded()
    func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
    let labels = views(content).compactMap { $0 as? NSTextField }

    let headline = try XCTUnwrap(labels.first { $0.stringValue.hasPrefix("Use ") })
    XCTAssertTrue(headline.stringValue.contains("…"))
    let count = try XCTUnwrap(
      labels.first { $0.stringValue == "7 warnings, more under Operation" })
    let shown = labels.filter { $0.stringValue.hasPrefix("Warning ") }
    XCTAssertEqual(shown.count, 4)
    for label in [headline, count] + shown {
      XCTAssertNil(label.enclosingScrollView)
      assertFits(label)
      XCTAssertTrue(content.bounds.contains(label.convert(label.bounds, to: content)))
    }

    // The complete name is the first detail, visible before any scrolling.
    let complete = try XCTUnwrap(labels.first { $0.stringValue == name })
    assertFits(complete)
    let scroll = try XCTUnwrap(complete.enclosingScrollView)
    let position = complete.convert(complete.bounds, to: scroll.documentView)
    XCTAssertGreaterThanOrEqual(position.minY, scroll.documentVisibleRect.minY)
    XCTAssertLessThanOrEqual(position.maxY, scroll.documentVisibleRect.maxY)
    XCTAssertEqual(approval.panel.frame.width, 600, accuracy: 1)
    // The same limit as for a long name alone. It leaves room for the menu bar and Dock at 900 points.
    XCTAssertLessThan(approval.panel.frame.height, 760)
  }

  @MainActor
  func testSeveralCredentialsAreCountedAndListedInFull() throws {
    let long = String(repeating: "production-deployment-token-", count: 8) + "east"
    let uses = [
      CredentialUse(id: "1", name: long, scope: "api.example.test", envNames: ["DEPLOY_TOKEN"]),
      CredentialUse(id: "2", name: "npm\u{202E}", scope: "npm.example.test", envNames: ["A", "B"]),
      CredentialUse(id: "3", name: "aws", scope: "aws.example.test/path", envNames: ["AWS_TOKEN"]),
    ]
    let views = try severalPanel(uses)
    let labels = views.compactMap { $0 as? NSTextField }
    let headline = try XCTUnwrap(labels.first { $0.stringValue == "Use 3 credentials?" })
    XCTAssertNil(headline.enclosingScrollView)
    let warning = try XCTUnwrap(labels.first { $0.stringValue == "Fixture warning" })
    XCTAssertNil(warning.enclosingScrollView)
    for text in [
      long, "api.example.test, environment variable DEPLOY_TOKEN", "npm\\u{202E}",
      "npm.example.test, environment variables A, B",
      "aws.example.test/path, environment variable AWS_TOKEN",
    ] {
      let label = try XCTUnwrap(labels.first { $0.stringValue == text }, text)
      assertFits(label)
      // Three credentials are visible before any scrolling, even with a long name.
      XCTAssertTrue(isVisible(label), text)
    }
  }

  @MainActor
  func testTheCommandAndThreeCredentialsNeedNoScrolling() throws {
    let views = try severalPanel(credentials(3))
    XCTAssertFalse(views.contains { $0 is NSScrollView })
    let labels = views.compactMap { $0 as? NSTextField }
    let operation = try XCTUnwrap(
      labels.first {
        $0.stringValue
          == "Command: ./deploy.sh production\nDirectory: /tmp\nProgram: /tmp/deploy.sh"
      })
    assertFits(operation)
    // Shown once, because nothing is left out.
    XCTAssertEqual(labels.filter { $0.stringValue.contains("Command: ") }.count, 1)
  }

  @MainActor
  func testTheCommandStaysOutsideTheScrollAreaOfTheLargestList() throws {
    let views = try severalPanel(credentials(8))
    let labels = views.compactMap { $0 as? NSTextField }
    for text in ["Use 8 credentials?", "Command: ./deploy.sh production\nDirectory: /tmp"] {
      let label = try XCTUnwrap(labels.first { $0.stringValue.hasPrefix(text) }, text)
      XCTAssertNil(label.enclosingScrollView)
      assertFits(label)
    }
    XCTAssertTrue(
      labels.contains {
        $0.stringValue == "Scroll to review all 8 credentials and the request details."
          && $0.enclosingScrollView == nil
      })
    XCTAssertLessThan(views[0].window?.frame.height ?? .infinity, 760)
  }

  /// Neither a long command nor long warnings and paths hide the credentials,
  /// and the panel says that the command is shortened.
  @MainActor
  func testALongCommandLeavesRoomForTheCredentials() throws {
    let command = "Command: ./start " + String(repeating: "argument ", count: 105) + "--last"
    let directory = "/first/" + String(repeating: "folder/", count: 60) + "last"
    let warnings = (1...4).map {
      "\nWARNING: Warning \($0) " + String(repeating: "wide text ", count: 20)
    }.joined()
    for summary in [
      "\(command)\nWARNING: Fixture warning\nDirectory: /tmp\nProgram: /bin/sh",
      "\(command)\(warnings)\nWARNING: … and 3 more\nDirectory: \(directory)\nProgram: /bin/sh",
    ] {
      let views = try severalPanel(credentials(8), summary: summary)
      let labels = views.compactMap { $0 as? NSTextField }
      let brief = try XCTUnwrap(
        labels.first {
          $0.stringValue.hasPrefix("Command: ./start") && $0.enclosingScrollView == nil
        })
      assertFits(brief)
      let lines = brief.stringValue.components(separatedBy: "\n")
      XCTAssertEqual(lines.count, 2)
      XCTAssertTrue(lines[0].contains("characters not shown"))
      XCTAssertTrue(lines[0].hasSuffix("--last"))
      XCTAssertTrue(lines[1].hasPrefix("Directory: /"))
      XCTAssertTrue(lines[1].hasSuffix(summary.contains(directory) ? "last" : "/tmp"))
      XCTAssertTrue(
        labels.contains {
          $0.stringValue == "Shortened. Scroll to Operation for the complete text."
            && $0.enclosingScrollView == nil
        })
      // The complete text is in the scroll area.
      XCTAssertTrue(
        labels.contains {
          $0.stringValue.hasPrefix(command) && $0.enclosingScrollView != nil
        })
      for text in ["name 1", "host-1.example.test, environment variable TOKEN_1"] {
        XCTAssertTrue(isVisible(try XCTUnwrap(labels.first { $0.stringValue == text })), text)
      }
      XCTAssertLessThan(views[0].window?.frame.height ?? .infinity, 760)
    }
  }

  /// Marks stacked on one letter are drawn far above it, but not over a warning
  /// or anything else above the command.
  @MainActor
  func testStackedMarksStayInsideTheirText() throws {
    let marks = String(repeating: "\u{0301}\u{0302}\u{030B}", count: 60)
    func pixels(_ command: String, _ uses: [CredentialUse]?) throws -> Data {
      let views = try severalPanel(
        uses, summary: "Command: \(command)\nWARNING: Fixture warning\nDirectory: /tmp")
      let content = views[0]
      let text = try XCTUnwrap(
        views.first { ($0 as? NSTextField)?.stringValue.hasPrefix("Command: ") == true })
      // Everything above the command, including the warning.
      let top = text.convert(text.bounds, to: content).maxY
      let area = NSRect(
        x: 0, y: top, width: content.bounds.width, height: content.bounds.maxY - top)
      let image = try XCTUnwrap(content.bitmapImageRepForCachingDisplay(in: area))
      content.cacheDisplay(in: area, to: image)
      return try XCTUnwrap(image.tiffRepresentation)
    }
    for uses in [credentials(3), nil] {
      XCTAssertEqual(try pixels("A", uses), try pixels("A\(marks)", uses))
    }
  }

  /// Whether the label can be read before any scrolling.
  @MainActor
  private func isVisible(_ label: NSTextField) -> Bool {
    guard let scroll = label.enclosingScrollView else { return true }
    let position = label.convert(label.bounds, to: scroll.documentView)
    return scroll.documentVisibleRect.insetBy(dx: -4, dy: -1).contains(position)
  }

  private func credentials(_ count: Int) -> [CredentialUse] {
    (1...count).map {
      CredentialUse(
        id: "\($0)", name: "name \($0)", scope: "host-\($0).example.test",
        envNames: ["TOKEN_\($0)"])
    }
  }

  @MainActor
  func testTheLargestListKeepsThePanelOnScreen() throws {
    let uses = (1...Contract.maxCredentialsPerCommand).map {
      CredentialUse(
        id: "\($0)", name: String(repeating: "long name \($0) ", count: 16),
        scope: "host-\($0).example.test", envNames: ["TOKEN_\($0)"])
    }
    let views = try severalPanel(uses)
    XCTAssertTrue(
      views.contains { ($0 as? NSTextField)?.stringValue == "Use 8 credentials?" })
    XCTAssertTrue(views.contains { $0 is NSScrollView })
    XCTAssertLessThan(views[0].window?.frame.height ?? .infinity, 760)
  }

  /// Every view of a laid-out panel. The window stays alive with the test.
  @MainActor
  private func severalPanel(
    _ uses: [CredentialUse]?,
    summary: String = "Command: ./deploy.sh production\nWARNING: Fixture warning\nDirectory: /tmp"
      + "\nProgram: /tmp/deploy.sh"
  ) throws -> [NSView] {
    _ = NSApplication.shared
    var request = request(["once", "window"])
    request.credentials = uses
    request.summary = summary
    request.clientIdentity = "com.example.fixture"
    request.deadline = Date()
    let approval = ApprovalPanel(
      request: request, title: "Run a Command", approveTitle: "Approve…",
      summary: request.summary, executesCode: false)
    addTeardownBlock { @MainActor in approval.panel.close() }
    let content = try XCTUnwrap(approval.panel.contentView)
    content.layoutSubtreeIfNeeded()
    func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
    return views(content)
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
