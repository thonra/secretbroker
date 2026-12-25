import AppKit
import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

final class ManagerTextTests: XCTestCase {
  func testPoliciesReadWithoutInternalNames() {
    func texts(_ mode: PolicyMode, _ window: Int? = nil) -> [String] {
      let policy = Policy(scope: "a.test", clientLabel: "*", mode: mode, window: window)
      return [policy.frequencyTitle, policy.periodTitle]
    }
    XCTAssertEqual(texts(.window, 900), ["Once per period", "15 minutes"])
    XCTAssertEqual(texts(.eachTime), ["Every time", "—"])
  }

  func testChangedPoliciesSayWhatTheyWereAndWhatToDo() {
    func policy(_ mode: PolicyMode) -> Policy {
      Policy(scope: "a.test", clientLabel: "*", mode: mode).current
    }
    XCTAssertEqual(policy(.session).frequencyTitle, "Every time (was “Once per session”)")
    XCTAssertEqual(policy(.auto).frequencyTitle, "Every time (was “Without asking”)")
    XCTAssertEqual(policy(.auto).periodTitle, "—")
    XCTAssertNil(Policy.changeNotice([policy(.eachTime), policy(.window)]))
    XCTAssertEqual(
      Policy.changeNotice([policy(.session), policy(.eachTime)])?.hasPrefix(
        "1 policy asks every time. "), true)
    let notice = Policy.changeNotice([policy(.session), policy(.auto)]) ?? ""
    XCTAssertTrue(notice.hasPrefix("2 policies ask every time. "))
    XCTAssertTrue(notice.contains("“Once per period”. Keep the same Scope and Client."))
    // Only the policies set to “Once per session” ask more often than before.
    let already = "“Without asking” already asked every time."
    XCTAssertTrue(notice.contains(already))
    XCTAssertEqual(Policy.changeNotice([policy(.session)])?.contains(already), false)
  }

  private func changeNotice() throws -> () -> PolicyChangeNotice {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
      UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    addTeardownBlock { try FileManager.default.removeItem(at: directory) }
    // Each call stands for one start of the app.
    return { PolicyChangeNotice(directory: directory.path) }
  }

  private let changed = [Policy(scope: "a.test", clientLabel: "*", mode: .session).current]

  func testChangedPoliciesAreAnnouncedOnceAndStayInTheMenu() throws {
    let start = try changeNotice()
    var shown = 0
    for (visible, expected) in [(false, 1), (true, 2), (true, 2)] {
      let notice = start()
      XCTAssertFalse(notice.isInMenu)
      notice.update(changed)
      notice.announce { _ in
        shown += 1
        return visible
      }
      // An announcement that nobody could see is repeated.
      XCTAssertEqual(shown, expected)
      XCTAssertTrue(notice.isInMenu)
    }
  }

  func testTheMenuItemEndsWhenNoChangedPolicyIsLeft() throws {
    let notice = try changeNotice()()
    notice.update(changed)
    XCTAssertTrue(notice.isInMenu)
    notice.update([Policy(scope: "a.test", clientLabel: "*", mode: .window, window: 60)])
    XCTAssertFalse(notice.isInMenu)
    notice.announce { _ in
      XCTFail("nothing to announce")
      return true
    }
  }

  @MainActor
  func testTheMenuItemEndsWhenThePoliciesWindowHasShownTheChange() throws {
    _ = NSApplication.shared
    let start = try changeNotice()
    let notice = start()
    notice.update(changed)
    let controller = PolicyWindowController(client: ApproverClient(), change: notice)
    controller.display([])
    controller.didShow()
    XCTAssertTrue(notice.isInMenu)
    controller.display(changed)
    controller.didShow()
    XCTAssertFalse(notice.isInMenu)
    let next = start()
    next.update(changed)
    XCTAssertFalse(next.isInMenu)
  }

  @MainActor
  func testPolicyWindowShowsTheCompleteNotice() throws {
    _ = NSApplication.shared
    let controller = PolicyWindowController(client: ApproverClient())
    let content = try XCTUnwrap(controller.window.contentView)
    func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
    func notice() -> NSTextField? {
      content.layoutSubtreeIfNeeded()
      return views(content).compactMap { $0 as? NSTextField }.first {
        $0.stringValue.contains("policies ask every time") && !$0.isHiddenOrHasHiddenAncestor
      }
    }
    let old = [PolicyMode.session, .auto].map {
      Policy(scope: "a.test", clientLabel: "*", mode: $0).current
    }
    for width in [controller.window.contentMinSize.width, 740] {
      controller.window.setContentSize(NSSize(width: width, height: 380))
      controller.display(old)
      let label = try XCTUnwrap(notice())
      XCTAssertGreaterThanOrEqual(
        label.bounds.height + 1,
        label.cell?.cellSize(
          forBounds: NSRect(x: 0, y: 0, width: label.bounds.width, height: 1_000)
        ).height ?? .infinity)
      XCTAssertTrue(content.bounds.contains(label.convert(label.bounds, to: content)))
      XCTAssertEqual(controller.window.contentView?.bounds.width, width)
    }
    controller.display([Policy(scope: "a.test", clientLabel: "*", mode: .eachTime)])
    XCTAssertNil(notice())
  }

  func testLoaderStatusSeparatesErrorsFromAnUnavailableService() {
    typealias Loaders = ExternalLoaderManagerWindowController
    XCTAssertEqual(Loaders.statusText(for: nil), "SecretBroker is not available")
    let refused = RPCResponse.failure(
      SBError(.policyForbidden, "caller is not trusted"), requestID: "-")
    XCTAssertEqual(
      Loaders.statusText(for: refused), "Could not load Loaders: caller is not trusted")
    var loaded = RPCResponse(ok: true, requestID: "-")
    loaded.externalLoaders = []
    XCTAssertEqual(Loaders.statusText(for: loaded), "0 Loader(s)")
  }
}
