import AppKit
import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

final class ActivityWindowTests: XCTestCase {
  @MainActor
  func testEndingOneGrantReleasesOnlyTheSelectedOne() {
    let daemon = StubDaemon()
    let activity = ActivityWindowController(send: daemon.respond)
    activity.select(.active)
    wait { activity.items.count == 2 }
    activity.table.selectRowIndexes(IndexSet(integer: 1), byExtendingSelection: false)
    activity.endAccess()
    wait { activity.items.count == 1 }
    XCTAssertEqual(daemon.released, ["gr_1"])
    XCTAssertEqual(activity.items.first?.id, "gr_0")
  }

  @MainActor
  func testDeleteKeyEndsTheSelectedGrant() throws {
    let daemon = StubDaemon()
    let activity = ActivityWindowController(send: daemon.respond)
    activity.select(.active)
    wait { activity.items.count == 2 }
    // The Delete key sends U+007F, not the backspace character.
    let press = try XCTUnwrap(
      NSEvent.keyEvent(
        with: .keyDown, location: .zero, modifierFlags: .command, timestamp: 0,
        windowNumber: activity.window.windowNumber, context: nil, characters: "\u{7f}",
        charactersIgnoringModifiers: "\u{7f}", isARepeat: false, keyCode: 51))
    XCTAssertTrue(activity.window.performKeyEquivalent(with: press))
    wait { activity.items.count == 1 }
    XCTAssertEqual(daemon.released, ["gr_0"])
  }

  @MainActor
  func testHistoryLoadsOlderPagesOnlyWhenScrolledTo() {
    let daemon = StubDaemon()
    let activity = ActivityWindowController(send: daemon.respond)
    activity.window.setContentSize(NSSize(width: 880, height: 500))
    activity.select(.history)
    wait { activity.items.count == 100 }
    activity.window.layoutIfNeeded()
    XCTAssertEqual(daemon.pages, 1)
    activity.table.scrollRowToVisible(99)
    activity.window.layoutIfNeeded()
    _ = activity.table.view(atColumn: 0, row: 99, makeIfNecessary: true)
    wait { activity.items.count == 200 }
    XCTAssertEqual(activity.items.map(\.id), (0..<200).map { "h\($0)" })
  }

  func testDetailsKeepVerifiedAndReportedCallersApart() {
    let item = ActivityItem(event: StubDaemon.event(0), credentialName: nil)
    XCTAssertEqual(
      item.fields.first { $0.title == "Verified caller" }?.value, "SecretBroker MCP server")
    XCTAssertEqual(
      item.fields.first { $0.title.hasPrefix("Name the caller gave") }?.value, "claude")
  }

  @MainActor
  private func wait(_ condition: () -> Bool) {
    let deadline = Date().addingTimeInterval(5)
    while !condition(), Date() < deadline {
      RunLoop.main.run(until: Date().addingTimeInterval(0.02))
    }
    XCTAssertTrue(condition())
  }
}

private final class StubDaemon: @unchecked Sendable {
  private let lock = NSLock()
  private var releasedIDs: [String] = []
  private var pageCount = 0

  var released: [String] { lock.withLock { releasedIDs } }
  var pages: Int { lock.withLock { pageCount } }

  func respond(_ request: RPCRequest) -> RPCResponse? {
    lock.withLock {
      var response = RPCResponse(ok: true, requestID: "r")
      switch request.op {
      case "list_grants":
        let grants = ["gr_0", "gr_1"].filter { !releasedIDs.contains($0) }.map {
          ActiveGrant(
            id: $0, kind: ActiveGrant.grantKind, credentialName: "demo", scope: "one.example",
            mode: "proxy", operation: "x", client: Self.client, startedAt: Date(),
            expiresAt: Date().addingTimeInterval(300))
        }
        response.activeGrants = ActiveGrantList(
          grants: grants, count: grants.count, nextExpiry: nil)
      case "release": releasedIDs.append(request.grantID ?? "")
      case "audit" where request.verify == true:
        response.auditChain = AuditChain(intact: true, verifiedEvents: 1_000)
      case "audit":
        pageCount += 1
        let start = request.cursor.flatMap { Int($0) } ?? 0
        response.auditPage = AuditPage(
          events: (start..<start + 100).map(Self.event), nextCursor: "\(start + 100)")
      default: response.credentials = []
      }
      return response
    }
  }

  static let client = ClientIdentity(
    declaredLabel: "claude", uid: 1, pid: 1, exePath: "/x", codeSignature: "team:T",
    trusted: true, codeIdentifier: "com.secretbroker.mcp", sessionID: nil, role: .mcp)

  static func event(_ number: Int) -> AuditEvent {
    AuditEvent(
      ts: Date(), requestID: "\(number)", client: client, scope: "one.example", mode: "exec",
      decision: "approved", issuedVia: "each-time", grantID: nil, credentialSetID: "cs_1",
      rawExposure: false, result: "OK", prevHash: "", hash: "h\(number)")
  }
}
