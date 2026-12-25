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
  func testAFailedEndIsShownUntilTheNextAction() {
    let daemon = StubDaemon()
    let activity = ActivityWindowController(send: daemon.respond)
    activity.show(.active)
    defer { activity.window.close() }
    wait { activity.items.count == 2 }
    daemon.refusesRelease = true
    activity.endAccess()
    let failure = "Could not end access to demo. Use Revoke All Grants in the menu."
    wait { activity.statusText == failure }
    // The list refreshes by itself, also when the selected item is gone.
    activity.grantsChanged()
    pause()
    XCTAssertEqual(activity.statusText, failure)
    daemon.expire("gr_0")
    activity.grantsChanged()
    wait { activity.items.count == 1 }
    XCTAssertEqual(activity.statusText, failure)
    daemon.stopped = true
    activity.grantsChanged()
    wait { activity.loadFailed }
    XCTAssertEqual(activity.statusText, failure)
    daemon.stopped = false
    activity.grantsChanged()
    wait { activity.items.count == 1 }
    activity.table.selectRowIndexes(IndexSet(integer: 0), byExtendingSelection: false)
    XCTAssertTrue(activity.statusText.hasPrefix("SecretBroker asks again"))
  }

  @MainActor
  func testSelectionIsClearedWhenItsGrantEndsByItself() {
    let daemon = StubDaemon()
    let activity = ActivityWindowController(send: daemon.respond)
    activity.show(.active)
    defer { activity.window.close() }
    wait { activity.items.count == 2 }
    daemon.expire("gr_0")
    activity.grantsChanged()
    wait { activity.items.count == 1 }
    XCTAssertEqual(activity.table.selectedRow, -1)
    activity.endAccess()
    // Later refreshes must not select anything either.
    activity.grantsChanged()
    pause()
    XCTAssertEqual(activity.table.selectedRow, -1)
    XCTAssertEqual(daemon.released, [])
    daemon.expire("gr_1")
    activity.grantsChanged()
    wait { activity.items.isEmpty }
    daemon.expired = []
    activity.grantsChanged()
    wait { activity.items.count == 2 }
    XCTAssertEqual(activity.table.selectedRow, -1)
    activity.table.selectRowIndexes(IndexSet(integer: 1), byExtendingSelection: false)
    activity.endAccess()
    wait { activity.items.count == 1 }
    XCTAssertEqual(daemon.released, ["gr_1"])
    // After ending one, the next is selected as before.
    XCTAssertEqual(activity.table.selectedRow, 0)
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

  func testGitWarningsAreSeparateFromTheRequest() {
    var event = StubDaemon.event(0)
    event.detail =
      #"{"operation":"Command: git push\nWARNING: Repository hooks: pre-push\nBranch: main"}"#
    let fields = ActivityItem(event: event, credentialName: nil).fields
    XCTAssertEqual(fields.first { $0.title == "Warning" }?.value, "Repository hooks: pre-push")
    XCTAssertEqual(
      fields.first { $0.title == "Request details" }?.value, "Command: git push\nBranch: main")
  }

  func testFailedStartsNameTheirCause() {
    var event = StubDaemon.event(0)
    event.mode = "start-failed"
    event.scope = StartupFailure.keyMissing.rawValue
    let fields = ActivityItem(event: event, credentialName: nil).fields
    let reason = fields.first { $0.title == "Reason" }?.value ?? ""
    XCTAssertTrue(reason.hasPrefix("The key for your credentials is missing."))
    XCTAssertTrue(!fields.contains { $0.value.contains("key-missing") })
  }

  @MainActor
  func testWindowLoadsAgainWhenTheServiceReturns() {
    let daemon = StubDaemon()
    daemon.stopped = true
    let activity = ActivityWindowController(send: daemon.respond)
    activity.problem = "The key for your credentials is missing"
    activity.show(.history)
    wait { activity.loadFailed }
    XCTAssertEqual(activity.items.count, 0)
    daemon.stopped = false
    activity.problem = nil
    activity.connected()
    wait { activity.items.count == 100 }
    activity.window.close()
  }

  func testSeveralCredentialsAreOneItemThatListsEachOfThem() {
    let uses = [
      CredentialUse(id: "1", name: "git", scope: "git.example", envNames: ["GIT_TOKEN"]),
      CredentialUse(id: "2", name: "npm", scope: "npm.example", envNames: ["A", "B"]),
    ]
    let listed = [
      "git\ngit.example\nEnvironment variable GIT_TOKEN",
      "npm\nnpm.example\nEnvironment variables A, B",
    ]
    func credentials(_ item: ActivityItem) -> [String] {
      item.fields.filter { $0.title.hasPrefix("Credential ") }.map(\.value)
    }
    let grant = ActivityItem(
      grant: ActiveGrant(
        id: "gr", kind: ActiveGrant.grantKind, credentialName: "git, npm",
        scope: "git.example, npm.example", mode: "exec", operation: nil,
        client: StubDaemon.client, startedAt: Date(), expiresAt: nil, credentials: uses))
    XCTAssertEqual(grant.title, "2 credentials: git, npm")
    XCTAssertEqual(credentials(grant), listed)

    let item = ActivityItem(event: StubDaemon.several(uses), credentialName: nil)
    XCTAssertEqual(item.subtitle, "2 credentials: git, npm, one.example")
    XCTAssertEqual(credentials(item), listed)
  }

  @MainActor
  func testHistoryCanBeFilteredByEachOfSeveralCredentials() {
    let daemon = StubDaemon()
    daemon.uses = [
      CredentialUse(id: "a", name: "first", scope: "a.example", envNames: ["A"]),
      CredentialUse(id: "b", name: "second", scope: "b.example", envNames: ["B"]),
    ]
    let activity = ActivityWindowController(send: daemon.respond)
    activity.select(.history)
    wait { activity.items.count == 100 }
    XCTAssertEqual(
      activity.credentialFilter.itemTitles, ["All Credentials", "first", "second"])
  }

  func testDetailsKeepVerifiedAndReportedCallersApart() {
    let item = ActivityItem(event: StubDaemon.event(0), credentialName: nil)
    XCTAssertEqual(
      item.fields.first { $0.title == "Verified caller" }?.value, "SecretBroker MCP server")
    XCTAssertEqual(
      item.fields.first { $0.title.hasPrefix("Name the caller gave") }?.value, "claude")
  }

  @MainActor
  private func pause() { RunLoop.main.run(until: Date().addingTimeInterval(0.3)) }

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

  private var isStopped = false
  /// Set before the first request.
  var uses: [CredentialUse]?
  private var refuses = false
  private var expiredIDs: [String] = []

  var refusesRelease: Bool {
    get { lock.withLock { refuses } }
    set { lock.withLock { refuses = newValue } }
  }
  var expired: [String] {
    get { lock.withLock { expiredIDs } }
    set { lock.withLock { expiredIDs = newValue } }
  }
  func expire(_ id: String) { lock.withLock { expiredIDs.append(id) } }
  var stopped: Bool {
    get { lock.withLock { isStopped } }
    set { lock.withLock { isStopped = newValue } }
  }
  var released: [String] { lock.withLock { releasedIDs } }
  var pages: Int { lock.withLock { pageCount } }

  func respond(_ request: RPCRequest) -> RPCResponse? {
    lock.withLock {
      guard !isStopped else { return nil }
      var response = RPCResponse(ok: true, requestID: "r")
      switch request.op {
      case "list_grants":
        let grants = ["gr_0", "gr_1"].filter { !(releasedIDs + expiredIDs).contains($0) }.map {
          ActiveGrant(
            id: $0, kind: ActiveGrant.grantKind, credentialName: "demo", scope: "one.example",
            mode: "proxy", operation: "x", client: Self.client, startedAt: Date(),
            expiresAt: Date().addingTimeInterval(300))
        }
        response.activeGrants = ActiveGrantList(
          grants: grants, count: grants.count, nextExpiry: nil)
      case "release" where refuses: return nil
      case "release": releasedIDs.append(request.grantID ?? "")
      case "audit" where request.verify == true:
        response.auditChain = AuditChain(intact: true, verifiedEvents: 1_000)
      case "audit":
        pageCount += 1
        let start = request.cursor.flatMap { Int($0) } ?? 0
        response.auditPage = AuditPage(
          events: (start..<start + 100).map { number in
            uses.map { Self.several($0, number) } ?? Self.event(number)
          }, nextCursor: "\(start + 100)")
      default: response.credentials = []
      }
      return response
    }
  }

  static let client = ClientIdentity(
    declaredLabel: "claude", uid: 1, pid: 1, exePath: "/x", codeSignature: "team:T",
    trusted: true, codeIdentifier: "com.secretbroker.mcp", sessionID: nil, role: .mcp)

  static func several(_ uses: [CredentialUse], _ number: Int = 0) -> AuditEvent {
    var event = event(number)
    event.credentialSetID = nil
    let details = AuditDetails(credentialName: "joined", credentials: uses)
    event.detail = (try? WireJSON.encoder.encode(details)).map {
      String(decoding: $0, as: UTF8.self)
    }
    return event
  }

  static func event(_ number: Int) -> AuditEvent {
    AuditEvent(
      ts: Date(), requestID: "\(number)", client: client, scope: "one.example", mode: "exec",
      decision: "approved", issuedVia: "each-time", grantID: nil, credentialSetID: "cs_1",
      rawExposure: false, result: "OK", prevHash: "", hash: "h\(number)")
  }
}
