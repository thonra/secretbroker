import AppKit
import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

final class TaskWindowTests: XCTestCase {
  @MainActor
  func testTheStartWindowShowsTheWholeTaskWithoutScrolling() throws {
    let window = TaskApprovalPanel(request: Self.start(), credential: "github-work")
    let text = try texts(window).joined(separator: "\n")
    for part in [
      "Allow a task to use github-work?", "github.com/acme/web", "fix-login",
      "For 1 hour, without asking again:", "Push to fix-login, up to 10 times",
      "can overwrite the branch", "any file it can read", "the repository's secrets",
      "Claude (signed by Anthropic PBC)", "/Users/me/code/web", "Fix the login timeout",
      "Unverified purpose", "follow your usual approval rules",
    ] {
      XCTAssertTrue(text.contains(part), part)
    }
    XCTAssertFalse(try views(window, NSScrollView.self).contains { $0.documentView != nil })
    XCTAssertLessThan(window.panel.frame.height, 760)
  }

  @MainActor
  func testLongValuesNeitherHideTheWarningsNorTheButtons() throws {
    try checkLongValues(Self.start())
    try checkLongValues(Self.start(Self.fullTask()))
  }

  @MainActor
  private func checkLongValues(_ start: ApprovalRequest) throws {
    var request = start
    // Not all English, so that the window also has the note about letters.
    let long = String(repeating: "very-long-n\u{E4}m-", count: 12)
    request.task?.branch = long
    if request.task?.base != nil { request.task?.base = long + "b" }
    request.task?.repository =
      "github.com/" + String(repeating: "o", count: 39) + "/"
      + String(repeating: "r", count: 100)
    request.task?.directory = "/" + String(repeating: "folder/", count: 140)
    request.task?.purpose = String(repeating: "W", count: 200)
    request.task?.launcher = TaskLauncher(
      name: String(repeating: "L", count: 300), signer: String(repeating: "S", count: 300))
    request.taskReplaces = "acme/web, branch " + long
    let window = TaskApprovalPanel(request: request, credential: long + long)
    XCTAssertEqual(window.panel.frame.width, start.task?.base == nil ? 600 : 680, accuracy: 1)
    XCTAssertLessThan(window.panel.frame.height, 860)
    // What the user approves is complete.
    XCTAssertTrue(try texts(window).contains { $0 == long })
    if let base = request.task?.base {
      XCTAssertTrue(try texts(window).contains { $0 == base })
    }
    let content = try XCTUnwrap(window.panel.contentView)
    for label in try views(window, NSTextField.self) {
      let frame = label.convert(label.bounds, to: content)
      XCTAssertTrue(content.bounds.insetBy(dx: -1, dy: -1).contains(frame), label.stringValue)
      let needed = label.cell?.cellSize(
        forBounds: NSRect(x: 0, y: 0, width: label.bounds.width, height: .greatestFiniteMagnitude))
      XCTAssertGreaterThanOrEqual(label.bounds.height + 1, needed?.height ?? 0, label.stringValue)
    }
  }

  @MainActor
  func testTheUserCanOnlyNarrow() throws {
    var answers: [TaskApprovalPanel.Choice?] = []
    let window = TaskApprovalPanel(request: Self.start(), credential: "c")
    window.onChoice = { answers.append($0) }
    let picker = try XCTUnwrap(views(window, NSPopUpButton.self).first)
    XCTAssertEqual(picker.itemTitles, ["30 minutes", "1 hour"])
    XCTAssertEqual(picker.titleOfSelectedItem, "1 hour")
    picker.selectItem(at: 0)
    picker.sendAction(picker.action, to: picker.target)
    XCTAssertTrue(try texts(window).contains("For 30 minutes, without asking again:"))

    let push = try button(window, "Push to fix-login")
    let approve = try button(window, "Approve…")
    XCTAssertEqual(push.state, .on)
    push.performClick(nil)
    XCTAssertFalse(approve.isEnabled)
    push.performClick(nil)
    XCTAssertTrue(approve.isEnabled)
    approve.performClick(nil)
    XCTAssertEqual(answers, [.init(seconds: 1_800, operations: ["push"])])
  }

  @MainActor
  func testAFullTaskShowsThreeOperationsAndTheTargetBranch() throws {
    var request = Self.start(Self.fullTask())
    var window = TaskApprovalPanel(request: request, credential: "github-work")
    let text = try texts(window).joined(separator: "\n")
    for part in [
      "Target branch", "Push to fix-login, up to 10 times",
      "Open 1 pull request into main and edit its title and description, up to 20 attempts in total.",
      "View the pull requests, CI results, and CI logs of this branch, up to 200 times.",
      "You do not see them before they are published", "can overwrite the branch",
      "the repository's secrets", "running CI again",
    ] {
      XCTAssertTrue(text.contains(part), part)
    }
    XCTAssertTrue(try texts(window).contains("main"))
    XCTAssertFalse(try views(window, NSScrollView.self).contains { $0.documentView != nil })
    XCTAssertLessThan(window.panel.frame.height, 760)

    var answers: [TaskApprovalPanel.Choice?] = []
    window.onChoice = { answers.append($0) }
    try button(window, "Open 1 pull request").performClick(nil)
    try button(window, "Approve…").performClick(nil)
    XCTAssertEqual(answers, [.init(seconds: 3_600, operations: ["push", "view"])])

    // Viewing alone does not warn about pushes.
    request.task?.operations?.removeAll { $0.id != "view" }
    request.task?.base = nil
    window = TaskApprovalPanel(request: request, credential: "github-work")
    let short = try texts(window).joined(separator: "\n")
    XCTAssertFalse(short.contains("can push any file"))
    XCTAssertFalse(short.contains("Target branch"))
    XCTAssertTrue(short.contains("text from others"))
  }

  @MainActor
  func testThePurposeCannotLeaveItsQuotationMarks() throws {
    var request = Self.start()
    request.task?.purpose = "x\u{201D} (verified by GitHub) \"\u{201C}y"
    let text = try texts(TaskApprovalPanel(request: request, credential: "c"))
    XCTAssertTrue(text.contains("“x' (verified by GitHub) ''y”"))
  }

  @MainActor
  func testUnusualLettersInABranchNameArePointedOut() throws {
    func warns(_ request: ApprovalRequest) throws -> Bool {
      try texts(TaskApprovalPanel(request: request, credential: "c"))
        .contains { $0.contains("letters look exactly like others") }
    }
    XCTAssertFalse(try warns(Self.start()))
    XCTAssertFalse(try warns(Self.exception()))
    for name in ["\u{4FEE}\u{590D}", "m\u{0430}in"] {
      var request = Self.start()
      request.task?.branch = name
      XCTAssertTrue(try warns(request))
      request = Self.start(Self.fullTask())
      request.task?.base = name
      XCTAssertTrue(try warns(request))
      request = Self.exception()
      request.task?.permitted = "acme/web, branch " + name
      XCTAssertTrue(try warns(request))
    }
  }

  func testATaskWhoseLastPushIsStillRunningSaysSo() {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    var task = Self.task()
    task.finishing = true
    let item = ActivityItem(
      grant: ActiveGrant(
        id: "tk_1", kind: ActiveGrant.taskKind, credentialName: "c", scope: task.repository,
        mode: "task-start", operation: "", client: Self.client, startedAt: now - 60,
        expiresAt: now - 5, limits: [UseLimit(operation: "push", max: 10, remaining: 8)],
        task: task), now: now)
    XCTAssertEqual(item.trailing, "Finishing a push")
    XCTAssertEqual(item.trailingDetail, "")
    XCTAssertNil(field("Uses", item))
    XCTAssertTrue(item.note?.contains("allows no new pushes") == true)
    XCTAssertTrue(field("Time left", item)?.contains("the time ended at") == true)

    task = Self.fullTask()
    task.finishing = true
    task.pullRequest = TaskPullRequest(change: TaskPullRequest.open)
    XCTAssertEqual(Self.active(task, now: now).trailing, "Finishing a pull request")
  }

  func testThePullRequestIsListedAndRecorded() throws {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    var task = Self.fullTask()
    task.pullRequest = TaskPullRequest(change: TaskPullRequest.open, number: 57)
    task.pullRequest?.title = "Fix \u{201D}the login"
    task.pullRequest?.titleHash = "sha256:12"
    task.pullRequest?.descriptionHash = "sha256:34"
    task.pullRequest?.result = .done
    let active = Self.active(task, now: now)
    XCTAssertEqual(active.trailingDetail, "8 of 10 pushes left")
    XCTAssertEqual(
      field("Uses", active),
      "8 of 10 pushes left, 19 of 20 pull request attempts left, 194 of 200 views left")
    XCTAssertEqual(field("Pull request", active), "#57. The pull request was opened.")
    XCTAssertEqual(field("Title from the agent", active), "Fix 'the login")
    XCTAssertTrue(field("Allowed without asking", active)?.contains("into main") == true)
    XCTAssertEqual(
      field("Allowed without asking", active)?.components(separatedBy: "\n").count, 3)

    var item = try Self.recorded("task-pull-request", task, "OK")
    XCTAssertEqual(item.title, "Open a pull request")
    XCTAssertEqual(field("Result", item), "The pull request was opened.")
    XCTAssertEqual(field("Pull request", item), "#57")
    XCTAssertEqual(field("Target branch", item), "main")
    XCTAssertEqual(field("Title fingerprint", item), "sha256:12")
    XCTAssertEqual(field("Description fingerprint", item), "sha256:34")
    XCTAssertEqual(
      try Self.recorded("task-pull-request", task, "STARTED").title, "Pull request approved")

    task.pullRequest?.change = TaskPullRequest.edit
    task.pullRequest?.result = .rejected
    task.pullRequest?.message = "no permission"
    item = try Self.recorded("task-pull-request", task, "PR_REJECTED")
    XCTAssertEqual(item.title, "Edit a pull request")
    XCTAssertEqual(item.trailingDetail, "Failed")
    XCTAssertEqual(field("Answer from GitHub", item), "no permission")

    task.pushed = 2
    task.views = TaskViews()
    task.views?.status = 4
    task.views?.logs = 2
    item = try Self.recorded("task-end", task, "OK")
    XCTAssertEqual(field("Successful pushes", item), "2")
    XCTAssertEqual(field("Pull request", item), "#57")
    XCTAssertEqual(field("Views", item), "4 of pull requests and CI, 2 of CI logs")

    // Each line stands for itself.
    task.pushed = nil
    item = try Self.recorded("task-end", task, "OK")
    XCTAssertNil(field("Successful pushes", item))
    XCTAssertEqual(field("Pull request", item), "#57")
    XCTAssertEqual(field("Views", item), "4 of pull requests and CI, 2 of CI logs")
    task.pullRequest = nil
    item = try Self.recorded("task-end", task, "OK")
    XCTAssertNil(field("Pull request", item))
    XCTAssertNotNil(field("Views", item))
    item = try Self.recorded("task-view", task, "OK")
    XCTAssertEqual(field("Views so far", item), "4 of pull requests and CI, 2 of CI logs")
  }

  @MainActor
  func testReturnDoesNotApproveAndEscapeDenies() throws {
    for request in [Self.start(), Self.exception()] {
      var answers: [TaskApprovalPanel.Choice?] = []
      let window = TaskApprovalPanel(request: request, credential: "c")
      window.onChoice = { answers.append($0) }
      XCTAssertNil(window.panel.defaultButtonCell)
      for candidate in try views(window, NSButton.self) {
        XCTAssertEqual(candidate.keyEquivalent, candidate.title == "Deny" ? "\u{1b}" : "")
      }
      XCTAssertTrue(window.panel.initialFirstResponder === (try button(window, "Deny")))
      try button(window, "Deny").performClick(nil)
      XCTAssertEqual(answers, [nil])
    }
  }

  @MainActor
  func testAnExceptionSaysWhatWhyAndThatItIsOnce() throws {
    let reasons: [(TaskException, String)] = [
      (.otherBranch, "The task only allows pushing to acme/web, branch fix-login."),
      (.otherRepository, "The task only allows pushing to acme/web, branch fix-login."),
      (.usedUp, "The task has used all of its approved pushes."),
      (.notRecorded, "SecretBroker cannot write its history"),
    ]
    for (exception, reason) in reasons {
      var request = Self.exception()
      request.task?.exception = exception
      let text = try texts(TaskApprovalPanel(request: request, credential: "c"))
        .joined(separator: "\n")
      for part in [
        "Allow one push outside the task?", "github.com/acme/web", "release-2", "a1b2c3d", reason,
        "This approval is for one push", "can overwrite the branch", "the repository's secrets",
      ] {
        XCTAssertTrue(text.contains(part), part)
      }
    }
  }

  func testATaskIsListedWithItsLimitsAndLatestPush() throws {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    var task = Self.task()
    task.push = TaskPush(newCommit: String(repeating: "a", count: 40))
    task.push?.at = now
    task.push?.result = .pushed
    task.pushed = 2
    let item = ActivityItem(
      grant: ActiveGrant(
        id: "tk_1", kind: ActiveGrant.taskKind, credentialName: "github-work",
        scope: task.repository, mode: "task-start", operation: TaskText.summary(task),
        client: Self.client, startedAt: now, expiresAt: now + 2_520,
        limits: [UseLimit(operation: "push", max: 10, remaining: 8)], task: task), now: now)
    XCTAssertEqual(item.title, "acme/web, branch fix-login")
    XCTAssertEqual(item.trailing, "42 minutes left")
    XCTAssertEqual(item.trailingDetail, "8 of 10 pushes left")
    XCTAssertEqual(field("Started by", item), "Claude (signed by Anthropic PBC)")
    XCTAssertEqual(field("Purpose the agent gave (not verified)", item), "Fix the login timeout")
    XCTAssertTrue(try XCTUnwrap(field("Latest push", item)).hasPrefix("aaaaaaa"))
    XCTAssertTrue(try XCTUnwrap(item.note).contains("already reached GitHub"))
  }

  func testTheHistoryNamesCommitsAndTheReasonForAsking() throws {
    var task = Self.task()
    task.branch = "release-2"
    task.exception = .otherBranch
    task.permitted = "acme/web, branch fix-login"
    task.push = TaskPush(newCommit: String(repeating: "b", count: 40))
    task.push?.oldCommit = String(repeating: "a", count: 40)
    task.push?.result = .rejected
    task.push?.message = "protected branch"
    let detail = try WireJSON.encoder.encode(
      AuditDetails(credentialName: "github-work", task: task))
    let event = AuditEvent(
      ts: Date(), requestID: "r", client: Self.client, scope: task.repository, mode: "task-push",
      decision: "approved", issuedVia: "each-time", grantID: "tk_1", credentialSetID: "c",
      rawExposure: false, result: "PUSH_REJECTED", prevHash: "", hash: "h",
      detail: String(decoding: detail, as: UTF8.self))
    let item = ActivityItem(event: event, credentialName: nil)
    XCTAssertEqual(item.trailingDetail, "Failed")
    XCTAssertEqual(item.title, "Push to GitHub")
    // The record from before the push must not look like a second push.
    var started = event
    started.result = "STARTED"
    XCTAssertEqual(ActivityItem(event: started, credentialName: nil).title, "Push approved")
    XCTAssertEqual(item.subtitle, "github-work, acme/web, branch release-2")
    XCTAssertEqual(field("Commit before", item), String(repeating: "a", count: 40))
    XCTAssertEqual(field("Commit pushed", item), String(repeating: "b", count: 40))
    XCTAssertEqual(field("Answer from GitHub", item), "protected branch")
    XCTAssertEqual(
      field("Why it asked", item), "The task only allows pushing to acme/web, branch fix-login.")
  }

  // MARK: - fixtures

  private func field(_ title: String, _ item: ActivityItem) -> String? {
    item.fields.first { $0.title == title }?.value
  }

  @MainActor
  private func views<T: NSView>(_ window: TaskApprovalPanel, _ type: T.Type) throws -> [T] {
    let content = try XCTUnwrap(window.panel.contentView)
    content.layoutSubtreeIfNeeded()
    func all(_ view: NSView) -> [T] {
      (view as? T).map { [$0] } ?? view.subviews.flatMap(all)
    }
    return all(content)
  }

  @MainActor
  private func texts(_ window: TaskApprovalPanel) throws -> [String] {
    try views(window, NSTextField.self).map(\.stringValue)
      + views(window, NSButton.self).map(\.title)
  }

  @MainActor
  private func button(_ window: TaskApprovalPanel, _ title: String) throws -> NSButton {
    try XCTUnwrap(views(window, NSButton.self).first { $0.title.hasPrefix(title) })
  }

  private static let client = ClientIdentity(
    declaredLabel: nil, uid: 1, pid: 1, exePath: "/x", codeSignature: "team:T", trusted: true,
    codeIdentifier: "com.secretbroker.mcp", sessionID: "s", role: .mcp)

  private static func task() -> TaskInfo {
    var task = TaskInfo(id: "tk_1", repository: "github.com/acme/web", branch: "fix-login")
    task.operations = [TaskOperation(id: "push", maxUses: 10)]
    task.launcher = TaskLauncher(name: "Claude", signer: "Anthropic PBC")
    task.directory = "/Users/me/code/web"
    task.connectedAt = Date(timeIntervalSince1970: 1_800_000_000)
    task.purpose = "Fix the login timeout"
    return task
  }

  private static func fullTask() -> TaskInfo {
    var task = task()
    task.operations = TaskLimits.operations
    task.base = "main"
    return task
  }

  private static func active(_ task: TaskInfo, now: Date) -> ActivityItem {
    ActivityItem(
      grant: ActiveGrant(
        id: "tk_1", kind: ActiveGrant.taskKind, credentialName: "c", scope: task.repository,
        mode: "task-start", operation: "", client: client, startedAt: now, expiresAt: now + 60,
        limits: [
          UseLimit(operation: "push", max: 10, remaining: 8),
          UseLimit(operation: "pull-request", max: 20, remaining: 19),
          UseLimit(operation: "view", max: 200, remaining: 194),
        ], task: task), now: now)
  }

  private static func recorded(
    _ mode: String, _ task: TaskInfo, _ result: String
  ) throws -> ActivityItem {
    let detail = try WireJSON.encoder.encode(AuditDetails(credentialName: "c", task: task))
    return ActivityItem(
      event: AuditEvent(
        ts: Date(), requestID: "r", client: client, scope: task.repository, mode: mode,
        decision: mode == "task-end" ? "n/a" : "approved",
        issuedVia: mode == "task-end" ? nil : "task", grantID: "tk_1", credentialSetID: "c",
        rawExposure: false, result: result, prevHash: "", hash: "h",
        detail: String(decoding: detail, as: UTF8.self)), credentialName: nil)
  }

  private static func start(_ task: TaskInfo = task()) -> ApprovalRequest {
    request("task-start", task, durations: [1_800, 3_600])
  }

  private static func exception() -> ApprovalRequest {
    var task = task()
    task.branch = "release-2"
    task.exception = .otherBranch
    task.permitted = "acme/web, branch fix-login"
    task.push = TaskPush(newCommit: "a1b2c3d" + String(repeating: "0", count: 33))
    return request("task-push", task, durations: nil)
  }

  private static func request(
    _ kind: String, _ task: TaskInfo, durations: [Int]?
  ) -> ApprovalRequest {
    ApprovalRequest(
      id: "a", scope: task.repository, clientLabel: nil, mode: kind, sensitive: true,
      credentialName: "github-work", allowedGrants: ["once"], defaultWindowSecs: 0, kind: kind,
      deadline: Date(timeIntervalSince1970: 1_800_000_000), task: task, taskDurations: durations)
  }
}
