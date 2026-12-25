import CCommonCrypto
import CSQLite
import CryptoKit
import Darwin
import Foundation
import SecretBrokerChrome
import SecretBrokerCore
import SecretBrokerVault

let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

private struct LegacyExternalSourceFixture: Codable {
  var provider: String
  var reference: String
  var configuration: [String: String]
  var loader: ExternalLoaderProgram
  var parse: CommandStep?
  var refresh: ExternalRefreshPolicy
}

private struct LegacyExternalRecordFixture: Codable {
  var id: String
  var revision: String
  var name: String
  var scopes: [String]
  var createdAt: Date
  var lastUsedAt: Date?
  var injectEnv: [String]?
  var injectHeader: String?
  var source: LegacyExternalSourceFixture
}

private struct LegacyExternalBlobFixture: Codable {
  var schemaVersion: Int
  var records: [LegacyExternalRecordFixture]
}

public func runCoreChecks() -> [String] {
  var failures: [String] = []

  func check(_ name: String, _ cond: () throws -> Bool) {
    do {
      if try !cond() {
        failures.append("\(name): condition was false")
      }
    } catch {
      failures.append("\(name): threw \(error)")
    }
  }

  func checkThrows(_ name: String, _ body: () throws -> Void) {
    do {
      try body()
      failures.append("\(name): expected an error")
    } catch {
      // Expected.
    }
  }

  // MARK: - Activity

  func activityEvent(
    mode: String = "exec", decision: String = "approved", result: String = "OK",
    issuedVia: String? = "each-time", scope: String = "one.example", detail: String? = nil
  ) -> AuditEvent {
    AuditEvent(
      ts: Date(), requestID: "r",
      client: ClientIdentity(
        declaredLabel: "agent", uid: 1, pid: 1, exePath: "/x", codeSignature: "team:T",
        trusted: true, codeIdentifier: "com.secretbroker.mcp", sessionID: nil, role: .mcp),
      scope: scope, mode: mode, decision: decision, issuedVia: issuedVia, grantID: nil,
      credentialSetID: nil, rawExposure: false, result: result, prevHash: "", hash: "h",
      detail: detail)
  }
  // MARK: - Tasks

  check("a task names one GitHub repository") {
    try ["acme/web", "github.com/acme/web", "https://github.com/acme/web.git"].allSatisfy {
      try GitHubRepository($0).name == "acme/web"
    }
      && [
        "", "acme", "acme/", "/web", "acme/web/x", "acme/..", "acme/.", "ac me/web",
        "gitlab.com/acme/web", "http://github.com/acme/web", "github.com.evil.example/acme/web",
        "acme/web?x", "acme/web%2f..", "acme/.git", "-a/web", "acme/web.git.git",
      ].allSatisfy { (try? GitHubRepository($0)) == nil }
  }
  check("repository names ignore case, as GitHub does") {
    try GitHubRepository("Acme/Web") == GitHubRepository("acme/web")
  }
  check("only plain branch names are accepted") {
    try [
      "fix-login", "feature/a.b", "\u{4FEE}\u{590D}", "release-2", "caf\u{E9}", "cafe\u{301}",
      "\u{D55C}\u{AE00}", "\u{0438}\u{0306}",
    ].allSatisfy {
      try PushRef.branch($0) == $0
    }
      && [
        "", "HEAD", "refs/heads/x", "refs/tags/v1", "-x", "a b", "a..b", "a~1", "a^", "a:b", "a?",
        "a*", "a[", "a\\b", "/a", "a/", "a//b", ".a", "a/.b", "a.", "a.lock", "a.lock/b", "a@{1}",
        "@", "a\u{0}b", "a\nb", "a\u{202E}b", "a\u{2028}b", String(repeating: "x", count: 201),
      ].allSatisfy { (try? PushRef.branch($0)) == nil }
  }

  check("branch names without a clear appearance are refused") {
    let hidden: [UInt32] = [
      0xA0, 0xAD, 0x34F, 0x115F, 0x1160, 0x17B4, 0x180B, 0x200B, 0x2060, 0x2800, 0x3000, 0x3164,
      0xE000, 0xFE0F, 0xFEFF, 0xFFA0, 0xFFFC, 0xFFFD, 0xFFFF, 0x1D159, 0xE0041, 0xE0100,
    ]
    return hidden.allSatisfy {
      (try? PushRef.branch("fix" + String(UnicodeScalar($0)!) + "login")) == nil
    }
      && ["e\u{301}\u{301}", "e\u{323}\u{302}", "\u{301}a", "a/\u{301}b", "a-\u{338}b"]
        .allSatisfy { (try? PushRef.branch($0)) == nil }
  }

  let oldCommit = String(repeating: "a", count: 40)
  let newCommit = String(repeating: "b", count: 40)
  let none = String(repeating: "0", count: 40)
  let capabilities = "\0 report-status-v2 side-band-64k object-format=sha1 agent=git/2"
  func packet(_ text: String) -> Data {
    Data((String(format: "%04x", text.utf8.count + 4) + text).utf8)
  }
  func pushBody(_ lines: [String], tail: String = "0000PACK....") -> Data {
    lines.reduce(Data()) { $0 + packet($1) } + Data(tail.utf8)
  }
  let command = "\(oldCommit) \(newCommit) refs/heads/fix"
  check("one branch update is read from push data") {
    try PushUpdate(pushData: pushBody([command + capabilities]))
      == PushUpdate(old: oldCommit, new: newCommit, ref: "refs/heads/fix", sideBand: true)
  }
  check("push data from a shallow clone is accepted") {
    try PushUpdate(pushData: pushBody(["shallow \(oldCommit)", command + capabilities])).new
      == newCommit
  }
  check("push data that is not exactly one branch update is refused") {
    let second = "\(none) \(newCommit) refs/heads/other"
    let refused: [Data] = [
      Data(), Data("0000".utf8), Data("zzzz".utf8), Data("00".utf8),
      pushBody([command + capabilities, second]),
      pushBody([command + capabilities, command]),
      pushBody(["\(oldCommit) \(none) refs/heads/fix" + capabilities]),
      pushBody(["\(oldCommit) \(newCommit) refs/tags/v1" + capabilities]),
      pushBody(["\(oldCommit) \(newCommit) HEAD" + capabilities]),
      pushBody(["\(oldCommit) \(newCommit)  refs/heads/fix" + capabilities]),
      pushBody(["\(oldCommit) \(newCommit.uppercased()) refs/heads/fix" + capabilities]),
      pushBody(["push-cert\0 report-status", command]),
      pushBody([command]),  // no report requested
      pushBody([command + "\0 side-band-64k"]),
      pushBody([command + capabilities + " push-options"]),
      pushBody([command + "\0 report-status object-format=sha256"]),
      pushBody([command + capabilities], tail: "0000"),
      pushBody([command + capabilities], tail: ""),
      pushBody([command + capabilities], tail: "0000JUNK"),
      packet(command + capabilities).dropLast(3),
      Data("0003".utf8) + pushBody([command + capabilities]),
    ]
    return refused.allSatisfy { (try? PushUpdate(pushData: $0)) == nil }
  }

  func band(_ number: UInt8, _ data: Data) -> Data {
    Data(String(format: "%04x", data.count + 5).utf8) + [number] + data
  }
  func report(_ lines: [String]) -> Data {
    lines.reduce(Data()) { $0 + packet($1) } + Data("0000".utf8)
  }
  func outcome(_ body: Data, sideBand: Bool = true) -> PushReport {
    PushReport(responseData: body, ref: "refs/heads/fix", sideBand: sideBand)
  }
  check("only the server's own report counts as pushed") {
    let ok = report(["unpack ok\n", "ok refs/heads/fix\n"])
    // Split across packets, as a server may do.
    let split = band(1, ok.prefix(9)) + band(2, Data("hi\n".utf8)) + band(1, ok.dropFirst(9))
    return outcome(band(1, ok) + Data("0000".utf8)).result == .pushed
      && outcome(split + Data("0000".utf8)).result == .pushed
      && outcome(split).messages == "hi"
      && outcome(ok, sideBand: false).result == .pushed
  }
  check("a refused update is reported with the server's reason") {
    let refused = outcome(
      band(2, Data("GH013: rule violations\n".utf8))
        + band(1, report(["unpack ok\n", "ng refs/heads/fix hook declined\n"])))
    let broken = outcome(band(1, report(["unpack index-pack failed\n", "ng refs/heads/fix x\n"])))
    return refused.result == .rejected && refused.reason == "hook declined"
      && refused.messages == "GH013: rule violations"
      && broken.result == .rejected && broken.reason == "index-pack failed"
  }
  check("an unclear answer is never reported as pushed") {
    [
      Data(), Data("0000".utf8), Data("<html>".utf8),
      band(1, report([])), band(1, report(["unpack ok\n"])),
      band(1, report(["ok refs/heads/fix\n"])),
      band(1, report(["unpack ok\n", "ok refs/heads/other\n"])),
      band(1, report(["unpack ok\n", "ok refs/heads/fix\n", "ok refs/heads/other\n"])),
      band(1, report(["unpack ok\n", "ok refs/heads/fix\n", "option refname refs/heads/x\n"])),
      band(3, Data("fatal".utf8)),
      band(1, report(["unpack ok\n", "ok refs/heads/fix\n"])) + band(3, Data("fatal".utf8)),
    ].allSatisfy { outcome($0).result == .unknown }
  }
  check("the server's current commit is read from its list of branches") {
    let list =
      packet("# service=git-receive-pack\n") + Data("0000".utf8)
      + packet("\(newCommit) refs/heads/fix2\0report-status\n")
      + packet("\(oldCommit) refs/heads/fix\n") + Data("0000".utf8)
    let empty =
      packet("# service=git-receive-pack\n") + Data("0000".utf8)
      + packet("\(none) capabilities^{}\0report-status\n") + Data("0000".utf8)
    return try PushRef.commit(of: "refs/heads/fix", inAdvertisement: list) == oldCommit
      && PushRef.commit(of: "refs/heads/fix2", inAdvertisement: list) == newCommit
      && PushRef.commit(of: "refs/heads/fix", inAdvertisement: empty) == nil
      && (try? PushRef.commit(of: "x", inAdvertisement: Data("<html>".utf8))) == nil
      && (try? PushRef.commit(of: "x", inAdvertisement: list.dropLast(6))) == nil
  }
  check("branch names are compared byte by byte") {
    let (composed, separate) = ("refs/heads/caf\u{E9}", "refs/heads/cafe\u{301}")
    let list =
      packet("# service=git-receive-pack\n") + Data("0000".utf8)
      + packet("\(oldCommit) \(composed)\0report-status\n")
      + packet("\(newCommit) \(separate)\n") + Data("0000".utf8)
    func result(_ line: String, _ ref: String) -> PushReport {
      PushReport(responseData: report(["unpack ok\n", line]), ref: ref, sideBand: false)
    }
    // Data that is no text must not match the character that replaces it.
    let broken =
      packet("# service=git-receive-pack\n") + Data("0000".utf8) + Data("0035\(oldCommit) x".utf8)
      + [0xFF] + Data("abcdef".utf8) + Data("0000".utf8)
    return try !PushRef.same(composed, separate) && PushRef.same(composed, composed)
      && PushRef.commit(of: composed, inAdvertisement: list) == oldCommit
      && PushRef.commit(of: separate, inAdvertisement: list) == newCommit
      && PushRef.commit(of: "x\u{FFFD}abcdef", inAdvertisement: broken) == nil
      && result("ok \(composed)\n", composed).result == .pushed
      && result("ok \(composed)\n", separate).result == .unknown
      && result("ng \(composed) no\n", separate).result == .unknown
      && result("ng \(separate) no\n", separate).reason == "no"
  }
  check("only a push without any data sent counts as not sent") {
    !PushRef.isUnsent(.secureConnectionFailed, bodyBytes: 0)
      && !PushRef.isUnsent(.notConnectedToInternet, bodyBytes: 0)
      && !PushRef.isUnsent(.cancelled, bodyBytes: 0) && !PushRef.isUnsent(nil, bodyBytes: 0)
      && PushRef.isUnsent(.cannotConnectToHost, bodyBytes: 0)
      && !PushRef.isUnsent(.cannotConnectToHost, bodyBytes: 1)
  }
  check("a task ends when either clock reaches its limit") {
    let (date, instant) = (Date(), ContinuousClock.now)
    let lifetime = Lifetime(seconds: 60, date: date, instant: instant)
    func over(_ wall: TimeInterval, _ elapsed: Int) -> Bool {
      lifetime.isOver(date: date + wall, instant: instant + .seconds(elapsed))
    }
    // The clock was set back, set forward, and left alone.
    return !over(59, 59) && over(-9_999, 60) && over(60, 1) && over(60, 60)
  }
  check("task records without the new fields still decode") {
    let grant = Data(
      #"{"id":"a","kind":"grant","credentialName":"n","scope":"s","mode":"exec","client":{"uid":1,"pid":1,"exePath":"","codeSignature":""},"startedAt":"2026-01-01T00:00:00Z","limits":[]}"#
        .utf8)
    return try WireJSON.decoder.decode(ActiveGrant.self, from: grant).task == nil
      && WireJSON.decoder.decode(GrantsChanged.self, from: Data(#"{"op":"x","count":1}"#.utf8))
        .endedTask == nil
  }
  check("task events have readable text and the right category") {
    var push = activityEvent(mode: "task-push", result: "OK", issuedVia: "task")
    let texts = ["OK", "UP_TO_DATE", "STARTED", "PUSH_REJECTED", "PUSH_UNKNOWN", "PUSH_NOT_SENT"]
      .map { result -> String in
        push.result = result
        return ActivityText.result(push)
      }
    push.result = "OK"
    let end = activityEvent(mode: "task-end", decision: "n/a", issuedVia: nil)
    let start = activityEvent(mode: "task-start")
    push.result = "PUSH_REJECTED"
    return Set(texts).count == 6 && !texts.contains("It could not be completed.")
      && push.outcome == .failed && push.kept == .use && end.outcome == .ended && end.kept == .use
      && start.kept == .approval && ActivityText.action(mode: "task-push") == "Push to GitHub"
      && ActivityText.uses([UseLimit(operation: "push", max: 10, remaining: 9)])
        == "9 of 10 pushes left"
  }
  check("pull request and view events have readable text") {
    var event = activityEvent(mode: "task-pull-request", result: "OK", issuedVia: "task")
    let texts = ["OK", "STARTED", "PR_REJECTED", "PR_UNKNOWN", "PR_NOT_SENT", "PR_EXISTS"]
      .map { result -> String in
        event.result = result
        return ActivityText.result(event)
      }
    let view = activityEvent(mode: "task-view", result: "OK", issuedVia: "task")
    return Set(texts).count == 6 && !texts.contains("It could not be completed.")
      && event.outcome == .failed && event.kept == .use && view.kept == .use
      && view.outcome == .allowed && ActivityText.action(mode: "task-view") != "Other activity"
      && ActivityText.uses([
        UseLimit(operation: "pull-request", max: 20, remaining: 19),
        UseLimit(operation: "view", max: 200, remaining: 194),
      ]) == "19 of 20 pull request attempts left, 194 of 200 views left"
  }
  check("only GitHub's log storage is a place for logs") {
    [
      "https://results-receiver.actions.githubusercontent.com/a?sig=b",
      "https://pipelines.actions.githubusercontent.com/a",
      "https://productionresultssa1.blob.core.windows.net:443/a?b",
      "HTTPS://X.BLOB.CORE.WINDOWS.NET/a",
    ].allSatisfy { URL(string: $0).map(GitHubAPI.isLogAddress) == true }
      && ![
        "http://x.blob.core.windows.net/a", "https://x.blob.core.windows.net:8443/a",
        "https://a@x.blob.core.windows.net/", "https://a:b@x.blob.core.windows.net/",
        "https://blob.core.windows.net/", "https://.blob.core.windows.net/",
        "https://x.blob.core.windows.net.example.com/", "https://xblob.core.windows.net/",
        "https://127.0.0.1/", "https://[::1]/", "file:///etc/hosts", "//x.blob.core.windows.net/",
        "https://example.com/?.blob.core.windows.net", "https://github.com/a",
      ].contains { URL(string: $0).map(GitHubAPI.isLogAddress) == true }
  }
  check("limits of GitHub name the time to wait") {
    let now = Date(timeIntervalSince1970: 1_000)
    func wait(
      _ status: Int, _ after: String? = nil, _ left: String? = nil, _ reset: String? = nil,
      _ message: String = ""
    ) -> Int? {
      GitHubAPI.rateLimit(
        status: status, retryAfter: after, remaining: left, reset: reset, message: message,
        now: now)
    }
    return wait(429, "61") == 61 && wait(403, nil, "0", "1600") == 600
      && wait(403, nil, "0", "5") == 60 && wait(403, nil, "0", "nan") != nil
      && wait(429) == 60 && wait(429, "-5") == 60 && wait(429, "99999999") == 86_400
      && wait(403, nil, nil, nil, "You have exceeded a secondary rate limit") == 60
      && wait(403, nil, "12") == nil && wait(422, "5") == nil && wait(200, "5") == nil
  }
  check("no part of a value stays in a shortened log") {
    let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
    let mask = ValueMask([secret])
    // Every position of the cut relative to the value, with and without lines.
    for offset in 0..<60 {
      for end in ["", "\n"] {
        let padding = String(repeating: "x", count: 960 + offset)
        let text = "a" + end + padding + secret + String(repeating: "y", count: 40) + end
        let log = GitHubAPI.excerpt(Data(text.utf8), limit: 100, mask: mask.apply)
        let long = Data((padding + secret + String(repeating: "y", count: 360 + offset)).utf8)
        let other = GitHubAPI.excerpt(long, limit: 100, mask: mask.apply)
        for shown in [log.text, other.text]
        where (0...secret.count - 6).contains(where: {
          shown.contains(secret.dropFirst($0).prefix(6))
        }) {
          return false
        }
        guard other.shortened, other.text.utf8.count <= 100 else { return false }
      }
    }
    // Removed characters make room for what the first cut left of a value.
    for count in 88...102 {
      let line =
        String(repeating: "x", count: 960) + secret + String(repeating: "\u{1B}[0m", count: count)
      let shown = GitHubAPI.excerpt(Data(line.utf8), limit: 100, mask: mask.apply).text
      guard !shown.contains(secret.suffix(4)) else { return false }
    }
    let colored = Data("\u{1B}[31m\(secret.prefix(9))\u{1B}[0m\u{200B}\(secret.dropFirst(9))".utf8)
    return GitHubAPI.excerpt(colored, mask: mask.apply).text == "[REDACTED]"
  }
  check("a shortened log keeps the last error") {
    let log =
      String(repeating: "before\n", count: 100) + "##[error]cause\n"
      + String(repeating: "after\n", count: 100)
    let (text, shortened) = GitHubAPI.excerpt(Data(log.utf8), limit: 400, mask: { $0 })
    let whole = GitHubAPI.excerpt(Data("one\n##[error]x\n".utf8), mask: { $0 })
    return shortened && text.contains("##[error]cause\n") && text.hasSuffix("after\n")
      && text.utf8.count <= 400 && whole.text == "one\n##[error]x\n" && !whole.shortened
  }

  // MARK: - Activity categories

  check("audit events fall into the filter categories") {
    activityEvent().outcome == .allowed
      && activityEvent(decision: "denied", result: "POLICY_FORBIDDEN").outcome == .denied
      && activityEvent(decision: "timeout", result: "APPROVAL_TIMEOUT").outcome == .noAnswer
      && activityEvent(mode: "acquire", decision: "cancelled", result: "APPROVAL_DENIED").outcome
        == .failed
      && activityEvent(mode: "external-scheduled", decision: "completed", result: "FAILED").outcome
        == .failed
      && activityEvent(mode: "release", decision: "n/a").outcome == .ended
      && activityEvent(mode: "exec", result: "INTERNAL").outcome == .failed
  }
  check("history text never shows protocol codes") {
    let modes = [
      "exec", "state", "proxy", "raw", "reveal", "acquire", "import", "add", "rm", "scope-add",
      "provider-scope-rm", "policy-set", "external-load", "external-loader-rebind", "release",
      "expire", "panic", "audit-recovery", "audit-gap", "credential-rename", "credential-update",
      "start-failed", "a-later-mode",
    ]
    let results = ["OK", "STARTED", "APPROVAL_DENIED", "POLICY_FORBIDDEN", "INTERNAL", "NEW_CODE"]
    let texts = modes.flatMap { mode in
      results.flatMap { result in
        ["approved", "denied", "timeout", "n/a", "timed-out"].flatMap { decision -> [String] in
          let event = activityEvent(
            mode: mode, decision: decision, result: result, issuedVia: "provider-add")
          return [
            ActivityText.action(mode: mode), ActivityText.result(event),
            ActivityText.approval(event) ?? "",
          ]
        }
      }
    }
    return texts.allSatisfy { text in
      !text.contains("_") && !text.contains("-add") && !modes.contains(text)
    }
  }
  check("history separates a reused approval from a new one") {
    let reused = activityEvent(issuedVia: "window", detail: #"{"reusedApproval":true}"#)
    return ActivityText.approval(reused) == "Reused an earlier approval without asking."
      && ActivityText.approval(activityEvent(issuedVia: "window"))
        == "Approved for a limited time."
  }
  check("callers are described by what was verified") {
    var client = activityEvent().client
    let verified = ActivityText.verifiedCaller(client)
    client.trusted = false
    return verified == "SecretBroker MCP server"
      && ActivityText.verifiedCaller(client) == "Not verified"
      && ActivityText.reportedName(client) == "agent"
  }
  check("credential edits and failed starts have their own wording") {
    let edit = activityEvent(
      mode: "credential-update", issuedVia: "app",
      scope: "credential “demo” (one.example) replace value")
    let start = activityEvent(
      mode: "start-failed", decision: "n/a", result: "START_FAILED", issuedVia: "daemon",
      scope: "key-missing")
    return ActivityText.action(mode: "credential-rename") == "Rename a credential"
      && ActivityText.action(mode: edit.mode) == "Change a credential"
      && ActivityText.describesChange(edit)
      && ActivityText.result(edit) == "Saved. Earlier access to this credential ended."
      && edit.kept == .approval && start.kept == .change && start.outcome == .failed
      && ActivityText.subject(start) == nil && ActivityText.approval(start) == nil
  }
  check("policy changes read as sentences") {
    func subject(_ scope: String) -> String? {
      ActivityText.subject(activityEvent(mode: "policy-set", scope: scope))
    }
    return subject("* [*]: each-time to window 300s")
      == "All hosts, any client: from “every time” to “once per 5 minutes”"
      && subject("a to b") == "a to b"
  }
  check("requests that need no approval cannot displace approvals") {
    let reused = #"{"reusedApproval":true}"#
    return activityEvent(issuedVia: "window", detail: "{}").kept == .approval
      && activityEvent(decision: "denied", result: "APPROVAL_DENIED").kept == .refusal
      && activityEvent(decision: "timeout", result: "APPROVAL_TIMEOUT").kept == .refusal
      && activityEvent(
        decision: "timeout", result: "APPROVAL_TIMEOUT", detail: #"{"notShown":true}"#
      ).kept == nil
      && activityEvent(mode: "add", decision: "n/a", issuedVia: nil).kept == .credential
      && activityEvent(mode: "scope-rm", decision: "n/a", issuedVia: nil).kept == .credential
      && activityEvent(mode: "rm", issuedVia: "app").kept == .approval
      && activityEvent(mode: "audit-recovery", decision: "n/a", result: "CHAIN_INTERRUPTED").kept
        == .approval
      && activityEvent(issuedVia: "window", detail: reused).kept == .use
      && activityEvent(issuedVia: "window").kept == .use
      && activityEvent(issuedVia: "auto").kept == .use
      && activityEvent(mode: "expire", decision: "n/a", issuedVia: nil).kept == .use
      && activityEvent(mode: "policy-set", decision: "n/a", issuedVia: nil).kept == .change
      && activityEvent(
        mode: "policy-set", decision: "n/a", issuedVia: nil, detail: #"{"unchanged":true}"#
      ).kept == nil
      && activityEvent(mode: "release", decision: "n/a", issuedVia: nil, scope: "-").kept == nil
      && activityEvent(decision: "denied", result: "POLICY_FORBIDDEN").kept == nil
      && activityEvent(mode: "rm", decision: "n/a", result: "SCOPE_NOT_FOUND", issuedVia: nil).kept
        == nil
  }
  check("shortened text says so and stays within its limit") {
    let long = "start" + String(repeating: "é", count: 5_000) + "end"
    let short = shortenedText(long, bytes: 256)
    // One visible character of any length.
    let stacked = shortenedText("a" + String(repeating: "\u{301}", count: 5_000), bytes: 256)
    return short.utf8.count <= 256 && short.hasPrefix("starté") && short.hasSuffix("éend")
      && short.contains(" bytes omitted]") && shortenedText(short, bytes: 256) == short
      && stacked.utf8.count <= 256 && shortenedText("name", bytes: 256) == "name"
  }
  check("history says where it starts and what is missing") {
    let day = Date(timeIntervalSince1970: 1_767_225_600)
    var coverage = AuditCoverage()
    let empty = ActivityText.coverage(coverage)
    coverage.recordsSince = day
    let whole = ActivityText.coverage(coverage)
    coverage.completeSince = day
    for kind in AuditKept.allCases { coverage[kind] = day }
    let nothingOlder = ActivityText.coverage(coverage)
    let earlier = day.addingTimeInterval(-86_400)
    coverage.approvalsSince = earlier
    coverage.changesSince = earlier
    coverage.usesSince = day.addingTimeInterval(-1)
    return empty == nil && whole == "Records start \(ActivityText.date(day))."
      && nothingOlder == "Complete since \(ActivityText.date(day)). Older records may be missing."
      && ActivityText.coverage(coverage) == "Complete since \(ActivityText.date(day)). "
        + "Older records may be missing, except approvals, other changes since "
        + "\(ActivityText.date(earlier)); other credential use since "
        + "\(ActivityText.date(day.addingTimeInterval(-1)))."
  }
  check("remaining time rounds up and never reads as ended early") {
    ActivityText.duration(seconds: 1) == "1 second"
      && ActivityText.duration(seconds: 61) == "2 minutes"
      && ActivityText.duration(seconds: 3_601) == "1 hour 1 minute"
      && ActivityText.duration(seconds: 200_000) == "3 days"
  }
  check("details from a later version stay readable") {
    let event = activityEvent(detail: #"{"credentialName":"demo","taskID":"t","limits":[]}"#)
    return event.details?.credentialName == "demo" && activityEvent(detail: "[]").details == nil
  }
  check("masking covers quoted, escaped, encoded, and overlapping values") {
    let mask = ValueMask(["ab", "ab'c\n", ""])
    let shown = sanitizedDisplay("ab'c\n").replacingOccurrences(of: "'", with: "'\\''")
    return mask.apply(to: "x \(shown) ab%27c%0A ab y") == "x [REDACTED] [REDACTED] [REDACTED] y"
  }

  // MARK: - Git

  check("git accepts ordinary remote commands") {
    for arguments in [
      ["clone", "-b", "cu", "https://github.com/o/r.git"], ["push", "-u", "origin", "main"],
      ["-C", "repo", "fetch", "--prune"], ["pull", "-s", "ours", "origin"],
      ["ls-remote", "origin"], ["remote", "update"], ["submodule", "update", "--init"],
      ["lfs", "pull"], ["lfs", "fetch", "-I", "a,b", "--all"], ["lfs", "push", "--all", "origin"],
      ["clone", "--depth", "1", "-b", "main", "--", "https://github.com/o/r.git", "dir"],
      ["clone", "--mirror", "u"], ["clone", "--filter=blob:none", "--no-checkout", "u"],
      ["clone", "--reference-if-able", "--", "u"], ["fetch", "origin", "+refs/pull/1/head:pr"],
      ["fetch", "-ptj4", "--all"],
      ["push", "--force-with-lease=main:abc", "-uf", "origin", "main"],
      ["push", "origin", "--delete", "topic"], ["push", "--no-verify", "--tags"],
      ["pull", "--rebase"], ["pull", "--rebase=merges", "--autostash"], ["pull", "-qr"],
      ["pull", "--no-rebase", "--no-edit", "--no-gpg-sign", "-Xtheirs"], ["pull", "-X", "--"],
      ["pull", "-X", "-S"], ["submodule", "update", "--init", "--recursive", "-j", "4", "--", "a"],
      ["remote", "set-head", "origin", "-a"],
    ] { _ = try GitInvocation(arguments) }
    return true
  }
  for arguments in [
    [], ["-C", "repo"], ["-c", "a.b=c", "fetch"], ["--exec-path=/tmp", "fetch"], ["status"],
    ["clone", "-c", "a.b=c", "u"], ["clone", "-sca.b=c", "u"], ["clone", "--conf=a.b=c", "u"],
    ["clone", "--template=/tmp", "u"], ["clone", "-u", "sh", "u"], ["fetch", "--upload-p", "sh"],
    ["push", "--exec=sh"], ["pull", "-sevil"], ["pull", "--strategy", "evil"], ["remote", "add"],
    ["submodule", "foreach", "ls"], ["lfs", "env"],
    ["clone", "--reference-if-able", "--", "-c", "a.b=c", "u"], ["clone", "--", "u", "-c"],
    ["pull", "-X", "--", "--strategy=evil"], ["pull", "--edit"], ["pull", "-S"],
    ["pull", "-qSkey"],
    ["pull", "--gpg-sign"], ["pull", "--verify-signatures"], ["push", "--signed=if-asked"],
    ["pull", "--rebase=interactive"], ["pull", "--rebase=i"], ["pull", "-ri"],
    ["pull", "-qrinteractive"],
    ["pull", "--reb=interactive"], ["pull", "--", "--upload-pack=sh"], ["fetch", "--stdin"],
    ["remote", "update", "--", "--upload-pack=sh"], ["push", "--force=x"], ["push", "--unknown"],
    ["lfs", "fetch", "--unknown"], ["lfs"],
  ] {
    checkThrows("git refuses \(arguments)") { _ = try GitInvocation(arguments) }
  }
  check("git runs without inherited editors, SSH commands, or relative program directories") {
    let environment = try GitInvocation.environment(
      from: [
        "PATH": "bin:/usr/bin::./x:/bin", "EDITOR": "vi", "GIT_EDITOR": "vi", "GIT_SSH": "p",
        "GIT_SSH_COMMAND": "p",
      ], scope: Scope("github.com"))
    return environment["PATH"] == "/usr/bin:/bin" && environment["GIT_EDITOR"] == ":"
      && environment["GIT_SEQUENCE_EDITOR"] == ":" && environment["GIT_SSH"] == nil
      && environment["GIT_SSH_COMMAND"] == "/usr/bin/false"
  }
  check("git receives only listed variables from its caller") {
    let listed = [
      "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LANGUAGE", "LC_ALL", "LC_COLLATE", "LC_CTYPE",
      "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME", "TZ", "TERM", "NO_COLOR", "EMAIL",
      "XDG_CONFIG_HOME", "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy",
      "ALL_PROXY", "no_proxy", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "GIT_AUTHOR_NAME",
      "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
      "GIT_COMMITTER_DATE", "GIT_LFS_SKIP_SMUDGE",
    ]
    let unlisted = [
      "UNLISTED", "LC_UNLISTED", "GIT_UNLISTED", "GIT_AUTHOR_UNLISTED", "home", "SHELL", "EDITOR",
      "DEVELOPER_DIR", "SSLKEYLOGFILE",
    ]
    let inherited = Dictionary(uniqueKeysWithValues: (listed + unlisted).map { ($0, "value") })
    let scope = try Scope("github.com")
    let environment = try GitInvocation.environment(from: inherited, scope: scope)
    let own = try GitInvocation.environment(from: [:], scope: scope)
    return listed.allSatisfy { environment[$0] == "value" }
      && Set(environment.keys) == Set(listed).union(own.keys)
  }
  check("git password prompts are answered only inside the scope") {
    let scope = try Scope("github.com/org")
    func answer(_ prompt: String, _ scope: Scope) -> String? {
      GitInvocation.answer(prompt: prompt, scope: scope, secret: "s")
    }
    let host = try Scope("github.com")
    let loopback = try Scope("127.0.0.1:80")
    return answer("Password for 'https://x-access-token@github.com/org/r.git': ", scope) == "s"
      && answer("Password for \"https://x@github.com/a/b\"", host) == "s"
      && answer("Password for 'https://x@github.com:443': ", host) == "s"
      && answer("Username for 'https://github.com': ", host) == "x-access-token"
      && [
        "Password for 'https://github.com@example.org/org': ",
        "Password for 'https://x@github.com/other/r.git': ",
        "Password for 'https://x@github.com/org/../other': ",
        "Password for 'https://x@github.com/org/%2e%2e/other': ",
        "Password for 'https://x@github.com': ", "Password for 'http://x@github.com/org': ",
        "Password for 'https://x@github.com.example.org/org': ",
        "Password for 'https://x@.github.com/org': ",
        "Password for 'cert:///github.com/org': ", "github.com/org", "",
      ].allSatisfy { answer($0, scope) == nil }
      && answer("Password for 'http://x@127.0.0.1:80/r': ", loopback) == "s"
  }
  check("git configuration review reports settings that run programs") {
    let scope = try Scope("github.com")
    func warns(_ key: String, _ value: String?) throws -> Bool {
      try GitInvocation(["pull"]).warning(key: key, value: value, scope: scope) != nil
    }
    return try warns("core.hooksPath", "/h") && warns("filter.x.smudge", "sh")
      && warns("submodule.a.b.update", "!sh") && warns("http.https://github.com/.proxy", "p")
      && warns("gpg.ssh.program", "p") && warns("core.fsmonitor", "/bin/x")
      && !warns("filter.lfs.process", "git-lfs filter-process") && !warns("core.fsmonitor", "true")
      && !warns("submodule.a.update", "rebase") && !warns("core.editor", "vi")
      && !warns("http.https://example.org/.sslVerify", "false") && !warns("http.sslVerify", nil)
  }
  check("git reports only the settings and hooks that the command uses") {
    let scope = try Scope("github.com")
    let (pull, push, fetch) = (
      try GitInvocation(["pull"]), try GitInvocation(["push"]), try GitInvocation(["fetch"])
    )
    func warns(
      _ command: GitInvocation, _ key: String, _ value: String, lfs: Bool = false
    ) throws -> Bool {
      try command.warning(key: key, value: value, scope: scope, usesLFS: lfs, branch: "main") != nil
    }
    let bypass = try GitInvocation(["push", "--no-verify"])
    return try warns(pull, "commit.gpgsign", "true") && !warns(pull, "commit.gpgsign", "false")
      && !warns(fetch, "commit.gpgsign", "true") && warns(push, "push.gpgsign", "if-asked")
      && !warns(fetch, "gpg.program", "p") && !warns(fetch, "core.hookspath", "/h")
      && warns(fetch, "core.sshcommand", "p", lfs: true) && !warns(fetch, "core.sshcommand", "p")
      && warns(fetch, "alias.lfs", "!p") && !warns(fetch, "alias.co", "checkout")
      && warns(pull, "branch.main.mergeoptions", "-s custom")
      && warns(pull, "branch.main.mergeoptions", "'-S'")
      && !warns(pull, "branch.main.mergeoptions", "--no-ff")
      && !warns(pull, "branch.other.mergeoptions", "-s custom")
      && !pull.usesLFS(configuredKeys: []) && pull.usesLFS(configuredKeys: ["filter.lfs.process"])
      && !fetch.usesLFS(configuredKeys: ["filter.lfs.process"])
      && !push.usesLFS(configuredKeys: ["filter.lfs.process"])
      && push.usesLFS(configuredKeys: ["filter.lfs.process"], hooks: ["pre-push": Data()])
      && push.usesLFS(configuredKeys: [], hooks: ["pre-push": Data("git lfs pre-push".utf8)])
      && push.usesLFS(configuredKeys: [], hooks: ["pre-push": Data("git LFS pre-push".utf8)])
      && !push.usesLFS(configuredKeys: [], hooks: ["pre-push": Data("make test".utf8)])
      && GitInvocation(["clone", "--recursive", "u"]).clonesSubmodules
      && !GitInvocation(["clone", "--no-recurse-submodules", "u"]).clonesSubmodules
      && !fetch.hooks.contains("pre-push") && push.hooks.contains("pre-push")
      && !bypass.hooks.contains("pre-push") && !pull.hooks.contains("pre-commit")
      && GitInvocation(["ls-remote"]).hooks.isEmpty
  }
  check("git refuses a configured interactive rebase unless the arguments choose another") {
    func refuses(_ arguments: [String], _ settings: [(key: String, value: String?)]) -> Bool {
      do {
        try GitInvocation(arguments).checkRebase(configuration: settings, branch: "main")
        return false
      } catch { return true }
    }
    let pull: (key: String, value: String?) = ("pull.rebase", "interactive")
    let branch: (key: String, value: String?) = ("branch.main.rebase", "i")
    return refuses(["pull"], [pull]) && refuses(["pull"], [branch, ("pull.rebase", "true")])
      && !refuses(["pull"], [pull, ("branch.main.rebase", "true")])
      && !refuses(["pull"], [("branch.other.rebase", "i")]) && !refuses(["fetch"], [pull])
      && !refuses(["pull", "--rebase"], [pull]) && !refuses(["pull", "-qr"], [pull])
      && !refuses(["pull", "--no-rebase"], [pull])
  }
  for key in [
    "http.sslVerify", "http.https://github.com/.sslverify", "http.https://*.com.sslVerify",
  ] {
    checkThrows("git refuses \(key)=false") {
      _ = try GitInvocation(["fetch"]).warning(
        key: key, value: "false", scope: Scope("github.com"))
    }
  }
  check("git URLs are displayed without embedded credentials") {
    GitInvocation.redactedURL("https://u:p@h.example/r (fetch)") == "https://h.example/r (fetch)"
      && GitInvocation.redactedURL("https://h.example/a@b") == "https://h.example/a@b"
  }

  // MARK: - Command target

  check("command target follows PATH order, links, interpreters and env") {
    let root = FileManager.default.temporaryDirectory
      .appendingPathComponent("sb-target-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: root) }
    let first = root.appendingPathComponent("first")
    let second = root.appendingPathComponent("second")
    for directory in [first, second] {
      try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }
    func write(_ url: URL, _ text: String, mode: Int = 0o700) throws {
      try Data(text.utf8).write(to: url)
      try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }
    try write(first.appendingPathComponent("tool"), "not executable", mode: 0o600)
    try write(second.appendingPathComponent("tool"), "#!/usr/bin/env helper\n")
    try write(second.appendingPathComponent("helper"), "#!/bin/sh\n")
    try write(root.appendingPathComponent("run.py"), "print()\n", mode: 0o600)
    let environment = ["PATH": "\(first.path):\(second.path):/bin:/usr/bin"]
    func target(_ command: [String], _ environment: [String: String]) throws -> CommandTarget {
      try CommandTarget.resolve(
        command: command, environment: environment, workingDirectory: root.path)
    }
    let tool = try target(["tool"], environment)
    let viaEnv = try target(["env", "A=b", "tool"], environment)
    let shell = try target(["sh", "-x", "run.py"], environment)
    let reordered = try target(["tool"], ["PATH": "\(second.path):/bin"])
    try write(second.appendingPathComponent("helper"), "#!/bin/sh\n# changed\n")
    let changed = try target(["tool"], environment)
    return tool.files.map(\.path)
      == [second.appendingPathComponent("tool").path, second.appendingPathComponent("helper").path]
      && tool.files.map(\.role) == ["Program", "Interpreter"]
      && viaEnv.files.last?.path == second.appendingPathComponent("tool").path
      && shell.files.last?.role == "Script"
      && shell.files.last?.path.hasSuffix("/run.py") == true
      && tool.files == reordered.files && tool != reordered
      && changed != tool
      && CommandTarget.childEnvironment(["DYLD_X": "1", "A": "1"], adding: ["A": "2"]) == ["A": "2"]
  }
  checkThrows("command target rejects a missing program") {
    _ = try CommandTarget.resolve(
      command: ["no-such-program"], environment: ["PATH": "/bin"], workingDirectory: "/")
  }

  // MARK: - Scope

  check("exact host matches host + domain cookie") {
    let s = try Scope("github.com")
    return s.matches(cookieHost: "github.com", cookiePath: "/")
      && s.matches(cookieHost: ".github.com", cookiePath: "/")
  }
  check("exact host rejects other domain") {
    try !Scope("github.com").matches(cookieHost: "evil.com", cookiePath: "/")
  }
  check("exact host rejects subdomain-only cookie") {
    try !Scope("github.com").matches(cookieHost: "api.github.com", cookiePath: "/")
  }
  check(".host includes subdomains") {
    let s = try Scope(".github.com")
    return s.matches(cookieHost: "github.com", cookiePath: "/")
      && s.matches(cookieHost: "api.github.com", cookiePath: "/")
  }
  check("path prefix filters") {
    let s = try Scope("example.com/api")
    return s.matches(cookieHost: "example.com", cookiePath: "/api")
      && !s.matches(cookieHost: "example.com", cookiePath: "/other")
  }
  check("cookie paths require an RFC 6265 boundary") {
    let s = try Scope("example.com/apiv2")
    return !s.matches(cookieHost: "example.com", cookiePath: "/api")
  }
  check("declared scope coverage is directional") {
    let narrow = try Scope("app.example.com/reports")
    let child = try Scope("app.example.com/reports/daily")
    let parent = try Scope("example.com/reports")
    let wildcard = try Scope(".example.com/reports")
    let siblingPath = try Scope("app.example.com/admin")
    return narrow.covers(child)
      && !narrow.covers(parent)
      && !narrow.covers(wildcard)
      && !narrow.covers(siblingPath)
  }
  check("subdomain declaration covers only equal or narrower requests") {
    let declared = try Scope(".example.com/api")
    let child = try Scope("api.example.com/api/v1")
    let childWildcard = try Scope(".internal.example.com/api")
    let unrelated = try Scope("other.com/api")
    return declared.covers(child)
      && declared.covers(childWildcard)
      && !declared.covers(unrelated)
  }
  check("scope paths remain case-sensitive") {
    try Scope("example.com/Reports").pathPrefix == "/Reports"
      && !Scope("example.com/Reports").covers(Scope("example.com/reports"))
  }
  checkThrows("empty scope throws") { _ = try Scope("") }
  checkThrows("dotless host throws") { _ = try Scope("nodots") }
  checkThrows("scope rejects a URL") { _ = try Scope("https://example.com") }
  checkThrows("scope rejects a remote port") { _ = try Scope("example.com:8443") }
  check("scope accepts a loopback port") {
    try Scope("127.0.0.1:8443").host == "127.0.0.1:8443"
      && Scope("127.0.0.1:8443").isLoopback
      && Scope("localhost:8443").isLoopback
  }
  check("loopback classification rejects prefix lookalikes") {
    try !Scope("localhost.evil.com").isLoopback
      && !Scope("127.0.0.1.evil.com").isLoopback
  }
  checkThrows("scope rejects malformed labels") { _ = try Scope("-bad.example.com") }
  checkThrows("scope rejects invisible control and format scalars") {
    _ = try Scope("example.com/safe\u{1}\u{202E}text")
  }
  checkThrows("scope rejects input over 4096 bytes") {
    _ = try Scope("example.com/" + String(repeating: "a", count: 4_096))
  }

  // MARK: - Display safety

  check("display sanitizer escapes invisible control and format scalars") {
    sanitizedDisplay("safe\n\u{202E}text") == "safe\\u{A}\\u{202E}text"
  }

  // MARK: - Duration + errors

  check("30s") { parseDuration("30s") == 30 }
  check("5m") { parseDuration("5m") == 300 }
  check("2h") { parseDuration("2h") == 7200 }
  check("bare seconds") { parseDuration("90") == 90 }
  check("garbage -> nil") { parseDuration("abc") == nil }
  check("zero and negative durations -> nil") {
    parseDuration("0") == nil && parseDuration("-1m") == nil
  }
  check("overflowing duration -> nil") { parseDuration("\(Int.max)m") == nil }
  check("provider command parser preserves quoted argv without a shell") {
    try parseCommandLine("/usr/bin/tool --name 'work account' \\\"literal\\\"")
      == ["/usr/bin/tool", "--name", "work account", "\"literal\""]
  }
  checkThrows("provider command parser rejects unterminated quotes") {
    _ = try parseCommandLine("/usr/bin/tool 'unfinished")
  }
  check("command formatter round-trips argv") {
    let step = CommandStep(
      executable: "/usr/bin/tool",
      arguments: ["", "work account", "it's", "{source}"])
    return try commandStep(from: formatCommandLine(step)) == step
  }
  check("command-provider capability is explicit opt-in") {
    Hello(clientLabel: "legacy").capabilities == nil
      && Hello(
        clientLabel: "current",
        capabilities: [Contract.commandProviderCapability]
      ).capabilities == [Contract.commandProviderCapability]
  }
  check("external-secret capability is explicit opt-in") {
    Hello(clientLabel: "legacy").capabilities == nil
      && Hello(
        clientLabel: "current",
        capabilities: [Contract.externalSecretCapability]
      ).capabilities == [Contract.externalSecretCapability]
  }
  check("SecretBroker App capability profile includes Loader-backed acquisitions") {
    Set(Contract.appCapabilities) == [
      Contract.commandProviderCapability, Contract.externalSecretCapability,
      Contract.externalLoaderLibraryCapability, Contract.managementApprovalCapability,
      Contract.activeGrantsCapability, Contract.multipleCredentialsCapability,
      Contract.taskApprovalCapability, Contract.taskPullRequestCapability,
    ]
  }
  check("a captured command does not wait for one started at the same time") {
    final class Slowest: @unchecked Sendable {
      private let lock = NSLock()
      private var seconds = 0.0
      func record(_ value: Double) { lock.withLock { seconds = max(seconds, value) } }
      var value: Double { lock.withLock { seconds } }
    }
    let slowest = Slowest()
    for _ in 0..<4 {
      DispatchQueue.concurrentPerform(iterations: 8) { index in
        let started = Date()
        _ = try? ProcessGroupExecution.run(
          executable: index % 2 == 0 ? "/bin/sleep" : "/usr/bin/true",
          arguments: index % 2 == 0 ? ["1"] : [], environment: [:], captureLimit: 16,
          cancellation: CommandCancellation())
        if index % 2 == 1 { slowest.record(Date().timeIntervalSince(started)) }
      }
    }
    return slowest.value < 0.8
  }
  check("a captured command inherits only the standard descriptors") {
    var pipes: [Int32] = [-1, -1]
    guard pipe(&pipes) == 0 else { return false }
    // A number that `ls` does not use for its own files.
    let inheritable = fcntl(pipes[0], F_DUPFD, 200)
    defer { for descriptor in pipes + [inheritable] { close(descriptor) } }
    guard inheritable >= 200,
      let output = try? ProcessGroupExecution.run(
        executable: "/bin/ls", arguments: ["/dev/fd"], environment: [:], captureLimit: 4_096,
        cancellation: CommandCancellation())
    else { return false }
    let seen = String(decoding: output.stdout, as: UTF8.self).split(separator: "\n")
    return seen.contains("2") && !seen.contains("\(inheritable)")
  }
  check("a command may end without reading its input") {
    let result = try? ProcessGroupExecution.run(
      executable: "/usr/bin/true", arguments: [], environment: [:], captureLimit: 16,
      input: Data(repeating: 0x41, count: 1_048_576), cancellation: CommandCancellation())
    return result?.exitCode == 0
  }
  check("several credentials follow the strictest policy") {
    func strictest(_ entries: [(PolicyMode, Int?)]) -> Policy {
      PolicyRules.strictest(
        entries.enumerated().map { index, entry in
          Policy(
            scope: "\(index)", clientLabel: "*", mode: entry.0, window: entry.1,
            defaultTTL: 100 - index, defaultMaxUses: 5 - index)
        }, scope: "joined")
    }
    let mixed = strictest([(.window, 900), (.window, 600), (.window, 60)])
    return mixed.mode == .window && mixed.window == 60 && mixed.defaultTTL == 98
      && mixed.defaultMaxUses == 3
      && strictest([(.window, 60), (.eachTime, nil)]).mode == .eachTime
      && strictest([(.window, 60), (.window, 0)]).mode == .eachTime
      && strictest([(.window, 60), (.window, nil)]).mode == .eachTime
      && strictest([(.window, 60), (.session, nil)]).mode == .eachTime
      && strictest([(.window, 60), (.auto, nil)]).mode == .eachTime
      && strictest([(.session, nil), (.auto, nil)]).mode == .eachTime
      && strictest([]).mode == .eachTime
  }
  check("policy changes that ask less often are reported for every affected lookup") {
    func policy(_ scope: String, _ client: String, _ mode: PolicyMode, _ window: Int? = nil)
      -> Policy
    {
      Policy(scope: scope, clientLabel: client, mode: mode, window: window)
    }
    func loosened(_ old: [Policy], _ new: [Policy]) -> [String] {
      PolicyRules.loosened(from: old, to: new).map { "\($0.scope)|\($0.clientLabel)" }
    }
    let strict = policy("a", "*", .eachTime)
    let global = policy("*", "*", .window, 60)
    return loosened([], [global]) == ["*|*"]
      && loosened([global], []).isEmpty
      && loosened([global], [global, strict]).isEmpty
      && loosened([global, strict], [global]) == ["a|*"]
      // The host rule outranks a stricter client rule.
      && loosened(
        [global, policy("*", "c", .eachTime)],
        [global, policy("*", "c", .eachTime), policy("a", "*", .window, 60)]) == ["a|c"]
      && loosened([policy("a", "*", .window, 60)], [policy("a", "*", .window, 61)]) == ["a|*"]
      && loosened([policy("a", "*", .window, 60)], [policy("a", "*", .window, 59)]).isEmpty
      // Saved modes that are no longer available ask every time.
      && [.session, .auto].allSatisfy { mode in
        loosened([policy("a", "*", mode).current], [policy("a", "*", .window, 1)]) == ["a|*"]
          && loosened([policy("a", "*", mode).current], [strict]).isEmpty
      }
  }
  check("only the current policy modes can be set") {
    PolicyMode.offered == [.eachTime, .window]
      && PolicyMode.offered.allSatisfy { (try? PolicyMode(setting: $0.rawValue)) == $0 }
      && ["session", "auto", "", "always"].allSatisfy { (try? PolicyMode(setting: $0)) == nil }
  }
  check("policies of earlier versions ask every time and keep everything else") {
    let saved = #"""
      [{"scope":"a","clientLabel":"c","mode":"session","window":60,"defaultTTL":7,"defaultMaxUses":9},
       {"scope":"b","clientLabel":"*","mode":"window","window":60,"defaultTTL":7,"defaultMaxUses":9}]
      """#
    guard let policies = try? WireJSON.decoder.decode([Policy].self, from: Data(saved.utf8)),
      let read = policies.first?.current
    else { return false }
    var expected = policies[0]
    expected.mode = .eachTime
    expected.replacedMode = .session
    return read == expected && read.current == read && policies[1].current == policies[1]
      && read.window == 60 && read.defaultTTL == 7 && read.defaultMaxUses == 9
  }
  check("an approval is reused by the same running program only") {
    func identity(
      _ role: ClientRole, session: String?, pid: Int = 7, label: String = "agent",
      code: String = "c"
    ) -> String? {
      PolicyRules.reuseIdentity(
        ClientIdentity(
          declaredLabel: label, uid: 1, pid: pid, exePath: "/x", codeSignature: code,
          trusted: true, codeIdentifier: "com.secretbroker.\(role.rawValue)", sessionID: session,
          role: role))
    }
    let server = identity(.mcp, session: "first")
    return server != nil && server == identity(.mcp, session: "first", label: "other")
      // The same process number, but another program.
      && server != identity(.mcp, session: "second")
      && server != identity(.mcp, session: "first", code: "d")
      && identity(.mcp, session: nil) == nil && identity(.other, session: nil) == nil
      && identity(.other, session: "first") != identity(.other, session: "second")
      // Each command-line call is a new process.
      && identity(.cli, session: "first") == identity(.cli, session: "second", pid: 8)
      && identity(.cli, session: "first") != identity(.cli, session: "first", code: "d")
      && identity(.cli, session: "first") != server
  }
  check("records of session and automatic approvals keep their wording") {
    let reused = activityEvent(issuedVia: "session", detail: #"{"reusedApproval":true}"#)
    let change = activityEvent(mode: "policy-set", scope: "a.test [*]: session to auto")
    return ActivityText.approval(activityEvent(issuedVia: "session"))
      == "Approved until SecretBroker quits."
      && ActivityText.approval(reused) == "Reused an earlier approval without asking."
      && ActivityText.approval(activityEvent(issuedVia: "auto"))
        == "Allowed by a policy without asking."
      && ActivityText.subject(change)
        == "a.test, any client: from “once per session” to “without asking”"
      && reused.kept == .use && activityEvent(issuedVia: "session", detail: "{}").kept == .approval
  }
  check("registered command steps retain their daemon hash binding") {
    let step = CommandStep(
      executable: "/usr/bin/true", executableSHA256: String(repeating: "a", count: 64))
    guard let data = try? WireJSON.encoder.encode(step),
      let decoded = try? WireJSON.decoder.decode(CommandStep.self, from: data)
    else { return false }
    return decoded == step
  }
  check("legacy API-key types normalize to the canonical secret type") {
    let decoder = WireJSON.decoder
    let legacy = try decoder.decode(CredentialType.self, from: Data("\"api-key\"".utf8))
    let descriptive = try decoder.decode(CredentialType.self, from: Data("\"secret\"".utf8))
    let encoded = try WireJSON.encoder.encode(legacy)
    return legacy == .token && descriptive == .token
      && String(data: encoded, encoding: .utf8) == "\"token\""
  }
  check("provider capture removes one final newline only") {
    let result = CommandExecutionResult(
      exitCode: 0, stdout: Data("dynamic-token\n".utf8))
    return try CommandExecution.credential(from: result) == "dynamic-token"
  }
  checkThrows("provider capture rejects multiline output") {
    let result = CommandExecutionResult(exitCode: 0, stdout: Data("one\ntwo\n".utf8))
    _ = try CommandExecution.credential(from: result)
  }
  checkThrows("provider capture rejects oversized output") {
    let result = CommandExecutionResult(
      exitCode: 0, stdout: Data(repeating: 0x41, count: Contract.maxCommandOutputBytes + 1),
      stdoutTruncated: true)
    _ = try CommandExecution.credential(from: result)
  }
  check("provider parser receives credential stdout on stdin") {
    let capturePath = "/usr/bin/printf"
    let parsePath = "/usr/bin/python3"
    let capture = ResolvedCommandStep(
      executable: capturePath,
      arguments: ["{\"access_token\":\"parsed-token\"}"],
      executableSHA256: try CommandExecution.executableSHA256(capturePath))
    let parse = ResolvedCommandStep(
      executable: parsePath,
      arguments: [
        "-c", "import json,sys; print(json.load(sys.stdin)['access_token'])",
      ],
      executableSHA256: try CommandExecution.executableSHA256(parsePath))
    let value = try CommandExecution.credential(
      capture: capture, parse: parse, workingDirectory: nil,
      deadline: Date().addingTimeInterval(5), cancellation: CommandCancellation())
    return value == "parsed-token"
  }
  check("command source decoding remains compatible when parse is absent") {
    let encoded = Data(
      """
      {"capture":{"executable":"/usr/bin/printf","arguments":["token"]},
       "interactive":[],"workingDirectory":null,"timeoutSeconds":600}
      """.utf8)
    let decoded = try WireJSON.decoder.decode(CommandCredentialSource.self, from: encoded)
    return decoded.parse == nil && decoded.capture.executable == "/usr/bin/printf"
  }
  check("external loader protocol passes reference and parses the final secret") {
    let shell = "/bin/bash"
    let parser = "/usr/bin/python3"
    let source = ManagedLoaderSource(
      language: "Bash", fileExtension: "sh",
      contents: "printf '{\"token\":\"%s\"}\\n' \"$SECRETBROKER_EXTERNAL_REFERENCE\"\n")
    let program = ResolvedExternalLoaderProgram(
      command: ResolvedCommandStep(
        executable: shell, arguments: ["{source}"],
        executableSHA256: try CommandExecution.executableSHA256(shell)),
      managedSource: source,
      managedSourceSHA256: ExternalLoaderExecution.contentSHA256(Data(source.contents.utf8)),
      timeoutSeconds: 5)
    let parse = ResolvedCommandStep(
      executable: parser,
      arguments: ["-c", "import json,sys; print(json.load(sys.stdin)['token'])"],
      executableSHA256: try CommandExecution.executableSHA256(parser))
    let environment = try ExternalLoaderExecution.environment(
      reference: "external-test-value", configuration: [:], operation: .load,
      trigger: .test, interactionAllowed: false)
    let value = try ExternalLoaderExecution.load(
      program: program, parse: parse, environment: environment,
      deadline: Date().addingTimeInterval(5), cancellation: CommandCancellation())
    return value == "external-test-value"
  }
  check("external loader classifies authentication-required without leaking output") {
    let shell = "/bin/bash"
    let source = ManagedLoaderSource(
      language: "Bash", fileExtension: "sh", contents: "exit 20\n")
    let program = ResolvedExternalLoaderProgram(
      command: ResolvedCommandStep(
        executable: shell, arguments: ["{source}"],
        executableSHA256: try CommandExecution.executableSHA256(shell)),
      managedSource: source,
      managedSourceSHA256: ExternalLoaderExecution.contentSHA256(Data(source.contents.utf8)),
      timeoutSeconds: 5)
    let environment = try ExternalLoaderExecution.environment(
      reference: "unused", configuration: [:], operation: .load,
      trigger: .startup, interactionAllowed: false)
    do {
      _ = try ExternalLoaderExecution.load(
        program: program, parse: nil, environment: environment,
        deadline: Date().addingTimeInterval(5), cancellation: CommandCancellation())
      return false
    } catch let error as ExternalLoaderFailure {
      return error.exitCode == ExternalLoaderExecution.authenticationRequiredExit
        && error.kind == .authenticationRequired
    }
  }
  check("external source round-trips without a plaintext field") {
    let source = ExternalSecretSource(
      provider: "Example", reference: "secret/reference",
      loader: ExternalLoaderBinding(
        loaderID: "ldr_example", approvedRevision: "ldrr_example"))
    let data = try WireJSON.encoder.encode(source)
    let json = String(data: data, encoding: .utf8) ?? ""
    return try WireJSON.decoder.decode(ExternalSecretSource.self, from: data) == source
      && !json.contains("tokenValue")
  }
  check("exit codes") {
    SBErrorCode.ok.exitCode == 0 && SBErrorCode.approvalDenied.exitCode == 10
      && SBErrorCode.approvalTimeout.exitCode == 11 && SBErrorCode.usesExhausted.exitCode == 18
  }
  do {
    let currentHome = ProcessInfo.processInfo.environment["SECRETBROKER_HOME"]
    let legacyHome = ProcessInfo.processInfo.environment["KEYBROKER_HOME"]
    defer {
      if let currentHome {
        setenv("SECRETBROKER_HOME", currentHome, 1)
      } else {
        unsetenv("SECRETBROKER_HOME")
      }
      if let legacyHome {
        setenv("KEYBROKER_HOME", legacyHome, 1)
      } else {
        unsetenv("KEYBROKER_HOME")
      }
    }
    unsetenv("SECRETBROKER_HOME")
    setenv("KEYBROKER_HOME", "/tmp/legacy-secretbroker-check", 1)
    check("legacy environment names remain readable") {
      Contract.supportDir == "/tmp/legacy-secretbroker-check"
        && Contract.socketPath == "/tmp/legacy-secretbroker-check/keybrokerd.sock"
    }
    setenv("SECRETBROKER_HOME", "/tmp/current-secretbroker-check", 1)
    check("SecretBroker environment names take precedence") {
      Contract.supportDir == "/tmp/current-secretbroker-check"
        && Contract.socketPath == "/tmp/current-secretbroker-check/secretbrokerd.sock"
    }
  }

  // MARK: - Socket framing

  check("socket framing round-trips a complete payload") {
    var sockets = [Int32](repeating: -1, count: 2)
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { return false }
    defer {
      close(sockets[0])
      close(sockets[1])
    }
    let payload = Data(repeating: 0x41, count: 4_096)
    return sbWriteLine(sockets[0], payload) && sbReadLine(sockets[1]) == payload
  }
  check("socket framing rejects oversized input") {
    var sockets = [Int32](repeating: -1, count: 2)
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { return false }
    defer {
      close(sockets[0])
      close(sockets[1])
    }
    let payload = Data(repeating: 0x41, count: 33)
    guard sbWriteLine(sockets[0], payload) else { return false }
    errno = 0
    return sbReadLine(sockets[1], maxBytes: 32) == nil && errno == EMSGSIZE
  }
  check("socket reads honor configured timeouts") {
    var sockets = [Int32](repeating: -1, count: 2)
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { return false }
    defer {
      close(sockets[0])
      close(sockets[1])
    }
    guard sbSetSocketTimeouts(sockets[0], seconds: 1) else { return false }
    let started = Date()
    let result = sbReadLine(sockets[0])
    let elapsed = Date().timeIntervalSince(started)
    return result == nil && elapsed >= 0.5 && elapsed < 3
  }

  // MARK: - Cookie / masking

  check("live cookie not expired") {
    Cookie(
      host: "x", name: "n", value: "v", path: "/",
      expiresUnix: Date().timeIntervalSince1970 + 3600,
      secure: true, httpOnly: true, sameSite: nil
    ).isExpired == false
  }
  check("past cookie expired") {
    Cookie(
      host: "x", name: "n", value: "v", path: "/", expiresUnix: 1,
      secure: true, httpOnly: true, sameSite: nil
    ).isExpired
  }
  check("session cookie not expired") {
    Cookie(
      host: "x", name: "n", value: "v", path: "/", expiresUnix: nil,
      secure: true, httpOnly: true, sameSite: nil
    ).isExpired == false
  }
  check("masked preview never shows a whole short value") {
    func preview(_ type: CredentialType, _ value: String) -> String {
      CredentialSet(
        id: "x", name: "n", type: type, scopes: [], source: "manual", sensitive: true,
        createdAt: Date(),
        cookies: type == .cookieSet
          ? [
            Cookie(
              host: "a.test", name: "s", value: value, path: "/", expiresUnix: nil,
              secure: true, httpOnly: true, sameSite: nil)
          ] : [],
        tokenValue: type == .token ? value : nil
      ).maskedPreview
    }
    return preview(.token, "ab12") == "••••" && preview(.token, "x") == "••••"
      && preview(.token, "xab12") == "••••ab12" && preview(.cookieSet, "ab12") == "s=••••"
  }
  check("masked preview hides secret") {
    let cs = CredentialSet(
      id: "1", name: "n", type: .token, scopes: [], source: "manual",
      sensitive: true, createdAt: Date(), tokenValue: "supersecretvalue")
    return cs.maskedPreview.hasPrefix("••••") && !cs.maskedPreview.contains("supersecret")
  }

  // MARK: - Browser resolution

  check("chrome names") {
    Browser.chrome.safeStorageService == "Chrome Safe Storage"
      && Browser.chrome.safeStorageAccount == "Chrome"
  }
  check("edge account derived") { Browser.edge.safeStorageAccount == "Microsoft Edge" }
  check("brave path") {
    Browser.brave.cookiesPath(profile: "Default").hasSuffix(
      "BraveSoftware/Brave-Browser/Default/Cookies")
  }
  check("chrome profile path") {
    Browser.chrome.cookiesPath(profile: "Profile 1").hasSuffix("Google/Chrome/Profile 1/Cookies")
  }
  check("all browsers have distinct dirs") {
    Set(Browser.allCases.map { $0.userDataDir }).count == Browser.allCases.count
  }

  // MARK: - Chrome crypto round-trip

  func aesCBCEncrypt(_ plaintext: String, key: Data) -> Data {
    let pt = [UInt8](plaintext.utf8)
    let iv = [UInt8](repeating: 0x20, count: 16)
    let keyBytes = [UInt8](key)
    var out = [UInt8](repeating: 0, count: pt.count + 16)
    var moved = 0
    let status = pt.withUnsafeBytes { p in
      keyBytes.withUnsafeBytes { k in
        iv.withUnsafeBytes { i in
          CCCrypt(
            CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
            CCOptions(kCCOptionPKCS7Padding),
            k.baseAddress, keyBytes.count, i.baseAddress, p.baseAddress, pt.count, &out,
            out.count,
            &moved)
        }
      }
    }
    precondition(status == CCCryptorStatus(kCCSuccess))
    return Data(out.prefix(moved))
  }
  check("derived key is 16 bytes (AES-128)") {
    ChromeCrypto.deriveKey(password: Data("peanuts".utf8)).count == 16
  }
  check("key derivation deterministic + salted") {
    let a = ChromeCrypto.deriveKey(password: Data("same".utf8))
    let b = ChromeCrypto.deriveKey(password: Data("same".utf8))
    let c = ChromeCrypto.deriveKey(password: Data("diff".utf8))
    return a == b && a != c
  }
  check("v10 decrypt round-trip") {
    let key = ChromeCrypto.deriveKey(password: Data("s3cr3t".utf8))
    let secret = "session=abc123; theme=dark"
    var blob = Data("v10".utf8)
    blob.append(aesCBCEncrypt(secret, key: key))
    return (try ChromeCrypto.decrypt(blob, key: key)) == secret
  }

  // MARK: - Vault round-trip

  let home = NSTemporaryDirectory() + "sbcheck-\(UUID().uuidString)"
  try? FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
  setenv("SECRETBROKER_HOME", home, 1)
  setenv("SECRETBROKER_DEV_FILEKEY", "1", 1)
  let vpath = home + "/vault.enc"
  check("add / match / remove") {
    let v = try Vault(path: vpath)
    try v.add(
      CredentialSet(
        id: "cs_1", name: "gh", type: .token, scopes: ["github.com"],
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "secret"))
    let matched = v.match(scope: try Scope("github.com")) != nil
    let missed = v.match(scope: try Scope("other.com")) == nil
    let removed = try v.remove(id: "cs_1")
    return matched && missed && removed && v.count == 0
  }
  check("blob on disk is ciphertext, reopen decrypts") {
    let v = try Vault(path: vpath)
    try v.add(
      CredentialSet(
        id: "cs_9", name: "n", type: .token, scopes: ["x.com"],
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "persisted-secret"))
    let raw = try Data(contentsOf: URL(fileURLWithPath: vpath))
    let onDiskOpaque = !String(decoding: raw, as: UTF8.self).contains("persisted-secret")
    let reopened = try Vault(path: vpath)
    return onDiskOpaque
      && reopened.all.first(where: { $0.id == "cs_9" })?.tokenValue == "persisted-secret"
  }
  checkThrows("corrupt vault data fails closed") {
    try Data("not-a-valid-vault".utf8).write(to: URL(fileURLWithPath: vpath))
    _ = try Vault(path: vpath)
  }
  check("vault keeps memory and disk in step when a write fails") {
    let directory = home + "/read-only"
    let files = FileManager.default
    try files.createDirectory(atPath: directory, withIntermediateDirectories: true)
    let path = directory + "/vault.enc"
    let v = try Vault(path: path)
    func secret(_ id: String) -> CredentialSet {
      CredentialSet(
        id: id, name: id, type: .token, scopes: ["example.test"], source: "manual",
        sensitive: true, createdAt: Date(), tokenValue: "synthetic-original")
    }
    try v.add(secret("kept"))
    try files.setAttributes([.posixPermissions: 0o500], ofItemAtPath: directory)
    defer { try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory) }
    func fails(_ change: () throws -> Void) -> Bool {
      do {
        try change()
        return false
      } catch { return true }
    }
    let rejected =
      fails { try v.add(secret("unsaved")) }
      && fails { _ = try v.update(id: "kept") { $0.tokenValue = "synthetic-unsaved" } }
      && fails { _ = try v.remove(id: "kept") }
    v.touchUsed(id: "kept")
    return rejected && v.all.map(\.id) == ["kept"]
      && v.all[0].tokenValue == "synthetic-original" && v.all[0].lastUsedAt == nil
  }
  check("external registry does not publish a failed write") {
    let store = try ExternalSecretStore(path: home + "/missing/external-secrets.enc")
    let now = Date()
    let loader = ExternalLoaderDefinition(
      id: "ldr_atomic", revision: "ldrr_atomic", name: "atomic",
      program: ExternalLoaderProgram(
        command: CommandStep(executable: "/bin/bash", arguments: ["{source}"]),
        managedSource: ManagedLoaderSource(
          language: "Bash", fileExtension: "sh", contents: "printf value")),
      createdAt: now, updatedAt: now)
    do {
      try store.addLoader(loader)
      return false
    } catch {
      return store.count == 0 && store.allLoaders.isEmpty
    }
  }
  check("external registry v1 migration creates one independent loader per secret") {
    let migrationPath = home + "/external-migration.enc"
    let now = Date()
    let program = ExternalLoaderProgram(
      command: CommandStep(executable: "/bin/bash", arguments: ["{source}"]),
      managedSource: ManagedLoaderSource(
        language: "Bash", fileExtension: "sh", contents: "printf migrated"))
    let parse = CommandStep(executable: "/usr/bin/sed", arguments: ["s/x/y/"])
    let records = ["one", "two"].map { suffix in
      LegacyExternalRecordFixture(
        id: "xs_\(suffix)", revision: "xr_\(suffix)",
        name: suffix == "one" ? String(repeating: "a", count: 256) : "Secret \(suffix)",
        scopes: ["\(suffix).example"], createdAt: now, lastUsedAt: nil,
        injectEnv: nil, injectHeader: nil,
        source: LegacyExternalSourceFixture(
          provider: "fixture", reference: suffix, configuration: [:],
          loader: program, parse: parse, refresh: ExternalRefreshPolicy()))
    }
    let plain = try WireJSON.encoder.encode(
      LegacyExternalBlobFixture(schemaVersion: 1, records: records))
    let keyData = try Data(contentsOf: URL(fileURLWithPath: home + "/dev-master.key"))
    let sealed = try AES.GCM.seal(plain, using: SymmetricKey(data: keyData))
    guard let combined = sealed.combined else { return false }
    try combined.write(to: URL(fileURLWithPath: migrationPath), options: [.atomic])
    let migrated = try ExternalSecretStore(path: migrationPath)
    guard migrated.all.count == 2, migrated.allLoaders.count == 2,
      Set(migrated.allLoaders.map(\.id)).count == 2,
      migrated.allLoaders.allSatisfy({
        $0.name.utf8.count <= 256 && $0.name.hasSuffix(" Loader")
      })
    else { return false }
    for record in migrated.all {
      guard let loader = migrated.loader(id: record.source.loader.loaderID),
        loader.revision == record.source.loader.approvedRevision,
        record.source.parseMode == .loaderDefault,
        loader.defaultParse == parse
      else { return false }
    }
    let reopened = try ExternalSecretStore(path: migrationPath)
    return reopened.all.count == 2 && reopened.allLoaders.count == 2
  }
  check("shared loader update atomically advances every dependent revision") {
    let registry = try ExternalSecretStore(path: home + "/external-shared.enc")
    let now = Date()
    let original = ExternalLoaderDefinition(
      id: "ldr_shared", revision: "ldrr_one", name: "Shared",
      program: ExternalLoaderProgram(
        command: CommandStep(executable: "/bin/echo", arguments: ["one"])),
      createdAt: now, updatedAt: now)
    try registry.addLoader(original)
    for index in 1...2 {
      try registry.upsert(
        ExternalSecretRecord(
          id: "xs_shared_\(index)", revision: "xr_old_\(index)",
          name: "Shared \(index)", scopes: ["shared\(index).example"],
          createdAt: now,
          source: ExternalSecretSource(
            provider: "fixture", reference: "\(index)",
            loader: ExternalLoaderBinding(
              loaderID: original.id, approvedRevision: original.revision))))
    }
    var updated = original
    updated.revision = "ldrr_two"
    updated.program.command.arguments = ["two"]
    updated.updatedAt = now.addingTimeInterval(1)
    let affected = try registry.updateLoader(updated, expectedRevision: original.revision)
    guard affected.count == 2,
      registry.all.allSatisfy({
        $0.source.loader.approvedRevision == updated.revision
          && !$0.revision.hasPrefix("xr_old_")
      })
    else { return false }
    do {
      _ = try registry.updateLoader(original, expectedRevision: original.revision)
      return false
    } catch {}
    do {
      _ = try registry.removeLoader(id: original.id)
      return false
    } catch {}
    return registry.loader(id: original.id)?.revision == updated.revision
  }
  try? FileManager.default.removeItem(atPath: home)

  // MARK: - Live cookie source

  check("live credential preview shows 🔄, not values") {
    let cs = CredentialSet(
      id: "1", name: "gh", type: .cookieSet, scopes: ["github.com"],
      source: "chrome:Default (live)", sensitive: true, createdAt: Date(),
      cookies: [], live: LiveCookieSource(browser: "chrome", profile: "Default"))
    return cs.maskedPreview.contains("🔄") && CredentialMeta(from: cs).live
  }
  check("snapshot credential is not live") {
    let cs = CredentialSet(
      id: "2", name: "x", type: .cookieSet, scopes: ["x.com"],
      source: "chrome:Default (snapshot)", sensitive: true, createdAt: Date(),
      cookies: [
        Cookie(
          host: "x.com", name: "s", value: "v", path: "/",
          expiresUnix: nil, secure: true, httpOnly: true, sameSite: nil)
      ])
    return CredentialMeta(from: cs).live == false
  }
  check("command provider metadata never contains a value") {
    let source = CommandCredentialSource(
      capture: CommandStep(executable: "/usr/bin/printenv", arguments: ["TOKEN"]),
      interactive: [CommandStep(executable: "/usr/bin/true")])
    let credential = CredentialSet(
      id: "3", name: "dynamic", type: .token, scopes: ["example.com"],
      source: "command", sensitive: true, createdAt: Date(), commandSource: source)
    let metadata = CredentialMeta(from: credential)
    return metadata.commandProvider == true && metadata.mayRequireInteraction == true
      && metadata.maskedPreview == "⌘ On demand" && credential.tokenValue == nil
  }

  // Write a synthetic Chrome cookie DB (v10 + AES-CBC) and read it back with a known key.
  func writeCookieDB(_ path: String, key: Data, host: String, name: String, value: String) {
    try? FileManager.default.removeItem(atPath: path)
    var db: OpaquePointer?
    sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil)
    defer { sqlite3_close(db) }
    sqlite3_exec(
      db,
      """
      CREATE TABLE cookies (host_key TEXT, name TEXT, encrypted_value BLOB, path TEXT,
      expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER)
      """, nil, nil, nil)
    var blob = Data("v10".utf8)
    blob.append(aesCBCEncrypt(value, key: key))
    var stmt: OpaquePointer?
    sqlite3_prepare_v2(db, "INSERT INTO cookies VALUES (?,?,?,?,0,1,1,0)", -1, &stmt, nil)
    sqlite3_bind_text(stmt, 1, host, -1, sqliteTransient)
    sqlite3_bind_text(stmt, 2, name, -1, sqliteTransient)
    blob.withUnsafeBytes {
      _ = sqlite3_bind_blob(stmt, 3, $0.baseAddress, Int32(blob.count), sqliteTransient)
    }
    sqlite3_bind_text(stmt, 4, "/", -1, sqliteTransient)
    sqlite3_step(stmt)
    sqlite3_finalize(stmt)
  }

  let dbKey = ChromeCrypto.deriveKey(password: Data("synthetic-safe-storage".utf8))
  let dbDir = NSTemporaryDirectory() + "sbcheck-cookies-\(UUID().uuidString)"
  try? FileManager.default.createDirectory(atPath: dbDir, withIntermediateDirectories: true)
  let dbPath = dbDir + "/Cookies"

  check("reads + decrypts a synthetic cookie") {
    writeCookieDB(dbPath, key: dbKey, host: "example.com", name: "sid", value: "FRESH-1")
    let c = try ChromeCookieStore.read(
      dbPath: dbPath, scope: try Scope("example.com"), key: dbKey)
    return c.first?.name == "sid" && c.first?.value == "FRESH-1"
  }
  check("re-read reflects the CURRENT db value (live, not cached)") {
    writeCookieDB(dbPath, key: dbKey, host: "example.com", name: "sid", value: "FRESH-2")
    let c = try ChromeCookieStore.read(
      dbPath: dbPath, scope: try Scope("example.com"), key: dbKey)
    return c.first?.value == "FRESH-2"
  }
  check("scope filters foreign cookies out") {
    writeCookieDB(dbPath, key: dbKey, host: "other.com", name: "sid", value: "X")
    let c = try ChromeCookieStore.read(
      dbPath: dbPath, scope: try Scope("example.com"), key: dbKey)
    return c.isEmpty
  }
  check("one undecryptable cookie does not hide usable cookies") {
    writeCookieDB(dbPath, key: dbKey, host: "example.com", name: "sid", value: "usable")
    var db: OpaquePointer?
    sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE, nil)
    sqlite3_exec(
      db,
      """
      INSERT INTO cookies VALUES \
      ('example.com','broken',X'76313000','/',0,1,1,0)
      """, nil, nil, nil)
    sqlite3_close(db)
    let result = try ChromeCookieStore.readResult(
      dbPath: dbPath, scope: Scope("example.com"), key: dbKey)
    return result.cookies.map(\.name) == ["sid"] && result.decryptionFailures == 1
  }
  checkThrows("encrypted cookie decryption failure is reported") {
    writeCookieDB(dbPath, key: dbKey, host: "example.com", name: "sid", value: "valid")
    var db: OpaquePointer?
    sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE, nil)
    sqlite3_exec(db, "UPDATE cookies SET encrypted_value=X'76313000'", nil, nil, nil)
    sqlite3_close(db)
    _ = try ChromeCookieStore.read(
      dbPath: dbPath, scope: Scope("example.com"), key: dbKey)
  }
  try? FileManager.default.removeItem(atPath: dbDir)

  // MARK: - Multi-scope + injection config

  let mHome = NSTemporaryDirectory() + "sbcheck-multi-\(UUID().uuidString)"
  try? FileManager.default.createDirectory(atPath: mHome, withIntermediateDirectories: true)
  setenv("SECRETBROKER_HOME", mHome, 1)
  setenv("SECRETBROKER_DEV_FILEKEY", "1", 1)
  check("one token matches several declared scopes, rejects others") {
    let v = try Vault(path: mHome + "/v.enc")
    try v.add(
      CredentialSet(
        id: "llm", name: "llm-key", type: .token,
        scopes: ["api.openai.com", "oai.azure.com"],
        source: "manual", sensitive: true, createdAt: Date(),
        tokenValue: "sk-xxx", injectEnv: ["OPENAI_API_KEY", "OPENAI_TOKEN"]))
    let openai = try Scope("api.openai.com")
    let azure = try Scope("oai.azure.com")
    let evil = try Scope("evil.com")
    return v.match(scope: openai) != nil && v.match(scope: azure) != nil
      && v.match(scope: evil) == nil
  }
  check("multi-value injectEnv round-trips through the vault") {
    let v = try Vault(path: mHome + "/v.enc")
    let cs = v.all.first { $0.id == "llm" }
    return cs?.injectEnv == ["OPENAI_API_KEY", "OPENAI_TOKEN"] && cs?.injectHeader == nil
  }
  check("same-scope multi-account: matchingAll returns both, pick by name") {
    let v = try Vault(path: mHome + "/v2.enc")
    try v.add(
      CredentialSet(
        id: "work", name: "work", type: .cookieSet, scopes: [".bilibili.com"],
        source: "chrome:P1 (live)", sensitive: true, createdAt: Date(),
        live: LiveCookieSource(browser: "chrome", profile: "Profile 1")))
    try v.add(
      CredentialSet(
        id: "personal", name: "personal", type: .cookieSet, scopes: [".bilibili.com"],
        source: "chrome:Default (live)", sensitive: true, createdAt: Date(),
        live: LiveCookieSource(browser: "chrome", profile: "Default")))
    let all = v.matchingAll(scope: try Scope("api.bilibili.com"))
    let work = all.first { $0.name == "work" }
    return all.count == 2 && work?.live?.profile == "Profile 1"
  }
  check("narrow credential cannot satisfy a broader or sibling scope") {
    let v = try Vault(path: mHome + "/v3.enc")
    try v.add(
      CredentialSet(
        id: "narrow", name: "narrow", type: .token,
        scopes: ["app.example.com/reports"],
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "secret"))
    let child = try Scope("app.example.com/reports/daily")
    let parent = try Scope("example.com/reports")
    let sibling = try Scope("admin.example.com/reports")
    return v.match(scope: child) != nil
      && v.match(scope: parent) == nil
      && v.match(scope: sibling) == nil
  }
  check("scope add/remove mutates the list") {
    let v = try Vault(path: mHome + "/v.enc")
    _ = try v.update(id: "llm") { $0.scopes.append("api.deepseek.com") }
    let after = v.all.first { $0.id == "llm" }?.scopes ?? []
    _ = try v.update(id: "llm") { c in c.scopes.removeAll { $0 == "oai.azure.com" } }
    let final = v.all.first { $0.id == "llm" }?.scopes ?? []
    return after.contains("api.deepseek.com") && !final.contains("oai.azure.com")
  }
  try? FileManager.default.removeItem(atPath: mHome)

  // MARK: - Agent connection

  let agentHome = NSTemporaryDirectory() + "sbcheck-agent-\(getpid())"
  let mcpPath = agentHome + "/Library/Application Support/SecretBroker/bin/secretbroker-mcp"
  let localBin = agentHome + "/.local/bin"
  let otherEntry = "\"other\":{\"command\":\"/bin/other\",\"env\":{\"KEY\":\"unrelated-secret\"}}"

  func writeScript(_ path: String, _ body: String) throws {
    try FileManager.default.createDirectory(
      atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
    try ("#!/bin/sh\n" + body).write(toFile: path, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path)
  }
  func claudeConfig(_ entries: String) throws {
    try "{\"mcpServers\":{\(entries)}}".write(
      toFile: agentHome + "/.claude.json", atomically: true, encoding: .utf8)
  }
  func claudeEntry(_ name: String, _ command: String) -> String {
    "\"\(name)\":{\"type\":\"stdio\",\"command\":\"\(command)\",\"args\":[],\"env\":{}}"
  }
  func recordedCalls() -> String {
    (try? String(contentsOfFile: agentHome + "/calls", encoding: .utf8)) ?? ""
  }
  func agentConnector(timeout: TimeInterval = 20) -> AgentConnector {
    // The search path is empty on purpose: a Finder-launched App has a short one.
    AgentConnector(
      home: agentHome, mcpPath: mcpPath, environment: ["PATH": "/usr/bin:/bin"],
      systemDirectories: [], timeout: timeout)
  }
  func mcpStub(name: String, listFails: Bool) -> String {
    """
    cat >/dev/null
    echo '{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"\(name)"}}}'
    echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"sb_list_scopes"},{"name":"sb_exec"}]}}'
    echo '{"jsonrpc":"2.0","id":3,"result":{"content":[],"isError":\(listFails)}}'
    """
  }

  check("an agent without its command offers copyable commands") {
    try writeScript(mcpPath, mcpStub(name: "secretbroker", listFails: false))
    return Agent.allCases.allSatisfy { agent in
      let status = agentConnector().inspect(agent)
      return status.state == .commandNotFound && status.executable == nil
        && status.commandLines.count == 1
        && status.commandLines[0].hasPrefix("\(agent.command) mcp add ")
        && status.commandLines[0].hasSuffix("'\(mcpPath)'")
    }
  }
  check("connecting Claude Code runs its own command and keeps other entries private") {
    try claudeConfig(otherEntry)
    try writeScript(
      localBin + "/claude",
      """
      echo "$*" >>"$HOME/calls"
      printf '%s' '{"mcpServers":{\(claudeEntry("secretbroker", mcpPath))}}' >"$HOME/.claude.json"
      """)
    let connector = agentConnector()
    let before = connector.inspect(.claudeCode)
    let untouched = recordedCalls().isEmpty
    try connector.apply(before)
    return before.state == .notConnected && before.executable == localBin + "/claude" && untouched
      && !String(describing: before).contains("unrelated-secret")
      && !String(describing: before).contains("/bin/other")
      && recordedCalls() == "mcp add -s user secretbroker -- \(mcpPath)\n"
      && connector.inspect(.claudeCode).state == .registered
  }
  check("a pre-rename Claude Code entry is explained and replaced") {
    let old = agentHome + "/Library/Application Support/KeyBroker/bin/keybroker-mcp"
    try claudeConfig(claudeEntry("keybroker", old) + "," + otherEntry)
    let status = agentConnector().inspect(.claudeCode)
    return status.state == .needsRepair && status.problems.count == 1
      && status.problems[0].contains(old) && status.problems[0].contains("renamed")
      && status.steps == [
        ["mcp", "add", "-s", "user", "secretbroker", "--", mcpPath],
        ["mcp", "remove", "-s", "user", "keybroker"],
      ]
  }
  check("a leftover old entry is removed without touching a working one") {
    try claudeConfig(
      claudeEntry("secretbroker", mcpPath) + ","
        + claudeEntry("keybroker", "/missing/keybroker-mcp"))
    let status = agentConnector().inspect(.claudeCode)
    return status.state == .needsRepair
      && status.steps == [["mcp", "remove", "-s", "user", "keybroker"]]
  }
  check("a wrong Claude Code path is removed before it is added again") {
    try claudeConfig(claudeEntry("secretbroker", "/missing/secretbroker-mcp"))
    let status = agentConnector().inspect(.claudeCode)
    return status.state == .needsRepair && status.steps.map { $0[1] } == ["remove", "add"]
  }
  check("a confirmed change is refused when the agent setup changed meanwhile") {
    let confirmed = agentConnector().inspect(.claudeCode)
    try claudeConfig(claudeEntry("secretbroker", mcpPath))
    let before = recordedCalls()
    do {
      try agentConnector().apply(confirmed)
      return false
    } catch {
      return recordedCalls() == before
    }
  }
  check("an unreadable Claude Code configuration is reported and offers no change") {
    try "{ unrelated-secret".write(
      toFile: agentHome + "/.claude.json", atomically: true, encoding: .utf8)
    let status = agentConnector().inspect(.claudeCode)
    return status.state == .unreadable && status.steps.isEmpty
      && !String(describing: status).contains("unrelated-secret")
  }
  check("Codex entries are read through its own command") {
    try writeScript(
      localBin + "/codex",
      """
      if [ "$2 $3" = "get secretbroker" ]; then
        echo '{"name":"secretbroker","enabled":false,"transport":{"type":"stdio","command":"\(mcpPath)","args":[],"env":{"KEY":"unrelated-secret"}}}'
        exit 0
      fi
      echo "Error: No MCP server named '$3' found." >&2
      exit 1
      """)
    let status = agentConnector().inspect(.codex)
    return status.state == .needsRepair && status.problems[0].contains("turned off")
      && status.steps == [["mcp", "add", "secretbroker", "--", mcpPath]]
      && status.notes.count == 1 && !String(describing: status).contains("unrelated-secret")
  }
  check("a Codex failure is not mistaken for a missing entry") {
    try writeScript(localBin + "/codex", "echo 'bad line: unrelated-secret' >&2\nexit 1")
    let status = agentConnector().inspect(.codex)
    return status.state == .unreadable && status.steps.isEmpty
      && !String(describing: status).contains("unrelated-secret")
  }
  check("a failed agent command stops the change without echoing its output") {
    try writeScript(
      localBin + "/codex",
      """
      if [ "$2" = get ]; then echo "Error: No MCP server named 'x' found." >&2; exit 1; fi
      echo unrelated-secret >&2
      exit 3
      """)
    let connector = agentConnector()
    do {
      try connector.apply(connector.inspect(.codex))
      return false
    } catch {
      return "\(error)".contains("status 3") && !"\(error)".contains("unrelated-secret")
    }
  }
  check("the MCP program must complete a handshake and reach the service") {
    let ready = agentConnector().checkServer()
    try writeScript(mcpPath, mcpStub(name: "secretbroker", listFails: true))
    let noService = agentConnector().checkServer()
    try writeScript(mcpPath, mcpStub(name: "something-else", listFails: false))
    let wrongServer = agentConnector().checkServer()
    try writeScript(mcpPath, "exit 1")
    let crashed = agentConnector().checkServer()
    try writeScript(mcpPath, "exec sleep 30")
    let silent = agentConnector(timeout: 0.3).checkServer()
    try FileManager.default.removeItem(atPath: mcpPath)
    return ready == .ready(toolCount: 2) && noService == .serviceUnavailable
      && wrongServer == .failed(.unexpectedReply) && crashed == .failed(.unexpectedReply)
      && silent == .failed(.timedOut) && agentConnector().checkServer() == .failed(.missing)
  }
  try? FileManager.default.removeItem(atPath: agentHome)

  return failures
}
