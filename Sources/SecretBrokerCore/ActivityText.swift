import Foundation

/// Plain-language descriptions of audit events and grants. Protocol codes
/// stay in the log and never reach these strings.
extension AuditOutcome {
  public var title: String {
    switch self {
    case .allowed: return "Allowed"
    case .denied: return "Denied"
    case .noAnswer: return "No Answer"
    case .failed: return "Failed"
    case .ended: return "Ended"
    }
  }
}

public enum ActivityText {
  public static func action(mode: String) -> String {
    switch mode {
    case "exec": return "Run a command"
    case "state": return "Create a browser state file"
    case "proxy": return "Use the local proxy"
    case "raw": return "Print the credential in Terminal"
    case "reveal": return "Show or copy the credential in the app"
    case "acquire", "external-load": return "Get the credential from its source"
    case "external-refresh", "external-manual", "external-demand": return "Refresh the credential"
    case "external-startup", "external-scheduled": return "Refresh the credential automatically"
    case "provider-command-test", "external-test": return "Test a credential source"
    case "import": return "Import a browser login"
    case "add": return "Add a credential"
    case "provider-add": return "Add an on-demand credential"
    case "external-add": return "Connect an external secret"
    case "external-update": return "Change an external secret"
    case "credential-rename": return "Rename a credential"
    case "credential-update": return "Change a credential"
    case "rm": return "Delete a credential"
    case "scope-add", "provider-scope-add": return "Allow a credential in more places"
    case "scope-rm", "provider-scope-rm": return "Allow a credential in fewer places"
    case "policy-set": return "Change an approval policy"
    case "policy-rm": return "Remove an approval policy"
    case "external-loader-add": return "Add a loader"
    case "external-loader-update": return "Change a loader"
    case "external-loader-rebind": return "Use the changed loader"
    case "external-loader-rm": return "Delete a loader"
    case "release", "expire": return "Access ended"
    case "panic": return "Revoke all grants"
    case "task-start": return "Start a task"
    case "task-push": return "Push to GitHub"
    case "task-pull-request": return "Change a pull request"
    case "task-view": return "View pull requests or CI"
    case "task-end": return "Task ended"
    case "audit-recovery": return "Audit log interrupted"
    case "audit-gap": return "Some activity was not recorded"
    case "start-failed": return "SecretBroker could not start"
    default: return "Other activity"
    }
  }

  public static func result(_ event: AuditEvent) -> String {
    if event.outcome == .ended {
      switch event.details?.endReason {
      case "expired": return "The time limit was reached."
      case "used-up": return "All allowed requests were used."
      case "ended-by-user": return "You ended this access."
      case "replaced": return "The agent started a new task."
      case "agent-exited": return "The agent quit or reconnected."
      case "credential-changed": return "The credential was changed or deleted."
      case "policy-changed": return "An approval policy was changed."
      case "revoked": return "All access was withdrawn."
      default:
        return event.mode == "panic"
          ? "All access was withdrawn." : "The requester finished using this access."
      }
    }
    if event.details?.notShown == true,
      ["APPROVAL_DENIED", "APPROVAL_TIMEOUT"].contains(event.result)
    {
      return "The request ended before SecretBroker could show it to you."
    }
    if event.outcome == .noAnswer { return "Nobody answered before the request expired." }
    if event.decision == "timed-out" { return "It took too long and was stopped." }
    if event.decision == "cancelled" { return "It was cancelled before it finished." }
    switch event.result {
    case "STARTED" where event.mode == "task-push": return "The push was about to start."
    case _ where event.mode == "task-push" && TaskPushResult(rawValue: event.result) != nil:
      return push(TaskPushResult(rawValue: event.result)!)
    case "STARTED" where event.mode == "task-pull-request":
      return "The attempt was about to start."
    case _
    where event.mode == "task-pull-request"
      && TaskPullRequestResult(rawValue: event.result) != nil:
      return pullRequest(
        TaskPullRequestResult(rawValue: event.result)!, event.details?.task?.pullRequest?.change)
    case "OK" where event.mode == "task-view":
      return "Allowed. The first view of each kind, every \(TaskLimits.viewsPerRecord)th view, "
        + "and the total at the end are recorded."
    case "OK" where event.mode == "credential-update":
      return "Saved. Earlier access to this credential ended."
    case "OK":
      return event.decision == "n/a" ? "Done." : "Allowed."
    case "STARTED": return "Started."
    case "TERMINAL_REQUIRED": return "Waiting for sign-in in Terminal."
    case "APPROVAL_DENIED":
      return "The request was denied."
    case "POLICY_FORBIDDEN":
      return "SecretBroker did not allow this. The app may have been closed or out of date."
    case "CREDENTIAL_EXPIRED": return "The credential was missing or had expired."
    case "SCOPE_NOT_FOUND": return "The credential no longer existed."
    case "CHAIN_INTERRUPTED": return "The damaged log was kept and a new one was started."
    case "START_FAILED": return "The service stopped before it could answer requests."
    case "WRITE_FAILED": return "The audit log could not be written at that time."
    default: return "It could not be completed."
    }
  }

  public static func push(_ result: TaskPushResult) -> String {
    switch result {
    case .pushed: return "The branch was updated."
    case .upToDate: return "The branch already had this commit."
    case .rejected: return "GitHub refused the push. The branch did not change."
    case .unknown:
      return
        "The push may have reached GitHub, but no clear answer arrived. Check the branch there."
    case .notSent: return "Nothing was sent to GitHub."
    }
  }

  public static func pullRequest(_ result: TaskPullRequestResult, _ change: String?) -> String {
    let isNew = change != TaskPullRequest.edit
    switch result {
    case .done: return isNew ? "The pull request was opened." : "The pull request was edited."
    case .rejected:
      return isNew
        ? "GitHub refused. No pull request was opened."
        : "GitHub refused. The pull request did not change."
    case .unknown:
      return "The change may have reached GitHub, but no clear answer arrived. Check it there."
    case .notSent: return "No change was sent to GitHub."
    case .exists:
      return "The branch already had a pull request that this task did not open. Nothing changed."
    }
  }

  /// How the action was approved, or nil when approval does not apply.
  public static func approval(_ event: AuditEvent) -> String? {
    guard ![.ended, .noAnswer, .denied].contains(event.outcome), event.mode != "start-failed"
    else { return nil }
    let reused = event.details?.reusedApproval == true
    switch event.issuedVia {
    case nil: return "No approval was needed."
    case "window":
      return reused
        ? "Reused an earlier approval without asking."
        : "Approved for a limited time."
    case "session":
      return reused
        ? "Reused an earlier approval without asking."
        : "Approved until SecretBroker quits."
    case "auto": return "Allowed by a policy without asking."
    case "app": return "Confirmed in the SecretBroker app."
    case "task": return "Allowed by the task you approved."
    case "daemon": return "SecretBroker did this by itself."
    default: return "Approved for this request only."
    }
  }

  /// Several credentials in one line. The number comes first, so that it stays
  /// visible when the names are cut off.
  public static func names(_ credentials: [CredentialUse]) -> String {
    "\(credentials.count) credentials: "
      + credentials.map { sanitizedDisplay($0.name) }.joined(separator: ", ")
  }

  /// How a command receives a credential.
  public static func delivery(_ use: CredentialUse) -> String {
    let names = use.envNames.map(sanitizedDisplay).joined(separator: ", ")
    return "\(use.envNames.count == 1 ? "Environment variable" : "Environment variables") \(names)"
  }

  /// The identity the daemon checked. It names a SecretBroker component, not
  /// the agent that started it.
  public static func verifiedCaller(_ client: ClientIdentity) -> String {
    if client.codeSignature == "daemon-internal" { return "SecretBroker" }
    guard client.trusted == true else { return "Not verified" }
    let component: String
    switch client.role {
    case .app: component = "SecretBroker app"
    case .cli: component = "SecretBroker command line"
    case .mcp: component = "SecretBroker MCP server"
    default: component = sanitizedDisplay(client.codeIdentifier ?? "Known program")
    }
    return client.codeSignature.hasPrefix("debug-unsigned")
      ? "\(component), unsigned development build" : component
  }

  /// For names that come with a request, in records and on screen.
  public static let maxNameBytes = 256

  /// The name the caller gave itself, which nothing verifies.
  public static func reportedName(_ client: ClientIdentity) -> String? {
    guard client.codeSignature != "daemon-internal",
      let label = client.declaredLabel, !label.isEmpty
    else { return nil }
    return shortenedText(sanitizedDisplay(label), bytes: maxNameBytes)
  }

  /// Management events describe their subject in `scope`.
  public static func describesChange(_ event: AuditEvent) -> Bool {
    ["add", "rm", "audit-recovery", "audit-gap"].contains(event.mode)
      || event.mode.contains("scope-") || event.mode.hasPrefix("credential-")
      || event.mode.hasPrefix("policy-")
  }

  public static func subject(_ event: AuditEvent) -> String? {
    guard !["-", "*", ""].contains(event.scope), event.mode != "start-failed" else { return nil }
    let scope = sanitizedDisplay(event.scope)
    guard event.mode.hasPrefix("policy-") else { return scope }
    // Recorded as "<host> [<client>]: <mode> to <mode>".
    guard let colon = scope.range(of: "]: ", options: .backwards),
      let open = scope.range(
        of: " [", options: .backwards, range: scope.startIndex..<colon.lowerBound)
    else { return scope }
    let modes = scope[colon.upperBound...].components(separatedBy: " to ")
    guard modes.count == 2 else { return scope }
    let host = scope[..<open.lowerBound]
    let client = scope[open.upperBound..<colon.lowerBound]
    return "\(host == "*" ? "All hosts" : String(host)), "
      + "\(client == "*" ? "any client" : String(client)): "
      + "from “\(policy(modes[0]))” to “\(policy(modes[1]))”"
  }

  private static func policy(_ mode: String) -> String {
    switch mode {
    case "each-time": return "every time"
    case "session": return "once per session"
    case "auto": return "without asking"
    default:
      guard mode.hasPrefix("window "), let seconds = Int(mode.dropFirst(7).dropLast()) else {
        return mode
      }
      return "once per \(duration(seconds: seconds))"
    }
  }

  /// Rounds up, so access never looks ended while it still works.
  public static func duration(seconds: Int) -> String {
    func unit(_ count: Int, _ name: String) -> String { "\(count) \(name)\(count == 1 ? "" : "s")" }
    if seconds < 60 { return unit(max(seconds, 0), "second") }
    let minutes = (seconds + 59) / 60
    if minutes < 60 { return unit(minutes, "minute") }
    let (hours, rest) = (minutes / 60, minutes % 60)
    if hours < 48 { return unit(hours, "hour") + (rest == 0 ? "" : " " + unit(rest, "minute")) }
    return unit((hours + 23) / 24, "day")
  }

  public static func remaining(_ grant: ActiveGrant, now: Date = Date()) -> String {
    if let task = grant.task, task.finishing == true {
      return task.pullRequest.map { $0.result == nil } == true
        ? "Finishing a pull request" : "Finishing a push"
    }
    guard let expiresAt = grant.expiresAt else { return "Until SecretBroker quits" }
    let seconds = Int(expiresAt.timeIntervalSince(now).rounded(.up))
    return seconds > 0 ? "\(duration(seconds: seconds)) left" : "Ending now"
  }

  public static func uses(_ limits: [UseLimit]) -> String? {
    guard !limits.isEmpty else { return nil }
    return limits.map {
      let plural = $0.max == 1 ? "" : $0.operation == TaskLimits.pushOperation ? "es" : "s"
      let name =
        $0.operation == TaskLimits.pullRequestOperation
        ? "pull request attempt" : sanitizedDisplay($0.operation)
      return "\($0.remaining) of \($0.max) \(name)\(plural) left"
    }.joined(separator: ", ")
  }

  /// Where the history starts, and since when each kind of record is complete.
  public static func coverage(_ coverage: AuditCoverage) -> String? {
    guard let complete = coverage.completeSince else {
      return coverage.recordsSince.map { "Records start \(date($0))." }
    }
    let names: [(AuditKept, String)] = [
      (.approval, "approvals"), (.refusal, "refusals"), (.credential, "credential changes"),
      (.change, "other changes"), (.use, "other credential use"),
    ]
    var groups: [(names: [String], since: String)] = []
    for (kind, name) in names {
      guard let since = coverage[kind], since < complete else { continue }
      if let index = groups.firstIndex(where: { $0.since == date(since) }) {
        groups[index].names.append(name)
      } else {
        groups.append(([name], date(since)))
      }
    }
    let start = "Complete since \(date(complete)). Older records may be missing"
    guard !groups.isEmpty else { return start + "." }
    let kept = groups.map { "\($0.names.joined(separator: ", ")) since \($0.since)" }
    return start + ", except \(kept.joined(separator: "; "))."
  }

  /// The interface is in English, so dates do not follow the system language.
  /// Seconds matter where records are missing.
  public static func date(_ date: Date) -> String { formatter.string(from: date) }

  private static let formatter: DateFormatter = {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.dateFormat = "MMM d, yyyy 'at' HH:mm:ss"
    return formatter
  }()
}
