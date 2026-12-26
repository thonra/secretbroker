import Foundation

/// Fixed limits of a task. A request can only choose among them.
public enum TaskLimits {
  public static let pushOperation = "push"
  public static let pullRequestOperation = "pull-request"
  public static let viewOperation = "view"
  public static let maxPushes = 10
  /// Every attempt to open the pull request or to edit it. An attempt that only
  /// finds another pull request counts, too, because it uses the credential.
  public static let maxPullRequestAttempts = 20
  public static let maxViews = 200
  /// A record with the number of views follows after this many.
  public static let viewsPerRecord = 25
  /// Every operation a task can have, in the order the window lists them.
  public static let operations = [
    TaskOperation(id: pushOperation, maxUses: maxPushes),
    TaskOperation(id: pullRequestOperation, maxUses: maxPullRequestAttempts),
    TaskOperation(id: viewOperation, maxUses: maxViews),
  ]
  public static let durations = [1_800, 3_600, 7_200]
  public static let defaultDuration = 3_600
  /// How long a program waits after a refusal before it can ask again.
  public static let refusalPause = 600
  public static let maxUploadBytes = 100 * 1_024 * 1_024
  /// From the permission for one push until the server's answer.
  public static let pushTimeout = 900
  public static let maxPurposeBytes = 200
  public static let maxLogBytes = 32 * 1_024 * 1_024
  /// Each request in progress occupies a thread of the service, and each log
  /// much memory. These limits apply to all tasks together.
  public static let maxRunningActions = 8
  public static let maxRunningViews = 4
  public static let maxRunningLogs = 2
  /// The agent gets an answer within this time, before it stops waiting.
  public static var actionTimeout: Int { min(60, Contract.approvalTimeoutSecs) }
  /// The limits of GitHub, in characters.
  public static let maxTitleLength = 256
  public static let maxDescriptionLength = 65_536
}

/// A time limit that a changed system clock cannot extend. The second clock
/// keeps running while the Mac sleeps.
public struct Lifetime: Sendable {
  public let expiresAt: Date
  private let deadline: ContinuousClock.Instant

  public init(seconds: Int, date: Date = Date(), instant: ContinuousClock.Instant = .now) {
    expiresAt = date.addingTimeInterval(TimeInterval(seconds))
    deadline = instant + .seconds(seconds)
  }

  public func isOver(date: Date = Date(), instant: ContinuousClock.Instant = .now) -> Bool {
    date >= expiresAt || instant >= deadline
  }

  public func remainingSeconds(
    date: Date = Date(), instant: ContinuousClock.Instant = .now
  ) -> Int {
    let elapsed = Int((deadline - instant).components.seconds)
    return max(0, min(elapsed, Int(expiresAt.timeIntervalSince(date))))
  }
}

/// One kind of operation that a task permits, and how often.
public struct TaskOperation: Codable, Sendable, Equatable {
  public var id: String
  public var maxUses: Int

  public init(id: String, maxUses: Int) {
    self.id = id
    self.maxUses = maxUses
  }
}

/// The program that started the MCP server. It helps the user recognize the
/// request and is never a reason to allow anything.
public struct TaskLauncher: Codable, Sendable, Equatable {
  public var name: String
  /// Set only when the signature of the running program is valid.
  public var signer: String?

  public init(name: String, signer: String? = nil) {
    self.name = name
    self.signer = signer
  }
}

public enum TaskPushResult: String, Codable, Sendable {
  case pushed = "OK"
  case upToDate = "UP_TO_DATE"
  /// The server refused, so the branch did not change.
  case rejected = "PUSH_REJECTED"
  /// The push may have been sent, but no clear answer came back.
  case unknown = "PUSH_UNKNOWN"
  /// Nothing was sent to the server.
  case notSent = "PUSH_NOT_SENT"
}

public struct TaskPush: Codable, Sendable, Equatable {
  /// Absent when the branch is new or the server was not asked.
  public var oldCommit: String?
  public var newCommit: String
  public var result: TaskPushResult?
  public var message: String?
  public var at: Date?

  public init(newCommit: String) { self.newCommit = newCommit }
}

public enum TaskPullRequestResult: String, Codable, Sendable {
  case done = "OK"
  /// GitHub refused, so nothing changed.
  case rejected = "PR_REJECTED"
  /// The change may have been made, but no clear answer came back.
  case unknown = "PR_UNKNOWN"
  /// No change was sent to GitHub.
  case notSent = "PR_NOT_SENT"
  /// The branch has a pull request that the task did not open.
  case exists = "PR_EXISTS"
}

/// One change of a pull request, as it is shown and recorded. The texts are
/// not stored, except for a short form of the title.
public struct TaskPullRequest: Codable, Sendable, Equatable {
  public static let open = "open"
  public static let edit = "edit"

  /// `open` or `edit`.
  public var change: String
  /// Absent until GitHub has confirmed the new pull request.
  public var number: Int?
  /// Ready for display. Absent when the title was not changed.
  public var title: String?
  public var titleHash: String?
  public var descriptionHash: String?
  /// Absent while the change is being sent.
  public var result: TaskPullRequestResult?
  public var message: String?
  public var at: Date?

  public init(change: String, number: Int? = nil) {
    self.change = change
    self.number = number
  }
}

/// How often a task read from GitHub.
public struct TaskViews: Codable, Sendable, Equatable {
  public var status = 0
  public var logs = 0

  public init() {}
}

/// Why a push is not covered by the current task.
public enum TaskException: String, Codable, Sendable {
  case otherRepository = "other-repository"
  case otherBranch = "other-branch"
  case usedUp = "used-up"
  case notRecorded = "not-recorded"
}

/// A task as it is shown, listed, and recorded. Every field that a later
/// version may leave out is optional.
public struct TaskInfo: Codable, Sendable, Equatable {
  public var id: String
  /// For example, `github.com/acme/web`.
  public var repository: String
  public var branch: String
  /// Where the task may open a pull request into.
  public var base: String?
  public var operations: [TaskOperation]?
  public var seconds: Int?
  public var launcher: TaskLauncher?
  /// Working directory of the MCP server.
  public var directory: String?
  public var connectedAt: Date?
  /// The caller's own words, which nothing verifies.
  public var purpose: String?
  /// The push that an event or a request is about, or the latest one.
  public var push: TaskPush?
  /// The change of a pull request that an event is about, or the latest one.
  public var pullRequest: TaskPullRequest?
  public var views: TaskViews?
  /// The time is over, but the last change is still being sent. Ending the task
  /// interrupts it.
  public var finishing: Bool?
  /// Successful pushes, including those approved separately.
  public var pushed: Int?
  /// Set when this push needed an approval of its own.
  public var exception: TaskException?
  /// Where the task itself may push, when `exception` is set.
  public var permitted: String?

  public init(id: String, repository: String, branch: String) {
    self.id = id
    self.repository = repository
    self.branch = branch
  }

  /// The user sees shorter texts when nothing but pushing was approved.
  public var onlyPushes: Bool {
    (operations ?? []).allSatisfy { $0.id == TaskLimits.pushOperation }
  }

  /// Whether a name here has characters that can look like others.
  public var hasUnusualNames: Bool {
    (branch + (base ?? "") + (permitted ?? "")).utf8.contains { $0 > 0x7F }
  }

  /// Without the host, which is always the same.
  public var target: String {
    let name =
      repository.hasPrefix("github.com/") ? String(repository.dropFirst(11)) : repository
    return "\(name), branch \(branch)"
  }
}

/// `task_start` parameters.
public struct TaskStart: Codable, Sendable {
  public var repository: String
  public var branch: String
  public var minutes: Int?
  public var purpose: String?
  /// Only pushes when absent.
  public var operations: [String]?
  /// Required to open a pull request.
  public var base: String?

  public init(
    repository: String, branch: String, minutes: Int?, purpose: String?,
    operations: [String]? = nil, base: String? = nil
  ) {
    self.repository = repository
    self.branch = branch
    self.minutes = minutes
    self.purpose = purpose
    self.operations = operations
    self.base = base
  }

  /// Older services would ignore the additional fields.
  public var onlyPushes: Bool {
    base == nil && (operations ?? [TaskLimits.pushOperation]) == [TaskLimits.pushOperation]
  }
}

/// `task_pull_request` parameters. A missing text stays as it is.
public struct TaskPullRequestStart: Codable, Sendable {
  public var title: String?
  public var description: String?

  public init(title: String?, description: String?) {
    self.title = title
    self.description = description
  }
}

/// `task_push` parameters. Repository and branch default to those of the task.
public struct TaskPushStart: Codable, Sendable {
  public var commit: String
  public var directory: String
  public var repository: String?
  public var branch: String?

  public init(commit: String, directory: String, repository: String?, branch: String?) {
    self.commit = commit
    self.directory = directory
    self.repository = repository
    self.branch = branch
  }
}

/// Lets Git send one commit to one branch, once, through the daemon.
public struct TaskPushTicket: Codable, Sendable {
  public var id: String
  public var url: String
  public var password: String
  public var ref: String

  public init(id: String, url: String, password: String, ref: String) {
    self.id = id
    self.url = url
    self.password = password
    self.ref = ref
  }
}

/// Fixed texts about tasks. Only names and numbers are filled in.
public enum TaskText {
  /// Text for display inside quotation marks, which it cannot close itself.
  public static func quotable(_ text: String) -> String {
    let marks: Set<Unicode.Scalar> = [
      "\"", "\u{201C}", "\u{201D}", "\u{201E}", "\u{201F}", "\u{FF02}",
    ]
    let scalars = sanitizedDisplay(text).unicodeScalars.map { marks.contains($0) ? "'" : $0 }
    return String(String.UnicodeScalarView(scalars))
  }

  public static func short(_ commit: String) -> String { String(commit.prefix(7)) }

  public static func operation(
    _ operation: TaskOperation, branch: String, base: String?
  ) -> String {
    let limit = "up to \(operation.maxUses) times"
    switch operation.id {
    case TaskLimits.pushOperation:
      return "Push to \(branch), \(limit). This can overwrite the branch."
    case TaskLimits.pullRequestOperation:
      return "Open 1 pull request into \(base ?? "an unknown branch") and edit its title and "
        + "description, "
        + "up to \(operation.maxUses) attempts in total."
    case TaskLimits.viewOperation:
      return "View the pull requests, CI results, and CI logs of this branch, \(limit)."
    default: return sanitizedDisplay(operation.id) + ", \(limit)"
    }
  }

  /// What an operation is called in messages to the agent.
  public static func name(_ operation: String) -> String {
    switch operation {
    case TaskLimits.pushOperation: return "pushing"
    case TaskLimits.pullRequestOperation: return "opening a pull request"
    case TaskLimits.viewOperation: return "viewing pull requests and CI"
    default: return sanitizedDisplay(operation)
    }
  }

  public static func launcher(_ launcher: TaskLauncher) -> String {
    let name = sanitizedDisplay(launcher.name)
    guard let signer = launcher.signer else { return "\(name) (signature not verified)" }
    return "\(name) (signed by \(sanitizedDisplay(signer)))"
  }

  public static func reason(_ exception: TaskException, permitted: String?) -> String {
    let permitted = sanitizedDisplay(permitted ?? "another branch")
    switch exception {
    case .otherRepository, .otherBranch: return "The task only allows pushing to \(permitted)."
    case .usedUp: return "The task has used all of its approved pushes."
    case .notRecorded:
      return "SecretBroker cannot write its history, so nothing would record this push."
    }
  }

  /// What was approved, in one line for the list and the history.
  public static func summary(_ task: TaskInfo) -> String {
    (task.operations ?? [])
      .map { operation($0, branch: task.branch, base: task.base) }.joined(separator: "\n")
  }

  public static func pushes(_ count: Int) -> String {
    count == 0 ? "no pushes" : count == 1 ? "1 push" : "\(count) pushes"
  }

  public static func end(_ reason: String?) -> String {
    switch reason {
    case "expired": return "time limit reached"
    case "ended-by-user": return "you ended it"
    case "released": return "the agent finished"
    case "replaced": return "replaced by a new task"
    case "agent-exited": return "the agent disconnected"
    case "credential-changed": return "the credential changed"
    case "policy-changed": return "an approval policy changed"
    case "revoked": return "all access was withdrawn"
    default: return "stopped"
    }
  }
}
