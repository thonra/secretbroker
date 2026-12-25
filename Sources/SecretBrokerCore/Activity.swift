import Foundation

/// How many uses of one operation remain. Proxy grants count `request`.
public struct UseLimit: Codable, Sendable, Equatable {
  public var operation: String
  public var max: Int
  public var remaining: Int

  public init(operation: String, max: Int, remaining: Int) {
    self.operation = operation
    self.max = max
    self.remaining = remaining
  }
}

/// One credential of a request that uses several, and how it is delivered.
public struct CredentialUse: Codable, Sendable, Equatable {
  public var id: String
  public var name: String
  public var scope: String
  /// Environment variables that receive the value.
  public var envNames: [String]

  public init(id: String, name: String, scope: String, envNames: [String]) {
    self.id = id
    self.name = name
    self.scope = scope
    self.envNames = envNames
  }
}

/// Facts recorded beside an audit event. Every field is optional so that a
/// later version can add more and this one can still read what it knows.
public struct AuditDetails: Codable, Sendable, Equatable {
  public static let maxOperationBytes = 8_192

  public var credentialName: String?
  /// What the approval window showed, with known credential values masked.
  public var operation: String?
  /// True when an earlier approval was reused without asking.
  public var reusedApproval: Bool?
  public var expiresAt: Date?
  public var limits: [UseLimit]?
  /// Why access ended: `released`, `ended-by-user`, `expired`, or `used-up`.
  /// A task can also be `replaced`, `agent-exited`, `credential-changed`, or
  /// `revoked`.
  public var endReason: String?
  /// True when the request changed nothing, such as ending an unknown grant.
  public var unchanged: Bool?
  /// True when a request that needed approval ended before the user saw it.
  public var notShown: Bool?
  /// Every credential of a request that used several. `credentialName` then
  /// joins their names, and the event has no `credentialSetID`.
  public var credentials: [CredentialUse]?
  /// The task that an event belongs to, and the push it describes.
  public var task: TaskInfo?

  public init(
    credentialName: String? = nil, operation: String? = nil, reusedApproval: Bool? = nil,
    expiresAt: Date? = nil, limits: [UseLimit]? = nil, endReason: String? = nil,
    unchanged: Bool? = nil, notShown: Bool? = nil, credentials: [CredentialUse]? = nil,
    task: TaskInfo? = nil
  ) {
    self.credentialName = credentialName
    self.operation = operation
    self.reusedApproval = reusedApproval
    self.expiresAt = expiresAt
    self.limits = limits
    self.endReason = endReason
    self.unchanged = unchanged
    self.notShown = notShown
    self.credentials = credentials
    self.task = task
  }
}

/// Masks credential values in text built by `sanitizedDisplay` and shell quoting.
public struct ValueMask: Sendable {
  private static let unreserved = CharacterSet(
    charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
  private let forms: [String]

  public init(_ values: [String]) {
    var forms: Set<String> = []
    for value in values where !value.isEmpty {
      let shown = sanitizedDisplay(value)
      forms.formUnion([value, shown, shown.replacingOccurrences(of: "'", with: "'\\''")])
      if let encoded = value.addingPercentEncoding(withAllowedCharacters: Self.unreserved) {
        forms.insert(encoded)
      }
    }
    // Longest first, so a value that contains another is masked whole.
    self.forms = forms.sorted { ($0.count, $0) > ($1.count, $1) }
  }

  public func apply(to text: String) -> String {
    forms.reduce(text) { $0.replacingOccurrences(of: $1, with: "[REDACTED]") }
  }
}

/// What came of an audited action, in the categories the history can filter by.
public enum AuditOutcome: String, Codable, Sendable, CaseIterable {
  case allowed, denied
  case noAnswer = "no-answer"
  case failed, ended
}

/// Access that needs no further approval while it lasts.
public struct ActiveGrant: Codable, Sendable, Equatable {
  public static let grantKind = "grant"
  /// A remembered approval that lets an identical request proceed.
  public static let rememberedKind = "remembered-approval"
  /// An approved task, which `task` describes.
  public static let taskKind = "task"

  /// Passed to `release` as `grantID` to end this item.
  public var id: String
  /// Readers must accept values they do not know.
  public var kind: String
  public var credentialName: String
  public var scope: String
  public var mode: String
  public var operation: String?
  public var client: ClientIdentity
  public var startedAt: Date
  /// Absent when access lasts until the daemon stops.
  public var expiresAt: Date?
  public var limits: [UseLimit]
  /// Every credential of access that covers several.
  public var credentials: [CredentialUse]?
  public var task: TaskInfo?

  public init(
    id: String, kind: String, credentialName: String, scope: String, mode: String,
    operation: String?, client: ClientIdentity, startedAt: Date, expiresAt: Date?,
    limits: [UseLimit] = [], credentials: [CredentialUse]? = nil, task: TaskInfo? = nil
  ) {
    self.id = id
    self.kind = kind
    self.credentialName = credentialName
    self.scope = scope
    self.mode = mode
    self.operation = operation
    self.client = client
    self.startedAt = startedAt
    self.expiresAt = expiresAt
    self.limits = limits
    self.credentials = credentials
    self.task = task
  }
}

public struct ActiveGrantList: Codable, Sendable {
  /// Newest first. May be shorter than `count` when there are very many.
  public var grants: [ActiveGrant]
  public var count: Int
  public var nextExpiry: Date?

  public init(grants: [ActiveGrant], count: Int, nextExpiry: Date?) {
    self.grants = grants
    self.count = count
    self.nextExpiry = nextExpiry
  }
}

/// Daemon → approval app: the number of active grants changed.
public struct GrantsChanged: Codable, Sendable, Equatable {
  public var op: String = "grants_changed"
  public var count: Int
  /// When the count next drops without another message.
  public var nextExpiry: Date?
  /// One line about the task that ended last.
  public var endedTask: String?

  public init(count: Int, nextExpiry: Date?, endedTask: String? = nil) {
    self.count = count
    self.nextExpiry = nextExpiry
    self.endedTask = endedTask
  }
}

public struct AuditPage: Codable, Sendable {
  /// Newest first.
  public var events: [AuditEvent]
  /// Requests the next, older page. Absent at the end of the history.
  public var nextCursor: String?
  public var coverage: AuditCoverage?

  public init(events: [AuditEvent], nextCursor: String?, coverage: AuditCoverage? = nil) {
    self.events = events
    self.nextCursor = nextCursor
    self.coverage = coverage
  }
}

/// How far back the history reaches. The log has a size limit.
public struct AuditCoverage: Codable, Sendable, Equatable {
  /// The oldest record.
  public var recordsSince: Date?
  /// Set when older records are missing or may be: every record since this date
  /// is present. The dates below are then set, too.
  public var completeSince: Date?
  /// Every record of one kind since its date is present.
  public var approvalsSince: Date?
  public var refusalsSince: Date?
  public var credentialChangesSince: Date?
  public var changesSince: Date?
  public var usesSince: Date?

  public init() {}

  public subscript(kind: AuditKept) -> Date? {
    get {
      switch kind {
      case .approval: return approvalsSince
      case .refusal: return refusalsSince
      case .credential: return credentialChangesSince
      case .change: return changesSince
      case .use: return usesSince
      }
    }
    set {
      switch kind {
      case .approval: approvalsSince = newValue
      case .refusal: refusalsSince = newValue
      case .credential: credentialChangesSince = newValue
      case .change: changesSince = newValue
      case .use: usesSince = newValue
      }
    }
  }
}

/// Records kept after their log is retired. Each kind has its own space, so
/// requests the user did not approve cannot push out what the user approved.
public enum AuditKept: CaseIterable, Sendable {
  /// The user agreed, or acted in the App. Also interruptions of the log.
  case approval
  /// The user was asked, and refused or did not answer.
  case refusal
  /// A credential was added or limited without a prompt.
  case credential
  /// Another change that needs no approval, such as a stricter policy.
  case change
  /// Credential use under an earlier approval or an automatic policy, and the
  /// end of any access.
  case use
}

public struct AuditChain: Codable, Sendable {
  public var intact: Bool
  /// Events verified in the current and the rotated log.
  public var verifiedEvents: Int

  public init(intact: Bool, verifiedEvents: Int) {
    self.intact = intact
    self.verifiedEvents = verifiedEvents
  }
}

extension AuditEvent {
  /// Links the files of the log. Not part of the history.
  public static let retentionMode = "audit-retention"

  public var details: AuditDetails? {
    detail.flatMap { try? WireJSON.decoder.decode(AuditDetails.self, from: Data($0.utf8)) }
  }

  /// Whether the event concerns this credential, alone or with others.
  public func uses(credentialID: String) -> Bool {
    if credentialSetID == credentialID { return true }
    guard credentialSetID == nil, detail?.contains(credentialID) == true else { return false }
    return details?.credentials?.contains { $0.id == credentialID } == true
  }

  /// Nil for requests that had no effect; they go when their log is retired.
  public var kept: AuditKept? {
    if mode == Self.retentionMode { return nil }
    let details = details
    switch decision {
    case "denied" where result == "APPROVAL_DENIED", "timeout":
      return details?.notShown == true ? nil : .refusal
    case "approved":
      switch issuedVia {
      case nil, "auto", "daemon", "task": return .use
      case "session", "window":
        // Without the detail, a reused approval looks like a new one.
        return ["exec", "state", "proxy"].contains(mode)
          && details.map { $0.reusedApproval != true } == true ? .approval : .use
      default: return .approval
      }
    default: break
    }
    if ["audit-recovery", "audit-gap"].contains(mode) { return .approval }
    if mode == "start-failed" { return .change }
    guard result == "OK", details?.unchanged != true else { return nil }
    if mode == "release" { return scope == "-" ? nil : .use }
    if ["expire", "panic", "task-end"].contains(mode) || decision == "completed" { return .use }
    return ["add", "rm"].contains(mode) || mode.contains("scope-")
      || mode.hasPrefix("credential-") ? .credential : .change
  }

  public var outcome: AuditOutcome {
    switch decision {
    case "denied": return .denied
    case "timeout": return .noAnswer
    case "timed-out", "cancelled", "failed": return .failed
    default: break
    }
    if ["release", "expire", "panic", "task-end"].contains(mode) { return .ended }
    return ["OK", "STARTED", "TERMINAL_REQUIRED", "UP_TO_DATE"].contains(result)
      ? .allowed : .failed
  }
}
