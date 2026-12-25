import Foundation

/// Decodes just the `op` tag so the server can branch before full decode.
public struct OpPeek: Codable, Sendable {
  public var op: String
}

/// Socket handshake (first line each way). See interface-contract.md §2.
/// `op` is "hello" for request clients, "hello_approver" for the menu-bar app.
public struct Hello: Codable, Sendable {
  public var op: String = "hello"
  public var contract: String
  public var clientLabel: String?
  public var capabilities: [String]?
  public init(
    op: String = "hello", contract: String = Contract.version, clientLabel: String?,
    capabilities: [String]? = nil
  ) {
    self.op = op
    self.contract = contract
    self.clientLabel = clientLabel
    self.capabilities = capabilities
  }
}

/// Daemon → approval app: launch the signed CLI helper in a visible terminal.
public enum ProviderSessionKind: String, Codable, Sendable {
  case command
  case external
}

/// Daemon → approval app: audit problems the user should see.
public struct AuditNotice: Codable, Sendable {
  public var op: String = "audit_notice"
  /// Every current notice; an empty list clears earlier ones.
  public var notices: [String]

  public init(notices: [String]) { self.notices = notices }
}

public struct ProviderLaunchRequest: Codable, Sendable {
  public var op: String = "provider_launch"
  public var acquisitionID: String
  public var challenge: String
  public var credentialName: String
  public var summary: String
  public var deadline: Date
  public var sessionKind: ProviderSessionKind?

  public init(
    acquisitionID: String, challenge: String, credentialName: String,
    summary: String, deadline: Date, sessionKind: ProviderSessionKind? = nil
  ) {
    self.acquisitionID = acquisitionID
    self.challenge = challenge
    self.credentialName = credentialName
    self.summary = summary
    self.deadline = deadline
    self.sessionKind = sessionKind
  }
}

/// Signed CLI helper handshake for the dedicated provider session channel.
public struct ProviderHello: Codable, Sendable {
  public var op: String = "hello_provider"
  public var contract: String = Contract.version
  public var acquisitionID: String
  public var challenge: String

  public init(acquisitionID: String, challenge: String) {
    self.acquisitionID = acquisitionID
    self.challenge = challenge
  }
}

public enum ProviderControlAction: String, Codable, Sendable {
  case run
  case cancel
}

public struct ProviderControl: Codable, Sendable {
  public var op: String = "provider_control"
  public var action: ProviderControlAction
  public var recipe: ProviderSessionRecipe?
  public var externalRecipe: ExternalProviderSessionRecipe?
  public var message: String?

  public init(
    action: ProviderControlAction, recipe: ProviderSessionRecipe? = nil,
    externalRecipe: ExternalProviderSessionRecipe? = nil, message: String? = nil
  ) {
    self.action = action
    self.recipe = recipe
    self.externalRecipe = externalRecipe
    self.message = message
  }

  public func validate() throws {
    switch action {
    case .run:
      guard (recipe != nil) != (externalRecipe != nil) else {
        throw SBError(.invalidArgs, "provider run requires exactly one recipe")
      }
    case .cancel:
      guard recipe == nil, externalRecipe == nil else {
        throw SBError(.invalidArgs, "provider cancellation must not contain a recipe")
      }
    }
  }
}

public enum ProviderEventState: String, Codable, Sendable {
  case started
  case succeeded
  case failed
  case cancelled
  case timedOut = "timed-out"
}

public struct ProviderEvent: Codable, Sendable {
  public var op: String = "provider_event"
  public var acquisitionID: String
  public var state: ProviderEventState
  public var value: String?
  public var exitCode: Int32?
  public var message: String?

  public init(
    acquisitionID: String, state: ProviderEventState, value: String? = nil,
    exitCode: Int32? = nil, message: String? = nil
  ) {
    self.acquisitionID = acquisitionID
    self.state = state
    self.value = value
    self.exitCode = exitCode
    self.message = message
  }
}

/// Daemon → app push: a pending approval the user must decide (contract §4.2).
public struct ApprovalRequest: Codable, Sendable {
  public var op: String = "approval_request"
  public var id: String
  public var scope: String
  /// Caller-provided label for display only; never an authorization identity.
  public var clientLabel: String?
  /// Daemon-verified code identity shown separately from `clientLabel`.
  public var clientIdentity: String?
  public var mode: String  // GrantMode of the underlying request
  public var sensitive: Bool
  public var credentialName: String
  public var allowedGrants: [String]  // "once", and "window" when policy allows reuse
  public var defaultWindowSecs: Int
  /// Whether other running programs can reuse a `window` approval. Omitted when
  /// `window` is unavailable, and by older daemons.
  public var reuseShared: Bool?
  /// Typed approval UI, for example release, import, provider-add,
  /// external-add, or external-loader-update.
  public var kind: String
  public var summary: String?  // human-readable detail (e.g. cookie names being imported)
  /// Daemon's approval deadline. Older daemons omit it.
  public var deadline: Date?
  /// Lifetime of the grant or its material. Provisioning and older daemons omit it.
  public var grantTTLSeconds: Int?
  /// Maximum requests through a proxy grant. Other modes omit it.
  public var grantMaxUses: Int?
  /// Every credential of a request that uses several. `scope` and
  /// `credentialName` then join them for display.
  public var credentials: [CredentialUse]?
  /// What a `task-start` or `task-push` window describes.
  public var task: TaskInfo?
  /// `task-start`: times in seconds the user can choose, longest last. It is
  /// also the preselected one.
  public var taskDurations: [Int]?
  /// `task-start`: the running task that this one ends.
  public var taskReplaces: String?

  public init(
    id: String, scope: String, clientLabel: String?, mode: String,
    sensitive: Bool, credentialName: String,
    allowedGrants: [String], defaultWindowSecs: Int, reuseShared: Bool? = nil,
    kind: String = "release", summary: String? = nil, clientIdentity: String? = nil,
    deadline: Date? = nil, grantTTLSeconds: Int? = nil, grantMaxUses: Int? = nil,
    credentials: [CredentialUse]? = nil, task: TaskInfo? = nil, taskDurations: [Int]? = nil,
    taskReplaces: String? = nil
  ) {
    self.id = id
    self.scope = scope
    self.clientLabel = clientLabel
    self.clientIdentity = clientIdentity
    self.mode = mode
    self.sensitive = sensitive
    self.credentialName = credentialName
    self.allowedGrants = allowedGrants
    self.defaultWindowSecs = defaultWindowSecs
    self.reuseShared = reuseShared
    self.kind = kind
    self.summary = summary
    self.deadline = deadline
    self.grantTTLSeconds = grantTTLSeconds
    self.grantMaxUses = grantMaxUses
    self.credentials = credentials
    self.task = task
    self.taskDurations = taskDurations
    self.taskReplaces = taskReplaces
  }
}

/// Daemon → app push: close the approval with this ID. No decision is accepted.
public struct ApprovalCancelled: Codable, Sendable {
  public var op: String = "approval_cancelled"
  public var id: String
  public var reason: String  // timeout | cancelled

  public init(id: String, reason: String) {
    self.id = id
    self.reason = reason
  }
}

/// App → daemon reply. `grantScope` ∈ once | window.
public struct ApprovalDecision: Codable, Sendable {
  public var op: String = "approval_decision"
  public var id: String
  public var approved: Bool
  public var grantScope: String
  public var windowSecs: Int?
  /// `task-start`: the operations the user left checked.
  public var operations: [String]?
  public init(
    id: String, approved: Bool, grantScope: String = "once", windowSecs: Int? = nil,
    operations: [String]? = nil
  ) {
    self.operations = operations
    self.id = id
    self.approved = approved
    self.grantScope = grantScope
    self.windowSecs = windowSecs
  }
}

public struct HelloOK: Codable, Sendable {
  public var op: String = "hello_ok"
  public var contract: String
  public var server: String
  public var vaultState: String
  /// Optional features of this daemon. Older daemons omit it.
  public var capabilities: [String]?
  public init(
    contract: String = Contract.version, server: String = Contract.serverName,
    vaultState: String, capabilities: [String]? = Contract.daemonCapabilities
  ) {
    self.contract = contract
    self.server = server
    self.vaultState = vaultState
    self.capabilities = capabilities
  }
}

/// State the client observed that affects an `exec` command but is not part of
/// its arguments. The daemon displays it and binds it to cached approvals.
public struct CommandContext: Codable, Sendable, Equatable {
  public static let maxLines = 24
  public static let maxLineLength = 400

  public var details: [String]
  /// Conditions the user should notice, such as a hook that will run.
  public var warnings: [String]
  /// Fingerprint of everything inspected, including parts that are not displayed.
  public var digest: String

  public init(details: [String], warnings: [String], digest: String) {
    self.details = details
    self.warnings = warnings
    self.digest = digest
  }
}

/// A credential asked for by a command that uses several.
public struct CredentialRequest: Codable, Sendable, Equatable {
  public var scope: String
  public var account: String?
  /// Replaces the names stored with the credential.
  public var envNames: [String]?

  public init(scope: String, account: String? = nil, envNames: [String]? = nil) {
    self.scope = scope
    self.account = account
    self.envNames = envNames
  }
}

/// Marks approval summary lines that the App emphasizes.
public let approvalWarningPrefix = "WARNING: "

/// One request per connection. `op` selects the handler; other fields are the
/// union of parameters across ops (only the relevant subset is populated).
public struct RPCRequest: Codable, Sendable {
  public var op: String
  public var scope: String?
  public var mode: String?  // GrantMode raw value
  public var ttl: String?
  public var maxUses: Int?
  public var clientLabel: String?
  public var format: String?  // state format: playwright|netscape|header
  public var command: [String]?  // exec
  public var commandContext: CommandContext?  // exec
  public var commandTarget: CommandTarget?  // exec
  public var inject: String?  // cookiejar|env|header
  public var raw: Bool?  // get --raw
  // management
  public var profile: String?
  public var browser: String?
  public var snapshot: Bool?  // import: freeze cookies instead of live re-read
  public var name: String?
  public var type: String?  // legacy add field; non-cookie values normalize to token
  public var value: String?  // add / update_credential
  public var scopes: [String]?  // add / scope_add / scope_rm: multiple scopes
  public var envNames: [String]?  // add default / exec override: env var name(s) for the token
  public var header: String?  // add: proxy header name (e.g. X-API-Key)
  public var account: String?  // exec/state/grant/get: disambiguate same-scope credentials by name
  /// exec: two or more credentials for one command. Replaces `scope`, `account`,
  /// and `envNames`, so a daemon that does not know this field refuses the request.
  public var credentials: [CredentialRequest]?
  public var credentialSetID: String?
  public var since: String?
  public var verify: Bool?  // audit --verify
  /// audit: return one `auditPage`, newest first, instead of `audit`.
  public var limit: Int?
  public var cursor: String?  // audit: `nextCursor` of the previous page
  public var outcome: String?  // audit page filter: AuditOutcome raw value
  public var grantID: String?  // release
  // policy_set
  public var policyClient: String?
  public var policyMode: String?
  public var window: String?
  // command-backed credential provisioning and acquisition lifecycle
  public var commandSource: CommandCredentialSource?
  public var externalSource: ExternalSecretSource?
  public var externalLoader: ExternalLoaderDraft?
  /// Compare-and-swap revision for editing an existing Secret or Loader.
  public var expectedRevision: String?
  public var acquisitionID: String?
  public var acquisitionMessage: String?
  // MCP only: tasks
  public var task: TaskStart?  // task_start
  public var push: TaskPushStart?  // task_push
  public var pushID: String?  // task_push_result
  public var pullRequest: TaskPullRequestStart?  // task_pull_request
  public var jobID: Int?  // task_checks: read the log of this job

  public init(op: String) { self.op = op }
}

public struct RPCResponse: Codable, Sendable {
  public var ok: Bool
  public var requestID: String
  public var error: SBError?

  // payloads (op-dependent; at most one group populated)
  public var scopes: [ScopeInfo]?
  public var grant: Grant?
  public var stateFile: StateFileResult?
  public var credentials: [CredentialMeta]?
  public var audit: [AuditEvent]?
  public var auditPage: AuditPage?
  public var auditChain: AuditChain?
  public var activeGrants: ActiveGrantList?
  public var status: StatusInfo?
  public var identity: ClientIdentity?
  public var policies: [Policy]?

  // exec material handed back to the CLI (never printed by the CLI):
  public var materialPath: String?
  public var injectEnv: [String: String]?
  public var injectArgs: [String]?

  // proxy grant (mode A):
  public var proxyEndpoint: String?
  public var proxyToken: String?

  // raw (mode D) plaintext output:
  public var rawValue: String?

  // request_scope: the names (never values) of the cookies that were imported.
  public var importedCookies: [String]?
  public var acquisition: AcquisitionInfo?
  /// App-only, freshly authenticated External Secret definition used for edit.
  /// Contains configuration and an exact Loader binding, but never Loader code
  /// or loaded plaintext.
  public var externalSource: ExternalSecretSource?
  public var externalLoader: ExternalLoaderDefinition?
  public var externalLoaders: [ExternalLoaderMeta]?
  public var externalRecordRevision: String?
  public var panic: PanicResult?
  /// Tasks: the task, with the push that the request was about.
  public var task: TaskInfo?
  public var taskExpiresAt: Date?
  public var taskLimits: [UseLimit]?
  public var pushTicket: TaskPushTicket?
  public var taskReport: TaskReport?
  /// `task_start`: operations that were requested but not allowed.
  public var taskDeclined: [String]?

  public var message: String?  // human-friendly note for management ops
  /// Problems that did not stop the operation, such as a failed audit write.
  public var warnings: [String]?

  public init(ok: Bool, requestID: String) {
    self.ok = ok
    self.requestID = requestID
  }

  public static func failure(_ error: SBError, requestID: String) -> RPCResponse {
    var r = RPCResponse(ok: false, requestID: requestID)
    r.error = error
    return r
  }
}

public struct PanicResult: Codable, Sendable {
  /// Number of grant records revoked, including proxy grant records.
  public var revokedGrants: Int
  /// Number of active proxy material records discarded.
  public var revokedProxyGrants: Int
  public var cancelledAcquisitions: Int
  public var clearedExternalSecrets: Int

  public init(
    revokedGrants: Int, revokedProxyGrants: Int, cancelledAcquisitions: Int,
    clearedExternalSecrets: Int
  ) {
    self.revokedGrants = revokedGrants
    self.revokedProxyGrants = revokedProxyGrants
    self.cancelledAcquisitions = cancelledAcquisitions
    self.clearedExternalSecrets = clearedExternalSecrets
  }
}
