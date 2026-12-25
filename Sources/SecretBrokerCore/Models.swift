import Foundation

public enum CredentialType: String, Codable, Sendable {
  case cookieSet = "cookie-set"
  /// Canonical wire value for any non-cookie secret. Older `api-key` values
  /// decode here so existing vaults remain readable without preserving a
  /// behaviorally meaningless distinction in the model.
  case token

  public init(from decoder: Decoder) throws {
    let container = try decoder.singleValueContainer()
    let value = try container.decode(String.self)
    switch value {
    case Self.cookieSet.rawValue:
      self = .cookieSet
    case Self.token.rawValue, "api-key", "secret":
      self = .token
    default:
      throw DecodingError.dataCorruptedError(
        in: container,
        debugDescription: "unsupported credential type '\(value)'")
    }
  }

  public func encode(to encoder: Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(rawValue)
  }
}

public enum GrantMode: String, Codable, Sendable {
  case exec, state, proxy, raw
}

public enum PolicyMode: String, Codable, Sendable {
  case eachTime = "each-time"
  case window
  /// Offered by earlier versions. They remain only so that saved policies stay
  /// readable, and `Policy.current` turns them into `eachTime`.
  case session, auto

  /// The modes that a policy can be set to.
  public static let offered: [PolicyMode] = [.eachTime, .window]

  public init(setting value: String) throws {
    guard let mode = PolicyMode(rawValue: value) else {
      throw SBError(.invalidArgs, "invalid policy mode '\(sanitizedDisplay(value))'")
    }
    guard Self.offered.contains(mode) else {
      throw SBError(
        .invalidArgs,
        "policy mode '\(value)' is no longer available. Use \(Self.replacementAdvice)")
    }
    self = mode
  }

  public static let replacementAdvice =
    "--mode each-time to ask every time, or --mode window --window 5m to reuse an approval "
    + "for a limited time."
}

/// One executable invocation in a command-backed credential recipe. Commands
/// are stored as argv and never implicitly passed through a shell. A user may
/// explicitly choose `/bin/zsh -lc ...` when shell behavior is required.
public struct CommandStep: Codable, Sendable, Equatable {
  public var executable: String
  public var arguments: [String]
  /// Daemon-computed executable hash stored after provider registration.
  /// Caller-supplied values are ignored while registering a new provider.
  public var executableSHA256: String?

  public init(
    executable: String, arguments: [String] = [], executableSHA256: String? = nil
  ) {
    self.executable = executable
    self.arguments = arguments
    self.executableSHA256 = executableSHA256
  }
}

/// A user-owned recipe that obtains a secret on demand.
///
/// `capture` is the non-interactive credential command. If it fails,
/// `interactive` sign-in commands run in a visible Terminal session and
/// `capture` is tried again. When `parse` is present it receives capture stdout
/// on stdin and must emit only the final credential. The resulting plaintext is
/// request-scoped for `exec`, grant-scoped for `proxy`, and is never persisted.
public struct CommandCredentialSource: Codable, Sendable, Equatable {
  public var capture: CommandStep
  public var interactive: [CommandStep]
  public var parse: CommandStep?
  public var workingDirectory: String?
  public var timeoutSeconds: Int

  public init(
    capture: CommandStep, interactive: [CommandStep] = [],
    parse: CommandStep? = nil, workingDirectory: String? = nil,
    timeoutSeconds: Int = 600
  ) {
    self.capture = capture
    self.interactive = interactive
    self.parse = parse
    self.workingDirectory = workingDirectory
    self.timeoutSeconds = timeoutSeconds
  }
}

/// User code managed by SecretBroker and materialized into an owner-only
/// temporary file only while its loader is running.
public struct ManagedLoaderSource: Codable, Sendable, Equatable {
  public var language: String
  public var fileExtension: String
  public var contents: String

  public init(language: String, fileExtension: String, contents: String) {
    self.language = language
    self.fileExtension = fileExtension
    self.contents = contents
  }
}

/// A non-executable file whose content is part of an approved loader, such as
/// a script, JAR, or explicit classpath artifact. The daemon computes and stores
/// the hash while registering the source; caller-supplied hashes are ignored.
public struct ExternalArtifactBinding: Codable, Sendable, Equatable {
  public var path: String
  public var sha256: String?

  public init(path: String, sha256: String? = nil) {
    self.path = path
    self.sha256 = sha256
  }
}

/// A language-neutral loader invocation. Language choices in the App are only
/// presets that populate this process model. `{source}` is replaced with the
/// temporary managed-source path immediately before launch.
public struct ExternalLoaderProgram: Codable, Sendable, Equatable {
  public var command: CommandStep
  public var managedSource: ManagedLoaderSource?
  public var artifacts: [ExternalArtifactBinding]
  public var workingDirectory: String?
  public var timeoutSeconds: Int

  public init(
    command: CommandStep, managedSource: ManagedLoaderSource? = nil,
    artifacts: [ExternalArtifactBinding] = [], workingDirectory: String? = nil,
    timeoutSeconds: Int = 60
  ) {
    self.command = command
    self.managedSource = managedSource
    self.artifacts = artifacts
    self.workingDirectory = workingDirectory
    self.timeoutSeconds = timeoutSeconds
  }
}

/// A reusable, user-approved loader definition. The revision changes whenever
/// executable code, bound artifacts, or the default parse step changes.
public struct ExternalLoaderDraft: Codable, Sendable, Equatable {
  public var name: String
  public var program: ExternalLoaderProgram
  public var defaultParse: CommandStep?

  public init(
    name: String, program: ExternalLoaderProgram, defaultParse: CommandStep? = nil
  ) {
    self.name = name
    self.program = program
    self.defaultParse = defaultParse
  }
}

/// Daemon-owned persisted form of an approved Loader draft.
public struct ExternalLoaderDefinition: Codable, Sendable, Equatable {
  public var id: String
  public var revision: String
  public var name: String
  public var program: ExternalLoaderProgram
  public var defaultParse: CommandStep?
  public var createdAt: Date
  public var updatedAt: Date

  public init(
    id: String, revision: String, name: String,
    program: ExternalLoaderProgram, defaultParse: CommandStep? = nil,
    createdAt: Date, updatedAt: Date
  ) {
    self.id = id
    self.revision = revision
    self.name = name
    self.program = program
    self.defaultParse = defaultParse
    self.createdAt = createdAt
    self.updatedAt = updatedAt
  }
}

/// Exact loader revision approved for an External Secret. Resolution fails
/// closed instead of silently following a newer loader revision.
public struct ExternalLoaderBinding: Codable, Sendable, Equatable {
  public var loaderID: String
  public var approvedRevision: String

  public init(loaderID: String, approvedRevision: String) {
    self.loaderID = loaderID
    self.approvedRevision = approvedRevision
  }
}

public enum ExternalParseMode: String, Codable, Sendable {
  case loaderDefault = "loader-default"
  case none
  case custom
}

/// Non-secret loader metadata exposed to the management App. Executable code
/// and parse definitions are returned only by the authenticated get operation.
public struct ExternalLoaderMeta: Codable, Sendable, Equatable {
  public var id: String
  public var revision: String
  public var name: String
  public var createdAt: Date
  public var updatedAt: Date
  public var dependentCount: Int

  public init(from loader: ExternalLoaderDefinition, dependentCount: Int) {
    self.id = loader.id
    self.revision = loader.revision
    self.name = loader.name
    self.createdAt = loader.createdAt
    self.updatedAt = loader.updatedAt
    self.dependentCount = dependentCount
  }
}

public struct ExternalRefreshPolicy: Codable, Sendable, Equatable {
  public var loadOnStart: Bool
  public var loadOnDemand: Bool
  public var intervalSeconds: Int?
  public var maxStalenessSeconds: Int

  public init(
    loadOnStart: Bool = true, loadOnDemand: Bool = true,
    intervalSeconds: Int? = nil, maxStalenessSeconds: Int = 0
  ) {
    self.loadOnStart = loadOnStart
    self.loadOnDemand = loadOnDemand
    self.intervalSeconds = intervalSeconds
    self.maxStalenessSeconds = maxStalenessSeconds
  }
}

/// Persisted definition for a long-lived secret whose source of truth remains
/// outside SecretBroker. Only this configuration is stored; loaded plaintext is
/// owned by the daemon's in-memory ExternalSecretManager.
public struct ExternalSecretSource: Codable, Sendable, Equatable {
  public var provider: String
  public var reference: String
  public var configuration: [String: String]
  public var loader: ExternalLoaderBinding
  public var parseMode: ExternalParseMode
  /// Present only when `parseMode` is `custom`.
  public var parse: CommandStep?
  public var refresh: ExternalRefreshPolicy

  public init(
    provider: String, reference: String, configuration: [String: String] = [:],
    loader: ExternalLoaderBinding,
    parseMode: ExternalParseMode = .loaderDefault, parse: CommandStep? = nil,
    refresh: ExternalRefreshPolicy = ExternalRefreshPolicy()
  ) {
    self.provider = provider
    self.reference = reference
    self.configuration = configuration
    self.loader = loader
    self.parseMode = parseMode
    self.parse = parse
    self.refresh = refresh
  }
}

/// Encrypted-at-rest configuration record kept in the separate external-source
/// registry. It deliberately has no field capable of storing loaded plaintext.
public struct ExternalSecretRecord: Codable, Sendable, Equatable {
  public var id: String
  public var revision: String
  public var name: String
  public var scopes: [String]
  public var createdAt: Date
  public var lastUsedAt: Date?
  public var injectEnv: [String]?
  public var injectHeader: String?
  public var source: ExternalSecretSource

  public init(
    id: String, revision: String, name: String, scopes: [String],
    createdAt: Date, lastUsedAt: Date? = nil, injectEnv: [String]? = nil,
    injectHeader: String? = nil, source: ExternalSecretSource
  ) {
    self.id = id
    self.revision = revision
    self.name = name
    self.scopes = scopes
    self.createdAt = createdAt
    self.lastUsedAt = lastUsedAt
    self.injectEnv = injectEnv
    self.injectHeader = injectHeader
    self.source = source
  }
}

public enum ExternalSecretState: String, Codable, Sendable {
  case notLoaded = "not-loaded"
  case loading
  case ready
  case stale
  case authenticationRequired = "authentication-required"
  case unavailable
}

/// Non-secret runtime state exposed to the App and discovery clients.
public struct ExternalSecretRuntimeInfo: Codable, Sendable {
  public var state: ExternalSecretState
  public var lastAttemptAt: Date?
  public var lastRefreshedAt: Date?
  public var nextRefreshAt: Date?
  public var staleUntil: Date?
  public var message: String?

  public init(
    state: ExternalSecretState, lastAttemptAt: Date? = nil,
    lastRefreshedAt: Date? = nil, nextRefreshAt: Date? = nil,
    staleUntil: Date? = nil, message: String? = nil
  ) {
    self.state = state
    self.lastAttemptAt = lastAttemptAt
    self.lastRefreshedAt = lastRefreshedAt
    self.nextRefreshAt = nextRefreshAt
    self.staleUntil = staleUntil
    self.message = message
  }
}

/// A command step after the daemon has resolved the executable to a canonical
/// absolute path and bound it to its current content hash.
public struct ResolvedCommandStep: Codable, Sendable, Equatable {
  public var executable: String
  public var arguments: [String]
  public var executableSHA256: String

  public init(executable: String, arguments: [String], executableSHA256: String) {
    self.executable = executable
    self.arguments = arguments
    self.executableSHA256 = executableSHA256
  }
}

public struct ResolvedExternalArtifact: Codable, Sendable, Equatable {
  public var path: String
  public var sha256: String

  public init(path: String, sha256: String) {
    self.path = path
    self.sha256 = sha256
  }
}

public struct ResolvedExternalLoaderProgram: Codable, Sendable, Equatable {
  public var command: ResolvedCommandStep
  public var managedSource: ManagedLoaderSource?
  public var managedSourceSHA256: String?
  public var artifacts: [ResolvedExternalArtifact]
  public var workingDirectory: String?
  public var timeoutSeconds: Int

  public init(
    command: ResolvedCommandStep, managedSource: ManagedLoaderSource? = nil,
    managedSourceSHA256: String? = nil,
    artifacts: [ResolvedExternalArtifact] = [], workingDirectory: String? = nil,
    timeoutSeconds: Int
  ) {
    self.command = command
    self.managedSource = managedSource
    self.managedSourceSHA256 = managedSourceSHA256
    self.artifacts = artifacts
    self.workingDirectory = workingDirectory
    self.timeoutSeconds = timeoutSeconds
  }
}

public struct ExternalProviderSessionRecipe: Codable, Sendable {
  public var acquisitionID: String
  public var program: ResolvedExternalLoaderProgram
  public var environment: [String: String]
  public var deadline: Date

  public init(
    acquisitionID: String, program: ResolvedExternalLoaderProgram,
    environment: [String: String], deadline: Date
  ) {
    self.acquisitionID = acquisitionID
    self.program = program
    self.environment = environment
    self.deadline = deadline
  }
}

public struct ProviderSessionRecipe: Codable, Sendable {
  public var acquisitionID: String
  public var interactive: [ResolvedCommandStep]
  public var capture: ResolvedCommandStep
  public var parse: ResolvedCommandStep?
  public var workingDirectory: String?
  public var deadline: Date

  public init(
    acquisitionID: String, interactive: [ResolvedCommandStep],
    capture: ResolvedCommandStep, parse: ResolvedCommandStep? = nil,
    workingDirectory: String?, deadline: Date
  ) {
    self.acquisitionID = acquisitionID
    self.interactive = interactive
    self.capture = capture
    self.parse = parse
    self.workingDirectory = workingDirectory
    self.deadline = deadline
  }
}

/// A live browser cookie source: instead of snapshotting cookies at import time,
/// the credential stores this reference and the daemon re-reads + re-decrypts the
/// current cookies from the browser at each request.
public struct LiveCookieSource: Codable, Sendable {
  public var browser: String  // Browser raw value
  public var profile: String
  public init(browser: String, profile: String) {
    self.browser = browser
    self.profile = profile
  }
}

public struct Cookie: Codable, Sendable {
  public var host: String
  public var name: String
  public var value: String  // decrypted; never logged, only written to 0600 material.
  public var path: String
  public var expiresUnix: Double?  // nil = session cookie
  public var secure: Bool
  public var httpOnly: Bool
  public var sameSite: String?

  public init(
    host: String, name: String, value: String, path: String,
    expiresUnix: Double?, secure: Bool, httpOnly: Bool, sameSite: String?
  ) {
    self.host = host
    self.name = name
    self.value = value
    self.path = path
    self.expiresUnix = expiresUnix
    self.secure = secure
    self.httpOnly = httpOnly
    self.sameSite = sameSite
  }

  public var isExpired: Bool {
    guard let e = expiresUnix else { return false }
    return e <= Date().timeIntervalSince1970
  }
}

/// Stored credential bundle. `cookies`/`tokenValue` hold secrets and must never
/// leave the daemon except as material files or (mode raw) explicit output.
public struct CredentialSet: Codable, Sendable {
  public var id: String
  public var name: String
  public var type: CredentialType
  public var scopes: [String]
  public var source: String
  public var sensitive: Bool
  public var createdAt: Date
  public var expiresAt: Date?
  public var lastUsedAt: Date?
  public var cookies: [Cookie]
  public var tokenValue: String?
  /// When set, this is a live browser source: `cookies` is ignored and fresh
  /// cookies are read from the browser at request time.
  public var live: LiveCookieSource?
  /// Env var names to inject the secret as in `exec` (e.g. ["OPENAI_API_KEY"],
  /// or several if different tools read different names). The generic
  /// `SECRETBROKER_TOKEN` is always set in addition.
  public var injectEnv: [String]?
  /// Header name to inject the secret under in the proxy. nil → `Authorization:
  /// Bearer <secret>`; set (e.g. "X-API-Key") → `<name>: <secret>` (raw, no Bearer).
  public var injectHeader: String?
  /// Optional on-demand secret source. Kept optional so existing encrypted vault
  /// blobs remain backward compatible.
  public var commandSource: CommandCredentialSource?

  public init(
    id: String, name: String, type: CredentialType, scopes: [String],
    source: String, sensitive: Bool, createdAt: Date,
    expiresAt: Date? = nil, lastUsedAt: Date? = nil,
    cookies: [Cookie] = [], tokenValue: String? = nil,
    live: LiveCookieSource? = nil,
    injectEnv: [String]? = nil, injectHeader: String? = nil,
    commandSource: CommandCredentialSource? = nil
  ) {
    self.id = id
    self.name = name
    self.type = type
    self.scopes = scopes
    self.source = source
    self.sensitive = sensitive
    self.createdAt = createdAt
    self.expiresAt = expiresAt
    self.lastUsedAt = lastUsedAt
    self.cookies = cookies
    self.tokenValue = tokenValue
    self.live = live
    self.injectEnv = injectEnv
    self.injectHeader = injectHeader
    self.commandSource = commandSource
  }

  /// The last four characters, or nothing when they would be the whole value.
  private static func maskedTail(_ value: String?) -> String {
    guard let value, value.count > 4 else { return "" }
    return String(value.suffix(4))
  }

  public var maskedPreview: String {
    if commandSource != nil { return "⌘ On demand" }
    if let live { return "🔄 Live \(live.browser):\(live.profile)" }
    switch type {
    case .cookieSet:
      let first = cookies.first
      let name = first?.name ?? "?"
      let tail = Self.maskedTail(first?.value)
      let extra = max(0, cookies.count - 1)
      return "\(name)=••••\(tail)" + (extra > 0 ? " (+\(extra) cookies)" : "")
    case .token:
      return "••••\(Self.maskedTail(tokenValue))"
    }
  }
}

/// Public listing view — no secret material.
public struct CredentialMeta: Codable, Sendable {
  public var id: String
  public var name: String
  public var type: CredentialType
  public var scopes: [String]
  public var source: String
  public var sensitive: Bool
  public var createdAt: Date
  public var expiresAt: Date?
  public var lastUsedAt: Date?
  public var maskedPreview: String
  public var live: Bool
  public var injectEnv: [String]?
  public var injectHeader: String?
  public var commandProvider: Bool?
  public var mayRequireInteraction: Bool?
  public var sourceKind: String?
  public var externalSecret: Bool?
  public var externalRuntime: ExternalSecretRuntimeInfo?

  public init(from cs: CredentialSet) {
    id = cs.id
    name = cs.name
    type = cs.type
    scopes = cs.scopes
    source = cs.source
    sensitive = cs.sensitive
    createdAt = cs.createdAt
    expiresAt = cs.expiresAt
    lastUsedAt = cs.lastUsedAt
    maskedPreview = cs.maskedPreview
    live = cs.live != nil
    injectEnv = cs.injectEnv
    injectHeader = cs.injectHeader
    commandProvider = cs.commandSource != nil
    mayRequireInteraction = cs.commandSource.map { !$0.interactive.isEmpty }
    sourceKind = cs.commandSource != nil ? "on-demand" : (cs.live != nil ? "browser" : "local")
    externalSecret = false
    externalRuntime = nil
  }

  public init(from external: ExternalSecretRecord, runtime: ExternalSecretRuntimeInfo) {
    id = external.id
    name = external.name
    type = .token
    scopes = external.scopes
    source = external.source.provider
    sensitive = true
    createdAt = external.createdAt
    expiresAt = nil
    lastUsedAt = external.lastUsedAt
    maskedPreview = Self.externalPreview(runtime.state)
    live = false
    injectEnv = external.injectEnv
    injectHeader = external.injectHeader
    commandProvider = false
    mayRequireInteraction = true
    sourceKind = "external"
    externalSecret = true
    externalRuntime = runtime
  }

  private static func externalPreview(_ state: ExternalSecretState) -> String {
    switch state {
    case .notLoaded: return "Not loaded"
    case .loading: return "Loading…"
    case .ready: return "Ready"
    case .stale: return "Stale"
    case .authenticationRequired: return "Authentication required"
    case .unavailable: return "Unavailable"
    }
  }
}

public struct Grant: Codable, Sendable {
  public var grantID: String
  public var scope: String
  public var mode: String
  public var credentialSetID: String
  public var expiresAt: Date
  public var maxUses: Int
  public var usesRemaining: Int
  public var issuedVia: String

  public init(
    grantID: String, scope: String, mode: String, credentialSetID: String,
    expiresAt: Date, maxUses: Int, usesRemaining: Int, issuedVia: String
  ) {
    self.grantID = grantID
    self.scope = scope
    self.mode = mode
    self.credentialSetID = credentialSetID
    self.expiresAt = expiresAt
    self.maxUses = maxUses
    self.usesRemaining = usesRemaining
    self.issuedVia = issuedVia
  }
}

public struct ScopeInfo: Codable, Sendable {
  public var scope: String
  public var type: CredentialType
  public var sensitive: Bool
  public var expired: Bool
  public var sourceKind: String?
  public var mayRequireInteraction: Bool?
  public var availability: ExternalSecretState?
  public init(
    scope: String, type: CredentialType, sensitive: Bool, expired: Bool,
    sourceKind: String? = nil, mayRequireInteraction: Bool? = nil,
    availability: ExternalSecretState? = nil
  ) {
    self.scope = scope
    self.type = type
    self.sensitive = sensitive
    self.expired = expired
    self.sourceKind = sourceKind
    self.mayRequireInteraction = mayRequireInteraction
    self.availability = availability
  }
}

public enum AcquisitionState: String, Codable, Sendable {
  case capturing
  case awaitingTerminal = "awaiting-terminal"
  case interactive
  case ready
  case failed
  case cancelled
  case timedOut = "timed-out"

  public var isTerminal: Bool {
    switch self {
    case .ready, .failed, .cancelled, .timedOut: return true
    default: return false
    }
  }
}

/// Public, non-secret view of an on-demand credential acquisition.
public struct AcquisitionInfo: Codable, Sendable {
  public var id: String
  public var state: AcquisitionState
  public var credentialName: String
  public var mayRequireInteraction: Bool
  public var createdAt: Date
  public var deadline: Date
  public var message: String?
  public var sourceKind: String?

  public init(
    id: String, state: AcquisitionState, credentialName: String,
    mayRequireInteraction: Bool, createdAt: Date, deadline: Date,
    message: String? = nil, sourceKind: String? = nil
  ) {
    self.id = id
    self.state = state
    self.credentialName = credentialName
    self.mayRequireInteraction = mayRequireInteraction
    self.createdAt = createdAt
    self.deadline = deadline
    self.message = message
    self.sourceKind = sourceKind
  }
}

public struct StateFileResult: Codable, Sendable {
  public var path: String
  public var format: String
  public var scope: String
  public var grantID: String
  public var expiresAt: Date
  public init(path: String, format: String, scope: String, grantID: String, expiresAt: Date) {
    self.path = path
    self.format = format
    self.scope = scope
    self.grantID = grantID
    self.expiresAt = expiresAt
  }
}

public enum ClientRole: String, Codable, Sendable {
  case app
  case cli
  case mcp
  case other
}

public struct ClientIdentity: Codable, Sendable, Equatable {
  public var declaredLabel: String?
  public var uid: Int
  public var pid: Int
  public var exePath: String
  public var codeSignature: String
  /// True only after the daemon validated an anchored code requirement for the
  /// peer. Debug-only unsigned test clients are also marked trusted explicitly.
  public var trusted: Bool?
  /// Code identifier obtained from the validated signature, never from the
  /// caller's hello payload.
  public var codeIdentifier: String?
  public var sessionID: String?
  /// Role derived from the daemon-validated code identity, never from hello.
  public var role: ClientRole?
  /// Optional protocol features declared by the client during the handshake.
  /// The daemon uses this to avoid returning asynchronous responses to older
  /// clients that do not know how to complete them.
  public var capabilities: [String]?

  public init(
    declaredLabel: String?, uid: Int, pid: Int,
    exePath: String, codeSignature: String, trusted: Bool? = nil,
    codeIdentifier: String? = nil, sessionID: String?, role: ClientRole? = nil,
    capabilities: [String]? = nil
  ) {
    self.declaredLabel = declaredLabel
    self.uid = uid
    self.pid = pid
    self.exePath = exePath
    self.codeSignature = codeSignature
    self.trusted = trusted
    self.codeIdentifier = codeIdentifier
    self.sessionID = sessionID
    self.role = role
    self.capabilities = capabilities
  }
}

public struct Policy: Codable, Sendable, Equatable {
  public var scope: String
  public var clientLabel: String  // "*" or a specific label
  public var mode: PolicyMode
  public var window: Int?  // seconds, only for .window
  public var defaultTTL: Int  // seconds
  public var defaultMaxUses: Int
  /// The mode an earlier version saved, when this version asks every time
  /// instead. It only informs the user, and setting the policy again removes it.
  public var replacedMode: PolicyMode?

  public init(
    scope: String, clientLabel: String, mode: PolicyMode,
    window: Int? = nil, defaultTTL: Int = 300, defaultMaxUses: Int = 1
  ) {
    self.scope = scope
    self.clientLabel = clientLabel
    self.mode = mode
    self.window = window
    self.defaultTTL = defaultTTL
    self.defaultMaxUses = defaultMaxUses
  }
}

public struct AuditEvent: Codable, Sendable {
  public var ts: Date
  public var requestID: String
  public var client: ClientIdentity
  public var scope: String
  public var mode: String
  public var decision: String
  public var issuedVia: String?
  public var grantID: String?
  public var credentialSetID: String?
  public var rawExposure: Bool
  public var result: String
  public var prevHash: String
  /// Covers every field above, exactly as in versions without `detail`.
  public var hash: String
  /// `AuditDetails` as JSON text. Text, because re-encoding a decoded value
  /// would drop fields added by a later version and break verification.
  public var detail: String?
  /// Links `detail` to this event and to the previous event with details.
  public var detailHash: String?

  public init(
    ts: Date, requestID: String, client: ClientIdentity, scope: String,
    mode: String, decision: String, issuedVia: String?, grantID: String?,
    credentialSetID: String?, rawExposure: Bool, result: String,
    prevHash: String, hash: String, detail: String? = nil, detailHash: String? = nil
  ) {
    self.ts = ts
    self.requestID = requestID
    self.client = client
    self.scope = scope
    self.mode = mode
    self.decision = decision
    self.issuedVia = issuedVia
    self.grantID = grantID
    self.credentialSetID = credentialSetID
    self.rawExposure = rawExposure
    self.result = result
    self.prevHash = prevHash
    self.hash = hash
    self.detail = detail
    self.detailHash = detailHash
  }
}

public struct StatusInfo: Codable, Sendable {
  public var server: String
  public var contract: String
  public var vaultState: String
  public var credentialCount: Int
  public var activeGrants: Int
  public var activeAcquisitions: Int?
  /// Interrupted audit chains and lost records. Absent when there are none.
  public var auditNotices: [String]?
  public init(
    server: String, contract: String, vaultState: String,
    credentialCount: Int, activeGrants: Int, activeAcquisitions: Int? = nil
  ) {
    self.server = server
    self.contract = contract
    self.vaultState = vaultState
    self.credentialCount = credentialCount
    self.activeGrants = activeGrants
    self.activeAcquisitions = activeAcquisitions
  }
}
