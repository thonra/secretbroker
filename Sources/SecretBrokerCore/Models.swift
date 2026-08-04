import Foundation

public enum CredentialType: String, Codable, Sendable {
  case cookieSet = "cookie-set"
  case token
  case apiKey = "api-key"
}

public enum GrantMode: String, Codable, Sendable {
  case exec, state, proxy, raw
}

public enum PolicyMode: String, Codable, Sendable {
  case eachTime = "each-time"
  case session, window, auto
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
  /// Env var names to inject the token as in `exec` (e.g. ["OPENAI_API_KEY"],
  /// or several if different tools read different names). The generic
  /// `SECRETBROKER_TOKEN` is always set in addition.
  public var injectEnv: [String]?
  /// Header name to inject the token under in the proxy. nil → `Authorization:
  /// Bearer <token>`; set (e.g. "X-API-Key") → `<name>: <token>` (raw, no Bearer).
  public var injectHeader: String?

  public init(
    id: String, name: String, type: CredentialType, scopes: [String],
    source: String, sensitive: Bool, createdAt: Date,
    expiresAt: Date? = nil, lastUsedAt: Date? = nil,
    cookies: [Cookie] = [], tokenValue: String? = nil,
    live: LiveCookieSource? = nil,
    injectEnv: [String]? = nil, injectHeader: String? = nil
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
  }

  public var maskedPreview: String {
    if let live { return "🔄 Live \(live.browser):\(live.profile)" }
    switch type {
    case .cookieSet:
      let first = cookies.first
      let name = first?.name ?? "?"
      let tail = String((first?.value ?? "").suffix(4))
      let extra = max(0, cookies.count - 1)
      return "\(name)=••••\(tail)" + (extra > 0 ? " (+\(extra) cookies)" : "")
    case .token, .apiKey:
      let tail = String((tokenValue ?? "").suffix(4))
      return "••••\(tail)"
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
  public init(scope: String, type: CredentialType, sensitive: Bool, expired: Bool) {
    self.scope = scope
    self.type = type
    self.sensitive = sensitive
    self.expired = expired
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

public struct ClientIdentity: Codable, Sendable {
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

  public init(
    declaredLabel: String?, uid: Int, pid: Int,
    exePath: String, codeSignature: String, trusted: Bool? = nil,
    codeIdentifier: String? = nil, sessionID: String?
  ) {
    self.declaredLabel = declaredLabel
    self.uid = uid
    self.pid = pid
    self.exePath = exePath
    self.codeSignature = codeSignature
    self.trusted = trusted
    self.codeIdentifier = codeIdentifier
    self.sessionID = sessionID
  }
}

public struct Policy: Codable, Sendable {
  public var scope: String
  public var clientLabel: String  // "*" or a specific label
  public var mode: PolicyMode
  public var window: Int?  // seconds, only for .window
  public var defaultTTL: Int  // seconds
  public var defaultMaxUses: Int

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
  public var hash: String

  public init(
    ts: Date, requestID: String, client: ClientIdentity, scope: String,
    mode: String, decision: String, issuedVia: String?, grantID: String?,
    credentialSetID: String?, rawExposure: Bool, result: String,
    prevHash: String, hash: String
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
  }
}

public struct StatusInfo: Codable, Sendable {
  public var server: String
  public var contract: String
  public var vaultState: String
  public var credentialCount: Int
  public var activeGrants: Int
  public init(
    server: String, contract: String, vaultState: String,
    credentialCount: Int, activeGrants: Int
  ) {
    self.server = server
    self.contract = contract
    self.vaultState = vaultState
    self.credentialCount = credentialCount
    self.activeGrants = activeGrants
  }
}
