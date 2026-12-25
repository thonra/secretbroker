import Foundation

/// String error codes shared by CLI (exit codes), MCP (isError), and proxy (HTTP status).
/// See interface-contract.md §3.
public enum SBErrorCode: String, Codable, Sendable {
  case ok = "OK"
  case approvalDenied = "APPROVAL_DENIED"
  case approvalTimeout = "APPROVAL_TIMEOUT"
  case scopeNotFound = "SCOPE_NOT_FOUND"
  case credentialExpired = "CREDENTIAL_EXPIRED"
  case policyForbidden = "POLICY_FORBIDDEN"
  case daemonUnavailable = "DAEMON_UNAVAILABLE"
  case vaultLocked = "VAULT_LOCKED"
  case invalidArgs = "INVALID_ARGS"
  case usesExhausted = "USES_EXHAUSTED"
  case biometryFailed = "BIOMETRY_FAILED"
  case `internal` = "INTERNAL"

  public var exitCode: Int32 {
    switch self {
    case .ok: return 0
    case .approvalDenied: return 10
    case .approvalTimeout: return 11
    case .scopeNotFound: return 12
    case .credentialExpired: return 13
    case .policyForbidden: return 14
    case .daemonUnavailable: return 15
    case .vaultLocked: return 16
    case .invalidArgs: return 17
    case .usesExhausted: return 18
    case .biometryFailed: return 19
    case .internal: return 20
    }
  }
}

public struct SBError: Error, Codable, Sendable {
  public let code: SBErrorCode
  public let message: String
  public var detail: [String: String]?
  public var requestID: String?

  public init(
    _ code: SBErrorCode, _ message: String,
    detail: [String: String]? = nil, requestID: String? = nil
  ) {
    self.code = code
    self.message = message
    self.detail = detail
    self.requestID = requestID
  }
}

/// Known reasons the daemon cannot start. The daemon names one in its log and
/// the app turns it into an explanation and a next step.
public enum StartupFailure: String, CaseIterable, Sendable {
  case vault
  case externalSecrets = "external-secrets"
  case policies
  case auditLog = "audit-log"
  case keychain
  case anotherInstance = "another-instance"
}
