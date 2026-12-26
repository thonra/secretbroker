import Foundation
import SecretBrokerCore
import SecretBrokerVault

/// Resolves cached and interactive approvals while the broker owns state.
final class Approval {
  struct Decision {
    let issuedVia: String
    let outcome: String
    /// The remembered approval this decision created or reused.
    var approvalID: String?
    var reused = false
    static func approved(_ via: String) -> Decision { .init(issuedVia: via, outcome: "approved") }
    static let denied = Decision(issuedVia: "each-time", outcome: "denied")
    static let timeout = Decision(issuedVia: "each-time", outcome: "timeout")
  }

  enum AppRequirement: Equatable {
    case none, commandProvider, externalSecret, externalLoader
    /// A connected App of any version.
    case app
    /// A connected App that can present management changes.
    case management
    /// A connected App that lists every credential of one request.
    case multipleCredentials(commandProvider: Bool, externalSecret: Bool)
    /// A connected App that shows what a task may do. Nothing stands in for it.
    case task
    /// The same for a task that does more than push.
    case taskOperations

    var capabilities: Set<String> {
      switch self {
      case .none, .app: return []
      case .management: return [Contract.managementApprovalCapability]
      case .commandProvider: return [Contract.commandProviderCapability]
      case .externalSecret:
        return [Contract.externalSecretCapability, Contract.externalLoaderLibraryCapability]
      case .externalLoader: return [Contract.externalLoaderLibraryCapability]
      case .task: return [Contract.taskApprovalCapability]
      case .taskOperations:
        return [Contract.taskApprovalCapability, Contract.taskPullRequestCapability]
      case .multipleCredentials(let commandProvider, let externalSecret):
        return Set([Contract.multipleCredentialsCapability])
          .union(commandProvider ? AppRequirement.commandProvider.capabilities : [])
          .union(externalSecret ? AppRequirement.externalSecret.capabilities : [])
      }
    }

    /// Debug builds may stand in for the App in isolated tests.
    var allowsHeadless: Bool {
      switch self {
      case .none: return true
      case .app, .management: return Contract.devApprove
      case .commandProvider, .externalSecret, .externalLoader, .task, .taskOperations: return false
      case .multipleCredentials(let commandProvider, let externalSecret):
        return Contract.devApprove && !commandProvider && !externalSecret
      }
    }

    var error: SBError {
      if self == .app || self == .management {
        return SBError(
          .policyForbidden,
          "this change needs approval in the SecretBroker app; open or update the app and retry")
      }
      let subject: String
      switch self {
      case .multipleCredentials:
        return SBError(
          .policyForbidden,
          "a command with several credentials needs approval in the current SecretBroker app; "
            + "open or update the app and retry. The command was not run.")
      case .task, .taskOperations:
        return SBError(
          .policyForbidden,
          "a task needs approval in the current SecretBroker app; ask the user to open or "
            + "update the app and retry. The user was not asked. Single operations still work.")
      case .none, .app, .management: subject = "this operation"
      case .commandProvider: subject = "command providers"
      case .externalSecret: subject = "external secrets"
      case .externalLoader: subject = "external loaders"
      }
      return SBError(.policyForbidden, "\(subject) require an updated SecretBroker app")
    }
  }

  /// An approval that lets an identical request proceed without asking.
  struct Remembered {
    let id: String
    let scope: String
    let mode: String
    let client: ClientIdentity
    let credentialName: String
    /// Nil when `credentials` lists several.
    let credentialID: String?
    let operation: String
    let issuedVia: String
    let startedAt: Date
    let expiresAt: Date
    var credentials: [CredentialUse]?
  }

  private struct WindowKey: Hashable {
    let scope: String
    let identity: String
    let mode: String
    let credentialFingerprint: String
    let requestFingerprint: String
  }

  private var windows: [WindowKey: Remembered] = [:]
  private let registry: ApproverRegistry

  init(registry: ApproverRegistry) { self.registry = registry }

  func needsApp(_ requirement: AppRequirement) throws {
    guard let approver = registry.active(),
      requirement.capabilities.isSubset(of: approver.capabilities)
    else { throw requirement.error }
  }

  func decide(
    _ context: BrokerState.Request, scopeDisplay: String, label: String,
    identityDisplay: String, mode: PolicyMode, requestMode: String, sensitive: Bool,
    credentialName: String, credentialFingerprint: String, requestFingerprint: String,
    policyWindowSecs: Int, requestSummary: String, reason: String,
    grantTTLSeconds: Int, proxyMaxUses: Int?, app: AppRequirement = .none,
    client: ClientIdentity, credentialID: String?, operation: String,
    credentials: [CredentialUse]? = nil,
    validate: () throws -> Void
  ) throws -> Decision {
    try context.check()
    // Nil when this request must ask, whatever was approved before.
    var key: WindowKey?
    if mode == .window, policyWindowSecs > 0, let identity = PolicyRules.reuseIdentity(client) {
      key = WindowKey(
        scope: scopeDisplay, identity: identity, mode: requestMode,
        credentialFingerprint: credentialFingerprint, requestFingerprint: requestFingerprint)
    }
    if let decision = cachedDecision(key: key) { return decision }

    let allowed = key == nil ? ["once"] : ["once", "window"]
    let request = ApprovalRequest(
      id: "ap_" + shortID(), scope: scopeDisplay, clientLabel: label, mode: requestMode,
      sensitive: sensitive, credentialName: credentialName, allowedGrants: allowed,
      defaultWindowSecs: key == nil ? 0 : policyWindowSecs,
      reuseShared: key == nil ? nil : PolicyRules.sharesApprovals(client),
      summary: requestSummary, clientIdentity: identityDisplay,
      grantTTLSeconds: grantTTLSeconds, grantMaxUses: proxyMaxUses, credentials: credentials)
    var cached: Decision?
    let response = try prompt(
      context, request: request, reason: reason, app: app,
      headlessGrantScope: key == nil ? "once" : "window",
      validate: {
        try validate()
        if cached == nil { cached = self.cachedDecision(key: key) }
      },
      skipPrompt: { cached != nil })
    if cached != nil {
      guard let current = cachedDecision(key: key) else {
        throw SBError(.approvalDenied, "cached approval was cleared")
      }
      return current
    }
    guard let response else { return .timeout }
    guard response.approved else { return .denied }
    let seconds = min(response.windowSecs ?? policyWindowSecs, policyWindowSecs)
    guard let key, response.grantScope == "window", seconds > 0 else {
      return .approved("each-time")
    }
    let now = Date()
    let remembered = Remembered(
      id: "ap_" + shortID(), scope: scopeDisplay, mode: requestMode, client: client,
      credentialName: credentialName, credentialID: credentialID, operation: operation,
      issuedVia: "window", startedAt: now,
      expiresAt: now.addingTimeInterval(TimeInterval(seconds)),
      credentials: credentials?.recorded)
    windows[key] = remembered
    return Decision(issuedVia: remembered.issuedVia, outcome: "approved", approvalID: remembered.id)
  }

  func decideProvisioning(
    _ context: BrokerState.Request, scopeDisplay: String, label: String, identityDisplay: String,
    mode: String, credentialName: String, kind: String, summary: String, reason: String,
    app: AppRequirement = .none, validate: () throws -> Void = {}
  ) throws -> Decision {
    let request = ApprovalRequest(
      id: "ap_" + shortID(), scope: scopeDisplay, clientLabel: label, mode: mode,
      sensitive: true, credentialName: credentialName, allowedGrants: ["once"],
      defaultWindowSecs: 0, kind: kind, summary: summary, clientIdentity: identityDisplay)
    guard
      let decision = try prompt(
        context, request: request, reason: reason, app: app, validate: validate)
    else { return .timeout }
    return decision.approved ? .approved(kind) : .denied
  }

  /// Shows a task window. Policies and earlier approvals never answer it.
  func askForTask(
    _ context: BrokerState.Request, request: ApprovalRequest, app: AppRequirement = .task,
    validate: () throws -> Void
  ) throws -> ApprovalDecision? {
    try prompt(context, request: request, reason: "", app: app, validate: validate)
  }

  func authenticate(
    _ context: BrokerState.Request, reason: String, validate: () throws -> Void = {}
  ) throws -> Bool {
    guard
      let result = try context.prompt(
        validate: validate,
        { prompt in
          try Self.authenticate(prompt, reason: reason)
        })
    else {
      throw SBError(.approvalTimeout, "approval timed out")
    }
    return result
  }

  func reset() { windows.removeAll() }

  var remembered: [Remembered] { Array(windows.values) }

  func forget(id: String) -> Remembered? {
    guard let entry = windows.first(where: { $0.value.id == id }) else { return nil }
    windows[entry.key] = nil
    return entry.value
  }

  func removeExpired(now: Date) -> [Remembered] {
    let expired = windows.filter { $0.value.expiresAt <= now }
    for key in expired.keys { windows[key] = nil }
    return Array(expired.values)
  }

  private func cachedDecision(key: WindowKey?) -> Decision? {
    // The sweep removes and records expired entries.
    guard let key, let entry = windows[key], entry.expiresAt > Date() else { return nil }
    return Decision(
      issuedVia: entry.issuedVia, outcome: "approved", approvalID: entry.id, reused: true)
  }

  private func prompt(
    _ context: BrokerState.Request, request: ApprovalRequest, reason: String,
    app requirement: AppRequirement, headlessGrantScope: String = "once",
    validate: () throws -> Void, skipPrompt: () -> Bool = { false }
  ) throws -> ApprovalDecision? {
    var usedApprover: Approver?
    let response: ApprovalDecision? = try context.prompt(validate: validate) { prompt in
      if skipPrompt() { return nil }
      if let approver = registry.active() {
        guard requirement.capabilities.isSubset(of: approver.capabilities) else {
          throw requirement.error
        }
        usedApprover = approver
        var request = request
        request.deadline = prompt.deadline
        return approver.ask(request, prompt: prompt)
      }
      guard requirement.allowsHeadless else { throw requirement.error }
      guard let approved = try Self.authenticate(prompt, reason: reason) else { return nil }
      return ApprovalDecision(id: request.id, approved: approved, grantScope: headlessGrantScope)
    }
    if response != nil, let usedApprover, registry.active() !== usedApprover {
      throw SBError(.approvalDenied, "approval connection changed")
    }
    return response
  }

  private static func authenticate(_ prompt: BrokerState.Prompt, reason: String) throws -> Bool? {
    prompt.markShown()
    let approved = try Biometry.authenticate(
      reason: reason, cancelled: { prompt.cancelled || prompt.expired })
    return prompt.expired ? nil : approved
  }
}
