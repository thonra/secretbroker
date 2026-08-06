import Foundation
import SecretBrokerCore
import SecretBrokerVault

/// Approval engine (contract §4.2).
///
/// Primary path: delegate to the connected menu-bar app, which shows the panel
/// and performs Touch ID in a real UI context, then returns the user's choice
/// (once / N-minutes / session). Window/session grants are cached here so
/// repeat requests inside the window skip the panel.
///
/// Fallback path (no app connected): the daemon raises Touch ID itself — the
/// original MVP behavior, kept so the daemon still works headless/standalone.
final class Approval {
  struct Decision {
    let issuedVia: String
    /// "approved" | "denied" | "timeout"
    let outcome: String
    static func approved(_ via: String) -> Decision { .init(issuedVia: via, outcome: "approved") }
    static let denied = Decision(issuedVia: "each-time", outcome: "denied")
    static let timeout = Decision(issuedVia: "each-time", outcome: "timeout")
  }

  private enum WindowState {
    case session
    case until(Date)
  }
  private var windows: [String: WindowState] = [:]
  private let lock = NSLock()

  private let registry: ApproverRegistry
  private let timeoutSecs: Int

  init(registry: ApproverRegistry, timeoutSecs: Int = Contract.approvalTimeoutSecs) {
    self.registry = registry
    self.timeoutSecs = timeoutSecs
  }

  var commandProviderUIAvailable: Bool { registry.supportsCommandProviders }
  var externalSecretUIAvailable: Bool {
    registry.supportsExternalSecrets && registry.supportsExternalLoaderLibrary
  }
  var externalLoaderLibraryUIAvailable: Bool { registry.supportsExternalLoaderLibrary }

  func decide(
    scopeDisplay: String, label: String, identityKey: String, identityDisplay: String,
    mode: PolicyMode, requestMode: String, sensitive: Bool, credentialName: String,
    credentialFingerprint: String,
    policyWindowSecs: Int, requestSummary: String, reason: String,
    allowReusable: Bool = true, requireApp: Bool = false
  ) throws -> Decision {
    // Sensitive credentials can never run under `auto` (contract §8).
    let effective: PolicyMode =
      !allowReusable || (sensitive && mode == .auto) ? .eachTime : mode
    let key =
      "\(scopeDisplay)|\(identityKey)|\(requestMode)|\(credentialName)"
      + "|\(credentialFingerprint)|\(requestSummary)"

    // Cached windows short-circuit the panel.
    switch effective {
    case .auto:
      return .approved("auto")
    case .session:
      if case .session? = window(key) { return .approved("session") }
    case .window:
      if case .until(let exp)? = window(key), exp > Date() { return .approved("window") }
    case .eachTime:
      break
    }

    // Delegate to the app if one is connected.
    if let approver = registry.active() {
      if requireApp && !approver.supportsCommandProviders {
        throw SBError(
          .policyForbidden,
          "command providers require an updated SecretBroker app to display the recipe")
      }
      let req = ApprovalRequest(
        id: "ap_" + shortID(), scope: scopeDisplay, clientLabel: label,
        mode: requestMode, sensitive: sensitive,
        credentialName: credentialName,
        allowedGrants: allowReusable ? ["once", "window", "session"] : ["once"],
        defaultWindowSecs: policyWindowSecs,
        summary: requestSummary, clientIdentity: identityDisplay)
      guard let dec = approver.ask(req, timeoutSecs: timeoutSecs) else { return .timeout }
      guard dec.approved else { return .denied }
      switch allowReusable ? dec.grantScope : "once" {
      case "session":
        setWindow(key, .session)
        return .approved("session")
      case "window":
        setWindow(
          key, .until(Date().addingTimeInterval(TimeInterval(dec.windowSecs ?? policyWindowSecs))))
        return .approved("window")
      default:
        return .approved("each-time")
      }
    }

    if requireApp {
      throw SBError(
        .policyForbidden,
        "command providers require the SecretBroker app to display the approved recipe")
    }

    // Headless fallback: daemon-side Touch ID.
    guard try Biometry.authenticate(reason: reason) else { return .denied }
    switch effective {
    case .session:
      setWindow(key, .session)
      return .approved("session")
    case .window:
      setWindow(key, .until(Date().addingTimeInterval(TimeInterval(policyWindowSecs))))
      return .approved("window")
    default:
      return .approved("each-time")
    }
  }

  /// Provisioning approval (importing a browser login). ALWAYS prompts — never
  /// cached, never auto — because it grants standing access, not a one-time release.
  func decideImport(
    scopeDisplay: String, label: String, identityDisplay: String,
    summary: String, reason: String
  ) throws
    -> Decision
  {
    try decideProvisioning(
      scopeDisplay: scopeDisplay, label: label, identityDisplay: identityDisplay,
      mode: "import", credentialName: scopeDisplay, kind: "import",
      summary: summary, reason: reason)
  }

  /// High-risk provisioning changes and command tests always use a fresh,
  /// explicitly typed approval. Command providers require the capable app so
  /// the complete recipe is visible; they never fall back to a generic
  /// headless biometric prompt.
  func decideProvisioning(
    scopeDisplay: String, label: String, identityDisplay: String,
    mode: String, credentialName: String, kind: String,
    summary: String, reason: String
  ) throws -> Decision {
    if let approver = registry.active() {
      if (kind == "provider-add" || kind == "provider-test")
        && !approver.supportsCommandProviders
      {
        throw SBError(
          .policyForbidden,
          "command providers require an updated SecretBroker app to review the recipe")
      }
      if kind.hasPrefix("external-") && !kind.hasPrefix("external-loader-")
        && !approver.supportsExternalSecrets
      {
        throw SBError(
          .policyForbidden,
          "external secrets require an updated SecretBroker app to review the loader")
      }
      if kind.hasPrefix("external-loader-") && !approver.supportsExternalLoaderLibrary {
        throw SBError(
          .policyForbidden,
          "external loaders require an updated SecretBroker app to review the definition")
      }
      let req = ApprovalRequest(
        id: "ap_" + shortID(), scope: scopeDisplay, clientLabel: label,
        mode: mode, sensitive: true, credentialName: credentialName,
        allowedGrants: ["once"], defaultWindowSecs: 0,
        kind: kind, summary: summary, clientIdentity: identityDisplay)
      guard let dec = approver.ask(req, timeoutSecs: timeoutSecs) else { return .timeout }
      return dec.approved ? .approved(kind) : .denied
    }
    guard kind == "import" else {
      throw SBError(
        .policyForbidden,
        "this operation requires an updated SecretBroker app to review executable code")
    }
    return (try Biometry.authenticate(reason: reason)) ? .approved("import") : .denied
  }

  func reset() {
    lock.lock()
    windows.removeAll()
    lock.unlock()
  }

  private func window(_ key: String) -> WindowState? {
    lock.lock()
    defer { lock.unlock() }
    return windows[key]
  }

  private func setWindow(_ key: String, _ state: WindowState) {
    lock.lock()
    windows[key] = state
    lock.unlock()
  }
}
