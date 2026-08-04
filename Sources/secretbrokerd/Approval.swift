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

  func decide(
    scopeDisplay: String, label: String, identityKey: String, identityDisplay: String,
    mode: PolicyMode, requestMode: String, sensitive: Bool, credentialName: String,
    credentialFingerprint: String,
    policyWindowSecs: Int, requestSummary: String, reason: String
  ) throws -> Decision {
    // Sensitive credentials can never run under `auto` (contract §8).
    let effective: PolicyMode = (sensitive && mode == .auto) ? .eachTime : mode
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
      let req = ApprovalRequest(
        id: "ap_" + shortID(), scope: scopeDisplay, clientLabel: label,
        mode: requestMode, sensitive: sensitive,
        credentialName: credentialName,
        allowedGrants: ["once", "window", "session"],
        defaultWindowSecs: policyWindowSecs,
        summary: requestSummary, clientIdentity: identityDisplay)
      guard let dec = approver.ask(req, timeoutSecs: timeoutSecs) else { return .timeout }
      guard dec.approved else { return .denied }
      switch dec.grantScope {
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
    if let approver = registry.active() {
      let req = ApprovalRequest(
        id: "ap_" + shortID(), scope: scopeDisplay, clientLabel: label,
        mode: "import", sensitive: true, credentialName: scopeDisplay,
        allowedGrants: ["once"], defaultWindowSecs: 0,
        kind: "import", summary: summary, clientIdentity: identityDisplay)
      guard let dec = approver.ask(req, timeoutSecs: timeoutSecs) else { return .timeout }
      return dec.approved ? .approved("import") : .denied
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
