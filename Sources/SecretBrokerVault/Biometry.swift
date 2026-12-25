import Foundation
import LocalAuthentication
import SecretBrokerCore

public enum Biometry {
  private final class Result: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    func set(_ approved: Bool) { lock.withLock { value = approved } }
    var approved: Bool { lock.withLock { value } }
  }

  /// Present the Touch ID / password approval prompt synchronously.
  /// Uses `.deviceOwnerAuthentication` so it degrades to the account password
  /// on Macs without a biometric sensor.
  ///
  /// Returns `true` if approved. The dev escape hatch (`SECRETBROKER_DEV_APPROVE`)
  /// short-circuits to `true` for unsigned local testing.
  public static func authenticate(
    reason: String, cancelled: () -> Bool = { false }
  ) throws -> Bool {
    guard !cancelled() else { return false }
    if Contract.devApprove { return true }
    guard !Contract.devNoPrompt else {
      throw SBError(.biometryFailed, "system authentication is turned off for this test")
    }

    let ctx = LAContext()
    ctx.localizedCancelTitle = "Deny"
    var authError: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
      throw SBError(
        .biometryFailed,
        "biometric/password auth unavailable",
        detail: ["reason": authError?.localizedDescription ?? "unknown"])
    }

    let sem = DispatchSemaphore(value: 0)
    let result = Result()
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
      result.set(ok)
      sem.signal()
    }
    while sem.wait(timeout: .now() + .milliseconds(50)) == .timedOut {
      if cancelled() {
        ctx.invalidate()
        return false
      }
    }
    return !cancelled() && result.approved
  }
}
