import Foundation
import LocalAuthentication
import SecretBrokerCore

public enum Biometry {
  /// Present the Touch ID / password approval prompt synchronously.
  /// Uses `.deviceOwnerAuthentication` so it degrades to the account password
  /// on Macs without a biometric sensor.
  ///
  /// Returns `true` if approved. The dev escape hatch (`SECRETBROKER_DEV_APPROVE`)
  /// short-circuits to `true` for unsigned local testing.
  public static func authenticate(reason: String) throws -> Bool {
    if Contract.devApprove { return true }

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
    var approved = false
    var failure: Error?
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, err in
      approved = ok
      failure = err
      sem.signal()
    }
    sem.wait()

    if let err = failure as? LAError, err.code == .userCancel || err.code == .systemCancel {
      return false
    }
    return approved
  }
}
