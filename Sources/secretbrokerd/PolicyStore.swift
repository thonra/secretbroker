import Foundation
import SecretBrokerCore

/// Persisted access policies with contract §8 resolution precedence:
/// (scope,label) > (scope,*) > (*,label) > (*,*) > global default (each-time).
final class PolicyStore {
  private var policies: [Policy]
  private let path: String
  private let lock = NSLock()

  init(path: String = Contract.policyPath) throws {
    self.path = path
    guard FileManager.default.fileExists(atPath: path) else {
      self.policies = []
      return
    }
    do {
      let data = try Data(contentsOf: URL(fileURLWithPath: path))
      // The file keeps its contents until the next change, so that an earlier
      // version still finds what the user chose there.
      self.policies = try WireJSON.decoder.decode([Policy].self, from: data).map(\.current)
    } catch {
      throw SBError(
        .internal,
        "policy file could not be read or decoded",
        detail: ["path": path])
    }
  }

  func resolve(scopeHost: String, clientLabel: String) -> Policy {
    lock.lock()
    defer { lock.unlock() }
    return PolicyRules.resolve(policies, scope: scopeHost, clientLabel: clientLabel)
  }

  /// Replaces the list only if it still equals the one the caller reviewed.
  func replace(_ current: [Policy], with updated: [Policy]) throws {
    lock.lock()
    defer { lock.unlock() }
    guard policies == current else {
      throw SBError(.policyForbidden, "policies changed; retry")
    }
    try save(updated)
    policies = updated
  }

  func all() -> [Policy] {
    lock.lock()
    defer { lock.unlock() }
    return policies
  }

  private func save(_ values: [Policy]) throws {
    let data = try WireJSON.encoder.encode(values)
    try data.write(to: URL(fileURLWithPath: path), options: [.atomic])
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
  }
}
