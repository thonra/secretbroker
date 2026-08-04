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
      self.policies = try WireJSON.decoder.decode([Policy].self, from: data)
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
    let candidates: [(String, String)] = [
      (scopeHost, clientLabel), (scopeHost, "*"), ("*", clientLabel), ("*", "*"),
    ]
    for (s, c) in candidates {
      if let p = policies.first(where: { $0.scope == s && $0.clientLabel == c }) {
        return p
      }
    }
    return Policy(
      scope: scopeHost, clientLabel: "*", mode: .eachTime,
      defaultTTL: 300, defaultMaxUses: 1)
  }

  func upsert(_ p: Policy) throws {
    lock.lock()
    defer { lock.unlock() }
    var updated = policies
    updated.removeAll { $0.scope == p.scope && $0.clientLabel == p.clientLabel }
    updated.append(p)
    try save(updated)
    policies = updated
  }

  func remove(scope: String, clientLabel: String) throws {
    lock.lock()
    defer { lock.unlock() }
    var updated = policies
    updated.removeAll { $0.scope == scope && $0.clientLabel == clientLabel }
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
