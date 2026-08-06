import Foundation
import SecretBrokerCore

final class GrantManager {
  private var grants: [String: Grant] = [:]
  private let lock = NSLock()

  func issue(
    scope: String, mode: String, credentialSetID: String,
    ttl: Int, maxUses: Int, issuedVia: String
  ) -> Grant {
    let g = Grant(
      grantID: "gr_" + shortID(), scope: scope, mode: mode,
      credentialSetID: credentialSetID,
      expiresAt: Date().addingTimeInterval(TimeInterval(ttl)),
      maxUses: maxUses, usesRemaining: maxUses, issuedVia: issuedVia)
    lock.lock()
    grants[g.grantID] = g
    lock.unlock()
    return g
  }

  func revoke(id: String) {
    lock.lock()
    grants[id] = nil
    lock.unlock()
  }

  func revokeAll() -> [String] {
    lock.lock()
    defer { lock.unlock() }
    let ids = Array(grants.keys)
    grants.removeAll()
    return ids
  }

  func revoke(credentialSetID: String) -> [String] {
    lock.lock()
    defer { lock.unlock() }
    let ids = grants.values.filter { $0.credentialSetID == credentialSetID }.map(\.grantID)
    for id in ids { grants[id] = nil }
    return ids
  }

  /// Remove grants that are expired or fully used; return their ids so the
  /// caller can shred their material.
  func expireStale() -> [String] {
    lock.lock()
    defer { lock.unlock() }
    let now = Date()
    let stale = grants.filter { $0.value.expiresAt <= now || $0.value.usesRemaining <= 0 }.map(
      \.key)
    for id in stale { grants[id] = nil }
    return stale
  }

  var activeCount: Int {
    lock.lock()
    defer { lock.unlock() }
    let now = Date()
    grants = grants.filter { $0.value.expiresAt > now && $0.value.usesRemaining > 0 }
    return grants.count
  }
}
