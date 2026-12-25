import Foundation
import SecretBrokerCore

/// An issued grant and the facts shown while it is active and when it ends.
struct IssuedGrant {
  let grant: Grant
  let client: ClientIdentity
  var credentialName: String
  let operation: String
  /// The remembered approval that issued it, if any.
  let approvalID: String?
  let startedAt: Date

  /// Proxy grants count requests. Other modes hand over material once.
  func limits(remaining: Int?) -> [UseLimit] {
    guard grant.mode == GrantMode.proxy.rawValue else { return [] }
    return [UseLimit(operation: "request", max: grant.maxUses, remaining: remaining ?? 0)]
  }
}

final class GrantManager {
  private var grants: [String: IssuedGrant] = [:]
  private let lock = NSLock()

  func prepare(
    scope: String, mode: String, credentialSetID: String,
    ttl: Int, maxUses: Int, issuedVia: String
  ) -> Grant {
    Grant(
      grantID: "gr_" + shortID(), scope: scope, mode: mode,
      credentialSetID: credentialSetID,
      expiresAt: Date().addingTimeInterval(TimeInterval(ttl)),
      maxUses: maxUses, usesRemaining: maxUses, issuedVia: issuedVia)
  }

  func commit(_ issued: IssuedGrant) {
    lock.withLock { grants[issued.grant.grantID] = issued }
  }

  func rename(credentialSetID: String, to name: String) {
    lock.withLock {
      for (id, issued) in grants where issued.grant.credentialSetID == credentialSetID {
        grants[id]?.credentialName = name
      }
    }
  }

  @discardableResult
  func revoke(id: String) -> IssuedGrant? {
    lock.withLock { grants.removeValue(forKey: id) }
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
    let ids = grants.values.filter { $0.grant.credentialSetID == credentialSetID }
      .map(\.grant.grantID)
    for id in ids { grants[id] = nil }
    return ids
  }

  /// Removes and returns the grants that `isStale` selects.
  func remove(where isStale: (IssuedGrant) -> Bool) -> [IssuedGrant] {
    lock.withLock {
      let stale = grants.values.filter(isStale)
      for issued in stale { grants[issued.grant.grantID] = nil }
      return stale
    }
  }

  var all: [IssuedGrant] { lock.withLock { Array(grants.values) } }
}
