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
  /// Every credential of a command that uses several. The grant's own
  /// `credentialSetID` is then empty.
  var credentials: [CredentialUse]?

  /// The single credential, for records that name one.
  var credentialID: String? { credentials == nil ? grant.credentialSetID : nil }

  func uses(credentialID: String) -> Bool {
    credentials?.contains { $0.id == credentialID } ?? (grant.credentialSetID == credentialID)
  }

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
      for (id, var issued) in grants where issued.uses(credentialID: credentialSetID) {
        issued.credentials = issued.credentials?.map {
          var use = $0
          if use.id == credentialSetID { use.name = name }
          return use
        }
        issued.credentialName = issued.credentials?.joinedNames ?? name
        grants[id] = issued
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
    let ids = grants.values.filter { $0.uses(credentialID: credentialSetID) }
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

extension [CredentialUse] {
  var joinedNames: String { map(\.name).joined(separator: ", ") }

  /// Each scope once, in order.
  var joinedScopes: String {
    reduce(into: [String]()) { scopes, use in
      if !scopes.contains(use.scope) { scopes.append(use.scope) }
    }.joined(separator: ", ")
  }

  /// Limits text that a request can choose, so that no record needs much space.
  var recorded: [CredentialUse] {
    map {
      var use = $0
      use.scope = shortenedText($0.scope, bytes: 512)
      return use
    }
  }
}
