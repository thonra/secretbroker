import Foundation
import SecretBrokerCore

/// In-memory material for active proxy grants (mode A). Holds the resolved
/// cookies / Authorization so the proxy can inject them without re-touching the
/// vault, plus the per-request use counter. Cleared on panic.
struct ProxyGrant {
  let grantID: String
  let token: String
  let host: String  // scope host; the only origin this grant may reach
  let pathPrefix: String  // normalized approved path boundary
  let upstreamScheme: String  // http only for an exact loopback scope
  var cookies: [Cookie]
  let authHeaderName: String?  // e.g. "Authorization" or "X-API-Key"; nil = none
  let authHeaderValue: String?  // e.g. "Bearer <token>" or the raw token
  let expiresAt: Date
  var usesRemaining: Int
}

enum ProxyConsume {
  case ok(ProxyGrant)
  case notFound  // 404
  case unauthorized  // 401
  case forbidden  // 403 (outside approved path)
  case gone  // 410 (expired or exhausted)
}

final class ProxyGrantStore {
  private var grants: [String: ProxyGrant] = [:]
  private var exhausted: [String: Date] = [:]
  private let lock = NSLock()

  func add(_ grant: ProxyGrant) {
    lock.lock()
    grants[grant.grantID] = grant
    exhausted[grant.grantID] = nil
    lock.unlock()
  }

  func revoke(id: String) {
    lock.lock()
    grants[id] = nil
    exhausted[id] = nil
    lock.unlock()
  }

  /// Validate token + liveness and consume one use. See contract §7.4 status map.
  func consume(grantID: String, token: String, requestPath: String) -> ProxyConsume {
    lock.lock()
    defer { lock.unlock() }
    guard var g = grants[grantID] else {
      if let expiry = exhausted[grantID], Date() <= expiry { return .gone }
      exhausted[grantID] = nil
      return .notFound
    }
    guard !token.isEmpty, constantTimeEqual(g.token, token) else { return .unauthorized }
    guard pathPrefix(g.pathPrefix, contains: requestPath) else { return .forbidden }
    if Date() > g.expiresAt || g.usesRemaining <= 0 {
      grants[grantID] = nil
      return .gone
    }
    g.usesRemaining -= 1
    if g.usesRemaining == 0 {
      grants[grantID] = nil
      exhausted[grantID] = g.expiresAt
    } else {
      grants[grantID] = g
    }
    return .ok(g)
  }

  private func pathPrefix(_ prefix: String, contains path: String) -> Bool {
    guard prefix != "/" else { return path.hasPrefix("/") }
    guard path.hasPrefix(prefix) else { return false }
    guard path.count > prefix.count else { return true }
    if prefix.hasSuffix("/") { return true }
    let boundary = path.index(path.startIndex, offsetBy: prefix.count)
    return path[boundary] == "/"
  }

  private func constantTimeEqual(_ expected: String, _ candidate: String) -> Bool {
    let expectedBytes = Array(expected.utf8)
    let candidateBytes = Array(candidate.utf8)
    guard expectedBytes.count == candidateBytes.count else { return false }
    var difference: UInt8 = 0
    for index in expectedBytes.indices {
      difference |= expectedBytes[index] ^ candidateBytes[index]
    }
    return difference == 0
  }

  @discardableResult
  func revokeAll() -> Int {
    lock.lock()
    defer { lock.unlock() }
    let n = grants.count
    grants.removeAll()
    exhausted.removeAll()
    return n
  }
}
