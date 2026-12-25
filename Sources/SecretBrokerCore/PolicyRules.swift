import Foundation

/// A policy lookup whose result changes. `*` stands for every host or client
/// without a more specific rule.
public struct PolicyChange: Equatable, Sendable {
  public let scope: String
  public let clientLabel: String
  public let before: Policy
  public let after: Policy
}

public enum PolicyRules {
  /// Contract resolution order: (scope,client) > (scope,*) > (*,client) > (*,*) > each-time.
  public static func resolve(_ policies: [Policy], scope: String, clientLabel: String) -> Policy {
    for (s, c) in [(scope, clientLabel), (scope, "*"), ("*", clientLabel), ("*", "*")] {
      if let match = policies.first(where: { $0.scope == s && $0.clientLabel == c }) {
        return match
      }
    }
    return Policy(scope: scope, clientLabel: "*", mode: .eachTime)
  }

  /// Every lookup that would ask less often, or issue longer-lived grants,
  /// under `new` than under `old`. Checking each host and client named by
  /// either list, plus `*`, covers all distinct outcomes.
  public static func loosened(from old: [Policy], to new: [Policy]) -> [PolicyChange] {
    let scopes = Set((old + new).map(\.scope)).union(["*"]).sorted()
    let clients = Set((old + new).map(\.clientLabel)).union(["*"]).sorted()
    return scopes.flatMap { scope in
      clients.compactMap { client in
        let before = resolve(old, scope: scope, clientLabel: client)
        let after = resolve(new, scope: scope, clientLabel: client)
        guard isLooser(after, than: before) else { return nil }
        return PolicyChange(scope: scope, clientLabel: client, before: before, after: after)
      }
    }
  }

  static func isLooser(_ lhs: Policy, than rhs: Policy) -> Bool {
    let (left, right) = (reuse(lhs), reuse(rhs))
    return left.rank > right.rank || (left.rank == right.rank && left.seconds > right.seconds)
      || lhs.defaultTTL > rhs.defaultTTL || lhs.defaultMaxUses > rhs.defaultMaxUses
  }

  private static func reuse(_ policy: Policy) -> (rank: Int, seconds: Int) {
    switch policy.mode {
    // Stored credentials are sensitive, and those ask every time under `auto`.
    case .eachTime, .auto: return (0, 0)
    case .window:
      let seconds = policy.window ?? 0
      return seconds > 0 ? (1, seconds) : (0, 0)
    case .session: return (2, 0)
    }
  }
}

extension Policy {
  public var modeDescription: String {
    mode == .window ? "window \(window ?? 0)s" : mode.rawValue
  }
}
