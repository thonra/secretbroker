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

  /// The policy for a request that uses several credentials: it asks as often
  /// as the strictest of them, and grants end as early.
  public static func strictest(_ policies: [Policy], scope: String) -> Policy {
    var result = Policy(scope: scope, clientLabel: "*", mode: .eachTime)
    result.defaultTTL = policies.map(\.defaultTTL).min() ?? result.defaultTTL
    result.defaultMaxUses = policies.map(\.defaultMaxUses).min() ?? result.defaultMaxUses
    if let shortest = policies.map(\.reuseSeconds).min(), shortest > 0 {
      result.mode = .window
      result.window = shortest
    }
    return result
  }

  static func isLooser(_ lhs: Policy, than rhs: Policy) -> Bool {
    lhs.reuseSeconds > rhs.reuseSeconds
      || lhs.defaultTTL > rhs.defaultTTL || lhs.defaultMaxUses > rhs.defaultMaxUses
  }

  /// Which requests may share a remembered approval. The daemon establishes
  /// every part; nothing here comes from what the caller says about itself.
  ///
  /// Each command-line call is a new process, so those share by verified code.
  /// Any other client is one running program. `sessionID` identifies it by the
  /// kernel's audit token, which unlike a process number is not used again.
  /// Nil means that nothing can be reused.
  public static func reuseIdentity(_ client: ClientIdentity) -> String? {
    let code = client.codeSignature + "|" + (client.codeIdentifier ?? "-")
    if sharesApprovals(client) { return code }
    return client.sessionID.map { code + "|" + $0 }
  }

  /// Whether other running programs can reuse an approval given to this client.
  public static func sharesApprovals(_ client: ClientIdentity) -> Bool { client.role == .cli }
}

extension Policy {
  /// How long an approval can be reused. Zero means that every request asks.
  public var reuseSeconds: Int { mode == .window ? max(window ?? 0, 0) : 0 }

  /// This policy as the current version applies it. Modes that are no longer
  /// available ask every time, and everything else stays as it was saved.
  public var current: Policy {
    guard !PolicyMode.offered.contains(mode) else { return self }
    var policy = self
    policy.replacedMode = mode
    policy.mode = .eachTime
    return policy
  }

  public var modeDescription: String {
    mode == .window ? "window \(window ?? 0)s" : mode.rawValue
  }
}
