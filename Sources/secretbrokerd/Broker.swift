import CryptoKit
import Foundation
import SecretBrokerChrome
import SecretBrokerCore
import SecretBrokerVault

final class Broker {
  private let vault: Vault
  private let policies: PolicyStore
  private let audit: AuditLog
  private let grants = GrantManager()
  private let approval: Approval
  private let proxyPort: Int
  private let proxyStore: ProxyGrantStore

  init(
    vault: Vault, policies: PolicyStore, audit: AuditLog, registry: ApproverRegistry,
    proxyPort: Int, proxyStore: ProxyGrantStore
  ) {
    self.vault = vault
    self.policies = policies
    self.audit = audit
    self.approval = Approval(registry: registry)
    self.proxyPort = proxyPort
    self.proxyStore = proxyStore
    startReaper()
  }

  /// Periodically expire stale grants and shred their material files, so a
  /// `state` file or a crashed `exec` doesn't outlive its TTL on disk.
  private func startReaper() {
    let interval = Contract.reapIntervalSecs
    Thread.detachNewThread { [weak self] in
      while true {
        Thread.sleep(forTimeInterval: TimeInterval(interval))
        guard let self else { return }
        for id in self.grants.expireStale() { MaterialWriter.shred(grantID: id) }
      }
    }
  }

  func handle(_ req: RPCRequest, client: ClientIdentity) -> RPCResponse {
    let rid = shortID()
    do {
      if req.op != "whoami" {
        guard client.trusted == true else {
          throw SBError(.policyForbidden, "caller is not a trusted SecretBroker client")
        }
      }
      switch req.op {
      case "status": return try status(rid)
      case "whoami": return whoami(client, rid)
      case "scopes": return scopes(rid)
      case "list": return list(rid)
      case "audit": return auditList(req, rid)
      case "panic": return panic(client, rid)
      case "import_chrome": return try importChrome(req, client, rid)
      case "request_scope": return try requestScope(req, client, rid)
      case "add": return try addCredential(req, rid)
      case "scope_add": return try modifyScopes(req, adding: true, rid)
      case "scope_rm": return try modifyScopes(req, adding: false, rid)
      case "policy_set": return try policySet(req, rid)
      case "policy_rm": return try policyRemove(req, rid)
      case "policy_list": return policyList(rid)
      case "exec": return try exec(req, client, rid)
      case "state": return try state(req, client, rid)
      case "grant": return try grantProxy(req, client, rid)
      case "get": return try getRaw(req, client, rid)
      case "reveal": return try reveal(req, client, rid)
      case "rm": return try removeCredential(req, client, rid)
      case "release": return try release(req, rid)
      default:
        throw SBError(.invalidArgs, "unknown op '\(req.op)'")
      }
    } catch let e as SBError {
      var err = e
      err.requestID = rid
      return .failure(err, requestID: rid)
    } catch {
      return .failure(SBError(.internal, "\(error)", requestID: rid), requestID: rid)
    }
  }

  // MARK: - read-only ops

  private func status(_ rid: String) throws -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    r.status = StatusInfo(
      server: Contract.serverName, contract: Contract.version,
      vaultState: "unlocked", credentialCount: vault.count,
      activeGrants: grants.activeCount)
    return r
  }

  private func whoami(_ client: ClientIdentity, _ rid: String) -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    r.identity = client
    return r
  }

  private func scopes(_ rid: String) -> RPCResponse {
    var infos: [ScopeInfo] = []
    for cs in vault.all {
      let expired =
        cs.type == .cookieSet && !cs.cookies.isEmpty && cs.cookies.allSatisfy { $0.isExpired }
      for s in cs.scopes {
        infos.append(ScopeInfo(scope: s, type: cs.type, sensitive: cs.sensitive, expired: expired))
      }
    }
    var r = RPCResponse(ok: true, requestID: rid)
    r.scopes = infos
    return r
  }

  private func list(_ rid: String) -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials = vault.all.map(CredentialMeta.init(from:))
    return r
  }

  private func auditList(_ req: RPCRequest, _ rid: String) -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    if req.verify == true {
      let v = audit.verify()
      r.message =
        v.ok
        ? "audit chain OK (\(v.count) event(s))"
        : "TAMPER DETECTED at event #\(v.brokenAt ?? -1) (\(v.count) valid before it)"
      return r
    }
    r.audit = audit.read(sinceSeconds: req.since.flatMap(parseDuration))
    return r
  }

  private func policyRemove(_ req: RPCRequest, _ rid: String) throws -> RPCResponse {
    guard let scope = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let client = req.policyClient ?? "*"
    try policies.remove(scope: scope, clientLabel: client)
    approval.reset()
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = "removed policy \(scope) [\(client)]"
    return r
  }

  private func policyList(_ rid: String) -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    r.policies = policies.all()
    return r
  }

  // MARK: - management ops

  private func panic(_ client: ClientIdentity, _ rid: String) -> RPCResponse {
    let ids = grants.revokeAll()
    for id in ids { MaterialWriter.shred(grantID: id) }
    MaterialWriter.shredAll()
    let proxyRevoked = proxyStore.revokeAll()
    approval.reset()
    audit.append(
      client: client, scope: "*", mode: "panic", decision: "n/a",
      issuedVia: nil, grantID: nil, credentialSetID: nil,
      rawExposure: false, result: "OK", requestID: rid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = "revoked \(ids.count) grant(s) + \(proxyRevoked) proxy grant(s), shredded material"
    return r
  }

  private func importChrome(_ req: RPCRequest, _ client: ClientIdentity, _ rid: String) throws
    -> RPCResponse
  {
    guard let scopeStr = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = try Scope(scopeStr)
    let profile = try validatedBrowserProfile(req.profile ?? "Default")
    let browser = try parseBrowser(req.browser)
    // Read once now: verifies access (and triggers the one-time keychain allow)
    // and gives a count for the confirmation message.
    let cookies = try fetchLiveCookies(scope: scope, profile: profile, browser: browser)
    let snapshot = req.snapshot == true

    let cs: CredentialSet
    if snapshot {
      cs = CredentialSet(
        id: "cs_" + shortID(), name: try validatedCredentialName(req.name ?? scope.host),
        type: .cookieSet, scopes: [scope.raw],
        source: "\(browser.rawValue):\(profile) (snapshot)", sensitive: true,
        createdAt: Date(), cookies: cookies)
    } else {
      // Live: store only the reference; cookies are re-read fresh per request.
      cs = CredentialSet(
        id: "cs_" + shortID(), name: try validatedCredentialName(req.name ?? scope.host),
        type: .cookieSet, scopes: [scope.raw],
        source: "\(browser.rawValue):\(profile) (live)", sensitive: true,
        createdAt: Date(), cookies: [],
        live: LiveCookieSource(browser: browser.rawValue, profile: profile))
    }
    try vault.add(cs)
    audit.append(
      client: client, scope: scopeStr, mode: "import", decision: "n/a",
      issuedVia: nil, grantID: nil, credentialSetID: cs.id,
      rawExposure: false, result: "OK", requestID: rid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials = [CredentialMeta(from: cs)]
    r.message =
      snapshot
      ? "imported \(cookies.count) cookie(s) for \(scope.host) (frozen snapshot)"
      : "linked live \(browser.rawValue):\(profile) for \(scope.host) — \(cookies.count) cookie(s) now, re-read fresh each request"
    return r
  }

  /// Agent-initiated, human-approved import: the agent asks for a scope; the
  /// daemon reads the browser cookies (to show the user exactly what would be
  /// imported), the user approves via Touch ID, then it's stored as a live
  /// source. The agent never sees cookie values — only the names on success.
  private func requestScope(_ req: RPCRequest, _ client: ClientIdentity, _ rid: String) throws
    -> RPCResponse
  {
    guard let scopeStr = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = try Scope(scopeStr)
    let profile = try validatedBrowserProfile(req.profile ?? "Default")
    let browser = try parseBrowser(req.browser)
    let cookies = try fetchLiveCookies(scope: scope, profile: profile, browser: browser)
    guard !cookies.isEmpty else {
      throw SBError(
        .credentialExpired,
        "no cookies for '\(scopeStr)' in \(browser.rawValue):\(profile) — log in there first")
    }
    let names = cookies.map { $0.name }
    let label = displayLabel(client)
    let shownNames = names.prefix(8).map { sanitizedDisplay($0) }
    let shown =
      shownNames.joined(separator: ", ") + (names.count > 8 ? " …(+\(names.count - 8))" : "")
    let summary =
      "Self-reported label “\(label)” requests the \(scopeStr) login session "
      + "from \(browser.rawValue):\(profile).\n"
      + "SecretBroker will import \(cookies.count) cookie(s): \(shown)"

    let d = try approval.decideImport(
      scopeDisplay: scopeStr, label: label, identityDisplay: verifiedIdentityDisplay(client),
      summary: summary,
      reason: "Import the \(scopeStr) login session")
    guard d.outcome == "approved" else {
      let timedOut = d.outcome == "timeout"
      audit.append(
        client: client, scope: scopeStr, mode: "import",
        decision: timedOut ? "timeout" : "denied", issuedVia: "import",
        grantID: nil, credentialSetID: nil, rawExposure: false,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid)
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut
          ? "import approval timed out for '\(scopeStr)'"
          : "import denied for '\(scopeStr)'")
    }

    let cs = CredentialSet(
      id: "cs_" + shortID(), name: try validatedCredentialName(req.name ?? scope.host),
      type: .cookieSet, scopes: [scope.raw],
      source: "\(browser.rawValue):\(profile) (live)", sensitive: true,
      createdAt: Date(), cookies: [],
      live: LiveCookieSource(browser: browser.rawValue, profile: profile))
    try vault.add(cs)
    audit.append(
      client: client, scope: scopeStr, mode: "import", decision: "approved",
      issuedVia: "import", grantID: nil, credentialSetID: cs.id,
      rawExposure: false, result: "OK", requestID: rid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials = [CredentialMeta(from: cs)]
    r.importedCookies = names
    r.message =
      "imported \(cookies.count) cookie(s) for \(scope.host) (live): \(names.joined(separator: ", "))"
    return r
  }

  private func addCredential(_ req: RPCRequest, _ rid: String) throws -> RPCResponse {
    guard let name = req.name, let value = req.value else {
      throw SBError(.invalidArgs, "name and value required")
    }
    let validatedName = try validatedCredentialName(name)
    guard let type = CredentialType(rawValue: req.type ?? "token"), type != .cookieSet else {
      throw SBError(.invalidArgs, "type must be token or api-key")
    }
    let scopes = try validatedScopes(req.scopes ?? req.scope.map { [$0] } ?? [])
    let envNames = try validatedEnvironmentNames(req.envNames ?? [])
    let header = try validatedHeaderName(req.header)
    let cs = CredentialSet(
      id: "cs_" + shortID(), name: validatedName, type: type,
      scopes: scopes,
      source: "manual", sensitive: true, createdAt: Date(),
      tokenValue: value,
      injectEnv: envNames.isEmpty ? nil : envNames,
      injectHeader: header)
    try vault.add(cs)
    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials = [CredentialMeta(from: cs)]
    r.message =
      "added '\(validatedName)'"
      + (scopes.isEmpty ? "" : " for \(scopes.joined(separator: ", "))")
    return r
  }

  private func modifyScopes(_ req: RPCRequest, adding: Bool, _ rid: String) throws -> RPCResponse {
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    let targets = try validatedScopes(req.scopes ?? req.scope.map { [$0] } ?? [])
    guard !targets.isEmpty else { throw SBError(.invalidArgs, "at least one scope required") }
    let found = try vault.update(id: id) { cs in
      if adding {
        for s in targets where !cs.scopes.contains(s) { cs.scopes.append(s) }
      } else {
        cs.scopes.removeAll { targets.contains($0) }
      }
    }
    guard found else { throw SBError(.scopeNotFound, "no credential \(id)") }
    approval.reset()
    let cred = vault.all.first { $0.id == id }
    var r = RPCResponse(ok: true, requestID: rid)
    if let cred { r.credentials = [CredentialMeta(from: cred)] }
    r.message = "scopes: " + ((cred?.scopes ?? []).joined(separator: ", "))
    return r
  }

  private func policySet(_ req: RPCRequest, _ rid: String) throws -> RPCResponse {
    guard let scopeValue = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = scopeValue == "*" ? "*" : try Scope(scopeValue).host
    guard let mode = PolicyMode(rawValue: req.policyMode ?? "each-time") else {
      throw SBError(.invalidArgs, "invalid policy mode")
    }
    let window: Int?
    if let value = req.window {
      guard let parsed = parseDuration(value) else {
        throw SBError(.invalidArgs, "invalid policy window '\(value)'")
      }
      window = parsed
    } else {
      window = nil
    }
    if mode == .window, window == nil {
      throw SBError(.invalidArgs, "window mode requires a positive --window duration")
    }
    let pol = Policy(
      scope: scope, clientLabel: req.policyClient ?? "*", mode: mode,
      window: window)
    try policies.upsert(pol)
    approval.reset()
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = "policy set: \(scope) [\(pol.clientLabel)] = \(mode.rawValue)"
    return r
  }

  // MARK: - provisioning (exec / state / raw)

  /// Pick the credential covering `scope`, disambiguating same-scope credentials
  /// by `account` (= credential name). Ambiguous without an account → error.
  private func selectCredential(scope: Scope, scopeStr: String, account: String?) throws
    -> CredentialSet
  {
    let candidates = vault.matchingAll(scope: scope)
    guard !candidates.isEmpty else {
      throw SBError(.scopeNotFound, "no credential for scope '\(scopeStr)'")
    }
    if let account {
      guard let picked = candidates.first(where: { $0.name == account }) else {
        throw SBError(
          .scopeNotFound, "no credential named '\(account)' for scope '\(scopeStr)'",
          detail: ["available": candidates.map { $0.name }.joined(separator: ", ")])
      }
      return picked
    }
    if candidates.count == 1 { return candidates[0] }
    throw SBError(
      .invalidArgs, "'\(scopeStr)' has \(candidates.count) credentials — pass account=<name>",
      detail: ["accounts": candidates.map { $0.name }.joined(separator: ", ")])
  }

  private struct Provisioned {
    let grant: Grant
    let cookies: [Cookie]
    let credential: CredentialSet
  }

  private func provision(
    _ req: RPCRequest, _ client: ClientIdentity,
    mode: GrantMode, _ rid: String
  ) throws -> Provisioned {
    guard let scopeStr = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = try Scope(scopeStr)
    let cred = try selectCredential(scope: scope, scopeStr: scopeStr, account: req.account)
    let cookies: [Cookie]
    if let live = cred.live {
      // Read the freshest cookies from the browser right now (WAL-aware).
      let browser = Browser(rawValue: live.browser) ?? .chrome
      cookies = try fetchLiveCookies(scope: scope, profile: live.profile, browser: browser)
    } else {
      cookies = cred.cookies.filter {
        scope.matches(cookieHost: $0.host, cookiePath: $0.path) && !$0.isExpired
      }
    }
    if cred.type == .cookieSet && cookies.isEmpty {
      throw SBError(.credentialExpired, "no live cookies for '\(scopeStr)'")
    }

    let label = displayLabel(client)
    let identityKey = verifiedIdentityKey(client)
    let pol = policies.resolve(
      scopeHost: scope.host,
      clientLabel: client.codeIdentifier ?? identityKey)
    let reason =
      "Release '\(scopeStr)' to \(verifiedIdentityDisplay(client)) "
      + "(self-reported label: \(label), \(mode.rawValue))"
    let decision = try approval.decide(
      scopeDisplay: scopeStr, label: label,
      identityKey: identityKey, identityDisplay: verifiedIdentityDisplay(client),
      mode: pol.mode, requestMode: mode.rawValue,
      sensitive: cred.sensitive,
      credentialName: String(sanitizedDisplay(cred.name).prefix(128)),
      credentialFingerprint: credentialFingerprint(cred, resolvedCookies: cookies),
      policyWindowSecs: pol.window ?? 300,
      requestSummary: try approvalSummary(req, mode: mode), reason: reason)
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: scopeStr, mode: mode.rawValue,
        decision: timedOut ? "timeout" : "denied",
        issuedVia: decision.issuedVia, grantID: nil, credentialSetID: cred.id,
        rawExposure: mode == .raw,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid)
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut
          ? "approval timed out for '\(scopeStr)'"
          : "approval denied for '\(scopeStr)'")
    }

    let ttl: Int
    if let value = req.ttl {
      guard let parsed = parseDuration(value) else {
        throw SBError(.invalidArgs, "invalid TTL '\(value)'")
      }
      ttl = parsed
    } else {
      ttl = pol.defaultTTL
    }
    let maxUses = req.maxUses ?? pol.defaultMaxUses
    guard maxUses > 0 else { throw SBError(.invalidArgs, "max uses must be positive") }
    let grant = grants.issue(
      scope: scopeStr, mode: mode.rawValue, credentialSetID: cred.id,
      ttl: ttl, maxUses: maxUses, issuedVia: decision.issuedVia)
    vault.touchUsed(id: cred.id)
    audit.append(
      client: client, scope: scopeStr, mode: mode.rawValue, decision: "approved",
      issuedVia: decision.issuedVia, grantID: grant.grantID,
      credentialSetID: cred.id, rawExposure: mode == .raw,
      result: "OK", requestID: rid)
    return Provisioned(grant: grant, cookies: cookies, credential: cred)
  }

  private func approvalSummary(_ req: RPCRequest, mode: GrantMode) throws -> String {
    switch mode {
    case .exec:
      let command = (req.command ?? []).map(shellQuoted).joined(separator: " ")
      guard !command.isEmpty else {
        throw SBError(.invalidArgs, "exec requires a command")
      }
      guard command.utf8.count <= 1_024 else {
        throw SBError(.invalidArgs, "command display exceeds 1024 bytes")
      }
      let environment = try validatedEnvironmentNames(req.envNames ?? []).sorted()
      if environment.isEmpty {
        return "Command: \(command)"
      }
      return "Command: \(command)\nEnvironment names: \(environment.joined(separator: ", "))"
    case .state:
      let format = req.format ?? "playwright"
      guard ["playwright", "netscape", "header"].contains(format) else {
        throw SBError(.invalidArgs, "unsupported state format")
      }
      return "Create a plaintext \(format) state file."
    case .proxy:
      return "Create a scope-locked loopback reverse-proxy grant."
    case .raw:
      return "Reveal the plaintext credential."
    }
  }

  private func shellQuoted(_ value: String) -> String {
    let value = sanitizedDisplay(value)
    guard !value.isEmpty else { return "''" }
    let safe = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_-./:"))
    if value.unicodeScalars.allSatisfy({ safe.contains($0) }) { return value }
    return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }

  private func exec(_ req: RPCRequest, _ client: ClientIdentity, _ rid: String) throws
    -> RPCResponse
  {
    let p = try provision(req, client, mode: .exec, rid)
    let dir = try MaterialWriter.prepareDir(p.grant.grantID)
    let jar = try MaterialWriter.writeCookieJarNetscape(cookies: p.cookies, dir: dir)

    var r = RPCResponse(ok: true, requestID: rid)
    r.grant = p.grant
    r.materialPath = jar
    var env = ["COOKIE_JAR": jar]
    if let token = p.credential.tokenValue {
      env["SECRETBROKER_TOKEN"] = token  // generic, always set
      env["KEYBROKER_TOKEN"] = token  // compatibility for pre-rename child commands
      // Union of the credential's stored env names + any per-call names.
      let requestedNames = try validatedEnvironmentNames(req.envNames ?? [])
      let names = Set((p.credential.injectEnv ?? []) + requestedNames)
      for n in names where !n.isEmpty { env[n] = token }  // e.g. OPENAI_API_KEY, OPENAI_TOKEN
    }
    r.injectEnv = env
    if let cmd = req.command?.first, (cmd as NSString).lastPathComponent == "curl" {
      r.injectArgs = ["--cookie", jar]
    }
    return r
  }

  private func state(_ req: RPCRequest, _ client: ClientIdentity, _ rid: String) throws
    -> RPCResponse
  {
    let p = try provision(req, client, mode: .state, rid)
    let dir = try MaterialWriter.prepareDir(p.grant.grantID)
    let format = req.format ?? "playwright"
    let path: String
    switch format {
    case "netscape": path = try MaterialWriter.writeCookieJarNetscape(cookies: p.cookies, dir: dir)
    case "header": path = try MaterialWriter.writeHeader(cookies: p.cookies, dir: dir)
    case "playwright": path = try MaterialWriter.writeStorageState(cookies: p.cookies, dir: dir)
    default: throw SBError(.invalidArgs, "unsupported state format '\(format)'")
    }
    var r = RPCResponse(ok: true, requestID: rid)
    r.grant = p.grant
    r.stateFile = StateFileResult(
      path: path, format: format, scope: p.grant.scope,
      grantID: p.grant.grantID, expiresAt: p.grant.expiresAt)
    return r
  }

  private func grantProxy(_ req: RPCRequest, _ client: ClientIdentity, _ rid: String) throws
    -> RPCResponse
  {
    let p = try provision(req, client, mode: .proxy, rid)
    let scope = try Scope(p.grant.scope)
    let token = "pt_" + shortID()
    let authName: String?
    let authValue: String?
    if let secret = p.credential.tokenValue {
      if let h = p.credential.injectHeader, !h.isEmpty {
        authName = h
        authValue = secret  // e.g. X-API-Key: <token>
      } else {
        authName = "Authorization"
        authValue = "Bearer \(secret)"
      }
    } else {
      authName = nil
      authValue = nil  // cookie-set: no auth header
    }
    let pg = ProxyGrant(
      grantID: p.grant.grantID, token: token, host: scope.host,
      pathPrefix: scope.pathPrefix, upstreamScheme: scope.isLoopback ? "http" : "https",
      cookies: p.cookies,
      authHeaderName: authName, authHeaderValue: authValue,
      expiresAt: p.grant.expiresAt, usesRemaining: p.grant.maxUses)
    proxyStore.add(pg)

    var r = RPCResponse(ok: true, requestID: rid)
    r.grant = p.grant
    r.proxyEndpoint = "http://127.0.0.1:\(proxyPort)/g/\(p.grant.grantID)"
    r.proxyToken = token
    return r
  }

  private func getRaw(_ req: RPCRequest, _ client: ClientIdentity, _ rid: String) throws
    -> RPCResponse
  {
    guard req.raw == true else { throw SBError(.invalidArgs, "get requires --raw in MVP") }
    guard
      Contract.environmentValue("SECRETBROKER_ALLOW_RAW", legacy: "KEYBROKER_ALLOW_RAW") == "1"
    else {
      throw SBError(.policyForbidden, "raw output disabled; enable it in app settings")
    }
    guard let scopeStr = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = try Scope(scopeStr)
    let cred = try selectCredential(scope: scope, scopeStr: scopeStr, account: req.account)
    // Raw always forces a fresh biometric approval regardless of policy.
    guard try Biometry.authenticate(reason: "Expose RAW secret for '\(scopeStr)'") else {
      audit.append(
        client: client, scope: scopeStr, mode: "raw", decision: "denied",
        issuedVia: "each-time", grantID: nil, credentialSetID: cred.id,
        rawExposure: true, result: "APPROVAL_DENIED", requestID: rid)
      throw SBError(.approvalDenied, "approval denied")
    }
    let value: String
    switch cred.type {
    case .cookieSet:
      let cookies: [Cookie]
      if let live = cred.live {
        cookies = try fetchLiveCookies(
          scope: scope,
          profile: live.profile,
          browser: Browser(rawValue: live.browser) ?? .chrome
        )
      } else {
        cookies = cred.cookies.filter {
          scope.matches(cookieHost: $0.host, cookiePath: $0.path) && !$0.isExpired
        }
      }
      value = cookies.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
    case .token, .apiKey:
      value = cred.tokenValue ?? ""
    }
    audit.append(
      client: client, scope: scopeStr, mode: "raw", decision: "approved",
      issuedVia: "each-time", grantID: nil, credentialSetID: cred.id,
      rawExposure: true, result: "OK", requestID: rid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.rawValue = value
    return r
  }

  /// Return a credential's plaintext only to the signed app, after a fresh
  /// daemon-side biometric/password check. The app also authenticates before
  /// asking, providing defense in depth.
  private func reveal(_ req: RPCRequest, _ client: ClientIdentity, _ rid: String) throws
    -> RPCResponse
  {
    guard client.trusted == true,
      client.codeIdentifier == "com.secretbroker.app"
        || client.codeIdentifier == "com.keybroker.app" || Contract.devAllowUnsigned
    else {
      throw SBError(.policyForbidden, "reveal is only allowed from the signed SecretBroker app")
    }
    guard try Biometry.authenticate(reason: "Reveal a stored SecretBroker credential") else {
      throw SBError(.approvalDenied, "reveal approval denied")
    }
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    guard let cred = vault.all.first(where: { $0.id == id }) else {
      throw SBError(.scopeNotFound, "no credential \(id)")
    }
    let value: String
    switch cred.type {
    case .cookieSet:
      let cookies: [Cookie]
      if let live = cred.live {
        guard let scopeValue = cred.scopes.first else {
          throw SBError(.scopeNotFound, "live cookie credential has no scope")
        }
        let scope = try Scope(scopeValue)
        cookies = try fetchLiveCookies(
          scope: scope, profile: live.profile,
          browser: Browser(rawValue: live.browser) ?? .chrome)
      } else {
        cookies = cred.cookies
      }
      value = cookies.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
    case .token, .apiKey:
      value = cred.tokenValue ?? ""
    }
    audit.append(
      client: client, scope: cred.scopes.first ?? "-", mode: "reveal", decision: "approved",
      issuedVia: "app", grantID: nil, credentialSetID: cred.id,
      rawExposure: true, result: "OK", requestID: rid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.rawValue = value
    return r
  }

  private func removeCredential(_ req: RPCRequest, _ client: ClientIdentity, _ rid: String) throws
    -> RPCResponse
  {
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    let removed = try vault.remove(id: id)
    if removed { approval.reset() }
    audit.append(
      client: client, scope: "-", mode: "rm", decision: removed ? "approved" : "n/a",
      issuedVia: nil, grantID: nil, credentialSetID: id,
      rawExposure: false, result: removed ? "OK" : "SCOPE_NOT_FOUND", requestID: rid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = removed ? "removed \(id)" : "no such credential: \(id)"
    return r
  }

  private func release(_ req: RPCRequest, _ rid: String) throws -> RPCResponse {
    guard let gid = req.grantID else { throw SBError(.invalidArgs, "grant_id required") }
    guard MaterialWriter.isValidGrantID(gid) else {
      throw SBError(.invalidArgs, "invalid grant_id")
    }
    grants.revoke(id: gid)
    MaterialWriter.shred(grantID: gid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = "released \(gid)"
    return r
  }

  private func parseBrowser(_ value: String?) throws -> Browser {
    let name = (value ?? Browser.chrome.rawValue).lowercased()
    guard let browser = Browser(rawValue: name) else {
      throw SBError(.invalidArgs, "unsupported browser '\(name)'")
    }
    return browser
  }

  private func validatedScopes(_ values: [String]) throws -> [String] {
    try values.map { try Scope($0).raw }
  }

  private func validatedEnvironmentNames(_ values: [String]) throws -> [String] {
    guard values.count <= 32 else {
      throw SBError(.invalidArgs, "at most 32 environment variable names are allowed")
    }
    return try values.map { name in
      let scalars = name.unicodeScalars
      guard name.utf8.count <= 128,
        let first = scalars.first,
        first == "_" || CharacterSet.letters.contains(first),
        scalars.dropFirst().allSatisfy({
          $0 == "_" || CharacterSet.alphanumerics.contains($0)
        })
      else {
        throw SBError(.invalidArgs, "invalid environment variable name '\(name)'")
      }
      return name
    }
  }

  private func validatedHeaderName(_ value: String?) throws -> String? {
    guard let value, !value.isEmpty else { return nil }
    let allowed = CharacterSet(
      charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~"
    )
    guard value.utf8.count <= 256, value.unicodeScalars.allSatisfy(allowed.contains) else {
      throw SBError(.invalidArgs, "invalid HTTP header name '\(value)'")
    }
    return value
  }

  private func validatedBrowserProfile(_ value: String) throws -> String {
    guard !value.isEmpty, value.utf8.count <= 128,
      value != ".", value != "..",
      !value.contains("/"), !value.contains("\\"),
      !value.unicodeScalars.contains(where: {
        $0.properties.generalCategory == .control
      })
    else {
      throw SBError(.invalidArgs, "invalid browser profile name")
    }
    return value
  }

  private func fetchLiveCookies(
    scope: Scope, profile: String, browser: Browser
  ) throws -> [Cookie] {
    let result = try ChromeCookieStore.fetchResult(
      scope: scope, profile: profile, browser: browser)
    if result.decryptionFailures > 0 {
      log(
        "WARNING: skipped \(result.decryptionFailures) undecryptable cookie(s) "
          + "for \(scope.raw) from \(browser.rawValue):\(profile)")
    }
    return result.cookies
  }

  private func validatedCredentialName(_ value: String) throws -> String {
    guard !value.isEmpty, value.utf8.count <= 256,
      !value.unicodeScalars.contains(where: {
        $0.properties.generalCategory == .control
      })
    else {
      throw SBError(.invalidArgs, "invalid credential name")
    }
    return value
  }

  private func displayLabel(_ client: ClientIdentity) -> String {
    guard let label = client.declaredLabel, !label.isEmpty else { return "unlabeled client" }
    return String(sanitizedDisplay(label).prefix(128))
  }

  private func verifiedIdentityKey(_ client: ClientIdentity) -> String {
    client.codeSignature + "|" + (client.codeIdentifier ?? "-")
  }

  private func verifiedIdentityDisplay(_ client: ClientIdentity) -> String {
    let identifier = client.codeIdentifier ?? "unverified"
    let executable = sanitizedDisplay((client.exePath as NSString).lastPathComponent)
    return executable.isEmpty ? identifier : "\(identifier) (\(executable))"
  }

  private func credentialFingerprint(
    _ credential: CredentialSet, resolvedCookies: [Cookie]
  ) -> String {
    var components = [
      credential.id,
      credential.type.rawValue,
      credential.scopes.sorted().joined(separator: ","),
      credential.tokenValue ?? "",
    ]
    components.append(
      contentsOf:
        resolvedCookies
        .sorted { ($0.host, $0.path, $0.name) < ($1.host, $1.path, $1.name) }
        .map {
          "\($0.host)\u{0}\($0.path)\u{0}\($0.name)\u{0}\($0.value)"
        })
    let digest = SHA256.hash(data: Data(components.joined(separator: "\u{1f}").utf8))
    return digest.map { String(format: "%02x", $0) }.joined()
  }
}
