import CryptoKit
import Foundation
import SecretBrokerChrome
import SecretBrokerCore
import SecretBrokerVault

struct PreparedCommandCredentialRegistration {
  let credential: CredentialSet
  let recipe: ResolvedCommandRecipe
  let firstScope: String
}

struct PreparedExternalSecretRegistration {
  let record: ExternalSecretRecord
  let recipe: ResolvedExternalSecretRecipe
  let firstScope: String
  let expectedRevision: String?
}

struct PreparedExternalLoaderRegistration {
  let loader: ExternalLoaderDefinition
  let resolved: ResolvedExternalLoaderDefinition
  let expectedRevision: String?
}

final class Broker {
  let vault: Vault
  private let externalStore: ExternalSecretStore
  let policies: PolicyStore
  let audit: AuditLog
  private let grants = GrantManager()
  let approval: Approval
  let brokerState = BrokerState()
  var storedRevisions: [String: UUID] = [:]
  private let resolver = CredentialResolver()
  private let acquisitions: AcquisitionManager
  private let externalLoaderManager: ExternalSecretManager
  private let acquisitionGroups: AcquisitionGroups
  let proxyPort: Int
  private let proxyStore: ProxyGrantStore
  private let registry: ApproverRegistry
  let tasks = TaskStore()

  init(
    vault: Vault, externalStore: ExternalSecretStore, policies: PolicyStore,
    audit: AuditLog, registry: ApproverRegistry, proxyPort: Int,
    proxyStore: ProxyGrantStore, acquisitions: AcquisitionManager,
    externalLoaderManager: ExternalSecretManager
  ) {
    self.vault = vault
    self.externalStore = externalStore
    self.policies = policies
    self.audit = audit
    self.approval = Approval(registry: registry)
    self.acquisitions = acquisitions
    self.externalLoaderManager = externalLoaderManager
    self.acquisitionGroups = AcquisitionGroups(
      acquisitions: acquisitions, external: externalLoaderManager)
    self.proxyPort = proxyPort
    self.proxyStore = proxyStore
    self.registry = registry
    proxyStore.onUsedUp = { [weak self] in
      guard let self else { return }
      self.brokerState.withLock { self.sweepGrants() }
    }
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
        self.brokerState.withLock { self.sweepGrants() }
      }
    }
  }

  /// Ends and records grants and remembered approvals that expired or ran out
  /// of uses.
  private func sweepGrants() {
    sweepTasks()
    let now = Date()
    let remaining = proxyStore.remainingUses
    let ended = grants.remove { issued in
      issued.grant.expiresAt <= now
        || (issued.grant.mode == GrantMode.proxy.rawValue
          && remaining[issued.grant.grantID] == nil)
    }
    for issued in ended {
      let grant = issued.grant
      let expired = grant.expiresAt <= now
      // A used-up proxy grant holds nothing, and its ID must keep answering 410.
      if expired { discardGrantMaterials([grant.grantID]) }
      audit.append(
        client: issued.client, scope: grant.scope, mode: "expire", decision: "n/a",
        issuedVia: grant.issuedVia, grantID: grant.grantID,
        credentialSetID: issued.credentialID, rawExposure: false, result: "OK",
        requestID: shortID(),
        details: AuditDetails(
          credentialName: issued.credentialName, operation: issued.operation,
          expiresAt: grant.expiresAt,
          limits: issued.limits(remaining: remaining[grant.grantID]),
          endReason: expired ? "expired" : "used-up", credentials: issued.credentials))
    }
    for approval in approval.removeExpired(now: now) {
      auditRemembered(
        approval, client: approval.client, mode: "expire", reason: "expired", rid: shortID())
    }
    publishGrants()
  }

  private func auditRemembered(
    _ approval: Approval.Remembered, client: ClientIdentity, mode: String, reason: String,
    rid: String
  ) {
    audit.append(
      client: client, scope: approval.scope, mode: mode, decision: "n/a",
      issuedVia: approval.issuedVia, grantID: approval.id,
      credentialSetID: approval.credentialID, rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(
        credentialName: approval.credentialName, operation: approval.operation,
        expiresAt: approval.expiresAt, endReason: reason, credentials: approval.credentials))
  }

  /// Everything that currently works without another approval, newest first.
  private func activeGrants() -> [ActiveGrant] {
    let now = Date()
    let remaining = proxyStore.remainingUses
    let issued = grants.all.compactMap { issued -> ActiveGrant? in
      let grant = issued.grant
      let uses = remaining[grant.grantID]
      guard grant.expiresAt > now, grant.mode != GrantMode.proxy.rawValue || uses != nil
      else { return nil }
      return ActiveGrant(
        id: grant.grantID, kind: ActiveGrant.grantKind, credentialName: issued.credentialName,
        scope: grant.scope, mode: grant.mode, operation: issued.operation, client: issued.client,
        startedAt: issued.startedAt, expiresAt: grant.expiresAt,
        limits: issued.limits(remaining: uses), credentials: issued.credentials)
    }
    let remembered = approval.remembered.filter { $0.expiresAt > now }.map {
      ActiveGrant(
        id: $0.id, kind: ActiveGrant.rememberedKind, credentialName: $0.credentialName,
        scope: $0.scope, mode: $0.mode, operation: $0.operation, client: $0.client,
        startedAt: $0.startedAt, expiresAt: $0.expiresAt, credentials: $0.credentials)
    }
    return (issued + remembered + activeTasks()).sorted {
      ($0.startedAt, $0.id) > ($1.startedAt, $1.id)
    }
  }

  func publishGrants() {
    let active = activeGrants()
    registry.publish(
      GrantsChanged(
        count: active.count,
        nextExpiry: active.filter { $0.task?.finishing != true }.compactMap(\.expiresAt).min(),
        endedTask: tasks.lastEnded))
  }

  private func listGrants(_ rid: String) -> RPCResponse {
    let active = activeGrants()
    var bytes = 0
    // Stay below the wire frame limit; `count` still covers every grant.
    let listed = active.prefix { (grant: ActiveGrant) -> Bool in
      let operationBytes: Int = grant.operation?.utf8.count ?? 0
      let labelBytes: Int = grant.client.declaredLabel?.utf8.count ?? 0
      bytes += 2_048 + grant.scope.utf8.count
      bytes += operationBytes + labelBytes
      for use in grant.credentials ?? [] {
        bytes += 256 + use.name.utf8.count + use.scope.utf8.count
        bytes += use.envNames.reduce(0) { $0 + $1.utf8.count + 4 }
      }
      return bytes < 500_000
    }.map { grant in
      var grant = grant
      grant.client.capabilities = nil
      return grant
    }
    var r = RPCResponse(ok: true, requestID: rid)
    r.activeGrants = ActiveGrantList(
      grants: listed, count: active.count, nextExpiry: active.compactMap(\.expiresAt).min())
    return r
  }

  /// The approved text with every credential value the daemon knows masked.
  /// Values of on-demand credentials are known only after they are loaded.
  func maskedOperation(
    _ summary: String, tokens: [String?], cookies: [Cookie] = []
  ) -> String {
    let masked = valueMask(tokens: tokens, cookies: cookies).apply(to: summary)
    guard masked.utf8.count > AuditDetails.maxOperationBytes else { return masked }
    return String(decoding: masked.utf8.prefix(AuditDetails.maxOperationBytes), as: UTF8.self) + "…"
  }

  /// The caller with the same values masked in the name it gave. Shortened only
  /// afterwards, so that no part of a value remains.
  private func maskedClient(
    _ client: ClientIdentity, tokens: [String?] = [], cookies: [Cookie] = []
  ) -> ClientIdentity {
    guard let label = client.declaredLabel, !label.isEmpty else { return client }
    var client = client
    client.declaredLabel = shortenedText(
      valueMask(tokens: tokens, cookies: cookies).apply(to: label),
      bytes: ActivityText.maxNameBytes)
    return client
  }

  /// Masks every stored secret, but not cookies, whose values can be ordinary words.
  var secretMask: ValueMask { ValueMask(vault.all.compactMap(\.tokenValue)) }

  private func valueMask(tokens: [String?], cookies: [Cookie]) -> ValueMask {
    let stored = vault.all
    let secrets =
      stored.compactMap(\.tokenValue) + tokens.compactMap { $0 }
      + externalStore.all.compactMap(externalLoaderManager.cachedValue(for:))
    // Very short cookies are settings such as "1", and masking them would
    // make every record unreadable.
    let cookieValues = (stored.flatMap(\.cookies) + cookies).map(\.value).filter { $0.count >= 4 }
    return ValueMask(secrets + cookieValues)
  }

  func startExternalSecretLifecycle() {
    refreshExternalSecrets(trigger: .startup)
    Thread.detachNewThread { [weak self] in
      while true {
        Thread.sleep(forTimeInterval: 30)
        guard let self else { return }
        self.refreshExternalSecrets(trigger: .scheduled)
      }
    }
  }

  private func refreshExternalSecrets(trigger: ExternalLoaderTrigger) {
    let (context, records) = brokerState.withLock {
      (brokerState.request(), externalStore.all)
    }
    let now = Date()
    for record in records {
      let due = brokerState.withLock {
        guard !context.isCancelled, externalStore.record(id: record.id)?.revision == record.revision
        else { return false }
        if trigger == .startup { return record.source.refresh.loadOnStart }
        return record.source.refresh.intervalSeconds != nil
          && externalLoaderManager.runtimeInfo(for: record).nextRefreshAt.map { $0 <= now } == true
      }
      guard due else { continue }
      do {
        let recipe = try resolveExternalRecord(record)
        brokerState.withLock {
          guard !context.isCancelled,
            externalStore.record(id: record.id)?.revision == record.revision
          else { return }
          externalLoaderManager.refreshInBackground(recipe: recipe, trigger: trigger)
        }
      } catch {
        log("external secret '\(record.id)' could not be prepared for refresh")
      }
    }
  }

  private enum PreparedRPC {
    case addCommand(PreparedCommandCredentialRegistration)
    case testCommand(PreparedCommandCredentialRegistration)
    case addExternal(PreparedExternalSecretRegistration)
    case updateExternal(PreparedExternalSecretRegistration)
    case testExternal(PreparedExternalSecretRegistration)
    case addLoader(PreparedExternalLoaderRegistration)
    case updateLoader(PreparedExternalLoaderRegistration)
  }

  private func prepare(_ req: RPCRequest, client: ClientIdentity) throws -> PreparedRPC? {
    switch (req.op, req.acquisitionID) {
    case ("add_command", _):
      return try .addCommand(prepareCommandCredential(req))
    case ("test_command", nil):
      try requireCommandTestApp(client)
      return try .testCommand(prepareCommandTest(req))
    case ("add_external", _), ("update_external", _), ("test_external", nil):
      try requireExternalApp(client, action: "configure external secrets")
      let prepared = try prepareExternalSecret(req, testing: req.op == "test_external")
      switch req.op {
      case "add_external": return .addExternal(prepared)
      case "update_external": return .updateExternal(prepared)
      default: return .testExternal(prepared)
      }
    case ("add_external_loader", _), ("update_external_loader", _):
      try requireExternalLoaderApp(client, action: "configure external loaders")
      let prepared = try prepareExternalLoader(req)
      return req.op == "add_external_loader" ? .addLoader(prepared) : .updateLoader(prepared)
    default:
      return nil
    }
  }

  func handle(
    _ req: RPCRequest, client: ClientIdentity, disconnected: @escaping () -> Bool
  ) -> RPCResponse {
    let rid = shortID()
    do {
      guard req.op == "whoami" || client.trusted == true else {
        throw SBError(.policyForbidden, "caller is not a trusted SecretBroker client")
      }
      // Lease renewal runs on the acquisition managers' own locks.
      if req.op == "acquisition_status" {
        return try acquisitionStatus(req, client, rid)
      }
      // Reading a long log must not delay other requests, such as panic.
      if req.op == "audit" { return try auditList(req, rid) }
      let (context, client) = brokerState.withLock {
        // `whoami` answers anyone, so it must not reveal whether a value matches.
        (
          brokerState.request(disconnected: disconnected),
          req.op == "whoami" ? client : maskedClient(client)
        )
      }
      let prepared = try prepare(req, client: client)
      return try brokerState.withLock {
        try context.check()
        defer { publishGrants() }
        switch prepared {
        case .addCommand(let value): return try addCommandCredential(value, client, rid, context)
        case .testCommand(let value): return try startCommandTest(value, client, rid, context)
        case .addExternal(let value): return try addExternalSecret(value, client, rid, context)
        case .updateExternal(let value):
          return try updateExternalSecret(value, client, rid, context)
        case .testExternal(let value): return try startExternalTest(value, client, rid, context)
        case .addLoader(let value): return try addExternalLoader(value, client, rid, context)
        case .updateLoader(let value): return try updateExternalLoader(value, client, rid, context)
        case nil: return try route(req, client, rid, context)
        }
      }
    } catch let e as SBError {
      var err = e
      err.requestID = rid
      return .failure(err, requestID: rid)
    } catch {
      return .failure(SBError(.internal, "\(error)", requestID: rid), requestID: rid)
    }
  }

  var auditWriteWarning: String? { audit.writeWarning }

  private func route(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    // Never ignore the list and go on with one credential.
    guard req.credentials == nil || req.op == "exec" else {
      throw SBError(.invalidArgs, "only exec can use several credentials")
    }
    switch req.op {
    case "status": return status(rid)
    case "whoami": return whoami(client, rid)
    case "scopes": return scopes(rid)
    case "list": return list(rid)
    case "list_grants": return listGrants(rid)
    case "panic": return panic(client, rid)
    case "import_chrome": return try importChrome(req, client, rid, context)
    case "request_scope": return try requestScope(req, client, rid, context)
    case "add": return try addCredential(req, client, rid)
    case "update_credential": return try updateCredential(req, client, rid)
    case "test_command": return try resumeCommandTest(req, client, rid)
    case "get_external": return try getExternalSecret(req, client, rid, context)
    case "test_external": return try resumeExternalOperation(req, client, rid, purpose: .test)
    case "refresh_external": return try refreshExternal(req, client, rid, context)
    case "list_external_loaders": return try listExternalLoaders(client, rid)
    case "get_external_loader": return try getExternalLoader(req, client, rid, context)
    case "rm_external_loader": return try removeExternalLoader(req, client, rid)
    case "scope_add": return try modifyScopes(req, adding: true, client: client, rid, context)
    case "scope_rm": return try modifyScopes(req, adding: false, client: client, rid, context)
    case "policy_set": return try policySet(req, client, rid, context)
    case "policy_rm": return try policyRemove(req, client, rid, context)
    case "policy_list": return policyList(rid)
    case "exec": return try exec(req, client, rid, context)
    case "state": return try state(req, client, rid, context)
    case "grant": return try grantProxy(req, client, rid, context)
    case "get": return try getRaw(req, client, rid, context)
    case "reveal": return try reveal(req, client, rid, context)
    case "rm": return try removeCredential(req, client, rid, context)
    case "release": return try release(req, client, rid)
    case "task_start": return try startTask(req, client, rid, context)
    case "task_status": return try taskStatus(client, rid)
    case "task_push": return try startPush(req, client, rid, context)
    case "task_push_result": return try pushResult(req, client, rid, context)
    case "task_pull_request": return try changePullRequest(req, client, rid, context)
    case "task_checks": return try viewBranch(req, client, rid, context)
    case "task_end": return try endOwnTask(client, rid)
    case "acquisition_cancel": return try acquisitionCancel(req, client, rid)
    default: throw SBError(.invalidArgs, "unknown op '\(req.op)'")
    }
  }

  func abandon(_ request: RPCRequest, response: RPCResponse, client: ClientIdentity) {
    if let grant = response.grant {
      brokerState.withLock {
        discardGrant(grant.grantID)
        publishGrants()
      }
    }
    if let task = response.task, ["task_start", "task_push"].contains(request.op) {
      brokerState.withLock {
        if let permit = response.pushTicket.flatMap({ tasks.permits[$0.id] }) {
          abandonPush(permit)
        } else if request.op == "task_start" {
          _ = endTask(id: task.id, client: client, byUser: false, rid: response.requestID)
        }
        publishGrants()
      }
    }
    if let acquisition = response.acquisition,
      request.op != "acquisition_status", request.op != "acquisition_cancel"
    {
      do {
        var request = RPCRequest(op: "acquisition_cancel")
        request.acquisitionID = acquisition.id
        request.acquisitionMessage = "request client disconnected"
        _ = try brokerState.withLock {
          try acquisitionCancel(request, client, response.requestID)
        }
      } catch {
        log("could not cancel disconnected acquisition \(acquisition.id): \(error)")
      }
    }
  }

  // MARK: - read-only ops

  private func status(_ rid: String) -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    r.status = StatusInfo(
      server: Contract.serverName, contract: Contract.version,
      vaultState: "unlocked", credentialCount: vault.count + externalStore.count,
      activeGrants: activeGrants().filter { $0.kind == ActiveGrant.grantKind }.count,
      activeAcquisitions: acquisitions.activeCount + externalLoaderManager.activeCount)
    let notices = audit.notices
    r.status?.auditNotices = notices.isEmpty ? nil : notices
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
        infos.append(
          ScopeInfo(
            scope: s, type: cs.type, sensitive: cs.sensitive, expired: expired,
            sourceKind:
              cs.commandSource != nil ? "on-demand" : (cs.live != nil ? "browser" : "local"),
            mayRequireInteraction: cs.commandSource.map { !$0.interactive.isEmpty }))
      }
    }
    for record in externalStore.all {
      let state = externalLoaderManager.runtimeInfo(for: record).state
      for scope in record.scopes {
        infos.append(
          ScopeInfo(
            scope: scope, type: .token, sensitive: true, expired: false,
            sourceKind: "external", mayRequireInteraction: true,
            availability: state))
      }
    }
    var r = RPCResponse(ok: true, requestID: rid)
    r.scopes = infos
    return r
  }

  private func list(_ rid: String) -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials =
      vault.all.map(CredentialMeta.init(from:))
      + externalStore.all.map {
        CredentialMeta(from: $0, runtime: externalLoaderManager.runtimeInfo(for: $0))
      }
    return r
  }

  private func auditList(_ req: RPCRequest, _ rid: String) throws -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    if req.verify == true {
      let v = audit.verify()
      let older = audit.verifyOlder()
      r.auditChain = AuditChain(
        intact: v.ok && older.allSatisfy(\.ok),
        verifiedEvents: older.reduce(v.count) { $0 + $1.count })
      r.message =
        v.ok
        ? "audit chain OK (\(v.count) event(s))"
        : "TAMPER DETECTED at event #\(v.brokenAt ?? -1) (\(v.count) valid before it)"
      for log in older where !log.ok {
        r.message! += "\nTAMPER DETECTED in the older log \(log.name) at event #\(log.count)"
      }
      for notice in audit.notices { r.message! += "\nWARNING: \(notice)" }
      return r
    }
    let since = req.since.flatMap(parseDuration)
    guard let limit = req.limit else {
      r.audit = audit.read(sinceSeconds: since)
      return r
    }
    let outcome = try req.outcome.map { value in
      guard let outcome = AuditOutcome(rawValue: value) else {
        throw SBError(.invalidArgs, "unknown audit outcome '\(sanitizedDisplay(value))'")
      }
      return outcome
    }
    r.auditPage = try audit.page(
      limit: min(max(limit, 1), 200), cursor: req.cursor, sinceSeconds: since,
      credentialID: req.credentialSetID, outcome: outcome)
    return r
  }

  private func policyRemove(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    guard let scope = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let label = req.policyClient ?? "*"
    try changePolicy(
      scope: scope, clientLabel: label, to: nil, mode: "policy-rm", client, rid, context)
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = "removed policy \(scope) [\(label)]"
    return r
  }

  private func policyList(_ rid: String) -> RPCResponse {
    var r = RPCResponse(ok: true, requestID: rid)
    r.policies = policies.all()
    return r
  }

  // MARK: - management ops

  private func panic(_ client: ClientIdentity, _ rid: String) -> RPCResponse {
    let hadAccess = !approval.remembered.isEmpty || !tasks.bySession.isEmpty
    let result = revokeAll(message: "cancelled by panic", shuttingDown: false).result
    let unchanged =
      !hadAccess && result.revokedGrants == 0 && result.revokedProxyGrants == 0
      && result.cancelledAcquisitions == 0 && result.clearedExternalSecrets == 0
    audit.append(
      client: client, scope: "*", mode: "panic", decision: "n/a",
      issuedVia: nil, grantID: nil, credentialSetID: nil,
      rawExposure: false, result: "OK", requestID: rid,
      details: unchanged ? AuditDetails(unchanged: true) : nil)
    var r = RPCResponse(ok: true, requestID: rid)
    r.panic = result
    r.message =
      "revoked \(result.revokedGrants) grant(s), discarded \(result.revokedProxyGrants) active proxy record(s), "
      + "cancelled \(result.cancelledAcquisitions) acquisition(s), cleared "
      + "\(result.clearedExternalSecrets) external secret(s), shredded material"
    return r
  }

  func shutdown() -> Bool {
    brokerState.withLock {
      revokeAll(message: "owner app exited", shuttingDown: true).stoppingProcesses
    }
  }

  private func revokeAll(message: String, shuttingDown: Bool) -> (
    result: PanicResult, stoppingProcesses: Bool
  ) {
    brokerState.revokeAll(shuttingDown: shuttingDown)
    approval.reset()
    endAllTasks()
    let ids = grants.revokeAll()
    let proxyRevoked = proxyStore.revokeAll()
    let acquisitionsCancelled = acquisitions.cancelAll(message: message)
    let externalCleared = externalLoaderManager.clearAll(message: message)
    MaterialWriter.shredAll()
    return (
      PanicResult(
        revokedGrants: ids.count, revokedProxyGrants: proxyRevoked,
        cancelledAcquisitions: acquisitionsCancelled + externalCleared.cancelledJobs,
        clearedExternalSecrets: externalCleared.cachedSecrets),
      acquisitionsCancelled > 0 || externalCleared.activeFlights > 0
    )
  }

  private func importChrome(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws
    -> RPCResponse
  {
    guard let scopeStr = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = try Scope(scopeStr)
    let profile = try validatedBrowserProfile(req.profile ?? "Default")
    let browser = try parseBrowser(req.browser)
    // Read once now: verifies access (and triggers the one-time keychain allow)
    // and gives a count for the confirmation message.
    let cookies = try context.prepare {
      try fetchLiveCookies(scope: scope, profile: profile, browser: browser)
    }
    let snapshot = req.snapshot == true
    let name = try importName(req.name, host: scope.host)
    let issuedVia = try confirmManagement(
      client: client, rid: rid, context, scope: scopeStr, subject: scopeStr, mode: "import",
      credentialName: name, credentialID: nil, kind: "import",
      summary: importSummary(
        label: displayLabel(client), scope: scopeStr, source: "\(browser.rawValue):\(profile)",
        name: name, cookies: cookies, snapshot: snapshot),
      reason: "Import the \(scopeStr) login session", app: .app,
      validate: { try requireUnusedName(name) })

    let cs: CredentialSet
    if snapshot {
      cs = CredentialSet(
        id: "cs_" + shortID(), name: name,
        type: .cookieSet, scopes: [scope.raw],
        source: "\(browser.rawValue):\(profile) (snapshot)", sensitive: true,
        createdAt: Date(), cookies: cookies)
    } else {
      // Live: store only the reference; cookies are re-read fresh per request.
      cs = CredentialSet(
        id: "cs_" + shortID(), name: name,
        type: .cookieSet, scopes: [scope.raw],
        source: "\(browser.rawValue):\(profile) (live)", sensitive: true,
        createdAt: Date(), cookies: [],
        live: LiveCookieSource(browser: browser.rawValue, profile: profile))
    }
    try vault.add(cs)
    audit.append(
      client: maskedClient(client, cookies: cookies), scope: scopeStr, mode: "import",
      decision: "approved",
      issuedVia: issuedVia, grantID: nil, credentialSetID: cs.id,
      rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(credentialName: cs.name))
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
  private func requestScope(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws
    -> RPCResponse
  {
    guard let scopeStr = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = try Scope(scopeStr)
    let profile = try validatedBrowserProfile(req.profile ?? "Default")
    let browser = try parseBrowser(req.browser)
    let cookies = try context.prepare {
      try fetchLiveCookies(scope: scope, profile: profile, browser: browser)
    }
    guard !cookies.isEmpty else {
      throw SBError(
        .credentialExpired,
        "no cookies for '\(scopeStr)' in \(browser.rawValue):\(profile) — log in there first")
    }
    let names = cookies.map { $0.name }
    let name = try importName(req.name, host: scope.host)
    let issuedVia = try confirmManagement(
      client: client, rid: rid, context, scope: scopeStr, subject: scopeStr, mode: "import",
      credentialName: name, credentialID: nil, kind: "import",
      summary: importSummary(
        label: displayLabel(client), scope: scopeStr, source: "\(browser.rawValue):\(profile)",
        name: name, cookies: cookies, snapshot: false),
      reason: "Import the \(scopeStr) login session", app: .app, alwaysAsk: true,
      validate: { try requireUnusedName(name) })

    let cs = CredentialSet(
      id: "cs_" + shortID(), name: name,
      type: .cookieSet, scopes: [scope.raw],
      source: "\(browser.rawValue):\(profile) (live)", sensitive: true,
      createdAt: Date(), cookies: [],
      live: LiveCookieSource(browser: browser.rawValue, profile: profile))
    try vault.add(cs)
    audit.append(
      client: maskedClient(client, cookies: cookies), scope: scopeStr, mode: "import",
      decision: "approved",
      issuedVia: issuedVia, grantID: nil, credentialSetID: cs.id,
      rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(credentialName: cs.name))
    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials = [CredentialMeta(from: cs)]
    r.importedCookies = names
    r.message =
      "imported \(cookies.count) cookie(s) for \(scope.host) (live): \(names.joined(separator: ", "))"
    return r
  }

  private func addCredential(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    guard let name = req.name, let value = req.value else {
      throw SBError(.invalidArgs, "name and value required")
    }
    let validatedName = try validatedCredentialName(name)
    try requireUnusedName(validatedName)
    let type = try secretCredentialType(req.type)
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
    auditManagement(
      client: maskedClient(client), rid: rid,
      subject: credentialSubject(validatedName, scopes), mode: "add",
      credentialID: cs.id, name: validatedName, issuedVia: nil)
    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials = [CredentialMeta(from: cs)]
    r.message =
      "added '\(validatedName)'"
      + (scopes.isEmpty ? "" : " for \(scopes.joined(separator: ", "))")
    return r
  }

  /// App-only edit of a stored Secret. An omitted field keeps its current value; an empty
  /// `envNames` or `header` restores the default. The old value is never returned.
  private func updateCredential(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    guard client.trusted == true, client.role == .app else {
      throw SBError(.policyForbidden, "only the current SecretBroker app can edit a credential")
    }
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    guard let existing = vault.all.first(where: { $0.id == id }) else {
      throw SBError(.scopeNotFound, "no credential \(id)")
    }
    guard existing.type == .token, existing.commandSource == nil else {
      throw SBError(.invalidArgs, "only a stored Secret can be edited")
    }
    let name = try req.name.map(validatedCredentialName) ?? existing.name
    if name != existing.name { try requireUnusedName(name, except: id) }
    let value = req.value ?? existing.tokenValue
    guard value?.isEmpty == false else {
      throw SBError(.invalidArgs, "the value must not be empty")
    }
    var envNames = existing.injectEnv
    if let requested = req.envNames {
      let validated = try validatedEnvironmentNames(requested)
      envNames = validated.isEmpty ? nil : validated
    }
    let header = try req.header == nil ? existing.injectHeader : validatedHeaderName(req.header)

    let deliveryChanged =
      value != existing.tokenValue || envNames != existing.injectEnv
      || header != existing.injectHeader
    guard deliveryChanged || name != existing.name else {
      var unchanged = RPCResponse(ok: true, requestID: rid)
      unchanged.credentials = [CredentialMeta(from: existing)]
      unchanged.message = "no changes to save"
      return unchanged
    }

    var changes: [String] = []
    if name != existing.name { changes.append("rename to “\(sanitizedDisplay(name))”") }
    if value != existing.tokenValue { changes.append("replace value") }
    if envNames != existing.injectEnv { changes.append("change environment variables") }
    if header != existing.injectHeader { changes.append("change proxy header") }
    func record(_ result: String) {
      auditManagement(
        client: maskedClient(client, tokens: [value]), rid: rid,
        subject: credentialSubject(existing.name, existing.scopes) + " "
          + changes.joined(separator: ", "),
        mode: deliveryChanged ? "credential-update" : "credential-rename", credentialID: id,
        name: existing.name, issuedVia: "app", result: result)
    }
    do {
      try vault.update(id: id) { credential in
        credential.name = name
        credential.tokenValue = value
        credential.injectEnv = envNames
        credential.injectHeader = header
      }
    } catch {
      record(SBErrorCode.internal.rawValue)
      throw SBError(.internal, "the vault could not be written. The credential is unchanged.")
    }
    // Prompts and cached approvals describe the old credential, including its name.
    storedRevisions[id] = UUID()
    approval.reset()
    endTasks(credentialID: id)
    if deliveryChanged {
      revokeCredentialGrants(id)
    } else {
      grants.rename(credentialSetID: id, to: name)
    }
    record("OK")

    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials = vault.all.first { $0.id == id }.map { [CredentialMeta(from: $0)] }
    r.message = "updated '\(name)'"
    return r
  }

  /// Performs filesystem-heavy executable hashing outside the serialized broker
  /// queue. No command runs and no broker state changes in this phase.
  func prepareCommandCredential(
    _ req: RPCRequest
  ) throws -> PreparedCommandCredentialRegistration {
    try approval.needsApp(.commandProvider)
    guard let name = req.name, let source = req.commandSource else {
      throw SBError(.invalidArgs, "name and command source required")
    }
    let validatedName = try validatedCredentialName(name)
    let type = try secretCredentialType(req.type)
    let scopes = try validatedScopes(req.scopes ?? req.scope.map { [$0] } ?? [])
    guard let firstScope = scopes.first else {
      throw SBError(.invalidArgs, "command provider requires at least one scope")
    }
    let envNames = try validatedEnvironmentNames(req.envNames ?? [])
    let header = try validatedHeaderName(req.header)
    let candidate = CredentialSet(
      id: "cs_" + shortID(), name: validatedName, type: type,
      scopes: scopes, source: "command", sensitive: true, createdAt: Date(),
      injectEnv: envNames.isEmpty ? nil : envNames, injectHeader: header,
      commandSource: source)
    let prepared = try resolver.prepareCommandRegistration(credential: candidate)
    return PreparedCommandCredentialRegistration(
      credential: prepared.credential, recipe: prepared.recipe,
      firstScope: firstScope)
  }

  /// Resolves the complete recipe used by the App form's Test Command button.
  /// Provider metadata is not required and the recipe is never stored.
  func prepareCommandTest(
    _ req: RPCRequest
  ) throws -> PreparedCommandCredentialRegistration {
    guard let source = req.commandSource else {
      throw SBError(.invalidArgs, "credential command required")
    }
    let testSource = CommandCredentialSource(
      capture: source.capture, interactive: source.interactive, parse: source.parse,
      workingDirectory: source.workingDirectory,
      timeoutSeconds: source.timeoutSeconds)
    let candidate = CredentialSet(
      id: "ct_" + shortID(), name: "Unsaved command provider", type: .token,
      scopes: ["test.invalid"], source: "command-test", sensitive: true,
      createdAt: Date(), commandSource: testSource)
    let prepared = try resolver.prepareCommandRegistration(credential: candidate)
    return PreparedCommandCredentialRegistration(
      credential: prepared.credential, recipe: prepared.recipe,
      firstScope: "-")
  }

  /// Register a user-reviewed command recipe. The recipe is executable code,
  /// so provisioning always requires a fresh one-time approval and authentication.
  func addCommandCredential(
    _ prepared: PreparedCommandCredentialRegistration,
    _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    guard client.trusted == true else {
      throw SBError(.policyForbidden, "caller is not a trusted SecretBroker client")
    }
    try approval.needsApp(.commandProvider)
    let credential = prepared.credential
    let recipe = prepared.recipe
    let firstScope = prepared.firstScope
    let summary =
      "Add command provider “\(sanitizedDisplay(credential.name))” for "
      + credential.scopes.map(sanitizedDisplay).joined(separator: ", ") + ".\n"
      + recipe.summary
    try requireUnusedName(credential.name)
    let decision = try approval.decideProvisioning(
      context, scopeDisplay: firstScope, label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client),
      mode: "provider-add", credentialName: credential.name, kind: "provider-add",
      summary: summary, reason: "Add the \(credential.name) command provider",
      app: .commandProvider,
      validate: { try requireUnusedName(credential.name) })
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: firstScope, mode: "provider-add",
        decision: timedOut ? "timeout" : "denied", issuedVia: "provider-add",
        grantID: nil, credentialSetID: nil, rawExposure: false,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid,
        details: AuditDetails(
          credentialName: credential.name, notShown: context.wasShown ? nil : true))
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut ? "provider approval timed out" : "provider approval denied")
    }
    try vault.add(credential)
    approval.reset()
    audit.append(
      client: client, scope: firstScope, mode: "provider-add", decision: "approved",
      issuedVia: "provider-add", grantID: nil, credentialSetID: credential.id,
      rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(credentialName: credential.name))
    var response = RPCResponse(ok: true, requestID: rid)
    response.credentials = [CredentialMeta(from: credential)]
    response.message = "added command provider '\(credential.name)'"
    return response
  }

  /// Starts an ephemeral, fully approved acquisition for the App form's Test
  /// Command button. The candidate recipe is never stored.
  func startCommandTest(
    _ prepared: PreparedCommandCredentialRegistration,
    _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireCommandTestApp(client)
    try approval.needsApp(.commandProvider)
    let scope = prepared.firstScope
    let recipe = prepared.recipe
    let pipeline = recipe.parse == nil ? "Credential" : "Credential → Parse"
    let summary =
      "Test this unsaved command provider. SecretBroker first runs \(pipeline). "
      + "If that fails, it runs each Sign-in command in Terminal and retries \(pipeline).\n"
      + recipe.summary
    let decision = try approval.decideProvisioning(
      context, scopeDisplay: scope, label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client),
      mode: "provider-command-test", credentialName: "Unsaved command provider",
      kind: "provider-test", summary: summary,
      reason: "Test the unsaved command provider", app: .commandProvider)
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: scope, mode: "provider-command-test",
        decision: timedOut ? "timeout" : "denied", issuedVia: "provider-test", grantID: nil,
        credentialSetID: nil, rawExposure: false,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid,
        details: AuditDetails(
          credentialName: prepared.credential.name, notShown: context.wasShown ? nil : true))
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut ? "command test approval timed out" : "command test approval denied")
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.acquisition = acquisitions.start(
      recipe: recipe, scope: scope, requestFingerprint: recipe.fingerprint,
      requestID: rid, client: client, issuedVia: decision.issuedVia,
      purpose: .commandTest)
    return response
  }

  private func resumeCommandTest(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireCommandTestApp(client)
    guard let acquisitionID = req.acquisitionID else {
      throw SBError(.internal, "command test was not prepared by the socket server")
    }
    var response = RPCResponse(ok: true, requestID: rid)
    switch try acquisitions.consumeTest(id: acquisitionID, client: client) {
    case .pending(let info):
      response.acquisition = info
    case .succeeded:
      response.message = "Command flow produced a valid credential and discarded it"
    }
    return response
  }

  /// Resolves and content-binds a reusable Loader definition without running
  /// it. Existing IDs, timestamps, and revisions are daemon-owned.
  func prepareExternalLoader(
    _ req: RPCRequest
  ) throws -> PreparedExternalLoaderRegistration {
    try approval.needsApp(.externalLoader)
    guard let draft = req.externalLoader else {
      throw SBError(.invalidArgs, "external loader definition required")
    }
    let name = try validatedCredentialName(draft.name)
    let now = Date()
    let existing: ExternalLoaderDefinition?
    let expectedRevision: String?
    if req.op == "update_external_loader" {
      guard let id = req.credentialSetID, let current = externalStore.loader(id: id) else {
        throw SBError(.scopeNotFound, "external loader not found")
      }
      guard let expected = req.expectedRevision, expected == current.revision else {
        throw SBError(.policyForbidden, "external loader changed; reload it before saving")
      }
      existing = current
      expectedRevision = expected
    } else {
      existing = nil
      expectedRevision = nil
    }
    let candidate = ExternalLoaderDefinition(
      id: existing?.id ?? ("ldr_" + shortID()),
      revision: "ldrr_" + shortID(), name: name, program: draft.program,
      defaultParse: draft.defaultParse, createdAt: existing?.createdAt ?? now,
      updatedAt: now)
    let resolved = try resolver.prepareExternalLoaderRegistration(loader: candidate)
    return PreparedExternalLoaderRegistration(
      loader: resolved.definition, resolved: resolved,
      expectedRevision: expectedRevision)
  }

  func addExternalLoader(
    _ prepared: PreparedExternalLoaderRegistration,
    _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireExternalLoaderApp(client, action: "add an external loader")
    let loader = prepared.loader
    let decision = try approval.decideProvisioning(
      context, scopeDisplay: "-", label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-loader-add",
      credentialName: loader.name, kind: "external-loader-add",
      summary: "Add reusable Loader “\(sanitizedDisplay(loader.name))”.\n"
        + prepared.resolved.summary,
      reason: "Add the \(loader.name) external loader", app: .externalLoader)
    try requireManagementApproval(
      decision, client: client, scope: "-", mode: "external-loader-add",
      credentialID: loader.id, name: loader.name, rid: rid, context)
    try externalStore.addLoader(loader)
    approval.reset()
    audit.append(
      client: client, scope: "-", mode: "external-loader-add", decision: "approved",
      issuedVia: decision.issuedVia, grantID: nil, credentialSetID: loader.id,
      rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(credentialName: loader.name))
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalLoader = loader
    response.message = "added external loader '\(loader.name)'"
    return response
  }

  func updateExternalLoader(
    _ prepared: PreparedExternalLoaderRegistration,
    _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireExternalLoaderApp(client, action: "update an external loader")
    guard let expectedRevision = prepared.expectedRevision,
      let current = externalStore.loader(id: prepared.loader.id),
      current.revision == expectedRevision
    else {
      throw SBError(.policyForbidden, "external loader changed; reload it before saving")
    }
    let dependents = externalStore.dependentRecords(loaderID: current.id)
    func validateUpdate() throws {
      guard externalStore.loader(id: current.id)?.revision == expectedRevision else {
        throw SBError(.policyForbidden, "external loader changed; reload it before saving")
      }
      let revisions = Set(dependents.map(\.revision))
      let currentRevisions = Set(
        externalStore.dependentRecords(loaderID: current.id).map(\.revision))
      guard revisions == currentRevisions else {
        throw SBError(.policyForbidden, "dependent external secrets changed; review them again")
      }
    }
    let impact = dependents.map { record in
      "• \(sanitizedDisplay(record.name)): "
        + record.scopes.map(sanitizedDisplay).joined(separator: ", ")
    }.joined(separator: "\n")
    let summary =
      "Update reusable Loader “\(sanitizedDisplay(prepared.loader.name))”.\n"
      + "Affected External Secrets (\(dependents.count)):\n"
      + (impact.isEmpty ? "• None" : impact) + "\n"
      + prepared.resolved.summary
    guard summary.utf8.count <= 32_768 else {
      throw SBError(.invalidArgs, "external loader impact summary exceeds 32 KiB")
    }
    let decision = try approval.decideProvisioning(
      context, scopeDisplay: "-", label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-loader-update",
      credentialName: prepared.loader.name, kind: "external-loader-update",
      summary: summary, reason: "Update the \(prepared.loader.name) external loader",
      app: .externalLoader,
      validate: validateUpdate)
    try requireManagementApproval(
      decision, client: client, scope: "-", mode: "external-loader-update",
      credentialID: prepared.loader.id, name: prepared.loader.name, rid: rid, context)

    // Revoke runtime authority before the atomic registry mutation. If the
    // write fails, the old configuration remains stored but no old plaintext
    // or grant is silently restored.
    for record in dependents {
      externalLoaderManager.clear(id: record.id, message: "external loader changed")
      revokeCredentialGrants(record.id)
    }
    let affected = try externalStore.updateLoader(
      prepared.loader, expectedRevision: expectedRevision)
    approval.reset()
    audit.append(
      client: client, scope: "-", mode: "external-loader-update",
      decision: "approved", issuedVia: decision.issuedVia, grantID: nil,
      credentialSetID: prepared.loader.id, rawExposure: false, result: "OK",
      requestID: rid,
      details: AuditDetails(credentialName: prepared.loader.name))
    for record in affected {
      audit.append(
        client: client, scope: record.scopes.first ?? "-",
        mode: "external-loader-rebind", decision: "approved",
        issuedVia: decision.issuedVia, grantID: nil,
        credentialSetID: record.id, rawExposure: false, result: "OK",
        requestID: rid,
        details: AuditDetails(credentialName: record.name))
      if record.source.refresh.loadOnStart,
        let recipe = try? resolveExternalRecord(record)
      {
        externalLoaderManager.refreshInBackground(recipe: recipe, trigger: .manual)
      }
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalLoader = prepared.loader
    response.message =
      "updated external loader '\(prepared.loader.name)' and rebound \(affected.count) secret(s)"
    return response
  }

  private func listExternalLoaders(
    _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalLoaderApp(client, action: "list external loaders")
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalLoaders = externalStore.loaderMetas().sorted {
      $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
    }
    return response
  }

  private func getExternalLoader(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireExternalLoaderApp(client, action: "edit an external loader")
    guard let id = req.credentialSetID, let loader = externalStore.loader(id: id) else {
      throw SBError(.scopeNotFound, "external loader not found")
    }
    guard
      try approval.authenticate(
        context, reason: "Edit an External Loader definition",
        validate: {
          guard externalStore.loader(id: id)?.revision == loader.revision else {
            throw SBError(.policyForbidden, "external loader changed; reload it and retry")
          }
        })
    else {
      throw SBError(.approvalDenied, "edit approval denied")
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalLoader = loader
    return response
  }

  private func removeExternalLoader(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalLoaderApp(client, action: "remove an external loader")
    guard let id = req.credentialSetID, let expected = req.expectedRevision,
      let loader = externalStore.loader(id: id)
    else {
      throw SBError(.scopeNotFound, "external loader not found")
    }
    guard loader.revision == expected else {
      throw SBError(.policyForbidden, "external loader changed; reload it before removing")
    }
    let removed = try externalStore.removeLoader(id: id)
    audit.append(
      client: client, scope: "-", mode: "external-loader-rm",
      decision: removed ? "approved" : "n/a", issuedVia: "app", grantID: nil,
      credentialSetID: id, rawExposure: false,
      result: removed ? "OK" : "SCOPE_NOT_FOUND", requestID: rid,
      details: AuditDetails(credentialName: loader.name))
    var response = RPCResponse(ok: true, requestID: rid)
    response.message = removed ? "removed external loader '\(loader.name)'" : "no such loader"
    return response
  }

  /// Resolves and content-binds an External Secret definition without running
  /// it. SocketServer performs this filesystem-heavy phase outside the broker
  /// queue, then passes the immutable result to the approval phase.
  func prepareExternalSecret(
    _ req: RPCRequest, testing: Bool = false
  ) throws -> PreparedExternalSecretRegistration {
    try approval.needsApp(.externalSecret)
    guard let source = req.externalSource else {
      throw SBError(.invalidArgs, "external secret source required")
    }
    let name = testing ? "Unsaved external secret" : try validatedCredentialName(req.name ?? "")
    let scopes =
      testing
      ? ["test.invalid"]
      : try validatedScopes(req.scopes ?? req.scope.map { [$0] } ?? [])
    guard let firstScope = scopes.first else {
      throw SBError(.invalidArgs, "external secret requires at least one scope")
    }
    let envNames = try validatedEnvironmentNames(req.envNames ?? [])
    let header = try validatedHeaderName(req.header)
    let existing =
      req.op == "update_external"
      ? req.credentialSetID.flatMap(externalStore.record(id:)) : nil
    if req.op == "update_external", existing == nil {
      throw SBError(.scopeNotFound, "external secret not found")
    }
    let expectedRevision: String?
    if existing != nil {
      guard let supplied = req.expectedRevision else {
        throw SBError(.invalidArgs, "external secret update revision required")
      }
      expectedRevision = supplied
    } else {
      expectedRevision = nil
    }
    if let existing, expectedRevision != existing.revision {
      throw SBError(.policyForbidden, "external secret changed; reload it before saving")
    }
    guard let loader = externalStore.loader(id: source.loader.loaderID),
      loader.revision == source.loader.approvedRevision
    else {
      throw SBError(.policyForbidden, "selected external loader revision is no longer current")
    }
    let record = ExternalSecretRecord(
      id: existing?.id ?? ((testing ? "xt_" : "xs_") + shortID()),
      revision: "xr_" + shortID(), name: name, scopes: scopes,
      createdAt: existing?.createdAt ?? Date(), lastUsedAt: existing?.lastUsedAt,
      injectEnv: envNames.isEmpty ? nil : envNames, injectHeader: header,
      source: source)
    let prepared = try resolver.prepareExternalRegistration(record: record, loader: loader)
    return PreparedExternalSecretRegistration(
      record: prepared.record, recipe: prepared.recipe, firstScope: firstScope,
      expectedRevision: expectedRevision)
  }

  func updateExternalSecret(
    _ prepared: PreparedExternalSecretRegistration,
    _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "update an external secret")
    guard let expectedRevision = prepared.expectedRevision else {
      throw SBError(.invalidArgs, "external secret update revision required")
    }
    let record = prepared.record
    func validateUpdate() throws {
      guard let current = externalStore.record(id: record.id) else {
        throw SBError(.scopeNotFound, "external secret not found")
      }
      guard current.revision == expectedRevision else {
        throw SBError(.policyForbidden, "external secret changed; reload it before saving")
      }
      if current.name != record.name { try requireUnusedName(record.name, except: record.id) }
      try requireLoaderBinding(record)
    }
    try validateUpdate()
    let decision = try approval.decideProvisioning(
      context, scopeDisplay: prepared.firstScope, label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-update",
      credentialName: record.name, kind: "external-update",
      summary: "Update external secret “\(sanitizedDisplay(record.name))”.\n"
        + prepared.recipe.summary,
      reason: "Update the \(record.name) external secret", app: .externalSecret,
      validate: validateUpdate)
    try requireManagementApproval(
      decision, client: client, scope: prepared.firstScope, mode: "external-update",
      credentialID: record.id, name: record.name, rid: rid, context)
    externalLoaderManager.clear(id: record.id)
    revokeCredentialGrants(record.id)
    try externalStore.updateRecord(record, expectedRevision: expectedRevision)
    approval.reset()
    audit.append(
      client: client, scope: prepared.firstScope, mode: "external-update",
      decision: "approved", issuedVia: decision.issuedVia, grantID: nil,
      credentialSetID: record.id, rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(credentialName: record.name))
    if record.source.refresh.loadOnStart {
      externalLoaderManager.refreshInBackground(recipe: prepared.recipe, trigger: .manual)
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalRecordRevision = record.revision
    response.credentials = [
      CredentialMeta(from: record, runtime: externalLoaderManager.runtimeInfo(for: record))
    ]
    response.message = "updated external secret '\(record.name)'"
    return response
  }

  private func getExternalSecret(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "edit an external secret")
    guard let id = req.credentialSetID, let record = externalStore.record(id: id) else {
      throw SBError(.scopeNotFound, "external secret not found")
    }
    guard
      try approval.authenticate(
        context, reason: "Edit an External Secret definition",
        validate: {
          try requireExternalRevision(record)
        })
    else {
      throw SBError(.approvalDenied, "edit approval denied")
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalSource = record.source
    response.externalRecordRevision = record.revision
    response.credentials = [
      CredentialMeta(from: record, runtime: externalLoaderManager.runtimeInfo(for: record))
    ]
    return response
  }

  func addExternalSecret(
    _ prepared: PreparedExternalSecretRegistration,
    _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "add an external secret")
    let record = prepared.record
    let summary =
      "Connect external secret “\(sanitizedDisplay(record.name))” for "
      + record.scopes.map(sanitizedDisplay).joined(separator: ", ") + ".\n"
      + prepared.recipe.summary
    let decision = try approval.decideProvisioning(
      context, scopeDisplay: prepared.firstScope, label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client),
      mode: "external-add", credentialName: record.name, kind: "external-add",
      summary: summary, reason: "Connect the \(record.name) external secret", app: .externalSecret,
      validate: {
        try requireUnusedName(record.name)
        try requireLoaderBinding(record)
      })
    try requireManagementApproval(
      decision, client: client, scope: prepared.firstScope, mode: "external-add",
      credentialID: record.id, name: record.name, rid: rid, context)
    try externalStore.upsert(record)
    approval.reset()
    audit.append(
      client: client, scope: prepared.firstScope, mode: "external-add",
      decision: "approved", issuedVia: decision.issuedVia, grantID: nil,
      credentialSetID: record.id, rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(credentialName: record.name))
    if record.source.refresh.loadOnStart {
      externalLoaderManager.refreshInBackground(recipe: prepared.recipe, trigger: .startup)
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalRecordRevision = record.revision
    response.credentials = [
      CredentialMeta(from: record, runtime: externalLoaderManager.runtimeInfo(for: record))
    ]
    response.message = "connected external secret '\(record.name)'"
    return response
  }

  func startExternalTest(
    _ prepared: PreparedExternalSecretRegistration,
    _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "test an external loader")
    let summary =
      "Test this unsaved external loader. The resulting plaintext is validated "
      + "and discarded.\n" + prepared.recipe.summary
    let decision = try approval.decideProvisioning(
      context, scopeDisplay: "-", label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-test",
      credentialName: prepared.record.name, kind: "external-test",
      summary: summary, reason: "Test the unsaved external loader", app: .externalSecret,
      validate: { try requireLoaderBinding(prepared.record) })
    try requireManagementApproval(
      decision, client: client, scope: "-", mode: "external-test",
      credentialID: prepared.record.id, name: prepared.record.name, rid: rid, context)
    var response = RPCResponse(ok: true, requestID: rid)
    response.acquisition = externalLoaderManager.start(
      recipe: prepared.recipe, scope: "-",
      requestFingerprint: prepared.recipe.fingerprint, requestID: rid,
      client: client, issuedVia: decision.issuedVia, purpose: .test,
      trigger: .test)
    return response
  }

  private func refreshExternal(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "refresh an external secret")
    if req.acquisitionID != nil {
      return try resumeExternalOperation(req, client, rid, purpose: .refresh)
    }
    guard let id = req.credentialSetID, let record = externalStore.record(id: id) else {
      throw SBError(.scopeNotFound, "external secret not found")
    }
    let recipe = try context.prepare { try resolveExternalRecord(record) }
    try requireExternalRevision(record)
    let decision = try approval.decideProvisioning(
      context, scopeDisplay: record.scopes.first ?? "-", label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-refresh",
      credentialName: record.name, kind: "external-refresh",
      summary: "Refresh “\(sanitizedDisplay(record.name))”.\n" + recipe.summary,
      reason: "Refresh the \(record.name) external secret", app: .externalSecret,
      validate: { try requireExternalRevision(record) })
    try requireManagementApproval(
      decision, client: client, scope: record.scopes.first ?? "-",
      mode: "external-refresh", credentialID: record.id, name: record.name, rid: rid, context)
    var response = RPCResponse(ok: true, requestID: rid)
    response.acquisition = externalLoaderManager.start(
      recipe: recipe, scope: record.scopes.first ?? "-",
      requestFingerprint: recipe.fingerprint, requestID: rid, client: client,
      issuedVia: decision.issuedVia, purpose: .refresh, trigger: .manual)
    return response
  }

  private func resumeExternalOperation(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String,
    purpose: ExternalSecretJobPurpose
  ) throws -> RPCResponse {
    try requireExternalApp(
      client, action: purpose == .test ? "test an external loader" : "refresh an external secret")
    guard let id = req.acquisitionID else {
      throw SBError(.invalidArgs, "external load id required")
    }
    var response = RPCResponse(ok: true, requestID: rid)
    let expectedCredentialID: String?
    if purpose == .refresh {
      guard let credentialID = req.credentialSetID else {
        throw SBError(.invalidArgs, "external secret id required")
      }
      expectedCredentialID = credentialID
    } else {
      expectedCredentialID = nil
    }
    switch try externalLoaderManager.consumeOperation(
      id: id, client: client, expectedPurpose: purpose,
      expectedCredentialID: expectedCredentialID)
    {
    case .pending(let info): response.acquisition = info
    case .succeeded:
      response.message =
        purpose == .test
        ? "External loader produced a valid secret and discarded it"
        : "External secret refreshed"
    }
    return response
  }

  private func requireCommandTestApp(_ client: ClientIdentity) throws {
    guard client.trusted == true, client.role == .app,
      client.capabilities?.contains(Contract.commandProviderCapability) == true
    else {
      throw SBError(.policyForbidden, "only the current SecretBroker app can test a command")
    }
  }

  private func requireExternalRevision(_ record: ExternalSecretRecord) throws {
    guard externalStore.record(id: record.id)?.revision == record.revision else {
      throw SBError(.policyForbidden, "external secret changed; reload it and retry")
    }
    try requireLoaderBinding(record)
  }

  func requireStoredRevision(id: String, revision: UUID?) throws {
    guard storedRevisions[id] == revision, vault.all.contains(where: { $0.id == id }) else {
      throw SBError(.approvalDenied, "credential changed during approval")
    }
  }

  private func requireLoaderBinding(_ record: ExternalSecretRecord) throws {
    let binding = record.source.loader
    guard externalStore.loader(id: binding.loaderID)?.revision == binding.approvedRevision else {
      throw SBError(.policyForbidden, "selected external loader revision is no longer current")
    }
  }

  private func requireExternalApp(_ client: ClientIdentity, action: String) throws {
    guard client.trusted == true, client.role == .app,
      client.capabilities?.contains(Contract.externalSecretCapability) == true,
      client.capabilities?.contains(Contract.externalLoaderLibraryCapability) == true
    else {
      throw SBError(.policyForbidden, "only the current SecretBroker app can \(action)")
    }
  }

  private func requireExternalLoaderApp(
    _ client: ClientIdentity, action: String
  ) throws {
    guard client.trusted == true, client.role == .app,
      client.capabilities?.contains(Contract.externalLoaderLibraryCapability) == true
    else {
      throw SBError(.policyForbidden, "only the current SecretBroker app can \(action)")
    }
  }

  private func resolveExternalRecord(
    _ record: ExternalSecretRecord
  ) throws -> ResolvedExternalSecretRecipe {
    guard let loader = externalStore.loader(id: record.source.loader.loaderID) else {
      throw SBError(.policyForbidden, "external secret references a missing loader")
    }
    return try resolver.resolveExternal(record: record, loader: loader)
  }

  private func requireManagementApproval(
    _ decision: Approval.Decision, client: ClientIdentity, scope: String,
    mode: String, credentialID: String?, name: String, rid: String, _ context: BrokerState.Request
  ) throws {
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: scope, mode: mode,
        decision: timedOut ? "timeout" : "denied",
        issuedVia: decision.issuedVia, grantID: nil, credentialSetID: credentialID,
        rawExposure: false,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid,
        details: AuditDetails(credentialName: name, notShown: context.wasShown ? nil : true))
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut ? "approval timed out" : "approval denied")
    }
  }

  /// Approves a change that widens access or cannot be undone. A change made in
  /// the App itself was already confirmed there; the App is recognized by its
  /// verified code identity, never by a field in the request.
  private func confirmManagement(
    client: ClientIdentity, rid: String, _ context: BrokerState.Request,
    scope: String, subject: String, mode: String,
    credentialName: String, credentialID: String?, kind: String,
    summary: String, reason: String, app: Approval.AppRequirement = .management,
    alwaysAsk: Bool = false, validate: () throws -> Void
  ) throws -> String {
    if !alwaysAsk, client.trusted == true, client.role == .app { return "app" }
    let decision: Approval.Decision
    do {
      decision = try approval.decideProvisioning(
        context, scopeDisplay: scope, label: displayLabel(client),
        identityDisplay: verifiedIdentityDisplay(client), mode: mode,
        credentialName: credentialName, kind: kind, summary: summary, reason: reason,
        app: app, validate: validate)
    } catch {
      audit.append(
        client: client, scope: subject, mode: mode, decision: "denied", issuedVia: kind,
        grantID: nil, credentialSetID: credentialID, rawExposure: false,
        result: ((error as? SBError)?.code ?? .internal).rawValue, requestID: rid,
        details: AuditDetails(
          credentialName: credentialName, notShown: context.wasShown ? nil : true))
      throw error
    }
    try requireManagementApproval(
      decision, client: client, scope: subject, mode: mode, credentialID: credentialID,
      name: credentialName, rid: rid, context)
    return decision.issuedVia
  }

  /// `issuedVia` is nil for changes that need no approval.
  private func auditManagement(
    client: ClientIdentity, rid: String, subject: String, mode: String,
    credentialID: String?, name: String?, issuedVia: String?, result: String = "OK",
    unchanged: Bool = false
  ) {
    audit.append(
      client: client, scope: subject, mode: mode,
      decision: issuedVia == nil ? "n/a" : "approved", issuedVia: issuedVia, grantID: nil,
      credentialSetID: credentialID, rawExposure: false, result: result, requestID: rid,
      details: AuditDetails(credentialName: name, unchanged: unchanged ? true : nil))
  }

  private func credentialSubject(_ name: String, _ scopes: [String]) -> String {
    "credential “\(sanitizedDisplay(name))” ("
      + (scopes.isEmpty ? "no scopes" : scopes.map(sanitizedDisplay).joined(separator: ", ")) + ")"
  }

  /// Approvals and `--account` identify a credential by name, so a new one must
  /// not look like an existing one. Existing duplicates keep working.
  private func requireUnusedName(_ name: String, except id: String? = nil) throws {
    guard !isNameUsed(name, except: id) else {
      throw SBError(
        .invalidArgs,
        "a credential named '\(sanitizedDisplay(name))' already exists; choose another name")
    }
  }

  private func isNameUsed(_ name: String, except id: String? = nil) -> Bool {
    let key = Self.nameKey(name)
    return vault.all.contains { $0.id != id && Self.nameKey($0.name) == key }
      || externalStore.all.contains { $0.id != id && Self.nameKey($0.name) == key }
  }

  private static func nameKey(_ name: String) -> String {
    String(
      String.UnicodeScalarView(
        name.precomposedStringWithCompatibilityMapping.unicodeScalars.filter {
          $0.properties.generalCategory != .format
        })
    ).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  }

  /// An explicit name must be unused. The default host name gets a number,
  /// because callers such as MCP cannot choose one; the prompt shows it.
  private func importName(_ requested: String?, host: String) throws -> String {
    if let requested {
      let name = try validatedCredentialName(requested)
      try requireUnusedName(name)
      return name
    }
    var name = host
    var number = 2
    while isNameUsed(name) {
      name = "\(host) \(number)"
      number += 1
    }
    return try validatedCredentialName(name)
  }

  private func importSummary(
    label: String, scope: String, source: String, name: String, cookies: [Cookie], snapshot: Bool
  ) -> String {
    let names = cookies.prefix(8).map { sanitizedDisplay($0.name) }.joined(separator: ", ")
    return "Self-reported label “\(label)” requests the \(scope) login session from "
      + "\(sanitizedDisplay(source)), saved as “\(sanitizedDisplay(name))”.\n"
      + (snapshot
        ? "SecretBroker will store a copy of \(cookies.count) cookie(s)"
        : "SecretBroker will import \(cookies.count) cookie(s)")
      + (cookies.isEmpty ? "" : ": \(names)")
      + (cookies.count > 8 ? " …(+\(cookies.count - 8))" : "")
  }

  private func modifyScopes(
    _ req: RPCRequest, adding: Bool, client: ClientIdentity, _ rid: String,
    _ context: BrokerState.Request
  ) throws -> RPCResponse {
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    let targets = try validatedScopes(req.scopes ?? req.scope.map { [$0] } ?? [])
    guard !targets.isEmpty else { throw SBError(.invalidArgs, "at least one scope required") }
    guard let existing = vault.all.first(where: { $0.id == id }) else {
      throw SBError(.scopeNotFound, "no credential \(id)")
    }
    let revision = storedRevisions[id]
    let newTargets = targets.filter { !existing.scopes.contains($0) }
    let provider = existing.commandSource != nil
    let mode = (provider ? "provider-" : "") + (adding ? "scope-add" : "scope-rm")
    let subject =
      credentialSubject(existing.name, existing.scopes)
      + (adding ? " add " : " remove ") + targets.joined(separator: ", ")
    var issuedVia: String?
    if adding, !newTargets.isEmpty {
      let added = newTargets.map(sanitizedDisplay).joined(separator: ", ")
      var summary =
        "Allow credential “\(sanitizedDisplay(existing.name))” to be used for: \(added).\n"
        + "Current scopes: "
        + (existing.scopes.isEmpty
          ? "none" : existing.scopes.map(sanitizedDisplay).joined(separator: ", "))
      if provider {
        guard
          case .command(let recipe) = try resolver.prepare(
            credential: existing, scope: Scope(newTargets[0]))
        else {
          throw SBError(
            .policyForbidden,
            "command-provider scope changes require an updated SecretBroker app")
        }
        summary += "\n" + recipe.summary
      }
      issuedVia = try confirmManagement(
        client: client, rid: rid, context, scope: newTargets[0], subject: subject, mode: mode,
        credentialName: existing.name, credentialID: id,
        kind: provider ? "provider-add" : "scope-add", summary: summary,
        reason: "Expand the \(sanitizedDisplay(existing.name)) credential scopes",
        app: provider ? .commandProvider : .management, alwaysAsk: provider,
        validate: { try requireStoredRevision(id: id, revision: revision) })
    }
    let found = try vault.update(id: id) { cs in
      if adding {
        for s in targets where !cs.scopes.contains(s) { cs.scopes.append(s) }
      } else {
        cs.scopes.removeAll { targets.contains($0) }
      }
    }
    guard found else { throw SBError(.scopeNotFound, "no credential \(id)") }
    let cred = vault.all.first { $0.id == id }
    if cred?.scopes != existing.scopes {
      storedRevisions[id] = UUID()
      approval.reset()
      endTasks(credentialID: id)
      if !adding {
        _ = acquisitions.cancel(credentialID: id, message: "credential scopes changed")
        revokeCredentialGrants(id)
      }
    }
    auditManagement(
      client: client, rid: rid, subject: subject, mode: mode, credentialID: id,
      name: existing.name, issuedVia: issuedVia, unchanged: cred?.scopes == existing.scopes)
    var r = RPCResponse(ok: true, requestID: rid)
    if let cred { r.credentials = [CredentialMeta(from: cred)] }
    r.message = "scopes: " + ((cred?.scopes ?? []).joined(separator: ", "))
    return r
  }

  /// Sets (`policy`) or removes (nil) one rule. Any lookup that becomes looser
  /// needs approval, including one that falls back to a broader rule.
  private func changePolicy(
    scope: String, clientLabel: String, to policy: Policy?, mode: String,
    _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws {
    let current = policies.all()
    var updated = current
    updated.removeAll { $0.scope == scope && $0.clientLabel == clientLabel }
    if let policy { updated.append(policy) }
    // Shortened one by one, so that the modes stay readable.
    let key =
      [scope, clientLabel].map {
        shortenedText(sanitizedDisplay($0), bytes: ActivityText.maxNameBytes)
      }.joined(separator: " [") + "]"
    let before = PolicyRules.resolve(current, scope: scope, clientLabel: clientLabel)
    let after = PolicyRules.resolve(updated, scope: scope, clientLabel: clientLabel)
    let subject = "\(key): \(before.modeDescription) to \(after.modeDescription)"

    let loosened = PolicyRules.loosened(from: current, to: updated)
    var issuedVia: String?
    if !loosened.isEmpty {
      let shown = loosened.prefix(8).map { change in
        "\(change.scope == "*" ? "Any other host" : sanitizedDisplay(change.scope)), "
          + "\(change.clientLabel == "*" ? "any other client" : sanitizedDisplay(change.clientLabel))"
          + ": \(change.before.modeDescription) to \(change.after.modeDescription)"
      }
      issuedVia = try confirmManagement(
        client: client, rid: rid, context, scope: scope, subject: subject, mode: mode,
        credentialName: "Approval policy", credentialID: nil, kind: "policy-relax",
        summary: "\(policy == nil ? "Remove" : "Set") the approval policy for "
          + "\(scope == "*" ? "all hosts" : sanitizedDisplay(scope)) and "
          + "\(clientLabel == "*" ? "all clients" : sanitizedDisplay(clientLabel)). "
          + "SecretBroker will ask less often:\n" + shown.joined(separator: "\n")
          + (loosened.count > 8 ? "\nand \(loosened.count - 8) more" : ""),
        reason: "Relax the approval policy for \(sanitizedDisplay(scope))",
        validate: {
          guard self.policies.all() == current else {
            throw SBError(.approvalDenied, "policies changed during approval")
          }
        })
    }
    try policies.replace(current, with: updated)
    approval.reset()
    var saved = current.first { $0.scope == scope && $0.clientLabel == clientLabel }
    saved?.replacedMode = nil  // only informs the user
    if saved != policy { endAllTasks(reason: "policy-changed") }
    auditManagement(
      client: client, rid: rid, subject: subject, mode: mode, credentialID: nil,
      name: nil, issuedVia: issuedVia, unchanged: updated == current)
  }

  private func policySet(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    guard let scopeValue = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = scopeValue == "*" ? "*" : try Scope(scopeValue).host
    let mode = try PolicyMode(setting: req.policyMode ?? PolicyMode.eachTime.rawValue)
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
    try changePolicy(
      scope: scope, clientLabel: pol.clientLabel, to: pol, mode: "policy-set",
      client, rid, context)
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = "policy set: \(scope) [\(pol.clientLabel)] = \(mode.rawValue)"
    return r
  }

  // MARK: - provisioning (exec / state / raw)

  private enum SelectedCredential {
    case stored(CredentialSet)
    case external(ExternalSecretRecord)

    var id: String {
      switch self {
      case .stored(let credential): return credential.id
      case .external(let record): return record.id
      }
    }

    var name: String {
      switch self {
      case .stored(let credential): return credential.name
      case .external(let record): return record.name
      }
    }

    var isSensitive: Bool {
      switch self {
      case .stored(let credential): return credential.sensitive
      case .external: return true
      }
    }
  }

  private func selectProvisioningCredential(
    scope: Scope, scopeStr: String, account: String?
  ) throws -> SelectedCredential {
    let candidates =
      vault.matchingAll(scope: scope).map(SelectedCredential.stored)
      + externalStore.matchingAll(scope: scope).map(SelectedCredential.external)
    guard !candidates.isEmpty else {
      throw SBError(.scopeNotFound, "no credential for scope '\(scopeStr)'")
    }
    if let account {
      guard let picked = candidates.first(where: { $0.name == account }) else {
        throw SBError(
          .scopeNotFound, "no credential named '\(account)' for scope '\(scopeStr)'",
          detail: ["available": candidates.map(\.name).joined(separator: ", ")])
      }
      return picked
    }
    if candidates.count == 1 { return candidates[0] }
    throw SBError(
      .invalidArgs, "'\(scopeStr)' has \(candidates.count) credentials — pass account=<name>",
      detail: ["accounts": candidates.map(\.name).joined(separator: ", ")])
  }

  private struct ProvisionOptions: Encodable {
    let scope: String
    let mode: GrantMode
    let account: String?
    let command: [String]?
    let commandContext: CommandContext?
    let commandTarget: CommandTarget?
    let envNames: [String]
    let format: String?
    let ttl: Int
    let maxUses: Int

    init(
      request: RPCRequest, scope: String, mode: GrantMode, policy: Policy, envNames: [String]
    ) throws {
      self.scope = scope
      self.mode = mode
      self.account = request.account
      self.command = mode == .exec ? request.command : nil
      self.commandContext = mode == .exec ? request.commandContext : nil
      self.commandTarget = mode == .exec ? request.commandTarget : nil
      self.envNames = envNames
      self.format = mode == .state ? (request.format ?? "playwright") : nil
      if let value = request.ttl {
        guard let parsed = parseDuration(value) else {
          throw SBError(.invalidArgs, "invalid TTL '\(value)'")
        }
        self.ttl = parsed
      } else {
        self.ttl = policy.defaultTTL
      }
      // Grant expiry must fit in the four-digit year used on the ISO8601 wire.
      guard ttl > 0, Date().timeIntervalSince1970 + TimeInterval(ttl) < 253_402_300_799
      else { throw SBError(.invalidArgs, "grant TTL is out of range") }
      self.maxUses = request.maxUses ?? policy.defaultMaxUses
      guard maxUses > 0 else { throw SBError(.invalidArgs, "max uses must be positive") }
    }

    func fingerprint(source: String, revision: UUID?, policy: Policy) throws -> String {
      struct Binding: Encodable {
        let delivery: ProvisionOptions
        let source: String
        let revision: UUID?
        let policy: Policy
      }
      return try Broker.digest(
        Binding(delivery: self, source: source, revision: revision, policy: policy))
    }
  }

  private static func digest(_ value: some Encodable) throws -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let digest = SHA256.hash(data: try encoder.encode(value))
    return digest.map { String(format: "%02x", $0) }.joined()
  }

  private struct Provisioned {
    let grant: Grant
    let options: ProvisionOptions
    let cookies: [Cookie]
    let credential: CredentialSet
    let token: String?
    let decision: Approval.Decision
    /// The approved text, safe to record and show later.
    let operation: String
  }

  private enum ProvisionResult {
    case ready(Provisioned)
    case acquisition(AcquisitionInfo)
  }

  private func provision(
    _ req: RPCRequest, _ client: ClientIdentity, mode: GrantMode, _ rid: String,
    _ context: BrokerState.Request
  ) throws -> ProvisionResult {
    guard let scopeStr = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = try Scope(scopeStr)
    let label = displayLabel(client)
    let identityDisplay = verifiedIdentityDisplay(client)
    let policyClient = client.codeIdentifier ?? verifiedIdentityKey(client)
    let policy = policies.resolve(scopeHost: scope.host, clientLabel: policyClient)
    let environment =
      mode == .exec ? try validatedEnvironmentNames(req.envNames ?? []).sorted() : []
    let options = try ProvisionOptions(
      request: req, scope: scope.raw, mode: mode, policy: policy, envNames: environment)
    let summary = try approvalSummary(options)
    let selected = try selectProvisioningCredential(
      scope: scope, scopeStr: scopeStr, account: req.account)
    let storedRevision = storedRevisions[selected.id]

    func validate() throws {
      guard policies.resolve(scopeHost: scope.host, clientLabel: policyClient) == policy
      else { throw SBError(.approvalDenied, "release policy changed during approval") }
      switch selected {
      case .stored:
        try requireStoredRevision(id: selected.id, revision: storedRevision)
      case .external(let record):
        try requireExternalRevision(record)
      }
      guard
        try selectProvisioningCredential(
          scope: scope, scopeStr: scopeStr, account: req.account
        ).id == selected.id
      else { throw SBError(.approvalDenied, "selected credential changed during approval") }
    }

    func ready(_ resolved: ResolvedCredential, _ decision: Approval.Decision) -> ProvisionResult {
      let grant = grants.prepare(
        scope: options.scope, mode: options.mode.rawValue,
        credentialSetID: resolved.credential.id,
        ttl: options.ttl, maxUses: options.maxUses, issuedVia: decision.issuedVia)
      return .ready(
        Provisioned(
          grant: grant, options: options, cookies: resolved.cookies,
          credential: resolved.credential, token: resolved.token, decision: decision,
          operation: maskedOperation(summary, tokens: [resolved.token], cookies: resolved.cookies)))
    }

    func decide(
      _ resolved: ResolvedCredential? = nil, sourceFingerprint: String,
      requestFingerprint: String, sensitive: Bool,
      forceOnce: Bool = false, app: Approval.AppRequirement = .none,
      detail: String = ""
    ) throws -> Approval.Decision {
      // Without a known program and directory, a later request that looks the
      // same could run something else.
      let operation = maskedOperation(
        summary, tokens: [resolved?.token], cookies: resolved?.cookies ?? [])
      let client = maskedClient(client, tokens: [resolved?.token], cookies: resolved?.cookies ?? [])
      let forceOnce = forceOnce || (mode == .exec && options.commandTarget == nil)
      let decision = try approval.decide(
        context, scopeDisplay: scope.raw, label: label, identityDisplay: identityDisplay,
        mode: forceOnce ? .eachTime : policy.mode,
        requestMode: mode.rawValue, sensitive: sensitive,
        credentialName: sanitizedDisplay(selected.name),
        credentialFingerprint: sourceFingerprint, requestFingerprint: requestFingerprint,
        policyWindowSecs: policy.reuseSeconds, requestSummary: summary + detail,
        reason:
          "Release '\(scope.raw)' to \(identityDisplay) (self-reported label: \(label), \(mode.rawValue))",
        grantTTLSeconds: options.ttl, proxyMaxUses: mode == .proxy ? options.maxUses : nil,
        app: app, client: client, credentialID: selected.id, operation: operation,
        validate: validate)
      try requireApproval(
        decision, client: client, scope: scope.raw, mode: mode,
        credentialID: selected.id, rid: rid,
        details: AuditDetails(
          credentialName: selected.name, operation: operation,
          notShown: context.wasShown ? nil : true))
      return decision
    }

    switch selected {
    case .stored(let credential):
      let prepared = try context.prepare {
        try resolver.prepare(credential: credential, scope: scope)
      }
      try validate()
      let fingerprint = try options.fingerprint(
        source: prepared.fingerprint, revision: storedRevision, policy: policy)
      switch prepared {
      case .command(let recipe):
        guard mode == .exec || mode == .proxy else {
          throw SBError(.invalidArgs, "command providers support exec and proxy delivery only")
        }
        guard client.capabilities?.contains(Contract.commandProviderCapability) == true else {
          throw SBError(
            .invalidArgs, "this credential requires a client with command-provider support")
        }
        try approval.needsApp(.commandProvider)
        if let acquisitionID = req.acquisitionID {
          try context.check()
          switch try acquisitions.consume(
            id: acquisitionID, client: client, credentialID: credential.id,
            requestFingerprint: fingerprint)
          {
          case .pending(let info): return .acquisition(info)
          case .ready(let secret, let issuedVia):
            return ready(resolver.withToken(recipe, token: secret), .approved(issuedVia))
          }
        }
        let decision = try decide(
          sourceFingerprint: recipe.fingerprint, requestFingerprint: fingerprint, sensitive: true,
          forceOnce: true, app: .commandProvider,
          detail: "\nCredential provider:\n" + recipe.summary)
        return .acquisition(
          acquisitions.start(
            recipe: recipe, scope: scope.raw, requestFingerprint: fingerprint,
            requestID: rid, client: client, issuedVia: decision.issuedVia))
      case .ready(let resolved):
        guard req.acquisitionID == nil else {
          throw SBError(.policyForbidden, "acquisition is not bound to this credential")
        }
        let decision = try decide(
          resolved, sourceFingerprint: resolved.fingerprint, requestFingerprint: fingerprint,
          sensitive: credential.sensitive)
        guard resolved.cookies.allSatisfy({ !$0.isExpired }) else {
          throw SBError(.credentialExpired, "cookies expired during approval")
        }
        return ready(resolved, decision)
      }
    case .external(let record):
      guard mode == .exec || mode == .proxy else {
        throw SBError(.invalidArgs, "external secrets support exec and proxy delivery only")
      }
      guard client.capabilities?.contains(Contract.externalSecretCapability) == true else {
        throw SBError(
          .invalidArgs, "this credential requires a client with external-secret support")
      }
      try approval.needsApp(.externalSecret)
      let recipe = try context.prepare { try resolveExternalRecord(record) }
      try validate()
      let fingerprint = try options.fingerprint(
        source: recipe.fingerprint, revision: nil, policy: policy)
      if let acquisitionID = req.acquisitionID {
        try context.check()
        switch try externalLoaderManager.consume(
          id: acquisitionID, client: client, credentialID: record.id,
          revision: record.revision, requestFingerprint: fingerprint)
        {
        case .pending(let info): return .acquisition(info)
        case .ready(let secret, let issuedVia):
          return ready(resolver.withToken(recipe, token: secret), .approved(issuedVia))
        }
      }
      if let secret = externalLoaderManager.cachedValue(for: record) {
        let resolved = resolver.withToken(recipe, token: secret)
        let decision = try decide(
          resolved, sourceFingerprint: resolved.fingerprint, requestFingerprint: fingerprint,
          sensitive: true,
          app: .externalSecret)
        guard externalLoaderManager.cachedValue(for: record) == secret else {
          throw SBError(.credentialExpired, "external secret changed or expired during approval")
        }
        return ready(resolved, decision)
      }
      guard record.source.refresh.loadOnDemand else {
        throw SBError(
          .credentialExpired,
          "external secret is not loaded and on-demand loading is disabled")
      }
      let decision = try decide(
        sourceFingerprint: recipe.fingerprint, requestFingerprint: fingerprint, sensitive: true,
        forceOnce: true, app: .externalSecret, detail: "\nExternal loader:\n" + recipe.summary)
      return .acquisition(
        externalLoaderManager.start(
          recipe: recipe, scope: scope.raw, requestFingerprint: fingerprint,
          requestID: rid, client: client, issuedVia: decision.issuedVia))
    }
  }

  private func commitProvision(_ p: Provisioned, client: ClientIdentity, rid: String) {
    let grant = p.grant
    let client = maskedClient(client, tokens: [p.token], cookies: p.cookies)
    let issued = IssuedGrant(
      grant: grant, client: client, credentialName: p.credential.name, operation: p.operation,
      approvalID: p.decision.approvalID, startedAt: Date())
    grants.commit(issued)
    touchUsed(grant.credentialSetID)
    audit.append(
      client: client, scope: grant.scope, mode: grant.mode, decision: "approved",
      issuedVia: grant.issuedVia, grantID: grant.grantID, credentialSetID: grant.credentialSetID,
      rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(
        credentialName: p.credential.name, operation: p.operation,
        reusedApproval: p.decision.reused ? true : nil, expiresAt: grant.expiresAt,
        limits: issued.limits(remaining: grant.maxUses)))
  }

  func touchUsed(_ id: String) {
    if externalStore.record(id: id) != nil {
      externalStore.touchUsed(id: id)
    } else {
      vault.touchUsed(id: id)
    }
  }

  private func createMaterial(
    for p: Provisioned, _ context: BrokerState.Request, client: ClientIdentity, rid: String,
    write: (String) throws -> String
  ) throws -> String {
    let grant = p.grant
    do {
      let directory = try MaterialWriter.prepareDir(grant.grantID)
      let path = try write(directory)
      try context.check()
      return path
    } catch {
      MaterialWriter.shred(grantID: grant.grantID)
      audit.append(
        client: maskedClient(client, tokens: [p.token], cookies: p.cookies), scope: grant.scope,
        mode: grant.mode, decision: "approved", issuedVia: grant.issuedVia, grantID: nil,
        credentialSetID: grant.credentialSetID,
        rawExposure: false,
        result: (error as? SBError)?.code.rawValue ?? SBErrorCode.internal.rawValue,
        requestID: rid,
        details: AuditDetails(credentialName: p.credential.name, operation: p.operation))
      if let error = error as? SBError { throw error }
      throw SBError(.internal, "could not write grant material")
    }
  }

  private func requireApproval(
    _ decision: Approval.Decision, client: ClientIdentity, scope: String,
    mode: GrantMode, credentialID: String?, rid: String, details: AuditDetails
  ) throws {
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: scope, mode: mode.rawValue,
        decision: timedOut ? "timeout" : "denied",
        issuedVia: decision.issuedVia, grantID: nil, credentialSetID: credentialID,
        rawExposure: mode == .raw,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid,
        details: details)
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut ? "approval timed out for '\(scope)'" : "approval denied for '\(scope)'")
    }
  }

  private func approvalSummary(_ options: ProvisionOptions) throws -> String {
    switch options.mode {
    case .exec:
      guard let arguments = options.command, let executable = arguments.first, !executable.isEmpty,
        arguments.allSatisfy({ !$0.contains("\0") })
      else {
        throw SBError(.invalidArgs, "exec requires a nonempty command with valid arguments")
      }
      let command = arguments.map(shellQuoted).joined(separator: " ")
      guard command.utf8.count <= 1_024 else {
        throw SBError(.invalidArgs, "command display exceeds 1024 bytes")
      }
      // Older CLIs report only "git" for every `secretbroker git` operation.
      guard arguments != ["git"] else {
        throw SBError(
          .invalidArgs, "the request does not list its Git arguments; update the SecretBroker CLI")
      }
      var lines = ["Command: \(command)"]
      if let target = options.commandTarget {
        lines += try targetSummary(target)
      } else {
        lines.append(
          approvalWarningPrefix
            + "This client did not report the working directory or program. Update SecretBroker.")
      }
      if !options.envNames.isEmpty {
        lines.append("Environment names: \(options.envNames.joined(separator: ", "))")
      }
      if let context = options.commandContext {
        let reported = context.details + context.warnings
        guard reported.count <= CommandContext.maxLines * 2,
          reported.allSatisfy({ $0.count <= CommandContext.maxLineLength }),
          context.digest.utf8.count <= 128
        else { throw SBError(.invalidArgs, "command context is too large") }
        lines += context.warnings.map { approvalWarningPrefix + sanitizedDisplay($0) }
        if executable == "git" {
          lines.append("Git and the programs it starts can read this credential.")
        }
        lines += context.details.map(sanitizedDisplay)
      }
      return lines.joined(separator: "\n")
    case .state:
      guard let format = options.format, ["playwright", "netscape", "header"].contains(format)
      else {
        throw SBError(.invalidArgs, "unsupported state format")
      }
      return "Create a plaintext \(format) state file."
    case .proxy:
      return "Create a scope-locked loopback reverse-proxy grant."
    case .raw:
      return "Reveal the plaintext credential."
    }
  }

  private func targetSummary(_ target: CommandTarget) throws -> [String] {
    let paths = [target.workingDirectory] + target.files.flatMap { [$0.path, $0.resolvedPath] }
    guard (1...CommandTarget.maxFiles).contains(target.files.count),
      paths.allSatisfy({
        $0.hasPrefix("/") && $0.utf8.count <= CommandTarget.maxPathBytes && !$0.contains("\0")
      }),
      target.files.allSatisfy({ $0.role.utf8.count <= 32 && $0.digest.utf8.count <= 256 }),
      target.environmentDigest.utf8.count <= 128
    else { throw SBError(.invalidArgs, "invalid command target") }
    return ["Directory: \(sanitizedDisplay(target.workingDirectory))"]
      + target.files.map { file in
        "\(sanitizedDisplay(file.role)): \(sanitizedDisplay(file.path))"
          + (file.path == file.resolvedPath
            ? "" : " (resolves to \(sanitizedDisplay(file.resolvedPath)))")
      }
  }

  private func shellQuoted(_ value: String) -> String {
    let value = sanitizedDisplay(value)
    guard !value.isEmpty else { return "''" }
    let safe = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_-./:"))
    if value.unicodeScalars.allSatisfy({ safe.contains($0) }) { return value }
    return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }

  private func exec(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws
    -> RPCResponse
  {
    if let requested = req.credentials {
      return try execWithSeveral(requested, req, client, rid, context)
    }
    let provisioned = try provision(req, client, mode: .exec, rid, context)
    guard case .ready(let p) = provisioned else {
      var response = RPCResponse(ok: true, requestID: rid)
      if case .acquisition(let info) = provisioned { response.acquisition = info }
      return response
    }
    let jar = try createMaterial(for: p, context, client: client, rid: rid) { dir in
      try MaterialWriter.writeCookieJarNetscape(cookies: p.cookies, dir: dir)
    }
    commitProvision(p, client: client, rid: rid)

    var r = RPCResponse(ok: true, requestID: rid)
    r.grant = p.grant
    r.materialPath = jar
    var env = ["COOKIE_JAR": jar]
    if let token = p.token {
      env["SECRETBROKER_TOKEN"] = token  // generic, always set
      env["KEYBROKER_TOKEN"] = token  // compatibility for pre-rename child commands
      // Union of the credential's stored env names + any per-call names.
      let names = Set((p.credential.injectEnv ?? []) + p.options.envNames)
      for n in names where !n.isEmpty { env[n] = token }  // e.g. OPENAI_API_KEY, OPENAI_TOKEN
    }
    r.injectEnv = env
    if let cmd = p.options.command?.first, (cmd as NSString).lastPathComponent == "curl" {
      r.injectArgs = ["--cookie", jar]
    }
    return r
  }

  // MARK: - exec with several credentials

  /// One credential of a command that uses several, as selected before the prompt.
  private struct SelectedUse {
    let request: CredentialRequest
    let scope: Scope
    let selected: SelectedCredential
    let use: CredentialUse
    let policy: Policy
    let revision: UUID?
  }

  private enum PreparedUse {
    case stored(ResolvedCredential)
    case command(ResolvedCommandRecipe)
    case external(ResolvedExternalSecretRecipe)

    var fingerprint: String {
      switch self {
      case .stored(let resolved): return resolved.fingerprint
      case .command(let recipe): return recipe.fingerprint
      case .external(let recipe): return recipe.fingerprint
      }
    }
  }

  /// Checks everything that needs no approval. Sorted, so that the order in the
  /// request does not matter for reuse.
  private func selectUses(
    _ requested: [CredentialRequest], policyClient: String
  ) throws -> [SelectedUse] {
    let limit = Contract.maxCredentialsPerCommand
    guard (2...limit).contains(requested.count) else {
      throw SBError(.invalidArgs, "`credentials` must list 2 to \(limit) credentials")
    }
    let nameHint = "with --env (CLI) or env_name (MCP). The command was not run."
    var uses: [SelectedUse] = []
    for request in requested {
      let scope: Scope
      let selected: SelectedCredential
      do {
        scope = try Scope(request.scope)
        selected = try selectProvisioningCredential(
          scope: scope, scopeStr: request.scope, account: request.account)
      } catch {
        throw error.stoppingCommand("Scope '\(sanitizedDisplay(request.scope))'")
      }
      var stored: [String]?
      switch selected {
      case .external(let record): stored = record.injectEnv
      case .stored(let credential):
        stored = credential.injectEnv
        guard credential.type == .token else {
          throw SBError(
            .invalidArgs,
            "“\(sanitizedDisplay(credential.name))” (\(scope.raw)) is a browser login. A command "
              + "with several credentials can use only Secrets. The command was not run. Use the "
              + "login in a command of its own.")
        }
      }
      var use = CredentialUse(id: selected.id, name: selected.name, scope: scope.raw, envNames: [])
      do {
        // Names in the request replace the stored ones. Otherwise two credentials
        // stored with the same name could never be used together.
        let requestedNames = request.envNames ?? []
        let names = requestedNames.isEmpty ? stored ?? [] : requestedNames
        use.envNames = Set(try validatedEnvironmentNames(names)).sorted()
      } catch {
        throw error.stoppingCommand(use)
      }
      uses.append(
        SelectedUse(
          request: request, scope: scope, selected: selected, use: use,
          policy: policies.resolve(scopeHost: scope.host, clientLabel: policyClient),
          revision: storedRevisions[selected.id]))
    }
    func label(_ use: CredentialUse) -> String {
      "“\(sanitizedDisplay(use.name))” (\(use.scope))"
    }
    for (index, second) in uses.map(\.use).enumerated() {
      for first in uses[..<index].map(\.use) where first.id == second.id {
        throw SBError(
          .invalidArgs,
          "“\(sanitizedDisplay(first.name))” is listed twice, for \(first.scope) and "
            + "\(second.scope). List it once; one entry can set several variables. "
            + "The command was not run.")
      }
    }
    for (index, second) in uses.map(\.use).enumerated() {
      guard !second.envNames.isEmpty else {
        throw SBError(
          .invalidArgs, "\(label(second)) has no environment variable name. Name one \(nameHint)")
      }
      for first in uses[..<index].map(\.use) {
        if let name = first.envNames.first(where: second.envNames.contains) {
          throw SBError(
            .invalidArgs,
            "\(label(first)) and \(label(second)) would both set \(name). "
              + "Give one of them another name \(nameHint)")
        }
      }
    }
    guard uses.reduce(0, { $0 + $1.use.envNames.count }) <= Contract.maxEnvironmentNames else {
      throw SBError(
        .invalidArgs,
        "a command can set at most \(Contract.maxEnvironmentNames) environment variables "
          + "from its credentials")
    }
    return uses.sorted {
      ($0.use.scope, $0.use.name, $0.use.id) < ($1.use.scope, $1.use.name, $1.use.id)
    }
  }

  /// Runs `body` for one credential. A failure names it.
  private func naming<T>(_ member: SelectedUse, _ body: () throws -> T) throws -> T {
    do { return try body() } catch { throw error.stoppingCommand(member.use) }
  }

  /// Asks once for all credentials, and delivers all of them or none.
  private func execWithSeveral(
    _ requested: [CredentialRequest], _ req: RPCRequest, _ client: ClientIdentity, _ rid: String,
    _ context: BrokerState.Request
  ) throws -> RPCResponse {
    do {
      return try deliverSeveral(requested, req, client, rid, context)
    } catch {
      // Whatever stopped a resumed request, drop the values loaded for it now.
      if let id = req.acquisitionID {
        _ = try? acquisitionGroups.cancel(
          id: id, client: client, message: "the command was not run")
      }
      throw error
    }
  }

  private func deliverSeveral(
    _ requested: [CredentialRequest], _ req: RPCRequest, _ client: ClientIdentity, _ rid: String,
    _ context: BrokerState.Request
  ) throws -> RPCResponse {
    for (field, isSet) in [
      ("scope", req.scope != nil), ("account", req.account != nil),
      ("envNames", req.envNames != nil),
    ] where isSet {
      throw SBError(.invalidArgs, "pass `\(field)` inside `credentials`, not beside it")
    }
    let policyClient = client.codeIdentifier ?? verifiedIdentityKey(client)
    let members = try selectUses(requested, policyClient: policyClient)
    let uses = members.map(\.use)
    let policy = PolicyRules.strictest(members.map(\.policy), scope: uses.joinedScopes)
    let options = try ProvisionOptions(
      request: req, scope: uses.joinedScopes, mode: .exec, policy: policy, envNames: [])
    var summary = try approvalSummary(options)

    func validate() throws {
      for member in members {
        try naming(member) {
          guard
            policies.resolve(scopeHost: member.scope.host, clientLabel: policyClient)
              == member.policy
          else { throw SBError(.approvalDenied, "its release policy changed during approval") }
          switch member.selected {
          case .stored: try requireStoredRevision(id: member.use.id, revision: member.revision)
          case .external(let record): try requireExternalRevision(record)
          }
          guard
            try selectProvisioningCredential(
              scope: member.scope, scopeStr: member.request.scope, account: member.request.account
            ).id == member.use.id
          else { throw SBError(.approvalDenied, "selected credential changed during approval") }
        }
      }
    }

    let prepared = try context.prepare {
      try members.map { member in
        try naming(member) { () -> PreparedUse in
          switch member.selected {
          case .external(let record): return .external(try resolveExternalRecord(record))
          case .stored(let credential):
            switch try resolver.prepare(credential: credential, scope: member.scope) {
            case .command(let recipe): return .command(recipe)
            case .ready(let resolved):
              guard resolved.token?.isEmpty == false else {
                throw SBError(.credentialExpired, "it has no value")
              }
              return .stored(resolved)
            }
          }
        }
      }
    }
    try validate()

    struct Binding: Encodable {
      struct Member: Encodable {
        let use: CredentialUse
        let source: String
        let revision: UUID?
        let policy: Policy
      }
      let delivery: ProvisionOptions
      let members: [Member]
    }
    let bound = zip(members, prepared).map {
      Binding.Member(
        use: $0.use, source: $1.fingerprint, revision: $0.revision, policy: $0.policy)
    }
    let fingerprint = try Self.digest(Binding(delivery: options, members: bound))
    let useFingerprints = try bound.map { ($0.use, try Self.digest($0)) }

    // Values that need no loading, by credential ID.
    var values: [String: String] = [:]
    var valueFingerprints: [String: String] = [:]
    var needsProvider = false
    var needsExternal = false
    for (member, source) in zip(members, prepared) {
      try naming(member) {
        switch source {
        case .stored(let resolved):
          values[member.use.id] = resolved.token
        case .command:
          needsProvider = true
          guard client.capabilities?.contains(Contract.commandProviderCapability) == true else {
            throw SBError(
              .invalidArgs, "it requires a client with command-provider support")
          }
        case .external(let recipe):
          needsExternal = true
          guard client.capabilities?.contains(Contract.externalSecretCapability) == true else {
            throw SBError(.invalidArgs, "it requires a client with external-secret support")
          }
          if let value = externalLoaderManager.cachedValue(for: recipe.record) {
            values[member.use.id] = value
            valueFingerprints[member.use.id] = resolver.withToken(recipe, token: value).fingerprint
          } else if req.acquisitionID == nil, !recipe.record.source.refresh.loadOnDemand {
            throw SBError(
              .credentialExpired, "it is not loaded and on-demand loading is disabled")
          }
        }
      }
    }

    /// Refuses a loaded External Secret that is no longer the approved one.
    func requireValues(_ approved: [String: String]) throws {
      for (member, source) in zip(members, prepared) {
        guard case .external(let recipe) = source, let expected = approved[member.use.id]
        else { continue }
        try naming(member) {
          guard let value = externalLoaderManager.cachedValue(for: recipe.record),
            resolver.withToken(recipe, token: value).fingerprint == expected
          else { throw SBError(.credentialExpired, "it changed or expired after the request") }
        }
      }
    }

    let app = Approval.AppRequirement.multipleCredentials(
      commandProvider: needsProvider, externalSecret: needsExternal)
    if !app.allowsHeadless || registry.active() != nil { try approval.needsApp(app) }

    if let id = req.acquisitionID {
      try context.check()
      switch try acquisitionGroups.consume(
        id: id, client: client, requestFingerprint: fingerprint, uses: useFingerprints)
      {
      case .pending(let info):
        var response = RPCResponse(ok: true, requestID: rid)
        response.acquisition = info
        return response
      case .ready(let loaded, let group, let issuedVia):
        try requireValues(group.approvedValues)
        values.merge(loaded) { $1 }
        return try issueSeveral(
          uses, values: values, options: options, summary: summary,
          decision: .approved(issuedVia), client: client, rid: rid, context)
      }
    }

    let loads = zip(members, prepared).filter { values[$0.0.use.id] == nil }
    for (member, source) in loads {
      let name = sanitizedDisplay(member.use.name)
      switch source {
      case .command(let recipe):
        summary += "\nCredential provider for “\(name)”:\n" + recipe.summary
      case .external(let recipe):
        summary += "\nExternal loader for “\(name)”:\n" + recipe.summary
      case .stored: break
      }
    }
    let tokens = Array(values.values)
    // As for one credential, the prompt shows the whole request, because any
    // value in the vault could hide part of it. Only records are masked.
    let operation = maskedOperation(summary, tokens: tokens)
    let identityDisplay = verifiedIdentityDisplay(client)
    let label = displayLabel(client)
    let client = maskedClient(client, tokens: tokens)
    let decision = try approval.decide(
      context, scopeDisplay: options.scope, label: label, identityDisplay: identityDisplay,
      mode: loads.isEmpty && options.commandTarget != nil ? policy.mode : .eachTime,
      requestMode: GrantMode.exec.rawValue, sensitive: members.contains { $0.selected.isSensitive },
      credentialName: sanitizedDisplay(uses.joinedNames),
      credentialFingerprint: try Self.digest(valueFingerprints), requestFingerprint: fingerprint,
      policyWindowSecs: policy.reuseSeconds, requestSummary: summary,
      reason: "Release \(uses.count) credentials to \(identityDisplay) "
        + "(self-reported label: \(label))",
      grantTTLSeconds: options.ttl, proxyMaxUses: nil, app: app, client: client,
      credentialID: nil, operation: operation, credentials: uses,
      validate: {
        try validate()
        try requireValues(valueFingerprints)
      })
    do {
      try requireApproval(
        decision, client: client, scope: options.scope, mode: .exec, credentialID: nil, rid: rid,
        details: AuditDetails(
          credentialName: uses.joinedNames, operation: operation,
          notShown: context.wasShown ? nil : true, credentials: uses.recorded))
    } catch let error as SBError {
      let names = uses.map { "“\(sanitizedDisplay($0.name))”" }.joined(separator: ", ")
      throw SBError(
        error.code,
        error.code == .approvalTimeout
          ? "nobody approved the use of \(names) in time. The command was not run. "
            + "Retry when someone can answer the SecretBroker prompt."
          : "the use of \(names) was denied. The command was not run. "
            + "Ask the user before you retry.")
    }
    try requireValues(valueFingerprints)
    if loads.isEmpty {
      return try issueSeveral(
        uses, values: values, options: options, summary: summary, decision: decision,
        client: client, rid: rid, context)
    }

    try context.check()
    let jobs = loads.compactMap { member, source -> (AcquisitionGroups.Member, Date)? in
      let info: AcquisitionInfo
      var revision: String?
      let timeoutAdvice: String
      switch source {
      case .stored: return nil
      case .command(let recipe):
        timeoutAdvice =
          recipe.interactive.isEmpty
          ? "Check its credential command in the SecretBroker app and retry."
          : "Retry when its sign-in can be completed."
        info = acquisitions.start(
          recipe: recipe, scope: member.use.scope, requestFingerprint: fingerprint,
          requestID: rid, client: client, issuedVia: decision.issuedVia)
      case .external(let recipe):
        revision = recipe.record.revision
        // Whether a Loader needs a sign-in is known only while it runs.
        timeoutAdvice =
          "Check its Loader, or complete the sign-in if Terminal asks for one, and retry."
        info = externalLoaderManager.start(
          recipe: recipe, scope: member.use.scope, requestFingerprint: fingerprint,
          requestID: rid, client: client, issuedVia: decision.issuedVia)
      }
      return (
        AcquisitionGroups.Member(
          use: member.use, jobID: info.id, externalRevision: revision, timeoutAdvice: timeoutAdvice),
        info.deadline
      )
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.acquisition = try acquisitionGroups.start(
      jobs, requestFingerprint: fingerprint,
      approvedUses: Dictionary(
        uniqueKeysWithValues: useFingerprints.map { ($0.0.id, $0.1) }),
      approvedValues: valueFingerprints, client: client)
    return response
  }

  /// Issues one grant for every value. No material file is needed.
  private func issueSeveral(
    _ uses: [CredentialUse], values: [String: String], options: ProvisionOptions,
    summary: String, decision: Approval.Decision, client: ClientIdentity, rid: String,
    _ context: BrokerState.Request
  ) throws -> RPCResponse {
    try context.check()
    var environment: [String: String] = [:]
    for use in uses {
      guard let value = values[use.id] else {
        throw SBError(.internal, "it was not loaded").stoppingCommand(use)
      }
      for name in use.envNames { environment[name] = value }
    }
    let grant = grants.prepare(
      scope: options.scope, mode: options.mode.rawValue, credentialSetID: "",
      ttl: options.ttl, maxUses: options.maxUses, issuedVia: decision.issuedVia)
    let tokens = Array(values.values)
    let client = maskedClient(client, tokens: tokens)
    let operation = maskedOperation(summary, tokens: tokens)
    grants.commit(
      IssuedGrant(
        grant: grant, client: client, credentialName: uses.joinedNames, operation: operation,
        approvalID: decision.approvalID, startedAt: Date(), credentials: uses.recorded))
    for use in uses { touchUsed(use.id) }
    audit.append(
      client: client, scope: grant.scope, mode: grant.mode, decision: "approved",
      issuedVia: grant.issuedVia, grantID: grant.grantID, credentialSetID: nil,
      rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(
        credentialName: uses.joinedNames, operation: operation,
        reusedApproval: decision.reused ? true : nil, expiresAt: grant.expiresAt, limits: [],
        credentials: uses.recorded))
    var response = RPCResponse(ok: true, requestID: rid)
    response.grant = grant
    response.injectEnv = environment
    return response
  }

  private func state(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws
    -> RPCResponse
  {
    let provisioned = try provision(req, client, mode: .state, rid, context)
    guard case .ready(let p) = provisioned else {
      throw SBError(.internal, "state provisioning unexpectedly became asynchronous")
    }
    guard let format = p.options.format else {
      throw SBError(.internal, "validated state format is missing")
    }
    let path = try createMaterial(for: p, context, client: client, rid: rid) { dir in
      switch format {
      case "netscape":
        return try MaterialWriter.writeCookieJarNetscape(cookies: p.cookies, dir: dir)
      case "header": return try MaterialWriter.writeHeader(cookies: p.cookies, dir: dir)
      case "playwright": return try MaterialWriter.writeStorageState(cookies: p.cookies, dir: dir)
      default: throw SBError(.invalidArgs, "unsupported state format '\(format)'")
      }
    }
    commitProvision(p, client: client, rid: rid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.grant = p.grant
    r.stateFile = StateFileResult(
      path: path, format: format, scope: p.grant.scope,
      grantID: p.grant.grantID, expiresAt: p.grant.expiresAt)
    return r
  }

  private func grantProxy(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws
    -> RPCResponse
  {
    let provisioned = try provision(req, client, mode: .proxy, rid, context)
    guard case .ready(let p) = provisioned else {
      var response = RPCResponse(ok: true, requestID: rid)
      if case .acquisition(let info) = provisioned { response.acquisition = info }
      return response
    }
    let scope = try Scope(p.grant.scope)
    let token = "pt_" + shortID()
    let authName: String?
    let authValue: String?
    if let secret = p.token {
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
    try context.check()
    proxyStore.add(pg)
    commitProvision(p, client: client, rid: rid)

    var r = RPCResponse(ok: true, requestID: rid)
    r.grant = p.grant
    r.proxyEndpoint = "http://127.0.0.1:\(proxyPort)/g/\(p.grant.grantID)"
    r.proxyToken = token
    return r
  }

  private func getRaw(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws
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
    let selected = try selectProvisioningCredential(
      scope: scope, scopeStr: scopeStr, account: req.account)
    if case .external(let record) = selected {
      guard externalLoaderManager.cachedValue(for: record) != nil else {
        throw SBError(
          .credentialExpired,
          "external secret is not loaded; refresh it in the SecretBroker app")
      }
      guard
        try approval.authenticate(
          context, reason: "Expose RAW secret for '\(scopeStr)'",
          validate: {
            try requireExternalRevision(record)
          })
      else {
        throw SBError(.approvalDenied, "approval denied")
      }
      guard let value = externalLoaderManager.cachedValue(for: record) else {
        throw SBError(.credentialExpired, "external secret is no longer loaded")
      }
      audit.append(
        client: client, scope: scopeStr, mode: "raw", decision: "approved",
        issuedVia: "each-time", grantID: nil, credentialSetID: record.id,
        rawExposure: true, result: "OK", requestID: rid,
        details: AuditDetails(credentialName: selected.name))
      var response = RPCResponse(ok: true, requestID: rid)
      response.rawValue = value
      return response
    }
    guard case .stored(let cred) = selected else {
      throw SBError(.internal, "unsupported credential source")
    }
    guard cred.commandSource == nil else {
      throw SBError(
        .policyForbidden,
        "command provider values are request-scoped; use exec or proxy instead of raw output")
    }
    // Raw always forces a fresh biometric approval regardless of policy.
    let revision = storedRevisions[cred.id]
    guard
      try approval.authenticate(
        context, reason: "Expose RAW secret for '\(scopeStr)'",
        validate: { try requireStoredRevision(id: cred.id, revision: revision) })
    else {
      audit.append(
        client: client, scope: scopeStr, mode: "raw", decision: "denied",
        issuedVia: "each-time", grantID: nil, credentialSetID: cred.id,
        rawExposure: true, result: "APPROVAL_DENIED", requestID: rid,
        details: AuditDetails(credentialName: selected.name))
      throw SBError(.approvalDenied, "approval denied")
    }
    let value: String
    var cookies: [Cookie] = []
    switch cred.type {
    case .cookieSet:
      if let live = cred.live {
        cookies = try context.prepare {
          try fetchLiveCookies(
            scope: scope, profile: live.profile,
            browser: Browser(rawValue: live.browser) ?? .chrome)
        }
        try requireStoredRevision(id: cred.id, revision: revision)
      } else {
        cookies = cred.cookies.filter {
          scope.matches(cookieHost: $0.host, cookiePath: $0.path) && !$0.isExpired
        }
      }
      value = cookies.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
    case .token:
      value = cred.tokenValue ?? ""
    }
    audit.append(
      client: maskedClient(client, cookies: cookies), scope: scopeStr, mode: "raw",
      decision: "approved", issuedVia: "each-time", grantID: nil, credentialSetID: cred.id,
      rawExposure: true, result: "OK", requestID: rid,
      details: AuditDetails(credentialName: selected.name))
    var r = RPCResponse(ok: true, requestID: rid)
    r.rawValue = value
    return r
  }

  /// Return a credential's plaintext only to the signed app, after a fresh
  /// daemon-side biometric/password check. The app also authenticates before
  /// asking, providing defense in depth.
  private func reveal(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws
    -> RPCResponse
  {
    guard client.trusted == true, client.role == .app
    else {
      throw SBError(.policyForbidden, "reveal is only allowed from the signed SecretBroker app")
    }
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    let reason = "Reveal a stored SecretBroker credential"
    if let external = externalStore.record(id: id) {
      guard
        try approval.authenticate(
          context, reason: reason,
          validate: {
            try requireExternalRevision(external)
          })
      else { throw SBError(.approvalDenied, "reveal approval denied") }
      guard let value = externalLoaderManager.cachedValue(for: external) else {
        throw SBError(
          .credentialExpired,
          "external secret is not loaded; use Refresh Secret first")
      }
      audit.append(
        client: client, scope: external.scopes.first ?? "-", mode: "reveal",
        decision: "approved", issuedVia: "app", grantID: nil,
        credentialSetID: external.id, rawExposure: true, result: "OK", requestID: rid,
        details: AuditDetails(credentialName: external.name))
      var response = RPCResponse(ok: true, requestID: rid)
      response.rawValue = value
      return response
    }
    guard let cred = vault.all.first(where: { $0.id == id }) else {
      throw SBError(.scopeNotFound, "no credential \(id)")
    }
    guard cred.commandSource == nil else {
      throw SBError(
        .policyForbidden,
        "command provider values are never persisted and cannot be revealed")
    }
    let revision = storedRevisions[id]
    guard
      try approval.authenticate(
        context, reason: reason,
        validate: {
          try requireStoredRevision(id: id, revision: revision)
        })
    else { throw SBError(.approvalDenied, "reveal approval denied") }
    let value: String
    switch cred.type {
    case .cookieSet:
      let cookies: [Cookie]
      if let live = cred.live {
        guard let scopeValue = cred.scopes.first else {
          throw SBError(.scopeNotFound, "live cookie credential has no scope")
        }
        let scope = try Scope(scopeValue)
        cookies = try context.prepare {
          try fetchLiveCookies(
            scope: scope, profile: live.profile,
            browser: Browser(rawValue: live.browser) ?? .chrome)
        }
        try requireStoredRevision(id: id, revision: revision)
      } else {
        cookies = cred.cookies
      }
      value = cookies.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
    case .token:
      value = cred.tokenValue ?? ""
    }
    audit.append(
      client: client, scope: cred.scopes.first ?? "-", mode: "reveal", decision: "approved",
      issuedVia: "app", grantID: nil, credentialSetID: cred.id,
      rawExposure: true, result: "OK", requestID: rid,
      details: AuditDetails(credentialName: cred.name))
    var r = RPCResponse(ok: true, requestID: rid)
    r.rawValue = value
    return r
  }

  private func removeCredential(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    let stored = vault.all.first { $0.id == id }
    let external = externalStore.record(id: id)
    var issuedVia: String?
    var subject = "-"
    if let name = stored?.name ?? external?.name, let scopes = stored?.scopes ?? external?.scopes {
      subject = credentialSubject(name, scopes)
      let revision = storedRevisions[id]
      issuedVia = try confirmManagement(
        client: client, rid: rid, context, scope: scopes.first ?? "-", subject: subject,
        mode: "rm", credentialName: name, credentialID: id, kind: "credential-remove",
        summary: "Permanently delete \(subject). This cannot be undone.",
        reason: "Delete the \(sanitizedDisplay(name)) credential",
        validate: {
          if stored != nil {
            try requireStoredRevision(id: id, revision: revision)
          } else if externalStore.record(id: id)?.revision != external?.revision {
            throw SBError(.approvalDenied, "credential changed during approval")
          }
        })
    }
    let removedLocal = try vault.remove(id: id)
    let removedExternal = try externalStore.remove(id: id)
    let removed = removedLocal || removedExternal
    if removed {
      storedRevisions[id] = nil
      approval.reset()
      endTasks(credentialID: id)
      _ = acquisitions.cancel(credentialID: id, message: "credential was removed")
      externalLoaderManager.clear(id: id, message: "external secret was removed")
      revokeCredentialGrants(id)
    }
    auditManagement(
      client: client, rid: rid, subject: subject, mode: "rm", credentialID: id,
      name: stored?.name ?? external?.name, issuedVia: issuedVia,
      result: removed ? "OK" : "SCOPE_NOT_FOUND")
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = removed ? "removed \(id)" : "no such credential: \(id)"
    return r
  }

  private func release(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    guard let gid = req.grantID else { throw SBError(.invalidArgs, "grant_id required") }
    let byUser = client.trusted == true && client.role == .app
    let reason = byUser ? "ended-by-user" : "released"
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = "released \(gid)"
    if gid.hasPrefix("ap_") {
      if let ended = approval.forget(id: gid) {
        auditRemembered(ended, client: client, mode: "release", reason: reason, rid: rid)
      } else {
        r.message = "\(sanitizedDisplay(gid)) had already ended"
      }
      return r
    }
    if gid.hasPrefix("tk_") {
      if !endTask(id: gid, client: client, byUser: byUser, rid: rid) {
        r.message = "\(sanitizedDisplay(gid)) had already ended"
      }
      return r
    }
    guard MaterialWriter.isValidGrantID(gid) else {
      throw SBError(.invalidArgs, "invalid grant_id")
    }
    let remaining = proxyStore.remainingUses[gid]
    let issued = discardGrant(gid)
    // A user who ends access expects to be asked next time. A client that
    // releases its own grant after use does not affect the approval.
    let ended = byUser ? issued?.approvalID.flatMap(approval.forget(id:)) : nil
    audit.append(
      client: client, scope: issued?.grant.scope ?? "-", mode: "release", decision: "n/a",
      issuedVia: nil, grantID: gid, credentialSetID: issued?.credentialID,
      rawExposure: false, result: "OK", requestID: rid,
      details: issued.map {
        AuditDetails(
          credentialName: $0.credentialName, operation: $0.operation,
          expiresAt: $0.grant.expiresAt, limits: $0.limits(remaining: remaining),
          endReason: reason, credentials: $0.credentials)
      })
    if let ended {
      auditRemembered(ended, client: client, mode: "release", reason: reason, rid: rid)
    }
    return r
  }

  private func revokeCredentialGrants(_ credentialID: String) {
    discardGrantMaterials(grants.revoke(credentialSetID: credentialID))
  }

  @discardableResult
  private func discardGrant(_ id: String) -> IssuedGrant? {
    let grant = grants.revoke(id: id)
    discardGrantMaterials([id])
    return grant
  }

  private func discardGrantMaterials(_ ids: [String]) {
    for id in ids {
      proxyStore.revoke(id: id)
      MaterialWriter.shred(grantID: id)
    }
  }

  private func acquisitionStatus(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    guard let id = req.acquisitionID else {
      throw SBError(.invalidArgs, "acquisition id required")
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.acquisition =
      id.hasPrefix(AcquisitionGroups.idPrefix)
      ? try acquisitionGroups.status(id: id, client: client)
      : id.hasPrefix("xl_")
        ? try externalLoaderManager.status(id: id, client: client)
        : try acquisitions.status(id: id, client: client)
    return response
  }

  private func acquisitionCancel(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    guard let id = req.acquisitionID else {
      throw SBError(.invalidArgs, "acquisition id required")
    }
    let message = String(
      sanitizedDisplay(req.acquisitionMessage ?? "credential acquisition cancelled").prefix(128))
    var response = RPCResponse(ok: true, requestID: rid)
    response.acquisition =
      id.hasPrefix(AcquisitionGroups.idPrefix)
      ? try acquisitionGroups.cancel(id: id, client: client, message: message)
      : id.hasPrefix("xl_")
        ? try externalLoaderManager.cancel(id: id, client: client, message: message)
        : try acquisitions.cancel(id: id, client: client, message: message)
    return response
  }

  private func parseBrowser(_ value: String?) throws -> Browser {
    let name = (value ?? Browser.chrome.rawValue).lowercased()
    guard let browser = Browser(rawValue: name) else {
      throw SBError(.invalidArgs, "unsupported browser '\(name)'")
    }
    return browser
  }

  /// `token` remains the canonical wire value. Accept the former API labels at
  /// the request boundary so older clients keep working, then normalize every
  /// non-cookie credential to one model case.
  private func secretCredentialType(_ value: String?) throws -> CredentialType {
    switch value ?? CredentialType.token.rawValue {
    case CredentialType.token.rawValue, "api-key", "secret": return .token
    default: throw SBError(.invalidArgs, "credential type must be secret")
    }
  }

  private func validatedScopes(_ values: [String]) throws -> [String] {
    try values.map { try Scope($0).raw }
  }

  private func validatedEnvironmentNames(_ values: [String]) throws -> [String] {
    guard values.count <= Contract.maxEnvironmentNames else {
      throw SBError(
        .invalidArgs,
        "at most \(Contract.maxEnvironmentNames) environment variable names are allowed")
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

  func displayLabel(_ client: ClientIdentity) -> String {
    guard let label = client.declaredLabel, !label.isEmpty else { return "unlabeled client" }
    return shortenedText(sanitizedDisplay(label), bytes: ActivityText.maxNameBytes)
  }

  private func verifiedIdentityKey(_ client: ClientIdentity) -> String {
    client.codeSignature + "|" + (client.codeIdentifier ?? "-")
  }

  func verifiedIdentityDisplay(_ client: ClientIdentity) -> String {
    let identifier = client.codeIdentifier ?? "unverified"
    let executable = sanitizedDisplay((client.exePath as NSString).lastPathComponent)
    return executable.isEmpty ? identifier : "\(identifier) (\(executable))"
  }

}
