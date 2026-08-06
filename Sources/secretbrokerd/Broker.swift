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
  private let vault: Vault
  private let externalStore: ExternalSecretStore
  private let policies: PolicyStore
  private let audit: AuditLog
  private let grants = GrantManager()
  private let approval: Approval
  private let resolver = CredentialResolver()
  private let acquisitions: AcquisitionManager
  private let externalSecrets: ExternalSecretManager
  private let proxyPort: Int
  private let proxyStore: ProxyGrantStore

  init(
    vault: Vault, externalStore: ExternalSecretStore, policies: PolicyStore,
    audit: AuditLog, registry: ApproverRegistry, proxyPort: Int,
    proxyStore: ProxyGrantStore, acquisitions: AcquisitionManager,
    externalSecrets: ExternalSecretManager
  ) {
    self.vault = vault
    self.externalStore = externalStore
    self.policies = policies
    self.audit = audit
    self.approval = Approval(registry: registry)
    self.acquisitions = acquisitions
    self.externalSecrets = externalSecrets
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
        for id in self.grants.expireStale() {
          self.proxyStore.revoke(id: id)
          MaterialWriter.shred(grantID: id)
        }
      }
    }
  }

  func startExternalSecretLifecycle() {
    for record in externalStore.all where record.source.refresh.loadOnStart {
      do {
        externalSecrets.refreshInBackground(
          recipe: try resolveExternalRecord(record), trigger: .startup)
      } catch {
        log("external secret '\(record.id)' could not be prepared at startup")
      }
    }
    Thread.detachNewThread { [weak self] in
      while true {
        Thread.sleep(forTimeInterval: 30)
        guard let self else { return }
        let now = Date()
        for record in self.externalStore.all {
          guard record.source.refresh.intervalSeconds != nil,
            let due = self.externalSecrets.runtimeInfo(for: record).nextRefreshAt,
            due <= now
          else { continue }
          do {
            self.externalSecrets.refreshInBackground(
              recipe: try self.resolveExternalRecord(record),
              trigger: .scheduled)
          } catch {
            log("external secret '\(record.id)' could not be prepared for refresh")
          }
        }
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
      case "add_command":
        throw SBError(.internal, "command registration was not prepared by the socket server")
      case "test_command": return try resumeCommandTest(req, client, rid)
      case "add_external":
        throw SBError(.internal, "external registration was not prepared by the socket server")
      case "update_external":
        throw SBError(.internal, "external update was not prepared by the socket server")
      case "get_external": return try getExternalSecret(req, client, rid)
      case "test_external": return try resumeExternalOperation(req, client, rid, purpose: .test)
      case "refresh_external": return try refreshExternal(req, client, rid)
      case "list_external_loaders": return try listExternalLoaders(client, rid)
      case "get_external_loader": return try getExternalLoader(req, client, rid)
      case "add_external_loader", "update_external_loader":
        throw SBError(.internal, "external loader change was not prepared by the socket server")
      case "rm_external_loader": return try removeExternalLoader(req, client, rid)
      case "scope_add": return try modifyScopes(req, adding: true, client: client, rid)
      case "scope_rm": return try modifyScopes(req, adding: false, client: client, rid)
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
      case "acquisition_status": return try acquisitionStatus(req, client, rid)
      case "acquisition_cancel": return try acquisitionCancel(req, client, rid)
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
      vaultState: "unlocked", credentialCount: vault.count + externalStore.count,
      activeGrants: grants.activeCount,
      activeAcquisitions: acquisitions.activeCount + externalSecrets.activeCount)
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
      let state = externalSecrets.runtimeInfo(for: record).state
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
        CredentialMeta(from: $0, runtime: externalSecrets.runtimeInfo(for: $0))
      }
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
    let acquisitionsCancelled = acquisitions.cancelAll()
    let externalCleared = externalSecrets.clearAll(message: "cancelled by panic")
    approval.reset()
    audit.append(
      client: client, scope: "*", mode: "panic", decision: "n/a",
      issuedVia: nil, grantID: nil, credentialSetID: nil,
      rawExposure: false, result: "OK", requestID: rid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.message =
      "revoked \(ids.count) grant(s) + \(proxyRevoked) proxy grant(s), "
      + "cancelled \(acquisitionsCancelled) acquisition(s), cleared "
      + "\(externalCleared.cachedSecrets) external secret(s), shredded material"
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
    var r = RPCResponse(ok: true, requestID: rid)
    r.credentials = [CredentialMeta(from: cs)]
    r.message =
      "added '\(validatedName)'"
      + (scopes.isEmpty ? "" : " for \(scopes.joined(separator: ", "))")
    return r
  }

  /// Performs filesystem-heavy executable hashing outside the serialized broker
  /// queue. No command runs and no broker state changes in this phase.
  func prepareCommandCredential(
    _ req: RPCRequest
  ) throws -> PreparedCommandCredentialRegistration {
    guard approval.commandProviderUIAvailable else {
      throw SBError(
        .policyForbidden,
        "command providers require an updated SecretBroker app to review the recipe")
    }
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
    _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    guard client.trusted == true else {
      throw SBError(.policyForbidden, "caller is not a trusted SecretBroker client")
    }
    guard approval.commandProviderUIAvailable else {
      throw SBError(
        .policyForbidden,
        "command providers require an updated SecretBroker app to review the recipe")
    }
    let credential = prepared.credential
    let recipe = prepared.recipe
    let firstScope = prepared.firstScope
    let summary =
      "Add command provider “\(sanitizedDisplay(credential.name))” for "
      + credential.scopes.map(sanitizedDisplay).joined(separator: ", ") + ".\n"
      + recipe.summary
    let decision = try approval.decideProvisioning(
      scopeDisplay: firstScope, label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client),
      mode: "provider-add", credentialName: credential.name, kind: "provider-add",
      summary: summary, reason: "Add the \(credential.name) command provider")
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: firstScope, mode: "provider-add",
        decision: timedOut ? "timeout" : "denied", issuedVia: "provider-add",
        grantID: nil, credentialSetID: nil, rawExposure: false,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid)
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut ? "provider approval timed out" : "provider approval denied")
    }
    try vault.add(credential)
    approval.reset()
    audit.append(
      client: client, scope: firstScope, mode: "provider-add", decision: "approved",
      issuedVia: "provider-add", grantID: nil, credentialSetID: credential.id,
      rawExposure: false, result: "OK", requestID: rid)
    var response = RPCResponse(ok: true, requestID: rid)
    response.credentials = [CredentialMeta(from: credential)]
    response.message = "added command provider '\(credential.name)'"
    return response
  }

  /// Starts an ephemeral, fully approved acquisition for the App form's Test
  /// Command button. The candidate recipe is never stored.
  func startCommandTest(
    _ prepared: PreparedCommandCredentialRegistration,
    _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    guard client.trusted == true, client.role == .app,
      client.capabilities?.contains(Contract.commandProviderCapability) == true
    else {
      throw SBError(.policyForbidden, "only the current SecretBroker app can test a command")
    }
    guard approval.commandProviderUIAvailable else {
      throw SBError(
        .policyForbidden,
        "command tests require an updated SecretBroker app to review the recipe")
    }
    let scope = prepared.firstScope
    let recipe = prepared.recipe
    let pipeline = recipe.parse == nil ? "Credential" : "Credential → Parse"
    let summary =
      "Test this unsaved command provider. SecretBroker first runs \(pipeline). "
      + "If that fails, it runs each Sign-in command in Terminal and retries \(pipeline).\n"
      + recipe.summary
    let decision = try approval.decideProvisioning(
      scopeDisplay: scope, label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client),
      mode: "provider-command-test", credentialName: "Unsaved command provider",
      kind: "provider-test", summary: summary,
      reason: "Test the unsaved command provider")
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: scope, mode: "provider-command-test",
        decision: timedOut ? "timeout" : "denied", issuedVia: "provider-test", grantID: nil,
        credentialSetID: nil, rawExposure: false,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid)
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
    guard client.trusted == true, client.role == .app,
      client.capabilities?.contains(Contract.commandProviderCapability) == true
    else {
      throw SBError(.policyForbidden, "only the current SecretBroker app can test a command")
    }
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
    guard approval.externalLoaderLibraryUIAvailable else {
      throw SBError(
        .policyForbidden,
        "external loaders require an updated SecretBroker app to review the definition")
    }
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
    _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalLoaderApp(client, action: "add an external loader")
    let loader = prepared.loader
    let decision = try approval.decideProvisioning(
      scopeDisplay: "-", label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-loader-add",
      credentialName: loader.name, kind: "external-loader-add",
      summary: "Add reusable Loader “\(sanitizedDisplay(loader.name))”.\n"
        + prepared.resolved.summary,
      reason: "Add the \(loader.name) external loader")
    try requireManagementApproval(
      decision, client: client, scope: "-", mode: "external-loader-add",
      credentialID: loader.id, rid: rid)
    try externalStore.addLoader(loader)
    approval.reset()
    audit.append(
      client: client, scope: "-", mode: "external-loader-add", decision: "approved",
      issuedVia: decision.issuedVia, grantID: nil, credentialSetID: loader.id,
      rawExposure: false, result: "OK", requestID: rid)
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalLoader = loader
    response.message = "added external loader '\(loader.name)'"
    return response
  }

  func updateExternalLoader(
    _ prepared: PreparedExternalLoaderRegistration,
    _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalLoaderApp(client, action: "update an external loader")
    guard let expectedRevision = prepared.expectedRevision,
      let current = externalStore.loader(id: prepared.loader.id),
      current.revision == expectedRevision
    else {
      throw SBError(.policyForbidden, "external loader changed; reload it before saving")
    }
    let dependents = externalStore.dependentRecords(loaderID: current.id)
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
      scopeDisplay: "-", label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-loader-update",
      credentialName: prepared.loader.name, kind: "external-loader-update",
      summary: summary, reason: "Update the \(prepared.loader.name) external loader")
    try requireManagementApproval(
      decision, client: client, scope: "-", mode: "external-loader-update",
      credentialID: prepared.loader.id, rid: rid)

    // Revoke runtime authority before the atomic registry mutation. If the
    // write fails, the old configuration remains stored but no old plaintext
    // or grant is silently restored.
    for record in dependents {
      externalSecrets.clear(id: record.id, message: "external loader changed")
      revokeCredentialGrants(record.id)
    }
    let affected = try externalStore.updateLoader(
      prepared.loader, expectedRevision: expectedRevision)
    approval.reset()
    audit.append(
      client: client, scope: "-", mode: "external-loader-update",
      decision: "approved", issuedVia: decision.issuedVia, grantID: nil,
      credentialSetID: prepared.loader.id, rawExposure: false, result: "OK",
      requestID: rid)
    for record in affected {
      audit.append(
        client: client, scope: record.scopes.first ?? "-",
        mode: "external-loader-rebind", decision: "approved",
        issuedVia: decision.issuedVia, grantID: nil,
        credentialSetID: record.id, rawExposure: false, result: "OK",
        requestID: rid)
      if record.source.refresh.loadOnStart,
        let recipe = try? resolveExternalRecord(record)
      {
        externalSecrets.refreshInBackground(recipe: recipe, trigger: .manual)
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
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalLoaderApp(client, action: "edit an external loader")
    guard try Biometry.authenticate(reason: "Edit an External Loader definition") else {
      throw SBError(.approvalDenied, "edit approval denied")
    }
    guard let id = req.credentialSetID, let loader = externalStore.loader(id: id) else {
      throw SBError(.scopeNotFound, "external loader not found")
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
      result: removed ? "OK" : "SCOPE_NOT_FOUND", requestID: rid)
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
    guard approval.externalSecretUIAvailable else {
      throw SBError(
        .policyForbidden,
        "external secrets require an updated SecretBroker app to review the loader")
    }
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
    _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "update an external secret")
    guard let expectedRevision = prepared.expectedRevision else {
      throw SBError(.invalidArgs, "external secret update revision required")
    }
    guard externalStore.record(id: prepared.record.id) != nil else {
      throw SBError(.scopeNotFound, "external secret not found")
    }
    let record = prepared.record
    let decision = try approval.decideProvisioning(
      scopeDisplay: prepared.firstScope, label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-update",
      credentialName: record.name, kind: "external-update",
      summary: "Update external secret “\(sanitizedDisplay(record.name))”.\n"
        + prepared.recipe.summary,
      reason: "Update the \(record.name) external secret")
    try requireManagementApproval(
      decision, client: client, scope: prepared.firstScope, mode: "external-update",
      credentialID: record.id, rid: rid)
    externalSecrets.clear(id: record.id)
    revokeCredentialGrants(record.id)
    try externalStore.updateRecord(record, expectedRevision: expectedRevision)
    approval.reset()
    audit.append(
      client: client, scope: prepared.firstScope, mode: "external-update",
      decision: "approved", issuedVia: decision.issuedVia, grantID: nil,
      credentialSetID: record.id, rawExposure: false, result: "OK", requestID: rid)
    if record.source.refresh.loadOnStart {
      externalSecrets.refreshInBackground(recipe: prepared.recipe, trigger: .manual)
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalRecordRevision = record.revision
    response.credentials = [
      CredentialMeta(from: record, runtime: externalSecrets.runtimeInfo(for: record))
    ]
    response.message = "updated external secret '\(record.name)'"
    return response
  }

  private func getExternalSecret(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "edit an external secret")
    guard try Biometry.authenticate(reason: "Edit an External Secret definition") else {
      throw SBError(.approvalDenied, "edit approval denied")
    }
    guard let id = req.credentialSetID, let record = externalStore.record(id: id) else {
      throw SBError(.scopeNotFound, "external secret not found")
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalSource = record.source
    response.externalRecordRevision = record.revision
    response.credentials = [
      CredentialMeta(from: record, runtime: externalSecrets.runtimeInfo(for: record))
    ]
    return response
  }

  func addExternalSecret(
    _ prepared: PreparedExternalSecretRegistration,
    _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "add an external secret")
    let record = prepared.record
    let summary =
      "Connect external secret “\(sanitizedDisplay(record.name))” for "
      + record.scopes.map(sanitizedDisplay).joined(separator: ", ") + ".\n"
      + prepared.recipe.summary
    let decision = try approval.decideProvisioning(
      scopeDisplay: prepared.firstScope, label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client),
      mode: "external-add", credentialName: record.name, kind: "external-add",
      summary: summary, reason: "Connect the \(record.name) external secret")
    try requireManagementApproval(
      decision, client: client, scope: prepared.firstScope, mode: "external-add",
      credentialID: record.id, rid: rid)
    try externalStore.upsert(record)
    approval.reset()
    audit.append(
      client: client, scope: prepared.firstScope, mode: "external-add",
      decision: "approved", issuedVia: decision.issuedVia, grantID: nil,
      credentialSetID: record.id, rawExposure: false, result: "OK", requestID: rid)
    if record.source.refresh.loadOnStart {
      externalSecrets.refreshInBackground(recipe: prepared.recipe, trigger: .startup)
    }
    var response = RPCResponse(ok: true, requestID: rid)
    response.externalRecordRevision = record.revision
    response.credentials = [
      CredentialMeta(from: record, runtime: externalSecrets.runtimeInfo(for: record))
    ]
    response.message = "connected external secret '\(record.name)'"
    return response
  }

  func startExternalTest(
    _ prepared: PreparedExternalSecretRegistration,
    _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "test an external loader")
    let summary =
      "Test this unsaved external loader. The resulting plaintext is validated "
      + "and discarded.\n" + prepared.recipe.summary
    let decision = try approval.decideProvisioning(
      scopeDisplay: "-", label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-test",
      credentialName: prepared.record.name, kind: "external-test",
      summary: summary, reason: "Test the unsaved external loader")
    try requireManagementApproval(
      decision, client: client, scope: "-", mode: "external-test",
      credentialID: prepared.record.id, rid: rid)
    var response = RPCResponse(ok: true, requestID: rid)
    response.acquisition = externalSecrets.start(
      recipe: prepared.recipe, scope: "-",
      requestFingerprint: prepared.recipe.fingerprint, requestID: rid,
      client: client, issuedVia: decision.issuedVia, purpose: .test,
      trigger: .test)
    return response
  }

  private func refreshExternal(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    try requireExternalApp(client, action: "refresh an external secret")
    if req.acquisitionID != nil {
      return try resumeExternalOperation(req, client, rid, purpose: .refresh)
    }
    guard let id = req.credentialSetID, let record = externalStore.record(id: id) else {
      throw SBError(.scopeNotFound, "external secret not found")
    }
    let recipe = try resolveExternalRecord(record)
    let decision = try approval.decideProvisioning(
      scopeDisplay: record.scopes.first ?? "-", label: displayLabel(client),
      identityDisplay: verifiedIdentityDisplay(client), mode: "external-refresh",
      credentialName: record.name, kind: "external-refresh",
      summary: "Refresh “\(sanitizedDisplay(record.name))”.\n" + recipe.summary,
      reason: "Refresh the \(record.name) external secret")
    try requireManagementApproval(
      decision, client: client, scope: record.scopes.first ?? "-",
      mode: "external-refresh", credentialID: record.id, rid: rid)
    var response = RPCResponse(ok: true, requestID: rid)
    response.acquisition = externalSecrets.start(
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
    switch try externalSecrets.consumeOperation(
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
    mode: String, credentialID: String, rid: String
  ) throws {
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: scope, mode: mode,
        decision: timedOut ? "timeout" : "denied",
        issuedVia: decision.issuedVia, grantID: nil, credentialSetID: credentialID,
        rawExposure: false,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid)
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut ? "approval timed out" : "approval denied")
    }
  }

  private func modifyScopes(
    _ req: RPCRequest, adding: Bool, client: ClientIdentity, _ rid: String
  ) throws -> RPCResponse {
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    let targets = try validatedScopes(req.scopes ?? req.scope.map { [$0] } ?? [])
    guard !targets.isEmpty else { throw SBError(.invalidArgs, "at least one scope required") }
    guard let existing = vault.all.first(where: { $0.id == id }) else {
      throw SBError(.scopeNotFound, "no credential \(id)")
    }
    let newTargets = targets.filter { !existing.scopes.contains($0) }
    if adding, !newTargets.isEmpty, existing.commandSource != nil {
      guard approval.commandProviderUIAvailable,
        case .command(let recipe) = try resolver.prepare(
          credential: existing, scope: Scope(newTargets[0]))
      else {
        throw SBError(
          .policyForbidden,
          "command-provider scope changes require an updated SecretBroker app")
      }
      let summary =
        "Expand command provider “\(sanitizedDisplay(existing.name))” to: "
        + newTargets.map(sanitizedDisplay).joined(separator: ", ") + ".\n"
        + recipe.summary
      let decision = try approval.decideProvisioning(
        scopeDisplay: newTargets[0], label: displayLabel(client),
        identityDisplay: verifiedIdentityDisplay(client),
        mode: "provider-scope-add", credentialName: existing.name,
        kind: "provider-add", summary: summary,
        reason: "Expand the \(existing.name) command-provider scopes")
      guard decision.outcome == "approved" else {
        let timedOut = decision.outcome == "timeout"
        audit.append(
          client: client, scope: newTargets.joined(separator: ","),
          mode: "provider-scope-add", decision: timedOut ? "timeout" : "denied",
          issuedVia: "provider-add", grantID: nil, credentialSetID: id,
          rawExposure: false,
          result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid)
        throw SBError(
          timedOut ? .approvalTimeout : .approvalDenied,
          timedOut
            ? "provider scope approval timed out" : "provider scope approval denied")
      }
    }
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
    if existing.commandSource != nil {
      audit.append(
        client: client, scope: targets.joined(separator: ","),
        mode: adding ? "provider-scope-add" : "provider-scope-rm",
        decision: "approved", issuedVia: adding && !newTargets.isEmpty ? "provider-add" : nil,
        grantID: nil, credentialSetID: id, rawExposure: false,
        result: "OK", requestID: rid)
    }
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

  private struct Provisioned {
    let grant: Grant
    let cookies: [Cookie]
    let credential: CredentialSet
    let token: String?
  }

  private enum ProvisionResult {
    case ready(Provisioned)
    case acquisition(AcquisitionInfo)
  }

  private func provision(
    _ req: RPCRequest, _ client: ClientIdentity,
    mode: GrantMode, _ rid: String
  ) throws -> ProvisionResult {
    guard let scopeStr = req.scope else { throw SBError(.invalidArgs, "scope required") }
    let scope = try Scope(scopeStr)
    let selected = try selectProvisioningCredential(
      scope: scope, scopeStr: scopeStr, account: req.account)
    if case .external(let record) = selected {
      return try provisionExternal(
        req, client, mode: mode, rid, scope: scope, scopeStr: scopeStr,
        record: record)
    }
    guard case .stored(let cred) = selected else {
      throw SBError(.internal, "unsupported credential source")
    }
    let prepared = try resolver.prepare(credential: cred, scope: scope)

    let label = displayLabel(client)
    let identityKey = verifiedIdentityKey(client)
    let pol = policies.resolve(
      scopeHost: scope.host,
      clientLabel: client.codeIdentifier ?? identityKey)
    let reason =
      "Release '\(scopeStr)' to \(verifiedIdentityDisplay(client)) "
      + "(self-reported label: \(label), \(mode.rawValue))"
    let operationSummary = try approvalSummary(req, mode: mode)
    let requestFingerprint = acquisitionRequestFingerprint(
      req, mode: mode, sourceFingerprint: prepared.fingerprint,
      operationSummary: operationSummary)

    if case .command(let recipe) = prepared {
      guard approval.commandProviderUIAvailable else {
        throw SBError(
          .policyForbidden,
          "command providers require an updated SecretBroker app to review the recipe")
      }
      guard client.capabilities?.contains(Contract.commandProviderCapability) == true else {
        throw SBError(
          .invalidArgs,
          "this credential requires a client with command-provider support")
      }
      guard mode == .exec || mode == .proxy else {
        throw SBError(
          .invalidArgs, "command providers support exec and proxy delivery only")
      }
      if let acquisitionID = req.acquisitionID {
        switch try acquisitions.consume(
          id: acquisitionID, client: client, credentialID: cred.id,
          requestFingerprint: requestFingerprint)
        {
        case .pending(let info): return .acquisition(info)
        case .ready(let secret, let issuedVia):
          let resolved = resolver.withToken(recipe, token: secret)
          return .ready(
            try issueProvision(
              req, client: client, mode: mode, rid: rid, scope: scope,
              resolved: resolved, issuedVia: issuedVia, policy: pol))
        }
      }

      let providerSummary = operationSummary + "\nCredential provider:\n" + recipe.summary
      let decision = try approval.decide(
        scopeDisplay: scopeStr, label: label,
        identityKey: identityKey, identityDisplay: verifiedIdentityDisplay(client),
        mode: .eachTime, requestMode: mode.rawValue,
        sensitive: true,
        credentialName: String(sanitizedDisplay(cred.name).prefix(128)),
        credentialFingerprint: recipe.fingerprint,
        policyWindowSecs: pol.window ?? 300,
        requestSummary: providerSummary, reason: reason,
        allowReusable: false, requireApp: true)
      try requireApproval(
        decision, client: client, scope: scopeStr, mode: mode,
        credentialID: cred.id, rid: rid)
      return .acquisition(
        acquisitions.start(
          recipe: recipe, scope: scopeStr, requestFingerprint: requestFingerprint,
          requestID: rid, client: client, issuedVia: decision.issuedVia))
    }

    guard case .ready(let resolved) = prepared else {
      throw SBError(.internal, "unsupported credential source")
    }
    let decision = try approval.decide(
      scopeDisplay: scopeStr, label: label,
      identityKey: identityKey, identityDisplay: verifiedIdentityDisplay(client),
      mode: pol.mode, requestMode: mode.rawValue,
      sensitive: cred.sensitive,
      credentialName: String(sanitizedDisplay(cred.name).prefix(128)),
      credentialFingerprint: resolved.fingerprint,
      policyWindowSecs: pol.window ?? 300,
      requestSummary: operationSummary, reason: reason)
    try requireApproval(
      decision, client: client, scope: scopeStr, mode: mode,
      credentialID: cred.id, rid: rid)
    return .ready(
      try issueProvision(
        req, client: client, mode: mode, rid: rid, scope: scope,
        resolved: resolved, issuedVia: decision.issuedVia, policy: pol))
  }

  private func provisionExternal(
    _ req: RPCRequest, _ client: ClientIdentity, mode: GrantMode, _ rid: String,
    scope: Scope, scopeStr: String, record: ExternalSecretRecord
  ) throws -> ProvisionResult {
    guard client.capabilities?.contains(Contract.externalSecretCapability) == true else {
      throw SBError(
        .invalidArgs, "this credential requires a client with external-secret support")
    }
    guard approval.externalSecretUIAvailable else {
      throw SBError(
        .policyForbidden,
        "external secrets require an updated SecretBroker app to display loader activity")
    }
    guard mode == .exec || mode == .proxy else {
      throw SBError(.invalidArgs, "external secrets support exec and proxy delivery only")
    }
    let recipe = try resolveExternalRecord(record)
    let operationSummary = try approvalSummary(req, mode: mode)
    let requestFingerprint = acquisitionRequestFingerprint(
      req, mode: mode, sourceFingerprint: recipe.fingerprint,
      operationSummary: operationSummary)
    let identityKey = verifiedIdentityKey(client)
    let label = displayLabel(client)
    let policy = policies.resolve(
      scopeHost: scope.host, clientLabel: client.codeIdentifier ?? identityKey)

    if let acquisitionID = req.acquisitionID {
      switch try externalSecrets.consume(
        id: acquisitionID, client: client, credentialID: record.id,
        revision: record.revision, requestFingerprint: requestFingerprint)
      {
      case .pending(let info): return .acquisition(info)
      case .ready(let secret, let issuedVia):
        return .ready(
          try issueProvision(
            req, client: client, mode: mode, rid: rid, scope: scope,
            resolved: resolver.withToken(recipe, token: secret),
            issuedVia: issuedVia, policy: policy))
      }
    }

    if let secret = externalSecrets.cachedValue(for: record) {
      let resolved = resolver.withToken(recipe, token: secret)
      let decision = try approval.decide(
        scopeDisplay: scopeStr, label: label, identityKey: identityKey,
        identityDisplay: verifiedIdentityDisplay(client), mode: policy.mode,
        requestMode: mode.rawValue, sensitive: true,
        credentialName: String(sanitizedDisplay(record.name).prefix(128)),
        credentialFingerprint: resolved.fingerprint,
        policyWindowSecs: policy.window ?? 300, requestSummary: operationSummary,
        reason: "Release '\(scopeStr)' to \(verifiedIdentityDisplay(client)) "
          + "(self-reported label: \(label), \(mode.rawValue))")
      try requireApproval(
        decision, client: client, scope: scopeStr, mode: mode,
        credentialID: record.id, rid: rid)
      return .ready(
        try issueProvision(
          req, client: client, mode: mode, rid: rid, scope: scope,
          resolved: resolved, issuedVia: decision.issuedVia, policy: policy))
    }

    guard record.source.refresh.loadOnDemand else {
      throw SBError(
        .credentialExpired,
        "external secret is not loaded and on-demand loading is disabled")
    }
    let summary = operationSummary + "\nExternal loader:\n" + recipe.summary
    let decision = try approval.decide(
      scopeDisplay: scopeStr, label: label, identityKey: identityKey,
      identityDisplay: verifiedIdentityDisplay(client), mode: .eachTime,
      requestMode: mode.rawValue, sensitive: true,
      credentialName: String(sanitizedDisplay(record.name).prefix(128)),
      credentialFingerprint: recipe.fingerprint,
      policyWindowSecs: policy.window ?? 300, requestSummary: summary,
      reason: "Load and release '\(scopeStr)' to \(verifiedIdentityDisplay(client))",
      allowReusable: false, requireApp: true)
    try requireApproval(
      decision, client: client, scope: scopeStr, mode: mode,
      credentialID: record.id, rid: rid)
    return .acquisition(
      externalSecrets.start(
        recipe: recipe, scope: scopeStr, requestFingerprint: requestFingerprint,
        requestID: rid, client: client, issuedVia: decision.issuedVia))
  }

  private func issueProvision(
    _ req: RPCRequest, client: ClientIdentity, mode: GrantMode, rid: String,
    scope: Scope, resolved: ResolvedCredential, issuedVia: String, policy: Policy
  ) throws -> Provisioned {
    let ttl: Int
    if let value = req.ttl {
      guard let parsed = parseDuration(value) else {
        throw SBError(.invalidArgs, "invalid TTL '\(value)'")
      }
      ttl = parsed
    } else {
      ttl = policy.defaultTTL
    }
    let maxUses = req.maxUses ?? policy.defaultMaxUses
    guard maxUses > 0 else { throw SBError(.invalidArgs, "max uses must be positive") }
    let grant = grants.issue(
      scope: scope.raw, mode: mode.rawValue, credentialSetID: resolved.credential.id,
      ttl: ttl, maxUses: maxUses, issuedVia: issuedVia)
    if externalStore.record(id: resolved.credential.id) != nil {
      externalStore.touchUsed(id: resolved.credential.id)
    } else {
      vault.touchUsed(id: resolved.credential.id)
    }
    audit.append(
      client: client, scope: scope.raw, mode: mode.rawValue, decision: "approved",
      issuedVia: issuedVia, grantID: grant.grantID,
      credentialSetID: resolved.credential.id, rawExposure: mode == .raw,
      result: "OK", requestID: rid)
    return Provisioned(
      grant: grant, cookies: resolved.cookies, credential: resolved.credential,
      token: resolved.token)
  }

  private func requireApproval(
    _ decision: Approval.Decision, client: ClientIdentity, scope: String,
    mode: GrantMode, credentialID: String, rid: String
  ) throws {
    guard decision.outcome == "approved" else {
      let timedOut = decision.outcome == "timeout"
      audit.append(
        client: client, scope: scope, mode: mode.rawValue,
        decision: timedOut ? "timeout" : "denied",
        issuedVia: decision.issuedVia, grantID: nil, credentialSetID: credentialID,
        rawExposure: mode == .raw,
        result: timedOut ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED", requestID: rid)
      throw SBError(
        timedOut ? .approvalTimeout : .approvalDenied,
        timedOut ? "approval timed out for '\(scope)'" : "approval denied for '\(scope)'")
    }
  }

  private func acquisitionRequestFingerprint(
    _ req: RPCRequest, mode: GrantMode, sourceFingerprint: String,
    operationSummary: String
  ) -> String {
    let components = [
      req.scope ?? "", mode.rawValue, req.account ?? "", req.ttl ?? "",
      req.maxUses.map(String.init) ?? "", operationSummary, sourceFingerprint,
    ]
    let digest = SHA256.hash(data: Data(components.joined(separator: "\u{1f}").utf8))
    return digest.map { String(format: "%02x", $0) }.joined()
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
    let provisioned = try provision(req, client, mode: .exec, rid)
    guard case .ready(let p) = provisioned else {
      var response = RPCResponse(ok: true, requestID: rid)
      if case .acquisition(let info) = provisioned { response.acquisition = info }
      return response
    }
    let dir = try MaterialWriter.prepareDir(p.grant.grantID)
    let jar = try MaterialWriter.writeCookieJarNetscape(cookies: p.cookies, dir: dir)

    var r = RPCResponse(ok: true, requestID: rid)
    r.grant = p.grant
    r.materialPath = jar
    var env = ["COOKIE_JAR": jar]
    if let token = p.token {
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
    let provisioned = try provision(req, client, mode: .state, rid)
    guard case .ready(let p) = provisioned else {
      throw SBError(.internal, "state provisioning unexpectedly became asynchronous")
    }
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
    let provisioned = try provision(req, client, mode: .proxy, rid)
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
    let selected = try selectProvisioningCredential(
      scope: scope, scopeStr: scopeStr, account: req.account)
    if case .external(let record) = selected {
      guard let value = externalSecrets.cachedValue(for: record) else {
        throw SBError(
          .credentialExpired,
          "external secret is not loaded; refresh it in the SecretBroker app")
      }
      guard try Biometry.authenticate(reason: "Expose RAW secret for '\(scopeStr)'") else {
        throw SBError(.approvalDenied, "approval denied")
      }
      audit.append(
        client: client, scope: scopeStr, mode: "raw", decision: "approved",
        issuedVia: "each-time", grantID: nil, credentialSetID: record.id,
        rawExposure: true, result: "OK", requestID: rid)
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
    case .token:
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
    guard client.trusted == true, client.role == .app
    else {
      throw SBError(.policyForbidden, "reveal is only allowed from the signed SecretBroker app")
    }
    guard try Biometry.authenticate(reason: "Reveal a stored SecretBroker credential") else {
      throw SBError(.approvalDenied, "reveal approval denied")
    }
    guard let id = req.credentialSetID else {
      throw SBError(.invalidArgs, "credential id required")
    }
    if let external = externalStore.record(id: id) {
      guard let value = externalSecrets.cachedValue(for: external) else {
        throw SBError(
          .credentialExpired,
          "external secret is not loaded; use Refresh Secret first")
      }
      audit.append(
        client: client, scope: external.scopes.first ?? "-", mode: "reveal",
        decision: "approved", issuedVia: "app", grantID: nil,
        credentialSetID: external.id, rawExposure: true, result: "OK", requestID: rid)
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
    case .token:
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
    let removedLocal = try vault.remove(id: id)
    let removedExternal = try externalStore.remove(id: id)
    let removed = removedLocal || removedExternal
    if removed {
      approval.reset()
      _ = acquisitions.cancel(credentialID: id, message: "credential was removed")
      externalSecrets.clear(id: id, message: "external secret was removed")
      revokeCredentialGrants(id)
    }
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
    proxyStore.revoke(id: gid)
    MaterialWriter.shred(grantID: gid)
    var r = RPCResponse(ok: true, requestID: rid)
    r.message = "released \(gid)"
    return r
  }

  private func revokeCredentialGrants(_ credentialID: String) {
    for grantID in grants.revoke(credentialSetID: credentialID) {
      proxyStore.revoke(id: grantID)
      MaterialWriter.shred(grantID: grantID)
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
      id.hasPrefix("xl_")
      ? try externalSecrets.status(id: id, client: client)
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
      id.hasPrefix("xl_")
      ? try externalSecrets.cancel(id: id, client: client, message: message)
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

}
