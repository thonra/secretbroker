import Darwin
import Foundation
import SecretBrokerCore

enum ExternalSecretConsume {
  case pending(AcquisitionInfo)
  case ready(secret: String, issuedVia: String)
}

enum ExternalSecretOperationConsume {
  case pending(AcquisitionInfo)
  case succeeded
}

struct ExternalSecretClearResult {
  let cachedSecrets: Int
  let activeFlights: Int
  let cancelledJobs: Int
}

enum ExternalSecretJobPurpose: Equatable {
  case provision
  case refresh
  case test
}

/// Owns External Secret plaintext and loader processes. Persisted records never
/// enter this type with plaintext; successful values exist only in `cache` and
/// are discarded on removal, panic, configuration revision change, or exit.
final class ExternalSecretManager {
  private struct ClientBinding: Equatable {
    let codeSignature: String
    let codeIdentifier: String?
    let sessionID: String?

    init(_ client: ClientIdentity) {
      codeSignature = client.codeSignature
      codeIdentifier = client.codeIdentifier
      sessionID = client.sessionID
    }
  }

  private struct CachedSecret {
    var value: String
    var revision: String
    var loadedAt: Date
    var freshUntil: Date?
    var staleUntil: Date?
    var retryableFailure: Bool
  }

  private final class Job {
    let id: String
    let challenge: String
    let recipe: ResolvedExternalSecretRecipe
    let scope: String
    let requestFingerprint: String
    let requestID: String
    let client: ClientIdentity
    let binding: ClientBinding
    let issuedVia: String
    let purpose: ExternalSecretJobPurpose
    let trigger: ExternalLoaderTrigger
    let createdAt = Date()
    var deadline: Date
    let helperWriteLock = NSLock()
    var state: AcquisitionState = .capturing
    var message: String? = "Loading external secret"
    var error: SBError?
    var helperFD: Int32 = -1
    var lastClientActivity = Date()
    var terminalAt: Date?
    var terminalAudited = false

    init(
      id: String, challenge: String, recipe: ResolvedExternalSecretRecipe,
      scope: String, requestFingerprint: String, requestID: String,
      client: ClientIdentity, issuedVia: String, purpose: ExternalSecretJobPurpose,
      trigger: ExternalLoaderTrigger, deadline: Date
    ) {
      self.id = id
      self.challenge = challenge
      self.recipe = recipe
      self.scope = scope
      self.requestFingerprint = requestFingerprint
      self.requestID = requestID
      self.client = client
      self.binding = ClientBinding(client)
      self.issuedVia = issuedVia
      self.purpose = purpose
      self.trigger = trigger
      self.deadline = deadline
    }

    var info: AcquisitionInfo {
      AcquisitionInfo(
        id: id, state: state, credentialName: recipe.record.name,
        mayRequireInteraction: true, createdAt: createdAt, deadline: deadline,
        message: message, sourceKind: "external")
    }
  }

  private final class Flight {
    let key: String
    let recipe: ResolvedExternalSecretRecipe
    var trigger: ExternalLoaderTrigger
    let backgroundOwner: Bool
    let auditTrigger: ExternalLoaderTrigger
    let backgroundRequestID = "xb_" + shortID()
    let cancellation = CommandCancellation()
    var jobIDs: Set<String>
    var interactiveJobID: String?
    var attemptedAuthentication = false

    init(
      key: String, recipe: ResolvedExternalSecretRecipe,
      trigger: ExternalLoaderTrigger, jobID: String?, backgroundOwner: Bool = false
    ) {
      self.key = key
      self.recipe = recipe
      self.trigger = trigger
      self.backgroundOwner = backgroundOwner
      self.auditTrigger = trigger
      self.jobIDs = jobID.map { [$0] } ?? []
    }
  }

  private let lock = NSLock()
  private var cache: [String: CachedSecret] = [:]
  private var currentRevision: [String: String] = [:]
  private var runtime: [String: ExternalSecretRuntimeInfo] = [:]
  private var jobs: [String: Job] = [:]
  private var flights: [String: Flight] = [:]
  private let worker = DispatchQueue(
    label: "com.secretbroker.external-secrets", attributes: .concurrent)
  private let registry: ApproverRegistry
  private let audit: AuditLog

  init(registry: ApproverRegistry, audit: AuditLog) {
    self.registry = registry
    self.audit = audit
    startReaper()
  }

  func runtimeInfo(for record: ExternalSecretRecord) -> ExternalSecretRuntimeInfo {
    lock.lock()
    defer { lock.unlock() }
    invalidateChangedRevisionLocked(record)
    if let current = runtime[record.id] { return current }
    let initial = ExternalSecretRuntimeInfo(
      state: .notLoaded, nextRefreshAt: initialRefresh(record))
    runtime[record.id] = initial
    return initial
  }

  func cachedValue(for record: ExternalSecretRecord) -> String? {
    lock.lock()
    defer { lock.unlock() }
    invalidateChangedRevisionLocked(record)
    return usableCachedValueLocked(for: record, now: Date())
  }

  func start(
    recipe: ResolvedExternalSecretRecipe, scope: String,
    requestFingerprint: String, requestID: String, client: ClientIdentity,
    issuedVia: String, purpose: ExternalSecretJobPurpose = .provision,
    trigger: ExternalLoaderTrigger = .demand
  ) -> AcquisitionInfo {
    let id = "xl_" + shortID()
    let deadline = Date().addingTimeInterval(TimeInterval(recipe.program.timeoutSeconds + 120))
    let job = Job(
      id: id, challenge: "xc_" + shortID(), recipe: recipe, scope: scope,
      requestFingerprint: requestFingerprint, requestID: requestID, client: client,
      issuedVia: issuedVia, purpose: purpose, trigger: trigger, deadline: deadline)
    let flightKey = purpose == .test ? id : "\(recipe.record.id):\(recipe.record.revision)"
    var startFlight: Flight?
    lock.lock()
    adoptRevisionLocked(recipe.record)
    jobs[id] = job
    if let flight = flights[flightKey], !flight.cancellation.isCancelled {
      flight.jobIDs.insert(id)
      if trigger == .demand || trigger == .manual || trigger == .test {
        flight.trigger = trigger
      }
      job.message = "Waiting for the current refresh"
    } else {
      let flight = Flight(
        key: flightKey, recipe: recipe, trigger: trigger, jobID: id)
      flights[flightKey] = flight
      startFlight = flight
      setLoadingLocked(recipe.record)
    }
    let initial = job.info
    lock.unlock()
    auditStart(job)
    if let startFlight { worker.async { [weak self] in self?.runLoad(startFlight) } }
    return initial
  }

  /// Starts a non-interactive refresh with no request client. Startup and
  /// scheduled work can update state, but they can never open Terminal.
  func refreshInBackground(
    recipe: ResolvedExternalSecretRecipe, trigger: ExternalLoaderTrigger
  ) {
    let key = "\(recipe.record.id):\(recipe.record.revision)"
    lock.lock()
    adoptRevisionLocked(recipe.record)
    guard flights[key]?.cancellation.isCancelled != false else {
      lock.unlock()
      return
    }
    let flight = Flight(
      key: key, recipe: recipe, trigger: trigger, jobID: nil,
      backgroundOwner: true)
    flights[key] = flight
    setLoadingLocked(recipe.record)
    lock.unlock()
    auditBackground(flight, result: "STARTED")
    worker.async { [weak self] in self?.runLoad(flight) }
  }

  func consume(
    id: String, client: ClientIdentity, credentialID: String,
    revision: String, requestFingerprint: String
  ) throws -> ExternalSecretConsume {
    let job = try matchingJob(id: id, client: client)
    expireIfNeeded(job)
    lock.lock()
    defer { lock.unlock() }
    guard jobs[id] === job else { throw SBError(.scopeNotFound, "unknown acquisition") }
    guard job.purpose == .provision, job.recipe.record.id == credentialID,
      job.recipe.record.revision == revision,
      job.requestFingerprint == requestFingerprint
    else {
      throw SBError(.policyForbidden, "external load is not bound to this request")
    }
    job.lastClientActivity = Date()
    switch job.state {
    case .ready:
      guard
        let current = usableCachedValueLocked(for: job.recipe.record, now: Date()),
        job.recipe.record.revision == revision
      else {
        jobs[id] = nil
        throw SBError(.credentialExpired, "external secret is no longer loaded")
      }
      jobs[id] = nil
      return .ready(secret: current, issuedVia: job.issuedVia)
    case .failed, .cancelled, .timedOut:
      let error = job.error ?? stateError(job.state, message: job.message)
      jobs[id] = nil
      throw error
    default:
      return .pending(job.info)
    }
  }

  func consumeOperation(
    id: String, client: ClientIdentity, expectedPurpose: ExternalSecretJobPurpose,
    expectedCredentialID: String?
  ) throws
    -> ExternalSecretOperationConsume
  {
    let job = try matchingJob(id: id, client: client)
    expireIfNeeded(job)
    lock.lock()
    defer { lock.unlock() }
    guard jobs[id] === job else { throw SBError(.scopeNotFound, "unknown acquisition") }
    guard job.purpose == expectedPurpose,
      expectedCredentialID.map({ $0 == job.recipe.record.id }) ?? true
    else {
      throw SBError(.policyForbidden, "external operation does not match this request")
    }
    job.lastClientActivity = Date()
    switch job.state {
    case .ready:
      jobs[id] = nil
      return .succeeded
    case .failed, .cancelled, .timedOut:
      let error = job.error ?? stateError(job.state, message: job.message)
      jobs[id] = nil
      throw error
    default:
      return .pending(job.info)
    }
  }

  /// `keepUntil` holds a finished load longer than its own time limit, while
  /// other credentials for the same command load.
  func status(
    id: String, client: ClientIdentity, keepUntil: Date? = nil
  ) throws -> AcquisitionInfo {
    let job = try authorizedJob(id: id, client: client)
    expireIfNeeded(job)
    lock.lock()
    defer { lock.unlock() }
    guard jobs[id] === job else { throw SBError(.scopeNotFound, "unknown acquisition") }
    if client.role != .app || job.purpose != .provision {
      job.lastClientActivity = Date()
    }
    if let keepUntil, job.state == .ready { job.deadline = max(job.deadline, keepUntil) }
    return job.info
  }

  func cancel(id: String, client: ClientIdentity, message: String) throws -> AcquisitionInfo {
    let job = try authorizedJob(id: id, client: client)
    cancel(job, state: .cancelled, message: message)
    lock.lock()
    defer { lock.unlock() }
    return job.info
  }

  func clear(id: String, message: String = "external secret configuration changed") {
    lock.lock()
    cache[id] = nil
    currentRevision[id] = nil
    runtime[id] = ExternalSecretRuntimeInfo(state: .notLoaded, message: message)
    let matchingJobs = jobs.values.filter { $0.recipe.record.id == id }
    let matchingFlights = flights.values.filter { $0.recipe.record.id == id }
    lock.unlock()
    for flight in matchingFlights { flight.cancellation.cancel() }
    for job in matchingJobs { cancel(job, state: .cancelled, message: message) }
  }

  @discardableResult
  func clearAll(
    message: String = "external secrets cleared"
  ) -> ExternalSecretClearResult {
    lock.lock()
    let currentJobs = jobs.values.filter { !$0.state.isTerminal || $0.state == .ready }
    let result = ExternalSecretClearResult(
      cachedSecrets: cache.count, activeFlights: flights.count, cancelledJobs: currentJobs.count)
    cache.removeAll()
    currentRevision.removeAll()
    runtime.removeAll()
    let currentFlights = Array(flights.values)
    lock.unlock()
    for flight in currentFlights { flight.cancellation.cancel() }
    for job in currentJobs { cancel(job, state: .cancelled, message: message) }
    return result
  }

  var activeCount: Int {
    lock.lock()
    defer { lock.unlock() }
    return flights.count
  }

  /// Takes ownership of `fd` after SocketServer authenticates the signed CLI.
  func acceptHelper(fd: Int32, hello: ProviderHello, client: ClientIdentity) {
    lock.lock()
    guard let job = jobs[hello.acquisitionID], job.state == .awaitingTerminal,
      constantTimeEqual(job.challenge, hello.challenge), Date() < job.deadline,
      let flight = flights.values.first(where: { $0.interactiveJobID == job.id }),
      !flight.cancellation.isCancelled
    else {
      lock.unlock()
      sendFailure(fd, .policyForbidden, "invalid or expired external provider session")
      close(fd)
      return
    }
    guard client.trusted == true, client.role == .cli else {
      lock.unlock()
      sendFailure(fd, .policyForbidden, "provider helper must be the signed SecretBroker CLI")
      close(fd)
      return
    }
    let environment: [String: String]
    do {
      environment = try ExternalLoaderExecution.environment(
        reference: job.recipe.record.source.reference,
        configuration: job.recipe.record.source.configuration,
        operation: .authenticate, trigger: job.trigger, interactionAllowed: true)
    } catch {
      lock.unlock()
      sendFailure(fd, .internal, "could not prepare external provider session")
      close(fd)
      finishFlight(
        flight, error: SBError(.internal, "could not prepare external provider session"),
        message: "Could not start authentication")
      return
    }
    job.helperFD = fd
    setJobsLocked(flight, state: .interactive, message: "Continue in Terminal")
    let recipe = ExternalProviderSessionRecipe(
      acquisitionID: job.id, program: job.recipe.program,
      environment: environment, deadline: job.deadline)
    lock.unlock()

    job.helperWriteLock.lock()
    let canStart = lock.withLock { jobs[job.id] === job && job.state == .interactive }
    let sent = canStart && send(fd, ProviderControl(action: .run, externalRecipe: recipe))
    if !sent {
      lock.withLock { if job.helperFD == fd { job.helperFD = -1 } }
      close(fd)
    }
    job.helperWriteLock.unlock()
    guard sent else {
      finishFlight(
        flight,
        error: SBError(.credentialExpired, "could not start the Terminal helper"),
        message: "Terminal helper disconnected")
      return
    }
    worker.async { [weak self] in self?.readHelper(flight, job: job, fd: fd) }
  }

  private func runLoad(_ flight: Flight) {
    do {
      let record = flight.recipe.record
      lock.lock()
      let trigger = flight.trigger
      lock.unlock()
      let environment = try ExternalLoaderExecution.environment(
        reference: record.source.reference,
        configuration: record.source.configuration, operation: .load,
        trigger: trigger, interactionAllowed: false)
      let value = try ExternalLoaderExecution.load(
        program: flight.recipe.program, parse: flight.recipe.parse,
        environment: environment,
        deadline: Date().addingTimeInterval(TimeInterval(flight.recipe.program.timeoutSeconds)),
        cancellation: flight.cancellation)
      finishFlight(flight, secret: value, message: "External secret ready")
    } catch let failure as ExternalLoaderFailure {
      if failure.kind == .authenticationRequired {
        if requestTerminal(flight) { return }
        let authenticated = lock.withLock { flight.attemptedAuthentication }
        if authenticated {
          let message =
            "External secret still requires authentication after Terminal sign-in. Check the account and sign-in command, then retry."
          finishFlight(
            flight, error: SBError(.credentialExpired, message),
            failureKind: .authenticationRequired, message: message)
          return
        }
      }
      finishFlight(
        flight, error: failure.responseError, failureKind: failure.kind,
        message: publicFailureMessage(failure.responseError, kind: failure.kind))
    } catch {
      if flight.cancellation.isCancelled {
        finishFlight(
          flight, error: SBError(.approvalDenied, "external secret loading was cancelled"),
          message: "Cancelled")
        return
      }
      let reported = sanitizedLoadError(error)
      finishFlight(flight, error: reported, message: publicFailureMessage(reported, kind: nil))
    }
  }

  private func requestTerminal(_ flight: Flight) -> Bool {
    lock.lock()
    guard
      flights[flight.key] === flight, !flight.cancellation.isCancelled,
      !flight.attemptedAuthentication,
      let job = flight.jobIDs.compactMap({ jobs[$0] }).first(where: {
        $0.trigger == .demand || $0.trigger == .manual || $0.trigger == .test
      }), Date() < job.deadline
    else {
      lock.unlock()
      return false
    }
    flight.interactiveJobID = job.id
    setJobsLocked(flight, state: .awaitingTerminal, message: "Waiting for Terminal")
    let request = ProviderLaunchRequest(
      acquisitionID: job.id, challenge: job.challenge,
      credentialName: job.recipe.record.name, summary: job.recipe.summary,
      deadline: job.deadline, sessionKind: .external)
    lock.unlock()
    return registry.launchProvider(request)
  }

  private func launchTerminal(_ flight: Flight, job: Job) -> Bool {
    let request = ProviderLaunchRequest(
      acquisitionID: job.id, challenge: job.challenge,
      credentialName: job.recipe.record.name, summary: job.recipe.summary,
      deadline: job.deadline, sessionKind: .external)
    return registry.launchProvider(request)
  }

  private func readHelper(_ flight: Flight, job: Job, fd: Int32) {
    defer {
      job.helperWriteLock.lock()
      lock.lock()
      if job.helperFD == fd { job.helperFD = -1 }
      let unfinished = flights[flight.key] === flight && flight.interactiveJobID == job.id
      lock.unlock()
      close(fd)
      job.helperWriteLock.unlock()
      if unfinished {
        finishFlight(
          flight, error: SBError(.credentialExpired, "Terminal helper disconnected"),
          message: "Terminal helper disconnected")
      }
    }
    while let line = sbReadLine(fd),
      let event = try? WireJSON.decoder.decode(ProviderEvent.self, from: line)
    {
      guard event.acquisitionID == job.id else { continue }
      switch event.state {
      case .started:
        lock.lock()
        guard flights[flight.key] === flight, flight.interactiveJobID == job.id,
          !flight.cancellation.isCancelled
        else {
          lock.unlock()
          return
        }
        setJobsLocked(flight, state: .interactive, message: "Running in Terminal")
        lock.unlock()
      case .succeeded:
        lock.lock()
        guard flights[flight.key] === flight, flight.interactiveJobID == job.id,
          !flight.cancellation.isCancelled
        else {
          lock.unlock()
          return
        }
        flight.attemptedAuthentication = true
        flight.interactiveJobID = nil
        setJobsLocked(flight, state: .capturing, message: "Loading external secret")
        lock.unlock()
        worker.async { [weak self] in self?.runLoad(flight) }
        return
      case .cancelled:
        finishFlight(
          flight, error: SBError(.approvalDenied, "external authentication cancelled"),
          message: "Cancelled")
        return
      case .timedOut:
        finishFlight(
          flight, error: SBError(.approvalTimeout, "external authentication timed out"),
          message: "Timed out")
        return
      case .failed:
        finishFlight(
          flight,
          error: SBError(.credentialExpired, "external authentication failed"),
          message: "Authentication failed")
        return
      }
    }
  }

  private func finishFlight(
    _ flight: Flight, secret: String? = nil, error: SBError? = nil,
    failureKind: ExternalLoaderFailureKind? = nil, message: String
  ) {
    lock.lock()
    guard flights[flight.key] === flight else {
      lock.unlock()
      return
    }
    flights[flight.key] = nil
    let now = Date()
    let record = flight.recipe.record
    guard currentRevision[record.id] == record.revision else {
      let completedJobs = flight.jobIDs.compactMap { jobs[$0] }
      for id in flight.jobIDs {
        jobs[id]?.state = .cancelled
        jobs[id]?.error = SBError(.approvalDenied, "external secret configuration changed")
        jobs[id]?.message = "Configuration changed"
        jobs[id]?.terminalAt = now
      }
      lock.unlock()
      for job in completedJobs { auditTerminal(job) }
      if flight.backgroundOwner { auditBackground(flight, result: "CONFIGURATION_CHANGED") }
      return
    }
    if flight.cancellation.isCancelled {
      runtime[record.id] = ExternalSecretRuntimeInfo(
        state: cache[record.id] == nil ? .notLoaded : .ready,
        lastAttemptAt: now, lastRefreshedAt: cache[record.id]?.loadedAt,
        nextRefreshAt: nextRefresh(record), staleUntil: cache[record.id]?.staleUntil,
        message: "Cancelled")
      let completedJobs = flight.jobIDs.compactMap { jobs[$0] }
      for id in flight.jobIDs {
        jobs[id]?.state = .cancelled
        jobs[id]?.error = SBError(.approvalDenied, "external secret loading was cancelled")
        jobs[id]?.message = "Cancelled"
        jobs[id]?.terminalAt = now
      }
      lock.unlock()
      for job in completedJobs { auditTerminal(job) }
      if flight.backgroundOwner { auditBackground(flight, result: "CANCELLED") }
      return
    }
    let flightJobs = flight.jobIDs.compactMap { jobs[$0] }
    let isTest = !flightJobs.isEmpty && flightJobs.allSatisfy { $0.purpose == .test }
    if let secret {
      if !isTest {
        let interval = record.source.refresh.intervalSeconds.map(TimeInterval.init)
        let freshUntil = interval.map { now.addingTimeInterval($0) }
        let staleUntil = freshUntil.map {
          $0.addingTimeInterval(TimeInterval(record.source.refresh.maxStalenessSeconds))
        }
        cache[record.id] = CachedSecret(
          value: secret, revision: record.revision, loadedAt: now,
          freshUntil: freshUntil, staleUntil: staleUntil, retryableFailure: false)
        runtime[record.id] = ExternalSecretRuntimeInfo(
          state: .ready, lastAttemptAt: now, lastRefreshedAt: now,
          nextRefreshAt: freshUntil, staleUntil: staleUntil)
      } else {
        runtime[record.id] = nil
        currentRevision[record.id] = nil
      }
      for id in flight.jobIDs {
        guard let job = jobs[id] else { continue }
        job.state = .ready
        job.message = message
        job.terminalAt = now
      }
    } else {
      let retryable = isRetryable(error, kind: failureKind)
      if isTest {
        runtime[record.id] = nil
        currentRevision[record.id] = nil
        for id in flight.jobIDs {
          guard let job = jobs[id] else { continue }
          job.state = error?.code == .approvalTimeout ? .timedOut : .failed
          job.error = error
          job.message = message
          job.terminalAt = now
        }
      } else if retryable, var current = cache[record.id], current.revision == record.revision,
        let staleUntil = current.staleUntil, now < staleUntil
      {
        current.retryableFailure = true
        cache[record.id] = current
        runtime[record.id] = ExternalSecretRuntimeInfo(
          state: .stale, lastAttemptAt: now, lastRefreshedAt: current.loadedAt,
          nextRefreshAt: nextRefresh(record), staleUntil: staleUntil,
          message: "Using stale value after a temporary refresh failure")
        for id in flight.jobIDs {
          guard let job = jobs[id] else { continue }
          if job.purpose == .provision {
            job.state = .ready
            job.message = "Using stale external secret"
          } else {
            job.state = error?.code == .approvalTimeout ? .timedOut : .failed
            job.error = error
            job.message = "Refresh failed; cached stale value retained"
          }
          job.terminalAt = now
        }
      } else {
        if !retryable { cache[record.id] = nil }
        let state: ExternalSecretState =
          failureKind == .authenticationRequired ? .authenticationRequired : .unavailable
        runtime[record.id] = ExternalSecretRuntimeInfo(
          state: state, lastAttemptAt: now, nextRefreshAt: nextRefresh(record),
          message: message)
        for id in flight.jobIDs {
          guard let job = jobs[id] else { continue }
          job.state = error?.code == .approvalTimeout ? .timedOut : .failed
          job.error = error
          job.message = message
          job.terminalAt = now
        }
      }
    }
    let completedJobs = flight.jobIDs.compactMap { jobs[$0] }
    lock.unlock()
    for job in completedJobs { auditTerminal(job) }
    if flight.backgroundOwner {
      let result: String
      if secret != nil {
        result = "OK"
      } else if retryableCacheRetained(flight.recipe.record) {
        result = "STALE"
      } else {
        result = error?.code.rawValue ?? "FAILED"
      }
      auditBackground(flight, result: result)
    }
  }

  private func setLoadingLocked(_ record: ExternalSecretRecord) {
    let previous = runtime[record.id]
    runtime[record.id] = ExternalSecretRuntimeInfo(
      state: .loading, lastAttemptAt: Date(),
      lastRefreshedAt: previous?.lastRefreshedAt,
      nextRefreshAt: nextRefresh(record), staleUntil: previous?.staleUntil,
      message: "Loading")
  }

  private func setJobsLocked(
    _ flight: Flight, state: AcquisitionState, message: String
  ) {
    for id in flight.jobIDs {
      jobs[id]?.state = state
      jobs[id]?.message = message
    }
  }

  private func nextRefresh(_ record: ExternalSecretRecord) -> Date? {
    record.source.refresh.intervalSeconds.map { Date().addingTimeInterval(TimeInterval($0)) }
  }

  private func initialRefresh(_ record: ExternalSecretRecord) -> Date? {
    record.source.refresh.intervalSeconds.map {
      record.createdAt.addingTimeInterval(TimeInterval($0))
    }
  }

  private func usableCachedValueLocked(
    for record: ExternalSecretRecord, now: Date
  ) -> String? {
    guard let current = cache[record.id], current.revision == record.revision else {
      return nil
    }
    guard let freshUntil = current.freshUntil, now >= freshUntil else {
      return current.value
    }
    if current.retryableFailure, let staleUntil = current.staleUntil, now < staleUntil {
      runtime[record.id]?.state = .stale
      return current.value
    }
    if let staleUntil = current.staleUntil, now >= staleUntil {
      cache[record.id] = nil
    }
    return nil
  }

  private func retryableCacheRetained(_ record: ExternalSecretRecord) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    guard let current = cache[record.id], current.revision == record.revision,
      current.retryableFailure, let staleUntil = current.staleUntil
    else { return false }
    return Date() < staleUntil
  }

  private func invalidateChangedRevisionLocked(_ record: ExternalSecretRecord) {
    adoptRevisionLocked(record)
  }

  private func adoptRevisionLocked(_ record: ExternalSecretRecord) {
    guard currentRevision[record.id] != record.revision else { return }
    let wasKnown =
      currentRevision[record.id] != nil || cache[record.id] != nil
      || runtime[record.id] != nil
    currentRevision[record.id] = record.revision
    cache[record.id] = nil
    if wasKnown {
      runtime[record.id] = ExternalSecretRuntimeInfo(
        state: .notLoaded, nextRefreshAt: initialRefresh(record),
        message: "Configuration changed")
    }
  }

  private func matchingJob(id: String, client: ClientIdentity) throws -> Job {
    lock.lock()
    defer { lock.unlock() }
    guard let job = jobs[id] else { throw SBError(.scopeNotFound, "unknown acquisition") }
    guard job.binding == ClientBinding(client) else {
      throw SBError(.policyForbidden, "external load belongs to another client process")
    }
    return job
  }

  private func authorizedJob(id: String, client: ClientIdentity) throws -> Job {
    if client.role == .app {
      lock.lock()
      defer { lock.unlock() }
      guard let job = jobs[id] else { throw SBError(.scopeNotFound, "unknown acquisition") }
      return job
    }
    return try matchingJob(id: id, client: client)
  }

  private func expireIfNeeded(_ job: Job) {
    let now = Date()
    lock.lock()
    guard jobs[job.id] === job else {
      lock.unlock()
      return
    }
    let state = job.state
    let deadline = job.deadline
    let lastActivity = job.lastClientActivity
    lock.unlock()
    if state.isTerminal && state != .ready { return }
    if now >= deadline {
      cancel(
        job, state: .timedOut, message: "external secret loading timed out", onlyIfExpired: true)
    } else if !state.isTerminal || state == .ready,
      now.timeIntervalSince(lastActivity) > TimeInterval(Contract.acquisitionLeaseSecs)
    {
      cancel(job, state: .cancelled, message: "request client disconnected", onlyIfExpired: true)
    }
  }

  private func cancel(
    _ job: Job, state: AcquisitionState, message: String, onlyIfExpired: Bool = false
  ) {
    lock.lock()
    guard jobs[job.id] === job, !job.state.isTerminal || job.state == .ready,
      !onlyIfExpired || Date() >= job.deadline
        || Date().timeIntervalSince(job.lastClientActivity)
          > TimeInterval(Contract.acquisitionLeaseSecs)
    else {
      lock.unlock()
      return
    }
    let fd = job.helperFD
    let flight = flights.values.first { $0.jobIDs.contains(job.id) }
    flight?.jobIDs.remove(job.id)
    var replacement: Job?
    var stopFlight = false
    if let flight, flight.cancellation.isCancelled {
      stopFlight = true
    } else if let flight, flight.interactiveJobID == job.id {
      if fd < 0 {
        replacement = flight.jobIDs.compactMap { jobs[$0] }.first(where: {
          $0.trigger == .demand || $0.trigger == .manual || $0.trigger == .test
        })
        flight.interactiveJobID = replacement?.id
        if replacement == nil { stopFlight = true }
      } else if flight.jobIDs.isEmpty {
        stopFlight = true
      }
    } else if let flight, flight.jobIDs.isEmpty, !flight.backgroundOwner {
      stopFlight = true
    }
    if stopFlight { flight?.cancellation.cancel() }
    job.state = state
    job.error = SBError(state == .timedOut ? .approvalTimeout : .approvalDenied, message)
    job.message = message
    job.terminalAt = Date()
    lock.unlock()
    if fd >= 0, stopFlight {
      worker.async { [weak self] in
        guard let self else { return }
        job.helperWriteLock.withLock {
          if self.lock.withLock({ job.helperFD == fd }) {
            _ = self.send(fd, ProviderControl(action: .cancel, message: message))
          }
        }
      }
    }
    auditTerminal(job)
    if let flight, let replacement, !launchTerminal(flight, job: replacement) {
      finishFlight(
        flight, error: SBError(.daemonUnavailable, "could not open Terminal"),
        message: "Could not open Terminal")
    }
  }

  private func startReaper() {
    worker.async { [weak self] in
      while let self {
        Thread.sleep(forTimeInterval: 1)
        self.lock.lock()
        let current = Array(self.jobs.values)
        self.lock.unlock()
        for job in current { self.expireIfNeeded(job) }
        self.lock.lock()
        let cutoff = Date().addingTimeInterval(-TimeInterval(Contract.acquisitionTombstoneSecs))
        // A ready load lasts while its client asks for it, up to its deadline.
        for (id, job) in self.jobs
        where job.state != .ready && job.terminalAt.map({ $0 < cutoff }) == true {
          self.jobs[id] = nil
        }
        self.lock.unlock()
      }
    }
  }

  private func isRetryable(
    _ error: SBError?, kind: ExternalLoaderFailureKind?
  ) -> Bool {
    guard let error else { return false }
    return error.code == .approvalTimeout || kind == .temporarilyUnavailable
  }

  private func sanitizedLoadError(_ error: Error) -> SBError {
    guard let error = error as? SBError else {
      return SBError(.credentialExpired, "external secret loader failed")
    }
    return SBError(error.code, error.message, detail: error.detail)
  }

  private func publicFailureMessage(
    _ error: SBError, kind: ExternalLoaderFailureKind?
  ) -> String {
    kind == .authenticationRequired ? "Authentication required" : error.message
  }

  private func stateError(_ state: AcquisitionState, message: String?) -> SBError {
    switch state {
    case .cancelled: return SBError(.approvalDenied, message ?? "external load cancelled")
    case .timedOut: return SBError(.approvalTimeout, message ?? "external load timed out")
    default: return SBError(.credentialExpired, message ?? "external secret unavailable")
    }
  }

  private func auditStart(_ job: Job) {
    audit.append(
      client: job.client, scope: job.scope, mode: auditMode(job),
      decision: "approved", issuedVia: job.issuedVia, grantID: nil,
      credentialSetID: job.recipe.record.id, rawExposure: false,
      result: "STARTED", requestID: job.requestID,
      details: AuditDetails(credentialName: job.recipe.record.name))
  }

  private func auditTerminal(_ job: Job) {
    lock.lock()
    guard !job.terminalAudited else {
      lock.unlock()
      return
    }
    job.terminalAudited = true
    let state = job.state
    let errorCode = job.error?.code
    lock.unlock()
    // Record request metadata and status codes. Loader output stays in the cache.
    audit.append(
      client: job.client, scope: job.scope, mode: auditMode(job),
      decision: state == .ready ? "approved" : state.rawValue,
      issuedVia: job.issuedVia, grantID: nil,
      credentialSetID: job.recipe.record.id, rawExposure: false,
      result: state == .ready ? "OK" : (errorCode?.rawValue ?? "FAILED"),
      requestID: job.requestID,
      details: AuditDetails(credentialName: job.recipe.record.name))
  }

  private func auditBackground(_ flight: Flight, result: String) {
    let client = ClientIdentity(
      declaredLabel: "secretbrokerd", uid: Int(getuid()), pid: Int(getpid()),
      exePath: CommandLine.arguments.first ?? "secretbrokerd",
      codeSignature: "daemon-internal", trusted: true,
      sessionID: nil, role: .other)
    audit.append(
      client: client, scope: flight.recipe.record.scopes.first ?? "-",
      mode: "external-\(flight.auditTrigger.rawValue)",
      decision: result == "STARTED" ? "approved" : "completed", issuedVia: "daemon",
      grantID: nil, credentialSetID: flight.recipe.record.id,
      rawExposure: false, result: result,
      requestID: flight.backgroundRequestID,
      details: AuditDetails(credentialName: flight.recipe.record.name))
  }

  private func auditMode(_ job: Job) -> String {
    switch job.purpose {
    case .provision: return "external-load"
    case .refresh: return "external-refresh"
    case .test: return "external-test"
    }
  }

  private func send(_ fd: Int32, _ control: ProviderControl) -> Bool {
    guard let data = try? WireJSON.encoder.encode(control) else { return false }
    return sbWriteLine(fd, data)
  }

  private func sendFailure(_ fd: Int32, _ code: SBErrorCode, _ message: String) {
    let response = RPCResponse.failure(SBError(code, message), requestID: "-")
    if let data = try? WireJSON.encoder.encode(response) { _ = sbWriteLine(fd, data) }
  }

  private func constantTimeEqual(_ expected: String, _ candidate: String) -> Bool {
    let a = Array(expected.utf8)
    let b = Array(candidate.utf8)
    guard a.count == b.count else { return false }
    var difference: UInt8 = 0
    for index in a.indices { difference |= a[index] ^ b[index] }
    return difference == 0
  }
}
