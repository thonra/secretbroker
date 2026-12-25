import Darwin
import Foundation
import SecretBrokerCore

enum AcquisitionConsume {
  case pending(AcquisitionInfo)
  case ready(secret: String, issuedVia: String)
}

enum AcquisitionTestConsume {
  case pending(AcquisitionInfo)
  case succeeded
}

enum AcquisitionPurpose {
  case provision
  case commandTest
}

/// Owns all command-backed credential jobs. Long-running processes and helper
/// sessions execute outside SocketServer's serialized broker queue; the queue
/// only performs short state transitions and polling operations.
final class AcquisitionManager {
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

  private final class Job {
    let id: String
    let challenge: String
    let recipe: ResolvedCommandRecipe
    let scope: String
    let requestFingerprint: String
    let requestID: String
    let client: ClientIdentity
    let binding: ClientBinding
    let issuedVia: String
    let purpose: AcquisitionPurpose
    let createdAt: Date
    var deadline: Date
    let cancellation = CommandCancellation()
    let helperWriteLock = NSLock()
    var state: AcquisitionState = .capturing
    var message: String?
    var secret: String?
    var error: SBError?
    var helperFD: Int32 = -1
    var lastClientActivity: Date
    var terminalAt: Date?

    init(
      id: String, challenge: String, recipe: ResolvedCommandRecipe, scope: String,
      requestFingerprint: String, requestID: String, client: ClientIdentity,
      issuedVia: String, purpose: AcquisitionPurpose, deadline: Date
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
      self.createdAt = Date()
      self.lastClientActivity = createdAt
      self.deadline = deadline
    }

    var info: AcquisitionInfo {
      AcquisitionInfo(
        id: id, state: state, credentialName: recipe.credential.name,
        mayRequireInteraction: !recipe.interactive.isEmpty,
        createdAt: createdAt, deadline: deadline, message: message)
    }
  }

  private let lock = NSLock()
  private var jobs: [String: Job] = [:]
  private let worker = DispatchQueue(label: "com.secretbroker.acquisition", attributes: .concurrent)
  private let registry: ApproverRegistry
  private let audit: AuditLog

  init(registry: ApproverRegistry, audit: AuditLog) {
    self.registry = registry
    self.audit = audit
    startReaper()
  }

  func start(
    recipe: ResolvedCommandRecipe, scope: String, requestFingerprint: String,
    requestID: String, client: ClientIdentity, issuedVia: String,
    purpose: AcquisitionPurpose = .provision
  ) -> AcquisitionInfo {
    let id = "aq_" + shortID()
    let deadline = Date().addingTimeInterval(
      TimeInterval(min(recipe.timeoutSeconds, Contract.acquisitionTimeoutSecs)))
    let job = Job(
      id: id, challenge: "pc_" + shortID(), recipe: recipe, scope: scope,
      requestFingerprint: requestFingerprint, requestID: requestID,
      client: client, issuedVia: issuedVia, purpose: purpose, deadline: deadline)
    lock.lock()
    jobs[id] = job
    lock.unlock()
    audit.append(
      client: client, scope: scope, mode: auditMode(job),
      decision: "approved", issuedVia: issuedVia, grantID: nil,
      credentialSetID: recipe.credential.id, rawExposure: false,
      result: "STARTED", requestID: requestID,
      details: AuditDetails(credentialName: recipe.credential.name))
    let info = job.info
    worker.async { [weak self] in self?.runInitialCapture(job) }
    return info
  }

  /// `keepUntil` holds a finished value longer than its own time limit, while
  /// other credentials for the same command load.
  func status(
    id: String, client: ClientIdentity, keepUntil: Date? = nil
  ) throws -> AcquisitionInfo {
    let job = try authorizedJob(id: id, client: client)
    expireIfNeeded(job)
    lock.lock()
    defer { lock.unlock() }
    guard jobs[id] === job else { throw SBError(.scopeNotFound, "unknown acquisition") }
    if client.role != .app || job.purpose == .commandTest { job.lastClientActivity = Date() }
    if let keepUntil, job.state == .ready { job.deadline = max(job.deadline, keepUntil) }
    return job.info
  }

  func consume(
    id: String, client: ClientIdentity, credentialID: String,
    requestFingerprint: String
  ) throws -> AcquisitionConsume {
    let job = try matchingJob(id: id, client: client)
    expireIfNeeded(job)
    lock.lock()
    defer { lock.unlock() }
    guard jobs[id] === job else { throw SBError(.scopeNotFound, "unknown acquisition") }
    guard job.purpose == .provision,
      job.recipe.credential.id == credentialID,
      job.requestFingerprint == requestFingerprint
    else {
      throw SBError(.policyForbidden, "acquisition is not bound to this request")
    }
    job.lastClientActivity = Date()
    switch job.state {
    case .ready:
      guard let secret = job.secret else {
        jobs[id] = nil
        throw SBError(.internal, "acquisition completed without a credential")
      }
      job.secret = nil
      jobs[id] = nil
      return .ready(secret: secret, issuedVia: job.issuedVia)
    case .failed, .cancelled, .timedOut:
      let error = job.error ?? stateError(job.state, message: job.message)
      jobs[id] = nil
      throw error
    default:
      return .pending(job.info)
    }
  }

  func consumeTest(id: String, client: ClientIdentity) throws -> AcquisitionTestConsume {
    let job = try matchingJob(id: id, client: client)
    expireIfNeeded(job)
    lock.lock()
    defer { lock.unlock() }
    guard jobs[id] === job else { throw SBError(.scopeNotFound, "unknown acquisition") }
    guard job.purpose == .commandTest else {
      throw SBError(.policyForbidden, "acquisition is not a command test")
    }
    job.lastClientActivity = Date()
    switch job.state {
    case .ready:
      guard job.secret != nil else {
        jobs[id] = nil
        throw SBError(.internal, "command test completed without a credential")
      }
      job.secret = nil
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

  func cancel(id: String, client: ClientIdentity, message: String) throws -> AcquisitionInfo {
    let job = try authorizedJob(id: id, client: client)
    cancel(job, state: .cancelled, message: message)
    lock.lock()
    defer { lock.unlock() }
    return job.info
  }

  func cancelAll(message: String = "cancelled by panic") -> Int {
    lock.lock()
    let pending = jobs.values.filter { !$0.state.isTerminal || $0.state == .ready }
    lock.unlock()
    for job in pending { cancel(job, state: .cancelled, message: message) }
    return pending.count
  }

  func cancel(credentialID: String, message: String) -> Int {
    lock.lock()
    let matching = jobs.values.filter {
      $0.recipe.credential.id == credentialID
        && (!$0.state.isTerminal || $0.state == .ready)
    }
    lock.unlock()
    for job in matching { cancel(job, state: .cancelled, message: message) }
    return matching.count
  }

  var activeCount: Int {
    lock.lock()
    defer { lock.unlock() }
    return jobs.values.filter {
      $0.state != .failed && $0.state != .cancelled && $0.state != .timedOut
    }.count
  }

  /// Takes ownership of `fd` after SocketServer authenticates the signed CLI.
  func acceptHelper(fd: Int32, hello: ProviderHello, client: ClientIdentity) {
    lock.lock()
    guard let job = jobs[hello.acquisitionID],
      job.state == .awaitingTerminal,
      constantTimeEqual(job.challenge, hello.challenge),
      Date() < job.deadline
    else {
      lock.unlock()
      sendFailure(fd, .policyForbidden, "invalid or expired provider session")
      close(fd)
      return
    }
    guard client.trusted == true, client.role == .cli
    else {
      lock.unlock()
      sendFailure(fd, .policyForbidden, "provider helper must be the signed SecretBroker CLI")
      close(fd)
      return
    }
    job.helperFD = fd
    job.state = .interactive
    job.message = "Continue in Terminal"
    let recipe = ProviderSessionRecipe(
      acquisitionID: job.id, interactive: job.recipe.interactive,
      capture: job.recipe.capture, parse: job.recipe.parse,
      workingDirectory: job.recipe.workingDirectory,
      deadline: job.deadline)
    lock.unlock()

    job.helperWriteLock.lock()
    let canStart = lock.withLock { jobs[job.id] === job && job.state == .interactive }
    let sentRecipe = canStart && send(fd, ProviderControl(action: .run, recipe: recipe))
    if !sentRecipe {
      lock.withLock { if job.helperFD == fd { job.helperFD = -1 } }
      close(fd)
    }
    job.helperWriteLock.unlock()
    guard sentRecipe else {
      finish(
        job, state: .failed,
        error: SBError(.credentialExpired, "could not start the Terminal helper"),
        message: "Terminal helper disconnected")
      return
    }
    worker.async { [weak self] in self?.readHelper(job, fd: fd) }
  }

  private func runInitialCapture(_ job: Job) {
    do {
      let captureDeadline = min(
        job.deadline,
        Date().addingTimeInterval(TimeInterval(Contract.captureTimeoutSecs)))
      let secret = try CommandExecution.credential(
        capture: job.recipe.capture, parse: job.recipe.parse,
        workingDirectory: job.recipe.workingDirectory,
        deadline: captureDeadline, cancellation: job.cancellation)
      finish(job, state: .ready, secret: secret, message: "Credential ready")
    } catch {
      if job.cancellation.isCancelled {
        finish(
          job, state: .cancelled,
          error: SBError(.approvalDenied, "credential acquisition cancelled"),
          message: "Cancelled")
        return
      }
      let canRequestInteraction: Bool
      if let error = error as? SBError {
        canRequestInteraction =
          error.code == .credentialExpired || error.code == .approvalTimeout
      } else {
        canRequestInteraction = false
      }
      guard canRequestInteraction, !job.recipe.interactive.isEmpty else {
        finish(
          job, state: .failed,
          error: sanitizedCaptureError(error), message: "Credential command failed")
        return
      }
      requestTerminal(job)
    }
  }

  private func requestTerminal(_ job: Job) {
    lock.lock()
    guard jobs[job.id] === job, job.state == .capturing, Date() < job.deadline else {
      lock.unlock()
      return
    }
    job.state = .awaitingTerminal
    job.message = "Waiting for Terminal"
    let request = ProviderLaunchRequest(
      acquisitionID: job.id, challenge: job.challenge,
      credentialName: job.recipe.credential.name,
      summary: job.recipe.summary, deadline: job.deadline, sessionKind: .command)
    lock.unlock()
    guard registry.launchProvider(request) else {
      finish(
        job, state: .failed,
        error: SBError(
          .credentialExpired, "Sign-in commands require the SecretBroker app",
          detail: ["stage": "terminal-launch"]),
        message: "SecretBroker app unavailable")
      return
    }
    audit.append(
      client: job.client, scope: job.scope, mode: auditMode(job),
      decision: "approved", issuedVia: job.issuedVia, grantID: nil,
      credentialSetID: job.recipe.credential.id, rawExposure: false,
      result: "TERMINAL_REQUIRED", requestID: job.requestID,
      details: AuditDetails(credentialName: job.recipe.credential.name))
  }

  private func readHelper(_ job: Job, fd: Int32) {
    defer {
      job.helperWriteLock.lock()
      lock.lock()
      if job.helperFD == fd { job.helperFD = -1 }
      let unfinished = job.state == .interactive
      lock.unlock()
      close(fd)
      job.helperWriteLock.unlock()
      if unfinished {
        finish(
          job, state: .failed,
          error: SBError(.credentialExpired, "Terminal helper disconnected"),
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
        if job.state == .interactive { job.message = "Running in Terminal" }
        lock.unlock()
      case .succeeded:
        do {
          let secret = try validateHelperValue(event.value)
          finish(job, state: .ready, secret: secret, message: "Credential ready")
        } catch {
          finish(
            job, state: .failed, error: sanitizedCaptureError(error),
            message: "Credential command failed")
        }
        return
      case .cancelled:
        finish(
          job, state: .cancelled,
          error: SBError(.approvalDenied, "credential acquisition cancelled"),
          message: "Cancelled")
        return
      case .timedOut:
        finish(
          job, state: .timedOut,
          error: SBError(.approvalTimeout, "credential acquisition timed out"),
          message: "Timed out")
        return
      case .failed:
        finish(
          job, state: .failed,
          error: SBError(
            .credentialExpired, "provider command failed",
            detail: ["stage": "terminal", "exit_code": "\(event.exitCode ?? -1)"]),
          message: "Provider command failed")
        return
      }
    }
  }

  private func validateHelperValue(_ value: String?) throws -> String {
    guard let value, !value.isEmpty else {
      throw SBError(.credentialExpired, "final credential output was empty")
    }
    guard value.utf8.count <= Contract.maxCommandOutputBytes,
      !value.contains("\0"), !value.contains("\n"), !value.contains("\r")
    else {
      throw SBError(.credentialExpired, "final credential output must be one line up to 64 KiB")
    }
    return value
  }

  private func finish(
    _ job: Job, state: AcquisitionState, secret: String? = nil,
    error: SBError? = nil, message: String
  ) {
    lock.lock()
    guard jobs[job.id] === job, !job.state.isTerminal
    else {
      lock.unlock()
      return
    }
    job.state = state
    job.secret = secret
    job.error = error
    job.message = message
    job.terminalAt = Date()
    lock.unlock()
    auditTerminal(job, state: state, error: error)
  }

  private func auditTerminal(_ job: Job, state: AcquisitionState, error: SBError?) {
    let result: String
    switch state {
    case .ready: result = "OK"
    case .cancelled: result = "APPROVAL_DENIED"
    case .timedOut: result = "APPROVAL_TIMEOUT"
    default: result = error?.code.rawValue ?? "FAILED"
    }
    audit.append(
      client: job.client, scope: job.scope, mode: auditMode(job),
      decision: state == .ready ? "approved" : state.rawValue,
      issuedVia: job.issuedVia, grantID: nil,
      credentialSetID: job.recipe.credential.id, rawExposure: false,
      result: result, requestID: job.requestID,
      details: AuditDetails(credentialName: job.recipe.credential.name))
    MaterialWriter.shred(acquisitionID: job.id)
  }

  private func cancel(
    _ job: Job, state: AcquisitionState, message: String, onlyIfExpired: Bool = false
  ) {
    let code: SBErrorCode = state == .timedOut ? .approvalTimeout : .approvalDenied
    let error = SBError(code, message)
    lock.lock()
    guard jobs[job.id] === job, !job.state.isTerminal || job.state == .ready,
      !onlyIfExpired || Date() >= job.deadline
        || Date().timeIntervalSince(job.lastClientActivity)
          > TimeInterval(Contract.acquisitionLeaseSecs)
    else {
      lock.unlock()
      return
    }
    job.state = state
    job.error = error
    job.secret = nil
    job.message = message
    job.terminalAt = Date()
    lock.unlock()
    job.cancellation.cancel()
    worker.async { [weak self] in
      guard let self else { return }
      job.helperWriteLock.withLock {
        let fd = self.lock.withLock { job.helperFD }
        if fd >= 0 { _ = self.send(fd, ProviderControl(action: .cancel, message: message)) }
      }
    }
    auditTerminal(job, state: state, error: error)
  }

  private func matchingJob(id: String, client: ClientIdentity) throws -> Job {
    lock.lock()
    defer { lock.unlock() }
    guard let job = jobs[id] else { throw SBError(.scopeNotFound, "unknown acquisition") }
    guard job.binding == ClientBinding(client) else {
      throw SBError(.policyForbidden, "acquisition belongs to another client process")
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
    let lastClientActivity = job.lastClientActivity
    lock.unlock()
    if state.isTerminal && state != .ready { return }
    if now >= deadline {
      cancel(
        job, state: .timedOut, message: "credential acquisition timed out", onlyIfExpired: true)
    } else if !state.isTerminal || state == .ready,
      now.timeIntervalSince(lastClientActivity) > TimeInterval(Contract.acquisitionLeaseSecs)
    {
      cancel(job, state: .cancelled, message: "request client disconnected", onlyIfExpired: true)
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
        // A ready value lasts while its client asks for it, up to its deadline.
        let expired = self.jobs.compactMap { id, job in
          job.state != .ready && job.terminalAt.map { $0 < cutoff } == true ? id : nil
        }
        for id in expired {
          self.jobs[id]?.secret = nil
          self.jobs[id] = nil
        }
        self.lock.unlock()
      }
    }
  }

  private func stateError(_ state: AcquisitionState, message: String?) -> SBError {
    switch state {
    case .cancelled: return SBError(.approvalDenied, message ?? "credential acquisition cancelled")
    case .timedOut: return SBError(.approvalTimeout, message ?? "credential acquisition timed out")
    default: return SBError(.credentialExpired, message ?? "credential acquisition failed")
    }
  }

  private func auditMode(_ job: Job) -> String {
    job.purpose == .commandTest ? "provider-command-test" : "acquire"
  }

  private func sanitizedCaptureError(_ error: Error) -> SBError {
    if let error = error as? SBError {
      return SBError(error.code, error.message, detail: error.detail)
    }
    return SBError(.credentialExpired, "credential command failed")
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
