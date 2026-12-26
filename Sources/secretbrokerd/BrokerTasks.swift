import Dispatch
import Foundation
import SecretBrokerCore

/// One approved task: one running MCP server, one credential, one branch of one
/// repository, for a limited time and number of operations. It exists only in
/// memory. The broker's state lock protects every property.
final class BrokerTask {
  var info: TaskInfo
  let repository: GitHubRepository
  let client: ClientIdentity
  let sessionID: String
  let process: RunningProcess
  let credentialID: String
  let credentialName: String
  let credentialRevision: UUID?
  let lifetime: Lifetime
  let startedAt = Date()
  let defaultBranch: String
  var remaining: [String: Int]
  var permit: PushPermit?
  /// A push is being prepared or sent.
  var pushing = false
  var ended = false
  var exitWatch: DispatchSourceProcess?
  /// Operations that were requested, but that the user did not allow.
  let declined: [String]
  /// Requests to the API that are running.
  var actions: [TaskAction] = []
  /// The pull request that this task opened.
  var pullRequest: Int?
  /// Attempts to open one whose outcome is not known.
  var openings: [PullRequestOpening] = []

  init(
    info: TaskInfo, repository: GitHubRepository, client: ClientIdentity, sessionID: String,
    process: RunningProcess, credential: CredentialSet, credentialRevision: UUID?,
    lifetime: Lifetime, defaultBranch: String, declined: [String]
  ) {
    self.info = info
    self.declined = declined
    self.repository = repository
    self.client = client
    self.sessionID = sessionID
    self.process = process
    credentialID = credential.id
    credentialName = credential.name
    self.credentialRevision = credentialRevision
    self.lifetime = lifetime
    self.defaultBranch = defaultBranch
    remaining = Dictionary(
      uniqueKeysWithValues: (info.operations ?? []).map { ($0.id, $0.maxUses) })
  }

  /// A change is on its way to GitHub.
  var isSending: Bool { permit?.state == .sending || actions.contains(where: \.isSending) }

  var limits: [UseLimit] {
    (info.operations ?? []).map {
      UseLimit(operation: $0.id, max: $0.maxUses, remaining: remaining[$0.id] ?? 0)
    }
  }
}

/// Permission to send one commit to one branch once. The state lock protects
/// the variables.
final class PushPermit {
  enum State { case ready, sending, done }

  let id = "tp_" + shortID()
  let password = shortID() + shortID()
  let task: BrokerTask
  let repository: GitHubRepository
  let branch: String
  let commit: String
  let exception: TaskException?
  let requestID: String
  let lifetime = Lifetime(seconds: TaskLimits.pushTimeout)
  let interruption = Interruption()
  var state = State.ready
  var push: TaskPush

  var ref: String { PushRef.full(branch) }

  init(
    task: BrokerTask, repository: GitHubRepository, branch: String, commit: String,
    exception: TaskException?, requestID: String
  ) {
    self.task = task
    self.repository = repository
    self.branch = branch
    self.commit = commit
    self.exception = exception
    self.requestID = requestID
    push = TaskPush(newCommit: commit)
  }

  /// This push as it is recorded and returned.
  var info: TaskInfo {
    var info = task.info
    info.repository = repository.description
    info.branch = branch
    info.push = push
    info.exception = exception
    info.permitted = exception == nil ? nil : task.info.target
    return info
  }
}

/// Tasks by the kernel identity of the process that may use them.
final class TaskStore {
  var bySession: [String: BrokerTask] = [:]
  /// Kept after a push ends, so that the MCP server can fetch the result.
  var permits: [String: PushPermit] = [:]
  var refusals: [String: Lifetime] = [:]
  var lastEnded: String?
  /// Requests to the API that are running, also for tasks that have ended.
  var actions: [TaskAction] = []
}

extension Broker {
  // MARK: - start

  func startTask(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    let began = Date()
    let (sessionID, process) = try taskCaller(client)
    guard let start = req.task else { throw SBError(.invalidArgs, "task required") }
    let repository = try GitHubRepository(start.repository)
    let branch = try PushRef.branch(start.branch)
    let longest =
      start.minutes.map { minutes in
        TaskLimits.durations.first { $0 / 60 == minutes }
      } ?? TaskLimits.defaultDuration
    guard let longest else { throw SBError(.invalidArgs, "a task lasts 30, 60, or 120 minutes") }
    let (requested, base) = try requestedOperations(start, branch)
    let app: Approval.AppRequirement = start.onlyPushes ? .task : .taskOperations
    sweepTasks()
    if let pause = tasks.refusals[sessionID] {
      throw SBError(
        .approvalDenied,
        "the user declined a task. Do not ask for another one for "
          + ActivityText.duration(seconds: max(1, pause.remainingSeconds()))
          + ". Single operations can still be requested.")
    }
    try approval.needsApp(app)
    let credential = try taskCredential(for: repository, account: req.account)
    let revision = storedRevisions[credential.id]
    let current = tasks.bySession[sessionID]
    let rules = policies.all()

    var info = TaskInfo(
      id: "tk_" + shortID(), repository: repository.description, branch: branch)
    info.operations = requested
    info.base = base
    info.launcher = process.launcher
    info.directory = process.directory.map {
      shortenedText(maskedOperation($0, tokens: []), bytes: 1_024)
    }
    info.connectedAt = process.startedAt
    info.purpose = start.purpose.flatMap { purpose in
      let text = maskedOperation(sanitizedDisplay(purpose), tokens: [])
      return text.isEmpty ? nil : shortenedText(text, bytes: TaskLimits.maxPurposeBytes)
    }
    let request = ApprovalRequest(
      id: "ap_" + shortID(), scope: info.repository, clientLabel: displayLabel(client),
      mode: "task-start", sensitive: true, credentialName: sanitizedDisplay(credential.name),
      allowedGrants: ["once"], defaultWindowSecs: 0, kind: "task-start",
      summary: TaskText.summary(info), clientIdentity: verifiedIdentityDisplay(client),
      task: info, taskDurations: TaskLimits.durations.filter { $0 <= longest },
      taskReplaces: current?.info.target)

    func validate() throws {
      try requireStoredRevision(id: credential.id, revision: revision)
      guard tasks.bySession[sessionID] === current else {
        throw SBError(.approvalDenied, "the current task changed during approval; try again")
      }
      guard policies.all() == rules else {
        throw SBError(.approvalDenied, "policies changed during approval; try again")
      }
    }
    func record(_ decision: String, _ result: String) -> Bool {
      audit.append(
        client: client, scope: info.repository, mode: "task-start", decision: decision,
        issuedVia: "each-time", grantID: info.id, credentialSetID: credential.id,
        rawExposure: false, result: result, requestID: rid,
        details: AuditDetails(
          credentialName: credential.name, operation: TaskText.summary(info),
          expiresAt: info.seconds.map { Date().addingTimeInterval(TimeInterval($0)) },
          notShown: context.wasShown ? nil : true, task: info))
    }

    let decision: ApprovalDecision?
    do {
      decision = try approval.askForTask(context, request: request, app: app, validate: validate)
    } catch {
      _ = record("denied", (error as? SBError)?.code.rawValue ?? SBErrorCode.internal.rawValue)
      throw error
    }
    guard let decision else {
      _ = record("timeout", SBErrorCode.approvalTimeout.rawValue)
      throw SBError(.approvalTimeout, "nobody answered; no task was started")
    }
    guard decision.approved else {
      tasks.refusals[sessionID] = Lifetime(seconds: TaskLimits.refusalPause)
      _ = record("denied", SBErrorCode.approvalDenied.rawValue)
      throw SBError(
        .approvalDenied,
        "the user declined the task. Continue with single operations, which ask each time.")
    }
    // The user can only narrow what the window offered.
    guard let chosen = decision.windowSecs, request.taskDurations?.contains(chosen) == true,
      let operations = decision.operations, !operations.isEmpty,
      let offered = info.operations,
      operations.allSatisfy({ id in offered.contains { $0.id == id } })
    else {
      _ = record("denied", SBErrorCode.policyForbidden.rawValue)
      throw SBError(.policyForbidden, "the answer from the app was not valid; no task was started")
    }
    info.seconds = chosen
    info.operations = offered.filter { operations.contains($0.id) }
    if !operations.contains(TaskLimits.pullRequestOperation) { info.base = nil }

    // The credential is used for the first time only now, after the approval.
    let token = try taskToken(credential)
    let defaultBranch: String
    do {
      defaultBranch = try context.prepare {
        let name = try GitHubClient().defaultBranch(of: repository, token: token)
        if let base = info.base {
          // The agent has been waiting since before the approval.
          let left = TimeInterval(Contract.requestTimeoutSecs - 5) - Date().timeIntervalSince(began)
          try requireBranch(base, repository, token, timeout: min(30, max(left, 3)))
        }
        return name
      }
      try validate()
      try requireNotDefault(branch, defaultBranch, repository)
      guard process.isRunning else {
        throw SBError(.approvalDenied, "the requesting program is gone")
      }
    } catch {
      let failure = error as? SBError
      _ = record("approved", failure?.code.rawValue ?? SBErrorCode.internal.rawValue)
      throw error
    }
    guard record("approved", "OK") else {
      throw SBError(
        .policyForbidden,
        "SecretBroker cannot write its history, so it does not start a task. "
          + "Single operations still work and ask each time.")
    }
    if let current { endTask(current, reason: "replaced") }
    let task = BrokerTask(
      info: info, repository: repository, client: client, sessionID: sessionID, process: process,
      credential: credential, credentialRevision: revision,
      lifetime: Lifetime(seconds: Contract.devTaskSeconds ?? chosen),
      defaultBranch: defaultBranch,
      declined: offered.map(\.id).filter { !operations.contains($0) })
    tasks.bySession[sessionID] = task
    tasks.lastEnded = nil
    touchUsed(credential.id)
    watchExit(task)
    var response = taskResponse(task, rid)
    response.taskDeclined = task.declined.isEmpty ? nil : task.declined
    return response
  }

  /// Ends the task as soon as its MCP server exits.
  private func watchExit(_ task: BrokerTask) {
    let watch = DispatchSource.makeProcessSource(
      identifier: task.process.pid, eventMask: .exit, queue: .global())
    let end = { [weak self, weak task] in
      guard let self, let task else { return }
      self.brokerState.withLock {
        self.endTask(task, reason: "agent-exited")
        self.publishGrants()
      }
    }
    watch.setEventHandler(handler: end)
    task.exitWatch = watch
    watch.resume()
    // It may have exited before the watch started.
    if !task.process.isRunning { DispatchQueue.global().async(execute: end) }
  }

  // MARK: - end

  func endOwnTask(_ client: ClientIdentity, _ rid: String) throws -> RPCResponse {
    let (sessionID, _) = try taskCaller(client)
    sweepTasks()
    guard let task = tasks.bySession[sessionID] else { throw Self.noTask }
    let response = taskResponse(task, rid)
    endTask(task, reason: "released", rid: rid)
    return response
  }

  /// Ends one task from the app or the command line. Returns false when it had
  /// already ended.
  func endTask(id: String, client: ClientIdentity, byUser: Bool, rid: String) -> Bool {
    guard let task = tasks.bySession.values.first(where: { $0.info.id == id }) else { return false }
    endTask(task, reason: byUser ? "ended-by-user" : "released", client: client, rid: rid)
    return true
  }

  func endTasks(credentialID: String) {
    for task in tasks.bySession.values where task.credentialID == credentialID {
      endTask(task, reason: "credential-changed")
    }
  }

  func endAllTasks(reason: String = "revoked") {
    for task in Array(tasks.bySession.values) { endTask(task, reason: reason) }
  }

  /// Ends tasks whose time is over. A change that is already on its way to GitHub
  /// was in time and may finish. Until then the task stays in the list, so that
  /// everything that ends a task also interrupts the change.
  func sweepTasks() {
    for task in Array(tasks.bySession.values) {
      if !task.process.isRunning {
        endTask(task, reason: "agent-exited")
      } else if task.lifetime.isOver(), !task.isSending {
        endTask(task, reason: "expired")
      }
    }
    for permit in tasks.permits.values where permit.lifetime.isOver() {
      permit.interruption.interrupt()
      if permit.state == .ready {
        complete(permit, .notSent, message: "the push was not finished in time")
      }
      tasks.permits[permit.id] = nil
    }
    tasks.refusals = tasks.refusals.filter { !$0.value.isOver() }
  }

  func endTask(
    _ task: BrokerTask, reason: String, client: ClientIdentity? = nil, rid: String = shortID()
  ) {
    guard !task.ended else { return }
    task.ended = true
    tasks.bySession[task.sessionID] = nil
    task.exitWatch?.cancel()
    for action in task.actions { action.interruption.interrupt() }
    if let permit = task.permit {
      permit.interruption.interrupt()
      if permit.state == .ready {
        complete(permit, .notSent, message: "the task ended before anything was sent")
      }
    }
    audit.append(
      client: client ?? task.client, scope: task.info.repository, mode: "task-end",
      decision: "n/a", issuedVia: nil, grantID: task.info.id, credentialSetID: task.credentialID,
      rawExposure: false, result: "OK", requestID: rid,
      details: AuditDetails(
        credentialName: task.credentialName, operation: TaskText.summary(task.info),
        expiresAt: task.lifetime.expiresAt, limits: task.limits, endReason: reason,
        task: task.info))
    tasks.lastEnded =
      "\(task.info.target) ended: \(TaskText.end(reason)), "
      + TaskText.pushes(task.info.pushed ?? 0)
      + (task.pullRequest == nil ? "" : ", 1 pull request")
  }

  // MARK: - push

  /// The MCP server asks this before it reads a local repository.
  func taskStatus(_ client: ClientIdentity, _ rid: String) throws -> RPCResponse {
    taskResponse(try currentTask(taskCaller(client).sessionID), rid)
  }

  func currentTask(_ sessionID: String) throws -> BrokerTask {
    sweepTasks()
    guard let task = tasks.bySession[sessionID], !task.lifetime.isOver() else {
      throw Self.noTask
    }
    return task
  }

  func startPush(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    let (sessionID, _) = try taskCaller(client)
    guard let start = req.push, PushRef.isCommit(start.commit), start.commit != PushUpdate.noCommit
    else { throw SBError(.invalidArgs, "a full commit ID is required") }
    let task = try currentTask(sessionID)
    try requireOperation(TaskLimits.pushOperation, task)
    guard !task.pushing else {
      throw SBError(.policyForbidden, "another push of this task is running; wait for it to end")
    }
    let repository = try start.repository.map(GitHubRepository.init) ?? task.repository
    let branch = try start.branch.map(PushRef.branch) ?? task.info.branch
    let sameRepository = repository == task.repository
    if sameRepository { try requireNotDefault(branch, task.defaultBranch, repository) }
    let credential = try taskCredential(for: repository, id: task.credentialID)

    task.pushing = true
    var issued = false
    defer { if !issued { task.pushing = false } }

    func validate() throws {
      guard !task.ended, !task.lifetime.isOver() else { throw Self.noTask }
      try requireStoredRevision(id: task.credentialID, revision: task.credentialRevision)
    }
    func permit(_ exception: TaskException?) -> PushPermit {
      PushPermit(
        task: task, repository: repository, branch: branch, commit: start.commit,
        exception: exception, requestID: rid)
    }
    func checkDefaultBranch() throws {
      let token = try taskToken(credential)
      let current = try context.prepare {
        try GitHubClient().defaultBranch(of: repository, token: token)
      }
      try validate()
      try requireNotDefault(branch, current, repository)
    }

    var exception: TaskException?
    if !sameRepository {
      exception = .otherRepository
    } else if !PushRef.same(branch, task.info.branch) {
      exception = .otherBranch
    } else if task.remaining[TaskLimits.pushOperation, default: 0] <= 0 {
      exception = .usedUp
    } else {
      try checkDefaultBranch()
      // Without a record, the user must at least see each push.
      let planned = permit(nil)
      if recordPush(planned, decision: "approved", result: "STARTED") {
        issued = true
        return issue(planned, rid)
      }
      exception = .notRecorded
    }

    let planned = permit(exception)
    try askForPush(planned, directory: start.directory, client, context, validate: validate)
    recordPush(planned, decision: "approved", result: "STARTED")
    do {
      try checkDefaultBranch()
    } catch {
      complete(planned, .notSent, message: (error as? SBError)?.message)
      throw error
    }
    issued = true
    return issue(planned, rid)
  }

  private func askForPush(
    _ permit: PushPermit, directory: String, _ client: ClientIdentity,
    _ context: BrokerState.Request, validate: () throws -> Void
  ) throws {
    try approval.needsApp(.task)
    var info = permit.info
    info.directory = shortenedText(
      maskedOperation(sanitizedDisplay(directory), tokens: []), bytes: 1_024)
    let request = ApprovalRequest(
      id: "ap_" + shortID(), scope: info.repository, clientLabel: displayLabel(client),
      mode: "task-push", sensitive: true,
      credentialName: sanitizedDisplay(permit.task.credentialName), allowedGrants: ["once"],
      defaultWindowSecs: 0, kind: "task-push", summary: operation(permit),
      clientIdentity: verifiedIdentityDisplay(client), task: info)
    func refuse(_ decision: String, _ error: SBError) -> SBError {
      recordPush(
        permit, decision: decision, result: error.code.rawValue, notShown: !context.wasShown)
      return error
    }
    let decision: ApprovalDecision?
    do {
      decision = try approval.askForTask(context, request: request, validate: validate)
    } catch let error as SBError {
      throw refuse("denied", error)
    }
    guard let decision else {
      throw refuse("timeout", SBError(.approvalTimeout, "nobody answered; nothing was pushed"))
    }
    guard decision.approved else {
      throw refuse(
        "denied",
        SBError(
          .approvalDenied,
          "the user declined this push, which is outside the task. The task itself continues."))
    }
  }

  private func issue(_ permit: PushPermit, _ rid: String) -> RPCResponse {
    permit.task.permit = permit
    tasks.permits[permit.id] = permit
    var response = taskResponse(permit.task, rid)
    response.pushTicket = TaskPushTicket(
      id: permit.id,
      url: "http://127.0.0.1:\(proxyPort)\(TaskPushServer.pathPrefix)\(permit.id)/"
        + "\(permit.repository.name).git",
      password: permit.password, ref: permit.ref)
    return response
  }

  /// Ends the permit and reports what GitHub said. The MCP server calls this
  /// after Git has finished, whatever Git printed.
  func pushResult(
    _ req: RPCRequest, _ client: ClientIdentity, _ rid: String, _ context: BrokerState.Request
  ) throws -> RPCResponse {
    guard let id = req.pushID, let permit = tasks.permits[id],
      permit.task.sessionID == client.sessionID
    else { throw SBError(.invalidArgs, "unknown push") }
    if permit.state == .sending {
      // Git is gone, so nobody waits for the answer any longer.
      try context.prepare {
        permit.interruption.interrupt()
        let limit = Date().addingTimeInterval(5)
        while brokerState.withLock({ permit.state == .sending }), Date() < limit {
          Thread.sleep(forTimeInterval: 0.02)
        }
      }
    }
    switch permit.state {
    case .done: break
    case .sending: complete(permit, .unknown, message: nil)
    case .ready:
      if permit.push.oldCommit == permit.commit {
        complete(permit, .upToDate, message: nil)
      } else {
        complete(permit, .notSent, message: nil)
      }
    }
    tasks.permits[id] = nil
    var response = taskResponse(permit.task, rid)
    response.task = permit.info
    return response
  }

  /// The MCP server did not receive the permit.
  func abandonPush(_ permit: PushPermit) {
    permit.interruption.interrupt()
    if permit.state == .ready {
      complete(permit, .notSent, message: "the request was cancelled")
    }
    tasks.permits[permit.id] = nil
  }

  // MARK: - push traffic, called without the state lock

  func pushPermit(id: String, password: String) -> PushPermit? {
    brokerState.withLock {
      guard let permit = tasks.permits[id] else { return nil }
      let (expected, given) = (Array(permit.password.utf8), Array(password.utf8))
      guard expected.count == given.count,
        zip(expected, given).reduce(0, { $0 | ($1.0 ^ $1.1) }) == 0
      else { return nil }
      return permit
    }
  }

  func tokenForPush(_ permit: PushPermit) throws -> String {
    try brokerState.withLock { try usableToken(permit) }
  }

  func noteCurrentCommit(_ commit: String?, _ permit: PushPermit) {
    brokerState.withLock { if permit.state == .ready { permit.push.oldCommit = commit } }
  }

  /// The last check before data goes to GitHub. Ending a task takes the same
  /// lock, so nothing is admitted after that.
  func admitPush(_ permit: PushPermit, _ update: PushUpdate) throws -> String {
    try brokerState.withLock {
      guard PushRef.same(update.ref, permit.ref), update.new == permit.commit else {
        throw SBError(.policyForbidden, "Git tried to push something other than was approved")
      }
      let token = try usableToken(permit)
      if permit.exception == nil {
        let left = permit.task.remaining[TaskLimits.pushOperation, default: 0]
        guard left > 0 else { throw SBError(.usesExhausted, "all approved pushes were used") }
        permit.task.remaining[TaskLimits.pushOperation] = left - 1
      }
      permit.state = .sending
      permit.push.oldCommit = update.old == PushUpdate.noCommit ? nil : update.old
      publishGrants()
      return token
    }
  }

  func finishPush(_ permit: PushPermit, _ result: TaskPushResult, message: String?) {
    brokerState.withLock {
      complete(permit, result, message: message)
      publishGrants()
    }
  }

  /// Refuses one request of Git. If the push is already on its way, this was a
  /// second request, which says nothing about the push.
  func refusePush(_ permit: PushPermit, message: String) {
    brokerState.withLock {
      guard permit.state == .ready else { return }
      complete(permit, .notSent, message: message)
      publishGrants()
    }
  }

  private func usableToken(_ permit: PushPermit) throws -> String {
    let task = permit.task
    guard permit.state == .ready, !permit.lifetime.isOver() else {
      throw SBError(.policyForbidden, "this push was already used or has ended")
    }
    guard !task.ended, !task.lifetime.isOver(), task.process.isRunning else {
      throw SBError(.policyForbidden, "the task has ended")
    }
    try requireStoredRevision(id: task.credentialID, revision: task.credentialRevision)
    return try taskToken(taskCredential(for: permit.repository, id: task.credentialID))
  }

  private func complete(_ permit: PushPermit, _ result: TaskPushResult, message: String?) {
    guard permit.state != .done else { return }
    permit.state = .done
    permit.push.result = result
    permit.push.at = Date()
    permit.push.message = message.map {
      shortenedText(maskedOperation($0, tokens: []), bytes: 2_048)
    }
    let task = permit.task
    task.pushing = false
    task.permit = nil
    if result == .pushed {
      task.info.pushed = (task.info.pushed ?? 0) + 1
      touchUsed(task.credentialID)
    }
    if permit.exception == nil, result != .notSent { task.info.push = permit.push }
    recordPush(permit, decision: "approved", result: result.rawValue)
    if task.lifetime.isOver(), !task.isSending { endTask(task, reason: "expired") }
  }

  // MARK: - shared

  static let noTask = SBError(
    .policyForbidden,
    "no task is active for this connection. Ask for one with sb_task_start, or push with a "
      + "single approval, for example: secretbroker git --scope github.com -- push <url> <branch>")

  /// Tasks belong to one running MCP server, which only its agent can talk to.
  func taskCaller(
    _ client: ClientIdentity
  ) throws -> (sessionID: String, process: RunningProcess) {
    guard client.role == .mcp, let sessionID = client.sessionID,
      let process = RunningProcess(pid: pid_t(client.pid))
    else {
      throw SBError(.policyForbidden, "tasks are available only through the MCP server")
    }
    return (sessionID, process)
  }

  /// Exactly one stored Secret that is allowed for this repository on both hosts.
  func taskCredential(
    for repository: GitHubRepository, account: String? = nil, id: String? = nil
  ) throws -> CredentialSet {
    let web = try [repository.name, repository.name + ".git"].map { try Scope("github.com/\($0)") }
    let api = try Scope("api.github.com/repos/\(repository.name)")
    let usable = vault.all.filter { credential in
      let scopes = credential.scopes.compactMap { try? Scope($0) }
      return credential.type == .token && credential.commandSource == nil
        && scopes.contains { scope in web.contains(where: scope.covers) }
        && scopes.contains { $0.covers(api) }
    }
    if let id {
      guard let credential = usable.first(where: { $0.id == id }) else {
        throw SBError(
          .scopeNotFound, "the credential of this task is not allowed for \(repository)")
      }
      return credential
    }
    let matching = usable.filter { account == nil || $0.name == account }
    guard let credential = matching.first else {
      throw SBError(
        .scopeNotFound,
        (account.map { "'\(sanitizedDisplay($0))' cannot be used for this task. " } ?? "")
          + "A task needs a stored Secret whose scopes include both github.com and "
          + "api.github.com for \(repository.name). Browser logins, on-demand credentials, and "
          + "External Secrets are not supported. Ask the user to add it in the SecretBroker app, "
          + "or push with a single approval.")
    }
    guard matching.count == 1 else {
      throw SBError(
        .invalidArgs,
        "\(repository) has \(matching.count) credentials — pass account=<name>",
        detail: ["accounts": matching.map(\.name).joined(separator: ", ")])
    }
    return credential
  }

  func taskToken(_ credential: CredentialSet) throws -> String {
    guard let token = credential.tokenValue, !token.isEmpty,
      !token.unicodeScalars.contains(where: { $0.value <= 0x20 || $0.value == 0x7F })
    else {
      throw SBError(
        .credentialExpired, "the credential cannot be sent to GitHub; ask the user to replace it")
    }
    return token
  }

  private func requireNotDefault(
    _ branch: String, _ defaultBranch: String, _ repository: GitHubRepository
  ) throws {
    // Compared without case, because some file systems treat both as one.
    guard branch.lowercased() != defaultBranch.lowercased() else {
      throw SBError(
        .policyForbidden,
        "'\(branch)' is the default branch of \(repository). A task never pushes there. Use "
          + "another branch, or push with a single approval, for example: "
          + "secretbroker git --scope github.com -- push <url> \(branch)")
    }
  }

  private func operation(_ permit: PushPermit) -> String {
    "Push commit \(TaskText.short(permit.commit)) to \(permit.info.target)"
  }

  @discardableResult
  private func recordPush(
    _ permit: PushPermit, decision: String, result: String, notShown: Bool = false
  ) -> Bool {
    let task = permit.task
    return audit.append(
      client: task.client, scope: permit.repository.description, mode: "task-push",
      decision: decision, issuedVia: permit.exception == nil ? "task" : "each-time",
      grantID: task.info.id, credentialSetID: task.credentialID, rawExposure: false,
      result: result, requestID: permit.requestID,
      details: AuditDetails(
        credentialName: task.credentialName, operation: operation(permit), limits: task.limits,
        notShown: notShown ? true : nil, task: permit.info))
  }

  func taskResponse(_ task: BrokerTask, _ rid: String) -> RPCResponse {
    var response = RPCResponse(ok: true, requestID: rid)
    response.task = task.info
    response.taskExpiresAt = task.lifetime.expiresAt
    response.taskLimits = task.limits
    return response
  }

  /// Tasks for the list of active access.
  func activeTasks() -> [ActiveGrant] {
    tasks.bySession.values.filter { !$0.lifetime.isOver() || $0.isSending }.map {
      var info = $0.info
      if $0.lifetime.isOver() { info.finishing = true }
      return ActiveGrant(
        id: info.id, kind: ActiveGrant.taskKind, credentialName: $0.credentialName,
        scope: info.repository, mode: "task-start", operation: TaskText.summary(info),
        client: $0.client, startedAt: $0.startedAt, expiresAt: $0.lifetime.expiresAt,
        limits: $0.limits, task: info)
    }
  }
}
