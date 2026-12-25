import Darwin
import Foundation
import SecretBrokerCore
import Security

/// Starts the installed daemon as a child of the menu-bar app. A private stdin
/// pipe is kept open for the app's lifetime, so normal quit and abnormal app
/// termination both cause the daemon to revoke ephemeral state and exit.
///
/// Launches run one at a time on a private queue because they can wait for a
/// previous daemon. State and callbacks belong to the main thread.
final class DaemonController {
  enum State: Equatable {
    case starting, running
    case stopped(DaemonProblem)
  }

  private(set) var state = State.starting
  var onChange: (() -> Void)?

  private let queue = DispatchQueue(label: "com.secretbroker.daemon-launch")
  private let restartDelay: TimeInterval
  private let instanceWait: TimeInterval
  private let readyWait: TimeInterval
  private let lock = NSLock()
  private var process: Process?
  private var lifetimePipe: Pipe?
  private var logHandle: FileHandle?
  private var logStart: UInt64 = 0
  private var startedAt: Date?
  private var stopping = false
  private var restartAttempts = 0

  init(
    restartDelay: TimeInterval = 1, instanceWait: TimeInterval = 5, readyWait: TimeInterval = 10
  ) {
    self.restartDelay = restartDelay
    self.instanceWait = instanceWait
    self.readyWait = readyWait
  }

  func start() {
    queue.async { [weak self] in self?.launch(replacing: false) }
  }

  /// Always launches a new daemon, however many automatic restarts have failed.
  func retry() {
    guard state != .starting else { return }
    lock.withLock { restartAttempts = 0 }
    update(.starting)
    queue.async { [weak self] in self?.launch(replacing: true) }
  }

  /// The approval channel is up, which also ends a wait that had timed out.
  func confirmConnection() {
    let isAlive = lock.withLock { process?.isRunning == true }
    if isAlive, case .stopped = state { update(.running) }
  }

  func stop() {
    let (child, lifetime) = lock.withLock {
      stopping = true
      return (process, lifetimePipe)
    }
    Self.end(child, lifetime: lifetime)
  }

  // MARK: - launching

  private func launch(replacing: Bool) {
    let (isStopping, old, oldLifetime) = lock.withLock { (stopping, process, lifetimePipe) }
    guard !isStopping else { return }
    if let old {
      guard replacing else { return }
      lock.withLock { clearProcess() }
      Self.end(old, lifetime: oldLifetime)
    }
    do {
      try waitForOtherInstance()
      try waitUntilReady(spawn())
    } catch {
      let problem =
        error as? DaemonProblem
        ?? DaemonProblem(.setup, (error as? SBError)?.message ?? error.localizedDescription)
      publish(.stopped(problem))
    }
  }

  /// A quit app's daemon needs a moment to revoke grants and exit.
  private func waitForOtherInstance() throws {
    let deadline = Date().addingTimeInterval(instanceWait)
    while listenerPID() != nil {
      guard Date() < deadline else {
        throw DaemonProblem(
          .reported(.anotherInstance), "Another daemon is running on this app's socket")
      }
      if lock.withLock({ stopping }) { return }
      usleep(100_000)
    }
  }

  private func spawn() throws -> Process? {
    let teamID = Self.signingTeamID()
    try BundledToolInstaller.installIfPackaged(teamID: teamID)
    let executable = try validatedExecutable()
    let log = try openLog()
    let child = Process()
    let lifetime = Pipe()
    child.executableURL = URL(fileURLWithPath: executable)
    child.standardInput = lifetime
    child.standardOutput = log
    child.standardError = log
    var environment = ProcessInfo.processInfo.environment
    environment["SECRETBROKER_APP_BOUND"] = "1"
    if environment["SECRETBROKER_APPROVER_ID"] == nil, let teamID {
      environment["SECRETBROKER_APPROVER_ID"] = teamID
    }
    child.environment = environment
    child.terminationHandler = { [weak self] terminated in
      self?.processTerminated(terminated)
    }
    let logEnd = try log.seekToEnd()

    let isStopping = lock.withLock {
      guard !stopping else { return true }
      process = child
      lifetimePipe = lifetime
      logHandle = log
      logStart = logEnd
      startedAt = Date()
      return false
    }
    guard !isStopping else {
      try? log.close()
      return nil
    }

    do {
      try child.run()
    } catch {
      lock.withLock { if process === child { clearProcess() } }
      try? log.close()
      throw DaemonProblem(
        .setup, "Could not start secretbrokerd: \(error.localizedDescription)")
    }
    return child
  }

  private func waitUntilReady(_ child: Process?) throws {
    guard let child else { return }
    let deadline = Date().addingTimeInterval(readyWait)
    while child.isRunning {
      if listenerPID() == child.processIdentifier {
        // Published under the lock so an exit is always reported after it.
        lock.withLock { if process === child { publish(.running) } }
        return
      }
      guard Date() < deadline else {
        throw DaemonProblem(.notResponding, "No answer after \(Int(readyWait)) seconds")
      }
      usleep(50_000)
    }
  }

  /// Closing the pipe lets the daemon clean up; signals follow if it does not exit.
  private static func end(_ child: Process?, lifetime: Pipe?) {
    try? lifetime?.fileHandleForWriting.close()
    guard let child else { return }
    let deadline = Date().addingTimeInterval(2)
    while child.isRunning, Date() < deadline { usleep(50_000) }
    if child.isRunning { child.terminate() }
  }

  private func clearProcess() {
    process = nil
    lifetimePipe = nil
    logHandle = nil
    startedAt = nil
  }

  private func processTerminated(_ terminated: Process) {
    lock.lock()
    guard process === terminated else {
      lock.unlock()
      return
    }
    let uptime = startedAt.map { Date().timeIntervalSince($0) } ?? 0
    if uptime >= 10 { restartAttempts = 0 } else { restartAttempts += 1 }
    let isStopping = stopping
    let restart = !stopping && restartAttempts <= 5
    let log = logHandle
    let output = Self.readLog(from: logStart)
    clearProcess()
    lock.unlock()
    try? log?.close()

    guard !isStopping else { return }
    let signal = terminated.terminationReason == .uncaughtSignal
    let problem = DaemonProblem(
      daemonOutput: output,
      exitDescription: "\(signal ? "signal" : "exit status") \(terminated.terminationStatus)")
    publish(restart && !problem.isExplained ? .starting : .stopped(problem))
    guard restart else { return }
    queue.asyncAfter(deadline: .now() + restartDelay) { [weak self] in
      self?.launch(replacing: false)
    }
  }

  private func publish(_ state: State) {
    DispatchQueue.main.async { [weak self] in self?.update(state) }
  }

  private func update(_ state: State) {
    guard self.state != state else { return }
    self.state = state
    onChange?()
  }

  private func validatedExecutable() throws -> String {
    let requested = Contract.installedDaemonPath
    guard requested.hasPrefix("/") else {
      throw SBError(.policyForbidden, "The path to secretbrokerd must be absolute: \(requested).")
    }
    let canonical = URL(fileURLWithPath: requested)
      .resolvingSymlinksInPath().standardizedFileURL.path
    guard canonical == URL(fileURLWithPath: requested).standardizedFileURL.path else {
      throw SBError(
        .policyForbidden,
        "\(requested) goes through a symbolic link. Replace the link with a real folder or file.")
    }
    let attributes: [FileAttributeKey: Any]
    do {
      attributes = try FileManager.default.attributesOfItem(atPath: canonical)
    } catch {
      throw DaemonProblem(.toolMissing, "secretbrokerd was not found at \(requested)")
    }
    let owner = (attributes[.ownerAccountID] as? NSNumber)?.uint32Value
    let mode = (attributes[.posixPermissions] as? NSNumber)?.uint16Value ?? 0
    guard attributes[.type] as? FileAttributeType == .typeRegular,
      FileManager.default.isExecutableFile(atPath: canonical),
      owner == 0 || owner == getuid(),
      mode & 0o022 == 0
    else {
      throw SBError(
        .policyForbidden,
        "\(requested) must be an executable file that belongs to you and that other accounts "
          + "can’t change. Check its permissions.")
    }
    return canonical
  }

  private func openLog() throws -> FileHandle {
    try FileManager.default.createDirectory(
      atPath: Contract.supportDir, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o700], ofItemAtPath: Contract.supportDir)
    let path = DaemonProblem.logPath
    let flags = O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    let descriptor = open(path, flags, 0o600)
    guard descriptor >= 0 else {
      let cause: String
      switch errno {
      case EISDIR: cause = "because it is a folder. Move it out of its folder."
      case ELOOP: cause = "because it is a link. Move it out of its folder."
      default: cause = "(\(String(cString: strerror(errno)))). Check its permissions."
      }
      throw SBError(.internal, "Could not open the daemon log at \(path) \(cause)")
    }
    var attributes = stat()
    guard fstat(descriptor, &attributes) == 0, attributes.st_mode & S_IFMT == S_IFREG,
      attributes.st_uid == getuid(), attributes.st_nlink == 1, fchmod(descriptor, 0o600) == 0
    else {
      close(descriptor)
      throw SBError(
        .policyForbidden, "Unsafe daemon log at \(path). Move it out of that folder.")
    }
    return FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
  }

  /// What this launch of the daemon wrote, up to the last 64 KB.
  private static func readLog(from start: UInt64) -> String {
    let descriptor = open(DaemonProblem.logPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard descriptor >= 0 else { return "" }
    let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    guard let end = try? file.seekToEnd(), end > start else { return "" }
    try? file.seek(toOffset: max(start, end > 65_536 ? end - 65_536 : 0))
    return String(decoding: (try? file.readToEnd()) ?? Data(), as: UTF8.self)
  }

  /// The process that accepts connections on the app's socket, if any.
  private func listenerPID() -> pid_t? {
    guard let descriptor = try? sbConnectUnix(path: Contract.socketPath, timeoutSeconds: 1) else {
      return nil
    }
    defer { close(descriptor) }
    var pid: pid_t = 0
    var size = socklen_t(MemoryLayout<pid_t>.size)
    // An unknown owner is still a listener, just not this app's daemon.
    return getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 ? pid : 0
  }

  private static func signingTeamID() -> String? {
    var code: SecCode?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
      return nil
    }
    var information: CFDictionary?
    let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
    guard SecCodeCopySigningInformation(staticCode, flags, &information) == errSecSuccess,
      let values = information as? [String: Any],
      let teamID = values[kSecCodeInfoTeamIdentifier as String] as? String,
      teamID.count == 10,
      teamID.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) })
    else { return nil }
    return teamID
  }
}
