import CryptoKit
import Darwin
import Foundation

public struct CommandExecutionResult: Sendable {
  public var exitCode: Int32
  public var stdout: Data
  public var stderr: Data
  public var stdoutTruncated: Bool
  public var stderrTruncated: Bool
  public var timedOut: Bool
  public var cancelled: Bool

  public init(
    exitCode: Int32, stdout: Data = Data(), stderr: Data = Data(),
    stdoutTruncated: Bool = false,
    stderrTruncated: Bool = false, timedOut: Bool = false, cancelled: Bool = false
  ) {
    self.exitCode = exitCode
    self.stdout = stdout
    self.stderr = stderr
    self.stdoutTruncated = stdoutTruncated
    self.stderrTruncated = stderrTruncated
    self.timedOut = timedOut
    self.cancelled = cancelled
  }
}

/// Cancellation shared by the daemon acquisition manager and Terminal helper.
/// It terminates the whole child process group when possible.
public final class CommandCancellation: @unchecked Sendable {
  private let lock = NSLock()
  private var processID: pid_t?
  private var didCancel = false

  public init() {}

  public var isCancelled: Bool {
    lock.lock()
    defer { lock.unlock() }
    return didCancel
  }

  public func attach(processID: pid_t) {
    lock.lock()
    self.processID = processID
    let cancelNow = didCancel
    lock.unlock()
    if cancelNow { terminateProcessGroup(processID) }
  }

  public func detach(processID: pid_t) {
    lock.lock()
    if self.processID == processID { self.processID = nil }
    lock.unlock()
  }

  public func cancel() {
    lock.lock()
    if didCancel {
      lock.unlock()
      return
    }
    didCancel = true
    let running = processID
    lock.unlock()
    if let running { terminateProcessGroup(running) }
  }

  /// Stops only the current command. Unlike `cancel()`, this does not mark the
  /// whole acquisition cancelled and is used for a per-command deadline.
  public func terminateCurrentCommand() {
    lock.lock()
    let running = processID
    lock.unlock()
    if let running { terminateProcessGroup(running) }
  }

  private func terminateProcessGroup(_ pid: pid_t) {
    guard pid > 0 else { return }
    _ = kill(-pid, SIGTERM)
    _ = kill(pid, SIGTERM)
    DispatchQueue.global().asyncAfter(deadline: .now() + 1) { [weak self] in
      guard let self else { return }
      self.lock.lock()
      let stillAttached = self.processID == pid
      self.lock.unlock()
      if stillAttached && kill(pid, 0) == 0 {
        _ = kill(-pid, SIGKILL)
        _ = kill(pid, SIGKILL)
      }
    }
  }
}

private final class CappedCapture: @unchecked Sendable {
  private let lock = NSLock()
  private var data = Data()
  private(set) var truncated = false
  private let limit: Int

  init(limit: Int) { self.limit = limit }

  func append(_ chunk: Data) {
    lock.lock()
    defer { lock.unlock() }
    let available = max(0, limit - data.count)
    if chunk.count > available { truncated = true }
    if available > 0 { data.append(chunk.prefix(available)) }
  }

  func result() -> (Data, Bool) {
    lock.lock()
    defer { lock.unlock() }
    return (data, truncated)
  }
}

public enum CommandExecution {
  /// Executes a previously resolved command. The executable content hash is
  /// verified again immediately before launch to narrow replacement races.
  public static func run(
    _ step: ResolvedCommandStep, interactive: Bool, workingDirectory: String?,
    deadline: Date, cancellation: CommandCancellation, input: Data? = nil,
    environment: [String: String]? = nil
  ) throws -> CommandExecutionResult {
    guard try executableSHA256(step.executable) == step.executableSHA256 else {
      throw SBError(.policyForbidden, "provider executable changed after approval")
    }
    guard !cancellation.isCancelled else {
      return CommandExecutionResult(exitCode: -1, cancelled: true)
    }

    return try ProcessGroupExecution.run(
      executable: step.executable, arguments: step.arguments,
      environment: environment ?? minimalEnvironment(), workingDirectory: workingDirectory,
      captureLimit: interactive ? nil : Contract.maxCommandOutputBytes,
      stdoutExtraByte: interactive ? false : true,
      input: input, deadline: deadline, cancellation: cancellation)
  }

  /// Runs the non-interactive credential command and, when configured, pipes
  /// its bounded raw stdout to the parse command. Only the last command's
  /// single-line stdout becomes the credential.
  public static func credential(
    capture: ResolvedCommandStep, parse: ResolvedCommandStep?,
    workingDirectory: String?, deadline: Date, cancellation: CommandCancellation,
    environment: [String: String]? = nil
  ) throws -> String {
    let captured = try run(
      capture, interactive: false, workingDirectory: workingDirectory,
      deadline: deadline, cancellation: cancellation, environment: environment)
    guard let parse else { return try credential(from: captured) }
    let raw = try capturedOutput(from: captured, commandName: "credential")
    let parsed = try run(
      parse, interactive: false, workingDirectory: workingDirectory,
      deadline: deadline, cancellation: cancellation, input: raw,
      environment: environment)
    return try credential(from: parsed, commandName: "parse")
  }

  public static func capturedOutput(
    from result: CommandExecutionResult, commandName: String
  ) throws -> Data {
    guard !result.cancelled else {
      throw SBError(.approvalDenied, "credential acquisition cancelled")
    }
    guard !result.timedOut else {
      throw SBError(.approvalTimeout, "\(commandName) command timed out")
    }
    guard result.exitCode == 0 else {
      throw SBError(
        .credentialExpired, "\(commandName) command failed",
        detail: ["exit_code": "\(result.exitCode)"])
    }
    guard !result.stdoutTruncated, result.stdout.count <= Contract.maxCommandOutputBytes else {
      throw SBError(.credentialExpired, "\(commandName) command output exceeded 64 KiB")
    }
    return result.stdout
  }

  public static func credential(
    from result: CommandExecutionResult, commandName: String = "credential"
  ) throws -> String {
    let output = try capturedOutput(from: result, commandName: commandName)
    guard var value = String(data: output, encoding: .utf8) else {
      throw SBError(.credentialExpired, "\(commandName) command output was not valid UTF-8")
    }
    if value.hasSuffix("\n") {
      value.removeLast()
      if value.hasSuffix("\r") { value.removeLast() }
    }
    guard !value.isEmpty else {
      throw SBError(.credentialExpired, "\(commandName) command output was empty")
    }
    guard !value.contains("\0"), !value.contains("\n"), !value.contains("\r") else {
      throw SBError(
        .credentialExpired, "\(commandName) command must output exactly one credential line")
    }
    return value
  }

  public static func executableSHA256(_ path: String) throws -> String {
    let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
    defer { try? handle.close() }
    var hash = SHA256()
    while true {
      let data = try handle.read(upToCount: 1_048_576) ?? Data()
      if data.isEmpty { break }
      hash.update(data: data)
    }
    return hash.finalize().map { String(format: "%02x", $0) }.joined()
  }

  public static func minimalEnvironment() -> [String: String] {
    let source = ProcessInfo.processInfo.environment
    let allowed = ["HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", "LC_ALL", "TERM"]
    var environment: [String: String] = [
      "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    ]
    for name in allowed {
      if let value = source[name] { environment[name] = value }
    }
    return environment
  }

}

/// Spawns a child into its own process group before exec. This avoids the
/// post-exec `setpgid` race and makes cancellation cover descendants reliably.
public enum ProcessGroupExecution {
  public static func run(
    executable: String, arguments: [String], environment: [String: String],
    workingDirectory: String? = nil, captureLimit: Int?, stdoutExtraByte: Bool = false,
    input: Data? = nil, deadline: Date? = nil, cancellation: CommandCancellation,
    shouldCancel: (() -> Bool)? = nil
  ) throws -> CommandExecutionResult {
    let stdoutCapture = CappedCapture(limit: (captureLimit ?? 0) + (stdoutExtraByte ? 1 : 0))
    let stderrCapture = CappedCapture(limit: captureLimit ?? 0)
    let ioGroup = DispatchGroup()
    var stdoutPipe = [Int32](repeating: -1, count: 2)
    var stderrPipe = [Int32](repeating: -1, count: 2)
    var stdinPipe = [Int32](repeating: -1, count: 2)
    let capturing = captureLimit != nil
    if capturing {
      guard pipe(&stdoutPipe) == 0, pipe(&stderrPipe) == 0 else {
        closePipe(stdoutPipe)
        closePipe(stderrPipe)
        throw SBError(.internal, "could not create child-process capture pipes")
      }
    }
    if input != nil, pipe(&stdinPipe) != 0 {
      closePipe(stdoutPipe)
      closePipe(stderrPipe)
      closePipe(stdinPipe)
      throw SBError(.internal, "could not create child-process input pipe")
    }

    var actions: posix_spawn_file_actions_t? = nil
    var attributes: posix_spawnattr_t? = nil
    guard posix_spawn_file_actions_init(&actions) == 0,
      posix_spawnattr_init(&attributes) == 0
    else {
      closePipe(stdoutPipe)
      closePipe(stderrPipe)
      closePipe(stdinPipe)
      throw SBError(.internal, "could not initialize child process")
    }
    defer {
      posix_spawn_file_actions_destroy(&actions)
      posix_spawnattr_destroy(&attributes)
    }

    // Commands can start at the same time. Without the second flag, one could
    // inherit another's pipes, read its output, and keep it from ending.
    // Capturing sets up all three standard descriptors below.
    let flags = Int16(POSIX_SPAWN_SETPGROUP | (capturing ? POSIX_SPAWN_CLOEXEC_DEFAULT : 0))
    guard posix_spawnattr_setflags(&attributes, flags) == 0,
      posix_spawnattr_setpgroup(&attributes, 0) == 0
    else {
      closePipe(stdoutPipe)
      closePipe(stderrPipe)
      closePipe(stdinPipe)
      throw SBError(.internal, "could not configure child process group")
    }
    if let workingDirectory {
      guard posix_spawn_file_actions_addchdir_np(&actions, workingDirectory) == 0 else {
        closePipe(stdoutPipe)
        closePipe(stderrPipe)
        closePipe(stdinPipe)
        throw SBError(.invalidArgs, "child working directory is unavailable")
      }
    }
    if input != nil {
      guard
        posix_spawn_file_actions_adddup2(&actions, stdinPipe[0], STDIN_FILENO) == 0,
        posix_spawn_file_actions_addclose(&actions, stdinPipe[0]) == 0,
        posix_spawn_file_actions_addclose(&actions, stdinPipe[1]) == 0
      else {
        closePipe(stdoutPipe)
        closePipe(stderrPipe)
        closePipe(stdinPipe)
        throw SBError(.internal, "could not configure child-process input")
      }
    } else if capturing {
      guard
        posix_spawn_file_actions_addopen(
          &actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0
      else {
        closePipe(stdoutPipe)
        closePipe(stderrPipe)
        throw SBError(.internal, "could not configure child-process input")
      }
    }
    if capturing {
      guard
        posix_spawn_file_actions_adddup2(&actions, stdoutPipe[1], STDOUT_FILENO) == 0,
        posix_spawn_file_actions_adddup2(&actions, stderrPipe[1], STDERR_FILENO) == 0,
        posix_spawn_file_actions_addclose(&actions, stdoutPipe[0]) == 0,
        posix_spawn_file_actions_addclose(&actions, stderrPipe[0]) == 0,
        posix_spawn_file_actions_addclose(&actions, stdoutPipe[1]) == 0,
        posix_spawn_file_actions_addclose(&actions, stderrPipe[1]) == 0
      else {
        closePipe(stdoutPipe)
        closePipe(stderrPipe)
        closePipe(stdinPipe)
        throw SBError(.internal, "could not configure child-process capture")
      }
    }

    var pid: pid_t = 0
    let argv = [executable] + arguments
    let env = environment.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }
    let spawnResult = withCStringArray(argv) { argvPointers in
      withCStringArray(env) { envPointers in
        executable.withCString { executablePointer in
          posix_spawn(
            &pid, executablePointer, &actions, &attributes,
            argvPointers, envPointers)
        }
      }
    }
    if capturing {
      close(stdoutPipe[1])
      close(stderrPipe[1])
      stdoutPipe[1] = -1
      stderrPipe[1] = -1
    }
    if input != nil {
      close(stdinPipe[0])
      stdinPipe[0] = -1
    }
    guard spawnResult == 0, pid > 0 else {
      closePipe(stdoutPipe)
      closePipe(stderrPipe)
      closePipe(stdinPipe)
      throw SBError(
        .internal, "child command could not start",
        detail: ["errno": "\(spawnResult)"])
    }

    if capturing {
      drain(
        FileHandle(fileDescriptor: stdoutPipe[0], closeOnDealloc: true),
        into: stdoutCapture, group: ioGroup)
      drain(
        FileHandle(fileDescriptor: stderrPipe[0], closeOnDealloc: true),
        into: stderrCapture, group: ioGroup)
      stdoutPipe[0] = -1
      stderrPipe[0] = -1
    }
    if let input {
      write(input, to: stdinPipe[1], group: ioGroup)
      stdinPipe[1] = -1
    }

    cancellation.attach(processID: pid)
    defer { cancellation.detach(processID: pid) }
    var waitStatus: Int32 = 0
    var timedOut = false
    while true {
      let waited = waitpid(pid, &waitStatus, WNOHANG)
      if waited == pid { break }
      if waited < 0 {
        cancellation.terminateCurrentCommand()
        throw SBError(.internal, "could not wait for child process")
      }
      if shouldCancel?() == true { cancellation.cancel() }
      if cancellation.isCancelled {
        // `cancel()` already signalled both the process group and root.
      } else if !timedOut, let deadline, Date() >= deadline {
        timedOut = true
        cancellation.terminateCurrentCommand()
      }
      usleep(50_000)
    }
    ioGroup.wait()
    let (stdout, stdoutTruncated) = stdoutCapture.result()
    let (stderr, stderrTruncated) = stderrCapture.result()
    return CommandExecutionResult(
      exitCode: exitCode(waitStatus), stdout: stdout, stderr: stderr,
      stdoutTruncated: stdoutTruncated, stderrTruncated: stderrTruncated,
      timedOut: timedOut, cancelled: cancellation.isCancelled && !timedOut)
  }

  private static func exitCode(_ status: Int32) -> Int32 {
    let signal = status & 0x7f
    if signal == 0 { return (status >> 8) & 0xff }
    return 128 + signal
  }

  private static func closePipe(_ descriptors: [Int32]) {
    for descriptor in descriptors where descriptor >= 0 { close(descriptor) }
  }

  private static func withCStringArray<Result>(
    _ strings: [String], _ body: (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Result
  ) -> Result {
    let storage = strings.map { value in value.withCString { strdup($0) } }
    defer {
      for pointer in storage { free(pointer) }
    }
    var pointers = storage + [nil]
    return pointers.withUnsafeMutableBufferPointer { body($0.baseAddress!) }
  }

  private static func drain(
    _ handle: FileHandle, into capture: CappedCapture, group: DispatchGroup
  ) {
    group.enter()
    DispatchQueue.global().async {
      while true {
        let data = handle.availableData
        if data.isEmpty { break }
        capture.append(data)
      }
      group.leave()
    }
  }

  private static func write(_ data: Data, to descriptor: Int32, group: DispatchGroup) {
    group.enter()
    DispatchQueue.global().async {
      _ = fcntl(descriptor, F_SETNOSIGPIPE, 1)
      _ = sbWriteAll(descriptor, data)
      close(descriptor)
      group.leave()
    }
  }
}
