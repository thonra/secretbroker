import Darwin
import Foundation
import SecretBrokerCore
import Security

/// Starts the installed daemon as a child of the menu-bar app. A private stdin
/// pipe is kept open for the app's lifetime, so normal quit and abnormal app
/// termination both cause the daemon to revoke ephemeral state and exit.
final class DaemonController {
  private let lock = NSLock()
  private var process: Process?
  private var lifetimePipe: Pipe?
  private var logHandle: FileHandle?
  private var startedAt: Date?
  private var stopping = false
  private var restartAttempts = 0

  func start() throws {
    if socketHasListener() {
      throw SBError(
        .policyForbidden,
        "Another daemon is running. Quit the other SecretBroker app and reopen this one.")
    }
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

    lock.lock()
    guard process == nil else {
      lock.unlock()
      try? log.close()
      return
    }
    stopping = false
    process = child
    lifetimePipe = lifetime
    logHandle = log
    startedAt = Date()
    lock.unlock()

    do {
      try child.run()
    } catch {
      lock.lock()
      if process === child {
        process = nil
        lifetimePipe = nil
        logHandle = nil
        startedAt = nil
      }
      lock.unlock()
      try? log.close()
      throw SBError(
        .daemonUnavailable, "could not start secretbrokerd: \(error.localizedDescription)")
    }
  }

  func stop() {
    lock.lock()
    stopping = true
    let child = process
    let lifetime = lifetimePipe
    lock.unlock()

    try? lifetime?.fileHandleForWriting.close()
    guard let child else { return }
    let deadline = Date().addingTimeInterval(2)
    while child.isRunning, Date() < deadline { usleep(50_000) }
    if child.isRunning { child.terminate() }
  }

  private func processTerminated(_ terminated: Process) {
    lock.lock()
    guard process === terminated else {
      lock.unlock()
      return
    }
    let uptime = startedAt.map { Date().timeIntervalSince($0) } ?? 0
    if uptime >= 10 { restartAttempts = 0 } else { restartAttempts += 1 }
    let restart = !stopping && restartAttempts <= 5
    let log = logHandle
    process = nil
    lifetimePipe = nil
    logHandle = nil
    startedAt = nil
    lock.unlock()
    try? log?.close()

    guard restart else { return }
    DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
      do {
        try self?.start()
      } catch {
        Self.report("SecretBroker could not restart its daemon: \(error.localizedDescription)")
      }
    }
  }

  private func validatedExecutable() throws -> String {
    let requested = Contract.installedDaemonPath
    guard requested.hasPrefix("/") else {
      throw SBError(.policyForbidden, "daemon executable path must be absolute")
    }
    let canonical = URL(fileURLWithPath: requested)
      .resolvingSymlinksInPath().standardizedFileURL.path
    guard canonical == URL(fileURLWithPath: requested).standardizedFileURL.path else {
      throw SBError(.policyForbidden, "daemon executable must not be a symbolic link")
    }
    let attributes: [FileAttributeKey: Any]
    do {
      attributes = try FileManager.default.attributesOfItem(atPath: canonical)
    } catch {
      throw SBError(.daemonUnavailable, "secretbrokerd was not found at \(requested)")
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
        "secretbrokerd must be an executable regular file owned by root or the current user "
          + "and must not be group/world writable")
    }
    return canonical
  }

  private func openLog() throws -> FileHandle {
    try FileManager.default.createDirectory(
      atPath: Contract.supportDir, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o700], ofItemAtPath: Contract.supportDir)
    let path = "\(Contract.supportDir)/daemon.log"
    let flags = O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    let descriptor = open(path, flags, 0o600)
    guard descriptor >= 0 else {
      throw SBError(.internal, "Could not open the daemon log at \(path). Check its permissions.")
    }
    var attributes = stat()
    guard fstat(descriptor, &attributes) == 0, attributes.st_mode & S_IFMT == S_IFREG,
      attributes.st_uid == getuid(), attributes.st_nlink == 1, fchmod(descriptor, 0o600) == 0
    else {
      close(descriptor)
      throw SBError(
        .policyForbidden, "Unsafe daemon log at \(path). Move it aside and reopen the app.")
    }
    return FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
  }

  private func socketHasListener() -> Bool {
    guard let descriptor = try? sbConnectUnix(path: Contract.socketPath, timeoutSeconds: 1) else {
      return false
    }
    close(descriptor)
    return true
  }

  private static func report(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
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
