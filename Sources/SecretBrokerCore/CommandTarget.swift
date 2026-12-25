import CryptoKit
import Darwin
import Foundation

/// The program and directory that a client will use for an approved command.
/// The client resolves it before asking for approval and again before launch.
public struct CommandTarget: Codable, Sendable, Equatable {
  public static let maxFiles = 4
  public static let maxPathBytes = 4_096

  public struct File: Codable, Sendable, Equatable {
    /// Display label: `Program`, `Interpreter`, or `Script`.
    public var role: String
    /// The absolute path that will be opened.
    public var path: String
    /// `path` with symbolic links resolved.
    public var resolvedPath: String
    public var digest: String
  }

  public var workingDirectory: String
  /// The first entry is the file named by the command.
  public var files: [File]
  /// Fingerprint of the variables that select programs, such as `PATH`.
  public var environmentDigest: String

  /// Resolves `command` the way `execvp` would, without running anything.
  public static func resolve(
    command: [String], environment: [String: String],
    workingDirectory: String = FileManager.default.currentDirectoryPath
  ) throws -> CommandTarget {
    guard let name = command.first, !name.isEmpty else {
      throw SBError(.invalidArgs, "command is empty")
    }
    guard let directory = realPath(workingDirectory) else {
      throw SBError(.invalidArgs, "the working directory is unavailable")
    }
    let resolver = Resolver(directory: directory, environment: environment)
    guard let program = resolver.program(name) else {
      throw SBError(.invalidArgs, "program '\(sanitizedDisplay(name))' was not found")
    }
    var files = [try file("Program", program)]
    for (role, path) in try resolver.companions(
      program: program, arguments: Array(command.dropFirst()))
    where files.count < maxFiles && !files.contains(where: { $0.path == path }) {
      files.append(try file(role, path))
    }
    let selection = ["PATH", "DEVELOPER_DIR"].map { "\($0)=\(environment[$0] ?? "")" }
    return CommandTarget(
      workingDirectory: directory, files: files,
      environmentDigest: SHA256.hash(data: Data(selection.joined(separator: "\0").utf8))
        .map { String(format: "%02x", $0) }.joined())
  }

  /// The executable and arguments that launch exactly the resolved program.
  public func launch(arguments: [String]) throws -> (executable: String, arguments: [String]) {
    guard let program = files.first else {
      throw SBError(.internal, "command target has no program")
    }
    // execvp runs a file without a recognized format through /bin/sh.
    if try Self.format(of: program.path) == .plain {
      return ("/bin/sh", [program.path] + arguments)
    }
    return (program.path, arguments)
  }

  /// The environment for the launched program. macOS already removed `DYLD_*`
  /// when commands were started through `/usr/bin/env`.
  public static func childEnvironment(
    _ inherited: [String: String], adding injected: [String: String]
  ) -> [String: String] {
    inherited.filter { !$0.key.hasPrefix("DYLD_") }.merging(injected) { $1 }
  }

  /// Confirms that the approved target is still what the command would run.
  public func requireUnchanged(
    command: [String], environment: [String: String],
    workingDirectory: String = FileManager.default.currentDirectoryPath
  ) throws {
    guard
      let current = try? Self.resolve(
        command: command, environment: environment, workingDirectory: workingDirectory),
      current == self
    else {
      throw SBError(
        .approvalDenied, "the program or working directory changed after the request was made")
    }
  }

  private static func file(_ role: String, _ path: String) throws -> File {
    guard let resolved = realPath(path) else {
      throw SBError(.invalidArgs, "'\(sanitizedDisplay(path))' is unavailable")
    }
    var attributes = stat()
    guard stat(resolved, &attributes) == 0 else {
      throw SBError(.invalidArgs, "'\(sanitizedDisplay(path))' is unavailable")
    }
    let digest: String
    if access(resolved, R_OK) == 0 {
      digest = try CommandExecution.executableSHA256(resolved)
    } else {
      // Some system programs can be run but not read.
      digest =
        "unreadable:\(attributes.st_dev):\(attributes.st_ino):\(attributes.st_size):"
        + "\(attributes.st_ctimespec.tv_sec).\(attributes.st_ctimespec.tv_nsec)"
    }
    return File(role: role, path: path, resolvedPath: resolved, digest: digest)
  }

  private static func realPath(_ path: String) -> String? {
    guard let resolved = realpath(path, nil) else { return nil }
    defer { free(resolved) }
    return String(cString: resolved)
  }

  // MARK: - file formats

  private enum Format: Equatable {
    case binary
    case script([String])  // interpreter line, split at whitespace
    case plain
  }

  private static func format(of path: String) throws -> Format {
    guard access(path, R_OK) == 0 else { return .binary }
    let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
    defer { try? handle.close() }
    let head = try handle.read(upToCount: 1_024) ?? Data()
    if head.starts(with: Data("#!".utf8)) {
      let line = head.dropFirst(2).prefix { $0 != 0x0A }
      return .script(
        String(decoding: line, as: UTF8.self).split(whereSeparator: \.isWhitespace).map(String.init)
      )
    }
    let magic = [UInt8](head.prefix(4))
    let machO: [[UInt8]] = [
      [0xCF, 0xFA, 0xED, 0xFE], [0xCE, 0xFA, 0xED, 0xFE],
      [0xCA, 0xFE, 0xBA, 0xBE], [0xCA, 0xFE, 0xBA, 0xBF],
    ]
    return machO.contains(magic) ? .binary : .plain
  }

  private struct Resolver {
    let directory: String
    let environment: [String: String]

    func absolute(_ path: String) -> String {
      if path.hasPrefix("/") { return path }
      var relative = Substring(path)
      while relative.hasPrefix("./") { relative = relative.dropFirst(2) }
      if relative.isEmpty || relative == "." { return directory }
      return (directory == "/" ? "" : directory) + "/" + relative
    }

    func program(_ name: String) -> String? {
      if name.contains("/") {
        let path = absolute(name)
        return isProgram(path) ? path : nil
      }
      return (environment["PATH"] ?? "/usr/bin:/bin")
        .split(separator: ":", omittingEmptySubsequences: false)
        .lazy.map { self.absolute($0.isEmpty ? name : "\($0)/\(name)") }
        .first(where: isProgram)
    }

    private func isFile(_ path: String) -> Bool {
      var attributes = stat()
      return stat(path, &attributes) == 0 && attributes.st_mode & S_IFMT == S_IFREG
    }

    private func isProgram(_ path: String) -> Bool { isFile(path) && access(path, X_OK) == 0 }

    /// Other files that determine which code runs: the interpreter of a script,
    /// the script given to an interpreter, or the program started by `env`.
    func companions(program: String, arguments: [String]) throws -> [(String, String)] {
      let name = (program as NSString).lastPathComponent
      if name == "env" { return envOperand(arguments).map { [("Program", $0)] } ?? [] }
      if CommandTarget.isInterpreter(name) {
        let script = arguments.first { !$0.hasPrefix("-") && isFile(absolute($0)) }
        return script.map { [("Script", absolute($0))] } ?? []
      }
      switch try CommandTarget.format(of: program) {
      case .binary: return []
      case .plain: return [("Interpreter", "/bin/sh")]
      case .script(let line):
        guard let interpreter = line.first, isProgram(interpreter) else { return [] }
        if (interpreter as NSString).lastPathComponent == "env",
          let operand = envOperand(Array(line.dropFirst()))
        {
          return [("Interpreter", operand)]
        }
        return [("Interpreter", interpreter)]
      }
    }

    private func envOperand(_ arguments: [String]) -> String? {
      // An assignment to PATH changes the search, so leave that case unresolved.
      let operand = arguments.first { !$0.hasPrefix("-") && !$0.contains("=") }
      guard !arguments.contains(where: { $0.hasPrefix("PATH=") }) else { return nil }
      return operand.flatMap(program)
    }
  }

  private static func isInterpreter(_ name: String) -> Bool {
    let base = name.lowercased().prefix { $0.isLetter }
    return [
      "bash", "zsh", "sh", "dash", "ksh", "fish", "python", "ruby", "perl", "node", "deno", "bun",
      "java", "php", "osascript",
    ].contains(String(base))
  }
}
