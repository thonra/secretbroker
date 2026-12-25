import CryptoKit
import Foundation
import SecretBrokerCore

/// Runs Git with a Secret supplied through `GIT_ASKPASS`.
struct GitCommand {
  let arguments: [String]
  let scope: Scope
  let invocation: GitInvocation
  let environment: [String: String]
  let target: CommandTarget

  init(arguments: [String], scope: String) throws {
    self.arguments = arguments
    self.scope = try Scope(scope)
    invocation = try GitInvocation(arguments)
    environment = try GitInvocation.environment(
      from: ProcessInfo.processInfo.environment, scope: self.scope)
    target = try CommandTarget.resolve(command: ["git"] + arguments, environment: environment)
  }

  func process(extraEnvironment: [String: String]) throws -> Process {
    let launch = try target.launch(arguments: GitInvocation.credentialArguments + arguments)
    let process = Process()
    process.executableURL = URL(fileURLWithPath: launch.executable)
    process.arguments = launch.arguments
    process.currentDirectoryURL = URL(fileURLWithPath: target.workingDirectory)
    process.environment = environment.merging(extraEnvironment) { $1 }
    return process
  }

  // MARK: - approval context

  /// Describes the repository state that affects this command. Git runs no hooks,
  /// filters, or other configured programs to answer these queries.
  func context() throws -> CommandContext {
    var details: [String] = []
    var warnings: [String] = []
    var digest = SHA256()
    func bind(_ value: Data) {
      digest.update(data: Data("\(value.count):".utf8))
      digest.update(data: value)
    }

    guard let config = query(["config", "--list", "-z"]) else {
      throw SBError(.internal, "could not read the Git configuration")
    }
    bind(config)
    var hasSubmodules = false
    for entry in config.split(separator: 0) {
      let parts = String(decoding: entry, as: UTF8.self).split(
        separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
      let key = String(parts[0])
      if key.hasPrefix("submodule."), key.hasSuffix(".url") { hasSubmodules = true }
      if key.lowercased() == "init.templatedir", invocation.subcommand != "clone" { continue }
      let value = parts.count == 2 ? String(parts[1]) : nil
      if let warning = try GitInvocation.warning(key: key, value: value, scope: scope) {
        warnings.append(warning)
      }
    }
    for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
      guard let value = environment[name] else { continue }
      bind(Data(value.utf8))
      details.append("\(name): \(value)")
    }

    // Clone and URL-only commands work outside a repository.
    if invocation.subcommand != "clone",
      query(["rev-parse", "--git-dir"]) != nil
    {
      guard
        let hooksOutput = query(["rev-parse", "--path-format=absolute", "--git-path", "hooks"]),
        let remotes = query(["remote", "-v"])
      else {
        throw SBError(.internal, "could not inspect the repository; Git 2.31 or later is required")
      }
      let branch = query(["symbolic-ref", "--quiet", "--short", "HEAD"]) ?? Data()
      bind(branch)
      if !branch.isEmpty { details.append("Branch: \(text(branch))") }
      bind(remotes)
      details += text(remotes).split(separator: "\n").map { line in
        let parts = line.split(separator: "\t", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { return "Remote: \(line)" }
        return "Remote: \(parts[0]) \(GitInvocation.redactedURL(parts[1]))"
      }
      let hooks = try executableHooks(in: text(hooksOutput))
      for hook in hooks {
        bind(Data(hook.name.utf8))
        bind(hook.contents)
      }
      if !hooks.isEmpty {
        warnings.append(
          "Repository hooks can run programs that read the credential: "
            + hooks.map(\.name).joined(separator: ", "))
      }
      if hasSubmodules {
        warnings.append("Git may also run in submodules; their settings and hooks were not checked")
      }
    }
    return CommandContext(
      details: Self.limited(details), warnings: Self.limited(warnings),
      digest: digest.finalize().map { String(format: "%02x", $0) }.joined())
  }

  private func executableHooks(in directory: String) throws -> [(name: String, contents: Data)] {
    let files = FileManager.default
    guard files.fileExists(atPath: directory) else { return [] }
    return try files.contentsOfDirectory(atPath: directory).sorted().compactMap { name in
      let path = "\(directory)/\(name)"
      var isDirectory: ObjCBool = false
      guard !name.hasSuffix(".sample"), files.isExecutableFile(atPath: path),
        files.fileExists(atPath: path, isDirectory: &isDirectory), !isDirectory.boolValue
      else { return nil }
      return (name, try Data(contentsOf: URL(fileURLWithPath: path)))
    }
  }

  private static func limited(_ lines: [String]) -> [String] {
    let limit = CommandContext.maxLines - 1
    let shown = lines.prefix(limit).map { line in
      line.count > CommandContext.maxLineLength
        ? String(line.prefix(CommandContext.maxLineLength - 1)) + "…" : line
    }
    return lines.count > limit ? shown + ["… and \(lines.count - limit) more"] : shown
  }

  private func query(_ command: [String]) -> Data? {
    guard let launch = try? target.launch(arguments: invocation.globalArguments + command) else {
      return nil
    }
    let result = try? ProcessGroupExecution.run(
      executable: launch.executable, arguments: launch.arguments,
      environment: environment, captureLimit: 4 * 1_024 * 1_024,
      cancellation: CommandCancellation(), shouldCancel: { false })
    guard let result, result.exitCode == 0, !result.stdoutTruncated else { return nil }
    return result.stdout
  }

  private func text(_ data: Data) -> String {
    String(decoding: data, as: UTF8.self).trimmingCharacters(in: .newlines)
  }

  // MARK: - password helper

  private static let scopeVariable = "SECRETBROKER_GIT_SCOPE"

  /// Creates the script Git calls for passwords. It holds no secret; it calls
  /// this executable, which checks the server before answering.
  func askpassEnvironment(directory: String, token: String) throws -> [String: String] {
    guard let executable = Bundle.main.executablePath else {
      throw SBError(.internal, "could not locate the secretbroker executable")
    }
    try FileManager.default.createDirectory(
      atPath: directory, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    let script = "\(directory)/askpass.sh"
    try "#!/bin/sh\nexec \"$SECRETBROKER_GIT_HELPER\" git-askpass \"$1\"\n".write(
      toFile: script, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script)
    return [
      "GIT_ASKPASS": script,
      "SECRETBROKER_GIT_HELPER": executable,
      Self.scopeVariable: scope.raw,
      "SECRETBROKER_TOKEN": token,
      "KEYBROKER_TOKEN": token,
    ]
  }

  static func runAskpass(prompt: String?) -> Never {
    let environment = ProcessInfo.processInfo.environment
    guard let prompt, let token = environment["SECRETBROKER_TOKEN"],
      let scopeText = environment[scopeVariable], let scope = try? Scope(scopeText)
    else { die("git-askpass is an internal command") }
    guard let answer = GitInvocation.answer(prompt: prompt, scope: scope, secret: token) else {
      die(
        "did not answer \(sanitizedDisplay(prompt.trimmingCharacters(in: .whitespaces))) "
          + "because it is outside the approved scope \(scope.raw)", code: 12)
    }
    print(answer)
    exit(0)
  }
}
