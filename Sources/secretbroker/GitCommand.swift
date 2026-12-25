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
    let settings = config.split(separator: 0).map { entry in
      let parts = String(decoding: entry, as: UTF8.self).split(
        separator: "\n", maxSplits: 1, omittingEmptySubsequences: false
      ).map(String.init)
      return (key: parts[0], value: parts.count == 2 ? parts[1] : nil)
    }
    // The short form gains a prefix when a tag has the same name.
    let head = text(query(["symbolic-ref", "--quiet", "HEAD"]) ?? Data())
    let branch = head.hasPrefix("refs/heads/") ? String(head.dropFirst(11)) : head
    try invocation.checkRebase(configuration: settings, branch: branch)

    // Clone and URL-only commands work outside a repository.
    let isInRepository =
      invocation.subcommand != "clone" && query(["rev-parse", "--git-dir"]) != nil
    var hooks: [(name: String, contents: Data)] = []
    var relevantHooks: [(name: String, contents: Data)] = []
    if isInRepository {
      guard
        let directory = query(["rev-parse", "--path-format=absolute", "--git-path", "hooks"])
      else { throw Self.inspectionFailure }
      hooks = try executableHooks(in: text(directory))
      // Open each path as Git does. The volume decides whether letter case matters.
      relevantHooks = try invocation.hooks.sorted().compactMap { name in
        try hookContents(at: "\(text(directory))/\(name)").map { (name, $0) }
      }
    }

    let usesLFS = invocation.usesLFS(
      configuredKeys: settings.map(\.key),
      hooks: Dictionary(uniqueKeysWithValues: relevantHooks.map { ($0.name, $0.contents) }))
    if usesLFS, let program = try gitLFS() {
      for file in program.files {
        for value in [file.path, file.resolvedPath, file.digest] { bind(Data(value.utf8)) }
      }
      details += program.files.prefix(1).map { file in
        "Git LFS: \(file.path)"
          + (file.path == file.resolvedPath ? "" : " (resolves to \(file.resolvedPath))")
      }
    }
    for (key, value) in settings {
      if let warning = try invocation.warning(
        key: key, value: value, scope: scope, usesLFS: usesLFS, branch: branch)
      {
        warnings.append(warning)
      }
    }
    for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
      guard let value = environment[name] else { continue }
      bind(Data(value.utf8))
      details.append("\(name): \(value)")
    }

    // One line each, ahead of the settings, so that neither can be crowded out.
    var repository: [String] = []
    if isInRepository {
      guard let remotes = query(["remote", "-v"]) else { throw Self.inspectionFailure }
      bind(Data(branch.utf8))
      if !branch.isEmpty { details.append("Branch: \(branch)") }
      bind(remotes)
      details += text(remotes).split(separator: "\n").map { line in
        let parts = line.split(separator: "\t", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { return "Remote: \(line)" }
        return "Remote: \(parts[0]) \(GitInvocation.redactedURL(parts[1]))"
      }
      for hook in hooks {
        bind(Data(hook.name.utf8))
        bind(hook.contents)
      }
      if !relevantHooks.isEmpty {
        repository.append(
          "Repository hooks can run programs that read the credential: "
            + relevantHooks.map(\.name).joined(separator: ", "))
      }
    }
    if invocation.clonesSubmodules || (isInRepository && hasSubmodules(settings.map(\.key))) {
      repository.append("Git may also run in submodules; their settings and hooks were not checked")
    }
    warnings = repository + warnings
    // Show one of each kind first in case the App has to shorten the list.
    let firstOfEachKind = warnings.reduce(into: [String]()) { found, warning in
      let kind = warning.prefix { $0 != ":" }
      if !found.contains(where: { $0.prefix { $0 != ":" } == kind }) { found.append(warning) }
    }
    warnings = firstOfEachKind + warnings.filter { !firstOfEachKind.contains($0) }
    return CommandContext(
      details: Self.limited(details), warnings: Self.limited(warnings),
      digest: digest.finalize().map { String(format: "%02x", $0) }.joined())
  }

  private static let inspectionFailure = SBError(
    .internal, "could not inspect the repository; Git 2.31 or later is required")

  /// Finds `git-lfs` the way Git does: in Git's own directory, then in `PATH`.
  private func gitLFS() throws -> CommandTarget? {
    let search = [text(query(["--exec-path"]) ?? Data()), environment["PATH"] ?? "/usr/bin:/bin"]
    let program = try? CommandTarget.resolve(
      command: ["git-lfs"], environment: ["PATH": search.joined(separator: ":")])
    // Without the program, Git would run an alias of the same name.
    if program == nil, invocation.subcommand == "lfs" {
      throw SBError(.invalidArgs, "git-lfs was not found in PATH")
    }
    return program
  }

  /// Submodules can exist without an entry in the repository's configuration.
  private func hasSubmodules(_ configuredKeys: [String]) -> Bool {
    // This command is a shell script that also starts tools from PATH.
    if invocation.subcommand == "submodule" { return true }
    if configuredKeys.contains(where: { $0.hasPrefix("submodule.") && $0.hasSuffix(".url") }) {
      return true
    }
    let files = FileManager.default
    if let modules = query(["rev-parse", "--path-format=absolute", "--git-path", "modules"]),
      let entries = try? files.contentsOfDirectory(atPath: text(modules)), !entries.isEmpty
    {
      return true
    }
    guard let root = query(["rev-parse", "--show-toplevel"]) else { return false }
    if files.fileExists(atPath: "\(text(root))/.gitmodules") { return true }
    guard
      let index = query(
        ["-c", "core.fsmonitor=false", "ls-files", "--stage", "--", ":/"],
        captureLimit: 64 * 1_024 * 1_024)
    else { return true }
    let submodule = Data("160000 ".utf8)
    return index.starts(with: submodule) || index.range(of: Data("\n".utf8) + submodule) != nil
  }

  private func executableHooks(in directory: String) throws -> [(name: String, contents: Data)] {
    let files = FileManager.default
    guard files.fileExists(atPath: directory) else { return [] }
    return try files.contentsOfDirectory(atPath: directory).sorted().compactMap { name in
      guard !name.hasSuffix(".sample") else { return nil }
      return try hookContents(at: "\(directory)/\(name)").map { (name, $0) }
    }
  }

  private func hookContents(at path: String) throws -> Data? {
    var isDirectory: ObjCBool = false
    guard FileManager.default.isExecutableFile(atPath: path),
      FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory),
      !isDirectory.boolValue
    else { return nil }
    return try Data(contentsOf: URL(fileURLWithPath: path))
  }

  private static func limited(_ lines: [String]) -> [String] {
    let limit = CommandContext.maxLines - 1
    let shown = lines.prefix(limit).map { line in
      line.count > CommandContext.maxLineLength
        ? String(line.prefix(CommandContext.maxLineLength - 1)) + "…" : line
    }
    return lines.count > limit ? shown + ["… and \(lines.count - limit) more"] : shown
  }

  private func query(_ command: [String], captureLimit: Int = 4 * 1_024 * 1_024) -> Data? {
    guard let launch = try? target.launch(arguments: invocation.globalArguments + command) else {
      return nil
    }
    let result = try? ProcessGroupExecution.run(
      executable: launch.executable, arguments: launch.arguments,
      environment: environment, captureLimit: captureLimit,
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
