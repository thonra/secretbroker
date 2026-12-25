import Foundation

/// Validates the arguments accepted by `secretbroker git`.
///
/// Git receives the credential, so only commands that contact a remote are
/// accepted, and options that name another program to run are refused.
public struct GitInvocation: Sendable, Equatable {
  /// Options before the subcommand, such as `-C <directory>`.
  public let globalArguments: [String]
  public let subcommand: String

  private static let nestedCommands: [String: Set<String>] = [
    "remote": ["update", "show", "prune", "set-head"],
    "submodule": ["update"],
    "lfs": ["fetch", "pull", "push"],
  ]
  private static let commands: Set<String> = ["clone", "fetch", "pull", "push", "ls-remote"]
  private static let mergeStrategies: Set<String> = [
    "ort", "recursive", "resolve", "octopus", "ours", "subtree",
  ]

  public init(_ arguments: [String]) throws {
    var index = 0
    while index < arguments.count, arguments[index].hasPrefix("-") {
      let argument = arguments[index]
      switch argument {
      case "-C", "--git-dir", "--work-tree":
        index += 2
      case "--no-pager", "-P":
        index += 1
      default:
        guard argument.hasPrefix("--git-dir=") || argument.hasPrefix("--work-tree=") else {
          throw Self.refusal("option '\(argument)' before the Git command is not accepted")
        }
        index += 1
      }
    }
    guard index < arguments.count else {
      throw Self.refusal("a Git command is required")
    }
    let subcommand = arguments[index]
    let remaining = Array(arguments[(index + 1)...])
    if let nested = Self.nestedCommands[subcommand] {
      guard let first = remaining.first, nested.contains(first) else {
        let choices = nested.sorted().map { "\(subcommand) \($0)" }.joined(separator: ", ")
        throw Self.refusal("only these '\(subcommand)' commands are accepted: \(choices)")
      }
    } else if !Self.commands.contains(subcommand) {
      let choices = (Array(Self.commands) + Self.nestedCommands.keys).sorted()
      throw Self.refusal(
        "'\(subcommand)' is not accepted; use one of: \(choices.joined(separator: ", "))")
    }
    try Self.checkOptions(remaining, subcommand: subcommand)
    self.globalArguments = Array(arguments[..<index])
    self.subcommand = subcommand
  }

  private static func checkOptions(_ arguments: [String], subcommand: String) throws {
    var refusedNames = ["upload-pack", "receive-pack", "exec"]
    var refusedLetters = ""
    // Short options that take the rest of their cluster as a value.
    var valueLetters = "oj"
    if subcommand == "clone" {
      refusedNames = ["upload-pack", "config", "template"]
      refusedLetters = "uc"
      valueLetters = "obj"
    } else if subcommand == "pull" {
      valueLetters = "ojsSX"
    }
    for (index, argument) in arguments.enumerated() {
      if argument == "--" { return }
      let next = index + 1 < arguments.count ? arguments[index + 1] : nil
      if argument.hasPrefix("--") {
        let parts = argument.dropFirst(2).split(
          separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        let name = String(parts[0])
        // Git accepts any unambiguous abbreviation of a long option.
        if refusedNames.contains(where: { $0.hasPrefix(name) }) {
          throw refusal("option '--\(name)' can run another program")
        }
        if subcommand == "pull", name.count >= 3, "strategy".hasPrefix(name) {
          try checkStrategy(parts.count == 2 ? String(parts[1]) : next)
        }
      } else if argument.hasPrefix("-"), argument.count > 1 {
        let letters = Array(argument.dropFirst())
        for (position, letter) in letters.enumerated() {
          if refusedLetters.contains(letter) {
            throw refusal("option '-\(letter)' can run another program")
          }
          if subcommand == "pull", letter == "s" {
            let value = String(letters[(position + 1)...])
            try checkStrategy(value.isEmpty ? next : value)
          }
          if valueLetters.contains(letter) { break }
        }
      }
    }
  }

  private static func checkStrategy(_ value: String?) throws {
    guard let value, mergeStrategies.contains(value) else {
      throw refusal("custom merge strategies can run another program")
    }
  }

  private static func refusal(_ reason: String) -> SBError {
    SBError(.invalidArgs, "secretbroker git: \(reason)")
  }

  /// Settings that Git needs so it asks only the broker's helper for passwords.
  public static let credentialArguments = [
    "--no-pager",
    "-c", "credential.helper=",
    "-c", "credential.username=x-access-token",
    "-c", "credential.useHttpPath=true",
  ]

  /// Removes inherited variables that change which programs Git runs, how it
  /// connects, or what it logs. Rejects variables that select another repository
  /// because silently ignoring them would run the command somewhere else.
  public static func environment(
    from inherited: [String: String], scope: Scope
  ) throws -> [String: String] {
    for name in [
      "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
      "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE",
    ] where inherited[name] != nil {
      throw refusal("unset \(name), or select the repository with -C or --git-dir")
    }
    var environment = inherited.filter { name, _ in
      if name.hasPrefix("GIT_") {
        return name.hasPrefix("GIT_AUTHOR_") || name.hasPrefix("GIT_COMMITTER_")
          || name == "GIT_LFS_SKIP_SMUDGE"
      }
      // DEVELOPER_DIR selects the Git behind Apple's /usr/bin/git launcher.
      return !["DEVELOPER_DIR", "SSLKEYLOGFILE"].contains(name) && !name.hasPrefix("DYLD_")
    }
    // These take precedence over trace2 targets in the user's Git configuration.
    for name in ["GIT_TRACE2", "GIT_TRACE2_EVENT", "GIT_TRACE2_PERF"] { environment[name] = "0" }
    environment["GIT_TERMINAL_PROMPT"] = "0"
    environment["GIT_MERGE_AUTOEDIT"] = "no"
    environment["GIT_ALLOW_PROTOCOL"] = scope.isLoopback ? "https:http" : "https"
    return environment
  }

  // MARK: - password prompts

  /// Answers a `GIT_ASKPASS` prompt only when its URL is inside `scope`.
  /// Git writes `Password for 'https://user@host/path': `; Git LFS uses double quotes.
  public static func answer(prompt: String, scope: Scope, secret: String) -> String? {
    let isUsername = prompt.hasPrefix("Username for ")
    guard isUsername || prompt.hasPrefix("Password for "),
      let open = prompt.firstIndex(where: { $0 == "'" || $0 == "\"" }),
      let close = prompt.lastIndex(of: prompt[open]), open < close,
      covers(url: String(prompt[prompt.index(after: open)..<close]), scope: scope)
    else { return nil }
    return isUsername ? "x-access-token" : secret
  }

  static func covers(url: String, scope: Scope) -> Bool {
    let schemes = scope.isLoopback ? ["https://", "http://"] : ["https://"]
    guard let scheme = schemes.first(where: { url.hasPrefix($0) }) else { return false }
    let rest = url.dropFirst(scheme.count)
    let slash = rest.firstIndex(of: "/") ?? rest.endIndex
    let authority = rest[..<slash]
    var host = String(authority.split(separator: "@", omittingEmptySubsequences: false).last ?? "")
    if scheme == "https://", host.hasSuffix(":443") { host.removeLast(4) }
    guard let path = String(rest[slash...]).removingPercentEncoding,
      !path.contains("%"), !path.contains("\\"),
      !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }),
      let target = try? Scope(host + (path.isEmpty ? "/" : path)), !target.includeSubdomains
    else { return false }
    return scope.covers(target)
  }

  // MARK: - configuration review

  /// Returns a warning when a setting can run another program or change who the
  /// credential is sent to. Settings this command overrides are not reported.
  public static func warning(key: String, value: String?, scope: Scope) throws -> String? {
    let parts = key.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard parts.count >= 2 else { return nil }
    let section = parts[0].lowercased()
    let name = parts[parts.count - 1].lowercased()
    let middle = parts[1..<(parts.count - 1)].joined(separator: ".")
    let shown = value.map { "\(key) = \(redactedURL($0))" } ?? key
    let runsProgram = "Git setting can run a program that reads the credential: \(shown)"

    switch (section, name) {
    case ("core", "hookspath"), ("core", "alternaterefscommand"), ("init", "templatedir"),
      ("gpg", "program"), ("gpg", "defaultkeycommand"), ("hook", "command"), ("merge", "driver"),
      ("pull", "twohead"), ("pull", "octopus"),
      ("lfs", "path") where middle.lowercased().hasPrefix("customtransfer."),
      ("lfs", "standalonetransferagent"):
      return runsProgram
    case ("core", "fsmonitor"):
      return isTrue(value) || isFalse(value) ? nil : runsProgram
    case ("filter", "clean"), ("filter", "smudge"), ("filter", "process"),
      ("lfs", "clean") where middle.lowercased().hasPrefix("extension."),
      ("lfs", "smudge") where middle.lowercased().hasPrefix("extension."):
      let standardLFS = ["git-lfs clean -- %f", "git-lfs smudge -- %f", "git-lfs filter-process"]
      return key.hasPrefix("filter.lfs.") && standardLFS.contains(value ?? "") ? nil : runsProgram
    case ("submodule", "update"):
      return value?.hasPrefix("!") == true ? runsProgram : nil
    case ("http", "sslverify"):
      guard !scope.isLoopback, !isTrue(value), settingApplies(middle, to: scope) else {
        return nil
      }
      throw refusal("\(key) turns off server certificate checks for \(scope.host)")
    case ("http", "proxy"), ("http", "sslcainfo"), ("http", "sslcapath"),
      ("http", "curloptresolve"), ("remote", "proxy"):
      return "Git setting changes how the server is reached or verified: \(shown)"
    default:
      return nil
    }
  }

  private static func settingApplies(_ pattern: String, to scope: Scope) -> Bool {
    guard !pattern.isEmpty, !pattern.contains("*"),
      let host = URLComponents(string: pattern)?.host
    else { return true }
    return scope.host == host.lowercased()
      || (scope.includeSubdomains && host.lowercased().hasSuffix("." + scope.host))
  }

  private static func isTrue(_ value: String?) -> Bool {
    guard let value else { return true }
    return ["true", "yes", "on", "1"].contains(value.lowercased())
  }

  private static func isFalse(_ value: String?) -> Bool {
    guard let value else { return false }
    return ["false", "no", "off", "0", ""].contains(value.lowercased())
  }

  /// Removes `user:password@` from a URL before it is displayed.
  public static func redactedURL(_ value: String) -> String {
    guard let scheme = value.range(of: "://") else { return value }
    let rest = value[scheme.upperBound...]
    let end = rest.firstIndex(where: { "/?#".contains($0) }) ?? rest.endIndex
    guard let at = rest[..<end].lastIndex(of: "@") else { return value }
    return String(value[..<scheme.upperBound]) + String(rest[rest.index(after: at)...])
  }
}
