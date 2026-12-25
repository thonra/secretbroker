import Foundation

/// Validates the arguments accepted by `secretbroker git`.
///
/// Git receives the credential, so only commands that contact a remote are
/// accepted, and only with the options listed in `GitOptions`.
public struct GitInvocation: Sendable, Equatable {
  /// Options before the subcommand, such as `-C <directory>`.
  public let globalArguments: [String]
  public let subcommand: String
  /// The command with its second word, such as `remote update`.
  let command: String
  /// Names of the options after the command, without the leading dashes.
  let options: Set<String>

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
    subcommand = arguments[index]
    globalArguments = Array(arguments[..<index])
    var remaining = arguments[(index + 1)...]
    var command = subcommand
    if GitOptions.commands[command] == nil, let second = remaining.popFirst() {
      command += " \(second)"
    }
    guard let accepted = GitOptions.commands[command] else {
      let choices = GitOptions.commands.keys.sorted().joined(separator: ", ")
      throw Self.refusal("'\(command)' is not accepted; use one of: \(choices)")
    }
    self.command = command
    options = try accepted.check(Array(remaining))
  }

  static func refusal(_ reason: String) -> SBError {
    SBError(.invalidArgs, "secretbroker git: \(reason)")
  }

  /// Settings that Git needs so it asks only the broker's helper for passwords.
  public static let credentialArguments = [
    "--no-pager",
    "-c", "credential.helper=",
    "-c", "credential.username=x-access-token",
    "-c", "credential.useHttpPath=true",
  ]

  /// The caller's variables that Git receives.
  private static let inheritedVariables: Set<String> = [
    "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "XDG_CONFIG_HOME", "TERM", "NO_COLOR", "TZ",
    "LANG", "LANGUAGE", "LC_ALL", "LC_COLLATE", "LC_CTYPE", "LC_MESSAGES", "LC_MONETARY",
    "LC_NUMERIC", "LC_TIME",
    "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
    "no_proxy", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "EMAIL", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE", "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE", "GIT_LFS_SKIP_SMUDGE",
  ]

  /// Builds Git's environment from `inheritedVariables` and fixed settings.
  /// Rejects variables that select another repository because silently ignoring
  /// them would run the command somewhere else.
  public static func environment(
    from inherited: [String: String], scope: Scope
  ) throws -> [String: String] {
    for name in [
      "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
      "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE",
    ] where inherited[name] != nil {
      throw refusal("unset \(name), or select the repository with -C or --git-dir")
    }
    var environment = inherited.filter { inheritedVariables.contains($0.key) }
    // Git and its helpers start programs from several directories, so a relative
    // entry could select a different program than the one that was reviewed.
    environment["PATH"] = environment["PATH"].map { path in
      path.split(separator: ":").filter { $0.hasPrefix("/") }.joined(separator: ":")
    }
    // These take precedence over trace2 targets in the user's Git configuration.
    for name in ["GIT_TRACE2", "GIT_TRACE2_EVENT", "GIT_TRACE2_PERF"] { environment[name] = "0" }
    environment["GIT_TERMINAL_PROMPT"] = "0"
    environment["GIT_MERGE_AUTOEDIT"] = "no"
    // These take precedence over EDITOR, core.editor, sequence.editor, and
    // core.sshCommand. Git treats ":" as an editor that changes nothing.
    environment["GIT_EDITOR"] = ":"
    environment["GIT_SEQUENCE_EDITOR"] = ":"
    environment["GIT_SSH_COMMAND"] = "/usr/bin/false"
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

  /// Whether Git LFS can run: as the command, as a configured filter, or from a
  /// hook. `hooks` holds the contents of the hooks that this command can run.
  public func usesLFS(configuredKeys: [String], hooks: [String: Data] = [:]) -> Bool {
    let mentionsLFS = hooks.values.contains {
      String(decoding: $0, as: UTF8.self).lowercased().contains("lfs")
    }
    if subcommand == "lfs" || mentionsLFS { return true }
    // LFS uploads from the pre-push hook, which can call it through another script.
    return (["clone", "pull", "submodule"].contains(subcommand) || hooks["pre-push"] != nil)
      && configuredKeys.contains {
        ["filter.lfs.smudge", "filter.lfs.process"].contains($0.lowercased())
      }
  }

  /// Whether a clone also clones submodules. `submodule.recurse` and
  /// `submodule.active` do not make it do so without one of these options.
  public var clonesSubmodules: Bool {
    subcommand == "clone" && !options.isDisjoint(with: ["recurse-submodules", "recursive"])
  }

  /// Refuses a pull that the configuration turns into an interactive rebase.
  public func checkRebase(configuration: [(key: String, value: String?)], branch: String) throws {
    guard subcommand == "pull", options.isDisjoint(with: ["rebase", "no-rebase"]) else { return }
    let branchKey = "branch.\(branch).rebase"
    guard
      let setting = configuration.last(where: { $0.key == branchKey })
        ?? configuration.last(where: { $0.key.lowercased() == "pull.rebase" }),
      ["interactive", "i"].contains(setting.value ?? "")
    else { return }
    throw Self.refusal(
      "\(setting.key) selects an interactive rebase; add --rebase or --no-rebase")
  }

  /// Hooks that this command can run in the repository itself. Hooks inside
  /// submodules are not included.
  public var hooks: Set<String> {
    switch command {
    case "fetch", "remote update": return ["pre-auto-gc", "reference-transaction"]
    case "remote prune", "remote set-head": return ["reference-transaction"]
    case "push":
      return options.contains("no-verify") && !options.contains("verify")
        ? ["reference-transaction"] : ["pre-push", "reference-transaction"]
    case "pull":
      // Includes merging and both rebase backends.
      return [
        "applypatch-msg", "commit-msg", "post-applypatch", "post-checkout", "post-commit",
        "post-index-change", "post-merge", "post-rewrite", "pre-applypatch", "pre-auto-gc",
        "pre-merge-commit", "pre-rebase", "prepare-commit-msg", "reference-transaction",
      ]
    case "lfs pull": return ["post-index-change"]
    default: return []
    }
  }

  /// Returns a warning when a setting can run another program or change who the
  /// credential is sent to. Settings this command cannot use are not reported.
  public func warning(
    key: String, value: String?, scope: Scope, usesLFS: Bool = false, branch: String? = nil
  ) throws -> String? {
    let parts = key.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard parts.count >= 2 else { return nil }
    let section = parts[0].lowercased()
    let name = parts[parts.count - 1].lowercased()
    let middle = parts[1..<(parts.count - 1)].joined(separator: ".")
    let shown = value.map { "\(key) = \(Self.redactedURL($0))" } ?? key
    let runsProgram = "Git setting can run a program that reads the credential: \(shown)"

    switch (section, name) {
    case ("core", "hookspath"):
      // Hooks that exist now are listed separately. A command that updates files can add more.
      return ["clone", "pull", "submodule"].contains(subcommand) ? runsProgram : nil
    case ("init", "templatedir"):
      return ["clone", "submodule"].contains(subcommand) ? runsProgram : nil
    case ("gpg", "program"), ("gpg", "defaultkeycommand"):
      return subcommand == "pull" ? runsProgram : nil
    case ("commit", "gpgsign"), ("merge", "verifysignatures"):
      return subcommand == "pull" && !Self.isFalse(value) ? runsProgram : nil
    case ("push", "gpgsign"):
      return subcommand == "push" && !Self.isFalse(value) ? runsProgram : nil
    case ("core", "sshcommand"):
      return usesLFS ? runsProgram : nil
    case ("branch", "mergeoptions"):
      guard subcommand == "pull", let branch, middle == branch, let value else { return nil }
      let options = value.split(whereSeparator: \.isWhitespace).map(String.init)
      let isKnown =
        !value.contains { "'\"\\".contains($0) } && (try? GitOptions.pull.check(options)) != nil
      return isKnown ? nil : runsProgram
    case ("core", "alternaterefscommand"), ("hook", "command"), ("merge", "driver"),
      ("pull", "twohead"), ("pull", "octopus"), ("gc", "recentobjectshook"),
      ("alias", "lfs"),
      ("alias", "command") where middle == "lfs",
      ("lfs", "path") where middle.lowercased().hasPrefix("customtransfer."),
      ("lfs", "standalonetransferagent"):
      return runsProgram
    case ("core", "fsmonitor"):
      return Self.isTrue(value) || Self.isFalse(value) ? nil : runsProgram
    case ("filter", "clean"), ("filter", "smudge"), ("filter", "process"),
      ("lfs", "clean") where middle.lowercased().hasPrefix("extension."),
      ("lfs", "smudge") where middle.lowercased().hasPrefix("extension."):
      let standardLFS = ["git-lfs clean -- %f", "git-lfs smudge -- %f", "git-lfs filter-process"]
      return key.hasPrefix("filter.lfs.") && standardLFS.contains(value ?? "") ? nil : runsProgram
    case ("submodule", "update"):
      return value?.hasPrefix("!") == true ? runsProgram : nil
    case ("http", "sslverify"):
      guard !scope.isLoopback, !Self.isTrue(value), Self.settingApplies(middle, to: scope) else {
        return nil
      }
      throw Self.refusal("\(key) turns off server certificate checks for \(scope.host)")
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
