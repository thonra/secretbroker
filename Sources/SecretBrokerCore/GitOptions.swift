/// The options that one Git command accepts. Anything else is refused, because
/// an option can name a program for Git to run.
struct GitOptions {
  /// Options without a value. Each also accepts its `--no-` form.
  private let flags: Set<String>
  /// Options that take the next argument as their value unless it is attached.
  private let values: Set<String>
  /// Options whose value must be attached, as in `--rebase=merges`.
  private let optionalValues: Set<String>
  /// Options accepted only as written, such as `no-edit`.
  private let exact: Set<String>
  /// Maps each short option to its long name.
  private let short: [Character: String]

  private init(
    flags: String, values: String = "", optionalValues: String = "", exact: String = "",
    short: [Character: String] = [:]
  ) {
    func names(_ list: String) -> Set<String> { Set(list.split(separator: " ").map(String.init)) }
    self.flags = names(flags)
    self.values = names(values)
    self.optionalValues = names(optionalValues)
    self.exact = names(exact)
    self.short = short
  }

  /// Options that would start an editor, a signing program, or a program named
  /// by the option itself.
  private static let programs: Set<String> = [
    "config", "edit", "exec", "gpg-sign", "receive-pack", "signed", "template", "upload-pack",
    "verify-signatures",
  ]
  private static let programLetters: Set<Character> = ["c", "e", "S"]
  private static let mergeStrategies: Set<String> = [
    "ort", "recursive", "resolve", "octopus", "ours", "subtree",
  ]
  private static let rebaseModes: Set<String> = [
    "true", "false", "yes", "no", "on", "off", "1", "0", "merges", "m",
  ]

  /// Checks the arguments after the command name and returns the long names of
  /// the options they contain.
  func check(_ arguments: [String]) throws -> Set<String> {
    var found: Set<String> = []
    var index = 0
    var optionsEnded = false
    while index < arguments.count {
      let argument = arguments[index]
      index += 1
      guard argument.hasPrefix("-"), argument.count > 1 else { continue }
      // Some Git commands pass these on to another command that reads them as options.
      if optionsEnded {
        throw GitInvocation.refusal("'\(argument)' after '--' must not start with '-'")
      }
      if argument == "--" {
        optionsEnded = true
      } else if argument.hasPrefix("--") {
        let parts = argument.dropFirst(2).split(
          separator: "=", maxSplits: 1, omittingEmptySubsequences: false
        ).map(String.init)
        try checkLong(
          parts[0], attached: parts.count == 2 ? parts[1] : nil, in: arguments, next: &index)
        found.insert(parts[0])
      } else {
        found.formUnion(
          try checkShort(Array(argument.dropFirst()), in: arguments, next: &index))
      }
    }
    return found
  }

  private func checkLong(
    _ name: String, attached: String?, in arguments: [String], next index: inout Int
  ) throws {
    if values.contains(name) {
      var value = attached
      if value == nil, index < arguments.count {
        value = arguments[index]
        index += 1
      }
      try Self.checkValue(value, of: name)
    } else if optionalValues.contains(name) {
      if let attached { try Self.checkValue(attached, of: name) }
    } else {
      let isNegation =
        name.hasPrefix("no-")
        && [flags, values, optionalValues].contains { $0.contains(String(name.dropFirst(3))) }
      guard attached == nil, flags.contains(name) || exact.contains(name) || isNegation else {
        throw Self.refusal(option: "--\(name)", runsProgram: Self.programs.contains(name))
      }
    }
  }

  private func checkShort(
    _ letters: [Character], in arguments: [String], next index: inout Int
  ) throws -> Set<String> {
    var found: Set<String> = []
    for (position, letter) in letters.enumerated() {
      guard let name = short[letter] else {
        throw Self.refusal(option: "-\(letter)", runsProgram: Self.programLetters.contains(letter))
      }
      found.insert(name)
      // The rest of the group is the value of an option that takes one.
      let rest = String(letters[(position + 1)...])
      if values.contains(name) || (optionalValues.contains(name) && !rest.isEmpty) {
        try checkLong(name, attached: rest.isEmpty ? nil : rest, in: arguments, next: &index)
        break
      }
    }
    return found
  }

  private static func checkValue(_ value: String?, of name: String) throws {
    if name == "strategy", !mergeStrategies.contains(value ?? "") {
      throw GitInvocation.refusal("custom merge strategies can run another program")
    }
    if name == "rebase", !rebaseModes.contains(value ?? "") {
      throw GitInvocation.refusal("'--rebase=\(value ?? "")' is not accepted")
    }
  }

  private static func refusal(option: String, runsProgram: Bool) -> SBError {
    GitInvocation.refusal(
      runsProgram
        ? "option '\(option)' can run another program"
        : "option '\(option)' is not accepted; write supported option names in full")
  }

  // MARK: - commands

  private static let transferFlags =
    "verbose quiet progress all append force tags prune dry-run keep unshallow update-shallow "
    + "show-forced-updates set-upstream ipv4 ipv6"
  private static let transferValues =
    "depth shallow-since shallow-exclude deepen refmap server-option negotiation-tip"
  private static let transferShort: [Character: String] = [
    "v": "verbose", "q": "quiet", "a": "append", "f": "force", "t": "tags", "p": "prune",
    "j": "jobs", "k": "keep", "o": "server-option", "4": "ipv4", "6": "ipv6",
  ]

  static let pull = GitOptions(
    flags: transferFlags
      + " stat summary compact-summary signoff squash commit ff ff-only verify autostash "
      + "allow-unrelated-histories",
    values: transferValues + " strategy strategy-option cleanup",
    // `git pull` reads the argument after a separate `--jobs` as a repository.
    optionalValues: "rebase log recurse-submodules jobs",
    exact: "no-edit no-gpg-sign no-verify-signatures",
    short: transferShort.merging([
      "r": "rebase", "n": "stat", "s": "strategy", "X": "strategy-option",
    ]) { $1 })

  /// Accepted commands. Those with a second word are written as `remote show`.
  static let commands: [String: GitOptions] = [
    "clone": GitOptions(
      flags: "verbose quiet progress reject-shallow checkout bare mirror local hardlinks shared "
        + "dissociate single-branch tags shallow-submodules also-filter-submodules "
        + "remote-submodules sparse ipv4 ipv6",
      values: "jobs reference reference-if-able origin branch revision depth shallow-since "
        + "shallow-exclude separate-git-dir ref-format server-option filter",
      optionalValues: "recurse-submodules recursive",
      short: [
        "v": "verbose", "q": "quiet", "n": "no-checkout", "l": "local", "s": "shared",
        "j": "jobs", "o": "origin", "b": "branch", "4": "ipv4", "6": "ipv6",
      ]),
    "fetch": GitOptions(
      flags: transferFlags
        + " atomic multiple prefetch prune-tags porcelain write-fetch-head update-head-ok refetch "
        + "negotiate-only auto-maintenance auto-gc write-commit-graph",
      values: transferValues + " jobs filter",
      optionalValues: "recurse-submodules",
      short: transferShort.merging([
        "m": "multiple", "n": "no-tags", "P": "prune-tags", "u": "update-head-ok",
      ]) { $1 }),
    "pull": pull,
    "push": GitOptions(
      flags: "verbose quiet all branches mirror delete tags dry-run porcelain force "
        + "force-if-includes thin set-upstream progress prune verify follow-tags atomic ipv4 ipv6",
      values: "repo recurse-submodules push-option",
      optionalValues: "force-with-lease",
      exact: "no-signed",
      short: [
        "v": "verbose", "q": "quiet", "d": "delete", "n": "dry-run", "f": "force",
        "u": "set-upstream", "o": "push-option", "4": "ipv4", "6": "ipv6",
      ]),
    "ls-remote": GitOptions(
      flags: "quiet tags branches heads refs get-url exit-code symref",
      values: "sort server-option",
      short: [
        "q": "quiet", "t": "tags", "b": "branches", "h": "heads", "o": "server-option",
      ]),
    "remote update": GitOptions(flags: "prune", short: ["p": "prune"]),
    "remote show": GitOptions(flags: "", short: ["n": "no-query"]),
    "remote prune": GitOptions(flags: "dry-run", short: ["n": "dry-run"]),
    "remote set-head": GitOptions(flags: "auto delete", short: ["a": "auto", "d": "delete"]),
    "submodule update": GitOptions(
      flags: "quiet progress init require-init remote fetch force checkout merge rebase "
        + "recommend-shallow recursive dissociate single-branch",
      values: "reference depth jobs filter",
      short: ["q": "quiet", "N": "no-fetch", "f": "force", "j": "jobs"]),
    "lfs fetch": GitOptions(
      flags: "recent all prune dry-run refetch json", values: "include exclude",
      short: [
        "I": "include", "X": "exclude", "p": "prune", "d": "dry-run", "a": "all", "j": "json",
      ]),
    "lfs pull": GitOptions(
      flags: "", values: "include exclude", short: ["I": "include", "X": "exclude"]),
    "lfs push": GitOptions(
      flags: "dry-run all object-id",
      short: ["d": "dry-run", "a": "all", "o": "object-id"]),
  ]
}
