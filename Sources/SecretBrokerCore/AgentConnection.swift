import Foundation

/// AI agents whose MCP registration SecretBroker can check and set up.
public enum Agent: CaseIterable, Sendable {
  case claudeCode
  case codex

  public var name: String {
    switch self {
    case .claudeCode: return "Claude Code"
    case .codex: return "Codex"
    }
  }

  public var command: String {
    switch self {
    case .claudeCode: return "claude"
    case .codex: return "codex"
    }
  }

  fileprivate func add(_ name: String, program: String) -> [String] {
    ["mcp", "add"] + userScope + [name, "--", program]
  }

  fileprivate func remove(_ name: String) -> [String] { ["mcp", "remove"] + userScope + [name] }

  private var userScope: [String] { self == .claudeCode ? ["-s", "user"] : [] }
}

/// What one agent's user-level configuration says about SecretBroker. It never
/// holds other entries, environment values, or command output.
public struct AgentStatus: Sendable {
  public enum State: Sendable {
    case commandNotFound, unreadable, notConnected, needsRepair, registered
  }

  public let agent: Agent
  public let state: State
  /// Absolute path of the agent's own command, when found.
  public let executable: String?
  /// For display, with the home directory shown as `~`.
  public let configurationPath: String
  public let problems: [String]
  public let notes: [String]
  /// Arguments for the agent's own command, in the order they would run.
  public let steps: [[String]]

  /// The exact commands, quoted for a shell.
  public var commandLines: [String] {
    steps.map {
      formatCommandLine(CommandStep(executable: executable ?? agent.command, arguments: $0))
    }
  }
}

public enum MCPServerCheck: Equatable, Sendable {
  public enum Failure: Sendable { case missing, couldNotStart, timedOut, unexpectedReply }

  case ready(toolCount: Int)
  /// The program works, but the SecretBroker service did not answer it.
  case serviceUnavailable
  case failed(Failure)
}

/// Checks and changes agent registrations through each agent's own command.
/// Configuration files are only read, and only entries named for SecretBroker
/// or its former name are kept.
public struct AgentConnector: Sendable {
  private static let serverName = "secretbroker"
  private static let legacyServerName = "keybroker"

  private struct Entry {
    var name: String
    var command: String?
    var enabled = true
    var customized = false

    init?(name: String, definition: [String: Any]) {
      self.name = name
      command = definition["command"] as? String
      customized =
        (definition["args"] as? [Any])?.isEmpty == false
        || (definition["env"] as? [String: Any])?.isEmpty == false
    }
  }

  private struct Unreadable: Error {}

  private let home: String
  private let mcpPath: String
  private let environment: [String: String]
  private let systemDirectories: [String]
  private let timeout: TimeInterval

  public init(
    home: String = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory(),
    mcpPath: String = "\(Contract.supportDir)/bin/secretbroker-mcp",
    environment: [String: String] = ProcessInfo.processInfo.environment,
    systemDirectories: [String] = ["/opt/homebrew/bin", "/usr/local/bin"],
    timeout: TimeInterval = 20
  ) {
    self.home = home
    self.mcpPath = mcpPath
    self.environment = environment
    self.systemDirectories = systemDirectories
    self.timeout = timeout
  }

  public var isServerInstalled: Bool { FileManager.default.isExecutableFile(atPath: mcpPath) }

  // MARK: - Registration

  public func inspect(_ agent: Agent) -> AgentStatus {
    let executable = locate(agent.command)
    func status(
      _ state: AgentStatus.State, problems: [String] = [], notes: [String] = [],
      steps: [[String]] = []
    ) -> AgentStatus {
      AgentStatus(
        agent: agent, state: state, executable: executable,
        configurationPath: displayPath(configurationPath(agent)), problems: problems, notes: notes,
        steps: steps)
    }

    let entries: [Entry]
    do {
      entries = try registrations(agent, executable: executable)
    } catch {
      return status(.unreadable)
    }
    let add = agent.add(Self.serverName, program: mcpPath)
    guard !entries.isEmpty else {
      return status(executable == nil ? .commandNotFound : .notConnected, steps: [add])
    }

    var problems: [String] = []
    var notes: [String] = []
    var steps: [[String]] = []
    let current = entries.first { $0.name == Self.serverName }
    let currentProblem = current.flatMap { problem(with: $0, agent: agent) }
    if let currentProblem { problems.append(currentProblem) }
    if let current, current.customized {
      notes.append(
        currentProblem == nil
          ? "The entry has custom arguments or environment settings that this check did not use."
          : "The entry has custom arguments or environment settings. They will not be kept.")
    }
    if current == nil || currentProblem != nil {
      // Codex replaces an entry in place. Claude Code refuses an existing name.
      if current != nil, agent == .claudeCode { steps.append(agent.remove(Self.serverName)) }
      steps.append(add)
    }
    if let legacy = entries.first(where: { $0.name == Self.legacyServerName }) {
      problems.append(legacyProblem(with: legacy))
      if legacy.customized {
        notes.append(
          "The old entry has custom arguments or environment settings. They will not be kept.")
      }
      steps.append(agent.remove(Self.legacyServerName))
    }
    return status(
      problems.isEmpty ? .registered : .needsRepair, problems: problems, notes: notes, steps: steps)
  }

  /// Runs exactly the steps the user confirmed. The setup is checked again
  /// first so that a change made meanwhile is never overwritten unseen.
  public func apply(_ confirmed: AgentStatus) throws {
    guard let executable = confirmed.executable else {
      throw SBError(.invalidArgs, "The \(confirmed.agent.command) command was not found.")
    }
    let current = inspect(confirmed.agent)
    guard current.executable == executable, current.steps == confirmed.steps else {
      throw SBError(
        .policyForbidden,
        "The \(confirmed.agent.name) setup changed since it was checked. Nothing was changed.")
    }
    for (index, step) in confirmed.steps.enumerated() {
      let result = try run(executable, step)
      guard result.exitCode == 0, !result.timedOut else {
        let reason = result.timedOut ? "timed out" : "ended with status \(result.exitCode)"
        let earlier = index == 0 ? "" : " Earlier commands in the list did run."
        throw SBError(
          .internal, "“\(confirmed.commandLines[index])” \(reason).\(earlier)")
      }
    }
  }

  private func problem(with entry: Entry, agent: Agent) -> String? {
    guard let command = entry.command else {
      return "“\(entry.name)” does not start a local program."
    }
    if !sameFile(command, mcpPath) {
      let path = sanitizedDisplay(command)
      if command.hasPrefix("/"), !FileManager.default.fileExists(atPath: command) {
        return "“\(entry.name)” points to a file that does not exist: \(path)"
      }
      return
        "“\(entry.name)” points to a different program than the one this app installed: \(path)"
    }
    return entry.enabled ? nil : "“\(entry.name)” is turned off in \(agent.name)."
  }

  private func legacyProblem(with entry: Entry) -> String {
    let explanation =
      "“\(entry.name)” is an old entry from before KeyBroker was renamed SecretBroker."
    guard let command = entry.command else { return explanation }
    let path = sanitizedDisplay(command)
    return FileManager.default.fileExists(atPath: command)
      ? "\(explanation) This app does not update the program it uses: \(path)"
      : "\(explanation) It points to a file that does not exist: \(path)"
  }

  private func sameFile(_ first: String, _ second: String) -> Bool {
    first == second
      || URL(fileURLWithPath: first).resolvingSymlinksInPath().path
        == URL(fileURLWithPath: second).resolvingSymlinksInPath().path
  }

  private func configurationPath(_ agent: Agent) -> String {
    switch agent {
    case .claudeCode: return (directory("CLAUDE_CONFIG_DIR") ?? home) + "/.claude.json"
    case .codex: return (directory("CODEX_HOME") ?? home + "/.codex") + "/config.toml"
    }
  }

  private func displayPath(_ path: String) -> String {
    path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
  }

  private func directory(_ variable: String) -> String? {
    environment[variable].flatMap { $0.isEmpty ? nil : $0 }
  }

  private func registrations(_ agent: Agent, executable: String?) throws -> [Entry] {
    let names = [Self.serverName, Self.legacyServerName]
    switch agent {
    case .claudeCode:
      // `claude mcp get` starts the server it describes, so read the file.
      let path = configurationPath(agent)
      guard FileManager.default.fileExists(atPath: path) else { return [] }
      guard let data = FileManager.default.contents(atPath: path),
        let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
      else { throw Unreadable() }
      let servers = root["mcpServers"] as? [String: Any] ?? [:]
      return names.compactMap { name in
        (servers[name] as? [String: Any]).flatMap { Entry(name: name, definition: $0) }
      }
    case .codex:
      guard let executable else { return [] }
      // Ask by name: listing would return, and may contact, unrelated servers.
      return try names.compactMap { name in
        let result = try run(executable, ["mcp", "get", name, "--json"])
        guard result.exitCode == 0, !result.timedOut else {
          let message = String(decoding: result.stderr, as: UTF8.self)
          if message.contains("No MCP server named") { return nil }
          throw Unreadable()
        }
        guard let root = try? JSONSerialization.jsonObject(with: result.stdout) as? [String: Any],
          let transport = root["transport"] as? [String: Any]
        else { throw Unreadable() }
        var entry = Entry(name: name, definition: transport)
        entry?.enabled = root["enabled"] as? Bool ?? true
        return entry
      }
    }
  }

  // MARK: - Agent commands

  /// An App opened from Finder has a short PATH, so also look where the
  /// agents' installers and common Node version managers put commands.
  private func locate(_ command: String) -> String? {
    let nodeVersions = home + "/.nvm/versions/node"
    let nvm = ((try? FileManager.default.contentsOfDirectory(atPath: nodeVersions)) ?? [])
      .sorted { $0.compare($1, options: .numeric) == .orderedDescending }
      .map { "\(nodeVersions)/\($0)/bin" }
    let homeDirectories = [
      ".local/bin", ".claude/local", ".npm-global/bin", ".bun/bin", ".volta/bin",
      ".local/share/mise/shims", ".asdf/shims", "Library/pnpm",
    ].map { "\(home)/\($0)" }
    let searchPath = (environment["PATH"] ?? "").split(separator: ":").map(String.init)
    return (searchPath + homeDirectories + systemDirectories + nvm)
      .filter { $0.hasPrefix("/") }
      .map { "\($0)/\(command)" }
      .first { path in
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory)
          && !isDirectory.boolValue && FileManager.default.isExecutableFile(atPath: path)
      }
  }

  private func run(_ executable: String, _ arguments: [String], input: Data? = nil) throws
    -> CommandExecutionResult
  {
    var childEnvironment = CommandExecution.minimalEnvironment()
    childEnvironment["HOME"] = home
    // Commands installed through Node need the `node` beside them.
    childEnvironment["PATH"] =
      (executable as NSString).deletingLastPathComponent + ":" + childEnvironment["PATH"]!
    childEnvironment["DISABLE_AUTOUPDATER"] = "1"
    for (name, value) in environment
    where ["CLAUDE_CONFIG_DIR", "CODEX_HOME"].contains(name) || name.hasPrefix("SECRETBROKER_")
      || name.hasPrefix("KEYBROKER_")
    {
      childEnvironment[name] = value
    }
    return try ProcessGroupExecution.run(
      executable: executable, arguments: arguments, environment: childEnvironment,
      workingDirectory: home, captureLimit: 1_048_576, input: input,
      deadline: Date().addingTimeInterval(timeout), cancellation: CommandCancellation())
  }

  // MARK: - MCP handshake

  /// Starts the installed MCP program the way an agent does, then asks it for
  /// its tools and for the scope list. The scope list needs no approval and
  /// shows whether the program reaches the service; its content is discarded.
  public func checkServer() -> MCPServerCheck {
    guard isServerInstalled else { return .failed(.missing) }
    let input = """
      {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",\
      "capabilities":{},"clientInfo":{"name":"secretbroker-app","version":"\(Contract.version)"}}}
      {"jsonrpc":"2.0","method":"notifications/initialized"}
      {"jsonrpc":"2.0","id":2,"method":"tools/list"}
      {"jsonrpc":"2.0","id":3,"method":"tools/call","params":\
      {"name":"sb_list_scopes","arguments":{}}}

      """
    guard let result = try? run(mcpPath, [], input: Data(input.utf8)) else {
      return .failed(.couldNotStart)
    }
    guard !result.timedOut else { return .failed(.timedOut) }

    var replies: [Int: [String: Any]] = [:]
    for line in result.stdout.split(separator: UInt8(ascii: "\n")) {
      guard let reply = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
        let id = reply["id"] as? Int
      else { continue }
      replies[id] = reply["result"] as? [String: Any]
    }
    guard let server = replies[1]?["serverInfo"] as? [String: Any],
      server["name"] as? String == Self.serverName,
      let tools = replies[2]?["tools"] as? [Any], !tools.isEmpty,
      let scopes = replies[3]
    else { return .failed(.unexpectedReply) }
    return scopes["isError"] as? Bool == true
      ? .serviceUnavailable : .ready(toolCount: tools.count)
  }
}
