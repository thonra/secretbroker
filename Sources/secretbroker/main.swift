import Foundation
import SecretBrokerCore

// MARK: - argument helpers

func die(_ msg: String, code: Int32 = 17) -> Never {
  FileHandle.standardError.write(Data("secretbroker: \(msg)\n".utf8))
  exit(code)
}

func popValue(_ name: String, _ args: inout [String]) -> String? {
  guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
  let v = args[i + 1]
  args.removeSubrange(i...(i + 1))
  return v
}

func popBool(_ name: String, _ args: inout [String]) -> Bool {
  guard let i = args.firstIndex(of: name) else { return false }
  args.remove(at: i)
  return true
}

/// Collect every occurrence of a repeatable flag, splitting comma lists too.
/// `--scope a,b --scope c` → ["a","b","c"].
func popAllValues(_ name: String, _ args: inout [String]) -> [String] {
  var out: [String] = []
  while let v = popValue(name, &args) {
    out += v.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
  }
  return out.filter { !$0.isEmpty }
}

/// Collect repeated flags while preserving each value verbatim. Used for
/// human-entered provider command lines, where spaces and commas are argv text.
func popRepeatedValues(_ name: String, _ args: inout [String]) -> [String] {
  var values: [String] = []
  while let value = popValue(name, &args) { values.append(value) }
  return values
}

/// Keep old automation working while removing credential type from the public
/// UX. The daemon also normalizes these spellings at its protocol boundary.
func normalizedLegacyCredentialType(_ value: String?) -> String? {
  guard let value else { return nil }
  guard ["token", "api-key", "secret"].contains(value) else {
    die("--type is no longer needed; configure --env-name or --header instead")
  }
  return CredentialType.token.rawValue
}

func credentialTypeLabel(_ type: CredentialType) -> String {
  type == .cookieSet ? "cookies" : "secret"
}

let prettyEncoder: JSONEncoder = {
  let e = JSONEncoder()
  e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
  e.dateEncodingStrategy = .iso8601
  return e
}()

func emitJSON<T: Encodable>(_ v: T) {
  if let d = try? prettyEncoder.encode(v), let s = String(data: d, encoding: .utf8) {
    print(s)
  }
}

func iso(_ d: Date) -> String { ISO8601DateFormatter().string(from: d) }

func printKBError(_ e: SBError, json: Bool) {
  if json {
    var err: [String: Any] = ["code": e.code.rawValue, "message": e.message]
    if let detail = e.detail, !detail.isEmpty { err["detail"] = detail }
    if let d = try? JSONSerialization.data(withJSONObject: ["error": err], options: [.sortedKeys]),
      let s = String(data: d, encoding: .utf8)
    {
      print(s)
    }
  } else {
    var line = "secretbroker: [\(e.code.rawValue)] \(e.message)"
    if let path = e.detail?["path"] { line += " (\(path))" }
    FileHandle.standardError.write(Data((line + "\n").utf8))
  }
}

// MARK: - output

func printResponse(_ resp: RPCResponse, json: Bool) -> Int32 {
  if !resp.ok {
    let e = resp.error ?? SBError(.internal, "unknown error")
    printKBError(e, json: json)
    return e.code.exitCode
  }
  if json {
    emitJSON(resp)
    return 0
  }

  if let s = resp.status {
    print("server:       \(s.server)")
    print("contract:     \(s.contract)")
    print("vault:        \(s.vaultState)")
    print("credentials:  \(s.credentialCount)")
    print("active grants:\(s.activeGrants)")
    print("acquisitions: \(s.activeAcquisitions ?? 0)")
    for notice in s.auditNotices ?? [] { print("WARNING: \(notice)") }
  }
  if let sc = resp.scopes {
    if sc.isEmpty { print("(no scopes)") }
    for i in sc {
      let flags = (i.sensitive ? " sensitive" : "") + (i.expired ? " EXPIRED" : "")
      print("\(i.scope)\t[\(credentialTypeLabel(i.type))]\(flags)")
    }
  }
  if let creds = resp.credentials {
    if creds.isEmpty { print("(no credentials)") }
    for c in creds {
      print(
        "\(c.id)  \(c.name)  [\(credentialTypeLabel(c.type))]  \(c.scopes.joined(separator: ","))  \(c.maskedPreview)"
      )
    }
  }
  if let events = resp.audit {
    if events.isEmpty { print("(no audit events)") }
    for e in events {
      let name = ActivityText.reportedName(e.client) ?? e.client.declaredLabel ?? "?"
      let line = "\(iso(e.ts))  \(e.decision)/\(e.result)  \(e.mode)  \(e.scope)  by \(name)"
      print(sanitizedDisplay(line))
    }
  }
  if let pol = resp.policies {
    if pol.isEmpty { print("(no policies)") }
    for p in pol {
      let replaced = p.replacedMode.map { " (was \($0.rawValue))" } ?? ""
      print("\(p.scope) [\(p.clientLabel)] = \(p.mode.rawValue)\(replaced)")
    }
    let replaced = pol.compactMap(\.replacedMode)
    if !replaced.isEmpty {
      print(
        "NOTE: \(replaced.count) \(replaced.count == 1 ? "policy asks" : "policies ask") every "
          + "time, because the earlier mode is no longer available. "
          + (replaced.contains(.auto) ? "'auto' already asked every time. " : "")
          + "Set the policy again for the same scope and --client, with "
          + PolicyMode.replacementAdvice)
    }
  }
  if let id = resp.identity {
    print("uid=\(id.uid) pid=\(id.pid) label=\(id.declaredLabel ?? "-") sig=\(id.codeSignature)")
  }
  if let sf = resp.stateFile { print(sf.path) }  // path only, per contract §5.2
  if let raw = resp.rawValue { print(raw) }
  if let ep = resp.proxyEndpoint {
    let token = resp.proxyToken ?? ""
    print("endpoint: \(ep)")
    print("token:    \(token)")
    if let g = resp.grant { print("expires:  \(iso(g.expiresAt))   uses: \(g.usesRemaining)") }
    print("example:  curl -H 'X-SecretBroker-Token: \(token)' \(ep)/")
    if let g = resp.grant {
      print("grant ID: \(g.grantID)")
      print("release:  secretbroker release --grant \(g.grantID)")
    }
  }
  if let m = resp.message { print(m) }
  return 0
}

func sendAndPrint(_ req: RPCRequest, json: Bool, label: String?) -> Never {
  do {
    let resp = try CLIClient.send(req, clientLabel: label)
    exit(printResponse(resp, json: json))
  } catch let e as SBError {
    printKBError(e, json: json)
    exit(e.code.exitCode)
  } catch {
    FileHandle.standardError.write(Data("secretbroker: \(error)\n".utf8))
    exit(20)
  }
}

// MARK: - exec (mode B: run a child with injected credentials)

func runExec(_ args: inout [String]) -> Never {
  guard let dd = args.firstIndex(of: "--") else {
    die(
      "usage: secretbroker exec --scope <s> [--account <n>] [--env NAME] [--ttl <d>] [--as <label>] -- <cmd> [args...]\n"
        + "   or: secretbroker exec --credential <s> --env NAME --credential <s2> --env NAME2 ... -- <cmd> [args...]"
    )
  }
  var left = Array(args[..<dd])
  let command = Array(args[(dd + 1)...])
  guard !command.isEmpty else { die("no command after --") }

  let json = popBool("--json", &left)
  let label = popValue("--as", &left)
  let ttl = popValue("--ttl", &left)
  var req = RPCRequest(op: "exec")
  if left.contains("--credential") || left.filter({ $0 == "--scope" }).count > 1 {
    let credentials = credentialOptions(left)
    if credentials.count == 1 {
      req.scope = credentials[0].scope
      req.account = credentials[0].account
      req.envNames = credentials[0].envNames
    } else {
      req.credentials = credentials
    }
  } else {
    req.account = popValue("--account", &left)
    let envNames = popAllValues("--env", &left)
    guard let scope = popValue("--scope", &left) else { die("--scope required") }
    req.scope = scope
    if !envNames.isEmpty { req.envNames = envNames }
  }

  var activeGrantID: String?
  do {
    let environment = ProcessInfo.processInfo.environment
    let target = try CommandTarget.resolve(command: command, environment: environment)
    req.ttl = ttl
    req.clientLabel = label
    req.command = command
    req.commandTarget = target
    let resp = try CLIClient.send(req, clientLabel: label)
    guard resp.ok else { exit(printResponse(resp, json: json)) }
    activeGrantID = resp.grant?.grantID

    let launch = try target.launch(
      arguments: (resp.injectArgs ?? []) + command.dropFirst())
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: launch.executable)
    proc.arguments = launch.arguments
    proc.currentDirectoryURL = URL(fileURLWithPath: target.workingDirectory)
    proc.environment = CommandTarget.childEnvironment(
      environment, adding: resp.injectEnv ?? [:])

    try target.requireUnchanged(command: command, environment: environment)
    try proc.run()
    proc.waitUntilExit()

    releaseGrant(activeGrantID, label: label)
    exit(proc.terminationStatus)
  } catch let e as SBError {
    releaseGrant(activeGrantID, label: label)
    printKBError(e, json: false)
    exit(e.code.exitCode)
  } catch {
    releaseGrant(activeGrantID, label: label)
    FileHandle.standardError.write(Data("secretbroker: \(error)\n".utf8))
    exit(20)
  }
}

/// Each `--credential` starts a credential. The `--account` and `--env` after it
/// belong to it, so nothing here may be guessed or ignored.
///
/// This is not a repeated `--scope`: versions without this feature use only the
/// first scope and give its value to every `--env`. They refuse `--credential`.
func credentialOptions(_ options: [String]) -> [CredentialRequest] {
  var credentials: [CredentialRequest] = []
  var index = 0
  while index < options.count {
    let option = options[index]
    guard option != "--scope" else {
      die(
        "--scope names a single credential; for several, use --credential <scope> for each, "
          + "followed by its --account and --env. The command was not run.")
    }
    guard ["--credential", "--account", "--env"].contains(option) else {
      die("unexpected argument '\(sanitizedDisplay(option))' for a command with --credential")
    }
    guard index + 1 < options.count else { die("\(option) needs a value") }
    let value = options[index + 1]
    index += 2
    if option == "--credential" {
      credentials.append(CredentialRequest(scope: value))
      continue
    }
    guard let last = credentials.indices.last else {
      die("\(option) must follow the --credential it belongs to")
    }
    if option == "--account" {
      guard credentials[last].account == nil else {
        die("--account is given twice for \(sanitizedDisplay(credentials[last].scope))")
      }
      credentials[last].account = value
    } else {
      let names = value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
      credentials[last].envNames = (credentials[last].envNames ?? []) + names.filter { !$0.isEmpty }
    }
  }
  return credentials
}

func releaseGrant(_ grantID: String?, label: String?) {
  guard let grantID else { return }
  var request = RPCRequest(op: "release")
  request.grantID = grantID
  _ = try? CLIClient.send(request, clientLabel: label)
}

// MARK: - git (token via GIT_ASKPASS)

func runGit(scope: String, account: String?, label: String?, gitArgs: [String]) -> Never {
  var activeGrantID: String?
  do {
    let git = try GitCommand(arguments: gitArgs, scope: scope)
    let context = try git.context()
    var req = RPCRequest(op: "exec")
    req.scope = scope
    req.clientLabel = label
    req.account = account
    req.command = ["git"] + gitArgs
    req.commandContext = context
    req.commandTarget = git.target
    let resp = try CLIClient.send(req, clientLabel: label)
    guard resp.ok else { exit(printResponse(resp, json: false)) }
    activeGrantID = resp.grant?.grantID
    guard
      let token = resp.injectEnv?["SECRETBROKER_TOKEN"] ?? resp.injectEnv?["KEYBROKER_TOKEN"],
      !token.isEmpty
    else {
      releaseGrant(activeGrantID, label: label)
      die(
        "scope '\(scope)' has no Secret credential (add one with `secretbroker add`)",
        code: 12)
    }
    // The prompt can stay open for a while. Run only what the user reviewed.
    guard try git.context() == context else {
      throw SBError(.approvalDenied, "the repository settings or hooks changed during approval")
    }
    let dir = "\(NSTemporaryDirectory())sbgit-\(UUID().uuidString)"
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let proc = try git.process(
      extraEnvironment: git.askpassEnvironment(directory: dir, token: token))
    try git.target.requireUnchanged(command: req.command ?? [], environment: git.environment)
    try proc.run()
    proc.waitUntilExit()
    try? FileManager.default.removeItem(atPath: dir)  // exit() skips the deferred removal
    releaseGrant(activeGrantID, label: label)
    exit(proc.terminationStatus)
  } catch let e as SBError {
    releaseGrant(activeGrantID, label: label)
    printKBError(e, json: false)
    exit(e.code.exitCode)
  } catch {
    releaseGrant(activeGrantID, label: label)
    FileHandle.standardError.write(Data("secretbroker: \(error)\n".utf8))
    exit(20)
  }
}

func printUsage() {
  print(
    """
    secretbroker — credential broker CLI (contract v\(Contract.version))

    Credential use:
      exec   --scope <s> [--ttl <d>] [--as <l>] [--env NAME] -- <cmd>   run cmd with injected creds
             (--env NAME injects the secret under that name, e.g. --env OPENAI_API_KEY)
             (for several secrets after one approval, replace --scope with one --credential for
              each, followed by its --account and --env:
              --credential api.github.com --env GH_TOKEN --credential registry.npmjs.org --env NPM_TOKEN)
             (bare curl gets automatic auth only from Cookie credentials; use grant for headers)
      state  --scope <s> [--format playwright|netscape|header] [--ttl <d>]   write material file, print path
      grant  --scope <s> [--ttl <d>] [--max-uses N]        mint a proxy endpoint + token (mode A)
      release --grant <id>                                revoke one grant by ID
      git    --scope <host> [--account <n>] -- <git args>  run git with a secret via GIT_ASKPASS
             (clone, fetch, pull, push, ls-remote, remote, submodule update, lfs;
              only common options are accepted; -c and options that start programs are refused)
             (exec/state/grant/get/git all take --account <name> to pick among same-domain credentials)
      get    --scope <s> --raw                             print plaintext (gated; disabled by default)

    Discovery:
      scopes                    list requestable scopes
      whoami                    show detected client identity
      status                    daemon + vault status

    Management:
      import --scope <s> [--browser chrome|chromium|brave|edge|vivaldi|arc] [--profile Default] [--name <n>] [--snapshot]
             (default: live link — cookies re-read fresh each request; --snapshot freezes them)
      request-scope --scope <s> [--browser ...] [--profile Default] [--as <l>]
             agent-initiated import: authenticates you, shows which cookies, then imports live
      add    --name <n> [--scope <s> ...] [--env-name NAME] [--header H]
             (--scope repeatable / comma-list for multi-domain secrets;
              --env-name = default env var for exec; --header = proxy header, e.g. X-API-Key)
      provider add --name <n> --scope <s> --credential <command>
                   [--env-name NAME] [--header H]
                   [--sign-in <command> ...] [--parse <command>]
                   [--cwd <absolute-path>] [--timeout <d>]
             add an approved on-demand secret provider; commands are parsed to argv,
             not implicitly executed through a shell. Legacy --interactive/--capture aliases remain accepted
      scope  add|rm <credential_id> <domain> [domain...]   add/remove scopes on a credential
      list                      list credential sets (masked)
      rm <cred_id>              delete a credential
      policy set <scope> [--client <l>] --mode each-time|window [--window <d>]
                  window: reuse an approval for that time, for example --window 5m
      policy rm <scope> [--client <l>]
      policy list
      audit  [--since <d>] [--verify]     (--verify recomputes the tamper-evident hash chain)
      panic                     revoke all grants + shred material

    global: --json   machine output
    """)
}

// MARK: - dispatch

var argv = Array(CommandLine.arguments.dropFirst())
guard let command = argv.first else {
  printUsage()
  exit(0)
}
argv.removeFirst()

switch command {
case "-h", "--help", "help":
  printUsage()
  exit(0)

case "status", "scopes", "whoami", "list", "panic":
  let json = popBool("--json", &argv)
  sendAndPrint(RPCRequest(op: command), json: json, label: nil)

case "audit":
  let json = popBool("--json", &argv)
  let verify = popBool("--verify", &argv)
  let since = popValue("--since", &argv)
  var req = RPCRequest(op: "audit")
  req.since = since
  if verify {
    req.verify = true
    sendAndPrint(req, json: json, label: nil)
  }
  do {
    exit(printResponse(try CLIClient.readAudit(req, json: json), json: json))
  } catch let e as SBError {
    printKBError(e, json: json)
    exit(e.code.exitCode)
  } catch {
    die("\(error)")
  }

case "request-scope":
  let json = popBool("--json", &argv)
  let label = popValue("--as", &argv)
  let browser = popValue("--browser", &argv)
  let profile = popValue("--profile", &argv)
  let name = popValue("--name", &argv)
  guard let scope = popValue("--scope", &argv) else { die("--scope required") }
  var req = RPCRequest(op: "request_scope")
  req.scope = scope
  req.browser = browser
  req.profile = profile
  req.name = name
  req.clientLabel = label
  sendAndPrint(req, json: json, label: label)

case "import", "import-chrome":
  let json = popBool("--json", &argv)
  let snapshot = popBool("--snapshot", &argv)
  let browser = popValue("--browser", &argv) ?? "chrome"
  let profile = popValue("--profile", &argv)
  let name = popValue("--name", &argv)
  guard let scope = popValue("--scope", &argv) else { die("--scope required") }
  var req = RPCRequest(op: "import_chrome")
  req.scope = scope
  req.profile = profile
  req.name = name
  req.browser = browser
  if snapshot { req.snapshot = true }
  sendAndPrint(req, json: json, label: nil)

case "add":
  let json = popBool("--json", &argv)
  let type = normalizedLegacyCredentialType(popValue("--type", &argv))
  let envNames = popAllValues("--env-name", &argv)
  let header = popValue("--header", &argv)
  let scopes = popAllValues("--scope", &argv)
  guard let name = popValue("--name", &argv) else { die("--name required") }
  FileHandle.standardError.write(Data("Value: ".utf8))
  let value = Swift.readLine() ?? ""
  var req = RPCRequest(op: "add")
  req.name = name
  req.type = type
  req.value = value
  if !scopes.isEmpty { req.scopes = scopes }
  if !envNames.isEmpty { req.envNames = envNames }
  req.header = header
  sendAndPrint(req, json: json, label: nil)

case "provider":
  guard let sub = argv.first, sub == "add" else {
    die("usage: secretbroker provider add --name <n> --scope <s> --credential <command>")
  }
  argv.removeFirst()
  let json = popBool("--json", &argv)
  let type = normalizedLegacyCredentialType(popValue("--type", &argv))
  let envNames = popAllValues("--env-name", &argv)
  let header = popValue("--header", &argv)
  let scopes = popAllValues("--scope", &argv)
  let signInText = popRepeatedValues("--sign-in", &argv)
  let legacyInteractiveText = popRepeatedValues("--interactive", &argv)
  let credentialText = popValue("--credential", &argv)
  let legacyCaptureText = popValue("--capture", &argv)
  let parseText = popValue("--parse", &argv)
  let cwd = popValue("--cwd", &argv)
  let timeoutText = popValue("--timeout", &argv)
  guard let name = popValue("--name", &argv) else { die("--name required") }
  do {
    guard signInText.isEmpty || legacyInteractiveText.isEmpty else {
      throw SBError(.invalidArgs, "do not mix --sign-in with legacy --interactive")
    }
    guard credentialText == nil || legacyCaptureText == nil else {
      throw SBError(.invalidArgs, "do not pass both --credential and legacy --capture")
    }
    guard let credentialText = credentialText ?? legacyCaptureText else {
      throw SBError(.invalidArgs, "--credential is required")
    }
    let capture = try commandStep(from: credentialText)
    let interactive = try (signInText.isEmpty ? legacyInteractiveText : signInText)
      .map(commandStep)
    let parse = try parseText.map(commandStep)
    let timeout: Int
    if let timeoutText {
      guard let parsed = parseDuration(timeoutText) else {
        throw SBError(.invalidArgs, "invalid provider timeout")
      }
      timeout = parsed
    } else {
      timeout = Contract.acquisitionTimeoutSecs
    }
    var req = RPCRequest(op: "add_command")
    req.name = name
    req.type = type
    req.scopes = scopes
    if !envNames.isEmpty { req.envNames = envNames }
    req.header = header
    req.commandSource = CommandCredentialSource(
      capture: capture, interactive: interactive,
      parse: parse,
      workingDirectory: cwd, timeoutSeconds: timeout)
    sendAndPrint(req, json: json, label: nil)
  } catch let error as SBError {
    printKBError(error, json: json)
    exit(error.code.exitCode)
  } catch {
    die("invalid provider recipe")
  }

case "provider-session":
  guard let id = popValue("--id", &argv),
    let challenge = popValue("--challenge", &argv)
  else { die("provider session id and challenge required") }
  runProviderSession(acquisitionID: id, challenge: challenge)

case "scope":
  guard let sub = argv.first, sub == "add" || sub == "rm" else {
    die("usage: secretbroker scope add|rm <credential_id> <domain> [domain...]")
  }
  argv.removeFirst()
  let json = popBool("--json", &argv)
  let positional = argv.filter { !$0.hasPrefix("-") }
  guard positional.count >= 2 else {
    die("usage: secretbroker scope add|rm <credential_id> <domain> [domain...]")
  }
  var req = RPCRequest(op: sub == "rm" ? "scope_rm" : "scope_add")
  req.credentialSetID = positional[0]
  req.scopes = Array(positional.dropFirst())
  sendAndPrint(req, json: json, label: nil)

case "policy":
  guard let sub = argv.first else { die("usage: secretbroker policy set|rm|list") }
  argv.removeFirst()
  switch sub {
  case "list":
    let json = popBool("--json", &argv)
    sendAndPrint(RPCRequest(op: "policy_list"), json: json, label: nil)
  case "set":
    let json = popBool("--json", &argv)
    let client = popValue("--client", &argv)
    let mode = popValue("--mode", &argv)
    let window = popValue("--window", &argv)
    guard let scope = argv.first(where: { !$0.hasPrefix("-") }) else {
      die("usage: secretbroker policy set <scope> --mode <m>")
    }
    if let mode {
      do {
        _ = try PolicyMode(setting: mode)
      } catch let error as SBError {
        printKBError(error, json: json)
        exit(error.code.exitCode)
      }
    }
    var req = RPCRequest(op: "policy_set")
    req.scope = scope
    req.policyClient = client
    req.policyMode = mode
    req.window = window
    sendAndPrint(req, json: json, label: nil)
  case "rm":
    let json = popBool("--json", &argv)
    let client = popValue("--client", &argv)
    guard let scope = argv.first(where: { !$0.hasPrefix("-") }) else {
      die("usage: secretbroker policy rm <scope> [--client <l>]")
    }
    var req = RPCRequest(op: "policy_rm")
    req.scope = scope
    req.policyClient = client
    sendAndPrint(req, json: json, label: nil)
  default:
    die("usage: secretbroker policy set|rm|list")
  }

case "state":
  let json = popBool("--json", &argv)
  let label = popValue("--as", &argv)
  let format = popValue("--format", &argv)
  let ttl = popValue("--ttl", &argv)
  let account = popValue("--account", &argv)
  guard let scope = popValue("--scope", &argv) else { die("--scope required") }
  var req = RPCRequest(op: "state")
  req.scope = scope
  req.format = format
  req.ttl = ttl
  req.clientLabel = label
  req.account = account
  sendAndPrint(req, json: json, label: label)

case "get":
  let json = popBool("--json", &argv)
  let raw = popBool("--raw", &argv)
  let label = popValue("--as", &argv)
  let account = popValue("--account", &argv)
  guard let scope = popValue("--scope", &argv) else { die("--scope required") }
  var req = RPCRequest(op: "get")
  req.scope = scope
  req.raw = raw
  req.clientLabel = label
  req.account = account
  sendAndPrint(req, json: json, label: label)

case "grant":
  let json = popBool("--json", &argv)
  let label = popValue("--as", &argv)
  let ttl = popValue("--ttl", &argv)
  let account = popValue("--account", &argv)
  let maxUses = popValue("--max-uses", &argv)
  guard let scope = popValue("--scope", &argv) else { die("--scope required") }
  var req = RPCRequest(op: "grant")
  req.scope = scope
  req.ttl = ttl
  req.clientLabel = label
  req.account = account
  if let mu = maxUses, let n = Int(mu) { req.maxUses = n }
  sendAndPrint(req, json: json, label: label)

case "reveal":
  let json = popBool("--json", &argv)
  let label = popValue("--as", &argv)
  guard let id = popValue("--id", &argv) else { die("--id <credential_id> required") }
  var req = RPCRequest(op: "reveal")
  req.credentialSetID = id
  sendAndPrint(req, json: json, label: label)

case "rm":
  let json = popBool("--json", &argv)
  guard let id = popValue("--id", &argv) ?? argv.first(where: { !$0.hasPrefix("-") }) else {
    die("usage: secretbroker rm <credential_id>")
  }
  var req = RPCRequest(op: "rm")
  req.credentialSetID = id
  sendAndPrint(req, json: json, label: nil)

case "release":
  if argv == ["--help"] || argv == ["-h"] {
    print("secretbroker release --grant <id> [--json]")
    print("Use the grant ID shown by grant or the grant.grantID field in JSON output.")
    exit(0)
  }
  let json = popBool("--json", &argv)
  guard let gid = popValue("--grant", &argv) else { die("--grant <id> required") }
  var req = RPCRequest(op: "release")
  req.grantID = gid
  sendAndPrint(req, json: json, label: nil)

case "exec":
  runExec(&argv)

case "git-askpass":
  GitCommand.runAskpass(prompt: argv.first)

case "git":
  guard let dd = argv.firstIndex(of: "--") else {
    die("usage: secretbroker git --scope <host> [--as <l>] [--account <n>] -- <git args>")
  }
  var left = Array(argv[..<dd])
  let gitArgs = Array(argv[(dd + 1)...])
  guard !gitArgs.isEmpty else { die("no git args after --") }
  let label = popValue("--as", &left)
  let account = popValue("--account", &left)
  guard let scope = popValue("--scope", &left) else { die("--scope required") }
  runGit(scope: scope, account: account, label: label, gitArgs: gitArgs)

default:
  die("unknown command '\(command)' (try: secretbroker help)")
}
