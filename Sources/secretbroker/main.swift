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
  }
  if let sc = resp.scopes {
    if sc.isEmpty { print("(no scopes)") }
    for i in sc {
      let flags = (i.sensitive ? " sensitive" : "") + (i.expired ? " EXPIRED" : "")
      print("\(i.scope)\t[\(i.type.rawValue)]\(flags)")
    }
  }
  if let creds = resp.credentials {
    if creds.isEmpty { print("(no credentials)") }
    for c in creds {
      print(
        "\(c.id)  \(c.name)  [\(c.type.rawValue)]  \(c.scopes.joined(separator: ","))  \(c.maskedPreview)"
      )
    }
  }
  if let events = resp.audit {
    if events.isEmpty { print("(no audit events)") }
    for e in events {
      print(
        "\(iso(e.ts))  \(e.decision)/\(e.result)  \(e.mode)  \(e.scope)  by \(e.client.declaredLabel ?? "?")"
      )
    }
  }
  if let pol = resp.policies {
    if pol.isEmpty { print("(no policies)") }
    for p in pol { print("\(p.scope) [\(p.clientLabel)] = \(p.mode.rawValue)") }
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
    die("usage: secretbroker exec --scope <s> [--ttl <d>] [--as <label>] -- <cmd> [args...]")
  }
  var left = Array(args[..<dd])
  let command = Array(args[(dd + 1)...])
  guard !command.isEmpty else { die("no command after --") }

  let json = popBool("--json", &left)
  let label = popValue("--as", &left)
  let ttl = popValue("--ttl", &left)
  let account = popValue("--account", &left)
  let envNames = popAllValues("--env", &left)
  guard let scope = popValue("--scope", &left) else { die("--scope required") }

  var req = RPCRequest(op: "exec")
  req.scope = scope
  req.ttl = ttl
  req.clientLabel = label
  req.command = command
  req.account = account
  if !envNames.isEmpty { req.envNames = envNames }

  var activeGrantID: String?
  do {
    let resp = try CLIClient.send(req, clientLabel: label)
    guard resp.ok else { exit(printResponse(resp, json: json)) }
    activeGrantID = resp.grant?.grantID

    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    var finalArgs = [command[0]]
    if let inj = resp.injectArgs { finalArgs += inj }
    finalArgs += Array(command.dropFirst())
    proc.arguments = finalArgs
    var env = ProcessInfo.processInfo.environment
    for (k, v) in resp.injectEnv ?? [:] { env[k] = v }
    proc.environment = env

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

func releaseGrant(_ grantID: String?, label: String?) {
  guard let grantID else { return }
  var request = RPCRequest(op: "release")
  request.grantID = grantID
  _ = try? CLIClient.send(request, clientLabel: label)
}

// MARK: - git (token via GIT_ASKPASS)

func runGit(scope: String, account: String?, label: String?, gitArgs: [String]) -> Never {
  var req = RPCRequest(op: "exec")
  req.scope = scope
  req.clientLabel = label
  req.account = account
  req.command = ["git"]  // just to provision a token for this scope
  var activeGrantID: String?
  do {
    let resp = try CLIClient.send(req, clientLabel: label)
    guard resp.ok else { exit(printResponse(resp, json: false)) }
    activeGrantID = resp.grant?.grantID
    guard
      let token = resp.injectEnv?["SECRETBROKER_TOKEN"] ?? resp.injectEnv?["KEYBROKER_TOKEN"],
      !token.isEmpty
    else {
      die(
        "scope '\(scope)' has no token credential (git needs a token; add one with `secretbroker add`)",
        code: 12)
    }
    // Temp askpass that echoes $SECRETBROKER_TOKEN from the environment (the
    // script holds no secret; the token lives only in this process tree's env).
    let dir = "\(NSTemporaryDirectory())sbgit-\(UUID().uuidString)"
    try FileManager.default.createDirectory(
      atPath: dir,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    let askpass = "\(dir)/askpass.sh"
    try "#!/bin/sh\nprintf '%s' \"$SECRETBROKER_TOKEN\"\n".write(
      toFile: askpass,
      atomically: true,
      encoding: .utf8
    )
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: askpass)
    defer { try? FileManager.default.removeItem(atPath: dir) }

    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    proc.arguments =
      ["git", "-c", "credential.username=x-access-token", "-c", "credential.helper="] + gitArgs
    var env = ProcessInfo.processInfo.environment
    env["SECRETBROKER_TOKEN"] = token
    env["KEYBROKER_TOKEN"] = token
    env["GIT_ASKPASS"] = askpass
    env["GIT_TERMINAL_PROMPT"] = "0"
    proc.environment = env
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

func printUsage() {
  print(
    """
    secretbroker — credential broker CLI (contract v\(Contract.version))

    Credential use:
      exec   --scope <s> [--ttl <d>] [--as <l>] [--env NAME] -- <cmd>   run cmd with injected creds
             (--env NAME injects the token as that env var, e.g. --env OPENAI_API_KEY)
      state  --scope <s> [--format playwright|netscape|header] [--ttl <d>]   write material file, print path
      grant  --scope <s> [--ttl <d>] [--max-uses N]        mint a proxy endpoint + token (mode A)
      git    --scope <host> [--account <n>] -- <git args>  run git with a token via GIT_ASKPASS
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
             agent-initiated import: prompts you (Touch ID), shows which cookies, then imports live
      add    --name <n> [--type token|api-key] [--scope <s> ...] [--env-name NAME] [--header H]
             (--scope repeatable / comma-list for multi-domain tokens;
              --env-name = default env var for exec; --header = proxy header, e.g. X-API-Key)
      scope  add|rm <credential_id> <domain> [domain...]   add/remove scopes on a credential
      list                      list credential sets (masked)
      reveal --id <cred_id>     print a credential's plaintext (signed app / dev only)
      rm <cred_id>              delete a credential
      policy set <scope> [--client <l>] --mode each-time|session|window|auto [--window <d>]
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
  if verify { req.verify = true }
  sendAndPrint(req, json: json, label: nil)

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
  let type = popValue("--type", &argv)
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
  guard let sub = argv.first else { die("usage: secretbroker policy set|list") }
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
  let json = popBool("--json", &argv)
  guard let gid = popValue("--grant", &argv) else { die("--grant <id> required") }
  var req = RPCRequest(op: "release")
  req.grantID = gid
  sendAndPrint(req, json: json, label: nil)

case "exec":
  runExec(&argv)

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
