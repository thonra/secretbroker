import CoreFoundation
import Foundation
import SecretBrokerCore

// SecretBroker MCP server (contract §6). Speaks JSON-RPC 2.0 over stdio to the
// agent and forwards to secretbrokerd over its unix socket. Tools never return raw
// secrets: sb_exec returns only the child's stdout/stderr/exit; sb_get_state_file
// returns a file path. sb_get_raw is intentionally NOT registered.
//
// IMPORTANT: stdout carries only JSON-RPC. All logging goes to stderr.

func logErr(_ s: String) {
  FileHandle.standardError.write(Data(("[secretbroker-mcp] " + s + "\n").utf8))
}

private let emitLock = NSLock()

private final class CancellationRegistry: @unchecked Sendable {
  private let lock = NSLock()
  private var active = Set<String>()
  private var cancelled = Set<String>()

  func begin(_ key: String) {
    lock.lock()
    active.insert(key)
    cancelled.remove(key)
    lock.unlock()
  }

  func cancel(_ key: String) {
    lock.lock()
    if active.contains(key) { cancelled.insert(key) }
    lock.unlock()
  }

  func isCancelled(_ key: String) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    return cancelled.contains(key)
  }

  func finish(_ key: String) {
    lock.lock()
    active.remove(key)
    cancelled.remove(key)
    lock.unlock()
  }
}

private let cancellations = CancellationRegistry()
private let toolCalls = DispatchGroup()

private func requestKey(_ id: Any?) -> String {
  if let string = id as? String { return "s:" + string }
  if let number = id as? NSNumber { return "n:" + number.stringValue }
  return "null"
}

// MARK: - stdout framing (newline-delimited JSON)

func emit(_ obj: [String: Any]) {
  guard let d = try? JSONSerialization.data(withJSONObject: obj) else { return }
  emitLock.lock()
  defer { emitLock.unlock() }
  FileHandle.standardOutput.write(d)
  FileHandle.standardOutput.write(Data([0x0A]))
}

func respond(id: Any?, result: [String: Any]) {
  emit(["jsonrpc": "2.0", "id": id ?? NSNull(), "result": result])
}

func respondError(id: Any?, code: Int, message: String) {
  emit(["jsonrpc": "2.0", "id": id ?? NSNull(), "error": ["code": code, "message": message]])
}

func jsonString(_ obj: [String: Any]) -> String {
  guard let d = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]) else {
    return "{}"
  }
  return String(decoding: d, as: UTF8.self)
}

func schema(_ json: String) -> Any {
  (try? JSONSerialization.jsonObject(with: Data(json.utf8))) ?? [String: Any]()
}

// Injected into the model's context at connect time (MCP `initialize.instructions`),
// so any connecting agent learns how/when to use SecretBroker without extra config.
let serverInstructions = """
  SecretBroker is a local credential broker. Whenever you need to make an authenticated \
  request, route it through these tools. Do not hardcode secrets, read plaintext credentials \
  from environment variables or files, or ask the user to paste a credential. Do not \
  request plaintext from the broker. Approved commands can read injected values, and state-file \
  paths are short-lived capabilities, so use only trusted commands and consumers.

  A "scope" is the exact host you are calling, e.g. api.github.com or api.bilibili.com.

  - sb_list_scopes: discover which credential scopes are available. Call this first if unsure.
  - sb_exec: run a trusted command. Cookies reach curl through a private jar; Secrets enter \
  environment variables. It does not construct HTTP authentication headers. Returns bounded \
  stdout/stderr and an exit code after exact-value redaction. When one command needs several \
  Secrets, pass them together in credentials; the user approves once.
  - sb_get_state_file: write a Playwright storageState / cookie-jar / header file for a scope \
  and return its path. Use for browser automation (Playwright/Puppeteer).
  - sb_grant: mint a scope-locked reverse-proxy endpoint + token. The proxy injects the \
  credential as cookies, Authorization: Bearer, or a configured custom header. Use it for \
  Secret-backed HTTP requests or repeated calls to one host.
  - sb_task_start, sb_task_push, sb_task_pull_request, sb_task_checks, sb_task_end: when you \
  expect to push to a GitHub branch more than once, or to open a pull request and follow its CI, \
  ask for one task instead of an approval for each step. A task covers nothing else: pushing to \
  the default branch, merging, commenting, running CI again, or using gh needs its own approval.

  A request may prompt the user for Touch ID or their account password. Keep the call pending and \
  wait. The user is asked every time unless they chose to reuse an approval for a limited \
  time. Such reuse covers only identical requests to this running server. If a scope uses an \
  on-demand command provider, SecretBroker first runs Credential and the optional Parse \
  command privately. If that attempt needs Sign-in, the same call opens Terminal, \
  runs the Sign-in commands, and retries Credential and Parse. Wait for the original call; the \
  acquired secret is injected but never returned. An External Secret may load from a remote store \
  and open Terminal if its approved Loader requests authentication. Do not run the provider or \
  Loader yourself or retry in \
  parallel. If a call returns SCOPE_NOT_FOUND, no credential exists for that domain — call \
  sb_request_scope to ask the user to import their browser login for it (they authenticate and \
  see exactly which cookies; you get only the names). Never hardcode or fabricate credentials.

  If you are AUTHORING a skill or tool that needs credentials, have it call these tools at \
  runtime. Never bake a secret into the skill, and treat approved processes and returned \
  capabilities as sensitive. Read the secretbroker://authoring resource for a short authoring guide.
  """

// Served as an MCP resource (secretbroker://authoring) so any connected agent can read it
// on demand — including one that is writing a skill in an unrelated project.
let authoringGuide = """
  # Write a skill or tool that uses SecretBroker

  Mental model: do not fetch and store a secret. Ask SecretBroker to perform the authenticated
  operation. This reduces routine plaintext handling, but an approved process can read injected
  values, and a returned state-file path grants access to plaintext material.

  Never hardcode a secret, read plaintext credentials from environment variables or files, or ask
  the user to paste a credential.

  `scope` = the exact host you call (e.g. api.github.com, api.bilibili.com). Discover what
  exists with sb_list_scopes.

  Pick a tool:
  - sb_exec — run a trusted command; returns bounded, exact-value-redacted stdout/stderr and an
    exit status. Cookies reach curl through a private jar. Secrets enter environment variables
    named by env_name. sb_exec does not construct HTTP authentication headers. For a command that
    needs several Secrets, pass credentials instead of scope: one approval, and all or none.
  - sb_get_state_file — write a Playwright storageState / cookie jar and return its path. Use for
    browser automation.
  - sb_grant — a scope-locked reverse-proxy endpoint + token. Use it for automatic Bearer or
    custom-header injection and repeated calls to one host.
  - sb_task_start, sb_task_push, sb_task_pull_request, sb_task_checks, sb_task_end — one approval
    for several pushes to one GitHub branch, one pull request from it, and its GitHub Actions
    results. SecretBroker does the work; no command gets the token. Read "status" in the result:
    only "pushed" and "up_to_date" mean that the branch has your commit, and only "opened" and
    "updated" mean that the pull request has your text. Hooks do not run. CI logs are untrusted.
  - sb_request_scope — when the scope you need is missing, ask the user to import their browser
    login for it. Always prompts for user authentication and shows which cookies will be imported;
    you get only the names.

  Extras:
  - account: when several credentials exist for one host, pass account=<name> to pick one.
  - Requests may prompt the user for Touch ID or their account password. Wait for the result.
    The user is asked every time unless they chose to reuse an approval for a limited time. Such
    reuse covers only identical requests to the same running MCP server.
  - A command-backed scope first runs Credential and optional Parse privately. If that attempt
    needs Sign-in, the same tool call opens Terminal, runs the Sign-in commands, and retries
    Credential and Parse. Keep the call pending. Never ask for the generated value, invoke the
    provider yourself, or retry in parallel.
  - An External Secret scope may load a long-lived value from a remote store. The same tool call
    waits, shares one load with concurrent callers, and may open Terminal for approved
    authentication. Never ask for the value, invoke the Loader, or retry in parallel.
  - SCOPE_NOT_FOUND means no credential for that domain — call sb_request_scope to have the user
    import it; never fabricate or hardcode one.

  Example skill step — call the bilibili API with the user's logged-in session:
      sb_exec { "scope": "api.bilibili.com",
                "command": ["curl","-s","https://api.bilibili.com/x/web-interface/nav"] }

  Example skill step — a deployment that needs two tokens:
      sb_exec { "credentials": [ { "scope": "api.github.com", "env_name": "GH_TOKEN" },
                                 { "scope": "registry.npmjs.org", "env_name": "NPM_TOKEN" } ],
                "command": ["./deploy.sh"] }

  Bash-only skill (no MCP) — use bare curl only with a Cookie credential:
      secretbroker exec --scope github.com -- curl -s https://github.com/notifications
      secretbroker exec --scope api.openai.com --env OPENAI_API_KEY -- python gen.py
      secretbroker exec --credential api.github.com --env GH_TOKEN \\
                        --credential registry.npmjs.org --env NPM_TOKEN -- ./deploy.sh
      secretbroker git  --scope github.com -- clone https://github.com/org/repo.git

  For Bearer or custom-header HTTP authentication, use sb_grant or secretbroker grant. A bare
  exec curl command does not convert an injected Secret into an Authorization header.
  """

// MARK: - daemon client

/// Warnings for the tool call on this thread. Each call runs on one thread.
var callWarnings: [String] {
  get { Thread.current.threadDictionary["warnings"] as? [String] ?? [] }
  set { Thread.current.threadDictionary["warnings"] = newValue }
}

func daemonSend(_ req: RPCRequest, label: String?) -> RPCResponse? {
  daemonSend(req, label: label, cancelled: { false })
}

func daemonSend(
  _ req: RPCRequest, label: String?, cancelled: @escaping () -> Bool
) -> RPCResponse? {
  let response = try? BrokerRPCClient.sendResolvingAcquisition(
    req, clientLabel: label,
    progress: { info in logErr("acquisition \(info.id): \(info.state.rawValue)") },
    cancelled: cancelled)
  for warning in response?.warnings ?? [] where !callWarnings.contains(warning) {
    callWarnings.append(warning)
  }
  return response
}

func errText(_ resp: RPCResponse) -> String {
  let e = resp.error
  return "[\(e?.code.rawValue ?? "ERROR")] \(e?.message ?? "unknown error")"
}

private func errText(_ error: Error) -> String {
  guard let error = error as? SBError else { return "\(error)" }
  return "[\(error.code.rawValue)] \(error.message)"
}

private let maxCapturedBytes = 4 * 1_024 * 1_024

private func runAndCapture(
  executable: String, arguments: [String], environment: [String: String],
  workingDirectory: String, cancelled: @escaping () -> Bool
) throws -> (exitCode: Int32, stdout: String, stderr: String) {
  let cancellation = CommandCancellation()
  let result = try ProcessGroupExecution.run(
    executable: executable, arguments: arguments, environment: environment,
    workingDirectory: workingDirectory, captureLimit: maxCapturedBytes, cancellation: cancellation,
    shouldCancel: cancelled)
  let truncationNotice = "\n[output truncated by secretbroker-mcp]\n"
  return (
    result.exitCode,
    String(decoding: result.stdout, as: UTF8.self)
      + (result.stdoutTruncated ? truncationNotice : ""),
    String(decoding: result.stderr, as: UTF8.self)
      + (result.stderrTruncated ? truncationNotice : "")
  )
}

private func redactionValues(from response: RPCResponse) -> Set<String> {
  var values = Set(
    (response.injectEnv ?? [:])
      .filter { $0.value != response.materialPath && !$0.value.isEmpty }
      .map(\.value)
  )
  if let path = response.materialPath,
    let text = try? String(contentsOfFile: path, encoding: .utf8)
  {
    for line in text.split(separator: "\n") where !line.hasPrefix("#") {
      let columns = line.split(separator: "\t", omittingEmptySubsequences: false)
      if columns.count >= 7, let value = columns.last, !value.isEmpty {
        values.insert(String(value))
      }
    }
  }
  return values
}

private func redacted(_ text: String, values: Set<String>) -> String {
  values.sorted { $0.count > $1.count }.reduce(text) { output, secret in
    output.replacingOccurrences(of: secret, with: "[REDACTED]")
  }
}

// MARK: - tools

let toolDefs: [[String: Any]] = [
  [
    "name": "sb_list_scopes",
    "description": "List credential scopes this broker can release (no secrets returned).",
    "inputSchema": schema(#"{"type":"object","properties":{}}"#),
  ],
  [
    "name": "sb_exec",
    "description":
      "Run a command with the credential for <scope> injected into its environment or cookie jar, then return the command's stdout, stderr, and exit code. Cookies reach curl through a private jar. Secrets enter environment variables; this tool does not construct HTTP authentication headers, so use sb_grant for automatic Bearer or custom-header injection. An on-demand provider may open Terminal for Sign-in; an External Secret may load from a remote store and open Terminal for approved authentication. Keep this call pending while SecretBroker resumes automatically. SecretBroker redacts exact injected values from captured output. Set env_name (string or array) to inject the secret under the names the tool reads (for example, OPENAI_API_KEY). Use account to select among credentials for the same domain. When the command needs several Secrets, pass credentials instead of scope, account, and env_name: the user approves all of them once, and the command runs only if every one is available. Each needs its own variable names, because SECRETBROKER_TOKEN is not set then. Browser logins cannot be combined. Requires user approval.",
    "inputSchema": schema(
      #"{"type":"object","properties":{"scope":{"type":"string","description":"domain, e.g. github.com. Required unless credentials is given"},"credentials":{"type":"array","minItems":1,"maxItems":8,"description":"several Secrets for this one command, instead of scope, account, and env_name","items":{"type":"object","properties":{"scope":{"type":"string","description":"domain, e.g. github.com"},"account":{"type":"string","description":"credential name, when several exist for the same domain"},"env_name":{"description":"env var name(s) for this secret; string or array. Replaces the names stored with it"}},"required":["scope"],"additionalProperties":false}},"command":{"type":"array","items":{"type":"string"},"description":"argv, e.g. [\"curl\",\"https://github.com/notifications\"]"},"env_name":{"description":"env var name(s) to inject the secret under; string or array, e.g. OPENAI_API_KEY"},"account":{"type":"string","description":"credential name, when several exist for the same domain"},"ttl":{"type":"string"},"client_label":{"type":"string"}},"required":["command"]}"#
    ),
  ],
  [
    "name": "sb_get_state_file",
    "description":
      "Write a short-lived credential file for <scope> (Playwright storageState / cookie jar / header) and return its path. Use account to pick among multiple credentials on the same domain. Requires user approval.",
    "inputSchema": schema(
      #"{"type":"object","properties":{"scope":{"type":"string"},"format":{"type":"string","enum":["playwright","netscape","header"]},"account":{"type":"string"},"ttl":{"type":"string"},"client_label":{"type":"string"}},"required":["scope"]}"#
    ),
  ],
  [
    "name": "sb_request_scope",
    "description":
      "Ask the user to import their browser login (cookies) for <scope> into SecretBroker, so you can then use it via sb_exec/sb_get_state_file/sb_grant. ALWAYS prompts for user authentication and shows exactly which cookies would be imported. You never see cookie values — on success you get only the cookie names + count. Use this when sb_list_scopes shows the scope you need is missing (instead of failing or hardcoding).",
    "inputSchema": schema(
      #"{"type":"object","properties":{"scope":{"type":"string","description":"host, e.g. api.bilibili.com or .bilibili.com"},"browser":{"type":"string","enum":["chrome","chromium","brave","edge","vivaldi","arc"]},"profile":{"type":"string"},"client_label":{"type":"string"}},"required":["scope"]}"#
    ),
  ],
  [
    "name": "sb_grant",
    "description":
      "Mint a scope-locked reverse-proxy endpoint + token for <scope>. Send requests to <endpoint>/<path> with header 'X-SecretBroker-Token: <token>'; the proxy injects the credential and forwards to the fixed origin. Trust that origin because its response could echo credential material. Use account to pick among multiple credentials on the same domain. Requires user approval.",
    "inputSchema": schema(
      #"{"type":"object","properties":{"scope":{"type":"string"},"account":{"type":"string"},"ttl":{"type":"string"},"max_uses":{"type":"integer"},"client_label":{"type":"string"}},"required":["scope"]}"#
    ),
  ],
]

/// Reads `credentials` strictly, so that no part of it is silently ignored.
private func credentialList(_ args: [String: Any]) throws -> [CredentialRequest] {
  for key in ["scope", "account", "env_name"] where args[key] != nil {
    throw SBError(.invalidArgs, "put '\(key)' inside 'credentials', not beside it")
  }
  guard let entries = args["credentials"] as? [[String: Any]], !entries.isEmpty else {
    throw SBError(
      .invalidArgs, "'credentials' must be a nonempty array of objects with 'scope'")
  }
  return try entries.enumerated().map { index, entry in
    let place = "credentials[\(index)]"
    let known: Set = ["scope", "account", "env_name"]
    if let unknown = entry.keys.sorted().first(where: { !known.contains($0) }) {
      throw SBError(
        .invalidArgs,
        "\(place) has unknown key '\(sanitizedDisplay(unknown))'; use scope, account, env_name")
    }
    guard let scope = entry["scope"] as? String else {
      throw SBError(.invalidArgs, "\(place) needs a 'scope' string")
    }
    var credential = CredentialRequest(scope: scope)
    if let account = entry["account"] {
      guard let account = account as? String else {
        throw SBError(.invalidArgs, "\(place).account must be a string")
      }
      credential.account = account
    }
    if let names = entry["env_name"] {
      guard let names = (names as? String).map({ [$0] }) ?? names as? [String] else {
        throw SBError(.invalidArgs, "\(place).env_name must be a string or an array of strings")
      }
      credential.envNames = names
    }
    return credential
  }
}

func handleTool(
  _ name: String, _ args: [String: Any], cancelled: @escaping () -> Bool
) -> (text: String, isError: Bool) {
  let label = args["client_label"] as? String
  let canonicalName =
    name.hasPrefix("kb_") ? "sb_" + String(name.dropFirst(3)) : name
  if ["sb_exec", "sb_get_state_file", "sb_grant"].contains(canonicalName),
    let ttl = args["ttl"], !(ttl is String)
  {
    return ("[INVALID_ARGS] ttl must be a duration string", true)
  }

  switch canonicalName {
  case "sb_list_scopes":
    guard let resp = daemonSend(RPCRequest(op: "scopes"), label: label) else {
      return ("daemon unavailable", true)
    }
    guard resp.ok else { return (errText(resp), true) }
    let arr = (resp.scopes ?? []).map { info -> [String: Any] in
      var item: [String: Any] = [
        "scope": info.scope, "type": info.type.rawValue, "sensitive": info.sensitive,
        "expired": info.expired,
      ]
      if let source = info.sourceKind { item["source_kind"] = source }
      if let interactive = info.mayRequireInteraction {
        item["may_require_interaction"] = interactive
      }
      if let availability = info.availability {
        item["availability"] = availability.rawValue
      }
      return item
    }
    return (jsonString(["scopes": arr]), false)

  case "sb_exec":
    var req = RPCRequest(op: "exec")
    if args["credentials"] != nil {
      do {
        let credentials = try credentialList(args)
        if credentials.count == 1 {
          req.scope = credentials[0].scope
          req.account = credentials[0].account
          req.envNames = credentials[0].envNames
        } else {
          req.credentials = credentials
        }
      } catch {
        return (errText(error), true)
      }
    } else {
      guard let scope = args["scope"] as? String else {
        return ("missing 'scope', or 'credentials' for several", true)
      }
      req.scope = scope
      if let s = args["env_name"] as? String {
        req.envNames = [s]
      } else if let a = args["env_name"] as? [String] {
        req.envNames = a
      }
      req.account = args["account"] as? String
    }
    guard let command = args["command"] as? [String], !command.isEmpty else {
      return ("missing 'command' (array of strings)", true)
    }
    req.command = command
    req.ttl = args["ttl"] as? String
    req.clientLabel = label
    let environment = ProcessInfo.processInfo.environment
    let target: CommandTarget
    do {
      target = try CommandTarget.resolve(command: command, environment: environment)
    } catch {
      return (errText(error), true)
    }
    req.commandTarget = target
    guard let resp = daemonSend(req, label: label, cancelled: cancelled) else {
      return (cancelled() ? "request cancelled" : "daemon unavailable", true)
    }
    guard resp.ok else { return (errText(resp), true) }
    defer {
      if let grantID = resp.grant?.grantID {
        var release = RPCRequest(op: "release")
        release.grantID = grantID
        _ = daemonSend(release, label: label)
      }
    }

    let captured: (exitCode: Int32, stdout: String, stderr: String)
    do {
      let launch = try target.launch(
        arguments: (resp.injectArgs ?? []) + command.dropFirst())
      try target.requireUnchanged(command: command, environment: environment)
      captured = try runAndCapture(
        executable: launch.executable, arguments: launch.arguments,
        environment: CommandTarget.childEnvironment(environment, adding: resp.injectEnv ?? [:]),
        workingDirectory: target.workingDirectory, cancelled: cancelled)
    } catch let error as SBError {
      return (errText(error), true)
    } catch {
      return ("failed to launch: \(error)", true)
    }
    if cancelled() { return ("request cancelled", true) }
    let secrets = redactionValues(from: resp)
    let result: [String: Any] = [
      "exit_code": Int(captured.exitCode),
      "stdout": redacted(captured.stdout, values: secrets),
      "stderr": redacted(captured.stderr, values: secrets),
      "grant_id": resp.grant?.grantID ?? "",
    ]
    return (jsonString(result), false)

  case "sb_get_state_file":
    guard let scope = args["scope"] as? String else { return ("missing 'scope'", true) }
    var req = RPCRequest(op: "state")
    req.scope = scope
    req.format = args["format"] as? String
    req.ttl = args["ttl"] as? String
    req.account = args["account"] as? String
    req.clientLabel = label
    guard let resp = daemonSend(req, label: label, cancelled: cancelled) else {
      return (cancelled() ? "request cancelled" : "daemon unavailable", true)
    }
    guard resp.ok else { return (errText(resp), true) }
    guard let sf = resp.stateFile else { return ("no state file returned", true) }
    return (
      jsonString(["path": sf.path, "format": sf.format, "scope": sf.scope, "grant_id": sf.grantID]),
      false
    )

  case "sb_request_scope":
    guard let scope = args["scope"] as? String else { return ("missing 'scope'", true) }
    var req = RPCRequest(op: "request_scope")
    req.scope = scope
    req.browser = args["browser"] as? String
    req.profile = args["profile"] as? String
    req.clientLabel = label
    guard let resp = daemonSend(req, label: label, cancelled: cancelled) else {
      return (cancelled() ? "request cancelled" : "daemon unavailable", true)
    }
    guard resp.ok else { return (errText(resp), true) }
    return (
      jsonString([
        "scope": scope,
        "imported_cookies": resp.importedCookies ?? [],
        "message": resp.message ?? "",
      ]), false
    )

  case "sb_grant":
    guard let scope = args["scope"] as? String else { return ("missing 'scope'", true) }
    var req = RPCRequest(op: "grant")
    req.scope = scope
    req.ttl = args["ttl"] as? String
    req.account = args["account"] as? String
    req.clientLabel = label
    if let maxUses = args["max_uses"] {
      guard let number = maxUses as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
        let count = maxUses as? Int, count > 0
      else { return ("[INVALID_ARGS] max_uses must be a positive integer", true) }
      req.maxUses = count
    }
    guard let resp = daemonSend(req, label: label, cancelled: cancelled) else {
      return (cancelled() ? "request cancelled" : "daemon unavailable", true)
    }
    guard resp.ok else { return (errText(resp), true) }
    var result: [String: Any] = [
      "endpoint": resp.proxyEndpoint ?? "",
      "proxy_token": resp.proxyToken ?? "",
      "grant_id": resp.grant?.grantID ?? "",
    ]
    if let g = resp.grant {
      result["max_uses"] = g.maxUses
      result["scope"] = g.scope
    }
    return (jsonString(result), false)

  case "sb_task_start", "sb_task_push", "sb_task_pull_request", "sb_task_checks", "sb_task_end":
    return handleTaskTool(canonicalName, args, label: label, cancelled: cancelled)

  default:
    return ("unknown tool '\(name)'", true)
  }
}

// MARK: - JSON-RPC loop

logErr("started; daemon socket = \(Contract.socketPath)")

while let line = readLine(strippingNewline: true) {
  if line.isEmpty { continue }
  guard let data = line.data(using: .utf8),
    let msg = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
  else {
    continue
  }
  let id = msg["id"]
  guard let method = msg["method"] as? String else {
    if id != nil { respondError(id: id, code: -32600, message: "invalid request") }
    continue
  }
  let params = msg["params"] as? [String: Any] ?? [:]

  switch method {
  case "initialize":
    let proto = params["protocolVersion"] as? String ?? "2025-06-18"
    respond(
      id: id,
      result: [
        "protocolVersion": proto,
        "capabilities": ["tools": [String: Any](), "resources": [String: Any]()],
        "serverInfo": ["name": "secretbroker", "version": Contract.version],
        "instructions": serverInstructions,
      ])

  case "resources/list":
    respond(
      id: id,
      result: [
        "resources": [
          [
            "uri": "secretbroker://authoring",
            "name": "Authoring skills with SecretBroker",
            "description":
              "How to write a skill/tool that uses SecretBroker (delegate the action; never store secrets).",
            "mimeType": "text/markdown",
          ]
        ]
      ])

  case "resources/templates/list":
    respond(id: id, result: ["resourceTemplates": [Any]()])

  case "resources/read":
    let uri = params["uri"] as? String ?? ""
    guard uri == "secretbroker://authoring" || uri == "keybroker://authoring" else {
      respondError(id: id, code: -32602, message: "unknown resource: \(uri)")
      continue
    }
    respond(
      id: id,
      result: [
        "contents": [
          ["uri": uri, "mimeType": "text/markdown", "text": authoringGuide]
        ]
      ])

  case "tools/list":
    respond(id: id, result: ["tools": toolDefs + taskToolDefs])

  case "tools/call":
    guard let name = params["name"] as? String else {
      respondError(id: id, code: -32602, message: "missing tool name")
      continue
    }
    let args = params["arguments"] as? [String: Any] ?? [:]
    let key = requestKey(id)
    cancellations.begin(key)
    toolCalls.enter()
    DispatchQueue.global().async {
      defer {
        cancellations.finish(key)
        toolCalls.leave()
      }
      callWarnings = []
      let (text, isError) = handleTool(
        name, args, cancelled: { cancellations.isCancelled(key) })
      respond(
        id: id,
        result: [
          "content": ([text] + callWarnings.map { "WARNING: \($0)" }).map {
            ["type": "text", "text": $0]
          }, "isError": isError,
        ])
    }

  case "notifications/cancelled", "$/cancelRequest":
    let cancelledID = params["requestId"] ?? params["id"]
    cancellations.cancel(requestKey(cancelledID))

  case "ping":
    respond(id: id, result: [String: Any]())

  default:
    // Unknown method: respond only if it's a request (has id); ignore notifications.
    if id != nil { respondError(id: id, code: -32601, message: "method not found: \(method)") }
  }
}

// The integration harness writes a finite JSONL stream. Keep stdout alive until
// every accepted tool call has emitted its response after stdin reaches EOF.
toolCalls.wait()
