import Darwin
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

// MARK: - stdout framing (newline-delimited JSON)

func emit(_ obj: [String: Any]) {
  guard let d = try? JSONSerialization.data(withJSONObject: obj) else { return }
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
  request (a login session, cookie, or API token), route it through these tools. Do not \
  hardcode secrets, read them from env/files, or ask the user to paste a token. Do not \
  request plaintext from the broker. Approved commands can read injected values, and state-file \
  paths are short-lived capabilities, so use only trusted commands and consumers.

  A "scope" is the exact host you are calling, e.g. api.github.com or api.bilibili.com.

  - sb_list_scopes: discover which credential scopes are available. Call this first if unsure.
  - sb_exec: run a trusted command (e.g. curl) with the credential for a scope injected into it; \
  returns bounded stdout/stderr and an exit code after exact-value redaction.
  - sb_get_state_file: write a Playwright storageState / cookie-jar / header file for a scope \
  and return its path. Use for browser automation (Playwright/Puppeteer).
  - sb_grant: mint a scope-locked reverse-proxy endpoint + token; send your requests through \
  that endpoint and the proxy injects the credential. Use when hitting one host many times.

  A request may prompt the user to approve it (Touch ID) — that is expected; just wait. If a \
  call returns SCOPE_NOT_FOUND, no credential exists for that domain — call sb_request_scope to \
  ask the user to import their browser login for it (they approve with Touch ID and see exactly \
  which cookies; you get only the names). Never hardcode or fabricate credentials.

  If you are AUTHORING a skill or tool that needs credentials, have it call these tools at \
  runtime. Never bake a secret into the skill, and treat approved processes and returned \
  capabilities as sensitive. Read the secretbroker://authoring resource for a short authoring guide.
  """

// Served as an MCP resource (secretbroker://authoring) so any connected agent can read it
// on demand — including one that is writing a skill in an unrelated project.
let authoringGuide = """
  # Writing a skill or tool that uses SecretBroker

  Mental model: do NOT fetch a secret and store it. Delegate the authenticated action to
  SecretBroker. This reduces routine plaintext handling, but an approved process can read injected
  values and a returned state-file path grants access to plaintext material.

  Never: hardcode tokens, read plaintext from env/files, or ask the user to paste a token.

  `scope` = the exact host you call (e.g. api.github.com, api.bilibili.com). Discover what
  exists with sb_list_scopes.

  Pick a tool:
  - sb_exec — run a trusted command (curl, a script) with the credential injected; returns bounded,
    exact-value-redacted stdout/stderr and an exit status. Set env_name to inject the token under
    the names your tool reads.
  - sb_get_state_file — write a Playwright storageState / cookie jar and return its path. Use for
    browser automation.
  - sb_grant — a scope-locked reverse-proxy endpoint + token; use when hitting one host many times.
  - sb_request_scope — when the scope you need is missing, ask the user to import their browser
    login for it. Always prompts (Touch ID), shows them which cookies; you get only the names.

  Extras:
  - account: when several credentials exist for one host, pass account=<name> to pick one.
  - Requests may prompt the user (Touch ID). Just wait for the result.
  - SCOPE_NOT_FOUND means no credential for that domain — call sb_request_scope to have the user
    import it; never fabricate or hardcode one.

  Example skill step — call the bilibili API with the user's logged-in session:
      sb_exec { "scope": "api.bilibili.com",
                "command": ["curl","-s","https://api.bilibili.com/x/web-interface/nav"] }

  Bash-only skill (no MCP) — use the CLI, which injects into the child process only:
      secretbroker exec --scope api.github.com -- curl -s https://api.github.com/user
      secretbroker exec --scope api.openai.com --env OPENAI_API_KEY -- python gen.py
      secretbroker git  --scope github.com -- clone https://github.com/org/repo.git
  """

// MARK: - daemon client

func daemonSend(_ req: RPCRequest, label: String?) -> RPCResponse? {
  guard let fd = try? sbConnectUnix(path: Contract.socketPath) else { return nil }
  defer { close(fd) }
  guard let hello = try? WireJSON.encoder.encode(Hello(clientLabel: label)),
    let reqData = try? WireJSON.encoder.encode(req)
  else { return nil }
  guard sbWriteLine(fd, hello), sbReadLine(fd) != nil, sbWriteLine(fd, reqData) else {
    return nil
  }
  guard let resp = sbReadLine(fd) else { return nil }
  return try? WireJSON.decoder.decode(RPCResponse.self, from: resp)
}

func errText(_ resp: RPCResponse) -> String {
  let e = resp.error
  return "[\(e?.code.rawValue ?? "ERROR")] \(e?.message ?? "unknown error")"
}

private let maxCapturedBytes = 4 * 1_024 * 1_024

private final class ProcessCapture: @unchecked Sendable {
  private let lock = NSLock()
  private var stdout = Data()
  private var stderr = Data()
  private var stdoutTruncated = false
  private var stderrTruncated = false

  func append(_ data: Data, toStandardError: Bool) {
    lock.lock()
    defer { lock.unlock() }
    if toStandardError {
      append(data, to: &stderr, truncated: &stderrTruncated)
    } else {
      append(data, to: &stdout, truncated: &stdoutTruncated)
    }
  }

  func result() -> (stdout: String, stderr: String) {
    lock.lock()
    defer { lock.unlock() }
    let truncationNotice = "\n[output truncated by secretbroker-mcp]\n"
    return (
      String(decoding: stdout, as: UTF8.self) + (stdoutTruncated ? truncationNotice : ""),
      String(decoding: stderr, as: UTF8.self) + (stderrTruncated ? truncationNotice : "")
    )
  }

  private func append(_ data: Data, to buffer: inout Data, truncated: inout Bool) {
    let available = max(0, maxCapturedBytes - buffer.count)
    if data.count > available { truncated = true }
    if available > 0 { buffer.append(data.prefix(available)) }
  }
}

private func runAndCapture(_ process: Process, stdout: Pipe, stderr: Pipe) throws
  -> (stdout: String, stderr: String)
{
  let capture = ProcessCapture()
  let group = DispatchGroup()

  func drain(_ handle: FileHandle, toStandardError: Bool) {
    group.enter()
    DispatchQueue.global().async {
      while true {
        let data = handle.availableData
        if data.isEmpty { break }
        capture.append(data, toStandardError: toStandardError)
      }
      group.leave()
    }
  }

  drain(stdout.fileHandleForReading, toStandardError: false)
  drain(stderr.fileHandleForReading, toStandardError: true)
  try process.run()
  process.waitUntilExit()
  group.wait()
  return capture.result()
}

private func redactionValues(from response: RPCResponse) -> Set<String> {
  var values = Set(
    (response.injectEnv ?? [:])
      .filter { $0.key != "COOKIE_JAR" && !$0.value.isEmpty }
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
      "Run a command with the credential for <scope> injected into its environment or cookie jar, then return the command's stdout, stderr, and exit code. SecretBroker redacts exact injected values from captured output. Set env_name (string or array) to inject the token under the names the tool reads (for example, OPENAI_API_KEY). Use account to select among credentials for the same domain. Requires user approval.",
    "inputSchema": schema(
      #"{"type":"object","properties":{"scope":{"type":"string","description":"domain, e.g. github.com"},"command":{"type":"array","items":{"type":"string"},"description":"argv, e.g. [\"curl\",\"https://github.com/notifications\"]"},"env_name":{"description":"env var name(s) to inject the token as; string or array, e.g. OPENAI_API_KEY"},"account":{"type":"string","description":"credential name, when several exist for the same domain"},"ttl":{"type":"string"},"client_label":{"type":"string"}},"required":["scope","command"]}"#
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
      "Ask the user to import their browser login (cookies) for <scope> into SecretBroker, so you can then use it via sb_exec/sb_get_state_file/sb_grant. ALWAYS prompts the user for approval (Touch ID) and shows them exactly which cookies would be imported. You never see cookie values — on success you get only the cookie names + count. Use this when sb_list_scopes shows the scope you need is missing (instead of failing or hardcoding).",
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

func handleTool(_ name: String, _ args: [String: Any]) -> (text: String, isError: Bool) {
  let label = args["client_label"] as? String
  let canonicalName =
    name.hasPrefix("kb_") ? "sb_" + String(name.dropFirst(3)) : name

  switch canonicalName {
  case "sb_list_scopes":
    guard let resp = daemonSend(RPCRequest(op: "scopes"), label: label) else {
      return ("daemon unavailable", true)
    }
    guard resp.ok else { return (errText(resp), true) }
    let arr = (resp.scopes ?? []).map {
      [
        "scope": $0.scope, "type": $0.type.rawValue, "sensitive": $0.sensitive,
        "expired": $0.expired,
      ] as [String: Any]
    }
    return (jsonString(["scopes": arr]), false)

  case "sb_exec":
    guard let scope = args["scope"] as? String else { return ("missing 'scope'", true) }
    guard let command = args["command"] as? [String], !command.isEmpty else {
      return ("missing 'command' (array of strings)", true)
    }
    var req = RPCRequest(op: "exec")
    req.scope = scope
    req.command = command
    req.ttl = args["ttl"] as? String
    if let s = args["env_name"] as? String {
      req.envNames = [s]
    } else if let a = args["env_name"] as? [String] {
      req.envNames = a
    }
    req.account = args["account"] as? String
    req.clientLabel = label
    guard let resp = daemonSend(req, label: label) else { return ("daemon unavailable", true) }
    guard resp.ok else { return (errText(resp), true) }
    defer {
      if let grantID = resp.grant?.grantID {
        var release = RPCRequest(op: "release")
        release.grantID = grantID
        _ = daemonSend(release, label: label)
      }
    }

    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    var finalArgs = [command[0]]
    if let inj = resp.injectArgs { finalArgs += inj }
    finalArgs += Array(command.dropFirst())
    proc.arguments = finalArgs
    var env = ProcessInfo.processInfo.environment
    for (k, v) in resp.injectEnv ?? [:] { env[k] = v }
    proc.environment = env

    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    let captured: (stdout: String, stderr: String)
    do {
      captured = try runAndCapture(proc, stdout: outPipe, stderr: errPipe)
    } catch {
      return ("failed to launch: \(error)", true)
    }
    let secrets = redactionValues(from: resp)
    let result: [String: Any] = [
      "exit_code": Int(proc.terminationStatus),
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
    guard let resp = daemonSend(req, label: label) else { return ("daemon unavailable", true) }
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
    guard let resp = daemonSend(req, label: label) else { return ("daemon unavailable", true) }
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
    if let mu = args["max_uses"] as? Int { req.maxUses = mu }
    guard let resp = daemonSend(req, label: label) else { return ("daemon unavailable", true) }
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
    respond(id: id, result: ["tools": toolDefs])

  case "tools/call":
    guard let name = params["name"] as? String else {
      respondError(id: id, code: -32602, message: "missing tool name")
      continue
    }
    let args = params["arguments"] as? [String: Any] ?? [:]
    let (text, isError) = handleTool(name, args)
    respond(id: id, result: ["content": [["type": "text", "text": text]], "isError": isError])

  case "ping":
    respond(id: id, result: [String: Any]())

  default:
    // Unknown method: respond only if it's a request (has id); ignore notifications.
    if id != nil { respondError(id: id, code: -32601, message: "method not found: \(method)") }
  }
}
