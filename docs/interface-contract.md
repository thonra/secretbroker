# SecretBroker Interface Contract

Contract version: `0.1`

Components: `secretbroker`, `secretbroker-mcp`, `secretbrokerd`, SecretBrokerApp, and the loopback reverse proxy

This document describes the implemented protocol. It does not claim that a requesting or approved process is trustworthy. See [SECURITY.md](../SECURITY.md).

## Conventions

- Machine-readable messages use UTF-8 JSON.
- Unix-socket JSONL frames are limited to 1 MiB.
- One-shot socket clients use the approval timeout plus a 15-second transport margin. The default is 75 seconds.
- Swift `Codable` emits the implemented property names; consumers should use the documented JSON examples and test against contract version `0.1`.
- Dates use RFC 3339 UTC.
- Durations use positive integer seconds or `<number>s`, `<number>m`, and `<number>h`.
- Routine human output masks secret values.
- Every broker request receives a request ID.
- Breaking wire changes require a new major contract version.

## Discovery

| Setting | Default | Purpose |
|---|---|---|
| `SECRETBROKER_SOCK` | `~/Library/Application Support/SecretBroker/secretbrokerd.sock` | Owner-only Unix socket |
| Proxy port | Dynamic loopback port | Returned by `grant` |
| MCP transport | Standard input/output | Newline-delimited JSON-RPC |

The legacy `KEYBROKER_*` environment names are accepted as fallbacks. The
`SECRETBROKER_*` value wins when both spellings are present.

## Scope

```text
scope := host | "." host | host "/" path-prefix
```

Examples:

- `github.com` matches one host and domain cookies applicable to it.
- `.github.com` includes subdomains.
- `github.com/api` applies a path prefix.

A scope is limited to 4096 UTF-8 bytes and rejects schemes, remote ports, user
information, query strings, fragments, whitespace, empty DNS labels, and labels
that begin or end with `-`. Control, format, and separator scalars are also
rejected. `localhost` and dotted hosts are supported. A valid port is accepted
only for `localhost` and `127.x.x.x` loopback scopes. IPv6 literals are not.

Cookie matching follows practical RFC 6265 domain and path rules. Credential
coverage is separate and directional: a declared scope may satisfy only an equal
or narrower request. For example, `app.example.com` never authorizes
`example.com`, `.example.com`, or a sibling host. Paths are case-sensitive.
Expired cookies are excluded.

When some current matching cookies cannot be decrypted, the daemon skips those
rows, logs only a failure count and requested source, and continues with usable
cookies. If none remain usable, it returns `CREDENTIAL_EXPIRED`.

## Shared types

### Credential metadata

Listing operations return metadata, not stored values:

```json
{
  "id": "cs_...",
  "name": "github-personal",
  "type": "cookie-set",
  "scopes": [".github.com"],
  "source": "chrome:Default (live)",
  "sensitive": true,
  "createdAt": "2026-07-23T12:00:00Z",
  "expiresAt": null,
  "lastUsedAt": null,
  "maskedPreview": "session=••••a1b2 (+7 cookies)",
  "live": true
}
```

### Grant

```json
{
  "grantID": "gr_...",
  "scope": "api.github.com",
  "mode": "exec",
  "credentialSetID": "cs_...",
  "expiresAt": "2026-07-23T12:05:00Z",
  "maxUses": 1,
  "usesRemaining": 1,
  "issuedVia": "each-time"
}
```

### Client identity

```json
{
  "declaredLabel": "github-agent",
  "uid": 501,
  "pid": 44213,
  "exePath": "/path/to/secretbroker-mcp",
  "codeSignature": "team:TEAMID;id:com.secretbroker.mcp;cdhash:...",
  "trusted": true,
  "codeIdentifier": "com.secretbroker.mcp",
  "sessionID": "audit-token-fingerprint"
}
```

`declaredLabel` is advisory and may be forged. The daemon obtains the audit
token from the connected Unix socket, resolves the dynamic code from that token,
and checks an Apple-anchored requirement containing the configured Team ID and
one of the fixed SecretBroker identifiers. PID is reported for attribution but is
not the authentication handle.

### Error

```json
{
  "code": "APPROVAL_DENIED",
  "message": "approval denied for 'api.github.com'",
  "detail": null,
  "requestID": "..."
}
```

## Unix-socket protocol

Request clients create one connection per operation.

Client handshake:

```json
{"op":"hello","contract":"0.1","clientLabel":"github-agent"}
```

Server handshake:

```json
{"op":"hello_ok","contract":"0.1","server":"secretbrokerd/0.1","vaultState":"unlocked"}
```

The client then sends one `RPCRequest` JSON line and receives one `RPCResponse` JSON line.

The daemon rejects a mismatched `hello.contract`. The approval app uses
`op: "hello_approver"` and keeps the connection open.
`SECRETBROKER_APPROVER_ID` is required in release operation and contains the
10-character Apple Developer Team ID. The approver must satisfy that Team ID
plus identifier `com.secretbroker.app`; request clients must satisfy the same Team
ID plus `com.secretbroker.app`, `com.secretbroker.cli`, or `com.secretbroker.mcp`.
Missing configuration fails closed. Debug builds have an explicit
`SECRETBROKER_DEV_ALLOW_UNSIGNED=1` test escape hatch.

`whoami` is the only request operation available to an untrusted peer so it can
diagnose its measured identity. `status`, including credential and active-grant
counts, requires a trusted SecretBroker client.

## Errors and exits

| Exit | Code | Meaning |
|---:|---|---|
| 0 | `OK` | Success |
| 10 | `APPROVAL_DENIED` | User denied |
| 11 | `APPROVAL_TIMEOUT` | Approval timed out |
| 12 | `SCOPE_NOT_FOUND` | No matching credential |
| 13 | `CREDENTIAL_EXPIRED` | Credential material is unavailable or expired |
| 14 | `POLICY_FORBIDDEN` | Policy denied the operation |
| 15 | `DAEMON_UNAVAILABLE` | Socket connection failed |
| 16 | `VAULT_LOCKED` | Vault cannot be decrypted or unlocked |
| 17 | `INVALID_ARGS` | Input is invalid |
| 18 | `USES_EXHAUSTED` | Grant uses are exhausted |
| 19 | `BIOMETRY_FAILED` | User authentication failed |
| 20 | `INTERNAL` | Internal failure |

The CLI writes human errors to standard error or JSON with `--json`. MCP tool calls return `isError: true`. Proxy mappings appear below.

## Approval

Policy precedence:

1. exact scope and exact verified code identifier;
2. exact scope and `*`;
3. `*` and exact verified code identifier;
4. `*` and `*`;
5. default `each-time`.

Approval modes:

- `each-time`
- `session`
- `window`
- `auto`

Sensitive credentials downgrade `auto` to `each-time`.

The daemon checks cached session or window approval before opening a dialog. Otherwise it pushes an `ApprovalRequest`:

```json
{
  "op": "approval_request",
  "id": "ap_...",
  "scope": "api.github.com",
  "clientLabel": "github-agent",
  "clientIdentity": "com.secretbroker.mcp (secretbroker-mcp)",
  "mode": "exec",
  "sensitive": true,
  "credentialName": "work",
  "allowedGrants": ["once", "window", "session"],
  "defaultWindowSecs": 300,
  "kind": "release",
  "summary": "Command: curl --fail --silent https://api.github.com/user"
}
```

The UI marks `clientLabel` as self-reported and displays `clientIdentity`
separately. Control characters in command arguments and labels are escaped
before display. For `exec`, the summary contains the complete requested
executable, arguments, and requested environment-variable names. Commands whose
displayed form exceeds 1,024 UTF-8 bytes are rejected. Other release modes
describe the state file or proxy operation. Session and window approvals are
cached for the exact requested scope, validated code signature/CDHash,
credential ID and content fingerprint, mode, and summary. A changed command,
binary build, token value, or live-cookie account prompts again. Credential,
scope, and policy edits clear cached windows.

The cache identity represents the signed SecretBroker client binary. Multiple
agents or invocations routed through the same signed CLI/MCP binary share a
matching session/window approval. `clientLabel` is not an isolation boundary.

The app replies:

```json
{
  "op": "approval_decision",
  "id": "ap_...",
  "approved": true,
  "grantScope": "window",
  "windowSecs": 300
}
```

Import requests use `kind: "import"`, always prompt, and allow only one-time approval.

## CLI

### Exec

```bash
secretbroker exec --scope <scope> [--ttl 5m] [--account <name>] \
  [--env <NAME>] [--as <label>] -- <command> [arguments...]
```

The daemon issues a grant and returns a private cookie jar plus injected environment values. The CLI starts the command and releases the grant after it exits.

For curl with cookie credentials, the broker adds `--cookie <jar-path>`. Token
credentials always set `SECRETBROKER_TOKEN` and the compatibility alias
`KEYBROKER_TOKEN`, and may set validated additional names.

The child process is outside the broker's trust boundary and can access injected plaintext.

### State

```bash
secretbroker state --scope <scope> \
  [--format playwright|netscape|header] \
  [--ttl 5m] [--account <name>]
```

The response includes a path, format, scope, grant ID, and expiry. The file is owner-only and contains plaintext material.
The path is a bearer capability. `maxUses` is enforced for proxy requests, not
for repeated filesystem reads of state material; state exposure ends on release,
expiry, panic, or cleanup.

### Grant

```bash
secretbroker grant --scope <scope> [--ttl 5m] [--max-uses 20]
```

The response includes:

- `proxyEndpoint`
- `proxyToken`
- grant metadata

### Git

```bash
secretbroker git --scope <host> [--account <name>] -- <git arguments...>
```

The CLI provides a token through `GIT_ASKPASS`.

### Raw

```bash
secretbroker get --scope <scope> --raw
```

This operation requires `SECRETBROKER_ALLOW_RAW=1` and fresh biometric approval. It writes plaintext to standard output and marks the audit event as raw exposure.

### Discovery and management

```text
status
whoami
scopes
list
audit
panic
import
request-scope
add
scope add
scope rm
policy set
policy rm
policy list
reveal
rm
release
```

Run `secretbroker help` for parameters.

## MCP

The server speaks JSON-RPC 2.0 over standard input/output. Standard output contains protocol frames only.

### Tools

`sb_list_scopes`

```json
{}
```

Returns scope, type, sensitivity, and expiry metadata.

`sb_exec`

```json
{
  "scope": "api.github.com",
  "command": ["curl", "--fail", "--silent", "https://api.github.com/user"],
  "env_name": "GITHUB_TOKEN",
  "account": "work",
  "ttl": "5m",
  "client_label": "github-agent"
}
```

Returns `exit_code`, `stdout`, `stderr`, and `grant_id`. Output capture runs concurrently, limits each stream to 4 MiB, and replaces exact injected values with `[REDACTED]`. Redaction is best effort.

`sb_get_state_file`

```json
{"scope":".example.com","format":"playwright","ttl":"5m","client_label":"browser-agent"}
```

Returns a path to plaintext state material.

`sb_grant`

```json
{"scope":"api.github.com","ttl":"5m","max_uses":20,"client_label":"github-agent"}
```

Returns endpoint, proxy token, grant ID, scope, and maximum uses.

`sb_request_scope`

```json
{"scope":"api.example.com","browser":"chrome","profile":"Default","client_label":"agent"}
```

Always requests user approval. On success it returns the imported cookie names and a message, never values.

No raw MCP tool is registered.

Pre-rename `kb_*` tool names are accepted as call aliases but are not advertised
by `tools/list`. The legacy `keybroker://authoring` resource URI is also readable.

## Reverse proxy

Endpoint:

```text
http://127.0.0.1:<port>/g/<grant-id>/<origin-path>
```

Authentication header:

```text
X-SecretBroker-Token: <proxy-token>
```

`X-KeyBroker-Token` is accepted as a compatibility alias. Both header spellings
are stripped before the request is forwarded upstream.

The grant fixes the upstream host. The proxy strips client-provided host, proxy token, cookie, authorization, connection, content-length, compression, and transfer headers before forwarding. It injects selected cookies and the configured token header.
Only exact `localhost` and `127.x.x.x` loopback hosts use plaintext HTTP
upstream; lookalike DNS names such as `localhost.example.com` use HTTPS.

The proxy percent-decodes and normalizes the request path before checking the
grant prefix. A path that still contains `%` after one decode is rejected with
400, preventing an upstream second decode from reintroducing dot segments.

The proxy does not automatically follow redirects. It currently buffers the upstream response rather than streaming it.

| Status | Meaning |
|---:|---|
| 400 | Invalid or recursively encoded proxy path |
| 401 | Missing or invalid proxy token |
| 403 | Normalized request path is outside the approved scope prefix |
| 404 | Unknown grant |
| 410 | Expired or exhausted grant |
| 502 | Upstream or proxy failure |
| Other | Upstream response |

## Audit

Each event includes timestamp, request ID, measured and declared client identity, scope, mode, decision, grant and credential IDs, raw-exposure state, result, previous hash, and current hash.

The audit file is append-only by convention and owner-only by permissions. `audit --verify` rejects malformed records and hash mismatches. Rotation starts a new independent chain.

This design is tamper-evident within a retained file, not tamper-proof against the same user.

## Known limitations

- Contract `0.1` exposes Swift property names on the wire. Consumers should use the documented JSON fields and pin the contract version.
- Browser state contains cookies but not localStorage.
- Exec approval does not constrain the child process's network destinations.
- The state-file path exposes plaintext to same-user readers.
- The proxy buffers bodies and implements a small HTTP/1.1 subset.
- The approval transport is an audit-token-authenticated Unix-socket peer, not XPC.
- Ad-hoc output from `package-app.sh` is a development packaging preview and
  cannot satisfy production peer authentication.
- `release.sh` requires a Developer ID Application identity and notarization profile, enables the hardened runtime, saves the notarization log, staples the app ticket, and emits a SHA-256 checksum.
