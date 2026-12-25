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
- Credential listings show masked previews with the last four characters, or none when the value has four or fewer. Proxy grants return a usable proxy token, and the gated raw operation returns plaintext.
- Every broker request receives a request ID.
- Breaking wire changes require a new major contract version.

## Discovery

| Setting | Default | Purpose |
|---|---|---|
| `SECRETBROKER_SOCK` | `~/Library/Application Support/SecretBroker/secretbrokerd.sock` | Owner-only Unix socket |
| `SECRETBROKER_CLI` | Installed support-directory `secretbroker` binary | Signed helper opened for an interactive provider session |
| `SECRETBROKER_ACQUISITION_TIMEOUT` | 600 seconds | Overall provider deadline; range 30–3,600 seconds |
| `SECRETBROKER_CAPTURE_TIMEOUT` | 30 seconds | Deadline for each Credential → Parse attempt, before and after Sign-in; range 1–300 seconds |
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
  "live": true,
  "commandProvider": false,
  "mayRequireInteraction": null
}
```

The contract reports `type: "cookie-set"` for cookies and `type: "token"` for
every Secret. The App and human-readable CLI output display **Cookies** and
**Secret** instead of these compatibility wire values.

External rows also set `sourceKind: "external"`, `externalSecret: true`, and an
`externalRuntime` object. Runtime state is one of `not-loaded`, `loading`,
`ready`, `stale`, `authentication-required`, or `unavailable`. It may include
last-attempt, last-refresh, next-refresh, and stale-until timestamps plus a
non-secret message. Listings never include the provider reference,
configuration, loader definition, or cached value.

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

`credentialSetID` is empty for a command that uses
[several credentials](#several-credentials), and `scope` joins their scopes for
display.

Grant responses describe the grant when issued. The standard policy defaults
to five minutes and one use. Only the reverse proxy decrements a request
counter. For exec and state, the TTL schedules cleanup of broker-managed
files at the expiry sweep. A child process and data already read can outlive
the grant.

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
  "sessionID": "audit-token-fingerprint",
  "role": "mcp",
  "capabilities": [
    "command-provider-v1",
    "external-secret-v1"
  ]
}
```

`declaredLabel` is advisory and may be forged. The daemon obtains the audit
token from the connected Unix socket, resolves the dynamic code from that token,
and checks an Apple-anchored requirement containing the configured Team ID and
one of the fixed SecretBroker identifiers. PID is reported for attribution but is
not the authentication handle.

The management App also advertises `external-loader-library-v1`. CLI and MCP
clients omit it because they can use External Secrets but cannot manage Loader
definitions.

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
{"op":"hello","contract":"0.1","clientLabel":"github-agent","capabilities":["command-provider-v1"]}
```

Server handshake:

```json
{"op":"hello_ok","contract":"0.1","server":"secretbrokerd/0.1","vaultState":"unlocked","capabilities":["multiple-credentials-v1","task-approval-v1","task-pull-request-v1"]}
```

The client then sends one `RPCRequest` JSON line and receives one `RPCResponse` JSON line.

The daemon rejects a mismatched `hello.contract`. A command-backed credential
also requires the client to advertise `command-provider-v1`; this prevents an
older client from receiving an asynchronous response it cannot complete. The
approval app uses `op: "hello_approver"`, keeps the connection open, and must
explicitly advertise `command-provider-v1` before the daemon permits provider
registration or use. An older app is rejected instead of receiving an unknown
`provider_launch` frame.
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

1. exact normalized host and exact verified code identifier;
2. exact normalized host and `*`;
3. `*` and exact verified code identifier;
4. `*` and `*`;
5. default `each-time`.

Policy keys are hosts, not complete credential scopes. `policy set` parses a
non-wildcard input as a scope, then stores only its normalized `host`. For
example, `.example.com` and `example.com/api` both produce the policy key
`example.com`. This host-level policy selects an approval mode; it does not
broaden credential coverage. Remembered approvals remain bound
to the complete requested scope, credential fingerprint, client, delivery mode,
and effective request parameters. `policy rm` removes an exact stored key, so
callers must pass the normalized host, such as `example.com`.

Approval modes:

- `each-time`
- `window`

`policy_set` refuses any other mode with `INVALID_ARGS`. For `session` and
`auto`, which earlier versions offered, the message names the replacements.

The daemon reads saved policies with those two modes as `each-time` and keeps
their other fields. `policy_list` then returns the earlier mode in the optional
`replacedMode`, which is information only:

```json
{
  "scope": "api.github.com",
  "clientLabel": "*",
  "mode": "each-time",
  "replacedMode": "session",
  "defaultTTL": 300,
  "defaultMaxUses": 1
}
```

Reading does not change `policies.json`. The next policy change saves the list in
this form. Earlier versions ignore `replacedMode` and ask every time. Setting a
policy again removes its `replacedMode`. Audit records keep the values `session`
and `auto` in `issuedVia` and in descriptions of policy changes.

The daemon checks for a remembered approval before opening a dialog. Otherwise it pushes an `ApprovalRequest`:

```json
{
  "op": "approval_request",
  "id": "ap_...",
  "scope": "api.github.com",
  "clientLabel": "github-agent",
  "clientIdentity": "com.secretbroker.mcp (secretbroker-mcp)",
  "mode": "proxy",
  "sensitive": true,
  "credentialName": "work",
  "allowedGrants": ["once", "window"],
  "defaultWindowSecs": 300,
  "reuseShared": false,
  "kind": "release",
  "summary": "Create a scope-locked loopback reverse-proxy grant.",
  "deadline": "2026-12-01T00:00:00Z",
  "grantTTLSeconds": 30,
  "grantMaxUses": 3
}
```

For a release, `scope` is canonical and `grantTTLSeconds` is the lifetime of
the grant or its temporary material. `grantMaxUses` is present for proxy releases
and caps admitted requests. Provisioning prompts omit both fields.
`allowedGrants` starts with `once` and includes `window` only
when that policy applies. `defaultWindowSecs` is the offered approval reuse
window, or zero when `window` is unavailable. `reuseShared` tells whether other
running programs can reuse that approval: `true` for the CLI, `false` for every
other client. It is omitted when `window` is unavailable, and by older daemons.
The reuse window starts when the
daemon accepts approval. Each later matching request can mint a fresh grant
with its own TTL and use limit. The optional `deadline` includes time spent
waiting for the daemon's single prompt slot. Older daemons can omit the
deadline and grant limits.

A command with [several credentials](#several-credentials) adds `credentials`.
`scope` and `credentialName` then join the scopes and names for display:

```json
{
  "credentials": [
    {"id": "cs_...", "name": "github", "scope": "api.github.com", "envNames": ["GH_TOKEN"]},
    {"id": "cs_...", "name": "npm", "scope": "registry.npmjs.org", "envNames": ["NPM_TOKEN"]}
  ]
}
```

The daemon sends such a request only to an App that advertises
`multiple-credentials-v1`. With an older App, or without one, it fails with
`POLICY_FORBIDDEN`.

The UI marks `clientLabel` as self-reported and displays `clientIdentity`
separately. Control characters in command arguments and labels are escaped
before display. For `exec`, the summary contains the complete requested
executable, arguments, and requested environment-variable names, followed by any
[`commandTarget`](#exec) and [`commandContext`](#git) lines. Commands whose
displayed form exceeds 1,024 UTF-8 bytes are rejected. Other release modes
describe the state file or proxy operation. A `window` approval is remembered
in memory for the exact requested scope, client, credential identity and
fingerprint, mode, and effective request parameters. Changes to the request
parameters or applicable credential fingerprint require a new approval. This
includes a new command, delivery limit, binary build, token value, or different
matching live cookies. Credential, scope, and policy edits can invalidate
remembered approvals. Command Providers and
on-demand External Secret loads always require one-time approval.

The client part of a remembered approval is the validated code signature and
CDHash. For every client except the CLI it also includes the running process,
identified by the kernel's audit token for the socket peer. The token contains a
process version besides the process number, so a number that macOS assigns again
does not match. Two MCP servers therefore never share an approval, and a
restarted one starts without any. A daemon that cannot obtain the token offers no
reuse. Each CLI call is a new process, so matching CLI calls share an approval
whoever starts them. `clientLabel` is never part of this identity.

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

An approved decision outside the offered reuse options applies once. For an
offered `window`, the daemon caps `windowSecs` at the policy duration. A
nonpositive duration applies once.

The daemon retires a pending approval when it times out, its requester
disconnects, or emergency revocation cancels it. If the approval connection
is open, the daemon sends a frame to close the matching prompt. The daemon
discards any later decision for that ID.

```json
{"op":"approval_cancelled","id":"ap_...","reason":"timeout"}
```

`reason` is `timeout` for the approval deadline or `cancelled` for withdrawal.
The App closes the matching prompt and discards pending authentication when
it receives the event or loses the approval connection.

Import requests use `kind: "import"` and allow only one-time approval.
`request_scope` always prompts. `import_chrome` prompts unless the App sent it.

### Tasks

A [task](#task) uses two kinds of approval. Both have
`allowedGrants: ["once"]`, need an App that advertised `task-approval-v1`, and have no
headless fallback. A task with any operation besides `push` also needs an App that
advertised `task-pull-request-v1`. Without such an App, the operation fails with
`POLICY_FORBIDDEN`. Policies do not apply to them.

`kind: "task-start"` adds:

```json
{
  "task": {
    "id": "tk_...",
    "repository": "github.com/acme/web",
    "branch": "fix-login",
    "base": "main",
    "operations": [
      {"id": "push", "maxUses": 10},
      {"id": "pull-request", "maxUses": 20},
      {"id": "view", "maxUses": 200}
    ],
    "launcher": {"name": "Claude", "signer": "Anthropic PBC"},
    "directory": "/Users/me/code/web",
    "connectedAt": "2026-12-01T00:00:00Z",
    "purpose": "Fix the login timeout"
  },
  "taskDurations": [1800, 3600],
  "taskReplaces": "acme/web, branch old-fix"
}
```

`taskDurations` lists the selectable seconds, with the longest last.
`taskReplaces` names the running task that this one ends. `base` is the target
branch and is present only with `pull-request`. `launcher` is the
program that started the MCP server. `signer` is present only when its signature
is valid. `purpose` is the caller's own text.

The decision returns the selected duration in `windowSecs` and the operations
that remain selected in `operations`, such as `["push"]`. A missing value, or one
that was not offered, starts no task.

`kind: "task-push"` asks for one push outside the task. Its `task` describes the
requested repository and branch and adds `push.newCommit`, `permitted` with the
target of the task, and `exception`:

| `exception` | Meaning |
|---|---|
| `other-repository`, `other-branch` | The task does not include this target |
| `used-up` | No approved pushes are left |
| `not-recorded` | The audit log cannot be written |

### Management changes

These operations need one-time approval in the App when any client other than
the App requests them:

| Operation | Prompts when | `kind` |
|---|---|---|
| `scope_add` | a scope is new to the credential | `scope-add` (`provider-add` for a command provider) |
| `policy_set`, `policy_rm` | any host and client would be asked less often | `policy-relax` |
| `import_chrome`, `request_scope` | always | `import` |
| `rm` | the credential exists | `credential-remove` |

From strictest to loosest, policies order as `each-time`, then `window` by
duration. The daemon compares the effective policy before and
after the change, so removing a strict rule that exposes a looser broader rule
also prompts. The prompt lists the affected hosts and clients.

The daemon treats a request as made in the App only when the peer's verified
code identity is the App. Labels, capabilities, and request fields have no
effect. The App confirms its own changes in its window, so they do not prompt
again. `request_scope` and command-provider `scope_add` prompt for every client.

These approvals have no headless fallback. Without a connected App, the
operation fails with `POLICY_FORBIDDEN`. The kinds `scope-add`,
`policy-relax`, and `credential-remove` also need an App that advertised
`management-approval-v1`; with an older App they fail the same way. An older
CLI works unchanged but can now wait for approval. An older daemon does not
prompt for these operations, so update the App and its bundled tools together.

If the credential or policy list changes while the prompt is open, the
operation fails and changes nothing.

`scope_rm`, policy changes that only ask more often, `release`, and `panic` do
not prompt. `add` does not prompt because the caller already holds the value.

### Credential names

A new or renamed credential cannot reuse an existing name. The comparison
ignores case, surrounding spaces, Unicode compatibility forms, and invisible
format characters, and covers vault credentials and External Secrets. A
conflict returns `INVALID_ARGS`. An import without a name uses the host and
appends a number when that name is taken. Duplicates saved by older versions
keep working.

Command-provider registration uses `kind: "provider-add"`; the App labels the
action as executable-code registration rather than browser import. Registration
and use require a trusted App that advertised `command-provider-v1`, always
prompt, and never use the generic headless biometric fallback. Use approvals
have `allowedGrants: ["once"]` and bind the complete operation summary plus the
canonical executable paths, arguments, working directory, and executable hashes.
The daemon verifies the hashes again immediately before execution. No provider
command runs before the release approval succeeds.

The App's ephemeral command test uses `kind: "provider-test"` and
`mode: "provider-command-test"`. It displays the same complete canonical recipe
and hashes, requires fresh authentication, and never falls back to a headless
prompt. Approval starts an acquisition but does not write the candidate to the
vault. Completion returns only a non-secret success message; the daemon
discards the validated value before responding.

`scope_add` on a command provider is another `provider-add` provisioning
approval with `mode: "provider-scope-add"`: the App presents it as a scope
expansion and displays the credential, its current and newly requested scopes,
and the bound recipe before the vault is updated. `scope_rm` only narrows access and does not execute the
provider.

External Secret registration, update, test, and manual refresh use
`external-add`, `external-update`, `external-test`, and `external-refresh`.
They require an App that advertised both `external-secret-v1` and
`external-loader-library-v1`, allow only one-time approval, and have no headless
fallback. The approval summary includes the
provider and reference, canonical Loader and Parse argv, executable hashes,
managed-source hash, bound artifact paths and hashes, working directory,
timeout, scopes, injection settings, and startup/on-demand/interval/staleness
policy. Loaded plaintext never appears in the summary.

Reusable Loader add and update use `external-loader-add` and
`external-loader-update`. They also require
`external-loader-library-v1`. Loader update displays the complete new code
binding plus every dependent External Secret and scope. One approval advances
the Loader revision, every dependent binding, and every dependent Secret
revision in a single encrypted-registry transaction.

## External Secret protocol

External Secret records and reusable Loader definitions live in the separate
encrypted `external-secrets.enc` registry. Schema v2 stores both collections in
one blob so Loader updates and dependent bindings commit atomically. No record
type has a loaded-value field. The separate registry prevents an older daemon
from treating a new optional source field as an empty local Secret.

`ExternalLoaderDefinition` has this shape:

```json
{
  "id": "ldr_...",
  "revision": "ldrr_...",
  "name": "AWS Secrets Manager Loader",
  "program": {
    "command": {"executable": "/bin/bash", "arguments": ["{source}"]},
    "managedSource": {
      "language": "Bash",
      "fileExtension": "sh",
      "contents": "..."
    },
    "artifacts": [],
    "workingDirectory": null,
    "timeoutSeconds": 60
  },
  "defaultParse": null,
  "createdAt": "...",
  "updatedAt": "..."
}
```

`ExternalSecretSource` has this shape:

```json
{
  "provider": "AWS Secrets Manager",
  "reference": "arn:aws:secretsmanager:...:secret:service",
  "configuration": {"region": "us-east-1"},
  "loader": {
    "loaderID": "ldr_...",
    "approvedRevision": "ldrr_..."
  },
  "parseMode": "loader-default",
  "parse": null,
  "refresh": {
    "loadOnStart": true,
    "loadOnDemand": true,
    "intervalSeconds": null,
    "maxStalenessSeconds": 0
  }
}
```

`parseMode` is `loader-default`, `none`, or `custom`. `parse` must be present
only for `custom`. Resolution requires the binding's Loader ID and approved
revision to match the stored definition exactly; it never follows a newer
revision implicitly.

The daemon ignores caller-supplied hashes when registering a Loader or custom
Parse command. It canonicalizes and hashes the Loader executable, Parse
executable, managed source, and every declared artifact. It also detects and automatically binds the primary script
or JAR in recognized interpreter invocations such as `bash loader.sh`,
`python loader.py`, and `java -jar loader.jar`; `artifacts` may list additional
code inputs. Executables and artifacts must be regular files owned by root
or the current user and must not be group- or world-writable. `{source}` must be
one complete argv element and appear exactly once with managed source. Managed
source is limited to 256 KiB. The Loader permits at most 32 artifacts, 64
configuration entries, and 64 KiB of configuration data.

The App-only Loader library operations are:

- `list_external_loaders`: returns non-secret names, revisions, dates, and dependent counts;
- `get_external_loader`: requires fresh authentication and returns one definition;
- `add_external_loader`: requires executable-code approval;
- `update_external_loader`: requires `expectedRevision` and one dependent-impact approval;
- `rm_external_loader`: requires `expectedRevision` and fails while dependents exist.

Add and update requests send an `externalLoader` draft containing only `name`,
`program`, and optional `defaultParse`. The daemon owns the Loader ID, revision,
timestamps, executable hashes, managed-source hash, and artifact hashes returned
in the persisted definition. Extra daemon-owned fields from older clients are
ignored when decoding a draft.

`update_external` also requires `expectedRevision`. Compare-and-swap failures
ask the App to reload instead of overwriting a concurrent edit.

Each run receives a minimal environment plus:

```text
SECRETBROKER_EXTERNAL_PROTOCOL=secretbroker.external-loader.v1
SECRETBROKER_EXTERNAL_OPERATION=load|authenticate
SECRETBROKER_EXTERNAL_TRIGGER=startup|scheduled|manual|demand|test
SECRETBROKER_EXTERNAL_INTERACTION=0|1
SECRETBROKER_EXTERNAL_REFERENCE=<configured reference>
SECRETBROKER_EXTERNAL_CONFIG_JSON=<string-to-string JSON object>
```

`load` exit 0 supplies stdout to the optional Parse command, then validates one
non-empty line of at most 64 KiB. Exit 20 means authentication required, 21
temporarily unavailable, 22 not found, 23 access denied, and 24 invalid
response. Startup and scheduled loads always set interaction to 0 and never
launch Terminal. A foreground exit 20 creates an `xl_...` acquisition, sends an
`ExternalProviderSessionRecipe` to the signed CLI helper, runs the same Loader
with `authenticate` and interaction 1, then retries `load` with interaction 0.
The helper returns status only, never plaintext.

The daemon caches successful values by credential ID and revision. Concurrent
requests join one flight. A configured interval sets the freshness deadline;
only exit 21 or timeout may retain an old value through
`maxStalenessSeconds`. Authentication required, not found, access denied,
invalid output, and integrity failures fail closed. Replacement is atomic.
Panic, removal, update, and app-bound daemon exit clear the cache. A revision
check prevents an old flight from overwriting a newer definition.

On first open, schema-v1 records migrate to schema v2. Each inline Loader
becomes a separate reusable Loader, even when two definitions contain identical
code. The migration performs no code execution or rehashing. It writes the
complete v2 graph atomically. Older daemons reject schema v2; direct downgrade
therefore requires restoring a schema-v1 backup.

An `xl_...` operation is bound to its exact purpose, client, credential, and
configuration revision. A Test ID cannot resume Refresh, and a Refresh ID cannot
resume Test. Delayed provisioning resumes recheck the cache freshness and stale
deadline before delivery. Manual Refresh returns failure when it merely retains
a permitted stale value.

After successful foreground authentication, the daemon retries the
non-interactive load once. If it still requires authentication, the request
fails with a diagnostic.

Startup, scheduled, demand, manual, test, cancellation, timeout, and
configuration-change terminal states are recorded in the audit log. Background
entries use a daemon-internal identity and never include the reference or value.

External Secrets support `exec` and `proxy`; `state` is rejected. App `reveal`
and CLI raw access can use an already cached value after their normal checks,
but neither operation starts a Loader.

## Task

A task allows one MCP server to push to one branch of one GitHub repository, to open
one pull request from it, and to view its pull requests and CI. The operations accept only a verified client with the MCP role:

| Operation | Parameters | Result |
|---|---|---|
| `task_start` | `task` with `repository`, `branch`, optional `minutes` (30, 60, or 120), `purpose`, `operations`, and `base`; optional `account` | `task`, `taskExpiresAt`, `taskLimits`, `taskDeclined` |
| `task_status` | None | The current task. Fails when there is none |
| `task_push` | `push` with `commit`, `directory`, optional `repository` and `branch` | The same and `pushTicket` |
| `task_push_result` | `pushID` | The same, with the outcome in `task.push` |
| `task_pull_request` | `pullRequest` with `title`, `description`, or both | The same as `task_status`, with the outcome in `task.pullRequest` and advice in `taskReport.notes` |
| `task_checks` | Optional `jobID` | The same as `task_status` and `taskReport` |
| `task_end` | None | The ended task |

A task belongs to the process that the audit token identifies and exists only in
daemon memory. Each process has at most one, and a new one replaces it. The
credential must be a stored Secret whose scopes cover the repository on
`github.com` and `api.github.com`.

`operations` lists `push`, `pull-request`, and `view`, each at most once, and is
`["push"]` when absent. `base` is required with `pull-request` and refused without it.
`taskDeclined` lists the requested operations that the user did not allow. An
operation that is not part of the task fails with `POLICY_FORBIDDEN`, without a prompt
and without a request to GitHub. A client sends operations other than `push` only to a
daemon that advertises `task-pull-request-v1`.

The MCP server sends `task_status` before it reads a local repository, so that a
caller without a task cannot make it run Git there.

Branch names are compared byte by byte. The comparison with the default branch
ignores case and Unicode composition, so it refuses more. `INVALID_ARGS` is
returned for names with invisible, unassigned, or private-use characters and for
combining marks that follow another mark or no letter.

The daemon first uses the credential after the approval, to ask GitHub for the
repository's name and default branch. It asks again before each push and refuses
the default branch. It also checks that `base` exists. After a refusal by the user, `task_start` fails for that process
for 10 minutes with `APPROVAL_DENIED`.

`pushTicket` contains `id`, `url`, `password`, and `ref`. The URL has the form
`http://127.0.0.1:<port>/t/<push-id>/<owner>/<repo>.git` and accepts only Git's
smart HTTP requests for a push, with Basic authentication and the one-time
password. The ticket is valid for 15 minutes, for one commit and `ref`. The daemon
reads the whole upload, at most 100 MB, before it contacts GitHub, and refuses
anything but one update of `ref` to that commit. The password is not a
credential for GitHub. While the push is being sent, further requests with the
same password are refused and do not affect it.

The caller fetches the outcome with `task_push_result` and must not infer it from
Git's output or exit status, because Git can print `Everything up-to-date` after
a failed push. `task.push.result` is:

| Value | Meaning |
|---|---|
| `OK` | GitHub confirmed that the branch has the commit |
| `UP_TO_DATE` | The branch already had it |
| `PUSH_REJECTED` | GitHub refused; `message` holds its reason |
| `PUSH_UNKNOWN` | The push may have been sent, but no clear answer arrived |
| `PUSH_NOT_SENT` | It is certain that no push data was sent to GitHub |

A push reduces the count when it is admitted, just before GitHub is contacted.
Pushes approved separately do not reduce it. Only one push of a task runs at a
time.

`task_pull_request` opens the pull request, or edits the one that the task opened. A
`title` has one line of at most 256 characters, and a `description` at most 65,536.
A missing value is not changed. Text that contains the credential is refused. If the
branch has an open pull request into `base` that the task did not open, no change is
sent, and `taskReport.pulls` names it. `task.pullRequest` holds `change` (`open` or
`edit`), `number`, `title` ready for display, `titleHash` and `descriptionHash`
(`sha256:` and the hash of the UTF-8 text), `message`, `at`, and `result`:

| Value | Meaning |
|---|---|
| `OK` | GitHub confirmed the change, or the result was found there afterwards |
| `PR_REJECTED` | GitHub refused; `message` holds its reason |
| `PR_UNKNOWN` | The change may have been made, but no clear answer arrived |
| `PR_NOT_SENT` | It is certain that no change was sent |
| `PR_EXISTS` | The branch has a pull request that the task did not open; `message` names it |

Each attempt reduces the count and is recorded before GitHub is contacted, also when it
only looks for a pull request. After `PR_UNKNOWN` for a new pull request, the next call
first looks for it on GitHub. If that fails, the result is `PR_UNKNOWN` again. If it
finds an earlier attempt with other text, it records that text with `OK` and sends the
new text as an edit, which is another attempt. If that is no longer possible,
`taskReport.hasEarlierText` is `true`, and `task.pullRequest` describes the earlier
text. One change runs at a time.

`task_checks` returns `taskReport` with `commit`, `pulls`, `runs`, `notes`, and `ci`:

| `ci` | Meaning |
|---|---|
| `passed` | Every GitHub Actions run of the commit succeeded or was skipped |
| `failed` | At least one failed |
| `not_passed` | All ended, but at least one neither succeeded nor failed, such as a cancelled run |
| `in_progress` | At least one has not ended, and none failed |
| `none` | There is no run for the commit |
| `unknown` | Not all runs could be read |

With `jobID`, it returns `log` with `job`, `name`, `text`, and `shortened` instead. The
job must belong to the branch and be completed. The log is at most 32 MB after
decompression, and the last 48,000 bytes that end shortly after the last error are
returned. At most 50 unsuccessful jobs and 100 failed steps are listed, and `notes` says
if there are more. Each call reduces the count of views.

One view of a task runs at a time. All tasks together run at most 8 of these operations,
including 4 views, of which 2 read logs. Further calls fail at once with
`POLICY_FORBIDDEN` and are not counted. An operation takes at most 60 seconds, or the
approval timeout if that is shorter, so that the client still receives the outcome. A
view stops when its client disconnects.

`release` with the ID of the task ends it. `list_grants` lists a task with
`kind: "task"` and the additional `task` object. After the time is over, a task
whose change is still being sent stays listed with `finishing: true`. It permits
nothing new, and everything that ends a task still interrupts the change. The `grants_changed` event
has an optional `endedTask`, a sentence about the task that ended last.

## CLI

### Exec

```bash
secretbroker exec --scope <scope> [--ttl 5m] [--account <name>] \
  [--env <NAME>] [--as <label>] -- <command> [arguments...]
```

The daemon returns the grant and injection fields to the CLI or MCP server.
The client starts the child and releases the grant when the child exits.
`materialPath` names a private Netscape jar and `injectEnv.COOKIE_JAR` gives the
same path. When the executable's basename is `curl`, `injectArgs` contains
`--cookie <jar-path>`. The jar is empty for a Secret. A Secret sets
`SECRETBROKER_TOKEN`, its compatibility alias `KEYBROKER_TOKEN`, and the union
of validated names configured on the credential or requested for this call.

Before the request, the client resolves the program the way `execvp` does and
sends the optional `commandTarget` field:

```json
{
  "workingDirectory": "/Users/me/project",
  "files": [
    {"role": "Program", "path": "/Users/me/project/deploy.sh",
     "resolvedPath": "/Users/me/project/deploy.sh", "digest": "<SHA-256>"},
    {"role": "Interpreter", "path": "/bin/sh", "resolvedPath": "/bin/sh", "digest": "<SHA-256>"}
  ],
  "environmentDigest": "<SHA-256 of PATH and DEVELOPER_DIR>"
}
```

The first file is the program named by the command. Up to three more identify
the interpreter of a script, the first script file passed to a known
interpreter, or the program started by `env`. The approval summary shows every
path, and the whole object is part of the reuse key. The daemon relies on the
signed client for these values and does not open the files itself.

After approval the client resolves the target again. If it differs, the client
releases the grant and returns `APPROVAL_DENIED`. Otherwise it starts the
resolved path directly, in the approved directory, without `DYLD_*` variables.
macOS has no call that executes an already opened file, so a replacement between
this check and the launch is not detected. Libraries, imported modules, data
files, other environment variables, and programs that the command starts are not
covered. The program behind an Apple launcher such as `/usr/bin/git` is covered
only through `DEVELOPER_DIR`.

A daemon that receives `exec` without `commandTarget`, as older clients send it,
adds a `WARNING:` line and allows one-time approval only. Older daemons ignore
the field; the new client still refuses to run a target that changed.

`--` separates CLI options from child argv. Exec never converts a Secret into
an HTTP authentication header. A bare curl command therefore authenticates
automatically only when the selected credential supplies cookies. Header
injection belongs to proxy mode.

The child process is outside the broker's trust boundary and can access injected plaintext.

#### Several credentials

```bash
secretbroker exec --credential <scope> [--account <name>] [--env <NAME>] \
  --credential <scope> [--account <name>] [--env <NAME>] ... -- <command> [arguments...]
```

Each `--credential` starts a credential; the `--account` and `--env` after it
belong to it. One `--credential` works like `--scope`. The CLI refuses a second
`--scope`, and `--scope` together with `--credential`. CLIs without this feature
refuse `--credential` because `--scope` is missing. With several credentials, the
request then has `credentials` instead of `scope`, `account`, and
`envNames`:

```json
{
  "op": "exec",
  "credentials": [
    {"scope": "api.github.com", "account": "work", "envNames": ["GH_TOKEN"]},
    {"scope": "registry.npmjs.org", "envNames": ["NPM_TOKEN"]}
  ],
  "command": ["./deploy.sh"]
}
```

The list holds 2 to 8 different credentials that set at most 32 environment
variables together. Stored, on-demand, and External Secrets can be combined.
Before any prompt, the daemon refuses a list that contains:

- a credential that is missing, expired, or matches more than one;
- the same credential twice;
- the same variable name for two credentials;
- a credential without a variable name;
- a browser login, because a command has only one `COOKIE_JAR`.

`envNames` replaces the names stored with the credential; without it the stored
names apply. The response has one grant and only those names in `injectEnv`. It
does not set `SECRETBROKER_TOKEN`, `KEYBROKER_TOKEN`, or `COOKIE_JAR`, and it
creates no files, so `materialPath` is absent.

One approval covers the whole list, and the strictest policy among the
credentials applies: a sensitive credential, or one with `each-time`, makes the
daemon ask every time, and the shortest window applies. Reuse needs the same set
of credentials, variable names, command, directory, and program. The order of
the list does not matter. An approval for a set never covers a part of it or a
larger set.

Either every value is delivered or none is. If a credential is refused, changed,
removed, or cannot be loaded, the error names it and the command does not start.
A change to the value or delivery of any of them, or its removal, ends the
grant.

A daemon that supports this lists `multiple-credentials-v1` in the
`capabilities` of `hello_ok`. Clients must check for it before they send
`credentials`. An older daemon ignores the field and refuses the request because
`scope` is missing. Other operations refuse `credentials`.

### Command provider registration

```bash
secretbroker provider add --name <name> \
  --scope <scope> [--env-name <NAME>] [--header <name>] \
  [--sign-in <command> ...] --credential <command> [--parse <command>] \
  [--cwd <absolute-directory>] [--timeout <duration>]
```

`--interactive` and `--capture` remain accepted as compatibility aliases for
`--sign-in` and `--credential`; callers must not mix a current and legacy name
for the same field.

The App and CLI expose one non-cookie kind: **Secret**. New requests omit
`type`. For compatibility, the daemon still accepts `token`, `api-key`, and
`secret` in that field and normalizes all three to the canonical wire value
`token`. The `envNames` and `header` fields, not `type`, control delivery.

The corresponding management request uses `op: "add_command"` with a
`commandSource` object:

```json
{
  "capture": {"executable":"/opt/homebrew/bin/cloudctl","arguments":["token","print"]},
  "interactive": [
    {"executable":"/opt/homebrew/bin/cloudctl","arguments":["login"]}
  ],
  "parse": {"executable":"/opt/homebrew/bin/jq","arguments":["-er",".access_token"]},
  "workingDirectory": "/Users/example/project",
  "timeoutSeconds": 600
}
```

The wire names `interactive` and `capture` remain for compatibility. The App
and CLI call them **Sign-in commands** and **Credential command**. `parse` is
optional. Credential stdout is limited to 64 KiB and sent to Parse through
stdin, without an intermediate plaintext file. Without Parse, SecretBroker
validates Credential stdout directly.

The daemon accepts non-cookie secrets only, requires at least one scope,
allows at most eight Sign-in steps, and stores argv rather than a shell
string. Every executable must resolve to a regular executable file owned by root
or the current user and must not be group- or world-writable. Registration
stores its canonical path and SHA-256 hash. Parse is subject to the same
canonicalization, permission, ownership, and hash checks. The final result is
limited to 64 KiB and must be one non-empty UTF-8 line without NUL bytes;
exactly one final newline is removed.

Provider values support `exec` and `proxy` delivery. `state`, `raw`, reveal, and
copy are rejected because the value is never persisted in the vault. Exec
values are request-scoped. Proxy values remain in broker memory only until the
grant is released, expires, exhausts its uses, or panic runs.

The App may submit the same `commandSource` with `op: "test_command"`. Only a
verified App with `command-provider-v1` may call it. The daemon first runs
Credential → Parse. If that pipeline fails or times out, it runs the Sign-in
steps in Terminal and retries. The App polls and resumes the operation through
the normal acquisition fields. A test value is bound to the App process and
cannot be consumed by `exec` or `proxy`.

### Command acquisition

An initial `exec` or `grant` response can contain a non-secret acquisition:

```json
{
  "ok": true,
  "requestID": "...",
  "acquisition": {
    "id": "aq_...",
    "state": "capturing",
    "credentialName": "cloud-session",
    "mayRequireInteraction": true,
    "createdAt": "2026-08-04T12:00:00Z",
    "deadline": "2026-08-04T12:10:00Z",
    "message": "Trying the provider without interaction"
  }
}
```

States are `capturing`, `awaiting-terminal`, `interactive`, `ready`, `failed`,
`cancelled`, and `timed-out`. The original verified client polls with
`acquisition_status`, cancels with `acquisition_cancel`, then repeats the exact
original request with `acquisitionID` after `ready`. The daemon binds the ID to
the socket-derived client session, credential, request fingerprint, and
deadline; changing the original operation is rejected. A ready value is
single-consumption. The original client renews a five-second lease while
polling. If it disappears, the daemon cancels the job and discards the value.
Terminal tombstones remain observable for 30 seconds and are then removed.

For [several credentials](#several-credentials), one acquisition with an `ag_`
ID covers all values that must be loaded. They load at the same time.
`credentialName` and `message` describe the one that needs the user, or the one
that failed. The state is `ready` only when all are. If one fails, the daemon
cancels the others and discards their values.

When interaction is necessary, the daemon pushes `provider_launch` to the
trusted app. The app opens an owner-only Terminal launcher containing the
acquisition ID, one-time challenge, and non-secret broker routing paths. The
signed CLI connects with `hello_provider` over a dedicated authenticated
connection on the main owner-only broker socket. After challenge and peer
verification, the daemon sends the resolved recipe. Sign-in steps inherit the
Terminal; Credential and Parse are private. Provider events may carry the final
value only on this helper channel. They are never sent to the request client,
approval app, audit log, or MCP response.

`provider_launch.sessionKind` is `command` or `external`. A `provider_control`
`run` frame must contain exactly one matching command or External recipe; a
`cancel` frame contains neither. The signed helper rejects ambiguous frames.

Timeout, cancellation, panic, credential deletion, and failure terminate the
provider process group and discard acquisition material.

### State

```bash
secretbroker state --scope <scope> \
  [--format playwright|netscape|header] \
  [--ttl 5m] [--account <name>]
```

With `--json`, `stateFile` includes `path`, `format`, `scope`, `grantID`,
and `expiresAt`. Human output is the path only. The default format is
`playwright`. The owner-only file holds plaintext cookies and remains readable
until broker cleanup. The daemon writes empty cookie state for a local Secret.
A reader can reuse or copy the contents independently of the grant.

### Grant

```bash
secretbroker grant --scope <scope> [--ttl 5m] [--max-uses 1] \
  [--account <name>] [--json]
```

JSON output includes `proxyEndpoint`, `proxyToken`, and the `grant` object.
The proxy token authenticates to the local proxy. The broker holds the selected
upstream credential and attaches it during forwarding. See [Reverse proxy](#reverse-proxy)
for request semantics.

### Git

```bash
secretbroker git --scope <host> [--account <name>] [--as <label>] -- <git arguments...>
```

The CLI asks the daemon for an `exec` grant with the complete argument list,
`["git", ...]`, and a `commandContext` that describes the repository. Both are
displayed and bound to a reusable approval. The CLI inspects the repository
again after approval and stops if its settings, remotes, branch, or hooks
changed.

`<git arguments>` must be one of `clone`, `fetch`, `pull`, `push`, `ls-remote`,
`remote update|show|prune|set-head`, `submodule update`, or
`lfs fetch|pull|push`. Before the command only `-C`, `--git-dir`, `--work-tree`,
and `--no-pager` are accepted. Each command accepts a fixed list of options,
written in full. Any other option, an abbreviated name, and an argument that
starts with `-` after `--` return `INVALID_ARGS` before any prompt. The list
leaves out options that name a program or load settings, `--edit`, signing and
signature checks, interactive rebase, and `--stdin`. A `pull` that the
configuration turns into an interactive rebase is refused unless the arguments
include `--rebase` or `--no-rebase`.

A temporary `GIT_ASKPASS` helper answers Git's password prompts. It compares the
URL in each prompt with the approved scope, including its path, and answers only
for HTTPS on the default port, or HTTP for a loopback scope. Any other server
gets no answer. The wrapper also:

- limits Git to the HTTPS transport, plus HTTP for a loopback scope;
- passes `credential.username=x-access-token` and `credential.useHttpPath=true`,
  clears configured credential helpers, and disables terminal prompting;
- passes only these variables from the caller: `PATH`, `HOME`, `USER`, `LOGNAME`,
  `TMPDIR`, `XDG_CONFIG_HOME`, `TERM`, `NO_COLOR`, `TZ`, `LANG`, `LANGUAGE`,
  `LC_ALL`, `LC_COLLATE`, `LC_CTYPE`, `LC_MESSAGES`, `LC_MONETARY`, `LC_NUMERIC`,
  `LC_TIME`, `EMAIL`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `GIT_LFS_SKIP_SMUDGE`,
  `GIT_AUTHOR_*` and `GIT_COMMITTER_*` with `NAME`, `EMAIL`, or `DATE`, and
  `http_proxy`, `https_proxy`, `all_proxy`, and `no_proxy` in either case;
- sets `GIT_EDITOR` and `GIT_SEQUENCE_EDITOR` to do nothing and
  `GIT_SSH_COMMAND` to a program that always fails;
- removes relative directories from `PATH`;
- runs Git without trace2 output, including targets from Git configuration;
- refuses inherited variables that select another repository, such as `GIT_DIR`;
- refuses `http.sslVerify=false` when it applies to the approved host.

Git and every program it starts can read the Secret from the environment, and
the prompt says so. Lines that start with `WARNING:` name the hooks this command
can run and the settings recognized as starting a program or changing how the
server is reached. They also report submodules, whose settings and hooks are not
inspected. A `clone` reports submodules when it has `--recurse-submodules` or
`--recursive`. This list is not exhaustive. When Git LFS can run, the prompt
shows the resolved `git-lfs` path and binds its content. That covers `lfs`
commands, configured LFS filters in commands that update files, and a push whose
`pre-push` hook mentions LFS or runs while an LFS filter is configured. An `lfs`
command fails if the program is missing.

Before a `clone`, the new repository does not exist. Settings that depend on its
directory, such as `includeIf "gitdir:..."`, are therefore not inspected. A
global `core.hooksPath` or `init.templateDir` is reported, but the hooks in that
directory are neither listed nor bound. There is no MCP Git wrapper.

`commandContext` is an optional `exec` field:

```json
{
  "details": ["Branch: main", "Remote: origin https://github.com/owner/repo.git (push)"],
  "warnings": ["Repository hooks can run programs that read the credential: pre-push"],
  "digest": "<SHA-256 of all inspected state>"
}
```

The two lists hold at most 48 lines together, each up to 400 characters. Older
daemons ignore the field but still display and bind the arguments. A daemon that
supports it rejects the command `["git"]` with no arguments, which older CLIs
send for every Git operation. Update the CLI and daemon together.

### Raw

```bash
secretbroker get --scope <scope> [--account <name>] --raw [--json]
```

This operation requires a trusted caller, `SECRETBROKER_ALLOW_RAW=1` in the
daemon's environment, and fresh daemon-side authentication. It writes the
Secret or semicolon-separated cookie pairs to stdout, under `rawValue` with
`--json`. The audit records raw exposure. A Command Provider cannot supply
raw output. An External Secret requires an already cached Ready or Stale
value. This operation creates no grant.

### App reveal and copy

`reveal` is an App-only management RPC. The daemon requires a trusted peer with
the App role and performs fresh daemon-side authentication before returning a
stored value. The CLI does not advertise this operation. A compatibility CLI
request for `reveal` is rejected because the CLI peer does not have the App
role. Command Provider values cannot be revealed or copied because the vault
never stores them. An External Secret can be revealed or copied only while a
Ready or Stale value already exists in daemon memory; reveal never starts a Loader.

### Edit a stored Secret

`update_credential` changes a Secret entered with `add`. The daemon accepts it
only from the signed App, and the CLI does not offer it. Browser sessions,
Command Providers, and External Secrets are rejected with `INVALID_ARGS`.

| Field | Effect |
|---|---|
| `credentialSetID` | Required. |
| `name` | New name. A change must follow the [credential name](#credential-names) rules. |
| `value` | New value. It must not be empty. |
| `envNames` | Replaces the list. An empty array restores the default. |
| `header` | Replaces the proxy header. An empty string restores the default. |

An omitted field keeps its current value. The response contains the updated
masked listing entry and never the old or new value. The daemon writes the vault
before it applies the change, so a failed write changes nothing.

Every change clears reusable approvals and cancels a pending request for the
credential. Changing `value`, `envNames`, or `header` also revokes its active
grants. The audit log records `credential-rename` when only the name changed and
`credential-update` otherwise, without the value. A request that matches the
stored settings succeeds without an audit event.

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
update_credential (App only)
get_external (App only)
add_external (App only)
update_external (App only)
test_external (App only)
refresh_external (App only)
scope add
scope rm
policy set
policy rm
policy list
rm
release
```

Run `secretbroker help` for parameters.

`release` takes a `grantID` and removes that grant's proxy access and
broker-managed files. Use `secretbroker release --grant <id>` with the ID
printed by `grant`, or with `grant.grantID` from the JSON receipt. Release
by the CLI or MCP leaves cached approvals intact. When the App releases a grant,
the daemon also forgets the cached approval that issued it.

`release` also accepts the `ap_` ID of a cached approval from `list_grants`.
The next identical request asks again; grants already issued stay active.
Ending access needs no approval.

`list_grants` returns `activeGrants`: `grants`, `count`, and `nextExpiry`.
`count` can exceed the number of returned items. Each item has `id`, `kind`
(`grant` or `remembered-approval`), `credentialName`, `scope`, `mode`,
`operation`, `client`, `startedAt`, `expiresAt`, and `limits`. Access for several
credentials is one item whose `credentials` lists them as in the
[approval request](#approval); releasing it ends access to all. `expiresAt` is
absent when access lasts until the daemon stops. Readers must accept unknown
kinds and more than one limit.

An approver that advertises `active-grants-v1` receives the count on connection
and whenever it changes:

```json
{"op":"grants_changed","count":2,"nextExpiry":"2026-01-01T00:05:00Z"}
```

`panic` withdraws pending approvals, clears approval reuse, revokes grants,
cancels active acquisitions, clears cached External Secret values, and removes
temporary material. Stored credentials and policies remain available. A
previously admitted HTTP request or running exec/Git child can continue, and copied
material remains accessible to its recipient. A successful response includes
a human-readable `message` and may include a `panic` object.

```json
{
  "revokedGrants": 2,
  "revokedProxyGrants": 1,
  "cancelledAcquisitions": 1,
  "clearedExternalSecrets": 0
}
```

`revokedGrants` counts revoked grant records across all delivery modes.
`revokedProxyGrants` describes active proxy material records discarded during
the same operation. `cancelledAcquisitions` includes Command Provider and
External Secret request jobs. `clearedExternalSecrets` counts cached values
cleared from memory. Older daemons return a `message` without the object.

## MCP

The server speaks newline-delimited JSON-RPC 2.0 over standard input/output.
The tool examples below show the `arguments` object for a `tools/call`
request. Successful calls return a text content item containing JSON. The MCP
host can include tool results in the model context.

### Tools

`sb_list_scopes`

```json
{}
```

Returns scope, type, sensitivity, expiry, `source_kind`, and
`may_require_interaction` metadata. `source_kind: "on-demand"` identifies a
Command Provider. `source_kind: "external"` includes an `availability` state
without exposing its reference, configuration, recipe, or value.

`sb_exec`

```json
{
  "scope": "api.github.com",
  "command": ["gh", "api", "user"],
  "env_name": "GH_TOKEN",
  "account": "work",
  "ttl": "5m",
  "client_label": "github-agent"
}
```

For [several credentials](#several-credentials), pass `credentials` instead of
`scope`, `account`, and `env_name`:

```json
{
  "credentials": [
    {"scope": "api.github.com", "account": "work", "env_name": "GH_TOKEN"},
    {"scope": "registry.npmjs.org", "env_name": ["NPM_TOKEN", "NODE_AUTH_TOKEN"]}
  ],
  "command": ["./deploy.sh"]
}
```

Unknown keys in an entry are refused. A list with one entry works like the
single form.

Returns `exit_code`, `stdout`, `stderr`, and `grant_id`. Output capture
drains both streams concurrently, caps each at 4 MiB, and replaces exact known
injected values with `[REDACTED]` where possible. Treat the returned streams
as potentially sensitive, including any upstream data the command prints.

During acquisition of a Command Provider value or External Secret, `sb_exec`
and `sb_grant` keep the original tool call pending. When sign-in is required,
the call resumes after the Terminal session and acquisition complete.
`notifications/cancelled` and `$/cancelRequest` withdraw a pending approval,
including the initial prompt before acquisition starts. If an acquisition is in
progress, cancellation also cancels the acquisition and its process group.
MCP stdout remains JSON-RPC-only throughout the flow.

With a `window` policy, a repeated identical call to the same running server can
proceed without another prompt. See [Approval](#approval).

`sb_get_state_file`

```json
{"scope":".example.com","format":"playwright","ttl":"5m","client_label":"browser-agent"}
```

Returns `path`, `format`, `scope`, and `grant_id`. The path points to
owner-only plaintext cookie state. The default format is `playwright`.

`sb_grant`

```json
{
  "scope": "api.example.com/v1",
  "account": "example-local",
  "ttl": "5m",
  "max_uses": 1
}
```

Returns `endpoint`, `proxy_token`, `grant_id`, `scope`, and `max_uses`.
The caller makes the HTTP request separately using the endpoint and proxy
token. There is no MCP tool to make that request or release the grant.

`sb_request_scope`

```json
{"scope":"api.example.com","browser":"chrome","profile":"Default","client_label":"agent"}
```

The import requires one-time user approval. On success the result includes
`scope`, `imported_cookies` (cookie names), and `message`.

`sb_task_start`

```json
{
  "repository": "acme/web",
  "branch": "fix-login",
  "operations": ["push", "pull-request", "view"],
  "target_branch": "main",
  "minutes": 60,
  "purpose": "Fix the login timeout",
  "account": "github-work"
}
```

Asks the user to approve a [task](#task). Returns `status: "started"`,
`repository`, `branch`, `pushes_left`, `expires_at`, and `next_step`. `minutes` is
30, 60, or 120, and 60 by default. `operations` is `["push"]` by default, and
`target_branch` is required only with `pull-request`. With more than `push`, the
result also has `allowed`, `not_allowed` if the user removed something,
`target_branch`, and, for the allowed operations, `pull_request_attempts_left` and
`views_left`.

`sb_task_push`

```json
{"directory": "/Users/me/code/web", "overwrite": false}
```

Pushes the commit checked out in `directory` to the branch of the task.
Uncommitted changes, Git hooks, and Git LFS files are not included.
`overwrite: true` replaces commits on the branch that the local history does not
contain. An optional `branch` or `repository` outside the task asks the user for
that one push.

Returns `status`, `commit`, `previous_commit`, `pushes_left`, `expires_at`, and,
when useful, `message` and `next_step`. `status` is `pushed`, `up_to_date`,
`rejected`, `unknown`, or `not_sent`. All but the first two also set
`isError: true`. After `unknown`, do not report success.

`sb_task_pull_request`

```json
{"title": "Fix the login timeout", "description": "Why and how"}
```

Opens the pull request of the task, or edits the texts of the one it opened. The first
call needs a `title`. Any other argument is refused. Returns `status`, `number`, `url`,
`target_branch`, the remaining uses, `expires_at`, and, when useful, `message` and
`next_step`. `status` is `opened`, `updated`, `exists` (the branch has a pull request
that the task did not open), `opened_with_earlier_text`, `rejected`, `unknown`, or
`not_sent`. All but the first two also set `isError: true`. After
`opened_with_earlier_text`, the text of this call is not published. `title` then has the
published title.

`sb_task_checks`

```json
{"job": 70001}
```

Without `job`, returns `ci`, `commit`, `pull_requests`, `runs` with the jobs that did not
succeed, `notes`, and the remaining uses. With `job`, returns `log`, `log_warning`,
`log_is_shortened`, `job`, and `job_name`. Titles, names, and logs come from others.

`sb_task_end`

```json
{}
```

Ends the task and returns its `repository`, `branch`, and remaining uses.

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

The grant fixes the upstream host and approved path prefix. The proxy strips
caller-supplied Host, proxy token, Cookie, Authorization, the configured
credential header if any, and the relevant connection and framing headers.
It injects the selected cookies, a Bearer credential, or the configured
credential header.
An upstream `Set-Cookie` header is returned to the caller. The proxy does not
store it or add it to later requests, for the same grant or any other. Because
caller-supplied `Cookie` headers are stripped, a flow that depends on cookies
set during the exchange needs another delivery mode.
Only exact `localhost` and `127.x.x.x` loopback hosts use plaintext HTTP
upstream; lookalike DNS names such as `localhost.example.com` use HTTPS.

The proxy percent-decodes and normalizes the request path before checking the
grant prefix. A path that still contains `%` after one decode is rejected with
400, preventing an upstream second decode from reintroducing dot segments.

A request consumes one use at admission, before any upstream response. The
limit applies to requests, including ones that fail upstream. The proxy
buffers the upstream response and returns its status, headers, and body with
adjusted transport framing. Redirects return to the caller. The broker
does not redact sensitive response data or credential values an upstream
echoes.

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

Provider lifecycle events record start, interactive handoff, ready, failure,
cancellation, and timeout using acquisition IDs and non-secret state messages.
External load, refresh, and test events use the same non-secret lifecycle model.
Commands may appear in the approval summary, but captured stdout and credential
values never appear in audit fields.

The audit file is append-only by convention and owner-only by permissions. `audit --verify` rejects malformed records and hash mismatches. Rotation starts a new independent chain.

### Event details

`detail` is an optional string that holds a JSON object. Readers must ignore
fields they do not know:

| Field | Meaning |
|---|---|
| `credentialName` | Credential name when the event was recorded |
| `operation` | The operation text shown for approval, such as the command, directory, and program |
| `reusedApproval` | `true` when an earlier approval was reused without asking |
| `expiresAt` | When access ends or would have ended |
| `limits` | Array of `operation`, `max`, and `remaining` |
| `endReason` | `released`, `ended-by-user`, `expired`, or `used-up` |
| `unchanged` | `true` when the request had nothing to change |
| `notShown` | `true` when a request that needed approval ended before the user saw it |
| `task` | The task and, for a push, its commits and answer. See [task events](#task-events) |
| `credentials` | Every credential of a command that used several, with `id`, `name`, `scope`, and `envNames`. The event has no `credentialSetID` |

Text that a request can choose is limited before it is recorded: 256 bytes for
the caller's name, 2,048 for `scope`, and 128 for identifiers. At most 16
capabilities are recorded. A longer text keeps its start and end, with
`…[N bytes omitted]…` between them.

An operation can contain sensitive arguments. It has the same escaping as the
approval prompt and holds at most 8,192 bytes; the approval limits apply before
that. Known values of the selected credential are replaced with `[REDACTED]` in
their plain, escaped, shell-quoted, and percent-encoded forms, both in the
operation and in the caller's name. Other encodings,
such as Base64, cookie values shorter than four characters, and secrets that do
not belong to the credential are not recognized. An on-demand value is known
only after it loads, and a replaced value is no longer known. Pass secrets through the environment, not as arguments.

`hash` does not cover `detail`. A second chain does:
`detailHash = SHA256(previous detailHash + hash + detail)`, starting at
`genesis` and skipping events without details. Daemons that do not know these
fields ignore them and still verify the log; current daemons verify both
chains. Removing the details of the newest events cannot be detected, like
removing the newest events themselves while the daemon is stopped.

### Rotation and retention

A log larger than `SECRETBROKER_AUDIT_MAX_BYTES` is verified in the background,
then renamed to `audit.log.1`. If it was changed or lost records, it is kept as
a damaged log instead, with a notice. The file that `audit.log.1` replaces is
also verified, then condensed into `audit.log.kept`. That file is a chain of its
own and has a separate limit for each kind of record:

| Kind | Limit relative to the rotation size |
|---|---|
| The user agreed, or acted in the App | 1 |
| The user was asked, and refused or did not answer | 1/4 |
| A credential was added or lost a scope without approval | 1/4 |
| Other changes that need no approval, such as a stricter policy | 1/4 |
| Credential use without asking, and the end of any access | 1/2 |

Interruptions of the log are kept with the first kind. Requests that had no
effect are not kept, such as ending an unknown grant, or requests that ended
before the user saw them. A kind can displace only its own older records, so
requests that the user did not approve cannot remove approvals. When a kind
exceeds its limit, its oldest records are removed. The three files together stay
below about four and a half times the rotation size, plus records written while
a rotation runs. If a rotation fails, the log keeps growing instead of losing
records.

The files name each other, so a missing or replaced one is noticed. A log that
replaces another starts with an event of mode `audit-retention`. Its `detail`
holds `previousLog`, the last `hash` of `audit.log.1` at that time. The field is
absent when the previous log was missing. `audit.log.kept` starts with the same
mode and holds `nextLog`, the first `hash` of the log that follows it, and
`coverage`. Responses to `audit` omit these events.

Older daemons use `audit.log` and `audit.log.1` as before and ignore
`audit.log.kept`. Their rotation replaces `audit.log.1` without condensing it.

### Reading history

`audit` without `limit` returns the events of `audit.log` in `audit`, oldest
first and without details. With `limit` (1 to 200) it returns `auditPage`,
newest first, across all three files:

```json
{"op":"audit","limit":100,"credentialSetID":"cs_...","outcome":"denied"}
```

`credentialSetID` also finds events that list the credential in `credentials`.
`outcome` is `allowed`, `denied`, `no-answer`, `failed`, or `ended`. `since`
also applies. `nextCursor` is opaque; send it as `cursor` for the next page. If
its file was condensed meanwhile, records from one second can repeat. A page can
hold fewer events than `limit`. `coverage` tells how far the history reaches:

| Field | Meaning |
|---|---|
| `recordsSince` | Time of the oldest record |
| `completeSince` | Present when older records are missing or may be; every record since then is present |
| `approvalsSince`, `refusalsSince`, `credentialChangesSince`, `changesSince`, `usesSince` | Present with `completeSince`; every record of that kind since then is present |

What happened before the oldest log is unknown, for example because an earlier
version removed it, and counts as missing. A file that is missing or damaged, and
an interval in which records could not be written, move all dates to the time
after it. They stay there when the damaged file is moved away.

`audit` with `verify: true` checks all three files and adds `auditChain` with
`intact` and `verifiedEvents`.

### Management events

Management changes are audited when they succeed, are denied, time out, or fail
for lack of an App. Modes are `add`, `import`, `scope-add`, `scope-rm`,
`policy-set`, `policy-rm`, `credential-rename`, `credential-update`, `rm`,
`release`, and `panic`, with a `provider-` prefix for command-provider scope
changes. For `add`, scope, policy, credential edit, and `rm` events, `scope`
holds a description that names the credential or policy and the change.
`issuedVia` is the approval kind, `app` for a change made in the App, or absent
when no approval was needed; `decision` is then `n/a`. Mode `expire` records
access that ended by time or use limit. Access that ends because a credential is
edited or deleted, or by `panic`, has no event of its own. Credential edits name
what changed, never the old or new value.

When the daemon cannot start because of the vault, its key, the External Secret
settings, or the policies, it records mode `start-failed` with result
`START_FAILED`. `scope` holds the cause as named in `daemon.log`, such as
`key-missing`. A cause that repeats without another event in between is recorded
once. The failed start does not change the credential files.

### Damaged log

At startup the daemon verifies `audit.log`, and rotation verifies each file it
handles. If verification fails, the daemon renames the file without changing its
contents. A damaged `audit.log` is followed by a new chain:

| New name | Finding |
|---|---|
| `audit.log.incomplete-<time>` | Only the last record is malformed, and it has no line ending |
| `audit.log.invalid-<time>` | Any other failure, including an unreadable file or a hash mismatch |

An interrupted write leaves an incomplete last record, but so can an edit. The
daemon reports both findings as an interrupted chain and never calls either one
harmless. An event in the current chain has mode `audit-recovery` and result
`CHAIN_INTERRUPTED`. Its `scope` holds the new file name, the number of valid
events before the damage, and the SHA-256 of the kept file. If the rename
fails, the daemon does not start.

The notice remains, including after a restart, until the kept file is moved
out of the support directory. Older daemons refuse to start on a damaged log
and ignore kept files.

### Failed writes

Operations continue when an audit record cannot be written. While writes fail,
every response to a trusted client carries a top-level `warnings` array of
strings. The CLI prints each warning to standard error. MCP adds a separate
text item that starts with `WARNING:` after the tool result. Exit codes and
`isError` do not change. Older clients ignore the field.

A record is written completely or removed again, and a lost event does not
advance the chain. When writes work again, an event with mode `audit-gap` and
result `WRITE_FAILED` records how many events were lost, before the next event.
The count covers the current daemon process.

### Notices

`status` returns current problems in `auditNotices`, and `audit --verify`
prints them after its result. The daemon also sends the full list to the App on
connection and whenever it changes. An empty list clears earlier notices:

```json
{"op":"audit_notice","notices":["The audit log failed verification. ..."]}
```

Older Apps ignore this frame.

This design is tamper-evident within a retained file, not tamper-proof against the same user.

### Task events

Tasks use the modes `task-start`, `task-push`, `task-pull-request`, `task-view`, and
`task-end`, with the task's ID
as the grant ID. `issuedVia` is `task` for a push that the task covered and
`each-time` for one with its own approval.

A push has two events with the same request ID: `STARTED` before the MCP server
receives the ticket, and its outcome. A `STARTED` event without an outcome means
that SecretBroker stopped in between. A covered push does not begin until its
first event is written. The same applies to a change of a pull request.

The first view of the status, the first view of a log, and every 25th view have a
`task-view` event with the number of views so far, written before GitHub is contacted.
Other views only check that the log is writable. The `task-end` event
has the totals in `task.views` as `status` and `logs`. If the audit log cannot be
written, changes of a pull request and views are refused.

In `detail`, `task` holds the fields of the approval request and `push` with
`oldCommit`, `newCommit`, `result`, `message`, and `at`. `pullRequest` holds the fields
listed under [task](#task), without the full texts. `endReason` can also be
`replaced`, `agent-exited`, `credential-changed`, `policy-changed`, or `revoked`.

## Known limitations

- Contract `0.1` exposes Swift property names on the wire. Consumers should use the documented JSON fields and pin the contract version.
- Browser state contains cookies but not localStorage.
- Exec approval does not constrain the child process's network destinations.
- The state-file path exposes plaintext to same-user readers.
- The proxy buffers bodies and implements a small HTTP/1.1 subset.
- The approval transport is an audit-token-authenticated Unix-socket peer, not XPC.
- Command providers run current-user executables without sandboxing. The helper
  and daemon handle the acquired plaintext in process memory, and Swift cannot
  guarantee physical zeroization of string storage.
- External Loaders and Parse commands have the same current-user authority.
  Cached values live in Swift string storage until lifecycle cleanup; Swift
  cannot guarantee physical zeroization of every historical memory copy.
- Ad-hoc output from `package-app.sh` is a development packaging preview and
  cannot satisfy production peer authentication.
- `release.sh` requires a Developer ID Application identity and notarization profile, enables the hardened runtime, saves the notarization log, staples the app ticket, and emits a SHA-256 checksum.
