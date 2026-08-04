# User Experience and Approval Behavior

This document describes what users and automation clients see. The wire-level details live in [interface-contract.md](interface-contract.md).

## Mental model

SecretBroker has three participants:

- the user owns credentials and approves access;
- the agent or local tool requests an operation;
- the broker stores credentials, enforces policy, injects material, and records an audit event.

The approval dialog authorizes an operation. It does not prove that the child process is safe or confine that process to the displayed scope.

## Components

```text
Agent or script
  ├── secretbroker CLI ─────────┐
  ├── secretbroker-mcp ─────────┼── secretbrokerd ── vault / policy / audit
  └── loopback proxy grant ──┘        │
                                      └── SecretBrokerApp approval channel
```

The daemon owns stored credentials and temporary grants. The app presents approval, reveal, copy, and policy-management interfaces.

## First launch

1. Build and package SecretBroker.
2. Start the daemon with `SECRETBROKER_APPROVER_ID=<10-character Team ID>`.
3. Open the menu-bar app.
4. Register the MCP server if needed.
5. Import a browser session or add a token.

The menu shows a green indicator when the app can reach the daemon and a red indicator when it cannot.

The first browser import may ask for access to the browser's Safe Storage Keychain item. The user should verify the requester before approving it.

## Credential management

### Add a token or API key

The Add form asks for:

- name;
- type;
- one or more scopes;
- optional environment-variable names;
- value.

The value uses a secure text field. The CLI reads values from standard input rather than argv.

### Import browser cookies

Browser import asks for a scope, browser, profile, and optional name. Live import stores a browser/profile reference. Snapshot import stores the current decrypted cookies.

Agent-initiated import always prompts. The dialog displays:

- the daemon-verified code identity and separately marked self-reported label;
- browser and profile;
- requested scope;
- cookie count and names.

The agent receives names and count, not values.

### Reveal and copy

Reveal and copy require Touch ID or the account password. The daemon also checks that the caller matches the configured approval-app signing identity.

Copied values clear after 30 seconds if the clipboard still contains the copied value. Another application may read the value before then.

### Delete

Delete asks for confirmation and permanently removes the encrypted credential from the current vault. Active material already issued for that credential remains valid until release, expiry, or panic.

### Panic

“Revoke All Grants”:

- revokes active grants;
- clears cached session and window approvals;
- revokes proxy grants;
- removes temporary material;
- writes an audit event.

It does not delete stored credentials.

## Credential-use modes

### Exec

The CLI or MCP server requests approval, receives temporary material, and starts a child process.

For cookies, SecretBroker creates a private Netscape cookie jar. For tokens, it adds `SECRETBROKER_TOKEN` and configured environment-variable names.

The child process is trusted code from SecretBroker's perspective. It can read and expose injected values. The MCP server removes exact known values from captured stdout and stderr, caps each stream at 4 MiB, and marks truncated output. Encoding or transforming a value may bypass redaction.

### State file

SecretBroker creates a Playwright state file, Netscape cookie jar, or cookie-header file and returns the path.

The file uses owner-only permissions and expires with the grant. Any same-user process that reads the file while it exists can access its contents.

### Reverse proxy

SecretBroker returns a loopback endpoint and proxy token. The caller sends requests to that endpoint. The proxy:

- validates the token and grant;
- fixes the upstream host at grant creation;
- strips client-provided cookie, authorization, and proxy-token headers;
- injects the selected credential;
- refuses automatic redirect following;
- decrements the remaining-use count.

### Raw output

The CLI raw path is disabled by default. The app reveal path intentionally displays plaintext after user authentication and daemon-side caller verification. MCP does not register a raw tool.

## Approval dialog

A release request displays:

```text
“client-label” wants to access api.example.com
Credential: work · Mode: exec
Command: curl --fail --silent https://api.example.com/user
Sensitive credential — approve only if you initiated this request.

[Approve Once] [Approve for 5 Minutes] [Approve for Session] [Deny]
```

The app asks for Touch ID or the account password after the user selects an approval option. The requesting call waits until approval, denial, disconnect, or timeout.

### Approval modes

| Mode | Behavior |
|---|---|
| `each-time` | Prompt for every request |
| `session` | Reuse approval for the daemon session |
| `window` | Reuse approval until a fixed time |
| `auto` | Skip the prompt |

Sensitive credentials downgrade `auto` to `each-time`. Panic clears session and window state.

Session and window approvals apply to the exact scope, validated code
identity/CDHash, credential content fingerprint, mode, and operation summary.
Changing an executable build, argument, injection name, state format,
credential value, live-cookie account, or mode requires a new approval.

The authenticated client is the signed SecretBroker CLI, MCP server, or app—not an
individual agent behind that client. Therefore identical requests made through
the same signed binary share its session/window approval. Self-reported labels
are display-only and do not create per-agent isolation.

The default timeout is 60 seconds. A timeout returns `APPROVAL_TIMEOUT`.

### No connected app

The daemon attempts local biometric authentication when no approval app is connected. Development mode can bypass this with `SECRETBROKER_DEV_APPROVE=1`; never use that flag with real credentials.

### Approval-app trust

The daemon fails closed unless `SECRETBROKER_APPROVER_ID` contains the signing Team
ID and the peer satisfies an Apple-anchored requirement for the fixed
`com.secretbroker.app` identifier. Debug builds accept unsigned peers only when
`SECRETBROKER_DEV_ALLOW_UNSIGNED=1` is explicitly set.

## Live cookies

| Event | Result |
|---|---|
| Live import | Store the browser/profile reference |
| Browser refreshes the login | Next request reads current cookies |
| Login expires | Request returns `CREDENTIAL_EXPIRED` |
| User signs in again | Next request can recover without re-import |
| Snapshot import | Continue using the stored point-in-time cookies |

SecretBroker copies the browser cookie database and its WAL sidecars before
reading. It does not modify the browser's database. If one current cookie cannot
be decrypted, SecretBroker skips it, emits a daemon warning containing only the
failure count and requested source, and continues with usable cookies. If no
usable cookie remains, the request fails with `CREDENTIAL_EXPIRED`.

## MCP behavior

The MCP server publishes instructions and an authoring resource during initialization. Tool calls that need approval block until the broker returns a decision.

The tools appear in new sessions after MCP registration:

- `sb_list_scopes`
- `sb_exec`
- `sb_get_state_file`
- `sb_grant`
- `sb_request_scope`

Tool errors return `isError: true` with a SecretBroker error code and message.

## Errors

| Code | CLI exit | Meaning |
|---|---:|---|
| `APPROVAL_DENIED` | 10 | The user denied the request |
| `APPROVAL_TIMEOUT` | 11 | The approval deadline passed |
| `SCOPE_NOT_FOUND` | 12 | No credential matched |
| `CREDENTIAL_EXPIRED` | 13 | Credential material is missing or expired |
| `POLICY_FORBIDDEN` | 14 | Policy blocks the operation |
| `DAEMON_UNAVAILABLE` | 15 | The client cannot reach the daemon |
| `VAULT_LOCKED` | 16 | The vault cannot be decrypted or unlocked |
| `INVALID_ARGS` | 17 | Input validation failed |
| `USES_EXHAUSTED` | 18 | A grant has no uses left |
| `BIOMETRY_FAILED` | 19 | User authentication failed |
| `INTERNAL` | 20 | An internal operation failed |

## Known UX limitations

- Client labels are advisory.
- Playwright state excludes localStorage.
- Ad-hoc signing is for local development and does not establish publisher trust.
- The fallback biometric path may not work in a headless context.
- Audit records are available through the CLI; the app has no live audit browser.
