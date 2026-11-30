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

The daemon owns stored credentials, External Secret memory, command-provider
acquisitions, and temporary grants while the app is running. The app owns the daemon process through a
private lifetime pipe and presents approval, provider-session, reveal, copy, and
policy-management interfaces. App loss cancels ephemeral work and stops the
daemon; CLI and MCP calls fail closed until the app is opened again. If the
daemon exits while the app remains open, the app restarts it after one second
and makes at most five restart attempts after consecutive rapid failures.
Quitting the app is the intentional way to stop both processes.

## First launch

1. Build, sign, and install SecretBroker.
2. Open the menu-bar app; it starts the signed daemon and passes its verified Team ID.
3. Register the MCP server if needed.
4. Import a browser session or add a secret.

The menu shows a green indicator when the app can reach the daemon and a red indicator when it cannot.

The first browser import may ask for access to the browser's Safe Storage Keychain item. The user should verify the requester before approving it.

## Credential management

### Enter a secret

Choose **Enter a Secret** to save a value in the encrypted vault. The form asks
for:

- name;
- zero or more scopes;
- optional environment-variable names;
- an optional proxy header;
- value.

An unscoped Secret remains stored but cannot satisfy a request until the user
adds a scope. Command Providers require at least one scope when saved.

The value uses a secure text field. The CLI reads values from standard input rather than argv.

The form does not ask whether a secret is a token or an API key because those
labels do not change broker behavior. Environment-variable names control
`exec` delivery. The optional proxy header controls proxy delivery.

### Connect an External Secret

Choose **Connect an External Secret** when a long-lived value remains in a
remote secret store. Create or reuse the implementation first: click
**Loaders** in the Credential Manager, then Add, Edit, Duplicate, or Delete a
Loader. Each Loader owns its language preset, command, managed code, bound
artifacts, default Parse command, working directory, and timeout. JAR and Custom
presets disable Managed code because they execute an external artifact.

The External Secret form groups five concerns:

- **Identity and delivery:** name, scopes, environment variables, and proxy header;
- **Remote source:** provider label, reference, and optional string-valued JSON configuration;
- **Loader:** one saved Loader selected by exact revision;
- **Result processing:** Loader default, no parsing, or a custom Parse command;
- **Memory policy:** load at app start, load on demand, refresh interval, and maximum staleness.

The provider label is descriptive. The reference belongs to the external
system: for example, an AWS secret ARN or `op://` URI. SecretBroker passes both
to the loader and does not impose a provider schema.

**Test Connection** runs the selected saved Loader with the draft source fields
and result-processing choice. It follows the same order as a saved definition.
If the loader returns exit 20, the app opens the approved authentication step in
Terminal and the daemon retries the non-interactive load. The test validates and
immediately discards the final value, saves no definition, and reopens the populated form.

External rows show **External** in the Source column and expose the states Not
loaded, Loading, Ready, Stale, Authentication required, and Unavailable. The
toolbar separates **Reload List** from **Refresh Secret**; the latter is enabled
only for a selected External Secret. Reveal and Copy remain disabled until a
cached value is Ready or Stale. **Edit** authenticates the user, loads the encrypted definition, and
clears the old cache after the updated definition is approved.

Editing a shared Loader presents one approval with the full list of affected
External Secrets and scopes. Approval clears every affected cache, revokes
their grants, and advances all bindings atomically. Delete stays disabled while
the Loader has dependents; the user must reassign or delete them first.

If manual Refresh cannot reach the provider but a configured stale value is
still valid, the App reports the refresh failure and keeps the row in **Stale**
state. It never presents retention of an old value as a successful refresh.

Startup and scheduled refresh never open Terminal. They set Authentication
required and wait for a manual or demand-triggered foreground flow. Panic,
delete, edit, and app exit clear External Secret memory.

### Configure on-demand commands

Choose **Configure On-Demand Commands** to obtain a Secret only when an operation needs
it. This creates a Command Provider. The form asks for:

- name, scopes, and optional environment/header injection settings;
- zero or more Sign-in command lines;
- one Credential command;
- an optional Parse command;
- an optional absolute working directory and timeout.

The form explains that no shell is inferred. Credential stdout is either the
final value or the bounded stdin of Parse, whose stdout must contain only the
final value. Registration opens a fresh approval containing the resolved
executable paths, arguments, and hashes. Provider rows do not expose Reveal or
Copy actions because no persistent value exists.

**Test Command** runs the linked recipe, not one field in isolation. It first
runs Credential → Parse. If that fails and Sign-in commands exist, the app opens
Terminal, runs them in order, and retries Credential → Parse. The test requires
the same recipe approval as registration. It does not save the candidate or
display or return the final secret. After the non-secret result appears, the
form reopens with its current values.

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

Delete asks for confirmation and permanently removes the encrypted credential
or External Secret definition. It also revokes that credential's active grants,
removes temporary material, cancels active loads, and clears cached plaintext.

### Panic

“Revoke All Grants”:

- withdraws pending approval prompts;
- revokes active grants;
- clears cached session and window approvals;
- revokes proxy grants;
- cancels active provider sessions and their process groups;
- cancels External Secret loads and clears their in-memory values;
- removes temporary material;
- writes an audit event.

The app shows progress while the daemon responds and keeps the result in the
menu. When the menu-bar icon is obscured, the visible manager shows feedback
in its status line. The proxy count describes the proxy material discarded as
part of the same revocation. Stored credentials remain in the vault.

## Credential-use modes

### Exec

The CLI or MCP server requests approval, receives temporary material, and starts a child process.

For cookies, SecretBroker creates a private Netscape cookie jar. For non-cookie
secrets, it adds `SECRETBROKER_TOKEN` and configured environment-variable names.

When the child command is curl, Cookie credentials add a private `--cookie`
argument. Secret credentials do not add `Authorization` or another HTTP header;
use the reverse proxy for automatic header injection.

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

### On-demand command provider

An approved command-provider request moves through these visible states:

```text
Trying provider → Waiting for Terminal → User interaction → Finalizing → Ready
                                                            ↘ Failed/Cancelled
```

The daemon attempts Credential → Parse first, which keeps already-authenticated
providers quiet. If Sign-in is needed, the app creates an owner-only
launcher containing an acquisition ID, one-time challenge, and non-secret broker
routing paths, then opens it in Terminal. The launcher does not contain the
recipe or a credential.

The Terminal session shows non-secret progress and runs the configured
Sign-in commands with normal stdin/stdout/stderr. Credential and Parse output is
private; Credential stdout reaches Parse over a pipe, not a temporary file. The
final value travels over a dedicated authenticated connection on the owner-only
broker socket and is not echoed in Terminal. Closing the progress window cancels
the acquisition. A default ten-minute deadline prevents abandoned sessions from
remaining active.

The request client renews a short lease while it waits. If the CLI/MCP process
exits or stops polling, the daemon cancels the flow and discards any ready value.
Terminal states remain briefly observable for error reporting, then are removed.

For CLI and MCP callers, this remains one logical request. The caller polls the
daemon in the background and resumes the exact approved operation after the
value is ready. An agent should simply wait while the user completes Terminal;
it never receives the acquired value or needs to recreate the provider recipe.

## Credential Manager

Choose **Open Credential Manager** from the menu bar and select a credential in the
sidebar. The detail pane shows its request scopes, source, and available actions.
From the sidebar, press Tab to focus the detail pane. Use Page Up or Page Down
to scroll.
For an External Secret, the status comes from the daemon. Reveal and Copy require
a cached value and authentication. An on-demand command generates its value
during an approved request, so Reveal and Copy are unavailable for that source.

The empty manager centers **Add Credential**. With credentials present, use the
plus button beside **Credentials**. Command-N opens the same menu for local,
external, and on-demand credentials. Forms and confirmations open as sheets on
the originating window. **Browser Import Help** shows the CLI import command,
live and snapshot behavior, and the agent’s MCP entry point.

When a Loader, External Secret, or on-demand command fails to save, the editor
reopens with the draft in memory. Cancel closes the editor and discards the draft.

## Approval dialog

Approval requests open in a separate panel centered on the active display.
A release request leads with the credential, delivery action, and broker-reported
caller identity, followed by the scope, self-reported label when present, and
operation details. Each proxy grant shows the lifetime and request limit supplied
by the daemon. Exec and state-file requests show the lifetime of temporary
material when supplied. The separate approval reuse control applies to the
exact request and current policy. An older daemon that sends both reuse
choices without resolving the policy offers one-time approval in the app.

Choose **Approve…** to continue to Touch ID or the account password. Return
has no approval shortcut. **Deny**, Escape, and the close button decline the
request. The panel closes when the request expires, the daemon withdraws it,
or the approval connection ends. Ask the requester to submit a new request.

Command-provider approvals display the requested operation and the complete
provider summary. They offer one-time approval. The provider runs only after
the approval succeeds.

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
Changing an executable build, argument, injection name, state format, grant
lifetime, use limit, credential value, live-cookie account, or mode requires a
new approval.

The authenticated client is the signed SecretBroker CLI, MCP server, or app—not an
individual agent behind that client. Therefore identical requests made through
the same signed binary share its session/window approval. Self-reported labels
are display-only and do not create per-agent isolation.

The default timeout is 60 seconds, including time in the daemon's prompt queue.
A timeout returns `APPROVAL_TIMEOUT`.

### No connected app

The normal installed daemon is app-owned and exits when the app disappears, so
installed CLI and MCP clients cannot use it headlessly. A daemon explicitly
started as a standalone advanced/test process can still attempt local biometric
authentication without an approval app. Development mode can bypass this with
`SECRETBROKER_DEV_APPROVE=1`; never use that flag with real credentials.

Command providers are the exception: registration and use require a trusted app
that advertises `command-provider-v1`, because a generic biometric prompt cannot
show the executable recipe. Missing or legacy apps fail immediately.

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

The MCP server publishes instructions and an authoring resource during
initialization. Tool calls that need approval or provider interaction remain
pending until the broker returns a decision and, when required, the Terminal
session completes. JSON-RPC cancellation withdraws a pending approval or
cancels the matching acquisition and process group.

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
- Command providers run as the current user and are not a process sandbox.
- Swift strings cannot guarantee physical memory zeroization; provider values
  are discarded after the exec request or proxy-grant lifetime, but same-user
  malware remains outside the threat model.
