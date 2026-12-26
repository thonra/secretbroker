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
**Try Again** starts it again at any time and allows five more attempts.
Only one daemon can use a support directory. When the app is reopened right
after quitting, it waits up to five seconds for the previous daemon to exit.
Quitting the app is the intentional way to stop both processes.

## First launch

1. Build, sign, and install SecretBroker.
2. Open the menu-bar app; it starts the signed daemon and passes its verified Team ID.
3. If neither Claude Code nor Codex is connected, the **Connect Agents** window opens once. Connect an agent or choose **Skip for Now**. The menu keeps the same entry.
4. Import a browser session or add a secret.

The menu shows a green indicator when the app can reach the daemon and a red indicator when it cannot. If the daemon cannot start, Credential Manager opens once with the cause, the next step, and **Try Again**, **Open Log**, and **Copy Diagnostics**. See [the guide](guide.md#when-the-service-does-not-start) for each problem.

The first browser import may ask for access to the browser's Safe Storage Keychain item. The user should verify the requester before approving it.

## Connecting agents

**Connect Agents** reports on Claude Code and Codex separately. It shows
**Ready** only when the registered path is the installed MCP program and that
program has just completed a handshake and reached the daemon. The text states
what was checked and asks the user to start a new agent session.

SecretBroker never repairs an entry by itself. **Connect** and **Repair** open a
confirmation with the exact commands and the settings file. If the agent's setup
changed after the check, the commands do not run. If the agent's command cannot
be found, the window offers the command to copy. Entries that do not belong to
SecretBroker are neither shown nor logged, and neither are environment values
or command output.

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

Use the CLI or request a live import through MCP. The empty Credential Manager
offers **Browser Import Help…**, which explains both entries. Live import stores
a browser/profile reference. Snapshot import stores the current cookies. See
[Browser cookies](guide.md#browser-cookies).

Agent-initiated import always prompts. The dialog displays:

- the daemon-verified code identity and separately marked self-reported label;
- browser and profile;
- requested scope;
- the cookie count and a preview of up to eight names.

The agent receives the imported cookie names and a summary.

### Edit a stored Secret

**Edit…** opens the entry form with the name, environment variables, and proxy
header filled in. **New value** starts empty and says that a blank field keeps the
current value. The form never loads or shows the stored value. Editing needs the
App; the CLI and MCP server cannot change a stored Secret.

A new value, environment variable list, or proxy header ends the credential's
active grants and reusable approvals. A rename alone keeps active grants but asks
again before the next use, because approvals name the credential. A name that
another credential uses is rejected in the form. A credential that already shares
its name can still change its other settings.

### Reveal and copy

Reveal and copy require Touch ID or the account password. The daemon also checks that the caller matches the configured approval-app signing identity.

Copied values clear after 30 seconds if the clipboard still contains the copied value. Another application may read the value before then.

### Delete

Delete asks for confirmation and permanently removes the encrypted credential
or External Secret definition. It also revokes that credential's active grants,
removes temporary material, cancels active loads, and clears cached plaintext.

### Activity

**Active Grants (N)…** and **History…** in the menu open one window with two
tabs. The count beside the menu-bar icon appears after a second, so a short
command does not make it flicker.

- Active Grants shows each grant and remembered approval, its time and uses
  left, and the approved operation. **End Access** or Command-Delete ends the
  selected one at once. If that fails, the message stays until the next action.
  When the selected grant ends by itself, nothing is selected, so that a click
  cannot end another one.
- A [task](guide.md#approve-a-task) is one item in Active Grants. Its details add
  who started it, the unverified purpose, the latest push, and the pull request. The
  list shows one limit, and the details show all. When the time is over but a change
  is still being sent, it shows **Finishing a push** or **Finishing a pull request**
  and can still be ended. After it ends, the
  menu keeps one line with the reason and the number of pushes until another task
  starts. There is no notification.
- History shows events in plain language, loads older pages while scrolling, and
  filters by credential and result.
- A caller's verified identity and the name it reported are separate fields.
- Warnings from the approval prompt, such as those for Git hooks, are listed
  separately from the request details.
- While the service is stopped, the window shows the problem and loads by itself
  once SecretBroker runs again. A failed start appears in History afterwards.
- Audit problems appear in the window as the text of the existing menu notice,
  not as another alert.
- The status line tells whether the record chain is intact and since when the
  records are complete, always with a date.

**Revoke All Grants** stays in the menu.

### Panic

“Revoke All Grants”:

- withdraws pending approval prompts;
- revokes active grants;
- clears remembered approvals;
- revokes proxy grants;
- cancels active provider sessions and their process groups;
- cancels External Secret loads and clears their in-memory values;
- removes temporary material;
- writes an audit event.

The app shows progress near the menu-bar icon and keeps the result in the menu.
When the icon is obscured, an open manager shows feedback in its status line.
See [emergency revocation](guide.md#audit-and-emergency-revocation) for what
remains accessible after panic.

## Credential-use modes

### Exec

**Run a Command** shows the requested executable and arguments for `exec`. The
Git wrapper asks for an exec grant with the command `git`, so review the actual
Git arguments in the invoking command. See [command delivery](guide.md#run-a-command)
and [Git over HTTPS](guide.md#run-git-over-https).

For a command with several credentials, the headline gives their number. The
command and its directory stay above the scroll area. A long command keeps both
ends there, says how much is missing, and appears in full under **Operation**.
A numbered list shows the name, scope, and environment variables of each
credential. One approval covers all of them. See
[several credentials](guide.md#several-credentials-for-one-command).

### State file

**Create a Plaintext State File** shows the requested format and material
lifetime. Pass the resulting path to a trusted browser or cookie consumer.
See [browser state](guide.md#create-browser-state).

### Reverse proxy

**Loopback Proxy Request** shows the destination scope, grant lifetime, and
use limit. The caller receives a local endpoint and proxy token. See
[proxy usage](guide.md#use-the-reverse-proxy).

### Raw output

The CLI raw path is disabled by default and uses fresh daemon-side
authentication when enabled. The app's authenticated Reveal and Copy actions
are separate. See the [raw CLI contract](interface-contract.md#raw).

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

Use **Add Credential…** in an empty manager or **+** beside **Credentials**
when credentials exist. Command-N opens the add menu. Forms and confirmations
open as sheets on the originating window. **Loaders** manages reusable External
Loaders and **Policies** opens approval settings.

When saved policies use a mode that is no longer available, the app says once near
the menu-bar icon that they ask every time. The menu keeps **Some Policies Ask
Every Time…** until the Policies window has shown which ones, or until all of
them are set again. If the icon is hidden, the app opens that window once instead. That window marks them, with their earlier
setting, until they are set again.

The Secret form stays open until the save succeeds. It names a missing field or a
failed save below the fields and keeps everything entered. Line breaks at the end
of a value are removed. A value with a line break elsewhere is not saved, and the
form asks for a single line. When a Loader, External Secret, or on-demand command fails to save, the editor
reopens with the draft in memory. Cancel closes the editor and discards the draft.

## Approval dialog

Approval requests open in a separate panel centered on the active display.
A release request leads with the credential, delivery action, and broker-reported
caller identity, followed by the scope, self-reported label when present, and
operation details and delivery limits. **Approval Reuse** controls future
matching requests, and says whether other programs can reuse the approval.
**Respond by** shows the deadline for the current prompt
when the daemon supplies it. If an older daemon offers both reuse modes in one
prompt, the app uses **Once**.

Choose **Approve…** to continue to Touch ID or the account password. Return
has no approval shortcut. **Deny**, Escape, and the close button decline the
request. The panel closes when the request expires, the daemon withdraws it,
or the approval connection ends. Ask the requester to submit a new request.

The title of a release request shortens the middle of a credential name longer
than 60 characters. The complete name is then the first request detail.
Control and format characters, such as zero-width spaces and direction
overrides, appear as escapes such as `\u{200B}`. Some characters
that look blank or resemble others are shown as they are, so different names can
still look the same. Check the scope and the operation as well before approving.

Adding a scope to a credential shows **Expand Credential Scope?** and names the
credential and its current scopes, for command providers as well.

Command-provider approvals display the requested operation and the complete
provider summary. They offer one-time approval. The provider runs only after
the approval succeeds.

### Tasks

**Allow a task to use …?** shows the repository, branch, target branch of a pull
request, allowed operations, duration, and warnings without scrolling. A task that
does more than push has a wider window. The user can choose a shorter duration, or
clear an operation, but cannot allow more than was asked. The longest offered
duration is preselected, and **Approve…** is disabled while no operation is
selected. The label of the purpose says that it is not verified, and the text
cannot close its own quotation marks.

**Allow one push outside the task?** shows the repository, branch, and commit, and
says why the task does not cover the push. It has no duration, because the approval is
for one push.

Both windows warn that CI may give the agent's code the repository's secrets. If a
pull request is requested, the window says that its text is not shown before it is
published. A branch name with characters outside the English alphabet adds a warning that some
letters look alike.

Both windows have the same buttons and keys as other approvals. Neither is replaced
by a system authentication dialog when the app is missing or older; the
request then fails.

### Approval modes

The default is **Once**. The app also offers the configured duration when a
matching policy permits reuse. See [approval modes](guide.md#approval-mode) for
who shares a remembered approval, grant lifetime, and timeout behavior.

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
- `sb_task_start`, `sb_task_push`, `sb_task_pull_request`, `sb_task_checks`, `sb_task_end`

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
- A task shows GitHub Actions only. It includes neither other CI services nor reviews.
- A pull request belongs to the task that opened it. A later task can only view it.
- A task window appears before GitHub is asked for the default branch and the target
  branch, so that the credential is not used without approval. A task for the default
  branch, or with a target branch that does not exist, is therefore refused only
  after the approval.
- History does not update while open; choose Reload or press Command-R.
- History does not record the end of grants that stop because the app quits.
- The verified caller is a SecretBroker program, not the agent that started it.
- Command providers run as the current user and are not a process sandbox.
- Swift strings cannot guarantee physical memory zeroization; provider values
  are discarded after the exec request or proxy-grant lifetime, but same-user
  malware remains outside the threat model.
