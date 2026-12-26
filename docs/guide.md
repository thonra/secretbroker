# Installation and Usage Guide

This guide covers local installation, credential setup, approval policies, auditing, troubleshooting, and removal. Read [SECURITY.md](../SECURITY.md) before using real credentials.

## Requirements

- macOS 13 or later
- a supported Chromium browser for cookie import
- an MCP-capable AI agent host, such as Codex or Claude Code, only for MCP integration

SecretBroker uses only system frameworks, SQLite, and CommonCrypto.

## Install the release app

1. Download the macOS ZIP and its `.sha256` file from
   [GitHub Releases](https://github.com/thonra/secretbroker/releases).
2. Verify the ZIP with `shasum -a 256 -c SecretBroker-0.1.4-macOS.zip.sha256`.
   Unzip it and drag `SecretBroker.app` to **Applications** or `~/Applications`.
3. Open `SecretBroker.app`. It verifies its bundled tools, installs the CLI,
   daemon and MCP server in `~/Library/Application Support/SecretBroker/bin`,
   and starts the daemon. The menu-bar key icon opens the credential manager.

Choose **Copy CLI Path** or **Copy MCP Server Path** from the menu bar. Use the
full quoted path in a shell. The app installs without administrator privileges
in your account and leaves PATH, login items, and MCP host configuration alone.

```bash
"$HOME/Library/Application Support/SecretBroker/bin/secretbroker" status
```

If an unrelated item occupies a tool path, move it aside and reopen SecretBroker.

### Upgrade from an earlier version

Read the [changelog](../CHANGELOG.md) for commands and scripts that need a change.

1. Choose **Quit SecretBroker** from the menu bar.
2. Copy `~/Library/Application Support/SecretBroker` to another folder that only
   your account can read. Also copy your login keychain,
   `~/Library/Keychains/login.keychain-db`. It holds the key that opens the
   vault. Without that key, the copied vault cannot be opened.
3. Place the new app at the existing app path and open it.
4. Start new agent sessions. Open sessions keep running the previous MCP program.

First launch replaces the previous signed tools as a set, so existing CLI links
and MCP registrations keep their paths. The vault and settings stay in place. For
a pre-rename KeyBroker vault, follow
[the migration instructions](#migrating-from-keybroker) separately.

Policies that an earlier version saved as **Once per session** or **Without
asking** ask every time. See [Configure policies](#configure-policies).

Delete the copies once you have checked your credentials.

### Return to an earlier version

Quit SecretBroker, put the v0.1.3 app back at the same path, and open it. Start new
agent sessions afterward. You do not need the copies for this. v0.1.3 reads the
credentials, settings, and audit log saved by v0.1.4, with these differences:

- Tasks and commands with several credentials are not available. Running tasks and
  remembered approvals end when you quit, as they always do.
- It has no **Active Grants** or **History** window. `secretbroker audit` lists
  only the current `audit.log`, without credential names, approved operations,
  or other new details. It can also list `audit-retention` entries, which only
  connect the log files.
- It does not show the older records in `audit.log.1` and `audit.log.kept`. When
  its log fills up, it replaces `audit.log.1`, and the records in that file are
  lost. It leaves `audit.log.kept` as it is.
- If you changed no policy in v0.1.4, the file still holds your earlier settings,
  and v0.1.3 applies **Once per session** again. After any policy change in v0.1.4,
  every policy that was set to **Once per session** or **Without asking** is saved
  as **Every time** (`each-time`), and v0.1.3 does not tell which ones changed.
- MCP servers share a limited approval again. Policies set to **Once per
  period** stay in effect, but two agents that send the same request no longer
  ask separately.

After you upgrade again, History shows the records in `audit.log.kept` and the
other files again, and the date since when the records are complete.

The same applies to v0.1.2, which also reads the credentials and settings.

## Build and install from source

Verify the repository origin and commit before building. Source builds require
Xcode or matching Command Line Tools with Swift 6. Build the release binaries:

```bash
swift build -c release
```

If a mismatched or damaged Command Line Tools installation causes module-map
errors, fix the toolchain before installing a release. For isolated development
checks, use the direct-`swiftc` fallback:

```bash
./build.sh
```

The fallback creates debug binaries under `.build-manual`; test them with
`BIN=.build-manual ./smoke.sh`. It does not replace the SwiftPM release build
used by `package-app.sh` and `install.sh`.

For an ad-hoc packaging preview:

```bash
./package-app.sh
```

This creates `dist/SecretBroker.app` with the local identifier
`com.secretbroker.app`. Ad-hoc output is a packaging preview only: hardened release
binaries reject it because it has no Apple Developer Team ID. Do not use this
preview with real credentials.

Maintainers can create signed, notarized distribution artifacts with:

```bash
xcrun notarytool store-credentials secretbroker-notary
SECRETBROKER_SIGNING_IDENTITY="Developer ID Application: Example (TEAMID)" \
SECRETBROKER_NOTARY_PROFILE=secretbroker-notary \
./release.sh 0.1.4
```

The release script verifies signatures and emits a ZIP archive with a SHA-256 checksum under `dist/`.

Install the app LaunchAgent, binaries, and app:

```bash
SECRETBROKER_SIGNING_IDENTITY="Developer ID Application: Example (TEAMID)" \
  ./install.sh
```

The installer places:

- binaries in `~/Library/Application Support/SecretBroker/bin`;
- the app in `~/Applications/SecretBroker.app`;
- `com.secretbroker.app.plist` in `~/Library/LaunchAgents`.

The login agent starts the app once but does not keep it alive. The app launches
the daemon as an owned child process. Choosing **Quit SecretBroker**, or losing
the app unexpectedly, stops the daemon and clears its ephemeral grants,
acquisitions, proxy values, and temporary material. CLI and MCP requests are
therefore unavailable while the app is closed. While the app remains open, it
restarts an unexpectedly exited daemon after one second. It makes at most five
restart attempts when each daemon exits within ten seconds; a daemon that runs
for at least ten seconds resets the counter. Quit the app to stop the daemon
intentionally.

The installer refuses ad-hoc signing. If it finds `dev-master.key`, it stops
without copying the plaintext key or its vault into a backup.
It does not change Codex, Claude Code, or another MCP host configuration.
The App changes an agent's configuration only from **Connect Agents**, after you
confirm the exact commands.

## Development startup

Stage an isolated unsigned development build and open its menu-bar app:

```bash
./script/build_and_run.sh --stage
open -n "$PWD/dist/SecretBrokerDev.app"
```

The debug bundle embeds worktree-specific support, socket, CLI, and daemon
paths. The App starts its own daemon when opened and still requires Touch ID
or the account password for approval. See the [local development app instructions](../CONTRIBUTING.md#local-development-app)
for a CLI status check.

Without a Developer ID certificate, use unsigned debug builds only in tests with
synthetic credentials:

```bash
swift build
BIN=.build/debug ./smoke.sh
```

The smoke test creates an isolated temporary support directory.
`SECRETBROKER_DEV_APPROVE`, `SECRETBROKER_DEV_FILEKEY`,
`SECRETBROKER_DEV_SAFE_STORAGE`, `SECRETBROKER_DEV_COOKIE_DIR`,
`SECRETBROKER_DEV_ALLOW_UNSIGNED`, and `SECRETBROKER_DEV_NO_PROMPT` are compiled out of release builds. Never use
their debug behavior with real credentials.

## Connect an MCP host

### From the app

Choose **Connect Agents** from the menu bar. The window also opens once by
itself if neither Claude Code nor Codex is connected; choose **Skip for Now** to
continue without connecting.

For each agent, the window shows one of these results:

| Result | Meaning |
| --- | --- |
| Ready | The entry points to the installed MCP program. The program started, completed the MCP handshake, listed its tools, and reached SecretBroker. |
| Not connected | The agent has no SecretBroker entry. Choose **Connect**. |
| Needs repair | An entry is outdated, turned off, or points to the wrong program. The window gives the reason. Choose **Repair**. |
| Registered, but… | The entry is correct, but the program or the SecretBroker service did not respond. |
| Command not found | SecretBroker could not find `claude` or `codex`. Copy the command shown and run it in Terminal. |
| Settings could not be read | The agent's settings are damaged or its command failed. SecretBroker offers no change. |

**Connect** and **Repair** show the exact commands and the settings file they
change. Nothing runs until you confirm. SecretBroker uses the agent's own
`mcp add` and `mcp remove` commands and does not edit the file itself.

The check covers only user-level entries named `secretbroker` or `keybroker`,
the name used before the rename. It ignores other entries and does not inspect
project-level settings or sessions that are already open. Start a new agent
session after a change.

To register the server yourself, use the commands below.

### Codex CLI

Register the MCP server in the host you use:

```bash
codex mcp add secretbroker -- \
  "$HOME/Library/Application Support/SecretBroker/bin/secretbroker-mcp"
codex mcp list
```

Start a new Codex session after registration. Run `/mcp` in the session to confirm that the SecretBroker tools are available.

### Claude Code

Register the MCP server:

```bash
claude mcp add -s user secretbroker -- \
  "$HOME/Library/Application Support/SecretBroker/bin/secretbroker-mcp"
claude mcp list
```

Start a new Claude Code session after registration. See the [MCP tool reference](interface-contract.md#mcp) for tool arguments and results.

## Concepts

### Scope

A scope identifies the host and optional path that a credential may serve:

```text
github.com
.github.com
github.com/api
```

`github.com` matches that host. `.github.com` includes subdomains.
`github.com/api` adds a path prefix. The broker uses the requested scope to
select a credential. A proxy grant also enforces that destination and path for
each forwarded request. A command started by `exec` can make its own network
requests.

Scopes do not accept schemes, remote ports, query strings, fragments, user information, or whitespace. Loopback scopes may include a port for local testing. Use the exact destination host, such as `api.github.com`.

### Credential kind and delivery

SecretBroker manages two credential material kinds:

- **Cookies**: stored cookies or a reference to a live browser profile.
- **Secret**: any non-cookie value, including a token or API key.

For a Secret, environment variable names control `exec` delivery. Set a proxy
header for an API key such as `X-API-Key`. With that field blank, the proxy
sends `Authorization: Bearer <secret>`. For other authentication schemes,
use a trusted command or SDK that reads the injected value. SecretBroker has
no built-in adapter for structured passwords, SSH keys, client certificates,
TOTP, or request signing such as AWS SigV4.

The wire contract still encodes Secret as `token`. Existing `token` and
`api-key` vault entries and legacy CLI `--type` arguments remain valid and
normalize to that value.

A Secret has one of three sources:

- **Local Secret:** encrypted plaintext stored by SecretBroker;
- **External Secret:** an encrypted remote reference bound to a reusable Loader; its value is cached only in daemon memory;
- **On-demand Command Provider:** approved commands that create a request-scoped value.

The source changes acquisition and lifetime, not injection. Local and External
Secrets use the same `exec` environment and proxy-header behavior. On-demand
values support the same operations but require one-time approval for every use.

### Live and snapshot cookies

Browser import is live by default. SecretBroker stores the browser and profile reference, then reads the latest cookie database for every approved request. `--snapshot` stores the cookies present at import time.

### Approval mode

The default `each-time` policy prompts for every request. In the approval
panel, **Once** authorizes the current request. A `window` policy also offers its
configured duration, starting when you approve. Set the policy under
[Configure policies](#configure-policies). Remembered approvals end when
SecretBroker quits.
Command Providers and on-demand External Secret loads require one-time approval.

Reuse applies to matching requests from the same signed client build for the
same credential, scope, mode, and operation parameters. Each running MCP server
has its own approvals: two agents that send the same request are each asked
once, and a restarted MCP server asks again. Conversations and subagents that
use one MCP server share its approvals. Every command-line call is a new process,
so matching `secretbroker` calls share an approval, whoever starts them. The
displayed client label is self-reported.

**Approval Reuse** governs whether a later request can mint a new grant without
another prompt. Each grant has its own lifetime and, for the proxy, a request
limit. Exec and state prompts show the lifetime of broker-managed files.
**Respond by** is the deadline for the current approval, 60 seconds by default
including time in the approval queue. If the panel closes because the request
was withdrawn or expired, submit a new request.

## Add credentials

### Browser cookies

Run `secretbroker import` in Terminal and approve the request in the menu-bar
app, which must be running. Set `--scope` to the host you need
(`github.com` for that host or `.github.com` to include subdomains). Use the
browser and profile where you signed in. The defaults are Chrome and the
`Default` profile.

```bash
secretbroker import --scope .github.com --browser chrome --profile Default --name github-browser
```

Supported browser values are `chrome`, `chromium`, `brave`, `edge`, `vivaldi`,
and `arc`. Quote profile folder names with spaces, such as `"Profile 1"`.
Live imports read the current cookies on each approved request. Add
`--snapshot` to save the cookies present at import time.

If your shell cannot find `secretbroker`, use the installed CLI path shown in
the [Quick start](../README.md#quick-start).

The first import may trigger a macOS Keychain prompt for the browser's Safe Storage item. Verify the requesting binary before approving access.

An agent can request a live import with the MCP tool `sb_request_scope` or the
CLI command below. In both cases the menu-bar app asks you to approve.

```bash
secretbroker request-scope --scope api.example.com --as example-agent
```

The panel shows the cookie count and a preview of up to eight names. The
requester receives the imported names and a summary.

### Enter a secret

In the menu bar, choose **Open Credential Manager**. Use **Add Credential…**
or the **+** beside **Credentials**, then choose **Enter a Secret** and enter
the name and value. The **Value** field masks the secret. Separate multiple
scopes with commas. Open **Advanced** to set environment variable names for
approved commands or a custom proxy header. The CLI reads a line from standard
input and echoes typed input in Terminal. These commands prompt for the value:

```bash
secretbroker add --name github \
  --scope api.github.com \
  --env-name GH_TOKEN
secretbroker add --name openai \
  --scope api.openai.com \
  --env-name OPENAI_API_KEY,OPENAI_TOKEN
secretbroker add --name service \
  --scope api.service.example \
  --header X-API-Key
```

Repeat `--scope` or use comma-separated values to associate one credential with several hosts.

You may save a Secret without a scope, but no request can select it until you
add one with `secretbroker scope add`. A command provider requires at least one
scope when saved.

### Connect an External Secret

Use an External Secret for a long-lived value whose source of truth remains in
AWS Secrets Manager, 1Password, a wrapped-encryption service, or another remote
store. This differs from an On-demand Command Provider: an External Secret is
loaded into daemon memory and then behaves like a local Secret; an On-demand
Command Provider creates a request-scoped value each time.

First open **Loaders** in the Credential Manager. Add the code that talks to the
remote system:

- name and language preset;
- Loader command and optional managed source;
- extra bound artifacts, default Parse command, working directory, and timeout.

The Loader Manager supports Add, Edit, Duplicate, and Delete. Delete is blocked
while any External Secret uses the Loader. Editing a shared Loader shows every
affected Secret and scope in one approval. After approval, SecretBroker clears
all affected caches, revokes their grants, and advances the Loader and Secret
revisions in one encrypted-registry write.

Then open the add menu in Credential Manager and choose **Connect an
External Secret**. The form asks for the following fields.

- a name, one or more scopes, and optional environment/header injection settings;
- a provider label and provider-specific reference;
- an optional JSON object whose values must be strings;
- a saved Loader;
- result processing: use the Loader default, skip Parse, or run a custom Parse command;
- startup, on-demand, interval, and maximum-staleness settings.

Loader language choices are presets, not provider integrations. Each preset produces
an executable plus argv. SecretBroker runs the process out of process; it never
loads user code, a Python interpreter, or a JVM into the daemon. Managed source
is encrypted with the Loader definition and materialized as an owner-only temporary
file for each run. A JAR or external script can remain outside SecretBroker.
For recognized interpreter forms such as `bash loader.sh`, `python loader.py`,
and `java -jar loader.jar`, registration automatically binds the primary code
file by content hash. Use **Bound artifacts** for additional code files or
classpath entries. SecretBroker checks executable and artifact hashes before
every run.

The loader reads this versioned environment protocol:

| Variable | Value |
|---|---|
| `SECRETBROKER_EXTERNAL_PROTOCOL` | `secretbroker.external-loader.v1` |
| `SECRETBROKER_EXTERNAL_OPERATION` | `load` or `authenticate` |
| `SECRETBROKER_EXTERNAL_TRIGGER` | `startup`, `scheduled`, `manual`, `demand`, or `test` |
| `SECRETBROKER_EXTERNAL_INTERACTION` | `0` for background load; `1` in the visible Terminal authentication step |
| `SECRETBROKER_EXTERNAL_REFERENCE` | The configured provider reference |
| `SECRETBROKER_EXTERNAL_CONFIG_JSON` | The configured string-to-string JSON object |

For `load`, exit 0 and write the loaded value to stdout. If Parse is configured,
the loader may write structured data; Parse receives that stdout on stdin and
must write the final value. The final value must be one non-empty UTF-8 line of
at most 64 KiB with no NUL byte. SecretBroker creates no intermediate plaintext
file.

Use these exit codes so the daemon can classify failures:

| Exit | Meaning | Cache behavior |
|---:|---|---|
| `20` | Authentication required | A foreground request may open Terminal; startup and scheduled loads do not |
| `21` | Temporarily unavailable | An explicitly configured stale value may remain usable |
| `22` | Secret not found | Fail closed; do not use stale data |
| `23` | Access denied | Fail closed; do not use stale data |
| `24` | Invalid provider response | Fail closed; do not use stale data |

When a foreground load returns 20, SecretBroker opens the same approved loader
in Terminal with `OPERATION=authenticate` and `INTERACTION=1`. Exit 0 after the
user finishes authentication. The daemon then retries `load` with interaction
disabled. A startup or scheduled load records **Authentication required** and
waits for a user-triggered or demand-triggered flow; background work never opens
Terminal.

For AWS Secrets Manager, create a Loader with managed Bash code such as:

```bash
/opt/homebrew/bin/aws secretsmanager get-secret-value \
  --secret-id "$SECRETBROKER_EXTERNAL_REFERENCE" \
  --query SecretString --output text
```

If `SecretString` contains JSON, set the Loader's default Parse command to an
absolute command such as `/opt/homebrew/bin/jq -er .api_key`. Connect each AWS
External Secret to this Loader, set Provider to `AWS Secrets Manager`, and set
Reference to a secret name or ARN. AWS authentication and region selection
remain AWS CLI concerns; the Loader can read its normal AWS configuration or
the External Secret configuration JSON.

For 1Password, create a Loader with managed code that runs:

```bash
/opt/homebrew/bin/op read "$SECRETBROKER_EXTERNAL_REFERENCE"
```

Then connect each 1Password External Secret, select that Loader, set Provider to
`1Password`, and use a reference such as `op://Engineering/API/credential`.
These examples follow each provider's reference model, but SecretBroker does
not interpret AWS ARNs or `op://` URIs. It passes the reference unchanged to the
approved loader. This keeps the feature generic enough for custom services,
wrapped-encryption systems, Python packages, JVM clients, and local adapters.

Use **Test Connection** before saving. The test combines the selected saved
Loader with the draft provider, reference, configuration, and Parse choice. It
runs Loader → Parse and, if exit 20 occurs, the approved Terminal authentication
step followed by one retry. It
validates and immediately discards the final value. **Refresh** on a selected
External Secret runs the same flow manually. If a temporary failure retains a
stale cache value, Refresh reports the failure and the UI shows **Stale**; it
does not claim that a new value was loaded. **Edit** requires authentication,
clears the old cache, revokes grants for that credential, and rebinds the
changed definition.

Startup loading is enabled by default. On-demand loading is also enabled by
default. Interval refresh is off, and maximum staleness is zero. A successful
interval refresh replaces the cached value atomically. Concurrent requests join
one load. Only exit 21 or a timeout can use a configured stale window; access
denied, not found, authentication required, and invalid output fail closed.
When startup loading is disabled but an interval is set, the first scheduled
attempt remains anchored to the definition's creation time rather than moving
forward each time status is read.

External Secrets support `exec` and `grant`. App Reveal/Copy and CLI raw output
can expose only an already cached value after their normal authentication and
raw-output checks; they never trigger a remote load. Panic, deletion,
configuration change, shared Loader update, and app/daemon exit discard cached values.

The encrypted External Secret registry uses schema v2. On first start, the new
daemon converts each schema-v1 inline Loader into a separate reusable Loader;
it never merges matching code automatically. The migration preserves behavior
and writes the Loader library and Secret bindings atomically. Older daemons
reject schema v2, so back up the registry before downgrading.

### Configure commands

A command provider obtains a secret only when an approved operation needs it.
Use one for short-lived CLI sessions, `curl` exchanges, or scripts that must run
immediately before the value becomes available:

```bash
secretbroker provider add \
  --name cloud-session \
  --scope api.cloud.example \
  --env-name CLOUD_TOKEN \
  --sign-in "/opt/homebrew/bin/cloudctl login" \
  --credential "/opt/homebrew/bin/cloudctl token print --json" \
  --parse "/opt/homebrew/bin/jq -er .access_token" \
  --timeout 10m
```

In Credential Manager, open the add menu and choose **Configure On-Demand
Commands**. Enter one Sign-in command per line, one Credential command, and an
optional Parse command.
SecretBroker parses each line into an executable and arguments; it does not add
a shell. Use an explicit `/bin/zsh -lc '…'` only when the command needs shell
syntax. The legacy `--interactive` and `--capture` options remain aliases for
`--sign-in` and `--credential`.

Registration shows the executable paths, arguments, and scopes and always
requires fresh user approval. SecretBroker resolves each executable to an
absolute path, records its SHA-256 hash, and rechecks ownership, permissions,
and content before every run.

On use, SecretBroker first runs Credential without opening a window. When Parse
is configured, SecretBroker pipes at most 64 KiB of Credential stdout directly
to Parse stdin. It creates no intermediate plaintext file and uses only the
Parse output as the secret. If Credential → Parse fails or times out and
Sign-in commands exist, the app opens Terminal, runs them in order, and retries
the pipeline. Integrity, permission, launch, and protocol failures stop
immediately. The final output must be one non-empty UTF-8 line of at most 64 KiB
with no NUL byte.

Use **Test Command** to run the complete flow before saving. The test requires
fresh approval of the resolved recipe and executable hashes. Success means only
that the final value passed validation. The daemon discards the value, never
returns it to the app, and does not add the provider to the vault.

Command providers support secrets in `exec` and `grant` flows. They cannot
create state files, reveal values, or copy values. Every use requires one-time
approval; a `window` policy does not apply. Registration and use
require a current SecretBroker app because the approver must display the full
recipe. A legacy or headless approver fails closed.

The provider value stays out of the vault. `exec` delivers it to the child
process and `grant` keeps it in broker memory for the proxy. Provider commands
run with the current macOS user's permissions. See [delivery options](#use-credentials)
for what a calling agent receives.

Add or remove scopes later:

```bash
secretbroker scope add <credential-id> api.second.example
secretbroker scope rm <credential-id> api.old.example
```

Adding a scope requires approval in the menu-bar app. For a command provider,
the approval displays the full bound recipe. Removing a scope narrows access
and does not ask or rerun the provider.

## Use credentials

### Run a command

With the GitHub CLI installed:

```bash
secretbroker exec --scope api.github.com -- gh api user

secretbroker exec --scope api.openai.com --env OPENAI_API_KEY -- \
  python3 generate.py
```

The CLI or `sb_exec` starts one child process per request. The child gets a
temporary Netscape jar in `COOKIE_JAR`, populated for Cookie credentials.
SecretBroker passes that jar to curl with `--cookie`. For a Secret the child
also gets `SECRETBROKER_TOKEN`, its legacy alias, and configured or requested
environment-variable names.

The `--` marker ends SecretBroker options; everything after it is the child
process argv. A bare `exec -- curl ...` authenticates automatically only with a
Cookie credential. Curl does not read `SECRETBROKER_TOKEN`, and `exec` does not
construct an `Authorization` header. For a Secret-backed HTTP request, use
`grant`, or run a trusted script that reads the injected environment variable
and constructs the request.

#### Several credentials for one command

A deployment script may need two tokens. Instead of `--scope`, write one
`--credential` with the scope of each, followed by its `--account` and `--env`:

```bash
secretbroker exec \
  --credential api.github.com --env GH_TOKEN \
  --credential registry.npmjs.org --env NPM_TOKEN \
  -- ./deploy.sh
```

SecretBroker asks once. The panel says how many credentials the command gets and
lists the name, scope, and environment variables of each. If you deny the
request, or if any credential is missing, expired, changed, or cannot be loaded,
the command does not start and the message names the credential.

- Combine up to eight Secrets: stored, on-demand, and External. A browser login
  needs a command of its own.
- Every credential needs its own variable name. Names given with `--env` replace
  the ones stored with the credential, and `SECRETBROKER_TOKEN` is not set.
- The strictest approval policy among the credentials applies. A reusable
  approval covers only the same credentials, command, directory, and program.
- **Active Grants** and **History** show the command as one entry that lists all
  credentials. Ending it ends access to all of them, and so does changing or
  deleting one. A command that is already running keeps the values it received.
- The SecretBroker app, its service, and the command-line tool must all support
  this. An older version of any of them refuses the request.
- Do not repeat `--scope`. It names a single credential, and this version refuses
  a second one. Earlier command-line tools use only the first.

#### What the approval covers

The approval panel shows the working directory and the absolute path of the
program that will run. When it can identify them, it also shows a script's
interpreter, the script passed to an interpreter such as `python3`, or the
program started by `env`. A reusable approval applies only while the command,
directory, `PATH`, and the content of those files stay the same. SecretBroker
checks them again after approval and does not start the command if anything
changed.

SecretBroker does not track libraries, modules, configuration, data files, or
other programs that the command loads or starts, and it does not check
environment variables other than `PATH` and `DEVELOPER_DIR`. A small interval
remains between the final check and the moment macOS opens the program.

The child runs with your macOS user's permissions. The default five-minute
grant TTL controls cleanup of broker-owned files, with a periodic sweep after
expiry. It sets no time limit on the process. CLI stdout and stderr go to the
calling terminal or tool. `sb_exec` returns the exit code and captured output,
including any upstream data the command prints. It replaces exact known
credential values where possible. Sensitive response data and transformed
values may still reach the host and model.

### Create browser state

```bash
STATE_PATH=$(secretbroker state --scope .example.com --format playwright)
```

Formats:

- `playwright`: Playwright storage state containing cookies;
- `netscape`: curl/wget cookie jar;
- `header`: a file containing one `Cookie:` header.

Pass the returned path to a trusted browser or cookie consumer. It points
to an owner-only plaintext file. The default is Playwright format with a five-minute TTL. Playwright state
contains cookies only. A local Secret produces empty cookie state.

The CLI prints only the path by default. For early cleanup, use `--json` and
pass `grant.grantID` to `secretbroker release --grant`. The expiry sweep or
panic also removes broker-managed files. A consumer can read the file
repeatedly while it exists and may retain a copy after cleanup.

### Use the reverse proxy

```bash
secretbroker grant --scope api.github.com --account github --max-uses 20
```

The CLI prints a loopback endpoint, a proxy token, and a grant ID. Paste the
endpoint and then the proxy token into this shell example. With the GitHub
credential from [Enter a secret](#enter-a-secret), the proxy forwards the call
to `https://api.github.com/user`. Run the example in Bash.

```bash
read -r PROXY_ENDPOINT
read -rs PROXY_TOKEN
curl --fail --silent --show-error \
  --header "X-SecretBroker-Token: $PROXY_TOKEN" "$PROXY_ENDPOINT/user"
unset PROXY_TOKEN
```

The proxy authenticates the local request with the proxy token, then forwards
it to the fixed upstream host and approved path with the selected credential.
The proxy token stays local. The caller receives the upstream response,
including any sensitive data the upstream returns. Treat results sent to an
agent's HTTP tool as data that can enter the model context. Redirects return to
the caller for handling. The proxy handles HTTP requests. WebSockets are
unsupported.

The proxy sends only the cookies stored in the selected credential. It returns
an upstream `Set-Cookie` header to the caller but does not remember it for later
requests.

The defaults are five minutes and one request per grant. The proxy consumes
one use when it admits a request, before it contacts the upstream. The limit
counts requests even if the upstream fails. One request can perform any
operation the approved endpoint and credential permit.

When finished, copy the value on the `grant ID:` line. Run this command, then
paste the ID and press Return.

```bash
read -r GRANT_ID && secretbroker release --grant "$GRANT_ID"
```

In scripts, use `grant --json` to read `proxyEndpoint`, `proxyToken`, and
`grant.grantID`. Pass `grant.grantID` to `release --grant`.

### Run Git over HTTPS

```bash
secretbroker git --scope github.com -- \
  clone https://github.com/owner/repository.git
```

Use a Secret containing a token the Git server accepts. The approval panel
shows the complete Git command, the working directory, the Git program, the
current branch, and the repository's remotes. A reusable approval applies only to the same arguments and the same
repository settings, remotes, branch, and hooks.

Git receives the token only for servers inside the approved scope. If a remote,
redirect, or submodule points to another host, Git gets no password for it.
Remotes must use HTTPS on the default port.

The command accepts `clone`, `fetch`, `pull`, `push`, `ls-remote`,
`remote update|show|prune|set-head`, `submodule update`, and
`lfs fetch|pull|push`. Run local commands such as `git status` without
SecretBroker. Common options are accepted when written in full. Others are
refused, including `-c`, `--exec-path`, `--edit`, commit signing, and interactive
rebase. If `pull.rebase` selects an interactive rebase, add `--rebase` or
`--no-rebase`. Editors do not open, so merges use the default message.

Git and every program it starts can read the token. That includes repository
hooks, configured filters, and Git LFS. The panel shows warnings above the
request details for the hooks and settings it recognizes, and for submodules,
whose own hooks and settings it does not check. It cannot detect every program
that Git might start, so approve Git commands only in repositories you trust.
Choose **Deny** if you do not recognize an entry.

Git and its hooks receive a fixed set of environment variables: the program path,
home and temporary directories, terminal, language, time zone, proxy,
certificate, and commit identity settings. Other variables are not passed on, so
a hook that needs one, such as `SSH_AUTH_SOCK` or `JAVA_HOME`, must set it itself. The
[interface contract](interface-contract.md#git) lists the names.

Before a clone, the panel cannot show settings that apply only to the new
directory, such as those from `includeIf "gitdir:..."`. If a global hooks or
template directory is set, the panel warns about the setting but does not check
the hooks inside it.

For Git LFS, including pushes that upload through the `pre-push` hook, the panel
also shows the path of the `git-lfs` program. LFS transfers
must use HTTPS; LFS over SSH is not available.

### Approve a task

An agent that works on a branch often pushes many times, opens a pull request, and
waits for CI. Instead of approving each step, you can approve a task: for a limited
time, the agent may work on one branch of one GitHub repository. Ask your agent to use a SecretBroker task, or let it
propose one. Only agents connected through MCP can start a task.

The window shows the repository, the branch, the program that asks, how long the
task lasts, and what it allows. The agent can ask for up to three operations:

| Operation | Limit |
|---|---|
| Push to the branch | 10 times |
| Open 1 pull request into the target branch that the window names, and edit its title and description | 20 attempts in total |
| View the branch's pull requests, GitHub Actions results, and CI logs | 200 times |

The agent asks for 30 minutes, 1 hour, or 2 hours. You can clear an operation or
choose a shorter time, but not allow more than the agent asked for. The purpose is the agent's own statement, which
SecretBroker does not verify.

During the task, SecretBroker contacts GitHub by itself. The agent, Git, and the
programs Git starts never receive the token. When it pushes, the task

- can overwrite its branch, but cannot delete it, push tags, or push to another
  branch without asking;
- never pushes to the default branch, such as `main`. A push there needs a
  [single approval](#run-git-over-https);
- does not run Git hooks and does not upload Git LFS files;
- accepts at most 100 MB for each push.

For the pull request, the task

- opens at most one, and only into the target branch, which must exist;
- counts every attempt, even one that only finds another pull request on the branch;
- can edit only the title and description of the one it opened. If the branch
  already has an open pull request into the target branch, the agent can view it but
  not change it. That includes one from an earlier task;
- cannot merge, close, or reopen it, change its target branch, mark a draft as ready,
  add labels or reviewers, or comment.

For CI, the task shows only GitHub Actions runs of the latest commit of its branch,
and logs of jobs of that branch. Other CI services, comments, and runs from forks
are not included. It cannot run CI again. A task views one thing at a time, and all
tasks together at most four, two of them logs. SecretBroker refuses further views
at once and does not count them, so that it stays responsive.

A push to another branch or repository, or after the allowed number is used,
opens a window that says why it asks. That approval is for one push and does not
change the task. All other uses of the credential, including other Git commands,
follow your usual approval rules.

Different letters can look exactly the same, such as the Latin and the Cyrillic
`a`. If a branch name has characters outside the English alphabet, the window says
so. Check then that it is the branch you mean. Names with invisible characters or
several marks on one letter are refused.

Before you approve, consider these risks:

- **What is pushed can become public.** The agent can push any file it can read,
  and SecretBroker does not inspect the content. Everyone with access to the
  repository can see it. In a public repository, that is anyone. Ending the task
  does not remove what was pushed.
- **A push can start CI.** CI then runs code that the agent wrote and may give it
  the repository's secrets and permissions. Limit those on GitHub. Opening a pull
  request can also start CI.
- **You do not see the text of the pull request first.** The agent writes it, and
  it is published at once.
- **CI logs can mislead the agent.** They contain whatever the code in CI printed.
  SecretBroker marks them as untrusted and masks your stored secrets in them, but
  the agent still reads them.

The credential must be a stored Secret, such as a GitHub token, whose scopes
include both `github.com` and `api.github.com`. Browser logins, on-demand
commands, and External Secrets cannot be used. A fine-grained token that is
limited to the repository also limits what any mistake can affect. It needs these
repository permissions:

| Operation | Fine-grained token | Classic token |
|---|---|---|
| Push | Contents: read and write. Also Workflows: read and write, to push changes of workflow files | `repo`, and `workflow` for workflow files |
| Pull request | Contents: read. Pull requests: read and write | `repo` |
| View | Contents, Pull requests, and Actions: read | `repo` |

**Active Grants** shows the task with its time and uses left, the latest push,
and the pull request. **End Access** ends it without Touch ID. A task also ends when

- its time is over. A push or a change of the pull request that is already being sent
  may finish. Until then, the task shows **Finishing a push** or **Finishing a pull
  request**, and you can still end it;
- the agent finishes it, disconnects, or starts another task;
- its credential is edited or deleted;
- any approval policy is changed. Saving a policy without changes does not count;
- you choose **Revoke All Grants**, or SecretBroker quits.

A locked screen does not end a task or extend its time. After it ends, one line in
the menu says why and how many pushes it made. **History** lists the start, each
push with the commits before and after, each change of the pull request with its
number, title, and fingerprints of the texts, and the end. The first view of the
status, the first view of a log, and then every 25th view have a record with the
number of views so far, and the record of the end has the total. If SecretBroker cannot write the history,
it asks for each push and refuses the other operations.

If GitHub gives no clear answer after a change, the agent is told that the result is
unknown. When it tries again, SecretBroker first looks for the pull request on
GitHub, so that no second one is opened. If an earlier attempt arrived late with other
text, the history shows that text, and the new text follows as an edit.

After you decline a task, the same agent connection cannot ask for another one for 10
minutes. Single requests still work. The SecretBroker app, its service, and the
MCP server must all support tasks and the requested operations, so restart your
agents after an update.

### Select an account

Run `secretbroker list` to find credential names. If several credentials
match one host, pass the name as `--account`. This command selects `github`.

```bash
secretbroker exec --scope api.github.com --account github -- gh api user
```

## Manage credentials

Use the menu-bar app to add, edit, reveal, copy, delete, and refresh credentials. Revealing or copying requires Touch ID or the account password. SecretBroker clears a copied value after 30 seconds if the clipboard still contains it.

To rotate a stored Secret, select it, choose **Edit…**, and enter the new value.
Leave **New value** blank to keep the current one. When you add or edit a Secret
in the app, line breaks at the end of the value are removed, and a value with a
line break elsewhere is not saved. The same form changes the
name, environment variables, and proxy header. The app never shows the current
value there. Scopes stay as they are; change them with `secretbroker scope`.

After you change the value, environment variables, or proxy header, SecretBroker
asks for approval again and ends the credential's active grants, including proxy
access and state files. A command that already received the old value keeps it,
so revoke the old value at the service that issued it.

CLI management commands:

```bash
secretbroker list
secretbroker rm <credential-id>
secretbroker status
secretbroker scopes
secretbroker whoami
```

`secretbroker get --scope <scope> --raw` writes plaintext to stdout. It is
disabled by default. The running daemon must have `SECRETBROKER_ALLOW_RAW=1`
in its environment, and the request requires a trusted signed caller and fresh
daemon-side authentication. The audit log records plaintext exposure. Keep the
setting disabled for routine use. See the [raw CLI contract](interface-contract.md#raw)
for supported credential sources.

Deleting a credential, adding a scope, importing a login session, or relaxing
a policy from the CLI asks for approval in the menu-bar app. The command fails
if the app is not running. Changes you make in the app's own windows do not ask
twice. Removing a scope, tightening a policy, and revoking grants never ask.

Each credential needs its own name. SecretBroker rejects a new or renamed
credential whose name matches an existing one, even if only the case differs.

## Configure policies

Open **Policies** in Credential Manager, or use the CLI:

```bash
secretbroker policy set api.github.com \
  --client com.secretbroker.mcp \
  --mode window \
  --window 5m

secretbroker policy list
secretbroker policy rm api.github.com --client com.secretbroker.mcp
```

The app describes the modes by how often they ask: **Every time** (`each-time`)
and **Once per period** (`window`).

Earlier versions also had **Once per session** (`session`) and **Without asking**
(`auto`). Policies saved with them ask every time, which **Without asking** already
did. The app tells you once, and the Policies window and `policy list` mark them
until you set them again. To be asked less often, set them to **Once per period**.
Use the same scope and client as before, because a policy for a specific client
takes precedence over one for `*`. In the Policies window, select the policy before
you choose **Add**, which fills in both. On the command line this change needs
approval, because it asks less often than now.

Policy client keys are daemon-verified code identifiers
(`com.secretbroker.cli`, `com.secretbroker.mcp`, or `com.secretbroker.app`), not
self-reported `--as` labels. Labels remain visible in approvals and audit
records but never authorize a request. Use `*` for any trusted SecretBroker client.
More specific scope/client pairs take precedence. A window duration must be
positive. Policy lookup uses the normalized destination host, not a leading-dot
or path-qualified credential scope. For example, policy inputs `.example.com`
and `example.com/api` both select the host key `example.com`. Reusable approval
entries remain bound to the complete requested scope and operation. Use the
normalized host, such as `example.com`, when removing a policy.

## Audit and emergency revocation

```bash
secretbroker audit --since 1h
secretbroker audit --verify
secretbroker panic
```

**Active Grants** in the menu lists the access that needs no further approval,
with its credential, scope, caller, and remaining time and uses. The menu item
and the menu-bar icon show the count. Select a grant and choose **End Access**
(Command-Delete) to end only that one; no Touch ID is needed. Its temporary
files are removed, and SecretBroker also forgets the approval that issued it. A
**Remembered approval** lets identical requests proceed without asking until you
end it or it expires.

**History** in the menu shows what was requested, approved, and changed, newest
first. Filter it by credential or result. **Verified caller** is the program
whose signature SecretBroker checked; the name below it is what the caller said.
The status line shows whether the record chain is intact and since when the
records are complete. Records from earlier versions have fewer details. Editing
a credential is recorded without its old or new value. If SecretBroker could not
start, for example because the key was missing, History shows the reason once it
runs again.

History includes the approved command or operation. SecretBroker masks known
values of that credential there and in the caller's name, but cannot recognize
other secrets in arguments, so avoid passing them on a command line. See
[event details](interface-contract.md#event-details) for the exact limits.

The log has a size limit. What you approved, what you refused or left
unanswered, credential changes, other changes, and credential use each have
their own space and are kept longer than requests that had no effect. Requests
that ended before you saw them count as having no effect. Long names from
callers are shortened, and the text says how much is missing.

History and `secretbroker audit` give the date since when the records are
complete. If older records may be missing, they add a date for each kind that is
complete for longer. This includes records removed by an earlier version, lost
with a missing or damaged file, or not written because the disk was full.
Earlier versions still read and verify the log after a downgrade. They do not
show the details or the kept older records. When the log fills up, they discard
the previous full log but leave the kept older records in place.

If the audit log is damaged when the app starts or when a full log is replaced,
SecretBroker keeps it under a
new name in `~/Library/Application Support/SecretBroker` and starts a new log.
The menu-bar icon changes to a warning triangle, and the menu shows **Audit Log
Needs Attention**. The record chain is interrupted at that point. A power loss
or full disk can leave an incomplete last record, but so can an edit, so review
the kept file. Move it elsewhere to dismiss the notice after the next restart.

If a record cannot be written, for example because the disk is full, the
operation still completes. The app, the CLI, and MCP results show a warning.
Free up space or fix the file's permissions to resume recording.

The log records credential, scope, and policy changes, including denied ones,
as well as credential use.

Use **Revoke All Grants** in the menu bar or `secretbroker panic` in Terminal.
The daemon withdraws pending approvals, revokes grants, cancels running
acquisitions, clears cached approvals and External Secret values, and removes
temporary material. Stored credentials and policy settings remain available
for future requests. The app keeps the result in its menu. Use
`secretbroker panic --json` for structured counts.

Revocation stops new requests through the affected proxy grant. A request
already admitted can finish. Release and panic remove broker-managed files
and leave already-running exec or Git processes, copied files, and material
already delivered to a caller or upstream outside the broker's control. If a
credential escaped, revoke or rotate it at the upstream service.

The hash chain can detect malformed or edited records in the retained file. It cannot prove that a same-user process did not delete or replace the entire log.

## Environment variables

| Variable | Purpose | Production guidance |
|---|---|---|
| `SECRETBROKER_APPROVER_ID` | Apple Developer Team ID for trusted SecretBroker peers | Required; exactly 10 uppercase letters/digits |
| `SECRETBROKER_APPROVAL_TIMEOUT` | Approval wait in seconds | Defaults to 60 |
| `SECRETBROKER_ACQUISITION_TIMEOUT` | Overall command-provider session limit | Defaults to 600; allowed range 30–3,600 |
| `SECRETBROKER_CAPTURE_TIMEOUT` | Deadline for each Credential → Parse attempt, before and after Sign-in | Defaults to 30; allowed range 1–300 |
| `SECRETBROKER_CLI` | Absolute signed CLI path used for Terminal provider sessions | Defaults to the installed support-directory binary |
| `SECRETBROKER_REAP_INTERVAL` | Temporary-material cleanup interval | Defaults to 30 |
| `SECRETBROKER_AUDIT_MAX_BYTES` | Audit rotation threshold | Defaults to 2,000,000; all logs together use about four times this |
| `SECRETBROKER_HOME` | Override the support directory | Keep it owner-only |
| `SECRETBROKER_SOCK` | Override the Unix socket path | Keep all clients consistent |
| `SECRETBROKER_ALLOW_RAW` | Enable explicit raw CLI output (still signed + biometric-gated) | Leave unset |
| `SECRETBROKER_DEV_APPROVE` | Bypass authentication | Leave unset |
| `SECRETBROKER_DEV_FILEKEY` | Store the vault key in a file | Leave unset |
| `SECRETBROKER_DEV_ALLOW_UNSIGNED` | Trust unsigned socket peers in debug builds | Leave unset |
| `SECRETBROKER_DEV_NO_PROMPT` | Refuse instead of opening the system authentication dialog in debug builds | Leave unset |

The pre-rename `KEYBROKER_*` spellings remain accepted for migration, with the
new spelling taking precedence when both are set. Legacy development and raw
output switches carry exactly the same security risk as their new names.

## Migrating from KeyBroker

The installer migrates the legacy support directory when it is the only support
directory present. It refuses to continue when both the legacy and current
directories exist, because silently choosing a vault could hide or overwrite
credential state. SecretBroker reads the legacy `com.keybroker.vault` Keychain
item and stores the same key under `com.secretbroker.vault`; keep the legacy item
until the migrated vault has been verified.

Update MCP host registrations and scripts to use `secretbroker-mcp`,
`secretbroker`, `SECRETBROKER_*`, `sb_*`, and `X-SecretBroker-Token`. Legacy
environment variables, MCP tool names, proxy headers, and signed client
identifiers remain accepted for compatibility, but are not emitted by new
installations.

## Troubleshooting

| Symptom | Action |
|---|---|
| `DAEMON_UNAVAILABLE` | Open SecretBroker; the installed daemon exists only while the app is running |
| App says that something can’t be opened, read, or verified | Follow [When the service does not start](#when-the-service-does-not-start) |
| Approval app is rejected | Sign all components with one Developer ID identity and set `SECRETBROKER_APPROVER_ID` to its Team ID |
| `CREDENTIAL_EXPIRED` for live cookies | Sign in again in the selected browser profile |
| Multiple credentials match | Add `--account <credential-name>` |
| Provider opens Terminal | Complete the displayed CLI flow; the original CLI/MCP call continues automatically |
| Credential command output is rejected | Write one non-empty UTF-8 line to stdout and send status text to stderr |
| Vault cannot be decrypted | Copy the vault file to another folder first, then restore the matching Keychain or development key, or a backup of the vault |
| Swift manifest or module-map errors | Install matching Xcode/Command Line Tools or use `./build.sh` temporarily |

### When the service does not start

Credential Manager opens and explains the problem. The menu shows the same
title with **Show Problem…** and **Try Again**. **Try Again** always starts the
service once more, even after the automatic restarts have ended.

| Problem | What to do |
|---|---|
| The credential vault can’t be read, or the External Secret settings can’t be read | The file may be intact, so do not replace it. In Finder, choose **File > Get Info** and allow only your account to read and write |
| The key for your credentials is missing | Keep the credential files. Copy the current login keychain to another folder, then restore the one that holds the `com.secretbroker.vault` item |
| The credential vault can’t be opened | First copy `vault.enc` and the login keychain to another folder, because the vault may be intact. If the keychain was reset or replaced, restore the old one. Otherwise restore `vault.enc` from a backup |
| The External Secret settings can’t be opened | Return to the newer SecretBroker version that saved them. Otherwise copy `external-secrets.enc` to another folder, then restore it from a backup |
| The approval policies can’t be read | Move `policies.json` to another folder. Put a backup in its place, or leave it out to be asked for every approval |
| The damaged audit log can’t be set aside | Make `audit.log` and its folder writable |
| The vault key can’t be read | Unlock the login keychain |
| A file or folder named daemon.lock is in the way | Move `daemon.lock` out of the support folder |
| Another SecretBroker is already running | Quit the other copy, or find `secretbrokerd` in Activity Monitor |
| Part of SecretBroker is missing, or its signature can’t be verified | Replace the app with a new copy from GitHub Releases |

A backup lacks every credential saved after it was made. Keep the copy of the
current file until you have checked the result.

SecretBroker never deletes or recreates a vault it cannot open. It creates a key
only when neither `vault.enc` nor `external-secrets.enc` exists. If you have no
backup, you can move `vault.enc` and `external-secrets.enc` to another folder and
start with an empty vault. Keep the moved files; you must add your credentials
again.

**Open Log** shows `daemon.log`. **Copy Diagnostics** copies the app and macOS
versions, the problem, and the log's location. It leaves out log contents,
credential names, and your account name in home folder paths.

## Uninstall

Remove installed components but keep data:

```bash
./uninstall.sh
```

The uninstaller leaves MCP host configuration unchanged. Remove the registration
from each configured host if needed:

```bash
codex mcp remove secretbroker
claude mcp remove -s user secretbroker
```

Remove installed components and the vault, audit log, policy file, and binaries:

```bash
./uninstall.sh --purge
```

`--purge` is destructive. Delete the `com.secretbroker.vault` item separately in Keychain Access if you also want to remove the master key.
