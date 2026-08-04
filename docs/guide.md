# Installation and Usage Guide

This guide covers local installation, credential setup, approval policies, auditing, troubleshooting, and removal. Read [SECURITY.md](../SECURITY.md) before using real credentials.

Build SecretBroker from source on the Mac where you plan to use it. Verify the repository origin and commit before building or installing the app.

## Requirements

- macOS 13 or later
- Xcode or matching Command Line Tools with Swift 6
- a supported Chromium browser for cookie import
- a Developer ID Application certificate for an installed release build
- an MCP-capable AI agent host, such as Codex or Claude Code, only for MCP integration

SecretBroker uses only system frameworks, SQLite, and CommonCrypto.

## Build and install from source

Build the release binaries:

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
./release.sh 0.1.0
```

The release script verifies signatures and emits a ZIP archive with a SHA-256 checksum under `dist/`.

Install the LaunchAgents, binaries, and app:

```bash
SECRETBROKER_SIGNING_IDENTITY="Developer ID Application: Example (TEAMID)" \
  ./install.sh
```

The installer places:

- binaries in `~/Library/Application Support/SecretBroker/bin`;
- the app in `~/Applications/SecretBroker.app`;
- LaunchAgent files in `~/Library/LaunchAgents`.

The installer refuses ad-hoc signing. If it finds `dev-master.key`, it stops
without copying the plaintext key or its vault into a backup.
It does not change Codex, Claude Code, or another MCP host configuration.

## Manual startup

Package every component with one Developer ID identity:

```bash
./package-app.sh "Developer ID Application: Example (TEAMID)"
```

Then start the signed daemon with that identity's 10-character Team ID:

```bash
SECRETBROKER_APPROVER_ID=TEAMID \
  .build/release/secretbrokerd &
```

Then open the app:

```bash
open dist/SecretBroker.app
```

The key icon appears in the menu bar. Keep the daemon on the default socket unless the app and every client use the same override.

Without a Developer ID certificate, use unsigned debug builds only in tests with
synthetic credentials:

```bash
swift build
BIN=.build/debug ./smoke.sh
```

The smoke test creates an isolated temporary support directory.
`SECRETBROKER_DEV_APPROVE`, `SECRETBROKER_DEV_FILEKEY`,
`SECRETBROKER_DEV_SAFE_STORAGE`, `SECRETBROKER_DEV_COOKIE_DIR`, and
`SECRETBROKER_DEV_ALLOW_UNSIGNED` are compiled out of release builds. Never use
their debug behavior with real credentials.

## Connect an MCP host

### Codex CLI

Register the MCP server:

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

Start a new Claude Code session after registration. MCP servers are discovered when a session starts.

## Concepts

### Scope

A scope identifies the host and optional path that a credential may serve:

```text
github.com
.github.com
github.com/api
```

`github.com` matches that host. `.github.com` includes subdomains. `github.com/api` adds a path prefix.

Scopes do not accept schemes, remote ports, query strings, fragments, user information, or whitespace. Loopback scopes may include a port for local testing. Use the exact destination host, such as `api.github.com`.

### Credential type

- `cookie-set` stores browser cookies or a reference to a live browser profile.
- `token` injects a bearer token and environment variables.
- `api-key` behaves like a token and may use a custom proxy header.

### Live and snapshot cookies

Browser import is live by default. SecretBroker stores the browser and profile reference, then reads the latest cookie database for every approved request. `--snapshot` stores the cookies present at import time.

### Approval mode

- `each-time` asks on every request.
- `session` asks once per daemon session and verified signed-client/request key.
- `window` asks once for a configured duration.
- `auto` skips prompts.

Sensitive credentials always downgrade `auto` to `each-time`. The signed
CLI/MCP/app binary is the authenticated client. Calls from different agents
routed through the same signed binary can reuse an otherwise identical
session/window approval; self-reported labels do not authenticate or isolate an
agent.

## Add credentials

### Browser cookies

```bash
secretbroker import --scope .github.com
secretbroker import --scope .example.com --browser brave --profile "Profile 1" --name work
secretbroker import --scope example.com --snapshot
```

Supported browser values are `chrome`, `chromium`, `brave`, `edge`, `vivaldi`, and `arc`.

The first import may trigger a macOS Keychain prompt for the browser's Safe Storage item. Verify the requesting binary before approving access.

An agent can request an import through the approval UI:

```bash
secretbroker request-scope --scope api.example.com --as example-agent
```

The approval panel displays the cookie names and count. The requesting agent does not receive cookie values.

### Tokens and API keys

SecretBroker reads the value from standard input:

```bash
secretbroker add --name github --type token \
  --scope api.github.com \
  --env-name GH_TOKEN
secretbroker add --name openai --type token \
  --scope api.openai.com \
  --env-name OPENAI_API_KEY,OPENAI_TOKEN
secretbroker add --name service --type api-key \
  --scope api.service.example \
  --header X-API-Key
```

Repeat `--scope` or use comma-separated values to associate one credential with several hosts.

Add or remove scopes later:

```bash
secretbroker scope add <credential-id> api.second.example
secretbroker scope rm <credential-id> api.old.example
```

## Use credentials

### Run a command

With the GitHub CLI installed:

```bash
secretbroker exec --scope api.github.com -- gh api user

secretbroker exec --scope api.openai.com --env OPENAI_API_KEY -- \
  python3 generate.py
```

For cookie credentials, SecretBroker creates a temporary Netscape cookie jar and adds `--cookie` when the command is curl. For tokens, it sets `SECRETBROKER_TOKEN` and any configured environment-variable names.

The approved child process is not sandboxed. It can read injected values and make arbitrary network requests. Approve only commands you trust.

### Create browser state

```bash
STATE_PATH=$(secretbroker state --scope .example.com --format playwright)
```

Formats:

- `playwright`: Playwright storage state containing cookies;
- `netscape`: curl/wget cookie jar;
- `header`: a file containing one `Cookie:` header.

The returned path is a capability to plaintext material. Do not print, upload, or pass it to untrusted processes. SecretBroker removes the file on release, expiry, or panic.

### Use the reverse proxy

```bash
secretbroker grant --scope api.github.com --max-uses 20 --json
```

The response contains a loopback endpoint and a short-lived proxy token. Send requests to `<endpoint>/<path>` with:

```text
X-SecretBroker-Token: <proxy-token>
```

The proxy fixes the upstream host at grant creation, strips the proxy token, injects the credential, and does not follow redirects automatically.

### Run Git over HTTPS

```bash
secretbroker git --scope github.com -- \
  clone https://github.com/owner/repository.git
```

The CLI supplies the token through a temporary `GIT_ASKPASS` program.

### Select an account

If several credentials match one host, pass the credential name:

```bash
secretbroker exec --scope api.example.com --account work -- \
  curl --fail --silent https://api.example.com/me
```

## Manage credentials

Use the menu-bar app to add, reveal, copy, delete, and refresh credentials. Revealing or copying requires Touch ID or the account password. SecretBroker clears a copied value after 30 seconds if the clipboard still contains it.

CLI management commands:

```bash
secretbroker list
secretbroker rm <credential-id>
secretbroker status
secretbroker scopes
secretbroker whoami
```

Raw CLI output is disabled by default. A release build honors
`SECRETBROKER_ALLOW_RAW=1`, but the request still requires a trusted signed caller
and fresh daemon-side user authentication. The command writes plaintext to
standard output and records raw exposure in the audit log. Leave the variable
unset for routine use.

## Configure policies

```bash
secretbroker policy set api.github.com \
  --client com.secretbroker.mcp \
  --mode window \
  --window 5m

secretbroker policy list
secretbroker policy rm api.github.com --client com.secretbroker.mcp
```

Policy client keys are daemon-verified code identifiers
(`com.secretbroker.cli`, `com.secretbroker.mcp`, or `com.secretbroker.app`), not
self-reported `--as` labels. Labels remain visible in approvals and audit
records but never authorize a request. Use `*` for any trusted SecretBroker client.
More specific scope/client pairs take precedence. A window duration must be
positive.

## Audit and emergency revocation

```bash
secretbroker audit --since 1h
secretbroker audit --verify
secretbroker panic
```

`panic` revokes active grants, clears cached approval windows, and removes temporary material. It does not delete stored credentials.

The hash chain can detect malformed or edited records in the retained file. It cannot prove that a same-user process did not delete or replace the entire log.

## Environment variables

| Variable | Purpose | Production guidance |
|---|---|---|
| `SECRETBROKER_APPROVER_ID` | Apple Developer Team ID for trusted SecretBroker peers | Required; exactly 10 uppercase letters/digits |
| `SECRETBROKER_APPROVAL_TIMEOUT` | Approval wait in seconds | Defaults to 60 |
| `SECRETBROKER_REAP_INTERVAL` | Temporary-material cleanup interval | Defaults to 30 |
| `SECRETBROKER_AUDIT_MAX_BYTES` | Audit rotation threshold | Defaults to 2,000,000 |
| `SECRETBROKER_HOME` | Override the support directory | Keep it owner-only |
| `SECRETBROKER_SOCK` | Override the Unix socket path | Keep all clients consistent |
| `SECRETBROKER_ALLOW_RAW` | Enable explicit raw CLI output (still signed + biometric-gated) | Leave unset |
| `SECRETBROKER_DEV_APPROVE` | Bypass authentication | Leave unset |
| `SECRETBROKER_DEV_FILEKEY` | Store the vault key in a file | Leave unset |
| `SECRETBROKER_DEV_ALLOW_UNSIGNED` | Trust unsigned socket peers in debug builds | Leave unset |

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
| `DAEMON_UNAVAILABLE` | Start `secretbrokerd` and confirm every component uses the same socket |
| App shows “Daemon unavailable” | Start the daemon on the default socket |
| Approval app is rejected | Sign all components with one Developer ID identity and set `SECRETBROKER_APPROVER_ID` to its Team ID |
| `CREDENTIAL_EXPIRED` for live cookies | Sign in again in the selected browser profile |
| Multiple credentials match | Add `--account <credential-name>` |
| Vault cannot be decrypted | Restore the matching Keychain or development key; do not overwrite the vault |
| Swift manifest or module-map errors | Install matching Xcode/Command Line Tools or use `./build.sh` temporarily |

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
