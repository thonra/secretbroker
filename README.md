# SecretBroker

SecretBroker lets an AI agent use credentials stored on your Mac. The agent
requests an operation for a scope through the CLI or MCP. The local daemon
selects a credential and checks your approval policy. For HTTP requests, it can
give the agent a temporary local proxy that attaches the credential on the way
to the service.

> [!WARNING]
> SecretBroker handles high-value secrets and has yet to receive an independent security audit. Read [SECURITY.md](SECURITY.md) before using real accounts.

> [!IMPORTANT]
> Download the signed app from this repository's GitHub Releases, or verify the repository origin and commit before building from source.

## Features

- Imports live or snapshot cookies from Chrome, Chromium, Brave, Edge, Vivaldi, and Arc.
- Stores secrets in a Keychain-backed AES-GCM vault.
- Asks for approval per request by default, with optional reuse for matching requests.
- Lets an agent push to one GitHub branch several times after a single approval, without giving it the token.
- Provides MCP tools for AI agents to discover scopes and request approved credential operations.
- Exposes a CLI and a scope-locked reverse proxy for local automation.
- Provides Playwright storage state, Netscape cookie jars, and cookie header files.
- Records credential operations in a hash-chained audit log.
- Revokes active grants and cleans up broker-managed material from the menu bar or CLI.
- Supports multiple accounts and multiple scopes per credential.
- Loads long-lived External Secrets from secret managers or other remote stores into daemon memory.
- Supports user-configured command providers for short-lived secrets, including visible Terminal login flows.

## Requirements

- macOS 13 or later
- Chrome or another supported Chromium browser for cookie import
- An MCP-capable AI agent host, such as Codex or Claude Code, only if you want to use the MCP integration

SecretBroker has no third-party package dependencies. It uses macOS frameworks, SQLite, and CommonCrypto.

## Installation

Download the macOS ZIP from [GitHub Releases](https://github.com/thonra/secretbroker/releases).
Verify its checksum, unzip it, and drag `SecretBroker.app` into **Applications**
or `~/Applications`. Open the app to install its bundled tools and start the
daemon. Use the key icon in the menu bar to open the credential manager or copy
the CLI and MCP server paths.

```bash
"$HOME/Library/Application Support/SecretBroker/bin/secretbroker" status
```

To upgrade, quit the old app and replace it in the same location. On first open,
the new app updates the tools at their existing paths. Read
[Upgrade from an earlier version](docs/guide.md#upgrade-from-an-earlier-version)
first for backup steps and changed behavior. See the
[installation guide](docs/guide.md#install-the-release-app) for verification,
and [MCP setup](#ai-agent-and-mcp-setup) to connect an agent.

### Build from source

The source installer requires Swift 6 and a Developer ID Application signing
identity shared by every component.

```bash
git clone https://github.com/thonra/secretbroker.git
cd secretbroker
SECRETBROKER_SIGNING_IDENTITY="Developer ID Application: Example (TEAMID)" \
  ./install.sh
```

The installer builds and signs the components, installs the binaries under
`~/Library/Application Support/SecretBroker/bin`, and installs the menu-bar app
under `~/Applications`. It registers and starts the app as a login LaunchAgent.
The app runs the daemon while it is open. See the [installation guide](docs/guide.md#build-and-install-from-source)
for lifecycle, toolchain, and backup details.

The installer leaves MCP host configuration alone. To connect an agent, see
[MCP setup](#ai-agent-and-mcp-setup).

### Migrating from KeyBroker

When only the legacy `~/Library/Application Support/KeyBroker` directory exists,
`install.sh` moves it to the SecretBroker support path before installing the new
binaries. The daemon migrates the existing `com.keybroker.vault` Keychain key to
`com.secretbroker.vault`, so the encrypted vault remains usable. If both support
directories exist, the installer stops instead of choosing one implicitly;
reconcile them before retrying. MCP host registrations are not rewritten, so
update them to point to `secretbroker-mcp`.

For compatibility, SecretBroker still accepts legacy `KEYBROKER_*` environment
variables, `kb_*` MCP tool calls, `X-KeyBroker-Token`, and signed
`com.keybroker.*` clients. New names take precedence and all new configuration
should use `SECRETBROKER_*`, `sb_*`, `X-SecretBroker-Token`, and
`com.secretbroker.*`.

Release builds compile out every `SECRETBROKER_DEV_*` bypass. Limit unsigned
debug builds to isolated tests with synthetic credentials:

```bash
swift build
BIN=.build/debug ./smoke.sh
```

The smoke test creates its own temporary support directory and never uses the
production vault or Keychain item. See the [local development app instructions](CONTRIBUTING.md#local-development-app)
to open the UI in a separate debug bundle. If `swift build` fails because the local
Command Line Tools installation has conflicting module maps, `./build.sh`
provides a direct `swiftc` fallback:

```bash
./build.sh
BIN=.build-manual ./smoke.sh
```

Fixing or reinstalling the matching Xcode toolchain remains the preferred
solution.

## Quick start

After `install.sh` starts the menu-bar app and its daemon, select the installed CLI:

```bash
SECRETBROKER_CLI="$HOME/Library/Application Support/SecretBroker/bin/secretbroker"
"$SECRETBROKER_CLI" status
```

The installer also creates a `secretbroker` symlink when `/usr/local/bin` or
`/opt/homebrew/bin` is writable.

### Try a local Secret

Use `api.example.com` as a fictional API. Create a credential called
`example-local` and associate it with the scope `api.example.com/v1`. A scope
names the destination host and, optionally, a path prefix.

In the menu bar, choose **Open Credential Manager**. Click **Add Credential…**
in an empty manager or **+** beside **Credentials**, then choose **Enter a
Secret**. Enter the name, scope, and synthetic value `demo-local-value`, then
click **Add**. Leave the optional proxy header blank to use Bearer authentication.
You can also add the same credential through the CLI. Press Return after typing
the demo value at the `Value:` prompt. Use the app's secure value field for a
real value because the Terminal echoes typed input.

```bash
"$SECRETBROKER_CLI" add \
  --name example-local --scope api.example.com/v1
```

### Create and release a proxy grant

An agent can call `sb_grant` with scope `api.example.com/v1`, account
`example-local`, a five-minute TTL, and a one-request limit. To make the same
request in Terminal, run:

```bash
"$SECRETBROKER_CLI" grant \
  --scope api.example.com/v1 --account example-local --ttl 5m --max-uses 1
```

`secretbrokerd` matches the scope and account to the saved Secret and checks
the approval policy for the verified caller. With the default policy, the app
shows a **Loopback Proxy Request** with the credential, scope, caller, grant
lifetime, and use limit. Choose **Approve…**, then authenticate with Touch ID
or your Mac password. A time-window policy can reuse an earlier
approval for a matching request. Each grant still has its own lifetime and
use limit.

The caller receives a loopback endpoint, a proxy token, and a grant ID. Against
a real service with this API, the agent would use its HTTP tool to send
`GET <endpoint>/v1/profile` with `X-SecretBroker-Token: <proxy-token>`. The local
proxy checks the token, expiry, request count, and path. It strips the proxy
token and forwards the request to `https://api.example.com/v1/profile` with the
saved Secret in the `Authorization: Bearer` header. The response comes back
through the proxy to the HTTP tool, whose output can enter the model context,
including sensitive data the upstream returns.

The proxy token is a temporary bearer capability. This grant admits one proxy
request within five minutes, including a request that fails upstream. The
example uses a fictional host, so stop after obtaining the grant and release
it locally. Copy the value on the `grant ID:` line, then paste it after running:

```bash
read -r GRANT_ID && "$SECRETBROKER_CLI" release --grant "$GRANT_ID"
```

Use **Revoke All Grants** or `secretbroker panic` to revoke all active grants
and clear cached approvals. An upstream request already admitted can finish,
and anything already copied remains outside the broker's control.
See [proxy usage](docs/guide.md#use-the-reverse-proxy) for request syntax.

## Credential injection and authentication support

| Entry point | What the recipient gets |
|---|---|
| [`grant` / `sb_grant`](docs/guide.md#use-the-reverse-proxy) | The caller gets a loopback endpoint and token. The proxy sends the stored cookies, Bearer credential, or configured API-key header to the approved upstream. |
| [`exec` / `sb_exec`](docs/guide.md#run-a-command) | The child process gets credential environment variables or a private cookie jar. One command can use several Secrets after one approval. MCP returns captured output with best-effort redaction of known values. |
| [`state` / `sb_get_state_file`](docs/guide.md#create-browser-state) | The caller gets a path to an owner-only file. A browser or other same-user reader can read the plaintext cookies while the file is available. |
| [`git`](docs/guide.md#run-git-over-https) | The CLI runs a remote Git command and answers its HTTPS password prompts only for servers in the approved scope. Git and the programs it starts, such as hooks and filters, can read the Secret; the approval panel warns about those it finds. |
| [`get --raw`](docs/guide.md#manage-credentials) | The CLI writes plaintext to stdout after daemon opt-in and fresh authentication. Disabled by default. |

Use the guide to [import browser cookies](docs/guide.md#browser-cookies),
[connect an External Secret](docs/guide.md#connect-an-external-secret), or
[configure on-demand commands](docs/guide.md#configure-commands). See
[authentication support](docs/guide.md#credential-kind-and-delivery) for the
limits of built-in delivery.

## AI agent and MCP setup

Install SecretBroker first. Then choose **Connect Agents** from the menu bar to
connect Claude Code or Codex. SecretBroker shows the exact command and runs it
only after you confirm. The window also finds outdated entries and checks that
the MCP program works. See [Connect an MCP host](docs/guide.md#connect-an-mcp-host).

You can also register the server yourself.

### Codex CLI

```bash
codex mcp add secretbroker -- \
  "$HOME/Library/Application Support/SecretBroker/bin/secretbroker-mcp"
codex mcp list
```

Start a new Codex session after registration. Run `/mcp` in the session to confirm that the SecretBroker tools are available.

### Claude Code

```bash
claude mcp add -s user secretbroker -- \
  "$HOME/Library/Application Support/SecretBroker/bin/secretbroker-mcp"
claude mcp list
```

Start a new Claude Code session after registration.

For either host, the server provides these tools:

| Tool | Purpose |
|---|---|
| `sb_list_scopes` | List available credential scopes without returning secret values |
| `sb_exec` | Run a command with injected credentials and return captured output |
| `sb_get_state_file` | Create a short-lived browser or cookie state file |
| `sb_grant` | Create a short-lived, scope-locked reverse-proxy grant |
| `sb_request_scope` | Ask the user to import a browser session |
| `sb_task_start`, `sb_task_push`, `sb_task_pull_request`, `sb_task_checks`, `sb_task_end` | Push to one GitHub branch several times, open a pull request, and read its CI results after [one approval](docs/guide.md#approve-a-task) |

See the [MCP tool reference](docs/interface-contract.md#mcp) for arguments and
results. For an External Secret or Command Provider, keep the original tool
call pending while the app loads the value or opens Terminal for sign-in.

## Common commands

```bash
secretbroker status
secretbroker scopes
secretbroker list
secretbroker audit --since 1h
secretbroker audit --verify
secretbroker panic
```

**Revoke All Grants** in the menu bar runs the same emergency revocation as
`secretbroker panic` and displays the result. **Active Grants** ends a single
grant, as does `secretbroker release --grant <id>`. **History** shows recorded
requests, approvals, and changes.

Run `secretbroker help` for the complete command list. See [docs/guide.md](docs/guide.md) for installation, policy, troubleshooting, and uninstall instructions.

## Architecture

SecretBroker runs as a local broker between automation clients and credential sources. Clients request an operation for a scope; they do not query the vault directly.

```mermaid
flowchart LR
    User["User"] -->|"reviews request and authenticates"| App["SecretBrokerApp<br/>approval and credential management"]

    subgraph Clients["Automation clients"]
        CLI["secretbroker CLI"]
        MCP["secretbroker-mcp"]
    end

    CLI -->|"JSONL over owner-only Unix socket"| Daemon["secretbrokerd<br/>scope, policy, and grant enforcement"]
    MCP -->|"JSONL over owner-only Unix socket"| Daemon
    App -->|"management requests and decisions"| Daemon
    Daemon -->|"full command or operation summary"| App

    subgraph Sources["Credential sources"]
        Vault[("Encrypted vault<br/>key protected by macOS Keychain")]
        External[("External secret manager<br/>approved reusable Loader")]
        Browser[("Chromium cookie database<br/>read-only live import")]
    end

    Vault -->|"selected credential"| Daemon
    External -->|"plaintext cached only in daemon memory"| Daemon
    Browser -->|"fresh scoped cookies"| Daemon
    Daemon --> Audit[("Hash-chained audit log")]

    subgraph Delivery["Approved delivery modes"]
        Exec["exec<br/>inject into a child process"]
        State["state<br/>write an owner-only temporary file"]
        Proxy["proxy<br/>create a scope-locked loopback endpoint"]
    end

    Daemon -->|"short-lived grant"| Exec
    Daemon -->|"short-lived grant"| State
    Daemon -->|"short-lived grant"| Proxy
```

The source tree is organized into:

| Path | Responsibility |
|---|---|
| `Sources/SecretBrokerCore` | Shared protocol, models, scope parsing, and socket helpers |
| `Sources/SecretBrokerChrome` | Chromium cookie discovery and decryption |
| `Sources/SecretBrokerVault` | Keychain integration, biometry, encrypted local values, and encrypted External Secret definitions |
| `Sources/secretbrokerd` | Broker, approval flow, audit log, proxy, and Unix socket server |
| `Sources/secretbroker` | Command-line client |
| `Sources/secretbroker-mcp` | MCP server |
| `Sources/SecretBrokerApp` | Menu-bar approval and credential-management app |
| `Sources/SecretBrokerTestSupport` | Shared core checks used by XCTest and lightweight toolchains |
| `Tests/SecretBrokerTests` | Standard SwiftPM test target |

## Development

Build and run the checks:

```bash
swift build
swift test
swift run secretbroker-check
```

Run the headless integration tests against isolated temporary data:

```bash
./smoke.sh
./test-approver.sh
./test-mcp.sh
./test-proxy.sh
./test-hardening.sh
./test-request-scope.sh
./test-protocol.sh
./test-command-provider.sh
./test-external-secret.sh
./test-app-lifecycle.sh
```

Some integration tests set `SECRETBROKER_DEV_APPROVE=1`,
`SECRETBROKER_DEV_FILEKEY=1`, and `SECRETBROKER_DEV_ALLOW_UNSIGNED=1`. These switches
work only in debug builds. Never use them with production credentials.

## Distribution

The macOS release ZIP includes the menu-bar app and the three command-line
tools for Apple Silicon and Intel Macs. See [Releasing SecretBroker](docs/releasing.md)
for repository setup, local packaging rehearsals, and release verification.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow, test expectations, and commit rules.

## Security

Approved commands and Loaders run with your macOS user's permissions. Review
the executable and arguments before approval. Same-user processes can read an
active state file. See the [threat model and sensitive configuration](SECURITY.md)
for these boundaries, release safeguards, and vulnerability reporting.

## Documentation

- [Installation and usage guide](docs/guide.md)
- [Use cases](docs/use-cases.md)
- [UX and approval behavior](docs/UX.md)
- [Interface contract](docs/interface-contract.md)
- [Skill and tool authoring](docs/authoring-skills.md)
- [Claude instructions snippet](docs/CLAUDE-snippet.md)
- [Independent security review guide](docs/security-review.md)
- [Changelog](CHANGELOG.md)

## Contributing

Contributions are welcome. Review [CONTRIBUTING.md](CONTRIBUTING.md) and discuss security-sensitive design changes before implementing them.

## License

SecretBroker is licensed under the [Apache License 2.0](LICENSE).
