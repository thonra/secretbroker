# KeyBroker

AI agents often need authenticated access to CLIs, APIs, and browser sessions, but plaintext credentials should never enter prompts, model context, or tool results.

KeyBroker is a local macOS credential broker for AI agents. It lets agents request scoped, user-approved operations through MCP and injects credentials into an approved process or broker-owned proxy instead of returning stored values to the agent or model.

> [!WARNING]
> KeyBroker handles high-value secrets and has not received an independent security audit. It is not a sandbox: an approved command runs with the user's permissions and can deliberately print or exfiltrate injected credentials. Read [Security](#security) and [SECURITY.md](SECURITY.md) before using real accounts.

> [!IMPORTANT]
> Build the macOS app from source. Before building or installing it, verify the repository origin and the commit you checked out. Treat third-party binaries as untrusted unless you can verify their publisher identity, notarization, and checksum.

## Features

- Imports live or snapshot cookies from Chrome, Chromium, Brave, Edge, Vivaldi, and Arc.
- Stores manual tokens and API keys in a Keychain-backed AES-GCM vault.
- Supports per-request, session, time-window, and automatic approval policies.
- Provides MCP tools for AI agents to discover scopes and request approved credential operations.
- Exposes a CLI and a scope-locked reverse proxy for local automation.
- Provides Playwright storage state, Netscape cookie jars, and cookie header files.
- Records credential operations in a hash-chained audit log.
- Revokes grants and removes temporary credential material with one panic action.
- Supports multiple accounts and multiple scopes per credential.

## Requirements

- macOS 13 or later
- Xcode or matching Command Line Tools with Swift 6 support
- Chrome or another supported Chromium browser for cookie import
- A Developer ID Application certificate for an installed release build
- An MCP-capable AI agent host, such as Codex or Claude Code, only if you want to use the MCP integration

KeyBroker has no third-party package dependencies. It uses macOS frameworks, SQLite, and CommonCrypto.

## Installation

Production peer authentication requires every KeyBroker component to share one
Developer ID Application signing identity. Clone the repository and run the
installer with that identity:

```bash
git clone <repository-url>
cd keybroker
KEYBROKER_SIGNING_IDENTITY="Developer ID Application: Example (TEAMID)" \
  ./install.sh
```

The installer builds the project, installs the binaries under
`~/Library/Application Support/KeyBroker`, installs the menu-bar app under
`~/Applications`, and registers the daemon and app as LaunchAgents. It refuses
ad-hoc signing and refuses to copy a plaintext development master key into a
backup. Migrate or deliberately remove a development vault before installing.
It does not change any MCP host configuration; register the installed MCP binary
after installation if needed.

Release builds compile out every `KEYBROKER_DEV_*` bypass. If you do not have a
Developer ID Application certificate, limit unsigned debug builds to isolated
tests with synthetic credentials:

```bash
swift build
BIN=.build/debug ./smoke.sh
```

The smoke test creates its own temporary support directory and never uses the
production vault or Keychain item. If `swift build` fails because the local
Command Line Tools installation has conflicting module maps, `./build.sh`
provides a direct `swiftc` fallback:

```bash
./build.sh
BIN=.build-manual ./smoke.sh
```

Fixing or reinstalling the matching Xcode toolchain remains the preferred
solution.

## Quick start

After `install.sh` starts the daemon and menu-bar app, select the installed CLI:

```bash
KEYBROKER_CLI="$HOME/Library/Application Support/KeyBroker/bin/keybroker"
"$KEYBROKER_CLI" status
```

The installer also creates a `keybroker` symlink when `/usr/local/bin` or
`/opt/homebrew/bin` is writable.

Add an API token. KeyBroker reads the value from standard input so it does not enter shell history:

```bash
"$KEYBROKER_CLI" add \
  --name github \
  --type token \
  --scope api.github.com \
  --env-name GH_TOKEN
```

If the GitHub CLI is installed, run an authenticated API call. `gh` reads the token from `GH_TOKEN`:

```bash
"$KEYBROKER_CLI" exec \
  --scope api.github.com \
  -- gh api user
```

Import a live browser session:

```bash
"$KEYBROKER_CLI" import \
  --scope .github.com \
  --browser chrome \
  --profile Default
```

KeyBroker stores a reference to a live browser profile by default and reads current cookies for each approved request. Add `--snapshot` to freeze the imported cookies.

## Credential injection and authentication support

Each request identifies a scope, delivery mode, and optional account. After policy checks and user approval, `keybrokerd` issues a short-lived grant for a matching credential.

In `exec` mode, the CLI or MCP server starts the approved process with token environment variables or a private cookie jar. In `proxy` mode, the credential stays inside KeyBroker, which injects cookies, a Bearer token, or an API-key header for the approved host. Release, expiry, or panic revokes the grant and removes temporary files.

| Scenario or authentication mechanism | Built-in support | Injection path or limitation |
|---|---|---|
| CLI tools and SDKs that read environment variables | Yes | `exec` / `kb_exec` sets `KEYBROKER_TOKEN` and configured environment names in the child process |
| Browser-cookie authentication | Yes | `exec` cookie jar, Playwright/Netscape/header state file, or reverse-proxy `Cookie` header |
| Bearer-token HTTP APIs | Yes | Reverse proxy adds `Authorization: Bearer`; `exec` provides the token through environment variables |
| Custom API-key headers | Yes | Reverse proxy adds the configured header, such as `X-API-Key`; `exec` provides the value through environment variables |
| Ordinary HTTP or HTTPS calls | Yes | Use the scope-locked reverse proxy; non-local upstreams use HTTPS, redirects are not followed, and WebSockets are not supported |
| Git over HTTPS with a personal access token | Yes | `keybroker git` supplies the token through `GIT_ASKPASS` and disables interactive credential helpers |
| Playwright-compatible browser automation | Partial | State files contain cookies but not `localStorage`, `sessionStorage`, or passwords |
| Static OAuth or JWT access tokens | Partial | Store the current token; KeyBroker does not perform login, authorization-code, device-code, refresh, or token-rotation flows |
| Username/password, form login, HTTP Basic, Digest, or NTLM | No built-in adapter | KeyBroker has no structured username/password credential or challenge-response implementation |
| SSH keys, client certificates, mTLS, passkeys, WebAuthn, or TOTP | No built-in adapter | KeyBroker does not manage these keys, certificates, authenticators, or interactive ceremonies |
| Signed or multi-value schemes such as AWS SigV4 | No built-in adapter | KeyBroker does not assemble multi-field credentials or sign requests |

An arbitrary trusted child process can implement additional protocols with an injected token, but that process can read and expose the plaintext value. KeyBroker does not rewrite arbitrary command arguments, answer interactive password prompts, or place credentials on the command line.

## AI agent and MCP setup

KeyBroker sits behind an MCP host. The agent chooses a scope and operation; `keybroker-mcp` translates that tool call into a request to the local broker and returns only the operation result or a short-lived capability.

Install KeyBroker first, then register the installed MCP binary with your MCP
host.

### Codex CLI

```bash
codex mcp add keybroker -- \
  "$HOME/Library/Application Support/KeyBroker/bin/keybroker-mcp"
codex mcp list
```

Start a new Codex session after registration. Run `/mcp` in the session to confirm that the KeyBroker tools are available.

### Claude Code

```bash
claude mcp add -s user keybroker -- \
  "$HOME/Library/Application Support/KeyBroker/bin/keybroker-mcp"
claude mcp list
```

Start a new Claude Code session after registration.

For either host, the server provides these tools:

| Tool | Purpose |
|---|---|
| `kb_list_scopes` | List available credential scopes without returning secret values |
| `kb_exec` | Run a command with injected credentials and return captured output |
| `kb_get_state_file` | Create a short-lived browser or cookie state file |
| `kb_grant` | Create a short-lived, scope-locked reverse-proxy grant |
| `kb_request_scope` | Ask the user to import a browser session |

The following flow shows how an AI agent uses `kb_exec`. Other MCP tools use the same scope, policy, and approval checks.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Agent as AI agent
    participant Host as MCP host
    participant MCP as keybroker-mcp
    participant Daemon as keybrokerd
    participant App as KeyBrokerApp
    participant Source as Vault or browser
    participant Child as Approved command
    participant Service as Target service

    Agent->>Host: Call kb_list_scopes
    Host->>MCP: MCP tools/call
    MCP->>Daemon: List available scopes
    Daemon-->>MCP: Scope metadata only
    MCP-->>Host: Tool result
    Host-->>Agent: Available scopes

    Agent->>Host: Call kb_exec with scope and command
    Host->>MCP: MCP tools/call
    MCP->>Daemon: Request a scoped exec grant
    Daemon->>Source: Resolve the matching credential
    Source-->>Daemon: Selected credential

    opt No exact reusable approval applies
        Daemon->>App: Send the scope and full command
        App->>User: Request approval and authentication
        User-->>App: Approve or deny
        App-->>Daemon: Return the decision
    end

    alt Request is denied or times out
        Daemon-->>MCP: Structured error
        MCP-->>Host: Failed tool result
        Host-->>Agent: Explain the failure
    else Request is approved
        Daemon-->>MCP: Short-lived grant and injection material
        MCP->>Child: Start the trusted command with injected credentials
        Child->>Service: Send an authenticated request
        Service-->>Child: Return the response
        Child-->>MCP: Return stdout, stderr, and exit code
        MCP->>Daemon: Release the grant
        MCP-->>Host: Return a bounded, exact-value-redacted result
        Host-->>Agent: Return the tool result
    end
```

For browser automation, the agent can call `kb_get_state_file` and receive a short-lived state-file path. For repeated requests to one host, it can call `kb_grant` and receive a scope-locked proxy endpoint and token. Both outputs are sensitive capabilities and remain subject to user approval, expiry, revocation, and audit logging.

The MCP server redacts exact injected token and cookie values from captured command output. This is a defense-in-depth measure, not a complete data-loss-prevention system: transformed, encoded, or indirectly exfiltrated values may evade redaction.

## Common commands

```bash
keybroker status
keybroker scopes
keybroker list
keybroker audit --since 1h
keybroker audit --verify
keybroker panic
```

Run `keybroker help` for the complete command list. See [docs/guide.md](docs/guide.md) for installation, policy, troubleshooting, and uninstall instructions.

## Architecture

KeyBroker runs as a local broker between automation clients and credential sources. Clients request an operation for a scope; they do not query the vault directly.

```mermaid
flowchart LR
    User["User"] -->|"reviews request and authenticates"| App["KeyBrokerApp<br/>approval and credential management"]

    subgraph Clients["Automation clients"]
        CLI["keybroker CLI"]
        MCP["keybroker-mcp"]
    end

    CLI -->|"JSONL over owner-only Unix socket"| Daemon["keybrokerd<br/>scope, policy, and grant enforcement"]
    MCP -->|"JSONL over owner-only Unix socket"| Daemon
    App -->|"management requests and decisions"| Daemon
    Daemon -->|"full command or operation summary"| App

    subgraph Sources["Credential sources"]
        Vault[("Encrypted vault<br/>key protected by macOS Keychain")]
        Browser[("Chromium cookie database<br/>read-only live import")]
    end

    Vault -->|"selected credential"| Daemon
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

### How it works

1. The CLI or MCP server asks `keybrokerd` to use a credential for a specific host scope and operation.
2. The daemon validates the request, identifies the local peer, selects a matching credential, and resolves the applicable policy.
3. Unless an exact reusable approval applies, the menu-bar app shows the scope, credential, mode, and complete command or operation summary. The user approves or denies the request and authenticates with Touch ID or the account password.
4. After approval, the daemon issues a short-lived grant. The CLI or MCP server applies returned environment bindings and cookie material when it starts the approved child process; the daemon can instead write a temporary state file or expose a scope-locked loopback proxy.
5. The daemon records the decision in the audit log. Release, expiry, or panic revokes the grant and removes temporary credential material.

The broker reduces accidental plaintext exposure, but it does not make an approved process trustworthy. An approved child process can read injected values, and a state-file path acts as a temporary bearer capability.

The source tree is organized into:

| Path | Responsibility |
|---|---|
| `Sources/KeyBrokerCore` | Shared protocol, models, scope parsing, and socket helpers |
| `Sources/KeyBrokerChrome` | Chromium cookie discovery and decryption |
| `Sources/KeyBrokerVault` | Keychain integration, biometry, and encrypted storage |
| `Sources/keybrokerd` | Broker, approval flow, audit log, proxy, and Unix socket server |
| `Sources/keybroker` | Command-line client |
| `Sources/keybroker-mcp` | MCP server |
| `Sources/KeyBrokerApp` | Menu-bar approval and credential-management app |
| `Sources/KeyBrokerTestSupport` | Shared core checks used by XCTest and lightweight toolchains |
| `Tests/KeyBrokerTests` | Standard SwiftPM test target |

## Development

Build and run the checks:

```bash
swift build
swift test
swift run keybroker-check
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
```

Some integration tests set `KEYBROKER_DEV_APPROVE=1`,
`KEYBROKER_DEV_FILEKEY=1`, and `KEYBROKER_DEV_ALLOW_UNSIGNED=1`. These switches
work only in debug builds. Never use them with production credentials.

## Distribution

For maintainers, `release.sh` builds a versioned archive, applies hardened-runtime Developer ID signatures, submits it to Apple's notary service, saves the notarization log, staples the app ticket, verifies signatures, and writes a SHA-256 checksum. It refuses to create a release without both signing and notarization credentials.

```bash
xcrun notarytool store-credentials keybroker-notary
KEYBROKER_SIGNING_IDENTITY="Developer ID Application: Example (TEAMID)" \
KEYBROKER_NOTARY_PROFILE=keybroker-notary \
./release.sh 0.1.0
```

The tag-based release workflow requires the Apple secrets documented in [CONTRIBUTING.md](CONTRIBUTING.md). Never distribute the ad-hoc signed output from `package-app.sh` as a publisher-verified build.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow, test expectations, and commit rules.

## Security

KeyBroker reduces accidental secret exposure; it cannot make an untrusted local process safe.

- Approval authorizes an operation, but `exec` does not sandbox the approved child process.
- A state-file path is a capability. Any same-user process that can read the file before expiry can read its contents.
- Client labels are self-reported and must not be treated as authentication.
- The audit chain detects many edits within the retained log, but it does not prevent deletion or replacement by a process with the same filesystem access.
- `KEYBROKER_DEV_APPROVE`, `KEYBROKER_DEV_FILEKEY`, and
  `KEYBROKER_DEV_ALLOW_UNSIGNED` weaken debug builds. Release builds compile
  them out.
- `KEYBROKER_ALLOW_RAW=1` enables explicit plaintext CLI output after signed
  caller verification and fresh user authentication. Leave it unset for routine
  use.

Report vulnerabilities according to [SECURITY.md](SECURITY.md).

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

KeyBroker is licensed under the [Apache License 2.0](LICENSE).
