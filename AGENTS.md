# Repository guidance for coding agents

## Project purpose

SecretBroker is a local macOS credential broker for AI agents. It lets an agent
request a scoped, user-approved operation without returning the stored
credential to the agent or model.

This is security-sensitive software. SecretBroker reduces credential exposure; it
does not sandbox approved processes or protect against malware running as the
same macOS user. Read [SECURITY.md](SECURITY.md) before changing credential,
approval, process, proxy, or storage behavior.

## Architecture

A request follows this path:

```text
AI agent -> CLI or MCP server -> owner-only Unix socket -> secretbrokerd
         -> scope and policy checks -> user approval -> delivery mode -> audit
```

The daemon supports three delivery modes:

- `exec`: inject credentials into an approved child process.
- `state`: create an owner-only temporary state file.
- `proxy`: inject credentials into requests sent through a broker-owned
  loopback proxy.

The main source directories are:

- `Sources/SecretBrokerCore`: protocol models, scope validation, and socket code.
- `Sources/SecretBrokerChrome`: Chromium cookie discovery and decryption.
- `Sources/SecretBrokerVault`: Keychain, biometric access, and encrypted storage.
- `Sources/secretbrokerd`: broker, approval, audit, proxy, and socket server.
- `Sources/secretbroker`: command-line client.
- `Sources/secretbroker-mcp`: MCP server used by AI agents.
- `Sources/SecretBrokerApp`: menu-bar approval and credential management app.
- `Sources/SecretBrokerTestSupport` and `Tests`: shared checks and XCTest coverage.

See [README.md](README.md) for user workflows and
[docs/interface-contract.md](docs/interface-contract.md) for the wire contract.

## Build and test

The project requires macOS 13 or later, Swift 6, and Xcode or matching Command
Line Tools. It has no third-party Swift package dependencies.

Run the core checks:

```bash
swift build
swift test
swift run secretbroker-check
```

Run the integration tests relevant to the change:

```bash
./smoke.sh
./test-approver.sh
./test-mcp.sh
./test-proxy.sh
./test-git.sh
./test-git-programs.sh
./test-command-target.sh
./test-hardening.sh
./test-audit.sh
./test-request-scope.sh
./test-management.sh
./test-protocol.sh
./test-command-provider.sh
./test-external-secret.sh
python3 scripts/test-activity.py
./test-app-lifecycle.sh
python3 scripts/test-edit-credential.py
python3 scripts/test-multiple-credentials.py
python3 scripts/test-approval-reuse.py
python3 scripts/test-proxy-connections.py
python3 scripts/test-task-push.py
python3 scripts/test-task-pull-request.py
```

Lint Swift before finishing:

```bash
xcrun swift-format lint --recursive --strict Sources Package.swift
```

`swift test` needs an Xcode installation that includes XCTest.
`swift run secretbroker-check` provides the core checks on Command Line Tools
installations. `./build.sh` can work around conflicting local Swift module maps,
but it does not replace CI on a supported Xcode installation.

Start with the narrowest useful test, then run every check affected by the
change. Shell tests must use isolated temporary directories and must not touch
the user's real SecretBroker support directory or Keychain items.

## Engineering rules

- Write code, comments, tests, user-facing text, and documentation in English.
- Prefer explicit, readable Swift. Keep functions focused and side effects
  visible.
- Validate all data at process, filesystem, and protocol boundaries.
- Return or throw actionable errors. Never suppress a security-relevant
  failure.
- Explain constraints and intent in comments; do not narrate obvious code.
- Keep the wire contract backward compatible. Discuss intentional breaking
  changes first and update the contract version.
- Add tests at the lowest useful level for every behavior change.
- Update `README.md` or `docs/` when changing commands, environment variables,
  approval behavior, MCP tools, protocol fields, or security boundaries.
- Avoid new dependencies unless they have a clear need and an acceptable
  security and maintenance cost.

## Security invariants

- Never log or return stored plaintext credentials in routine responses.
- Never broaden a requested scope during normalization or matching.
- Bind cached approval to the exact scope, client, credential, delivery mode,
  and command or request summary.
- Treat client-provided labels as advisory, not as proof of identity.
- Keep sockets, state files, cookie jars, and other temporary material
  owner-only.
- Revoke grants and remove temporary material on release, expiry, panic, and
  failure paths.
- In proxy mode, fix the approved upstream origin, discard caller-supplied
  authentication, and inject only the selected credential.
- Treat an active state-file path as a bearer capability.
- Preserve code-signing and biometric checks. Do not add silent fallback paths.
- Use every `SECRETBROKER_DEV_*` override only in isolated tests with synthetic
  credentials. Leave `SECRETBROKER_ALLOW_RAW` disabled for routine and production
  use.
- Treat compatibility `KEYBROKER_DEV_*` and `KEYBROKER_ALLOW_RAW` spellings as
  the same security-sensitive switches.

When a change creates a new plaintext path, weakens approval, or changes the
trust boundary, stop and request maintainer review before implementation.

## Change completion

Before handing off a change:

1. Review the diff for accidental credential output and unrelated edits.
2. Run the relevant build, tests, integration scripts, and formatter.
3. Update tests and documentation together with the implementation.
4. Record security, compatibility, test, documentation, and follow-up effects
   in the pull request.

Use an imperative commit subject no longer than 72 characters. Do not add AI
attribution, automated-tool attribution, or `Co-authored-by` trailers.

For contribution and release details, follow
[CONTRIBUTING.md](CONTRIBUTING.md). For the full threat model and sensitive
configuration, follow [SECURITY.md](SECURITY.md).
