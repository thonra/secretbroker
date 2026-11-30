# Contributing to SecretBroker

Thank you for improving SecretBroker. Credential-handling changes deserve careful review because small mistakes can expose a user's accounts.

Unless you explicitly state otherwise, contributions submitted for inclusion in SecretBroker are licensed under Apache License 2.0, as described in [LICENSE](LICENSE).

## Before you start

Open an issue or discussion before implementing a large feature, changing the wire contract, weakening an approval check, or adding a new secret-exposure path. Security fixes may be reported privately as described in [SECURITY.md](SECURITY.md).

## Development setup

Requirements:

- macOS 13 or later
- Xcode or matching Command Line Tools
- Swift 6

Build the project and run the core checks:

```bash
swift build
swift test
swift run secretbroker-check
```

If the local toolchain has conflicting Swift module maps, `./build.sh` can build the daemon and CLI directly. Do not treat that workaround as a substitute for CI on a supported Xcode installation.

### Local development app

From the repository root, stage and open the menu-bar app:

```bash
./script/build_and_run.sh --stage
open -n "$PWD/dist/SecretBrokerDev.app"
```

Choose **Open Credential Manager** from the menu-bar key icon. This debug
bundle uses its own daemon and a file-backed vault under `.build/codex-run`.
Use fictional credentials only. Approval still requires Touch ID or the
account password. To check the staged daemon from the same worktree, run:

```bash
SECRETBROKER_HOME="$PWD/.build/codex-run/support" \
SECRETBROKER_SOCK="$PWD/.build/codex-run/sb.sock" \
  .build/codex-run/bin/secretbroker status
```

## Tests

Changes must include tests at the lowest useful level. Run the checks relevant to your change:

```bash
swift run secretbroker-check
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

The shell tests use isolated temporary directories. They must leave the user's real SecretBroker support directory and Keychain items unchanged.

`swift test` requires a complete Xcode installation with XCTest. The portable `secretbroker-check` executable runs the same core checks on Command Line Tools installations that do not bundle XCTest.

## Release credentials

The tag-based release workflow expects these GitHub Actions secrets:

- `APPLE_CERTIFICATE_BASE64`: Base64-encoded Developer ID Application `.p12`;
- `APPLE_CERTIFICATE_PASSWORD`: password for that `.p12`;
- `APPLE_SIGNING_IDENTITY`: complete Developer ID Application identity;
- `APPLE_ID`, `APPLE_TEAM_ID`, and `APPLE_APP_PASSWORD`: notarization credentials.

Only maintainers responsible for releases should access these values. Rotate them after suspected exposure and never place them in issues, logs, repository files, or pull-request workflows.

## Code style

- Prefer explicit, readable Swift over compact expressions.
- Keep functions focused and avoid hidden side effects.
- Return or throw errors instead of suppressing failures in security-sensitive paths.
- Validate data at process and protocol boundaries.
- Write comments that explain constraints or intent; remove comments that merely restate the code.
- Use English for code, comments, user-facing text, tests, and documentation.
- Preserve the invariant that logs and routine responses never contain stored plaintext credentials.

## Documentation

Update the README or files under `docs/` when you change commands, environment variables, approval behavior, MCP tools, the protocol, or security boundaries. Use active voice, concrete examples, and verifiable claims.

## Commits

Write an imperative subject line of at most 72 characters. Explain the reason for non-obvious changes in the body. Keep unrelated changes in separate commits.

Do not add automated tool attribution, AI-generated `Co-authored-by` trailers, or similar metadata to commit messages.

## Pull requests

A pull request should include:

- the problem and the chosen solution;
- security or compatibility effects;
- tests run and their results;
- documentation changes;
- known limitations or follow-up work.

Reviewers should pay special attention to scope enforcement, temporary files, process output, code-signing checks, timeouts, error suppression, and any path that handles plaintext.
