# Changelog

This file records user-visible changes to SecretBroker.

## Unreleased

### Added

- Apache License 2.0.
- Standard SwiftPM tests, protocol-boundary integration tests, and Swift CodeQL analysis.
- Developer ID signing, notarization, checksums, and tag-based release automation.
- Exact command and operation details in approval prompts.
- On-demand secret command providers, including visible Terminal
  interaction, private final-value handling, transparent CLI/MCP continuation,
  and lifecycle cancellation.
- Optional Parse commands that receive bounded Credential-command stdout over
  stdin, plus an ephemeral **Test Command** flow that exercises Credential →
  Parse and Sign-in fallback without saving or returning the final value.
- External Secrets backed by approved Bash, Zsh, Python, Java source, JAR, or
  custom Loader code. Definitions are encrypted at rest; loaded values remain
  in daemon memory and work transparently with CLI and MCP `exec` and proxy grants.
- Startup, on-demand, scheduled, manual, and test loads; single-flight refresh;
  optional bounded staleness; visible Terminal authentication; App Edit,
  Refresh, Reveal, Copy, and Test Connection actions.
- **Edit…** for stored Secrets in the Credential Manager. Rename a Secret,
  replace its value, or change its environment variables or proxy header without
  deleting it. The form never shows the current value.
- A reusable External Loader library with Add, Edit, Duplicate, dependency-aware
  Delete, Loader defaults, and per-Secret Parse overrides.

### Changed

- Renamed the package, modules, applications, executables, environment variables,
  MCP tools, proxy header, signing identifiers, and documentation from KeyBroker
  to SecretBroker. Legacy runtime names remain accepted for migration.
- Session and window approvals now apply to the exact scope, client, mode, and operation.
- Unix-socket clients now use bounded frames and timeouts.
- Command-provider approvals are always one-time and bind executable hashes,
  arguments, scope, client, delivery mode, and operation summary.
- Command-provider UX and CLI terminology now uses Sign-in, Credential, and
  Parse commands. The legacy `--interactive` and `--capture` flags remain
  accepted for compatibility.
- The Add Credential chooser now distinguishes **Enter a Secret**, **Connect an
  External Secret**, and **Configure On-Demand Commands**.
- External Secrets now select an exact reusable Loader revision. Updating a
  shared Loader rebinds every dependent Secret in one approved transaction.
- The encrypted External Secret registry now uses schema v2. It migrates each
  schema-v1 inline Loader separately and rejects direct downgrade without a backup.
- The App and CLI now present one non-cookie kind: **Secret**. Existing
  `token`/`api-key` vault values and legacy `--type` arguments remain compatible
  and normalize to the stable `token` wire value.
- The install and uninstall scripts no longer change an MCP host's
  configuration. Users register and remove the installed MCP binary explicitly.
- The installed daemon is now owned by the menu-bar app. Opening the app starts
  it; quitting or losing the app stops it and clears ephemeral broker state. The
  app restarts an unexpectedly exited daemon while it remains open, with bounded
  retries for rapid failures. The app login agent no longer uses KeepAlive, so
  an explicit Quit remains quit.
- The Add Secret sheet checks required fields before it closes and keeps the
  draft when a save fails.
- A failed vault write leaves the credential list unchanged, both in the running
  daemon and on disk.
- Adding a credential scope, relaxing a policy, importing a login session, and
  deleting a credential now need approval in the menu-bar app when requested
  outside it. These commands fail when the app is not running, so scripts that
  relied on them running unattended need a change.
- A new or renamed credential can no longer reuse an existing credential's name.

### Security

- The audit log now records credential additions, scope and policy changes, and
  releases, including changes that were denied.
- Replacing a stored Secret's value or changing how it is delivered clears reusable
  approvals, withdraws pending requests for it, and revokes its active grants.
- Oversized protocol frames are rejected.
- Vault corruption, socket write failures, and malformed requests fail closed.
- Provider executables are resolved to absolute paths, permission-checked,
  content-hashed, and revalidated immediately before execution. Captured values
  are size- and format-bounded, never audited, and never returned by MCP. Exec
  values are request-scoped; proxy values are retained only for the grant
  lifetime.
- External Loader, Parse, managed-source, and artifact hashes are approved and
  revalidated. Background loads never open Terminal. Hard provider failures
  reject stale values, and configuration revisions prevent late writes.
- Primary interpreter scripts and JARs are bound automatically. External
  operation IDs are purpose-bound, scheduled-only definitions keep a stable
  first deadline, manual refresh cannot misreport stale fallback as success,
  and every load termination path receives a terminal audit event.
- Shared Loader updates clear all dependent caches, cancel their loads, revoke
  their grants, and atomically advance every binding. Missing or stale Loader
  revisions fail closed, and in-use Loaders cannot be deleted.
