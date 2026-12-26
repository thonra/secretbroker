# Changelog

This file records user-visible changes to SecretBroker.

## Unreleased

## 0.1.4

This version lets you approve a task on a GitHub branch instead of each push,
gives one command several credentials after a single approval, and shows which
access is active and what happened earlier. Your credentials and settings are kept
when you upgrade. See
[Upgrade from an earlier version](docs/guide.md#upgrade-from-an-earlier-version).

### Before you upgrade

Some policies, scripts, and agents behave differently than in 0.1.3:

- **Two approval modes are gone.** Policies set to **Once per session**
  (`session`) now ask every time. Those set to **Without asking** (`auto`)
  already did. To be asked less often, use **Once per period** (`window`), which
  reuses an approval for a time you choose:
  `secretbroker policy set api.github.com --mode window --window 5m`. The app
  tells you once if this affects you, and the Policies window and
  `secretbroker policy list` mark the affected policies. Other policies stay as
  they are.
- **Scripts cannot set the old modes.** `secretbroker policy set` refuses
  `session` and `auto` and names the replacements.
- **Each running MCP server asks for itself.** Two agents that send the same
  request no longer share one approval, and an agent that restarts its MCP server
  is asked again. Command-line calls still share a limited approval.
- **`secretbroker exec` refuses a second `--scope`.** Earlier versions ignored
  it. Use `--credential` for several credentials.
- **`secretbroker audit` prints more.** It includes older logs, and escapes
  control characters and line breaks. With `--json`, events can have the new
  fields `detail` and `detailHash`, and the output has a `message` when older
  records may be missing.
- **Restart your agents.** Open agent sessions keep running the previous MCP
  server, which has neither tasks nor commands with several credentials.

You can return to 0.1.3 with your credentials and settings. It shows less of the
history and does not know the new features. See
[Return to an earlier version](docs/guide.md#return-to-an-earlier-version).

### Added

- **Approve a task instead of each push.** An agent can ask once to push to one
  branch of one GitHub repository, up to 10 times within 30 minutes, 1 hour, or 2
  hours. The task can also open one pull request into a branch that the window
  names, edit its title and description, and read the branch's GitHub Actions
  results and logs. You can clear each of these operations.
  SecretBroker contacts GitHub itself, so the agent and Git never get the token.
  A task cannot push to the default branch, merge, comment, or run CI again.
  Everything outside it follows your usual approval rules.
  What an agent pushes can become public and can start CI, which may give the
  agent's code the repository's secrets. Tasks work only through MCP. See
  [approve a task](docs/guide.md#approve-a-task).
- **Several credentials for one command.** One command can use up to eight
  Secrets after a single approval. Write `--credential` for each in
  `secretbroker exec`, or pass `credentials` to `sb_exec`. The approval lists each
  credential, and the command runs only if all of them are available. Browser
  logins cannot be combined. See
  [several credentials for one command](docs/guide.md#several-credentials-for-one-command).
- **Active Grants** in the menu bar lists tasks and other access that needs no
  further approval, including remembered approvals. You can end a single item
  without Touch ID, which also forgets the approval that issued it. The menu bar
  shows how many are active.
- **History** in the menu bar shows requests, approvals, and changes, with
  filters by credential and result, and whether the record chain is intact.

### Changed

- Audit records include the credential name, the approved operation with known
  credential values masked, expiry, use limits, and why access ended. Grants that
  expire or run out of uses are recorded, as are failed starts and their cause.
- When the audit log fills up, approvals, refusals, credential changes, other
  changes, and credential use are kept longer than requests that had no effect,
  each within its own limit. A full log is verified before it is replaced, and a
  changed one is kept and reported.
- History and `secretbroker audit` give the date since when the records are
  complete.
- Audit records limit the length of callers' names and other text from requests,
  and mark where it was shortened. Known credential values are masked in names.

### Fixed

- Credential commands and Loaders that run at the same time no longer wait for
  each other to finish.
- The service keeps running when a client closes its proxy connection early.

## 0.1.3

This version shows more of what you are approving, connects Claude Code and
Codex from the app, and lets you replace a stored Secret without deleting it.
Your credentials and settings are kept when you upgrade. See
[Upgrade from an earlier version](docs/guide.md#upgrade-from-an-earlier-version).

### Before you upgrade

Some commands and scripts that worked in 0.1.2 need a change:

- **Git options need their full names.** `secretbroker git` accepts a fixed list
  of options. Write `--force-with-lease`, for example, not a shortened form.
  Common single-letter options such as `-f` and `-u` still work.
- **Some Git uses are not available through `secretbroker git`.** It runs remote
  commands only, over HTTPS on the default port. It refuses `git -c`,
  `clone -c`, editors, interactive rebase, signing options, and SSH, including
  HTTPS addresses that your Git settings rewrite to SSH. Make settings with
  `git config` first, and run local commands with `git` itself.
- **Git receives fewer environment variables.** Paths, language, proxy,
  certificate, and commit identity settings are passed on. A hook or filter that
  needs another variable, such as `JAVA_HOME`, must set it itself.
- **The app accepts single-line values only.** The Add Secret and Edit Secret
  forms remove line breaks at the end of a value. They do not save a value with a
  line break elsewhere, such as a PEM private key. Values already stored are
  unchanged.
- **More changes need your approval.** Adding a scope, relaxing a policy,
  importing a login session, and deleting a credential from the command line now
  ask in the menu-bar app. These commands fail when the app is not running, so
  unattended scripts need a change.
- **Update everything together.** Start new agent sessions after the upgrade.
  Older clients are asked for approval every time, and `secretbroker git` needs a
  CLI and service of the same version.

### Added

- **Connect Agents** in the menu bar connects Claude Code and Codex, finds
  outdated entries such as those left from KeyBroker, and checks that the
  connection works. It opens once on first launch when neither agent is
  connected. It changes an agent's settings only through that agent's own command,
  after you confirm it.
- **Edit…** in Credential Manager renames a Secret, replaces its value, or changes
  its environment variables or proxy header. Use it to rotate a Secret in place.
  The form never shows the current value. Replacing the value or changing how it
  is delivered ends the Secret's active grants, and SecretBroker asks for approval
  again.

### Changed

- When the service cannot start, the app explains why, suggests a next step, and
  offers **Try Again**, **Open Log**, and **Copy Diagnostics**. A vault that
  cannot be opened is left as is.
- If saved credentials exist but their Keychain key is missing, SecretBroker
  stops and explains this instead of creating a new key that cannot open them.
- Reopening the app right after quitting waits for the previous service to exit.
  Only one service can use a support directory at a time.
- A damaged audit log no longer prevents startup. SecretBroker keeps the damaged
  file, starts a new log, and shows in the app and CLI that the record is
  interrupted.
- Approval prompts show long credential names completely. Adding a scope to an
  on-demand command credential is presented as expanding that credential's scope.
- A new or renamed credential can no longer reuse an existing credential's name.
- The Add Secret sheet checks required fields before it closes and keeps the
  draft when a save fails.
- A failed save leaves your credentials unchanged, both in the running service
  and on disk.
- Masked values show nothing of secrets with four or fewer characters. The policy
  list uses plain wording, and the Loader window shows the actual error.

### Security

- Command approvals show the working directory and the program's full path. A
  reusable approval applies only while the directory, `PATH`, program, and
  recognized script stay the same. A command does not start if any of these change
  while you are deciding.
- `secretbroker git` approvals show the complete command, remotes, branch, and
  relevant repository settings, including the `git-lfs` program when it is used.
  Passwords are supplied only to servers in the approved scope.
- Git and the programs it starts can still read the Secret. The approval panel
  says so and warns about submodules and about hooks and settings it recognizes.
- Approval warnings stay visible above the request details, with their number,
  when a long command needs scrolling.
- The reverse proxy sends only the selected credential's cookies. Cookies set by
  the service are returned to the caller and are not kept for later requests.
- Changing a policy from `auto` to `session` or `window` needs approval, because
  `auto` asks every time for stored credentials.
- The audit log also records credential additions, scope and policy changes, and
  releases, including changes that were denied. If a record cannot be written, the
  app, CLI, and MCP results show a warning, and the gap is recorded when writing
  resumes.

## 0.1.2 and earlier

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

### Security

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
