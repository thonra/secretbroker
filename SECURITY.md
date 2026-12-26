# Security Policy

## Project status

SecretBroker has not received an independent security audit. Use a verified app
and keep independent controls protecting production, financial, administrative,
and recovery credentials.

The expected external review scope and evidence are documented in [docs/security-review.md](docs/security-review.md).

## Build provenance

Verify the repository origin and commit before building SecretBroker. The local
packaging script uses an ad-hoc signature by default, which does not establish
publisher identity. Treat third-party binaries as untrusted unless you can
independently verify their Developer ID signature, Apple notarization, and
published checksum. On first launch, a packaged app checks that its embedded
tools have the expected signing identifiers and share its Developer ID team.
It verifies the staged copies before publishing the tool directory and refuses
to replace unrelated files.

## Reporting a vulnerability

Do not publish vulnerability details in an issue or discussion. Use the
repository's private vulnerability-reporting or security-advisory feature. If
private reporting is unavailable, open an issue that contains no vulnerability
details and ask a maintainer to establish a private channel.

Include:

- affected version or commit;
- macOS and toolchain versions;
- reproduction steps;
- expected and observed behavior;
- impact and any known workaround.

Do not include real credentials, cookies, vault files, or audit logs containing private paths.

## Threat model

SecretBroker aims to reduce accidental plaintext exposure and require visible user approval before credential use. It assumes:

- the macOS user account and kernel are trusted;
- the SecretBroker binaries and approval app have not been replaced;
- the user reviews approval prompts;
- same-user processes may request credentials but cannot silently bypass enforced approval;
- changes that widen access or delete a credential need the same approval, except
  when the user makes them in the approval app itself;
- temporary files remain protected by owner-only filesystem permissions.

SecretBroker does not defend against:

- malware or an attacker already running as the same user;
- an approved child process that prints, transforms, uploads, or otherwise exfiltrates a credential;
- a user-configured command provider or process it launches that reads, prints, transforms, uploads, or otherwise exfiltrates a generated credential;
- a user-configured External Loader, Parse command, interpreter, JVM, or
  child process that reads or exfiltrates a remote or cached credential;
- a same-user process that reads an active state file;
- the content an agent pushes during an approved task. It can include any file the
  agent can read, can become public, and can start CI, which runs code the agent
  wrote and may give it the repository's secrets. SecretBroker does not inspect
  the content, and ending the task does not undo a push. The same applies to the
  title and description of the task's pull request;
- text in CI logs and in titles on GitHub that misleads an agent. SecretBroker marks
  it as untrusted but does not judge it;
- upstream services that return sensitive data to the caller, including
  credentials echoed in the response;
- continued access to credentials, files, or responses already copied before
  [revocation](docs/guide.md#audit-and-emergency-revocation);
- compromise of the browser profile, login Keychain, daemon process, or signing identity;
- deletion or wholesale replacement of the audit log by a process with filesystem access,
  or removal of a kept damaged log and its notice. History no longer claims to be
  complete for the time before a missing or damaged log. Removing only the newest
  records while the daemon is stopped is not detected;
- the loss of older audit records when the log is full. Records of what the user
  approved have their own space, which requests without approval do not use;
- operations that complete while the audit log cannot be written. They produce a
  warning but no record. If the daemon stops before writing works again, the gap
  is not recorded either;
- secrets in approved command arguments other than the selected credential's known
  values. The audit log records the approved operation.

Command-provider recipes are user-approved code that runs with the current
macOS user's permissions. When Parse is configured, SecretBroker pipes at most
64 KiB of plaintext Credential stdout into the approved Parse command. It does
not create an intermediate file. The daemon runs the first Credential → Parse
attempt in child processes and receives the final plaintext directly. If the
flow needs Sign-in commands, the signed CLI helper reruns Credential → Parse
after Sign-in and sends the final plaintext to the daemon over its authenticated
provider connection. Neither path returns the value through MCP.

For `exec`, the signed client resolves the working directory, the program, and a
recognized interpreter or script. The approval displays their paths and binds
their content and `PATH`. The client verifies them again just before launch.
This does not cover code the program loads later, other environment variables, or
a replacement in the brief interval between that check and the launch.

A `window` policy lets identical requests reuse an approval for a limited time.
An approval given to an MCP server works only for that running process, which the
daemon identifies by the kernel's audit token. Command-line calls share a matching
approval, so any program that runs the signed CLI can use it while it lasts.

An `exec` request can name several credentials. One approval covers exactly that
set, the strictest policy among them applies, and the daemon delivers every
value or none. The command can read all of them.

A task lets one MCP server push to one branch of one GitHub repository several
times after one approval. If the user allows it, the task can also open one pull
request and read the branch's CI results:

- The daemon sends each push itself. The token is never given to the agent, the
  MCP server, Git, or a process that Git starts. Git gets a random password that
  works once, for one commit and one branch, on the loopback interface. Other
  processes of the user can read it and use it for that same push. An answer from
  GitHub that repeats the token is not passed on to Git.
- The daemon receives the complete push before it contacts GitHub. It refuses
  anything except exactly one update of the approved branch to the announced commit, and so
  tags, deletions, and additional branches. It sends the push only to
  `github.com` and does not follow redirects. Branch names are compared byte by
  byte. Names with invisible characters or stacked marks are refused, but
  letters of different alphabets can still look the same. The window points out
  names with such letters.
- The default branch is asked from GitHub, not from the agent, when the task
  starts and before each push.
- The task belongs to the running MCP server, identified by the kernel's audit
  token, and exists only in memory. Helpers that use the same server share it.
  The window's description of the program that started the server helps the user
  recognize it and is not a basis for any decision.
- Ending a task and admitting a push take the same lock, so no push is admitted
  afterwards. Ending a task interrupts a push in progress, but GitHub may already have
  accepted it. It is then recorded as unknown. A push that is being sent when the time
  runs out may finish. Until it does, the task stays listed and can still be ended.
- The time limit uses the system clock and one that a changed clock does not
  affect. Neither stops during sleep or while the screen is locked.
- A push without its own prompt first needs an audit record. If the record
  cannot be written, SecretBroker asks for each push.
- No policy can approve a task, and there is no headless fallback. A changed
  policy ends every task.
- The push runs in an empty temporary repository that only borrows the objects, so
  hooks and settings of the repository and the user have no effect on it. Before
  that, and only during a task, Git reads the commit ID and the location of the
  objects in the user's repository. It cannot open connections or fetch missing
  objects there, which would start programs that the repository names.

- The pull request and view operations send only a few fixed kinds of requests to
  `api.github.com`, with values that are checked or escaped. There is no way to send
  another request, a GraphQL query, or another field.
- The task edits only the pull request that it opened itself. SecretBroker keeps the
  number, and the agent cannot choose it. If the answer to the creation is lost, a
  pull request is recognized only if it is new and has the same branches and text.
- Only runs and logs of the approved branch in the approved repository are shown. For
  a job number from the agent, the daemon first asks GitHub where the job belongs.
  Branches of forks do not count, even with the same name.
- A log is downloaded without the token, only over HTTPS and only from GitHub's log
  storage, without following a further redirect. Size, also after decompression, and
  time are limited. Stored secrets are masked before the log is shortened, and it is
  returned with a note that it is untrusted.
- Every attempt to change the pull request counts and needs an audit record first, also
  if it only looks for one. The number of views is recorded for the first view of each
  kind, for every 25th view, and at the end. If the log cannot be written, all of these
  are refused. After a crash, up to 24 views can be missing from the number.
- The number of views and changes that run at the same time is limited for each task and
  for all tasks, and so are their time and the memory for logs. A GitHub server that does
  not answer therefore does not delay **Revoke All Grants**.

A same-user process that takes over the agent or its MCP connection can use the
task within its limits. A task does not depend on GitHub's branch protection, but
branch protection and a token limited to one repository remain worthwhile.

An `exec` value lasts for one request. A proxy value remains in broker memory
until release, expiry, use exhaustion, or panic. **Test Command** follows the
same acquisition path, but the daemon validates and discards the candidate
before returning a non-secret result. The short-lived Terminal launcher and
session challenge are bearer capabilities. They contain an acquisition
capability and non-secret broker routing paths, but no recipe or credential.

Provider registration and use fail closed unless a trusted app advertises
`command-provider-v1`. Before fresh one-time authentication, the app displays
the canonical executable paths, arguments, and daemon-computed hashes, including
the optional Parse command. Test Command uses the same review and authentication
boundary. Expanding a provider's scope repeats this approval; removing a scope
only narrows access.

External Loaders are reusable user-approved code. SecretBroker executes them
out of process as the current macOS user; it does not embed a shell, Python
runtime, JVM, provider SDK, or third-party plugin in the daemon. The Loader and
Parse commands can access the user's files, network, environment, and remote
secret. Language presets change argv only and provide no sandbox.

The daemon binds a recognized interpreter's primary script or JAR even when the
App form did not list it manually. Additional modules, classpath entries, and
other executable inputs must be listed as bound artifacts when their integrity
needs to be part of the approval. Hash or ownership changes fail before load.

The encrypted schema-v2 `external-secrets.enc` registry stores reusable Loader
definitions beside External Secret references, refresh policies, and exact
Loader revision bindings. It has no loaded-value field. A Loader revision
mismatch or missing definition fails closed. The loaded plaintext exists as a Swift `String` in
daemon memory, may flow through Loader/Parse pipes, and enters an approved child
or proxy grant. Clearing the cache releases those objects but cannot guarantee
that every historical memory copy has been overwritten.

Startup and scheduled loads are non-interactive and never open Terminal. Exit
20 marks the source as requiring authentication; only a user-visible foreground
load may run the approved `authenticate` operation in Terminal. Exit 21 and
timeouts may use an explicitly configured stale window. Not found, access
denied, authentication required, invalid output, hash mismatch, and permission
failure reject stale data.

Manual refresh does not turn a retained stale value into a success result, and
provisioning rechecks freshness before delivering a completed acquisition.
When the app-owned daemon exits, it allows cancellation's TERM-to-KILL escalation
to finish for both command-provider and External Secret child processes.

The daemon binds cached values and in-flight work to a random configuration
revision. Update, delete, panic, and app exit cancel loads and clear cached
values. Update and delete also revoke active grants for that credential. A late
result from an old revision cannot replace the new cache. Reveal, Copy, and raw
output never trigger a remote load; they can expose only an already cached value
after the existing authentication and raw-output gates.

Updating a shared Loader requires a fresh App approval that names every
dependent External Secret and scope. The daemon clears each dependent's cache,
cancels its loads, and revokes its grants before atomically advancing the Loader
and Secret revisions. It blocks Loader deletion while dependents exist. Schema
v1 migration creates one Loader per legacy Secret and never infers sharing from
matching code. Older daemons reject schema v2; restoring a schema-v1 backup is
required for downgrade.

The installed daemon is owned by the menu-bar app rather than an independent
KeepAlive LaunchAgent. A private stdin pipe is its lifetime capability. When the
app quits or crashes, EOF causes the daemon to cancel active command
acquisitions, clear proxy grants, shred temporary material, and exit. This makes
CLI/MCP availability intentionally match the visible App lifecycle. Standalone
daemon execution remains an explicit advanced/test mode and does not gain this
binding automatically. While the app remains alive, it restarts an unexpectedly
exited daemon. The replacement daemon starts without the previous process's
in-memory grants, command-provider values, or External Secret cache and shreds leftover temporary material before
accepting requests.

## Sensitive configuration

Never enable these variables for production use:

- `SECRETBROKER_DEV_APPROVE=1` bypasses user authentication.
- `SECRETBROKER_DEV_FILEKEY=1` stores the vault key in an owner-readable file.
- `SECRETBROKER_DEV_ALLOW_UNSIGNED=1` trusts unsigned socket peers.
- `SECRETBROKER_ALLOW_RAW=1` in the daemon environment enables explicit plaintext
  CLI output, with caller-signature and fresh daemon-side authentication checks.

The `SECRETBROKER_DEV_*` switches are compiled out of release builds. Production
deployments must set `SECRETBROKER_APPROVER_ID` to the 10-character Apple Developer
Team ID used to sign every SecretBroker binary, use the default owner-only support
directory, and keep raw output disabled.

Legacy `KEYBROKER_*` spellings remain accepted during migration. Treat each
legacy development or raw-output switch as identical to its `SECRETBROKER_*`
counterpart; changing the prefix does not make a bypass safe for production.

## Disclosure process

Maintainers should acknowledge a report promptly, reproduce it in an isolated environment, prepare a fix and regression test, and coordinate disclosure with the reporter. Publish an advisory when users need to rotate credentials, remove vulnerable artifacts, or upgrade.
