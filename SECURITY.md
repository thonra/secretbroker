# Security Policy

## Project status

KeyBroker has not received an independent security audit. Build the macOS app from source, and do not rely on it as the only control protecting production, financial, administrative, or recovery credentials.

The expected external review scope and evidence are documented in [docs/security-review.md](docs/security-review.md).

## Build provenance

Verify the repository origin and commit before building KeyBroker. The local
packaging script uses an ad-hoc signature by default, which does not establish
publisher identity. Treat third-party binaries as untrusted unless you can
independently verify their Developer ID signature, Apple notarization, and
published checksum.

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

KeyBroker aims to reduce accidental plaintext exposure and require visible user approval before credential use. It assumes:

- the macOS user account and kernel are trusted;
- the KeyBroker binaries and approval app have not been replaced;
- the user reviews approval prompts;
- same-user processes may request credentials but cannot silently bypass enforced approval;
- temporary files remain protected by owner-only filesystem permissions.

KeyBroker does not defend against:

- malware or an attacker already running as the same user;
- an approved child process that prints, transforms, uploads, or otherwise exfiltrates a credential;
- a same-user process that reads an active state file;
- compromise of the browser profile, login Keychain, daemon process, or signing identity;
- deletion or wholesale replacement of the audit log by a process with filesystem access.

## Sensitive configuration

Never enable these variables for production use:

- `KEYBROKER_DEV_APPROVE=1` bypasses user authentication.
- `KEYBROKER_DEV_FILEKEY=1` stores the vault key in an owner-readable file.
- `KEYBROKER_DEV_ALLOW_UNSIGNED=1` trusts unsigned socket peers.
- `KEYBROKER_ALLOW_RAW=1` enables explicit plaintext CLI output; caller-signature
  and fresh daemon-side authentication checks still apply.

The `KEYBROKER_DEV_*` switches are compiled out of release builds. Production
deployments must set `KEYBROKER_APPROVER_ID` to the 10-character Apple Developer
Team ID used to sign every KeyBroker binary, use the default owner-only support
directory, and keep raw output disabled.

## Disclosure process

Maintainers should acknowledge a report promptly, reproduce it in an isolated environment, prepare a fix and regression test, and coordinate disclosure with the reporter. Publish an advisory when users need to rotate credentials, remove vulnerable artifacts, or upgrade.
