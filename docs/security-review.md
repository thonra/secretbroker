# Independent Security Review Guide

SecretBroker should not be described as independently audited until a reviewer who did not implement the relevant code has completed this review and the maintainers have published the resulting report.

## Review scope

Review at least:

- Unix-socket framing, peer identity, timeouts, and denial-of-service limits;
- scope parsing and host, port, path, and cookie matching;
- approval identity checks, request presentation, cached grants, and biometric fallback;
- browser database discovery, snapshot handling, Keychain access, and cookie decryption;
- vault encryption, corruption handling, file permissions, and key migration;
- command injection, environment injection, output capture, and redaction boundaries;
- command-provider recipe validation, executable hashing and revalidation,
  Terminal launcher capabilities, helper authentication, process-group
  cancellation, Credential-to-Parse piping, output limits, Test Command
  isolation, and in-memory result lifetime;
- External Secret schema-v2 graph encryption, exact reusable-Loader revision
  binding, shared-update invalidation, managed-source and artifact binding,
  Loader environment protocol, background/foreground interaction separation,
  single-flight refresh, stale-value classification, revision races, plaintext
  cache lifetime, Test Connection isolation, and grant revocation on update;
- proxy authorization, destination locking, header handling, expiry, and use limits;
- state-file creation, cleanup, permissions, and capability leakage;
- audit integrity, truncation, replacement, retention, and sensitive-field handling;
- installer, LaunchAgent, code signing, notarization, update, and uninstall behavior.

## Required evidence

The reviewer should receive:

- the exact commit hash and release candidate;
- architecture and interface documentation;
- the threat model in `SECURITY.md`;
- CI, CodeQL, unit, integration, signing, and notarization results;
- a list of production environment variables and filesystem locations;
- test accounts and synthetic credentials, never real user credentials.

## Deliverable

Publish a report that records:

- reviewer identity and independence;
- review dates, commit hash, tools, and methods;
- findings with severity, affected component, reproduction, and remediation;
- accepted risks and the person who accepted each risk;
- fixes verified by the reviewer;
- unresolved findings and release recommendation.

High-severity findings that can expose credentials, bypass approval, redirect proxy traffic, or impersonate the approval app block release. Medium-severity findings require either a verified fix or an explicit, time-bounded risk acceptance.

## Maintainer verification

Before publishing a release:

1. Re-run the complete test suite on the reviewed commit.
2. Confirm the release artifact was built from that commit.
3. Review the Apple notarization log, including warnings.
4. Verify the published SHA-256 checksum from a clean machine.
5. Link the final report from the release notes and `SECURITY.md`.
