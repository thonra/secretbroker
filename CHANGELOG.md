# Changelog

This file records user-visible changes to KeyBroker.

## Unreleased

### Added

- Apache License 2.0.
- Standard SwiftPM tests, protocol-boundary integration tests, and Swift CodeQL analysis.
- Developer ID signing, notarization, checksums, and tag-based release automation.
- Exact command and operation details in approval prompts.

### Changed

- Session and window approvals now apply to the exact scope, client, mode, and operation.
- Unix-socket clients now use bounded frames and timeouts.
- The install and uninstall scripts no longer change an MCP host's
  configuration. Users register and remove the installed MCP binary explicitly.

### Security

- Oversized protocol frames are rejected.
- Vault corruption, socket write failures, and malformed requests fail closed.
