# Changelog

This file records user-visible changes to SecretBroker.

## Unreleased

### Added

- Apache License 2.0.
- Standard SwiftPM tests, protocol-boundary integration tests, and Swift CodeQL analysis.
- Developer ID signing, notarization, checksums, and tag-based release automation.
- Exact command and operation details in approval prompts.

### Changed

- Renamed the package, modules, applications, executables, environment variables,
  MCP tools, proxy header, signing identifiers, and documentation from KeyBroker
  to SecretBroker. Legacy runtime names remain accepted for migration.
- Session and window approvals now apply to the exact scope, client, mode, and operation.
- Unix-socket clients now use bounded frames and timeouts.
- The install and uninstall scripts no longer change an MCP host's
  configuration. Users register and remove the installed MCP binary explicitly.

### Security

- Oversized protocol frames are rejected.
- Vault corruption, socket write failures, and malformed requests fail closed.
