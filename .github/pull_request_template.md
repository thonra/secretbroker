## Summary

Describe the problem and the chosen solution.

## Security impact

Describe changes to credential exposure, scope enforcement, approval, temporary files, process execution, network access, signing, or audit behavior. Write “None” only after checking each boundary.

## Verification

- [ ] `swift build`
- [ ] `swift test`
- [ ] `swift run secretbroker-check`
- [ ] Relevant integration tests
- [ ] `xcrun swift-format lint --recursive --strict Sources Tests Package.swift`

List any test that was not run and explain why.

## Documentation and compatibility

- [ ] User-facing behavior and interface changes are documented.
- [ ] Wire compatibility and migration effects are described.
- [ ] No credential, private path, certificate, or token appears in the diff or logs.
