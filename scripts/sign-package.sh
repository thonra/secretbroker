#!/bin/bash
# Shared by the local installer and the distribution packager.

sign_package() {
  local identity="$1" app="$2" bin_dir="$3"
  local options=(--force --sign "$identity")
  if [[ "$identity" == "-" ]]; then
    options+=(--timestamp=none)
  else
    options+=(--options runtime --timestamp)
    if [[ -n "${SECRETBROKER_SIGNING_KEYCHAIN:-}" ]]; then
      options+=(--keychain "$SECRETBROKER_SIGNING_KEYCHAIN")
    fi
  fi

  # SwiftPM links the app executable into the bundle. The daemon, CLI and MCP
  # server ship as siblings in bin/ and retain their own signing identifiers.
  codesign "${options[@]}" --identifier com.secretbroker.daemon "$bin_dir/secretbrokerd"
  codesign "${options[@]}" --identifier com.secretbroker.mcp "$bin_dir/secretbroker-mcp"
  codesign "${options[@]}" --identifier com.secretbroker.cli "$bin_dir/secretbroker"
  codesign "${options[@]}" --identifier com.secretbroker.app "$app"

  codesign --verify --deep --strict --all-architectures "$app"
  codesign --verify --strict --all-architectures "$bin_dir/secretbrokerd"
  codesign --verify --strict --all-architectures "$bin_dir/secretbroker-mcp"
  codesign --verify --strict --all-architectures "$bin_dir/secretbroker"
}
