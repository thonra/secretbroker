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

  local helpers="$app/Contents/Helpers" tool
  # Seal nested executables first, then sign the outer App. The standalone
  # distribution tools are byte-identical copies with the same code signatures.
  codesign "${options[@]}" --identifier com.secretbroker.daemon "$helpers/secretbrokerd"
  codesign "${options[@]}" --identifier com.secretbroker.mcp "$helpers/secretbroker-mcp"
  codesign "${options[@]}" --identifier com.secretbroker.cli "$helpers/secretbroker"
  codesign "${options[@]}" --identifier com.secretbroker.app "$app"

  codesign --verify --deep --strict --all-architectures "$app"
  for tool in secretbroker secretbrokerd secretbroker-mcp; do
    codesign --verify --strict --all-architectures "$helpers/$tool"
    cp "$helpers/$tool" "$bin_dir/$tool"
    codesign --verify --strict --all-architectures "$bin_dir/$tool"
  done
}
