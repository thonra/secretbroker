#!/bin/bash
# Imported credentials are used only by the protected signing step.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${APPLE_CERTIFICATE_BASE64:?Set the release-signing environment certificate.}"
: "${APPLE_CERTIFICATE_PASSWORD:?Set the release-signing environment certificate password.}"
: "${APPLE_ID:?Set the release-signing environment Apple account.}"
: "${APPLE_APP_PASSWORD:?Set the release-signing environment app-specific password.}"
team="${SECRETBROKER_RELEASE_TEAM_ID:-}"
if [[ ! "$team" =~ ^[A-Z0-9]{10}$ ]]; then
  echo "Set RELEASE_APPLE_TEAM_ID to the Apple Team ID." >&2
  exit 1
fi

umask 077
key_dir="$(mktemp -d "${RUNNER_TEMP:?}/secretbroker-keys.XXXXXX")"
keychain="$key_dir/signing.keychain-db"
certificate="$key_dir/certificate.p12"

cleanup() {
  local status="$?"
  trap - EXIT
  if [[ -e "$keychain" ]] && ! security delete-keychain "$keychain"; then
    echo "Could not delete the temporary signing keychain." >&2
    status=1
  fi
  rm -rf "$key_dir" || status=1
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

keychain_password="$(uuidgen)"
printf '::add-mask::%s\n' "$keychain_password"
printf '%s' "$APPLE_CERTIFICATE_BASE64" | /usr/bin/base64 -D >"$certificate"
unset APPLE_CERTIFICATE_BASE64
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 2400 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$certificate" -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign -k "$keychain"
unset APPLE_CERTIFICATE_PASSWORD
rm -f "$certificate"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_password" "$keychain" >/dev/null
unset keychain_password

# Require one valid Developer ID Application identity for the configured team.
identities="$(security find-identity -v -p codesigning "$keychain")"
identity="$(awk -F '"' -v suffix=" ($team)" '
  $2 ~ /^Developer ID Application: / && substr($2, length($2) - length(suffix) + 1) == suffix {
    print $2
  }
' <<<"$identities")"
if [[ -z "$identity" || "$identity" == *$'\n'* ]]; then
  echo "Import a .p12 containing exactly one usable Developer ID Application identity for the release team." >&2
  exit 1
fi

profile=secretbroker-ci
xcrun notarytool store-credentials "$profile" --keychain "$keychain" \
  --apple-id "$APPLE_ID" --team-id "$team" --password "$APPLE_APP_PASSWORD"
unset APPLE_ID APPLE_APP_PASSWORD

SECRETBROKER_SIGNING_IDENTITY="$identity" \
SECRETBROKER_SIGNING_KEYCHAIN="$keychain" \
SECRETBROKER_NOTARY_PROFILE="$profile" \
  ./release.sh --sign "$@"
