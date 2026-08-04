#!/bin/bash
# Build a versioned, Developer ID-signed, optionally notarized release archive.
set -euo pipefail
cd "$(dirname "$0")"

VERSION="${1:-}"
SIGNING_IDENTITY="${SECRETBROKER_SIGNING_IDENTITY:-${KEYBROKER_SIGNING_IDENTITY:-}}"
NOTARY_PROFILE="${SECRETBROKER_NOTARY_PROFILE:-${KEYBROKER_NOTARY_PROFILE:-}}"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "Usage: SECRETBROKER_SIGNING_IDENTITY='Developer ID Application: ...' $0 <version>" >&2
  exit 2
fi
if [[ -z "$SIGNING_IDENTITY" ]]; then
  echo "SECRETBROKER_SIGNING_IDENTITY is required for a distributable release." >&2
  exit 2
fi
if [[ "$SIGNING_IDENTITY" != Developer\ ID\ Application:* ]]; then
  echo "A Developer ID Application identity is required." >&2
  exit 2
fi
if [[ -z "$NOTARY_PROFILE" ]]; then
  echo "SECRETBROKER_NOTARY_PROFILE is required for a distributable release." >&2
  exit 2
fi

./package-app.sh "$SIGNING_IDENTITY" "$VERSION"

RELEASE_ROOT="dist/SecretBroker-$VERSION"
ARCHIVE="dist/SecretBroker-$VERSION-macOS.zip"
CHECKSUM="$ARCHIVE.sha256"
NOTARY_LOG="dist/SecretBroker-$VERSION-notarization.json"
rm -rf "$RELEASE_ROOT"
rm -f "$ARCHIVE" "$CHECKSUM" "$NOTARY_LOG"
mkdir -p "$RELEASE_ROOT/bin"
ditto "dist/SecretBroker.app" "$RELEASE_ROOT/SecretBroker.app"
cp ".build/release/secretbroker" "$RELEASE_ROOT/bin/"
cp ".build/release/secretbrokerd" "$RELEASE_ROOT/bin/"
cp ".build/release/secretbroker-mcp" "$RELEASE_ROOT/bin/"

create_archive() {
  rm -f "$ARCHIVE"
  ditto -c -k --sequesterRsrc --keepParent "$RELEASE_ROOT" "$ARCHIVE"
}

create_archive

echo ">> submitting archive for notarization"
NOTARY_RESULT="$(mktemp)"
trap 'rm -f "${NOTARY_RESULT:-}"' EXIT
xcrun notarytool submit "$ARCHIVE" \
  --keychain-profile "$NOTARY_PROFILE" \
  --wait \
  --output-format json >"$NOTARY_RESULT"
cat "$NOTARY_RESULT"
SUBMISSION_ID="$(plutil -extract id raw -o - "$NOTARY_RESULT")"
xcrun notarytool log "$SUBMISSION_ID" \
  --keychain-profile "$NOTARY_PROFILE" \
  "$NOTARY_LOG"
xcrun stapler staple "$RELEASE_ROOT/SecretBroker.app"
xcrun stapler validate "$RELEASE_ROOT/SecretBroker.app"
create_archive

codesign --verify --deep --strict --verbose=2 "$RELEASE_ROOT/SecretBroker.app"
for binary in "$RELEASE_ROOT"/bin/*; do
  codesign --verify --strict --verbose=2 "$binary"
done
shasum -a 256 "$ARCHIVE" >"$CHECKSUM"

echo ">> release archive: $ARCHIVE"
echo ">> checksum: $CHECKSUM"
if [[ -f "$NOTARY_LOG" ]]; then
  echo ">> notarization log: $NOTARY_LOG"
fi
