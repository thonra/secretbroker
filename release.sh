#!/bin/bash
# Build a versioned, Developer ID-signed, optionally notarized release archive.
set -euo pipefail
cd "$(dirname "$0")"

VERSION="${1:-}"
SIGNING_IDENTITY="${KEYBROKER_SIGNING_IDENTITY:-}"
NOTARY_PROFILE="${KEYBROKER_NOTARY_PROFILE:-}"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "Usage: KEYBROKER_SIGNING_IDENTITY='Developer ID Application: ...' $0 <version>" >&2
  exit 2
fi
if [[ -z "$SIGNING_IDENTITY" ]]; then
  echo "KEYBROKER_SIGNING_IDENTITY is required for a distributable release." >&2
  exit 2
fi
if [[ "$SIGNING_IDENTITY" != Developer\ ID\ Application:* ]]; then
  echo "A Developer ID Application identity is required." >&2
  exit 2
fi
if [[ -z "$NOTARY_PROFILE" ]]; then
  echo "KEYBROKER_NOTARY_PROFILE is required for a distributable release." >&2
  exit 2
fi

./package-app.sh "$SIGNING_IDENTITY" "$VERSION"

RELEASE_ROOT="dist/KeyBroker-$VERSION"
ARCHIVE="dist/KeyBroker-$VERSION-macOS.zip"
CHECKSUM="$ARCHIVE.sha256"
NOTARY_LOG="dist/KeyBroker-$VERSION-notarization.json"
rm -rf "$RELEASE_ROOT"
rm -f "$ARCHIVE" "$CHECKSUM" "$NOTARY_LOG"
mkdir -p "$RELEASE_ROOT/bin"
ditto "dist/KeyBroker.app" "$RELEASE_ROOT/KeyBroker.app"
cp ".build/release/keybroker" "$RELEASE_ROOT/bin/"
cp ".build/release/keybrokerd" "$RELEASE_ROOT/bin/"
cp ".build/release/keybroker-mcp" "$RELEASE_ROOT/bin/"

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
xcrun stapler staple "$RELEASE_ROOT/KeyBroker.app"
xcrun stapler validate "$RELEASE_ROOT/KeyBroker.app"
create_archive

codesign --verify --deep --strict --verbose=2 "$RELEASE_ROOT/KeyBroker.app"
for binary in "$RELEASE_ROOT"/bin/*; do
  codesign --verify --strict --verbose=2 "$binary"
done
shasum -a 256 "$ARCHIVE" >"$CHECKSUM"

echo ">> release archive: $ARCHIVE"
echo ">> checksum: $CHECKSUM"
if [[ -f "$NOTARY_LOG" ]]; then
  echo ">> notarization log: $NOTARY_LOG"
fi
