#!/bin/bash
# Build a release, wrap SecretBrokerApp into a signed SecretBroker.app bundle (menu-bar
# agent, LSUIElement), and sign the daemon/CLI/MCP with stable identifiers.
#
# Usage: ./package-app.sh [signing-identity] [version]
#   signing-identity defaults to "-" (ad-hoc). Pass a cert name to use a cert.
#   version defaults to SECRETBROKER_VERSION or "0.1.0".
set -euo pipefail
cd "$(dirname "$0")"

ID="${1:--}"
VERSION="${2:-${SECRETBROKER_VERSION:-${KEYBROKER_VERSION:-0.1.0}}}"
BUILD_NUMBER="${SECRETBROKER_BUILD_NUMBER:-${KEYBROKER_BUILD_NUMBER:-1}}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid version: $VERSION" >&2
  exit 2
fi
if [[ ! "$BUILD_NUMBER" =~ ^[1-9][0-9]*$ ]]; then
  echo "Invalid build number: $BUILD_NUMBER" >&2
  exit 2
fi

CONF=release
echo ">> building release"
/usr/bin/swift build -c "$CONF" >/dev/null
BIN=".build/$CONF"

APP="dist/SecretBroker.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp "$BIN/SecretBrokerApp" "$APP/Contents/MacOS/SecretBroker"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>SecretBroker</string>
  <key>CFBundleDisplayName</key><string>SecretBroker</string>
  <key>CFBundleIdentifier</key><string>com.secretbroker.app</string>
  <key>CFBundleExecutable</key><string>SecretBroker</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$BUILD_NUMBER</string>
  <key>LSUIElement</key><true/>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHumanReadableCopyright</key><string>SecretBroker</string>
</dict></plist>
PLIST

echo ">> signing (identity: $ID)"
if [[ "$ID" == "-" ]]; then
  SIGNING_OPTIONS=(--timestamp=none)
else
  SIGNING_OPTIONS=(--options runtime --timestamp)
fi
codesign --force --sign "$ID" "${SIGNING_OPTIONS[@]}" --identifier com.secretbroker.app "$APP"
codesign --force --sign "$ID" "${SIGNING_OPTIONS[@]}" --identifier com.secretbroker.daemon "$BIN/secretbrokerd"
codesign --force --sign "$ID" "${SIGNING_OPTIONS[@]}" --identifier com.secretbroker.mcp "$BIN/secretbroker-mcp"
codesign --force --sign "$ID" "${SIGNING_OPTIONS[@]}" --identifier com.secretbroker.cli "$BIN/secretbroker"

echo ">> verifying signatures"
codesign --verify --deep --strict --verbose=2 "$APP"
codesign --verify --strict --verbose=2 "$BIN/secretbrokerd"
codesign --verify --strict --verbose=2 "$BIN/secretbroker-mcp"
codesign --verify --strict --verbose=2 "$BIN/secretbroker"
codesign -dvv "$APP" 2>&1 | grep -E 'Identifier|TeamIdentifier|Signature|Authority' || true

echo
echo ">> done. artifacts:"
echo "   app     : $PWD/$APP"
echo "   daemon  : $PWD/$BIN/secretbrokerd"
echo "   mcp     : $PWD/$BIN/secretbroker-mcp"
echo "   cli     : $PWD/$BIN/secretbroker"
echo
TEAM_ID="$(codesign -dvvv "$APP" 2>&1 | awk -F= '/^TeamIdentifier=/{print $2; exit}' || true)"
if [[ "$TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
  echo ">> SECRETBROKER_APPROVER_ID=$TEAM_ID"
else
  echo ">> ad-hoc output has no Team ID and cannot authenticate to a release daemon"
fi
