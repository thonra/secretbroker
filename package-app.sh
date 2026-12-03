#!/bin/bash
# Build a release, wrap SecretBrokerApp into a signed SecretBroker.app bundle (menu-bar
# agent, LSUIElement), and sign the daemon/CLI/MCP with stable identifiers.
#
# Usage: ./package-app.sh [signing-identity] [version]
#   signing-identity defaults to "-" (ad-hoc). Pass a cert name to use a cert.
#   version defaults to SECRETBROKER_VERSION or "0.1.1".
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=scripts/sign-package.sh
source ./scripts/sign-package.sh

ID="${1:--}"
VERSION="${2:-${SECRETBROKER_VERSION:-${KEYBROKER_VERSION:-0.1.1}}}"
BUILD_NUMBER="${SECRETBROKER_BUILD_NUMBER:-${KEYBROKER_BUILD_NUMBER:-1}}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid version: $VERSION" >&2
  exit 2
fi
if [[ ! "$BUILD_NUMBER" =~ ^[1-9][0-9]*$ ]]; then
  echo "Invalid build number: $BUILD_NUMBER" >&2
  exit 2
fi

if [[ "$#" -eq 4 ]]; then
  BIN="$3"
  APP="$4"
else
  if [[ "$#" -gt 2 ]]; then
    echo "Provide both a prebuilt binary directory and an app output path." >&2
    exit 2
  fi
  echo ">> building release"
  /usr/bin/swift build -c release >/dev/null
  BIN=".build/release"
  APP="dist/SecretBroker.app"
fi
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers"
cp "$BIN/SecretBrokerApp" "$APP/Contents/MacOS/SecretBroker"
for tool in secretbroker secretbrokerd secretbroker-mcp; do
  cp "$BIN/$tool" "$APP/Contents/Helpers/$tool"
done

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

echo ">> signing and verifying app and tools"
sign_package "$ID" "$APP" "$BIN"
codesign -dvv "$APP" 2>&1 | grep -E 'Identifier|TeamIdentifier|Signature|Authority' || true

echo
echo ">> done. artifacts:"
echo "   app     : $APP"
echo "   daemon  : $BIN/secretbrokerd"
echo "   mcp     : $BIN/secretbroker-mcp"
echo "   cli     : $BIN/secretbroker"
echo
TEAM_ID="$(codesign -dvvv "$APP" 2>&1 | awk -F= '/^TeamIdentifier=/{print $2; exit}' || true)"
if [[ "$TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
  echo ">> SECRETBROKER_APPROVER_ID=$TEAM_ID"
else
  echo ">> ad-hoc output has no Team ID and cannot authenticate to a release daemon"
fi
