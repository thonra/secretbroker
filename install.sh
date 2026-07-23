#!/bin/bash
# Production-style local install: builds and signs KeyBroker, installs it to
# stable paths, and runs the daemon and menu-bar app as LaunchAgents. Register
# the installed MCP binary with each host separately. Reverse with ./uninstall.sh.
set -euo pipefail
cd "$(dirname "$0")"

SUPPORT="$HOME/Library/Application Support/KeyBroker"
BIN="$SUPPORT/bin"
AGENTS="$HOME/Library/LaunchAgents"
APP_SRC="$PWD/dist/KeyBroker.app"
APP_DST="$HOME/Applications/KeyBroker.app"
DAEMON_PLIST="$AGENTS/com.keybroker.daemon.plist"
APP_PLIST="$AGENTS/com.keybroker.app.plist"
SIGNING_IDENTITY="${KEYBROKER_SIGNING_IDENTITY:-}"

echo ">> building + signing release"
if [[ "$SIGNING_IDENTITY" != Developer\ ID\ Application:* ]]; then
  echo "KEYBROKER_SIGNING_IDENTITY must name a Developer ID Application identity." >&2
  echo "Ad-hoc signatures are not accepted for an installed credential broker." >&2
  exit 2
fi
./package-app.sh "$SIGNING_IDENTITY" >/dev/null
TEAM_ID="$(codesign -dvvv "$APP_SRC" 2>&1 | awk -F= '/^TeamIdentifier=/{print $2; exit}')"
if [[ ! "$TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
  echo "Could not determine a valid Team ID from the signed app." >&2
  exit 2
fi

if [ -f "$SUPPORT/dev-master.key" ]; then
  echo "Refusing to copy a plaintext development master key into a backup." >&2
  echo "Remove or migrate $SUPPORT/dev-master.key and vault.enc before installing." >&2
  exit 2
fi

echo ">> stopping any running dev/old instances"
launchctl unload "$DAEMON_PLIST" 2>/dev/null || true
launchctl unload "$APP_PLIST" 2>/dev/null || true
pkill -f 'keybrokerd' 2>/dev/null || true
pkill -f 'KeyBroker.app/Contents/MacOS/KeyBroker' 2>/dev/null || true
sleep 1

echo ">> installing binaries -> $BIN"
mkdir -p "$BIN"
cp .build/release/keybrokerd .build/release/keybroker .build/release/keybroker-mcp "$BIN/"

echo ">> installing app -> $APP_DST"
mkdir -p "$HOME/Applications"
rm -rf "$APP_DST"; cp -R "$APP_SRC" "$APP_DST"

echo ">> writing LaunchAgents"
mkdir -p "$AGENTS"
cat > "$DAEMON_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.keybroker.daemon</string>
  <key>ProgramArguments</key><array><string>$BIN/keybrokerd</string></array>
  <key>EnvironmentVariables</key><dict>
    <key>KEYBROKER_APPROVER_ID</key><string>$TEAM_ID</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>$SUPPORT/daemon.log</string>
</dict></plist>
EOF
cat > "$APP_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.keybroker.app</string>
  <key>ProgramArguments</key><array><string>$APP_DST/Contents/MacOS/KeyBroker</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
EOF

echo ">> loading agents"
launchctl load -w "$DAEMON_PLIST"
launchctl load -w "$APP_PLIST"

echo ">> symlinking the CLI (best-effort)"
for d in /usr/local/bin /opt/homebrew/bin; do
  if [ -d "$d" ] && [ -w "$d" ]; then ln -sf "$BIN/keybroker" "$d/keybroker"; echo "   linked $d/keybroker"; break; fi
done

echo
echo ">> installed. The 🔑 menu-bar app + daemon now start at login."
echo "   verify: '$BIN/keybroker' status   (or just 'keybroker status' if symlinked)"
echo "   first browser import will prompt once for 'Chrome Safe Storage' — click Always Allow."
