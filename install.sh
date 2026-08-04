#!/bin/bash
# Production-style local install: builds and signs SecretBroker, installs it to
# stable paths, and runs the daemon and menu-bar app as LaunchAgents. Register
# the installed MCP binary with each host separately. Reverse with ./uninstall.sh.
set -euo pipefail
cd "$(dirname "$0")"

SUPPORT="$HOME/Library/Application Support/SecretBroker"
LEGACY_SUPPORT="$HOME/Library/Application Support/KeyBroker"
BIN="$SUPPORT/bin"
AGENTS="$HOME/Library/LaunchAgents"
APP_SRC="$PWD/dist/SecretBroker.app"
APP_DST="$HOME/Applications/SecretBroker.app"
DAEMON_PLIST="$AGENTS/com.secretbroker.daemon.plist"
APP_PLIST="$AGENTS/com.secretbroker.app.plist"
SIGNING_IDENTITY="${SECRETBROKER_SIGNING_IDENTITY:-${KEYBROKER_SIGNING_IDENTITY:-}}"

echo ">> building + signing release"
if [[ "$SIGNING_IDENTITY" != Developer\ ID\ Application:* ]]; then
  echo "SECRETBROKER_SIGNING_IDENTITY must name a Developer ID Application identity." >&2
  echo "Ad-hoc signatures are not accepted for an installed credential broker." >&2
  exit 2
fi
./package-app.sh "$SIGNING_IDENTITY" >/dev/null
TEAM_ID="$(codesign -dvvv "$APP_SRC" 2>&1 | awk -F= '/^TeamIdentifier=/{print $2; exit}')"
if [[ ! "$TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
  echo "Could not determine a valid Team ID from the signed app." >&2
  exit 2
fi

if [ -f "$SUPPORT/dev-master.key" ] || [ -f "$LEGACY_SUPPORT/dev-master.key" ]; then
  echo "Refusing to copy a plaintext development master key into a backup." >&2
  echo "Remove or migrate the development key and vault before installing." >&2
  exit 2
fi
if [ -d "$SUPPORT" ] && [ -d "$LEGACY_SUPPORT" ]; then
  echo "Both SecretBroker and legacy KeyBroker support directories exist." >&2
  echo "Reconcile them before installing so no vault is selected implicitly." >&2
  exit 2
fi

echo ">> stopping any running dev/old instances"
launchctl unload "$DAEMON_PLIST" 2>/dev/null || true
launchctl unload "$APP_PLIST" 2>/dev/null || true
launchctl unload "$AGENTS/com.keybroker.daemon.plist" 2>/dev/null || true
launchctl unload "$AGENTS/com.keybroker.app.plist" 2>/dev/null || true
pkill -f 'secretbrokerd' 2>/dev/null || true
pkill -f 'SecretBroker.app/Contents/MacOS/SecretBroker' 2>/dev/null || true
pkill -f 'keybrokerd' 2>/dev/null || true
pkill -f 'KeyBroker.app/Contents/MacOS/KeyBroker' 2>/dev/null || true
sleep 1

rm -f "$AGENTS/com.keybroker.daemon.plist" "$AGENTS/com.keybroker.app.plist"
for legacy_link in /usr/local/bin/keybroker /opt/homebrew/bin/keybroker; do
  if [ -L "$legacy_link" ] && [ "$(readlink "$legacy_link")" = "$LEGACY_SUPPORT/bin/keybroker" ]; then
    rm -f "$legacy_link"
  fi
done
rm -rf "$HOME/Applications/KeyBroker.app"

if [ ! -e "$SUPPORT" ] && [ -d "$LEGACY_SUPPORT" ]; then
  echo ">> migrating support directory -> $SUPPORT"
  mv "$LEGACY_SUPPORT" "$SUPPORT"
  rm -f "$SUPPORT/keybrokerd.sock"
  rm -f "$BIN/keybroker" "$BIN/keybrokerd" "$BIN/keybroker-mcp"
fi

echo ">> installing binaries -> $BIN"
mkdir -p "$BIN"
cp .build/release/secretbrokerd .build/release/secretbroker .build/release/secretbroker-mcp "$BIN/"

echo ">> installing app -> $APP_DST"
mkdir -p "$HOME/Applications"
rm -rf "$APP_DST"; cp -R "$APP_SRC" "$APP_DST"

echo ">> writing LaunchAgents"
mkdir -p "$AGENTS"
cat > "$DAEMON_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.secretbroker.daemon</string>
  <key>ProgramArguments</key><array><string>$BIN/secretbrokerd</string></array>
  <key>EnvironmentVariables</key><dict>
    <key>SECRETBROKER_APPROVER_ID</key><string>$TEAM_ID</string>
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
  <key>Label</key><string>com.secretbroker.app</string>
  <key>ProgramArguments</key><array><string>$APP_DST/Contents/MacOS/SecretBroker</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
EOF

echo ">> loading agents"
launchctl load -w "$DAEMON_PLIST"
launchctl load -w "$APP_PLIST"

echo ">> symlinking the CLI (best-effort)"
for d in /usr/local/bin /opt/homebrew/bin; do
  if [ -d "$d" ] && [ -w "$d" ]; then ln -sf "$BIN/secretbroker" "$d/secretbroker"; echo "   linked $d/secretbroker"; break; fi
done

echo
echo ">> installed. The 🔑 menu-bar app + daemon now start at login."
echo "   verify: '$BIN/secretbroker' status   (or just 'secretbroker status' if symlinked)"
echo "   first browser import will prompt once for 'Chrome Safe Storage' — click Always Allow."
