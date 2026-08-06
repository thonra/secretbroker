#!/bin/bash
# Reverse install.sh. Keeps your vault/audit data unless --purge is passed.
set -uo pipefail

SUPPORT="$HOME/Library/Application Support/SecretBroker"
AGENTS="$HOME/Library/LaunchAgents"

launchctl unload "$AGENTS/com.secretbroker.daemon.plist" 2>/dev/null || true
launchctl unload "$AGENTS/com.secretbroker.app.plist" 2>/dev/null || true
rm -f "$AGENTS/com.secretbroker.daemon.plist" "$AGENTS/com.secretbroker.app.plist"
pkill -f 'secretbrokerd' 2>/dev/null || true
pkill -f 'SecretBroker.app/Contents/MacOS/SecretBroker' 2>/dev/null || true
for link in /usr/local/bin/secretbroker /opt/homebrew/bin/secretbroker; do
    if [ -L "$link" ] && [ "$(readlink "$link")" = "$SUPPORT/bin/secretbroker" ]; then
        rm -f "$link"
    fi
done
rm -rf "$HOME/Applications/SecretBroker.app"

echo "removed: app LaunchAgent, legacy daemon LaunchAgent, CLI symlink, app."
echo "MCP host registrations are unchanged; remove them from each host if needed."
if [ "${1:-}" = "--purge" ]; then
    rm -rf "$SUPPORT"
    echo "purged: $SUPPORT (vault + audit + policies). Also delete the 'com.secretbroker.vault' item in Keychain Access."
else
    echo "kept your data at: $SUPPORT (run with --purge to remove; also delete 'com.secretbroker.vault' in Keychain Access)."
fi
