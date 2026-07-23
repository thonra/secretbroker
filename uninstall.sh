#!/bin/bash
# Reverse install.sh. Keeps your vault/audit data unless --purge is passed.
set -uo pipefail

SUPPORT="$HOME/Library/Application Support/KeyBroker"
AGENTS="$HOME/Library/LaunchAgents"

launchctl unload "$AGENTS/com.keybroker.daemon.plist" 2>/dev/null || true
launchctl unload "$AGENTS/com.keybroker.app.plist" 2>/dev/null || true
rm -f "$AGENTS/com.keybroker.daemon.plist" "$AGENTS/com.keybroker.app.plist"
pkill -f 'keybrokerd' 2>/dev/null || true
pkill -f 'KeyBroker.app/Contents/MacOS/KeyBroker' 2>/dev/null || true
for link in /usr/local/bin/keybroker /opt/homebrew/bin/keybroker; do
    if [ -L "$link" ] && [ "$(readlink "$link")" = "$SUPPORT/bin/keybroker" ]; then
        rm -f "$link"
    fi
done
rm -rf "$HOME/Applications/KeyBroker.app"

echo "removed: LaunchAgents, CLI symlink, app."
echo "MCP host registrations are unchanged; remove them from each host if needed."
if [ "${1:-}" = "--purge" ]; then
    rm -rf "$SUPPORT"
    echo "purged: $SUPPORT (vault + audit + policies). Also delete the 'com.keybroker.vault' item in Keychain Access."
else
    echo "kept your data at: $SUPPORT (run with --purge to remove; also delete 'com.keybroker.vault' in Keychain Access)."
fi
