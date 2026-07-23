#!/bin/bash
# End-to-end smoke test against an isolated temp home. Dev-approve bypasses the
# biometric prompt so this runs headless.
set -euo pipefail
cd "$(dirname "$0")"

export KEYBROKER_HOME="/tmp/kbhome-$$"
export KEYBROKER_SOCK="/tmp/kb-$$.sock"
export KEYBROKER_DEV_APPROVE=1
export KEYBROKER_DEV_FILEKEY=1
export KEYBROKER_DEV_ALLOW_UNSIGNED=1
BIN="${BIN:-.build-manual}"   # override e.g. BIN=.build/debug for a SwiftPM build
rm -rf "$KEYBROKER_HOME"; mkdir -p "$KEYBROKER_HOME"

echo "=== help ==="
"$BIN/keybroker" help | head -4

echo "=== start daemon ==="
"$BIN/keybrokerd" & DPID=$!
cleanup() {
    kill "$DPID" 2>/dev/null || true
    rm -rf "$KEYBROKER_HOME"
}
trap cleanup EXIT
up=0
for _ in $(seq 1 40); do
    if "$BIN/keybroker" status >/dev/null 2>&1; then up=1; break; fi
    perl -e 'select(undef,undef,undef,0.2)'   # 200ms without the `sleep` binary
done
if [ "$up" -ne 1 ]; then
    echo "!! daemon did not come up"; kill "$DPID" 2>/dev/null || true; exit 1
fi

echo "=== status ==="; "$BIN/keybroker" status
echo "=== add token (value via stdin) ==="
printf 'super-secret-token-abc123\n' | "$BIN/keybroker" add --name testtok --type token --scope example.com
echo "=== list ==="; "$BIN/keybroker" list
echo "=== scopes ==="; "$BIN/keybroker" scopes
echo "=== policy set example.com auto ==="; "$BIN/keybroker" policy set example.com --mode auto
echo "=== exec: inject token into child env (secret should print from child only) ==="
"$BIN/keybroker" exec --scope example.com --as smoke-test -- printenv KEYBROKER_TOKEN
echo "=== audit ==="; "$BIN/keybroker" audit
echo "=== panic ==="; "$BIN/keybroker" panic

echo "=== stop daemon ==="; kill "$DPID" 2>/dev/null || true
echo "DONE"
