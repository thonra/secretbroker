#!/bin/bash
# End-to-end smoke test against an isolated temp home. Dev-approve bypasses the
# biometric prompt so this runs headless.
set -euo pipefail
cd "$(dirname "$0")"

export SECRETBROKER_HOME="/tmp/sbhome-$$"
export SECRETBROKER_SOCK="/tmp/sb-$$.sock"
export SECRETBROKER_DEV_APPROVE=1
export SECRETBROKER_DEV_FILEKEY=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
BIN="${BIN:-.build/debug}"   # override with BIN=.build-manual for ./build.sh
rm -rf "$SECRETBROKER_HOME"; mkdir -p "$SECRETBROKER_HOME"

echo "=== help ==="
"$BIN/secretbroker" help | head -4

echo "=== start daemon ==="
"$BIN/secretbrokerd" & DPID=$!
cleanup() {
    kill "$DPID" 2>/dev/null || true
    rm -rf "$SECRETBROKER_HOME"
}
trap cleanup EXIT
up=0
for _ in $(seq 1 40); do
    if "$BIN/secretbroker" status >/dev/null 2>&1; then up=1; break; fi
    perl -e 'select(undef,undef,undef,0.2)'   # 200ms without the `sleep` binary
done
if [ "$up" -ne 1 ]; then
    echo "!! daemon did not come up"; kill "$DPID" 2>/dev/null || true; exit 1
fi

echo "=== status ==="; "$BIN/secretbroker" status
echo "=== add token (value via stdin) ==="
printf 'super-secret-token-abc123\n' | "$BIN/secretbroker" add --name testtok --type token --scope example.com
echo "=== list ==="; "$BIN/secretbroker" list
echo "=== scopes ==="; "$BIN/secretbroker" scopes
echo "=== policy set example.com auto ==="; "$BIN/secretbroker" policy set example.com --mode auto
echo "=== exec: inject token into child env (secret should print from child only) ==="
"$BIN/secretbroker" exec --scope example.com --as smoke-test -- printenv SECRETBROKER_TOKEN
"$BIN/secretbroker" exec --scope example.com --as smoke-test -- \
    /bin/sh -c '[ "$SECRETBROKER_TOKEN" = "$KEYBROKER_TOKEN" ]'
echo "PASS: legacy KEYBROKER_TOKEN remains available to child processes"
echo "=== audit ==="; "$BIN/secretbroker" audit
echo "=== panic ==="; "$BIN/secretbroker" panic

echo "=== stop daemon ==="; kill "$DPID" 2>/dev/null || true
echo "DONE"
