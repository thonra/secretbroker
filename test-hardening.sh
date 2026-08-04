#!/bin/bash
# Phase 2 hardening checks: peer identity resolution, approver authentication,
# and audit-chain tamper detection.
set -euo pipefail
cd "$(dirname "$0")"

export SECRETBROKER_HOME="/tmp/sbhard-$$" SECRETBROKER_SOCK="/tmp/sbhard-$$.sock"
export SECRETBROKER_DEV_FILEKEY=1 SECRETBROKER_DEV_APPROVE=1
export SECRETBROKER_APPROVER_ID=DUMMYTEAM   # enforce a signing identity for the approver
BIN="${BIN:-.build/debug}"
LOG="/tmp/sbhard-$$.log"
rm -rf "$SECRETBROKER_HOME"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }

"$BIN/secretbrokerd" >"$LOG" 2>&1 & DPID=$!
cleanup() {
    kill "${M:-}" "$DPID" 2>/dev/null || true
    rm -f "$LOG"
    rm -rf "$SECRETBROKER_HOME"
}
trap cleanup EXIT
up=0; for _ in $(seq 1 40); do "$BIN/secretbroker" whoami >/dev/null 2>&1 && { up=1; break; }; pause 0.2; done
[ "$up" = 1 ] || { echo "!! daemon down"; cat "$LOG"; kill "$DPID" 2>/dev/null; exit 1; }

echo "### CHECK 1: peer identity (exe path + code signature) ###"
WJ=$("$BIN/secretbroker" whoami --json)
EXE=$(echo "$WJ" | python3 -c 'import sys,json;print(json.load(sys.stdin)["identity"]["exePath"])')
SIG=$(echo "$WJ" | python3 -c 'import sys,json;print(json.load(sys.stdin)["identity"]["codeSignature"])')
echo "caller exe=$EXE  sig=$SIG"
echo "$EXE" | grep -q 'secretbroker'
[ -n "$SIG" ]
echo "PASS: daemon resolved the caller's real path + signature"

echo; echo "### CHECK 2: untrusted status is rejected ###"
set +e
"$BIN/secretbroker" status >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 14 ]
echo "PASS: status metadata requires a trusted client"

echo; echo "### CHECK 3: approver authentication (untrusted rejected) ###"
python3 scripts/mock-approver.py approve 2>>"$LOG" & M=$!; pause 0.8
kill "$M" 2>/dev/null || true
grep -q 'rejected approver' "$LOG"
echo "PASS: unsigned/mismatched approver rejected (SECRETBROKER_APPROVER_ID enforced)"

kill "$DPID" 2>/dev/null || true
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
"$BIN/secretbrokerd" >"$LOG" 2>&1 & DPID=$!
up=0; for _ in $(seq 1 40); do "$BIN/secretbroker" status >/dev/null 2>&1 && { up=1; break; }; pause 0.2; done
[ "$up" = 1 ] || { echo "!! daemon did not restart"; cat "$LOG"; exit 1; }

echo; echo "### CHECK 4: audit chain intact ###"
printf 't\n' | "$BIN/secretbroker" add --name tok --type token --scope example.com >/dev/null
"$BIN/secretbroker" exec --scope example.com --as hardening -- true >/dev/null
INTACT=$("$BIN/secretbroker" audit --verify)
echo "$INTACT"
echo "$INTACT" | grep -q 'audit chain OK'

echo; echo "### CHECK 5: tamper is detected ###"
# Flip a hashed field value (same length) directly in the log file.
sed -i '' 's/example\.com/evilxxx\.com/' "$SECRETBROKER_HOME/audit.log"
OUT=$("$BIN/secretbroker" audit --verify)
echo "$OUT"
echo "$OUT" | grep -q 'TAMPER DETECTED'
echo "PASS: tampering detected by hash chain"

echo; echo "### CHECK 6: release rejects traversal grant IDs ###"
mkdir -p "$SECRETBROKER_HOME/sentinel"
printf 'keep\n' >"$SECRETBROKER_HOME/sentinel/value"
set +e
"$BIN/secretbroker" release --grant 'gr_../../sentinel' >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ]
[ "$(cat "$SECRETBROKER_HOME/sentinel/value")" = keep ]
echo "PASS: invalid grant ID rejected without touching adjacent files"

echo; echo "DONE"
