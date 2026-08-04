#!/bin/bash
# Verifies the approval-delegation path: daemon pushes the request to a connected
# approver (mock) and honors approve / deny / timeout. No dev-approve, so the
# decision genuinely comes from the approver channel.
set -euo pipefail
cd "$(dirname "$0")"

export SECRETBROKER_HOME="/tmp/sbappr-$$"
export SECRETBROKER_SOCK="/tmp/sbappr-$$.sock"
export SECRETBROKER_DEV_FILEKEY=1          # headless vault key (no Keychain UI)
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_APPROVAL_TIMEOUT=3     # short, so the timeout test is quick
unset SECRETBROKER_DEV_APPROVE || true
BIN="${BIN:-.build/debug}"
rm -rf "$SECRETBROKER_HOME"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }

"$BIN/secretbrokerd" >/tmp/sbappr.log 2>&1 & DPID=$!
cleanup() {
    kill "${M:-}" "$DPID" 2>/dev/null || true
    rm -f /tmp/sbappr.log
    rm -rf "$SECRETBROKER_HOME"
}
trap cleanup EXIT
up=0; for _ in $(seq 1 40); do "$BIN/secretbroker" status >/dev/null 2>&1 && { up=1; break; }; pause 0.2; done
[ "$up" = 1 ] || { echo "!! daemon did not come up"; cat /tmp/sbappr.log; kill "$DPID" 2>/dev/null; exit 1; }

printf 'secret-tok-XYZ\n' | "$BIN/secretbroker" add --name tok --type token --scope example.com >/dev/null
echo "daemon up, credential added (policy defaults to each-time -> always delegates)"

run_exec() { "$BIN/secretbroker" exec --scope example.com --as tester -- printenv SECRETBROKER_TOKEN 2>&1; }

echo; echo "### TEST 1: approver approves ###"
python3 scripts/mock-approver.py approve 2>>/tmp/sbappr.log & M=$!; pause 0.8
out=$(run_exec); rc=$?
echo "exec output: [$out]  exit=$rc"
[ "$rc" = 0 ]
[ "$out" = "secret-tok-XYZ" ]
echo "PASS: approved, token injected into child"
kill "$M" 2>/dev/null || true
pause 0.3

echo; echo "### TEST 2: approver denies ###"
python3 scripts/mock-approver.py deny 2>>/tmp/sbappr.log & M=$!; pause 0.8
set +e
out=$(run_exec); rc=$?
set -e
echo "exec output: [$out]  exit=$rc"
[ "$rc" = 10 ]
echo "PASS: denied (exit 10 APPROVAL_DENIED)"
kill "$M" 2>/dev/null || true
pause 0.3

echo; echo "### TEST 3: approver ignores -> timeout (3s) ###"
python3 scripts/mock-approver.py ignore 2>>/tmp/sbappr.log & M=$!; pause 0.8
set +e
out=$(run_exec); rc=$?
set -e
echo "exec output: [$out]  exit=$rc"
[ "$rc" = 11 ]
echo "PASS: timed out (exit 11 APPROVAL_TIMEOUT)"
kill "$M" 2>/dev/null || true

echo; echo "### TEST 4: reusable approval is limited to the exact command ###"
"$BIN/secretbroker" policy set example.com --client debug.secretbroker --mode session >/dev/null
python3 scripts/mock-approver.py approve session 2>>/tmp/sbappr.log & M=$!; pause 0.8
out=$(run_exec)
[ "$out" = "secret-tok-XYZ" ]
kill "$M" 2>/dev/null || true
pause 0.3

python3 scripts/mock-approver.py ignore 2>>/tmp/sbappr.log & M=$!; pause 0.8
out=$(run_exec)
[ "$out" = "secret-tok-XYZ" ]
set +e
out=$("$BIN/secretbroker" exec --scope example.com --as tester -- \
  /bin/sh -c 'printenv SECRETBROKER_TOKEN' 2>&1)
rc=$?
set -e
[ "$rc" = 11 ]
echo "PASS: same command reused approval; changed command prompted and timed out"
kill "$M" 2>/dev/null || true

echo; echo "### audit trail ###"
"$BIN/secretbroker" audit
echo; echo "DONE"
