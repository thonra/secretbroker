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
DAEMON_LOG="/tmp/sbappr-$$.log" APPROVER_LOG="$DAEMON_LOG" APPROVER_PID=""
source scripts/approver.sh
rm -rf "$SECRETBROKER_HOME"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }

"$BIN/secretbrokerd" >>"$DAEMON_LOG" 2>&1 & DPID=$!
cleanup() {
    kill "$APPROVER_PID" "$DPID" 2>/dev/null || true
    rm -f "$DAEMON_LOG" "$SECRETBROKER_SOCK"
    rm -rf "$SECRETBROKER_HOME"
}
trap cleanup EXIT
up=0; for _ in $(seq 1 40); do "$BIN/secretbroker" status >/dev/null 2>&1 && { up=1; break; }; pause 0.2; done
[ "$up" = 1 ] || { echo "!! daemon did not come up"; cat "$DAEMON_LOG"; kill "$DPID" 2>/dev/null; exit 1; }

printf 'secret-tok-XYZ\n' | "$BIN/secretbroker" add --name tok --scope example.com >/dev/null
echo "daemon up, credential added (policy defaults to each-time -> always delegates)"

run_exec() { "$BIN/secretbroker" exec --scope example.com --as tester -- printenv SECRETBROKER_TOKEN "$@" 2>&1; }

echo; echo "### TEST 1: approver approves ###"
start_approver approve
out=$(run_exec); rc=$?
echo "exec output: [$out]  exit=$rc"
[ "$rc" = 0 ]
[ "$out" = "secret-tok-XYZ" ]
echo "PASS: approved, token injected into child"
stop_approver

echo; echo "### TEST 2: approver denies ###"
start_approver deny
set +e
out=$(run_exec); rc=$?
set -e
echo "exec output: [$out]  exit=$rc"
[ "$rc" = 10 ]
echo "PASS: denied (exit 10 APPROVAL_DENIED)"
stop_approver

echo; echo "### TEST 3: approver ignores -> timeout (3s) ###"
start_approver ignore
set +e
out=$(run_exec); rc=$?
set -e
echo "exec output: [$out]  exit=$rc"
[ "$rc" = 11 ]
echo "PASS: timed out (exit 11 APPROVAL_TIMEOUT)"
stop_approver

echo; echo "### TEST 4: reusable approval is limited to the exact command ###"
start_approver approve window
"$BIN/secretbroker" policy set example.com --client debug.secretbroker --mode window --window 1h >/dev/null
out=$(run_exec)
[ "$out" = "secret-tok-XYZ" ]
stop_approver

start_approver ignore
out=$(run_exec)
[ "$out" = "secret-tok-XYZ" ]
set +e
out=$("$BIN/secretbroker" exec --scope example.com --as tester -- \
  /bin/sh -c 'printenv SECRETBROKER_TOKEN' 2>&1)
rc=$?
set -e
[ "$rc" = 11 ]
echo "PASS: same command reused approval; changed command prompted and timed out"
stop_approver

echo; echo "### TEST 5: without an approver, tests never open the system dialog ###"
set +e
out=$(run_exec --other); rc=$?
set -e
echo "exec output: [$out]  exit=$rc"
[ "$rc" != 0 ]
echo "$out" | grep -q 'system authentication is turned off for this test'
echo "PASS: refused without a dialog"

echo; echo "### audit trail ###"
"$BIN/secretbroker" audit
echo; echo "DONE"
