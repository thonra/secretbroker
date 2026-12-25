#!/bin/bash
# Verifies that a damaged audit log is preserved and reported instead of
# blocking startup, and that failed audit writes produce visible warnings.
set -euo pipefail
cd "$(dirname "$0")"

TMP="/tmp/sbaudit-$$"
export SECRETBROKER_HOME="$TMP/home"
export SECRETBROKER_SOCK="$TMP/daemon.sock"
export SECRETBROKER_DEV_FILEKEY=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_DEV_APPROVE=1
BIN="${BIN:-.build/debug}"
SB="$BIN/secretbroker"
AUDIT="$SECRETBROKER_HOME/audit.log"
rm -rf "$TMP"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }

DPID=""; M=""
cleanup() {
    [ -z "$M" ] || kill "$M" 2>/dev/null || true
    [ -z "$DPID" ] || kill "$DPID" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT
wait_up() {
    for _ in $(seq 1 50); do
        "$SB" status >/dev/null 2>&1 && return
        kill -0 "$DPID" 2>/dev/null || break
        pause 0.1
    done
    echo "FAIL: daemon did not start"; cat "$TMP/daemon.log"; exit 1
}
start() { "$BIN/secretbrokerd" >"$TMP/daemon.log" 2>&1 & DPID=$!; wait_up; }
stop() { kill "$DPID" 2>/dev/null || true; wait "$DPID" 2>/dev/null || true; DPID=""; }
use() { "$SB" exec --scope one.example --as audit-test -- true; }
count() { "$SB" audit --json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["audit"]))'; }
kept() { find "$SECRETBROKER_HOME" -name "audit.log.$1-*"; }
notice_of() { "$SB" status --json | python3 -c 'import json,sys;print("\n".join(json.load(sys.stdin)["status"].get("auditNotices", [])))'; }

start
printf 'fake-value\n' | "$SB" add --name demo --scope one.example >/dev/null 2>&1
use; use
stop

echo "### TEST 1: an incomplete last record does not block startup ###"
printf '{"client":{"pid"' >>"$AUDIT"
cp "$AUDIT" "$TMP/damaged"
start
KEPT=$(kept incomplete)
[ -f "$KEPT" ] && cmp "$KEPT" "$TMP/damaged"
[ "$(stat -f %Lp "$KEPT")" = 600 ]
"$SB" audit --json | python3 -c '
import hashlib, json, os, sys
first = json.load(sys.stdin)["audit"][0]
data = open(sys.argv[1], "rb").read()
assert first["mode"] == "audit-recovery" and first["result"] == "CHAIN_INTERRUPTED", first
assert os.path.basename(sys.argv[1]) in first["scope"], first
assert hashlib.sha256(data).hexdigest() in first["scope"], first' "$KEPT"
use
echo "PASS: old log kept unchanged, new chain names it and its hash"

echo "### TEST 2: the interruption is reported, not explained away ###"
notice_of | grep -q 'chain is interrupted'
notice_of | grep -q 'cannot rule out that someone edited'
"$SB" status | grep -q 'WARNING: .*interrupted'
VERIFY=$("$SB" audit --verify)
echo "$VERIFY" | grep -q 'audit chain OK' && echo "$VERIFY" | grep -q 'WARNING: .*interrupted'
python3 scripts/mock-approver.py approve 2>"$TMP/approver.log" & M=$!
for _ in $(seq 1 50); do grep -q 'audit notices' "$TMP/approver.log" && break; pause 0.1; done
grep -q 'audit notices.*chain is interrupted' "$TMP/approver.log"
stop; start
notice_of | grep -q 'chain is interrupted'
kill "$M" 2>/dev/null || true; M=""
echo "PASS: CLI and App are told, also after another restart"

echo "### TEST 3: an altered record is reported as a failed verification ###"
stop
sed -i '' '2s/one\.example/two.example/' "$AUDIT"
start
[ -f "$(kept invalid)" ]
notice_of | grep -q 'failed verification. Its records may have been altered'
# Complete lines are never treated as an interrupted write.
stop
printf '{"client"\n' >>"$AUDIT"
start
[ "$(kept incomplete | wc -l | tr -d ' ')" = 1 ] && [ "$(kept invalid | wc -l | tr -d ' ')" = 2 ]
stop
printf '\377\376' >>"$AUDIT"
start
[ "$(kept incomplete | wc -l | tr -d ' ')" = 2 ]
use
mkdir "$TMP/reviewed"; mv "$SECRETBROKER_HOME"/audit.log.in* "$TMP/reviewed/"
stop; start
[ -z "$(notice_of)" ]
echo "PASS: altered records use the stronger finding; moving reviewed files clears it"

echo "### TEST 4: a missing final newline is not damage ###"
stop
BEFORE=$(wc -l <"$AUDIT")
truncate -s -1 "$AUDIT" 2>/dev/null || python3 -c 'import os,sys;os.truncate(sys.argv[1],os.path.getsize(sys.argv[1])-1)' "$AUDIT"
start
use
[ "$(wc -l <"$AUDIT")" -gt "$BEFORE" ]
"$SB" audit --verify | grep -q 'audit chain OK'
[ -z "$(notice_of)" ]
echo "PASS: records stay on separate lines"

echo "### TEST 5: operations continue with a warning when writes fail ###"
python3 scripts/mock-approver.py approve 2>"$TMP/approver.log" & M=$!; pause 0.5
RECORDED=$(count)
chmod 400 "$AUDIT"
use 2>"$TMP/err"
[ "$(grep -c 'WARNING: The audit log could not be written (Permission denied)' "$TMP/err")" = 1 ]
"$SB" policy list --json 2>/dev/null | python3 -c 'import json,sys;assert "could not be written" in json.load(sys.stdin)["warnings"][0]'
notice_of | grep -q 'Operations continue but are not recorded'
grep -q 'audit notices.*not recorded' "$TMP/approver.log"
printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sb_exec","arguments":{"scope":"one.example","command":["true"]}}}' \
    | "$BIN/secretbroker-mcp" 2>/dev/null | python3 -c '
import json, sys
result = [json.loads(l) for l in sys.stdin if l.strip()][-1]["result"]
assert result["isError"] is False and json.loads(result["content"][0]["text"])["exit_code"] == 0, result
assert len(result["content"]) == 2 and "could not be written" in result["content"][1]["text"], result'
[ "$(count)" = "$RECORDED" ]
chmod 600 "$AUDIT"
use 2>/dev/null
use 2>"$TMP/err"
[ ! -s "$TMP/err" ]
"$SB" audit --json | python3 -c '
import json, sys
gaps = [e for e in json.load(sys.stdin)["audit"] if e["mode"] == "audit-gap"]
assert len(gaps) == 1 and int(gaps[0]["scope"].split()[0]) >= 2, gaps'
"$SB" audit --verify | grep -q 'audit chain OK'
notice_of | grep -q 'Recording works again'
kill "$M" 2>/dev/null || true; M=""
stop; start
"$SB" audit --verify | grep -q 'audit chain OK'
echo "PASS: CLI, MCP, and App warned; the gap is recorded and the chain stays valid"

echo "### TEST 6: a partial write leaves no broken record ###"
stop
SIZE=$(stat -f %z "$AUDIT")
# Leave room for only part of the next record, like a disk that fills up.
python3 -c '
import os, resource, signal, sys
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
limit = int(sys.argv[1]) + 100
resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
os.execv(sys.argv[2], sys.argv[2:])' "$SIZE" "$BIN/secretbrokerd" >/dev/null 2>&1 & DPID=$!
wait_up
use 2>"$TMP/err"
grep -q 'WARNING: The audit log could not be written (File too large)' "$TMP/err"
[ "$(stat -f %z "$AUDIT")" = "$SIZE" ]
stop; start
"$SB" audit --verify | grep -q 'audit chain OK'
[ -z "$(kept incomplete)$(kept invalid)" ]
echo "PASS: the partial record was removed and the next start is clean"

echo
echo "DONE"
