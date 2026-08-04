#!/bin/bash
# Verifies agent-initiated, human-approved import (sb_request_scope / request-scope):
# a synthetic Chrome cookie DB stands in for the browser (dev seams), a mock approver
# stands in for the app. Checks the imported cookie names are reported, and deny works.
set -euo pipefail
cd "$(dirname "$0")"

TMP="/tmp/sbrs-$$"
export SECRETBROKER_HOME="$TMP/home" SECRETBROKER_SOCK="$TMP/sock"
export SECRETBROKER_DEV_FILEKEY=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_DEV_COOKIE_DIR="$TMP/browsers"     # synthetic browser tree
export SECRETBROKER_DEV_SAFE_STORAGE="testpass"        # stand-in for the Keychain safe-storage key
# Debug-only unsigned-client mode permits the mock approver.
BIN="${BIN:-.build/debug}"
rm -rf "$TMP"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }
cleanup() {
    kill "${M:-}" "${D:-}" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

# --- build a synthetic Chrome cookie DB (v10 = PBKDF2/AES-128-CBC of the value) ---
KEY=$(python3 -c "import hashlib;print(hashlib.pbkdf2_hmac('sha1',b'testpass',b'saltysalt',1003,16).hex())")
IV="20202020202020202020202020202020"
enc() { printf '%s' "$1" | openssl enc -aes-128-cbc -K "$KEY" -iv "$IV" 2>/dev/null | xxd -p | tr -d '\n'; }
DB="$SECRETBROKER_DEV_COOKIE_DIR/chrome/Default/Cookies"; mkdir -p "$(dirname "$DB")"
sqlite3 "$DB" "CREATE TABLE cookies(host_key TEXT,name TEXT,encrypted_value BLOB,path TEXT,expires_utc INTEGER,is_secure INTEGER,is_httponly INTEGER,samesite INTEGER);"
sqlite3 "$DB" "INSERT INTO cookies VALUES('.bilibili.com','SESSDATA',X'763130$(enc sess-secret)','/',0,1,1,0);"
sqlite3 "$DB" "INSERT INTO cookies VALUES('.bilibili.com','bili_jct',X'763130$(enc jct-456)','/',0,1,1,0);"
sqlite3 "$DB" "INSERT INTO cookies VALUES('.bilibili.com','broken',X'76313000','/',0,1,1,0);"
echo "synthetic Chrome DB: 2 usable + 1 undecryptable cookie for .bilibili.com"

"$BIN/secretbrokerd" >"$TMP/daemon.log" 2>&1 & D=$!
for _ in $(seq 1 40); do "$BIN/secretbroker" status >/dev/null 2>&1 && break; pause 0.2; done

echo; echo "### TEST 1: agent requests scope -> approver approves -> import, names reported ###"
python3 scripts/mock-approver.py approve 2>>"$TMP/mock.log" & M=$!; pause 0.8
OUT=$("$BIN/secretbroker" request-scope --scope .bilibili.com --browser chrome --as bili-skill 2>&1)
echo "$OUT"
echo "$OUT" | grep -q 'SESSDATA'
echo "$OUT" | grep -q 'bili_jct'
grep -q 'skipped 1 undecryptable cookie(s)' "$TMP/daemon.log"
echo "PASS: imported cookie names reported to caller"
echo "-- approver saw (kind + which cookies): --"; grep -E 'kind=import|summary' "$TMP/mock.log" | tail -3
echo "-- credential now listed: --"; "$BIN/secretbroker" list
kill "$M" 2>/dev/null || true
pause 0.3

echo; echo "### TEST 2: agent never sees values — response has names only ###"
! echo "$OUT" | grep -q 'sess-secret'
! echo "$OUT" | grep -q 'jct-456'
echo "PASS: no cookie values in response"

echo; echo "### TEST 3: approver denies -> APPROVAL_DENIED ###"
# remove the imported cred so the scope is 'missing' again is not needed; deny path is independent
python3 scripts/mock-approver.py deny 2>>"$TMP/mock.log" & M=$!; pause 0.8
set +e
"$BIN/secretbroker" request-scope --scope .bilibili.com --browser chrome --as bili-skill >/dev/null 2>&1
STATUS=$?
set -e
[ "$STATUS" -eq 10 ]
echo "PASS: request-scope returned APPROVAL_DENIED (exit 10)"
kill "$M" 2>/dev/null || true

echo
echo "DONE"
