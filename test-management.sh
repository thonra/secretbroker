#!/bin/bash
# Verifies that management changes which widen access or cannot be undone need
# approval in the App, that narrowing changes do not, and that all are audited.
set -euo pipefail
cd "$(dirname "$0")"

TMP="/tmp/sbmgmt-$$"
export SECRETBROKER_HOME="$TMP/home"
export SECRETBROKER_SOCK="$TMP/daemon.sock"
export SECRETBROKER_DEV_FILEKEY=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_DEV_COOKIE_DIR="$TMP/cookies"
export SECRETBROKER_DEV_SAFE_STORAGE="testpass"  # stand-in for the Keychain key
export SECRETBROKER_APPROVAL_TIMEOUT=3
unset SECRETBROKER_DEV_APPROVE || true
export SECRETBROKER_DEV_NO_PROMPT=1   # never open the real Touch ID dialog
BIN="${BIN:-.build/debug}"
SB="$BIN/secretbroker"
rm -rf "$TMP"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }

M=""
"$BIN/secretbrokerd" >"$TMP/daemon.log" 2>&1 & DPID=$!
cleanup() {
    [ -z "$M" ] || kill "$M" 2>/dev/null || true
    kill "$DPID" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT
for _ in $(seq 1 40); do "$SB" status >/dev/null 2>&1 && break; pause 0.2; done

DB="$SECRETBROKER_DEV_COOKIE_DIR/chrome/Default/Cookies"; mkdir -p "$(dirname "$DB")"
KEY=$(python3 -c "import hashlib;print(hashlib.pbkdf2_hmac('sha1',b'testpass',b'saltysalt',1003,16).hex())")
VALUE=$(printf 'cookie-value' | openssl enc -aes-128-cbc -K "$KEY" -iv 20202020202020202020202020202020 | xxd -p | tr -d '\n')
sqlite3 "$DB" "CREATE TABLE cookies(host_key TEXT,name TEXT,encrypted_value BLOB,path TEXT,expires_utc INTEGER,is_secure INTEGER,is_httponly INTEGER,samesite INTEGER);"
sqlite3 "$DB" "INSERT INTO cookies VALUES('.login.example','SESSION',X'763130$VALUE','/',0,1,1,0);"

LOG="$TMP/approver.log"; : >"$LOG"
approver() {
    local seen; seen=$(grep -c connected "$LOG" || true)
    python3 scripts/mock-approver.py "$@" 2>>"$LOG" & M=$!
    for _ in $(seq 1 100); do
        [ "$(grep -c connected "$LOG" || true)" -gt "$seen" ] && return
        pause 0.05
    done
    echo "FAIL: approver did not connect"; exit 1
}
stop_approver() { kill "$M" 2>/dev/null || true; wait "$M" 2>/dev/null || true; M=""; pause 0.3; }
prompts() { grep -c 'request kind=' "$LOG" || true; }
status_of() { local rc=0; "$@" >"$TMP/out" 2>&1 || rc=$?; echo "$rc"; }
expect() {
    local want=$1; shift
    local got; got=$(status_of "$@")
    [ "$got" = "$want" ] || { echo "FAIL: expected exit $want, got $got: $*"; cat "$TMP/out"; exit 1; }
}
# audited <mode> <decision> <result> <text in subject>: the latest such event
audited() {
    "$SB" audit --json | python3 -c '
import json, sys
mode, decision, result, text = sys.argv[1:]
events = [e for e in json.load(sys.stdin)["audit"] if e["mode"] == mode]
last = events[-1] if events else None
ok = last and (last["decision"], last["result"]) == (decision, result) and text in last["scope"]
sys.exit(0 if ok else f"FAIL: latest {mode} event is {last}")' "$@"
}
vault_state() { "$SB" list; "$SB" policy list; }

add() { printf 'fake-value\n' | "$SB" add --name "$1" --scope "$2"; }
add demo one.example >/dev/null 2>&1
ID=$("$SB" list --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["credentials"][0]["id"])')
audited add n/a OK demo

widening() {
    local want=$1
    expect "$want" "$SB" scope add "$ID" two.example
    expect "$want" "$SB" policy set '*' --mode window --window 1h
    expect "$want" "$SB" import --scope .login.example --name login
    expect "$want" "$SB" rm "$ID"
}

echo "### TEST 1: without the App, widening changes fail ###"
BEFORE=$(vault_state)
widening 14
expect 14 "$SB" request-scope --scope .login.example
[ "$(vault_state)" = "$BEFORE" ]
for item in "scope-add demo" "policy-set each-time" "import login.example" "rm demo"; do
    set -- $item
    audited "$1" denied POLICY_FORBIDDEN "$2"
done
echo "PASS: nothing changed and every attempt was audited"

echo "### TEST 2: an App without management approvals fails closed ###"
SECRETBROKER_TEST_LEGACY_APPROVER=1 approver approve
expect 14 "$SB" scope add "$ID" two.example
expect 14 "$SB" policy set '*' --mode window --window 1h
expect 14 "$SB" rm "$ID"
[ "$(vault_state)" = "$BEFORE" ] && [ "$(prompts)" = 0 ]
stop_approver
echo "PASS: an older App cannot approve changes it cannot describe"

echo "### TEST 3: denial changes nothing and is audited ###"
approver deny
widening 10
[ "$(vault_state)" = "$BEFORE" ]
[ "$(prompts)" = 4 ]
for item in "scope-add demo" "policy-set each-time" "import login.example" "rm demo"; do
    set -- $item
    audited "$1" denied APPROVAL_DENIED "$2"
done
grep -q 'be used for: two.example' "$LOG"
grep -q 'Any other host, any other client: each-time to window 3600s' "$LOG"
grep -q 'Permanently delete credential “demo” (one.example)' "$LOG"
echo "PASS: four prompts, four audited denials, no change"

echo "### TEST 4: request fields cannot claim to be the App ###"
COUNT=$(prompts)
python3 - "$ID" <<'PY'
import json, os, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(os.environ["SECRETBROKER_SOCK"])
f = s.makefile("rwb")
def send(value):
    f.write((json.dumps(value) + "\n").encode()); f.flush()
    return json.loads(f.readline())
send({"op": "hello", "contract": "0.1", "clientLabel": "SecretBroker.app", "role": "app",
      "capabilities": ["management-approval-v1", "command-provider-v1"]})
reply = send({"op": "rm", "credentialSetID": sys.argv[1], "clientLabel": "SecretBroker.app",
              "role": "app", "client": {"role": "app"}})
assert reply["ok"] is False and reply["error"]["code"] == "APPROVAL_DENIED", reply
PY
[ "$(prompts)" = "$((COUNT + 1))" ]
stop_approver
echo "PASS: the self-reported identity still prompted"

echo "### TEST 5: approved changes apply and are audited ###"
approver approve
expect 0 "$SB" scope add "$ID" two.example
audited scope-add approved OK two.example
expect 0 "$SB" policy set '*' --mode window --window 1h
audited policy-set approved OK 'each-time to window 3600s'
expect 0 "$SB" import --scope .login.example --name login
audited import approved OK login.example
"$SB" list | grep -q 'one.example,two.example'
GRANT=$("$SB" grant --scope one.example --json \
    | python3 -c 'import json,sys;print(json.load(sys.stdin)["grant"]["grantID"])')
COUNT=$(prompts)

echo "### TEST 6: narrowing changes do not prompt but are audited ###"
expect 0 "$SB" release --grant "$GRANT"
audited release n/a OK one.example
expect 0 "$SB" scope rm "$ID" two.example
audited scope-rm n/a OK two.example
expect 0 "$SB" policy set one.example --mode each-time
audited policy-set n/a OK 'window 3600s to each-time'
expect 0 "$SB" panic
audited panic n/a OK '*'
[ "$(prompts)" = "$COUNT" ]
echo "PASS: no prompt for narrowing changes"

echo "### TEST 7: removing a strict rule that exposes a looser one prompts ###"
expect 0 "$SB" policy rm one.example
[ "$(prompts)" = "$((COUNT + 1))" ]
audited policy-rm approved OK 'each-time to window 3600s'
expect 0 "$SB" policy rm '*'
[ "$(prompts)" = "$((COUNT + 1))" ]
audited policy-rm n/a OK 'window 3600s to each-time'
expect 0 "$SB" policy set one.example --mode window --window 1m
expect 0 "$SB" policy set one.example --mode window --window 2m
[ "$(prompts)" = "$((COUNT + 3))" ]
expect 0 "$SB" policy set one.example --mode window --window 30s
[ "$(prompts)" = "$((COUNT + 3))" ]
expect 0 "$SB" policy set one.example --mode each-time
[ "$(prompts)" = "$((COUNT + 3))" ]
expect 0 "$SB" policy set one.example --mode window --window 9h
[ "$(prompts)" = "$((COUNT + 4))" ]
audited policy-set approved OK 'each-time to window 32400s'
echo "PASS: only changes that ask less often prompted"

echo "### TEST 8: a new credential cannot take an existing name ###"
for name in demo ' DEMO ' "$(printf 'de\342\200\213mo')"; do
    [ "$(status_of add "$name" other.example)" = 17 ]
done
expect 17 "$SB" import --scope .login.example --name demo
expect 0 "$SB" request-scope --scope .login.example
expect 0 "$SB" request-scope --scope .login.example
grep -q 'saved as “login.example 2”' "$LOG"
[ "$("$SB" list | grep -ci demo)" = 1 ]
echo "PASS: duplicate names rejected; default names stay distinct"
stop_approver

echo "### TEST 9: a change made in the App does not prompt twice ###"
# Debug builds derive the role from the kernel-reported executable name;
# release builds derive it from the code signature.
cp "$SB" "$TMP/SecretBrokerDev"
approver deny
COUNT=$(prompts)
expect 0 "$TMP/SecretBrokerDev" policy set one.example --mode window --window 1h
expect 0 "$TMP/SecretBrokerDev" rm "$ID"
[ "$(prompts)" = "$COUNT" ]
"$SB" audit --json | python3 -c '
import json, sys
last = [e for e in json.load(sys.stdin)["audit"] if e["mode"] == "rm"][-1]
assert last["decision"] == "approved" and last["issuedVia"] == "app", last
assert "demo" in last["scope"] and last["client"]["role"] == "app", last'
"$SB" audit --verify | grep -q 'audit chain OK'
echo "PASS: App changes audited as made in the App"

echo "### TEST 10: policies saved by an earlier version ask before reuse ###"
stop_approver
for mode in auto session; do
    kill "$DPID"; wait "$DPID" 2>/dev/null || true
    printf '[{"defaultTTL":300,"clientLabel":"*","scope":"old.example","mode":"%s","defaultMaxUses":1}]\n' \
        "$mode" >"$SECRETBROKER_HOME/policies.json"
    "$BIN/secretbrokerd" >"$TMP/daemon.log" 2>&1 & DPID=$!
    for _ in $(seq 1 40); do "$SB" status >/dev/null 2>&1 && break; pause 0.2; done
    "$SB" policy list | grep -q "old.example.*= each-time (was $mode)"
    expect 14 "$SB" policy set old.example --mode window --window 1s
    "$SB" policy list | grep -q "old.example.*= each-time (was $mode)"
    expect 0 "$SB" policy set old.example --mode each-time
    "$SB" policy list | grep -q 'old.example.*= each-time$'
done
echo "PASS: the saved policy is compared by its effect"

echo
echo "DONE"
