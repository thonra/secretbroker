#!/bin/bash
# Verifies the authenticating reverse proxy (mode A): credential injection via a
# valid grant, plus the 401 / 404 / 410 status paths. Uses a local echo origin.
set -euo pipefail
cd "$(dirname "$0")"

export SECRETBROKER_HOME="/tmp/sbpx-$$" SECRETBROKER_SOCK="/tmp/sbpx-$$.sock"
export SECRETBROKER_DEV_FILEKEY=1 SECRETBROKER_DEV_APPROVE=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_DEV_COOKIE_DIR="$SECRETBROKER_HOME/browsers"
export SECRETBROKER_DEV_SAFE_STORAGE="testpass"
BIN="${BIN:-.build/debug}"
HELP=$("$BIN/secretbroker" --help)
grep -Eq '^[[:space:]]+release --grant <id>[[:space:]]+revoke one grant' <<<"$HELP"
RELEASE_HELP=$("$BIN/secretbroker" release --help)
grep -Fxq 'secretbroker release --grant <id> [--json]' <<<"$RELEASE_HELP"
echo "PASS: release is discoverable in CLI help without a daemon"

rm -rf "$SECRETBROKER_HOME"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }
J() { python3 -c "import sys,json;print(json.load(sys.stdin).get('$1',''))"; }

PORTFILE="/tmp/sbpx-origin-$$"
ORIGIN_LOG="/tmp/sbpx-origin-$$.log"
DAEMON_LOG="$SECRETBROKER_HOME/daemon.log"
python3 scripts/echo-origin.py "$PORTFILE" 2>"$ORIGIN_LOG" & OPID=$!
cleanup() {
    kill "$OPID" "${DPID:-}" 2>/dev/null || true
    rm -f "$PORTFILE" "$ORIGIN_LOG" "$SECRETBROKER_SOCK"
    rm -rf "$SECRETBROKER_HOME"
}
trap cleanup EXIT
origin_up=0
for _ in $(seq 1 150); do
    if [ -s "$PORTFILE" ]; then origin_up=1; break; fi
    kill -0 "$OPID" 2>/dev/null || break
    pause 0.1
done
if [ "$origin_up" -ne 1 ]; then
    echo "!! origin echo server did not come up"
    cat "$ORIGIN_LOG"
    exit 1
fi
OP=$(cat "$PORTFILE"); echo "origin echo on 127.0.0.1:$OP"

"$BIN/secretbrokerd" >"$DAEMON_LOG" 2>&1 & DPID=$!
up=0; for _ in $(seq 1 40); do "$BIN/secretbroker" status >/dev/null 2>&1 && { up=1; break; }; pause 0.2; done
[ "$up" = 1 ] || { echo "!! daemon down"; cat "$DAEMON_LOG"; kill "$OPID" "$DPID" 2>/dev/null; exit 1; }

printf 'PROXY-SECRET-42\n' | "$BIN/secretbroker" add --name tok --scope "127.0.0.1:$OP" >/dev/null
GJSON=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP" --max-uses 5 --json)
EP=$(echo "$GJSON" | J proxyEndpoint); TOK=$(echo "$GJSON" | J proxyToken)
GID=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["grant"]["grantID"])' <<<"$GJSON")
[ "$GID" = "${EP##*/}" ]
echo "grant endpoint=$EP"

echo; echo "### TEST 1: valid token -> proxy injects Authorization ###"
R=$(curl -s -H "X-SecretBroker-Token: $TOK" "$EP/echo?x=1")
echo "origin saw: $R"
echo "$R" | grep -q 'Bearer PROXY-SECRET-42'
echo "PASS: the fixed origin received the injected credential"

echo; echo "### TEST 2: legacy proxy header remains accepted ###"
C=$(curl -s -o /dev/null -w '%{http_code}' -H "X-KeyBroker-Token: $TOK" "$EP/legacy")
echo "status=$C"; [ "$C" = 200 ]; echo "PASS"

echo; echo "### TEST 3: wrong token -> 401 ###"
C=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: WRONG" "$EP/echo")
echo "status=$C"; [ "$C" = 401 ]; echo "PASS"

echo; echo "### TEST 4: unknown grant -> 404 ###"
BASE=$(echo "$EP" | sed 's#/g/.*#/g/gr_nope#')
C=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: $TOK" "$BASE/echo")
echo "status=$C"; [ "$C" = 404 ]; echo "PASS"

echo; echo "### TEST 5: max-uses 1 -> second request 410 ###"
GJSON2=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP" --max-uses 1 --json)
EP2=$(echo "$GJSON2" | J proxyEndpoint); TOK2=$(echo "$GJSON2" | J proxyToken)
C1=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: $TOK2" "$EP2/a")
C2=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: $TOK2" "$EP2/b")
echo "first=$C1 second=$C2"
[ "$C1" = 200 ]
[ "$C2" = 410 ]
echo "PASS"

echo; echo "### TEST 6: path-scoped grant rejects traversal and sibling paths ###"
printf 'PATH-SECRET\n' | "$BIN/secretbroker" add --name path-tok --scope "127.0.0.1:$OP/reports" >/dev/null
GJSON3=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP/reports" --account path-tok --max-uses 3 --json)
EP3=$(echo "$GJSON3" | J proxyEndpoint); TOK3=$(echo "$GJSON3" | J proxyToken)
C1=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: $TOK3" "$EP3/reports/daily")
C2=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: $TOK3" "$EP3/admin")
C3=$(curl -s -o /dev/null -w '%{http_code}' --path-as-is -H "X-SecretBroker-Token: $TOK3" "$EP3/reports/../admin")
C4=$(curl -s -o /dev/null -w '%{http_code}' --path-as-is -H "X-SecretBroker-Token: $TOK3" "$EP3/reports/%252e%252e/admin")
echo "inside=$C1 sibling=$C2 traversal=$C3 double_encoded=$C4"
[ "$C1" = 200 ]
[ "$C2" = 403 ]
[ "$C3" = 403 ]
[ "$C4" = 400 ]
echo "PASS"

echo; echo "### TEST 7: the displayed ID releases only that grant ###"
HUMAN_GRANT=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP" --account tok --max-uses 3)
HUMAN_ID=$(sed -n 's/^grant ID: //p' <<<"$HUMAN_GRANT")
HUMAN_EP=$(sed -n 's/^endpoint: //p' <<<"$HUMAN_GRANT")
HUMAN_TOKEN=$(sed -n 's/^token:    //p' <<<"$HUMAN_GRANT")
[[ "$HUMAN_ID" == gr_* && "$HUMAN_ID" == "${HUMAN_EP##*/}" ]]
grep -Fxq "release:  secretbroker release --grant $HUMAN_ID" <<<"$HUMAN_GRANT"
C1=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: $HUMAN_TOKEN" "$HUMAN_EP/echo")
[ "$C1" = 200 ]
[ "$("$BIN/secretbroker" release --grant "$HUMAN_ID")" = "released $HUMAN_ID" ]
C2=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: $HUMAN_TOKEN" "$HUMAN_EP/echo")
C3=$(curl -s -o /dev/null -w '%{http_code}' -H "X-SecretBroker-Token: $TOK" "$EP/echo")
[ "$C2" = 404 ]
[ "$C3" = 200 ]
RELEASE_JSON=$("$BIN/secretbroker" release --grant "$GID" --json)
[ "$(J message <<<"$RELEASE_JSON")" = "released $GID" ]
echo "PASS: human-readable and JSON grant IDs support targeted release"

echo; echo "### TEST 8: origin cookies never carry over between requests or grants ###"
proxy_get() { curl -s -H "X-SecretBroker-Token: $2" "$1$3"; }
printf 'SECOND-ACCOUNT\n' | "$BIN/secretbroker" add --name second --scope "127.0.0.1:$OP" >/dev/null
GA=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP" --account tok --max-uses 5 --json)
EPA=$(J proxyEndpoint <<<"$GA"); TOKA=$(J proxyToken <<<"$GA")
SET_HEADERS=$(curl -s -D - -o /dev/null -H "X-SecretBroker-Token: $TOKA" "$EPA/set-cookie")
grep -qi '^set-cookie: origin_session=from-origin' <<<"$SET_HEADERS"
no_cookie() {
    grep -q "Bearer $2" <<<"$1"
    if grep -qi '"cookie"' <<<"$1"; then echo "!! unexpected Cookie header: $1"; exit 1; fi
}
no_cookie "$(proxy_get "$EPA" "$TOKA" /echo)" PROXY-SECRET-42
GB=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP" --account second --max-uses 5 --json)
EPB=$(J proxyEndpoint <<<"$GB"); TOKB=$(J proxyToken <<<"$GB")
no_cookie "$(proxy_get "$EPB" "$TOKB" /echo)" SECOND-ACCOUNT
"$BIN/secretbroker" release --grant "${EPA##*/}" >/dev/null
no_cookie "$(proxy_get "$EPB" "$TOKB" /echo)" SECOND-ACCOUNT
"$BIN/secretbroker" panic >/dev/null
GC=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP" --account second --max-uses 5 --json)
EPC=$(J proxyEndpoint <<<"$GC"); TOKC=$(J proxyToken <<<"$GC")
no_cookie "$(proxy_get "$EPC" "$TOKC" /echo)" SECOND-ACCOUNT
echo "PASS: responses keep Set-Cookie, but the proxy neither stores nor replays it"

echo; echo "### TEST 9: Cookie credentials are still injected, and only their own cookies ###"
KEY=$(python3 -c "import hashlib;print(hashlib.pbkdf2_hmac('sha1',b'testpass',b'saltysalt',1003,16).hex())")
DB="$SECRETBROKER_DEV_COOKIE_DIR/chrome/Default/Cookies"; mkdir -p "$(dirname "$DB")"
VALUE=$(printf 'mine' | openssl enc -aes-128-cbc -K "$KEY" -iv "$(printf '20%.0s' {1..16})" | xxd -p | tr -d '\n')
sqlite3 "$DB" "CREATE TABLE cookies(host_key TEXT,name TEXT,encrypted_value BLOB,path TEXT,expires_utc INTEGER,is_secure INTEGER,is_httponly INTEGER,samesite INTEGER);
INSERT INTO cookies VALUES('127.0.0.1:$OP','login',X'763130$VALUE','/',0,0,1,0);"
"$BIN/secretbroker" import --scope "127.0.0.1:$OP" --name browser --snapshot >/dev/null
GD=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP" --account browser --max-uses 5 --json)
EPD=$(J proxyEndpoint <<<"$GD"); TOKD=$(J proxyToken <<<"$GD")
proxy_get "$EPD" "$TOKD" /set-cookie >/dev/null
SEEN=$(proxy_get "$EPD" "$TOKD" /echo | python3 -c 'import json,sys; print(json.load(sys.stdin)["headers"].get("Cookie", ""))')
[ "$SEEN" = "login=mine" ] || { echo "!! origin saw Cookie: $SEEN"; exit 1; }
echo "PASS"

echo; echo "DONE"
