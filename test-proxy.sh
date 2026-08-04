#!/bin/bash
# Verifies the authenticating reverse proxy (mode A): credential injection via a
# valid grant, plus the 401 / 404 / 410 status paths. Uses a local echo origin.
set -euo pipefail
cd "$(dirname "$0")"

export SECRETBROKER_HOME="/tmp/sbpx-$$" SECRETBROKER_SOCK="/tmp/sbpx-$$.sock"
export SECRETBROKER_DEV_FILEKEY=1 SECRETBROKER_DEV_APPROVE=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
BIN="${BIN:-.build/debug}"
rm -rf "$SECRETBROKER_HOME"; mkdir -p "$SECRETBROKER_HOME"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }
J() { python3 -c "import sys,json;print(json.load(sys.stdin).get('$1',''))"; }

PORTFILE="/tmp/sbpx-origin-$$"
ORIGIN_LOG="/tmp/sbpx-origin-$$.log"
python3 scripts/echo-origin.py "$PORTFILE" 2>"$ORIGIN_LOG" & OPID=$!
cleanup() {
    kill "$OPID" "${DPID:-}" 2>/dev/null || true
    rm -f "$PORTFILE" "$ORIGIN_LOG" /tmp/sbpx.log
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

"$BIN/secretbrokerd" >/tmp/sbpx.log 2>&1 & DPID=$!
up=0; for _ in $(seq 1 40); do "$BIN/secretbroker" status >/dev/null 2>&1 && { up=1; break; }; pause 0.2; done
[ "$up" = 1 ] || { echo "!! daemon down"; cat /tmp/sbpx.log; kill "$OPID" "$DPID" 2>/dev/null; exit 1; }

printf 'PROXY-SECRET-42\n' | "$BIN/secretbroker" add --name tok --type token --scope "127.0.0.1:$OP" >/dev/null
GJSON=$("$BIN/secretbroker" grant --scope "127.0.0.1:$OP" --max-uses 5 --json)
EP=$(echo "$GJSON" | J proxyEndpoint); TOK=$(echo "$GJSON" | J proxyToken)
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
printf 'PATH-SECRET\n' | "$BIN/secretbroker" add --name path-tok --type token --scope "127.0.0.1:$OP/reports" >/dev/null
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

echo; echo "DONE"
