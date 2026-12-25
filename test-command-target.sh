#!/bin/bash
# Verifies that command approvals show and bind the working directory and the
# program that will run, for both the CLI and the MCP server.
set -euo pipefail
cd "$(dirname "$0")"

TMP="$(mktemp -d /tmp/sbtarget-test.XXXXXX)"; TMP="$(cd "$TMP" && pwd -P)"
export SECRETBROKER_HOME="$TMP/home" SECRETBROKER_SOCK="$TMP/sock"
export SECRETBROKER_DEV_FILEKEY=1 SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_APPROVAL_TIMEOUT=5 SECRETBROKER_TEST_APPROVER_HOOK="$TMP/hook"
unset SECRETBROKER_DEV_APPROVE || true
export SECRETBROKER_DEV_NO_PROMPT=1   # never open the real Touch ID dialog
BIN="$(cd "${BIN:-.build/debug}" && pwd)"
LOG="$TMP/approver.log"
mkdir -p "$SECRETBROKER_HOME" "$TMP/a" "$TMP/b" "$TMP/bin1" "$TMP/bin2"
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }
cleanup() {
  kill "${D:-}" "${M:-}" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
fail() { echo "!! $*"; tail -20 "$LOG" "$TMP/last" 2>/dev/null; exit 1; }

"$BIN/secretbrokerd" >"$TMP/daemon.log" 2>&1 & D=$!
for _ in $(seq 1 100); do "$BIN/secretbroker" status >/dev/null 2>&1 && break; pause 0.1; done
python3 scripts/mock-approver.py approve window 2>"$LOG" & M=$!
for _ in $(seq 1 100); do grep -q connected "$LOG" && break; pause 0.1; done
printf 'fake-token\n' | "$BIN/secretbroker" add --name tok --scope example.com >/dev/null 2>&1
"$BIN/secretbroker" policy set example.com --mode window --window 1h >/dev/null

script() { printf '#!/bin/sh\necho "%s $*"\n' "$2" >"$1"; chmod +x "$1"; }
prompts() { grep -c 'request kind=release' "$LOG" || true; }
shows() { tail -8 "$LOG" | grep -Fxq "$1" || fail "$CLIENT: the prompt does not show: $1"; }

run_cli() { "$BIN/secretbroker" exec --scope example.com -- "$@" >"$TMP/last" 2>&1; }
run_mcp() {
  python3 -c '
import json, sys
print(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "sb_exec", "arguments": {"scope": "example.com", "command": sys.argv[1:]}}}))' "$@" \
    | "$BIN/secretbroker-mcp" >"$TMP/last" 2>/dev/null
  ! grep -q '"isError":true' "$TMP/last"
}

# expect <n> <command...>: the command succeeds and opens exactly <n> prompts.
expect() {
  local count="$1" before; before=$(prompts); shift
  "run_$CLIENT" "$@" || fail "$CLIENT: $*"
  [ "$(prompts)" = $((before + count)) ] || fail "$CLIENT: expected $count prompt(s) for: $*"
}

for CLIENT in cli mcp; do
  # Each MCP call here starts a new server, and a server reuses only its own
  # approvals. scripts/test-approval-reuse.py checks one that keeps running.
  AGAIN=0; [ "$CLIENT" = cli ] || AGAIN=1
  "$BIN/secretbroker" policy set example.com --mode window --window 1h >/dev/null  # clears cached approvals
  script "$TMP/a/deploy.sh" a; script "$TMP/b/deploy.sh" b
  script "$TMP/bin1/mytool" one; script "$TMP/bin2/mytool" two

  cd "$TMP/a"
  expect 1 ./deploy.sh ran; grep -q 'a ran' "$TMP/last" || fail "$CLIENT: output"
  shows "Directory: $TMP/a"
  shows "Program: $TMP/a/deploy.sh"
  expect $AGAIN ./deploy.sh ran
  cd "$TMP/b"; expect 1 ./deploy.sh ran
  cd "$TMP/a"; expect $AGAIN ./deploy.sh ran
  echo "# changed" >>deploy.sh; expect 1 ./deploy.sh ran
  echo "PASS: $CLIENT: another directory or changed content needs a new approval"

  PATH="$TMP/bin1:$PATH" expect 1 mytool
  shows "Program: $TMP/bin1/mytool"
  PATH="$TMP/bin1:$PATH" expect $AGAIN mytool
  PATH="$TMP/bin2:$PATH" expect 1 mytool
  expect 1 /bin/sh deploy.sh
  shows "Script: $TMP/a/deploy.sh"
  echo "# again" >>deploy.sh; expect 1 /bin/sh deploy.sh
  echo "PASS: $CLIENT: PATH changes and changed interpreter scripts need a new approval"

  printf 'printf "#!/bin/sh\\necho swapped\\n" > "%s"\n' "$TMP/a/deploy.sh" >"$TMP/hook"
  before=$(prompts)
  ! "run_$CLIENT" ./deploy.sh swap || fail "$CLIENT: ran a program that changed during approval"
  [ "$(prompts)" = $((before + 1)) ] || fail "$CLIENT: expected a prompt"
  ! grep -q swapped "$TMP/last" || fail "$CLIENT: the replaced program ran"
  mv "$TMP/hook" "$TMP/hook.done"
  [ "$("$BIN/secretbroker" status | sed -n 's/^active grants://p')" = 0 ] \
    || fail "$CLIENT: the unused grant was not released"
  echo "PASS: $CLIENT: a program replaced while the prompt is open does not run"
done

CLIENT=cli
cd "$TMP/a"
printf 'echo plain "$1"\n' >plain; chmod +x plain
expect 1 ./plain ok; grep -q '^plain ok$' "$TMP/last" || fail "script without an interpreter line"
ln -s "$TMP/bin1/mytool" linked; expect 1 ./linked
shows "Program: $TMP/a/linked (resolves to $TMP/bin1/mytool)"
expect 1 env NAME=value "$TMP/bin1/mytool"
shows "Program: $TMP/bin1/mytool"
before=$(prompts)
! run_cli ./missing || fail "missing program"
grep -q 'was not found' "$TMP/last" || fail "missing program message"
[ "$(prompts)" = "$before" ] || fail "prompted for a missing program"
expect 1 /usr/bin/curl --version
echo "PASS: links, plain scripts, env, missing programs and curl are handled"

python3 - "$SECRETBROKER_SOCK" <<'PY'
import json, socket, sys
def request():
    channel = socket.socket(socket.AF_UNIX); channel.connect(sys.argv[1])
    stream = channel.makefile("rwb")
    for frame in ({"op": "hello", "contract": "0.1"},
                  {"op": "exec", "scope": "example.com", "command": ["./deploy.sh"]}):
        stream.write(json.dumps(frame).encode() + b"\n"); stream.flush()
        response = json.loads(stream.readline())
    return response
for _ in range(2):
    response = request()
    assert response["ok"] and response["grant"]["issuedVia"] == "each-time", response
PY
tail -8 "$LOG" | grep -q '^WARNING: .*did not report' \
  || fail "older clients are not called out"
echo "PASS: older clients are approved one request at a time, with a warning"
echo; echo "DONE"
