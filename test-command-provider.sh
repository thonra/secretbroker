#!/bin/bash
# End-to-end command-provider checks with a synthetic interactive step and
# signed-CLI helper stand-in. All state lives in an isolated temporary directory.
set -euo pipefail
cd "$(dirname "$0")"

TMP="/tmp/sbprovider-$$"
export SECRETBROKER_HOME="$TMP/home"
export SECRETBROKER_SOCK="$TMP/daemon.sock"
export SECRETBROKER_DEV_FILEKEY=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_CAPTURE_TIMEOUT=1
unset SECRETBROKER_DEV_APPROVE || true
BIN="${BIN:-.build/debug}"
export SECRETBROKER_TEST_PROVIDER_HELPER="$PWD/$BIN/secretbroker"
MARKER="$TMP/login-complete"
mkdir -p "$SECRETBROKER_HOME"

"$BIN/secretbrokerd" >"$TMP/daemon.log" 2>&1 & DPID=$!
cleanup() {
  kill "${SLOW_PID:-}" "${APPROVER_PID:-}" "${UNTRUSTED_DPID:-}" "$DPID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }
for _ in $(seq 1 40); do
  "$BIN/secretbroker" status >/dev/null 2>&1 && break
  pause 0.1
done
! "$BIN/secretbroker" help | grep -q -- '--type'
echo "PASS: public CLI help exposes one Secret kind without a type selector"

UNTRUSTED_HOME="$TMP/untrusted-home"
UNTRUSTED_SOCKET="$TMP/untrusted.sock"
mkdir -p "$UNTRUSTED_HOME"
SECRETBROKER_HOME="$UNTRUSTED_HOME" SECRETBROKER_SOCK="$UNTRUSTED_SOCKET" \
  SECRETBROKER_DEV_FILEKEY=1 SECRETBROKER_DEV_ALLOW_UNSIGNED=0 \
  "$BIN/secretbrokerd" >"$TMP/untrusted-daemon.log" 2>&1 & UNTRUSTED_DPID=$!
for _ in $(seq 1 40); do
  [ -S "$UNTRUSTED_SOCKET" ] && break
  pause 0.1
done
UNTRUSTED_RESPONSE=$(python3 - "$UNTRUSTED_SOCKET" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
f = s.makefile("rwb")
def send(value):
    f.write((json.dumps(value) + "\n").encode()); f.flush()
send({"op":"hello", "contract":"0.1", "clientLabel":"untrusted-test"})
f.readline()
send({"op":"add_command"})
print(f.readline().decode())
PY
)
echo "$UNTRUSTED_RESPONSE" | grep -q 'caller is not a trusted SecretBroker client'
kill "$UNTRUSTED_DPID" 2>/dev/null || true
wait "$UNTRUSTED_DPID" 2>/dev/null || true
UNTRUSTED_DPID=""
echo "PASS: untrusted clients are rejected before command-provider preparation"

start_approver() {
  local legacy="${1:-0}"
  SECRETBROKER_TEST_LEGACY_APPROVER="$legacy" \
    python3 scripts/mock-approver.py approve once 2>>"$TMP/approver.log" &
  APPROVER_PID=$!
  pause 0.5
}
stop_approver() {
  kill "${APPROVER_PID:-}" 2>/dev/null || true
  wait "${APPROVER_PID:-}" 2>/dev/null || true
  APPROVER_PID=""
  pause 0.3
}

start_approver

set +e
"$BIN/secretbroker" provider add \
  --name invalid-timeout --scope invalid.example \
  --capture "/usr/bin/printf ignored" --timeout not-a-duration \
  >"$TMP/invalid-timeout.out" 2>"$TMP/invalid-timeout.err"
INVALID_TIMEOUT_STATUS=$?
set -e
[ "$INVALID_TIMEOUT_STATUS" -eq 17 ]
echo "PASS: an invalid provider timeout is rejected instead of defaulted"

CAPTURE="/bin/sh -c 'test -f \"$MARKER\" && printf interactive-secret-456'"
INTERACTIVE="/bin/sh -c 'printf ready > \"$MARKER\"'"
"$BIN/secretbroker" provider add \
  --name interactive --scope example.com \
  --sign-in "$INTERACTIVE" --credential "$CAPTURE" >/dev/null

RESULT=$("$BIN/secretbroker" exec --scope example.com -- printenv SECRETBROKER_TOKEN)
[ "$RESULT" = "interactive-secret-456" ]
grep -q 'provider launch id=aq_' "$TMP/approver.log"
grep -q 'request kind=provider-add' "$TMP/approver.log"
echo "PASS: capture failure launched helper, interactive step completed, retry injected token"

JSON_PARSER="$TMP/json-parser.sh"
cat >"$JSON_PARSER" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
EOF
chmod 700 "$JSON_PARSER"
"$BIN/secretbroker" provider add \
  --name parsed --type api-key --scope parsed.example \
  --credential "/usr/bin/printf '{\"access_token\":\"parsed-secret-321\"}'" \
  --parse "$JSON_PARSER" >/dev/null
PARSED_RESULT=$("$BIN/secretbroker" exec --scope parsed.example -- printenv SECRETBROKER_TOKEN)
[ "$PARSED_RESULT" = "parsed-secret-321" ]
"$BIN/secretbroker" list --json | /usr/bin/python3 -c '
import json,sys
item = next(c for c in json.load(sys.stdin)["credentials"] if c["name"] == "parsed")
assert item["type"] == "token"
'
"$BIN/secretbroker" list | grep -q '\[secret\]'
echo "PASS: credential stdout flowed through the optional parse command"
echo "PASS: legacy --type api-key normalized to the single secret type"

TEST_MARKER="$TMP/test-login-complete"
APP_CLIENT_DIR="$TMP/app-client"
mkdir -p "$APP_CLIENT_DIR"
TEST_CAPTURE="$TMP/test-capture.sh"
TEST_SIGN_IN="$TMP/test-sign-in.sh"
cat >"$TEST_CAPTURE" <<'EOF'
#!/bin/sh
test -f "$1" || exit 1
printf '{"access_token":"'
cat "$1"
printf '"}'
EOF
cat >"$TEST_SIGN_IN" <<'EOF'
#!/bin/sh
/usr/bin/uuidgen | /usr/bin/tr -d '\n' >"$1"
EOF
chmod 700 "$TEST_CAPTURE" "$TEST_SIGN_IN"
cat >"$APP_CLIENT_DIR/client.c" <<'EOF'
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fail(const char *message) {
  fprintf(stderr, "%s\n", message);
  exit(1);
}

static void write_all(int fd, const char *value) {
  size_t remaining = strlen(value);
  while (remaining > 0) {
    ssize_t count = write(fd, value, remaining);
    if (count <= 0) fail("socket write failed");
    value += count;
    remaining -= (size_t)count;
  }
  if (write(fd, "\n", 1) != 1) fail("socket write failed");
}

static void read_line(int fd, char *buffer, size_t capacity) {
  size_t offset = 0;
  while (offset + 1 < capacity) {
    char byte;
    ssize_t count = read(fd, &byte, 1);
    if (count <= 0) fail("socket read failed");
    if (byte == '\n') {
      buffer[offset] = '\0';
      return;
    }
    buffer[offset++] = byte;
  }
  fail("socket response too large");
}

static void rpc(const char *path, const char *request, char *response, size_t capacity) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) fail("socket creation failed");
  struct sockaddr_un address = {0};
  address.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof(address.sun_path)) fail("socket path too long");
  strcpy(address.sun_path, path);
  if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
    fail("socket connect failed");
  }
  write_all(
    fd,
    "{\"op\":\"hello\",\"contract\":\"0.1\",\"clientLabel\":\"command-test\","
    "\"capabilities\":[\"command-provider-v1\"]}");
  read_line(fd, response, capacity);
  write_all(fd, request);
  read_line(fd, response, capacity);
  close(fd);
}

static void make_request(
  char *request, size_t capacity, const char *capture, const char *sign_in,
  const char *parser, const char *marker, const char *acquisition_id
) {
  const char *suffix = acquisition_id == NULL ? "" : ",\"acquisitionID\":\"%s\"";
  char acquisition[128] = "";
  if (acquisition_id != NULL) snprintf(acquisition, sizeof(acquisition), suffix, acquisition_id);
  int count = snprintf(
    request, capacity,
    "{\"op\":\"test_command\",\"commandSource\":{"
    "\"capture\":{\"executable\":\"%s\",\"arguments\":[\"%s\"]},"
    "\"interactive\":[{\"executable\":\"%s\",\"arguments\":[\"%s\"]}],"
    "\"parse\":{\"executable\":\"%s\",\"arguments\":[]},"
    "\"timeoutSeconds\":30}%s}",
    capture, marker, sign_in, marker, parser, acquisition);
  if (count < 0 || (size_t)count >= capacity) fail("request too large");
}

int main(int argc, char **argv) {
  if (argc != 6) fail("invalid arguments");
  const char *path = argv[1];
  char request[32768];
  char response[131072];
  make_request(request, sizeof(request), argv[2], argv[3], argv[4], argv[5], NULL);
  rpc(path, request, response, sizeof(response));
  char *acquisition = strstr(response, "\"acquisition\"");
  char *id = acquisition == NULL ? NULL : strstr(acquisition, "\"id\":\"");
  if (strstr(response, "\"ok\":true") == NULL || id == NULL) fail(response);
  id += strlen("\"id\":\"");
  char acquisition_id[128];
  size_t length = strcspn(id, "\"");
  if (length == 0 || length >= sizeof(acquisition_id)) fail("invalid acquisition id");
  memcpy(acquisition_id, id, length);
  acquisition_id[length] = '\0';

  for (int attempt = 0; attempt < 400; attempt++) {
    snprintf(
      request, sizeof(request),
      "{\"op\":\"acquisition_status\",\"acquisitionID\":\"%s\"}", acquisition_id);
    rpc(path, request, response, sizeof(response));
    if (strstr(response, "\"state\":\"ready\"") != NULL) break;
    if (strstr(response, "\"state\":\"failed\"") != NULL
        || strstr(response, "\"state\":\"cancelled\"") != NULL
        || strstr(response, "\"state\":\"timed-out\"") != NULL) fail(response);
    usleep(50000);
  }
  if (strstr(response, "\"state\":\"ready\"") == NULL) fail("command test timed out");
  make_request(
    request, sizeof(request), argv[2], argv[3], argv[4], argv[5], acquisition_id);
  rpc(path, request, response, sizeof(response));
  if (strstr(response, "\"ok\":true") == NULL || strstr(response, "discarded") == NULL) {
    fail(response);
  }
  puts(response);
  return 0;
}
EOF
xcrun clang -Wall -Wextra -Werror \
  "$APP_CLIENT_DIR/client.c" -o "$APP_CLIENT_DIR/SecretBrokerApp"
BEFORE_TEST_COUNT=$("$BIN/secretbroker" list --json | /usr/bin/python3 -c \
  'import json,sys; print(len(json.load(sys.stdin)["credentials"]))')
TEST_RESPONSE=$("$APP_CLIENT_DIR/SecretBrokerApp" \
  "$SECRETBROKER_SOCK" "$TEST_CAPTURE" "$TEST_SIGN_IN" "$JSON_PARSER" "$TEST_MARKER")
AFTER_TEST_COUNT=$("$BIN/secretbroker" list --json | /usr/bin/python3 -c \
  'import json,sys; print(len(json.load(sys.stdin)["credentials"]))')
[ "$BEFORE_TEST_COUNT" = "$AFTER_TEST_COUNT" ]
[ -e "$TEST_MARKER" ]
TEST_VALUE=$(cat "$TEST_MARKER")
! echo "$TEST_RESPONSE" | grep -Fq "$TEST_VALUE"
! grep -Fq "$TEST_VALUE" "$SECRETBROKER_HOME/audit.log"
grep -q 'request kind=provider-test' "$TMP/approver.log"
grep -q 'Sign-in 1:' "$TMP/approver.log"
grep -q 'Credential:' "$TMP/approver.log"
grep -q 'Parse:' "$TMP/approver.log"
grep -q 'provider-command-test' "$SECRETBROKER_HOME/audit.log"
echo "PASS: Test Command ran Credential → Parse, then Sign-in → retry, without saving or returning the value"

TIMEOUT_MARKER="$TMP/timeout-login-complete"
TIMEOUT_CAPTURE="/bin/sh -c 'test -f \"$TIMEOUT_MARKER\" && printf timeout-secret-789 || sleep 10'"
TIMEOUT_INTERACTIVE="/bin/sh -c 'printf ready > \"$TIMEOUT_MARKER\"'"
"$BIN/secretbroker" provider add \
  --name timeout-flow --scope timeout.example \
  --interactive "$TIMEOUT_INTERACTIVE" --capture "$TIMEOUT_CAPTURE" >/dev/null
TIMEOUT_RESULT=$("$BIN/secretbroker" exec --scope timeout.example -- printenv SECRETBROKER_TOKEN)
[ "$TIMEOUT_RESULT" = "timeout-secret-789" ]
echo "PASS: initial capture timeout continued into the approved Terminal flow"

HASH_CAPTURE="$TMP/hash-capture.sh"
HASH_INTERACTIVE_MARKER="$TMP/hash-interactive-ran"
cat >"$HASH_CAPTURE" <<'EOF'
#!/bin/sh
printf original-secret
EOF
chmod 700 "$HASH_CAPTURE"
"$BIN/secretbroker" provider add \
  --name hash-bound --scope hash.example \
  --interactive "/bin/sh -c 'printf ran > \"$HASH_INTERACTIVE_MARKER\"'" \
  --capture "$HASH_CAPTURE" >/dev/null
cat >"$HASH_CAPTURE" <<'EOF'
#!/bin/sh
printf changed-secret
EOF
chmod 700 "$HASH_CAPTURE"
set +e
"$BIN/secretbroker" exec --scope hash.example -- true >"$TMP/hash.out" 2>"$TMP/hash.err"
HASH_STATUS=$?
set -e
[ "$HASH_STATUS" -eq 14 ]
[ ! -e "$HASH_INTERACTIVE_MARKER" ]
echo "PASS: executable hash mismatch failed closed before interactive commands"

LEGACY_RESPONSE=$(python3 - "$SECRETBROKER_SOCK" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
f = s.makefile("rwb")
def send(value):
    f.write((json.dumps(value) + "\n").encode()); f.flush()
send({"op":"hello", "contract":"0.1", "clientLabel":"legacy-client"})
f.readline()
send({"op":"exec", "scope":"example.com", "account":"interactive", "command":["/usr/bin/true"]})
print(f.readline().decode())
PY
)
echo "$LEGACY_RESPONSE" | grep -q 'INVALID_ARGS'
echo "PASS: clients must opt in to command-provider async responses"

stop_approver
set +e
"$BIN/secretbroker" provider add \
  --name headless --scope headless.example \
  --capture "/usr/bin/printf headless-secret" >"$TMP/headless.out" 2>"$TMP/headless.err"
HEADLESS_STATUS=$?
set -e
[ "$HEADLESS_STATUS" -eq 14 ]
echo "PASS: provider registration fails closed without the review App"

start_approver 1
set +e
"$BIN/secretbroker" exec --scope example.com --account interactive -- true \
  >"$TMP/legacy-app.out" 2>"$TMP/legacy-app.err"
LEGACY_APP_STATUS=$?
set -e
[ "$LEGACY_APP_STATUS" -eq 14 ]
echo "PASS: a legacy App without provider capability is rejected immediately"
stop_approver
start_approver

"$BIN/secretbroker" provider add \
  --name multi-scope \
  --scope first.example --scope actual.example \
  --capture "/usr/bin/printf multi-secret" >/dev/null
"$BIN/secretbroker" exec --scope actual.example -- true >/dev/null
"$BIN/secretbroker" audit --since 1m | grep -q 'acquire  actual.example'
echo "PASS: acquisition lifecycle audit uses the exact requested scope"

"$BIN/secretbroker" list --json >"$TMP/list.json"
MULTI_ID=$(python3 - "$TMP/list.json" <<'PY'
import json, sys
items = json.load(open(sys.argv[1]))["credentials"]
print(next(item["id"] for item in items if item["name"] == "multi-scope"))
PY
)
"$BIN/secretbroker" scope add "$MULTI_ID" expanded.example >/dev/null
"$BIN/secretbroker" exec --scope expanded.example -- true >/dev/null
grep -q 'provider-scope-add' "$SECRETBROKER_HOME/audit.log"
grep -q 'summary: Allow credential “multi-scope” to be used for: expanded.example' "$TMP/approver.log"
echo "PASS: expanding a provider scope required fresh recipe approval and was audited"

"$BIN/secretbroker" provider add \
  --name single-use --scope single.example \
  --capture "/usr/bin/printf single-secret" >/dev/null
SINGLE_USE_RESULT=$(python3 - "$SECRETBROKER_SOCK" <<'PY'
import json, socket, sys, time
path = sys.argv[1]
def rpc(request):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    f = sock.makefile("rwb")
    def send(value):
        f.write((json.dumps(value) + "\n").encode()); f.flush()
    send({"op":"hello", "contract":"0.1", "clientLabel":"single-use-test",
          "capabilities":["command-provider-v1"]})
    f.readline()
    send(request)
    return json.loads(f.readline())
original = {"op":"exec", "scope":"single.example", "command":["/usr/bin/true"]}
response = rpc(original)
acquisition_id = response["acquisition"]["id"]
while True:
    status = rpc({"op":"acquisition_status", "acquisitionID":acquisition_id})
    if status["acquisition"]["state"] in ("ready", "failed", "cancelled", "timed-out"):
        break
    time.sleep(0.05)
resume = dict(original, acquisitionID=acquisition_id)
first = rpc(resume)
second = rpc(resume)
if first.get("grant", {}).get("grantID"):
    rpc({"op":"release", "grantID":first["grant"]["grantID"]})
print(second.get("error", {}).get("code", ""))
PY
)
[ "$SINGLE_USE_RESULT" = "SCOPE_NOT_FOUND" ]
echo "PASS: a ready provider value can be consumed only once"

"$BIN/secretbroker" provider add \
  --name orphan --scope orphan.example \
  --capture "/usr/bin/printf orphan-secret" >/dev/null
python3 - "$SECRETBROKER_SOCK" <<'PY' >/dev/null
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
f = s.makefile("rwb")
for value in [
    {"op":"hello", "contract":"0.1", "clientLabel":"orphan-test",
     "capabilities":["command-provider-v1"]},
    {"op":"exec", "scope":"orphan.example", "command":["/usr/bin/true"]},
]:
    f.write((json.dumps(value) + "\n").encode()); f.flush(); f.readline()
PY
pause 7
"$BIN/secretbroker" status --json >"$TMP/status.json"
python3 - "$TMP/status.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["status"]["activeAcquisitions"] == 0
PY
echo "PASS: an abandoned request loses its lease and discards the ready value"

MCP_REQUESTS="$TMP/mcp.jsonl"
cat >"$MCP_REQUESTS" <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sb_exec","arguments":{"scope":"example.com","command":["printenv","SECRETBROKER_TOKEN"]}}}
EOF
MCP_OUT=$("$BIN/secretbroker-mcp" <"$MCP_REQUESTS" 2>/dev/null)
echo "$MCP_OUT" | grep -q '\[REDACTED\]'
! echo "$MCP_OUT" | grep -q 'interactive-secret-456'
echo "PASS: MCP transparently used the provider and redacted the resolved token"

"$BIN/secretbroker" audit --since 1m | grep -q 'acquire'
! grep -Eq 'interactive-secret-456|parsed-secret-321|timeout-secret-789|single-secret|orphan-secret' \
  "$SECRETBROKER_HOME/audit.log"
echo "PASS: acquisition lifecycle was audited without credential output"

TREE_SCRIPT="$TMP/process-tree.sh"
ROOT_PID_FILE="$TMP/root.pid"
CHILD_PID_FILE="$TMP/child.pid"
cat >"$TREE_SCRIPT" <<'EOF'
#!/bin/sh
trap '' TERM
printf '%s' "$$" >"$1"
/bin/sh -c 'trap "" TERM; while :; do /bin/sleep 1; done' &
child=$!
printf '%s' "$child" >"$2"
wait "$child"
EOF
chmod 700 "$TREE_SCRIPT"
"$BIN/secretbroker" provider add \
  --name slow --scope example.com \
  --capture "$TREE_SCRIPT $ROOT_PID_FILE $CHILD_PID_FILE" >/dev/null
set +e
"$BIN/secretbroker" exec --scope example.com --account slow -- true \
  >"$TMP/slow.out" 2>"$TMP/slow.err" & SLOW_PID=$!
set -e
for _ in $(seq 1 30); do
  [ -s "$ROOT_PID_FILE" ] && [ -s "$CHILD_PID_FILE" ] && break
  pause 0.1
done
STARTED_AT=$(date +%s)
"$BIN/secretbroker" panic >/dev/null
PANIC_SECONDS=$(($(date +%s) - STARTED_AT))
set +e
wait "$SLOW_PID"
SLOW_STATUS=$?
set -e
[ "$PANIC_SECONDS" -lt 3 ]
[ "$SLOW_STATUS" -eq 10 ] || [ "$SLOW_STATUS" -eq 11 ]
ROOT_PID=$(cat "$ROOT_PID_FILE")
CHILD_PID=$(cat "$CHILD_PID_FILE")
for _ in $(seq 1 30); do
  if ! kill -0 "$ROOT_PID" 2>/dev/null && ! kill -0 "$CHILD_PID" 2>/dev/null; then break; fi
  pause 0.1
done
! kill -0 "$ROOT_PID" 2>/dev/null
! kill -0 "$CHILD_PID" 2>/dev/null
echo "PASS: panic remained responsive and killed the complete provider process group"
