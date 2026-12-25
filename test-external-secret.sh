#!/bin/bash
# End-to-end External Secret checks. All broker state and synthetic secret
# material live in an isolated temporary directory.
set -euo pipefail
cd "$(dirname "$0")"

TMP="/tmp/sbexternal-$$"
export SECRETBROKER_HOME="$TMP/home"
export SECRETBROKER_SOCK="$TMP/daemon.sock"
export SECRETBROKER_DEV_FILEKEY=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
unset SECRETBROKER_DEV_APPROVE || true
BIN="${BIN:-.build/debug}"
mkdir -p "$SECRETBROKER_HOME" "$TMP/app"

"$BIN/secretbrokerd" >"$TMP/daemon.log" 2>&1 & DPID=$!
cleanup() {
  kill "${SLOW_PID:-}" "${APPROVER_PID:-}" "$DPID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }
for _ in $(seq 1 40); do
  "$BIN/secretbroker" status >/dev/null 2>&1 && break
  pause 0.1
done

export SECRETBROKER_TEST_PROVIDER_HELPER="$PWD/$BIN/secretbroker"
export SECRETBROKER_TEST_APPROVER_CAPABILITIES="external-loader-library-v1"
python3 scripts/mock-approver.py approve once 2>"$TMP/approver.log" & APPROVER_PID=$!
pause 0.5

cat >"$TMP/app/client.c" <<'EOF'
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fail(const char *message) { fprintf(stderr, "%s\n", message); exit(1); }
static void write_all(int fd, const char *value) {
  size_t remaining = strlen(value);
  while (remaining > 0) {
    ssize_t count = write(fd, value, remaining);
    if (count <= 0) fail("socket write failed");
    value += count; remaining -= (size_t)count;
  }
  if (write(fd, "\n", 1) != 1) fail("socket write failed");
}
static void read_line(int fd, char *buffer, size_t capacity) {
  size_t offset = 0;
  while (offset + 1 < capacity) {
    char byte;
    ssize_t count = read(fd, &byte, 1);
    if (count <= 0) fail("socket read failed");
    if (byte == '\n') { buffer[offset] = '\0'; return; }
    buffer[offset++] = byte;
  }
  fail("socket response too large");
}
static void request_once(
  const char *socket_path, const char *request, char *response, size_t capacity
) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) fail("socket creation failed");
  struct sockaddr_un address = {0};
  address.sun_family = AF_UNIX;
  if (strlen(socket_path) >= sizeof(address.sun_path)) fail("socket path too long");
  strcpy(address.sun_path, socket_path);
  if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) fail("connect failed");
  write_all(fd, "{\"op\":\"hello\",\"contract\":\"0.1\",\"clientLabel\":\"external-test\",\"capabilities\":[\"external-secret-v1\",\"external-loader-library-v1\"]}");
  read_line(fd, response, capacity);
  write_all(fd, request);
  read_line(fd, response, capacity);
  close(fd);
}
int main(int argc, char **argv) {
  if (argc != 3 && argc != 4) fail("usage: client SOCKET REQUEST_FILE [resolve-refresh]");
  FILE *input = fopen(argv[2], "rb");
  if (!input) fail("request open failed");
  char request[262144];
  size_t count = fread(request, 1, sizeof(request) - 1, input);
  fclose(input); request[count] = '\0';
  char response[262144];
  request_once(argv[1], request, response, sizeof(response));
  if (argc == 4) {
    char *acquisition = strstr(response, "\"acquisition\"");
    char *start = acquisition ? strstr(acquisition, "\"id\":\"") : NULL;
    if (!start) fail("missing acquisition id");
    start += strlen("\"id\":\"");
    char *end = strchr(start, '"');
    if (!end || (size_t)(end - start) >= 128) fail("invalid acquisition id");
    char id[128];
    memcpy(id, start, (size_t)(end - start));
    id[end - start] = '\0';

    char control[262144];
    snprintf(control, sizeof(control),
      "{\"op\":\"test_external\",\"acquisitionID\":\"%s\"}", id);
    request_once(argv[1], control, response, sizeof(response));
    if (!strstr(response, "external operation does not match this request"))
      fail("external operation purpose was not enforced");

    for (int attempt = 0; attempt < 100; attempt++) {
      snprintf(control, sizeof(control),
        "{\"op\":\"acquisition_status\",\"acquisitionID\":\"%s\"}", id);
      request_once(argv[1], control, response, sizeof(response));
      if (strstr(response, "\"state\":\"failed\"") ||
          strstr(response, "\"state\":\"timed-out\"") ||
          strstr(response, "\"state\":\"ready\"")) break;
      usleep(100000);
    }
    size_t length = strlen(request);
    while (length > 0 && (request[length - 1] == '\n' || request[length - 1] == ' ')) length--;
    if (length == 0 || request[length - 1] != '}') fail("request must be a JSON object");
    request[length - 1] = '\0';
    snprintf(control, sizeof(control), "%s,\"acquisitionID\":\"%s\"}", request, id);
    request_once(argv[1], control, response, sizeof(response));
  }
  puts(response);
  return 0;
}
EOF
xcrun clang -Wall -Wextra -Werror "$TMP/app/client.c" -o "$TMP/app/SecretBrokerApp"

REMOTE="$TMP/remote-secret.json"
printf '%s\n' '{"token":"external-secret-one"}' >"$REMOTE"
/usr/bin/python3 >"$TMP/add-loader.json" <<'PY'
import json
print(json.dumps({
    "op": "add_external_loader",
    "externalLoader": {
        "name": "Shared JSON Loader",
        "program": {
            "command": {"executable": "/bin/bash", "arguments": ["{source}"]},
            "managedSource": {
                "language": "Bash", "fileExtension": "sh",
                "contents": "cat \"$SECRETBROKER_EXTERNAL_REFERENCE\"\n"
            },
            "artifacts": [], "timeoutSeconds": 10
        },
        "defaultParse": {
            "executable": "/usr/bin/python3",
            "arguments": ["-c", "import json,sys; print(json.load(sys.stdin)['token'])"]
        }
    }
}))
PY
LOADER_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-loader.json")
echo "$LOADER_RESPONSE" | grep -q '"ok":true'
LOADER_ID=$(echo "$LOADER_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["id"])')
LOADER_REVISION=$(echo "$LOADER_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["revision"])')

# External Secret approval needs the two External capabilities.
kill "$APPROVER_PID"
wait "$APPROVER_PID" 2>/dev/null || true
export SECRETBROKER_TEST_APPROVER_CAPABILITIES="external-secret-v1,external-loader-library-v1,management-approval-v1"
python3 scripts/mock-approver.py approve once 2>>"$TMP/approver.log" & APPROVER_PID=$!
pause 0.5

/usr/bin/python3 - "$REMOTE" "$LOADER_ID" "$LOADER_REVISION" >"$TMP/add.json" <<'PY'
import json, sys
reference = sys.argv[1]
print(json.dumps({
    "op": "add_external",
    "name": "external-test",
    "scopes": ["external.example"],
    "envNames": ["EXTERNAL_TEST_TOKEN"],
    "externalSource": {
        "provider": "Synthetic file service",
        "reference": reference,
        "configuration": {},
        "loader": {
            "loaderID": sys.argv[2], "approvedRevision": sys.argv[3]
        },
        "parseMode": "loader-default",
        "refresh": {
            "loadOnStart": False, "loadOnDemand": True,
            "maxStalenessSeconds": 0
        }
    }
}))
PY
ADD_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add.json")
echo "$ADD_RESPONSE" | grep -q '"ok":true'
EXTERNAL_REVISION=$(echo "$ADD_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalRecordRevision"])')
grep -q 'request kind=external-loader-add' "$TMP/approver.log"
grep -q 'request kind=external-add' "$TMP/approver.log"
echo "PASS: app registered a reusable Loader and connected an External Secret by exact revision"

RESULT=$("$BIN/secretbroker" exec --scope external.example -- printenv EXTERNAL_TEST_TOKEN)
[ "$RESULT" = "external-secret-one" ]
"$BIN/secretbroker" list --json | /usr/bin/python3 -c '
import json,sys
item = next(c for c in json.load(sys.stdin)["credentials"] if c["name"] == "external-test")
assert item["sourceKind"] == "external"
assert item["externalRuntime"]["state"] == "ready"
assert "reference" not in item
'
! grep -Fq 'external-secret-one' "$SECRETBROKER_HOME/external-secrets.enc"
! grep -Fq 'external-secret-one' "$SECRETBROKER_HOME/audit.log"
echo "PASS: agent exec transparently loaded, parsed, cached, and injected the external secret"
echo "PASS: public metadata and audit omitted the reference and plaintext"

EXTERNAL_ID=$("$BIN/secretbroker" list --json | /usr/bin/python3 -c '
import json,sys
print(next(c["id"] for c in json.load(sys.stdin)["credentials"] if c["name"] == "external-test"))
')
printf '%s\n' '{"token":"external-secret-updated"}' >"$REMOTE"
/usr/bin/python3 - "$TMP/add.json" "$EXTERNAL_ID" "$EXTERNAL_REVISION" >"$TMP/update.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    request = json.load(stream)
request["op"] = "update_external"
request["credentialSetID"] = sys.argv[2]
request["expectedRevision"] = sys.argv[3]
request["externalSource"]["provider"] = "Updated synthetic file service"
request["externalSource"]["refresh"]["loadOnStart"] = True
print(json.dumps(request))
PY
kill "$APPROVER_PID"
wait "$APPROVER_PID" 2>/dev/null || true
/usr/bin/python3 - "$SECRETBROKER_SOCK" "$TMP/app/SecretBrokerApp" "$TMP/update.json" <<'PY'
import json
import select
import socket
import subprocess
import sys
import time

path, app, draft = sys.argv[1:]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.settimeout(10)
    sock.connect(path)
    with sock.makefile("rwb", buffering=0) as stream:
        def send(**value):
            stream.write(json.dumps(value).encode() + b"\n")

        send(op="hello_approver", contract="0.1", capabilities=[
            "external-secret-v1", "external-loader-library-v1",
        ])
        assert json.loads(stream.readline())["op"] == "hello_ok"
        with subprocess.Popen([app, path, draft], stdout=subprocess.PIPE) as first:
            prompt = json.loads(stream.readline())
            assert prompt["kind"] == "external-update", prompt
            with subprocess.Popen([app, path, draft], stdout=subprocess.PIPE) as second:
                try:
                    # Leave both drafts in flight while the first approval owns the panel.
                    time.sleep(0.25)
                    assert not select.select([sock], [], [], 0)[0]
                    send(op="approval_decision", id=prompt["id"], approved=True, grantScope="once")
                    assert json.loads(first.communicate(timeout=5)[0])["ok"]
                    assert not select.select([sock], [], [], 0.5)[0], "stale draft opened a panel"
                    stale = json.loads(second.communicate(timeout=5)[0])
                    assert stale["error"]["code"] == "POLICY_FORBIDDEN", stale
                    assert "reload it before saving" in stale["error"]["message"], stale
                finally:
                    if first.poll() is None:
                        first.terminate()
                    if second.poll() is None:
                        second.terminate()
PY
python3 scripts/mock-approver.py approve once 2>>"$TMP/approver.log" & APPROVER_PID=$!
pause 0.5
UPDATED_RESULT=$("$BIN/secretbroker" exec --scope external.example -- printenv SECRETBROKER_TOKEN)
[ "$UPDATED_RESULT" = "external-secret-updated" ]
echo "PASS: concurrent edits rejected the stale draft before prompting; the saved revision loaded"

"$BIN/secretbroker" grant --scope external.example --json >/dev/null
UPDATE_PROMPTS=$(grep -c 'request kind=external-update' "$TMP/approver.log" || true)
STALE_UPDATE_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/update.json")
echo "$STALE_UPDATE_RESPONSE" | grep -q 'changed; reload it before saving'
[ "$(grep -c 'request kind=external-update' "$TMP/approver.log" || true)" -eq "$UPDATE_PROMPTS" ]
"$BIN/secretbroker" list --json | /usr/bin/python3 -c '
import json,sys
item = next(c for c in json.load(sys.stdin)["credentials"] if c["name"] == "external-test")
assert item["externalRuntime"]["state"] == "ready"
'
"$BIN/secretbroker" status --json | /usr/bin/python3 -c '
import json,sys
assert json.load(sys.stdin)["status"]["activeGrants"] == 1
'
echo "PASS: stale edit left the current cache and grant intact"

REMOTE_TWO="$TMP/remote-secret-two.json"
printf '%s\n' '{"token":"shared-second-one"}' >"$REMOTE_TWO"
/usr/bin/python3 - "$TMP/add.json" "$REMOTE_TWO" >"$TMP/add-shared-second.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    request = json.load(stream)
request["name"] = "external-shared-second"
request["scopes"] = ["shared.external.example"]
request["externalSource"]["reference"] = sys.argv[2]
print(json.dumps(request))
PY
SHARED_SECOND_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-shared-second.json")
echo "$SHARED_SECOND_RESPONSE" | grep -q '"ok":true'
SECOND_RESULT=$("$BIN/secretbroker" exec --scope shared.external.example -- printenv SECRETBROKER_TOKEN)
[ "$SECOND_RESULT" = "shared-second-one" ]

printf '%s\n' '{"token":"external-after-loader-update"}' >"$REMOTE"
printf '%s\n' '{"token":"shared-second-after-loader-update"}' >"$REMOTE_TWO"
/usr/bin/python3 - "$TMP/add-loader.json" "$LOADER_ID" "$LOADER_REVISION" >"$TMP/update-loader.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    request = json.load(stream)
request["op"] = "update_external_loader"
request["credentialSetID"] = sys.argv[2]
request["expectedRevision"] = sys.argv[3]
request["externalLoader"]["name"] = "Shared JSON Loader v2"
request["externalLoader"]["program"]["managedSource"]["contents"] += "# approved revision two\n"
print(json.dumps(request))
PY
LOADER_UPDATE_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/update-loader.json")
echo "$LOADER_UPDATE_RESPONSE" | grep -q '"ok":true'
echo "$LOADER_UPDATE_RESPONSE" | grep -q 'rebound 2 secret(s)'
LOADER_REVISION=$(echo "$LOADER_UPDATE_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["revision"])')
[ "$("$BIN/secretbroker" exec --scope external.example -- printenv SECRETBROKER_TOKEN)" = "external-after-loader-update" ]
[ "$("$BIN/secretbroker" exec --scope shared.external.example -- printenv SECRETBROKER_TOKEN)" = "shared-second-after-loader-update" ]
grep -q 'request kind=external-loader-update' "$TMP/approver.log"
echo "PASS: one Loader approval atomically rebound both dependent secrets and cleared both caches"

printf '{"op":"rm_external_loader","credentialSetID":"%s","expectedRevision":"%s"}\n' \
  "$LOADER_ID" "$LOADER_REVISION" >"$TMP/remove-in-use-loader.json"
IN_USE_REMOVE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/remove-in-use-loader.json")
echo "$IN_USE_REMOVE" | grep -q '"ok":false'
echo "$IN_USE_REMOVE" | grep -q 'still used'
echo "PASS: deleting an in-use Loader was blocked"

AUTH_REMOTE="$TMP/authenticated-remote.json"
printf '%s\n' '{"token":"external-authenticated"}' >"$AUTH_REMOTE"
/usr/bin/python3 >"$TMP/add-auth-loader.json" <<'PY'
import json, sys
script = '''
if [ "$SECRETBROKER_EXTERNAL_OPERATION" = authenticate ]; then
  : >"$SECRETBROKER_EXTERNAL_REFERENCE.auth"
  exit 0
fi
case "$SECRETBROKER_EXTERNAL_REFERENCE" in
  *.slow-load)
    if [ -f "$SECRETBROKER_EXTERNAL_REFERENCE.delay" ]; then
      : >"$SECRETBROKER_EXTERNAL_REFERENCE.started"
      sleep 15
    fi
    cat "$SECRETBROKER_EXTERNAL_REFERENCE"
    exit 0
    ;;
esac
test -f "$SECRETBROKER_EXTERNAL_REFERENCE.auth" || exit 20
case "$SECRETBROKER_EXTERNAL_REFERENCE" in *.always-auth) exit 20 ;; esac
cat "$SECRETBROKER_EXTERNAL_REFERENCE"
'''
print(json.dumps({
    "op": "add_external_loader",
    "externalLoader": {
        "name": "Authenticated JSON Loader",
        "program": {
            "command": {"executable": "/bin/bash", "arguments": ["{source}"]},
            "managedSource": {
                "language": "Bash", "fileExtension": "sh", "contents": script
            },
            "artifacts": [], "timeoutSeconds": 10
        },
        "defaultParse": {
            "executable": "/usr/bin/python3",
            "arguments": ["-c", "import json,sys; print(json.load(sys.stdin)['token'])"]
        }
    }
}))
PY
AUTH_LOADER_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-auth-loader.json")
AUTH_LOADER_ID=$(echo "$AUTH_LOADER_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["id"])')
AUTH_LOADER_REVISION=$(echo "$AUTH_LOADER_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["revision"])')
/usr/bin/python3 - "$AUTH_REMOTE" "$AUTH_LOADER_ID" "$AUTH_LOADER_REVISION" >"$TMP/add-auth.json" <<'PY'
import json, sys
print(json.dumps({
    "op": "add_external", "name": "external-auth",
    "scopes": ["auth.external.example"],
    "externalSource": {
        "provider": "Synthetic authenticated service", "reference": sys.argv[1],
        "configuration": {},
        "loader": {"loaderID": sys.argv[2], "approvedRevision": sys.argv[3]},
        "parseMode": "loader-default",
        "refresh": {
            "loadOnStart": False, "loadOnDemand": True,
            "maxStalenessSeconds": 0
        }
    }
}))
PY
AUTH_ADD_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-auth.json")
echo "$AUTH_ADD_RESPONSE" | grep -q '"ok":true'
AUTH_RESULT=$("$BIN/secretbroker" exec --scope auth.external.example -- printenv SECRETBROKER_TOKEN)
[ "$AUTH_RESULT" = "external-authenticated" ]
grep -q 'provider launch id=xl_' "$TMP/approver.log"
echo "PASS: exit 20 opened the signed Terminal helper path and retried non-interactively"

/usr/bin/python3 - "$TMP/add-auth.json" >"$TMP/add-auth-retry.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    request = json.load(stream)
request["name"] = "external-auth-retry"
request["scopes"] = ["auth-retry.external.example"]
request["externalSource"]["reference"] += ".always-auth"
print(json.dumps(request))
PY
AUTH_RETRY_ADD=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-auth-retry.json")
echo "$AUTH_RETRY_ADD" | grep -q '"ok":true'
AUTH_LAUNCHES=$(grep -c 'provider launch id=xl_' "$TMP/approver.log")
set +e
AUTH_RETRY_OUTPUT=$("$BIN/secretbroker" exec --scope auth-retry.external.example -- true 2>&1)
AUTH_RETRY_STATUS=$?
set -e
[ "$AUTH_RETRY_STATUS" -eq 13 ]
echo "$AUTH_RETRY_OUTPUT" | grep -q 'still requires authentication after Terminal sign-in'
[ "$(grep -c 'provider launch id=xl_' "$TMP/approver.log")" -eq "$((AUTH_LAUNCHES + 1))" ]
echo "PASS: continued authentication requirement failed after one Terminal launch"

SLOW_REMOTE="$TMP/remote.slow-load"
printf '%s\n' '{"token":"fresh-external-value"}' >"$SLOW_REMOTE"
touch "$SLOW_REMOTE.delay"
/usr/bin/python3 - "$TMP/add-auth.json" "$SLOW_REMOTE" >"$TMP/add-slow.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    request = json.load(stream)
request["name"] = "external-slow"
request["scopes"] = ["slow.external.example"]
request["externalSource"]["reference"] = sys.argv[2]
print(json.dumps(request))
PY
SLOW_ADD=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-slow.json")
echo "$SLOW_ADD" | grep -q '"ok":true'
"$BIN/secretbroker" exec --scope slow.external.example -- true >"$TMP/slow.out" 2>"$TMP/slow.err" &
SLOW_PID=$!
for _ in $(seq 1 40); do
  [ -f "$SLOW_REMOTE.started" ] && break
  pause 0.1
done
[ -f "$SLOW_REMOTE.started" ]
"$BIN/secretbroker" panic --json | /usr/bin/python3 -c '
import json,sys
assert json.load(sys.stdin)["panic"]["cancelledAcquisitions"] == 1
'
rm "$SLOW_REMOTE.delay"
set +e
wait "$SLOW_PID"
SLOW_STATUS=$?
set -e
unset SLOW_PID
[ "$SLOW_STATUS" -eq 10 ]
[ "$("$BIN/secretbroker" exec --scope slow.external.example -- printenv SECRETBROKER_TOKEN)" = "fresh-external-value" ]
echo "PASS: panic cancelled the in-flight load, and a fresh request completed independently"

DIRECT_LOADER="$TMP/direct-loader.sh"
printf '%s\n' '#!/bin/bash' 'printf direct-loader-value' >"$DIRECT_LOADER"
chmod 600 "$DIRECT_LOADER"
/usr/bin/python3 - "$DIRECT_LOADER" >"$TMP/add-direct-loader.json" <<'PY'
import json, sys
print(json.dumps({
    "op": "add_external_loader",
    "externalLoader": {
        "name": "Bound Script Loader",
        "program": {
            "command": {"executable": "/bin/bash", "arguments": [sys.argv[1]]},
            "artifacts": [], "timeoutSeconds": 10
        }
    }
}))
PY
DIRECT_LOADER_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-direct-loader.json")
DIRECT_LOADER_ID=$(echo "$DIRECT_LOADER_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["id"])')
DIRECT_LOADER_REVISION=$(echo "$DIRECT_LOADER_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["revision"])')
/usr/bin/python3 - "$DIRECT_LOADER_ID" "$DIRECT_LOADER_REVISION" >"$TMP/add-direct.json" <<'PY'
import json, sys
print(json.dumps({
    "op": "add_external", "name": "external-direct",
    "scopes": ["direct.external.example"],
    "externalSource": {
        "provider": "Synthetic direct loader", "reference": "unused",
        "configuration": {},
        "loader": {"loaderID": sys.argv[1], "approvedRevision": sys.argv[2]},
        "parseMode": "none",
        "refresh": {
            "loadOnStart": False, "loadOnDemand": True,
            "maxStalenessSeconds": 0
        }
    }
}))
PY
DIRECT_ADD_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-direct.json")
echo "$DIRECT_ADD_RESPONSE" | grep -q '"ok":true'
DIRECT_RESULT=$("$BIN/secretbroker" exec --scope direct.external.example -- printenv SECRETBROKER_TOKEN)
[ "$DIRECT_RESULT" = "direct-loader-value" ]
printf '%s\n' '#!/bin/bash' 'printf changed-without-approval' >"$DIRECT_LOADER"
chmod 600 "$DIRECT_LOADER"
echo "PASS: interpreter script was automatically bound as an approved code artifact"

STALE_REFERENCE="$TMP/stale-secret"
printf '%s' 'stale-cache-value' >"$STALE_REFERENCE"
/usr/bin/python3 >"$TMP/add-stale-loader.json" <<'PY'
import json, sys
script = '''
test ! -f "$SECRETBROKER_EXTERNAL_REFERENCE.fail" || exit 21
cat "$SECRETBROKER_EXTERNAL_REFERENCE"
'''
print(json.dumps({
    "op": "add_external_loader",
    "externalLoader": {
        "name": "Retryable File Loader",
        "program": {
            "command": {"executable": "/bin/bash", "arguments": ["{source}"]},
            "managedSource": {
                "language": "Bash", "fileExtension": "sh", "contents": script
            },
            "artifacts": [], "timeoutSeconds": 10
        }
    }
}))
PY
STALE_LOADER_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-stale-loader.json")
STALE_LOADER_ID=$(echo "$STALE_LOADER_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["id"])')
STALE_LOADER_REVISION=$(echo "$STALE_LOADER_RESPONSE" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["externalLoader"]["revision"])')
/usr/bin/python3 - "$STALE_REFERENCE" "$STALE_LOADER_ID" "$STALE_LOADER_REVISION" >"$TMP/add-stale.json" <<'PY'
import json, sys
print(json.dumps({
    "op": "add_external", "name": "external-stale",
    "scopes": ["stale.external.example"],
    "externalSource": {
        "provider": "Synthetic retryable service", "reference": sys.argv[1],
        "configuration": {},
        "loader": {"loaderID": sys.argv[2], "approvedRevision": sys.argv[3]},
        "parseMode": "none",
        "refresh": {
            "loadOnStart": False, "loadOnDemand": True,
            "intervalSeconds": 60, "maxStalenessSeconds": 300
        }
    }
}))
PY
STALE_ADD_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-stale.json")
echo "$STALE_ADD_RESPONSE" | grep -q '"ok":true'
STALE_RESULT=$("$BIN/secretbroker" exec --scope stale.external.example -- printenv SECRETBROKER_TOKEN)
[ "$STALE_RESULT" = "stale-cache-value" ]
STALE_ID=$("$BIN/secretbroker" list --json | /usr/bin/python3 -c '
import json,sys
print(next(c["id"] for c in json.load(sys.stdin)["credentials"] if c["name"] == "external-stale"))
')
touch "$STALE_REFERENCE.fail"
printf '{"op":"refresh_external","credentialSetID":"%s"}\n' "$STALE_ID" >"$TMP/refresh-stale.json"
REFRESH_RESULT=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/refresh-stale.json" resolve-refresh)
echo "$REFRESH_RESULT" | grep -q '"ok":false'
echo "$REFRESH_RESULT" | grep -q 'temporarily unavailable'
STALE_RESULT=$("$BIN/secretbroker" exec --scope stale.external.example -- printenv SECRETBROKER_TOKEN)
[ "$STALE_RESULT" = "stale-cache-value" ]
"$BIN/secretbroker" list --json | /usr/bin/python3 -c '
import json,sys
item = next(c for c in json.load(sys.stdin)["credentials"] if c["name"] == "external-stale")
assert item["externalRuntime"]["state"] == "stale"
'
STALE_ID="$STALE_ID" /usr/bin/python3 - "$SECRETBROKER_HOME/audit.log" <<'PY'
import json, os, sys
with open(sys.argv[1]) as stream:
    events = [json.loads(line) for line in stream if line.strip()]
refresh_events = [
    event for event in events
    if event.get("credentialSetID") == os.environ["STALE_ID"]
    and event.get("mode") == "external-refresh"
]
started = next(event for event in refresh_events if event["result"] == "STARTED")
terminal = next(event for event in refresh_events if event["result"] == "CREDENTIAL_EXPIRED")
assert started["requestID"] == terminal["requestID"]
assert started["scope"] == terminal["scope"] == "stale.external.example"
assert started["issuedVia"] == terminal["issuedVia"]
assert terminal["decision"] == "failed" and not terminal["rawExposure"]
assert "stale-cache-value" not in json.dumps(events)
PY
echo "PASS: refresh/test IDs are purpose-bound and manual refresh reports retained stale data"
echo "PASS: external refresh emitted both start and terminal audit events"

SCHEDULE_REFERENCE="$TMP/scheduled-secret"
printf '%s' 'scheduled-value' >"$SCHEDULE_REFERENCE"
/usr/bin/python3 - "$SCHEDULE_REFERENCE" "$LOADER_ID" "$LOADER_REVISION" >"$TMP/add-scheduled.json" <<'PY'
import json, sys
print(json.dumps({
    "op": "add_external", "name": "external-scheduled",
    "scopes": ["scheduled.external.example"],
    "externalSource": {
        "provider": "Synthetic scheduled service", "reference": sys.argv[1],
        "configuration": {},
        "loader": {"loaderID": sys.argv[2], "approvedRevision": sys.argv[3]},
        "parseMode": "none",
        "refresh": {
            "loadOnStart": False, "loadOnDemand": False,
            "intervalSeconds": 60, "maxStalenessSeconds": 0
        }
    }
}))
PY
SCHEDULE_ADD_RESPONSE=$("$TMP/app/SecretBrokerApp" "$SECRETBROKER_SOCK" "$TMP/add-scheduled.json")
echo "$SCHEDULE_ADD_RESPONSE" | grep -q '"ok":true'
NEXT_ONE=$("$BIN/secretbroker" list --json | /usr/bin/python3 -c '
import json,sys
item = next(c for c in json.load(sys.stdin)["credentials"] if c["name"] == "external-scheduled")
print(item["externalRuntime"]["nextRefreshAt"])
')
pause 1.1
NEXT_TWO=$("$BIN/secretbroker" list --json | /usr/bin/python3 -c '
import json,sys
item = next(c for c in json.load(sys.stdin)["credentials"] if c["name"] == "external-scheduled")
print(item["externalRuntime"]["nextRefreshAt"])
')
[ "$NEXT_ONE" = "$NEXT_TWO" ]
echo "PASS: scheduled-only sources keep a stable first refresh deadline"

"$BIN/secretbroker" panic >/dev/null
if "$BIN/secretbroker" exec --scope direct.external.example -- true >"$TMP/direct.out" 2>"$TMP/direct.err"; then
  echo "FAIL: changed interpreted loader code was accepted" >&2
  exit 1
fi
grep -q 'approved content binding\|changed after approval' "$TMP/direct.err"
echo "PASS: changed interpreted loader code was rejected before execution"
printf '%s\n' '{"token":"external-secret-two"}' >"$REMOTE"
cat >"$TMP/mcp.jsonl" <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"external-test","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sb_exec","arguments":{"scope":"external.example","command":["printenv","SECRETBROKER_TOKEN"],"client_label":"external-mcp-test"}}}
EOF
MCP_OUTPUT=$("$BIN/secretbroker-mcp" <"$TMP/mcp.jsonl" 2>/dev/null)
echo "$MCP_OUTPUT" | grep -q '\\[REDACTED\\]'
! echo "$MCP_OUTPUT" | grep -Fq 'external-secret-two'
echo "PASS: MCP kept one logical call pending and returned only redacted command output"
RESULT=$("$BIN/secretbroker" exec --scope external.example -- printenv SECRETBROKER_TOKEN)
[ "$RESULT" = "external-secret-two" ]
echo "PASS: panic cleared memory and the next request loaded the changed remote value"

"$BIN/secretbroker" rm "$EXTERNAL_ID" >/dev/null
! "$BIN/secretbroker" list --json | grep -q 'external-test'
echo "PASS: removal deleted the encrypted definition and cleared runtime state"

echo "External Secret integration checks passed."
