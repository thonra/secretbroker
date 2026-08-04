#!/bin/bash
# Protocol boundary checks: malformed frames, frame limits, and concurrent clients.
set -euo pipefail
cd "$(dirname "$0")"

export SECRETBROKER_HOME="/tmp/sbprotocol-$$"
export SECRETBROKER_SOCK="/tmp/sbprotocol-$$.sock"
export SECRETBROKER_DEV_FILEKEY=1
export SECRETBROKER_DEV_APPROVE=1
export SECRETBROKER_DEV_ALLOW_UNSIGNED=1
BIN="${BIN:-.build/debug}"
LOG="/tmp/sbprotocol-$$.log"

mkdir -p "$SECRETBROKER_HOME"
"$BIN/secretbrokerd" >"$LOG" 2>&1 &
DAEMON_PID=$!

cleanup() {
  kill "$DAEMON_PID" 2>/dev/null || true
  rm -f "$LOG" "$SECRETBROKER_SOCK"
  rm -rf "$SECRETBROKER_HOME"
}
trap cleanup EXIT

ready=0
for _ in $(seq 1 40); do
  if "$BIN/secretbroker" status >/dev/null 2>&1; then
    ready=1
    break
  fi
  perl -e 'select(undef, undef, undef, 0.2)'
done
[ "$ready" = 1 ] || { echo "Daemon did not start"; cat "$LOG"; exit 1; }

python3 - "$SECRETBROKER_SOCK" <<'PY'
import json
import socket
import sys

path = sys.argv[1]

def exchange(payload):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5)
    client.connect(path)
    client.sendall(payload)
    data = client.recv(4096)
    client.close()
    return data

response = exchange(b'{"op":"not_hello"}\n')
message = json.loads(response)
assert message["ok"] is False
assert message["error"]["code"] == "INVALID_ARGS"

response = exchange(b'{"op":"hello","contract":"999","clientLabel":"test"}\n')
message = json.loads(response)
assert message["ok"] is False
assert message["error"]["code"] == "INVALID_ARGS"

client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.settimeout(5)
client.connect(path)
client.sendall(b"x" * (1024 * 1024 + 1) + b"\n")
assert client.recv(1) == b""
client.close()
PY

pids=()
for _ in $(seq 1 12); do
  "$BIN/secretbroker" status >/dev/null &
  pids+=("$!")
done
for pid in "${pids[@]}"; do
  wait "$pid"
done

echo "PASS: protocol limits and concurrent clients"
