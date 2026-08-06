#!/bin/bash
# Verifies the development app owns the daemon and abnormal app loss clears
# daemon-managed ephemeral material. Uses only the isolated codex-run support.
set -euo pipefail
cd "$(dirname "$0")"

APP_COMMAND="$PWD/dist/SecretBrokerDev.app/Contents/MacOS/SecretBrokerDev"
DAEMON_COMMAND="$PWD/.build/codex-run/bin/secretbrokerd"
MARKER_DIR="$PWD/.build/codex-run/support/material/lifecycle-test"

validated_pid() {
  local pid="$1" expected="$2"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  [ "$(ps -p "$pid" -o command= 2>/dev/null || true)" = "$expected" ]
}

cleanup() {
  local pid command
  while IFS= read -r pid; do
    command="$(ps -p "$pid" -o command= 2>/dev/null || true)"
    if [ "$command" = "$APP_COMMAND" ] || [ "$command" = "$DAEMON_COMMAND" ]; then
      kill "$pid" 2>/dev/null || true
    fi
  done < <(pgrep -f 'SecretBrokerDev|secretbrokerd' 2>/dev/null || true)
}
trap cleanup EXIT

./script/build_and_run.sh --verify
APP_PID="$(pgrep -x SecretBrokerDev | head -1)"
DAEMON_PID="$(<.build/codex-run/daemon.pid)"
validated_pid "$APP_PID" "$APP_COMMAND"
validated_pid "$DAEMON_PID" "$DAEMON_COMMAND"
[ "$(ps -p "$DAEMON_PID" -o ppid= | tr -d ' ')" = "$APP_PID" ]

mkdir -p "$MARKER_DIR"
touch "$MARKER_DIR/ephemeral"
chmod 700 "$MARKER_DIR"
chmod 600 "$MARKER_DIR/ephemeral"
kill -KILL "$APP_PID"

for _ in $(seq 1 30); do
  ! kill -0 "$DAEMON_PID" 2>/dev/null && break
  perl -e 'select(undef,undef,undef,0.1)'
done
! kill -0 "$DAEMON_PID" 2>/dev/null
[ ! -e "$MARKER_DIR" ]

echo "PASS: app loss stopped the owned daemon and shredded ephemeral material"
