# Sourced by the shell tests that use scripts/mock-approver.py.

# Without an approver, refuse instead of opening the real Touch ID dialog.
export SECRETBROKER_DEV_NO_PROMPT=1

# Counts matching lines, also before the daemon has written any.
count_lines() { grep -c "$1" "$2" 2>/dev/null || true; }

# wait_for_line <text> <file> <previous count>: up to 30 seconds. Gives up early
# when the approver exits before it connects.
wait_for_line() {
  local deadline=$((SECONDS + 30))
  while [ "$SECONDS" -lt "$deadline" ]; do
    [ "$(count_lines "$1" "$2")" -gt "$3" ] && return 0
    [ -z "$APPROVER_PID" ] || kill -0 "$APPROVER_PID" 2>/dev/null || return 1
    sleep 0.05
  done
  return 1
}

# start_approver <mock-approver arguments...>
# Needs DAEMON_LOG and APPROVER_LOG, and sets APPROVER_PID. Returns when the
# daemon has registered the approver. The daemon answers the approver slightly
# earlier, so its log decides.
start_approver() {
  local before
  before=$(count_lines '^approver connected:' "$DAEMON_LOG")
  python3 scripts/mock-approver.py "$@" 2>>"$APPROVER_LOG" &
  APPROVER_PID=$!
  wait_for_line '^approver connected:' "$DAEMON_LOG" "$before" && return 0
  echo "FAIL: the mock approver did not connect to the daemon" >&2
  tail -5 "$DAEMON_LOG" "$APPROVER_LOG" >&2
  exit 1
}

# Returns when the daemon has noticed that the approver is gone.
stop_approver() {
  local before pid="$APPROVER_PID"
  before=$(count_lines '^approver disconnected' "$DAEMON_LOG")
  APPROVER_PID=""
  kill "$pid"
  wait "$pid" 2>/dev/null || true
  wait_for_line '^approver disconnected' "$DAEMON_LOG" "$before" && return 0
  echo "FAIL: the daemon did not notice that the mock approver ended" >&2
  exit 1
}
