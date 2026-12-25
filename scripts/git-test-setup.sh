# Shared setup for test-git.sh and test-git-programs.sh. Source it from the
# repository root. Starts an isolated daemon, an approver, and two loopback Git
# servers, and stores a fake token for the first server.
TMP="$(mktemp -d /tmp/sbgit-test.XXXXXX)"; TMP="$(cd "$TMP" && pwd -P)"
export SECRETBROKER_HOME="$TMP/home" SECRETBROKER_SOCK="$TMP/sock"
export SECRETBROKER_DEV_FILEKEY=1 SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_APPROVAL_TIMEOUT=5
unset SECRETBROKER_DEV_APPROVE || true
# A test can create this script to change files while a prompt is open.
export SECRETBROKER_TEST_APPROVER_HOOK="$TMP/during-approval"
# Keep the developer's own Git configuration out of the test.
export GIT_CONFIG_NOSYSTEM=1 HOME="$TMP/userhome"
unset XDG_CONFIG_HOME GIT_DIR GIT_WORK_TREE || true
BIN="$(cd "${BIN:-.build/debug}" && pwd)"
SCRIPTS="$PWD/scripts"
APPROVER_LOG="$TMP/approver.log"
mkdir -p "$SECRETBROKER_HOME" "$HOME" "$TMP/repos" "$TMP/work"
git config --global user.name Test; git config --global user.email test@example.com
git config --global init.defaultBranch main
pause() { perl -e 'select(undef,undef,undef,$ARGV[0])' "$1"; }
cleanup() {
  kill "${D:-}" "${M:-}" "${IN:-}" "${OUT:-}" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
fail() { echo "!! $*"; tail -20 "$APPROVER_LOG" "$TMP/last" 2>/dev/null; exit 1; }

git init -q --bare "$TMP/repos/project.git"
git -C "$TMP/repos/project.git" config http.receivepack true
git clone -q "$TMP/repos/project.git" "$TMP/seed" 2>/dev/null
git -C "$TMP/seed" commit -q --allow-empty -m seed
git -C "$TMP/seed" push -q origin main

python3 scripts/git-origin.py "$TMP/in.port" "$TMP/in.log" "$TMP/repos" fake-git-token & IN=$!
python3 scripts/git-origin.py "$TMP/out.port" "$TMP/out.log" "$TMP/repos" fake-git-token & OUT=$!
"$BIN/secretbrokerd" >"$TMP/daemon.log" 2>&1 & D=$!
for _ in $(seq 1 100); do
  [ -s "$TMP/in.port" ] && [ -s "$TMP/out.port" ] \
    && "$BIN/secretbroker" status >/dev/null 2>&1 && break
  pause 0.1
done
INSIDE="127.0.0.1:$(cat "$TMP/in.port")"; OUTSIDE="127.0.0.1:$(cat "$TMP/out.port")"
python3 "$SCRIPTS/mock-approver.py" approve window 2>"$APPROVER_LOG" & M=$!
for _ in $(seq 1 50); do grep -q connected "$APPROVER_LOG" && break; pause 0.1; done
printf 'fake-git-token\n' | "$BIN/secretbroker" add --name git --scope "$INSIDE" 2>/dev/null >/dev/null
"$BIN/secretbroker" policy set "$INSIDE" --mode window --window 1h >/dev/null

prompts() { grep -c 'request kind=release' "$APPROVER_LOG" || true; }
sbgit() { "$BIN/secretbroker" git --scope "$INSIDE" -- "$@" >"$TMP/last" 2>&1; }
refused() {
  local before; before=$(prompts)
  if sbgit "$@"; then fail "accepted: git $*"; fi
  [ "$(prompts)" = "$before" ] || fail "prompted before refusing: git $*"
  ! grep -q fake-git-token "$TMP/last" || fail "credential printed by: git $*"
}
