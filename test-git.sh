#!/bin/bash
# Verifies `secretbroker git`: the prompt shows and binds the full operation,
# only in-scope servers receive the credential, and options or settings that run
# other programs are refused or called out. Uses loopback servers and fake data.
set -euo pipefail
cd "$(dirname "$0")"

TMP="$(mktemp -d /tmp/sbgit-test.XXXXXX)"; TMP="$(cd "$TMP" && pwd -P)"
export SECRETBROKER_HOME="$TMP/home" SECRETBROKER_SOCK="$TMP/sock"
export SECRETBROKER_DEV_FILEKEY=1 SECRETBROKER_DEV_ALLOW_UNSIGNED=1
export SECRETBROKER_APPROVAL_TIMEOUT=5
unset SECRETBROKER_DEV_APPROVE || true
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
python3 "$SCRIPTS/mock-approver.py" approve session 2>"$APPROVER_LOG" & M=$!
for _ in $(seq 1 50); do grep -q connected "$APPROVER_LOG" && break; pause 0.1; done
printf 'fake-git-token\n' | "$BIN/secretbroker" add --name git --scope "$INSIDE" 2>/dev/null >/dev/null
"$BIN/secretbroker" policy set "$INSIDE" --mode session >/dev/null

prompts() { grep -c 'request kind=release' "$APPROVER_LOG" || true; }
sbgit() { "$BIN/secretbroker" git --scope "$INSIDE" -- "$@" >"$TMP/last" 2>&1; }
refused() {
  local before; before=$(prompts)
  if sbgit "$@"; then fail "accepted: git $*"; fi
  [ "$(prompts)" = "$before" ] || fail "prompted before refusing: git $*"
  ! grep -q fake-git-token "$TMP/last" || fail "credential printed by: git $*"
}

cd "$TMP/work"
sbgit clone "http://$INSIDE/project.git" || fail "clone"
grep -q "summary: Command: git clone http://$INSIDE/project.git" "$APPROVER_LOG" \
  || fail "prompt does not show the clone arguments"
cd project
sbgit fetch origin || fail "fetch"
git commit -q --allow-empty -m change
sbgit push -u origin main || fail "push"
[ "$(git rev-parse HEAD)" = "$(git -C "$TMP/repos/project.git" rev-parse main)" ] || fail "push result"
sbgit pull --no-rebase || fail "pull"
echo "PASS: clone, fetch, push and pull work; the prompt shows every argument"

before=$(prompts)
sbgit ls-remote origin || fail "ls-remote"
sbgit ls-remote origin || fail "ls-remote reuse"
[ "$(prompts)" = $((before + 1)) ] || fail "the same operation should reuse its approval"
sbgit ls-remote origin main || fail "ls-remote main"
[ "$(prompts)" = $((before + 2)) ] || fail "changed arguments must prompt again"
echo "PASS: approval reuse is limited to the exact arguments"

! sbgit ls-remote "http://$OUTSIDE/project.git" || fail "authenticated to another server"
[ ! -s "$TMP/out.log" ] || fail "another server received a password"
echo "PASS: a server outside the scope receives nothing"

refused -c alias.x='!printenv SECRETBROKER_TOKEN' x
refused --exec-path="$TMP" fetch
refused --config-env=core.sshCommand=HOME fetch
refused clone -c core.hooksPath=/tmp "http://$INSIDE/project.git" other
refused clone -qccore.hooksPath=/tmp "http://$INSIDE/project.git" other
refused clone --templ "$TMP" "http://$INSIDE/project.git" other
refused fetch --upload-pack=/bin/sh origin
refused submodule foreach printenv
refused status
! sbgit fetch 'ext::sh -c printenv% SECRETBROKER_TOKEN' || fail "ran an external transport"
! grep -q fake-git-token "$TMP/last" || fail "external transport printed the credential"
echo "PASS: options and commands that run other programs are refused"

git config credential.helper "!cat >>'$TMP/helper.log'; :"
git config "credential.http://$INSIDE.helper" "!cat >>'$TMP/helper.log'; :"
GIT_TRACE_CURL="$TMP/trace.log" GIT_TRACE_REDACT=0 GIT_CONFIG_COUNT=1 \
  GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0="$TMP" sbgit fetch origin || fail "fetch"
[ ! -e "$TMP/helper.log" ] || fail "a configured credential helper ran"
[ ! -e "$TMP/trace.log" ] || fail "an inherited trace setting was honored"
for target in normalTarget perfTarget eventTarget; do
  git config --global "trace2.$target" "$TMP/trace2.log"
done
git config --global trace2.envVars SECRETBROKER_TOKEN
sbgit fetch origin || fail "fetch"
git config --global --remove-section trace2
# The loopback server also runs Git with this configuration and creates the file.
! grep -q fake-git-token "$TMP/trace2.log" || fail "Git used a configured trace2 target"
! GIT_DIR="$TMP/seed/.git" sbgit fetch origin || fail "accepted an inherited GIT_DIR"
echo "PASS: inherited Git variables, trace2 output, and credential helpers are not used"

before=$(prompts)
printf '#!/bin/sh\nexit 0\n' >.git/hooks/pre-push; chmod +x .git/hooks/pre-push
sbgit push origin main || fail "push with a hook"
[ "$(prompts)" = $((before + 1)) ] || fail "a new hook must prompt again"
tail -8 "$APPROVER_LOG" | grep -q 'WARNING: .*pre-push' || fail "the prompt does not mention the hook"
sbgit push origin main || fail "push with a hook"
[ "$(prompts)" = $((before + 1)) ] || fail "an unchanged hook should reuse the approval"
printf '#!/bin/sh\nexit 0 # changed\n' >.git/hooks/pre-push
sbgit push origin main || fail "push with a changed hook"
[ "$(prompts)" = $((before + 2)) ] || fail "a changed hook must prompt again"
git config filter.demo.smudge "sed s/a/b/"
sbgit push origin main || fail "push with a filter"
tail -8 "$APPROVER_LOG" | grep -q 'WARNING: .*filter.demo.smudge' || fail "the prompt does not mention the filter"
tail -8 "$APPROVER_LOG" | grep -q "origin http://$INSIDE/project.git" || fail "the prompt does not show the remote"
echo "PASS: hooks and settings that run programs are shown and bound to the approval"

python3 - "$SECRETBROKER_SOCK" "$INSIDE" <<'PY'
import json, socket, sys
channel = socket.socket(socket.AF_UNIX); channel.connect(sys.argv[1])
stream = channel.makefile("rwb")
def send(**frame):
    stream.write(json.dumps(frame).encode() + b"\n"); stream.flush()
    return json.loads(stream.readline())
send(op="hello", contract="0.1")
response = send(op="exec", scope=sys.argv[2], command=["git"])
assert not response["ok"] and response["error"]["code"] == "INVALID_ARGS", response
PY
echo "PASS: a request that hides its Git arguments is refused"
echo; echo "DONE"
