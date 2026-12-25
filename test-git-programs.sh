#!/bin/bash
# Verifies that `secretbroker git` refuses or announces the programs Git can
# start, and that everyday options keep working. Uses loopback servers and fake data.
set -euo pipefail
cd "$(dirname "$0")"
. scripts/git-test-setup.sh

# Each case below makes Git start $PROBE, which records whether it got the
# credential. The command must be refused, or the prompt must announce it.
PROBE="$TMP/probe"; LEAK="$TMP/leak"; MISSED=""
printf '#!/bin/sh\nprintenv SECRETBROKER_TOKEN >>"%s"\nexit 0\n' "$LEAK" >"$PROBE"; chmod +x "$PROBE"
mkdir "$TMP/programs"
for name in git-lfs git-merge-custom gpg ssh; do cp "$PROBE" "$TMP/programs/$name"; done
latest() { awk '/request kind=/ { text = "" } { text = text $0 "\n" } END { printf "%s", text }' "$APPROVER_LOG"; }
missed() { MISSED="$MISSED"$'\n'"  $*"; }
# expect refused|announced:<text> <name> <git arguments...>
expect() {
  local want=$1 name=$2 before; shift 2; before=$(prompts); : >"$LEAK"
  sbgit "$@" || true
  if [ "$want" = refused ]; then
    [ "$(prompts)" = "$before" ] || missed "$name: prompted instead of refusing"
    [ ! -s "$LEAK" ] || missed "$name: the program ran"
  else
    [ "$(prompts)" -gt "$before" ] || missed "$name: no prompt"
    latest | grep -qF -- "${want#announced:}" || missed "$name: the prompt does not show '${want#announced:}'"
  fi
}
seed_commit() {
  git -C "$TMP/seed" pull -q --rebase origin main
  echo "$1" >"$TMP/seed/$1"; git -C "$TMP/seed" add .
  git -C "$TMP/seed" commit -q -m "$1"; git -C "$TMP/seed" push -q origin main
}
# diverged <name>: enters a clone that has one local and one remote commit of its own
diverged() {
  cd "$TMP/work"
  git clone -q "$TMP/repos/project.git" "$1"; cd "$1"
  git remote set-url origin "http://$INSIDE/project.git"
  echo local >"local-$1"; git add .; git commit -q -m local
  seed_commit "remote-$1"
}
URL="http://$INSIDE/project.git"; WITH_PROGRAMS="$TMP/programs:$PATH"
mkdir "$TMP/hooks"; cp "$PROBE" "$TMP/hooks/post-checkout"

cd "$TMP/work"
expect refused "clone option after a value of --" \
  clone --reference-if-able -- -c "core.hooksPath=$TMP/hooks" "$URL" swallowed
diverged strategy
PATH="$WITH_PROGRAMS" expect refused "pull option after a value of --" \
  pull --no-rebase -X -- --strategy=custom
diverged editor
EDITOR="$PROBE" VISUAL="$PROBE" expect refused "pull --edit with EDITOR" pull --no-rebase --edit
diverged core-editor; git config core.editor "$PROBE"
expect refused "pull --edit with core.editor" pull --no-rebase --edit
diverged rebase; git config sequence.editor "$PROBE"
expect refused "pull --rebase=interactive" pull --rebase=interactive
git config pull.rebase interactive
expect refused "pull with pull.rebase=interactive" pull
git config pull.rebase false; git config branch.main.rebase i
expect refused "pull with branch.main.rebase=i" pull
diverged signing
PATH="$WITH_PROGRAMS" expect refused "pull -S" pull --no-rebase --no-edit -S
git config commit.gpgSign true
PATH="$WITH_PROGRAMS" expect "announced:WARNING: Git setting can run a program that reads the credential: commit.gpgsign" \
  "pull with commit.gpgSign" pull --no-rebase
diverged options; git config branch.main.mergeOptions '--no-ff -s custom'
PATH="$WITH_PROGRAMS" expect "announced:WARNING: Git setting can run a program that reads the credential: branch.main.mergeoptions" \
  "pull with branch.main.mergeOptions" pull --no-rebase

diverged same-name; git tag main; git config branch.main.mergeOptions '-s custom'
PATH="$WITH_PROGRAMS" expect "announced:WARNING: Git setting can run a program that reads the credential: branch.main.mergeoptions" \
  "pull on a branch that shares its name with a tag" pull --no-rebase

diverged lfs
PATH="$WITH_PROGRAMS" expect "announced:Git LFS: $TMP/programs/git-lfs" "git-lfs from PATH" lfs fetch
before=$(prompts); PATH="$WITH_PROGRAMS" sbgit lfs fetch || true
[ "$(prompts)" = "$before" ] || missed "unchanged git-lfs: prompted again"
echo '# changed' >>"$TMP/programs/git-lfs"
PATH="$WITH_PROGRAMS" expect "announced:Git LFS:" "changed git-lfs" lfs fetch
git config alias.lfs "!$PROBE"
PATH=/usr/bin:/bin expect refused "alias.lfs without git-lfs" lfs fetch
PATH="$WITH_PROGRAMS" expect "announced:WARNING: Git setting can run a program that reads the credential: alias.lfs" \
  "alias.lfs with git-lfs" lfs fetch
git config --unset alias.lfs
if command -v git-lfs >/dev/null; then
  echo '*.bin filter=lfs' >.gitattributes
  printf 'version https://git-lfs.github.com/spec/v1\noid sha256:%064d\nsize 5\n' 1 >x.bin
  git -c filter.lfs.clean=cat -c filter.lfs.process= -c filter.lfs.required=false add .
  git commit -q -m pointer
  git config lfs.url "ssh://git@$INSIDE/project"
  PATH="$PATH:$TMP/programs" GIT_SSH="$PROBE" expect "announced:Git LFS:" "LFS over ssh" lfs fetch
  [ ! -s "$LEAK" ] || missed "LFS over ssh: the program ran"
  git config core.sshCommand "$PROBE"
  expect "announced:WARNING: Git setting can run a program that reads the credential: core.sshcommand" \
    "LFS with core.sshCommand" lfs fetch
  [ ! -s "$LEAK" ] || missed "LFS with core.sshCommand: the program ran"
fi

diverged lfs-push
printf '#!/bin/sh\ngit lfs pre-push "$@"\n' >.git/hooks/pre-push; chmod +x .git/hooks/pre-push
PATH="$WITH_PROGRAMS" expect "announced:Git LFS: $TMP/programs/git-lfs" "git-lfs from a pre-push hook" \
  push origin HEAD:refs/heads/lfs-push
before=$(prompts); PATH="$WITH_PROGRAMS" sbgit push origin HEAD:refs/heads/lfs-push || missed "push with git-lfs failed"
[ "$(prompts)" = "$before" ] || missed "push with unchanged git-lfs: prompted again"
echo '# changed again' >>"$TMP/programs/git-lfs"
PATH="$WITH_PROGRAMS" expect "announced:Git LFS:" "push with a changed git-lfs" \
  push origin HEAD:refs/heads/lfs-push
# Repositories that do not use LFS can push whether or not the program exists.
printf '#!/bin/sh\nexit 0\n' >.git/hooks/pre-push
# Some Git installations enable the LFS filter in the system configuration, and
# the CLI does not pass GIT_CONFIG_NOSYSTEM on, so this case sets it in a wrapper.
mkdir "$TMP/no-system"
printf '#!/bin/sh\nGIT_CONFIG_NOSYSTEM=1 exec "%s" "$@"\n' "$(command -v git)" >"$TMP/no-system/git"
chmod +x "$TMP/no-system/git"
PATH="$TMP/no-system:$WITH_PROGRAMS" sbgit push origin HEAD:refs/heads/plain-1 \
  || missed "push without LFS failed"
! latest | grep -q 'Git LFS:' || missed "push without LFS shows git-lfs"
git config --global filter.lfs.process "git-lfs filter-process"
PATH=/usr/bin:/bin sbgit push origin HEAD:refs/heads/plain-2 || missed "push without the git-lfs program failed"
PATH="$WITH_PROGRAMS" expect "announced:Git LFS:" "push with an LFS filter and a pre-push hook" \
  push origin HEAD:refs/heads/plain-3
git config --global --remove-section filter.lfs

# stops <name> <shell command run while the prompt is open>
stops() {
  local before; before=$(prompts); : >"$LEAK"; echo "$2" >"$SECRETBROKER_TEST_APPROVER_HOOK"
  ! sbgit push origin "HEAD:refs/heads/$1" || missed "$1 changed during approval: the command ran"
  mv "$SECRETBROKER_TEST_APPROVER_HOOK" "$TMP/used"
  [ "$(prompts)" = $((before + 1)) ] || missed "$1 changed during approval: no prompt"
  grep -q 'changed during approval' "$TMP/last" || missed "$1 changed during approval: no explanation"
  [ ! -s "$LEAK" ] || missed "$1 changed during approval: a program ran"
  ! git -C "$TMP/repos/project.git" rev-parse -q --verify "refs/heads/$1" >/dev/null \
    || missed "$1 changed during approval: the push arrived"
}
stops setting "git -C '$PWD' config core.pager changed"
stops hook "cp '$PROBE' '$PWD/.git/hooks/pre-push'"

cd "$TMP/work"
for option in --recurse-submodules --recursive; do
  expect "announced:WARNING: Git may also run in submodules" "clone $option" \
    clone $option "$URL" "clone$option"
done
sbgit clone "$URL" clone-plain || missed "plain clone failed"
! latest | grep -q submodules || missed "plain clone warns about submodules"
cd lfs-push

mkdir "$TMP/tools"; cp "$PROBE" "$TMP/tools/sed"
PATH="$TMP/tools:$PATH" expect "announced:WARNING: Git may also run in submodules" \
  "submodule command without submodules" submodule update

git init -q --bare "$TMP/repos/part.git"
git clone -q "$TMP/repos/part.git" "$TMP/part" 2>/dev/null
git -C "$TMP/part" commit -q --allow-empty -m one; git -C "$TMP/part" push -q origin main
git -C "$TMP/seed" -c protocol.file.allow=always submodule add -q "$TMP/repos/part.git" part
git -C "$TMP/seed" commit -q -m submodule; git -C "$TMP/seed" push -q origin main
cd "$TMP/work"; git clone -q "$TMP/repos/project.git" nested; cd nested
git remote set-url origin "$URL"
git -c protocol.file.allow=always submodule update -q --init
git config --remove-section submodule.part; git config submodule.active .
git -C part remote set-url origin "http://$INSIDE/part.git"
cp "$PROBE" .git/modules/part/hooks/reference-transaction
git -C "$TMP/part" commit -q --allow-empty -m two; git -C "$TMP/part" push -q origin main
git -C "$TMP/seed/part" pull -q origin main; git -C "$TMP/seed" commit -q -a -m bump
git -C "$TMP/seed" push -q origin main
expect "announced:WARNING: Git may also run in submodules" "submodule without a configured URL" \
  fetch --recurse-submodules origin
[ -s "$LEAK" ] || fail "the submodule case no longer reaches the submodule"

diverged relevant
for hook in pre-commit pre-push post-merge reference-transaction; do cp "$PROBE" ".git/hooks/$hook"; done
expect "announced:read the credential: reference-transaction" "hooks of fetch" fetch origin
! latest | grep -q 'pre-commit\|pre-push\|post-merge' || missed "fetch lists hooks it does not run"
expect "announced:read the credential: post-merge, reference-transaction" "hooks of pull" pull --no-rebase
expect "announced:read the credential: pre-push, reference-transaction" "hooks of push" push origin main
expect "announced:Git and the programs it starts can read this credential." "ls-remote" ls-remote origin
! latest | grep -q 'Repository hooks' || missed "ls-remote lists hooks it does not run"
diverged letter-case; cp "$PROBE" .git/hooks/Pre-Push
if [ -e .git/hooks/pre-push ]; then
  expect "announced:read the credential: pre-push" "hook name in another letter case" push origin HEAD:refs/heads/case
  [ -s "$LEAK" ] || missed "hook name in another letter case: Git no longer runs it"
else  # On a case-sensitive volume, Git does not run this file.
  expect "announced:Branch: main" "hook name in another letter case" push origin HEAD:refs/heads/case
  ! latest | grep -q 'Repository hooks' || missed "a hook that Git does not run is listed"
  [ ! -s "$LEAK" ] || missed "hook name in another letter case: the program ran"
fi
[ -z "$MISSED" ] || fail "programs that Git starts:$MISSED"
echo "PASS: programs that Git starts are refused or shown in the prompt"

# Everyday operations.
works() { sbgit "$@" || fail "git $*"; }
cd "$TMP/work"
git -C "$TMP/repos/project.git" update-ref refs/pull/1/head main
git -C "$TMP/repos/project.git" config uploadpack.allowFilter true
works clone --depth 1 "$URL" shallow
works clone --mirror "$URL" mirror
works clone --filter=blob:none -b main --single-branch "$URL" partial
works clone -q --recurse-submodules=none "$URL" everyday; cd everyday
works fetch --all --prune --tags
works fetch origin +refs/pull/1/head:refs/remotes/origin/pr/1
git checkout -q -b topic; git commit -q --allow-empty -m topic; git tag v1
works push -u origin topic
git commit -q --amend --allow-empty -m amended
works push --force-with-lease origin topic
works push --force-with-lease=topic --force-if-includes origin topic
works push -f origin topic
works push origin v1
works push --tags
works push origin --delete topic
git checkout -q main; seed_commit everyday; git commit -q --allow-empty -m mine
works pull --rebase
works pull --rebase --autostash origin main
works pull --no-rebase --no-edit --ff -X theirs origin main
works pull --ff-only
works remote show origin
git tag v2; printf '#!/bin/sh\nenv >"%s"\n' "$TMP/environment" >.git/hooks/pre-push; chmod +x .git/hooks/pre-push
UNLISTED=1 no_proxy=127.0.0.1 LC_ALL=C TZ=UTC works push origin v2
grep -q '^SECRETBROKER_TOKEN=' "$TMP/environment" || fail "the hook did not record its environment"
for setting in no_proxy=127.0.0.1 LC_ALL=C TZ=UTC "HOME=$HOME"; do
  grep -qx "$setting" "$TMP/environment" || fail "Git did not receive $setting"
done
! grep -q '^UNLISTED=\|^SECRETBROKER_HOME=' "$TMP/environment" || fail "Git received an unlisted variable"
echo "PASS: Git receives only the listed variables"
cd ../nested; works submodule update --remote --recursive -j 2 -- part
echo "PASS: everyday clone, fetch, push and pull options work"
echo; echo "DONE"
