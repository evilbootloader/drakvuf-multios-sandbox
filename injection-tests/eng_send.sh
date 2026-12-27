#!/bin/bash
# eng_send.sh : a private build, on Dom0, of this checkout's engine. The files of drakvuf/ that differ from the commit
# Dom0's checkout has (committed here or not) go over a copy of Dom0's tree in REMOTE_STATE/eng and are built there
# against the installed libvmi. Nothing is installed. The build is started detached and took a minute on the lab's Dom0
# (2026-12-27, from nothing); its output is eng/build.out there, ending in ENG-BUILD-END or ENG-BUILD-FAILED:
#     ./d0.sh run 'tail -n 5 eng/build.out'
# The status is 0 only when the build started: one that did not (another runs, a batch runs) says why and returns 1.
set -uo pipefail
. "$(dirname "$0")/common.sh"
base=$(rsh "git -C $REMOTE_REPO/drakvuf rev-parse HEAD") || exit 1
cd "$REPO/drakvuf" || exit 1
git_ cat-file -e "$base^{commit}" 2>/dev/null || { echo "Dom0's engine is at $base, a commit this checkout does not have" >&2; exit 1; }
# Each list by itself: in a pipe a git that failed is not seen, and what was built was half the change
git_ diff --name-only --no-renames --diff-filter=d --ignore-submodules=all "$base" > "$OUT/eng-files.all" || exit 1
git_ ls-files --others --exclude-standard >> "$OUT/eng-files.all" || exit 1
sort -u "$OUT/eng-files.all" > "$OUT/eng-files.txt"
[ -s "$OUT/eng-files.txt" ] || { echo "nothing differs from Dom0's $base: its installed engine is this source" >&2; exit 1; }
deleted=$(git_ diff --name-only --no-renames --diff-filter=D "$base") || exit 1
[ -z "$deleted" ] || printf '%s\n' "$deleted" | sed 's/^/deleted here, still in the build: /'
cat "$OUT/eng-files.txt"
tar -cf "$OUT/new.tar" -T "$OUT/eng-files.txt" || exit 1
remote_state || exit 1
# Not under a build that runs: it would go on with the archive of this send, and end as the build of it
remote_idle || exit 1
rsh "mkdir -p $REMOTE_STATE/eng" || exit 1
sent=$(sha256sum < "$OUT/new.tar") || exit 1
rcp "$OUT/new.tar" "$HERE/dom0/eng_build.sh" "$DOM0:$REMOTE_STATE/eng/" || exit 1
# eng/build.out is the build's own, written once it holds its locks (eng_build.sh): this redirection is only of
# what it says before that. Written here, a second start emptied the output of the build that ran, which then ended
# in ENG-BUILD-END over the archive of the second send.
# `;` and not `&&` before the job: docs/TROUBLESHOOTING.md, "An ssh call that starts a background job on Dom0 does not return"
rsh "cd $REMOTE_STATE || exit 1; ls -la eng/new.tar eng/eng_build.sh; setsid nohup bash eng/eng_build.sh ${sent%% *} > eng/start.out 2>&1 < /dev/null & sleep 3; cat eng/start.out; if grep -q . eng/start.out; then echo 'the build did not start' >&2; exit 1; fi; echo started"
