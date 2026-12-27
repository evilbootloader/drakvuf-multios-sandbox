#!/bin/bash
# push.sh : the runner, the samples and this checkout's sandboxd to Dom0, then the private tree there (d0_setup.sh).
# Of sandboxd goes what differs from the commit Dom0's checkout has, committed here or not: the tests and the rule
# sets `make signature_sets` fetches are left out. Dom0's own checkout is read and never written.
# The status is 0 only when d0_setup.sh ended in SETUP-END: `./push.sh && ./d0.sh run ...` runs on what was pushed.
set -uo pipefail
. "$(dirname "$0")/common.sh"
C=sandboxd/data/cape-community
base=$(rsh "git -C $REMOTE_REPO rev-parse HEAD") || exit 1
cbase=$(rsh "git -C $REMOTE_REPO/$C rev-parse HEAD") || exit 1
cd "$REPO" || exit 1
git_ cat-file -e "$base^{commit}" 2>/dev/null || { echo "Dom0 is at $base, a commit this checkout does not have" >&2; exit 1; }
git_ -C $C cat-file -e "$cbase^{commit}" 2>/dev/null || { echo "Dom0's signatures are at $cbase, a commit this checkout does not have" >&2; exit 1; }
# Each list by itself: in a pipe a git that failed is not seen, and what went to Dom0 was half the change
list() { "$@" >> "$OUT/py-files.all" || { echo "failed: $*" >&2; exit 1; }; }
: > "$OUT/py-files.all"
# --no-renames: a file given another name is one deleted and one new, and is in both lists
list git_ diff --name-only --no-renames --diff-filter=d --ignore-submodules=all "$base" -- sandboxd
list git_ ls-files --others --exclude-standard -- sandboxd ':!sandboxd/data'
# New files under sandboxd/data that git does not track stay here, but for the signatures': the rule sets
# `make signature_sets` fetches are of that kind, and Dom0 has its own
other=$(git_ ls-files --others --exclude-standard -- sandboxd/data) || { echo "failed: the new files under sandboxd/data" >&2; exit 1; }
[ -z "$other" ] || echo "not sent: $(printf '%s\n' "$other" | wc -l) new file(s) under sandboxd/data that git does not track"
: > "$OUT/py-files.community"
git_ -C $C diff --name-only --no-renames --diff-filter=d "$cbase" >> "$OUT/py-files.community" || { echo "failed: the signatures' diff" >&2; exit 1; }
git_ -C $C ls-files --others --exclude-standard >> "$OUT/py-files.community" || { echo "failed: the signatures' new files" >&2; exit 1; }
sed "s#^#$C/#" "$OUT/py-files.community" >> "$OUT/py-files.all"
sed '/^sandboxd\/tests\//d' "$OUT/py-files.all" | sort -u > "$OUT/py-files.txt"
deleted=$(git_ diff --name-only --no-renames --diff-filter=D "$base" -- sandboxd) || exit 1
cdeleted=$(git_ -C $C diff --name-only --no-renames --diff-filter=D "$cbase") || exit 1
{ [ -z "$deleted" ] || printf '%s\n' "$deleted"; [ -z "$cdeleted" ] || printf '%s\n' "$cdeleted" | sed "s#^#$C/#"
} | sed 's/^/deleted here, still in the private tree: /'
cat "$OUT/py-files.txt"
tar -cf "$OUT/py.tar" -T "$OUT/py-files.txt" || exit 1
shopt -s nullglob
samples=("$HERE"/build/out/linj-* "$HERE"/build/out/winj-*.exe "$HERE"/build/out/benign*)
[ ${#samples[@]} -gt 0 ] || { echo "no samples in build/out: run build_linux.sh and build_windows.sh first" >&2; exit 1; }
remote_state || exit 1
# Not over the scripts, the archive and the samples a batch or a build on Dom0 is reading
remote_idle || exit 1
# The private tree there is the last push's until d0_setup.sh has made this one's: with setup.ok left in place, a batch
# after a push that broke off while it copied ran the old tree without a word
rsh "mkdir -p $REMOTE_STATE/samples && rm -f $REMOTE_STATE/setup.ok" || exit 1
sent=$(sha256sum < "$OUT/py.tar") || exit 1
rcp "$OUT/py.tar" "$HERE"/dom0/*.sh "$HERE"/dom0/*.py "$DOM0:$REMOTE_STATE/" || exit 1
rcp "${samples[@]}" "$DOM0:$REMOTE_STATE/samples/" || exit 1
rsh "set -o pipefail; cd $REMOTE_STATE || exit 1; ls samples | tr '\n' ' '; echo; bash d0_setup.sh ${sent%% *} 2>&1 | tail -n 12" \
    || { echo "d0_setup.sh failed: the private tree on Dom0 is not this checkout's" >&2; exit 1; }
