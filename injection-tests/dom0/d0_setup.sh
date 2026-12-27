#!/bin/bash
# d0_setup.sh [SHA256] (Dom0): a private tree to run the changed sandboxd from, never installed: links to the operator's
# checkout, a copy of its sandboxd package with the files of py.tar over it. Refuses while the daemon, a batch or a
# build runs, and when py.tar is not the archive of that checksum. Ends in SETUP-END, or in SETUP-FAILED with a status that is not 0; d0_batch.sh runs only after the first.
set -uo pipefail
W=${INJTEST_DIR:-/root/injtest}; R=${INJTEST_REPO:-/root/drakvuf-multios-sandbox}; T=$W/repo; S=$W/py.staged
PY=$R/.venv-sandboxd/bin/python
failed() { echo "$*"; echo SETUP-FAILED; exit 1; }
[ -f "$W/.injection-tests" ] || failed "$W is not a directory of the injection tests: nothing done"
# From here on the private tree is not known to be the one of the py.tar that is there: a batch waits for SETUP-END
rm -f "$W/setup.ok"
pgrep -f '^[^ ]*python[^ ]* -m sandboxd.daemon' > /dev/null && failed "the operator's daemon runs: nothing done"
# A job runs from this tree: not while one does
exec 8> "$W/batch.lock"; flock -n 8 || failed "a batch or a build runs: nothing done"
# The archive is the one whoever started this sent: a second push between the copy and here put its own in its place
if [ -n "${1:-}" ]; then
    got=$(sha256sum < "$W/py.tar") && [ "${got%% *}" = "$1" ] || failed "py.tar is not the archive that was sent (another push?): nothing done"
fi
# What the operator's checkout is now. --no-optional-locks: a plain `git status` may write the index of the checkout
# it looks at. The file's time is what "changed since" is told by at the end
git --no-optional-locks -C "$R" status --short > "$W/repo-status-before.txt" || failed "no checkout at $R"

# The archive is unpacked by itself first, where no link of the private tree is, and what it holds is then read from
# the file system. From tar's own listing it was read wrong: tar prints a backslash, and outside UTF-8 every byte
# above 127, escaped, so a directory of such a name was linked and not copied, the test for a link looked at a path
# that does not exist, and tar wrote the operator's file through the link (the second review of 2026-12-27)
if [ -e "$S" ]; then rm -rf "$S"; fi
mkdir "$S" || failed "cannot make $S"
tar -C "$S" -xf "$W/py.tar" || failed "py.tar did not unpack"
mkdir -p "$S/sandboxd"      # an archive with nothing in it: this checkout's sandboxd is Dom0's
[ -z "$(find "$S" -mindepth 1 -maxdepth 1 ! -name sandboxd -print -quit)" ] || failed "py.tar has files outside sandboxd/: nothing done"
odd=$(find "$S" ! -type f ! -type d -print -quit)
[ -z "$odd" ] || failed "py.tar has a member that is no file and no directory (${odd#"$S"/}): nothing done"

if [ -e "$T" ]; then find "$T" -type l -delete; rm -rf "$T"; fi
mkdir -p "$T/sandboxd/data" "$W/runs" "$W/samples"
# (Names by ${x##*/} and ${x%/*}, not by $(basename) and $(dirname): those lose the line feeds a name ends in, and the
# test for a link below then looked at another path than cp wrote to)
for e in "$R"/* "$R"/.venv-sandboxd; do n=${e##*/}; [ "$n" = sandboxd ] || ln -s "$e" "$T/$n"; done
rsync -a --exclude /data --exclude __pycache__ "$R/sandboxd/" "$T/sandboxd/" || failed "the copy of sandboxd failed"
# The rule sets under sandboxd/data are large and stay links -- but for a directory the archive has files in, which
# is copied: what is written through a link to a directory lands in the operator's checkout, the one the daemon
# runs from (the first review of 2026-12-27; falco-rules-local was the one)
for e in "$R"/sandboxd/data/*; do
    n=${e##*/}
    [ "$n" = cape-community ] && continue
    if [ -d "$e" ] && [ -e "$S/sandboxd/data/$n" ]; then
        rsync -a --exclude .git --exclude __pycache__ "$e/" "$T/sandboxd/data/$n/" || failed "the copy of sandboxd/data/$n failed"
    else
        ln -s "$e" "$T/sandboxd/data/$n"
    fi
done
rsync -a --exclude .git --exclude __pycache__ "$R/sandboxd/data/cape-community/" "$T/sandboxd/data/cape-community/" \
    || failed "the copy of the signatures failed"
# What the files to be replaced are now: the same as the container's HEAD, or the diff was made against something else
(cd "$S" && find sandboxd -type f -print0) | while IFS= read -r -d '' f; do
    [ -f "$R/$f" ] && (cd "$R" && sha256sum "$f")
done > "$W/py-base.sha"
# Each file into place by itself: under no directory that is a link, and in place of a link, not through it
(cd "$S" && find sandboxd -type f -print0) | while IFS= read -r -d '' f; do
    p=${f%/*}
    while :; do
        [ -L "$T/$p" ] && { echo "$f would be written through the link $T/$p"; exit 1; }
        case $p in */*) p=${p%/*} ;; *) break ;; esac
    done
    mkdir -p "$T/${f%/*}" || exit 1
    if [ -L "$T/$f" ]; then rm -f "$T/$f" || exit 1; fi
    # -T: onto that name, never into a directory of that name
    cp -pT "$S/$f" "$T/$f" || exit 1
done || failed "the changed files were not put into the private tree"
rm -rf "$S"
cd "$T" && PYTHONDONTWRITEBYTECODE=1 "$PY" - "$T" <<'EOF' || failed "the private tree does not import, or is not what a job would run"
import sys
import sandboxd.stages as s
import sandboxd.postprocessing.plugins.cape_plugin.trace_split as t
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection
c = CapeConfigSection()
tree = sys.argv[1] + "/"
there = (c.community / "modules/signatures/linux/injection_linux.py").is_file()
print("stages:", s.__file__)
print("trace_split:", t.__file__, "new" if hasattr(t, "NO_TRIGGER") else "OLD")
print("community:", c.community, there)
sys.exit(0 if there and all(str(p).startswith(tree) for p in (s.__file__, t.__file__, c.community)) else 1)
EOF
# The operator's checkout is as it was: by what git says of it, and by no file of it having been changed since this run
# began (git says the same of a file with an edit of the operator's before and after it was overwritten). -cnewer, the
# time of the change itself: -newer asks the time a copy brings with it, and `cp -p`, rsync and tar bring an old one
diff <(git --no-optional-locks -C "$R" status --short) "$W/repo-status-before.txt" > /dev/null \
    || failed "THE OPERATOR'S TREE CHANGED: git status of $R is not what it was"
newer=$(find "$R" -name .git -prune -o \( -type f -o -type l \) -cnewer "$W/repo-status-before.txt" -print -quit)
[ -z "$newer" ] || failed "THE OPERATOR'S TREE CHANGED: $newer was changed since this setup began"
echo "operator's tree unchanged"
du -sh "$T" | cut -f1
: > "$W/setup.ok"
echo SETUP-END
