# common.sh : sourced by the scripts that run in the development container. The settings, and ssh.
# shellcheck shell=bash
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
SITE_CONF=${SITE_CONF:-$HERE/site.conf}
[ -f "$SITE_CONF" ] || { echo "no $SITE_CONF: copy site.conf.example and fill it in" >&2; exit 2; }
# shellcheck source=/dev/null
. "$SITE_CONF"
OUT=$HERE/out
mkdir -p "$OUT"

# The two directories on Dom0 reach a root shell there as words of a command, and the tests' own is removed whole by
# d0_cleanup.sh: plain absolute paths, and the tests' directory neither Dom0's checkout nor around it nor in it.
# Every slash at the end goes first: with one left, `/root/` passed for a directory that is not around the checkout
for v in REMOTE_STATE REMOTE_REPO; do
    d=${!v}
    while [ "${d%/}" != "$d" ]; do d=${d%/}; done
    case $d in
        /?*) ;;
        *) echo "$SITE_CONF: $v is an absolute path below /, not '${!v}'" >&2; exit 2 ;;
    esac
    case $d in
        *[!A-Za-z0-9_./-]*|*//*|*/./*|*/../*|*/.|*/..)
            echo "$SITE_CONF: $v='${!v}': letters, digits, . _ - and single slashes only" >&2; exit 2 ;;
    esac
    printf -v "$v" %s "$d"
done
case "$REMOTE_REPO/" in "$REMOTE_STATE"/*)
    echo "$SITE_CONF: REMOTE_STATE ($REMOTE_STATE) is REMOTE_REPO or a directory around it" >&2; exit 2 ;;
esac
case "$REMOTE_STATE/" in "$REMOTE_REPO"/*)
    echo "$SITE_CONF: REMOTE_STATE ($REMOTE_STATE) is inside REMOTE_REPO" >&2; exit 2 ;;
esac

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=15 -i "$SSH_KEY")
[ -z "${SSH_KNOWN_HOSTS:-}" ] || SSH_OPTS+=(-o "UserKnownHostsFile=$SSH_KNOWN_HOSTS" -o StrictHostKeyChecking=yes)
# What every command on Dom0 is given: the two directories the scripts there read
REMOTE_ENV="export INJTEST_DIR=$REMOTE_STATE INJTEST_REPO=$REMOTE_REPO"

# ssh reads standard input: only rsh_stdin passes it on
rsh() { ssh -n "${SSH_OPTS[@]}" "$DOM0" "$REMOTE_ENV; $*"; }
rsh_stdin() { ssh "${SSH_OPTS[@]}" "$DOM0" "$REMOTE_ENV; $*"; }
rcp() { scp -q -r "${SSH_OPTS[@]}" "$@"; }
git_() { git -c safe.directory='*' "$@"; }

# The tests' directory on Dom0, made here with the file the scripts there know it by. One that is there already
# without that file is somebody else's: nothing is put into it, for d0_cleanup.sh would then remove it whole.
# (Until the review of 2026-12-27 the file was written into whatever REMOTE_STATE named.)
remote_state() {
    rsh "if [ -e $REMOTE_STATE ]; then
             [ -f $REMOTE_STATE/.injection-tests ] || { echo '$REMOTE_STATE is there and is no directory of these tests: nothing done' >&2; exit 1; }
         else
             mkdir -m 700 $REMOTE_STATE && : > $REMOTE_STATE/.injection-tests
         fi"
}

# Nothing of the tests runs on Dom0. A build, a setup and a batch each hold a lock for as long as they run, and what
# is sent replaces the scripts and the archives those read
remote_idle() {
    rsh "cd $REMOTE_STATE 2> /dev/null || exit 0
         for l in eng.lock batch.lock; do
             [ ! -e \$l ] || flock -n \$l true || { echo \"a build, a setup or a batch runs on Dom0 (\$l is held): nothing sent\" >&2; exit 1; }
         done"
}
