#!/bin/bash
# d0.sh push FILE... | run 'COMMAND' | get REMOTE LOCAL | script FILE [ARG...] : Dom0, in the tests' directory there
set -u
. "$(dirname "$0")/common.sh"
what=$1; shift
case $what in
    push) remote_state && rcp "$@" "$DOM0:$REMOTE_STATE/" ;;
    # Not `cd DIR && COMMAND`: with a command that ends in `&` the whole && list goes to the background as a
    # subshell that keeps ssh's own stdout, and the call does not return before the job ends
    # (docs/TROUBLESHOOTING.md, "An ssh call that starts a background job on Dom0 does not return")
    run)  rsh "cd $REMOTE_STATE || exit 1; $1" ;;
    get)  rcp "$DOM0:$1" "$2" ;;
    script) f=$1; shift; rsh_stdin "bash -s -- $*" < "$f" ;;
    *) echo "usage: d0.sh push FILE... | run 'COMMAND' | get REMOTE LOCAL | script FILE [ARG...]" >&2; exit 2 ;;
esac
