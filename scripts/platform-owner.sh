#!/bin/bash
# Whose platform answers on an address? The Makefile asks before it writes to one.
#
#   scripts/platform-owner.sh check [--early] ADDRESS [CONFIRMED]   go on (0), or not (1) and why
#   scripts/platform-owner.sh write ROOT                            name this host in the platform mounted on ROOT
#   scripts/platform-owner.sh name                                  what it writes there
#
# An address does not say which host's platform it is, so the platform does, in FILE. `make web_vm` writes it into the one
# it builds. A platform without it, as all were before 2026-12-31, gets it when its owner has confirmed the address once:
# CONFIRM_PLATFORM=ADDRESS on make's command line. Confirmed for the platform of another host, the run goes on and the file
# stays as it is, or that host would be refused on its own platform.
#
# This is against a mistake. It does not hold off a platform that lies about its owner, nor anybody with root's key.
#
# --early: a platform that does not answer yet is no refusal, because the caller asks again before it writes.
set -euo pipefail
export LC_ALL=C

FILE=/etc/drakvuf-dom0

die() { printf 'platform-owner: %s\n' "$@" >&2; exit 1; }

# Two hosts can have the same name (dom0), so the machine decides. Its machine-id is confidential, machine-id(5), and goes
# there as a hash
name() {
    local id
    [ -s /etc/machine-id ] || die "/etc/machine-id is missing or empty: this host cannot be told from another one"
    id=$({ echo "drakvuf-dom0"; cat /etc/machine-id; } | sha256sum)
    echo "${id:0:32} $(uname -n)"
}

check() {
    local early='' address confirmed ours said id host status=0
    if [ "${1:-}" = --early ]; then early=1; shift; fi
    address=${1:?no address} confirmed=${2:-}
    ours=$(name)
    # shellcheck disable=SC2029  # FILE is this script's own
    said=$(ssh -n -o ConnectTimeout=10 "root@$address" "if [ -e $FILE ]; then echo named; head -c 200 $FILE; else echo unnamed; fi") || status=$?
    if [ "$status" = 255 ] && [ -n "$early" ]; then
        echo "platform-owner: $address does not answer yet. It is asked again before anything is written to it" >&2
        return
    fi
    [ "$status" = 0 ] || die "$address did not say whose platform it is (ssh ended with $status). Nothing was written to it"

    case $said in
        unnamed)
            if [ -n "$confirmed" ] && [ "$confirmed" = "$address" ]; then
                # shellcheck disable=SC2029  # a hash, and the name of this host
                ssh -n -o ConnectTimeout=10 "root@$address" "set -C; umask 022; echo '$ours' > $FILE" ||
                    die "$FILE could not be written on $address. Nothing else was"
                echo "platform-owner: $address is this host's platform from now on ($FILE there)" >&2
                return
            fi
            die "$address does not say whose platform it is: it has no $FILE, as every platform from before 2026-12-31. Nothing was written to it." \
                "If it is this host's, run the same command once more with CONFIRM_PLATFORM=$address at its end. That is needed once." \
                "If it is not, correct VMADDR in Makefile.local." ;;
        named*) ;;
        *) die "$address gave no answer that can be read to the question whose platform it is. Nothing was written to it" ;;
    esac

    # The text of a less trusted machine: compared, and shown without what a terminal would act on
    said=${said#named}
    said=${said//[^[:print:]]/ }
    read -r id host <<< "$said" || true
    if [ "$id" = "${ours%% *}" ]; then
        echo "platform-owner: $address is this host's platform" >&2
        return
    fi
    host=${host:0:64}
    if [ -n "$confirmed" ] && [ "$confirmed" = "$address" ]; then
        echo "platform-owner: $address is the platform of another host, '${host:-unreadable}', and is changed because you confirmed it. $FILE there stays as it is" >&2
        return
    fi
    die "$address is the platform of another host, '${host:-unreadable}' ($FILE there). Nothing was written to it." \
        "If this host has a platform of its own, correct VMADDR in Makefile.local." \
        "To change this one all the same, add CONFIRM_PLATFORM=$address to the command, every time. \`make sandboxd\` then gives the worker WORKER_ID a new token: a host that uses the same name is locked out." \
        "To hand it over to this host for good, remove $FILE there first."
}

case "${1:-} $#" in
    "name 1") name ;;
    "write 2") ours=$(name); install -m 644 /dev/stdin "$2$FILE" <<< "$ours" ;;
    "check "[2-4]) shift; check "$@" ;;
    *) sed -n '3,6s/^# \{0,1\}//p' "$0" >&2; exit 1 ;;
esac
