#!/bin/sh
#********************IMPORTANT DRAKVUF LICENSE TERMS*********************#
#                                                                        #
# DRAKVUF (C) 2014-2024 Tamas K Lengyel.                                 #
# Tamas K Lengyel is hereinafter referred to as the author.              #
# This program is free software; you may redistribute and/or modify it   #
# under the terms of the GNU General Public License as published by the  #
# Free Software Foundation; Version 2 ("GPL"), BUT ONLY WITH ALL OF THE  #
# CLARIFICATIONS AND EXCEPTIONS DESCRIBED HEREIN.  This guarantees your  #
# right to use, modify, and redistribute this software under certain     #
# conditions.  If you wish to embed DRAKVUF technology into proprietary  #
# software, alternative licenses can be aquired from the author.         #
#                                                                        #
# Note that the GPL places important restrictions on "derivative works", #
# yet it does not provide a detailed definition of that term.  To avoid  #
# misunderstandings, we interpret that term as broadly as copyright law  #
# allows.  For example, we consider an application to constitute a       #
# derivative work for the purpose of this license if it does any of the  #
# following with any software or content covered by this license         #
# ("Covered Software"):                                                  #
#                                                                        #
# o Integrates source code from Covered Software.                        #
#                                                                        #
# o Reads or includes copyrighted data files.                            #
#                                                                        #
# o Is designed specifically to execute Covered Software and parse the   #
# results (as opposed to typical shell or execution-menu apps, which will#
# execute anything you tell them to).                                    #
#                                                                        #
# o Includes Covered Software in a proprietary executable installer.  The#
# installers produced by InstallShield are an example of this.  Including#
# DRAKVUF with other software in compressed or archival form does not    #
# trigger this provision, provided appropriate open source decompression #
# or de-archiving software is widely available for no charge.  For the   #
# purposes of this license, an installer is considered to include Covered#
# Software even if it actually retrieves a copy of Covered Software from #
# another source during runtime (such as by downloading it from the      #
# Internet).                                                             #
#                                                                        #
# o Links (statically or dynamically) to a library which does any of the #
# above.                                                                 #
#                                                                        #
# o Executes a helper program, module, or script to do any of the above. #
#                                                                        #
# This list is not exclusive, but is meant to clarify our interpretation #
# of derived works with some common examples.  Other people may interpret#
# the plain GPL differently, so we consider this a special exception to  #
# the GPL that we apply to Covered Software.  Works which meet any of    #
# these conditions must conform to all of the terms of this license,     #
# particularly including the GPL Section 3 requirements of providing     #
# source code and allowing free redistribution of the work as a whole.   #
#                                                                        #
# Any redistribution of Covered Software, including any derived works,   #
# must obey and carry forward all of the terms of this license, including#
# obeying all GPL rules and restrictions.  For example, source code of   #
# the whole work must be provided and free redistribution must be        #
# allowed.  All GPL references to "this License", are to be treated as   #
# including the terms and conditions of this license text as well.       #
#                                                                        #
# Because this license imposes special exceptions to the GPL, Covered    #
# Work may not be combined (even as part of a larger work) with plain GPL#
# software.  The terms, conditions, and exceptions of this license must  #
# be included as well.  This license is incompatible with some other open#
# source licenses as well.  In some cases we can relicense portions of   #
# DRAKVUF or grant special permissions to use it in other open source    #
# software.  Please contact tamas.k.lengyel@gmail.com with any such      #
# requests.  Similarly, we don't incorporate incompatible open source    #
# software into Covered Software without special permission from the     #
# copyright holders.                                                     #
#                                                                        #
# If you have any questions about the licensing restrictions on using    #
# DRAKVUF in other works, are happy to help.  As mentioned above,        #
# alternative license can be requested from the author to integrate      #
# DRAKVUF into proprietary applications and appliances.  Please email    #
# tamas.k.lengyel@gmail.com for further information.                     #
#                                                                        #
# If you have received a written license agreement or contract for       #
# Covered Software stating terms other than these, you may choose to use #
# and redistribute Covered Software under those terms instead of these.  #
#                                                                        #
# Source is provided to this software because we believe users have a    #
# right to know exactly what a program is going to do before they run it.#
# This also allows you to audit the software for security holes.         #
#                                                                        #
# Source code also allows you to port DRAKVUF to new platforms, fix bugs,#
# and add new features.  You are highly encouraged to submit your changes#
# on https://github.com/tklengyel/drakvuf, or by other methods.          #
# By sending these changes, it is understood (unless you specify         #
# otherwise) that you are offering unlimited, non-exclusive right to     #
# reuse, modify, and relicense the code.  DRAKVUF will always be         #
# available Open Source, but this is important because the inability to  #
# relicense code has caused devastating problems for other Free Software #
# projects (such as KDE and NASM).                                       #
# To specify special license conditions of your contributions, just say  #
# so when you send them.                                                 #
#                                                                        #
# This program is distributed in the hope that it will be useful, but    #
# WITHOUT ANY WARRANTY; without even the implied warranty of             #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the DRAKVUF  #
# license file for more details (it's in a COPYING file included with    #
# DRAKVUF, and also available from                                       #
# https://github.com/tklengyel/drakvuf/COPYING)                          #
#                                                                        #
#************************************************************************#
#
# Provisions the per-clone analysis network: one VLAN sub-interface of
# xenbr1 per clone slot, each with its own /24 gateway.
#
# It does NOT create the OVS bridge. xenbr1 is created once at install
# time (`ovs-vsctl add-br xenbr1`); this script only brings it up, and
# fails with a clear message if it is missing.
#
# xenbr0 (uplink) and xenbr1 (analysis bridge) are project-wide fixed
# names. They are set in sandboxd/config.py (ANALYSIS_BRIDGE, UPLINK_BRIDGE),
# pushed into automation/platform.env and misc/*.cfg by
# scripts/gen-xen-configs.py, and named in CLAUDE.md's tables.
# Renaming them here alone is not enough.
#
# Shared by all three OS pipelines -- a defect here is a defect in the
# Ubuntu, Android and Windows analysis networks simultaneously.
#
# The containment posture it installs, as of DRAFT-028 (2026-08-11):
#
#   clone -> clone            DROP  (two independent rules)
#   clone -> LAN / RFC1918    DROP  (incl. the router's admin interface)
#   clone -> link-local       DROP  (incl. 169.254.169.254 metadata)
#   clone -> provider ranges  DROP  (100.64.0.0/10 and others, section 6)
#   clone -> Dom0 itself      DROP  (INPUT chain; replies to Dom0-initiated
#                                    traffic still allowed)
#   clone -> Internet         DENY unless a per-VLAN rule says otherwise
#                                   (DRAFT-057; see below)
#   clone -> anything, IPv6   DROP  (FORWARD and INPUT, no exceptions)
#
# The Internet row changed on 2026-08-31 and it is the only one that did.
# It used to read ALLOW, implemented as one unconditional MASQUERADE plus
# one unconditional `-o xenbr0` ACCEPT, so every clone this host ever ran
# reached the Internet through the operator's uplink whether anyone had
# decided that or not. Now egress is a PER-JOB choice applied to ONE VLAN
# at the moment a clone is launched, and "offline" is what happens when no
# rule was installed -- an absence, which is why it cannot be misconfigured.
#
# Chains, split by OWNER, and the split is load-bearing:
#
#   this script owns    DRAKVUF_NAT, DRAKVUF_ISOLATION, DRAKVUF_INPUT,
#                       DRAKVUF_ISOLATION6, DRAKVUF_INPUT6
#                       -- replaced as a whole on every run
#
#   sandboxd owns       DRAKVUF_EGRESS, DRAKVUF_EGRESS_NAT,
#                       DRAKVUF_EGRESS_PRE
#                       -- created here, NEVER flushed here
#
# Replacing its chains is this script's idempotence mechanism, and it must not
# cross an ownership line: flushing DRAKVUF_EGRESS on a re-run would cut the
# network of every clone currently under analysis, silently, mid-trace.
# Stale per-VLAN rules are cleared by sandboxd's startup sweep instead --
# which already reclaims domains, captures and VLANs, and knows nothing is
# running because it just destroyed it all.
#
# ONE exception, and it is narrow on purpose: section 9's `offline` branch
# deletes the legacy WILDCARD rules -- and only those, by exact spec, never
# with a flush. They belong to this script (section 9 is the only thing that
# writes them) and they name no VLAN, so removing them cannot touch a live
# clone's per-VLAN jump. Without that deletion `direct` was permanent rather
# than per-invocation: nothing else in either program could match a wildcard,
# so one opt-in run silently gave every later job -- `offline` ones included
# -- egress out the uplink. See section 9.
#
# The whole posture is still readable as a unit with
# `iptables -S DRAKVUF_ISOLATION`, and now `iptables -S DRAKVUF_EGRESS`
# answers the second question: which clone, right now, may reach what.
#
# Every one of those chains is TERMINAL for analysis-VLAN traffic as of
# DRAFT-029 (2026-08-12): no packet with xenbr1.<n> as its input or output
# interface reaches FORWARD's or INPUT's default policy, in either address
# family. The posture above therefore holds whatever `-P FORWARD` and
# `-P INPUT` are set to. This script sets neither, deliberately -- see
# section 6.
#
# Idempotent: the chains are replaced on every run, so repeated invocations
# converge instead of appending. sandboxd calls this at every daemon start
# (daemon.py::provision_analysis_network) and refuses to start if it fails --
# it is the only caller left. The four filter chains are replaced in one
# transaction per address family, so there is no moment at which one of them
# is empty or half built. An aborted run leaves DRAKVUF_ISOLATION and
# DRAKVUF_INPUT denying; that is the on_exit trap below, and it will cut the
# network of any clone already running.
#
# NOT covered, and still open: Android's reaction to an unreachable gateway
# is untested (DRAFT-013 -- it does connectivity probing and may mark the
# network unvalidated, which Ubuntu never checks), and clones retain
# deliberate unrestricted Internet egress (DRAFT-022, roadmap risk #13).
#
# Usage: ./network-setup.sh <number of clone slots> [default egress mode]
#
# The optional second argument HAS NO CALLER IN THIS REPOSITORY as of
# 2026-09-15. It existed for the shell launcher, which predated per-job egress
# and had no way to ask for a mode; that launcher is deleted. sandboxd passes
# the slot count only, so the mode always defaults to `offline`. The argument
# is kept because an operator running this by hand still needs `direct` for
# host-level triage -- see docs/runbooks/14-verify-routed-egress.md. It takes
# `offline` (the default) or `direct`.
#
#   offline  no per-VLAN egress is installed, so clones have NO route out
#            until sandboxd installs one, AND any wildcard left by a previous
#            `direct` run is removed. Announced at the end from what the
#            chain actually holds, because a clone with no network reads as a
#            sample that chose not to talk -- the exact false negative this
#            project keeps being bitten by.
#
#   direct   installs ONE wildcard rule restoring the pre-2026-08-31
#            behaviour: every VLAN NATs out the uplink. This is the
#            residential line. Only an operator on Dom0 can ask for it now,
#            by passing it here by hand; it is never reachable from the web UI
#            and sandboxd never passes it.
#
# The two are a PAIR: `direct` installs the wildcard and `offline` removes
# it. Neither is idempotent alone, and the mode is a property of the host
# rather than of the invocation, so the branch that does not want the rule is
# the one that has to delete it. Dropping the `offline` side is what made a
# single opt-in run permanent.

# --- Section 1: shell safety and arguments ------------------------------

# POSIX only. This file is interpreted by /bin/sh (dash), so `set -E`,
# `set -o pipefail` and `trap ... ERR` are all unavailable: the first two
# are undefined in POSIX sh, and the third is a hard "bad trap" error under
# dash. `pipefail` in particular only reached dash in 0.5.12, while the
# Dom0 host runs Ubuntu 22.04 with an older one -- it would work in the
# development container and fail on the host. `set -eu` plus an EXIT trap
# is the portable equivalent, and shellcheck enforces the distinction for
# this shebang (SC3040/SC3041/SC3047).
#
# `-e` is the "fail loudly" fix itself: before it, every rule below was
# added with no exit-status check anywhere, so a rejected rule left the
# analysis network half-provisioned and said nothing.
set -eu

# Names the phase in progress so the EXIT trap can report where a failure
# happened. Assigned before the trap is installed so `set -u` cannot fire
# inside the handler itself.
step="startup"

# POSIX equivalent of an ERR trap. Without it `set -e` aborts silently and
# a broken analysis network has to be diagnosed from nothing.
#
# Written as a function rather than an inline trap string so `rc=$?` is a
# visible assignment: shellcheck cannot follow assign-then-use inside a
# quoted trap argument and reports SC2154 on it.
on_exit() {
    rc=$?
    if [ "$rc" -eq 0 ]; then
        return 0
    fi
    echo "network-setup.sh: FAILED during: $step (exit $rc)" >&2

    # Fail closed. A half-provisioned network that looks like it works is the
    # failure mode this script was rewritten to stop having, so whatever step
    # failed, no clone sends or gets anything until a run has succeeded. That
    # cuts the network of a clone mid-analysis, and is the intended trade.
    #
    # In front of what is there, never instead of it: a flush would leave the
    # chain empty for a moment, FORWARD's and INPUT's policy on this host is
    # ACCEPT, and DRAKVUF_INPUT also holds the drops that keep the responders'
    # ports from the LAN. The next run that succeeds replaces the whole chain.
    #
    # `set +e` is required, not tidiness: this handler runs with -e still
    # in effect, so a failing recovery command would abort the handler and
    # leave exactly the state it exists to prevent.
    set +e

    # Assigned below this point, so under `set -u` a bare expansion would
    # itself fail here on an early exit. Before section 2 has read it there is
    # no interface to name, and nothing was changed either.
    iface="${ANALYSIS_BRIDGE:-}"
    [ -n "$iface" ] || return 0
    deny FORWARD "$ISOLATION_CHAIN" -i "$iface.+"
    deny FORWARD "$ISOLATION_CHAIN" -o "$iface.+"
    deny INPUT "$INPUT_CHAIN" -i "$iface.+"
}

# deny PARENT CHAIN MATCH...: a DROP at the head of CHAIN, which PARENT jumps
# to. Says so only when it is there.
deny() {
    parent=$1 chain=$2
    shift 2
    iptables -w 5 -N "$chain" 2>/dev/null
    if iptables -w 5 -I "$chain" 1 "$@" -j DROP &&
        { iptables -w 5 -C "$parent" -j "$chain" 2>/dev/null ||
            iptables -w 5 -I "$parent" 1 -j "$chain"; }; then
        echo "network-setup.sh: $chain left DENYING $*; re-run to restore" >&2
    else
        echo "network-setup.sh: $chain COULD NOT be closed for $*: destroy every clone" >&2
    fi
}

ISOLATION_CHAIN=DRAKVUF_ISOLATION
INPUT_CHAIN=DRAKVUF_INPUT
trap on_exit EXIT

fail() {
    echo "network-setup.sh: $*" >&2
    exit 1
}

step="argument validation"

# `seq 1 $1` with an empty $1 silently produced zero iterations, so a
# missing argument provisioned nothing and still exited 0.
[ $# -ge 1 ] && [ $# -le 2 ] ||
    fail "usage: $0 <number of clone slots> [offline|direct]"
case "$1" in
    '' | *[!0-9]*) fail "clone count must be a positive integer, got: '$1'" ;;
esac
[ "$1" -ge 1 ] || fail "clone count must be at least 1, got: $1"

# Validated against a closed set rather than passed through. This value
# decides whether clones reach the Internet, so an unrecognised one must
# not be able to mean "whatever the last caller meant" -- and defaulting a
# typo to `direct` would put malware on a residential line because someone
# wrote `dircet`. An unknown mode is fatal.
EGRESS_DEFAULT="${2:-offline}"
case "$EGRESS_DEFAULT" in
    offline | direct) ;;
    *) fail "unknown egress mode: '$EGRESS_DEFAULT' (expected offline or direct).
  Per-job modes -- simulated, tor, routed -- are installed by sandboxd per
  VLAN, not here. This argument only serves a manual operator run." ;;
esac

# Upper bound comes from the addressing scheme, not from 802.1Q -- which
# would allow 4094. The slot index is the third octet of 172.16.<slot>.0/24
# (section 5), so 256 is the first value that cannot be expressed at all.
#
# The limit is set at 254 rather than 255: one slot of deliberate margin,
# free because the documented working maximum is 128. To be precise about
# what is NOT the reason -- 172.16.255.1/24 is a perfectly valid host
# address, network 172.16.255.0/24, broadcast 172.16.255.255. Slot 255
# would work. It is excluded by choice, not by arithmetic.
#
# Without any bound the failure is silent until far too late, and does not
# clean up after itself. Evidenced on Dom0 2026-08-12 while testing the
# fail-closed trap: `network-setup.sh 999999` created 255 VLAN
# sub-interfaces and addressed them before `ip addr add 172.16.256.1/24`
# was rejected. The trap secured the firewall chain; the interfaces stayed
# until the next reboot, because nothing removes them.
#
# KNOWN GAP (DRAFT-029 follow-up): interfaces created before ANY mid-loop
# failure are still not cleaned up. This check removes the reachable cause,
# not the consequence.
[ "$1" -le 254 ] || fail \
    "clone count must be at most 254 -- the slot index is the third octet of
  172.16.<slot>.0/24, so 256 and above cannot be addressed. Got: $1"

CLONES="$1"

# --- Section 2: preconditions -------------------------------------------

# Sourced from automation/platform.env as of DRAFT-028b, replacing the two
# literals that used to sit here. These are host-global: one Dom0 has one
# analysis bridge and one uplink, and two OS pipelines disagreeing about
# either is not a loud misconfiguration -- it is a clone on a bridge with
# no isolation rules, which looks like a working analysis.
#
# Still true, and the reason this is only half a fix: xenbr1 remains a
# literal in all four misc/*.cfg files. Those are Xen configs and cannot
# source shell, so changing ANALYSIS_BRIDGE alone does not move a clone's
# vif -- sandboxd/clone.py::rewrite_config rewrites that line at clone time
# regardless of what the .cfg said, which is what makes the divergence
# harmless rather than fixed.
#
# Sourced with $0, not ${BASH_SOURCE[0]}: this script runs under dash, and
# the bash-only form evaluates empty WITHOUT failing, which in issue #4
# silently turned a script directory into $PWD.
SETUP_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"

# Guarded rather than sourced blind: `set -u` is in effect, so a missing
# file would otherwise surface as an unbound-variable error several
# sections later, naming the wrong problem.
[ -r "$SETUP_DIR/platform.env" ] || fail \
    "cannot read $SETUP_DIR/platform.env -- the host-global config this
  script has needed since DRAFT-028b. A checkout is missing a file."
# shellcheck source=automation/platform.env
. "$SETUP_DIR/platform.env"

for required in ANALYSIS_BRIDGE UPLINK_BRIDGE SUBNET_PREFIX; do
    eval "value=\${$required:-}"
    [ -n "$value" ] || fail "platform.env defines no $required"
done

step="checking $ANALYSIS_BRIDGE exists"

# This script does not create the bridge and never has. Without this check
# a missing bridge produces a cascade of downstream `ip` failures instead
# of naming the install step that was skipped.
#
# Checked with `ip link` rather than `ovs-vsctl br-exists`: the stricter
# check would prove the interface is specifically an OVS bridge, but it
# adds a dependency on the OVS CLI and daemon, and answers a question this
# script does not need answered. What matters here is whether VLAN
# sub-interfaces can be attached to it.
ip link show "$ANALYSIS_BRIDGE" >/dev/null 2>&1 || fail \
    "$ANALYSIS_BRIDGE does not exist. It is created once at install time with
  ovs-vsctl add-br $ANALYSIS_BRIDGE
See docs/drakvuf-on-xen-nested-within-proxmox.md."

step="loading the 8021q module"
modprobe 8021q

step="enabling IPv4 forwarding"
echo 1 > /proc/sys/net/ipv4/ip_forward

# --- Section 3: NAT -----------------------------------------------------

# Rules live in dedicated chains rather than directly in POSTROUTING and
# FORWARD. Three practical reasons: the chain can be flushed and rebuilt
# in one step, which makes re-running idempotent by construction rather
# than by check-then-add bookkeeping; `iptables -S DRAKVUF_ISOLATION`
# shows the pipeline's entire containment posture as a unit, which is the
# assertion DRAFT-013 needs; and undoing everything this script did is one
# flush rather than a hunt through chains other tools also write to.
NAT_CHAIN=DRAKVUF_NAT

step="rebuilding $NAT_CHAIN"

# `|| true` is correct here rather than lazy: "chain already exists" is
# success for our purposes, and it is the normal case on every re-run.
iptables -t nat -N "$NAT_CHAIN" 2>/dev/null || true

# The idempotence mechanism. Emptying and rebuilding converges; the
# previous script appended a fresh MASQUERADE to POSTROUTING on every
# launch and never removed one.
iptables -t nat -F "$NAT_CHAIN"

# The jump cannot be flush-and-rebuilt -- it lives in a chain other tools
# also own -- so it is tested for and added only when absent.
iptables -t nat -C POSTROUTING -j "$NAT_CHAIN" 2>/dev/null ||
    iptables -t nat -A POSTROUTING -j "$NAT_CHAIN"

# **This chain is now deliberately EMPTY, and that is the change.**
#
# It used to hold one line:
#
#     iptables -t nat -A "$NAT_CHAIN" -o "$UPLINK_BRIDGE" -j MASQUERADE
#
# which gave every clone on every VLAN outbound Internet access through the
# host's uplink, unconditionally, from the moment this script ran. That was
# the lab's deliberate default rather than an oversight -- but the uplink is
# a residential line, and the decision to use it was never made per sample
# because there was nowhere to make it.
#
# Source NAT is now per-VLAN and lives in DRAKVUF_EGRESS_NAT, installed by
# sandboxd when a clone launches with a mode that needs it and removed when
# the clone is destroyed. A VLAN with no rule there is not NATted anywhere,
# which is half of what `offline` means; section 6 is the other half.
#
# The chain and its jump stay because the alternative -- adding both at
# clone-launch time -- would put a POSTROUTING edit on the hot path of every
# analysis, where this script's one-time cost is free.

# --- Section 3a: the chains sandboxd fills, per VLAN, per job -----------
#
# DRAFT-057. Created here so they exist and are jumped to before any clone
# runs; populated by sandboxd/egress.py at launch and emptied at teardown.
#
# **Created, never flushed.** Every other chain in this file is flushed and
# rebuilt, which is what makes re-running idempotent. Doing that here would
# reach across an ownership boundary and cut the network of every clone
# currently under analysis -- and re-running this script while clones are
# live is normal: sandboxd calls it at every daemon start.
#
# `-N` on an existing chain is an error, so the `|| true` is what makes
# "already there" the success it is. Nothing else in this section is
# destructive, so a re-run converges by doing nothing.
EGRESS_CHAIN=DRAKVUF_EGRESS
EGRESS_NAT_CHAIN=DRAKVUF_EGRESS_NAT
EGRESS_PRE_CHAIN=DRAKVUF_EGRESS_PRE
EGRESS_IN_CHAIN=DRAKVUF_EGRESS_IN

step="creating the per-VLAN egress chains"

iptables -N "$EGRESS_CHAIN" 2>/dev/null || true

# The INPUT half, and it exists because of how the redirect modes work.
#
# `tor` and `simulated` do not FORWARD a clone's traffic anywhere. They rewrite
# its destination to the clone's own gateway (see EGRESS_PRE below), which
# makes the packet locally destined -- so it is delivered to INPUT and never
# reaches FORWARD or DRAKVUF_ISOLATION at all. Section 7's blanket
# "drop everything from a clone to Dom0" would then discard it.
#
# This chain is where sandboxd punches the one hole that mode needs: the
# listener's port, on one VLAN, for as long as one clone is running. It is
# jumped to from DRAKVUF_INPUT before the ESTABLISHED accept and the blanket
# drop -- see section 7.
iptables -N "$EGRESS_IN_CHAIN" 2>/dev/null || true

iptables -t nat -N "$EGRESS_NAT_CHAIN" 2>/dev/null || true
iptables -t nat -C POSTROUTING -j "$EGRESS_NAT_CHAIN" 2>/dev/null ||
    iptables -t nat -A POSTROUTING -j "$EGRESS_NAT_CHAIN"

# PREROUTING, not POSTROUTING: `tor` and `simulated` work by REDIRECTing a
# clone's packets to a listener on Dom0, and a REDIRECT rewrites the
# destination before the routing decision. That is also why those two modes
# need no change inside the guest -- the clone keeps its configured resolver
# and its real destination address, and the rewrite happens underneath it.
#
# The jump from FORWARD is NOT what carries redirected traffic: once the
# destination is rewritten to a local address the packet is delivered to
# INPUT instead, where DRAKVUF_INPUT decides. See section 7.
iptables -t nat -N "$EGRESS_PRE_CHAIN" 2>/dev/null || true
iptables -t nat -C PREROUTING -j "$EGRESS_PRE_CHAIN" 2>/dev/null ||
    iptables -t nat -A PREROUTING -j "$EGRESS_PRE_CHAIN"

# --- Section 4: how the isolation chains are replaced -------------------
#
# DRAKVUF_ISOLATION and DRAKVUF_INPUT are what stands between a clone and the
# LAN, Dom0 and the other clones, and a clone can be running while this script
# is: an operator's re-run, or a daemon that starts after one that died. Until
# 2026-12-29 each was flushed and refilled with a command per rule, and what a
# clone sent in between met the policy, ACCEPT: DRAKVUF_INPUT was without its
# final DROP for some 25 commands, and a connection opened then was let through
# afterwards as ESTABLISHED.
#
# So sections 6 and 7 only collect their rules, with `rule`, and the end of
# section 7 hands both chains to the kernel in one iptables-restore. It takes
# effect as a whole or, when a line is refused, not at all.
filter_rules=""

# rule CHAIN MATCH... -j TARGET. No argument may hold a space or a quote.
rule() {
    filter_rules="$filter_rules-A $*
"
}

step="bringing $ANALYSIS_BRIDGE up"
ip link set "$ANALYSIS_BRIDGE" up

# --- Section 5: per-clone VLAN sub-interfaces ---------------------------

# A `while` loop rather than `for i in \`seq 1 $1\``: it drops the backtick
# (SC2006's only site in the repository), the unquoted expansion, and the
# dependency on `seq`. `$((i + 1))` is POSIX.
i=1
while [ "$i" -le "$CLONES" ]; do
    vlan_if="$ANALYSIS_BRIDGE.$i"

    # `ip link add link ... type vlan` replaces the deprecated `vconfig
    # add`, which is unmaintained and absent from current distributions.
    #
    # Guarded because these interfaces persist until reboot, so finding one
    # already present is the normal case on a re-run rather than an error.
    step="creating $vlan_if"
    ip link show "$vlan_if" >/dev/null 2>&1 ||
        ip link add link "$ANALYSIS_BRIDGE" name "$vlan_if" type vlan id "$i"

    # Same reasoning, and here the guard is required rather than tidy:
    # `ip addr add` on an existing address exits non-zero, which under
    # `set -e` would now abort the whole script on a normal re-run.
    #
    # The spaces around the pattern and the escaped dots stop
    # 172.16.1.1/24 matching inside 172.16.11.1/24. The dots are escaped
    # by substitution rather than written out, because SUBNET_PREFIX is
    # configurable as of DRAFT-028b and an unescaped `.` in a grep pattern
    # is a wildcard -- which would make the guard match addresses that are
    # not this one and skip an `ip addr add` that was needed.
    step="addressing $vlan_if"
    vlan_addr="$SUBNET_PREFIX.$i.1/24"
    vlan_addr_re="$(printf '%s' "$vlan_addr" | sed 's/\./\\./g')"
    ip addr show dev "$vlan_if" | grep -q " $vlan_addr_re " ||
        ip addr add "$vlan_addr" dev "$vlan_if"

    step="bringing $vlan_if up"
    ip link set "$vlan_if" up

    i=$((i + 1))
done

# --- Section 6: what a clone may reach through Dom0 ---------------------

# `xenbr1.+` is an iptables interface wildcard, not a regex: `+` means
# "zero or more characters", so this matches xenbr1.1, xenbr1.2 and so on
# but not the bridge xenbr1 itself -- which is correct, since clones attach
# to the sub-interfaces. Matching the wildcard once keeps this chain a
# fixed nine rules whatever MAX_CLONES is; the per-VLAN form would be nine
# rules per slot, or 1152 at the documented maximum of 128.
#
# The trade-off, recorded because DRAFT-013 may want it back: per-VLAN
# rules would give per-VLAN packet counters, showing WHICH clone attempted
# a blocked connection. The wildcard form gives one counter for all.

# Deny clone-to-clone traffic, stated as what it is.
#
# This rule NET-01 was about -- it was written `-o !xenbr0`, the negation
# form deprecated in iptables 1.4.3 (2008), which current versions parse as
# an interface literally named "!xenbr0". Combined with the absent
# exit-status check, a rejected rule left NO inter-clone isolation and
# reported nothing.
#
# **Rewritten 2026-08-31 (DRAFT-057), and this is a semantic change.** It
# read `! -o $UPLINK_BRIDGE -j DROP`: "leaving by anything other than the
# uplink? drop". That was correct only while the uplink was the single way
# out. With `routed` sending a clone's traffic through a tunnel interface,
# the old form drops exactly the traffic the mode exists to permit -- and
# the symptom would be a configured clone with no network, which reads as a
# sample that chose not to talk.
#
# The new form says the thing the old one was approximating: traffic from an
# analysis VLAN to an analysis VLAN is denied. Nothing is lost, because the
# guarantee never depended on this rule alone:
#
#   * clone-to-clone is ALSO denied by destination, by the 172.16.0.0/12
#     rule below -- two independent mechanisms, as before;
#   * egress by an interface nobody authorised is denied by the chain being
#     TERMINAL. The final `-i $ANALYSIS_BRIDGE.+ -j DROP` catches anything
#     no rule accepted, so permission comes only from DRAKVUF_EGRESS.
#
# So the chain moves from "deny one named exception" to "deny by default and
# accept what was asked for", which is the same posture reached from the
# safer direction.
rule "$ISOLATION_CHAIN" -i "$ANALYSIS_BRIDGE.+" -o "$ANALYSIS_BRIDGE.+" -j DROP

# Deny the private address space. NAT alone reaches the LAN as readily as
# the Internet, because both sit behind the uplink -- so without these a
# sample could reach every host on the lab network, the router's admin
# interface included.
#
# This costs no Internet access: a clone's default route points at its own
# gateway on the analysis VLAN, and Dom0 resolves the next hop from its own
# routing table, so the clone never addresses the LAN gateway itself.
#
# 172.16.0.0/12 covers the analysis subnets too, so clone-to-clone is
# blocked by destination as well as by interface -- two independent
# mechanisms rather than one. 169.254.0.0/16 includes 169.254.169.254, the
# cloud metadata address malware routinely probes.
#
# The second line of ranges is not the Internet either (2026-12-29): the
# provider's side of a residential line (100.64.0.0/10, carrier-grade NAT),
# protocol assignments, benchmark networks, and the reserved top. And whatever
# network the uplink itself is in, which is not private everywhere: read when
# this runs, so an address that xenbr0 gets later is not covered.
#
# These must precede the ACCEPT below. A LAN destination leaves via
# the uplink like any other, so an `-o xenbr0 -j ACCEPT` placed above them
# would accept exactly the traffic they exist to block.
uplink_nets=$(ip -o -4 addr show dev "$UPLINK_BRIDGE" | awk '{ print $4 }')
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 \
    100.64.0.0/10 192.0.0.0/24 198.18.0.0/15 240.0.0.0/4 $uplink_nets; do
    rule "$ISOLATION_CHAIN" -i "$ANALYSIS_BRIDGE.+" -d "$net" -j DROP
done

# The four rules below make the chain terminal (DRAFT-029). Until 2026-08-12
# it ended here, and clone egress was permitted by INHERITANCE: the packet
# fell through to FORWARD's policy, which is ACCEPT on this host. Nothing in
# automation/ set that, asserted it, or would have noticed it change --
# anything flipping it to DROP would have killed every clone's network
# silently, and the only symptom would be analyses that observed nothing.
#
# What is DELIBERATE here is stating the posture, not changing it. The
# permit below is the same unrestricted egress the lab has always had; see
# DRAKVUF_NAT above and roadmap risk #13 for why that is a live question.

# The intended egress -- now a QUESTION asked per VLAN rather than a
# blanket answer.
#
# This was `-i $ANALYSIS_BRIDGE.+ -o $UPLINK_BRIDGE -j ACCEPT`: every clone,
# every VLAN, out the uplink, always. It is replaced by a jump to the chain
# sandboxd fills per job, so a clone reaches the Internet only if a rule was
# installed naming ITS vlan and the exit interface its mode chose.
#
# Position is unchanged and still load-bearing: BELOW the drops of RFC1918,
# link-local and the like. A LAN destination leaves via the uplink like any other,
# so a per-VLAN ACCEPT placed above them would accept exactly the traffic
# they exist to block -- and that is now a rule written by another program,
# which makes the ordering a guarantee this script owes it.
#
# An empty DRAKVUF_EGRESS returns here and falls through to the terminal
# DROP below. **That is `offline`, and it is the default by construction
# rather than by configuration** -- there is no rule that expresses it, so
# there is none to get wrong.
rule "$ISOLATION_CHAIN" -i "$ANALYSIS_BRIDGE.+" -j "$EGRESS_CHAIN"

# The return path. Without it, egress still depends on FORWARD's policy,
# because every rule above matches on the INPUT interface only and a reply
# arrives on the uplink.
rule "$ISOLATION_CHAIN" -o "$ANALYSIS_BRIDGE.+" \
    -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Nothing may OPEN a connection to a clone. No DNAT exists that would let
# the Internet reach one today, so this denies a path rather than closing an
# open one -- but it is what stops the previous rule being the only thing
# standing between an inbound packet and the policy.
rule "$ISOLATION_CHAIN" -o "$ANALYSIS_BRIDGE.+" -j DROP

# Catch-all for clone-originated traffic. Redundant today -- the chain's
# first rule drops everything from a VLAN not leaving via the uplink, and
# the ACCEPT above takes what does -- so it fires only if one of those is
# ever narrowed. That is the point: terminality is a property of the chain,
# not a conclusion a reader has to re-derive from the rules above it.
rule "$ISOLATION_CHAIN" -i "$ANALYSIS_BRIDGE.+" -j DROP

# Traffic touching no analysis VLAN matches nothing here and RETURNs to
# FORWARD untouched -- Dom0's other forwarding paths, if any, are not this
# script's to govern. That is the whole reason this is a terminal CHAIN and
# not a `-P FORWARD DROP`, which would apply to all of them.

# --- Section 7: what a clone may reach ON Dom0 --------------------------

# Closes NET-02. FORWARD covers traffic passing THROUGH Dom0; traffic
# addressed TO Dom0 -- including each clone's own gateway at
# 172.16.<vlan>.1 -- traverses INPUT instead, where no policy has ever been
# set anywhere in automation/. A clone could reach every service listening
# on every Dom0 address.
#
# Blocking it costs the pipeline nothing, checked case by case: ARP is L2
# and unfiltered by iptables, addresses are static so no DHCP is needed,
# the resolver is 1.1.1.1 and therefore forwarded rather than local, and
# both sample delivery and tracing are VMI operations with no network path
# at all -- issue #4 removed the last one when it replaced Apache/HTTP
# delivery with `injector -m writefile`.
#
# Scope note: this is DRAFT-029's territory, moved into DRAFT-028
# deliberately at the maintainer's request rather than by accident.

# The transparent-proxy listeners must not be reachable from the uplink.
#
# Every VLAN has a tor of its own, and each binds its TransPort and DNSPort on
# 0.0.0.0: a REDIRECT rewrites the destination to the INCOMING interface's
# address, which this script gives the VLAN, and a tor that is started before
# it could not bind that one (automation/drakvuf-tor@.service).
#
# The cost of that choice is that the ports are also listening on xenbr0, so
# these rules are what stop the lab becoming an open proxy for anyone who
# can reach the host. They come FIRST in the chain, above everything about
# analysis VLANs, because their correctness must not depend on any rule below.
#
# The two ranges are TOR_TRANS_BASE and TOR_DNS_BASE of sandboxd/config.py plus
# every VLAN there can be, whatever the clone count is. 9040 and 9053 were the
# ports of the one tor for all clones until 2026-12-25. Nothing uses them any
# more, and a Dom0 where that tor still runs must not open it to the LAN.
#
# Stated as a DROP on every interface that is not an analysis VLAN, rather
# than an ACCEPT on the VLANs: this rule stays right even if a future mode
# adds another way for clone traffic to reach a local listener. Until
# 2026-11-04 it dropped on the uplink bridge alone, so any interface added
# later -- a WireGuard tunnel, a second NIC -- reached an open resolver, an
# SMTP sink and an FTP/TFTP server running as root (review L-2).
#
# Loopback is let through first: FakeNet's proxy listener hands each
# connection to the protocol listener over 127.0.0.1, and that is the only
# way the ports below 38926 are meant to be reached. RETURN, not ACCEPT: the
# host's own INPUT rules still apply to it, as they did when no rule here
# matched lo.
rule "$INPUT_CHAIN" -i lo -j RETURN
for tor_port in 19001:19254 19501:19754 9040 9053; do
    rule "$INPUT_CHAIN" ! -i "$ANALYSIS_BRIDGE.+" -p tcp --dport "$tor_port" -j DROP
    rule "$INPUT_CHAIN" ! -i "$ANALYSIS_BRIDGE.+" -p udp --dport "$tor_port" -j DROP
done

# FakeNet-NG's listeners, for exactly the reason above and with more ports to
# get wrong. It binds 0.0.0.0 and cannot be told not to: FakeNet overwrites
# every listener's address with one process-wide value, and under
# `DivertTraffic: No` the setting that would restrict it to an interface is
# never read. So a `simulated` responder that exists to answer clones is also
# answering the house LAN, and the DNS listener in particular is an open
# resolver until these rules land.
#
# Only 5300 and 38926 are reached by a clone; the rest are reached through the
# proxy, from localhost. They are dropped anyway because what matters is what
# is BOUND, not what we route to it.
#
# 5300, not 53: a clone still SENDS to 53 and the redirect rewrites it. 53 is
# absent from this list because nothing binds it -- systemd-resolved holds it,
# which is why FakeNet's DNS listener moved.
#
# **These lists must track automation/fakenet.ini.** Enabling a listener there
# without adding its port here exposes it, silently and only off the VLANs --
# every in-lab test would still pass. sandboxd/tests/test_egress.py parses both
# files and fails when they disagree.
#
# 60000:60010 is pyftpdlib's passive-data range: bound on demand during an FTP
# transfer rather than at startup, so it never appears in `ss` at launch and is
# the one an operator checking by hand would miss.
for fakenet_tcp in 21 25 80 110 1337 6667 38926 60000:60010; do
    rule "$INPUT_CHAIN" ! -i "$ANALYSIS_BRIDGE.+" -p tcp --dport "$fakenet_tcp" -j DROP
done
for fakenet_udp in 69 1337 5300 38926; do
    rule "$INPUT_CHAIN" ! -i "$ANALYSIS_BRIDGE.+" -p udp --dport "$fakenet_udp" -j DROP
done

# The per-VLAN exceptions for the redirect modes. Empty unless a clone is
# running in `tor` or `simulated`, and emptied again when it stops -- so the
# hole exists only for the VLAN that needs it and only while it needs it.
#
# BEFORE the ESTABLISHED accept below (2026-12-29): the VLAN's chain starts with
# what its clone may send per second, and that has to see every packet. After
# the accept it saw the first one of each connection.
#
# Created in section 3a and NEVER flushed here, for the reason given there:
# this script re-runs while clones are live.
rule "$INPUT_CHAIN" -i "$ANALYSIS_BRIDGE.+" -j "$EGRESS_IN_CHAIN"

# Replies to traffic Dom0 itself started. Without this, an operator
# pinging or curling a clone from Dom0 gets nothing back -- the reply
# arrives on INPUT and is dropped. Clone-initiated connections remain
# blocked; only what Dom0 opened is allowed back. A VLAN in `tor` or
# `simulated` has the same accept in its own chain.
rule "$INPUT_CHAIN" -i "$ANALYSIS_BRIDGE.+" \
    -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Everything else from a clone to any Dom0 address, all protocols, all
# ports. The gateway is deliberately not pingable from inside the guest.
#
# One behaviour to watch after deployment: a guest that probes its gateway
# to decide whether the network is up may conclude it is down. Android's
# first boot after this lands is the case to check.
rule "$INPUT_CHAIN" -i "$ANALYSIS_BRIDGE.+" -j DROP

step="replacing $ISOLATION_CHAIN and $INPUT_CHAIN"

# --noflush: every chain that is not named with a `:` line stays as it is, the
# per-VLAN ones of running jobs and other tools' among them. The two that are
# named are emptied and filled in the same transaction.
printf '*filter\n:%s - [0:0]\n:%s - [0:0]\n%sCOMMIT\n' \
    "$ISOLATION_CHAIN" "$INPUT_CHAIN" "$filter_rules" |
    iptables-restore -w 5 --noflush

# Inserted at the HEAD of FORWARD and INPUT, not appended: a DROP appended
# below a broader ACCEPT never fires.
#
# Position is asserted only when the jump is absent. If another tool later
# inserts above us we leave it alone -- relocating a rule someone else
# placed is a policy decision, not provisioning. This is the one thing
# re-running does NOT converge, and it is deliberate.
iptables -C FORWARD -j "$ISOLATION_CHAIN" 2>/dev/null ||
    iptables -I FORWARD 1 -j "$ISOLATION_CHAIN"
iptables -C INPUT -j "$INPUT_CHAIN" 2>/dev/null ||
    iptables -I INPUT 1 -j "$INPUT_CHAIN"

# A clone speaks for an address of its own VLAN only (2026-12-24). The two
# rules between clones are in FORWARD, and Dom0 answers on INPUT and OUTPUT:
# a packet with another VLAN's source made tor and FakeNet send their answer
# to that VLAN's clone, an offline one included, and into its report. raw
# comes before connection tracking, so it leaves no trace there either.
# DHCP's 0.0.0.0 passes: rpfilter lets it through to the broadcast address.
iptables -t raw -C PREROUTING -i "$ANALYSIS_BRIDGE.+" -m rpfilter --invert -j DROP 2>/dev/null ||
    iptables -t raw -A PREROUTING -i "$ANALYSIS_BRIDGE.+" -m rpfilter --invert -j DROP

# --- Section 8: IPv6 ----------------------------------------------------

# Everything above is iptables, and iptables is IPv4 only. Without this
# section the whole posture is bypassable over IPv6, and not theoretically:
# Dom0's own VLAN gateway interface carries an IPv6 link-local address
# (`ip -br addr show` reports xenbr1.<n> with both 172.16.<n>.1/24 and an
# fe80::/64), so a sample that re-enables IPv6 on its interface -- an
# `ip link set eth0 down; ip link set eth0 up` is enough to regenerate a
# link-local -- can reach Dom0 over v6 with nothing filtering it.
#
# Measured on the analysis clone 2026-08-11: IPv6 was unreachable only
# because the preconfig step's `ip addr flush dev eth0` had wiped the
# link-local, leaving `::1 dev lo` as the sole route. That is an accident
# of the configuration order, not a control. Still an accident: sandboxd
# issues the same flush (sandboxd/guests.py:424), so the accident survived
# the port and this section is still the only thing making it a control.
#
# Blanket DROP rather than a mirror of the IPv4 rules. The guests have no
# IPv6 uplink to preserve, and the v6 equivalents of the RFC1918 blocks
# (fc00::/7, fe80::/10, 2000::/3) would add up to "everything" anyway. No
# ESTABLISHED,RELATED exception either: unlike IPv4, nothing needs to reach
# a clone from Dom0 over v6, and a rule that accepts nothing cannot be
# reasoned around later.

step="checking IPv6 filtering is available"

if command -v ip6tables >/dev/null 2>&1 && ip6tables -S >/dev/null 2>&1; then
    ISOLATION_CHAIN6="${ISOLATION_CHAIN}6"
    INPUT_CHAIN6="${INPUT_CHAIN}6"

    # Both directions in FORWARD, for the same reason the IPv4 chain ends in a
    # pair: matching the input interface alone leaves anything addressed TO a
    # clone falling through to FORWARD's policy, which is ACCEPT here too. And
    # FORWARD alone would miss the actual hole -- the link-local path to Dom0
    # itself traverses INPUT. One transaction, as in section 7.
    step="replacing $ISOLATION_CHAIN6 and $INPUT_CHAIN6"
    printf '*filter\n:%s - [0:0]\n:%s - [0:0]\n%sCOMMIT\n' \
        "$ISOLATION_CHAIN6" "$INPUT_CHAIN6" \
        "-A $ISOLATION_CHAIN6 -i $ANALYSIS_BRIDGE.+ -j DROP
-A $ISOLATION_CHAIN6 -o $ANALYSIS_BRIDGE.+ -j DROP
-A $INPUT_CHAIN6 -i $ANALYSIS_BRIDGE.+ -j DROP
" |
        ip6tables-restore -w 5 --noflush
    ip6tables -C FORWARD -j "$ISOLATION_CHAIN6" 2>/dev/null ||
        ip6tables -I FORWARD 1 -j "$ISOLATION_CHAIN6"
    ip6tables -C INPUT -j "$INPUT_CHAIN6" 2>/dev/null ||
        ip6tables -I INPUT 1 -j "$INPUT_CHAIN6"

elif [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" = "1" ]; then
    # Nothing to filter. Warn rather than fail: this host was never
    # exposed, so aborting would create an outage without closing a gap.
    echo "network-setup.sh: ip6tables unavailable, but IPv6 is disabled kernel-wide -- no v6 filtering needed" >&2

else
    # Silently having no IPv6 filtering is the exact defect this section
    # exists to fix, so this is fatal rather than a warning. Both remedies
    # are named so the message is actionable.
    fail "ip6tables is unavailable and IPv6 is not disabled kernel-wide.
Clones would have unfiltered IPv6 access to Dom0 over link-local.
Install iptables' IPv6 support, or disable IPv6 with
  sysctl -w net.ipv6.conf.all.disable_ipv6=1"
fi

# --- Section 9: the host-wide default egress mode -----------------------
#
# For a manual operator run only. sandboxd passes no second argument and
# installs its own per-VLAN rules instead, so this section is a no-op under
# the orchestrator -- which is every automated run, since the shell launcher
# that used to pass `direct` was deleted 2026-09-15.

if [ "$EGRESS_DEFAULT" = direct ]; then
    step="installing the legacy wildcard direct egress"

    # The pre-2026-08-31 behaviour, restored deliberately and only when
    # asked for: every VLAN, out the uplink, NATted. This is the residential
    # line, and it is what the evidenced Ubuntu pipeline was measured on --
    # which is the entire reason it is still reachable. It is opt-in per
    # invocation -- an operator passing `direct` here by hand -- and the web
    # UI can never select it.
    #
    # Written as a wildcard rather than a loop over VLANs to keep it one
    # rule whatever MAX_CLONES is, matching the rest of this chain -- and to
    # make it obvious in `iptables -S DRAKVUF_EGRESS` that this is the blunt
    # legacy rule rather than a per-job one, which names a single VLAN.
    #
    # `-C` first: this chain is never flushed here, so a re-run would
    # otherwise append a duplicate on every launch -- the exact defect
    # DRAFT-028 removed from POSTROUTING.
    iptables -C "$EGRESS_CHAIN" -i "$ANALYSIS_BRIDGE.+" -o "$UPLINK_BRIDGE" \
        -j ACCEPT 2>/dev/null ||
        iptables -A "$EGRESS_CHAIN" -i "$ANALYSIS_BRIDGE.+" -o "$UPLINK_BRIDGE" \
            -j ACCEPT

    iptables -t nat -C "$EGRESS_NAT_CHAIN" -o "$UPLINK_BRIDGE" -j MASQUERADE \
        2>/dev/null ||
        iptables -t nat -A "$EGRESS_NAT_CHAIN" -o "$UPLINK_BRIDGE" -j MASQUERADE

    echo "network-setup.sh: WARNING -- egress mode 'direct': every clone NATs" >&2
    echo "  out $UPLINK_BRIDGE with no per-job control. On a residential line" >&2
    echo "  this is the posture DRAFT-057 exists to replace." >&2
else
    step="removing any legacy wildcard direct egress"

    # **The counterpart to the branch above, and it is what makes `direct`
    # actually mean "this invocation".**
    #
    # Without this the grant was permanent. These two chains are never
    # flushed here (section 3a), `argv_revoke` in sandboxd/egress.py deletes
    # only per-VLAN specs -- `-i xenbr1.<n> -j DRAKVUF_EGRESS_V<n>` -- which
    # cannot match a wildcard, and sandboxd invokes this script with no second
    # argument, so it took this branch and did nothing. One
    # `direct` run therefore left both rules
    # standing for the rest of the host's uptime, and every later job --
    # including one submitted, recorded and REPORTED as `offline` -- NATted
    # out the uplink through them. `offline` installs no rules at all, so
    # there was nothing to notice the leftovers.
    #
    # **Deleted by exact spec, never with `-F`.** A flush would take the
    # per-VLAN jumps with it and cut the network of every clone currently
    # under analysis, mid-trace -- the ownership rule in section 3a, and the
    # reason that rule exists. One spec is removed; nothing else is touched.
    #
    # `while` rather than a single `-D` because `-D` removes one match at a
    # time. The `-C` guard above means at most one copy should exist, but a
    # host that ran a version without that guard can hold several, and the
    # loop is what converges rather than leaving one behind on each run.
    while iptables -D "$EGRESS_CHAIN" -i "$ANALYSIS_BRIDGE.+" \
        -o "$UPLINK_BRIDGE" -j ACCEPT 2>/dev/null; do :; done

    while iptables -t nat -D "$EGRESS_NAT_CHAIN" -o "$UPLINK_BRIDGE" \
        -j MASQUERADE 2>/dev/null; do :; done
fi

step=""
echo "network-setup.sh: provisioned $CLONES VLAN sub-interface(s) on $ANALYSIS_BRIDGE"

if [ "$EGRESS_DEFAULT" = offline ]; then
    # **Read from the chain, not assumed.** This announcement used to be
    # unconditional, which made it the loudest false statement in the file:
    # on a host still carrying the legacy wildcard it printed "clones have NO
    # route out" while every clone had full NAT egress. An announcement about
    # containment that does not look at the containment is worth less than
    # none, because it is believed.
    #
    # Everything legitimate in this chain is either the chain declaration or
    # a per-VLAN jump sandboxd installed for a live clone. Anything else is a
    # blanket permit -- by definition, since a per-job rule names its VLAN --
    # and is reported rather than summarised away.
    egress_stray=$(iptables -S "$EGRESS_CHAIN" 2>/dev/null |
        grep -v -e "^-N $EGRESS_CHAIN\$" \
                -e "-j ${EGRESS_CHAIN}_V[0-9][0-9]*\$" || true)

    if [ -n "$egress_stray" ]; then
        echo "network-setup.sh: WARNING -- $EGRESS_CHAIN still holds rules that" >&2
        echo "  name no VLAN, so they apply to EVERY clone regardless of the" >&2
        echo "  mode its job asked for:" >&2
        echo "$egress_stray" | sed 's/^/    /' >&2
        echo "  A job recorded as 'offline' will reach the network through" >&2
        echo "  these. Remove them before running anything you care about." >&2
    else
        # A clone with no route out produces an analysis that looks complete
        # and observed nothing, and that is indistinguishable from a sample
        # that decided not to talk. Under sandboxd this is the correct and
        # expected state -- it installs egress per job -- so the wording says
        # which case the reader is in rather than implying something is broken.
        echo "network-setup.sh: no per-VLAN egress installed -- clones have NO route"
        echo "  out until an egress mode is applied. Expected under sandboxd, which"
        echo "  installs one per job. If you are running this by hand without"
        echo "  sandboxd, pass 'direct' as the second argument or clones will"
        echo "  observe nothing."
    fi
fi
