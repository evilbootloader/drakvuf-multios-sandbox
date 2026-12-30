#!/bin/sh
# The tors' ports, closed to every interface but the clones' and the loopback, before a tor opens them.
#
# `make sandboxd` installs this as /etc/tor/drakvuf-ports.sh, and drakvuf-tor@.service runs it as root before each start.
#
# Each tor listens on 0.0.0.0 (drakvuf-tor@.service says why), and what keeps the LAN from it was network-setup.sh alone,
# which only sandboxd runs. A tor that something else started first, `make sandboxd` to see that it starts or an operator,
# was an open proxy until the daemon had run once. So whoever starts one brings the rules along. The same rules are in
# network-setup.sh's DRAKVUF_INPUT, for all responders at once. FakeNet has IPAddressDeny= in its unit instead, which a tor
# cannot have: it talks to relays anywhere.
#
# Run again beside a running job it changes nothing: the chain is its own, it is replaced in one step by the same rules, and
# a clone's packet passes through it untouched. If it fails, the tor does not start, and sandboxd gives no job that exit.
#
# POSIX sh (dash). The numbers are TOR_TRANS_BASE and TOR_DNS_BASE of sandboxd/config.py plus every VLAN there can be, and
# xenbr1 is ANALYSIS_BRIDGE of platform.env, which is not beside this file where it is installed:
# sandboxd/tests/test_tor_ports.py compares them.
set -eu

CHAIN=DRAKVUF_TOR_PORTS

# --noflush: every chain that is not named here stays as it is
{
    echo '*filter'
    echo ":$CHAIN - [0:0]"
    echo "-A $CHAIN -i lo -j RETURN"
    echo "-A $CHAIN -i xenbr1.+ -j RETURN"
    for ports in 19001:19254 19501:19754; do
        echo "-A $CHAIN -p tcp --dport $ports -j DROP"
        echo "-A $CHAIN -p udp --dport $ports -j DROP"
    done
    echo COMMIT
} | iptables-restore -w 5 --noflush

iptables -w 5 -C INPUT -j "$CHAIN" 2>/dev/null ||
    iptables -w 5 -I INPUT 1 -j "$CHAIN"
