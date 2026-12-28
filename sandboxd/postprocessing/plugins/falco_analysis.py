"""What a guest gives Falco's rules: the sources its trace can feed, its user
names, and its one local network. `Falco` (cape_plugin/modules.py) runs the
rules over the trace.

**A guest is a row in FALCO_PROFILES, not a branch.** Windows has none:
Falco's rules are written against Linux syscalls.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from ...egress import vlan_subnet
from ...guests import TargetOs
from ..falco import linux as falco_linux
from ..falco.rules import RuleSet


@dataclass(frozen=True)
class FalcoProfile:
    # Rule sources this guest's trace can feed: `syscall` from procmon,
    # syscalls, sysret and filetracer; `libmon` from libmon's calls.
    sources: Tuple[str, ...]
    users: Dict[int, str]


FALCO_PROFILES: Dict[TargetOs, FalcoProfile] = {
    # uid 1000 is the golden image's desktop account: `UserId` 1000 with
    # `PWD=/home/user` throughout the 2026-10-23 benchmark trace.
    TargetOs.UBUNTU: FalcoProfile(("syscall", "libmon"),
                                  {**falco_linux.DEBIAN_BASE_USERS, 1000: "user"}),
    # libmon has no Android path yet (`_ANDROID_PLUGINS` in guests.py).
    TargetOs.ANDROID: FalcoProfile(("syscall",), {0: "root"}),
}


def _lab_network_overrides(ruleset: RuleSet, vlan: Optional[int]) -> None:
    """Make the clone's own /24 the only private network that is local.

    The vendored rules treat all of RFC 1918 as local (`rfc_1918_addresses`).
    A clone has exactly one network of its own, and egress denies the rest of
    the analysis range (network-setup.sh), so a sample reaching for any other
    private address is reaching outside -- which is what `outbound` and
    `network_local_subnet` exist to notice.
    """
    if vlan is None:
        return
    subnet = vlan_subnet(vlan)
    ruleset._apply({"list": "sandbox_lab_network", "items": [f'"{subnet}"']}, "sandboxd")
    ruleset._apply({"list": "rfc_1918_addresses", "items": ["sandbox_lab_network"],
                    "override": {"items": "replace"}}, "sandboxd")
