"""Second names of one thing: the other ioctl for a file's attributes, a watchdog's name as a C compiler leaves it, all blocks of a
hypervisor's CPUID leaves."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import NR, O_WRONLY, Guest, files_of, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree, matched

pytestmark = needs_tree
NR.update({"ioctl": 16})
IMMUTABLE, WATCHDOG, CPUID = "linux_immutable_attribute", "linux_watchdog_tampering", "linux_antivm_cpuid"
FSSETXATTR, SETFLAGS, FSGETXATTR = 0x401C5820, 0x40086602, 0x801C581F


@pytest.mark.parametrize("request_, fires", ((FSSETXATTR, True), (SETFLAGS, True), (FSGETXATTR, False)), ids=("fssetxattr", "setflags", "read"))
def test_a_file_made_immutable_by_either_call(tmp_path, request_, fires):
    g = Guest()
    fd = g.openat("/etc/cron.d/x", 0)
    g.by_fd("ioctl", fd, request=request_)
    assert files_of(g.report(tmp_path), IMMUTABLE) == (["/etc/cron.d/x"] if fires else None)


@pytest.mark.parametrize("name", ("/dev/FTWDT101 watchdog", "/dev/FTWDT101\\ watchdog", "/dev/FTWDT101_watchdog", "/dev/watchdog0"))
def test_the_watchdogs_a_bot_looks_for(tmp_path, name):
    """Mirai's source has "/dev/FTWDT101\\ watchdog", from which a compiler takes the backslash."""
    g = Guest()
    g.openat(name, O_WRONLY)
    assert WATCHDOG in matched(g.report(tmp_path))


def cpuid(g, leaf):
    g.uid += 1
    g._record("cpuidmon", g.pid, None, VCPU=1, CR3=4602511360, Leaf=hex(leaf), Subleaf="0x0", RAX="0x0", RBX="0x0", RCX="0x0", RDX="0x0")


@pytest.mark.parametrize("leaf, fires", ((0x40000000, True), (0x40000100, True), (0x4000FF00, True), (0x40010000, True), (0x1, False),
                                         (0x80000000, False), (0x40020000, False)), ids=hex)
def test_a_hypervisors_leaves_in_every_block(tmp_path, leaf, fires):
    """Its own begin at 0x40000100 where those of Hyper-V are the first; who looks for them goes on in steps of 0x100 to 0x40010000."""
    g = Guest()
    cpuid(g, leaf)
    assert (CPUID in matched(g.report(tmp_path))) is fires
