"""linux_container_escape: the first process's root written below, or gone into."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import NR, Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import matched, needs_tree

pytestmark = needs_tree
NR.update({"chroot": 161, "stat": 4})
ESCAPE = "linux_container_escape"


@pytest.mark.parametrize("steps", (
    lambda g: g.openat("/proc/1/root/etc/cron.d/x"), lambda g: g.openat("/proc/1/./root//etc/cron.d/x"),
    lambda g: g.openat("/proc/self/root/proc/1/root/etc/cron.d/x"), lambda g: g.one("chroot", "/proc/1/root"),
    lambda g: g.one("chdir", "/proc/1/root"), lambda g: g.one("chroot", "/proc/1/cwd/"),
    lambda g: (g.chdir("/proc/1"), g.one("chroot", "root"))),
    ids=("open", "with-dots", "through-its-own-root", "chroot", "chdir", "cwd-of-init", "from-its-directory"))
def test_out_of_a_container_by_the_first_processs_root(tmp_path, steps):
    g = Guest()
    steps(g)
    assert ESCAPE in matched(g.report(tmp_path))


def test_control_a_look_at_it(tmp_path):
    """systemctl and a postinst ask whether they are in a chroot; a build goes into its own."""
    g = Guest()
    g.one("stat", "/proc/1/root")
    g.one("chroot", "/srv/root")
    g.one("chdir", "/")
    g.openat("/etc/cron.d/x")
    assert ESCAPE not in matched(g.report(tmp_path))
