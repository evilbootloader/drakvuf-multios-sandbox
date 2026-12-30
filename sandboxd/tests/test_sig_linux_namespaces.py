"""linux_user_namespace_exploit: a child is in its parent's user namespace, and a clone makes one as unshare does."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import NR, O_WRONLY, Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import matched, needs_tree

pytestmark = needs_tree
NR.update({"unshare": 272, "mount": 165, "setxattr": 188})
EXPLOIT, NEWUSER, NEWNS = "linux_user_namespace_exploit", 0x10000000, 0x20000


def mounts(g, on=None, fstype="overlay", target="/tmp/m"):
    g.syscall("mount", 0, on, source=fstype, target=target, filesystemtype=fstype, mountflags=0, data=0)


def in_the_child_of_a_clone(g):
    g.clone(101, flags=("CLONE_NEWNS", "CLONE_NEWUSER"))
    mounts(g, 101)


def in_a_child_after_unshare(g):
    g.syscall("unshare", flags=NEWUSER | NEWNS)
    g.clone(101)
    mounts(g, 101)


def by_a_command_in_unshare(g):
    """unshare -Urm sh -c 'mount -t overlay ...': the shell is unshare's process, mount(8) is the shell's child."""
    g.clone(101)
    g.execve("/usr/bin/unshare", ["unshare", "-Urm", "sh", "-c", "..."], [], on=101)
    g.syscall("unshare", 0, 101, flags=NEWUSER | NEWNS)
    g.execve("/usr/bin/dash", ["sh", "-c", "..."], [], on=101)
    g.clone(102, on=101)
    g.execve("/usr/bin/mount", ["mount", "-t", "overlay", "overlay", "/tmp/m"], [], on=102)
    mounts(g, 102)


def capabilities_two_children_down(g):
    g.clone(101, flags=("CLONE_NEWUSER",))
    g.clone(102, on=101)
    g.syscall("setxattr", 0, 102, path="/tmp/m/x", name="security.capability", value=0x7FFC0000, size=20, flags=0)


@pytest.mark.parametrize("steps", (in_the_child_of_a_clone, in_a_child_after_unshare, by_a_command_in_unshare, capabilities_two_children_down),
                         ids=lambda f: f.__name__)
def test_what_is_done_in_a_user_namespace_by_a_child(tmp_path, steps):
    g = Guest()
    steps(g)
    assert matched(g.report(tmp_path))[EXPLOIT]["severity"] == 3


def test_control_mounts_outside_of_one(tmp_path):
    """Without a namespace, of a child that was made before it, and of one whose clone failed."""
    g = Guest()
    g.clone(101)
    g.syscall("unshare", flags=NEWUSER | NEWNS)
    mounts(g, 101)
    g.clone(102, on=101)
    mounts(g, 102)
    assert EXPLOIT not in matched(g.report(tmp_path))


def test_control_the_systems_programs_that_put_themselves_in_a_box(tmp_path):
    """bwrap (GNOME's thumbnails, flatpak) and a browser: a namespace by clone, its id map, bind mounts."""
    g = Guest()
    for n, image in enumerate(("/usr/bin/bwrap", "/usr/lib/firefox/firefox", "/opt/google/chrome/chrome")):
        first, second = 101 + 2 * n, 102 + 2 * n
        g.clone(first)
        g.execve(image, [image.rsplit("/", 1)[-1]], [], on=first)
        g.clone(second, on=first, flags=("CLONE_NEWNS", "CLONE_NEWUSER"))
        g.openat("/proc/self/uid_map", O_WRONLY, on=second)
        mounts(g, second, "tmpfs")
    assert EXPLOIT not in matched(g.report(tmp_path))


def test_a_sample_called_bwrap(tmp_path):
    g = Guest(image="/home/u/bwrap")
    in_the_child_of_a_clone(g)
    assert EXPLOIT in matched(g.report(tmp_path))
