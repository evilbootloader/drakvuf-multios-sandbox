"""linux_process_hiding_mount knows /proc/<pid> by whatever name the mount point was given, and by both ways to mount."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import NR, Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree, matched

pytestmark = needs_tree
NR.update({"mount": 165, "move_mount": 429})
HIDING, MS_BIND, MS_REMOUNT = "linux_process_hiding_mount", 0x1000, 0x20


def bind(g, target, source="/tmp/e", flags=MS_BIND):
    g.syscall("mount", source=source, target=target, filesystemtype="", mountflags=flags, data=0)


def by_a_relative_name(g):
    g.chdir("/proc")
    bind(g, "1234")


def by_a_name_with_dots(g):
    bind(g, "/proc/./1234")


def by_a_way_round(g):
    bind(g, "/proc/sys/../1234/")


def by_a_name_with_two_slashes(g):
    bind(g, "//proc/1234")


def its_own_directory(g):
    bind(g, "/proc/self")


def by_the_new_calls(g):        # mount(8) of util-linux 2.39
    g.syscall("move_mount", from_dfd=4, from_path="", to_dfd=-100, to_path="/proc/1234", flags=4)


def by_a_link(g):
    g.two("symlink", "/proc/1234", "/home/u/l")
    bind(g, "/home/u/l")


def by_a_link_and_the_new_calls(g):
    g.two("symlink", "/proc", "/home/u/p")
    g.syscall("move_mount", from_dfd=4, from_path="", to_dfd=-100, to_path="/home/u/p/1234", flags=4)


@pytest.mark.parametrize("steps", (by_a_relative_name, by_a_name_with_dots, by_a_way_round, by_a_name_with_two_slashes,
                                   its_own_directory, by_the_new_calls, by_a_link, by_a_link_and_the_new_calls), ids=lambda f: f.__name__)
def test_a_process_hidden_by_a_mount(tmp_path, steps):
    g = Guest(cwd="/home/u")
    steps(g)
    assert HIDING in matched(g.report(tmp_path))


def test_a_number_as_the_mount_point_in_a_directory_nobody_knows(tmp_path):
    g = Guest(said=False)
    bind(g, "1234")
    assert HIDING in matched(g.report(tmp_path))


def test_proc_mounted_again_by_another_name(tmp_path):
    g = Guest(cwd="/")
    bind(g, "proc/", "proc", MS_REMOUNT)
    assert HIDING in matched(g.report(tmp_path))


def test_control_the_mounts_of_a_container_and_of_a_script(tmp_path):
    g = Guest(cwd="/srv/1234")
    for target in ("/proc/self/fd/7", "1234", "/srv/rootfs/proc", "/proc/sys", "/proc/kcore", "/mnt/1234"):
        bind(g, target)
    bind(g, "/proc", "proc", 0xE)
    assert HIDING not in matched(g.report(tmp_path))
