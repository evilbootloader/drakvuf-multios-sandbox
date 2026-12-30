"""A process's memory file, and a library, by a second name: a second procfs, a bind mount, a link, /proc/self/root.

Who wrote into whose memory was told from the letters `/proc/<pid>/mem`. A sample is root in an Ubuntu guest and can mount
procfs a second time or bind a part of it; the kernel then names the descriptor's file by that mount as well, and the
daemon it wrote into was not followed, with no word of it in the report (until 2026-12-29).
"""
from __future__ import annotations

import pytest

from sandboxd.guests import TargetOs
from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_follow_injection import (
    CRON, DOCKERD, MODULE, called, maps, touched, transfers, unresolved,
)
from sandboxd.tests.test_report_attribution import UBIN, ftrace, linux, linux_job, pids, report_of

EPERM = "0xffffffffffffffff"
MS_BIND = "0x1000"


def syscall(uid, call, ret="0x0", pid=100, image=UBIN, **arguments):
    return ({**linux("syscall", uid, pid, 1, image, call, Module="linux", Syscall=165), **arguments},
            linux("sysret", uid + 1, pid, 1, image, call, Module="linux", Syscall=165, Ret=ret))


def mount(uid, source, target, kind="none", flags="0x0", **how):
    return syscall(uid, "mount", source=source, target=target, filesystemtype=kind, mountflags=flags, **how)


SECOND_PROC = {
    "mount": mount(0x20, "proc", "/tmp/p", "proc"),
    "fsopen": (*syscall(0x20, "fsopen", "0x5", fs_name="proc", flags="0x1"),
               *syscall(0x22, "fsmount", "0x6", fs_fd="0x5", flags="0x1", ms_flags="0x0"),
               *syscall(0x24, "move_mount", from_dfd="0x6", from_path="", to_dfd="0xffffff9c", to_path="/tmp/p", ms_flags="0x4")),
    "bind": mount(0x20, "/proc", "/tmp/p", flags=MS_BIND),
    "one-process": mount(0x20, "/proc/60", "/tmp/p/60", flags=MS_BIND),
    "link": (ftrace(0x20, 100, 1, "symlink", "/proc", newpath="/tmp/p"), *syscall(0x20, "symlink", target="/proc", linkpath="/tmp/p")),
}


@pytest.mark.parametrize("how", SECOND_PROC)
def test_a_memory_file_by_a_second_procfs(tmp_path, how):
    """The open's name, and the write's, which the kernel gives by the mount: through a link it is the first one's."""
    results = report_of(tmp_path, *linux_job(
        *SECOND_PROC[how],
        *called(0x30, "openat", "/tmp/p/60/mem", "0x4", flags="2"),
        ftrace(0x32, 100, 1, "pwrite64", "/proc/60/mem" if how == "link" else "/tmp/p/60/mem", FileHandle=4),
        touched(0x33, 60, CRON, "/tmp/by-the-code-in-cron"), touched(0x34, 70, DOCKERD, "/var/dockers-own")),
        os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem opened for writing")] and pids(results) == {100, 60}


def test_the_write_alone_names_it(tmp_path):
    results = report_of(tmp_path, *linux_job(
        *mount(0x20, "proc", "/tmp/p", "proc"), ftrace(0x32, 100, 1, "pwrite64", "/tmp/p/60/mem", FileHandle=4),
        touched(0x33, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem written")]


@pytest.mark.parametrize("name", ("/proc/self/root/proc/60/mem", "/proc/1/root/proc/60/mem", "/proc/60/../60/mem"))
def test_a_way_through_proc_itself(tmp_path, name):
    """Opened and nothing more: io_uring's writes are in no record."""
    results = report_of(tmp_path, *linux_job(
        *called(0x30, "openat", name, "0x4", flags="2"), touched(0x33, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem opened for writing")]


def test_the_file_itself_mounted_elsewhere_is_said(tmp_path):
    """Its writes go by a name that says nothing, so whether there were any nobody can tell."""
    results = report_of(tmp_path, *linux_job(
        *mount(0x20, "/proc/60/mem", "/tmp/x", flags=MS_BIND), touched(0x33, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and unresolved(results) == [(100, "/proc/60/mem mounted in another place")]


def test_what_is_no_second_procfs(tmp_path):
    """A mount the kernel refused, a file of that name elsewhere, and one opened to be read."""
    results = report_of(tmp_path, *linux_job(
        *mount(0x20, "proc", "/tmp/q", "proc", ret=EPERM), *mount(0x22, "tmpfs", "/tmp/s", "tmpfs"), *mount(0x24, "proc", "/tmp/p", "proc"),
        *called(0x30, "openat", "/tmp/q/60/mem", "0x4", flags="2"), *called(0x32, "openat", "/tmp/s/60/mem", "0x5", flags="2"),
        *called(0x34, "openat", "/tmp/p/60/mem", "0x6", flags="0"), *called(0x36, "openat", "/tmp/p/100/mem", "0x7", flags="2"),
        touched(0x38, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and unresolved(results) == [] and pids(results) == {100}


def test_a_library_put_in_its_place_through_a_link(tmp_path):
    directory, name = MODULE.rsplit("/", 1)
    results = report_of(tmp_path, *linux_job(
        *syscall(0x20, "symlink", target=directory, linkpath="/tmp/l"),
        ftrace(0x22, 100, 1, "rename", "/tmp/evil.so", newpath=f"/tmp/l/{name}"), *syscall(0x22, "rename"),
        maps(0x25, 60, CRON, MODULE), touched(0x26, 60, CRON, "/tmp/by-the-module-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, f"cron loaded a library it wrote ({MODULE})")]


def test_a_library_mounted_over_the_guests_own(tmp_path):
    results = report_of(tmp_path, *linux_job(
        *mount(0x20, "/tmp/evil.so", MODULE, flags=MS_BIND), maps(0x25, 60, CRON, MODULE),
        touched(0x26, 60, CRON, "/tmp/by-the-module-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, f"cron loaded a library it wrote ({MODULE})")]


def test_what_the_guests_own_mounts_do_is_nobodys(tmp_path):
    """systemd's PrivateTmp and a snap's mounts, dockerd's procfs for a container and its runc writing there."""
    results = report_of(tmp_path, *linux_job(
        *mount(0x20, "/tmp/systemd-private-1/tmp", "/tmp", flags=MS_BIND, pid=1, image="/usr/lib/systemd/systemd"),
        *mount(0x22, "/dev/loop3", "/snap/core/1", "squashfs", pid=1, image="/usr/lib/systemd/systemd"),
        *mount(0x24, "proc", "/var/lib/docker/m/proc", "proc", pid=70, image=DOCKERD),
        *mount(0x26, "/var/lib/x.so", MODULE, flags=MS_BIND, pid=70, image=DOCKERD),
        ftrace(0x30, 70, 1, "pwrite64", "/var/lib/docker/m/proc/60/mem", image=DOCKERD, FileHandle=4),
        ftrace(0x31, 100, 1, "openat", "/tmp/out", flags="577"), maps(0x32, 60, CRON, MODULE),
        touched(0x33, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and pids(results) == {100} and "incomplete" not in results
