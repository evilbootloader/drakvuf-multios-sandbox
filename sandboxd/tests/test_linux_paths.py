"""The Summary's Linux files are the kernel's (run-2 finding 30).

A relative name was made absolute against the PWD of the process's exec, which the sample chooses: with PWD=/proc its
files fell out of the lists. Now sandboxd/postprocessing/linux_paths.py says where a name starts, from what the kernel said.
The expected names are what the guest's kernel took the names for (linux_guest.Guest).
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import (  # noqa: F401
    AT_FDCWD, Fs, Guest, fresh_loader, summary,
)

ENGINES = pytest.mark.parametrize("said", (True, False), ids=("", "older-engine"))


def moves(results):
    return [(e["data"]["from"], e["data"]["to"]) for e in results["behavior"]["enhanced"] if e["event"] == "move"]


def unresolved(results):
    return results["trace_split"].get("names_unresolved", 0), [e["count"] for e in results.get("incomplete", ())
                                                        if "directory of some files" in e["what"]]


@pytest.mark.parametrize("envp", (
    [], ["PWD=/etc"], ["PWD=/proc"], ["OLDPWD=/root", "PWD=/proc"], ["HTTP_PROXY=x PWD=/proc ", "PWD=/etc"],
    ["PWD=/etc", "http_proxy=http://10.0.0.1:3128"], ["PWD=/home/user"]),
    ids=("no-PWD", "true-PWD", "PWD-under-proc", "after-OLDPWD", "decoy", "proxy-after-PWD", "relocated"))
def test_the_execs_environment_does_not_say_where_a_file_is(tmp_path, envp):
    g = Guest()
    g.chdir("/etc")
    g.execve("/home/u/s.elf", ["/home/u/s.elf"], envp)
    g.openat("cron.d/evil")
    g.openat("ld.so.preload")
    g.two("rename", ".x", "systemd/system/evil2.service")
    g.one("unlink", "cron.d/old")
    results = g.report(tmp_path)
    assert sorted(summary(results, "write_files")) == ["/etc/cron.d/evil", "/etc/ld.so.preload", "/etc/systemd/system/evil2.service"]
    assert sorted(summary(results, "delete_files")) == ["/etc/.x", "/etc/cron.d/old"]
    assert summary(results, "created_services") == ["evil2"]
    assert moves(results) == [("/etc/.x", "/etc/systemd/system/evil2.service")]
    [process] = [v for v in results["behavior"]["summary"]["by_process"].values() if v.get("write_files")]
    assert sorted(process["write_files"]) == sorted(summary(results, "write_files"))
    assert unresolved(results) == (0, [])


@pytest.mark.parametrize("envp", (["OLDPWD=/root", "PWD=/etc"], [], ["PWD=/srv"]), ids=("shell", "no-PWD", "false-PWD"))
def test_the_directory_a_process_was_started_in(tmp_path, envp):
    g = Guest(cwd="/etc", env=envp)
    g.openat("cron.d/x")
    assert summary(g.report(tmp_path), "write_files") == ["/etc/cron.d/x"]


@ENGINES
def test_after_fchdir(tmp_path, said):
    g = Guest(said=said)
    g.chdir("/tmp")
    g.fchdir(g.opendir("/etc"))
    g.openat("cron.d/x")
    assert summary(g.report(tmp_path), "write_files") == ["/etc/cron.d/x"]


@ENGINES
def test_a_name_by_a_descriptor_does_not_start_in_the_working_directory(tmp_path, said):
    g = Guest(said=said)
    g.chdir("/tmp")
    g.openat("cron.d/x", dirfd=g.opendir("/etc"))
    assert summary(g.report(tmp_path), "write_files") == ["/etc/cron.d/x"]


def test_a_descriptor_from_before_the_trace(tmp_path):
    """The kernel's path of it is in the record; an older engine's record leaves the directory unknown, which the
    report says, and lists the name as it was given instead of one made up with the working directory."""
    def job(said):
        g = Guest(said=said)
        g.chdir("/tmp")
        g.files[g.pid][7] = "/etc"
        g.openat("cron.d/x", dirfd=7)
        results = g.report(tmp_path / str(said))
        return summary(results, "write_files"), unresolved(results)
    assert job(True) == (["/etc/cron.d/x"], (0, []))
    assert job(False) == (["cron.d/x"], (1, [1]))


@ENGINES
def test_a_rename_whose_ends_start_in_two_directories(tmp_path, said):
    """One Cwd is printed for both names: here it is the old one's, and the new one is the descriptor's."""
    g = Guest(cwd="/tmp", said=said)
    g.two("renameat2", "p", "systemd/system/e.service", AT_FDCWD, g.opendir("/etc"), flags=0)
    g.two("renameat2", "cron.d/a", "b", g.opendir("/etc"), AT_FDCWD, flags=0)
    results = g.report(tmp_path)
    assert summary(results, "write_files") == ["/etc/systemd/system/e.service", "/tmp/b"]
    assert summary(results, "delete_files") == ["/tmp/p", "/etc/cron.d/a"]
    assert summary(results, "created_services") == ["e"]


@pytest.mark.parametrize("flags, cwd", (((), "/etc"), (("CLONE_FS",), "/srv")), ids=("copied", "shared"))
def test_a_child_starts_where_its_parent_was_at_the_clone(tmp_path, flags, cwd):
    g = Guest(cwd="/tmp")
    g.chdir("/etc")
    g.clone(101, flags=flags)
    g.chdir("/srv")
    g.openat("cron.d/x", on=101)
    assert summary(g.report(tmp_path), "write_files") == [cwd + "/cron.d/x"]


def test_a_symlinks_target_is_text(tmp_path):
    """`../../etc/passwd` is no name relative to the working directory: Cwd in the record is the link's."""
    g = Guest(cwd="/srv")
    g.chdir("/srv/a")
    g.two("symlink", "../../etc/passwd", "l")
    listed = [n for kind in ("files", "write_files", "read_files") for n in summary(g.report(tmp_path), kind)]
    assert "/etc/passwd" not in listed


# --- the rule itself: where a name starts when its own record does not say ---------------------------------------------

@pytest.mark.parametrize("how", ("chdir", "fchdir", "said-before", "clone", "thread", "unshare", "failed-chdir"))
def test_the_state_follows_the_calls_that_change_it(how):
    from sandboxd.postprocessing.linux_paths import AT_FDCWD as HERE, Paths
    paths = Paths()

    def call(name, tid=100, ret=0, kernel=None, **args):
        files = paths.entered(100, tid, name, args, kernel)
        paths.returned(100, tid, name, args, ret, files, kernel)
        return files

    expect = "/etc/x"
    if how == "chdir":
        call("chdir", path="/srv")
        call("chdir", path="../etc")
    elif how == "fchdir":
        call("openat", ret=5, dirfd="0xffffff9c", pathname="/etc", flags="0x10000")
        call("fcntl", ret=9, fd="0x5", cmd="0x0", arg="0x9")
        call("close", fd="0x5")
        call("fchdir", fd="0x9")
    elif how == "said-before":
        call("stat", kernel={"FileName": "a", "Cwd": "/etc"}, pathname="a")
    elif how == "clone":
        call("chdir", path="/etc")
        paths.procmon({"Method": "kernel_clone", "PID": 100, "TID": 100, "NewPid": 200, "Flags": "(null)"})
        call("chdir", path="/srv")
        assert paths.entered(200, 200, "chown", {"pathname": "x"}) == {"filename": "/etc/x"}
        expect = "/srv/x"
    elif how == "thread":
        call("chdir", tid=102, path="/etc")
    elif how == "unshare":
        call("chdir", path="/etc")
        call("unshare", tid=102, flags="0x200")
        call("chdir", tid=102, path="/srv")
        assert paths.entered(100, 102, "chown", {"pathname": "x"}) == {"filename": "/srv/x"}
    else:
        call("chdir", path="/etc")
        call("chdir", ret=-2, path="/nowhere")
    assert call("chown", pathname="x") == {"filename": expect}
    assert paths.entered(100, 100, "fchownat", {"dirfd": hex(HERE & 0xFFFFFFFF), "pathname": "x"}) == {"filename": expect}
    assert paths.unknown == 0


def test_what_is_not_known_is_left_relative_and_counted():
    from sandboxd.postprocessing.linux_paths import Paths
    paths = Paths()
    assert paths.entered(1, 1, "chown", {"pathname": "x"}) == {"filename": "x"}
    assert paths.entered(1, 1, "unlinkat", {"dirfd": "0x4", "pathname": "../x"}) == {"filename": "../x"}
    paths.returned(1, 1, "chdir", {"path": "d"}, 0, paths.entered(1, 1, "chdir", {"path": "d"}))
    assert paths.entered(1, 1, "chown", {"pathname": "x"}) == {"filename": "x"}
    assert paths.unknown == 4
    # setns to another mount namespace: its root, whose path nobody printed
    paths.returned(1, 1, "chdir", {"path": "/etc"}, 0, {"filename": "/etc"})
    paths.returned(1, 1, "setns", {"fd": "0x3", "nstype": "0x0"}, 0, {})
    assert paths.cwd(1, 1) is None


def test_a_vfork_child_outruns_the_record_of_its_clone():
    """The child closes and changes its directory before procmon prints the clone: neither is undone by what the parent had."""
    from sandboxd.postprocessing.linux_paths import Paths
    paths = Paths()
    for path, fd in (("/srv", 3), ("/tmp", 4), ("/opt", 5)):
        args = {"pathname": path, "flags": "0x80000" if fd == 5 else "0x0"}
        paths.returned(1, 1, "open", args, fd, paths.entered(1, 1, "open", args))
    paths.returned(1, 1, "chdir", {"path": "/srv"}, 0, {"filename": "/srv"})
    paths.returned(2, 2, "close", {"fd": "0x3"}, 0, {})
    paths.procmon({"Method": "do_execveat_common", "PID": 2, "TID": 2})
    paths.procmon({"Method": "kernel_clone", "PID": 1, "TID": 1, "NewPid": 2, "Flags": "CLONE_VM | CLONE_VFORK"})
    seen = [paths.entered(2, 2, "unlinkat", {"dirfd": fd, "pathname": "x"})["filename"] for fd in ("0x3", "0x4", "0x5", "-100")]
    assert seen == ["x", "/tmp/x", "x", "/srv/x"]
    assert paths.entered(1, 1, "unlinkat", {"dirfd": "0x3", "pathname": "x"}) == {"filename": "/srv/x"}


def test_a_thread_seen_before_its_process_keeps_its_directory(tmp_path):
    g = Guest(cwd="/tmp")
    g.syscall("unshare", 0, tid=102, flags=0x200)
    main, g.fs[g.pid] = g.fs[g.pid], Fs("/etc")
    g.openat("cron.d/x", tid=102)
    g.fs[g.pid] = main
    g.openat("y")
    assert summary(g.report(tmp_path), "write_files") == ["/etc/cron.d/x", "/tmp/y"]


@pytest.mark.parametrize("flags", (0xC0ED0000, 0xC0ED000E, 0), ids=("old-mount", "old-mount-nosuid", "today"))
def test_the_magic_number_of_an_old_mount_is_no_change_of_propagation(tmp_path, flags):
    """util-linux put it into the upper half of the flags until 2.35, where MS_SLAVE and MS_PRIVATE are."""
    from sandboxd.tests.linux_guest import NR
    NR["mount"] = 165
    g = Guest(cwd="/")
    g.syscall("mount", source="proc", target="/home/u/m", filesystemtype="proc", mountflags=flags, data=0)
    g.openat("/home/u/m/60/mem")
    assert "/proc/60/mem" in str(g.report(tmp_path)["behavior"]["summary"])
