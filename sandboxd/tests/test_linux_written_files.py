"""What a Linux sample changed is under "Files written", with its process and in the events, by whatever way it changed it and wherever the file is."""
from __future__ import annotations

import os

import pytest

from sandboxd.tests.test_cape_signatures_linux import NR, Trace

NR.setdefault("rename", 82)


def report(tmp_path, trace):
    behavior = trace.run(tmp_path)["behavior"]
    own = {}
    for lists in behavior["summary"]["by_process"].values():
        for name, paths in lists.items():
            own.setdefault(name, []).extend(paths)
    return behavior["summary"], own, [(e["event"], e["object"], e["data"].get("file") or e["data"].get("to")) for e in behavior["enhanced"]]


# --- opened for writing ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("flags", [os.O_WRONLY, os.O_RDWR, os.O_RDWR | os.O_CLOEXEC, os.O_WRONLY | os.O_APPEND])
def test_a_file_opened_for_writing_is_written(tmp_path, flags):
    """No write follows: the file is changed through a mapping, which is in no record."""
    trace = Trace()
    trace.open("/etc/passwd", hex(flags))
    summary, own, events = report(tmp_path, trace)
    assert summary["write_files"] == own["write_files"] == ["/etc/passwd"]
    assert ("write", "file", "/etc/passwd") in events


@pytest.mark.parametrize("path,flags,ret", [
    ("/etc/passwd", os.O_RDONLY, "0x3"),
    ("/etc/passwd", os.O_RDWR, "-0xd"),                       # EACCES
    ("/etc/passwd", os.O_PATH | os.O_RDWR, "0x3"),            # a descriptor nothing can be written to
    ("/tmp", os.O_TMPFILE | os.O_RDWR | os.O_EXCL, "0x3"),    # tmpfile(): a file without a name, and /tmp is not it
])
def test_control_an_open_that_can_change_nothing_is_not(tmp_path, path, flags, ret):
    trace = Trace()
    trace.open(path, hex(flags), ret=ret)
    summary, _, events = report(tmp_path, trace)
    assert path not in summary["write_files"] and not [e for e in events if e[0] == "write"]


def test_control_a_file_opened_and_then_written_is_there_once(tmp_path):
    trace = Trace()
    trace.open("/etc/passwd", hex(os.O_WRONLY))
    trace.syscall("write", ret="0x5", filetracer={"FileName": "/etc/passwd", "fd": 3, "count": 5}, fd="0x3", buf="0x1", count="0x5")
    summary, own, events = report(tmp_path, trace)
    assert summary["write_files"] == own["write_files"] == ["/etc/passwd"]
    assert events.count(("write", "file", "/etc/passwd")) == 1


# --- where the file is -------------------------------------------------------------------------------------------------------

MADE = os.O_WRONLY | os.O_CREAT | os.O_TRUNC


def writes(trace, path):
    trace.open(path, hex(MADE))
    trace.syscall("write", ret="0x5", filetracer={"FileName": path, "fd": 3, "count": 5}, fd="0x3", buf="0x1", count="0x5")


@pytest.mark.parametrize("path", [
    "/dev/shm/payload", "/run/.x/payload", "/var/cache/payload", "/sysupdate/payload", "/devel/x", "/process/x", "/runme",
    "/dev/.udev/x", "/proc/sys/kernel/core_pattern", "/sys/kernel/uevent_helper", "/dev/sda"])
def test_a_file_that_was_changed_is_listed_wherever_it_is(tmp_path, path):
    trace = Trace()
    writes(trace, path)
    trace.syscall("unlink", filetracer={"FileName": path}, pathname=path)
    summary, own, events = report(tmp_path, trace)
    for name in ("write_files", "delete_files"):
        assert path in summary[name] and path in own[name], name
    assert path in summary["files"]
    assert ("write", "file", path) in events and ("delete", "file", path) in events


def test_a_file_moved_out_of_or_into_such_a_place_is_listed_at_both_ends(tmp_path):
    trace = Trace()
    trace.syscall("rename", filetracer={"FileName": "/tmp/a", "newpath": "/dev/shm/b"}, oldname="/tmp/a", newname="/dev/shm/b")
    trace.syscall("rename", filetracer={"FileName": "/run/c", "newpath": "/tmp/d"}, oldname="/run/c", newname="/tmp/d")
    summary, _, events = report(tmp_path, trace)
    assert {"/dev/shm/b", "/tmp/d"} <= set(summary["write_files"]) and {"/tmp/a", "/run/c"} <= set(summary["delete_files"])
    assert {("move", "file", "/dev/shm/b"), ("move", "file", "/tmp/d")} <= set(events)


def test_control_what_every_program_does_there_in_passing_is_not(tmp_path):
    trace = Trace()
    for path in ("/dev/null", "/dev/tty", "/dev/pts/0", "/dev/stderr"):
        writes(trace, path)
    trace.open("/dev/dri/renderD128", hex(os.O_RDWR))                       # a device, for its ioctls
    for path in ("/proc/self/maps", "/sys/devices/system/cpu/online", "/run/systemd/resolve/stub-resolv.conf", "/var/cache/fontconfig/x",
                 "/dev/urandom"):
        trace.open(path)
        trace.syscall("read", ret="0x5", filetracer={"FileName": path, "fd": 3, "count": 5}, fd="0x3", buf="0x1", count="0x5")
    results = trace.run(tmp_path)
    summary = results["behavior"]["summary"]
    assert [f for f in summary["files"] if f.startswith(("/dev", "/proc", "/sys", "/run", "/var"))] == []
    assert not [n for n in results.get("incomplete", []) if "/var/log" in n["what"]]


def test_files_written_among_the_logs_are_left_out_and_the_report_says_so(tmp_path):
    trace = Trace()
    for path in ("/var/log/syslog", "/var/log/.x/payload", "/var/log/syslog"):
        writes(trace, path)
    results = trace.run(tmp_path)
    assert "/var/log/.x/payload" not in results["behavior"]["summary"]["files"]
    notes = [n for n in results["incomplete"] if "/var/log" in n["what"]]
    assert [(n["count"], "/var/log/.x/payload" in n["what"]) for n in notes] == [(2, True)]
