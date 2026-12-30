"""What a Linux sample changed is under "Files written", with its process and in the events, by whatever way it changed it and wherever the file is."""
from __future__ import annotations

import os

import pytest

from sandboxd.tests.test_cape_signatures_linux import Trace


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
