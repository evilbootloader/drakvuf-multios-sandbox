"""A dropped file of a Windows guest is listed by drive, as the sample's calls name it.

fileextractor has the FILE_OBJECT's name, which begins below the volume. The signatures compare a dropped file's path with a
process's or a written file's, and none was ever equal.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import (STARTUP, TEMP, VOLUME, Trace, fresh_loader, matched, summary)  # noqa: F401

HOSTS = "\\Windows\\System32\\drivers\\etc\\hosts"
OTHER = "\\Device\\HarddiskVolume5"


def runs(trace: Trace, file: str) -> Trace:
    """The sample starts `file` on C:, and it opens another: a process without a record of its own is not listed."""
    child = trace.ran("C:" + file).records[-1]["NewPid"]
    trace.records.append(trace._record("filetracer", "NtOpenFile", pid=child, ppid=100, name=VOLUME + file, FileName="\\??\\C:\\x",
                                       FileHandle="0x10", Status="0x0"))
    return trace


def paths(results) -> list:
    return [p for d in results["dropped"] for p in d["guest_paths"]]


def test_a_program_the_sample_dropped_and_ran_is_named_as_that(tmp_path, fresh_loader):  # noqa: F811
    file = TEMP + "\\Stage2.exe"
    results = runs(Trace().create("\\??\\C:" + file).write(VOLUME + file), file).run(tmp_path, extracted=[file])
    assert paths(results) == ["C:" + file] and results["dropped"][0]["name"] == ["Stage2.exe"]
    assert matched(results)["dropper"]["data"] == [{"binary": "C:" + file}]


def test_a_file_that_was_dropped_and_not_run_is_not(tmp_path, fresh_loader):  # noqa: F811
    file = TEMP + "\\a.exe"
    results = runs(Trace().create("\\??\\C:" + file), TEMP + "\\b.exe").run(tmp_path, extracted=[file])
    assert paths(results) == ["C:" + file] and "dropper" not in matched(results)


def test_what_was_added_to_the_hosts_file_is_read_from_the_copy(tmp_path, fresh_loader):  # noqa: F811
    results = Trace().create("\\??\\C:" + HOSTS).run(tmp_path, extracted=[HOSTS])
    assert {"added": "content 1"} in matched(results)["modify_hostfile"]["data"]


def test_a_signature_that_took_the_name_without_a_drive_still_does(tmp_path, fresh_loader):  # noqa: F811
    for n, trace in enumerate((Trace(), Trace().create("\\??\\C:" + STARTUP + "\\a.lnk"))):
        results = trace.run(tmp_path, extracted=[STARTUP + "\\a.lnk"])
        assert paths(results) == ["C:" * n + STARTUP + "\\a.lnk"] and "persistence_autorun" in matched(results)


@pytest.mark.parametrize("extracted, listed", [
    ("\\OTHER\\b.tmp", "E:\\OTHER\\b.tmp"),                              # the spelling is the copy's
    ("\\efi\\x.efi", "\\Device\\HarddiskVolume1\\efi\\x.efi"),            # as the file lists have it: no letter
    ("\\both.txt", "\\both.txt"), ("\\read.txt", "C:\\read.txt"),          # written on two, or on one and read on the other
    ("\\nobody\\named.it", "\\nobody\\named.it"), ("\\a.txt::$DATA", "C:\\a.txt"), ("", ""), ("no\\path", "no\\path")])
def test_a_drive_is_not_guessed(tmp_path, extracted, listed):
    trace = Trace().create("\\??\\E:\\other\\b.tmp", handle="0x1f8").write(OTHER + "\\other\\b.tmp", handle="0x1f8")
    trace.create("\\Device\\HarddiskVolume1\\efi\\x.efi").create("\\??\\C:\\both.txt").create("\\??\\E:\\both.txt")
    trace.create("\\??\\C:\\read.txt").read(OTHER + "\\read.txt").create("\\??\\C:\\a.txt")
    results = trace.run(tmp_path, signatures=False, extracted=[extracted])
    assert {"E:\\other\\b.tmp", "C:\\both.txt", "E:\\both.txt"} <= set(summary(results)["write_files"])
    assert paths(results) == ([listed] if listed else [])
