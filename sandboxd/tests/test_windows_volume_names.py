"""What a file on a volume, a volume and a disk are called where CAPE's signatures read them.

capemon logs the path a handle is open on as `C:\\x`; DRAKVUF names it by its volume, `\\Device\\HarddiskVolume2\\x`, and CAPE takes any
name under `\\Device\\Harddisk` for raw disk access.
"""
from __future__ import annotations

import random
import time

import pytest

from sandboxd.tests.windows_records import (  # noqa: F401  (fresh_loader is a fixture)
    SAMPLE, TEMP, USER, VOLUME, Trace, argument, events, fresh_loader, matched, summary,
)

from sandboxd.postprocessing.plugins.cape_plugin.winpaths import _SHORT, FileNames, Volumes

RAW_WRITE = {"direct_hdd_access", "physical_drive_access"}
RAW = RAW_WRITE | {"read_file_raw_disk_access"}
FILE = TEMP + "\\log.txt"


@pytest.mark.parametrize("direct", [False, True], ids=["launched_by_the_shell", "launched_directly"])
@pytest.mark.parametrize("plugins", [{"apimon", "filetracer", "syscall"}, {"apimon"}], ids=["every_plugin", "apimon_alone"])
def test_an_ordinary_file_is_no_raw_disk(tmp_path, fresh_loader, direct, plugins):
    """A benign program: writes a log, reads it back."""
    trace = Trace(direct=direct).create("\\??\\C:" + FILE).write(VOLUME + FILE).read(VOLUME + FILE)
    trace.records = [r for r in trace.records if r["Plugin"] in plugins | {"inject", "procmon"}]
    results = trace.run(tmp_path)
    assert not RAW & set(matched(results))
    assert argument(trace, "NtWriteFile", "HandleName") == ["C:" + FILE]
    assert argument(trace, "NtReadFile", "HandleName") == ["C:" + FILE]


@pytest.mark.parametrize("direct", [False, True], ids=["launched_by_the_shell", "launched_directly"])
def test_a_file_is_listed_once_by_its_drive(tmp_path, direct):
    results = Trace(direct=direct).create("\\??\\C:" + FILE).write(VOLUME + FILE).read(VOLUME + FILE).run(tmp_path, signatures=False)
    s = summary(results)
    assert (s["files"], s["write_files"], s["read_files"]) == (["C:" + FILE],) * 3
    assert [e[2]["file"] for e in events(results, "write", "read")] == ["C:" + FILE] * 2


# What a handle on the disk or the volume itself is called: the device, and no path (win_get_filename_from_handle on an empty
# FILE_OBJECT.FileName). \\Device\\HarddiskN\\DRn is the disk, \\Device\\HarddiskN\\PartitionM the volume by its other name
@pytest.mark.parametrize("name, asked_for, expected", [
    ("\\Device\\Harddisk0\\DR0", "\\??\\PhysicalDrive0", {"physical_drive_access"}),
    ("\\Device\\Harddisk0\\Partition2", "\\Device\\Harddisk0\\Partition2", {"physical_drive_access"}),
    (VOLUME, "\\??\\C:", RAW_WRITE),
    ("\\Device\\HarddiskVolume1", "\\??\\GLOBALROOT\\Device\\HarddiskVolume1", RAW_WRITE),
])
@pytest.mark.parametrize("direct", [False, True], ids=["launched_by_the_shell", "launched_directly"])
def test_a_raw_write_to_a_disk_or_a_volume_is_still_one(tmp_path, fresh_loader, name, asked_for, expected, direct):
    trace = Trace(direct=direct).create(asked_for).write(name, length="0x200").read(name, length="0x200")
    results = trace.run(tmp_path)
    assert set(matched(results)) >= expected | {"read_file_raw_disk_access"}
    assert argument(trace, "NtWriteFile", "HandleName") == [name]


def test_raw_and_ordinary_writes_of_one_process_are_told_apart(tmp_path, fresh_loader):
    trace = Trace().create("\\??\\C:" + FILE).write(VOLUME + FILE).create("\\??\\C:", handle="0x1f8").write(VOLUME, handle="0x1f8")
    found = matched(trace.run(tmp_path))
    marks = [d["cid"] for d in found["direct_hdd_access"]["data"] if d.get("type") == "call"]
    assert len(marks) == 1


def test_a_file_on_another_volume_has_the_drive_it_was_opened_by(tmp_path, fresh_loader):
    """The trace tells a volume's letter when a file is opened by it: `\\??\\E:\\b.tmp` gave handle 0x1f8, which is open on
    `\\Device\\HarddiskVolume5\\b.tmp`."""
    trace = Trace().create("\\??\\E:\\other\\b.tmp", handle="0x1f8").write("\\Device\\HarddiskVolume5\\other\\b.tmp", handle="0x1f8")
    results = trace.write("\\Device\\HarddiskVolume5\\other\\c.tmp", handle="0x1fc").run(tmp_path)
    assert not RAW & set(matched(results))
    assert argument(trace, "NtWriteFile", "HandleName") == ["E:\\other\\b.tmp", "E:\\other\\c.tmp"]
    assert summary(results)["write_files"] == ["E:\\other\\b.tmp", "E:\\other\\c.tmp"]


def test_a_volume_nobody_gave_a_letter_keeps_its_name(tmp_path, fresh_loader):
    """As in capemon, whose names come from the drive letters there are: a file on the EFI system partition, reached by its volume."""
    name = "\\Device\\HarddiskVolume1\\EFI\\Microsoft\\Boot\\bootmgfw.efi"
    trace = Trace().create("\\??\\GLOBALROOT" + name).write(name)
    results = trace.run(tmp_path)
    assert argument(trace, "NtWriteFile", "HandleName") == [name]
    assert RAW_WRITE <= set(matched(results))


def test_a_letter_the_sample_gave_a_directory_is_no_volumes(tmp_path):
    """DefineDosDevice("X:", \\Device\\HarddiskVolume2\\Users\\u): the open's path is not the end of the file's, so it says nothing
    about the volume; and no letter replaces the system drive's."""
    trace = Trace(direct=True).create("\\??\\X:\\a.txt", handle="0x1f8").write(VOLUME + USER + "\\a.txt", handle="0x1f8")
    trace.run(tmp_path, signatures=False)
    assert argument(trace, "NtWriteFile", "HandleName") == ["C:" + USER + "\\a.txt"]
    trace = Trace().create("\\??\\X:" + USER + "\\a.txt", handle="0x1f8").write(VOLUME + USER + "\\a.txt", handle="0x1f8")
    trace.run(tmp_path, signatures=False)
    assert argument(trace, "NtWriteFile", "HandleName") == ["C:" + USER + "\\a.txt"]


def test_a_rename_is_named_by_drive_at_both_ends(tmp_path):
    source = VOLUME + TEMP + "\\a.tmp"
    trace = Trace(direct=True).create("\\??\\C:" + TEMP + "\\a.tmp").set_information(
        10, {"Operation": "FileRenameInformation", "FileSrc": source, "FileDst": VOLUME + TEMP + "\\b.exe"}, source)
    s = summary(trace.run(tmp_path, signatures=False))
    assert (s["delete_files"], "C:" + TEMP + "\\b.exe" in s["write_files"]) == (["C:" + TEMP + "\\a.tmp"], True)


def test_the_samples_own_image_is_named_by_drive_when_read(tmp_path):
    trace = Trace(direct=True).read(VOLUME + SAMPLE)
    assert summary(trace.run(tmp_path, signatures=False))["read_files"] == ["C:" + SAMPLE]


# -- short names --------------------------------------------------------------------------------------------------------

def by_the_whole_folder(names: FileNames, text: str) -> str:
    """What `expand` gives, said plainly: a short name is looked up with all that is written before it since the last colon."""
    out, last = "", 0
    for m in _SHORT.finditer(text):
        out += text[last:m.start()]
        out += "\\" + (names._long(out[out.rfind(":") + 1:].lower(), m.group(1).lower()) or m.group(1))
        last = m.end()
    return out + text[last:]


def test_short_names_are_what_they_were_wherever_they_are():
    names = FileNames(Volumes(["\\Device\\HarddiskVolume2\\Windows\\explorer.exe", "C:\\Users\\Long User Name\\a.exe"]))
    parts = ["Progra~1", "PROGRA~2", "progra~3", "Users", "LONGUS~1", "AppData", "Roaming", "Local", "MICROS~1", "Microsoft", "Windows",
             "STARTM~1", "a~1", "x.exe", "a b", "ProgramData", "C:", "D:\\Users", "a:b", "\"", "~"]
    chosen = random.Random(20261229)
    texts = ["\\".join(chosen.choices(parts, k=chosen.randint(1, 14))) for _ in range(20_000)]
    texts += ["C:\\" + t for t in texts[:5000]]
    changed = 0
    for text in texts:
        assert names.expand(text) == by_the_whole_folder(names, text), text
        changed += names.expand(text) != text
    assert changed > 1000
    assert names.by_drive("\\??\\C:\\Users\\LONGUS~1\\AppData\\Roaming\\MICROS~1\\Windows\\STARTM~1\\x.lnk") == \
        "C:\\Users\\Long User Name\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\x.lnk"


@pytest.mark.parametrize("name", ["a~1", "micros~1", "progra~1"])
def test_a_path_of_short_names_only_costs_what_its_length_does(name):
    """As long as DRAKVUF prints one. Until 2026-12-29 0.5 to 1.2 s, and 0.07 s for the longest path Windows takes, several
    times for each call; since then 6 to 11 ms."""
    path = "C:\\" + "\\".join([name] * ((128 << 10) // (len(name) + 1)))
    began = time.thread_time()
    FileNames().expand(path)
    assert time.thread_time() - began < 0.2
