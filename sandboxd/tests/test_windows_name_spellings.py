"""A file is known by its long, absolute path however the sample spelled it.

capemon asks Windows (GetLongPathName). The trace has the spelling the sample used, in the open and, on the guests here, in the name of
the handle and of the extracted file as well (job w2-paths-hidden, 2026-12-04).
"""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import (  # noqa: F401  (fresh_loader is a fixture)
    ROAMING, STARTUP, TEMP, VOLUME, Trace, argument, fresh_loader, matched, summary,
)

SHORT = ROAMING + "\\MICROS~1\\Windows\\STARTM~1\\Programs\\Startup"
HOSTS = "\\Windows\\System32\\drivers\\etc\\hosts"


def notes(results):
    return [e for e in results.get("incomplete", []) if "8.3" in e["what"] or "8.3" in e["why"]]


@pytest.mark.parametrize("folder", [STARTUP, SHORT, SHORT.lower()], ids=["long", "short", "short_lower_case"])
def test_a_file_put_into_the_startup_folder_is_seen_there(tmp_path, fresh_loader, folder):
    trace = Trace().create(f"\\??\\C:{folder}\\a.txt").write(f"{VOLUME}{folder}\\a.txt")
    results = trace.run(tmp_path)
    assert [f.lower() for f in summary(results)["write_files"]] == [f"C:{STARTUP}\\a.txt".lower()]
    assert "persistence_autorun" in matched(results)
    assert argument(trace, "NtWriteFile", "HandleName")[0].lower() == f"C:{STARTUP}\\a.txt".lower()
    assert not notes(results)


@pytest.mark.parametrize("short, long", [
    ("\\PROGRA~1\\Common Files\\x.dll", "\\Program Files\\Common Files\\x.dll"),
    ("\\PROGRA~2\\x.dll", "\\Program Files (x86)\\x.dll"),
    ("\\PROGRA~3\\MICROS~1\\Windows\\STARTM~1\\Programs\\Startup\\x.lnk",
     "\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.lnk"),
])
def test_windows_own_folders_have_their_long_names(tmp_path, short, long):
    results = Trace().create("\\??\\C:" + short).write(VOLUME + short).run(tmp_path, signatures=False)
    assert summary(results)["write_files"] == ["C:" + long]
    assert not notes(results)


def test_a_user_whose_name_is_long_is_known_from_the_programs_that_ran(tmp_path):
    """C:\\Users\\administrator is ADMINI~1: no table can know it, the path of the sample's own image does."""
    trace = Trace(image="\\Users\\administrator\\Desktop\\sample.exe")
    results = trace.create("\\??\\C:\\Users\\ADMINI~1\\a.txt").run(tmp_path, signatures=False)
    assert summary(results)["write_files"] == ["C:\\Users\\administrator\\a.txt"]


@pytest.mark.parametrize("name", [
    "\\Users\\u\\MYFOLD~1\\a.txt",             # a folder nothing in the trace names
    "\\Users\\u\\MI1A2B~1\\a.txt",             # the form a fifth name of the same start gets
    ROAMING + "\\MICROS~3\\a.txt",             # the third one: Microsoft is the first
])
def test_a_short_name_nobody_can_expand_stays_and_is_reported(tmp_path, name):
    results = Trace().create("\\??\\C:" + name).write(VOLUME + name).run(tmp_path, signatures=False)
    assert summary(results)["write_files"] == ["C:" + name]
    assert [e["count"] for e in notes(results)] == [1]
    assert "C:" + name in notes(results)[0]["what"]


@pytest.mark.parametrize("name", ["backup~1.txt~", "~$report.docx", "a~b.txt", "long-file-name~1.txt", "~1.txt"])
def test_a_tilde_alone_is_no_short_name(tmp_path, name):
    results = Trace().create(f"\\??\\C:{TEMP}\\{name}").run(tmp_path, signatures=False)
    assert summary(results)["write_files"] == [f"C:{TEMP}\\{name}"]
    assert not notes(results)


@pytest.mark.parametrize("spelling", [
    "\\??\\C:" + HOSTS,
    "\\GLOBAL??\\C:" + HOSTS,
    "\\DosDevices\\C:" + HOSTS,
    "\\??\\Global\\C:" + HOSTS,
    "\\??\\GLOBALROOT\\??\\C:" + HOSTS,
    "\\??\\GLOBALROOT" + VOLUME + HOSTS,
    VOLUME + HOSTS,
    "\\SystemRoot\\System32\\drivers\\etc\\hosts",
    "\\??\\GLOBALROOT\\SystemRoot\\System32\\drivers\\etc\\hosts",
    "\\??\\C:" + HOSTS + "\\",                  # ReOpenFile: the file's handle as the root, and no name
    "\\??\\C:" + HOSTS + "::$DATA",
    "\\??\\C:" + HOSTS.replace("\\Windows", "\\Windows::$INDEX_ALLOCATION"),
], ids=lambda s: s.replace(HOSTS, "[hosts]"))
def test_every_spelling_of_the_hosts_file_is_the_hosts_file(tmp_path, fresh_loader, spelling):
    results = Trace().create(spelling).run(tmp_path)
    assert summary(results)["write_files"] == ["C:" + HOSTS]
    assert "modify_hostfile" in matched(results)


@pytest.mark.parametrize("spelling, listed", [
    ("\\??\\C:\\", "C:\\"),                                       # the root keeps its backslash
    ("\\??\\C:" + HOSTS + ":evil", "C:" + HOSTS + ":evil"),       # another stream is another file
    ("\\??\\HGFS", "\\??\\HGFS"),                                 # a device asked for by its DOS name
])
def test_what_is_no_other_spelling_stays(tmp_path, spelling, listed):
    assert summary(Trace().create(spelling).run(tmp_path, signatures=False))["files"] == [listed]


def test_an_extracted_file_has_its_long_path(tmp_path, fresh_loader):
    """fileextractor names a file by its FILE_OBJECT alone: no volume, and the spelling of the open."""
    results = Trace().run(tmp_path, extracted=[SHORT + "\\a.txt"])
    assert [p for d in results["dropped"] for p in d["guest_paths"]] == [STARTUP + "\\a.txt"]
    assert "persistence_autorun" in matched(results)


def test_a_program_run_and_deleted_by_a_short_name_is_one_program(tmp_path, fresh_loader):
    """%TEMP% of a user with a long name is C:\\Users\\ADMINI~1\\AppData\\Local\\Temp."""
    folder = "C:\\Users\\ADMINI~1\\AppData\\Local\\Temp"
    trace = Trace(image="\\Users\\administrator\\Desktop\\sample.exe").ran(folder + "\\stage2.exe")
    path = VOLUME + folder[2:] + "\\stage2.exe"
    trace.set_information(64, {"Operation": "FileDispositionInformationEx", "FileName": path, "Flags": "FILE_DISPOSITION_DELETE"}, path)
    results = trace.run(tmp_path)
    assert summary(results)["delete_files"] == ["C:\\Users\\administrator\\AppData\\Local\\Temp\\stage2.exe"]
    assert "deletes_executed_files" in matched(results)
    assert f'"{folder}\\stage2.exe"' in summary(results)["executed_commands"]      # as it was given, too


def test_two_users_the_short_name_fits_are_not_told_apart(tmp_path):
    trace = Trace(image="\\Users\\administrator\\Desktop\\sample.exe").ran("C:\\Users\\admini-two\\x.exe")
    results = trace.create("\\??\\C:\\Users\\ADMINI~1\\a.txt").run(tmp_path, signatures=False)
    assert summary(results)["write_files"] == ["C:\\Users\\ADMINI~1\\a.txt"] and len(notes(results)) == 1


def test_a_file_opened_by_its_volumes_guid_has_the_drive(tmp_path):
    guid = "\\??\\Volume{b8f3-22}"
    trace = Trace().create(guid + "\\a.txt").write(VOLUME + "\\a.txt").create(guid + HOSTS, handle="0x1f8")
    assert summary(trace.run(tmp_path, signatures=False))["write_files"] == ["C:\\a.txt", "C:" + HOSTS]


def test_a_file_created_on_a_volume_without_a_letter_is_listed(tmp_path):
    name = "\\Device\\HarddiskVolume1\\EFI\\Boot\\x.efi"
    assert summary(Trace().create(name).run(tmp_path, signatures=False))["write_files"] == [name]


def test_the_kernels_prefetch_read_is_not_the_programs(tmp_path):
    trace = Trace().open("\\SystemRoot\\Prefetch\\SAMPLE.EXE-A9B60C68.pf", access=("SYNCHRONIZE | GENERIC_READ", "0x80100000"),
                         options=("FILE_SYNCHRONOUS_IO_NONALERT", "0x20"))
    assert summary(trace.run(tmp_path, signatures=False))["files"] == []
