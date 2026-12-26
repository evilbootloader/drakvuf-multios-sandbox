"""A file a Windows sample deletes is a deleted file whichever way it did it: by a disposition, by opening it to be deleted on close,
or by NtDeleteFile, through ntdll or past it.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import (  # noqa: F401  (fresh_loader is a fixture)
    DELETE, ON_CLOSE, PLAIN, TEMP, VOLUME, WRITE, Trace, events, fresh_loader, matched, summary,
)

STAGE = TEMP + "\\stage2.exe"
LOG = "\\Windows\\System32\\winevt\\Logs\\Archive-Security.evtx"


def by_disposition(trace, path, ret="0x0"):
    """DeleteFileW since Windows 10."""
    return trace.open("\\??\\C:" + path, options=PLAIN).set_information(
        64, {"Operation": "FileDispositionInformationEx", "FileName": VOLUME + path,
             "Flags": "FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS"}, VOLUME + path, handle="0x1f8")


def by_create_on_close(trace, path, ret="0x0"):
    """CreateFileW with FILE_FLAG_DELETE_ON_CLOSE, and CloseHandle."""
    return trace.create("\\??\\C:" + path, access=DELETE, options=ON_CLOSE, ret=ret, information=1)


def by_open_on_close(trace, path, ret="0x0"):
    return trace.open("\\??\\C:" + path, ret=ret)


def by_delete_file(trace, path, ret="0x0", hooked=True):
    trace.service("NtDeleteFile", {"ObjectAttributes": "0x5ffd40", "FileName": "\\??\\C:" + path}, ret=ret)
    return trace.api("NtDeleteFile", ["ObjectAttributes=0x5ffd40", "FileName=\\??\\C:" + path], ret) if hooked else trace


def by_direct_delete_file(trace, path, ret="0x0"):
    """The service called by a `syscall` instruction of the sample's own: apimon's hook on ntdll's export never fires."""
    return by_delete_file(trace, path, ret, hooked=False)


WAYS = [by_disposition, by_create_on_close, by_open_on_close, by_delete_file, by_direct_delete_file]


@pytest.mark.parametrize("sysret", [False, True], ids=["as_traced", "with_returns"])
@pytest.mark.parametrize("delete", WAYS)
def test_a_deleted_file_is_listed_and_the_signatures_see_it(tmp_path, fresh_loader, delete, sysret):
    trace = Trace(sysret=sysret).ran("C:" + STAGE)
    results = delete(delete(trace, STAGE), LOG).run(tmp_path)
    assert summary(results)["delete_files"] == ["C:" + STAGE, "C:" + LOG]
    assert events(results, "delete") == [("delete", "file", {"file": "C:" + STAGE}), ("delete", "file", {"file": "C:" + LOG})]
    assert {"deletes_executed_files", "clears_logs"} <= set(matched(results))


@pytest.mark.parametrize("delete", [by_create_on_close, by_open_on_close])
def test_an_open_that_failed_deletes_nothing(tmp_path, fresh_loader, delete):
    results = delete(Trace().ran("C:" + STAGE), STAGE, ret="0xc0000022").run(tmp_path)
    assert summary(results)["delete_files"] == [] and events(results, "delete") == []
    assert "deletes_executed_files" not in matched(results)


def test_a_delete_file_that_failed_deletes_nothing_where_the_trace_tells(tmp_path):
    results = by_direct_delete_file(Trace(sysret=True), STAGE, ret="0xc0000034").run(tmp_path, signatures=False)
    assert summary(results)["delete_files"] == [] and events(results, "delete") == []


@pytest.mark.parametrize("name, runs", [
    ("stage2.exe", True), ("stage2.DLL", True), ("run.ps1", True), ("run.cmd", True), ("a.b.vbs", True),
    # What a script sorts, unpacks or types and then clears away (admin.bat of the benign set, 2026-12-25)
    ("found.txt", False), ("all.tar", False), ("bench", False), ("exe", False), ("notes.exe.txt", False)])
def test_a_deleted_file_that_a_command_names_is_executed_only_if_it_can_run(tmp_path, fresh_loader, name, runs):
    path = TEMP + "\\" + name
    trace = Trace()
    trace._created(100, VOLUME + trace.image, 0x200, "C:\\Windows\\System32\\tool.exe", f'tool.exe "C:{path}"')
    results = by_disposition(trace, path).run(tmp_path)
    assert summary(results)["delete_files"] == ["C:" + path]
    assert [d["file"] for d in matched(results).get("deletes_executed_files", {"data": []})["data"]] == ["C:" + path] * runs


def test_a_program_that_ran_is_executed_whatever_its_name(tmp_path, fresh_loader):
    """Inno Setup's inno.tmp, and a payload called x.dat."""
    path = TEMP + "\\x.dat"
    results = by_disposition(Trace().ran("C:" + path), path).run(tmp_path)
    assert [d["file"] for d in matched(results)["deletes_executed_files"]["data"]] == ["C:" + path]


def test_an_ordinary_open_deletes_nothing(tmp_path, fresh_loader):
    """The access DELETE asks for the right to (MoveFileW opens its source with it), not for the deed."""
    trace = Trace().ran("C:" + STAGE).open("\\??\\C:" + STAGE, access=DELETE, options=PLAIN)
    trace.create("\\??\\C:" + TEMP + "\\a.txt", access=WRITE, options=PLAIN)
    results = trace.run(tmp_path)
    assert summary(results)["delete_files"] == [] and events(results, "delete") == []
    assert "deletes_executed_files" not in matched(results)


def test_a_temporary_file_is_written_and_deleted(tmp_path):
    """tmpfile(): created to be deleted on close, written, closed."""
    path = TEMP + "\\s1a4.tmp"
    trace = Trace().create("\\??\\C:" + path, access=WRITE, options=ON_CLOSE).write(VOLUME + path)
    s = summary(trace.run(tmp_path, signatures=False))
    assert (s["write_files"], s["delete_files"]) == (["C:" + path],) * 2


def test_a_directory_deleted_on_close_is_a_directory(tmp_path):
    options = ("FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE", "0x1001")
    results = Trace().open("\\??\\C:" + TEMP + "\\d", options=options).run(tmp_path, signatures=False)
    assert summary(results)["delete_files"] == ["C:" + TEMP + "\\d"]
    assert events(results, "delete") == [("delete", "dir", {"file": "C:" + TEMP + "\\d"})]
