"""Whether a call did what it is for: by its own return value, where the function has one that says so, and not known where the trace has no return."""
from __future__ import annotations

import gzip
import json

import pytest

from sandboxd.postprocessing.plugins.cape_plugin.behaviour import _api_ok
from sandboxd.tests.windows_records import Trace, cape_analysis, events, fresh_loader, matched, summary  # noqa: F401 - a fixture

OLD, NEW = "C:\\Users\\u\\a.txt", "C:\\Users\\u\\b.txt"


def acted(ret, handle="0x5a0"):
    """A program that moves a file, deletes one, starts a service and makes one; `ret`: what each call returned."""
    trace = Trace(direct=True)
    trace.api("OpenServiceW", ["hSCManager=0x1", "lpServiceName=0x1:\"Spooler\"", "dwDesiredAccess=0x10"], ret=handle, module="sample.exe")
    trace.api("StartServiceW", [f"hService={handle}", "dwNumServiceArgs=0x0", "lpServiceArgVectors=0x0"], ret=ret, module="sample.exe")
    trace.api("CreateServiceW", ["hSCManager=0x1", "lpServiceName=0x1:\"evil\"", "lpDisplayName=0x1:\"evil\""], ret=ret, module="sample.exe")
    trace.api("MoveFileWithProgressW", [f"lpExistingFileName=0x1:{json.dumps(OLD)}", f"lpNewFileName=0x1:{json.dumps(NEW)}", "dwFlags=0x0"],
              ret=ret, module="sample.exe")
    trace.api("DeleteFileW", [f"lpFileName=0x1:{json.dumps(OLD)}"], ret=ret, module="sample.exe")
    return trace


def outcomes(trace):
    with gzip.open(trace.job / cape_analysis.CALLS_LOG, "rt") as f:
        return {r["api"]: r["status"] for r in map(json.loads, f) if not r["kernel"]}


def about_returns(results):
    return [(n["count"], n["what"]) for n in results.get("incomplete", []) if "did what they were for" in n["what"]]


CHANGED = [("move", "file"), ("delete", "file"), ("start", "service")]


@pytest.mark.parametrize("ret", ["0x0", "0x7ff600000000"])     # a BOOL is 32 bits, the rest of the register is left over
def test_what_a_call_that_failed_was_to_do_is_not_listed_as_done(tmp_path, ret):
    trace = acted(ret)
    results = trace.run(tmp_path, signatures=False)
    lists = summary(results)
    assert (lists["started_services"], lists["created_services"], lists["write_files"], lists["delete_files"]) == ([], [], [], [])
    assert {OLD, NEW} <= set(lists["files"])          # asked for they were
    assert [e[:2] for e in events(results)] == []
    assert {k: v for k, v in outcomes(trace).items() if k != "OpenServiceW"} == dict.fromkeys(
        ("StartServiceW", "CreateServiceW", "MoveFileWithProgressW", "DeleteFileW"), False)
    assert about_returns(results) == []


def test_control_what_succeeded_is(tmp_path):
    trace = acted("0x1")
    results = trace.run(tmp_path, signatures=False)
    lists = summary(results)
    assert (lists["started_services"], lists["created_services"], lists["write_files"]) == (["Spooler"], ["evil"], [NEW])
    assert lists["delete_files"] == [OLD] and set(CHANGED) <= {e[:2] for e in events(results)}
    assert set(outcomes(trace).values()) == {True} and about_returns(results) == []


def test_a_call_whose_return_is_not_in_the_trace_is_neither_and_the_report_says_so(tmp_path):
    """Left by an exception or for another stack, or still under way: a sample can choose that, so what it was to do is not left out."""
    trace = acted(None)
    results = trace.run(tmp_path, signatures=False)
    lists = summary(results)
    assert (lists["started_services"], lists["created_services"], lists["write_files"]) == (["Spooler"], ["evil"], [NEW])
    assert outcomes(trace)["StartServiceW"] is None and outcomes(trace)["DeleteFileW"] is None
    assert about_returns(results) == [(4, "whether some calls of the sample did what they were for: CreateServiceW, DeleteFileW, "
                                          "MoveFileWithProgressW, StartServiceW")]


@pytest.mark.parametrize("name,ret,linux,ok", [
    ("connect", "0xffffffffffffffff", False, True),         # one that does not wait says so of a connection under way
    ("DeviceIoControl", "0x0", False, True),
    ("RegSetValueExW", "0x5", False, False), ("RegSetValueExW", "0x0", False, True), ("GetLastError", "0x0", False, True),
    ("NtWriteFile", "0xc0000022", False, False), ("NtWriteFile", None, False, None), ("Sleep", None, False, None),
    ("ExitProcess", None, False, True), ("execve", None, True, True), ("execve", "0xffffffff", True, False), ("connect", None, True, None)])
def test_the_outcome_of_a_call(name, ret, linux, ok):
    assert _api_ok(name, ret, linux) is ok


# --- the signatures that ask for it ------------------------------------------------------------------------------------------

def lists_processes(times):
    trace = Trace(direct=True)
    for _ in range(times):
        trace.api("Process32FirstW", ["hSnapshot=0x1f0", "lppe=0x1"], ret="0x1", module="sample.exe")
        trace.api("Process32NextW", ["hSnapshot=0x1f0", "lppe=0x2"], ret="0x1", module="sample.exe")
        trace.api("Process32NextW", ["hSnapshot=0x1f0", "lppe=0x2"], ret="0x0", module="sample.exe")      # no more
    return trace


def test_a_list_of_processes_read_to_its_end_is_a_search_for_one_only_when_it_is_read_again_and_again(tmp_path, fresh_loader):  # noqa: F811
    assert "process_needed" not in matched(lists_processes(1).run(tmp_path))
    assert "process_needed" in matched(lists_processes(7).run(tmp_path))


def test_a_program_that_cannot_start_itself_for_want_of_exe_is_seen(tmp_path, fresh_loader):  # noqa: F811
    trace = Trace(direct=True, image="\\Users\\u\\Desktop\\sample")
    trace.api("CreateProcessInternalW", ["hUserToken=0x0", "lpApplicationName=0x1:\"C:\\\\Users\\\\u\\\\Desktop\\\\sample.exe\"",
                                         "lpCommandLine=0x1:\"sample.exe\""], ret="0x0", module="sample")
    assert "injection_needextension" in matched(trace.run(tmp_path))


# --- who made a call -----------------------------------------------------------------------------------------------------------

def test_a_caller_that_is_only_a_return_address_is_marked_and_the_report_makes_no_gap_of_it(tmp_path):
    trace = Trace(direct=True)
    trace.api("Sleep", ["dwMilliseconds=0x1"], ret="0x0")
    trace.api("GetTickCount", [], ret="0x1", module="sample.exe")
    trace.records[-2]["CallerKnown"] = "no"
    results = trace.run(tmp_path, signatures=False)
    with gzip.open(trace.job / cape_analysis.CALLS_LOG, "rt") as f:
        calls = {r["api"]: r for r in map(json.loads, f)}
    assert calls["Sleep"]["caller_known"] is False and calls["Sleep"]["caller"] == "0x7ff6a0001234"
    assert "caller_known" not in calls["GetTickCount"]
    assert not [n for n in results.get("incomplete", []) if "caller" in (n["what"] + n["why"]).lower()]
