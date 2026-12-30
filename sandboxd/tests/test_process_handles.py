"""Whose a process handle is, for the calls given one: a number that was given back may be another process's."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import NR, Trace, argument, fresh_loader, matched  # noqa: F401 - a fixture

NR.update({"NtClose": 15, "NtDuplicateObject": 60, "NtReadVirtualMemory": 63, "NtOpenProcess": 38})
OWN = "0xffffffffffffffff"


def opens(trace, pid, handle="0x18c"):
    return trace.api("OpenProcess", ["dwDesiredAccess=0x10", "bInheritHandle=0x0", f"dwProcessId={pid:#x}"], ret=handle)


def reads(trace, handle="0x18c"):
    return trace.api("ReadProcessMemory", [f"hProcess={handle}", "lpBaseAddress=0x1000", "lpBuffer=0x5ffd20:\"MZ\"", "nSize=0x2",
                                           "lpNumberOfBytesRead=0x0"], ret="0x1")


def duplicates(trace, source, options, source_process=OWN):
    """win_syscalls::print_syscall: `TargetHandle` is the address the new handle is written to."""
    return trace.service("NtDuplicateObject", {
        "SourceProcessHandle": source_process, "SourceHandle": source, "TargetProcessHandle": OWN, "TargetHandle": "0x5ffd10",
        "DesiredAccess": "0x0", "HandleAttributes": "0x0", "Options": options})


def of(trace, tmp_path):
    trace.run(tmp_path, signatures=False)
    return argument(trace, "ReadProcessMemory", "ProcessId")


@pytest.mark.parametrize("source, options, source_process, left", [
    ("0x18c", "0x3", OWN, []), ("0x18c", "0x1", OWN, []), ("0x18e", "0x3", OWN, []),        # the two lowest bits are not read
    ("0x18c", "0x2", OWN, ["100"]), ("0x190", "0x3", OWN, ["100"]),                         # not closed; another handle
    ("0x18c", "0x3", "0x2f0", ["100"]),                                                     # another process's handle of that number
])
def test_a_handle_closed_by_its_duplication_is_no_longer_the_one_it_was(tmp_path, source, options, source_process, left):
    trace = reads(duplicates(opens(Trace(direct=True), 100), source, options, source_process))
    assert of(trace, tmp_path) == left


def test_a_handle_closed_with_a_low_bit_set_is_closed(tmp_path):
    assert of(reads(opens(Trace(direct=True), 100).service("NtClose", {"Handle": "0x18d"})), tmp_path) == []


def test_a_read_of_another_process_through_the_number_of_a_handle_to_itself(tmp_path, fresh_loader):  # noqa: F811
    trace = duplicates(opens(Trace(direct=True), 100), "0x18c", "0x3")
    duplicates(trace, "0x54", "0x2", source_process="0x2f0")       # another program's handle to the victim, given the free number
    assert "reads_memory_remote_process" in matched(reads(trace).run(tmp_path))


def test_control_a_read_of_itself_is_not_one_of_another(tmp_path, fresh_loader):  # noqa: F811
    assert "reads_memory_remote_process" not in matched(reads(opens(Trace(direct=True), 100)).run(tmp_path))


def reads_natively(trace, handle, **whose):
    """The kernel's side has the owner of the handle, apimon's has the handle alone."""
    trace.service("NtReadVirtualMemory", {"ProcessHandle": handle, "BaseAddress": "0x1000", "Buffer": "0x5ffd20", "BufferSize": "0x2",
                                          "NumberOfBytesRead": "0x0", **whose})
    return trace.api("NtReadVirtualMemory", [f"ProcessHandle={handle}", "BaseAddress=0x1000", "Buffer=0x5ffd20", "NumberOfBytesToRead=0x2",
                                             "NumberOfBytesRead=0x0"])


@pytest.mark.parametrize("handle, whose, said", [
    ("0x2f0", {"TargetPID": 50}, ["50"]),               # inherited or duplicated: no call gave it to this process
    ("0x2f0", {"TargetPID": None}, []), ("0x2f0", {}, []),      # nothing there; an engine that does not say
    (OWN, {"TargetPID": 100}, ["100"])])
def test_a_handle_that_no_call_gave_is_the_one_the_engine_read(tmp_path, handle, whose, said):
    trace = reads_natively(Trace(direct=True), handle, **whose)
    trace.run(tmp_path, signatures=False)
    assert argument(trace, "NtReadVirtualMemory", "ProcessId") == said


def test_a_read_through_an_inherited_handle_names_its_victim(tmp_path, fresh_loader):  # noqa: F811
    trace = reads_natively(Trace(direct=True), "0x2f0", TargetPID=50)
    found = matched(trace.run(tmp_path))["reads_memory_remote_process"]
    assert "50" in str(found["data"]) and "0x2f0" not in str(found["data"])


def test_a_process_opened_by_ntdlls_own_function_is_known_by_its_handle(tmp_path):
    """Where the trace has no record of procmon's for the call."""
    trace = Trace(direct=True).api("NtOpenProcess", ["ProcessHandle=0x18c", "DesiredAccess=0x10", "ObjectAttributes=0x5ffd40", "ProcessId=50"])
    assert of(reads(trace), tmp_path) == ["50"]
