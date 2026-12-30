"""Which process a call was given: by whose the handle is and not by how its number is written, and only by a call that was done."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import created, signed
from sandboxd.tests.test_sig_memory_creation import CHILD, PROCESS, THREAD, child, opened, wrote

CRT, RUNPE, SECTIONS = "injection_createremotethread", "injection_runpe", "section_mapping_injection"
VICTIM, HANDLE, OWN = 50, 0x1A4, 0xFFFFFFFFFFFFFFFF
DENIED = 0xC0000005


def allocated(uid, handle=HANDLE, ret=0, pid=130):
    return called(uid, pid, "NtAllocateVirtualMemory", ret=ret, ProcessHandle=handle, PageProtection=0x40,
                  outputs={"BaseAddress": 0x1F0000, "RegionSize": 0x1000})


def ran(uid, handle=HANDLE, ret=0):
    return called(uid, 130, "NtCreateThreadEx", ret=ret, ProcessHandle=handle, StartRoutine=0x1F0000, outputs={"ThreadHandle": 0x1D0})


def threads(uid, api, handle=THREAD, of=CHILD, ret=0, **given):
    return called(uid, 130, api, ret=ret, ThreadHandle=handle, resolved={"ThreadHandle": [f"ProcessId={of}", f"ThreadId={of + 4}"]}, **given)


def failed_creation(uid, **preset):
    """The kernel leaves the caller's variables as they were, and apimon reads them at the return."""
    return called(uid, 130, "NtCreateUserProcess", ret=0xC000000D, outputs=preset)


@pytest.mark.parametrize("alloc, write, run", [(HANDLE, HANDLE, HANDLE), (HANDLE | 1, HANDLE | 2, HANDLE | 3), (0x2F0, 0x2F0, 0x2F0),
                                               (HANDLE, 0x2F0, 0x2F4)])
def test_a_remote_thread_through_any_handle_to_the_victim(tmp_path, alloc, write, run):
    """With a tag bit set, and through duplicates (0x2f0, 0x2f4), whose numbers the trace does not have."""
    found = signed(tmp_path, opened(0x20, VICTIM), allocated(0x21, alloc), wrote(0x22, handle=write), ran(0x23, run))[0]
    assert CRT in found


def test_a_refused_creation_takes_no_handle_away(tmp_path):
    records = [opened(0x20, VICTIM), failed_creation(0x21, ProcessHandle=HANDLE), allocated(0x22), wrote(0x23, handle=HANDLE), ran(0x24)]
    found = signed(tmp_path, *records)[0]
    assert f"({VICTIM})" in str(found[CRT]["data"])
    hollow = [failed_creation(0x31, ProcessHandle=PROCESS, ThreadHandle=THREAD), *hollowed(0x32)]
    assert RUNPE in signed(tmp_path, *child(0x20, flags=4), *hollow)[0]


@pytest.mark.parametrize("refused", [0, 1, 2])
def test_control_an_injection_that_was_refused(tmp_path, refused):
    ret = [DENIED if i == refused else 0 for i in range(3)]
    steps = [allocated(0x21, ret=ret[0]), wrote(0x22, handle=HANDLE, ret=ret[1]), ran(0x23, ret=ret[2])]
    assert CRT not in signed(tmp_path, opened(0x20, VICTIM), *steps)[0]


def test_an_apc_names_its_victim(tmp_path):
    apc = threads(0x23, "NtQueueApcThread", 0x1B0, VICTIM, ApcRoutine=0x1F0000)
    found = signed(tmp_path, opened(0x20, VICTIM), allocated(0x21), wrote(0x22, handle=HANDLE), apc)[0]
    [line] = [d["injection"] for d in found[CRT]["data"] if "injection" in d]
    assert line.startswith("sample.exe(130) -> ") and line.endswith(f"({VICTIM})")


def hollowed(uid, process=PROCESS, thread=THREAD):
    return [called(uid, 130, "NtUnmapViewOfSection", ProcessHandle=process, BaseAddress=0x400000), wrote(uid + 1, handle=process),
            threads(uid + 2, "NtSetContextThread", thread), threads(uid + 3, "NtResumeThread", thread)]


@pytest.mark.parametrize("process, thread", [(PROCESS, THREAD), (PROCESS | 1, THREAD | 1), (0x2F0, 0x2F4)])
@pytest.mark.parametrize("win32", [True, False])
def test_a_child_hollowed_out_through_any_handle(tmp_path, process, thread, win32):
    found = signed(tmp_path, *child(0x20, flags=4, win32=win32), *hollowed(0x30, process, thread))[0]
    assert f"({CHILD})" in str(found[RUNPE]["data"])


def test_control_children_are_only_started(tmp_path):
    """One after another, each resumed by CreateProcess or by the program."""
    found = signed(tmp_path, *child(0x20), *child(0x28, flags=4), threads(0x30, "NtResumeThread"), opened(0x31, VICTIM))[0]
    assert not {CRT, RUNPE} & set(found)


# -- sections ----------------------------------------------------------------------------------------------------------------


def section(uid, handle=0x218, pid=130):
    return called(uid, pid, "NtCreateSection", SectionPageProtection=0x40, AllocationAttributes=0x8000000, outputs={"SectionHandle": handle})


def mapped(uid, into, handle=0x218, pid=130, ret=0):
    return called(uid, pid, "NtMapViewOfSection", ret=ret, SectionHandle=handle, ProcessHandle=into, PageProtection=0x40,
                  outputs={"BaseAddress": 0x1F0000, "ViewSize": 0x1000})


def test_a_section_mapped_here_and_there(tmp_path):
    for handle in (0x218, 0x219):
        found = signed(tmp_path, opened(0x20, VICTIM), section(0x21), mapped(0x22, OWN), mapped(0x23, HANDLE, handle))[0]
        assert f"({VICTIM})" in str(found[SECTIONS]["data"])


def test_control_a_number_that_is_another_section_s(tmp_path):
    """In another process, and in the same one after it was given out again; a view that was refused; its own handle to itself."""
    other = "C:\\Users\\u\\other.exe"
    begins = [opened(0x20, VICTIM), section(0x21), mapped(0x22, HANDLE)]
    assert SECTIONS not in signed(tmp_path, created(0x18, 130, 140, other, other), *begins, mapped(0x23, OWN, pid=140))[0]
    assert SECTIONS not in signed(tmp_path, *begins, section(0x23), mapped(0x24, OWN))[0]
    assert SECTIONS not in signed(tmp_path, opened(0x20, VICTIM), section(0x21), mapped(0x22, OWN), mapped(0x23, HANDLE, ret=DENIED))[0]
    assert SECTIONS not in signed(tmp_path, opened(0x20, 130), section(0x21), mapped(0x22, OWN), mapped(0x23, HANDLE))[0]
