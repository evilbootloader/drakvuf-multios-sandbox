"""Code that runs where no file is behind the memory: what a process allocated or mapped of its own, and what another made in it."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import created, signed
from sandboxd.tests.test_cape_split import rec
from sandboxd.tests.test_sig_memory_creation import CHILD, PROCESS, TOOL, child, got_into, opened

BASE, OWN, VICTIM, HANDLE = 0x1F0000, 0xFFFFFFFFFFFFFFFF, 50, 0x1A4
DECOMMIT, RELEASE = 0x4000, 0x8000
RW, RX, RWX, NOCACHE = 0x4, 0x20, 0x40, 0x200
LOADS, THREAD, APC, SENDS, MUTEX = ("unbacked_library_load", "thread_unbacked_memory", "unbacked_memory_apc_execution",
                                    "unbacked_memory_network_connection", "unbacked_mutex_creation")


def allocated(uid, handle=OWN, protection=RWX, base=BASE, size=0x10000, caller=None, ret=0, pid=130):
    return called(uid, pid, "NtAllocateVirtualMemory", ret=ret, caller=caller, ProcessHandle=handle, PageProtection=protection,
                  outputs={"BaseAddress": base, "RegionSize": size})


def freed(uid, base=BASE, size=0x10000, kind=RELEASE, handle=OWN, ret=0):
    return called(uid, 130, "ZwFreeVirtualMemory", ret=ret, ProcessHandle=handle, FreeType=kind,
                  outputs={"BaseAddress": base, "RegionSize": size})


def protected(uid, protection, handle=OWN, base=BASE, size=0x10000, ret=0):
    return called(uid, 130, "NtProtectVirtualMemory", ret=ret, ProcessHandle=handle, NewProtection=protection,
                  outputs={"BaseAddress": base, "RegionSize": size, "OldProtection": RW})


def calls_out(uid, at=BASE + 0x5010, pid=130):
    """What the code at `at` calls: one API of each of the three files whose signatures go by the caller."""
    return [called(uid, pid, "LdrLoadDll", caller=at, FileName="winhttp.dll"),
            called(uid + 1, pid, "CreateMutexW", ret=0x90, caller=at, lpName="m"),
            called(uid + 2, pid, "connect", caller=at, s=0x80)]


def threads(uid, start=BASE + 0x5000, handle=OWN):
    return called(uid, 130, "NtCreateThreadEx", ProcessHandle=handle, StartRoutine=start, outputs={"ThreadHandle": 0x1C4})


def loud(found):
    return {LOADS, THREAD, SENDS, MUTEX} & set(found)


@pytest.mark.parametrize("free", [
    dict(size=0x1000, kind=DECOMMIT), dict(ret=0xC00000F2, kind=3), dict(ret=0xC000009F, size=1), dict(handle=HANDLE),
    dict(base=0x5F0000)], ids=["one page", "no such kind", "refused", "of another process", "other memory"])
def test_shellcode_stays_known_whatever_else_is_freed(tmp_path, free):
    found = signed(tmp_path, opened(0x20, VICTIM), allocated(0x21), freed(0x22, **free), *calls_out(0x23), threads(0x28))[0]
    assert loud(found) == {LOADS, THREAD, SENDS, MUTEX}


@pytest.mark.parametrize("free", [dict(), dict(size=0), dict(base=BASE + 0x5000, size=0x1000, kind=DECOMMIT)])
def test_control_memory_given_back_is_nobody_s(tmp_path, free):
    """A module can be loaded there next. A size of 0: the whole of it."""
    assert not loud(signed(tmp_path, allocated(0x21), freed(0x22, **free), *calls_out(0x23), threads(0x28))[0])


# -- sections -----------------------------------------------------------------------------------------------------------------


def section(uid, file=0, attributes=0x8000000):
    return called(uid, 130, "NtCreateSection", FileHandle=file, AllocationAttributes=attributes, SectionPageProtection=RWX,
                  outputs={"SectionHandle": 0x218})


def mapped(uid, handle=OWN, protection=RX, caller=None, pid=130):
    return called(uid, pid, "NtMapViewOfSection", caller=caller, SectionHandle=0x218, ProcessHandle=handle, PageProtection=protection,
                  outputs={"BaseAddress": BASE, "ViewSize": 0x10000})


def test_shellcode_in_a_view_of_a_section_without_a_file(tmp_path):
    assert loud(signed(tmp_path, section(0x20), mapped(0x21), *calls_out(0x23), threads(0x28))[0]) == {LOADS, THREAD, SENDS, MUTEX}


@pytest.mark.parametrize("before", [[section(0x20, 0x54, 0x1000000), mapped(0x21)],
                                    [section(0x20), mapped(0x21), called(0x22, 130, "NtUnmapViewOfSection", ProcessHandle=OWN, BaseAddress=BASE)],
                                    [section(0x1F), section(0x20, 0x54), mapped(0x21)]], ids=["an image", "unmapped", "the number again"])
def test_control_a_view_of_a_file(tmp_path, before):
    assert not loud(signed(tmp_path, *before, *calls_out(0x23), threads(0x28))[0])


# -- memory of another process -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("made", [allocated(0x2A, PROCESS), called(0x2A, 130, "VirtualAllocEx", ret=BASE, hProcess=PROCESS, dwSize=0x10000,
                                                                   lpAddress=BASE, flProtect=RWX)])
@pytest.mark.parametrize("after", [[], [freed(0x4A, handle=PROCESS)]])
def test_what_injected_code_calls_is_its_target_s(tmp_path, made, after):
    """Though the injector takes the memory away again: its calls are looked at before its child's."""
    found = signed(tmp_path, *child(0x20, flags=4), created(0x26, 130, CHILD, TOOL, TOOL), made, *calls_out(0x40, pid=CHILD), *after)[0]
    assert loud(found) == {LOADS, SENDS, MUTEX}
    assert all(d["pid"] == CHILD for name in loud(found) for d in found[name]["data"] if d.get("type") == "call")


def test_control_a_handle_is_no_process(tmp_path):
    """Memory made through a handle whose number is the PID of a child."""
    found = signed(tmp_path, created(0x20, 130, HANDLE, TOOL, TOOL), opened(0x28, VICTIM), allocated(0x29, HANDLE), *calls_out(0x40, pid=HANDLE))[0]
    assert not loud(found)


def test_a_thread_and_an_apc_in_another_process(tmp_path):
    apc = called(0x24, 130, "NtQueueApcThread", ThreadHandle=0x1B0, ApcRoutine=BASE, resolved={"ThreadHandle": ["ProcessId=50", "ThreadId=54"]})
    for handles in ((HANDLE, HANDLE), (HANDLE, 0x2F0), (0x2F0, 0x2F4)):
        found = signed(tmp_path, opened(0x20, VICTIM), allocated(0x21, handles[0]), threads(0x23, handle=handles[1]), apc)[0]
        assert {THREAD, APC} <= set(found)
    # the address of a function of kernel32 there, where this process has memory of its own
    assert not {THREAD, APC} & set(signed(tmp_path, opened(0x20, VICTIM), allocated(0x21), threads(0x23, handle=HANDLE), apc)[0])


def test_an_exception_handler_in_such_memory(tmp_path):
    """By the name that is hooked: AddVectoredExceptionHandler is ntdll's RtlAddVectoredExceptionHandler. The one of .NET is in clr.dll."""
    for handler, does in ((BASE + 0x100, True), (0x7FF6A0001234, False)):
        adds = called(0x22, 130, "RtlAddVectoredExceptionHandler", ret=0x1C0, First=1, Handler=handler)
        assert ("unbacked_veh_registration" in signed(tmp_path, allocated(0x21), adds)[0]) is does


# -- protections --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("first, then, runs", [(RW, RX, True), (RW, RX | NOCACHE, True), (0x10, None, True), (0x80, None, True),
                                               (RX | 0x100, None, True), (RW, None, False), (RW, RW | 0x100, False), (RWX, RW, False)])
def test_a_thread_in_memory_made_executable_after(tmp_path, first, then, runs):
    changes = [] if then is None else [protected(0x22, then)]
    assert (THREAD in signed(tmp_path, allocated(0x21, protection=first), *changes, threads(0x23))[0]) is runs


def test_the_same_in_another_process_and_a_change_that_was_refused(tmp_path):
    records = [opened(0x20, VICTIM), allocated(0x21, HANDLE, RW), protected(0x22, RX, HANDLE), threads(0x23, handle=HANDLE)]
    assert THREAD in signed(tmp_path, *records)[0]
    assert THREAD not in signed(tmp_path, allocated(0x21, protection=RW), protected(0x22, RX, ret=0xC0000045), threads(0x23))[0]


# -- programs that make their code as they run ----------------------------------------------------------------------------------

CLR = 0x7FFA10000000
FRAMEWORK, DOTNET, JAVA = ("\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll",
                           "\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\8.0.1\\coreclr.dll",
                           "\\Program Files\\Java\\jre\\bin\\server\\jvm.dll")


def module(uid, name, base=CLR):
    return rec("apimon", uid, 130, Event="dll_loaded", DllName=name, DllBase=hex(base), Rva={})


def compiled(uid, runtime, caller=CLR + 0x2340):
    """The memory a JIT compiler asks for: ntdll's call may not be followed to who made it, Win32's returns to it."""
    inner = {**allocated(uid, protection=RWX, caller=0x7FF812001234), "CallerKnown": "no"}
    return [module(uid - 1, runtime), inner, called(uid + 1, 130, "VirtualAlloc", ret=BASE, caller=caller, lpAddress=BASE, dwSize=0x10000, flProtect=RWX)]


@pytest.mark.parametrize("runtime", [FRAMEWORK, DOTNET, JAVA])
def test_control_the_code_of_a_dotnet_and_a_java_program(tmp_path, runtime):
    assert not loud(signed(tmp_path, *compiled(0x21, runtime), *calls_out(0x24), threads(0x28))[0])


def test_control_the_code_of_a_dotnet_program_that_was_injected_into(tmp_path):
    """The compiler in it is still the guest's own."""
    there = [{**r, "PID": VICTIM} for r in (*compiled(0x21, FRAMEWORK), *calls_out(0x24), threads(0x28))]
    found, results = signed(tmp_path, *got_into(0x18, VICTIM), *there)
    assert [f["target_pid"] for f in results["trace_split"]["followed"]] == [VICTIM]
    assert not {LOADS, SENDS, MUTEX} & set(found)


def test_control_a_runtime_that_maps_its_code_twice(tmp_path):
    """.NET 7: a section of its own, written in one view and run in another."""
    view = {**mapped(0x22, caller=0x7FF812001234), "CallerKnown": "no"}
    assert not loud(signed(tmp_path, module(0x20, DOTNET), section(0x21), view, *calls_out(0x24), threads(0x28))[0])


@pytest.mark.parametrize("runtime, caller", [(FRAMEWORK, 0x7FF6A0001234), ("\\Users\\u\\AppData\\Local\\clr.dll", CLR + 0x2340),
                                             (FRAMEWORK, CLR + 0x5000000)], ids=["the sample's own", "its own clr.dll", "beyond it"])
def test_a_runtime_that_is_only_loaded_hides_nothing(tmp_path, runtime, caller):
    found = signed(tmp_path, *compiled(0x21, runtime, caller), *calls_out(0x24), threads(0x28))[0]
    assert loud(found) == {LOADS, THREAD, SENDS, MUTEX}
