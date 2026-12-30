"""A call that puts code into another process and fails, in a trace without system calls' returns, as every Windows job's is.

apimon has what the call returned to the program. Until 2026-12-30 nobody read it, and the report said "made executable" of a call that the
kernel had refused (0xc000004e, on a clone). The value is read in the program, so a sample can put a failure there itself: it is said, and the
process is followed all the same.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_noise import api, followed, key_set, launched, run, service
from sandboxd.tests.test_follow_injection import NO_TRIGGER, keys, remote_writes

EXECUTE_READ, READWRITE = "0x20", "0x4"


def call(uid, name, ret="0x0", hooked=True, **arguments):
    """The syscall plugin's record, and apimon's at the return; no sysret."""
    at_entry = service(uid, 130, name, ProcessHandle="0x1c4", TargetPID=50, **arguments)[0]
    return (at_entry, *([api(uid + 1, 130, name, ret=ret, ProcessHandle="0x1c4")] if hooked else []))


def written(uid, **given):
    return call(uid, "NtWriteVirtualMemory", BaseAddress="0x1f0000", BufferSize="0x200", TargetExecutable=0, **given)


def protected(uid, **given):
    return call(uid, "NtProtectVirtualMemory", NewProtectWin32=EXECUTE_READ, **given)


HOW = "memory of it written (NtWriteVirtualMemory) and made executable (NtProtectVirtualMemory{})"


@pytest.mark.parametrize("calls, said", (
    ((written(0x20), protected(0x22)), ""),
    ((written(0x20), protected(0x22, ret="0xc000004e")), ", which returned 0xc000004e to the program"),
    ((written(0x20), protected(0x22, hooked=False)), ""),
    # The one that worked is the one that counts, whichever came first
    ((written(0x20), protected(0x22, ret="0xc000004e"), protected(0x24)), ""),
    ((written(0x20), protected(0x22), protected(0x24, ret="0xc000004e")), "")),
    ids=("worked", "refused", "a-direct-call", "again-and-worked", "worked-and-again"))
def test_what_the_program_was_told_is_said_and_the_process_followed(tmp_path, calls, said):
    results = run(tmp_path, *launched(*(r for c in calls for r in c), key_set(0x2a, 50, "ByTheSampleInExplorer")))
    assert followed(results) == [(130, 50, f"{HOW.format(said)}: {NO_TRIGGER}")]
    assert "ByTheSampleInExplorer" in keys(results)


def test_a_refused_mapping_is_said_as_that(tmp_path):
    results = run(tmp_path, *launched(*call(0x20, "NtMapViewOfSection", ret="0xc0000018", SectionHandle="0x90", Win32Protect=READWRITE)))
    assert remote_writes(results) == [(130, 50, "NtMapViewOfSection, which returned 0xc0000018 to the program")]
