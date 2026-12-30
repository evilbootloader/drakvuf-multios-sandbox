"""A process is the sample's from the moment its code could run there, whatever thread was made to run later.

What runs code put into a process need be no call into it: a queue of its own thread pool, a pointer its threads call through.
Of a pair of processes that also had a thread made to run, only what came after that thread counted, so a harmless APC a minute
later moved the moment, and what the process did in between was left out as done "before the sample was in it"
(until 2026-12-29).
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_noise import followed, key_set, launched, run, service
from sandboxd.tests.test_cape_split import running
from sandboxd.tests.test_follow_injection import incomplete, keys, remote_writes, written_into
from sandboxd.tests.test_follow_section_view import maps, protects

ALLOCATED = service(0x20, 130, "NtAllocateVirtualMemory", ProcessHandle="0x1c4", Protect="0x40", TargetPID=50)
APC = service(0x40, 130, "NtQueueApcThread", ThreadHandle="0x2f4", ApcRoutine="0x1000", TargetPID=50, TargetTID=51)


@pytest.mark.parametrize("prepared, after", (
    ([*ALLOCATED, *written_into(0x22, 50)], "NtWriteVirtualMemory"),
    ([*written_into(0x20, 50, executable=0), *protects(0x22, 50)], "NtWriteVirtualMemory"),
    (maps(0x22, 50, "0x20"), "an executable section mapped (NtMapViewOfSection)")), ids=("write", "data", "section"))
def test_an_apc_long_after_the_code_does_not_move_the_moment(tmp_path, prepared, after):
    results = run(tmp_path, *launched(
        key_set(0x1e, 50, "ExplorersOwn"), *prepared, key_set(0x30, 50, "ByTheSampleInExplorer"), *APC,
        key_set(0x50, 50, "AndAfterTheApc")))
    assert followed(results) == [(130, 50, f"APC queued to a thread (NtQueueApcThread) after {after}")]
    assert "ByTheSampleInExplorer" in keys(results) and "AndAfterTheApc" in keys(results)
    assert "ExplorersOwn" not in keys(results)
    assert ("what explorer.exe (PID 50) did before the sample was in it", 1) in incomplete(results)


def test_what_the_source_did_before_it_was_the_samples_moves_nothing(tmp_path):
    """svchost writes code into the spooler and starts a thread there, as itself; the sample gets into svchost, which then starts
    a thread in the spooler: that thread is the moment."""
    results = run(tmp_path, *launched(
        running(60, 4, "svchost.exe"), running(70, 4, "spoolsv.exe"),
        *service(0x20, 60, "NtAllocateVirtualMemory", ProcessHandle="0x1c4", Protect="0x40", TargetPID=70), *written_into(0x22, 70, source=60),
        *service(0x24, 60, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1000", TargetPID=70),
        key_set(0x26, 70, "TheSpoolersOwn"),
        *service(0x30, 130, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1000", TargetPID=60),
        key_set(0x32, 70, "StillTheSpoolersOwn"),
        *service(0x40, 60, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1000", TargetPID=70),
        key_set(0x42, 70, "ByTheSampleInTheSpooler")))
    assert [(pid, target) for pid, target, _ in followed(results)] == [(130, 60), (60, 70)]
    assert "ByTheSampleInTheSpooler" in keys(results) and "SpoolersOwn" not in keys(results)


def test_plain_data_and_a_thread_later_begin_at_the_thread(tmp_path):
    """The name of a library for LoadLibrary: nothing of it runs before the thread does."""
    results = run(tmp_path, *launched(
        *written_into(0x20, 50, executable=0), key_set(0x30, 50, "ExplorersOwn"),
        *service(0x40, 130, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1000", TargetPID=50),
        key_set(0x50, 50, "ByTheSampleInExplorer")))
    assert followed(results) == [(130, 50, "remote thread (NtCreateThreadEx) after NtWriteVirtualMemory")]
    assert "ExplorersOwn" not in keys(results) and remote_writes(results) == []
