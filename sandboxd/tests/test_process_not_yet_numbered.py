"""What a creator does in a new process before the kernel gives it its PID is the new process's.

Seen in every Windows run (2026-12-29): the creator's thread allocates in the child's address space, and the engine prints PID 0
with the child's name and parent. The first such record made a process with PID 0, all others went to it, and where that first one
had a sample process for its parent the report listed a process of the sample's with PID 0 (2 of 6 runs).
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_noise import PING, SAMPLE, created, launched, run
from sandboxd.tests.test_cape_split import by_pid, rec, split

CALC, VOLUME = "C:\\Windows\\System32\\calc.exe", "\\Device\\HarddiskVolume2"


def unnumbered(uid, tid, image=PING, ppid=130, mode="Kernel", **more):
    """NtAllocateVirtualMemory as the engine prints it there: the creator's thread, the child's image and parent."""
    return {**rec("syscall", uid, 0, tid=tid, ppid=ppid, method="NtAllocateVirtualMemory", Module="nt", Syscall=24, PreviousMode=mode,
                  ProcessHandle="0xffffffffffffffff", **more), "ProcessName": VOLUME + image[2:]}


def by(tid, record):
    return {**record, "TID": tid}


def calls(result, pid):
    return [r.get("BaseAddress") for r in by_pid(result).get(pid, ()) if r.get("Method") == "NtAllocateVirtualMemory"]


def test_it_is_the_process_its_thread_creates_next(tmp_path):
    """Two at a time with one image under one parent, as services.exe starts its svchost.exe: the thread tells them apart."""
    result = split(tmp_path, *launched(
        unnumbered(0x20, 7, BaseAddress="0x7"), unnumbered(0x21, 8, BaseAddress="0x8"),
        by(8, created(0x22, 130, 141, PING, PING)), by(7, created(0x23, 130, 140, PING, PING)),
        unnumbered(0x24, 7, BaseAddress="0x77"), by(7, created(0x25, 130, 142, PING, PING))), kernel_syscalls=True)
    assert (calls(result, 140), calls(result, 141), calls(result, 142)) == (["0x7"], ["0x8"], ["0x77"])
    assert not [p for p in result.tree.processes if p.pid == 0]


NONE_FOLLOWS = {
    "no-creation": [],
    "failed": [by(7, {**created(0x21, 130, 0, PING, PING), "Status": "0xc0000022"}), by(7, created(0x22, 130, 140, PING, PING))],
    "another-image": [by(7, created(0x21, 130, 140, CALC, CALC))],
    "another-parent": [by(7, created(0x21, 100, 140, PING, PING))],
    "another-thread": [by(9, created(0x21, 130, 140, PING, PING))],
    "long-after": [{**by(7, created(0x21, 130, 140, PING, PING)), "TimeStamp": "9000.0"}],
}


@pytest.mark.parametrize("then", NONE_FOLLOWS)
def test_where_none_follows_it_is_kept_apart_and_not_shown_as_the_samples(tmp_path, then):
    result = split(tmp_path, *launched(unnumbered(0x20, 7, mode="User", BaseAddress="0x7"), *NONE_FOLLOWS[then]))
    assert 0 not in result.sample_pids and not [seqid for seqid in result.files if result.tree.processes[seqid].pid == 0]
    if NONE_FOLLOWS[then]:
        assert calls(result, 140) == []


def test_the_report_lists_no_process_with_pid_0(tmp_path):
    results = run(tmp_path, *launched(
        unnumbered(0x20, 7, mode="User"), by(7, created(0x21, 130, 140, PING, PING)), unnumbered(0x22, 7, image=SAMPLE, mode="User")))
    assert sorted(p["process_id"] for p in results["behavior"]["processes"]) == [100, 110, 120, 130, 140]


def test_procmons_own_record_makes_none_either(tmp_path):
    protect = {**rec("procmon", 0x20, 0, tid=7, ppid=130, method="NtProtectVirtualMemory"), "ProcessName": VOLUME + PING[2:]}
    result = split(tmp_path, *launched(protect, by(7, created(0x21, 130, 140, PING, PING))))
    assert 0 not in result.sample_pids and "NtProtectVirtualMemory" in [r.get("Method") for r in by_pid(result)[140]]
