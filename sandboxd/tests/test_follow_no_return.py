"""A write into another process whose return the trace does not have is said, not dropped.

The engine prints a call's return where it returns. A thread killed inside process_vm_writev, or one that waits there for a page
that never comes (userfaultfd), has written the pieces before that and returns to nobody. Until 2026-12-29 such a call was no
write, memdump's record of it was left out for the call's own, and `followed` and `transfers_unresolved` had no word of it.
"""
from __future__ import annotations

from sandboxd.guests import TargetOs
from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_follow_injection import CRON, incomplete, ptrace_call, ptraced, touched, transfers, unresolved, vm_write
from sandboxd.tests.test_report_attribution import UBIN, forked, linux, linux_job, pids, report_of

VM, POKE = "process_vm_writev into 60, its return not in the trace", "ptrace PTRACE_POKETEXT into 60, its return not in the trace"
OTHER = linux("sysret", 0x18, 1, 0, "/usr/lib/systemd/systemd", "read", Module="linux", Syscall=0, Ret="0x1")


def entered(uid, target, tid=100):
    """process_vm_writev's record, and no return; what memdump saw of it."""
    call = vm_write(uid, target)[0]
    return ({**call, "TID": tid},
            {**linux("memdump", uid, 100, 1, UBIN, "do_syscall_64", Syscall="process_vm_writev",
                     DumpReason="Remote process memory write", TargetPID=target), "TID": tid})


def test_a_write_that_never_returned(tmp_path):
    results = report_of(tmp_path, OTHER, *linux_job(*entered(0x20, 60), touched(0x22, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and pids(results) == {100}
    assert unresolved(results) == [(100, VM)]
    assert ("processes the sample may have taken over", None) in incomplete(results)


def test_one_before_another_call_of_its_thread(tmp_path):
    """The next call on the thread took its place without a word."""
    results = report_of(tmp_path, OTHER, *linux_job(*entered(0x20, 60), *vm_write(0x22, 70, ret="0xffffffffffffffff")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and unresolved(results) == [(100, VM)]


def test_a_ptrace_call_that_never_returned(tmp_path):
    entry, call, _ = ptrace_call(0x20, "PTRACE_POKETEXT", 4, "0x0", TargetPID=60, TargetTID=60)
    results = report_of(tmp_path, OTHER, *linux_job(entry, call), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and unresolved(results) == [(100, POKE)]


def test_what_is_known_or_nobodys_is_not_said(tmp_path):
    """Its own child, killed under a debugger's hands; a write the target was followed for already; a call that says it was
    refused; a daemon's."""
    entry, call, _ = ptrace_call(0x24, "PTRACE_POKETEXT", 4, "0x0", TargetPID=110, TargetTID=110)
    daemon = {**vm_write(0x40, 60)[0], "PID": 70, "TID": 70}
    results = report_of(tmp_path, OTHER, *linux_job(
        forked(0x20, 100, 110, UBIN), *entered(0x22, 110), entry, call,
        *vm_write(0x30, 60), *entered(0x32, 60, tid=101), *vm_write(0x36, 70, ret="0xffffffffffffffff"), daemon), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "process_vm_writev")] and unresolved(results) == []
    assert "incomplete" not in results


def test_a_trace_without_returns_takes_a_call_as_made(tmp_path):
    results = report_of(tmp_path, *linux_job(entered(0x20, 60)[0], ptraced(0x22, "PTRACE_POKETEXT", TargetPID=70, TargetTID=70)),
                        os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "process_vm_writev"), (100, 70, "ptrace PTRACE_POKETEXT")] and unresolved(results) == []
