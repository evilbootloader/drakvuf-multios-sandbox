"""A package manager's work is the sample's as soon as the sample has a hand in it: in the process, in the code it loads, in the
file it is, in what it was told to install and where from.

The records are those of test_package_manager_exemption.py, which has the controls: an ordinary `apt-get install`, a repository's
package given to dpkg, a vendor's package. What is new here is the ways round it (audit of 2026-12)."""
from __future__ import annotations

import json

import pytest

from sandboxd.tests.test_cape_signatures_linux import NR, Trace, fresh_loader, needs_tree  # noqa: F401  (a fixture)
from sandboxd.tests.test_package_manager_exemption import (
    BOTH, CRON, SAMPLE, SSHD, STEERED, apt_installs, because, execs, persists, quiet, renames, run, runs, says, unpacks, writes,
)

pytestmark = needs_tree
NR.update({"clone": 56, "process_vm_writev": 311, "move_mount": 429, "mkdir": 83})
DPKG = "/usr/bin/dpkg"


def pokes(trace, by, into):
    trace._record("ptracemon", by, "ptrace", Type="PTRACE_POKETEXT", TargetPID=into, TargetProcessName=DPKG)


# --- in the process --------------------------------------------------------------------------------------------------

def test_a_fork_of_one_the_sample_wrote_into(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --version")
    pokes(trace, trace.pid, 101)
    trace.clone(101, 102)
    persists(trace, on=102)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_genuine_one_that_a_fork_of_a_taken_one_starts_with_the_samples_package(tmp_path, fresh_loader):
    """The taken dpkg wrote the package: it is no package manager's file."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --version")
    pokes(trace, trace.pid, 101)
    writes(trace, "/var/cache/apt/archives/x.deb", on=101)
    unpacks(trace, runs(trace, 102, DPKG, "dpkg -i /var/cache/apt/archives/x.deb", by=101), CRON)
    assert says(run(trace, tmp_path), CRON)


def test_one_that_a_later_process_of_the_samples_writes_into(tmp_path, fresh_loader):
    """The signatures read one process after the other, dpkg's calls before the injector's: trace_split has told them (`followed`)."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --version")
    trace.clone(trace.pid, 105)
    trace.syscall("process_vm_writev", on=105, ret="0x10", pid=hex(101), local_iov="0x7ffc1000", liovcnt="0x1", remote_iov="0x7ffc2000",
                  riovcnt="0x1", flags="0x0")
    persists(trace, on=101)
    found = run(trace, tmp_path)
    assert says(found, CRON) and says(found, SSHD)


def test_the_number_of_a_clone_in_another_namespace_is_not_the_process_that_has_it(tmp_path, fresh_loader):
    """dpkg forks in a PID namespace the sample made, where the next number is the sample's to choose: that of its own process."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --configure -a")
    trace.clone(trace.pid, 103)
    trace._record("procmon", 101, "kernel_clone", Flags="(null)", Signal=17, SignalStr="SIGCHLD", NewPid=103)
    trace.names[103] = SAMPLE
    persists(trace, on=103)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_clone_that_failed_is_no_process(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    trace._record("procmon", trace.pid, "kernel_clone", Flags="(null)", Signal=17, SignalStr="SIGCHLD", NewPid=(1 << 64) - 11)
    persists(trace)
    assert BOTH <= set(run(trace, tmp_path))
    from modules.signatures.drakvuf_utils import FdTable
    table, clone = FdTable(), {"syscall": "kernel_clone", "thread_id": 1}
    for number, known in (((1 << 64) - 11, {1}), (-11, {1}), (0, {1}), (7, {1, 7})):
        table.feed({**clone, "arguments": [{"name": "NewPid", "value": str(number)}]}, 1)
        assert set(table.fds) == known


def test_control_a_fork_of_an_ordinary_one(tmp_path, fresh_loader):
    """Also one that outlives it, and has PPID 1 then."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --configure -a")
    trace.clone(101, 102)
    unpacks(trace, 102, CRON)
    trace._record("procmon", 101, "do_exit", ExitStatus=0, ExitStatusStr="SUCCESS")
    unpacks(trace, 102, "/etc/cron.d/late")
    found = run(trace, tmp_path)
    assert says(found, CRON) == [] and says(found, "/etc/cron.d/late") == []
