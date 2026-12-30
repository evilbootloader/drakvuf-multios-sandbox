"""A package manager's work is the sample's as soon as the sample has a hand in it: in the process, in the code it loads, in the
file it is, in what it was told to install and where from.

The records are those of test_package_manager_exemption.py, which has the controls: an ordinary `apt-get install`, a repository's
package given to dpkg, a vendor's package. What is new here is the ways round it (audit of 2026-12)."""
from __future__ import annotations

import json

import pytest

from sandboxd.tests.test_cape_signatures_linux import NR, Trace, fresh_loader, needs_tree  # noqa: F401  (a fixture)
from sandboxd.tests.test_package_manager_exemption import (
    BOTH, CRON, SAMPLE, SSHD, STEERED, apt_installs, because, execs, persists, quiet, renames, run, runs, says, sweeps, unpacks, writes,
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


# --- in the code it loads --------------------------------------------------------------------------------------------

LIBS = "/usr/lib/x86_64-linux-gnu"
UPGRADE, PYTHON = "/usr/bin/unattended-upgrade", "/usr/bin/python3.12"


def maps(trace, on, path):
    """ld.so and Python over a library: filetracer has the kernel's path of the file that is mapped to run (l-probe3)."""
    trace.syscall("mmap", on=on, ret="0x7f0000000000", addr="0x7f0000000000", length="0x1000", prot="PROT_READ | PROT_EXEC",
                  flags="0x812", fd="0x3", offset="0x0",
                  filetracer={"FileName": path, "FileHandle": 3, "flags": "2066", "prot": "5"})


def upgrades(trace, pid, env="PWD=/", cwd="/"):
    return runs(trace, pid, UPGRADE, f"/usr/bin/python3 {UPGRADE} -v", PYTHON, env=env, cwd=cwd)


@pytest.mark.parametrize("path", [".", "lib", "/usr/lib/x:.", "../x", "/usr/lib/../../tmp/x"])
def test_a_library_path_that_starts_at_the_samples_directory(tmp_path, fresh_loader, path):
    trace = Trace(image=SAMPLE)
    persists(trace, on=runs(trace, 101, DPKG, "dpkg --version", env=f"LD_LIBRARY_PATH={path},PWD=/", cwd="/tmp/x"))
    assert BOTH <= set(run(trace, tmp_path))


@pytest.mark.parametrize("env", ["LD_LIBRARY_PATH=/usr/local/lib:,PWD=/", "LD_LIBRARY_PATH=:/usr/local/lib,PWD=/",
                                 "LD_LIBRARY_PATH=/usr/lib/$LIB,PWD=/", "PWD=/"])
@pytest.mark.parametrize("library, whose", [("/tmp/x/libselinux.so.1", BOTH), (f"{LIBS}/libselinux.so.1", set())], ids=["own", "control"])
def test_a_library_is_the_samples_by_the_file_and_not_by_the_variable(tmp_path, fresh_loader, env, library, whose):
    """An empty part is the working directory as well, and `export LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH` makes one by
    accident: what is loaded decides."""
    trace = Trace(image=SAMPLE)
    dpkg = runs(trace, 101, DPKG, "dpkg --configure -a", env=env, cwd="/tmp/x")
    maps(trace, dpkg, library)
    persists(trace, on=dpkg)
    assert set(run(trace, tmp_path)) & BOTH == whose


def test_a_preloaded_library_that_the_sample_put_among_the_systems(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, f"{LIBS}/e.so")
    dpkg = runs(trace, 101, DPKG, "dpkg --version", env="LD_PRELOAD=e.so,PWD=/")
    maps(trace, dpkg, f"{LIBS}/e.so")
    writes(trace, CRON, on=dpkg)
    assert "linux_persistence_cron" in run(trace, tmp_path)


@pytest.mark.parametrize("module", ["/tmp/evil/apt_pkg.py", "/tmp/evil/__pycache__/apt_pkg.cpython-312.pyc",
                                    "/root/.local/lib/python3.12/site-packages/x.pth", "/var/tmp/e.zip"])
def test_a_python_one_that_opens_a_module_of_the_samples(tmp_path, fresh_loader, module):
    """PYTHONPATH and HOME led there, and procmon prints neither."""
    trace = Trace(image=SAMPLE)
    upgrades(trace, 101)
    trace.open(module, flags="0x80000", on=101)
    persists(trace, on=101)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_python_one_with_a_module_the_sample_put_among_the_systems(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/usr/lib/python3/dist-packages/x.pth")
    upgrades(trace, 101)
    trace.open("/usr/lib/python3/dist-packages/x.pth", flags="0x80000", on=101)
    persists(trace, on=101)
    assert BOTH <= set(run(trace, tmp_path))


@pytest.mark.parametrize("env, whose", [("PYTHONPATH=/tmp/evil.dat", BOTH), ("PYTHONPATH=/usr/lib/python3:evil", BOTH),
                                        ("PYTHONHOME=/usr", set()), ("PYTHONPATH=:/usr/lib/python3/dist-packages:", set())])
def test_a_python_one_told_by_a_variable(tmp_path, fresh_loader, env, whose):
    trace = Trace(image=SAMPLE)
    persists(trace, on=upgrades(trace, 101, env=env + ",PWD=/", cwd="/tmp"))
    assert set(run(trace, tmp_path)) & BOTH == whose


def test_control_an_ordinary_unattended_upgrade(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    upgrades(trace, 101, env="LD_LIBRARY_PATH=,PWD=/")
    maps(trace, 101, f"{LIBS}/libc.so.6")
    for module in ("/usr/lib/python3.12/os.py", "/usr/lib/python3/dist-packages/__pycache__/lsb_release.cpython-312.pyc",
                   "/usr/lib/python3/dist-packages/distutils-precedence.pth", "/etc/python3.12/sitecustomize.py"):
        trace.open(module, flags="0x80000", on=101)
    maps(trace, 101, "/usr/lib/python3/dist-packages/apt_pkg.cpython-312-x86_64-linux-gnu.so")
    writes(trace, "/tmp/apt.conf.Xa1", on=101)
    trace.open("/tmp/apt.conf.Xa1", on=101)
    unpacks(trace, runs(trace, 102, DPKG, f"{DPKG} --unpack --auto-deconfigure /var/cache/apt/archives/foo.deb", by=101), CRON, SSHD)
    unpacks(trace, 101, "/etc/cron.d/own")
    found = run(trace, tmp_path)
    assert [says(found, path) for path in (CRON, SSHD, "/etc/cron.d/own")] == [[], [], []]


@pytest.mark.parametrize("library, whose", [("/tmp/x/libproc2.so.0", True), (f"{LIBS}/libproc2.so.0", False)], ids=["own", "control"])
def test_a_process_tool_that_loads_the_samples_library(tmp_path, fresh_loader, library, whose):
    trace = Trace(image=SAMPLE)
    top = runs(trace, 101, "/usr/bin/top", "top -b", env="LD_LIBRARY_PATH=/usr/lib/x:,PWD=/", cwd="/tmp/x")
    maps(trace, top, library)
    sweeps(trace, on=top)
    assert ("linux_proc_killer_scan" in run(trace, tmp_path)) == whose
