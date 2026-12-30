"""A clone that failed made nobody, and two processes that had one number are two."""
from __future__ import annotations

from sandboxd.tests.linux_guest import NR, Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import matched, needs_tree

pytestmark = needs_tree
NR.update({"setsid": 112, "exit_group": 231, "rt_sigaction": 13})
ERROR = 0xFFFFFFFFFFFFFFF5


def test_a_daemon_whose_parent_tried_to_fork_once_more(tmp_path):
    """The failed clone is no child, and the one made before it is still the last."""
    g = Guest()
    fd = g.openat("/etc/hostname", 0)
    g.clone(101)
    g.by_fd("close", fd)
    g.clone_record(ERROR)
    g.syscall("exit_group", error_code=0)
    g.syscall("setsid", 101, 101)
    assert "linux_daemonize" in matched(g.report(tmp_path))


def ends(g, on):
    g.uid += 1
    g._record("procmon", on, "do_exit", ExitStatus=0, ExitStatusStr="EXIT_SUCCESS")
    g.uid += 2000


def handles(g, on, *signals):
    for signum in signals:
        g.syscall("rt_sigaction", 0, on, signum=signum, act=0x7FFC0000, oldact=0, sigsetsize=8)


def test_a_sigtrap_handler_of_a_process_whose_number_a_go_program_had_next(tmp_path):
    """Who handles every signal handles SIGTRAP with the rest: that is asked of each process, and the call shown is its own."""
    g = Guest()
    g.clone(101)
    handles(g, 101, 5)
    ends(g, 101)
    g.clone(101)
    g.execve("/usr/bin/docker", ["docker"], [], on=101)
    handles(g, 101, *range(1, 32))
    results = g.report(tmp_path)
    first, second = (p["seqid"] for p in results["behavior"]["processes"] if p["process_id"] == 101)
    marks = [d for d in matched(results)["linux_antidebug_sigtrap_handler"]["data"] if d.get("type") == "call"]
    assert [m["seqid"] for m in marks] == [first] and first != second


def test_a_look_at_its_parent_of_a_process_whose_number_ps_had_next(tmp_path):
    g = Guest()
    g.clone(101)
    g.openat("/proc/100/cmdline", 0, on=101)
    ends(g, 101)
    g.clone(101)
    for pid in range(1, 20):
        g.openat(f"/proc/{pid}/cmdline", 0, on=101)
    results = g.report(tmp_path)
    marks = [d for d in matched(results)["linux_antidebug_procfs_checks"]["data"] if d.get("type") == "call"]
    assert marks and all("seqid" in m for m in marks)


def test_control_a_go_program_and_ps(tmp_path):
    g = Guest()
    g.clone(101)
    handles(g, 101, *range(1, 32))
    for pid in range(90, 110):
        g.openat(f"/proc/{pid}/cmdline", 0, on=101)
    assert not {"linux_antidebug_sigtrap_handler", "linux_antidebug_procfs_checks"} & set(matched(g.report(tmp_path)))
