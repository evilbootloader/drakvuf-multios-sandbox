"""The number a clone returns is the caller's word for its child, and not always the guest's.

kernel_clone returns the number the caller's PID namespace has, or an error. A sample in a namespace of its own chooses it, and one
that is a running daemon's outside ended that daemon in the process tree and put a node of the sample's in its place: whatever the
daemon did afterwards was the sample's (until 2026-12-29). A refused clone made a process with a number near 2^64.
"""
from __future__ import annotations

from sandboxd.guests import TargetOs
from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_split import split
from sandboxd.tests.test_follow_injection import CRON, DOCKERD, touched
from sandboxd.tests.test_report_attribution import UBIN, execs, forked, linux, linux_job


def of(result):
    """{PID: the files its processes of the sample's opened}"""
    out = {}
    for seqid, log in result.files.items():
        out.setdefault(result.tree.processes[seqid].pid, []).extend(
            line.split('"FileName":"')[1].split('"')[0] for line in log.read_text().splitlines() if '"FileName":"' in line and '"openat"' in line)
    return {pid: files for pid, files in out.items() if files}


def exits(uid, pid, image, ppid=1):
    return linux("procmon", uid, pid, ppid, image, "do_exit", ExitStatus=0, ExitStatusStr="SUCCESS")


def ubuntu(tmp_path, *records):
    return split(tmp_path, *linux_job(*records), os_=TargetOs.UBUNTU)


def test_a_number_a_running_daemon_has_is_not_the_child(tmp_path):
    """The child has 300 outside; its own records say so, and whose it is."""
    result = ubuntu(tmp_path, forked(0x20, 100, 60, UBIN), touched(0x21, 60, CRON, "/var/crons-own"),
                    {**touched(0x22, 300, UBIN, "/tmp/by-the-child"), "PPID": 100}, exits(0x30, 60, CRON))
    assert of(result) == {300: ["/tmp/by-the-child"]}
    [cron] = [p for p in result.tree.processes if p.pid == 60]
    assert cron.procname == CRON and cron.ts_to is not None and cron.seqid not in result.sample


def test_a_refused_clone_is_no_process(tmp_path):
    before = ubuntu(tmp_path / "a") if (tmp_path / "a").mkdir() is None else None
    (tmp_path / "b").mkdir()
    after = ubuntu(tmp_path / "b", forked(0x20, 100, (1 << 64) - 11, UBIN), forked(0x21, 100, -11, UBIN), forked(0x22, 100, 0, UBIN))
    assert [p.pid for p in after.tree.processes] == [p.pid for p in before.tree.processes]


def test_a_number_given_out_again_whose_end_nobody_saw(tmp_path):
    """dockerd ended unseen; the child that has its number now says so by its parent, with an exec or without one."""
    for name, first in (("exec", [execs(0x22, 70, 100, "/usr/bin/id")]), ("fork-alone", [])):
        (tmp_path / name).mkdir()
        result = ubuntu(tmp_path / name, touched(0x20, 70, DOCKERD, "/var/dockers-own"), forked(0x21, 100, 70, UBIN), *first,
                        {**touched(0x23, 70, UBIN, "/tmp/by-the-child"), "PPID": 100})
        assert of(result) == {70: ["/tmp/by-the-child"]}


def test_a_number_given_out_again_in_the_ordinary_way(tmp_path):
    """Seen to end; and a vfork child, whose exec is printed before the clone that made it."""
    result = ubuntu(tmp_path, exits(0x20, 70, DOCKERD), forked(0x21, 100, 70, UBIN), {**touched(0x22, 70, UBIN, "/tmp/a"), "PPID": 100},
                    execs(0x23, 310, 100, "/usr/bin/id"), forked(0x24, 100, 310, UBIN), {**touched(0x25, 310, UBIN, "/tmp/b"), "PPID": 100})
    assert of(result) == {70: ["/tmp/a"], 310: ["/tmp/b"]}
    assert len([p for p in result.tree.processes if p.pid == 310]) == 1
