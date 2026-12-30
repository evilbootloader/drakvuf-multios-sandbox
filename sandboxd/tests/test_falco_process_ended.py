"""A process that has ended is not the next one with its number, to a Falco rule.

Falco's table had no end of a process: a child the sample forked under the number of a dead one kept that one's program, command
line, start and descriptors, rules judged it by them, and the alerts of both were one (until 2026-12-29).
"""
from __future__ import annotations

from sandboxd.tests import test_falco
from sandboxd.tests.linux_guest import WRITE, Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_falco_paths import evaluate

IMAGE = "/home/u/s.elf"


def exits(g, pid, **more):
    g.uid += 1
    g._record("procmon", pid, "do_exit", ExitStatus=0, ExitStatusStr="SUCCESS", **more)


def used_twice(g, *flags):
    """200 runs /usr/bin/true and ends; the sample forks again and the child gets 200."""
    g.clone(200)
    g.execve("/usr/bin/true", ["/usr/bin/true", "quietly"], [], on=200)
    g.openat("/tmp/first", WRITE, on=200)
    exits(g, 200)
    g.clone(200, flags=flags)


def test_the_child_is_its_parents_and_not_the_dead_ones(tmp_path):
    g = Guest()
    used_twice(g)
    g.openat("/tmp/second", WRITE, on=200)
    found, _ = evaluate(g, tmp_path,
                        ("the-parents-program", f"evt.type = openat and fd.name = /tmp/second and proc.exepath = {IMAGE}"),
                        ("the-dead-ones", "evt.type = openat and fd.name = /tmp/second and proc.args contains quietly"))
    assert found == ["the-parents-program"]


def test_each_has_its_own_alert(tmp_path):
    g = Guest()
    used_twice(g)
    g.openat("/tmp/second", WRITE, on=200)
    g.openat("/tmp/third", WRITE, on=200)
    evaluate(g, tmp_path)           # one log per plugin
    result, _ = test_falco.evaluate(tmp_path, [{"rule": "r", "condition": "evt.type = openat and fd.name startswith /tmp/"}])
    assert [(a["pid"], a["count"]) for a in result.alerts] == [(200, 1), (200, 2)]


def test_a_vfork_child_with_the_number_outruns_its_clone(tmp_path):
    g = Guest()
    g.clone(200)
    g.execve("/usr/bin/true", ["/usr/bin/true", "quietly"], [], on=200)
    exits(g, 200)
    g.clone(200, record=False)
    g.openat("/tmp/x", WRITE, on=200)
    g.clone_record(200)
    found, _ = evaluate(g, tmp_path, ("r", f"evt.type = openat and proc.exepath = {IMAGE}"))
    assert found == ["r"]


def test_an_exec_by_another_thread_is_the_same_process_going_on(tmp_path):
    """The kernel ends the first thread for it: no end of the process, and its descriptors stay."""
    g = Guest()
    g.clone(200)
    fd = g.openat("/tmp/kept", WRITE, on=200)
    exits(g, 200)
    g.execve("/usr/bin/id", ["id"], [], on=200)
    record = g.lines.pop().decode().replace('"FileName"', '"CallerTID":205,"FileName"', 1)
    g.lines.append(record.encode())
    g.by_fd("close", fd, on=200)
    found, unknown = evaluate(g, tmp_path, ("r", "evt.type = close and fd.name = /tmp/kept and proc.name = id"))
    assert (found, unknown) == (["r"], {})


def test_a_child_of_a_dead_parent_still_has_it_for_one(tmp_path):
    g = Guest()
    g.clone(200)
    g.execve("/usr/bin/nohup", ["nohup"], [], on=200)
    g.clone(201, on=200)
    exits(g, 200)
    g.openat("/tmp/x", WRITE, on=201)
    assert evaluate(g, tmp_path, ("r", "evt.type = openat and proc.pname = nohup")) == (["r"], {})


def test_a_number_of_another_namespace_or_an_error(tmp_path):
    """300 runs under another parent; -11 is no process."""
    g = Guest()
    g.clone(200)
    g.clone(300, on=200)
    g.execve("/usr/bin/worker", ["worker"], [], on=300)
    g.clone_record(300)
    g.clone_record((1 << 64) - 11)
    g.openat("/tmp/x", WRITE, on=300)
    assert evaluate(g, tmp_path, ("r", "evt.type = openat and proc.name = worker and proc.ppid = 200")) == (["r"], {})
