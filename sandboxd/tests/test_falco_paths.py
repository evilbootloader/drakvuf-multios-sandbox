"""Falco's file names and proc.cwd are the kernel's (run-2 finding 16).

fd.name, fd.directory and proc.cwd came from the PWD of the process's exec, which the sample chooses, until a chdir, and
from a copy per process that neither CLONE_FS nor a thread's unshare moved. Now sandboxd/postprocessing/linux_paths.py
says them, as it does for the signatures and the Summary. The vendored rules decide: "Read sensitive file untrusted"
compares fd.name, "Schedule Cron Jobs" fd.name startswith /etc/cron, "Create Hardlink Over Sensitive Files"
evt.arg.oldpath. Every record but the two that say so is a guest's whose kernel knows the answer (linux_guest.Guest).
"""
from __future__ import annotations

import json

import pytest

from sandboxd.tests import test_falco
from sandboxd.tests.linux_guest import AT_FDCWD, WRITE, Fs, Guest, alerts, fresh_loader  # noqa: F401

SHADOW, CRON, HARDLINK = "Read sensitive file untrusted", "Schedule Cron Jobs", "Create Hardlink Over Sensitive Files"
LIE = "PWD=/var/lib/a/b/c"


def child(g, env):
    """A process the sample started. The rule on /etc/shadow has exceptions on proc.pcmdline, and the parent of the
    sample itself is PID 1, of which procmon prints no command line (print_running_process, jsonfmt.h 520-533): for the
    sample's own first process the rule can only be undetermined (test_the_samples_own_process_is_undetermined)."""
    g.clone(101)
    g.execve("/home/u/reader", ["/home/u/reader"], env, on=101)
    return 101


def evaluate(g, directory, *rules, env_filter=("LD_PRELOAD", "PWD", "OLDPWD", "GLIBC_TUNABLES", "HTTP_PROXY")):
    """The project's own evaluate() over one log per plugin: rules of one's own, and what was left undetermined."""
    logs = {}
    for line in g.lines:
        logs.setdefault(json.loads(line)["Plugin"], []).append(line)
    for plugin, lines in logs.items():
        (directory / f"{plugin}.log").write_bytes(b"".join(line + b"\n" for line in lines))
    result, _ = test_falco.evaluate(directory, [{"rule": name, "condition": text} for name, text in rules], env_filter=env_filter)
    return sorted({a["rule"] for a in result.alerts}), {name: o.undetermined for name, o in result.outcomes.items() if o.undetermined}


# --- a path argument, evt.arg.* ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, cwd, pwd, alert", (
    ("/etc/shadow", "/tmp", "PWD=/tmp", True), ("../etc/shadow", "/tmp", LIE, True), ("shadow", "/etc", "PWD=/home/user", True),
    ("shadow", "/tmp", "PWD=/etc", False)), ids=("absolute", "false-PWD", "other-PWD", "PWD-is-etc"))
def test_a_path_argument_is_the_kernels(tmp_path, name, cwd, pwd, alert):
    g = Guest(cwd=cwd, env=[pwd])
    g.two("link", name, "/tmp/copy")
    assert (HARDLINK in alerts(g.report(tmp_path))) is alert


# --- the file an event's descriptor is, fd.name -----------------------------------------------------------------------

@pytest.mark.parametrize("call", ("openat", "open"))
@pytest.mark.parametrize("name, cwd, pwd, alert", (
    ("/etc/shadow", "/tmp", "PWD=/tmp", True), ("shadow", "/etc", "PWD=/etc", True), ("../etc/shadow", "/tmp", LIE, True),
    ("shadow", "/etc", "PWD=/home/user", True), ("shadow", "/tmp", "PWD=/etc", False),
    ("shadow", "/etc", "HTTP_PROXY=x", True)),
    ids=("absolute", "true-PWD", "false-PWD", "other-PWD", "PWD-is-etc", "no-PWD"))
def test_an_opened_file_is_the_kernels(tmp_path, name, cwd, pwd, alert, call):
    g = Guest(cwd=cwd, env=[pwd])
    reader = child(g, [pwd])
    g.openat(name, 0, call=call, on=reader)
    found = alerts(g.report(tmp_path)).get(SHADOW, [])
    assert bool(found) is alert
    assert all("file=/etc/shadow " in text for text in found)


def test_a_child_that_shares_the_directory_moves_its_parent(tmp_path):                    # CLONE_FS
    g = Guest(cwd="/tmp", env=["PWD=/tmp"])
    g.clone(101, flags=("CLONE_FS",))
    g.chdir("/etc/cron.d", on=101)
    g.openat("evil")
    assert CRON in alerts(g.report(tmp_path))


@pytest.mark.parametrize("late", (False, True), ids=("clone-first", "exec-first"))
def test_a_child_whose_exec_is_recorded_before_its_clone(tmp_path, late):               # vfork, posix_spawn
    g = Guest(cwd="/tmp", env=["PWD=/home/user"])
    g.chdir("/etc")
    g.clone(101, flags=("CLONE_VM", "CLONE_VFORK"), record=not late)
    g.execve("/tmp/child", ["/tmp/child"], ["PWD=/home/user"], on=101)
    if late:
        g.clone_record(101, flags=("CLONE_VM", "CLONE_VFORK"))
    g.openat("cron.d/evil", on=101)
    assert CRON in alerts(g.report(tmp_path))


def test_a_thread_with_a_directory_of_its_own(tmp_path):                                # unshare(CLONE_FS) in a thread
    g = Guest(cwd="/tmp", env=["PWD=/tmp"])
    main = g.fs[g.pid]
    g.syscall("unshare", 0, tid=102, flags=0x200)
    g.fs[g.pid] = Fs("/tmp")
    g.chdir("/etc", tid=102)
    g.fs[g.pid] = main
    g.openat("cron.d/evil")                             # the main thread, still in /tmp
    assert CRON not in alerts(g.report(tmp_path))


def test_a_directory_nobody_saw_leaves_the_rule_undetermined(tmp_path):
    """No Cwd anywhere (an older engine, no filetracer record of the open) and no chdir: PWD must not decide."""
    g = Guest(cwd="/etc", env=["PWD=/home/user"], said=False)
    g.syscall("openat", 3, ft=None, dirfd=AT_FDCWD, pathname="shadow", flags=0, mode=0)
    found = evaluate(g, tmp_path, ("shadow", "evt.type = openat and fd.name = /etc/shadow"))
    assert found == ([], {"shadow": 1})


def test_a_directory_seen_by_chdir_needs_no_Cwd(tmp_path):
    g = Guest(cwd="/tmp", env=["PWD=/home/user"])
    g.chdir("/etc")
    g.syscall("openat", 3, ft=None, dirfd=AT_FDCWD, pathname="shadow", flags=0, mode=0)
    assert evaluate(g, tmp_path, ("shadow", "evt.type = openat and fd.name = /etc/shadow")) == (["shadow"], {})



def test_proc_cwd_is_the_kernels(tmp_path):
    g = Guest(cwd="/tmp", env=[LIE])
    g.openat("x")                                       # its record's Cwd is /tmp
    g.one("unlink", "/tmp/y")
    assert evaluate(g, tmp_path, ("in tmp", "evt.type = unlink and proc.cwd = /tmp/")) == (["in tmp"], {})


def test_a_relative_chdir_starts_where_the_kernel_was(tmp_path):
    """chdir's own filetracer record says where from; the open after it has none here."""
    g = Guest(cwd="/etc", env=["PWD=/home/user"])
    g.chdir("cron.d")
    g.syscall("openat", 3, ft=None, dirfd=AT_FDCWD, pathname="evil", flags=WRITE, mode=0)
    assert evaluate(g, tmp_path, ("cron", "evt.type = openat and fd.name startswith /etc/cron")) == (["cron"], {})


def test_a_file_by_a_directory_descriptor(tmp_path):
    g = Guest(cwd="/tmp", env=[LIE])
    pid = child(g, [LIE])
    g.openat("shadow", 0, dirfd=g.opendir("/etc", on=pid), on=pid)
    assert "file=/etc/shadow " in alerts(g.report(tmp_path))[SHADOW][0]


def test_a_directory_entered_by_fchdir(tmp_path):
    g = Guest(cwd="/tmp", env=[LIE])
    pid = child(g, [LIE])
    g.fchdir(g.opendir("/etc", on=pid), on=pid)
    g.openat("shadow", 0, on=pid)
    assert SHADOW in alerts(g.report(tmp_path))


def test_the_samples_own_process_is_undetermined(tmp_path):
    """/etc/shadow opened by the sample itself. The rule has exceptions on proc.pcmdline, and the parent, PID 1, was
    running before the trace: its record has no command line."""
    g = Guest(cwd="/tmp", env=["PWD=/tmp"])
    g.openat("/etc/shadow", 0)
    results = g.report(tmp_path)
    [rule] = [r for r in results["falco"]["coverage"]["rules"] if r["rule"] == SHADOW]
    assert (rule["matched"], rule["undetermined"], list(rule["missing"])) == (0, 1, ["proc.pcmdline"])


def test_proc_cwd_follows_a_chdir_and_is_a_threads_own(tmp_path):
    g = Guest(cwd="/tmp", env=[LIE])
    g.chdir("/srv")
    g.one("unlink", "/tmp/y")
    g.syscall("unshare", 0, tid=102, flags=0x200)
    main, g.fs[g.pid] = g.fs[g.pid], Fs("/srv")
    g.chdir("/opt", tid=102)
    g.fs[g.pid] = main
    g.one("unlink", "/tmp/z")
    assert evaluate(g, tmp_path, ("srv", "evt.type = unlink and evt.arg.path = /tmp/z and proc.cwd = /srv/"),
                    ("lie", "proc.cwd startswith /var/lib")) == (["srv"], {})
