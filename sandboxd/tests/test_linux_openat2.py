"""How openat2 opens a file is in a struct in the process's memory (run-2 finding 01).

filetracer printed the struct's ADDRESS as `flags`, and the report read O_* bits out of it: a write at a page-aligned
address was no write, a read at another was a truncation. It prints `how_flags` from the struct since 2026-12-24
(native check: handle_syscall over a fake guest). A record without it, an older engine's too, may have been a write.
An x86-64 openat2 has filetracer's record alone in a trace from before 2026-12-29: the syscall plugin's x64 table ended at 332.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import (  # noqa: F401
    AT_FDCWD, NR, WRITE, Guest, files_of, fresh_loader, summary,
)
from sandboxd.tests.test_cape_signatures_linux import needs_tree
from sandboxd.tests.test_falco_paths import evaluate

pytestmark = needs_tree

PRELOAD, ROOTKIT = "/etc/ld.so.preload", "linux_ld_preload_rootkit"
CLEAR, SET = 0x7F3C5A2E7000, 0x7FFD4A3C1E41         # a page-aligned address; one with bits 0, 6, 9 and 10 set


def openat2(g, name, how, flags=None, bits=64, ret=3):
    """`how`: the struct's address. `flags` None: the older engine's record. bits=32: the i386 table has the call."""
    cwd = g._from_cwd(g.pid, (name, AT_FDCWD))
    said = {"flags": how} if flags is None else {"how": how, "how_flags": flags}
    ft = dict(name=name, cwd=cwd, dirfd=AT_FDCWD, **said)
    if bits == 32:
        NR["openat2"] = 437
        try:
            g.syscall("openat2", ret, ft=ft, dfd=AT_FDCWD, filename=name, how=how & 0xFFFFFFFF, size=24)
        finally:
            del NR["openat2"]
    else:
        g.syscall("openat2", ret, ft=ft)


@pytest.mark.parametrize("bits", (64, 32))
@pytest.mark.parametrize("how", (CLEAR, SET), ids=("bits-clear", "bits-set"))
def test_a_write_is_seen_wherever_the_struct_is(tmp_path, how, bits):
    g = Guest()
    openat2(g, PRELOAD, how, WRITE, bits)
    results = g.report(tmp_path)
    assert files_of(results, ROOTKIT) == [PRELOAD]
    assert summary(results, "write_files") == [PRELOAD]


@pytest.mark.parametrize("bits", (64, 32))
@pytest.mark.parametrize("how", (CLEAR, SET), ids=("bits-clear", "bits-set"))
def test_a_read_is_no_write_wherever_the_struct_is(tmp_path, how, bits):
    g = Guest()
    openat2(g, PRELOAD, how, 0, bits)
    results = g.report(tmp_path)
    assert files_of(results, ROOTKIT) is None
    assert summary(results, "write_files") == [] and summary(results, "files") == [PRELOAD]


@pytest.mark.parametrize("how", (CLEAR, SET), ids=("bits-clear", "bits-set"))
def test_a_mode_nobody_printed_may_have_been_a_write(tmp_path, how):
    """The older engine's record, or a struct that could not be read: not told apart from a write, so not called a read."""
    g = Guest()
    openat2(g, PRELOAD, how)
    results = g.report(tmp_path)
    assert files_of(results, ROOTKIT) == [PRELOAD]
    assert summary(results, "write_files") == [PRELOAD]


def test_a_truncation_is_only_said_of_a_mode_that_is_known(tmp_path):
    g = Guest()
    openat2(g, "/root/.bash_history", SET)
    assert files_of(g.report(tmp_path / "a"), "linux_shell_history_tampering") is None
    g = Guest()
    openat2(g, "/root/.bash_history", CLEAR, WRITE)
    assert files_of(g.report(tmp_path / "b"), "linux_shell_history_tampering") == ["/root/.bash_history"]


def test_a_failed_openat2_wrote_nothing(tmp_path):
    g = Guest()
    openat2(g, PRELOAD, CLEAR, bits=32, ret=-13)
    results = g.report(tmp_path)
    assert files_of(results, ROOTKIT) is None and summary(results, "write_files") == []


@pytest.mark.parametrize("flags, listed", ((WRITE, True), (0, False)), ids=("write", "read"))
def test_openat_is_judged_by_its_flags(tmp_path, flags, listed):
    g = Guest()
    g.openat(PRELOAD, flags)
    results = g.report(tmp_path)
    assert (files_of(results, ROOTKIT) == [PRELOAD]) is listed
    assert (summary(results, "write_files") == [PRELOAD]) is listed


# --- who wrote the file a daemon runs (trace_split._LinuxEvidence) ----------------------------------------------------

@pytest.mark.parametrize("said, sample", (((CLEAR, WRITE), True), ((SET, 0), False), ((CLEAR, None), True)),
                         ids=("written", "read-only", "mode-unknown"))
def test_who_wrote_the_file_a_daemon_runs(tmp_path, said, sample):
    g = Guest()
    openat2(g, "/opt/x.elf", *said)
    g.image[50], g.parent[50] = "/usr/sbin/cron", 1
    g.fs[50], g.files[50], g.comm[50] = g.fs[g.pid], {}, "cron"
    g._raw({"Plugin": "procmon", "PID": 50, "PPID": 1, "RunningProcess": "/usr/sbin/cron"})
    g.clone(60, on=50)
    g.execve("/opt/x.elf", ["/opt/x.elf"], [], on=60)
    pids = {p["process_id"] for p in g.report(tmp_path)["behavior"]["processes"]}
    assert (60 in pids) is sample


# --- Falco: a 32-bit process's, which alone has a syscall record --------------------------------------------------------

@pytest.mark.parametrize("flags, found", ((WRITE, (["file", "write"], {})), (0, (["file"], {})), (None, (["file"], {"write": 1}))),
                         ids=("write", "read", "mode-unknown"))
def test_falco_knows_the_file_and_the_mode(tmp_path, flags, found):
    g = Guest(cwd="/etc")
    openat2(g, "cron.d/x", SET, flags, bits=32)
    assert evaluate(g, tmp_path, ("file", "evt.type = openat2 and fd.name = /etc/cron.d/x and fd.num >= 0"),
                    ("write", "evt.type = openat2 and evt.is_open_write = true")) == found
