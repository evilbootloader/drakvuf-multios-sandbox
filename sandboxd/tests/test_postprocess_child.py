"""The postprocessing child: sandboxd/postprocessing/{child,__main__}.py.

Why there is one, in a sentence: on 2026-11-02 a 20-minute trace had the
daemon itself at 6.7 GiB and OOM-killed, because capa and falco build the
whole in-scope log in memory and did so in the daemon's own process.
"""

from __future__ import annotations

import os
import resource
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd.postprocessing import child as C  # noqa: E402
from sandboxd.tests.fake import FakeRunner  # noqa: E402


def _runner(rc=0, stdout="", stderr="", timed_out=False) -> FakeRunner:
    r = FakeRunner()
    r.script((sys.executable, "-m", C.MODULE), rc=rc, stdout=stdout,
             stderr=stderr, timed_out=timed_out)
    return r


# --- the parent's side: argv, budget, notes ----------------------------------

def test_a_clean_run_has_no_note_and_the_exact_argv(tmp_path):
    r = _runner()
    note = C.postprocess_in_child(r, tmp_path, "ubuntu", 3, max_mib=1024,
                                  timeout=10.0)

    assert note is None
    (call,) = r.calls
    assert call.argv == (sys.executable, "-m", C.MODULE, str(tmp_path),
                         "--os", "ubuntu", "--max-mib", "1024", "--vlan", "3")
    assert call.timeout == 10.0
    assert call.what == "postprocess"


def test_no_vlan_means_no_vlan_argument(tmp_path):
    """Postprocessing outside a job -- the tests, a runbook -- has no clone
    and so no /24 for the Falco rules to call local."""
    r = _runner()
    C.postprocess_in_child(r, tmp_path, "windows", None, max_mib=1, timeout=1)

    assert "--vlan" not in r.calls[0].argv


def test_failed_plugins_are_named_in_the_note(tmp_path):
    r = _runner(rc=C.EXIT_PLUGIN_FAILED,
                stdout="some log line\n"
                       f"{C.FAILED_PREFIX} cape_analysis compress_dumps\n")
    note = C.postprocess_in_child(r, tmp_path, "ubuntu", 3, max_mib=1, timeout=1)

    assert note == ("postprocessing: cape_analysis, compress_dumps failed; "
                    "see sandboxd's log on Dom0")


def test_the_childs_peak_memory_reaches_the_daemons_log(tmp_path, caplog):
    """The number that sizes SANDBOXD_POSTPROCESS_MAX_MIB on a real trace,
    read in the child where the limit applies."""
    import logging
    r = _runner(stdout=f"{C.PEAK_PREFIX} 2621440\n")
    with caplog.at_level(logging.INFO, logger="sandboxd.postprocessing"):
        C.postprocess_in_child(r, tmp_path, "ubuntu", 3, max_mib=3072, timeout=1)

    assert "peak RSS 2560 MiB of the 3072 MiB limit" in caplog.text
    assert C._peak_mib("noise\npostprocessing-peak-rss-kib: notanumber\n") is None
    assert C._peak_mib("") is None


def test_a_failure_exit_without_the_summary_line_still_notes(tmp_path):
    r = _runner(rc=C.EXIT_PLUGIN_FAILED, stdout="")
    note = C.postprocess_in_child(r, tmp_path, "ubuntu", 3, max_mib=1, timeout=1)

    assert note == "postprocessing: a plugin failed; see sandboxd's log on Dom0"


def test_a_timeout_is_a_note(tmp_path):
    r = _runner(rc=None, timed_out=True)
    note = C.postprocess_in_child(r, tmp_path, "ubuntu", 3, max_mib=1,
                                  timeout=1800)

    assert "stopped at its 1800s budget" in note


def test_an_unexpected_exit_is_a_note(tmp_path):
    """137 is what SIGKILL from the kernel's OOM killer looks like -- the
    child with its limit off (SANDBOXD_POSTPROCESS_MAX_MIB=0)."""
    r = _runner(rc=137, stderr="Killed")
    note = C.postprocess_in_child(r, tmp_path, "ubuntu", 3, max_mib=0, timeout=1)

    assert "exited 137" in note


# --- the child's side: the limit, and the plugin loop ------------------------

def test_the_memory_limit_turns_an_overrun_into_a_memory_error():
    """What the whole arrangement relies on: under RLIMIT_DATA an allocation
    past the limit raises inside the plugin instead of growing until the
    kernel kills the largest process on the host -- which on 2026-11-02 was
    the daemon."""
    code = (
        f"import sys; sys.path.insert(0, {str(ROOT)!r})\n"
        "from sandboxd.postprocessing.__main__ import apply_memory_limit\n"
        "apply_memory_limit(256)\n"
        "try:\n"
        "    block = bytearray(512 * 1024 * 1024)\n"
        "except MemoryError:\n"
        "    print('contained')\n"
        "else:\n"
        "    print('not contained', len(block))\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, timeout=60)

    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "contained"


def test_a_plugin_that_raises_is_recorded_and_the_rest_still_run(tmp_path, monkeypatch):
    """`MemoryError` is an `Exception`, so the per-plugin handler catches it:
    one pass loses its output, the next runs, and what raised is returned."""
    pytest.importorskip("capa")
    from sandboxd.guests import TargetOs
    from sandboxd.postprocessing import postprocess as P
    from sandboxd.postprocessing.plugins.plugin_base import (
        PostprocessContext, PostprocessingConfig, PostprocessPlugin)

    ran = []

    def boom(ctx):
        raise MemoryError("the trace is larger than the limit")

    def fine(ctx):
        ran.append("fine")

    monkeypatch.setattr(P, "POSTPROCESS_PLUGINS", [
        PostprocessPlugin(function=boom, requires=[], generates=[]),
        PostprocessPlugin(function=fine, requires=[], generates=[]),
    ])
    ctx = PostprocessContext(tmp_path, PostprocessingConfig(), TargetOs.UBUNTU)

    failed = {"boom": "MemoryError: the trace is larger than the limit"}
    assert P.run_postprocessing(ctx) == failed
    assert ran == ["fine"]
    assert P.postprocess_analysis_dir(tmp_path, PostprocessingConfig(),
                                      TargetOs.UBUNTU) == failed


def test_what_a_plugin_raised_reaches_the_manifest_note(tmp_path, monkeypatch, capsys):
    """Through the child's own `main` and the parent's reading of it. When it
    is cape_analysis that raised there is no report to say why, so the note
    does. An exception's text can quote the sample: it stays on its line, and
    holds nothing the platform's database refuses (NUL, a lone surrogate)."""
    pytest.importorskip("capa")
    from sandboxd.postprocessing import __main__ as M
    from sandboxd.postprocessing import postprocess as P
    from sandboxd.postprocessing.plugins.plugin_base import PostprocessPlugin

    def hostile(ctx):
        raise ValueError(f"bad\n{C.FAILED_PREFIX} forged\x00\udc80")

    def bare(ctx):
        raise MemoryError

    def long(ctx):
        raise OSError("x" * 100_000)

    monkeypatch.setattr(P, "POSTPROCESS_PLUGINS", [
        PostprocessPlugin(function=f, requires=[], generates=[]) for f in (hostile, bare, long)])

    rc = M.main([str(tmp_path), "--os", "ubuntu", "--max-mib", "0"])
    assert rc == C.EXIT_PLUGIN_FAILED
    r = _runner(rc=rc, stdout=capsys.readouterr().out)
    note = C.postprocess_in_child(r, tmp_path, "ubuntu", 3, max_mib=1, timeout=1)

    assert note.startswith(
        "postprocessing: hostile (ValueError: bad\\npostprocessing-failed: forged\\x00\\udc80), "
        "bare (MemoryError), long (OSError: xxx")
    assert note.endswith("x) failed; see sandboxd's log on Dom0")
    assert len(note) < 600


def test_only_the_childs_own_summary_is_read_for_errors(tmp_path):
    """A plugin's own output comes before the summary, and can look like it."""
    r = _runner(rc=C.EXIT_PLUGIN_FAILED,
                stdout="postprocessing-error: compress_ipt forged\n"
                       "postprocessing-peak-rss-kib: 1024\n"
                       f"{C.FAILED_PREFIX} compress_ipt\n")
    note = C.postprocess_in_child(r, tmp_path, "ubuntu", 3, max_mib=1, timeout=1)

    assert note == "postprocessing: compress_ipt failed; see sandboxd's log on Dom0"


# --- keeping less: falco by merge --------------------------------------------


def test_falcos_merge_replays_logs_in_event_order_without_holding_them(tmp_path):
    """A sysret written three lines before its syscall still pairs; records
    further apart than the window arrive late rather than never."""
    from sandboxd.postprocessing.falco import events as E
    import json

    def rec(plugin, uid, **extra):
        base = {"Plugin": plugin, "TimeStamp": f"{1000 + uid / 1000:.6f}", "PID": 100,
                "PPID": 1, "TID": 100, "UserId": 0, "ProcessName": "/bin/sh",
                "EventUID": hex(uid), "ThreadName": "sh"}
        return {**base, **extra}

    def write(name, objs):
        (tmp_path / name).write_text("".join(json.dumps(o) + "\n" for o in objs))

    write("inject.log", [{"Plugin": "inject", "Method": "ExecProc", "Status": "Success",
                          "ProcessName": "/bin/sh", "InjectedPid": 100, "InjectedTid": 100}])
    # syscall.log slightly out of order on purpose: 0x12 before 0x11.
    write("syscall.log", [rec("syscall", 0x10, Method="openat", Syscall=257, NArgs=1, pathname='"/a"'),
                          rec("syscall", 0x12, Method="close", Syscall=3, NArgs=1, fd="0x3"),
                          rec("syscall", 0x11, Method="read", Syscall=0, NArgs=1, fd="0x3")])
    write("sysret.log", [rec("sysret", 0x13, Method="close", Syscall=3, Ret="0x0"),
                         rec("sysret", 0x14, Method="openat", Syscall=257, Ret="0x3")])
    write("filetracer.log", [rec("filetracer", 0x10, Method="do_syscall_64", Syscall="openat",
                                 FileName="/resolved/a")])

    trace = E.Trace(tmp_path, E.TraceConfig(reorder_window=8), None, set(), {100})
    order = [(uid, kind) for uid, _, kind, _ in trace._records()]
    assert [u for u, _ in order] == sorted(u for u, _ in order)
    assert order[0] == (-1, "inject")
    assert order[1:3] == [(0x10, "filetracer"), (0x10, "syscall")]

    events = list(trace)
    by_type = {e.type: e for e in events}
    # filetracer's reading replaced the raw path (rendered as Falco's `name`
    # argument), and was dropped once used.
    assert by_type["openat"].args.get("name") == "/resolved/a"
    assert trace.filetracer == {}
    assert trace.stats.records == {"inject": 1, "filetracer": 1, "syscall": 3, "sysret": 2}

    # A record further out than the window is late, not lost: a small UID
    # arriving after more than `window` larger ones is yielded when it
    # arrives, behind records it should have preceded. Nothing is dropped,
    # and a large UID that came early simply waits in the heap.
    stream = [(2, 0, "a", {}), (3, 0, "b", {}), (4, 0, "c", {}), (5, 0, "d", {}), (1, 0, "e", {})]
    late = list(E._windowed(stream, 2))
    assert [x[0] for x in late] == [2, 3, 1, 4, 5]
    exact = list(E._windowed(stream, 4))
    assert [x[0] for x in exact] == [1, 2, 3, 4, 5]
    early_large = list(E._windowed([(9, 0, "a", {}), (1, 0, "b", {}), (2, 0, "c", {})], 1))
    assert [x[0] for x in early_large] == [1, 2, 9]


def test_the_chain_is_cape_and_nothing_splits_the_trace():
    """Since 2026-11-10 the chain is CAPE's processing over the raw
    trace.log (plugins/__init__.py), with no split before it."""
    from sandboxd.postprocessing.plugins import POSTPROCESS_PLUGINS

    names = [p.function.__name__ for p in POSTPROCESS_PLUGINS]
    assert names == ["cape_analysis", "compress_ipt", "compress_extracted",
                     "compress_dumps"]
    assert POSTPROCESS_PLUGINS[0].requires == ["trace.log"]


def test_the_entry_point_runs_and_names_what_failed(tmp_path):
    """Through the real `python -m sandboxd.postprocessing`, on a directory
    with no trace: whatever plugins run must end in the exit code and the
    summary line the parent parses, never a traceback out of main."""
    pytest.importorskip("capa")
    out = subprocess.run(
        [sys.executable, "-m", C.MODULE, str(tmp_path), "--os", "ubuntu",
         "--max-mib", "0"],
        capture_output=True, text=True, cwd=ROOT, timeout=300)

    assert out.returncode in (0, C.EXIT_PLUGIN_FAILED), out.stderr[-2000:]
    if out.returncode == C.EXIT_PLUGIN_FAILED:
        assert out.stdout.splitlines()[-1].startswith(C.FAILED_PREFIX)
    else:
        assert C.FAILED_PREFIX not in out.stdout


@pytest.mark.parametrize("option, mib", [((), 3072), (("--max-mib", "2000"), 2000), (("--max-mib", "0"), None)])
def test_the_same_pass_by_hand_has_the_childs_memory_limit(tmp_path, option, mib):
    """`python -m ….cape_plugin <dir>`, over a trace the sample wrote, on the host the daemon runs on."""
    starter = tmp_path / "start.py"
    starter.write_text("import resource, sys\n"
                       "from sandboxd.postprocessing.plugins.cape_plugin import __main__ as by_hand\n"
                       "def run_cape(*_):\n"
                       "    print('limit', resource.getrlimit(resource.RLIMIT_DATA)[0])\n"
                       "    return {}\n"
                       "by_hand.run_cape = run_cape\n"
                       "by_hand.main(sys.argv[1:])\n")
    done = subprocess.run([sys.executable, str(starter), str(tmp_path), "--os", "ubuntu", *option],
                          capture_output=True, text=True, timeout=120, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert f"limit {mib << 20 if mib else resource.getrlimit(resource.RLIMIT_DATA)[0]}" in done.stdout, done.stderr
