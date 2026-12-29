"""The analysis clock: `timeout` seconds from the sample's start, not from
DRAKVUF's (guests.LAUNCH_SLACK, stages.Analysis._await_trace), and the dump
of what is still running when the trace ends.

On 2026-11-12 three Windows samples started 37, 45 and 63 s into a 120 s
trace, and the one that mattered most (an installer past its UAC prompt) had
8.5 s of it.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import config, guests as G, timing  # noqa: E402
from sandboxd.guests import SampleKind, TargetOs  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.stages import Analysis  # noqa: E402
from sandboxd.tests import test_stages as T  # noqa: E402
from sandboxd.tests.test_guests import job  # noqa: E402


USER = config.ANALYSIS_USERNAME.encode()


def windows(tmp_path, **kw):
    return job(tmp_path, TargetOs.WINDOWS, SampleKind.PE, filename="SteamSetup.exe", **kw)


# --- what DRAKVUF is asked for -------------------------------------------------------------

def test_windows_traces_for_the_timeout_and_the_slack(tmp_path):
    j = windows(tmp_path)
    argv = G.argv_trace(j)
    assert j.options.launch_slack == G.LAUNCH_SLACK
    assert argv[argv.index("-t") + 1] == str(j.options.timeout + G.LAUNCH_SLACK)
    # and the phase guard moves with it, so it cannot fire inside the trace
    plain = timing.budgets(TargetOs.WINDOWS, SampleKind.PE, j.options.timeout)
    slack = timing.budgets(TargetOs.WINDOWS, SampleKind.PE, j.options.timeout, launch_slack=G.LAUNCH_SLACK)
    assert slack.trace == plain.trace + G.LAUNCH_SLACK


def test_the_evidenced_guests_keep_drakvufs_own_clock(tmp_path):
    for os_, kind in ((TargetOs.UBUNTU, SampleKind.ELF), (TargetOs.ANDROID, SampleKind.ELF)):
        j = job(tmp_path, os_, kind)
        argv = G.argv_trace(j)
        assert j.options.launch_slack == 0
        assert argv[argv.index("-t") + 1] == str(j.options.timeout)
        assert G.sample_start_marker(j) is None


def test_the_sample_starting_is_procmons_record_naming_its_file(tmp_path):
    j = windows(tmp_path)
    marker = G.sample_start_marker(j)
    exe = (b'{"Plugin":"procmon","PID":7216,"Method":"NtCreateUserProcess","Status":"0x0",'
           b'"ImagePathName":"C:\\\\Users\\\\carlos\\\\Desktop\\\\SteamSetup.exe"}').replace(b"carlos", USER)
    wait = (b'{"Plugin":"procmon","PID":7216,"Method":"NtCreateUserProcess",'
            b'"ImagePathName":"C:\\\\Windows\\\\System32\\\\PING.EXE"}')
    opened = b'{"Plugin":"filetracer","Method":"NtCreateFile","FileName":"\\\\Users\\\\carlos\\\\Desktop\\\\SteamSetup.exe"}'
    assert all(part in exe for part in marker) and G.starts_sample(j, exe)
    assert G.starts_sample(j, exe.replace(b"0x0", b"\xff"))        # bytes that are no text do not hide it
    assert not G.starts_sample(j, wait)
    assert not all(part in opened for part in marker)
    # A script is an argument of its host's command line
    script = windows(tmp_path, submitted_filename="x.js")
    host = (b'{"Plugin":"procmon","Method":"NtCreateUserProcess","ImagePathName":"C:\\\\Windows\\\\System32\\\\WScript.exe",'
            b'"CommandLine":"\\"C:\\\\\\\\Windows\\\\\\\\System32\\\\\\\\WScript.exe\\" \\"C:\\\\\\\\Users\\\\\\\\carlos\\\\\\\\Desktop\\\\\\\\x.js\\""}'
            ).replace(b"carlos", USER)
    assert G.starts_sample(script, host)


def test_a_batch_file_starts_where_cmd_opens_it(tmp_path):
    """cmd.exe runs it in itself: no creation names it. Its report said that it may not have run, and the analysis clock never started."""
    def opened(by, name, method="NtCreateFile"):
        return (b'{"Plugin":"filetracer","PID":5684,"ProcessName":"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\System32\\\\' + by
                + b'","Method":"' + method.encode() + b'","FileName":"\\\\??\\\\C:\\\\Users\\\\' + USER + b'\\\\Desktop\\\\' + name + b'"}')

    for name in ("off.bat", "Off.CMD"):
        j = windows(tmp_path, submitted_filename=name)
        assert G.sample_start_marker(j) == G.sample_start_record(j)
        for line, starts in ((opened(b"cmd.exe", name.encode()), True), (opened(b"cmd.exe", b"other.bat"), False),
                             (opened(b"cmd.exe", name.encode() + b".txt"), False), (opened(b"MsMpEng.exe", name.encode()), False),
                             (opened(b"cmd.exe", name.encode(), "NtQueryAttributesFile"), False)):
            assert (all(part in line for part in G.sample_start_marker(j)) and G.starts_sample(j, line)) is starts, line
    # A job without that plugin has no such record, and is not said to have missed it
    without = replace(j.options, plugins=tuple(p for p in j.options.plugins if p != "filetracer"))
    assert G.sample_start_record(replace(j, options=without)) is None
    # Any other script has a host, which is created
    assert b"NtCreateUserProcess" in G.sample_start_marker(windows(tmp_path, submitted_filename="x.js"))[-1]


def test_what_is_still_running_at_the_end_is_dumped(tmp_path):
    for os_, kind in ((TargetOs.WINDOWS, SampleKind.PE), (TargetOs.UBUNTU, SampleKind.ELF)):
        argv = G.argv_trace(job(tmp_path, os_, kind))
        assert "--procdump-new-processes-on-finish" in argv
        assert argv.index("--procdump-dir") < argv.index("--procdump-new-processes-on-finish")


# --- the wait -------------------------------------------------------------------------------

class Drakvuf:
    """A child that runs until interrupted or until its own `-t`."""

    def __init__(self, runs_for=30.0):
        self.done = threading.Event()
        self.interrupted = False
        self._timer = threading.Timer(runs_for, self.done.set)
        self._timer.start()

    def running(self):
        return not self.done.is_set()

    def interrupt(self):
        self.interrupted = True
        self.done.set()

    def stop(self):
        self.done.set()

    def wait(self, *, timeout=None):
        self.done.wait(timeout)
        self._timer.cancel()
        return Completed(argv=("drakvuf",), returncode=0, stdout="", stderr="", duration=0.0,
                         timed_out=not self.done.is_set())


BEAT = SimpleNamespace(cancelled=threading.Event())
MARKER = (b'"Plugin":"procmon"', b'"Method":"NtCreateUserProcess"', b"sample.exe")
START = b'{"Plugin":"procmon","Method":"NtCreateUserProcess","ImagePathName":"C:\\\\x\\\\sample.exe"}\n'


def test_the_trace_ends_the_timeout_after_the_sample_started(tmp_path):
    log = tmp_path / "trace.log"
    log.write_bytes(b'{"Plugin":"syscall"}\n')
    child = Drakvuf()
    threading.Timer(0.3, lambda: log.open("ab").write(START)).start()
    result, started = Analysis._await_trace(child, log, MARKER, 1, 20.0, BEAT, poll=0.05)
    assert child.interrupted and not result.timed_out
    assert 0.25 <= started <= 1.0


def test_a_record_cut_by_the_write_is_read_when_it_is_whole(tmp_path):
    log = tmp_path / "trace.log"
    log.write_bytes(START[:40])                    # DRAKVUF's buffer ended mid-line
    child = Drakvuf()
    threading.Timer(0.3, lambda: log.open("ab").write(START[40:])).start()
    _, started = Analysis._await_trace(child, log, MARKER, 1, 20.0, BEAT, poll=0.05)
    assert child.interrupted and started >= 0.25


def test_a_sample_never_seen_runs_to_drakvufs_own_timeout(tmp_path):
    log = tmp_path / "trace.log"
    log.write_bytes(b'{"Plugin":"syscall"}\n')
    child = Drakvuf(runs_for=0.4)
    result, started = Analysis._await_trace(child, log, MARKER, 1, 20.0, BEAT, poll=0.05)
    assert started is None and not child.interrupted and not result.timed_out


def test_a_cancellation_ends_the_wait_and_gives_the_result(tmp_path, monkeypatch):
    log = tmp_path / "trace.log"
    log.write_bytes(START)
    beat = SimpleNamespace(cancelled=threading.Event())
    child = Drakvuf()
    threading.Timer(0.3, beat.cancelled.set).start()
    result, started = Analysis._await_trace(child, log, MARKER, 60, 90.0, beat, poll=0.05)
    assert child.interrupted and result.ok and started is not None

    # One that does not end when asked has the grace, not the rest of its budget
    monkeypatch.setattr(timing, "CANCEL_GRACE", 0.2)
    deaf = Drakvuf(runs_for=5.0)
    deaf.interrupt = lambda: None
    began = time.monotonic()
    result, _ = Analysis._await_trace(deaf, log, MARKER, 60, 90.0, beat, poll=0.05)
    assert result.timed_out and time.monotonic() - began < 3
    deaf.stop()


def _created(by, image, command):
    """A process creation as procmon writes it."""
    return (b'{"Plugin":"procmon","TimeStamp":"1","PID":7216,"ProcessName":"\\\\Device\\\\HarddiskVolume2\\\\Windows\\\\' + by +
            b'","Method":"NtCreateUserProcess","Status":"0x0","CommandLine":"' + command + b'","ImagePathName":"' + image + b'"}\n')


@pytest.mark.parametrize("name", ["d.exe", "cmd.exe", "svchost.exe", "conhost.exe", "PING.EXE", "SteamSetup.exe"])
def test_the_clock_waits_for_the_sample_whatever_it_is_called(tmp_path, monkeypatch, name):
    """The records before it name a system program of that name, or one whose name ends in it."""
    j = job(tmp_path, TargetOs.WINDOWS, SampleKind.PE, submitted_filename=name)
    system = [_created(b"System32\\\\cmd.exe", b"C:\\\\Windows\\\\System32\\\\" + image, command) for image, command in (
        (b"conhost.exe", b"\\\\??\\\\C:\\\\Windows\\\\system32\\\\conhost.exe 0x4"),
        (b"PING.EXE", b"C:\\\\Windows\\\\System32\\\\PING.EXE  -n 5 127.0.0.1"),
        (b"svchost.exe", b"C:\\\\Windows\\\\System32\\\\svchost.exe -k netsvcs"),
        (b"cmd.exe", b"cmd.exe /c rem"))]
    path = j.guest_sample.replace("\\", "\\" * 4).encode()
    handed = _created(b"System32\\\\cmd.exe", b"C:\\\\Windows\\\\explorer.exe", b'C:\\\\\\\\Windows\\\\\\\\explorer.exe  \\\\\\"' + path + b'\\\\\\"')
    assert json.loads(handed)["CommandLine"].endswith(name + '\\"')

    seen = {}

    class Dom0(T.FakeRunner):
        def spawn(self, argv, *, stdout_path=None, **kw):
            if argv[0] != "drakvuf":
                return super().spawn(argv, **kw)
            seen["child"] = child = Drakvuf(runs_for=20.0)
            Path(stdout_path).write_bytes(b"".join(system))
            threading.Timer(1.2, lambda: open(stdout_path, "ab").write(handed)).start()
            return child

    seen["plain"] = Analysis._await_trace

    def awaited(*args, **kw):
        seen["result"] = seen["plain"](*args, **kw, poll=0.05)
        return seen["result"]
    monkeypatch.setattr(Analysis, "_await_trace", staticmethod(awaited))
    cfg = T.config(tmp_path)
    (tmp_path / "out").mkdir()
    Analysis(T.FakeApi(), Dom0(), cfg)._trace(replace(j, result_dir=tmp_path / "out", options=replace(j.options, timeout=1)), None,
                                              SimpleNamespace(cancelled=threading.Event()))
    _, started = seen["result"]
    assert started is not None and started >= 1.0, f"the clock of {name} started {started} s in, before the sample"


def test_a_launch_command_starts_the_clock_with_the_first_thing_it_runs(tmp_path):
    """It need not name the sample, so it is what cmd.exe starts after its own wait."""
    launch = G.resolve_launch(TargetOs.WINDOWS, None, None, None, "tool.exe & ping -n 9 10.0.0.1", ("SteamSetup.exe",))
    j = windows(tmp_path, launch=launch)
    host = _created(b"System32\\\\cmd.exe", b"C:\\\\Windows\\\\System32\\\\conhost.exe", b"conhost.exe 0x4")
    wait = _created(b"System32\\\\cmd.exe", b"C:\\\\Windows\\\\System32\\\\PING.EXE", b"PING.EXE  -n 5 127.0.0.1")
    other = _created(b"explorer.exe", b"C:\\\\x.exe", b"x.exe")
    tool = _created(b"System32\\\\cmd.exe", b"C:\\\\tool.exe", b"tool.exe")
    ping = _created(b"System32\\\\cmd.exe", b"C:\\\\Windows\\\\System32\\\\PING.EXE", b"ping  -n 9 10.0.0.1")
    for first in (tool, ping):
        log = tmp_path / "trace.log"
        log.write_bytes(host + wait + other)
        child = Drakvuf(runs_for=10.0)
        threading.Timer(0.3, lambda: log.open("ab").write(first)).start()
        _, started = Analysis._await_trace(child, log, G.sample_start_marker(j), 1, 20.0, BEAT, poll=0.05,
                                           unless=G.NOT_THE_START)
        assert child.interrupted and started is not None and started >= 0.25
