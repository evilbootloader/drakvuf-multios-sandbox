"""The stage watcher in the daemon: what it holds of a trace the sample makes
grow, and that a busy locator does not keep it from reading.

2026-12-24: one 610 KB ELF held a locator for 118 s while the trace grew at
29 MiB/s; the next read took all of it, and the daemon was at 6,977 MiB of a
Dom0 with 7,905.
"""
from __future__ import annotations

import json
import sys
import threading
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import stagehooks as st, timing  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.stages import Analysis  # noqa: E402
from sandboxd.tests.test_analysis_clock import BEAT, MARKER, START, Drakvuf  # noqa: E402

SYSCALL = (b'{"Plugin":"syscall","TimeStamp":"1787735261.153","PID":1,"PPID":0,"TID":1,"UserId":0,'
           b'"ProcessName":"/tmp/s","Method":"getpid","EventUID":"0x2","Module":"linux","vCPU":0,'
           b'"CR3":"0x4f00000","Syscall":39,"NArgs":0,"Type":"x64"}\n')
MIB = 1 << 20


def dropped(extracted: Path, name: str, data: bytes = b"\x7fELF" + bytes(60)) -> bytes:
    """A program in `extracted`, and the record that announces it."""
    extracted.mkdir(exist_ok=True)
    (extracted / name).write_bytes(data)
    return json.dumps({"Plugin": "fileextractor", "FileName": f"/tmp/{name}",
                       "DumpFile": f"/r/extracted/{name}"}).encode() + b"\n"


def grow(trace: Path, mib: int) -> None:
    block = SYSCALL * (MIB // len(SYSCALL))
    with trace.open("ab") as f:
        for _ in range(mib):
            f.write(block)


def done(argv=(), timed_out=False):
    return Completed(argv=tuple(argv), returncode=None if timed_out else 0, stdout="", stderr="",
                     duration=0.0, timed_out=timed_out)


def watcher(tmp_path, run, trace):
    (tmp_path / "hooks.txt").write_text("")
    return st.StageWatcher(run, st.candidates("log", trace, tmp_path / "extracted"),
                           tmp_path / "hooks.txt", tmp_path / "static.txt", tmp_path)


def wait_for(condition, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end and not condition():
        time.sleep(0.02)
    return condition()


def test_what_is_held_does_not_grow_with_what_was_written_meanwhile(tmp_path):
    trace = tmp_path / "trace.log"
    trace.write_bytes(dropped(tmp_path / "extracted", "a"))
    seen = []

    def busy(argv, **kw):
        seen.append(argv[3])
        if len(seen) == 1:
            grow(trace, 24)
            with trace.open("ab") as f:
                f.write(dropped(tmp_path / "extracted", "b"))
        return done(argv)

    w = watcher(tmp_path, busy, trace)
    tracemalloc.start()
    try:
        w.poll()
        w.poll()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert [Path(s).name for s in seen] == ["a", "b"]
    assert peak < 8 * MIB, f"{peak / MIB:.0f} MiB held of a 24 MiB trace"


def test_a_line_without_an_end_is_not_collected(tmp_path):
    """DRAKVUF prints a guest string whole, 128 MiB of it if it is that long."""
    trace = tmp_path / "trace.log"
    extracted = tmp_path / "extracted"
    with trace.open("wb") as f:
        f.write(dropped(extracted, "a") + b'{"Plugin":"syscall","pathname":"')
        for _ in range(24):
            f.write(b"A" * MIB)
    source = st.candidates("log", trace, extracted)
    tracemalloc.start()
    try:
        found = list(source())
        with trace.open("ab") as f:
            f.write(b'"}\n' + dropped(extracted, "b"))
        found += list(source())
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert [path.name for path, _ in found] == ["a", "b"]
    assert peak < 8 * MIB, f"{peak / MIB:.0f} MiB held of one line"


def test_the_trace_is_read_while_a_locator_is_busy(tmp_path, monkeypatch):
    monkeypatch.setattr(st, "POLL", 0.02)
    trace = tmp_path / "trace.log"
    trace.write_bytes(dropped(tmp_path / "extracted", "a"))
    release, running, seen = threading.Event(), threading.Event(), []

    def busy(argv, **kw):
        seen.append(Path(argv[3]).name)
        running.set()
        release.wait(20)
        return done(argv)

    read = []
    source = st.candidates("log", trace, tmp_path / "extracted")

    def noting():
        for found in source():
            read.append(found[0].name)
            yield found

    w = watcher(tmp_path, busy, trace)
    w._candidates = noting
    w.start()
    try:
        assert running.wait(10)
        with trace.open("ab") as f:
            f.write(dropped(tmp_path / "extracted", "b"))
        assert wait_for(lambda: "b" in read, 5), "nothing is read until the locator has ended"
        assert seen == ["a"]        # one locator at a time
        release.set()
        assert wait_for(lambda: seen == ["a", "b"])
    finally:
        release.set()
        w.stop()
    assert w.incomplete() == []


def test_what_is_not_followed_is_said(tmp_path):
    trace = tmp_path / "trace.log"
    extracted = tmp_path / "extracted"
    trace.write_bytes(b"".join(dropped(extracted, f"p{i:02d}") for i in range(st.MAX_STAGES + 3)))
    with trace.open("ab") as f:
        f.write(dropped(extracted, "notes", b"text"))
        f.write(dropped(extracted, "big"))
    with (extracted / "big").open("r+b") as f:
        f.truncate(st.MAX_BYTES + 1)
    w = watcher(tmp_path, lambda argv, **kw: done(argv, timed_out=argv[3].endswith("p00")), trace)
    w.poll()
    assert w.stages == st.MAX_STAGES
    said = {entry["why"]: (entry["limit"], entry["count"]) for entry in w.incomplete()}
    assert said == {f"more than {st.MAX_STAGES} programs": (st.MAX_STAGES, 3),
                    "larger than 64 MiB": (st.MAX_BYTES, 1),
                    "the search failed or ran out of time": (int(timing.SAMPLEHOOKS_BUDGET), 1)}


def test_the_wait_for_the_samples_start_reads_in_pieces_too(tmp_path):
    log = tmp_path / "trace.log"
    log.write_bytes(b"")
    grow(log, 24)
    with log.open("ab") as f:
        f.write(START)
    child = Drakvuf()
    tracemalloc.start()
    try:
        _, started = Analysis._await_trace(child, log, MARKER, 0, 20.0, BEAT, poll=0.02)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert started is not None and child.interrupted
    assert peak < 8 * MIB, f"{peak / MIB:.0f} MiB held of a 24 MiB trace"


def test_what_the_run_cut_reaches_the_report_and_the_manifest(tmp_path):
    from sandboxd.postprocessing.plugins.cape_analysis import _cut_during_the_run
    from sandboxd.tests import test_stages as T

    cut = {"what": "trace", "why": "stopped", "limit": 5, "count": None}
    sample = tmp_path / "staging" / "job" / "s.bin"
    sample.parent.mkdir(parents=True)
    a = Analysis(T.FakeApi(), T.runner_ready(), T.config(tmp_path))
    a._incomplete = [cut, cut]
    a._write_incomplete(sample)
    results: dict = {}
    _cut_during_the_run(results, sample)
    assert results == {"incomplete": [cut]}
    job_dir = tmp_path / "results" / "job"
    job_dir.mkdir(parents=True)
    assert "not complete: trace (stopped)" in a._collect(T.FakeLease(), job_dir).manifest["notes"]
    # a sample of that name is the sample, not what the run says of itself
    named = sample.with_name("incomplete.json")
    named.write_text("[1]")
    a._write_incomplete(named)
    assert named.read_text() == "[1]"
    _cut_during_the_run(results, named)
    assert results == {"incomplete": [cut]}
