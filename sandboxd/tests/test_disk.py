"""What the analyses take of Dom0's disk.

2026-12-24: a trace grew by 29 MiB/s for as long as the job ran, the capture
had no bound either, and the results of a run that did not upload stayed for
ever. A full root filesystem stops the host.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from collections import namedtuple
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import daemon as D  # noqa: E402
from sandboxd import proc  # noqa: E402
from sandboxd import stages as S  # noqa: E402
from sandboxd.tests import test_daemon as TD  # noqa: E402
from sandboxd.tests import test_stages as TS  # noqa: E402
from sandboxd.tests.fake import FakeRunner  # noqa: E402

MIB = 1 << 20
ENV = {"SANDBOXD_API": "https://p", "WORKER_TOKEN": "t", "SANDBOXD_TOTAL_MIB": "16384"}

# Writes 1 MiB each 20 ms to FILE or stdout, 80 MiB in all; ends on SIGINT, or not
WRITER = """
import signal, sys, time
out = open(sys.argv[1], "ab", 0) if sys.argv[1] != "-" else sys.stdout.buffer.raw
signal.signal(signal.SIGINT, (lambda *_: None) if "deaf" in sys.argv else (lambda *_: sys.exit(0)))
for _ in range(80):
    out.write((b"x" * 1023 + b"\\n") * 1024)
    time.sleep(0.02)
"""


def writer(path="-", *more) -> list:
    return [sys.executable, "-c", WRITER, str(path), *more]


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    if hasattr(S, "disk"):
        monkeypatch.setattr(S.disk, "POLL", 0.05)
        monkeypatch.setattr(S.disk, "SUM_EVERY", 0.1)


class Writers(FakeRunner):
    """The trace, or the capture, is a real process that writes and writes."""

    grows = "drakvuf"

    def run(self, argv, *, what=None, **kw):
        if what == "drakvuf" and self.grows == "drakvuf":
            return proc.run(writer(), what=what, **kw)
        kw.pop("started", None)
        if what == "drakvuf":
            time.sleep(1.8)
        return super().run(argv, what=what, **kw)

    def spawn(self, argv, **kw):
        if argv[0] == "tcpdump" and self.grows == "tcpdump":
            return proc.spawn(writer(argv[argv.index("-w") + 1]))
        return super().spawn(argv, **kw)


def analyse(tmp_path, monkeypatch, grows: str, limits: dict) -> tuple:
    """One run: (its trace's MiB, its capture's, what the report is told was cut, the manifest's notes)."""
    seen = {}

    def look(runner, job_dir, *args, sample, **kw):
        for name in (S.TRACE_LOG, S.CAPTURE):
            seen[name] = (job_dir / name).stat().st_size // MIB if (job_dir / name).exists() else 0
        told = sample.with_name("incomplete.json")
        seen["cut"] = json.loads(told.read_text()) if told.is_file() else []
        return None

    monkeypatch.setattr(S, "postprocess_in_child", look)
    ready = TS.runner_ready()
    runner = Writers(responses=ready.responses, hooks=ready.hooks)
    runner.grows = grows
    cfg = TS.config(tmp_path)
    cfg.config_dir.mkdir(parents=True, exist_ok=True)
    if hasattr(S, "disk"):
        cfg.disk = S.disk.Limits(**{"free": 0, **limits})
    outcome = S.Analysis(TS.FakeApi(), runner, cfg).run(TS.FakeLease(), 3)
    assert outcome.state == "completed"
    return seen[S.TRACE_LOG], seen[S.CAPTURE], seen["cut"], outcome.manifest.get("notes") or ""


@pytest.mark.parametrize("limits,why", [
    ({"trace": 10 * MIB}, "size limit"),
    ({"job": 10 * MIB}, "passed their limit together"),
    ({"free": 1 << 60}, "disk was nearly full")])
def test_a_trace_past_a_limit_is_ended_and_the_job_says_so(tmp_path, monkeypatch, limits, why):
    trace, _, cut, notes = analyse(tmp_path, monkeypatch, "drakvuf", limits)
    assert trace < 60, f"{trace} MiB of the 80 it would write"
    assert [c["what"] for c in cut] == ["the trace"] and why in cut[0]["why"]
    assert "not complete: the trace" in notes


def test_a_capture_past_its_limit_is_ended_and_the_trace_goes_on(tmp_path, monkeypatch):
    _, capture, cut, notes = analyse(tmp_path, monkeypatch, "tcpdump", {"capture": 10 * MIB})
    assert 10 <= capture < 60, f"{capture} MiB of the 80 it would write"
    assert [(c["what"], c["limit"]) for c in cut] == [("the packet capture", 10 * MIB)]
    assert "not complete: the packet capture" in notes


def test_a_run_within_its_limits_is_whole(tmp_path, monkeypatch):
    trace, _, cut, notes = analyse(tmp_path, monkeypatch, "drakvuf", {})
    assert trace == 80 and cut == [] and "not complete" not in notes


def test_a_trace_that_does_not_end_when_asked_is_killed(tmp_path):
    log = tmp_path / "trace.log"
    code = WRITER.replace("range(80)", "range(400)").replace("time.sleep(0.02)", "time.sleep(0.01)")
    child = proc.spawn([sys.executable, "-c", code, str(log), "deaf"])
    watch = S.disk.RunWatch(tmp_path, S.disk.Limits(trace=4 * MIB, free=0), log, tmp_path / "none", None)
    watch.trace(child)
    try:
        assert not child.wait(timeout=60, grace=0.1).timed_out
    finally:
        cut = watch.stop()
        child.stop()
    assert [c["what"] for c in cut] == ["the trace"] and log.stat().st_size < 300 * MIB


# --- what is kept -----------------------------------------------------------------------

def job_id(n: int) -> str:
    return f"{n:08d}-1111-1111-1111-111111111111"


def keep(root: Path, n: int, days: float, mib: int = 1) -> Path:
    d = root / job_id(n)
    (d / "extracted").mkdir(parents=True)
    (d / "extracted" / "f").write_bytes(os.urandom(mib * MIB))
    then = time.time() - days * 86400
    os.utime(d, (then, then))
    return d


def a_daemon(tmp_path, api=None, **env) -> D.Daemon:
    return D.Daemon(D.Settings.from_env({**ENV, "SANDBOXD_MIN_FREE_MIB": "0", **env}),
                    TD.config(tmp_path), TD.runner(), api or TD.FakeApi())


def test_old_results_go_at_the_start(tmp_path):
    root = tmp_path / "results"
    for n, days in ((1, 45), (2, 31), (3, 29), (4, 0)):
        keep(root, n, days)
    outside = keep(tmp_path / "elsewhere", 5, 90)
    (root / job_id(5)).symlink_to(outside)
    (root / "notes of the operator").mkdir()
    os.utime(root / "notes of the operator", (0, 0))
    a_daemon(tmp_path).start()
    assert sorted(p.name for p in root.iterdir()) == sorted(
        [job_id(3), job_id(4), job_id(5), "notes of the operator"])
    assert (outside / "extracted" / "f").is_file()


def test_the_oldest_go_until_the_rest_fits(tmp_path):
    root = tmp_path / "results"
    for n, days in ((1, 3), (2, 9), (3, 6), (4, 1)):        # not in the order of their names
        keep(root, n, days, mib=3)
    a_daemon(tmp_path, SANDBOXD_KEPT_MAX_MIB="7").start()
    assert sorted(p.name for p in root.iterdir()) == [job_id(1), job_id(4)]


def test_nothing_goes_when_the_limits_are_off(tmp_path):
    root = tmp_path / "results"
    keep(root, 1, 400, mib=2)
    a_daemon(tmp_path, SANDBOXD_KEPT_MAX_MIB="0", SANDBOXD_KEPT_MAX_DAYS="0").start()
    assert (root / job_id(1)).is_dir()


def test_a_running_jobs_results_are_never_removed(tmp_path):
    """The oldest directory and the largest, and its job is still uploading
    when another one ends."""
    root = tmp_path / "results"
    d = a_daemon(tmp_path, SANDBOXD_KEPT_MAX_MIB="1", SANDBOXD_KEPT_MAX_DAYS="1")
    keep(root, 1, 50, mib=4)
    keep(root, 2, 40, mib=4)
    d._results.hold(job_id(1))
    assert d._results.reclaim() == [job_id(2)]
    assert (root / job_id(1) / "extracted" / "f").is_file()
    d._results.release(job_id(1))
    assert d._results.reclaim() == [job_id(1)]


def test_a_job_that_ends_makes_room_and_is_held_until_then(tmp_path):
    held = []

    class Api(TD.FakeApi):
        def report_state(self, job, state, **extra):
            held.append((state, set(d._results._held)))
            return super().report_state(job, state, **extra)

    root = tmp_path / "results"
    d = a_daemon(tmp_path, Api(queue=[TD.lease(job_id(7))]), SANDBOXD_KEPT_MAX_DAYS="1")
    table = d.start()
    keep(root, 1, 50)
    assert d._claim_once(table) is not None
    for t in d._workers:
        t.join(timeout=60)
    assert held and all(ids == {job_id(7)} for _, ids in held)
    assert not (root / job_id(1)).exists() and d._results._held == set()


Usage = namedtuple("Usage", "total used free")


def test_no_job_is_claimed_without_room_for_one(tmp_path, monkeypatch, caplog):
    left = [100 << 30]
    monkeypatch.setattr(shutil, "disk_usage", lambda path: Usage(246 << 30, 0, left[0]))
    api = TD.FakeApi()
    asked = api.claims
    d = a_daemon(tmp_path, api, SANDBOXD_MIN_FREE_MIB="")
    table = d.start()
    d._claim_once(table)
    assert len(asked) == 1
    left[0] = 20 << 30
    for _ in range(3):
        assert d._claim_once(table) is None
    assert len(asked) == 1, "a job was claimed with 20 GiB free"
    said = [r for r in caplog.records if "no job is taken" in r.message]
    assert len(said) == 1 and "SANDBOXD_MIN_FREE_MIB" in said[0].message
    left[0] = 30 << 30
    d._claim_once(table)
    assert len(asked) == 2


# --- the clones' thin pool: a full one gives the platform's volumes I/O errors ------------

def pool(size_gib: float, data: float, metadata: float = 0.5) -> str:
    return f"  {int(size_gib * (1 << 30))},{data},{metadata}\n"


@pytest.mark.parametrize("answer,left", [
    (pool(1417, 12.44), 1240), (pool(1417, 97), 42), (pool(1417, 12, 95.0), 0),
    (pool(1417, 12) + pool(100, 50), 50), ("", None), ("  ubuntu_sandbox\n", None)])
def test_what_is_free_in_the_thin_pool(answer, left):
    runner = FakeRunner()
    runner.script(("lvs",), stdout=answer)
    got = S.disk.pool_free(runner, "vg-root")
    assert (got if got is None else got >> 30) == left
    assert "segtype=thin-pool" in runner.calls[0].argv


def test_no_answer_about_the_pool_refuses_no_job(tmp_path):
    runner = FakeRunner()
    runner.script(("lvs",), rc=5)
    assert S.disk.pool_free(runner, "vg-root") is None
    assert S.disk.Results(tmp_path, S.disk.Limits(free=0), lambda: None).room()


def test_no_job_is_claimed_with_the_pool_nearly_full(tmp_path, caplog):
    left = [101 << 30]
    results = S.disk.Results(tmp_path, S.disk.Limits(free=0), lambda: left[0])
    assert results.room()
    left[0] = 99 << 30
    assert not results.room() and not results.room()
    assert [("SANDBOXD_MIN_FREE_POOL_MIB" in r.message) for r in caplog.records if "no job is taken" in r.message] == [True]
    assert S.disk.Results(tmp_path, S.disk.Limits(free=0, pool=0), lambda: left[0]).room()


def test_a_run_is_ended_before_the_pool_is_full(tmp_path, monkeypatch):
    monkeypatch.setattr(S.disk, "pool_free", lambda runner, vg: 49 << 30)
    trace, _, cut, notes = analyse(tmp_path, monkeypatch, "drakvuf", {})
    assert trace < 60 and "volumes of the analysis machines" in cut[0]["why"] and "not complete: the trace" in notes


def test_the_limits_come_from_the_environment(tmp_path):
    limits = D.Settings.from_env({**ENV, "SANDBOXD_TRACE_MAX_MIB": "5", "SANDBOXD_KEPT_MAX_DAYS": "7"}).disk
    assert limits.trace == 5 * MIB and limits.kept_days == 7 and limits.capture == D.config.CAPTURE_MAX_MIB * MIB
    assert D.Settings.from_env(ENV).disk == D.disk.Limits()
    with pytest.raises(SystemExit, match="SANDBOXD_JOB_MAX_MIB"):
        D.Settings.from_env({**ENV, "SANDBOXD_JOB_MAX_MIB": "-1"})
    # The platform refuses an artifact of 4 GiB, and the job with it
    assert D.disk.Limits().capture < 0xFFFFFFF0
