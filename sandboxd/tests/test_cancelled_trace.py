"""A cancelled analysis keeps its lease, ends soon, and gives its VLAN back (audit run 2, finding 41).

The heartbeat that brought a cancellation was the last one, and a Linux trace is one blocking call: the lease ran out under
a clone that was still being traced, the platform wrote the job off, and its refusal of the `cleaning` report cost the
host a VLAN whose clone had gone away cleanly. As many of those as there are VLANs, and no job of anybody's was claimed.

The platform here has the real one's rules (routers/worker.py, queries.REAP) and a lease measured in tenths of a second;
DRAKVUF is a real process, so that ending it is the real thing.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import disk, proc  # noqa: E402
from sandboxd import stages as S  # noqa: E402
from sandboxd.api import Heartbeat, ProtocolError  # noqa: E402
from sandboxd.tests import test_daemon as D  # noqa: E402
from sandboxd.tests import test_stages as T  # noqa: E402

TRACE = 6.0         # seconds DRAKVUF runs if nobody ends it
LEASE = 1.5


class Platform(T.FakeApi):
    """Reaps a job whose lease ran out, and refuses every later report on it, as the real one does."""

    def __init__(self, cancel_in: str | None = "executing", **kw):
        super().__init__(**kw)
        self.cancel_in, self.cancelled_at, self.beats_after = cancel_in, None, 0
        self.lease_ends = time.monotonic() + LEASE
        self.lock = threading.Lock()

    def owned(self):
        """`auth.leased_job`, after the sweep."""
        if self.job_state in ("cloning", "preparing", "executing", "collecting") and time.monotonic() > self.lease_ends:
            self.job_state = "interrupted"
        if self.job_state not in ("cloning", "preparing", "executing", "collecting", "cleaning"):
            raise ProtocolError(f"refused with 409: job is {self.job_state}; the worker no longer owns it")

    def report_state(self, job_id, state, **extra):
        with self.lock:
            self.owned()
            super().report_state(job_id, state, **extra)

    def heartbeat(self, job_id):
        with self.lock:
            self.owned()
            self.lease_ends = time.monotonic() + LEASE
            self.beats_after += self.cancelled_at is not None
            if self.cancelled_at is None and self.job_state == self.cancel_in:
                self.cancelled_at = time.monotonic()
            return Heartbeat(lease_expires_at="", cancel_requested=self.cancelled_at is not None)


def dom0(process="drakvuf", seconds=TRACE, argv=("sleep",)):
    """A fake Dom0 on which `process` ("drakvuf" or the postprocessing child) is real and takes `seconds`. What it prints
    goes where the caller sends it: DRAKVUF's is the trace."""
    fake = T.runner_ready()
    # Not the plugins, whose first import alone takes longer than this lease
    fake.script((sys.executable, "-m", "sandboxd.postprocessing"))
    plain, fake.took, command = fake.run, None, argv

    def run(argv, **kw):
        ours = Path(argv[0]).name == "drakvuf" if process == "drakvuf" else "sandboxd.postprocessing" in argv
        if not ours:
            return plain(argv, **kw)
        plain(argv, **{**kw, "started": None, "check": False})
        result = proc.run([*command, str(seconds)], timeout=kw["timeout"], started=kw.get("started"),
                          stdout_path=kw.get("stdout_path"), stderr_path=kw.get("stderr_path"))
        fake.took = result.duration
        return result
    fake.run = run
    return fake


def analysis(tmp_path, api, runner):
    cfg = T.config(tmp_path)
    cfg.config_dir.mkdir(parents=True, exist_ok=True)
    cfg.heartbeat_interval = 0.1
    # Not this machine's disk: a run on a full one is ended by `disk.RunWatch`, which is not under test
    cfg.disk = disk.Limits(trace=0, capture=0, job=0, free=0, pool=0)
    return S.Analysis(api, runner, cfg)


def test_an_uncancelled_trace_runs_to_its_end(tmp_path):
    """The control: the lease outlives a trace longer than itself, and nothing about the run is different."""
    api, runner = Platform(cancel_in=None), dom0(seconds=LEASE + 0.5)
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "completed" and runner.took >= LEASE + 0.5
    assert T.states_of(api) == ["preparing", "executing", "collecting", "cleaning", "completed"]
    assert "drakvuf exited" not in outcome.manifest.get("notes", "")


def test_a_cancelled_linux_trace_ends_soon_and_its_job_as_cancelled(tmp_path):
    api, runner = Platform(), dom0()
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "cancelled" and outcome.cleanup_status == "clean"
    assert T.states_of(api) == ["preparing", "executing", "collecting", "cleaning", "cancelled"]
    assert runner.took < TRACE / 2
    assert runner.ran(("xl", "destroy", "ubuntu_sandbox-3-clone"))


# --- what it had recorded by then is its result (2026-12-28) --------------------------------------------------------

RECORD = '{"Plugin":"filetracer","PID":1688,"EventUID":"0x%d","Method":"openat"}'


def writes(last=""):
    """A DRAKVUF that prints one record, and does `last` once it is asked to end."""
    return ("sh", "-c", f"finish() {{ {last or ':'}; }}; printf '%s\\n' '{RECORD % 1}'; "
                        "trap 'kill $!; finish; exit 0' INT; sleep $0 & wait")


def traced(tmp_path, monkeypatch, api, runner):
    """The run, and the trace its postprocessing was given."""
    seen = {}

    def look(_runner, job_dir, *_args, work_dir, started, **_kw):
        seen["trace"] = (job_dir / S.TRACE_LOG).read_text().splitlines()
        seen["clone_gone"] = runner.ran(("xl", "destroy", "ubuntu_sandbox-3-clone"))
        told = work_dir / "incomplete.json"
        seen["cut"] = json.loads(told.read_text()) if told.is_file() else []
        (job_dir / S.TRACE_LOG).rename(job_dir / "trace.log.gz")
        time.sleep(1.0)                 # some beats, each with the cancellation in it
        assert started is None, "a beat would end the postprocessing of a run whose results are wanted"
    monkeypatch.setattr(S, "postprocess_in_child", look)
    return analysis(tmp_path, api, runner).run(T.FakeLease(), 3), seen


def test_a_cancelled_trace_is_analysed_and_uploaded(tmp_path, monkeypatch):
    api, runner = Platform(), dom0(argv=writes())
    outcome, seen = traced(tmp_path, monkeypatch, api, runner)
    assert seen["trace"] == [RECORD % 1] and seen["clone_gone"]
    assert outcome.state == "cancelled" and api.job_state == "cancelled"
    manifest, = api.completed
    assert "trace.log.gz" in api.uploaded and "trace.log.gz" in {a["name"] for a in manifest["artifacts"]}
    # The report and the manifest both say that it was cut, and by whom
    assert [c["what"] for c in seen["cut"]] == ["the trace"] and "on request" in seen["cut"][0]["why"]
    assert "not complete: the trace (it was ended on request after " in manifest["notes"]
    assert "drakvuf exited" not in manifest["notes"]
    # The store has it all: like a completed run's, the directory is not kept on Dom0
    assert not (tmp_path / "results" / T.FakeLease().job_id).exists()


def test_drakvuf_may_finish_what_it_writes(tmp_path, monkeypatch):
    """Longer than the beat that used to kill it: its plugins stop, and the last records are printed, after the request."""
    api, runner = Platform(), dom0(argv=writes(last=f"sleep 0.6; printf '%s\\n' '{RECORD % 2}'"))
    _, seen = traced(tmp_path, monkeypatch, api, runner)
    assert seen["trace"] == [RECORD % 1, RECORD % 2]


def test_the_real_postprocessing_makes_a_report_of_it(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "LEASE", 60.0)       # the plugins' import alone takes longer
    api, runner = Platform(), dom0(argv=writes())
    runner.responses = [r for r in runner.responses if "sandboxd.postprocessing" not in r["prefix"]]
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "cancelled" and {"trace.log.gz", "cape_results.json"} <= set(api.uploaded)


def test_a_cancellation_before_the_sample_ran_has_nothing_to_keep(tmp_path):
    api, runner = Platform(cancel_in="preparing"), dom0()
    quick = runner.run

    def slow(argv, **kw):
        if Path(argv[0]).name == "injector":
            time.sleep(0.3)
        return quick(argv, **kw)
    runner.run = slow
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "cancelled" and outcome.manifest is None and runner.took is None
    assert T.states_of(api) == ["preparing", "cleaning", "cancelled"] and not api.completed and not api.uploaded


def test_a_request_the_trace_outran_does_not_cost_the_results(tmp_path):
    """Asked for in the trace's last seconds, told by no beat before it ended: not one asked for during collection,
    which ends that (below)."""
    class Late(Platform):
        def report_state(self, job_id, state, **extra):
            if state == "collecting":
                self.cancelled_at = time.monotonic()
            super().report_state(job_id, state, **extra)
    api, runner = Late(cancel_in=None), dom0(seconds=0.3)
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "cancelled" and api.completed and api.uploaded


def test_a_drakvuf_that_does_not_end_when_asked_is_killed(tmp_path, monkeypatch):
    monkeypatch.setattr(S.timing, "CANCEL_GRACE", 0.3)
    api = Platform()
    runner = dom0(argv=("sh", "-c", "trap '' INT; sleep $0"))
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "cancelled" and 0.3 <= runner.took < TRACE / 2
    # We killed it, and that is no fault of the engine's. What it had not written yet is missing
    assert "drakvuf exited" not in outcome.manifest["notes"]
    assert "not complete: the last files and memory dumps (the run was ended before DRAKVUF was done" in outcome.manifest["notes"]


def test_the_lease_is_kept_for_as_long_as_the_clone_is_there(tmp_path):
    """Whatever takes long after the cancellation: here `xl destroy`, twice the lease."""
    api, runner = Platform(), dom0()
    quick = runner.run

    def slow(argv, **kw):
        if tuple(argv[:2]) == ("xl", "destroy"):
            time.sleep(2 * LEASE)
        return quick(argv, **kw)
    runner.run = slow
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "cancelled" and T.states_of(api)[-2:] == ["cleaning", "cancelled"]
    assert api.beats_after > 3


def test_a_cancellation_during_postprocessing_ends_it(tmp_path):
    """Its budget is half an hour. The clone is gone by then, so what is asked for is an end to this."""
    api, runner = Platform(cancel_in=None), dom0("postprocessing")
    quick = runner.run

    def asked_during_it(argv, **kw):
        if "sandboxd.postprocessing" in argv:
            api.cancelled_at = time.monotonic()
        return quick(argv, **kw)
    runner.run = asked_during_it
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "cancelled" and runner.took < TRACE / 2
    assert T.states_of(api)[-2:] == ["cleaning", "cancelled"]
    assert not api.uploaded


# --- the daemon's half: what a refused report says about the clone --------------------------------------------------

class Refusing(D.FakeApi):
    """A platform that has written the job off, whatever the reason."""
    refused = ("cleaning",)

    def report_state(self, job_id, state, **extra):
        if state in self.refused:
            raise ProtocolError("refused with 409: job is interrupted; the worker no longer owns it")
        super().report_state(job_id, state, **extra)


def one_job(tmp_path, api, runner=None):
    d = D.daemon(tmp_path, api, r=runner)
    table = d.start()
    before = table.free().vlans
    d._claim_once(table)
    for t in d._workers:
        t.join(timeout=20)
    return before - table.free().vlans


@pytest.mark.parametrize("refused", ["cleaning", "completed"])
def test_a_refused_report_does_not_take_a_clean_vlan(tmp_path, refused):
    api = Refusing(queue=[D.lease()])
    api.refused = (refused,)
    if refused == "completed":
        def complete(*_a, **_kw):
            raise ProtocolError("refused with 409: job is interrupted; the worker no longer owns it")
        api.complete = complete
    assert one_job(tmp_path, api) == 0


def test_a_dirty_clone_is_withheld_whether_or_not_the_report_is_refused(tmp_path):
    runner = D.runner()
    runner.script(("xl", "destroy"), rc=1)
    assert one_job(tmp_path, Refusing(queue=[D.lease()]), runner) == 1


def test_a_teardown_that_did_not_run_to_its_end_is_not_called_clean(tmp_path, monkeypatch):
    def broken(self, *_):
        raise RuntimeError("the teardown itself broke")
    monkeypatch.setattr(S.Analysis, "_destroy", broken)
    assert one_job(tmp_path, D.FakeApi(queue=[D.lease()])) == 1


def test_as_many_cancellations_as_vlans_leave_the_host_working(tmp_path):
    """The whole of the finding: afterwards the host still takes the next tenant's job."""
    jobs = 4
    api = Refusing(queue=[D.lease(f"j{i}") for i in range(jobs + 1)])
    d = D.daemon(tmp_path, api)
    table = d.start()
    assert table.free().vlans == jobs
    for _ in range(jobs):
        d._claim_once(table)
        for t in d._workers:
            t.join(timeout=20)
    api.refused = ()
    d._claim_once(table)
    for t in d._workers:
        t.join(timeout=20)
    assert api.states[-1] == (f"j{jobs}", "completed")
