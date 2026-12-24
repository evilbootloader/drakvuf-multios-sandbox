"""A cancelled analysis keeps its lease, ends soon, and gives its VLAN back (audit run 2, finding 41).

The heartbeat that brought a cancellation was the last one, and a Linux trace is one blocking call: the lease ran out under
a clone that was still being traced, the platform wrote the job off, and its refusal of the `cleaning` report cost the
host a VLAN whose clone had gone away cleanly. As many of those as there are VLANs, and no job of anybody's was claimed.

The platform here has the real one's rules (routers/worker.py, queries.REAP) and a lease measured in tenths of a second;
DRAKVUF is a real process, so that ending it is the real thing.
"""

from __future__ import annotations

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
    """A fake Dom0 on which `process` ("drakvuf" or the postprocessing child) is real and takes `seconds`."""
    fake = T.runner_ready()
    # Not the plugins, whose first import alone takes longer than this lease
    fake.script((sys.executable, "-m", "sandboxd.postprocessing"))
    plain, fake.took, command = fake.run, None, argv

    def run(argv, **kw):
        ours = Path(argv[0]).name == "drakvuf" if process == "drakvuf" else "sandboxd.postprocessing" in argv
        if not ours:
            return plain(argv, **kw)
        plain(argv, **{**kw, "started": None, "check": False})
        result = proc.run([*command, str(seconds)], timeout=kw["timeout"], started=kw.get("started"))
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
    assert T.states_of(api) == ["preparing", "executing", "cleaning", "cancelled"]
    assert runner.took < TRACE / 2
    assert runner.ran(("xl", "destroy", "ubuntu_sandbox-3-clone"))


def test_a_drakvuf_that_does_not_end_when_asked_is_killed(tmp_path):
    api = Platform()
    runner = dom0(argv=("sh", "-c", "trap '' INT; sleep $0"))
    outcome = analysis(tmp_path, api, runner).run(T.FakeLease(), 3)
    assert outcome.state == "cancelled" and runner.took < TRACE / 2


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
    """Its budget is half an hour, and nobody waits for the report."""
    api, runner = Platform(cancel_in="collecting"), dom0("postprocessing")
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
