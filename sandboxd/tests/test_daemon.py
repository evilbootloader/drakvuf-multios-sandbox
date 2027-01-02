"""The daemon loop: issue #41 (DRAFT-060).

Startup ordering, the claim loop's single-acquirer invariant, and shutdown.
Everything Dom0 and the platform is faked; what is under test is the sequence.
"""

from __future__ import annotations

import hashlib
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import api as A  # noqa: E402
from sandboxd import config as C  # noqa: E402
from sandboxd import daemon as D  # noqa: E402
from sandboxd import timing as T  # noqa: E402
from sandboxd.api import Idle, Lease, ProtocolError, Reserved  # noqa: E402
from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.stages import Config  # noqa: E402
from sandboxd.tests.fake import FakeRunner  # noqa: E402

#: The bytes the fake store serves. Its digest is what a lease declares, so
#: the fake's verification passes for the same reason the real one does.
SAMPLE = b"\x7fELF" + b"\x00" * 60

XL_EMPTY = "Name      ID   Mem VCPUs\tState\tTime(s)\nDomain-0   0  4096  4  r----- 1.0\n"
LVS_EMPTY = "  root\n  ubuntu_sandbox\n  android_sandbox\n"


@dataclass
class FakeApi:
    """Records the conversation and hands out a scripted queue."""

    queue: list = field(default_factory=list)
    registered: dict | None = None
    reconciled: list | None = None
    claims: list = field(default_factory=list)
    states: list = field(default_factory=list)
    interrupted: list = field(default_factory=list)
    manifests: list = field(default_factory=list)
    refuse_claim: bool = False

    def register(self, **kw):
        self.registered = kw

    def reconcile(self, live_job_ids):
        self.reconciled = list(live_job_ids)
        return self.interrupted

    def claim(self, *, free_mib, free_vlans, free_slots, gpu_free=False):
        self.claims.append({"free_mib": free_mib, "free_vlans": free_vlans,
                            "free_slots": free_slots})
        if self.refuse_claim:
            raise ProtocolError("claim refused with 422")
        if not self.queue:
            return Idle()
        return self.queue.pop(0)

    def report_state(self, job_id, state, **extra):
        self.states.append((job_id, state))

    def heartbeat(self, job_id):
        from sandboxd.api import Heartbeat as HB
        return HB(lease_expires_at="2026-08-26T10:05:00Z",
                  cancel_requested=False)

    def fetch_sample(self, url, dest, *, expected_sha256, timeout=None):
        # Verifies like the real one; see the same fake in test_stages.py.
        if not expected_sha256:
            raise A.SampleMismatch("the lease carries no sha256")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(SAMPLE)
        if hashlib.sha256(SAMPLE).hexdigest() != expected_sha256:
            dest.unlink(missing_ok=True)
            raise A.SampleMismatch("sample digest does not match")
        return len(SAMPLE)

    def artifact_tickets(self, job_id, sizes):
        from sandboxd.api import Ticket
        return {n: Ticket(url="https://minio/a", fields={}, expires_in=900)
                for n in sizes}

    def upload_artifact(self, ticket, name, path):
        pass

    def complete(self, job_id, manifest, score=None, state="completed", recording_incomplete=False):
        # /complete is what SETS `completed`, together with the manifest, in
        # one committed row -- that is what makes publication atomic. The
        # worker never reports `completed` through /state, and a fake that did
        # not model this let the wrong sequence pass (Dom0 2026-08-26, F3).
        self.states.append((job_id, state))
        self.manifests.append(manifest)


def lease(job_id="j1", os_="ubuntu", mib=2198) -> Lease:
    return Lease(job_id=job_id, target_os=os_, submitted_filename="s.bin",
                 required_mib=mib, attempt=1, sample_url="https://minio/s",
                 sha256=hashlib.sha256(SAMPLE).hexdigest(),
                 lease_expires_at="2026-08-26T10:00:00Z", plugins=["syscalls", "filetracer", "fileextractor", "memdump"], timeout=180, disable_sysret=True)


def settings(tmp_path, **kw) -> D.Settings:
    # Whether a test claims must not depend on the disk it runs on
    kw.setdefault("disk", D.disk.Limits(free=0))
    base = dict(api="https://p:8443", token="t", worker_id="dom0-1",
                total_mib=16384, vlans=range(1, 5), total_slots=4)
    base.update(kw)
    return D.Settings(**base)


def config(tmp_path) -> Config:
    repo = tmp_path / "repo"
    (repo / "misc" / "xen-vms").mkdir(parents=True)
    (repo / "state").mkdir(parents=True)
    for os_ in ("ubuntu", "windows"):
        (repo / "misc" / "xen-vms" / f"{os_}_sandbox.cfg").write_text(
            (ROOT / "misc" / "xen-vms" / f"{os_}_sandbox.cfg").read_text())
        (repo / "state" / f"{os_}_sandbox.bak").write_bytes(b"saved")
    (tmp_path / "cfg").mkdir(exist_ok=True)
    return Config(staging_dir=tmp_path / "staging",
                  results_dir=tmp_path / "results",
                  config_dir=tmp_path / "cfg", repo_root=repo,
                  waits=T.Waits(settle=0.0, apk_component_timeout=0.0, apk_component_poll=0.0, destroy_settle=0.0),
                  heartbeat_interval=60.0)


def runner(xl=XL_EMPTY, lvs=LVS_EMPTY) -> FakeRunner:
    r = FakeRunner()
    r.script(("xl", "list"), stdout=xl)
    r.script(("lvs",), stdout=lvs)
    r.script(("xl", "domid"), rc=1, times=1)
    r.script(("lvdisplay", "/dev/vg-root/ubuntu_sandbox"), rc=0)
    r.script(("lvdisplay",), rc=1)
    r.script(("xl", "domid"), rc=0, stdout="42\n")
    return r


def daemon(tmp_path, api=None, r=None, **kw):
    return D.Daemon(settings(tmp_path, **kw), config(tmp_path),
                    r or runner(), api or FakeApi())


# --- startup ordering -------------------------------------------------------

def test_the_sweep_runs_before_registration(tmp_path):
    """Registering first would advertise capacity that stale clones are still
    holding."""
    r = runner()
    api = FakeApi()
    d = daemon(tmp_path, api, r)

    d.start()

    assert r.order_of(("xl", "list")) == 0
    assert api.registered is not None


def test_reconcile_reports_nothing_live_after_a_sweep(tmp_path):
    """Empty by construction: the sweep destroyed everything. Whatever the
    platform thought this host held is marked interrupted, which is true."""
    api = FakeApi(interrupted=["old-job-1", "old-job-2"])
    d = daemon(tmp_path, api)

    d.start()

    assert api.reconciled == []


def test_capacity_is_registered_from_the_templates_own_configs(tmp_path):
    """The API cannot read Dom0's .cfg files, and a second copy of the number
    on the platform would recreate the two-files-free-to-disagree failure
    platform.env exists to prevent."""
    api = FakeApi()
    daemon(tmp_path, api).start()

    assert api.registered["pipelines"] == {"ubuntu": 8342, "windows": 8342}
    assert api.registered["total_vlans"] == 4


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
def test_the_memory_a_job_needs_follows_the_config_that_make_wrote(tmp_path, os_):
    """Nothing else holds it: GUEST_MIB in Makefile.local reaches the platform
    by way of `state/xen-vms/`. A guest that has no config there, as on a Dom0
    set up before 2026-12-31, keeps the one in `misc/xen-vms/`."""
    cfg, api = config(tmp_path), FakeApi()
    old = cfg.domain_config(TargetOs(os_))
    assert old == cfg.repo_root / "misc" / "xen-vms" / f"{os_}_sandbox.cfg"
    new = cfg.repo_root / "state" / "xen-vms" / old.name
    new.parent.mkdir()
    new.write_text(old.read_text().replace("= 8192", "= 6144"))

    D.Daemon(settings(tmp_path), cfg, runner(), api).start()

    assert cfg.domain_config(TargetOs(os_)) == new
    assert api.registered["pipelines"] == {"ubuntu": 8342, "windows": 8342} | {os_: 6294}


def test_a_guest_with_no_template_is_not_offered(tmp_path):
    """Windows: no misc/windows_sandbox.cfg and no injection PID. Offering it
    would advertise a pipeline that cannot run."""
    api = FakeApi()
    daemon(tmp_path, api).start()

    assert "android" not in api.registered["pipelines"]


def test_a_host_with_no_templates_refuses_to_start(tmp_path):
    """Better a refusal than a worker that registers, claims, and fails every
    job it is given."""
    cfg = config(tmp_path)
    for f in (cfg.repo_root / "misc" / "xen-vms").iterdir():
        f.unlink()

    d = D.Daemon(settings(tmp_path), cfg, runner(), FakeApi())
    with pytest.raises(SystemExit, match="no analysis pipeline"):
        d.start()


# --- what the sweep admits --------------------------------------------------

def test_a_clean_host_admits_every_provisioned_vlan(tmp_path):
    """`clean_vlans` holds only VLANs that HAD something on them, so on a
    freshly-booted host it is empty. Admitting only those would start with zero
    usable capacity -- which an earlier version of this did."""
    table = daemon(tmp_path).start()

    assert table.free().vlans == 4


def test_a_vlan_whose_clone_survived_is_withheld(tmp_path):
    """Reusing it would restore onto a snapshot whose predecessor is still
    alive: DRAFT-033's cross-sample contamination, which is not a crash and so
    goes unreported."""
    stuck = XL_EMPTY + "ubuntu_sandbox-2-clone   7  2048  2  -b---- 3.0\n"
    r = FakeRunner()
    r.script(("xl", "list"), stdout=stuck)          # still there after destroy
    r.script(("lvs",), stdout=LVS_EMPTY)
    r.script(("xl", "domid"), rc=0, stdout="7\n")

    table = daemon(tmp_path, r=r).start()

    assert table.free().vlans == 3
    got = set()
    while (h := table.acquire(f"j{len(got)}", 100)) is not None:
        got.add(h.vlan)
    assert 2 not in got


# --- the claim loop ---------------------------------------------------------

def test_a_lease_is_acquired_and_run(tmp_path):
    api = FakeApi(queue=[lease()])
    d = daemon(tmp_path, api)
    table = d.start()

    d._claim_once(table)
    for t in d._workers:
        t.join(timeout=10)

    assert [s for _, s in api.states][-1] == "completed"
    assert table.free() == table.total, "the vlan was not released"


def test_a_dirty_teardown_does_not_get_its_vlan_back(tmp_path):
    """The VLAN is withheld, not recycled.

    Teardown has always reported "dirty: ..." and nothing consumed it, so a
    domain that survived `xl destroy` handed its VLAN straight to the next
    sample -- a restore onto the previous sample's snapshot, which is DRAFT-033.
    `ResourceTable.withhold` was written for this and had no caller.

    It comes back once nothing is left on it (test_withheld_vlans.py). Until
    then the host is one slot down, which is the visible cost `admit` argues
    is better than the invisible one.
    """
    r = runner()
    r.script(("xl", "destroy"), rc=1)

    api = FakeApi(queue=[lease()])
    d = daemon(tmp_path, api, r=r)
    table = d.start()
    before = table.free().vlans

    d._claim_once(table)
    for t in d._workers:
        t.join(timeout=10)

    assert table.free().vlans == before - 1, (
        "a VLAN whose clone survived teardown went back into the pool")


def test_a_clean_teardown_does_get_its_vlan_back(tmp_path):
    """The other half, so the check above cannot pass by withholding always.

    Withholding on every teardown would drain the pool to nothing within a few
    jobs and stop the host taking work -- safe, and useless.
    """
    api = FakeApi(queue=[lease()])
    d = daemon(tmp_path, api)
    table = d.start()

    d._claim_once(table)
    for t in d._workers:
        t.join(timeout=10)

    assert table.free() == table.total


def test_surviving_egress_chains_withhold_the_vlan(tmp_path):
    """The case the exit codes could not report.

    Most revoke commands fail legitimately, so teardown asks `iptables -S`
    instead: a chain that still answers is a permit the next sample would
    inherit. Scripted to rc=0 here -- the fake's default is rc=1, "no chain by
    that name", which is what a real host says after a successful revoke.
    """
    r = runner()
    r.script(("iptables", "-w", str(C.IPTABLES_WAIT_SECONDS), "-S"), rc=0)

    api = FakeApi(queue=[lease()])
    d = daemon(tmp_path, api, r=r)
    table = d.start()
    before = table.free().vlans

    d._claim_once(table)
    for t in d._workers:
        t.join(timeout=10)

    assert table.free().vlans == before - 1, (
        "a VLAN whose egress chains outlived the revoke was reused")


def test_reserved_is_not_treated_as_a_failure(tmp_path):
    """A job too large for current capacity is holding its place rather than
    being starved by smaller ones behind it."""
    api = FakeApi(queue=[Reserved(blocking_job_id="big", need_mib=6294)])
    d = daemon(tmp_path, api)
    table = d.start()

    assert d._claim_once(table) is None
    assert table.free() == table.total
    assert d._workers == []


def test_an_unusable_lease_fails_that_job_and_frees_the_queue(tmp_path):
    """A sample name the platform admitted and Dom0 refuses is the JOB's
    failure (2026-11-03). As a ProtocolError it left the job `cloning` at the
    head of the queue, leased again on every claim until the reaper took it:
    one submission parked the host. Reported like a capacity refusal, so the
    next claim gets the next job."""
    api = FakeApi(queue=[D.Unusable(job_id="j-bad", reason="unusable lease: separator")])
    d = daemon(tmp_path, api)
    table = d.start()

    assert d._claim_once(table) is None
    assert api.states == [("j-bad", "cleaning"), ("j-bad", "failed")]
    assert table.free() == table.total
    assert d._workers == []


def test_the_loop_does_not_claim_with_no_free_vlan(tmp_path):
    """Asking for work this host cannot place wastes a lease: the platform
    hands it over and it sits until the TTL lapses."""
    api = FakeApi(queue=[lease()])
    d = daemon(tmp_path, api, vlans=range(1, 2), total_slots=1)
    table = d.start()
    table.acquire("holding", 100)

    assert d._claim_once(table) is None
    assert api.claims == [], "claimed with nothing to place the job on"


def test_the_reported_capacity_is_what_the_table_holds(tmp_path):
    api = FakeApi(queue=[lease(), lease("j2")])
    d = daemon(tmp_path, api)
    table = d.start()

    d._claim_once(table)
    d._claim_once(table)
    for t in d._workers:
        t.join(timeout=10)

    assert api.claims[1]["free_mib"] == api.claims[0]["free_mib"] - 2198
    assert api.claims[1]["free_vlans"] == api.claims[0]["free_vlans"] - 1


def test_a_job_larger_than_the_host_is_closed_not_crashed_on(tmp_path):
    """Found in review: `Exhausted` escaped the claim loop, which catches only
    ProtocolError -- so one bad row ended the daemon.

    The platform knows both numbers and should not lease such a job, but
    "should not" is not "cannot". Reported rather than left to lapse: the TTL
    would close it eventually with no reason attached.
    """
    api = FakeApi(queue=[lease(mib=99999)])
    d = daemon(tmp_path, api, total_mib=2198)
    table = d.start()

    assert d._claim_once(table) is None
    assert d._workers == []
    assert [s for _, s in api.states] == ["cleaning", "failed"]
    assert table.free() == table.total


def test_a_refused_claim_does_not_end_the_daemon(tmp_path):
    """A 4xx means this client and that server disagree about the protocol.
    Worth logging loudly; not worth exiting over, because the operator's fix is
    a deploy and the daemon should be running when it lands."""
    api = FakeApi(refuse_claim=True)
    d = daemon(tmp_path, api)
    d.start()

    stopper = threading.Timer(0.3, d.stop)
    stopper.start()
    d.run()          # returns rather than raising
    stopper.cancel()

    assert len(api.claims) >= 1


def test_an_unexpected_claim_error_does_not_end_the_daemon(
        tmp_path, monkeypatch, caplog):
    """Found in review: the loop survived `ProtocolError` and nothing else.

    The call behind it has several other exits. `api.claim` indexes
    `body["target_os"]`, `body["required_mib"]`, `body["attempt"]`,
    `body["sample_url"]` and `body["lease_expires_at"]` straight out of the
    response, so a lease missing one raises `KeyError` -- modelled here --
    and `ResourceTable.acquire` raises `ValueError` when a job id is already
    held, which is what a replayed lease looks like from inside the loop.
    Either one ended the daemon.

    That is the expensive failure on this host: there is exactly ONE claim
    thread, so losing it stops every queued analysis, and recovery is a restart
    whose first act is a sweep that destroys every clone it finds. `_work`
    already takes this position for a worker thread; the claim thread has the
    stronger claim on it.

    The assertion is not merely "run() returned" -- it is that the NEXT lease
    still ran, because a loop that survives an error and claims nothing
    afterwards is a daemon that is up and doing nothing.
    """
    class Bad(FakeApi):
        def claim(self, *, free_mib, free_vlans, free_slots, gpu_free=False):
            self.claims.append({"free_mib": free_mib, "free_vlans": free_vlans,
                                "free_slots": free_slots})
            if len(self.claims) == 1:
                raise KeyError("target_os")
            return self.queue.pop(0) if self.queue else Idle()

    # The pause after a bad turn is 5s in production, which is right there and
    # far too long here. `run` reads the module global per turn, so this
    # reaches it.
    monkeypatch.setattr(D, "IDLE_PAUSE", 0.01)

    api = Bad(queue=[lease()])
    d = daemon(tmp_path, api)
    d.start()

    stopper = threading.Timer(0.5, d.stop)
    with caplog.at_level("ERROR"):
        stopper.start()
        d.run()          # returns rather than propagating the KeyError
        stopper.cancel()

    assert len(api.claims) >= 2, "the loop ended on the first bad claim"
    assert [s for _, s in api.states][-1] == "completed", (
        "the daemon survived but never ran the job behind the bad claim")

    # A stack trace, not just a message: nobody has decided what this failure
    # means yet, so the traceback is the whole report. The `ProtocolError`
    # branch is the one that logs without one, because it arrives diagnosed.
    assert any(r.exc_info for r in caplog.records), (
        "the unexpected error was logged without a traceback")


# --- the single-acquirer invariant -----------------------------------------

def test_workers_release_and_only_the_loop_acquires(tmp_path):
    """The invariant that removes the claim race. A worker thread that
    acquired would be a second allocator, which is the process-local slot
    array's bug one scope smaller."""
    api = FakeApi(queue=[lease(f"j{i}") for i in range(4)])
    d = daemon(tmp_path, api)
    table = d.start()

    for _ in range(4):
        d._claim_once(table)
    for t in d._workers:
        t.join(timeout=15)

    assert table.free() == table.total
    assert table.live_job_ids() == []


def test_several_analyses_run_concurrently(tmp_path):
    """#41's headline capability: dirwatch took one origin per invocation and
    two instances cannot coexist."""
    api = FakeApi(queue=[lease("u1", "ubuntu"), lease("a1", "android"),
                         lease("u2", "ubuntu")])
    d = daemon(tmp_path, api)
    table = d.start()

    for _ in range(3):
        d._claim_once(table)

    assert len(d._workers) == 3
    for t in d._workers:
        t.join(timeout=15)
    assert table.free() == table.total


# --- shutdown ---------------------------------------------------------------

def test_stopping_claims_no_more_work(tmp_path):
    api = FakeApi(queue=[lease() for _ in range(5)])
    d = daemon(tmp_path, api)
    d.start()
    d.stop()

    d.run()

    assert api.claims == []


def test_shutdown_waits_for_an_analysis_in_flight(tmp_path):
    """A clone left running is malware with NAT'd egress and nothing watching
    it, so a shutdown does not abandon one."""
    slow = threading.Event()

    class Slow(FakeApi):
        def fetch_sample(self, url, dest, *, expected_sha256, timeout=None):
            slow.wait(timeout=5)
            return super().fetch_sample(url, dest,
                                        expected_sha256=expected_sha256)

    api = Slow(queue=[lease()])
    d = daemon(tmp_path, api)
    table = d.start()
    d._claim_once(table)

    d.stop()
    started = time.monotonic()
    releaser = threading.Timer(0.2, slow.set)
    releaser.start()
    d._drain()
    releaser.cancel()

    assert time.monotonic() - started >= 0.15, "the analysis was abandoned"
    assert table.free() == table.total


def test_a_worker_error_does_not_take_the_daemon_down(tmp_path):
    """One bad job must not stop the host analysing everything else."""
    class Broken(FakeApi):
        def fetch_sample(self, url, dest, *, expected_sha256, timeout=None):
            raise RuntimeError("boom")

    api = Broken(queue=[lease()])
    d = daemon(tmp_path, api)
    table = d.start()

    d._claim_once(table)
    for t in d._workers:
        t.join(timeout=10)

    # The vlan came back even though the job blew up.
    assert table.free() == table.total


# --- the concurrency guard --------------------------------------------------

def test_a_second_sandboxd_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(D.proc, "iter_processes", lambda: [])
    lock = tmp_path / "sandboxd.lock"

    first = D.refuse_if_another_orchestrator_runs(lock)
    try:
        with pytest.raises(D.AlreadyRunning, match="One orchestrator per host"):
            D.refuse_if_another_orchestrator_runs(lock)
    finally:
        import os
        os.close(first)


def test_a_running_dirwatch_refuses_the_start(tmp_path, monkeypatch):
    """Two orchestrators allocate the same VLANs from low numbers with no
    shared state, so they collide on gateway addresses and isolation rules
    with no symptom but interference between two malware analyses."""
    monkeypatch.setattr(D.proc, "iter_processes",
                        lambda: [(999, ("/usr/local/bin/dirwatch", "1", "u"))])

    with pytest.raises(D.AlreadyRunning, match="dirwatch is running"):
        D.refuse_if_another_orchestrator_runs(tmp_path / "l.lock")


def test_an_editor_with_the_source_open_is_not_a_dirwatch(tmp_path, monkeypatch):
    """Exact program name, not a substring: `grep dirwatch` would match this
    and refuse to start for no reason."""
    monkeypatch.setattr(D.proc, "iter_processes",
                        lambda: [(999, ("/usr/bin/vim", "automation/dirwatch.c"))])

    fd = D.refuse_if_another_orchestrator_runs(tmp_path / "l.lock")
    import os
    os.close(fd)


# --- settings ---------------------------------------------------------------

def test_capacity_has_no_default(tmp_path):
    """Guessing how much memory Dom0 may give clones is how a host
    overcommits, and the symptom is a clone that fails to restore rather than
    a number anyone reads."""
    with pytest.raises(SystemExit, match="SANDBOXD_TOTAL_MIB"):
        D.Settings.from_env({"SANDBOXD_API": "x", "WORKER_TOKEN": "y"})


def test_the_vlan_range_comes_from_max_clones(tmp_path):
    """It MUST match what network-setup.sh provisioned: a vlan with no
    xenbr1.<n> and no gateway produces a clone that boots, gets an address
    nothing routes, and reads as a sample that chose not to talk."""
    s = D.Settings.from_env({
        "SANDBOXD_API": "x", "WORKER_TOKEN": "y",
        "SANDBOXD_TOTAL_MIB": "16384", "SANDBOXD_MAX_CLONES": "6"})

    assert list(s.vlans) == [1, 2, 3, 4, 5, 6]


def test_the_postprocessing_memory_limit_comes_from_the_environment(tmp_path):
    """RLIMIT_DATA of the postprocessing child (2026-11-03). The default is
    sized for this Dom0 -- 8192 M, two clone slots -- and a host with a
    different shape sets its own; 0 removes the limit and the daemon warns."""
    base = {"SANDBOXD_API": "https://p:8443", "WORKER_TOKEN": "t",
            "SANDBOXD_TOTAL_MIB": "8192"}

    assert D.Settings.from_env(base).postprocess_max_mib == 3072
    assert D.Settings.from_env(
        {**base, "SANDBOXD_POSTPROCESS_MAX_MIB": "2048"}).postprocess_max_mib == 2048
    with pytest.raises(ValueError):
        D.Settings.from_env({**base, "SANDBOXD_POSTPROCESS_MAX_MIB": "lots"})

    d = daemon(tmp_path, postprocess_max_mib=2048)
    assert d._cfg.postprocess_max_mib == 2048


# --- the RDTSC compensation is checked at startup (2026-11-03, review M-13) --

def _xen(r, boot_line: str, dmesg: str):
    r.script(("xl", "info"), rc=0, stdout=f"xen_commandline        : {boot_line}\n")
    r.script(("xl", "dmesg"), rc=0, stdout=dmesg)
    return r


def test_a_boot_line_asking_for_the_compensation_with_no_report_from_xen_warns(tmp_path, caplog):
    """`xl debug-keys d` exits 0 whatever Xen did with it, so the unit read
    "active (exited)" on a boot where the compensation never came on and every
    analysis ran in the mode a sample can see. The daemon now looks."""
    import logging
    r = _xen(runner(), "dom0_mem=8192M rdtsc-poc=1 altp2m=1", "(XEN) Xen version 4.20.1\n")
    with caplog.at_level(logging.WARNING):
        daemon(tmp_path, r=r).start()

    assert any("compensation is OFF" in rec.message for rec in caplog.records)


def test_the_compensation_reported_by_xen_is_logged_and_not_warned(tmp_path, caplog):
    import logging
    r = _xen(runner(), "dom0_mem=8192M rdtsc-poc=1",
             "(XEN) Xen version 4.20.1\n(XEN) RDTSC_POC: compensation enabled\n")
    with caplog.at_level(logging.INFO):
        daemon(tmp_path, r=r).start()

    assert not any("compensation is OFF" in rec.message for rec in caplog.records)
    assert any("RDTSC compensation is on" in rec.message for rec in caplog.records)


def test_a_boot_line_without_the_option_warns_whatever_xen_reports(tmp_path, caplog):
    """`RDTSC_POC := 0` is a choice, and each start says what it means. Xen
    prints "compensation enabled" for the 'd' key without the option as well,
    so its log must not turn the warning into "is on"."""
    import logging
    r = _xen(runner(), "dom0_mem=8192M altp2m=1", "(XEN) RDTSC_POC: compensation enabled\n")
    with caplog.at_level(logging.INFO):
        daemon(tmp_path, r=r).start()

    assert any(rec.levelno == logging.WARNING and "NOT compensated" in rec.message for rec in caplog.records)
    assert not any("compensation is on" in rec.message for rec in caplog.records)

# --- F11: the console must dial the listener the browser reaches -----------

def test_the_console_dials_its_own_listener(tmp_path):
    """The platform runs TWO uvicorn processes over the same app -- 8443 with
    mutual TLS for the worker channel, 8000 behind cloudflared for the browser
    -- and the relay pairs sockets in an in-process registry.

    A worker on 8443 and a browser on 8000 attach to different registries and
    can never meet. Both wait, and nothing is logged, because each side is
    doing exactly what it should. Observed on Dom0 2026-08-26: "console dialled
    out" with no "console bridged" ever following.
    """
    d = daemon(tmp_path, **{"console_api": "https://192.168.1.10:8000"})
    d.start()

    assert d._cfg.console_api == "https://192.168.1.10:8000"
    assert d._cfg.api_base == "https://p:8443"


def test_an_unset_console_listener_falls_back_and_warns(tmp_path, caplog):
    """Falling back to the worker channel is the behaviour that silently does
    not work, so it says so rather than looking configured.

    `console_enabled=True` is now required to reach the warning at all: the
    console is off unless SANDBOXD_CONSOLE_ENABLED says otherwise, and a host
    that is not opening relay sockets has nothing to be warned about.
    """
    import logging
    with caplog.at_level(logging.WARNING):
        daemon(tmp_path, console_enabled=True).start()

    assert any("SANDBOXD_CONSOLE_API is unset" in r.message
               for r in caplog.records)


def test_the_console_is_off_unless_the_environment_turns_it_on():
    """What it enables is a socket dialled OUT of the machine that runs
    malware, so it fails closed -- including on a typo."""
    base = {"SANDBOXD_API": "https://p:8443", "WORKER_TOKEN": "t",
            "SANDBOXD_TOTAL_MIB": "8192"}

    assert D.Settings.from_env(base).console_enabled is False
    assert D.Settings.from_env(
        {**base, "SANDBOXD_CONSOLE_ENABLED": "ture"}).console_enabled is False
    assert D.Settings.from_env(
        {**base, "SANDBOXD_CONSOLE_ENABLED": "1"}).console_enabled is True
    assert D.Settings.from_env(
        {**base, "SANDBOXD_CONSOLE_ENABLED": "on"}).console_enabled is True


def test_screenshots_are_on_unless_the_environment_turns_them_off():
    """The operator's default (2026-10-30), and the opposite parse to the
    console's: turning it off is the emergency action, so every obvious
    spelling of "off" must work."""
    base = {"SANDBOXD_API": "https://p:8443", "WORKER_TOKEN": "t",
            "SANDBOXD_TOTAL_MIB": "8192"}

    assert D.Settings.from_env(base).screenshots_enabled is True
    for off in ("0", "false", "No", " off "):
        assert D.Settings.from_env(
            {**base, "SANDBOXD_SCREENSHOTS_ENABLED": off}
        ).screenshots_enabled is False, off
    assert D.Settings.from_env(
        {**base, "SANDBOXD_SCREENSHOTS_ENABLED": "1"}).screenshots_enabled is True


def test_results_are_deleted_after_upload_unless_kept():
    """Off unless recognised as on: deleting what is already in the store is
    the default the operator asked for (2026-11-01)."""
    base = {"SANDBOXD_API": "https://p", "WORKER_TOKEN": "t",
            "SANDBOXD_TOTAL_MIB": "8192"}
    assert D.Settings.from_env(base).keep_results is False
    for on in ("1", "true", "Yes", " on "):
        assert D.Settings.from_env(
            {**base, "SANDBOXD_KEEP_RESULTS": on}).keep_results is True, on
    assert D.Settings.from_env(
        {**base, "SANDBOXD_KEEP_RESULTS": "ture"}).keep_results is False


def test_the_keep_results_setting_reaches_the_analysis_config(tmp_path):
    assert daemon(tmp_path)._cfg.keep_results is False
    assert daemon(tmp_path / "kept",
                  keep_results=True)._cfg.keep_results is True


def test_the_screenshot_setting_reaches_the_analysis_config(tmp_path):
    assert daemon(tmp_path)._cfg.screenshots_enabled is True
    assert daemon(tmp_path / "off",
                  screenshots_enabled=False)._cfg.screenshots_enabled is False


def test_the_console_setting_reaches_the_analysis_config(tmp_path):
    """Settings wins over Config for deployment values, as it does for the API
    base and the worker token."""
    d = daemon(tmp_path, console_enabled=True)
    assert d._cfg.console_enabled is True


def test_the_console_listener_comes_from_the_environment():
    s = D.Settings.from_env({
        "SANDBOXD_API": "https://192.168.1.10:8443",
        "SANDBOXD_CONSOLE_API": "https://192.168.1.10:8000",
        "WORKER_TOKEN": "t", "SANDBOXD_TOTAL_MIB": "8192"})

    assert s.api == "https://192.168.1.10:8443"
    assert s.console_api == "https://192.168.1.10:8000"


# --- the analysis network, provisioned at startup ---------------------------
#
# `sandboxd` replaced `run_analysis-<os>.sh` but not its `network-setup.sh`
# call, so nothing created the VLAN interfaces, gateways or isolation chains.
# The clone then booted, took an address nothing routed, and read as a sample
# that chose not to talk -- a false negative that looks exactly like a result.
# These pin the two properties that matter: it is CALLED, and a failure REFUSES
# to start rather than running an analysis with no isolation.


def _fake_script(tmp_path, rc=0, stderr="") -> Path:
    """A stand-in for network-setup.sh. The real one needs root, iptables and
    Open vSwitch, none of which exist in the development container."""
    script = tmp_path / "network-setup.sh"
    script.write_text(f'#!/bin/sh\nprintf %s "{stderr}" >&2\nexit {rc}\n')
    script.chmod(0o755)
    return script


def test_the_clone_count_is_passed_through_to_the_script(tmp_path):
    """**The argument is the point.** `network-setup.sh N` creates `xenbr1.1..N`
    and the daemon hands out VLANs `1..N`; the two must agree, and until this
    they were two numbers set by hand in two places.
    """
    seen = tmp_path / "argv"
    script = tmp_path / "network-setup.sh"
    script.write_text(f'#!/bin/sh\necho "$@" > {seen}\n')
    script.chmod(0o755)

    D.provision_analysis_network(7, script=script)
    assert seen.read_text().strip() == "7"


def test_a_failure_refuses_to_start_and_says_why(tmp_path):
    """A half-provisioned analysis network is worse than none: it looks like a
    working one, and clones run with no inter-clone isolation and no LAN block.
    """
    script = _fake_script(tmp_path, rc=3, stderr="xenbr1 does not exist")

    with pytest.raises(D.NetworkSetupFailed) as exc:
        D.provision_analysis_network(2, script=script)

    assert "rc=3" in str(exc.value)
    assert "xenbr1 does not exist" in str(exc.value)


def test_a_missing_script_is_named_rather_than_ignored(tmp_path):
    with pytest.raises(D.NetworkSetupFailed) as exc:
        D.provision_analysis_network(2, script=tmp_path / "absent.sh")
    assert "absent.sh" in str(exc.value)


def test_a_dead_daemons_clones_are_ended_before_the_network_is_touched(monkeypatch):
    """And so also when it cannot be set up: until 2026-12-29 the daemon left then, and the clones went on."""
    r = FakeRunner()
    r.script(("xl", "list"), stdout=XL_EMPTY + "ubuntu_sandbox 3 2048 2 -b---- 1.0\nubuntu_sandbox-1-clone 7 2048 2 -b---- 3.0\n")
    r.script(("xl", "domid"), rc=1)
    before = []

    def provision(max_clones):
        before.extend(r.argvs())
        raise D.NetworkSetupFailed("xenbr1 does not exist")

    monkeypatch.setattr(D, "refuse_if_another_orchestrator_runs", lambda: None)
    monkeypatch.setattr(D, "Runner", lambda *a: r)
    monkeypatch.setattr(D, "provision_analysis_network", provision)
    monkeypatch.setattr(D.sweep.proc, "iter_processes", lambda: iter(()))
    for name, value in {"SANDBOXD_API": "https://p:8443", "WORKER_TOKEN": "t", "SANDBOXD_TOTAL_MIB": "16384"}.items():
        monkeypatch.setenv(name, value)

    assert D.main() == 1
    assert [a for a in before if a[:2] == ("xl", "destroy")] == [("xl", "destroy", "ubuntu_sandbox-1-clone")]


def test_the_shipped_script_path_resolves(tmp_path):
    """The default points at the real `automation/network-setup.sh`. A rename
    would otherwise only surface on Dom0, at startup, in production."""
    assert D.NETWORK_SETUP.is_file(), D.NETWORK_SETUP
    assert D.NETWORK_SETUP.name == "network-setup.sh"
