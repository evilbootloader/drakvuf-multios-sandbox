"""Two requests that decide on the same state of one job: the later write must not win.

Every request here is one the platform gets today. What is forced is only the order: the first is held between its read and
its write, the way a large sample or a slow moment holds it. Findings 28, 30 and 31 of 2026-12-24.
"""

from __future__ import annotations

import threading

import pytest
from conftest import TEST_WORKER_ID, enqueue
from test_jobs_api import ELF, REGISTRATION, SMALL_MIB
from test_tenancy import as_a, as_b  # noqa: F401

from sandbox_platform import maintenance, objects
from sandbox_platform.routers import worker as worker_router

FREE = {"free_mib": 20000, "free_vlans": 3, "free_slots": 3}


def create(client, who, put_object, body=ELF) -> str:
    r = client.post("/api/v1/jobs", headers=who, json={
        "target_os": "ubuntu", "filename": "sample.bin", "size_bytes": len(body), "plugins": ["syscalls"], "timeout": 180,
        "disable_sysret": True})
    assert r.status_code == 201, r.text
    put_object(r.json()["upload_fields"]["key"], body)
    return r.json()["job_id"]


def row(conn, job, *columns):
    got = conn.execute(f"SELECT {', '.join(columns)} FROM jobs WHERE id = %s", (job,)).fetchone()
    return got[0] if len(columns) == 1 else got


def post(client, path, who, **body):
    return client.post(f"/api/v1/{path}", headers=who, json=body)


class Held:
    """`calls` in threads, each stopped where `module.name` returns; go(i) lets one continue and gives its response."""

    def __init__(self, monkeypatch, module, name, *calls):
        self.gates, self.threads, self.results = [], [], [None] * len(calls)
        real, arrived = getattr(module, name), threading.Semaphore(0)

        def held(*args, **kw):
            out, gate = real(*args, **kw), threading.Event()
            self.gates.append(gate)
            arrived.release()
            assert gate.wait(30)
            return out
        monkeypatch.setattr(module, name, held)
        for i, call in enumerate(calls):
            t = threading.Thread(target=lambda i=i, call=call: self.results.__setitem__(i, call()), daemon=True)
            t.start()
            self.threads.append(t)
            assert arrived.acquire(timeout=10)
        monkeypatch.setattr(module, name, real)

    def go(self, i=0):
        self.gates[i].set()
        self.threads[i].join(20)
        return self.results[i]


@pytest.fixture
def host(client, worker_headers):
    assert post(client, "worker/register", worker_headers, **REGISTRATION).status_code == 204
    return worker_headers


# --- admission (30) -------------------------------------------------------------------------------------------------
#
# One process admits a job once at a time (`routers.jobs._one_per_job`), so two that overlap are of two processes, or of a
# client and an infrastructure caller. The rule that holds between those is the state in the UPDATE, and it is what is
# tested here.

@pytest.fixture
def two_processes(monkeypatch):
    from sandbox_platform import loading
    from sandbox_platform.routers import jobs
    monkeypatch.setattr(jobs, "_one_per_job", loading.Gate(2, 2))


@pytest.mark.usefixtures("two_processes")
def test_an_overlapping_uploaded_does_not_take_a_running_job_back(client, conn, monkeypatch, put_object, host, as_a):
    job = create(client, as_a, put_object)
    held = Held(monkeypatch, objects, "inspect", *[lambda: post(client, f"jobs/{job}/uploaded", as_a)] * 2)
    assert held.go(0).json()["state"] == "queued"
    assert post(client, "worker/claim", host, **FREE).json()["job_id"] == job
    second = held.go(1)
    assert second.status_code == 409
    assert row(conn, job, "state", "lease_owner", "attempt") == ("cloning", TEST_WORKER_ID, 1)
    # The host's run goes on, and nobody is handed the job a second time
    assert post(client, f"worker/jobs/{job}/state", host, state="preparing").status_code == 204
    assert post(client, "worker/claim", host, **FREE).json()["status"] == "idle"


@pytest.mark.parametrize("how", ["cancelled", "abandoned"])
def test_admission_does_not_revive_a_job_that_ended_meanwhile(client, conn, monkeypatch, put_object, host, as_a, how):
    job = create(client, as_a, put_object)
    held = Held(monkeypatch, objects, "inspect", lambda: post(client, f"jobs/{job}/uploaded", as_a))
    if how == "cancelled":
        assert post(client, f"jobs/{job}/cancel", as_a).json() == {"outcome": "cancelled"}
    else:
        conn.execute("UPDATE jobs SET created_at = now() - interval '1 day' WHERE id = %s", (job,))
        assert [str(i) for i in maintenance.sweep().abandoned] == [job]
    ended = row(conn, job, "state")
    assert held.go().status_code == 409
    assert row(conn, job, "state") == ended


@pytest.mark.usefixtures("two_processes")
@pytest.mark.parametrize("body, reason", [(b"", "unreadable"), (b"MZ".ljust(len(ELF), b"\0"), "unsupported_type")],
                         ids=["unreadable", "unsupported_type"])
def test_a_late_rejection_does_not_end_a_running_job(client, conn, monkeypatch, put_object, host, as_a, body, reason):
    """The refusals write a state too. The second call finds other bytes under the key than the first did."""
    job = create(client, as_a, put_object)
    key = row(conn, job, "key_prefix") + f"samples/{job}/sample.bin"
    where = "head" if not body else "inspect"
    # The late one read the replaced object, then waited
    put_object(key, body)
    late = Held(monkeypatch, objects, where, lambda: post(client, f"jobs/{job}/uploaded", as_a))
    put_object(key, ELF)
    assert post(client, f"jobs/{job}/uploaded", as_a).json()["state"] == "queued"
    assert post(client, "worker/claim", host, **FREE).json()["job_id"] == job
    assert late.go().status_code == 409, reason
    assert row(conn, job, "state") == "cloning"


# --- the worker's reports -------------------------------------------------------------------------------------------

def leased(client, conn, host, *states):
    job = enqueue(conn, "ubuntu", SMALL_MIB)
    assert post(client, "worker/claim", host, **FREE).json()["job_id"] == str(job)
    for state in states:
        assert post(client, f"worker/jobs/{job}/state", host, state=state).status_code == 204
    return job


def test_a_report_does_not_revive_a_job_the_sweep_ended(client, conn, monkeypatch, host):
    job = leased(client, conn, host)
    held = Held(monkeypatch, _Transitions(monkeypatch), "get",
                lambda: post(client, f"worker/jobs/{job}/state", host, state="preparing"))
    conn.execute("UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = %s", (job,))
    assert maintenance.sweep().reaped == [job]
    assert held.go().status_code == 409
    assert row(conn, job, "state") == "interrupted"


class _Transitions:
    """worker.WORKER_TRANSITIONS as an object whose `get` can be held: it is read between the row and the write."""

    def __init__(self, monkeypatch):
        self.table = worker_router.WORKER_TRANSITIONS
        monkeypatch.setattr(worker_router, "WORKER_TRANSITIONS", self)

    def get(self, *args):
        return self.table.get(*args)


def test_of_two_ends_of_one_job_the_first_counts(client, conn, monkeypatch, host):
    """A host reports `failed` while its `complete` is on the way: one end, one charge, no manifest on a failed run."""
    job = leased(client, conn, host, "preparing", "executing", "collecting", "cleaning")
    conn.execute("UPDATE jobs SET started_at = now() - interval '50 seconds' WHERE id = %s", (job,))
    held = Held(monkeypatch, _Transitions(monkeypatch), "get",
                lambda: post(client, f"worker/jobs/{job}/state", host, state="failed", failure_reason="late"))
    done = post(client, f"worker/jobs/{job}/complete", host,
                manifest={"schema_version": 1, "truncated": False, "documents": [], "artifacts": []})
    assert done.status_code == 204
    assert held.go().status_code == 409
    assert row(conn, job, "state", "failure_reason") == ("completed", None)


# --- a claim the store does not answer (31) -------------------------------------------------------------------------

@pytest.fixture
def store(monkeypatch):
    """store("refusing" | 503 | 404): what the object store does from now on; store(None) puts the real one back.

    A socket nobody listens on, or a server with one answer to everything, so what is raised is botocore's own.
    """
    import dataclasses
    import socket
    from http.server import BaseHTTPRequestHandler, HTTPServer
    real, servers = objects.settings, []

    def use(endpoint):
        monkeypatch.setattr(objects, "settings", dataclasses.replace(real, s3_internal_endpoint=endpoint or real.s3_internal_endpoint))
        for name in ("_client", "_prober"):
            if hasattr(objects, name):
                getattr(objects, name).cache_clear()

    def become(what):
        if what is None:
            return use(None)
        if what == "refusing":
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                return use(f"http://127.0.0.1:{s.getsockname()[1]}")

        class Answer(BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(what)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass
        servers.append(HTTPServer(("127.0.0.1", 0), Answer))
        threading.Thread(target=servers[-1].serve_forever, daemon=True).start()
        return use(f"http://127.0.0.1:{servers[-1].server_port}")
    yield become
    become(None)
    for s in servers:
        s.shutdown()
        s.server_close()


@pytest.fixture
def answering(client):
    """`client`, answering an unhandled exception with a 500 as uvicorn does."""
    from fastapi.testclient import TestClient

    from sandbox_platform.app import app
    return TestClient(app, raise_server_exceptions=False, headers=client.headers)


@pytest.mark.parametrize("what", ["refusing", 503])
def test_a_claim_the_store_does_not_answer_leaves_the_job_in_the_queue(answering, conn, host, store, what):
    first, second = enqueue(conn, "ubuntu", SMALL_MIB), enqueue(conn, "ubuntu", SMALL_MIB)
    store(what)
    r = post(answering, "worker/claim", host, **FREE)
    assert row(conn, first, "state", "lease_owner", "attempt", "failure_reason") == ("queued", None, 0, None)
    assert r.status_code == 503 and "object store" in r.json()["detail"]
    store(None)
    # sandboxd asks again after a 503, and gets the same job, not the one behind it
    assert [post(answering, "worker/claim", host, **FREE).json()["job_id"] for _ in range(2)] == [str(first), str(second)]


def test_an_upload_the_store_cannot_confirm_is_not_rejected(answering, conn, put_object, host, as_a, store):
    job = create(answering, as_a, put_object)
    store(503)
    assert post(answering, f"jobs/{job}/uploaded", as_a).status_code == 503
    assert row(conn, job, "state") == "received"
    store(None)
    assert post(answering, f"jobs/{job}/uploaded", as_a).json()["state"] == "queued"


def test_a_sample_the_store_does_not_have_still_fails_the_job(answering, conn, host, store):
    job = enqueue(conn, "ubuntu", SMALL_MIB)
    store(404)
    assert post(answering, "worker/claim", host, **FREE).json() == {"status": "idle"}
    assert row(conn, job, "state", "failure_reason", "lease_owner") == ("failed", "sample_expired_or_removed", None)


def test_a_row_of_replaced_samples_does_not_outlast_the_caller(client, conn, monkeypatch, host):
    """sandboxd gives up after 90 s; the claim that went on without it leased the next tenant's job to nobody."""
    import dataclasses
    import time
    monkeypatch.setattr(worker_router, "settings", dataclasses.replace(worker_router.settings, claim_poll_seconds=0.5))
    real = objects.sample_status
    monkeypatch.setattr(objects, "sample_status", lambda *a: (time.sleep(0.2), real(*a))[1])
    jobs = [enqueue(conn, "ubuntu", SMALL_MIB) for _ in range(12)]
    conn.execute("UPDATE jobs SET sample_etag = 'replaced' WHERE id = ANY(%s)", (jobs,))
    start = time.monotonic()
    assert post(client, "worker/claim", host, **FREE).json() == {"status": "idle"}
    assert time.monotonic() - start < 1.5
    states = [row(conn, j, "state") for j in jobs]
    assert "queued" in states and states[0] == "failed"
