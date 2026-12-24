"""The platform's half of a cancelled run: what keeps its lease, and what it is told afterwards (audit run 2, finding 41).

The host's half is `sandboxd/tests/test_cancelled_trace.py`.
"""

from __future__ import annotations

import pytest
from conftest import owner_id
from test_launch import ELF, REGISTRATION

from sandbox_platform import jobs as dal


@pytest.fixture
def running(client, conn, put_object, worker_headers):
    """An executing job of the default owner's, through the real routes; returns (job id, a reporter)."""
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    made = client.post("/api/v1/jobs", json={"target_os": "ubuntu", "filename": "a.bin", "size_bytes": len(ELF),
                                             "plugins": [], "timeout": 1200}).json()
    put_object(made["upload_fields"]["key"], ELF)
    client.post(f"/api/v1/jobs/{made['job_id']}/uploaded")
    assert client.post("/api/v1/worker/claim", headers=worker_headers, json={
        "free_mib": 8192, "free_vlans": 6, "free_slots": 2}).json()["job_id"] == made["job_id"]

    def report(what, **body):
        return client.post(f"/api/v1/worker/jobs/{made['job_id']}/{what}", headers=worker_headers, json=body or None)
    for state in ("preparing", "executing"):
        assert report("state", state=state).status_code == 204
    return made["job_id"], report


def ran_for(conn, job, seconds):
    conn.execute("UPDATE jobs SET started_at = now() - make_interval(secs => %s) WHERE id = %s", (seconds, job))


def state(conn, job):
    return conn.execute("SELECT state, failure_reason, charged_seconds, cleanup_status FROM jobs WHERE id = %s", (job,)).fetchone()


def test_a_heartbeat_keeps_the_lease_of_a_cancelled_job(client, conn, running):
    job, report = running
    assert client.post(f"/api/v1/jobs/{job}/cancel").json()["outcome"] == "cancel_requested"
    for _ in range(3):
        conn.execute("UPDATE jobs SET lease_expires_at = now() + interval '1 second' WHERE id = %s", (job,))
        beat = report("heartbeat")
        assert beat.status_code == 200 and beat.json()["cancel_requested"] is True
        assert conn.execute("SELECT lease_expires_at > now() + interval '1 minute' FROM jobs WHERE id = %s", (job,)).fetchone()[0]
        assert dal.reap(conn) == []


def test_a_cancelled_run_that_kept_its_lease_ends_cancelled_and_is_paid_for(client, conn, running):
    job, report = running
    client.post(f"/api/v1/jobs/{job}/cancel")
    report("heartbeat")
    ran_for(conn, job, 300)
    before = conn.execute("SELECT balance_seconds FROM tenants WHERE owner = %s", (owner_id(conn),)).fetchone()[0]
    assert report("state", state="cleaning", cleanup_status="clean").status_code == 204
    conn.execute("UPDATE jobs SET lease_expires_at = now() - interval '1 minute' WHERE id = %s", (job,))
    assert dal.reap(conn) == []                 # the host has said it is done: nothing to write off
    assert report("state", state="cancelled").status_code == 204
    ended, why, charged, cleanup = state(conn, job)
    assert (ended, why, cleanup) == ("cancelled", None, "clean") and 300 <= charged < 330
    assert conn.execute("SELECT balance_seconds FROM tenants WHERE owner = %s", (owner_id(conn),)).fetchone()[0] == before - charged


def test_a_job_that_was_written_off_stays_so(client, conn, running):
    """What the host's half must live with: the answer is a refusal, and it says nothing about the clone."""
    job, report = running
    client.post(f"/api/v1/jobs/{job}/cancel")
    conn.execute("UPDATE jobs SET lease_expires_at = now() - interval '1 minute' WHERE id = %s", (job,))
    assert len(dal.reap(conn)) == 1
    assert report("heartbeat").status_code == 409
    assert report("state", state="cleaning", cleanup_status="clean").status_code == 409
    assert state(conn, job)[:3] == ("interrupted", "lease_expired", None)
