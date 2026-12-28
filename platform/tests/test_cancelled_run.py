"""The platform's half of a cancelled run: what keeps its lease, and what it is told afterwards (audit run 2, finding 41).

The host's half is `sandboxd/tests/test_cancelled_trace.py`.
"""

from __future__ import annotations

import pytest
from conftest import owner_id
from test_launch import ELF, REGISTRATION

from sandbox_platform import jobs as dal
from sandbox_platform.enums import CONSOLE_STATES, JobState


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


# --- a run that was ended on request has what it recorded until then (2026-12-28) ------------------------------------

MANIFEST = {"schema_version": 1, "artifacts": [{"name": "trace.log.gz", "size_bytes": 1, "sha256": "0" * 64}],
            "notes": "not complete: the trace (it was ended on request after 37 of 1200 s)"}


def test_a_cancelled_run_keeps_its_results_and_is_paid_for_once(client, conn, running):
    job, report = running
    client.post(f"/api/v1/jobs/{job}/cancel")
    ran_for(conn, job, 300)
    for to in ("collecting", "cleaning"):
        assert report("state", state=to).status_code == 204
    done = report("complete", manifest=MANIFEST, score={"malscore": 7.5, "malstatus": "Malicious"}, state="cancelled")
    assert done.status_code == 204, done.text
    assert state(conn, job)[:2] == ("cancelled", None) and 300 <= state(conn, job)[2] < 330
    detail = client.get(f"/api/v1/jobs/{job}").json()
    assert detail["state"] == "cancelled" and list(detail["artifacts"]) == ["trace.log.gz"] and detail["malscore"] == 7.5
    # It ended: neither the host nor the owner has anything more to say about it
    assert report("complete", manifest=MANIFEST).status_code == 409
    assert client.post(f"/api/v1/jobs/{job}/cancel").json()["outcome"] == "not_cancellable"


@pytest.mark.parametrize("said, ended", [({}, "completed"), ({"state": "completed"}, "completed")])
def test_a_host_that_says_nothing_new_completes_its_job(client, conn, running, said, ended):
    job, report = running
    for to in ("collecting", "cleaning"):
        report("state", state=to)
    assert report("complete", manifest=MANIFEST, **said).status_code == 204
    assert state(conn, job)[0] == ended


@pytest.mark.parametrize("other", ["failed", "interrupted", "queued", "x", None])
def test_no_other_state_comes_with_results(client, conn, running, other):
    job, report = running
    for to in ("collecting", "cleaning"):
        report("state", state=to)
    assert report("complete", manifest=MANIFEST, state=other).status_code == 422
    assert state(conn, job)[0] == "cleaning"


# --- the button -----------------------------------------------------------------------------------------------------

BUTTON, WAITING = "data-terminate\n", "data-terminating>"


def page(client, job, **kw):
    r = client.get(f"/ui/jobs/{job}", **kw)
    assert r.status_code == 200
    return r.text


@pytest.mark.parametrize("now", [s.value for s in JobState])
def test_a_job_can_be_terminated_from_its_page_while_it_has_a_vm(client, conn, running, now):
    job, _ = running
    conn.execute("UPDATE jobs SET state = %s WHERE id = %s", (now, job))
    text = page(client, job)
    assert (BUTTON in text) is (JobState(now) in CONSOLE_STATES)
    assert WAITING not in text


def test_the_page_says_that_the_host_was_asked_and_then_what_there_is(client, conn, running):
    job, report = running
    assert 'id="terminate-warning"' in page(client, job)
    client.post(f"/api/v1/jobs/{job}/cancel")
    asked = page(client, job)
    assert BUTTON not in asked and WAITING in asked

    for to in ("collecting", "cleaning"):
        report("state", state=to)
    report("complete", manifest=MANIFEST, state="cancelled")
    ended = page(client, job)
    assert "cover what\n    the sample did until then" in ended and WAITING not in ended and "terminate-warning" not in ended
    assert "trace.log.gz" in page(client, job, params={"tab": "artifacts"})


def test_a_job_terminated_before_its_sample_ran_says_that_it_has_nothing(client, conn, running):
    job, report = running
    client.post(f"/api/v1/jobs/{job}/cancel")
    report("state", state="cleaning", cleanup_status="clean")
    report("state", state="cancelled")
    text = page(client, job, params={"tab": "artifacts"})
    assert "has no results" in text and "ended without uploading its results" in text and "Not collected yet" not in text


def test_a_reader_of_somebody_elses_job_is_not_offered_it(client, conn, running):
    """The route answers them 404 (test_acting.py), whatever state a published job is in."""
    job, _ = running
    other = owner_id(conn, "other@example.com")
    conn.execute("INSERT INTO tenants (owner) VALUES (%s) ON CONFLICT DO NOTHING", (other,))
    conn.execute("UPDATE jobs SET visibility = 'public', owner = %s WHERE id = %s", (other, job))
    text = page(client, job)
    assert BUTTON not in text and "terminate-warning" not in text


def test_a_job_that_was_written_off_stays_so(client, conn, running):
    """What the host's half must live with: the answer is a refusal, and it says nothing about the clone."""
    job, report = running
    client.post(f"/api/v1/jobs/{job}/cancel")
    conn.execute("UPDATE jobs SET lease_expires_at = now() - interval '1 minute' WHERE id = %s", (job,))
    assert len(dal.reap(conn)) == 1
    assert report("heartbeat").status_code == 409
    assert report("state", state="cleaning", cleanup_status="clean").status_code == 409
    assert state(conn, job)[:3] == ("interrupted", "lease_expired", None)
