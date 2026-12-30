"""What one tenant can leave in the store everybody shares, without ever running it. Finding 29 of 2026-12-24."""

from __future__ import annotations

import dataclasses
import threading

import pytest
from conftest import owner_id
from test_jobs_api import ELF, REGISTRATION
from test_tenancy import as_a, as_b  # noqa: F401

from sandbox_platform import jobs as dal
from sandbox_platform import maintenance, objects, queries
from sandbox_platform.routers import jobs as jobs_router

SIZE = len(ELF)


@pytest.fixture
def limit(monkeypatch):
    """limit(n): room for n samples of SIZE bytes without a completed run. limit(stored=n): for n bytes in all."""
    def of(n=1000, stored=0):
        changed = dataclasses.replace(jobs_router.settings, max_unrun_sample_bytes=n * SIZE, max_stored_bytes_per_tenant=stored)
        monkeypatch.setattr(jobs_router, "settings", changed)
        monkeypatch.setattr(dal, "settings", changed)
    return of


def submit(client, who, size=SIZE):
    return client.post("/api/v1/jobs", headers=who, json={
        "target_os": "ubuntu", "filename": "sample.bin", "size_bytes": size, "plugins": ["syscalls"], "timeout": 180,
        "disable_sysret": True})


def test_reserved_uploaded_and_ended_samples_all_count_and_another_tenants_do_not(client, conn, put_object, as_a, as_b, limit,
                                                                                  worker_headers):
    limit(3)
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    jobs = [submit(client, as_a).json() for _ in range(3)]
    put_object(jobs[0]["upload_fields"]["key"], ELF)
    assert client.post(f"/api/v1/jobs/{jobs[0]['job_id']}/uploaded", headers=as_a).json()["state"] == "queued"
    client.post(f"/api/v1/jobs/{jobs[1]['job_id']}/cancel", headers=as_a)
    refused = submit(client, as_a)
    assert refused.status_code == 429 and "have not run" in refused.json()["detail"]
    assert submit(client, as_b).status_code == 201
    # A completed run is paid for in analysis seconds, and its sample stops counting here. A claim alone is not:
    # what fails in its first seconds, or is cancelled then, leaves the same bytes for next to nothing
    claim = client.post("/api/v1/worker/claim", headers=worker_headers, json={"free_mib": 9000, "free_vlans": 1, "free_slots": 1})
    assert claim.json()["job_id"] == jobs[0]["job_id"]
    for state, code in (("cloning", 429), ("failed", 429), ("cancelled", 429), ("interrupted", 429), ("completed", 201)):
        conn.execute("UPDATE jobs SET state = %s WHERE id = %s", (state, jobs[0]["job_id"]))
        assert submit(client, as_a).status_code == code, state


def test_samples_and_results_together_have_a_limit_for_one_tenant(client, conn, put_object, as_a, as_b, limit, worker_headers):
    """One job had a limit and a tenant had none: fifty full ones filled the store of everybody."""
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    ran, waits, others = submit(client, as_a).json(), submit(client, as_a).json(), submit(client, as_b).json()
    for job, who in ((ran, as_a), (waits, as_a), (others, as_b)):
        put_object(job["upload_fields"]["key"], ELF)
        assert client.post(f"/api/v1/jobs/{job['job_id']}/uploaded", headers=who).json()["state"] == "queued"
    conn.execute("UPDATE jobs SET state = 'completed', results_bytes = 5000 WHERE id = %s", (ran["job_id"],))

    limit(stored=5000 + 3 * SIZE)
    assert submit(client, as_a).status_code == 201
    refused = submit(client, as_a)
    assert refused.status_code == 429 and "samples and results of this account" in refused.json()["detail"]
    # Past it, by what a run under way left: what still waits is refused with the reason, and the next one runs
    conn.execute("UPDATE jobs SET results_bytes = 6000 WHERE id = %s", (ran["job_id"],))
    claim = client.post("/api/v1/worker/claim", headers=worker_headers, json={"free_mib": 9000, "free_vlans": 1, "free_slots": 1})
    assert claim.json()["job_id"] == others["job_id"]
    detail = client.get(f"/api/v1/jobs/{waits['job_id']}", headers=as_a).json()
    assert (detail["state"], detail["failure_stage"], detail["failure_reason"]) == ("rejected", "queued", "no_storage")
    # What the store has expired counts for nothing
    conn.execute("UPDATE jobs SET created_at = now() - interval '40 days'")
    assert submit(client, as_a).status_code == 201


def test_requests_that_arrive_together_are_counted_one_after_the_other(client, conn, as_a, limit):
    limit(2)
    codes = []
    threads = [threading.Thread(target=lambda: codes.append(submit(client, as_a).status_code)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(codes) == [201, 201] + [429] * 6


def test_a_replaced_sample_still_counts_as_one_that_never_ran(client, conn, put_object, as_a, limit, worker_headers):
    limit(1)
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    job = submit(client, as_a).json()
    put_object(job["upload_fields"]["key"], ELF)
    client.post(f"/api/v1/jobs/{job['job_id']}/uploaded", headers=as_a)
    put_object(job["upload_fields"]["key"], ELF[:-1] + b"!")
    claim = client.post("/api/v1/worker/claim", headers=worker_headers, json={"free_mib": 9000, "free_vlans": 1, "free_slots": 1})
    assert claim.json()["status"] == "idle"
    assert submit(client, as_a).status_code == 429


def test_an_upload_smaller_than_its_reservation_is_refused(client, conn, put_object, as_a, worker_headers):
    """The ticket stays good for the declared size, so admitting one byte of it would leave a gigabyte uncounted."""
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    job = submit(client, as_a, size=SIZE + 1000).json()
    put_object(job["upload_fields"]["key"], ELF)
    detail = client.post(f"/api/v1/jobs/{job['job_id']}/uploaded", headers=as_a).json()
    assert (detail["state"], detail["failure_reason"]) == ("rejected", "rejected_size")


def test_making_and_cancelling_jobs_has_an_end(client, conn, put_object, as_a, as_b, monkeypatch, worker_headers):
    """It cost nothing, and every row stays."""
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    monkeypatch.setattr(jobs_router, "settings", dataclasses.replace(jobs_router.settings, max_unrun_jobs_per_day=3))
    made = [submit(client, as_a).json() for _ in range(5)]          # that they wait is no reason
    for job in made[:3]:
        assert client.post(f"/api/v1/jobs/{job['job_id']}/cancel", headers=as_a).status_code == 200
    refused = submit(client, as_a)
    assert refused.status_code == 429 and "before they ran" in refused.json()["detail"]
    assert submit(client, as_b).status_code == 201
    conn.execute("UPDATE jobs SET started_at = now() WHERE id = %s", (made[0]["job_id"],))      # one that ran and was cancelled
    assert submit(client, as_a).status_code == 201
    conn.execute("UPDATE jobs SET started_at = NULL, created_at = now() - interval '25 hours'")
    assert submit(client, as_a).status_code == 201


def test_a_job_does_not_store_a_plugin_list_longer_than_the_catalogue(client, as_a):
    ask = {"target_os": "ubuntu", "filename": "a.bin", "size_bytes": 1, "timeout": 60}
    assert client.post("/api/v1/jobs", headers=as_a, json={**ask, "plugins": ["syscalls"] * 5000}).status_code == 422
    assert client.post("/api/v1/jobs", headers=as_a, json={**ask, "plugins": ["syscalls"] * 2}).status_code == 201


def test_the_limit_the_deployment_gets_is_far_from_ordinary_use():
    s = jobs_router.settings
    assert s.max_unrun_sample_bytes >= 10 * s.max_sample_bytes
    assert s.max_stored_bytes_per_tenant >= 30 * s.max_job_result_bytes


def test_an_upload_nobody_admitted_is_emptied_after_a_day_and_an_admitted_one_is_not(client, conn, put_object, as_a, limit,
                                                                                     worker_headers):
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    limit(4)
    abandoned, cancelled, refused, missing = [submit(client, as_a).json() for _ in range(4)]
    for j in (abandoned, cancelled):
        put_object(j["upload_fields"]["key"], ELF)
    put_object(refused["upload_fields"]["key"], b"MZ".ljust(SIZE, b"\0"))
    client.post(f"/api/v1/jobs/{cancelled['job_id']}/cancel", headers=as_a)
    assert client.post(f"/api/v1/jobs/{refused['job_id']}/uploaded", headers=as_a).json()["failure_reason"] == "unsupported_type"
    conn.execute("UPDATE jobs SET created_at = now() - interval '2 hours'")
    assert len(maintenance.sweep().abandoned) == 2
    assert maintenance.expire_uploads() == 0            # the next morning it is still there
    assert submit(client, as_a).status_code == 429
    conn.execute("UPDATE jobs SET created_at = now() - interval '25 hours'")
    assert maintenance.expire_uploads() == 2
    sizes = [(objects.head(j["upload_fields"]["key"]) or (None,))[0] for j in (abandoned, cancelled, refused, missing)]
    assert sizes == [0, 0, SIZE, None]
    assert maintenance.expire_uploads() == 0
    # What was emptied no longer counts. The refused one, which is still stored, does, and the one that may still arrive
    assert [submit(client, as_a).status_code for _ in range(3)] == [201, 201, 429]


def test_an_upload_that_arrives_after_the_first_look_is_counted_and_emptied_the_next_day(client, conn, put_object, as_a, limit):
    """A body sent slowly enough outlives any sweep: it was stored for a month after its bytes had stopped counting."""
    limit(1)
    slow = submit(client, as_a).json()
    client.post(f"/api/v1/jobs/{slow['job_id']}/cancel", headers=as_a)
    conn.execute("UPDATE jobs SET created_at = now() - interval '25 hours'")
    assert maintenance.expire_uploads() == 0
    assert submit(client, as_a).status_code == 429
    put_object(slow["upload_fields"]["key"], ELF)
    assert maintenance.expire_uploads() == 0            # looked at today already
    conn.execute("UPDATE jobs SET upload_checked_at = now() - interval '25 hours'")
    assert maintenance.expire_uploads() == 1
    assert objects.head(slow["upload_fields"]["key"])[0] == 0
    # A second upload with the same ticket was under way as well
    put_object(slow["upload_fields"]["key"], ELF)
    conn.execute("UPDATE jobs SET upload_checked_at = now() - interval '25 hours'")
    assert maintenance.expire_uploads() == 1
    assert submit(client, as_a).status_code == 201
    # Until the store would have removed it
    conn.execute("UPDATE jobs SET created_at = now() - interval '40 days', upload_checked_at = now() - interval '25 hours'")
    assert conn.execute(queries.UNADMITTED, {"kept": "1 day", "days": 30, "limit": 10}).fetchall() == []


def test_one_tenants_many_cancelled_jobs_do_not_delay_anothers(client, conn, put_object, as_a, as_b, monkeypatch):
    monkeypatch.setattr(maintenance, "_UPLOADS_PER_PASS", 4)
    for _ in range(6):
        client.post(f"/api/v1/jobs/{submit(client, as_a).json()['job_id']}/cancel", headers=as_a)
    conn.execute("UPDATE jobs SET created_at = now() - interval '30 hours'")
    job = submit(client, as_b).json()
    put_object(job["upload_fields"]["key"], ELF)
    client.post(f"/api/v1/jobs/{job['job_id']}/cancel", headers=as_b)
    conn.execute("UPDATE jobs SET created_at = now() - interval '25 hours' WHERE id = %s", (job["job_id"],))
    assert maintenance.expire_uploads() == 1


def test_a_key_the_store_refuses_holds_up_no_other_upload(client, conn, put_object, as_a, as_b, monkeypatch, caplog):
    """The oldest row was tried again at every pass, and ended it: nothing newer of any tenant was emptied."""
    stuck, other = submit(client, as_a).json(), submit(client, as_b).json()
    for job, who in ((stuck, as_a), (other, as_b)):
        put_object(job["upload_fields"]["key"], ELF)
        client.post(f"/api/v1/jobs/{job['job_id']}/cancel", headers=who)
    conn.execute("UPDATE jobs SET created_at = now() - interval '26 hours' WHERE id = %s", (stuck["job_id"],))
    conn.execute("UPDATE jobs SET created_at = now() - interval '25 hours' WHERE id = %s", (other["job_id"],))
    real = objects.presigned_artifact_upload

    def ticket(key, size, **how):       # for another key than the one of the row, as a name with a template in it was
        given = real(key, size, **how)
        return dataclasses.replace(given, url=given.url.replace("?", "-no-such-bucket?")) if stuck["job_id"] in key else given
    monkeypatch.setattr(objects, "presigned_artifact_upload", ticket)
    assert maintenance.expire_uploads() == 1
    # The journal says which job and what the store answered, and not the upload's ticket
    assert stuck["job_id"] in caplog.text and "404" in caplog.text and "ticket=" not in caplog.text
    assert objects.head(other["upload_fields"]["key"])[0] == 0
    assert maintenance.expire_uploads() == 0
    held = conn.execute("SELECT size_bytes FROM jobs WHERE id = %s", (stuck["job_id"],)).fetchone()[0]
    assert held == SIZE


def test_a_store_that_does_not_answer_leaves_the_upload_for_the_next_pass(client, conn, put_object, as_a, monkeypatch):
    job = submit(client, as_a).json()
    put_object(job["upload_fields"]["key"], ELF)
    client.post(f"/api/v1/jobs/{job['job_id']}/cancel", headers=as_a)
    conn.execute("UPDATE jobs SET created_at = now() - interval '25 hours'")

    def down(key):
        raise objects.Unavailable("down")
    with monkeypatch.context() as m:
        m.setattr(objects, "head", down)
        with pytest.raises(objects.Unavailable):
            maintenance.expire_uploads()
    assert maintenance.expire_uploads() == 1
    assert owner_id(conn, "analyst-a@example.test")
