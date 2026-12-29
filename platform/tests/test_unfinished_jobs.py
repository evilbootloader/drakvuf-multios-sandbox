"""The balance pays for the jobs that are on their way, too (audit run 2, finding 09).

A job is charged when it ends. The gate looked at the balance alone, so everything submitted before the first job ended was
paid for with the same seconds: one second bought any number of 20-minute runs, ahead of everybody else in the queue.
What migration 0008 promises is that ONE job, admitted while something was left, may overdraw.
"""

from __future__ import annotations

import threading

import pytest
from conftest import DEFAULT_OWNER, owner_id
from test_launch import ELF, REGISTRATION
from test_second_pass import finished
from test_tenancy import as_a, as_b  # noqa: F401 - fixtures

LONGEST = 1200


def balance(conn, seconds, owner=DEFAULT_OWNER):
    conn.execute("INSERT INTO tenants (owner, balance_seconds) VALUES (%s, %s) ON CONFLICT (owner) DO UPDATE"
                 " SET balance_seconds = EXCLUDED.balance_seconds", (owner_id(conn, owner), seconds))


def submit(client, timeout=LONGEST, headers=None, **options):
    return client.post("/api/v1/jobs", headers=headers or {}, json={
        "target_os": "ubuntu", "filename": "a.bin", "size_bytes": len(ELF), "plugins": [], "timeout": timeout, **options})


def test_one_job_may_overdraw_and_a_second_may_not(client, conn):
    balance(conn, 1)
    assert submit(client).status_code == 201
    refused = submit(client)
    assert refused.status_code == 402
    assert "1 analysis seconds remaining" in refused.text and "1 unfinished job may take 1260" in refused.text
    assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1


def test_a_balance_buys_what_it_covers(client, conn):
    balance(conn, 3600)
    made = [submit(client) for _ in range(4)]
    assert [r.status_code for r in made] == [201, 201, 201, 402]
    # Somebody who changes their mind has the time back at once
    assert client.post(f"/api/v1/jobs/{made[0].json()['job_id']}/cancel").status_code == 200
    assert submit(client).status_code == 201


def test_a_second_pass_is_a_second_run(client, conn):
    balance(conn, 3600)
    assert [submit(client, second_pass=True).status_code, submit(client).status_code, submit(client).status_code] \
        == [201, 201, 402]


def test_submissions_that_arrive_together_do_not_share_a_second(client, conn):
    balance(conn, 1)
    answers = []
    threads = [threading.Thread(target=lambda: answers.append(submit(client).status_code)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(answers) == [201] + [402] * 7


@pytest.mark.parametrize("limit", ["counted", "no limit on unrun samples"])
def test_the_lock_does_not_hang_on_another_setting(client, conn, monkeypatch, limit):
    """`_room_for_sample` locks the same row, unless its limit is switched off."""
    import dataclasses

    from sandbox_platform.routers import jobs
    if limit != "counted":
        monkeypatch.setattr(jobs, "settings", dataclasses.replace(jobs.settings, max_unrun_sample_bytes=0))
    test_submissions_that_arrive_together_do_not_share_a_second(client, conn)


# --- the other door: "Run again" --------------------------------------------------------------------------------------

def test_a_finished_job_is_run_again_on_the_same_terms(client, conn, put_object, worker_headers):
    first = finished(client, conn, put_object, worker_headers)
    balance(conn, 1)
    again = f"/api/v1/jobs/{first['job_id']}/second-run"
    assert client.post(again, json={"timeout": LONGEST}).status_code == 201
    assert client.post(again).status_code == 402
    assert submit(client).status_code == 402
    assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 2


@pytest.mark.parametrize("at_once, refusal", [(1, 429), (6, 402)], ids=["one process", "several"])
def test_run_again_pressed_many_times_at_once(client, conn, put_object, worker_headers, monkeypatch, at_once, refusal):
    """One process makes one second run of a job at a time (`routers.jobs._one_per_job`). What several make together the
    balance has to stop."""
    from sandbox_platform import loading
    from sandbox_platform.routers import jobs
    if at_once > 1:
        monkeypatch.setattr(jobs, "_one_per_job", loading.Gate(at_once, at_once))
        monkeypatch.setattr(jobs, "_admissions", loading.Gate(at_once, at_once))
    first = finished(client, conn, put_object, worker_headers)
    balance(conn, 1)
    answers = []
    threads = [threading.Thread(target=lambda: answers.append(
        client.post(f"/api/v1/jobs/{first['job_id']}/second-run").status_code)) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # A click that comes when the first run is made already meets the balance in either case
    assert sorted(answers)[0] == 201 and set(sorted(answers)[1:]) <= {402, refusal} and len(answers) == 6
    assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 2


# --- what does not count ----------------------------------------------------------------------------------------------

def run_one(client, conn, put_object, worker_headers, end: str) -> str:
    """One job through the real worker channel, to `end`."""
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    made = submit(client).json()
    put_object(made["upload_fields"]["key"], ELF)
    assert client.post(f"/api/v1/jobs/{made['job_id']}/uploaded").json()["state"] == "queued"
    lease = client.post("/api/v1/worker/claim", headers=worker_headers, json={"free_mib": 8192, "free_vlans": 6, "free_slots": 2})
    assert lease.json()["job_id"] == made["job_id"]
    if end == "reaped":
        from sandbox_platform import jobs as dal
        conn.execute("UPDATE jobs SET lease_expires_at = now() - interval '1 minute'")
        assert dal.reap(conn)
        return made["job_id"]
    for state in ("cleaning", "failed"):
        assert client.post(f"/api/v1/worker/jobs/{made['job_id']}/state", headers=worker_headers,
                           json={"state": state}).status_code == 204
    return made["job_id"]


@pytest.mark.parametrize("end", ["failed", "reaped"])
def test_a_job_that_ended_is_no_longer_counted(client, conn, put_object, worker_headers, end):
    """The control: one after the other, a tenant spends what each took and no more."""
    balance(conn, 100)
    for _ in range(3):
        run_one(client, conn, put_object, worker_headers, end)
    assert submit(client).status_code == 201


def test_a_running_job_counts_for_what_it_has_taken_already(client, conn):
    """Its time is charged from the claim to the last report, collection included, not by its trace."""
    balance(conn, 3000)
    job = submit(client).json()["job_id"]
    conn.execute("UPDATE jobs SET state = 'collecting', started_at = now() - interval '2990 seconds' WHERE id = %s", (job,))
    assert submit(client).status_code == 201
    conn.execute("UPDATE jobs SET started_at = now() - interval '3000 seconds' WHERE id = %s", (job,))
    assert submit(client).status_code == 402


def test_one_tenants_jobs_are_not_counted_against_another(client, conn, as_a, as_b):
    from test_tenancy import A, B
    balance(conn, 1, A)
    balance(conn, 1, B)
    assert submit(client, headers=as_a).status_code == 201
    assert submit(client, headers=as_a).status_code == 402
    assert submit(client, headers=as_b).status_code == 201
