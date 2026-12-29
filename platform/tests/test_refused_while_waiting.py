"""What admission found is asked again of a job that waited: its owner's time, the display card, a host large enough."""

from __future__ import annotations

import threading

import psycopg
import pytest
from conftest import DSN, enqueue, owner_id
from test_launch import REGISTRATION

from sandbox_platform import jobs, maintenance

A, B = "waits-a@example.test", "waits-b@example.test"


def register(client, headers, **changes):
    assert client.post("/api/v1/worker/register", headers=headers, json={**REGISTRATION, **changes}).status_code == 204


def claim(client, headers, **changes):
    return client.post("/api/v1/worker/claim", headers=headers,
                       json={"free_mib": 8192, "free_vlans": 6, "free_slots": 2, "gpu_free": False, **changes}).json()


def ended(conn, job):
    return conn.execute("SELECT state, failure_stage, failure_reason FROM jobs WHERE id = %s", (job,)).fetchone()


def balance(conn, email, seconds):
    conn.execute("UPDATE tenants SET balance_seconds = %s WHERE owner = %s", (seconds, owner_id(conn, email)))


REFUSED = ("rejected", "queued", "no_balance")


def test_jobs_still_queued_do_not_run_once_their_owners_time_is_used_up(client, conn, worker_headers):
    """Sixty one-second traces were admitted on an hour, and all of them ran whatever the first ones took."""
    register(client, worker_headers)
    first, second, third = [enqueue(conn, "ubuntu", 2048, owner=A) for _ in range(3)]
    others = enqueue(conn, "ubuntu", 2048, owner=B)
    balance(conn, A, 300)
    assert claim(client, worker_headers)["job_id"] == str(first)
    # Under way, and longer than the balance: what it has taken counts before it is charged
    conn.execute("UPDATE jobs SET started_at = now() - interval '299 seconds' WHERE id = %s", (first,))
    assert claim(client, worker_headers)["job_id"] == str(second)
    conn.execute("UPDATE jobs SET started_at = now() - interval '301 seconds' WHERE id = %s", (first,))
    assert claim(client, worker_headers)["job_id"] == str(others)
    assert ended(conn, third) == REFUSED
    assert [ended(conn, j)[0] for j in (first, second)] == ["cloning"] * 2      # what runs goes on

    conn.execute("UPDATE jobs SET owner = %s, visibility = 'public' WHERE id = %s", (owner_id(conn), third))
    page = client.get(f"/ui/jobs/{third}").text
    assert "used up by earlier jobs while it waited" in page


def test_a_job_whose_owner_has_time_left_waits_as_long_as_it_must(client, conn, worker_headers):
    """Not what the runs under way may take, only what they took: that time comes back."""
    register(client, worker_headers)
    first, second = [enqueue(conn, "ubuntu", 2048, owner=A) for _ in range(2)]
    conn.execute("UPDATE jobs SET timeout = 1200")
    balance(conn, A, 60)
    assert claim(client, worker_headers)["job_id"] == str(first)
    assert claim(client, worker_headers, free_mib=100)["status"] == "reserved"
    assert maintenance.sweep().refused == []
    assert claim(client, worker_headers)["job_id"] == str(second)


def test_a_job_for_a_card_that_was_withdrawn_ends_and_says_so(client, conn, worker_headers):
    register(client, worker_headers, gpu=True)
    job = enqueue(conn, "windows", 4096)
    conn.execute("UPDATE jobs SET use_gpu = true")
    assert claim(client, worker_headers)["status"] == "idle"
    assert ended(conn, job)[0] == "queued"          # in use is a reason to wait
    register(client, worker_headers, gpu=False)
    assert maintenance.sweep().refused == [(job, "no_gpu")]
    assert "withdrew its graphics card" in client.get(f"/ui/jobs/{job}").text


def test_a_job_no_host_is_large_enough_for_any_more_does_not_hold_everybodys_queue(client, conn, worker_headers):
    register(client, worker_headers)
    large, small = enqueue(conn, "windows", 4096), enqueue(conn, "ubuntu", 2048, owner=B)
    assert claim(client, worker_headers, free_mib=3000)["blocking_job_id"] == str(large)
    register(client, worker_headers, total_mib=3000)
    assert claim(client, worker_headers, free_mib=3000)["job_id"] == str(small)
    assert ended(conn, large) == ("rejected", "queued", "no_capacity")


@pytest.mark.parametrize("_", range(3))
def test_hosts_that_ask_together_refuse_each_job_once_and_lease_the_others_in_order(conn, _):
    broke = [enqueue(conn, "ubuntu", 2048, owner=A) for _ in range(6)]
    paid = [enqueue(conn, "ubuntu", 2048, owner=B) for _ in range(4)]
    balance(conn, A, 0)
    start, refused, leased = threading.Barrier(8), [], []

    def host(n):
        with psycopg.connect(DSN, autocommit=True) as c:
            start.wait()
            for _ in range(3):
                with c.transaction():
                    refused.extend(job for job, _ in jobs.refuse_stale(c))
                with c.transaction():
                    got = jobs.claim(c, worker_id=f"w{n}", free_mib=8192)
                if isinstance(got, jobs.Lease):
                    leased.append(got.job_id)
    threads = [threading.Thread(target=host, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(leased) == sorted(paid)
    assert sorted(refused) == sorted(broke)
    assert all(ended(conn, j) == REFUSED for j in broke)
