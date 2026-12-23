"""The analysis host's display card, for a job that asks for it (migration 0017).

One card, one VM at a time. A job that needs it waits while a VM has it, and
nothing else waits with it; `sandboxd/tests/test_passthrough.py` has how the
host knows who has it.
"""

from __future__ import annotations

import pytest
from test_launch import REGISTRATION, create

PE = b"MZ" + b"\x00" * 62


def register(client, worker_headers, *, gpu=True):
    r = client.post("/api/v1/worker/register", headers=worker_headers,
                    json={**REGISTRATION, "gpu": gpu})
    assert r.status_code == 204, r.text


def claim(client, worker_headers, *, gpu_free, free_mib=8192):
    return client.post("/api/v1/worker/claim", headers=worker_headers, json={
        "free_mib": free_mib, "free_vlans": 6, "free_slots": 2, "gpu_free": gpu_free}).json()


def submit(client, put_object, **options) -> dict:
    r = create(client, "windows", size=len(PE), **options)
    assert r.status_code == 201, r.text
    put_object(r.json()["upload_fields"]["key"], PE)
    return client.post(f"/api/v1/jobs/{r.json()['job_id']}/uploaded").json()


def test_a_job_has_no_card_unless_it_asks(client, conn):
    ids = [create(client, "windows").json()["job_id"],
           create(client, "windows", use_gpu=True).json()["job_id"]]
    assert [conn.execute("SELECT use_gpu FROM jobs WHERE id = %s", (i,)).fetchone()[0]
            for i in ids] == [False, True]


@pytest.mark.parametrize("target,value", [("ubuntu", True), ("android", True), ("windows", "yes"),
                                          ("windows", 1), ("windows", None)])
def test_only_windows_and_only_a_boolean(client, conn, target, value):
    assert create(client, target, use_gpu=value).status_code == 422
    assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0


def test_with_no_card_on_any_host_it_is_refused_not_queued(client, worker_headers, put_object):
    """Queued, it would wait for good."""
    register(client, worker_headers, gpu=False)
    job = submit(client, put_object, use_gpu=True)
    assert (job["state"], job["failure_reason"]) == ("rejected", "no_gpu")


def test_while_a_vm_has_the_card_the_job_waits_and_the_ones_behind_it_run(
        client, worker_headers, put_object):
    register(client, worker_headers)
    first = submit(client, put_object, use_gpu=True)
    behind = submit(client, put_object)
    assert first["state"] == behind["state"] == "queued"

    lease = claim(client, worker_headers, gpu_free=False)
    assert (lease["job_id"], lease["use_gpu"]) == (behind["id"], False)
    # Nothing else fits: idle, and not "reserved" for a job memory would not help
    assert claim(client, worker_headers, gpu_free=False)["status"] == "idle"
    assert client.get(f"/api/v1/jobs/{first['id']}").json()["waiting_for_gpu"] is True

    lease = claim(client, worker_headers, gpu_free=True)
    assert (lease["job_id"], lease["use_gpu"]) == (first["id"], True)


def test_with_the_card_free_its_job_is_the_head_and_memory_is_held_for_it(
        client, worker_headers, put_object):
    """Passed over for the card only. For memory it holds its place, or the
    small jobs behind it would keep it waiting for ever."""
    register(client, worker_headers)
    first = submit(client, put_object, use_gpu=True)
    submit(client, put_object)
    held = claim(client, worker_headers, gpu_free=True, free_mib=1024)
    assert (held["status"], held["blocking_job_id"]) == ("reserved", first["id"])


def test_a_worker_from_before_the_card_is_never_leased_such_a_job(
        client, worker_headers, put_object):
    register(client, worker_headers)
    submit(client, put_object, use_gpu=True)
    r = client.post("/api/v1/worker/claim", headers=worker_headers,
                    json={"free_mib": 8192, "free_vlans": 6, "free_slots": 2})
    assert r.json()["status"] == "idle"


def test_the_form_offers_it_for_windows_and_says_whether_it_is_free(
        client, worker_headers, put_object):
    register(client, worker_headers, gpu=False)
    assert "use_gpu" not in client.get("/ui/plugins/windows").text

    register(client, worker_headers)
    claim(client, worker_headers, gpu_free=True)
    page = client.get("/ui/plugins/windows").text
    assert 'name="use_gpu"' in page and ">free<" in page
    assert "use_gpu" not in client.get("/ui/plugins/ubuntu").text

    # Leased: taken at once, before the host has said so
    submit(client, put_object, use_gpu=True)
    assert claim(client, worker_headers, gpu_free=True)["use_gpu"] is True
    page = client.get("/ui/plugins/windows").text
    assert ">in use<" in page and "will wait" in page


def test_a_host_that_restarts_says_again_whether_it_is_free(client, worker_headers):
    register(client, worker_headers)
    claim(client, worker_headers, gpu_free=True)
    register(client, worker_headers)
    assert ">in use<" in client.get("/ui/plugins/windows").text
