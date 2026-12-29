"""A worker's token that is replaced while something it opened is still open."""

from __future__ import annotations

import asyncio
import dataclasses
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from conftest import TEST_WORKER_ID, WORKER_TOKEN, enqueue, state_of

from sandbox_platform import console, maintenance
from sandbox_platform.credentials import hash_refresh_token
from sandbox_platform.routers import worker as worker_router


def rotate(conn, token="the new one"):
    """What create_worker.py --rotate writes."""
    conn.execute("UPDATE workers SET token_hash = %s WHERE worker_id = %s", (hash_refresh_token(token), TEST_WORKER_ID))
    return {"Authorization": f"Bearer {token}"}


FREE = {"free_mib": 8192, "free_vlans": 6, "free_slots": 2}


def test_a_claim_that_waits_gives_no_job_to_a_token_that_was_replaced(client, conn, worker_headers, monkeypatch):
    """The token was looked up once, and the poll went on for twenty seconds with what it had found."""
    monkeypatch.setattr(worker_router, "settings", dataclasses.replace(
        worker_router.settings, claim_poll_seconds=4, claim_poll_interval=0.1))
    answers = []
    polls = [threading.Thread(target=lambda: answers.append(
        client.post("/api/v1/worker/claim", json=FREE, headers=worker_headers))) for _ in range(3)]
    for t in polls:
        t.start()
    time.sleep(0.5)
    assert answers == []
    new = rotate(conn)
    job = enqueue(conn, "ubuntu", 2198)
    for t in polls:
        t.join(20)
    assert [r.status_code for r in answers] == [401] * 3
    assert state_of(conn, job) == "queued"
    assert client.post("/api/v1/worker/claim", json=FREE, headers=new).json()["job_id"] == str(job)


def test_an_open_console_ends_when_its_workers_token_is_replaced(client, conn, worker_headers):
    job = str(enqueue(conn, "ubuntu", 2198))
    assert client.post("/api/v1/worker/claim", json=FREE, headers=worker_headers).json()["job_id"] == job
    socket = SimpleNamespace(headers={"authorization": f"Bearer {WORKER_TOKEN}"})

    async def scenario():
        console.registry = registry = console.Registry()
        session = await registry.open(job, console.Side.WORKER, socket)
        await maintenance._end_consoles()
        before = session.closed
        await asyncio.to_thread(rotate, conn)
        await maintenance._end_consoles()
        return before, session.closed, registry.live
    kept = console.registry
    try:
        # In a thread: the browser tests leave a loop running in this one
        with ThreadPoolExecutor(1) as pool:
            assert pool.submit(asyncio.run, scenario()).result(30) == (False, True, [])
    finally:
        console.registry = kept
