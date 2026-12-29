"""What is sent out of the store: a few at a time for one caller, and only the bytes the manifest recorded."""

from __future__ import annotations

import threading

import pytest
from conftest import owner_id
from fastapi import Header
from test_screenshots import job_with, png

from sandbox_platform import auth, objects
from sandbox_platform.app import app

A, B = "downloads-a@example.test", "downloads-b@example.test"
FRAME = "screenshots/000.png"


@pytest.fixture
def held(monkeypatch):
    """Reads of the artifacts of the jobs in `held.jobs` wait for `held.gate`, as for a client that does not read on."""
    class Held:
        jobs, gate, there = [], threading.Event(), threading.Semaphore(0)
    Held.jobs, real = [], objects.chunks

    def chunks(key, *args):
        for i, chunk in enumerate(real(key, *args)):
            if i == 0 and any(str(job) in key for job in Held.jobs):
                Held.there.release()
                assert Held.gate.wait(30)
            yield chunk
    monkeypatch.setattr(objects, "chunks", chunks)
    yield Held
    Held.gate.set()


def ask(client, url, who, got):
    """The request in a thread of its own, its answer in `got`."""
    thread = threading.Thread(target=lambda: got.append(client.get(url, headers={"X-Test-As": who} if who else {})), daemon=True)
    thread.start()
    return thread


@pytest.mark.parametrize("path, limit, who", [("artifact.zip?name=trace.log", "max_downloads_per_tenant", A),
                                              ("artifacts.zip", "max_downloads_per_tenant", A),
                                              (f"screenshot?name={FRAME}", "max_frames_per_tenant", None)])
def test_one_caller_has_a_share_of_what_is_sent_at_a_time(client, conn, put_object, held, monkeypatch, path, limit, who):
    """Nothing limited it: a slow reader could have every connection there is, each with a piece of a file in memory."""
    from sandbox_platform import loading
    from sandbox_platform.config import settings
    from sandbox_platform.routers import jobs

    def named(x_test_as: str | None = Header(None)) -> str | None:
        return x_test_as
    app.dependency_overrides[auth.access_identity] = named      # a visitor without the header
    if hasattr(jobs, "_frames"):        # fewer than the pool's threads, which the held reads of this test take
        monkeypatch.setattr(jobs, "_frames", loading.Gate(12, 8))
    share = min(8, getattr(settings, limit, 8))
    files = {FRAME: png(), "trace.log": b"x" * 100}
    shared, other = job_with(conn, put_object, files), job_with(conn, put_object, files)
    conn.execute("UPDATE jobs SET visibility = 'public', owner = %s WHERE id = %s", (owner_id(conn, A), shared))
    conn.execute("UPDATE jobs SET owner = %s WHERE id = %s", (owner_id(conn, B), other))
    held.jobs.append(shared)

    got, more = [], []
    threads = [ask(client, f"/api/v1/jobs/{shared}/{path}", who, got) for _ in range(share)]
    assert all(held.there.acquire(timeout=10) for _ in range(share))
    ask(client, f"/api/v1/jobs/{shared}/{path}", who, more).join(5)
    assert [r.status_code for r in more] == [429]
    assert more[0].headers["Retry-After"] and "too many downloads" in more[0].json()["detail"]
    # Somebody else's are not among them, and a job they may not see is no job, whatever is under way
    assert client.get(f"/api/v1/jobs/{other}/{path}", headers={"X-Test-As": B}).status_code == 200
    assert client.get(f"/api/v1/jobs/{other}/{path}", headers={"X-Test-As": A}).status_code == 404

    held.gate.set()
    for t in threads:
        t.join(20)
    assert [r.status_code for r in got] == [200] * share
    assert client.get(f"/api/v1/jobs/{shared}/{path}", headers={"X-Test-As": who} if who else {}).status_code == 200


def test_a_frame_that_is_refused_gives_its_place_back(client, conn, put_object, monkeypatch):
    from sandbox_platform import loading
    from sandbox_platform.routers import jobs
    monkeypatch.setattr(jobs, "_frames", loading.Gate(1, 1))
    job = job_with(conn, put_object, {FRAME: b"<html>"})
    assert [client.get(f"/api/v1/jobs/{job}/screenshot?name={FRAME}").status_code for _ in range(3)] == [415] * 3
