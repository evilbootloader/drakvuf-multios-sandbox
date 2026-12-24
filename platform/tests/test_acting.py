"""A published job is readable by everybody and changed by its owner alone, in every state. Finding 28 of 2026-12-24."""

from __future__ import annotations

import dataclasses

import pytest
from conftest import owner_id
from test_console import SAME_ORIGIN, console_on, relayed  # noqa: F401
from test_tenancy import A, as_a, as_b  # noqa: F401

from sandbox_platform.app import app
from sandbox_platform.routers import jobs as jobs_router

COLUMNS = "state, cancel_requested, console_requested, visibility, interacted, size_bytes"


@pytest.fixture
def public(conn):
    """public(state): a job of A's that is published and in that state, however it got there."""
    def make(state):
        return conn.execute(
            "INSERT INTO jobs (target_os, submitted_filename, state, owner, visibility, lease_owner, lease_expires_at, size_bytes)"
            " VALUES ('ubuntu', 'x.bin', %s, %s, 'public', 'dom0-1', now() + interval '2 min', 4) RETURNING id",
            (state, owner_id(conn, A))).fetchone()[0]
    return make


def writing_routes() -> list[str]:
    """Every POST/PUT/PATCH/DELETE on one job, from the application itself: a new one is in this test at once."""
    def walk(routes):
        for r in routes:
            if getattr(r, "path", "").startswith("/api/v1/jobs/{job_id}") and set(getattr(r, "methods", None) or ()) & {
                    "POST", "PUT", "PATCH", "DELETE"}:
                yield r.path
            inner = getattr(r, "routes", None) or getattr(getattr(r, "original_router", None), "routes", None)
            if inner:
                yield from walk(inner)
    return sorted(set(walk(app.routes)))


def test_the_inventory_finds_the_routes_there_are():
    assert {p.rsplit("}/", 1)[1] for p in writing_routes()} >= {"uploaded", "cancel", "second-run", "console/request", "publish",
                                                                "unpublish"}


@pytest.mark.parametrize("state", ["received", "queued", "executing", "completed"])
@pytest.mark.parametrize("path", writing_routes())
def test_a_reader_of_a_published_job_cannot_change_it(client, conn, public, as_b, monkeypatch, path, state):
    monkeypatch.setattr(jobs_router, "settings", dataclasses.replace(jobs_router.settings, console_enabled=True))
    job = public(state)
    before = conn.execute(f"SELECT {COLUMNS} FROM jobs WHERE id = %s", (job,)).fetchone()
    assert client.get(f"/api/v1/jobs/{job}", headers=as_b).status_code == 200       # readable it is
    r = client.post(path.replace("{job_id}", str(job)), headers=as_b)
    assert (r.status_code, r.json()["detail"]) == (404, "no such job")
    assert conn.execute(f"SELECT {COLUMNS} FROM jobs WHERE id = %s", (job,)).fetchone() == before


@pytest.mark.parametrize("who, admitted", [("a", True), ("b", False)])
def test_only_the_owner_reaches_the_console_of_a_published_job(client, public, console_on, relayed, as_a, as_b, who, admitted):
    from starlette.websockets import WebSocketDisconnect
    job = public("executing")
    headers = {**(as_a if who == "a" else as_b), **SAME_ORIGIN}
    try:
        with client.websocket_connect(f"/api/v1/jobs/{job}/console", headers=headers) as ws:
            ws.receive_text()
    except WebSocketDisconnect:
        pass
    assert bool(relayed) is admitted


def test_the_owner_still_cancels_and_asks_for_a_console(client, conn, public, as_a, monkeypatch):
    monkeypatch.setattr(jobs_router, "settings", dataclasses.replace(jobs_router.settings, console_enabled=True))
    job = public("executing")
    assert client.post(f"/api/v1/jobs/{job}/console/request", headers=as_a).status_code == 204
    assert client.post(f"/api/v1/jobs/{job}/cancel", headers=as_a).json() == {"outcome": "cancel_requested"}
