"""That a console handshake waits for the database without making everybody else wait (audit of 2026-12-28)."""

from __future__ import annotations

import threading

import pytest
from test_console import console_on, dial, executing_job, job_in, relayed, worker_tokens  # noqa: F401

from sandbox_platform.routers import console as console_router

BROWSER = {"origin": "http://testserver"}


@pytest.fixture
def threads(monkeypatch):
    """The thread each database step of the handshake ran in, and the event loop's own."""
    seen: dict[str, int] = {}

    def noted(module, name):
        real = getattr(module, name)

        def step(*args):
            seen[name] = threading.get_ident()
            return real(*args)
        monkeypatch.setattr(module, name, step)
    noted(console_router.auth, "resolve_tenant")
    for name in ("_job_row", "_set_console_requested", "_worker_from_token"):
        noted(console_router, name)

    permitted = console_router._origin_permitted

    def on_the_loop(websocket):
        seen["loop"] = threading.get_ident()
        return permitted(websocket)
    monkeypatch.setattr(console_router, "_origin_permitted", on_the_loop)
    return seen


def test_the_viewers_handshake_asks_the_database_in_a_thread(client, conn, console_on, relayed, threads, monkeypatch):  # noqa: F811
    from conftest import DEFAULT_OWNER
    monkeypatch.setattr(console_router.auth, "access_identity", lambda _: DEFAULT_OWNER)
    with client.websocket_connect(f"/api/v1/jobs/{job_in(conn, 'executing')}/console", headers=BROWSER):
        pass
    assert relayed and {"resolve_tenant", "_job_row", "_set_console_requested"} <= threads.keys()
    assert [name for name, ident in threads.items() if name != "loop" and ident == threads["loop"]] == []


def test_and_so_does_the_workers(client, conn, console_on, relayed, threads, worker_tokens, monkeypatch):  # noqa: F811
    job_id = executing_job(conn, "dom0-1")
    # The worker's end checks no origin: the accepted socket says which thread the loop is
    stub = console_router._relay

    async def relay(*args):
        threads["loop"] = threading.get_ident()
        await stub(*args)
    monkeypatch.setattr(console_router, "_relay", relay)
    assert dial(client, job_id, token=worker_tokens["dom0-1"]) is None
    assert {"_worker_from_token", "_job_row"} <= threads.keys()
    assert [name for name, ident in threads.items() if name != "loop" and ident == threads["loop"]] == []
