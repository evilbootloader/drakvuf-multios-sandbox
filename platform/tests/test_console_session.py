"""That an open console ends with the session it was opened with (audit of 2026-12-28).

The socket says who it is once, at the handshake, and lives as long as the clone. These run the browser's end itself, with
a socket in place of the network.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import jwt
import pytest
from test_console import _Dom0, anyio_backend, console_on  # noqa: F401
from test_session_races import cookies, reset
from test_totp import _login, _post, account, configured  # noqa: F401

from sandbox_platform import console, credentials
from sandbox_platform.routers import console as console_router

pytestmark = pytest.mark.anyio


class Viewer:
    """A browser that watches and says nothing."""

    def __init__(self, session):
        self.cookies, self.headers, self.state = session, {"origin": "https://here", "host": "here"}, SimpleNamespace()
        self.closed = None

    async def accept(self):
        pass

    async def receive_bytes(self):
        await asyncio.Event().wait()

    async def send_bytes(self, data):
        assert self.closed is None, "written to after it was closed"

    async def close(self, code=1000, reason=""):
        self.closed = (code, reason)


class Dom0(_Dom0):
    async def send_text(self, text):
        self.got.append(text)


@pytest.fixture
def job_id(conn, account):  # noqa: F811
    return conn.execute("INSERT INTO jobs (target_os, submitted_filename, state, owner) VALUES ('ubuntu', 'x', 'executing', %s)"
                        " RETURNING id", (account[1],)).fetchone()[0]


@pytest.fixture
async def watching(client, conn, job_id, console_on, monkeypatch):  # noqa: F811
    """watching(session) opens a console and gives (viewer, dom0, task) once the two are paired."""
    monkeypatch.setattr(console_router, "SESSION_CHECK_SECONDS", 0.05, raising=False)
    tasks, dom0 = [], Dom0(conn, job_id)
    await console.registry.open(str(job_id), console.Side.WORKER, dom0)

    async def start(session):
        dom0.got.clear()
        viewer = Viewer(session)
        tasks.append(asyncio.create_task(console_router.browser_console(viewer, job_id)))
        async with asyncio.timeout(10):
            while console.PEER_ATTACHED not in dom0.got:
                assert viewer.closed is None, viewer.closed
                await asyncio.sleep(0.01)
        return viewer, dom0, tasks[-1]
    yield start
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    await console.registry.end(str(job_id))


@pytest.mark.parametrize("how", ["sign-out", "reset"])
async def test_an_open_console_ends_when_its_session_is_ended(client, conn, account, job_id, watching, how):  # noqa: F811
    email, owner = account
    copied, mine = cookies(_login(client, email)), cookies(_login(client, email))
    viewer, dom0, task = await watching(copied)
    if how == "reset":
        reset(client, conn, owner)
    else:
        assert _post(client, "logout", cookies={"sandbox_access": mine["sandbox_access"]}).status_code == 204
    await asyncio.wait({task}, timeout=5)
    assert task.done(), "still watching"
    await task
    assert viewer.closed and viewer.closed[0] == console_router.POLICY
    # The seat is free, Dom0 knows, and its end is there for the next viewer
    session = console.registry.get(str(job_id))
    assert session.browser is None and not session.closed and dom0.got[-1] == console.PEER_GONE
    if how == "sign-out":
        viewer, _, task = await watching(cookies(_login(client, email)))
        assert viewer.closed is None


async def test_an_open_console_outlives_the_hour_of_its_cookie(client, account, watching):  # noqa: F811
    """Whoever signed in fifty minutes ago keeps the guest they are working in: nobody ended their session."""
    claims = credentials.decode_access_token(cookies(_login(client, account[0]))["sandbox_access"])
    claims["exp"] = claims["iat"] + 3
    viewer, _, task = await watching({"sandbox_access": jwt.encode(claims, "test-key", algorithm="HS256")})
    await asyncio.wait({task}, timeout=4)
    assert not task.done() and viewer.closed is None


async def test_a_database_that_does_not_answer_ends_no_console(client, account, watching, monkeypatch):  # noqa: F811
    viewer, _, task = await watching(cookies(_login(client, account[0])))
    asked = []

    def down(*args):
        asked.append(args)
        raise ConnectionError("no database")
    monkeypatch.setattr(console_router.auth, "still_signed_in", down)
    await asyncio.wait({task}, timeout=0.5)
    assert len(asked) > 1 and not task.done() and viewer.closed is None
