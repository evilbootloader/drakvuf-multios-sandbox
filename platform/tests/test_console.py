"""Live console pairing: DRAFT-056.

The relay itself is four lines of pump; what needs testing is the pairing and
the lifetime rules, because those are what keep a socket pointed at a malware
VM's console from outliving the analysis.

Design and threat model: docs/architecture/live-console.md
"""

from __future__ import annotations

import asyncio
import dataclasses

import pytest
from conftest import WORKER_TOKEN, owner_id

from sandbox_platform.console import (
    AlreadyAttached, Registry, Session, Side, pump,
)
from sandbox_platform.enums import CONSOLE_STATES

# anyio's pytest plugin rather than pytest-asyncio: anyio is already a FastAPI
# dependency, so this adds nothing to a container whose security argument rests
# on staying small.
pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def reg():
    return Registry()


# --- pairing ----------------------------------------------------------------

async def test_either_side_may_arrive_first(reg):
    """The browser may open before sandboxd has seen its heartbeat, or
    sandboxd may dial out just as the operator closes the tab."""
    s1 = await reg.open("job-1", Side.WORKER, object())
    assert not s1.paired

    s2 = await reg.open("job-1", Side.BROWSER, object())
    assert s2 is s1
    assert s1.paired


async def test_a_second_viewer_is_refused_not_queued(reg):
    """One session, one viewer. Two people driving one mouse is not a feature,
    and silently sharing means input arriving from someone you cannot see."""
    await reg.open("job-1", Side.BROWSER, object())

    with pytest.raises(AlreadyAttached, match="one viewer"):
        await reg.open("job-1", Side.BROWSER, object())


async def test_a_second_worker_is_refused(reg):
    await reg.open("job-1", Side.WORKER, object())
    with pytest.raises(AlreadyAttached):
        await reg.open("job-1", Side.WORKER, object())


async def test_sessions_for_different_jobs_are_independent(reg):
    a = await reg.open("job-a", Side.BROWSER, object())
    b = await reg.open("job-b", Side.BROWSER, object())

    assert a is not b
    assert sorted(reg.live) == ["job-a", "job-b"]


async def test_waiting_for_a_partner_times_out(reg):
    """A session nobody completes must not sit in the table forever."""
    session = await reg.open("job-1", Side.BROWSER, object())

    assert await session.wait_paired(timeout=0.05) is False


async def test_waiting_returns_true_once_paired(reg):
    session = await reg.open("job-1", Side.BROWSER, object())

    async def partner():
        await asyncio.sleep(0.01)
        await reg.open("job-1", Side.WORKER, object())

    task = asyncio.create_task(partner())
    assert await session.wait_paired(timeout=2.0) is True
    await task


# --- lifetime ---------------------------------------------------------------

async def test_the_worker_leaving_ends_the_session(reg):
    """A worker with no browser is a socket into a malware VM's console with
    nobody watching it, and there is nothing left to show either way."""
    session = await reg.open("job-1", Side.BROWSER, object())
    await reg.open("job-1", Side.WORKER, object())

    await reg.close("job-1", Side.WORKER)

    assert session.closed


async def test_the_browser_leaving_does_not_end_the_session(reg):
    """**Changed 2026-09-05, and it is what makes re-entry possible.**

    This used to close the session whichever side left. So closing the job
    page ended the relay permanently: sandboxd returned from `bridge()` and
    dials only once, and coming back waited out the pair timeout for a peer
    that no longer existed.

    A viewer leaving means nobody is watching, not that nothing is left to
    watch -- the analysis is still running and Dom0 still holds its end.
    """
    session = await reg.open("job-1", Side.BROWSER, object())
    await reg.open("job-1", Side.WORKER, object())

    await reg.close("job-1", Side.BROWSER)

    assert not session.closed
    assert session.browser is None, "the viewer's own socket is released"
    assert session.worker is not None, "Dom0's end is untouched"


async def test_a_viewer_can_come_back_to_the_same_session(reg):
    """The point of the change: the SAME session, so Dom0's relay is reused.

    A new session object here would mean the worker is attached to the old one
    and the returning viewer waits for a peer that will never arrive -- which
    is precisely the bug, moved rather than fixed.
    """
    first = await reg.open("job-1", Side.BROWSER, object())
    await reg.open("job-1", Side.WORKER, object())
    await reg.close("job-1", Side.BROWSER)

    returning = object()
    second = await reg.open("job-1", Side.BROWSER, returning)

    assert second is first
    assert second.browser is returning
    assert second.paired, "re-paired with the worker that never left"


async def test_a_second_viewer_is_still_refused_while_one_is_watching(reg):
    """Re-entry must not have turned "one viewer" into "any number".

    The rule is unchanged: a session is one viewer and a second is refused
    rather than queued. What changed is only that the seat is vacated when the
    first viewer leaves.
    """
    await reg.open("job-1", Side.BROWSER, object())
    await reg.open("job-1", Side.WORKER, object())

    with pytest.raises(AlreadyAttached):
        await reg.open("job-1", Side.BROWSER, object())


async def test_the_job_ending_ends_the_session(reg):
    """DRAFT-056 scopes a session to a job that is EXECUTING. One left open
    past the trace is a socket pointed at a domain that no longer exists."""
    session = await reg.open("job-1", Side.BROWSER, object())
    await reg.open("job-1", Side.WORKER, object())

    await reg.end("job-1")

    assert session.closed
    assert reg.live == []


async def test_ending_a_job_with_no_session_is_not_an_error(reg):
    """Teardown runs on every path, including the ones where nobody ever
    opened a console. Making it fatal turns tidy-up into a new failure."""
    await reg.end("job-nobody-watched")


async def test_a_closed_session_is_replaced_not_reused(reg):
    """A dropped session is reopened, not resumed -- DRAFT-056 puts
    reconnection out of scope."""
    first = await reg.open("job-1", Side.BROWSER, object())
    await reg.close("job-1", Side.BROWSER)

    second = await reg.open("job-1", Side.BROWSER, object())

    assert second is not first
    assert not second.closed


async def test_waiting_wakes_when_the_session_closes(reg):
    """A side waiting to pair must not block for the full timeout after the
    job has already ended."""
    session = await reg.open("job-1", Side.BROWSER, object())

    async def ender():
        await asyncio.sleep(0.01)
        await reg.end("job-1")

    task = asyncio.create_task(ender())
    assert await session.wait_paired(timeout=5.0) is False
    await task


# --- the relay itself -------------------------------------------------------

async def test_the_pump_moves_bytes_without_interpreting_them():
    """The whole security argument for writing this rather than deploying a
    general-purpose gateway: it does not know what RFB is."""
    session = Session(job_id="j")
    frames = [b"RFB 003.008\n", b"\x00\x00\x00\x01", b"\xff" * 4096, None]
    got = []

    async def source():
        return frames.pop(0)

    async def sink(data):
        got.append(data)

    await pump(source, sink, session)

    assert got == [b"RFB 003.008\n", b"\x00\x00\x00\x01", b"\xff" * 4096]


async def test_the_pump_stops_when_the_session_closes():
    session = Session(job_id="j")
    session.close()
    called = []

    async def source():
        called.append(1)
        return b"x"

    await pump(source, lambda d: asyncio.sleep(0), session)

    assert called == []


async def test_input_is_recorded_on_the_browser_direction():
    """A report from an interactive session is NOT comparable to an automated
    one: a human made choices that changed what happened. The flag is a
    correctness requirement, not bookkeeping."""
    session = Session(job_id="j")
    frames = [b"\x04\x01\x00\x00\x00\x00\xff\x41", None]

    async def source():
        return frames.pop(0)

    async def sink(data):
        pass

    await pump(source, sink, session, mark_input=True)

    assert session.interacted is True


async def test_watching_alone_does_not_count_as_interaction():
    """Set when input is FORWARDED, not when the session opens. Watching
    changes nothing about the experiment."""
    session = Session(job_id="j")
    frames = [b"framebuffer data", None]

    async def source():
        return frames.pop(0)

    await pump(source, lambda d: asyncio.sleep(0), session)   # clone -> browser

    assert session.interacted is False


async def test_a_failing_sink_still_closes_the_session():
    """A dropped connection must not leave the other socket open against a
    malware VM."""
    session = Session(job_id="j")

    async def source():
        return b"x"

    async def sink(data):
        raise ConnectionError("browser went away")

    with pytest.raises(ConnectionError):
        await pump(source, sink, session)

    assert session.closed

# --- route shadowing --------------------------------------------------------
#
# F5, from the browser 2026-08-26: the WebSocket at /api/v1/jobs/{id}/console
# was shadowed by a POST route at the SAME path on the jobs router, which is
# included first. The upgrade request matched the HTTP route and got
# `405 Allow: POST`; the socket handler was never reached.

def test_the_websocket_path_is_not_also_an_http_route():
    """Two routers share the /api/v1/jobs prefix, and include order decides
    which claims a path. A collision is silent at import and only shows up as
    a 405 on an upgrade -- which reads like a proxy problem, not a routing
    one."""
    import os
    os.environ.setdefault("DATABASE_URL", "postgresql:///unused")
    os.environ.setdefault("WORKER_TOKEN", "unused")
    from fastapi.routing import APIRoute, APIWebSocketRoute

    from sandbox_platform.app import app

    # FastAPI wraps an included router in `_IncludedRouter`, which exposes the
    # real routes on `.original_router.routes` rather than `.routes`. Walking
    # the wrong attribute silently finds nothing, which would make this test
    # pass while proving the opposite of what it claims.
    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes)
            else:
                yield r

    http_paths = {r.path for r in walk(app.routes) if isinstance(r, APIRoute)}
    ws_paths = {r.path for r in walk(app.routes)
                if isinstance(r, APIWebSocketRoute)}

    assert ws_paths, "no WebSocket routes registered at all"
    clash = http_paths & ws_paths
    assert clash == set(), (
        f"{clash} is served by both an HTTP route and a WebSocket route; "
        f"whichever router is included first wins and the other is dead"
    )


def test_the_console_endpoints_are_where_the_client_expects():
    """console.js and sandboxd/vnc.py build these paths independently, so a
    rename on one side has to fail here rather than at runtime."""
    import os
    os.environ.setdefault("DATABASE_URL", "postgresql:///unused")
    os.environ.setdefault("WORKER_TOKEN", "unused")
    from fastapi.routing import APIWebSocketRoute

    from sandbox_platform.app import app

    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes)
            else:
                yield r

    ws = {r.path for r in walk(app.routes) if isinstance(r, APIWebSocketRoute)}

    assert "/api/v1/jobs/{job_id}/console" in ws
    assert "/api/v1/worker/jobs/{job_id}/console" in ws


def test_uvicorn_can_actually_serve_websockets():
    """F6, from the deployment 2026-08-26: a 404 on a route that exists.

    uvicorn does not implement the WebSocket protocol itself. With neither
    `websockets` nor `wsproto` installed it does not handle an upgrade at all
    -- the request is treated as a plain HTTP GET, nothing matches the socket
    path, and the client gets `404` from uvicorn while the route is registered
    and correct.

    **The rest of this file cannot catch that.** `TestClient` speaks ASGI
    directly and never goes through uvicorn's protocol layer, so every
    WebSocket test here passes against a server that could not serve one. This
    is the only check that looks at the deployed shape rather than the app
    object, which is why it is an import assertion rather than a connection.
    """
    try:
        import websockets  # noqa: F401
    except ImportError:
        try:
            import wsproto  # noqa: F401
        except ImportError:
            raise AssertionError(
                "neither websockets nor wsproto is installed, so uvicorn will "
                "404 every WebSocket upgrade -- see requirements.txt"
            ) from None


def test_the_websocket_dependency_is_pinned_in_requirements():
    """Installed-but-unpinned is how this comes back: it is here today as a
    transitive dependency of something else, and a future resolution that drops
    it would restore the 404 with nothing in the diff to explain it."""
    from pathlib import Path

    req = (Path(__file__).resolve().parents[1] / "requirements.txt").read_text()
    assert "websockets==" in req or "wsproto==" in req, (
        "uvicorn's WebSocket support is not pinned in requirements.txt"
    )


# --- the worker end must hold the lease --------------------------------------
#
# Every other job-scoped worker route resolves through `auth.leased_job`, so a
# worker reaches the jobs it currently holds and nothing else. This one checked
# the shared token and the job's state and stopped there.

@pytest.fixture
def console_on(monkeypatch):
    import dataclasses

    from sandbox_platform.routers import console as console_router

    monkeypatch.setattr(
        console_router, "settings",
        dataclasses.replace(console_router.settings, console_enabled=True))


def executing_job(conn, owner: str):
    return conn.execute(
        """
        INSERT INTO jobs (target_os, submitted_filename, state, lease_owner,
                          lease_expires_at, owner)
        VALUES ('ubuntu', 'x.bin', 'executing', %s, now() + interval '2 min',
                %s)
        RETURNING id
        """,
        (owner, owner_id(conn)),
    ).fetchone()[0]


@pytest.fixture
def relayed(monkeypatch):
    """Records whether the handler got as far as pairing.

    The real `_relay` cannot be used here: the WORKER side waits for a viewer
    with no timeout -- deliberately, because sandboxd dials at the start of a
    trace and the operator may open the panel a minute later -- so an admitted
    socket would simply never return.
    """
    from sandbox_platform.routers import console as console_router

    reached = []

    async def stub(websocket, job_id, side):
        reached.append((str(job_id), side))
        await websocket.close()

    monkeypatch.setattr(console_router, "_relay", stub)
    return reached


@pytest.fixture
def worker_tokens(conn):
    """Provision the two workers these tests dial as, with distinct tokens.

    **The token is the identity now** (DRAFT-061), so "dial as dom0-2" is no
    longer a header to set -- it is a different credential to hold. That is the
    whole of the change these tests exist to exercise: before, one shared token
    plus a chosen id let any worker attach to any other worker's live malware
    console.
    """
    from sandbox_platform.credentials import hash_refresh_token

    tokens = {"dom0-1": "token-dom0-1", "dom0-2": "token-dom0-2"}
    for worker_id, token in tokens.items():
        conn.execute(
            """
            INSERT INTO workers (worker_id, total_mib, total_vlans,
                                 total_slots, token_hash)
            VALUES (%s, 1, 1, 1, %s)
            ON CONFLICT (worker_id) DO UPDATE SET token_hash = EXCLUDED.token_hash
            """,
            (worker_id, hash_refresh_token(token)),
        )
    return tokens


def dial(client, job_id, *, token):
    """Returns the close code, or None if the socket was accepted."""
    from starlette.websockets import WebSocketDisconnect

    headers = {"Authorization": f"Bearer {token}"}
    try:
        with client.websocket_connect(
                f"/api/v1/worker/jobs/{job_id}/console", headers=headers):
            return None
    except WebSocketDisconnect as exc:
        return exc.code


def test_another_workers_job_is_refused(client, conn, console_on, relayed, worker_tokens):
    """**The defect.** Any holder of the worker token -- a second registered
    analysis host, or a compromised Dom0 whose blast radius is supposed to be
    the jobs it is running -- could attach as the WORKER side of someone
    else's executing job and feed arbitrary RFB bytes to the operator."""
    job_id = executing_job(conn, owner="dom0-1")

    assert dial(client, job_id, token=worker_tokens["dom0-2"]) == 1008
    assert relayed == [], "refused before the socket was ever paired"


def test_a_missing_worker_id_is_refused(client, conn, console_on, relayed, worker_tokens):
    job_id = executing_job(conn, owner="dom0-1")

    assert dial(client, job_id, token="never-issued") == 1008
    assert relayed == []


def test_a_bad_token_is_refused_before_the_lease_is_read(
        client, conn, console_on, relayed, worker_tokens):
    job_id = executing_job(conn, owner="dom0-1")

    assert dial(client, job_id, token="wrong") == 1008
    assert relayed == []


def test_the_leaseholder_is_admitted(client, conn, console_on, relayed, worker_tokens):
    """The check has to still let through the worker that holds the job."""
    job_id = executing_job(conn, owner="dom0-1")

    dial(client, job_id, token=worker_tokens["dom0-1"])

    assert relayed == [(str(job_id), Side.WORKER)]


# --- the session window: a live clone, not just a trace --------------------
#
# Widened 2026-09-05. DRAFT-056 scoped a session to `executing`; the real
# constraint is the DOMAIN, because the relay ends at a VNC port QEMU serves
# for a live clone. `CONSOLE_STATES` names exactly those states -- since
# 2026-10-30 without `collecting`, because sandboxd destroys the domain when
# the trace ends.
#
# The states are driven from `CONSOLE_STATES` rather than listed here, so a
# state added to the window joins these tests instead of quietly falling
# outside them.

def job_in(conn, state: str, owner: str = "dom0-1",
           job_owner="fixture-owner@example.test"):
    return conn.execute(
        """
        INSERT INTO jobs (target_os, submitted_filename, state, lease_owner,
                          lease_expires_at, owner)
        VALUES ('ubuntu', 'x.bin', %s, %s, now() + interval '2 min', %s)
        RETURNING id
        """,
        (state, owner, owner_id(conn, job_owner)),
    ).fetchone()[0]


@pytest.mark.parametrize("state", sorted(s.value for s in CONSOLE_STATES))
def test_the_worker_may_dial_whenever_a_clone_exists(
        client, conn, console_on, relayed, state, worker_tokens):
    """**`cloning` and `preparing` are the point.** sandboxd dials as soon as
    the clone exists, so a check that admitted only `executing` would reject
    its own relay for the whole of preconfig."""
    job_id = job_in(conn, state)

    dial(client, job_id, token=worker_tokens["dom0-1"])

    assert relayed == [(str(job_id), Side.WORKER)], f"refused in {state}"


@pytest.mark.parametrize("state", ["received", "queued", "collecting",
                                   "cleaning", "completed", "failed",
                                   "cancelled"])
def test_the_worker_is_refused_when_no_clone_exists(
        client, conn, console_on, relayed, state, worker_tokens):
    """Before the clone and after teardown there is no domain to bridge to.

    `collecting` and `cleaning` are in this list and not the one above: the
    worker still holds the LEASE through both -- that is what `LEASED_STATES`
    is for -- but sandboxd destroys the domain when the trace ends, before
    reporting `collecting` (2026-10-30), so there is nothing left to serve a
    framebuffer, and nothing a console could type into while the artifacts
    are pulled.
    """
    job_id = job_in(conn, state)

    assert dial(client, job_id, token=worker_tokens["dom0-1"]) == 1008
    assert relayed == [], f"admitted in {state}"


# The Origin a browser on this deployment would send. TestClient's base_url is
# `http://testserver`, so this is same-origin with the handshake's own Host --
# which is what `_origin_permitted` requires when CONSOLE_ALLOWED_ORIGINS is
# unset. Written once because every browser-end dial needs it now.
SAME_ORIGIN = {"origin": "http://testserver"}


def browser_headers(access_token, email="analyst@example.test", **extra):
    """Credential plus Origin: what a real browser handshake carries.

    A dial missing either is refused, and the two refusals are different
    findings -- so the helper supplies both and the tests that are ABOUT one of
    them override it explicitly rather than relying on its absence.
    """
    return {**access_token(email), **SAME_ORIGIN, **extra}


@pytest.mark.parametrize("state", sorted(s.value for s in CONSOLE_STATES))
def test_the_browser_may_watch_whenever_a_clone_exists(
        client, conn, console_on, relayed, access_token, state):
    """The operator's end of the same window -- preconfig included, which is
    the whole of what the widening buys."""
    job_id = job_in(conn, state, job_owner="analyst@example.test")

    from starlette.websockets import WebSocketDisconnect
    try:
        with client.websocket_connect(
                f"/api/v1/jobs/{job_id}/console",
                headers=browser_headers(access_token)):
            pass
    except WebSocketDisconnect as exc:  # pragma: no cover - a failure path
        pytest.fail(f"refused in {state}: {exc.reason}")

    assert relayed == [(str(job_id), Side.BROWSER)]


@pytest.mark.parametrize("state", ["queued", "collecting", "cleaning",
                                   "completed"])
def test_the_browser_is_refused_when_no_clone_exists(
        client, conn, console_on, relayed, access_token, state):
    from starlette.websockets import WebSocketDisconnect

    job_id = job_in(conn, state, job_owner="analyst@example.test")

    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(
                f"/api/v1/jobs/{job_id}/console",
                headers=browser_headers(access_token)) as ws:
            ws.receive_text()

    assert "live clone" in exc.value.reason
    assert relayed == []


# --- cross-site dialling (N-1) ----------------------------------------------
#
# The Same-Origin Policy does not apply to WebSockets, and neither half of the
# CSRF defence on the JSON routes reaches one: there is no preflight on a
# handshake, and the browser's WebSocket API cannot set a header. So a page on
# any origin can dial this endpoint, and whether a credential rides along is
# decided by cookie policy rather than by anything this application does.
#
# `sandbox_access` is SameSite=Lax and a handshake is not a top-level
# navigation, so OUR session does not travel. The Access assertion is injected
# by Cloudflare from a cookie whose SameSite is Cloudflare's to set -- which is
# the credential these tests stand in for, and the reason the check is not
# redundant with SameSite.


def test_a_cross_site_dial_is_refused_before_the_credential_is_read(
        client, conn, console_on, relayed, access_token):
    """A VALID credential from a hostile origin. That is the whole attack: the
    caller is who they say they are, and the page driving them is not."""
    from starlette.websockets import WebSocketDisconnect

    job_id = job_in(conn, "executing", job_owner="analyst@example.test")

    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(
                f"/api/v1/jobs/{job_id}/console",
                headers=browser_headers(
                    access_token, origin="https://evil.example")) as ws:
            ws.receive_text()

    assert exc.value.code == 1008
    assert "origin" in exc.value.reason.lower()
    # Never paired. A refusal that still attached would hand the hostile page a
    # session slot and lock the real operator out of their own console.
    assert relayed == []


def test_a_handshake_with_no_origin_is_refused(
        client, conn, console_on, relayed, access_token):
    """Browsers always send one, so a handshake without it is not the browser
    this endpoint serves. Dom0 has its own route, credential and lease check."""
    from starlette.websockets import WebSocketDisconnect

    job_id = job_in(conn, "executing", job_owner="analyst@example.test")

    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(
                f"/api/v1/jobs/{job_id}/console",
                headers=access_token("analyst@example.test")) as ws:
            ws.receive_text()

    assert exc.value.code == 1008
    assert relayed == []


def test_the_origin_is_checked_before_the_job_is_looked_up(
        client, conn, console_on, relayed, access_token):
    """A hostile page must not learn whether a job id exists.

    The refusal for a nonexistent job is byte-identical to the one above for a
    real executing job, which is what makes the endpoint useless for probing.
    """
    from starlette.websockets import WebSocketDisconnect
    import uuid as _uuid

    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(
                f"/api/v1/jobs/{_uuid.uuid4()}/console",
                headers=browser_headers(
                    access_token, origin="https://evil.example")) as ws:
            ws.receive_text()

    assert exc.value.code == 1008
    assert "origin" in exc.value.reason.lower()


def test_an_explicit_allowlist_admits_a_different_origin(
        client, conn, console_on, relayed, access_token, monkeypatch):
    """For a deployment whose browser origin differs from the Host this app
    sees. Set deliberately; the default stays same-origin."""
    from sandbox_platform.routers import console as console_router

    monkeypatch.setattr(
        console_router, "settings",
        dataclasses.replace(console_router.settings,
                            console_allowed_origins=("https://ops.example",)))

    job_id = job_in(conn, "executing", job_owner="analyst@example.test")

    from starlette.websockets import WebSocketDisconnect
    try:
        with client.websocket_connect(
                f"/api/v1/jobs/{job_id}/console",
                headers=browser_headers(
                    access_token, origin="https://ops.example")):
            pass
    except WebSocketDisconnect as exc:  # pragma: no cover - a failure path
        pytest.fail(f"allowlisted origin refused: {exc.reason}")

    assert relayed == [(str(job_id), Side.BROWSER)]


# --- the reaper must not be narrower than the window it reaps --------------

@pytest.mark.parametrize("state", sorted(s.value for s in CONSOLE_STATES))
def test_maintenance_keeps_a_session_while_the_clone_lives(conn, client, state):
    """`stale_sessions` read `state = 'executing'` until 2026-09-05.

    Left that way it would have reaped a session the moment the job reached
    `collecting`, and refused to let one exist during `cloning` at all -- so
    the widened window would have worked in the routers and been closed a
    maintenance tick later. A reaper narrower than the thing it reaps is how a
    feature ends up working only in tests.
    """
    from sandbox_platform import maintenance

    job_id = str(job_in(conn, state))

    assert maintenance.stale_sessions([job_id]) == []


@pytest.mark.parametrize("state", ["completed", "cleaning", "collecting",
                                   "queued"])
def test_maintenance_reaps_a_session_with_no_clone(conn, client, state):
    from sandbox_platform import maintenance

    job_id = str(job_in(conn, state))

    assert maintenance.stale_sessions([job_id]) == [job_id]


def test_maintenance_reaps_a_session_for_a_job_that_does_not_exist(conn, client):
    """A registry entry with no row at all -- deleted, or never real."""
    from sandbox_platform import maintenance

    ghost = "00000000-0000-0000-0000-000000000000"
    assert maintenance.stale_sessions([ghost]) == [ghost]


# --- the mark that a person drove the run ----------------------------------
#
# Finding 26 of 2026-12-24: it was written when the viewing had ended, and only
# if it ended in good order. Written before the first input goes on, there is
# no way for the guest to have been driven without it.

class _Browser:
    """One keystroke, then whatever `end` does."""

    def __init__(self, end):
        self.frames, self.end = [b"\x04\x01\x00\x00\x00\x00\x00\x61"], end

    async def receive_bytes(self):
        if self.frames:
            return self.frames.pop()
        raise self.end

    async def close(self, *args):
        pass


class _Dom0:
    def __init__(self, conn, job_id, fails=False):
        self.conn, self.job_id, self.fails, self.got = conn, job_id, fails, []

    async def send_text(self, text):
        pass

    async def send_bytes(self, data):
        self.got.append((data, _interacted(self.conn, self.job_id)))
        if self.fails:
            raise RuntimeError("connection is closing")


def _interacted(conn, job_id) -> bool:
    return conn.execute("SELECT interacted FROM jobs WHERE id = %s", (job_id,)).fetchone()[0]


async def _view(conn, job_id, end, dom0):
    """One viewing through the real relay; its own exception, if any, is the server's log line."""
    from sandbox_platform.routers import console as console_router
    session = await console_router.console.registry.open(str(job_id), Side.WORKER, dom0)
    try:
        await console_router._relay(_Browser(end), job_id, Side.BROWSER)
    except Exception as exc:  # noqa: BLE001
        return exc
    finally:
        await console_router.console.registry.end(str(job_id))
        assert session.closed


@pytest.mark.anyio
@pytest.mark.parametrize("how", ["the viewer leaves", "a text frame", "the trace ends"])
async def test_a_driven_run_is_marked_before_the_guest_sees_the_input(client, conn, how):
    from starlette.websockets import WebSocketDisconnect
    job_id = job_in(conn, "executing")
    dom0 = _Dom0(conn, job_id, fails=how == "the trace ends")
    await _view(conn, job_id, KeyError("bytes") if how == "a text frame" else WebSocketDisconnect(), dom0)
    assert [marked for _, marked in dom0.got] == [True]
    assert _interacted(conn, job_id)


@pytest.mark.anyio
async def test_input_that_cannot_be_recorded_does_not_reach_the_guest(client, conn, monkeypatch):
    from starlette.websockets import WebSocketDisconnect

    from sandbox_platform.routers import console as console_router

    def broken(job_id):
        raise ConnectionError("no database")
    monkeypatch.setattr(console_router, "_mark_interacted", broken)
    job_id = job_in(conn, "executing")
    dom0 = _Dom0(conn, job_id)
    assert isinstance(await _view(conn, job_id, WebSocketDisconnect(), dom0), ConnectionError)
    assert dom0.got == []
