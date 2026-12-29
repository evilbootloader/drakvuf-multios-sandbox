"""The two ends of a live console session.

DRAFT-056. Design and threat model: `docs/architecture/live-console.md`.

Two WebSocket endpoints on two different routers, because the two sides
authenticate differently and conflating them would leave a reader unable to
tell which failure removes which protection:

    browser  ──> /api/v1/jobs/{id}/console          Cloudflare Access
    sandboxd ──> /api/v1/worker/jobs/{id}/console   LAN, mTLS, worker token

Losing Access exposes the console to the internet. Losing the client
certificate exposes it to the LAN. They are not the same incident.

**Both sides connect TO the platform.** DRAFT-056's diagram had the platform
dialling Dom0, which would give the machine that runs malware an inbound
listener and break the deploy runbook's step 5 -- the check the draft itself
says must still pass during a session. Reversed here; `vnclisten` stays on
Dom0's loopback in all five `misc/*.cfg`.

**Whatever asks the database runs in a thread** (`asyncio.to_thread`). These
handlers are coroutines, and waiting for a free connection takes up to ten
seconds when the pool is busy: on the event loop that was everybody's wait,
the heartbeats of running jobs included.
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import suppress
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import (
    APIRouter, HTTPException, WebSocket, WebSocketDisconnect, status,
)

from .. import auth, console
from ..config import settings
from ..db import connection
from ..enums import CONSOLE_STATES, JobState

log = logging.getLogger(__name__)

# Close codes. 1008 is "policy violation", which is the honest one for every
# refusal here: the request was well-formed and not allowed.
POLICY = status.WS_1008_POLICY_VIOLATION
TRY_LATER = status.WS_1013_TRY_AGAIN_LATER

# How long a viewer may go on after the session they opened the console with was
# ended. One lookup by primary key per open console and interval.
SESSION_CHECK_SECONDS = 5.0

browser_router = APIRouter(prefix="/api/v1/jobs", tags=["console"])
worker_router = APIRouter(prefix="/api/v1/worker/jobs", tags=["console"])


def _worker_from_token(authorization: str) -> str | None:
    """The worker id a bearer credential belongs to, or None.

    The WebSocket counterpart of `auth.authenticated_worker`, duplicated rather
    than shared because that one raises `HTTPException` and a WebSocket handler
    has no way to turn that into anything a client can read. The LOOKUP is the
    same, which is the part that matters -- the id comes from the credential.
    """
    from ..credentials import hash_refresh_token

    scheme, _, presented = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not presented:
        return None
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT worker_id FROM workers WHERE token_hash = %s",
                    (hash_refresh_token(presented),))
        row = cur.fetchone()
    return row[0] if row else None


def _origin_permitted(websocket: WebSocket) -> bool:
    """Whether this handshake came from an origin allowed to drive a console.

    **The one check that CSRF machinery cannot cover.** `routers/auth.py`
    defends every mutating JSON route with a required header, and its comment
    explains why that is complete: "a cross-site HTML form cannot set a request
    header, and a cross-site `fetch` that tries triggers a preflight -- which
    fails, because this app mounts no CORSMiddleware". Neither half reaches a
    WebSocket. There is no preflight on a WebSocket handshake, and the browser
    API takes no headers, so the defence that holds everywhere else is
    unavailable here by construction.

    `Origin` is what is left. The browser sets it on every WebSocket handshake
    (RFC 6455) and page script cannot forge it, which makes it the only thing in
    the request that distinguishes "the operator's own tab" from "a page on
    another origin that knows a job id".

    **A missing `Origin` is refused**, and that is deliberate rather than
    incidental. Browsers always send one; a handshake without it is not a
    browser, and this is the browser's end -- `sandboxd` has its own route, its
    own credential and its own lease check. Fail closed: the cost of being wrong
    is an operator's diagnostic tool needing `CONSOLE_ALLOWED_ORIGINS` set, and
    the cost of being wrong the other way is an interactive channel into a
    machine running malware.
    """
    origin = websocket.headers.get("origin")
    if not origin:
        return False

    if settings.console_allowed_origins:
        return origin.rstrip("/") in settings.console_allowed_origins

    # Same-origin, which is what an unset setting has to mean -- see the comment
    # on `console_allowed_origins`. Compared on the network location alone: the
    # scheme differs between the tunnel (https) and a LAN or development
    # listener (http), and it is the HOST that decides whose page this is.
    host = websocket.headers.get("host")
    return bool(host) and urlsplit(origin).netloc == host


def _job_row(job_id: UUID, identity: auth.Caller):
    """The row both console ends need, scoped to what the caller may ACT on:
    a console takes input, so a published job's readers have none.

    **`identity` has no default, and the two callers pass different things.**
    The browser end passes the authenticated user, so it reaches its own jobs
    and nothing else (issue #40). The worker end passes None -- explicitly,
    because Dom0 is infrastructure rather than a tenant and must be able to
    attach to anyone's job. It is scoped instead by `lease_owner`, checked by
    its caller below.

    A default here would have picked one of those two answers for whichever
    caller was written next, silently and probably wrongly.
    """
    scope, scope_params = auth.acts_on(identity)
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT state, console_requested, lease_owner FROM jobs "
            f"WHERE id = %s AND {scope}",
            (job_id, *scope_params),
        )
        return cur.fetchone()


def _set_console_requested(job_id: UUID, wanted: bool) -> None:
    with connection() as conn:
        conn.execute(
            "UPDATE jobs SET console_requested = %s WHERE id = %s",
            (wanted, job_id),
        )


def _mark_interacted(job_id: UUID) -> None:
    """Record that a human drove this run.

    A correctness requirement rather than bookkeeping: a report from an
    interactive session is not comparable to an automated one, because a person
    made choices that changed what happened. Two reports that look alike must
    not describe different experiments.
    """
    with connection() as conn:
        conn.execute("UPDATE jobs SET interacted = true WHERE id = %s", (job_id,))


async def _relay(websocket: WebSocket, job_id: UUID, side: console.Side):
    """Attach one side, wait for the other, then move bytes until it ends."""
    try:
        session = await console.registry.open(str(job_id), side, websocket)
    except console.AlreadyAttached:
        await websocket.close(POLICY, "a session is already open for this job")
        return

    # The two sides wait differently, because they arrive for different
    # reasons. sandboxd dials at the START of a trace and holds the socket for
    # its duration, so a short cap here would have it give up before the
    # operator opened the panel -- which is most of the trace. The browser
    # arrives on a human's click and should be told promptly if nobody is
    # there.
    #
    # The worker's wait is bounded by the trace: it closes its own end during
    # teardown, on every path.
    timeout = (settings.console_pair_timeout if side is console.Side.BROWSER
               else None)
    try:
        if not await session.wait_paired(timeout=timeout):
            await websocket.close(
                TRY_LATER,
                "the other end never arrived"
                if side is console.Side.BROWSER
                else "no viewer",
            )
            return

        if side is console.Side.BROWSER:
            # **The BROWSER announces its own arrival**, because it is the
            # arrival being announced -- and because it is the side that can
            # happen more than once. Dom0's relay outlives a viewer now, so a
            # second viewer needs a second PEER_ATTACHED; sending it from the
            # worker's handler, which runs once, could only ever announce the
            # first. It is the exact mirror of the PEER_GONE this side already
            # sends on the way out.
            #
            # It tells Dom0 to open the TCP connection to the console NOW
            # rather than at dial time. RFB has the SERVER speak first, so a
            # connection opened before anyone is watching sends its banner to
            # nobody and waits -- which QEMU gives up on (F10).
            #
            # A TEXT frame, where all data is BINARY. That split is the entire
            # control channel: nothing has to be parsed to tell them apart, and
            # RFB bytes can never be read as a control message.
            await session.worker.send_text(console.PEER_ATTACHED)

        async def source():
            try:
                return await websocket.receive_bytes()
            except (WebSocketDisconnect, RuntimeError, KeyError):
                return None     # KeyError: a text frame, which neither end sends

        async def sink(data: bytes):
            # **Resolved per frame, not captured once.** The worker's peer
            # changes when a viewer leaves and another arrives; a reference
            # taken at pairing time would still point at the departed socket.
            peer = (session.worker if side is console.Side.BROWSER
                    else session.browser)
            if peer is None:
                # No viewer at this instant. Dropped rather than buffered: the
                # next viewer gets a fresh RFB connection from Dom0, so frames
                # from the previous one are not merely stale, they belong to a
                # session that no longer exists.
                return
            await peer.send_bytes(data)

        # `mark_input` on the browser direction only. Watching changes nothing
        # about the experiment, so it must not mark the run as interactive.
        #
        # `closes_session` False on the browser direction: a viewer leaving
        # must not end a session Dom0 is still holding, which is what lets them
        # reopen a running analysis.
        await console.pump(source, sink, session,
                           mark_input=side is console.Side.BROWSER,
                           closes_session=side is console.Side.WORKER,
                           on_input=lambda: asyncio.to_thread(_mark_interacted, job_id))
    finally:
        # **Both departures are announced, but not in the same way, because the
        # two peers are different kinds of program.**
        #
        # The WORKER leaving first is the normal case -- the trace ends and
        # sandboxd calls `console.stop()`. Until 2026-08-27 only a departing
        # browser was announced, so the viewer stayed blocked in
        # `receive_bytes()` inside `pump` (which never re-tests
        # `session.closed`) until their next mouse movement raised out of
        # `sink`. noVNC reports that as "Session lost" rather than the clean
        # "the analysis finished" message console.js exists to show.
        #
        # **The two announcements now mean different things**, since
        # `Session.detach` stopped being symmetric (2026-09-05). A worker
        # leaving ends the session. A browser leaving ends only this VIEWING:
        # PEER_GONE tells Dom0 to close its TCP connection to the console and
        # wait for the next viewer, rather than to stop.
        #
        # Dom0 gets a PEER_GONE text frame because sandboxd is our code and
        # reads the control channel. The browser gets a socket CLOSE, because
        # its end is noVNC: it sets `binaryType = "arraybuffer"` and speaks
        # only RFB, so a text frame is not something it can act on. A close
        # while it is `connected` is what it reads as a clean end
        # (novnc/core/rfb.js `_socketClose`), which is precisely the signal we
        # want to send.
        try:
            if side is console.Side.BROWSER and session.worker is not None:
                await session.worker.send_text(console.PEER_GONE)
            elif side is console.Side.WORKER and session.browser is not None:
                await session.browser.close(
                    status.WS_1000_NORMAL_CLOSURE, "the analysis finished")
        except Exception:  # noqa: BLE001 - the peer socket may already be gone
            log.debug("could not tell the peer that the %s side of job %s left",
                      side.value, job_id)
        await console.registry.close(str(job_id), side)
        if side is console.Side.BROWSER:
            # The request is satisfied or abandoned either way; leaving it set
            # would have sandboxd dial out again on its next beat for a viewer
            # that has gone.
            await asyncio.to_thread(_set_console_requested, job_id, False)


async def _while_signed_in(websocket: WebSocket, job_id: UUID, viewing) -> None:
    """`viewing`, until the session that opened it is ended.

    The handshake is the one moment at which a socket says who it is, and a
    viewing lasts as long as the clone. Without this, whoever had a copied
    cookie kept the screen, the keyboard and the only seat after the owner had
    signed out everywhere or set a new password.

    **That the cookie's hour is over does not end it.** Nobody decided that
    this person must go, no page renews a session, and the clone ends in
    minutes: cutting would take the guest from under an analyst for having
    signed in fifty minutes ago.

    A database that does not answer ends nothing either, and is asked again: no
    session can be ended in it meanwhile.
    """
    claims = getattr(websocket.state, "session", None)
    task = asyncio.create_task(viewing)
    try:
        while not (await asyncio.wait({task}, timeout=SESSION_CHECK_SECONDS))[0]:
            try:
                # None: an external provider's assertion, which is not ours to end
                if claims is None or await asyncio.to_thread(
                        auth.still_signed_in, claims["sub"], claims.get("gen", 0)):
                    continue
            except Exception:  # noqa: BLE001
                log.exception("could not ask whether the viewer of job %s is still signed in", job_id)
                continue
            log.info("ending a viewing of job %s: its session was ended", job_id)
            # First the relay, which gives the seat back and tells Dom0, and
            # only then the socket: the other direction still writes to it
            task.cancel()
            await asyncio.wait({task})
            with suppress(RuntimeError):    # it went by itself in the meantime
                await websocket.close(POLICY, "the session was ended")
            return
        await task      # raises what it raised
    finally:
        if not task.done():
            task.cancel()
            await asyncio.wait({task})


@browser_router.websocket("/{job_id}/console")
async def browser_console(websocket: WebSocket, job_id: UUID):
    """The operator's end. Either credential, same precedence as everywhere.

    The verifiers are called directly rather than attached as dependencies,
    because they raise `HTTPException` -- which has no meaning on a WebSocket
    and would surface as a dropped connection with no reason. Calling them here
    reuses the SAME verification and turns a refusal into a close code a client
    can read. A second implementation of either check is exactly what must not
    exist.

    **A session cookie is read FIRST, and that is what makes the console
    survive the cut-over.** This end used to read only `cf-access-jwt-assertion`
    -- so with Access removed the identity was None, and since DRAFT-061 that no
    longer means "see everything" but is refused outright by `acts_on`. The
    console would have failed with a `ValueError` inside a socket handler, which
    is the least debuggable shape a failure can take. Cookies ride the
    handshake like any other header, so there is nothing special to arrange.

    **The identity it returns is used, not just demanded** (issue #40).
    Verifying who the caller is and then opening a console on any job by id was
    authentication without authorization: a session here streams the framebuffer
    of a live malware VM and accepts input into it.
    """
    # **Before authentication, not after.** A cross-site dial may carry a
    # perfectly valid credential -- that is the whole of the attack -- so
    # checking who the caller is first would answer the wrong question and then
    # act on it. Refusing here also means a hostile page learns nothing about
    # whether the job id it guessed exists.
    if not _origin_permitted(websocket):
        await websocket.close(POLICY, "origin not permitted")
        return

    try:
        # Mirrors `auth.caller_identity`: a session this platform issued wins
        # over an Access assertion, and only a caller who produces NEITHER is
        # turned away. Not `Depends(caller_identity)` for the reason above.
        identity = await asyncio.to_thread(
            auth.session_identity, websocket, websocket.cookies.get("sandbox_access"))
        if identity is None:
            access = await asyncio.to_thread(
                auth.access_identity, websocket.headers.get("cf-access-jwt-assertion"))
            identity = await asyncio.to_thread(auth.resolve_tenant, access)
    except HTTPException as exc:
        await websocket.close(POLICY, str(exc.detail))
        return

    if identity is None:
        # Explicit, because the alternative is `acts_on` raising ValueError
        # deep inside `_job_row`. Infrastructure does not reach this end at all
        # -- the worker has its own route below, with its own credential -- so
        # there is no `EVERYTHING` case to admit here.
        await websocket.close(POLICY, "authentication required")
        return

    if not settings.console_enabled:
        await websocket.close(POLICY, "the live console is disabled")
        return

    # Scoped, so someone else's job closes with the SAME message a missing id
    # gets -- the close-code equivalent of returning 404 rather than 403.
    row = await asyncio.to_thread(_job_row, job_id, identity)
    if row is None:
        await websocket.close(POLICY, "no such job")
        return

    state = JobState(row[0])
    if state not in CONSOLE_STATES:
        # **The window is "a clone exists"**: widened from `executing` on
        # 2026-09-05, narrowed by `collecting` on 2026-10-30.
        #
        # DRAFT-056 originally scoped a session to `executing`. The real
        # constraint was never the trace, it is the DOMAIN: the relay ends at a
        # VNC port QEMU serves for a live clone, so the window is exactly the
        # states in which one exists -- `CONSOLE_STATES` -- which lets an
        # operator watch preconfig rather than only the trace.
        #
        # Not before the clone exists and not after it is destroyed, which
        # since 2026-10-30 is when the trace ends: sandboxd destroys the domain
        # BEFORE collection. That closed the collecting half of the gap below
        # -- a console that typed into the guest while its artifacts were being
        # pulled, changing what got collected after the trace had ended.
        #
        # **What a viewer sends before the sample was started does not reach the
        # guest** (2026-12-29). sandboxd lets through what asks for the picture
        # and nothing else until then (`sandboxd/vnc.py`, `ViewerInput`;
        # `live-console.md` §1.3). There and not here: this process sees the job
        # as `executing` during the preconfig of a second pass too. `interacted`
        # is set by the first bytes of any viewer all the same, watched or typed.
        await websocket.close(
            POLICY,
            f"job is {state.value}; a console needs a job with a live clone")
        return

    # Asking is what tells sandboxd to dial out -- it learns on its next
    # heartbeat. Set before accepting, so the worker can be on its way while
    # the browser waits.
    await asyncio.to_thread(_set_console_requested, job_id, True)
    await websocket.accept()
    await _while_signed_in(websocket, job_id, _relay(websocket, job_id, console.Side.BROWSER))


@worker_router.websocket("/{job_id}/console")
async def worker_console(websocket: WebSocket, job_id: UUID):
    """Dom0's end. Authenticated by the worker token over the LAN.

    Not `Depends(authenticated_worker)`: that dependency reads an HTTP
    Authorization header, and a browser's WebSocket API cannot set headers --
    but `sandboxd` is not a browser and does send them, so the token is read
    here directly from the handshake request. Doing it explicitly also keeps
    the two authentications visibly separate, which section 4.4 of the threat
    model argues for.
    """
    if not settings.console_enabled:
        await websocket.close(POLICY, "the live console is disabled")
        return

    # Resolved to a worker id rather than compared against one shared secret.
    # `Depends` cannot be used here -- it raises HTTPException, which has no
    # meaning on a WebSocket -- so this calls the same lookup the HTTP routes
    # use and turns a refusal into a close code a client can read.
    worker_id = await asyncio.to_thread(
        _worker_from_token, websocket.headers.get("authorization", ""))
    if worker_id is None:
        await websocket.close(POLICY, "bad worker credential")
        return

    # `EVERYTHING`, by name: the worker is infrastructure rather than a tenant
    # and must be able to reach anyone's job. This used to be `None`, which
    # meant the same thing by accident -- and meant it for every caller that
    # failed to produce an identity, not just this one. The lease check below
    # is what actually scopes this end.
    row = await asyncio.to_thread(_job_row, job_id, auth.EVERYTHING)
    if row is None or JobState(row[0]) not in CONSOLE_STATES:
        # Same window as the browser end, and it has to be: sandboxd now dials
        # as soon as the clone exists rather than at the start of the trace, so
        # refusing anything but `executing` here would reject its own relay for
        # the whole of `cloning` and `preparing`.
        await websocket.close(POLICY, "job has no live clone")
        return

    # **The caller must hold this job's lease, not merely the worker token.**
    #
    # Every other job-scoped worker route resolves through `auth.leased_job`,
    # and worker.py's module docstring says why: "a worker reaches the jobs it
    # currently holds and nothing else". This route checked the token and the
    # state and stopped there, so any token holder -- a second registered
    # analysis host, or a compromised Dom0 whose blast radius is supposed to be
    # the jobs it is running -- could attach as the WORKER side of another
    # host's job and feed arbitrary RFB bytes to the operator's browser, or
    # simply occupy the session slot so the real worker was refused.
    #
    # Not `Depends(auth.leased_job)` for the same reason the token is read by
    # hand here: that dependency raises `HTTPException`, which on a WebSocket
    # surfaces as a dropped connection with no reason. The CHECK is the same
    # one -- lease_owner against the id this credential resolves to --
    # expressed as a close code.
    # From the CREDENTIAL, not a header. The same change `authenticated_worker`
    # makes on the HTTP routes: before, this compared `lease_owner` against
    # whatever id the caller typed, so any token holder could attach to any
    # running clone's console -- the most consequential instance of the gap,
    # because the far end is an interactive channel into a live malware VM.
    if row[2] != worker_id:
        # Deliberately the same message either way: a worker that guesses a job
        # id must not learn whether it exists, which is why `leased_job` returns
        # 404 rather than 403 for someone else's job.
        await websocket.close(POLICY, "no such job for this worker")
        return
    # **The "nobody asked" refusal is gone, deliberately.** It required
    # `console_requested` to be set before a worker could dial, which made the
    # feature impossible: the panel only appears once the job is `executing`,
    # so the request could never arrive before the trace began (F8).
    #
    # sandboxd now dials for every executing job when the console is enabled on
    # that host. What still bounds this is unchanged and is where the argument
    # now rests: CONSOLE_ENABLED is off by default on both sides, the job must
    # be EXECUTING, the worker token is required, and the socket is a relay to
    # a browser that must still pass Cloudflare Access.

    await websocket.accept()
    await _relay(websocket, job_id, console.Side.WORKER)