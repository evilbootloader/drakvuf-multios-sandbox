"""The platform API.

Issue #36 (DRAFT-043). Design record: docs/architecture/platform.md.

This service is the **only** component holding database and object-store
credentials. That concentration is deliberate and is what buys the narrow
blast radius on Dom0 -- a sample that escapes there holds one scoped token
and reaches the jobs it is currently running, not the job history and not the
bucket. It also makes this the highest-value target on the platform, which is
an argument against adding capability here casually.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders

from . import auth, credentials, events, loading, maintenance, objects, telegram, throttle
from .config import settings
from .db import close_pool, connection, open_pool
from .routers import console as console_router
from .routers import auth as auth_router
from .routers import jobs, worker, account
from .ui import (
    public_router as ui_router_public,
    reading_router as ui_router_reading,
    router as ui_router,
    static as ui_static,
)

log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Own the connection pool for the lifetime of the application.

    Created here rather than at import for two reasons: importing this module
    -- which the tests and the OpenAPI generator both do -- must not require a
    reachable database, and a pool closed on shutdown cannot be reopened, so
    a module-level one would make the app startable exactly once per process.
    """
    open_pool()
    # The event listener holds its own connection, outside the pool: LISTEN
    # occupies one for its whole lifetime, so borrowing a pool slot would
    # never give it back. See events.py.
    events.start()
    # Nothing else triggers the lease TTL or expires abandoned submissions.
    # Both were implemented and never invoked until this call existed --
    # see maintenance.py.
    maintenance.start()
    # Outbound long-polling for signup and reset codes. A no-op
    # without TELEGRAM_BOT_TOKEN, and deliberately NOT a webhook --
    # that would be an inbound endpoint this architecture has none of.
    telegram.start()
    try:
        yield
    finally:
        await telegram.stop()
        await maintenance.stop()
        await events.stop()
        close_pool()


app = FastAPI(
    title="DRAKVUF multiOS sandbox platform",
    version="0.1.0",
    summary="Job submission, admission and the Dom0 worker channel.",
    lifespan=lifespan,
    # FastAPI serves these three to everybody by default: the whole schema,
    # the worker channel's too, which the front answers with 404, and pages
    # that run another host's script in this origin, with the reader's session.
    # `app.openapi()` still makes the schema for whoever needs it here.
    docs_url=None, redoc_url=None, openapi_url=None,
)

# **Throttling refusals are mapped in ONE place, and identically.**
#
# `RateLimited` and `AccountLocked` must be indistinguishable in the response:
# a caller who can tell them apart has learned the account exists, which hands
# back the enumeration signal `credentials.verify_password` pays a full argon2
# hash to withhold. One handler on the base class is what makes that structural
# rather than a convention two routes have to keep.
@app.exception_handler(throttle.Throttled)
def _throttled(request, exc: throttle.Throttled):
    return JSONResponse(
        {"detail": "too many attempts"},
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        headers={"Retry-After": str(exc.retry_after)},
    )


# **Only the deployment-level failures become 503.** The first version of this
# handler caught `CredentialsError` wholesale, which swept up `InvalidCredentials`
# and `InvalidToken` as well -- so a user typing the wrong second-factor code was
# told the service was unavailable, and any monitoring watching for 503s would
# have alerted on people mistyping. Caught by
# `test_confirming_with_a_wrong_code_is_refused`.
#
# 503 rather than 500 for the two that remain: the request was fine and the
# DEPLOYMENT is not, and at 3am those need to look different.
# `HashCapacityExceeded` means the concurrent-hash cap refused rather than
# queued -- see `credentials._hash_slot`, where waiting would park threadpool
# threads and take the rest of the API with it.
@app.exception_handler(credentials.CredentialsUnconfigured)
def _credentials_unconfigured(request, exc):
    log.error("credentials are misconfigured: %s", exc)
    return JSONResponse(
        {"detail": "authentication is not configured"},
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        headers={"Retry-After": "5"},
    )


@app.exception_handler(credentials.HashCapacityExceeded)
def _hash_capacity(request, exc):
    return JSONResponse(
        {"detail": "temporarily unable to authenticate"},
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        headers={"Retry-After": "5"},
    )


class BodyLimit:
    """413 for a request body over `max_request_body`, before any of it is kept.

    FastAPI collects the whole body before it runs a route's dependencies, the
    credential check among them, so without this whoever reaches the port
    chooses how much memory the service uses. Not a check in each route, for
    the same reason: by then the body has been read.

    A body that declares its length is refused by that; one that does not
    (chunked) when it has sent too much. Only a worker may send more, and only
    with a declared length, because its credential is looked up first.

    The connection ends with the refusal: kept open, the server would read the
    rest of the body to find the next request behind it.

    **Bytes are not all it costs.** FastAPI decodes the body before it runs a
    dependency, too, and 64 KiB of lists in lists are 3 MiB of objects. So a
    body over `SMALL` is handed on only while fewer than `max_large_bodies` of
    them are being worked on; the rest wait here, as bytes. A worker's has its
    credential checked first and places of its own, so that nobody without one
    can hold up the report of a finished run.
    """

    #: A body up to this many bytes never waits: 180 KiB decoded, at worst.
    SMALL = 4096
    #: Bodies of workers at a time: each may be `max_worker_body`.
    WORKERS = 2

    def __init__(self, app):
        self.app = app
        self._loop = None

    def _places(self, worker: bool) -> asyncio.Semaphore:
        # A semaphore belongs to the loop it was first waited on. The service
        # has one loop for its whole life; the tests make one after another.
        loop = asyncio.get_running_loop()
        if self._loop is not loop:
            self._loop = loop
            self._anyone = asyncio.Semaphore(settings.max_large_bodies)
            self._workers = asyncio.Semaphore(self.WORKERS)
        return self._workers if worker else self._anyone

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        limit, declared, worker = settings.max_request_body, int(headers.get("content-length", 0)), False
        if declared > self.SMALL and scope["path"].startswith("/api/v1/worker/"):
            try:
                await run_in_threadpool(auth.authenticated_worker, headers.get("authorization"))
            except HTTPException as exc:
                refusal = JSONResponse({"detail": exc.detail}, status_code=exc.status_code,
                                       headers={**(exc.headers or {}), "Connection": "close"})
                return await refusal(scope, receive, send)
            limit, worker = settings.max_worker_body, True
        too_large = HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"a request body may have {limit} bytes",
                                  headers={"Connection": "close"})
        if declared > limit:
            refusal = JSONResponse({"detail": too_large.detail}, status_code=too_large.status_code,
                                   headers=too_large.headers)
            return await refusal(scope, receive, send)
        read, place, answering = 0, None, False

        async def counted():
            nonlocal read, place
            message = await receive()
            read += len(message.get("body", b""))
            if read > limit:
                raise too_large
            # With its last piece, so that a slow sender holds no place, and
            # only until the answer begins (`watched`): an event stream or a
            # download reads to see whether its client is still there, decodes
            # nothing and may go on for an hour. Starlette starts that reading
            # before the answer, so the first piece it gets is the body.
            if (read > self.SMALL and place is None and not answering
                    and message["type"] == "http.request" and not message.get("more_body")):
                places = self._places(worker)
                await places.acquire()
                if answering:       # it began while this waited
                    places.release()
                else:
                    place = places
            return message

        async def watched(message):
            nonlocal answering, place
            answering = True
            if place is not None:
                place.release()
                place = None
            await send(message)
        try:
            await self.app(scope, counted, watched)
        finally:
            if place is not None:
                place.release()


class PrivateByDefault:
    """`Cache-Control: private, no-store` on every answer that does not say otherwise.

    Cloudflare stands in front of this service and caches by the URL alone:
    paths ending in `.zip` by default, which are the two artifact downloads. A
    cached one would be served to whoever asks for the address, without the
    session, the tenancy check or the retention check that let its first reader
    have it (finding 27 of 2026-12-24; the edge answered MISS once, so it did
    consider them). One place rather than one header per route, so that a new
    route is covered before anybody thinks of it, and refusals are too: a
    remembered 404 or redirect to the sign-in page would lock the owner out.

    A route that sets the header keeps its own (the screenshots', the event
    stream's). The static files keep theirs, which is none: they are the same
    for everybody, and their validators do the work.

    Plain ASGI, because `BaseHTTPMiddleware` stands between a stream and the
    client that went away.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"].startswith("/ui/static/"):
            return await self.app(scope, receive, send)

        async def send_private(message):
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).setdefault("Cache-Control", "private, no-store")
            await send(message)
        await self.app(scope, receive, send_private)


app.add_middleware(BodyLimit)
app.add_middleware(PrivateByDefault)     # the last added is the outermost: refusals too


#: Problems named in one 422. A list of 16,000 wrong entries has as many.
MAX_PROBLEMS = 20


@app.exception_handler(RequestValidationError)
def _invalid_request(request, exc: RequestValidationError):
    """FastAPI's 422 without `input`, which is what the caller sent.

    That was the whole body when a field was missing, encoded again on the
    event loop, and the password when it was the password that was too long.
    """
    return JSONResponse(
        {"detail": [{"type": e["type"], "loc": e["loc"], "msg": e["msg"]} for e in exc.errors()[:MAX_PROBLEMS]]},
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT)


# Nothing was decided about the job: whoever asked may ask again.
@app.exception_handler(objects.Unavailable)
def _store_unavailable(request, exc):
    log.error("%s %s: %s", request.method, request.url.path, exc)
    return JSONResponse(
        {"detail": "the object store is not answering; try again in a moment"},
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        headers={"Retry-After": "5"},
    )


@app.exception_handler(loading.Busy)
def _busy(request, exc):
    return JSONResponse({"detail": str(exc)}, status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        headers={"Retry-After": "5"})


# A wrong password, a bad token, a wrong or spent second-factor code: all things
# the CALLER got wrong, and all answered the same way so none of them says which.
@app.exception_handler(credentials.InvalidCredentials)
@app.exception_handler(credentials.InvalidToken)
@app.exception_handler(credentials.TotpReplayed)
def _invalid_credentials(request, exc):
    return JSONResponse(
        {"detail": "invalid credentials"},
        status_code=status.HTTP_401_UNAUTHORIZED,
    )


def _letting_go(handler):
    """`handler`, after which the exception no longer holds what it passed through.

    A traceback holds every frame, the route's among them, and that one the
    decoded body. The frame that waited for the worker thread, or the one that
    made the exception, holds the exception in turn: a circle, which only the
    garbage collector takes apart, whenever it next looks at old objects. A
    refused body stayed in memory until then.
    """
    async def answer(request, exc):
        try:
            if inspect.iscoroutinefunction(handler):
                return await handler(request, exc)
            return await run_in_threadpool(handler, request, exc)
        finally:
            seen = exc
            while seen is not None and seen.__traceback__ is not None:
                seen.__traceback__ = None
                seen = seen.__cause__ or seen.__context__
    return answer


# After the last handler above, FastAPI's own for HTTPException included.
app.exception_handlers = {kind: _letting_go(handler) for kind, handler in app.exception_handlers.items()}


app.include_router(jobs.router)
app.include_router(jobs.reading_router)
app.include_router(worker.router)
app.include_router(account.router)
# Login, refresh and logout. The one router with no identity
# dependency -- these routes exist to create the session the others
# assume (DRAFT-061 decision 3).
app.include_router(auth_router.router)
# Two ends of a live console session, on two routers because they authenticate
# differently -- Access for the browser, the worker token over the LAN for
# Dom0. Both are no-ops unless CONSOLE_ENABLED is set (DRAFT-056).
app.include_router(console_router.browser_router)
app.include_router(console_router.worker_router)

# The operator UI (#38). Mounted under /ui, behind the same identity dependency
# as the JSON routes. Deliberately NOT at "/" -- the object store is
# path-routed at /analysis on this same hostname (#37), so the root namespace
# is shared and a catch-all here would be a collision waiting to happen.
app.include_router(ui_router)
# The history and the job pages, which a visitor without an account may open
# too: they see what is published and nothing else (`auth.reader_identity`).
app.include_router(ui_router_reading)
# The sign-in page, and nothing else that could ever need an identity. A
# SEPARATE router because route-level `dependencies=[]` does not remove a
# router's -- so the page you reach when you have no session cannot live on the
# router that demands one. Included after it, which does not matter for routing
# (the paths are disjoint) and reads in the order someone meets them.
app.include_router(ui_router_public)
app.mount("/ui/static", ui_static, name="ui-static")


@app.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    """Send the bare hostname to the UI.

    Without this `/` is a 404: the front routes everything except
    `/analysis*` here, and the API has no root of its own — so someone typing
    the hostname gets an error page from a service that is working perfectly.

    **302, not 308.** A permanent redirect is cached hard by browsers and
    would make `/` difficult to reclaim later — for a landing page, a public
    report index, or anything else. This costs one redirect per visit and
    keeps the decision reversible.

    Deliberately without an identity dependency: `/ui` decides where a caller
    lands, the submit form with an account and the published analyses without
    one (`ui.home`).
    """
    return RedirectResponse("/ui", status_code=302)


@app.get("/healthz", tags=["ops"])
def healthz() -> dict[str, str]:
    """Liveness, and the one endpoint that is deliberately unauthenticated.

    It reports that the process is up and can reach its database. It reveals
    nothing else -- no version detail, no counts, no configuration -- because
    the reverse proxy exposes it and an unauthenticated endpoint should carry
    the least information that still answers the question.
    """
    with connection() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}