"""What a request body costs once it is decoded, and for how long (audit run 2, finding 05).

`app.BodyLimit` bounds the bytes. Decoded, 64 KiB of lists in lists are 3 MiB, FastAPI decodes before it runs a single
dependency, and every refusal is an exception that holds the route's frame and with it the decoded body. So what counts is
how many decoded bodies there are at once, and whether one is gone when its request is.

The bodies are counted themselves (weak references), not the memory of the process: that also holds what the allocator has
not given back. One test at the end looks at a real server's memory, with the same bytes of a cheap body as its control.
"""

from __future__ import annotations

import asyncio
import gc
import json
import threading
import time
import weakref

import pytest
import starlette.requests
from test_launch import REGISTRATION
from test_request_bodies import rss_mib
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from test_server_limits import certificate, running, world  # noqa: F401

from sandbox_platform.app import BodyLimit, app
from sandbox_platform.config import settings
from sandbox_platform.routers import auth as auth_router

LIMIT = settings.max_request_body
SLOTS = getattr(settings, "max_large_bodies", 16)
LOGIN, CLAIM, JOBS = "/api/v1/auth/login", "/api/v1/worker/claim", "/api/v1/jobs"
OURS = {"X-Sandbox-Request": "1"}


def costly(size: int = LIMIT, password: str = "password", depth: int = 400) -> bytes:
    """A login of `size` bytes that is 44 times as large decoded."""
    head, unit = json.dumps({"email": "a@example.test", password: "x"})[:-1].encode() + b',"pad":[', b"[" * depth + b"]" * depth
    n = max(0, (size - len(head) - 2) // (len(unit) + 1))
    return (head + b",".join([unit] * n) + b"]}").ljust(size)


class Decoded(dict):
    """A dict that can be referred to weakly."""


@pytest.fixture
def bodies(monkeypatch):
    """Every decoded body from here on; `bodies.alive()` and the most there were at once."""
    class Bodies:
        JSONDecodeError = json.JSONDecodeError
        refs, most = [], 0

        def alive(self) -> int:
            return sum(r() is not None for r in self.refs)

        def loads(self, body):
            doc = json.loads(body)
            if isinstance(doc, dict):
                doc = Decoded(doc)
                self.refs.append(weakref.ref(doc))
                self.most = max(self.most, self.alive())
            return doc
    counted = Bodies()
    monkeypatch.setattr(starlette.requests, "json", counted)
    gc.collect()
    gc.disable()        # what only the collector frees counts as kept
    yield counted
    gc.enable()


async def post(path, body, headers=None, pieces=1):
    """The status of one request, straight into the application."""
    sent, size = [], -(-len(body) // pieces)
    feed = iter([body[i:i + size] for i in range(0, len(body), size)])
    left = pieces

    async def receive():
        nonlocal left
        piece = next(feed, None)
        if piece is None:
            await asyncio.sleep(3600)
        left -= 1
        return {"type": "http.request", "body": piece, "more_body": left > 0}

    async def send(message):
        sent.append(message)
    headers = {"Content-Type": "application/json", "Content-Length": str(len(body)), **(headers or {})}
    await app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "https",
               "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "client": ("127.0.0.1", 1),
               "server": ("127.0.0.1", 8000), "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items() if v is not None]},
              receive, send)
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent)


REFUSED = {
    "no csrf header": (LOGIN, costly(), {}, 403),
    "no csrf header, a submission": (JOBS, costly(), {}, 403),
    "not what the route takes": (LOGIN, costly(password="passw0rd"), OURS, 422),
    "not JSON": (LOGIN, costly()[:-1].rstrip()[:-1], OURS, 422),
    "a wrong password": (LOGIN, costly(), OURS, 401),
    # Of a declared length its credential is asked for first (`test_a_worker_is_asked_for_its_credential_first`)
    "no worker": (CLAIM, costly(), {"Content-Length": None, "Transfer-Encoding": "chunked"}, 401),
}


@pytest.mark.parametrize("what", REFUSED)
def test_a_refused_body_is_gone_with_its_answer(client, bodies, what):
    path, body, headers, status = REFUSED[what]

    async def go():
        for _ in range(3):
            assert (await post(path, body, headers))[0] == status
            # A moment: the thread that ran the check still has its arguments when the answer is out
            until = time.monotonic() + 1
            while bodies.alive() and time.monotonic() < until:
                await asyncio.sleep(0.01)
            assert bodies.alive() == 0
    asyncio.run(go())
    assert what == "not JSON" or len(bodies.refs) == 3


def test_the_refusal_of_a_body_does_not_send_it_back(client):
    """FastAPI's 422 quotes what it was given: the whole body, decoded and encoded again on the event loop."""
    status, answer = asyncio.run(post(LOGIN, costly(password="passw0rd"), OURS))
    assert status == 422 and len(answer) < 1000
    r = client.post(LOGIN, json={"email": "a@example.test", "password": "secret words " * 100})
    assert r.status_code == 422 and "secret words" not in r.text
    (error,) = r.json()["detail"]
    assert error["loc"] == ["body", "password"] and "at most 1024 characters" in error["msg"]     # submit.js shows `msg`


@pytest.mark.parametrize("what", ["no csrf header", "not what the route takes", "a wrong password", "no worker"])
def test_large_bodies_that_arrive_together_are_decoded_a_few_at_a_time(client, bodies, what):
    path, body, headers, status = REFUSED[what]

    async def go():
        return await asyncio.gather(*(post(path, body, headers, pieces=4) for _ in range(100)))
    answers = {s for s, _ in asyncio.run(go())}
    assert status in answers and answers <= {status, 429, 503}       # an attempt too many, no hash slot free
    assert len(bodies.refs) >= 100 and bodies.most <= SLOTS + 8      # and those a thread is about to let go of


def test_a_worker_is_asked_for_its_credential_first(client, bodies):
    assert asyncio.run(post(CLAIM, costly()))[0] == 401
    assert not bodies.refs


def test_an_ordinary_request_does_not_wait_for_the_large_ones(client, worker_headers, monkeypatch):
    """Whoever keeps every slot busy delays other large bodies, not a login and not the analysis host."""
    go_on, at_work = threading.Event(), threading.Semaphore(0)

    def slow(request):
        at_work.release()
        go_on.wait(30)
    monkeypatch.setattr(auth_router, "_client_ip", slow)        # before a connection is taken: there are ten of those

    def login(i, size):
        return json.dumps({"email": f"slots-{i}@example.test", "password": "x"}).encode().ljust(size)

    async def go():
        held = [asyncio.create_task(post(LOGIN, login(i, LIMIT), OURS)) for i in range(SLOTS)]
        for _ in range(SLOTS):
            assert await asyncio.to_thread(at_work.acquire, timeout=10)
        try:
            assert (await asyncio.wait_for(post(LOGIN, login(0, 200)), 5))[0] == 403
            assert (await asyncio.wait_for(post(CLAIM, b"{}"), 5))[0] == 401
            report = json.dumps(REGISTRATION).encode().ljust(LIMIT)
            assert (await asyncio.wait_for(post("/api/v1/worker/register", report, worker_headers), 5))[0] < 300
            waits = asyncio.create_task(post(LOGIN, costly()))
            await asyncio.sleep(0.5)
            assert not waits.done()
        finally:
            go_on.set()
        assert {s for s, _ in await asyncio.gather(*held)} <= {401, 503}         # 503: no hash slot free
        assert (await asyncio.wait_for(waits, 10))[0] == 403
    asyncio.run(go())


def test_a_slot_comes_back_however_the_request_ends(client):
    async def gone():
        with pytest.raises((asyncio.CancelledError, TimeoutError)):
            await asyncio.wait_for(post(LOGIN, costly() + b" " * LIMIT, {"Content-Length": "10"}, pieces=400), 0)

    async def go():
        for _ in range(SLOTS + 1):
            assert (await post(LOGIN, costly()))[0] == 403
            assert (await post(LOGIN, costly()[:-1].rstrip()[:-1], OURS))[0] == 422
            assert (await post(LOGIN, costly() + b" " * LIMIT, {"Content-Length": "10"}, pieces=4))[0] == 413
            await gone()
        assert (await asyncio.wait_for(post(LOGIN, costly()), 10))[0] == 403
    asyncio.run(go())


@pytest.mark.parametrize("taken", [0, SLOTS], ids=["with slots free", "while others have them all"])
def test_a_stream_with_a_body_holds_no_slot_while_it_runs(taken):
    """An event stream or a download reads its request to see whether the client is still there. What it gets first is the
    body, so with one over `SMALL` it had a slot for as long as it ran: 16 of them, one tenant's, and nobody else's larger
    request was answered (2026-12-26). The second case is a stream that gets its slot only after its answer has begun."""
    done, gone = asyncio.Event(), asyncio.Event()

    async def quiet():
        yield b"the only piece for a long time"
        await gone.wait()

    async def routes(scope, receive, send):
        if scope["path"] == "/stream":
            return await StreamingResponse(quiet())(scope, receive, send)
        await Request(scope, receive).body()
        if scope["path"] == "/slow":
            await done.wait()
        await Response()(scope, receive, send)
    limited = BodyLimit(routes)

    async def ask(path, sent):
        body = [{"type": "http.request", "body": b" " * (BodyLimit.SMALL + 1), "more_body": False}]

        async def receive():
            if not body:
                await gone.wait()
            return body.pop() if body else {"type": "http.disconnect"}

        async def send(message):
            sent.append(message["type"])
        # The version uvicorn names: with it, Starlette reads the request beside the answer
        await limited({"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "method": "GET", "path": path,
                       "headers": []}, receive, send)

    async def go():
        others = [asyncio.create_task(ask("/slow", [])) for _ in range(taken)]
        await asyncio.sleep(0.05)
        answers = [[] for _ in range(SLOTS)]
        streams = [asyncio.create_task(ask("/stream", sent)) for sent in answers]
        await asyncio.sleep(0.05)
        assert all("http.response.body" in sent for sent in answers)
        done.set()
        await asyncio.gather(*others)
        try:
            await asyncio.wait_for(ask("/other", []), 5)
            assert not any(s.done() for s in streams)
        finally:
            gone.set()
            await asyncio.gather(*streams)
    asyncio.run(go())


# --- against a real server ------------------------------------------------------------------------------------------

def burst(server, count: int, body: bytes, header: str) -> tuple[int, dict]:
    """(MiB of peak memory, answers) for `count` connections that had sent all but a byte of `body`, and then send it."""
    head = (f"POST {LOGIN} HTTP/1.1\r\nHost: x\r\n{header}Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode()
    held, answers = [], {}
    try:
        for _ in range(count):
            held.append(server.connect(head + body[:-1]))
        before = rss_mib(server)        # the peak so far: connections and bytes are in it
        for s in held:
            s.sendall(body[-1:])
        for s in held:
            s.settimeout(60)
            answer = s.recv(64).split(b" ")[1].decode()
            answers[answer] = answers.get(answer, 0) + 1
        return rss_mib(server) - before, answers
    finally:
        for s in held:
            s.close()


def test_what_a_burst_of_full_bodies_costs_the_server(certificate, world):
    """200 connections of the 1,024 there may be. They cost 600 MiB, on a host with 4 GiB."""
    with running(certificate) as server:
        spaces, answers = burst(server, 200, b"{}".ljust(LIMIT), "")
        assert answers == {"403": 200} and spaces < 50
        for body, header, answer in ((costly(), "", "403"), (costly(password="passw0rd"), "X-Sandbox-Request: 1\r\n", "422")):
            grown, answers = burst(server, 200, body, header)
            assert answers == {answer: 200}
            assert grown < 150, (answer, grown)
        assert server.ask("GET", "/healthz") == 200


def test_a_route_that_takes_no_body_is_not_fed_for_long(certificate, world):
    """`logout` and `refresh` answer without reading one. What still comes is thrown away as it arrives, on a connection
    that counts as waiting (the first to go when the server is full), and only until REQUEST_TIMEOUT."""
    with running(certificate, REQUEST_TIMEOUT="3") as server:
        before = rss_mib(server)
        for path in ("logout", "refresh"):
            s = server.connect((f"POST /api/v1/auth/{path} HTTP/1.1\r\nHost: x\r\nX-Sandbox-Request: 1\r\n"
                                "Transfer-Encoding: chunked\r\n\r\n").encode())
            start, sent = time.monotonic(), 0
            with pytest.raises(OSError):
                while time.monotonic() - start < 20:
                    s.sendall(b"10000\r\n" + b"[" * 65536 + b"\r\n")
                    sent += 65536
            assert time.monotonic() - start < 6 and sent > 1 << 20
            s.close()
        assert rss_mib(server) - before < 16
        assert server.ask("GET", "/healthz") == 200
