"""How much of a request is read before anybody knows who is asking (review of 2026-12-24).

FastAPI collects the body before it runs the route's dependencies, so the limit cannot be in the routes.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from conftest import TEST_WORKER_ID, owner_id
from test_server_limits import B, PASSWORD, certificate, running, world  # noqa: F401

from sandbox_platform import manifest
from sandbox_platform.app import app
from sandbox_platform.config import settings

OVER = settings.max_request_body + 1
LOGIN = "/api/v1/auth/login"


def body_routes() -> list[str]:
    """Every POST/PUT/PATCH/DELETE of the application, from the application itself."""
    def walk(routes):
        for r in routes:
            if set(getattr(r, "methods", None) or ()) & {"POST", "PUT", "PATCH", "DELETE"}:
                yield r.path
            inner = getattr(r, "routes", None) or getattr(getattr(r, "original_router", None), "routes", None)
            if inner:
                yield from walk(inner)
    return sorted({p.replace("{job_id}", "00000000-0000-0000-0000-000000000000") for p in walk(app.routes)})


def ask(path, headers, body=None):
    """(status, headers) of a request whose body must not be asked for, unless one is given."""
    async def go():
        sent, asked = [], 0

        async def receive():
            nonlocal asked
            asked += 1
            assert body is not None, "the body was read"
            assert asked <= 1000, "the body is read without an end"
            return {"type": "http.request", "body": body, "more_body": True}

        async def send(message):
            sent.append(message)
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "https",
                 "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "client": ("127.0.0.1", 1),
                 "server": ("127.0.0.1", 8000), "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
        await app(scope, receive, send)
        return sent[0]["status"], {k.decode().lower(): v.decode() for k, v in sent[0]["headers"]}
    return asyncio.run(go())


def test_the_inventory_finds_the_routes_there_are():
    assert {LOGIN, "/api/v1/jobs", "/api/v1/worker/claim"} <= set(body_routes())


@pytest.mark.parametrize("path", body_routes())
def test_no_route_reads_a_body_over_the_limit(client, path):
    """Without a credential. The worker's routes say so; the others say what is wrong with the request."""
    code, headers = ask(path, {"Content-Length": str(OVER), "Content-Type": "application/json", "X-Sandbox-Request": "1"})
    assert code == (401 if path.startswith("/api/v1/worker/") else 413)
    assert headers["connection"] == "close" and headers["cache-control"] == "private, no-store"


def test_a_body_of_undeclared_length_is_stopped_at_the_limit(client, worker_headers):
    for path, more in ((LOGIN, {}), ("/api/v1/worker/reconcile", worker_headers)):
        headers = {"Transfer-Encoding": "chunked", "Content-Type": "application/json", "X-Sandbox-Request": "1", **more}
        assert ask(path, headers, b" " * 8192)[0] == 413      # a sender that never ends


def test_a_body_at_the_limit_is_read(client):
    body = json.dumps({"email": "a@example.test", "password": "x"}).encode().ljust(settings.max_request_body)
    r = client.post(LOGIN, content=body, headers={"Content-Type": "application/json", "X-Sandbox-Request": "1"})
    assert r.status_code == 401


def test_the_largest_manifest_there_can_be_is_taken_from_a_worker(client, conn, worker_headers):
    """As many names as the platform accepts, each as long as it accepts, sent by a client that escapes them."""
    job = conn.execute(
        "INSERT INTO jobs (target_os, submitted_filename, state, owner, lease_owner, lease_expires_at)"
        " VALUES ('ubuntu', 'x.bin', 'cleaning', %s, %s, now() + interval '1 hour') RETURNING id",
        (owner_id(conn), TEST_WORKER_ID)).fetchone()[0]
    names = [f"{i:04d}" + "ß" * ((manifest.MAX_ARTIFACT_NAME - 4) // 2) for i in range(manifest.MAX_ARTIFACTS)]
    body = json.dumps({"manifest": {"schema_version": 1, "artifacts": [
        {"name": n, "size_bytes": 1, "sha256": "0" * 64} for n in names]}}).encode()
    assert settings.max_request_body < len(body) < settings.max_worker_body
    url, kind = f"/api/v1/worker/jobs/{job}/complete", {"Content-Type": "application/json"}
    assert client.post(url, content=body, headers={"Authorization": "Bearer guessed", **kind}).status_code == 401
    r = client.post(url, content=body, headers={**worker_headers, **kind})
    assert r.status_code == 204, r.text[:300]
    r = client.post(url, content=b" " * (settings.max_worker_body + 1), headers={**worker_headers, **kind})
    assert r.status_code == 413


# --- against a real server ------------------------------------------------------------------------------------------

def rss_mib(server) -> int:
    with open(f"/proc/{server.process.pid}/status") as f:
        return next(int(line.split()[1]) for line in f if line.startswith("VmHWM")) >> 10


def test_a_stranger_does_not_choose_how_much_memory_the_service_uses(certificate, world):
    size = 200 << 20

    def endless():
        for _ in range(size >> 16):
            yield b" " * 65536
    with running(certificate) as server:
        before = rss_mib(server)
        for content in (b" " * size, endless()):        # with a declared length, and chunked
            answer = server.ask("POST", LOGIN, timeout=20, content=content,
                                headers={"X-Sandbox-Request": "1", "Content-Type": "application/json"})
            # A client still sending may see the connection go before it reads the answer
            assert answer in (413, "WriteError", "ReadError", "RemoteProtocolError"), answer
        assert rss_mib(server) - before < 40
        assert server.ask("GET", "/healthz") == 200


@pytest.mark.parametrize("size, taken", [(65536, True), (2 << 20, False)])
def test_a_console_frame_has_a_size(certificate, world, size, taken):
    """16 MiB if nobody says otherwise. sandboxd sends 64 KiB at most (vnc.CHUNK), and a viewer keys and clicks."""
    from websockets.exceptions import ConnectionClosed
    from websockets.sync.client import connect
    with (running(certificate, CONSOLE_ENABLED="1", CONSOLE_PAIR_TIMEOUT="20") as server,
          connect(f"wss://127.0.0.1:{server.port}/api/v1/jobs/{world[0][B]}/console", ssl=server.context,
                  origin=f"https://127.0.0.1:{server.port}", additional_headers={"Cookie": server.cookie(B)}) as ws):
        ws.send(b"\0" * size)
        with pytest.raises(TimeoutError if taken else ConnectionClosed) as end:     # taken: it waits for the worker's end
            ws.recv(timeout=2)
        assert taken or end.value.rcvd.code == 1009


def test_the_login_still_works_over_the_real_listener(certificate, world):
    with running(certificate) as server:
        r = httpx.post(f"https://127.0.0.1:{server.port}{LOGIN}", verify=server.context, timeout=20,
                       headers={"X-Sandbox-Request": "1"}, json={"email": B, "password": PASSWORD})
        assert r.status_code == 204
