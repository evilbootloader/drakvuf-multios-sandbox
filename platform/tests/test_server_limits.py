"""What one caller can hold open, against a real uvicorn started with the options of the deployed unit.

TestClient speaks ASGI directly, so none of this exists in-process: descriptors, the TLS handshake, a request that never
finishes. The options and the descriptor limit are read from the unit in the Makefile, so the unit cannot lose them
without this file noticing. Finding 24 of 2026-12-24.
"""

from __future__ import annotations

import datetime
import os
import re
import resource
import shlex
import socket
import ssl
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
from conftest import DSN, TEST_WORKER_ID, credentialed_identity_id

from sandbox_platform import credentials

PLATFORM_DIR = Path(__file__).resolve().parent.parent
KEY = "limits-test-signing-key-of-enough-length"
PASSWORD = "correct horse battery staple"
A, B = "limits-a@example.test", "limits-b@example.test"
FLOOD = 1100        # over the 1024 descriptors a unit without LimitNOFILE gets


def unit() -> tuple[list[str], int]:
    """uvicorn's options in the sandbox-api unit, without address and certificates, and its descriptor limit."""
    text = (PLATFORM_DIR.parent / "Makefile").read_text()
    lines = text[text.index("Description=DRAKVUF sandbox platform API"):text.index("/etc/systemd/system/sandbox-api.service")]
    lines = [re.sub(r'^\t"|" \\$', "", line) for line in lines.splitlines()]
    start = next(i for i, line in enumerate(lines) if line.startswith("ExecStart="))
    command = []
    for line in lines[start:]:
        command += shlex.split(line.rstrip("\\"))
        if not line.endswith("\\"):
            break
    options, i = [], command.index("sandbox_platform.app:app") + 1
    while i < len(command):
        if command[i] not in ("--host", "--port") and not command[i].startswith("--ssl-"):
            options += command[i:i + 2]
        i += 2
    limit = next((int(line.split("=")[1]) for line in lines if line.startswith("LimitNOFILE=")), 1024)
    return options, limit


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    where = tmp_path_factory.mktemp("limits")
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
            .sign(key, hashes.SHA256()))
    (where / "t.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (where / "t.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    return where


class Server:
    def __init__(self, certificate, **env):
        options, limit = unit()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
        self.log = open(certificate / f"server-{self.port}.log", "w+")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "sandbox_platform.app:app", *options, "--host", "127.0.0.1", "--port",
             str(self.port), "--ssl-certfile", certificate / "t.crt", "--ssl-keyfile", certificate / "t.pem",
             "--log-level", "warning"],
            cwd=PLATFORM_DIR, stdout=self.log, stderr=self.log,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard)),
            env={**os.environ, "DATABASE_URL": DSN, "JWT_SIGNING_KEY": KEY, "JWT_ISSUER": "limits", "JWT_AUDIENCE": "limits",
                 "MAINTENANCE_INTERVAL": "0", "ATTEMPTS_PER_WINDOW": "1000", **env})
        self.context = ssl.create_default_context()
        self.context.check_hostname, self.context.verify_mode = False, ssl.CERT_NONE
        for _ in range(150):
            if self.ask("GET", "/healthz", timeout=1) == 200:
                return
            time.sleep(0.1)
        self.stop()
        pytest.fail(f"the server never became ready: {self.output()}")

    def ask(self, method, path, timeout=5.0, **kw):
        """The status of one request on a connection of its own, or the name of what went wrong."""
        try:
            return httpx.request(method, f"https://127.0.0.1:{self.port}{path}", verify=self.context, timeout=timeout, **kw).status_code
        except httpx.HTTPError as exc:
            return type(exc).__name__

    def connect(self, request: bytes | None = None, receive_buffer: int | None = None):
        """A TCP connection that says nothing, or a TLS one that has sent `request`."""
        s = socket.socket()
        if receive_buffer:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
        s.settimeout(3)
        s.connect(("127.0.0.1", self.port))
        if request is None:
            return s
        s = self.context.wrap_socket(s)
        s.sendall(request)
        return s

    def cookie(self, email) -> str:
        r = httpx.post(f"https://127.0.0.1:{self.port}/api/v1/auth/login", verify=self.context, timeout=20,
                       headers={"X-Sandbox-Request": "1"}, json={"email": email, "password": PASSWORD})
        assert r.status_code == 204, r.text
        return f"sandbox_access={r.cookies['sandbox_access']}"

    def connections(self) -> int:
        """Those it has accepted and not closed. Its descriptors say less: the files it is sending are among them."""
        rows = [line.split() for line in Path(f"/proc/{self.process.pid}/net/tcp").read_text().splitlines()[1:]]
        # The local address, the state (0A: it listens), and the inode, 0 where no process has the socket
        return sum(row[1].endswith(f":{self.port:04X}") and row[3] != "0A" and row[9] != "0" for row in rows)

    def output(self) -> str:
        self.log.seek(0)
        return self.log.read()[-3000:]

    def stop(self):
        self.process.terminate()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


@contextmanager
def running(certificate, **env):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, hard), hard))      # this side holds the other ends
    server = Server(certificate, **env)
    try:
        yield server
    finally:
        server.stop()
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def dial(url, **kw):
    """`websockets.sync.client.connect`, again where no answer came.

    That client reads in one thread and writes in another, on one TLS connection. In 5 of 600 connections its request never
    came to the server, in none of 4,200 of a client with one thread (2026-12-29). An answer, a refusal too, is the first one's.
    """
    from websockets.sync.client import connect
    for left in (2, 1, 0):
        try:
            return connect(url, **{"open_timeout": 5, **kw})
        except TimeoutError:
            if not left:
                raise


@pytest.fixture
def world(conn, worker_headers):
    """Two accounts, a job of A's nobody uploaded, and a running job of B's with its worker's heartbeat."""
    hashed = credentials.hash_password(PASSWORD)
    jobs = {}
    for who, state, lease in ((A, "received", None), (B, "executing", TEST_WORKER_ID)):
        with conn.cursor() as cur:
            owner = credentialed_identity_id(cur, who)
        conn.execute("INSERT INTO tenant_credentials (owner, hashed_password) VALUES (%s, %s)"
                     " ON CONFLICT (owner) DO UPDATE SET hashed_password = EXCLUDED.hashed_password, failed_attempts = 0,"
                     " locked_until = NULL, totp_confirmed_at = NULL", (owner, hashed))
        jobs[who] = conn.execute(
            "INSERT INTO jobs (target_os, submitted_filename, state, owner, timeout, disable_sysret, lease_owner,"
            " lease_expires_at) VALUES ('ubuntu', 'x.bin', %s, %s, 180, true, %s, now() + interval '1 hour') RETURNING id",
            (state, owner, lease)).fetchone()[0]
    return jobs, worker_headers


def others(server, world) -> dict:
    """What everybody else gets meanwhile, each on a new connection."""
    jobs, worker = world
    login = {"headers": {"X-Sandbox-Request": "1"}, "json": {"email": B, "password": PASSWORD}}
    return {"heartbeat": server.ask("POST", f"/api/v1/worker/jobs/{jobs[B]}/heartbeat", headers=worker),
            "login": server.ask("POST", "/api/v1/auth/login", **login), "healthz": server.ask("GET", "/healthz")}


FINE = {"heartbeat": 200, "login": 204, "healthz": 200}


def events_request(server, job, cookie) -> bytes:
    return (f"GET /api/v1/jobs/{job}/events HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\nCookie: {cookie}\r\n"
            "Accept: text/event-stream\r\n\r\n").encode()


def test_one_tenants_event_streams_leave_the_server_to_everybody_else(certificate, world):
    with running(certificate) as server:
        assert others(server, world) == FINE
        request, held, answers = events_request(server, world[0][A], server.cookie(A)), [], {}
        try:
            for _ in range(FLOOD):
                try:
                    s = server.connect(request)
                    answer = s.recv(64).split(b"\r\n")[0].decode()
                except OSError as exc:
                    s, answer = None, type(exc).__name__
                answers[answer] = answers.get(answer, 0) + 1
                if s is not None and " 200 " in answer:
                    held.append(s)
                elif s is not None:
                    s.close()
                if "TimeoutError" in answers:
                    break
            assert others(server, world) == FINE, answers
            assert answers == {"HTTP/1.1 200 OK": 32, "HTTP/1.1 429 Too Many Requests": FLOOD - 32}
            # Everybody's together: another tenant is not refused because of A's
            other = server.connect(events_request(server, world[0][B], server.cookie(B)))
            assert b" 200 " in other.recv(64)
            other.close()
        finally:
            for s in held:
                s.close()
        # The slots come back with the connections
        for _ in range(50):
            s = server.connect(request)
            again = s.recv(64)
            s.close()
            if b" 200 " in again:
                break
            time.sleep(0.1)
        assert b" 200 " in again


HALF = (b"POST /api/v1/auth/login HTTP/1.1\r\nHost: x\r\nX-Sandbox-Request: 1\r\nContent-Type: application/json\r\n"
        b"Content-Length: 100\r\n\r\n{")


@pytest.mark.parametrize("request_", [None, b"GET /healthz HTTP/1.1\r\n", HALF],
                         ids=["no handshake", "half a header", "half a body"])
def test_silent_connections_do_not_keep_anybody_out(certificate, world, request_):
    """A client without an account opens more connections than the server takes, and says nothing on them."""
    with running(certificate) as server:
        assert others(server, world) == FINE
        held = []
        try:
            for _ in range(FLOOD):
                try:
                    held.append(server.connect(request_))
                except OSError:
                    break       # the server takes no more: what the others get is the question
            assert others(server, world) == FINE
            assert "Too many open files" not in server.output()
        finally:
            for s in held:
                s.close()
        assert others(server, world) == FINE


def closed_within(s, seconds) -> float | None:
    """Seconds until the server closed this connection, or None if it did not."""
    start = time.monotonic()
    s.settimeout(seconds)
    try:
        while s.recv(65536):
            pass
    except TimeoutError:
        return None
    except OSError:
        pass
    return time.monotonic() - start


def test_a_client_that_keeps_the_server_waiting_is_closed_and_one_that_waits_for_it_is_not(certificate, world):
    jobs, worker = world
    with running(certificate, TLS_HANDSHAKE_TIMEOUT="1", REQUEST_TIMEOUT="1", CLAIM_POLL_SECONDS="3",
                 CLAIM_POLL_INTERVAL="0.2") as server:
        for what, request in (("no handshake", None), ("half a header", b"GET /healthz HTTP/1.1\r\n"), ("half a body", HALF)):
            took = closed_within(server.connect(request), 6)
            assert took is not None and 0.5 < took < 4, (what, took)
        stream = server.connect(events_request(server, jobs[A], server.cookie(A)))
        start = time.monotonic()
        assert server.ask("POST", "/api/v1/worker/claim", timeout=10, headers=worker,
                          json={"free_mib": 1, "free_vlans": 1, "free_slots": 1}) == 200
        assert time.monotonic() - start > 2.5       # Dom0's long poll outlasts the request limit
        assert closed_within(stream, 1) is None     # and so does an event stream
        stream.close()


def within(seconds, condition) -> bool:
    """Whether it came true in that time."""
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(0.05)
    return True


def test_a_client_that_does_not_read_its_answer_is_closed(certificate, world):
    """The write limit closes it, and not before its time. The request limit is far behind what is waited here."""
    big = b"GET /ui/static/novnc/core/rfb.js HTTP/1.1\r\nHost: x\r\n\r\n" * 40
    with running(certificate, WRITE_TIMEOUT="3", REQUEST_TIMEOUT="600") as server:
        # The question whether it is ready had a connection too, which the server closes a moment after the answer
        assert within(10, lambda: server.connections() == 0)
        start, held = time.monotonic(), []
        try:
            for _ in range(20):
                held.append(server.connect(big, receive_buffer=4096))       # back from the handshake: it was accepted
            # On a slow machine the first one's time can be over before the last one is there: then this is true at once
            assert within(30, lambda: server.connections() < 20), "none was closed"
            assert time.monotonic() - start > 3, "one was closed before its time"
            assert within(30, lambda: server.connections() == 0), f"{server.connections()} of 20 are still open"
        finally:
            for s in held:
                s.close()


def test_a_console_socket_still_opens_through_the_listeners_protocol(certificate, world):
    """The upgrade hands the connection to another protocol; the refusal it gets is the application's own."""
    from websockets.exceptions import InvalidStatus
    with running(certificate) as server:
        with pytest.raises(InvalidStatus) as refused:
            dial(f"wss://127.0.0.1:{server.port}/api/v1/jobs/{world[0][B]}/console", ssl=server.context)
        assert refused.value.response.status_code == 403
        assert others(server, world) == FINE


# --- in process ---------------------------------------------------------------------------------------------------

def test_a_stream_that_ended_gives_its_slot_back(client, conn):
    from conftest import owner_id

    from sandbox_platform.config import settings
    job = conn.execute("INSERT INTO jobs (target_os, submitted_filename, state, owner) VALUES ('ubuntu', 'x', 'completed', %s)"
                       " RETURNING id", (owner_id(conn),)).fetchone()[0]
    for _ in range(settings.max_event_streams_per_tenant + 3):
        assert client.get(f"/api/v1/jobs/{job}/events").status_code == 200


def test_the_two_stream_limits_answer_differently(client, conn, monkeypatch):
    """429 is this account's doing; 503 is not."""
    import dataclasses

    from conftest import owner_id

    from sandbox_platform import events
    job = conn.execute("INSERT INTO jobs (target_os, submitted_filename, state, owner) VALUES ('ubuntu', 'x', 'completed', %s)"
                       " RETURNING id", (owner_id(conn),)).fetchone()[0]
    for changed, code in (({"max_event_streams_per_tenant": 0}, 429), ({"max_event_streams": 0}, 503)):
        monkeypatch.setattr(events, "settings", dataclasses.replace(events.settings, **changed))
        r = client.get(f"/api/v1/jobs/{job}/events")
        monkeypatch.undo()
        assert (r.status_code, r.headers.get("retry-after")) == (code, "15"), r.text
