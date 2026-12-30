"""The browser's front door, `automation/web-front.conf`, in a real nginx before the real API and the store's own front.

The submit page uploads straight to the object store, and a browser allows that on the page's own origin only. The API
and the store are two ports, so two origins; what makes them one is this file, or a Cloudflare tunnel with the same
rules. Without either the upload is blocked, which is how a platform without Cloudflare failed until 2026-12-27.

Needs an nginx (`NGINX_BIN`, or on PATH). A skipped run leaves the front UNVERIFIED.
"""

from __future__ import annotations

import http.client
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from conftest import S3_BUCKET
from test_server_limits import A, B, certificate, dial, running, world  # noqa: F401

from sandbox_platform import objects, upload_ticket

ROOT = Path(__file__).resolve().parents[2]
NGINX = os.environ.get("NGINX_BIN") or shutil.which("nginx") or shutil.which("nginx", path="/usr/sbin")
pytestmark = pytest.mark.skipif(NGINX is None, reason="no nginx (NGINX_BIN): the web front is UNVERIFIED")

LIMIT = 3
#: The setting that goes with the front, from the file the deployment gets it from.
HEADER = re.search(r"^TRUSTED_CLIENT_IP_HEADER=(.*)$", (ROOT / "automation/api.env.example").read_text(), re.M)[1]


def _http2() -> bool:
    """`http2 on;` is nginx 1.25.1's. The deployment has 1.26; an older one here still tests the rest."""
    version = subprocess.run([NGINX, "-v"], capture_output=True, text=True).stderr
    return tuple(map(int, re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", version).groups())) >= (1, 25, 1)


def _free_ports(n: int) -> list[int]:
    held = [socket.socket() for _ in range(n)]
    for s in held:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


def _replace(text: str, *pairs: tuple[str, str]) -> str:
    """Each of them must be there, or the test would run a file that is no longer the deployed one."""
    for old, new in pairs:
        assert old in text, old
        text = text.replace(old, new)
    return text


class Front:
    def __init__(self, where: Path, certificate: Path, garage: str | None = None, **env):
        self.plain, self.port, self.store = _free_ports(3)
        self.origin, self.where = f"https://localhost:{self.port}", where
        self.garage = garage or urlsplit(os.environ["S3_INTERNAL_ENDPOINT"]).netloc
        self.certificate, self.env = certificate, env
        self.context = ssl.create_default_context()         # the certificate has no name a client would take
        self.context.check_hostname, self.context.verify_mode = False, ssl.CERT_NONE

    def _render(self, api: int) -> None:
        pair = {"crt": str(self.certificate / "t.crt"), "key": str(self.certificate / "t.pem")}
        web = _replace((ROOT / "automation/web-front.conf").read_text(),
                       ("https://@VMIP@:8000", f"https://127.0.0.1:{api}"), ("@VMIP@:443", f"127.0.0.1:{self.port}"),
                       ("@VMIP@:80", f"127.0.0.1:{self.plain}"), ("127.0.0.1:9000", f"127.0.0.1:{self.store}"),
                       ("@SANDBOX_WEB@", "localhost"), ("/etc/nginx/tls/web.crt", pair["crt"]),
                       ("/etc/nginx/tls/web.key", pair["key"]), ("/etc/sandbox_platform/tls/ca.crt", pair["crt"]),
                       ("/var/log/nginx", str(self.where)))
        assert "@" not in re.sub(r"#.*", "", web)
        if not _http2():
            web = web.replace("http2 on;", "")
        store = _replace((ROOT / "platform/garage/objects.conf").read_text(),
                         ("listen 192.168.1.10:9000 ssl;", ""), ("127.0.0.1:9000", f"127.0.0.1:{self.store}"),
                         ("127.0.0.1:3900", self.garage), ("/etc/nginx/upload-ticket.conf", f"{self.where}/upload-ticket.conf"),
                         ("/etc/nginx/tls/objects.crt", pair["crt"]), ("/etc/nginx/tls/objects.key", pair["key"]),
                         ("/var/log/nginx", str(self.where)))
        (self.where / "conf.d").mkdir()
        (self.where / "conf.d/web-front.conf").write_text(web)
        (self.where / "conf.d/objects.conf").write_text(store)
        (self.where / "upload-ticket.conf").write_text(upload_ticket.nginx(os.environ["S3_SECRET_KEY"]))
        temp = "".join(f"{kind}_temp_path {self.where}/{kind};\n"
                       for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
        (self.where / "nginx.conf").write_text(
            ("user root;\n" if os.geteuid() == 0 else "")
            + f"daemon off;\npid {self.where}/pid;\nerror_log {self.where}/error.log;\nevents {{}}\n"
              f"http {{\naccess_log off;\n{temp}include {self.where}/conf.d/*.conf;\n}}\n")

    @contextmanager
    def running(self, api: bool = True):
        """nginx, and the API behind it unless what is asked is nginx's own to answer."""
        env = {"S3_PUBLIC_ENDPOINT": self.origin, "TRUSTED_CLIENT_IP_HEADER": HEADER, "CONSOLE_ENABLED": "1", **self.env}
        with running(self.certificate, **env) if api else nullcontext() as self.api:
            self._render(self.api.port if api else _free_ports(1)[0])
            nginx = subprocess.Popen([NGINX, "-e", self.where / "error.log", "-c", self.where / "nginx.conf"],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                for _ in range(100):
                    if nginx.poll() is not None:
                        pytest.fail(f"nginx did not start: {nginx.stdout.read().decode()}")
                    try:
                        socket.create_connection(("127.0.0.1", self.port), 1).close()
                        break
                    except OSError:
                        time.sleep(0.05)
                yield self
            finally:
                nginx.terminate()
                nginx.wait(10)

    def ask(self, method: str, path: str, **kw) -> httpx.Response:
        return httpx.request(method, self.origin + path, verify=self.context, timeout=20, **kw)

    def raw(self, method: str, path: str) -> tuple[int, str]:
        """The path as it is spelled here: httpx would tidy it."""
        c = http.client.HTTPSConnection("localhost", self.port, context=self.api.context, timeout=20)
        c.request(method, path)
        r = c.getresponse()
        return r.status, r.read().decode(errors="replace")


@pytest.fixture(scope="module")
def front(tmp_path_factory, certificate):  # noqa: F811
    with Front(tmp_path_factory.mktemp("front"), certificate).running() as f:
        yield f


@pytest.fixture
def analysis_host(world, front):  # noqa: F811
    """One that takes Ubuntu jobs; registered at the API itself, as Dom0 does."""
    assert front.api.ask("POST", "/api/v1/worker/register", headers=world[1], json={
        "total_mib": 12082, "total_vlans": 8, "total_slots": 2,
        "pipelines": [{"os": "ubuntu", "required_mib": 2198}]}) in (200, 204)


# --- one origin -----------------------------------------------------------------------------------------------------

def test_a_sample_is_reserved_uploaded_and_admitted_on_one_origin(front, analysis_host):
    mine = {"Cookie": front.api.cookie(A), "X-Sandbox-Request": "1"}
    sample = b"\x7fELF" + os.urandom(3 << 20)       # past every buffer on the way
    made = front.ask("POST", "/api/v1/jobs", headers=mine, json={
        "target_os": "ubuntu", "filename": "front.bin", "size_bytes": len(sample), "plugins": ["procmon"], "timeout": 60})
    assert made.status_code == 201, made.text
    made = made.json()
    assert made["upload_url"].partition("?")[0] == f"{front.origin}/{S3_BUCKET}"
    up = httpx.post(made["upload_url"], data=made["upload_fields"], files={"file": ("front.bin", sample)},
                    verify=front.api.context, timeout=30)
    assert up.status_code in (200, 204), up.text
    job = front.ask("POST", f"/api/v1/jobs/{made['job_id']}/uploaded", headers=mine).json()
    assert (job["state"], job["size_bytes"]) == ("queued", len(sample)), job


def test_a_browser_submits_without_leaving_the_pages_origin(front, analysis_host, request):
    pytest.importorskip("pytest_playwright", reason="no playwright: the upload from a browser is UNVERIFIED")
    context = request.getfixturevalue("browser").new_context(ignore_https_errors=True)
    name, value = front.api.cookie(A).split("=", 1)
    context.add_cookies([{"name": name, "value": value, "url": front.origin}])
    page, asked = context.new_page(), []
    page.on("request", lambda r: asked.append((r.method, "{0.scheme}://{0.netloc}".format(urlsplit(r.url)), urlsplit(r.url).path)))
    page.goto(f"{front.origin}/ui/submit")
    page.set_input_files("input[type=file]", {"name": "front.bin", "mimeType": "application/octet-stream",
                                              "buffer": b"\x7fELF" + b"\x00" * 60})
    page.get_by_role("button", name="Submit").click()
    page.wait_for_url("**/ui/jobs/**", timeout=20000)
    assert page.locator(".state").first.inner_text() == "queued"
    assert ("POST", front.origin, f"/{S3_BUCKET}") in asked
    assert {origin for _, origin, _ in asked} == {front.origin}
    context.close()


def test_every_other_way_in_leads_to_the_one_name(front):
    assert httpx.get(f"http://127.0.0.1:{front.plain}/ui/jobs?os=ubuntu").headers["location"] == "https://localhost/ui/jobs?os=ubuntu"
    by_address = httpx.get(f"https://127.0.0.1:{front.port}/ui/submit", verify=front.api.context)
    assert (by_address.status_code, by_address.headers["location"]) == (302, "https://localhost/ui/submit")


def test_more_than_six_job_pages_can_be_open(front):
    """An event stream each, and HTTP/1.1 is six connections to an origin in a browser."""
    if not _http2():
        pytest.skip("this nginx is older than `http2 on;`")
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.set_alpn_protocols(["h2", "http/1.1"])
    with context.wrap_socket(socket.create_connection(("127.0.0.1", front.port)), server_hostname="localhost") as s:
        assert s.selected_alpn_protocol() == "h2"


# --- what stays shut --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/v1/worker", "/api/v1/worker/claim", "/api/v1/%77orker/claim", "//api/v1/worker/claim",
                                  "/api/v1/worker%2Fclaim", "/api/v1/jobs/../worker/claim", "/api/v1/./worker/claim"])
def test_the_worker_channel_is_not_reachable_through_it(front, path):
    status, body = front.raw("POST", path)
    assert (status, "nginx" in body) == (404, True), body
    assert front.api.ask("POST", "/api/v1/worker/claim") == 401      # it is there, for the LAN


@pytest.mark.parametrize("method, path", [
    ("GET", f"/{S3_BUCKET}"), ("GET", f"/{S3_BUCKET}/"), ("GET", f"/{S3_BUCKET}?list-type=2"), ("POST", f"/{S3_BUCKET}?delete"),
    ("DELETE", f"/{S3_BUCKET}/x"), ("PUT", f"/{S3_BUCKET}/x"), ("POST", f"/{S3_BUCKET}/x?uploads")])
def test_the_stores_front_refuses_the_same_through_it(front, method, path):
    status, body = front.raw(method, path)
    assert (status, "nginx" in body, "<Code>" in body) == (403, True, False), body


def test_only_the_bucket_goes_to_the_store(front):
    assert front.ask("GET", f"/{S3_BUCKET}x").json() == {"detail": "Not Found"}      # the API's own 404


# --- the upload's ticket -----------------------------------------------------------------------------------------------

JOB = uuid.UUID("0193f2c1-7a5e-4c1d-9b1e-3f6a2d9c8b70")


def ticket(job=JOB, seconds=300, secret=None) -> str:
    return upload_ticket.query(secret or os.environ["S3_SECRET_KEY"], job, int(time.time()) + seconds)


@pytest.fixture(scope="module")
def recorded(tmp_path_factory, certificate):  # noqa: F811
    """The fronts before a store that takes anything and writes down what reached it, and no API: none is asked."""
    class Store(BaseHTTPRequestHandler):
        protocol_version, reached = "HTTP/1.1", []

        def answer(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.reached.append((self.requestline, len(body)))
            self.send_response(204)
            self.end_headers()
        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = answer

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Store)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with Front(tmp_path_factory.mktemp("recorded"), certificate, f"127.0.0.1:{server.server_port}").running(api=False) as f:
        f.reached = Store.reached
        yield f
    server.shutdown()


@pytest.fixture(params=["port", "store"], ids=["the page's origin", "the store's own port"])
def door(request, recorded):
    """`door(method, query, ...)` is the status and what of it reached the store."""
    def knock(method, query, **kw):
        before = len(recorded.reached)
        r = httpx.request(method, f"https://localhost:{getattr(recorded, request.param)}/{S3_BUCKET}{query}",
                          verify=recorded.context, timeout=20, **kw)
        return r.status_code, recorded.reached[before:]
    return knock


#: What Garage ends on has 30,000 of them. Nobody signed this one either, and it is enough to see where it goes
FORM = {"files": {f"f{i}": (None, "x") for i in range(200)}}


def test_a_form_without_a_ticket_never_reaches_the_store(door):
    """The store reads a form before it checks who signed it, and one of 1.7 MB made of tiny fields ends it."""
    assert door("POST", "", **FORM) == (403, [])


@pytest.mark.parametrize("query", [
    lambda: ticket(seconds=-1),
    lambda: ticket(secret="another secret"),
    lambda: ticket().replace(str(JOB), str(uuid.UUID(int=JOB.int + 1))),
    lambda: re.sub(r"until=(\d+)", lambda m: f"until={int(m[1]) + 9000}", ticket()),
    lambda: ticket()[:-1],
    lambda: ticket().partition("&ticket=")[0],
    lambda: ticket().upper(),
    lambda: f"ticket=&until=&job={JOB}",
], ids=["over", "another key", "another job", "made longer", "cut", "unsigned", "upper case", "empty"])
def test_a_ticket_that_is_wrong_or_over_is_none(door, query):
    assert door("POST", f"?{query()}", **FORM) == (403, [])
    assert door("OPTIONS", f"?{query()}") == (403, [])


def test_a_ticket_opens_the_store_and_is_not_seen_there(door):
    status, reached = door("POST", f"?{ticket()}", **FORM)
    assert (status, [line for line, _ in reached]) == (204, [f"POST /{S3_BUCKET} HTTP/1.1"])
    assert reached[0][1] > 200 * 50          # the form, whole
    # The browser asks first, at the same URL, when the page is on another origin
    assert door("OPTIONS", f"?{ticket()}") == (204, [(f"OPTIONS /{S3_BUCKET} HTTP/1.1", 0)])


@pytest.mark.parametrize("more", ["delete", "delete=", "%64elete=", "%64%65%6C%65%74%65", "uploads", "x=1", "job=1", ""])
def test_nothing_else_comes_in_with_a_ticket(door, more):
    """Garage decodes a parameter's name and nginx does not, so no other is let past, whatever it is called."""
    for query in (f"?{ticket()}&{more}", f"?{more}&{ticket()}"):
        assert door("POST", query, **FORM) == (403, []), query


@pytest.mark.parametrize("method", ["GET", "HEAD", "PUT", "DELETE"])
def test_a_ticket_is_for_a_form_only(door, method):
    assert door(method, f"?{ticket()}") == (403, [])


def test_every_upload_the_platform_gives_out_has_a_ticket_that_ends_with_its_policy(recorded):
    """Both audiences, against nginx itself: what one side makes the other has to take."""
    for given, seconds in ((objects.presigned_upload(JOB, "a.bin", 10, ""), objects.settings.upload_ttl),
                           (objects.presigned_artifact_upload("results/x/a", 10, 60, job_id=JOB), 60)):
        url = urlsplit(given.url)
        assert abs(int(re.search(r"&until=(\d+)&", url.query)[1]) - time.time() - seconds) < 5
        assert httpx.post(f"https://localhost:{recorded.store}{url.path}?{url.query}", verify=recorded.context,
                          data=given.fields, files={"file": b"x"}).status_code == 204


@pytest.mark.parametrize("path", [f"/{S3_BUCKET}", f"/%{ord(S3_BUCKET[0]):x}{S3_BUCKET[1:]}", f"/x/../{S3_BUCKET}"])
def test_the_log_says_whose_form_it_was_and_not_the_ticket(recorded, path):
    """However the path is spelled: it is the bucket root to nginx, and so to the store."""
    job = uuid.uuid4()
    c = http.client.HTTPSConnection("localhost", recorded.store, context=recorded.context, timeout=20)
    c.request("POST", f"{path}?{ticket(job)}", b"x")
    assert c.getresponse().status == 204
    text = _logged(recorded.where / "objects.log", f" {job}\n")
    assert f" 204 POST {path} " in text.splitlines()[-1]
    assert "ticket=" not in text


def test_the_log_of_the_pages_names_an_uploads_job_too_and_nothing_for_the_rest(recorded):
    job = uuid.uuid4()
    recorded.ask("POST", f"/{S3_BUCKET}?{ticket(job)}", **FORM)
    recorded.ask("GET", "/healthz?job=1")
    lines = _logged(recorded.where / "web.log", "/healthz").splitlines()
    assert lines[-2].endswith(f" {job}") and lines[-1].endswith(" -")


def _logged(log: Path, until: str) -> str:
    """nginx writes a line after it has answered."""
    for _ in range(100):
        if until in (text := log.read_text()):
            return text
        time.sleep(0.05)
    pytest.fail(f"{until!r} is not in {log.name}: {text[-500:]}")


# --- how much of it one address can have -----------------------------------------------------------------------------

@contextmanager
def held(front, n, source, start, port=None):
    """`n` connections from `source` that have sent `start`, part of a request, and go on being open."""
    def one():
        plain = socket.create_connection(("127.0.0.1", port or front.port), 10, source_address=(source, 0))
        s = front.api.context.wrap_socket(plain, server_hostname="localhost")
        s.sendall(start)
        return s
    sockets = []
    try:
        for _ in range(n):
            sockets.append(one())
        time.sleep(0.5)
        yield sockets
    finally:
        for s in sockets:
            s.close()


def answered(s) -> int | None:
    """The status of the answer that is there already, or None while the request is under way."""
    s.settimeout(0.3)
    try:
        return int(s.recv(1000).split()[1])
    except TimeoutError:
        return None


UPLOAD = (f"POST /{S3_BUCKET}?{ticket(seconds=3600)} HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=x\r\n"
          "Content-Length: 100000\r\n\r\n--x\r\n").encode()


def test_one_client_holds_a_few_uploads_open_and_nobody_elses_are_refused(front):
    """A slow body has no end, and the store reads it before it can check a signature: some hundreds were all of nginx."""
    with held(front, 11, "127.0.0.1", UPLOAD) as mine, held(front, 2, "127.0.0.2", UPLOAD) as others:
        assert sorted(answered(s) or 0 for s in mine) == [0] * 8 + [429] * 3
        assert [answered(s) for s in others] == [None] * 2
        # A name for itself in the header gives nobody more
        forged = UPLOAD.replace(b"\r\n\r\n", f"\r\n{HEADER}: 198.51.100.7\r\n\r\n".encode(), 1)
        with held(front, 1, "127.0.0.1", forged) as again:
            assert answered(again[0]) == 429
        # Dom0 comes to the store's own port, and has none of these limits in its way
        with held(front, 12, "127.0.0.3", UPLOAD, port=front.store) as dom0:
            assert [answered(s) for s in dom0] == [None] * 12
        assert front.ask("GET", "/ui/submit", follow_redirects=False).status_code < 400


def test_one_address_has_a_limit_on_everything_it_holds_open(front):
    start = b"POST /ui/submit HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nx"
    with held(front, 256, "127.0.0.2", start) as mine:
        assert [s for s in mine[::50] if answered(s)] == []
        with held(front, 1, "127.0.0.2", start) as more:
            assert answered(more[0]) == 429
        assert front.ask("GET", "/ui/submit", follow_redirects=False).status_code < 400


@pytest.mark.parametrize("which, setting", [("port", "max_sample_bytes"), ("store", "max_artifact_bytes")])
def test_a_body_larger_than_anything_that_is_stored_is_refused_and_the_largest_is_not(front, which, setting):
    from sandbox_platform.config import settings
    largest = getattr(settings, setting) + 65536        # and the form around it
    for size, status in ((largest, None), (largest + (2 << 20), 413)):
        start = UPLOAD.replace(b"Content-Length: 100000", f"Content-Length: {size}".encode())
        with held(front, 1, "127.0.0.4", start, port=getattr(front, which)) as one:
            assert answered(one[0]) == status, size


# --- who is asking ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("believed", ["192.0.2.1", "127.0.0.1"], ids=["as deployed", "uvicorn believes loopback"])
def test_each_client_has_login_attempts_of_its_own_and_cannot_name_another(tmp_path, certificate, world, believed):  # noqa: F811
    with Front(tmp_path, certificate, ATTEMPTS_PER_WINDOW=str(LIMIT), FORWARDED_ALLOW_IPS=believed).running() as front:
        def ask(source, i):
            with httpx.Client(transport=httpx.HTTPTransport(verify=front.api.context, local_address=source), timeout=20) as c:
                forged = f"198.51.100.{i}"
                return c.post(f"{front.origin}/api/v1/auth/login", json={"email": f"{uuid.uuid4().hex}@example.test", "password": "x"},
                              headers={"X-Sandbox-Request": "1", HEADER: forged, "X-Forwarded-For": forged}).status_code
        assert [ask("127.0.0.1", i) for i in range(LIMIT + 2)] == [401] * LIMIT + [429] * 2
        assert ask("127.0.0.2", 0) == 401


# --- what is not one request and one answer ---------------------------------------------------------------------------

def test_an_event_stream_is_not_held_back(front, world):  # noqa: F811
    with httpx.stream("GET", f"{front.origin}/api/v1/jobs/{world[0][B]}/events", headers={"Cookie": front.api.cookie(B)},
                      verify=front.api.context, timeout=5) as r:
        assert '"executing"' in next(r.iter_lines())        # the job goes on, and so does the stream


def test_a_console_opens_and_carries_bytes_both_ways(front, world):  # noqa: F811
    jobs, worker = world
    here = {"ssl": front.api.context}
    console, mine = f"/api/v1/jobs/{jobs[B]}/console", {"Cookie": front.api.cookie(B)}
    with dial(f"wss://127.0.0.1:{front.api.port}/api/v1/worker/jobs/{jobs[B]}/console", additional_headers=worker, **here) as dom0:
        assert front.ask("GET", console, headers={
            **mine, "Origin": "https://elsewhere.example", "Connection": "Upgrade", "Upgrade": "websocket",
            "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}).status_code == 403
        with dial(f"wss://localhost:{front.port}{console}", additional_headers=mine, origin=front.origin, **here) as viewer:
            assert isinstance(dom0.recv(10), str)       # somebody is watching
            dom0.send(b"RFB 003.008\n")
            assert viewer.recv(10) == b"RFB 003.008\n"
            viewer.send(b"\x00\xff")
            assert dom0.recv(10) == b"\x00\xff"
