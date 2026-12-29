"""Whose attempt a request is counted as, when a proxy says so (audit run 2, finding 07).

The API has one listener. cloudflared, on the same machine, forwards the Internet to it and names the client in a header;
every host on the LAN reaches it directly and can put anything into that header. It counts only from the proxy.
"""

from __future__ import annotations

import dataclasses
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient
from test_server_limits import certificate, running, world  # noqa: F401

from sandbox_platform import credentials, throttle
from sandbox_platform.app import app
from sandbox_platform.config import settings
from sandbox_platform.routers import auth as auth_router

US = "192.168.1.12"             # the DomU: the listener's address, and cloudflared's when it dials it
LAN = "192.168.1.77"
HEADER = "CF-Connecting-IP"
LIMIT = 3


def configure(monkeypatch, **router):
    monkeypatch.setattr(auth_router, "settings", dataclasses.replace(settings, **{"trusted_client_ip_header": HEADER, **router}))


@pytest.fixture(autouse=True)
def tunnel(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setattr(throttle, "settings", dataclasses.replace(settings, attempts_per_window=LIMIT))
    monkeypatch.setattr(credentials, "verify_password", lambda *_, **__: False)       # what is counted is under test, not argon2


def attempts(peer: str, *named, path="login") -> list[int]:
    """The answers to one request per entry of `named`, the header's value or None, each for another address."""
    with_peer = TestClient(app, base_url=f"https://{US}:8000", client=(peer, 40000), headers={"X-Sandbox-Request": "1"})
    answers = []
    for value in named:
        body = {"email": f"{uuid.uuid4().hex}@example.test", "password": "wrong"}
        if path == "reset/confirm":
            body = {"code": "nonsense", "password": "a sufficiently long password"}
        headers = value if isinstance(value, dict) else {HEADER: value} if value is not None else {}
        answers.append(with_peer.post(f"/api/v1/auth/{path}", json=body, headers=headers).status_code)
    return answers


def test_each_user_of_the_tunnel_has_attempts_of_their_own(client):
    """The control: what the header is for."""
    assert attempts(US, *["203.0.113.5"] * 4) == [401] * LIMIT + [429]
    assert attempts(US, "203.0.113.6") == [401]


def test_a_direct_caller_does_not_choose_whose_attempts_they_are(client):
    assert attempts(LAN, *(f"198.51.100.{i}" for i in range(8))) == [401] * LIMIT + [429] * 5
    assert attempts("192.168.1.78", "198.51.100.1") == [401]            # the next host is not limited by it


def test_leaving_the_header_out_does_not_help_either(client):
    assert attempts(LAN, *[None] * 5) == [401] * LIMIT + [429] * 2
    assert attempts(LAN, "", " , 203.0.113.9", ",") == [429] * 3


def test_a_direct_caller_cannot_use_up_somebody_elses_attempts(client):
    attempts(LAN, *["203.0.113.5"] * 5)
    assert attempts(US, "203.0.113.5") == [401]


@pytest.mark.parametrize("path, fine", [("login", 401), ("reset/request", 204), ("reset/confirm", 400)])
def test_every_route_that_counts_by_address(client, path, fine):
    assert attempts(LAN, *(f"198.51.100.{i}" for i in range(5)), path=path) == [fine] * LIMIT + [429] * 2
    assert attempts(US, "203.0.113.5", path=path) == [fine]


def test_a_request_of_the_proxy_without_the_header_is_counted(client):
    """Too coarse, never absent: one bucket for all of them."""
    assert attempts(US, *[None] * 5) == [401] * LIMIT + [429] * 2


def test_an_ipv6_client_is_its_64(client):
    """One subscriber has 2**64 addresses, and took as many buckets."""
    assert attempts(US, *(f"2001:db8:1:2::{i:x}" for i in range(1, 6))) == [401] * LIMIT + [429] * 2
    assert attempts(US, "2001:db8:1:3::1") == [401]
    assert attempts(US, *["::ffff:203.0.113.5"] * 2, *["203.0.113.5"] * 2) == [401] * LIMIT + [429]


def test_of_a_list_the_proxys_own_entry_counts(client, monkeypatch):
    """X-Forwarded-For: a proxy appends the address it saw, and what stands before that came with the request."""
    configure(monkeypatch, trusted_client_ip_header="X-Forwarded-For")
    assert attempts(US, *({"X-Forwarded-For": f"198.51.100.{i}, 203.0.113.5"} for i in range(5))) == [401] * LIMIT + [429] * 2


def test_a_proxy_on_another_machine_is_named_in_the_settings(client, monkeypatch, caplog):
    proxy = "192.168.1.20"
    assert attempts(proxy, "203.0.113.5", "203.0.113.6", "203.0.113.7", "203.0.113.8") == [401] * LIMIT + [429]
    assert "TRUSTED_PROXY_ADDRESSES" in caplog.text and proxy in caplog.text        # the log says what to set
    configure(monkeypatch, trusted_proxy_addresses=frozenset({proxy}))
    assert attempts(proxy, *(f"203.0.113.{i}" for i in range(20, 26))) == [401] * 6
    assert attempts(LAN, *(f"203.0.113.{i}" for i in range(30, 35))) == [401] * LIMIT + [429] * 2


def test_without_a_header_the_peer_is_the_caller(client, monkeypatch):
    configure(monkeypatch, trusted_client_ip_header="")
    assert attempts(LAN, *(f"198.51.100.{i}" for i in range(4))) == [401] * LIMIT + [429]
    assert attempts("192.168.1.78", None) == [401]


def test_on_a_real_socket(certificate, world):
    """The proxy is who connects from the address it connects to, as a program on the same machine does."""
    with running(certificate, TRUSTED_CLIENT_IP_HEADER=HEADER, ATTEMPTS_PER_WINDOW=str(LIMIT)) as server:
        def ask(source, i):
            with httpx.Client(transport=httpx.HTTPTransport(verify=server.context, local_address=source), timeout=20) as c:
                return c.post(f"https://127.0.0.1:{server.port}/api/v1/auth/login",
                              json={"email": f"{uuid.uuid4().hex}@example.test", "password": "x"},
                              headers={"X-Sandbox-Request": "1", HEADER: f"198.51.100.{i}"}).status_code
        assert [ask("127.0.0.1", i) for i in range(5)] == [401] * 5
        assert [ask("127.0.0.2", i) for i in range(10, 15)] == [401] * LIMIT + [429] * 2
