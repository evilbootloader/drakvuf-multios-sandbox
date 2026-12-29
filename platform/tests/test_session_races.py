"""Ending every session, while one is being renewed or opened. Finding 32 of 2026-12-24.

Each test holds one request where the other has to overlap it, and lets it go once the other has finished or Postgres
itself says that it waits for a lock.
"""

from __future__ import annotations

import dataclasses
import io
import os
import secrets
import sys
import threading
import time

import create_user
import psycopg
import pytest
from conftest import DSN
from test_totp import PASSWORD, _login, _post, account, configured  # noqa: F401

from sandbox_platform import credentials, sessions, telegram, throttle

NEW = "another sufficiently long password"


def running(fn):
    """fn in a thread; join() gives its result or raises what it raised."""
    box = {}

    def body():
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - handed to join
            box["error"] = exc
    t = threading.Thread(target=body, daemon=True)
    t.start()

    def join():
        t.join(20)
        assert not t.is_alive()
        if "error" in box:
            raise box["error"]
        return box["value"]
    join.alive = t.is_alive
    return join


def finished_or_waiting(conn, join):
    end = time.monotonic() + 10
    while join.alive() and time.monotonic() < end:
        if conn.execute("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
                        " AND wait_event_type = 'Lock'").fetchone()[0]:
            return
        time.sleep(0.01)
    assert not join.alive(), "neither finished nor waiting for a lock"


def held(monkeypatch, module, name, when=lambda *a: True):
    """`module.name` stops after its work until the gate opens: (entered, gate)."""
    entered, gate, real = threading.Event(), threading.Event(), getattr(module, name)

    def stopped(*args, **kw):
        out = real(*args, **kw)
        if when(*args) and not entered.is_set():
            entered.set()
            assert gate.wait(20)
        return out
    monkeypatch.setattr(module, name, stopped)
    return entered, gate


def cookies(r):
    assert r.status_code == 204, r.text
    return {k: r.cookies[k] for k in ("sandbox_access", "sandbox_refresh")}


def refresh(client, token):
    return _post(client, "refresh", cookies={"sandbox_refresh": token})


def live(conn, owner) -> int:
    return conn.execute("SELECT count(*) FROM refresh_tokens WHERE owner = %s AND revoked_at IS NULL AND replaced IS NULL",
                        (owner,)).fetchone()[0]


def set_password(monkeypatch, email, *more):
    monkeypatch.setattr(sys, "argv", ["create_user.py", email, "--set-password", "--password-stdin", *more])
    monkeypatch.setattr(sys, "stdin", io.StringIO(NEW + "\n"))
    assert os.environ["DATABASE_URL"] == DSN and "sandbox_platform_test" in DSN
    return create_user.main()


def reset(client, conn, owner, password=NEW):
    linked = conn.execute("SELECT telegram_user_id FROM identities WHERE id = %s", (owner,)).fetchone()[0]
    code = telegram.mint_code(conn, owner, "password_reset", linked)
    r = _post(client, "reset/confirm", {"code": code, "password": password})
    assert r.status_code == 204, r.text


@pytest.mark.parametrize("how", ["logout", "reset", "set-password", "replay"])
def test_a_refresh_in_flight_does_not_outlive_the_end_of_every_session(client, conn, monkeypatch, account, how):
    email, owner = account
    victim, stolen = cookies(_login(client, email)), cookies(_login(client, email))["sandbox_refresh"]
    spent = stolen
    if how == "replay":     # the owner still has the spent ancestor of what the thief holds
        stolen = cookies(refresh(client, spent))["sandbox_refresh"]
    end = {"logout": lambda: _post(client, "logout", cookies=victim), "reset": lambda: reset(client, conn, owner),
           "set-password": lambda: set_password(monkeypatch, email), "replay": lambda: refresh(client, spent)}[how]
    entered, gate = held(monkeypatch, sessions, "rotate_refresh_token", lambda c, presented: presented == stolen)
    thief = running(lambda: refresh(client, stolen))
    assert entered.wait(10)
    owner_side = running(end)
    finished_or_waiting(conn, owner_side)
    gate.set()
    successor = cookies(thief())["sandbox_refresh"]
    owner_side()
    assert refresh(client, successor).status_code == 401
    assert live(conn, owner) == (0 if how != "replay" else 1)       # a replay ends its own chain, not the victim's session


@pytest.mark.parametrize("how", ["reset", "set-password"])
@pytest.mark.parametrize("module, name", [(credentials, "verify_password"), (sessions, "issue_refresh_token")],
                         ids=["before the session", "after the session"])
def test_a_login_with_the_old_password_does_not_outlive_the_new_one(client, conn, monkeypatch, account, how, module, name):
    email, owner = account
    entered, gate = held(monkeypatch, module, name)
    intruder = running(lambda: _login(client, email))
    assert entered.wait(10)
    owner_side = running((lambda: reset(client, conn, owner)) if how == "reset" else (lambda: set_password(monkeypatch, email)))
    finished_or_waiting(conn, owner_side)
    gate.set()
    r = intruder()
    owner_side()
    assert live(conn, owner) == 0
    if name == "verify_password":
        assert r.status_code == 401
    # A person who was right about the password is not counted as guessing, and the new one works
    assert conn.execute("SELECT failed_attempts FROM tenant_credentials WHERE owner = %s", (owner,)).fetchone()[0] == 0
    assert _login(client, email, NEW).status_code == 204


def test_an_enrolment_begun_with_the_old_password_is_gone_after_the_reset(client, conn, monkeypatch, account):
    email, owner = account
    session = {"sandbox_access": cookies(_login(client, email))["sandbox_access"]}
    entered, gate = held(monkeypatch, credentials, "verify_password")
    intruder = running(lambda: _post(client, "totp/enrol", {"password": PASSWORD}, cookies=session))
    assert entered.wait(10)
    owner_side = running(lambda: reset(client, conn, owner))
    finished_or_waiting(conn, owner_side)
    gate.set()
    intruder()
    owner_side()
    assert conn.execute("SELECT totp_secret FROM tenant_credentials WHERE owner = %s", (owner,)).fetchone()[0] is None


def test_the_paths_that_take_these_locks_never_wait_for_each_other(client, conn, monkeypatch, account):
    """All of them at once on one account. A cycle of locks is an error in one of the requests, which running() raises."""
    email, owner = account
    # The password stays the same throughout, so that nobody is refused for another reason
    monkeypatch.setitem(set_password.__globals__, "NEW", PASSWORD)
    monkeypatch.setattr(throttle, "settings", dataclasses.replace(throttle.settings, attempts_per_window=10**6))
    stop = time.monotonic() + 4
    done: dict[str, int] = {}

    def repeat(name, once):
        def loop():
            while time.monotonic() < stop:
                once()
                done[name] = done.get(name, 0) + 1
        return running(loop)

    def renew():
        r = _login(client, email)
        while r.status_code == 204 and time.monotonic() < stop:
            r = refresh(client, r.cookies["sandbox_refresh"])

    def renew_then_replay():
        r = _login(client, email)
        if r.status_code == 204:
            for _ in range(2):
                refresh(client, r.cookies["sandbox_refresh"])

    def cookie():
        """Of the present generation: an ended one signs nobody out, and takes no lock."""
        with psycopg.connect(DSN, autocommit=True) as c:
            return {"sandbox_access": credentials.mint_access_token(
                owner, c.execute("SELECT session_generation FROM identities WHERE id = %s", (owner,)).fetchone()[0])}

    def log_out():
        _post(client, "logout", cookies=cookie())

    def reset_it():
        with psycopg.connect(DSN, autocommit=True) as c:
            try:
                reset(client, c, owner, PASSWORD)
            except AssertionError as exc:       # the operator linked another account after the code was made
                assert "that code is not valid" in str(exc)

    def codes():
        _post(client, "totp/enrol", {"password": PASSWORD}, cookies=cookie())
    before = conn.execute("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()").fetchone()[0]
    loops = [repeat(n, f) for n, f in (("renew", renew), ("replay", renew_then_replay), ("logout", log_out),
                                       ("reset", reset_it), ("enrol", codes),
                                       ("set-password", lambda: set_password(monkeypatch, email, "--telegram-id", str(secrets.randbits(50)))))]
    for join in loops:
        join()
    time.sleep(0.6)     # the statistics are written with a delay
    after = conn.execute("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()").fetchone()[0]
    assert after == before and len(done) == 6, (after - before, done)
