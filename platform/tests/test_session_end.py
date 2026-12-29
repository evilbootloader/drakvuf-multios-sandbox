"""What ends a session, and that it ends at once (audit of 2026-12-28).

An access cookie used to be good for its hour whatever happened to its session: signing out and a password reset revoked
refresh tokens only. And signing out from a page left open for longer than that hour ended nothing, and said 204.
"""

from __future__ import annotations

import re
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from test_session_races import NEW, cookies, finished_or_waiting, held, refresh, reset, running, set_password
from test_totp import CSRF, PASSWORD, _login, _post, account, configured  # noqa: F401

from sandbox_platform import auth, credentials, sessions
from sandbox_platform.app import app

SIGN_OUT = re.search(r'fetch\("(/api/v1/auth/[a-z/]+)"', (
    Path(auth.__file__).parent / "ui" / "static" / "signout.js").read_text()).group(1)


def reaches(client, session, path="/api/v1/jobs") -> bool:
    client.cookies.clear()
    r = client.get(path, cookies={"sandbox_access": session["sandbox_access"]}, follow_redirects=False)
    assert r.status_code in (200, 303, 401), r.text
    return r.status_code == 200


@pytest.fixture
def ending(client, conn, monkeypatch, account):  # noqa: F811
    """The ways to end every session of `account`; each is given one that is live."""
    email, owner = account
    return {
        "sign-out": lambda live: _post(client, "logout", cookies={"sandbox_access": live["sandbox_access"]}),
        "sign-out by the refresh cookie": lambda live: _post(
            client, "logout", cookies={"sandbox_refresh": live["sandbox_refresh"]}),
        "reset": lambda live: reset(client, conn, owner),
        "set-password": lambda live: set_password(monkeypatch, email),
    }


@pytest.mark.parametrize("how", ["sign-out", "sign-out by the refresh cookie", "reset", "set-password"])
def test_a_copied_cookie_ends_with_its_session(client, no_identity, account, ending, how):  # noqa: F811
    email, _ = account
    mine, copied = cookies(_login(client, email)), cookies(_login(client, email))
    paths = ("/api/v1/jobs", "/ui/submit", "/ui/account", "/api/v1/auth/totp/status")
    assert all(reaches(client, copied, p) for p in paths)       # the control
    ending[how](mine)
    assert [p for p in paths if reaches(client, copied, p)] == []
    # And a new sign-in works, although it is of the same second
    password = PASSWORD if how.startswith("sign-out") else NEW
    assert reaches(client, cookies(_login(client, email, password)))


def test_an_ended_cookie_cannot_change_anything_either(client, conn, no_identity, account, ending):  # noqa: F811
    email, owner = account
    copied = cookies(_login(client, email))
    ending["reset"](None)
    for path, body in (("totp/enrol", {"password": NEW}), ("totp/disable", {"password": NEW}), ("totp/recovery", {"password": NEW})):
        client.cookies.clear()
        assert _post(client, path, body, cookies={"sandbox_access": copied["sandbox_access"]}).status_code == 401, path
    assert conn.execute("SELECT totp_secret FROM tenant_credentials WHERE owner = %s", (owner,)).fetchone()[0] is None


@pytest.mark.parametrize("cookie", ["sandbox_access", "sandbox_refresh"])
def test_who_was_signed_out_cannot_sign_the_owner_out(client, no_identity, account, ending, cookie):  # noqa: F811
    email, _ = account
    evicted = cookies(_login(client, email))
    ending["reset"](None)
    mine = cookies(_login(client, email, NEW))
    client.cookies.clear()
    assert _post(client, "logout", cookies={cookie: evicted[cookie]}).status_code == 204
    assert reaches(client, mine) and refresh(client, mine["sandbox_refresh"]).status_code == 204


def test_signing_out_after_the_access_cookie_is_gone_still_ends_the_session(client, no_identity, account):  # noqa: F811
    """A page left open for more than an hour. The jar keeps to the paths and to Secure, as a browser does."""
    email, _ = account
    browser = TestClient(app, base_url="https://testserver", headers=CSRF)      # not entered: `client` runs the application
    assert browser.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).status_code == 204
    copied = browser.cookies["sandbox_refresh"]
    browser.cookies.delete("sandbox_access")        # what the browser does when its hour is over
    assert browser.post(SIGN_OUT).status_code == 204
    assert not {"sandbox_access", "sandbox_refresh"} & set(browser.cookies.keys())
    assert refresh(client, copied).status_code == 401


def test_a_session_from_before_this_goes_on(client, no_identity, account, ending):  # noqa: F811
    """The deployment signs nobody out: a token that names no generation is of the first."""
    email, _ = account
    session = cookies(_login(client, email))
    claims = credentials.decode_access_token(session["sandbox_access"])
    del claims["gen"]
    old = {"sandbox_access": jwt.encode(claims, "test-key", algorithm="HS256")}
    assert reaches(client, old)
    ending["sign-out"](session)
    assert not reaches(client, old)


def test_a_sign_in_during_a_sign_out_is_ended_whole_or_not_at_all(client, conn, no_identity, monkeypatch, account):  # noqa: F811
    email, _ = account
    live = cookies(_login(client, email))
    entered, gate = held(monkeypatch, sessions, "issue_refresh_token")
    late = running(lambda: _login(client, email))
    assert entered.wait(10)
    signing_out = running(lambda: _post(client, "logout", cookies={"sandbox_access": live["sandbox_access"]}))
    finished_or_waiting(conn, signing_out)
    gate.set()
    late = cookies(late())
    signing_out()
    assert reaches(client, late) == (refresh(client, late["sandbox_refresh"]).status_code == 204)


def test_a_page_asks_once_whether_the_session_is_live(client, no_identity, account, monkeypatch):  # noqa: F811
    """The pool has ten connections and a page makes several requests."""
    email, _ = account
    session, asked, real = cookies(_login(client, email)), [], auth.still_signed_in
    monkeypatch.setattr(auth, "still_signed_in", lambda *a: asked.append(a) or real(*a))
    for path in ("/ui/submit", "/ui/login", "/api/v1/jobs"):
        asked.clear()
        assert reaches(client, session, path) and len(asked) == 1, path
