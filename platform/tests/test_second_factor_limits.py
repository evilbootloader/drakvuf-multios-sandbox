"""What a second factor ends when it is turned on, and what guesses at it cost (audit of 2026-12-28)."""

from __future__ import annotations

import dataclasses

import pyotp
import pytest
from test_session_end import reaches
from test_session_races import NEW, cookies, held, refresh, reset, running
from test_totp import PASSWORD, _enrolled, _fresh_step, _login, _post, account, configured  # noqa: F401

from sandbox_platform import credentials, throttle


def turn_on(client, session):
    """Returns (secret, the answer of the confirmation)."""
    secret = _post(client, "totp/enrol", {"password": PASSWORD}, cookies=session).json()["secret"]
    return secret, _post(client, "totp/confirm", {"code": pyotp.TOTP(secret).now()}, cookies=session)


def test_turning_it_on_ends_every_session_opened_without_it(client, no_identity, account):  # noqa: F811
    email, _ = account
    intruder, mine = cookies(_login(client, email)), cookies(_login(client, email))
    _, r = turn_on(client, {"sandbox_access": mine["sandbox_access"]})
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == credentials.RECOVERY_CODE_COUNT
    kept = {k: r.cookies.get(k) for k in mine}
    client.cookies.clear()
    assert not reaches(client, intruder) and refresh(client, intruder["sandbox_refresh"]).status_code == 401
    # Which is also how they would have turned it off again: with the session, and the password they have
    assert _post(client, "totp/disable", {"password": PASSWORD},
                 cookies={"sandbox_access": intruder["sandbox_access"]}).status_code == 401
    # The browser that did it stays signed in, with the cookies of the answer
    assert reaches(client, kept) and refresh(client, kept["sandbox_refresh"]).status_code == 204


def test_a_login_that_began_before_it_was_on_is_asked_for_it(client, account, monkeypatch):  # noqa: F811
    email, _ = account
    mine = {"sandbox_access": cookies(_login(client, email))["sandbox_access"]}
    monkeypatch.setattr(throttle, "enforce_limit", lambda *a, **k: None)     # its row would make the two take turns
    entered, gate = held(monkeypatch, credentials, "verify_password")
    intruder = running(lambda: _login(client, email))
    assert entered.wait(10)
    assert turn_on(client, mine)[1].status_code == 200
    gate.set()
    r = intruder()
    assert r.status_code == 401 and "second-factor" in r.json()["detail"]


def test_two_logins_at_once_do_not_both_spend_one_code(client, conn, account, monkeypatch):  # noqa: F811
    """They usually take turns at the row of the address's limit. Not across the end of a window."""
    email, owner, secret = _enrolled(client, conn, account)
    _fresh_step(conn, owner)
    monkeypatch.setattr(throttle, "enforce_limit", lambda *a, **k: None)
    code = pyotp.TOTP(secret).now()
    entered, gate = held(monkeypatch, credentials, "verify_totp")
    first = running(lambda: _login(client, email, totp=code))
    assert entered.wait(10)
    second = _login(client, email, totp=code).status_code
    gate.set()
    assert sorted((first().status_code, second)) == [204, 401]
