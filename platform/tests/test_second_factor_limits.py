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


# --- guesses ---------------------------------------------------------------------------------------------------------

LIMIT = 4


@pytest.fixture
def guessed(client, conn, account, monkeypatch):  # noqa: F811
    """An account whose password somebody has, who has tried LIMIT codes, slowly, while the owner went on signing in."""
    monkeypatch.setattr(throttle, "settings", dataclasses.replace(throttle.settings, max_wrong_codes=LIMIT))
    email, owner = account
    secret, r = turn_on(client, {"sandbox_access": cookies(_login(client, email))["sandbox_access"]})
    client.cookies.clear()
    for _ in range(LIMIT):
        _fresh_step(conn, owner)
        assert _login(client, email, totp=pyotp.TOTP(secret).now()).status_code == 204
        assert _login(client, email, totp="abcdef").status_code == 401
        minutes_later(conn, owner)
    _fresh_step(conn, owner)
    return email, owner, secret, r.json()["recovery_codes"]


def minutes_later(conn, owner):
    """What the short count remembers is forgotten."""
    conn.execute("UPDATE tenant_credentials SET last_failed_at = last_failed_at - interval '1 hour', locked_until = NULL"
                 " WHERE owner = %s", (owner,))


def test_slow_guesses_come_to_an_end_and_a_recovery_code_still_passes(client, guessed):
    email, _, secret, recovery = guessed
    r = _login(client, email, totp=pyotp.TOTP(secret).now())
    assert r.status_code == 401 and "recovery code" in r.json()["detail"]
    assert "second-factor" not in r.json()["detail"]        # which login.js reads as "ask for the code"
    # Nothing of this to somebody without the password
    assert _login(client, email, "not the password", totp="abcdef").json()["detail"] == "invalid email or password"
    assert _login(client, email, totp=recovery[0]).status_code == 204


def test_a_new_password_opens_it_again(client, conn, guessed):
    email, owner, secret, _ = guessed
    reset(client, conn, owner)
    assert _login(client, email, NEW, totp=pyotp.TOTP(secret).now()).status_code == 204


def test_and_so_does_time(client, conn, guessed):
    email, owner, secret, _ = guessed
    conn.execute("UPDATE tenant_credentials SET totp_failures_since = now() - interval '31 days' WHERE owner = %s", (owner,))
    assert _login(client, email, totp=pyotp.TOTP(secret).now()).status_code == 204


def test_a_wrong_code_after_the_right_password_is_in_the_log(client, conn, account, caplog):  # noqa: F811
    email, owner, _ = _enrolled(client, conn, account)
    client.cookies.clear()
    _login(client, email, totp="abcdef")
    assert [r.getMessage() for r in caplog.records if owner in r.getMessage()] == [
        f"wrong second-factor code after the right password for {owner}, number 1 in 30 days"]
