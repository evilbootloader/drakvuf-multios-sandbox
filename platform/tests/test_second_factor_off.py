"""That taking the second factor away takes the second factor (the owner's decision of 2026-12-29).

Turning it off, and issuing the ten codes that each pass for it, asked for a session and the password: what somebody has whom
the factor is there to stop. "Taking" below is either of the two.
"""

from __future__ import annotations

import dataclasses
import os
import sys
import uuid
from types import SimpleNamespace

import create_user
import pyotp
import pytest
from conftest import DSN
from test_second_factor_limits import minutes_later
from test_session_races import cookies, finished_or_waiting, held, running
from test_totp import PASSWORD, _fresh_step, _login, _post, account, configured  # noqa: F401
from test_ui_scripts import ACCOUNT, pytestmark as needs_node, run

from sandbox_platform import credentials, throttle
from sandbox_platform.routers import auth as auth_router

TAKING = pytest.mark.parametrize("path", ["totp/disable", "totp/recovery"])


@pytest.fixture
def on(client, conn, account):  # noqa: F811
    """An account whose factor is on, and what a thief of its session holds: the cookie, and in PASSWORD the password."""
    email, owner = account
    session = {"sandbox_access": cookies(_login(client, email))["sandbox_access"]}
    secret = _post(client, "totp/enrol", cookies=session).json()["secret"]
    r = _post(client, "totp/confirm", {"code": pyotp.TOTP(secret).now()}, cookies=session)
    client.cookies.clear()
    _fresh_step(conn, owner)

    def take(path, totp=None, password=PASSWORD):
        body = {"password": password} if totp is None else {"password": password, "totp": totp}
        return _post(client, path, body, cookies={"sandbox_access": r.cookies["sandbox_access"]})

    def state():
        """(whether it is on, the hashes of the codes that are live)"""
        return (conn.execute("SELECT totp_confirmed_at IS NOT NULL FROM tenant_credentials WHERE owner = %s", (owner,)).fetchone()[0],
                {h for h, in conn.execute("SELECT code_hash FROM mfa_recovery_codes WHERE owner = %s AND used_at IS NULL", (owner,))})

    def counted():
        """(wrong codes in 30 days, failed attempts of the lockout)"""
        return conn.execute("SELECT totp_failures, failed_attempts FROM tenant_credentials WHERE owner = %s", (owner,)).fetchone()
    return SimpleNamespace(email=email, owner=owner, recovery=r.json()["recovery_codes"], code=lambda: pyotp.TOTP(secret).now(),
                           take=take, state=state, counted=counted)


def taken(path, r, before, after) -> bool:
    """Whether the request did what `path` is for. Anything between done and not done fails."""
    if r.status_code in (200, 204):
        assert after[0] == (path == "totp/recovery") and not before[1] & after[1]
        assert len(after[1]) == (credentials.RECOVERY_CODE_COUNT if after[0] else 0)
        return True
    assert r.status_code in (401, 429) and "recovery_codes" not in r.text and after == before
    return False


@TAKING
@pytest.mark.parametrize("totp", [None, "", "abcdef"], ids=["none", "empty", "wrong"])
def test_the_password_alone_does_not_take_it(on, path, totp):
    before = on.state()
    r = on.take(path, totp)
    assert not taken(path, r, before, on.state()) and r.status_code == 401
    assert ("required" if not totp else "incorrect code") in r.json()["detail"]
    # Counted although it was refused, where a code was tried; nothing was guessed where none was
    assert on.counted() == ((1, 1) if totp else (0, 0))


@TAKING
@pytest.mark.parametrize("kind", ["authenticator", "recovery", "recovery, off paper"])
def test_the_password_and_a_code_take_it(on, path, kind):
    totp = {"authenticator": on.code(), "recovery": on.recovery[0], "recovery, off paper": f" {on.recovery[0].upper()} "}[kind]
    before = on.state()
    assert taken(path, on.take(path, totp), before, on.state())


@TAKING
def test_the_code_without_the_password_does_not(on, path):
    before = on.state()
    r = on.take(path, on.recovery[0], password="not the password")
    assert not taken(path, r, before, on.state()) and r.json()["detail"] == "incorrect password"


@TAKING
def test_a_code_that_was_seen_is_not_good_again(client, on, path):
    """Somebody who reads along: the owner signs in with each of the two, and both are tried after them."""
    code = on.code()
    assert _login(client, on.email, totp=code).status_code == 204
    assert _login(client, on.email, totp=on.recovery[0]).status_code == 204
    client.cookies.clear()
    before = on.state()
    r = on.take(path, code)
    assert not taken(path, r, before, on.state()) and "already been used" in r.json()["detail"]
    assert on.counted()[0] == 0         # it was right, so nobody guessed
    assert not taken(path, on.take(path, on.recovery[0]), before, on.state())
    assert on.counted()[0] == 1


def test_a_code_does_for_one_of_the_two_only(on):
    code = on.code()
    assert on.take("totp/recovery", code).status_code == 200
    before = on.state()
    assert not taken("totp/disable", on.take("totp/disable", code), before, on.state())


@TAKING
def test_after_too_many_wrong_codes_only_a_recovery_code_takes_it(client, conn, on, path, monkeypatch):
    """One count for both routes and the login: guessing at one uses up the others."""
    monkeypatch.setattr(throttle, "settings", dataclasses.replace(throttle.settings, max_wrong_codes=3))
    before = on.state()
    assert _login(client, on.email, totp="abcdef").status_code == 401
    assert [on.take(p, "abcdef").status_code for p in ("totp/disable", "totp/recovery")] == [401, 401]
    r = on.take(path, on.code())
    assert not taken(path, r, before, on.state()) and "recovery code" in r.json()["detail"]
    assert _login(client, on.email, totp=on.code()).status_code == 401
    minutes_later(conn, on.owner)       # the lockout is over, this count is not
    assert taken(path, on.take(path, on.recovery[0]), before, on.state())


def test_wrong_codes_lock_the_account_as_they_do_at_the_login(on):
    """The right password beside each of them does not clear the count."""
    limit = throttle.settings.lockout_threshold
    assert [on.take("totp/disable", "abcdef").status_code for _ in range(limit + 1)] == [401] * limit + [429]
    before = on.state()
    assert not taken("totp/disable", on.take("totp/disable", on.code()), before, on.state())


def test_an_enrolment_nobody_finished_is_dropped_for_the_password(client, conn, account):  # noqa: F811
    email, owner = account
    session = {"sandbox_access": cookies(_login(client, email))["sandbox_access"]}
    _post(client, "totp/enrol", cookies=session)
    assert _post(client, "totp/disable", {"password": PASSWORD}, cookies=session).status_code == 204
    assert conn.execute("SELECT totp_secret FROM tenant_credentials WHERE owner = %s", (owner,)).fetchone()[0] is None


def test_a_sign_in_with_a_recovery_code_and_turning_it_off_do_not_wait_for_each_other(client, conn, on, monkeypatch):
    """Both want the account's row and its codes. In two orders, Postgres ends one of them with an error."""
    entered, gate = held(monkeypatch, auth_router, "_spend_recovery_code", lambda c, o, code: code == on.recovery[0])
    signing_in = running(lambda: _login(client, on.email, totp=on.recovery[0]))
    assert entered.wait(10)
    turning_off = running(lambda: on.take("totp/disable", on.code()))
    finished_or_waiting(conn, turning_off)
    gate.set()
    assert (signing_in().status_code, turning_off().status_code) == (204, 204)


@pytest.fixture
def operator(monkeypatch, capsys):
    """operator(*argv): (exit code or message, what it printed). Without a password on stdin: it must ask for none."""
    def script(*argv):
        assert os.environ["DATABASE_URL"] == DSN and "sandbox_platform_test" in DSN
        monkeypatch.setattr(sys, "argv", ["create_user.py", *argv])
        monkeypatch.setattr(create_user, "_read_password", lambda *_: pytest.fail("asked for a password"))
        capsys.readouterr()
        try:
            code = create_user.main()
        except SystemExit as exc:
            code = exc.code
        return code, capsys.readouterr().out
    return script


def test_the_operator_removes_it_from_the_one_account(client, conn, on, operator):
    """For whoever has lost the authenticator and the codes. The session that turned it on may be a thief's, so it ends too."""
    other = str(uuid.uuid4())
    conn.execute("INSERT INTO identities (id, email) VALUES (%s, %s)", (other, f"{other}@example.test"))
    conn.execute("INSERT INTO tenant_credentials (owner, hashed_password, totp_secret, totp_confirmed_at) VALUES (%s, 'x', 'y', now())", (other,))
    conn.execute("INSERT INTO mfa_recovery_codes (code_hash, owner) VALUES (%s, %s)", (other, other))
    assert on.take("totp/disable", "000000").status_code == 401 and on.counted()[0] == 1

    code, out = operator(on.email.upper(), "--remove-second-factor")
    assert code == 0 and f"second factor removed from {on.email}" in out and f"{credentials.RECOVERY_CODE_COUNT} deleted" in out
    assert on.state() == (False, set()) and on.counted()[0] == 0
    assert on.take("totp/recovery").json()["detail"] != "incorrect code" and on.take("totp/recovery").status_code == 401     # no session any more
    assert _login(client, on.email).status_code == 204
    assert conn.execute("SELECT count(*) FROM tenant_credentials c JOIN mfa_recovery_codes r USING (owner)"
                        " WHERE c.owner = %s AND c.totp_confirmed_at IS NOT NULL", (other,)).fetchone()[0] == 1


def test_the_operator_is_told_where_there_was_none(client, conn, account, operator):  # noqa: F811
    email, owner = account
    session = {"sandbox_access": cookies(_login(client, email))["sandbox_access"]}
    for address in ("nobody@example.test", email):
        said, _ = operator(address, "--remove-second-factor")
        assert "nothing changed" in said and address in said
    assert _post(client, "totp/enrol", cookies=session).status_code == 200      # and the session is still one


@pytest.mark.parametrize("more", [("--set-password",), ("--password-stdin",), ("--telegram-id", "5"), ("--balance", "0"), ("--access-subject", "x"),
                                  ("--unlink-telegram",)], ids=lambda more: more[0])
def test_removing_it_is_no_part_of_another_change(on, operator, more):
    assert operator(on.email, "--remove-second-factor", *more)[0] == 2 and on.state()[0]


# --- the page --------------------------------------------------------------------------------------------------------

@needs_node
def test_the_page_sends_the_code_with_the_password():
    out = run("account.js", f"""
        for (const id of ["totp-disable-form", "recovery-regen-form", "recovery-box"]) $(id).hidden = true;
        answers = {{ "GET {ACCOUNT}status": [200, {{ credentialed: true, enabled: true, enrolling: false }}],
          "GET {ACCOUNT}recovery/remaining": [200, {{ remaining: 9 }}],
          "POST {ACCOUNT}recovery": [200, {{ recovery_codes: ["a-b-c"] }}],
          "POST {ACCOUNT}disable": [[401, {{ detail: "incorrect code" }}], [204, null]] }};
        """, """
        const offered = [!$("totp-disable-form").hidden, !$("recovery-regen-form").hidden];
        const go = async (form, field, code) => { $(field).value = code; $(form).fire("submit"); await settle(); };
        $("regen-password").value = $("disable-password").value = "pw";
        await go("recovery-regen-form", "regen-code", " 1a2b-3c4d-5e6f ");
        await go("totp-disable-form", "disable-code", "000000");
        const refused = [$("result").children.at(-1).textContent, $("totp-disable-form").hidden, $("disable-password").value, $("disable-code").value];
        await go("totp-disable-form", "disable-code", " 123456");
        print({ offered, refused, off: $("totp-state").textContent, left: [$("disable-password").value, $("disable-code").value, $("regen-code").value],
                sent: calls.filter((c) => c[0] === "POST").map((c) => c[2]) });
        """)
    assert out == {"offered": [True, True], "refused": ["incorrect code", False, "pw", ""], "off": "Two-factor authentication is OFF.",
                   "left": ["", "", ""],
                   "sent": [{"password": "pw", "totp": "1a2b-3c4d-5e6f"}, {"password": "pw", "totp": "000000"}, {"password": "pw", "totp": "123456"}]}
