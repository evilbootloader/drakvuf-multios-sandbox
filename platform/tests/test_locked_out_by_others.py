"""That whoever knows an address cannot keep its owner out (audit of 2026-12-28).

Wrong passwords for an address are counted whoever sends them, and lock the account for everybody. That stays, and
`test_lockout_oracle.py` holds it. These are the ways past it that only the owner has.
"""

from __future__ import annotations

import dataclasses
import re

import pytest
from test_session_races import NEW, reset
from test_telegram import sent  # noqa: F401
from test_totp import CSRF, PASSWORD, account, configured  # noqa: F401

from sandbox_platform import credentials, throttle

OWNER, STRANGER, ELSEWHERE = "198.51.100.1", "203.0.113.66", "192.0.2.9"


@pytest.fixture(autouse=True)
def five(monkeypatch, configured):  # noqa: F811
    """As deployed."""
    monkeypatch.setattr(throttle, "settings", dataclasses.replace(throttle.settings, attempts_per_window=5))


@pytest.fixture
def post(client):
    def once(path, body, ip, cookies=None):
        client.cookies.clear()
        return client.post(f"/api/v1/auth/{path}", json=body, headers={**CSRF, "X-Test-Client-IP": ip}, cookies=cookies or {})
    return once


@pytest.fixture
def login(post):
    return lambda email, password, ip, cookies=None: post("login", {"email": email, "password": password}, ip, cookies)


def device(r) -> dict:
    assert r.status_code == 204, r.text
    return {k: v for k, v in r.cookies.items() if k == "sandbox_device"}


def locked_out(conn, login, email):
    conn.execute("DELETE FROM rate_limit")
    assert [login(email, "wrong", STRANGER).status_code for _ in range(6)] == [401] * 5 + [429]


@pytest.mark.parametrize("by", ["the count of the address and the lockout", "the lockout"])
def test_the_owner_signs_in_from_a_browser_they_have_used(conn, login, account, by):  # noqa: F811
    email, _ = account
    known = device(login(email, PASSWORD, OWNER))
    locked_out(conn, login, email)
    if by == "the lockout":
        conn.execute("DELETE FROM rate_limit")
    assert login(email, PASSWORD, ELSEWHERE).status_code == 429     # the control: locked, wherever from
    assert login(email, PASSWORD, OWNER, known).status_code == 204


def test_but_it_opens_nothing_and_has_a_limit_of_its_own(client, login, account):  # noqa: F811
    email, _ = account
    known = device(login(email, PASSWORD, OWNER))
    # From anywhere: a copied cookie is not five attempts per address it is sent from
    assert [login(email, "wrong", f"192.0.2.{n}", known).status_code for n in range(7)] == [401] * 5 + [429] * 2
    assert login(email, PASSWORD, ELSEWHERE).status_code == 429     # what it got wrong counts for the account
    client.cookies.clear()
    r = client.get("/api/v1/auth/totp/status", cookies={"sandbox_access": known["sandbox_device"]})
    assert r.status_code == 401
    with pytest.raises(credentials.InvalidToken):
        credentials.decode_access_token(known["sandbox_device"])


def test_it_is_known_for_one_account_and_one_password(client, conn, login, account):  # noqa: F811
    from conftest import credentialed_identity_id
    email, owner = account
    with conn.cursor() as cur:
        other = credentialed_identity_id(cur, f"other-{email}")
    conn.execute("INSERT INTO tenant_credentials (owner, hashed_password) VALUES (%s, %s)",
                 (other, credentials.hash_password(PASSWORD)))
    theirs = device(login(f"other-{email}", PASSWORD, ELSEWHERE))
    intruders = device(login(email, PASSWORD, ELSEWHERE))
    reset(client, conn, owner)
    locked_out(conn, login, email)
    for held in (theirs, intruders, {"sandbox_device": "not.a.token"}):
        assert login(email, NEW, OWNER, held).status_code == 429


def test_a_source_over_its_limit_uses_up_nobody_elses(login, account):  # noqa: F811
    email, _ = account
    for n in range(5):
        login(f"nobody-{n}-{email}", "wrong", STRANGER)
    assert [login(email, "wrong", STRANGER).status_code for _ in range(10)] == [429] * 10
    assert login(email, PASSWORD, OWNER).status_code == 204


def test_a_reset_is_the_way_in_from_a_new_browser(client, conn, post, login, account, sent):  # noqa: F811
    email, owner = account
    conn.execute("UPDATE identities SET telegram_user_id = NULL WHERE telegram_user_id = 77001")
    conn.execute("UPDATE identities SET telegram_user_id = 77001 WHERE id = %s", (owner,))
    locked_out(conn, login, email)
    for _ in range(8):      # and the stranger is at the reset as well
        post("reset/request", {"email": email}, STRANGER)
    sent.clear()
    assert post("reset/request", {"email": email}, OWNER).status_code == 204
    code = re.search(r"code:\n\n(\S+)", sent[0][1]).group(1)
    known = device(post("reset/confirm", {"code": code, "password": NEW}, OWNER))
    locked_out(conn, login, email)      # the reset ended the lockout, and the stranger goes on
    assert login(email, NEW, OWNER, known).status_code == 204


def test_what_one_address_may_ask_for_in_resets_has_an_end(post, account):  # noqa: F811
    """Each is a message in the owner's chat. And an address without an account answers the same."""
    for net, email in (("192.0.2", account[0]), ("198.51.100", f"nobody-{account[0]}")):
        for n in range(4):
            assert [post("reset/request", {"email": email}, f"{net}.{n}").status_code for _ in range(6)] == [204] * 5 + [429]
        assert post("reset/request", {"email": email}, f"{net}.99").status_code == 429


def test_every_spelling_of_an_address_is_one_count(conn, post, account):  # noqa: F811
    """The account is looked up as Postgres lowers the address: a capital dotted I is a plain i there, and two characters
    in Python."""
    email = account[0].replace("example", "exiiiimple")
    dotted = [email, *(email.replace("iiii", s) for s in ("\u0130iii", "i\u0130ii", "ii\u0130i", "iii\u0130"))]
    if len({r[0] for r in conn.execute("SELECT lower(x) FROM unnest(%s::text[]) x", (dotted,)).fetchall()}) != 1:
        pytest.skip("this database does not fold U+0130 to i")
    answers = [post("reset/request", {"email": e}, f"192.0.2.{n}{k}").status_code
               for n, e in enumerate(dotted, 1) for k in range(5)]
    assert answers == [204] * 20 + [429] * 5
