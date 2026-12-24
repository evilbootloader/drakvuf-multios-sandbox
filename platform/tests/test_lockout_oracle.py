"""That a lockout does not tell which addresses have an account (audit run 2, finding 10).

Attempts are counted per address in windows that begin on the clock, and a lockout ran from the failure that caused it, on
the account's own row. So after a boundary an address with an account went on answering 429 while every other one answered
401. `test_throttle.py` compares them inside one window, where they agree.
"""

from __future__ import annotations

import dataclasses
import uuid

import pytest
from conftest import credentialed_identity_id

from sandbox_platform import credentials, maintenance, throttle
from sandbox_platform.config import settings

PASSWORD = "a sufficiently long password"
KINDS = ("an account", "an identity without a password", "nobody")


@pytest.fixture(autouse=True)
def configured(monkeypatch, conn):
    for module in (credentials, throttle):
        monkeypatch.setattr(module, "settings", dataclasses.replace(
            settings, jwt_signing_key="test-key-of-enough-length-for-hmac", jwt_issuer="i", jwt_audience="a",
            attempts_per_window=5, lockout_threshold=5))


def an_address(conn, kind="an account") -> str:
    email = f"Clock-{uuid.uuid4().hex[:12]}@Example.test"
    if kind != "nobody":
        with conn.cursor() as cur:
            owner = credentialed_identity_id(cur, email)
            if kind == "an account":
                cur.execute("INSERT INTO tenant_credentials (owner, hashed_password) VALUES (%s, %s)",
                            (owner, credentials.hash_password(PASSWORD)))
    return email


def login(client, email, password="wrong"):
    client.cookies.clear()
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def boundary(conn):
    """The next window begins: every count starts again. The lockouts are on the database's clock and go on."""
    conn.execute("DELETE FROM rate_limit")


def after_the_lockout(conn):
    boundary(conn)
    conn.execute("UPDATE tenant_credentials SET locked_until = now() - interval '1 second' WHERE locked_until IS NOT NULL")
    conn.execute("UPDATE address_lockout SET locked_until = now() - interval '1 second',"
                 " last_failed_at = last_failed_at - interval '1 hour' WHERE locked_until IS NOT NULL")


def sequence(client, conn, email, steps) -> list[int]:
    answers = []
    boundary(conn)      # what the attempts before took of the one address all of these come from
    for n in steps:
        answers += [login(client, email).status_code for _ in range(n)]
        boundary(conn)
    return answers


def test_inside_one_window_they_agree(client, conn):
    """The control: what was true already."""
    seen = {kind: sequence(client, conn, an_address(conn, kind), [6]) for kind in KINDS}
    assert set(map(tuple, seen.values())) == {(401, 401, 401, 401, 401, 429)}, seen


@pytest.mark.parametrize("steps", [[5, 1, 1], [3, 3], [1, 1, 1, 1, 1, 1], [4, 2, 5]], ids=str)
def test_no_sequence_of_attempts_tells_them_apart(client, conn, steps):
    seen = {kind: sequence(client, conn, an_address(conn, kind), steps) for kind in KINDS}
    assert len(set(map(tuple, seen.values()))) == 1, seen
    assert 429 in seen["nobody"]        # equal because everybody is locked, not because nobody is


def test_the_refusals_are_the_same_to_the_letter(client, conn):
    answers = {}
    for kind in KINDS:
        email = an_address(conn, kind)
        sequence(client, conn, email, [5])
        r = login(client, email)
        answers[kind] = (r.status_code, r.text, r.headers["retry-after"])
    assert len(set(answers.values())) == 1, answers


def test_after_the_lockout_they_agree_again(client, conn):
    for kind in KINDS:
        email = an_address(conn, kind)
        assert sequence(client, conn, email, [5, 1]) == [401] * 5 + [429]
        after_the_lockout(conn)
        assert login(client, email).status_code == 401, kind


def test_however_the_address_is_written(client, conn):
    """The lookup compares addresses as the database lowers them; a second spelling must not be a second counter."""
    email = an_address(conn)
    sequence(client, conn, email, [3])
    sequence(client, conn, email.upper(), [2])
    assert login(client, email.lower(), PASSWORD).status_code == 429


# --- what ends a lockout, and who else it stops ---------------------------------------------------------------------

def test_a_lockout_still_stops_the_right_password_and_a_login_clears_the_count(client, conn):
    email = an_address(conn)
    sequence(client, conn, email, [4])
    assert login(client, email, PASSWORD).status_code == 204        # and the four are forgotten
    boundary(conn)
    sequence(client, conn, email, [4])
    assert login(client, email, PASSWORD).status_code == 204
    boundary(conn)
    sequence(client, conn, email, [5])
    assert login(client, email, PASSWORD).status_code == 429


def test_a_password_guessed_through_a_session_locks_the_login_too(client, conn):
    """And the other way round: one count for one password, whichever door it is tried at."""
    email = an_address(conn)
    session = {"sandbox_access": login(client, email, PASSWORD).cookies["sandbox_access"]}

    def disable(password):
        client.cookies.clear()
        return client.post("/api/v1/auth/totp/disable", json={"password": password}, cookies=session).status_code
    assert [disable("wrong") for _ in range(5)] == [401] * 5
    boundary(conn)
    assert login(client, email, PASSWORD).status_code == 429
    after_the_lockout(conn)
    sequence(client, conn, email, [5])
    assert disable(PASSWORD) == 429
    after_the_lockout(conn)
    assert disable(PASSWORD) == 204


def test_a_reset_ends_the_lockout(client, conn, monkeypatch):
    from sandbox_platform import telegram
    email = an_address(conn)
    sequence(client, conn, email, [5])
    owner = conn.execute("SELECT id FROM identities WHERE lower(email) = lower(%s)", (email,)).fetchone()[0]
    code, new = telegram.mint_code(conn, str(owner), "password_reset"), "an entirely different password"
    assert client.post("/api/v1/auth/reset/confirm", json={"code": code, "password": new}).status_code == 204
    assert login(client, email, new).status_code == 204


def test_the_operator_setting_a_password_ends_it(client, conn, monkeypatch, capsys):
    import sys

    import create_user
    email = an_address(conn)
    sequence(client, conn, email, [5])
    new = "set by hand by the operator"
    monkeypatch.setattr(sys, "argv", ["create_user.py", email, "--set-password"])
    monkeypatch.setattr(create_user, "_read_password", lambda *_: new)
    assert create_user.main() == 0
    assert login(client, email, new).status_code == 204


def test_addresses_nobody_tries_any_more_are_forgotten(client, conn):
    old, locked = an_address(conn, "nobody"), an_address(conn, "nobody")
    sequence(client, conn, old, [2])
    sequence(client, conn, locked, [5])
    conn.execute("UPDATE address_lockout SET last_failed_at = now() - interval '1 hour'")
    maintenance.sweep()
    left = {r[0] for r in conn.execute("SELECT address FROM address_lockout").fetchall()}
    assert old.lower() not in left and locked.lower() in left       # a lockout is kept to its end
