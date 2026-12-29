"""What a reset code stops being good for (audit of 2026-12-28)."""

from __future__ import annotations

import re

import pytest
from test_session_races import cookies, finished_or_waiting, held, refresh, running, set_password
from test_telegram import sent  # noqa: F401
from test_totp import _login, _post, account, configured  # noqa: F401

from sandbox_platform import credentials, sessions

OWNERS, STRANGERS = "the owner's new long password", "what somebody else would set"
STRANGER = 4_600_000_001


@pytest.fixture
def linked(conn, account):  # noqa: F811
    conn.execute("UPDATE identities SET telegram_user_id = NULL WHERE telegram_user_id = %s", (STRANGER,))
    conn.execute("UPDATE identities SET telegram_user_id = %s WHERE id = %s", (STRANGER, account[1]))
    return account


@pytest.fixture
def ask(client, sent):  # noqa: F811
    """ask(email) requests a reset and returns the code that was sent."""
    def once(email):
        assert _post(client, "reset/request", {"email": email}).status_code == 204
        return re.search(r"code:\n\n(\S+)", sent[-1][1]).group(1)
    return once


def confirm(client, code, password) -> int:
    return _post(client, "reset/confirm", {"code": code, "password": password}).status_code


def test_an_older_code_does_not_undo_a_reset(client, linked, ask):
    email, _ = linked
    seen, own = ask(email), ask(email)
    assert confirm(client, own, OWNERS) == 204
    mine = cookies(_login(client, email, OWNERS))
    assert confirm(client, seen, STRANGERS) == 400
    assert _login(client, email, OWNERS).status_code == 204
    assert refresh(client, mine["sandbox_refresh"]).status_code == 204      # and ended no session
    assert confirm(client, ask(email), STRANGERS) == 204                    # a new one works


def test_of_two_codes_used_at_once_one_counts(client, conn, linked, ask, monkeypatch):
    email, _ = linked
    one, other = ask(email), ask(email)
    entered, gate = held(monkeypatch, credentials, "hash_password")
    first = running(lambda: confirm(client, one, OWNERS))
    assert entered.wait(10)
    second = running(lambda: confirm(client, other, STRANGERS))
    finished_or_waiting(conn, second)
    gate.set()
    assert (first(), second()) == (204, 400)
    assert _login(client, email, OWNERS).status_code == 204


def test_a_code_asked_for_while_the_operator_unlinks_the_account_is_worth_nothing(
        client, conn, linked, ask, monkeypatch):
    """The operator's command spends the codes it can see. This one is written while it runs."""
    email, _ = linked
    entered, gate = held(monkeypatch, sessions, "revoke_all_for_owner")
    operator = running(lambda: set_password(monkeypatch, email, "--unlink-telegram"))
    assert entered.wait(10)
    stranger = running(lambda: ask(email))
    finished_or_waiting(conn, stranger)
    gate.set()
    assert operator() == 0
    assert confirm(client, stranger(), STRANGERS) == 400
    assert _login(client, email, STRANGERS).status_code == 401


def test_a_code_sent_before_the_link_changed_is_worth_nothing(client, conn, linked, ask):
    code = ask(linked[0])
    conn.execute("UPDATE identities SET telegram_user_id = NULL WHERE id = %s", (linked[1],))
    assert confirm(client, code, STRANGERS) == 400
